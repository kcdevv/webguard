const fs = require("fs/promises");
const path = require("path");
const { createHash } = require("crypto");
const { Type } = require("@google/genai");

const {
  hybridAnalysisPollIntervalMs,
  sandboxTimeoutSeconds,
} = require("../config");
const {
  clamp,
  normalizeVerdict,
  sanitizeStringArray,
  sanitizeText,
  truncateText,
  uniqueStrings,
} = require("../lib/analysis-utils");
const {
  prepareHybridAnalysisSubmission,
} = require("../lib/hybrid-analysis-upload");
const { createError } = require("../lib/http");
const geminiService = require("./gemini-service");
const {
  cleanupArchiveInspection,
  getArchiveApplicationPriority,
  inspectArchive,
} = require("./archive-inspection-service");
const { runDockerSandbox } = require("./docker-sandbox-service");
const {
  extractHybridAnalysisChildReports,
  fetchHybridAnalysisChildren,
  fetchHybridAnalysisSummary,
  isActiveState,
  isFailedState,
  isSuccessfulState,
  normalizeState,
  submitFileToHybridAnalysis,
  waitForHybridAnalysisJob,
} = require("./hybrid-analysis-service");

const VERDICTS = ["Safe", "Likely Benign", "Risky", "Malicious", "Inconclusive"];
const MAX_PROCESS_SAMPLES = 8;
const MAX_ARTIFACT_SAMPLES = 10;
const MAX_SIGNATURE_SAMPLES = 8;
const PERSISTENCE_PATTERN =
  /(currentversion\\run|currentversion\\runonce|startup|scheduled task|schtasks|service|autorun|startup folder|appdata\\roaming\\microsoft\\windows\\start menu\\programs\\startup|t1053|t1543|t1547)/i;
const PRIV_ESC_PATTERN =
  /(adjusttokenprivileges|runas|elevat|uac|sedebugprivilege|createservice|startservice|impersonat|token privilege|t1068|t1134|t1548)/i;
const CODE_INJECTION_PATTERN =
  /(writeprocessmemory|createremotethread|queueuserapc|virtualallocex|mapviewofsection|ntmapviewofsection|setwindowshookex|rtlcreateuserthread|process injection|inject|t1055)/i;
const ANTI_DEBUG_PATTERN =
  /(isdebuggerpresent|checkremotedebuggerpresent|outputdebugstring|ntqueryinformationprocess|anti[- ]debug|anti[- ]vm|anti[- ]sandbox|analysis aware)/i;
const INSTALLER_PATTERN =
  /(setup|installer|installshield|inno setup|nsis|unins|uninstall|msiexec|repair|maintenance|program files|start menu|desktop shortcut|file association|shell extension|context menu|add\/remove programs|software\\classes|currentversion\\uninstall)/i;
const ARCHIVE_CHILD_LOOKUP_ATTEMPTS = 3;
const ARCHIVE_CANDIDATE_RETRY_LIMIT = 3;

const ANALYSIS_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    verdict: { type: Type.STRING, enum: VERDICTS },
    is_malicious: { type: Type.BOOLEAN },
    confidence: { type: Type.NUMBER },
    summary: { type: Type.STRING },
    analysis: { type: Type.STRING },
    normal_behavior: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
    },
    suspicious_behavior: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
    },
    limitations: { type: Type.STRING },
  },
  required: [
    "verdict",
    "is_malicious",
    "confidence",
    "summary",
    "analysis",
    "normal_behavior",
    "suspicious_behavior",
    "limitations",
  ],
};

function toArray(value) {
  return Array.isArray(value) ? value : [];
}

function toText(value) {
  if (typeof value === "string") {
    return value.trim();
  }

  if (value === null || value === undefined) {
    return "";
  }

  return String(value).trim();
}

function toFiniteNumber(value) {
  const numericValue = Number(value);
  return Number.isFinite(numericValue) ? numericValue : null;
}

function mergeChildReportCandidates(...lists) {
  const seen = new Set();

  return lists
    .flat()
    .filter(candidate => {
      const jobId = toText(candidate?.jobId);
      if (!jobId || seen.has(jobId)) {
        return false;
      }

      seen.add(jobId);
      return true;
    });
}

function sortChildReportCandidates(candidates) {
  return [...candidates].sort((left, right) => {
    const leftState = normalizeState(left?.state);
    const rightState = normalizeState(right?.state);

    const rank = state => {
      if (isSuccessfulState(state)) return 0;
      if (isActiveState(state)) return 1;
      if (!state) return 2;
      if (isFailedState(state)) return 3;
      return 4;
    };

    return rank(leftState) - rank(rightState);
  });
}

function createHashHex(algorithm, buffer) {
  return createHash(algorithm).update(buffer).digest("hex");
}

function getExecutionProviderLabel(provider) {
  switch (String(provider || "").trim()) {
    case "hybrid-analysis":
      return "Hybrid Analysis";
    case "docker-sandbox":
      return "Docker sandbox";
    case "archive-properties":
      return "Archive property analysis";
    default:
      return "sandbox analysis";
  }
}

function inferSimpleTypeLabel(filename, magicLabel = "") {
  const extension = path.extname(toText(filename)).toLowerCase();

  if (magicLabel) {
    return magicLabel;
  }

  if (extension === ".exe") return "Windows executable";
  if (extension === ".zip") return "ZIP archive";
  if (extension === ".pdf") return "PDF document";
  if (extension === ".ps1") return "PowerShell script";
  if (extension === ".bat" || extension === ".cmd") return "Batch script";
  if (extension === ".js") return "JavaScript file";
  if (extension === ".vbs") return "VBScript file";
  if (extension === ".msi") return "Windows installer package";

  return extension ? `${extension.slice(1).toUpperCase()} file` : "Unknown file";
}

function buildEmptyBehavior(overrides = {}) {
  return {
    file_access: false,
    process_spawn: false,
    network_activity: false,
    persistence_attempt: false,
    privilege_escalation: false,
    code_injection: false,
    anti_debug: false,
    installer_like_behavior: false,
    observed_indicator_count: 0,
    direct_indicator_count: 0,
    heuristic_indicator_count: 0,
    api_call_count: 0,
    signature_count: 0,
    process_samples: [],
    network_samples: [],
    file_samples: [],
    registry_samples: [],
    mutex_samples: [],
    executed_commands: [],
    scheduled_tasks: [],
    service_samples: [],
    resolved_api_samples: [],
    signature_samples: [],
    api_call_samples: [],
    high_risk_samples: [],
    installer_samples: [],
    heuristic_context_samples: [],
    mitre_techniques: [],
    certificate_samples: [],
    debug_notes: [],
    ...overrides,
  };
}

function truncateInline(value, maxChars = 180) {
  const normalized = toText(value).replace(/\s+/g, " ");
  if (!normalized || normalized.length <= maxChars) {
    return normalized;
  }

  return `${normalized.slice(0, maxChars - 3)}...`;
}

function distinctCount(values) {
  return new Set(values.map(value => toText(value)).filter(Boolean)).size;
}

function collectStrings(values, limit = MAX_ARTIFACT_SAMPLES) {
  return uniqueStrings(values.map(value => toText(value)), limit);
}

function formatMitreTechnique(technique) {
  if (!technique) {
    return "";
  }

  if (typeof technique === "string") {
    return technique;
  }

  const parts = collectStrings(
    [
      technique.attck_id,
      technique.name,
      technique.description,
      technique.identifier,
    ],
    3
  );

  return parts.join(" - ");
}

function formatNetworkItem(item) {
  if (!item) {
    return "";
  }

  if (typeof item === "string") {
    return item;
  }

  const host = toText(item.domain || item.hostname || item.host || item.ip);
  const country = toText(item.country);
  const port = toText(item.port);

  return collectStrings(
    [host, port ? `port ${port}` : "", country ? `country ${country}` : ""],
    3
  ).join(" - ");
}

function formatProcessItem(item) {
  if (!item) {
    return "";
  }

  if (typeof item === "string") {
    return truncateInline(item, 180);
  }

  const label = toText(item.process_name || item.name || item.process || item.image || item.path);
  const pid = toFiniteNumber(item.pid);
  const commandLine = truncateInline(
    item.command_line || item.commandline || item.command || item.cmd,
    180
  );

  return collectStrings(
    [label, pid !== null ? `PID ${pid}` : "", commandLine],
    3
  ).join(" - ");
}

function formatFileItem(item) {
  if (!item) {
    return "";
  }

  if (typeof item === "string") {
    return item;
  }

  return collectStrings(
    [
      item.name,
      item.path,
      item.sha256,
      item.type,
      item.verdict,
      item.filetype,
    ],
    3
  ).join(" - ");
}

function formatCertificateItem(item) {
  if (!item) {
    return "";
  }

  if (typeof item === "string") {
    return item;
  }

  return collectStrings(
    [item.subject, item.issuer, item.serial_number, item.thumbprint],
    3
  ).join(" - ");
}

function formatArtifactItem(item, candidateKeys = []) {
  if (!item) {
    return "";
  }

  if (typeof item === "string") {
    return truncateInline(item, 180);
  }

  const keys = Array.isArray(candidateKeys) ? candidateKeys : [];
  return collectStrings(
    keys.map(key => item?.[key]),
    4
  ).join(" - ");
}

function collectArtifactSamples(sourceValues, candidateKeys, limit = MAX_ARTIFACT_SAMPLES) {
  return collectStrings(
    toArray(sourceValues)
      .map(item => formatArtifactItem(item, candidateKeys))
      .filter(Boolean),
    limit
  );
}

function summarizeTargetProcess(processInfo) {
  const summary = formatProcessItem(processInfo);
  if (!summary) {
    return null;
  }

  const pid =
    processInfo && typeof processInfo === "object" ? toFiniteNumber(processInfo.pid) : null;

  return {
    label: toText(processInfo?.process_name || processInfo?.name || processInfo?.process) || summary,
    pid,
    command_line:
      processInfo && typeof processInfo === "object"
        ? truncateInline(
            processInfo.command_line || processInfo.commandline || processInfo.command || processInfo.cmd,
            180
          ) || null
        : null,
    exit_code: null,
    timed_out: false,
    nonzero_exit: false,
  };
}

function summarizeHybridAnalysisBehavior(summary) {
  const processSamples = collectStrings(
    toArray(summary.processes).map(formatProcessItem).filter(Boolean),
    MAX_PROCESS_SAMPLES
  );
  const domainSamples = collectStrings(
    toArray(summary.domains).map(formatNetworkItem).filter(Boolean),
    MAX_ARTIFACT_SAMPLES
  );
  const hostSamples = collectStrings(
    [
      ...toArray(summary.hosts).map(formatNetworkItem),
      ...toArray(summary.compromised_hosts).map(formatNetworkItem),
    ].filter(Boolean),
    MAX_ARTIFACT_SAMPLES
  );
  const networkSamples = collectStrings(
    [
      ...domainSamples,
      ...hostSamples,
      ...collectArtifactSamples(summary.analysis_related_urls, ["url", "type", "verdict"]),
      ...collectArtifactSamples(summary.http_requests, ["url", "host", "method", "path"]),
    ],
    MAX_ARTIFACT_SAMPLES
  );
  const fileSamples = collectStrings(
    [
      ...toArray(summary.extracted_files).map(formatFileItem).filter(Boolean),
      ...collectArtifactSamples(summary.files_written, ["path", "name", "operation", "type"]),
      ...collectArtifactSamples(summary.files_deleted, ["path", "name", "operation", "type"]),
      ...collectArtifactSamples(summary.files_opened, ["path", "name", "operation", "type"]),
    ],
    MAX_ARTIFACT_SAMPLES
  );
  const registrySamples = collectStrings(
    [
      ...collectArtifactSamples(summary.registry, ["key", "path", "value", "operation", "data"]),
      ...collectArtifactSamples(summary.registry_keys, ["key", "path", "value", "operation", "data"]),
      ...collectArtifactSamples(summary.registry_values, [
        "key",
        "path",
        "value_name",
        "value",
        "operation",
        "data",
      ]),
      ...collectArtifactSamples(summary.registry_changes, [
        "key",
        "path",
        "value_name",
        "value",
        "operation",
        "data",
      ]),
    ],
    MAX_ARTIFACT_SAMPLES
  );
  const mutexSamples = collectStrings(
    [
      ...collectArtifactSamples(summary.mutexes, ["name", "operation", "path"]),
      ...collectArtifactSamples(summary.mutex, ["name", "operation", "path"]),
    ],
    MAX_ARTIFACT_SAMPLES
  );
  const executedCommands = collectStrings(
    [
      ...toArray(summary.command_lines).map(command => truncateInline(command, 180)),
      ...toArray(summary.processes)
        .map(process =>
          truncateInline(
            process?.command_line ||
              process?.commandline ||
              process?.command ||
              process?.cmd,
            180
          )
        )
        .filter(Boolean),
    ],
    MAX_ARTIFACT_SAMPLES
  );
  const scheduledTasks = collectStrings(
    [
      ...collectArtifactSamples(summary.scheduled_tasks, ["name", "task", "command", "action"]),
      ...collectArtifactSamples(summary.tasks, ["name", "task", "command", "action"]),
    ],
    MAX_ARTIFACT_SAMPLES
  );
  const serviceSamples = collectStrings(
    [
      ...collectArtifactSamples(summary.services, ["name", "display_name", "path", "command"]),
      ...collectArtifactSamples(summary.drivers, ["name", "path", "command"]),
    ],
    MAX_ARTIFACT_SAMPLES
  );
  const resolvedApiSamples = collectStrings(
    [
      ...collectArtifactSamples(summary.resolved_apis, ["name", "library", "module"]),
      ...collectArtifactSamples(summary.api_resolutions, ["name", "library", "module"]),
    ],
    MAX_ARTIFACT_SAMPLES
  );
  const certificateSamples = collectStrings(
    toArray(summary.certificates).map(formatCertificateItem).filter(Boolean),
    MAX_ARTIFACT_SAMPLES
  );
  const tagSamples = collectStrings(
    [
      ...toArray(summary.tags),
      ...toArray(summary.classification_tags),
      ...toArray(summary.type_short),
    ],
    MAX_ARTIFACT_SAMPLES
  );
  const mitreSamples = collectStrings(
    toArray(summary.mitre_attcks).map(formatMitreTechnique).filter(Boolean),
    MAX_ARTIFACT_SAMPLES
  );
  const signatureSamples = collectStrings(
    [
      ...tagSamples,
      ...mitreSamples,
      summary.vx_family ? `Family: ${summary.vx_family}` : "",
      summary.av_detect ? `AV label: ${summary.av_detect}` : "",
      summary.interesting ? "Hybrid Analysis flagged the sample as interesting." : "",
    ],
    MAX_SIGNATURE_SAMPLES
  );
  const debugNotes = collectStrings(
    [
      summary.error_type ? `Error type: ${summary.error_type}` : "",
      summary.error_origin ? `Error origin: ${summary.error_origin}` : "",
    ],
    MAX_ARTIFACT_SAMPLES
  );
  const directEvidenceCorpus = [
    ...processSamples,
    ...networkSamples,
    ...fileSamples,
    ...registrySamples,
    ...mutexSamples,
    ...executedCommands,
    ...scheduledTasks,
    ...serviceSamples,
    ...resolvedApiSamples,
  ];
  const heuristicContextSamples = [
    ...signatureSamples,
    ...mitreSamples,
    ...certificateSamples,
    ...debugNotes,
  ];
  const evidenceCorpus = [...directEvidenceCorpus, ...heuristicContextSamples];
  const highRiskSamples = collectStrings(
    evidenceCorpus.filter(
      sample =>
        PERSISTENCE_PATTERN.test(sample) ||
        PRIV_ESC_PATTERN.test(sample) ||
        CODE_INJECTION_PATTERN.test(sample) ||
        ANTI_DEBUG_PATTERN.test(sample)
    ),
    MAX_ARTIFACT_SAMPLES
  );
  const installerSamples = collectStrings(
    evidenceCorpus.filter(sample => INSTALLER_PATTERN.test(sample)),
    MAX_ARTIFACT_SAMPLES
  );
  const totalProcesses = toFiniteNumber(summary.total_processes) ?? processSamples.length;
  const totalNetworkConnections =
    toFiniteNumber(summary.total_network_connections) ?? networkSamples.length;
  const totalSignatures =
    toFiniteNumber(summary.total_signatures) ?? signatureSamples.length;

  return {
    file_access: fileSamples.length > 0 || Boolean(summary.file_metadata),
    process_spawn: totalProcesses > 0,
    network_activity: totalNetworkConnections > 0 || networkSamples.length > 0,
    persistence_attempt: evidenceCorpus.some(sample => PERSISTENCE_PATTERN.test(sample)),
    privilege_escalation: evidenceCorpus.some(sample => PRIV_ESC_PATTERN.test(sample)),
    code_injection: evidenceCorpus.some(sample => CODE_INJECTION_PATTERN.test(sample)),
    anti_debug: evidenceCorpus.some(sample => ANTI_DEBUG_PATTERN.test(sample)),
    installer_like_behavior: installerSamples.length > 0,
    observed_indicator_count: distinctCount(evidenceCorpus),
    direct_indicator_count: distinctCount(directEvidenceCorpus),
    heuristic_indicator_count: distinctCount(heuristicContextSamples),
    api_call_count: 0,
    signature_count: totalSignatures,
    process_samples: processSamples,
    network_samples: networkSamples,
    file_samples: fileSamples,
    registry_samples: registrySamples,
    mutex_samples: mutexSamples,
    executed_commands: executedCommands,
    scheduled_tasks: scheduledTasks,
    service_samples: serviceSamples,
    resolved_api_samples: resolvedApiSamples,
    signature_samples: signatureSamples,
    api_call_samples: [],
    high_risk_samples: highRiskSamples,
    installer_samples: installerSamples,
    heuristic_context_samples: heuristicContextSamples,
    mitre_techniques: mitreSamples,
    certificate_samples: certificateSamples,
    debug_notes: debugNotes,
  };
}

function summarizeHybridAnalysisExecution(submission, statePayload, summary, behavior) {
  const state = normalizeState(summary.state || statePayload?.state || statePayload?.data?.state);
  const threatScore = toFiniteNumber(summary.threat_score);
  const threatLevel =
    toText(summary.threat_level_human || summary.threat_level) || null;
  const reportNotes = collectStrings(
    [
      ...behavior.debug_notes,
      ...behavior.high_risk_samples.slice(0, 4),
      ...behavior.installer_samples.slice(0, 3),
      ...behavior.process_samples.slice(0, 3),
      ...behavior.network_samples.slice(0, 3),
      ...behavior.registry_samples.slice(0, 2),
    ],
    MAX_ARTIFACT_SAMPLES
  );
  const timedOut =
    /TIMEOUT/.test(state) || reportNotes.some(note => /tim(e|ed)[ -]?out/i.test(note));
  const analysisCompleted = isSuccessfulState(state);

  return {
    provider: "hybrid-analysis",
    task_id: toText(summary.job_id || submission.jobId) || submission.jobId,
    task_status: state || "UNKNOWN",
    submission_id: submission.submissionId || null,
    environment_id: toFiniteNumber(summary.environment_id) ?? submission.environmentId,
    environment_description: toText(summary.environment_description) || null,
    sha256: toText(summary.sha256 || submission.sha256) || null,
    threat_score: threatScore,
    threat_level: threatLevel,
    verdict: toText(summary.verdict) || null,
    family: toText(summary.vx_family) || null,
    timeout_seconds: sandboxTimeoutSeconds,
    started_at: toText(summary.analysis_start_time) || null,
    completed_at: null,
    analysis_completed: analysisCompleted,
    execution_completed:
      analysisCompleted && !timedOut && !summary.error_type && !summary.error_origin,
    execution_incomplete:
      !analysisCompleted || timedOut || Boolean(summary.error_type || summary.error_origin),
    timed_out: timedOut,
    had_meaningful_execution:
      behavior.process_samples.length > 0 ||
      behavior.network_samples.length > 0 ||
      behavior.file_samples.length > 0 ||
      behavior.registry_samples.length > 0 ||
      behavior.executed_commands.length > 0 ||
      behavior.service_samples.length > 0 ||
      behavior.scheduled_tasks.length > 0,
    targets: toArray(summary.processes)
      .map(summarizeTargetProcess)
      .filter(Boolean)
      .slice(0, MAX_PROCESS_SAMPLES),
    report_excerpt: truncateText(reportNotes.join("\n")),
  };
}

function summarizeReportMetadata(summary) {
  return {
    md5: toText(summary.md5) || null,
    sha1: toText(summary.sha1) || null,
    sha256: toText(summary.sha256) || null,
    sha512: toText(summary.sha512) || null,
    type: toText(summary.type || summary.type_short) || null,
    size_bytes: toFiniteNumber(summary.size),
    imphash: toText(summary.imphash) || null,
    ssdeep: toText(summary.ssdeep) || null,
  };
}

async function summarizeLocalFileMetadata(filePath, filename, fallbackSize = null) {
  const buffer = await fs.readFile(filePath);

  return {
    md5: createHashHex("md5", buffer),
    sha1: createHashHex("sha1", buffer),
    sha256: createHashHex("sha256", buffer),
    sha512: createHashHex("sha512", buffer),
    type: inferSimpleTypeLabel(filename),
    size_bytes: toFiniteNumber(fallbackSize) ?? buffer.length,
    imphash: null,
    ssdeep: null,
  };
}

function collectTraceLines(runResult) {
  return String(runResult?.combinedOutput || "")
    .split(/\r?\n/)
    .map(line => line.trim())
    .filter(Boolean)
    .filter(line => !line.startsWith("[runner]\t"));
}

function collectMatchingTraceSamples(lines, pattern, limit = MAX_ARTIFACT_SAMPLES) {
  return collectStrings(
    lines
      .filter(line => pattern.test(line))
      .map(line => truncateInline(line, 220)),
    limit
  );
}

function summarizeDockerTargetExecutions(runnerEvents) {
  const exitByLabel = new Map();
  const timedOutLabels = new Set();
  const nonzeroLabels = new Set();

  toArray(runnerEvents).forEach(event => {
    const [label, value] = toArray(event?.args);
    if (!label) {
      return;
    }

    if (event.name === "target_exit") {
      exitByLabel.set(label, toFiniteNumber(value));
    } else if (event.name === "target_timeout") {
      timedOutLabels.add(label);
    } else if (event.name === "target_nonzero") {
      nonzeroLabels.add(label);
    }
  });

  return toArray(runnerEvents)
    .filter(event => event?.name === "target_start")
    .map(event => {
      const label = toText(event?.args?.[0]);
      const exitCode = exitByLabel.get(label);
      const timedOut = timedOutLabels.has(label);
      const nonzeroExit = nonzeroLabels.has(label);

      return {
        label,
        pid: null,
        command_line: label || null,
        exit_code: exitCode ?? null,
        timed_out: timedOut,
        nonzero_exit: nonzeroExit,
      };
    })
    .filter(target => target.label)
    .slice(0, MAX_PROCESS_SAMPLES);
}

function summarizeDockerSandboxBehavior(runResult) {
  const traceLines = collectTraceLines(runResult);
  const processSamples = collectStrings(
    summarizeDockerTargetExecutions(runResult.runnerEvents).map(formatProcessItem),
    MAX_PROCESS_SAMPLES
  );
  const fileSamples = collectMatchingTraceSamples(
    traceLines,
    /\b(open|openat|openat2|write|creat|rename|renameat|renameat2|unlink|unlinkat|chmod|fchmod|fchmodat)\(/i
  );
  const networkSamples = collectMatchingTraceSamples(
    traceLines,
    /\b(socket|connect|sendto|sendmsg|recvfrom|recvmsg|bind|listen|accept|accept4)\(/i
  );
  const executedCommands = collectStrings(
    toArray(runResult.runnerEvents)
      .filter(event => event?.name === "target_start")
      .map(event => event.args?.[0]),
    MAX_ARTIFACT_SAMPLES
  );
  const privilegeSamples = collectMatchingTraceSamples(
    traceLines,
    /\b(setuid|setgid|setresuid|setresgid|capset)\(/i
  );
  const injectionSamples = collectMatchingTraceSamples(
    traceLines,
    /\b(ptrace|process_vm_writev)\(/i
  );
  const debugNotes = collectStrings(
    [
      ...toArray(runResult.runnerEvents)
        .filter(event => event?.name === "target_timeout")
        .map(event => `${event.args?.[0]} timed out inside the Docker sandbox.`),
      ...toArray(runResult.runnerEvents)
        .filter(event => event?.name === "target_nonzero")
        .map(event => `${event.args?.[0]} exited with a non-zero status inside the Docker sandbox.`),
      ...toArray(runResult.runnerEvents)
        .filter(event => event?.name === "mode")
        .map(event => `Sandbox mode: ${event.args?.[0]}`),
      Number.isFinite(runResult?.containerExitCode)
        ? `Container exit code: ${runResult.containerExitCode}`
        : "",
    ],
    MAX_ARTIFACT_SAMPLES
  );
  const signatureSamples = collectStrings(
    [
      ...privilegeSamples,
      ...injectionSamples,
      ...debugNotes,
    ],
    MAX_SIGNATURE_SAMPLES
  );
  const evidenceCorpus = [
    ...processSamples,
    ...fileSamples,
    ...networkSamples,
    ...executedCommands,
    ...signatureSamples,
  ];
  const highRiskSamples = collectStrings(
    evidenceCorpus.filter(
      sample =>
        PERSISTENCE_PATTERN.test(sample) ||
        PRIV_ESC_PATTERN.test(sample) ||
        CODE_INJECTION_PATTERN.test(sample) ||
        ANTI_DEBUG_PATTERN.test(sample)
    ),
    MAX_ARTIFACT_SAMPLES
  );
  const installerSamples = collectStrings(
    evidenceCorpus.filter(sample => INSTALLER_PATTERN.test(sample)),
    MAX_ARTIFACT_SAMPLES
  );

  return buildEmptyBehavior({
    file_access: fileSamples.length > 0,
    process_spawn: processSamples.length > 0,
    network_activity: networkSamples.length > 0,
    persistence_attempt: evidenceCorpus.some(sample => PERSISTENCE_PATTERN.test(sample)),
    privilege_escalation:
      privilegeSamples.length > 0 ||
      evidenceCorpus.some(sample => PRIV_ESC_PATTERN.test(sample)),
    code_injection:
      injectionSamples.length > 0 ||
      evidenceCorpus.some(sample => CODE_INJECTION_PATTERN.test(sample)),
    anti_debug:
      injectionSamples.length > 0 ||
      evidenceCorpus.some(sample => ANTI_DEBUG_PATTERN.test(sample)),
    installer_like_behavior: installerSamples.length > 0,
    observed_indicator_count: distinctCount(evidenceCorpus),
    direct_indicator_count: distinctCount([
      ...processSamples,
      ...fileSamples,
      ...networkSamples,
      ...executedCommands,
    ]),
    heuristic_indicator_count: distinctCount(signatureSamples),
    process_samples: processSamples,
    network_samples: networkSamples,
    file_samples: fileSamples,
    executed_commands: executedCommands,
    signature_samples: signatureSamples,
    high_risk_samples: highRiskSamples,
    installer_samples: installerSamples,
    heuristic_context_samples: signatureSamples,
    debug_notes: debugNotes,
  });
}

function summarizeDockerSandboxExecution(runResult, behavior) {
  const targets = summarizeDockerTargetExecutions(runResult.runnerEvents);
  const timedOut = toArray(runResult.runnerEvents).some(
    event => event?.name === "target_timeout"
  );
  const reportNotes = collectStrings(
    [
      ...behavior.high_risk_samples.slice(0, 4),
      ...behavior.process_samples.slice(0, 4),
      ...behavior.network_samples.slice(0, 3),
      ...behavior.file_samples.slice(0, 3),
      ...behavior.debug_notes,
    ],
    MAX_ARTIFACT_SAMPLES
  );

  return {
    provider: "docker-sandbox",
    task_id: null,
    task_status: runResult.containerExitCode === 0 ? "SUCCESS" : "FAILED",
    submission_id: null,
    environment_id: null,
    environment_description: "Local Docker Wine sandbox",
    sha256: null,
    threat_score: null,
    threat_level: null,
    verdict: null,
    family: null,
    timeout_seconds: null,
    started_at: null,
    completed_at: null,
    analysis_completed: true,
    execution_completed: !timedOut && runResult.containerExitCode === 0,
    execution_incomplete: timedOut || runResult.containerExitCode !== 0,
    timed_out: timedOut,
    had_meaningful_execution:
      behavior.process_samples.length > 0 ||
      behavior.file_samples.length > 0 ||
      behavior.network_samples.length > 0,
    targets,
    report_excerpt: truncateText(reportNotes.join("\n")),
    stdout_excerpt: truncateText(runResult.stdout),
    stderr_excerpt: truncateText(runResult.stderr),
    container_exit_code: runResult.containerExitCode,
  };
}

function summarizeArchiveEntry(entry) {
  return collectStrings(
    [
      entry?.relativePath,
      inferSimpleTypeLabel(entry?.relativePath, entry?.magicLabel),
      Number.isFinite(entry?.size) ? `${Math.max(1, Math.round(entry.size / 1024))} KB` : "",
      entry?.hasDoubleExtension ? "double extension" : "",
    ],
    4
  ).join(" - ");
}

function summarizeArchiveInspectionBehavior(inspection, options = {}) {
  const entries = toArray(inspection?.entries);
  const fileSamples = collectStrings(
    entries.map(summarizeArchiveEntry).filter(Boolean),
    MAX_ARTIFACT_SAMPLES
  );
  const extensionCounts = [...entries.reduce((map, entry) => {
    const extension = toText(entry?.extension) || "[no extension]";
    map.set(extension, (map.get(extension) || 0) + 1);
    return map;
  }, new Map()).entries()]
    .sort((left, right) => right[1] - left[1])
    .slice(0, 5)
    .map(([extension, count]) => `${extension} x${count}`);
  const highRiskSamples = collectStrings(
    entries
      .filter(
        entry =>
          entry?.hasDoubleExtension ||
          getArchiveApplicationPriority(entry?.relativePath, entry?.magicLabel) > 0 ||
          /\.(lnk|js|jse|vbs|vbe|wsf|wsh|hta|scr|com|pif|jar)$/i.test(
            entry?.relativePath || ""
          )
      )
      .map(summarizeArchiveEntry),
    MAX_ARTIFACT_SAMPLES
  );
  const installerSamples = collectStrings(
    entries
      .filter(entry => INSTALLER_PATTERN.test(entry?.relativePath || ""))
      .map(summarizeArchiveEntry),
    MAX_ARTIFACT_SAMPLES
  );
  const signatureSamples = collectStrings(
    [
      `Archive contains ${entries.length} extracted file(s).`,
      ...extensionCounts,
      highRiskSamples.length > 0
        ? `${highRiskSamples.length} file(s) look executable or script-like.`
        : "No executable or application-like files were found after extraction.",
      ...toArray(options.candidateFailureMessages),
    ],
    MAX_SIGNATURE_SAMPLES
  );
  const debugNotes = collectStrings(
    [
      options.hybridFailureMessage
        ? `Hybrid Analysis fallback reason: ${truncateInline(
            options.hybridFailureMessage,
            220
          )}`
        : "",
      ...toArray(options.candidateFailureMessages).map(message =>
        truncateInline(message, 220)
      ),
    ],
    MAX_ARTIFACT_SAMPLES
  );
  const evidenceCorpus = [
    ...fileSamples,
    ...signatureSamples,
    ...highRiskSamples,
    ...debugNotes,
  ];

  return buildEmptyBehavior({
    installer_like_behavior: installerSamples.length > 0,
    observed_indicator_count: distinctCount(evidenceCorpus),
    direct_indicator_count: fileSamples.length,
    heuristic_indicator_count: distinctCount([
      ...signatureSamples,
      ...highRiskSamples,
      ...debugNotes,
    ]),
    file_samples: fileSamples,
    signature_samples: signatureSamples,
    high_risk_samples: highRiskSamples,
    installer_samples: installerSamples,
    heuristic_context_samples: signatureSamples,
    debug_notes: debugNotes,
  });
}

function summarizeArchiveInspectionExecution(file, inspection, options = {}) {
  const notes = collectStrings(
    [
      ...toArray(options.candidateFailureMessages),
      ...toArray(inspection?.applicationCandidates)
        .slice(0, 3)
        .map(candidate => `Executable candidate found: ${candidate.relativePath}`),
      options.hybridFailureMessage || "",
    ],
    MAX_ARTIFACT_SAMPLES
  );

  return {
    provider: "archive-properties",
    task_id: null,
    task_status: "STATIC_ONLY",
    submission_id: null,
    environment_id: null,
    environment_description: "Local archive extraction",
    sha256: null,
    threat_score: null,
    threat_level: null,
    verdict: null,
    family: null,
    timeout_seconds: sandboxTimeoutSeconds,
    started_at: null,
    completed_at: null,
    analysis_completed: true,
    execution_completed: false,
    execution_incomplete: true,
    timed_out: false,
    had_meaningful_execution: false,
    targets: [],
    report_excerpt: truncateText(notes.join("\n")),
    stdout_excerpt: null,
    stderr_excerpt: null,
    container_exit_code: null,
    static_only: true,
    archive_file_count: toArray(inspection?.entries).length,
    archive_candidate_count: toArray(inspection?.applicationCandidates).length,
    extracted_from_archive: false,
    submitted_file_name: file.originalname,
    submission_preparation_warning:
      "WebGuard analyzed extracted archive properties because no runnable sample completed dynamic detonation.",
  };
}

function buildExecutionNotes(behavior, execution) {
  const providerLabel = getExecutionProviderLabel(execution.provider);

  return uniqueStrings([
    behavior.file_access ? "File-related activity was observed." : "",
    behavior.process_spawn ? "Process execution activity was observed." : "",
    behavior.network_activity ? "Network-related behavior was observed." : "",
    behavior.installer_like_behavior
      ? "The observed activity overlaps with a normal installer or updater lifecycle."
      : "",
    behavior.persistence_attempt ? "Potential persistence-related activity was observed." : "",
    behavior.privilege_escalation ? "Privilege-related behavior was observed." : "",
    behavior.code_injection
      ? "Cross-process tampering or injection-like behavior was observed."
      : "",
    behavior.anti_debug ? "Anti-debug or anti-analysis behavior was observed." : "",
    execution.timed_out
      ? `${providerLabel} hit the ${execution.timeout_seconds}-second time budget.`
      : "",
    execution.provider === "archive-properties"
      ? "Only static archive properties were available; no confirmed runtime execution was captured."
      : "",
    execution.execution_incomplete ? "Execution evidence is partial." : "",
  ]);
}

function buildEvidenceBundle(fileContext, behavior, execution, reportMetadata) {
  return {
    submission: {
      file_name: fileContext.filename,
      original_file_name: fileContext.originalName,
      submitted_file_name: fileContext.submittedName || fileContext.originalName,
      file_type: fileContext.fileType,
      file_size_bytes: fileContext.fileSizeBytes,
      extracted_from_archive: Boolean(fileContext.extractedFromArchive),
      extracted_archive_entry: fileContext.extractedEntryName || null,
      submission_preparation_warning: fileContext.preparationWarning || null,
    },
    report_metadata: reportMetadata,
    execution: {
      provider: execution.provider,
      task_status: execution.task_status,
      environment_description: execution.environment_description,
      timeout_seconds: execution.timeout_seconds,
      started_at: execution.started_at,
      analysis_completed: execution.analysis_completed,
      execution_completed: execution.execution_completed,
      execution_incomplete: execution.execution_incomplete,
      timed_out: execution.timed_out,
      had_meaningful_execution: execution.had_meaningful_execution,
      targets: execution.targets,
      report_excerpt: execution.report_excerpt,
    },
    behavioral_summary: {
      file_access: behavior.file_access,
      process_spawn: behavior.process_spawn,
      network_activity: behavior.network_activity,
      persistence_attempt: behavior.persistence_attempt,
      privilege_escalation: behavior.privilege_escalation,
      code_injection: behavior.code_injection,
      anti_debug: behavior.anti_debug,
      installer_like_behavior: behavior.installer_like_behavior,
      observed_indicator_count: behavior.observed_indicator_count,
      direct_indicator_count: behavior.direct_indicator_count,
      heuristic_indicator_count: behavior.heuristic_indicator_count,
    },
    direct_behavior: {
      process_samples: behavior.process_samples,
      network_samples: behavior.network_samples,
      file_samples: behavior.file_samples,
      registry_samples: behavior.registry_samples,
      mutex_samples: behavior.mutex_samples,
      executed_commands: behavior.executed_commands,
      scheduled_tasks: behavior.scheduled_tasks,
      service_samples: behavior.service_samples,
      resolved_api_samples: behavior.resolved_api_samples,
      api_call_samples: behavior.api_call_samples,
      high_risk_samples: behavior.high_risk_samples,
      installer_samples: behavior.installer_samples,
    },
    secondary_context: {
      indicator_matches: behavior.signature_samples,
      mitre_techniques: behavior.mitre_techniques,
      certificate_samples: behavior.certificate_samples,
      debug_notes: behavior.debug_notes,
    },
    evidence_notes: buildExecutionNotes(behavior, execution),
  };
}

function defaultSummaryForVerdict(verdict) {
  switch (verdict) {
    case "Safe":
      return "The sample completed analysis with low-risk behavior and no strong malicious indicators.";
    case "Malicious":
      return "The available evidence exposed concrete high-risk behavior.";
    case "Risky":
      return "The sample showed behavior that deserves caution and manual review.";
    case "Likely Benign":
      return "The sample completed analysis with only low-confidence suspicious indicators.";
    default:
      return "The available analysis evidence is not strong enough for a decisive verdict.";
  }
}

function sanitizeAiAnalysis(rawAnalysis, execution) {
  const analysis =
    rawAnalysis && typeof rawAnalysis === "object" ? rawAnalysis : {};
  const verdict = normalizeVerdict(analysis.verdict, "Inconclusive");
  const numericConfidence = Math.round(Number(analysis.confidence));
  const providerLabel = getExecutionProviderLabel(execution.provider);

  return {
    verdict,
    is_malicious: verdict === "Malicious",
    confidence: Number.isFinite(numericConfidence) ? clamp(numericConfidence, 0, 100) : 0,
    summary: sanitizeText(analysis.summary, defaultSummaryForVerdict(verdict)),
    analysis: sanitizeText(analysis.analysis, "No explanation was returned."),
    normal_behavior: sanitizeStringArray(analysis.normal_behavior, 8),
    suspicious_behavior: sanitizeStringArray(analysis.suspicious_behavior, 8),
    limitations:
      uniqueStrings([
        sanitizeText(analysis.limitations),
        execution.timed_out
          ? `${providerLabel} hit the ${execution.timeout_seconds}-second time budget.`
          : "",
        execution.provider === "archive-properties"
          ? "Only static archive properties were available; no dynamic execution completed."
          : "",
        execution.execution_incomplete ? "Execution evidence is partial." : "",
      ]).join(" ") || "No additional limitations were reported.",
  };
}

function buildFileRecommendations(aiAnalysis, behavior, execution) {
  const verdict = aiAnalysis?.verdict || "Inconclusive";

  return uniqueStrings([
    verdict === "Malicious" || verdict === "Risky"
      ? "Review the contacted infrastructure, dropped files, and persistence-related activity before allowing this sample in production."
      : "",
    verdict === "Likely Benign" && behavior.installer_like_behavior
      ? "Verify the publisher, download source, and expected install path before treating the sample as trusted software."
      : "",
    behavior.network_activity
      ? "Inspect the observed domains and hosts to confirm they match the software vendor or expected update channels."
      : "",
    behavior.persistence_attempt && !behavior.installer_like_behavior
      ? "Review startup, service, or scheduled-task changes closely because they extend beyond a simple one-shot execution."
      : "",
    execution.execution_incomplete
      ? "Re-run the sample in another environment or with more runtime if you need a stronger verdict."
      : "",
  ]).slice(0, 5);
}

async function explainWithGemini(fileContext, behavior, execution, reportMetadata) {
  if (!geminiService.isGeminiAvailable) {
    throw createError(503, "Gemini is required for file analysis but is not configured.");
  }

  const evidence = buildEvidenceBundle(fileContext, behavior, execution, reportMetadata);
  const providerLabel = getExecutionProviderLabel(execution.provider);
  const prompt = `
You are a senior malware analyst reviewing file-analysis evidence from ${providerLabel}.

Use only the evidence provided below. Do not speculate about behavior that was not observed.
Determine the final verdict and confidence yourself from the observed behavior. Do not copy or anchor on Hybrid Analysis vendor scores, verdict labels, family names, AV labels, or heuristic tags.

Verdict rules:
- Return "Safe" only when execution completed and the observed behavior is clearly consistent with normal software activity.
- Return "Likely Benign" when execution completed with low concern, but the evidence is not strong enough to certify the sample as safe.
- Return "Risky" when behavior is concerning but not strong enough for a malicious verdict.
- Return "Malicious" only when concrete high-risk behavior is present, such as persistence, privilege escalation, or code injection.
- Return "Inconclusive" when execution was partial, timed out, or the evidence is too weak.
- If the evidence is only static archive properties with no confirmed runtime behavior, keep confidence low and prefer "Inconclusive" or "Likely Benign" unless the contents themselves are clearly dangerous.
- Treat installer, updater, repair, uninstaller, and file-association activity as potentially normal software behavior unless it is paired with stronger malicious evidence.
- Treat family names, tags, AV labels, or heuristic flags as weak secondary context, not primary proof.
- Prefer direct behavior in this order: process activity, network behavior, file/registry changes, scheduled tasks/services/mutexes, then secondary context.

Confidence rules:
- 85 to 100: clear, concrete, and complete behavior strongly supports the verdict.
- 65 to 84: meaningful direct behavior is present, but some ambiguity remains.
- 35 to 64: mixed evidence, installer-like behavior, or mostly secondary context.
- 0 to 34: partial execution, timeout, or too little direct behavior to justify confidence.

Evidence JSON:
${JSON.stringify(evidence, null, 2)}
`;

  const response = await geminiService.generateStructuredAnalysis({
    prompt,
    schema: ANALYSIS_SCHEMA,
    temperature: 0.05,
  });

  return {
    ...sanitizeAiAnalysis(response.data, execution),
    model_used: response.model,
  };
}

async function safeFetchHybridAnalysisSummary(jobId) {
  try {
    const { summary } = await fetchHybridAnalysisSummary(jobId);
    return summary && typeof summary === "object" ? summary : {};
  } catch {
    return {};
  }
}

async function safeFetchHybridAnalysisChildren(jobId) {
  try {
    return await fetchHybridAnalysisChildren(jobId);
  } catch {
    return [];
  }
}

async function resolveHybridAnalysisArchiveChildReport(parentJobId, statePayload) {
  let childCandidates = mergeChildReportCandidates(
    extractHybridAnalysisChildReports(statePayload, parentJobId),
    await safeFetchHybridAnalysisChildren(parentJobId)
  );

  for (let attempt = 0; attempt < ARCHIVE_CHILD_LOOKUP_ATTEMPTS; attempt += 1) {
    const sortedCandidates = sortChildReportCandidates(childCandidates);

    for (const childCandidate of sortedCandidates) {
      const childJobId = toText(childCandidate?.jobId);
      if (!childJobId) {
        continue;
      }

      let childStatePayload = childCandidate?.raw || null;
      let childState = normalizeState(childCandidate?.state);

      if (!isSuccessfulState(childState) && !isFailedState(childState)) {
        try {
          childStatePayload = await waitForHybridAnalysisJob(childJobId, {
            timeoutMs: Math.max(hybridAnalysisPollIntervalMs * 2, 10_000),
          });
          childState = normalizeState(
            childStatePayload?.state || childStatePayload?.data?.state
          );
        } catch (error) {
          if (error?.status === 504) {
            continue;
          }

          throw error;
        }
      }

      if (!isSuccessfulState(childState)) {
        continue;
      }

      const summaryResult = await fetchHybridAnalysisSummary(childJobId);
      if (summaryResult.isContainer) {
        continue;
      }

      return {
        jobId: childJobId,
        statePayload: childStatePayload,
        summary: summaryResult.summary,
      };
    }

    if (attempt < ARCHIVE_CHILD_LOOKUP_ATTEMPTS - 1) {
      await new Promise(resolve => {
        setTimeout(resolve, hybridAnalysisPollIntervalMs);
      });

      childCandidates = mergeChildReportCandidates(
        childCandidates,
        await safeFetchHybridAnalysisChildren(parentJobId)
      );
    }
  }

  return null;
}

function buildHybridAnalysisFailure(jobId, statePayload, summary, fileContext) {
  const state = normalizeState(statePayload?.state || statePayload?.data?.state);
  const errorType = toText(summary?.error_type || statePayload?.error_type).toUpperCase();
  const errorOrigin = toText(summary?.error_origin || statePayload?.error_origin).toUpperCase();
  const detectedType = toText(summary?.type || summary?.type_short);
  const warnings = collectStrings(toArray(summary?.warnings), 3).join("; ");

  if (errorType === "FILE_TYPE_BAD_ERROR" && errorOrigin === "CLIENT") {
    const typeHint = detectedType ? ` Detected type: ${detectedType}.` : "";
    const warningHint = warnings ? ` Warnings: ${warnings}.` : "";
    const archiveHint =
      fileContext?.fileType === ".zip"
        ? " This usually means the archive is encrypted, malformed, or does not contain a directly detonatable sample for the selected environment."
        : " This usually means the sample is malformed, not directly runnable in the selected environment, or belongs to a type Hybrid Analysis will not detonate.";

    return {
      status: 400,
      message: `Hybrid Analysis rejected "${fileContext?.originalName || "the uploaded file"}" as an unsupported analysis target.${typeHint}${archiveHint}${warningHint}`.trim(),
    };
  }

  if (
    fileContext?.fileType === ".zip" &&
    !fileContext?.extractedFromArchive &&
    errorType === "UNKNOWN_ERROR" &&
    errorOrigin === "SERVER" &&
    /zip archive/i.test(detectedType)
  ) {
    const warningHint = warnings ? ` Warnings: ${warnings}.` : "";
    const preparationHint = fileContext?.preparationWarning
      ? ` ${fileContext.preparationWarning}`
      : " WebGuard forwarded the original archive directly to Hybrid Analysis.";

    return {
      status: 502,
      message: `Hybrid Analysis accepted "${fileContext?.originalName || "the uploaded archive"}" as an archive, but the parent archive job ended without a usable child detonation report in the API.${preparationHint} WebGuard checked for child reports before failing this scan.${warningHint}`.trim(),
    };
  }

  const details = collectStrings(
    [
      errorType ? `error type ${errorType}` : "",
      errorOrigin ? `error origin ${errorOrigin}` : "",
      detectedType ? `detected type ${detectedType}` : "",
      warnings ? `warnings ${warnings}` : "",
    ],
    4
  ).join(", ");

  return {
    status: 502,
    message: details
      ? `Hybrid Analysis job ${jobId} finished with state "${state}" (${details}).`
      : `Hybrid Analysis job ${jobId} finished with state "${state}".`,
  };
}

function createFileContext(file, preparedSubmission) {
  return {
    filename: path.basename(file.path),
    originalName: file.originalname,
    fileType: preparedSubmission.uploadedFileType,
    fileSizeBytes: file.size,
    submittedName:
      preparedSubmission.submissionFile?.originalname || file.originalname,
    extractedFromArchive: preparedSubmission.extractedFromArchive,
    extractedEntryName: preparedSubmission.extractedEntryName,
    preparationWarning: preparedSubmission.preparationWarning,
  };
}

function createArchiveCandidateSubmission(candidate) {
  return {
    uploadedFileType: path.extname(candidate.relativePath).toLowerCase() || ".bin",
    submissionFile: {
      path: candidate.absolutePath,
      originalname: path.basename(candidate.relativePath),
      size: candidate.size,
    },
    submissionName: path.basename(candidate.relativePath),
    extractedFromArchive: true,
    extractedEntryName: candidate.relativePath,
    cleanup: async () => {},
    preparationWarning: `WebGuard extracted "${candidate.relativePath}" from the original archive after Hybrid Analysis could not detonate the ZIP directly.`,
  };
}

function buildHybridAnalysisAiAnalysis(summary, behavior, execution) {
  const verdictText = toText(
    summary?.verdict || summary?.threat_level_human || summary?.threat_level
  ).toLowerCase();
  const threatScore = clamp(toFiniteNumber(summary?.threat_score) ?? 0, 0, 100);
  let verdict = "Inconclusive";

  if (
    /malicious|trojan|ransomware|worm|backdoor|stealer|dropper|botnet|virus/.test(
      verdictText
    ) ||
    threatScore >= 75
  ) {
    verdict = "Malicious";
  } else if (
    /suspicious|risk|phish|grayware|unwanted|monitor/.test(verdictText) ||
    threatScore >= 40
  ) {
    verdict = "Risky";
  } else if (
    execution.execution_completed &&
    (/benign|clean|no specific threat|no threat/.test(verdictText) ||
      threatScore <= 20)
  ) {
    verdict = "Likely Benign";
  }

  const confidenceByVerdict = {
    Malicious: clamp(Math.max(threatScore, 78), 78, 98),
    Risky: clamp(Math.max(threatScore, 60), 60, 88),
    "Likely Benign": execution.execution_completed
      ? clamp(Math.max(62, 80 - behavior.high_risk_samples.length * 8), 55, 84)
      : 45,
    Inconclusive: clamp(Math.max(20, Math.min(threatScore, 45)), 20, 45),
  };
  const summaryByVerdict = {
    Malicious:
      "Hybrid Analysis completed successfully and reported behavior consistent with a malicious sample.",
    Risky:
      "Hybrid Analysis completed successfully and reported behavior that deserves caution and manual review.",
    "Likely Benign":
      "Hybrid Analysis completed successfully without surfacing a strong malicious verdict for the sample.",
    Inconclusive:
      "Hybrid Analysis completed, but the available report evidence is not strong enough for a decisive verdict.",
  };
  const evidenceNotes = collectStrings(
    [
      ...behavior.high_risk_samples.slice(0, 4),
      ...behavior.process_samples.slice(0, 3),
      ...behavior.network_samples.slice(0, 2),
      execution.report_excerpt,
    ],
    6
  );

  return {
    source: "hybrid-analysis",
    model_used: "Hybrid Analysis",
    verdict,
    is_malicious: verdict === "Malicious",
    confidence: confidenceByVerdict[verdict],
    summary: summaryByVerdict[verdict],
    analysis:
      evidenceNotes.length > 0
        ? evidenceNotes.join(" ")
        : "Hybrid Analysis completed successfully and returned a terminal report.",
    normal_behavior:
      verdict === "Likely Benign"
        ? collectStrings(
            [
              ...behavior.installer_samples,
              ...behavior.process_samples,
              ...behavior.file_samples,
            ],
            8
          )
        : [],
    suspicious_behavior: collectStrings(
      [
        ...behavior.high_risk_samples,
        ...behavior.network_samples,
        ...behavior.signature_samples,
      ],
      8
    ),
    limitations:
      execution.execution_incomplete
        ? "Hybrid Analysis completed, but the runtime evidence is still partial."
        : "Final verdict comes from the completed Hybrid Analysis report.",
  };
}

async function buildAnalysisResult(
  file,
  fileContext,
  behavior,
  execution,
  reportMetadata,
  sandboxProvider,
  options = {}
) {
  const aiAnalysis =
    options.aiAnalysis ||
    (await explainWithGemini(fileContext, behavior, execution, reportMetadata));

  return {
    analysis_kind: "file",
    sandbox_provider: sandboxProvider,
    uploaded_file: fileContext.filename,
    original_file_name: file.originalname,
    submitted_file_name: fileContext.submittedName,
    file_type: fileContext.fileType,
    report_metadata: reportMetadata,
    execution,
    behavior,
    ai_analysis: aiAnalysis,
    recommendations: buildFileRecommendations(aiAnalysis, behavior, execution),
  };
}

async function analyzeArchivePropertyFallback(
  file,
  inspection,
  initialError,
  candidateFailureMessages = []
) {
  const preparedSubmission = {
    uploadedFileType: ".zip",
    submissionFile: file,
    submissionName: file.originalname,
    extractedFromArchive: false,
    extractedEntryName: null,
    cleanup: async () => {},
    preparationWarning:
      "WebGuard analyzed extracted archive properties because Hybrid Analysis did not produce a usable dynamic report.",
  };
  const fileContext = createFileContext(file, preparedSubmission);
  const behavior = summarizeArchiveInspectionBehavior(inspection, {
    hybridFailureMessage: initialError?.message || "",
    candidateFailureMessages,
  });
  const execution = summarizeArchiveInspectionExecution(file, inspection, {
    hybridFailureMessage: initialError?.message || "",
    candidateFailureMessages,
  });
  const reportMetadata = await summarizeLocalFileMetadata(
    file.path,
    file.originalname,
    file.size
  );
  reportMetadata.type = `ZIP archive (${toArray(inspection.entries).length} extracted file(s))`;

  return buildAnalysisResult(
    file,
    fileContext,
    behavior,
    execution,
    reportMetadata,
    "archive-properties"
  );
}

async function analyzeZipArchiveFallback(file, initialError) {
  const inspection = await inspectArchive(file);

  try {
    const candidateFailureMessages = [];
    const candidates = toArray(inspection.applicationCandidates).slice(
      0,
      ARCHIVE_CANDIDATE_RETRY_LIMIT
    );

    for (const candidate of candidates) {
      try {
        return await analyzeWithHybridAnalysis(
          file,
          createArchiveCandidateSubmission(candidate)
        );
      } catch (error) {
        candidateFailureMessages.push(
          `Hybrid Analysis failed for extracted candidate "${candidate.relativePath}": ${
            error.message || error
          }`
        );
      }
    }

    return analyzeArchivePropertyFallback(
      file,
      inspection,
      initialError,
      candidateFailureMessages
    );
  } finally {
    await cleanupArchiveInspection(inspection.tempDir);
  }
}

async function analyzeExeWithDocker(file, initialError = null) {
  const preparedSubmission = {
    uploadedFileType: ".exe",
    submissionFile: file,
    submissionName: file.originalname,
    extractedFromArchive: false,
    extractedEntryName: null,
    cleanup: async () => {},
    preparationWarning: initialError
      ? `Hybrid Analysis fallback: ${truncateInline(
          initialError?.message || "",
          220
        )}`
      : "EXE samples run directly in the local Docker sandbox.",
  };
  const fileContext = createFileContext(file, preparedSubmission);
  const runResult = await runDockerSandbox(file, ".exe");
  const behavior = summarizeDockerSandboxBehavior(runResult);
  const execution = {
    ...summarizeDockerSandboxExecution(runResult, behavior),
    submitted_file_name: fileContext.submittedName,
    submission_preparation_warning: fileContext.preparationWarning || null,
    extracted_from_archive: false,
    fallback_used: Boolean(initialError),
    analysis_route: initialError
      ? "hybrid-analysis->docker-sandbox"
      : "docker-sandbox",
  };
  const reportMetadata = await summarizeLocalFileMetadata(
    file.path,
    file.originalname,
    file.size
  );

  return buildAnalysisResult(
    file,
    fileContext,
    behavior,
    execution,
    reportMetadata,
    "docker-sandbox"
  );
}

async function analyzeWithHybridAnalysis(file, preparedSubmission) {

  const fileContext = createFileContext(file, preparedSubmission);

  const submission = await submitFileToHybridAnalysis(
    preparedSubmission.submissionFile,
    {
      submissionName: preparedSubmission.submissionName,
    }
  );
    const statePayload = await waitForHybridAnalysisJob(submission.jobId);
    const finalState = normalizeState(
      statePayload?.state || statePayload?.data?.state
    );
    const isArchiveSubmission =
      fileContext.fileType === ".zip" &&
      !fileContext.extractedFromArchive;
    let resolvedSubmission = submission;
    let resolvedStatePayload = statePayload;
    let resolvedSummary = null;
    let resolvedViaArchiveChild = false;

    if (isFailedState(finalState)) {
      if (isArchiveSubmission) {
        const childReport = await resolveHybridAnalysisArchiveChildReport(
          submission.jobId,
          statePayload
        );

        if (childReport) {
          resolvedSubmission = {
            ...submission,
            jobId: childReport.jobId,
          };
          resolvedStatePayload = childReport.statePayload;
          resolvedSummary = childReport.summary;
          resolvedViaArchiveChild = true;
        }
      }

      if (resolvedSummary) {
        // Continue with the detonated child report rather than the parent archive job.
      } else {
        const summary = await safeFetchHybridAnalysisSummary(submission.jobId);
        const failure = buildHybridAnalysisFailure(
          submission.jobId,
          statePayload,
          summary,
          fileContext
        );
        throw createError(failure.status, failure.message);
      }
    }

    if (!resolvedSummary && !isSuccessfulState(finalState)) {
      throw createError(
        502,
        `Hybrid Analysis job ${submission.jobId} did not reach a successful terminal state.`
      );
    }

    if (!resolvedSummary) {
      const summaryResult = await fetchHybridAnalysisSummary(submission.jobId);

      if (summaryResult.isContainer && isArchiveSubmission) {
        const childReport = await resolveHybridAnalysisArchiveChildReport(
          submission.jobId,
          statePayload
        );

        if (childReport) {
          resolvedSubmission = {
            ...submission,
            jobId: childReport.jobId,
          };
          resolvedStatePayload = childReport.statePayload;
          resolvedSummary = childReport.summary;
          resolvedViaArchiveChild = true;
        } else {
          const preparationHint = fileContext.preparationWarning
            ? ` ${fileContext.preparationWarning}`
            : " WebGuard forwarded the original file directly to Hybrid Analysis.";

          throw createError(
            502,
            `Hybrid Analysis completed the archive job for "${fileContext.originalName}", but the API only exposed the parent container result and no usable child detonation report.${preparationHint} WebGuard checked for child reports before failing this scan.`
          );
        }
      } else if (summaryResult.isContainer) {
        const preparationHint = fileContext.preparationWarning
          ? ` ${fileContext.preparationWarning}`
          : " WebGuard forwarded the original file directly to Hybrid Analysis.";

        throw createError(
          502,
          `Hybrid Analysis completed the archive job for "${fileContext.originalName}", but only returned a container-level result instead of a detonated sample report.${preparationHint}`
        );
      } else {
        resolvedSummary = summaryResult.summary;
      }
    }

    const summary = resolvedSummary;

    const behavior = summarizeHybridAnalysisBehavior(summary);
    const execution = {
      ...summarizeHybridAnalysisExecution(
        resolvedSubmission,
        resolvedStatePayload,
        summary,
        behavior
      ),
      extracted_from_archive: Boolean(fileContext.extractedFromArchive),
      submitted_file_name: fileContext.submittedName,
      submission_preparation_warning: fileContext.preparationWarning || null,
      archive_parent_job_id: resolvedViaArchiveChild ? submission.jobId : null,
      resolved_from_archive_child: resolvedViaArchiveChild,
      fallback_used: false,
      analysis_route: "hybrid-analysis",
    };
    const reportMetadata = summarizeReportMetadata(summary);

    return buildAnalysisResult(
      file,
      fileContext,
      behavior,
      execution,
      reportMetadata,
      "hybrid-analysis",
      {
        aiAnalysis: buildHybridAnalysisAiAnalysis(summary, behavior, execution),
      }
    );
}

async function analyzeUploadedFile(file) {
  const preparedSubmission = await prepareHybridAnalysisSubmission(file);

  try {
    return await analyzeWithHybridAnalysis(file, preparedSubmission);
  } catch (error) {
    if (preparedSubmission.uploadedFileType === ".zip") {
      return analyzeZipArchiveFallback(file, error);
    }

    if (preparedSubmission.uploadedFileType === ".exe") {
      return analyzeExeWithDocker(file, error);
    }

    throw error;
  } finally {
    await preparedSubmission.cleanup();
  }
}

async function cleanupUploadedFile(filePath) {
  if (!filePath) return;

  try {
    await fs.unlink(filePath);
  } catch {}
}

module.exports = {
  analyzeUploadedFile,
  cleanupUploadedFile,
  _internal: {
    buildEmptyBehavior,
    buildHybridAnalysisAiAnalysis,
    buildHybridAnalysisFailure,
    buildEvidenceBundle,
    sanitizeAiAnalysis,
    summarizeArchiveInspectionBehavior,
    summarizeDockerSandboxBehavior,
    summarizeDockerSandboxExecution,
    summarizeHybridAnalysisBehavior,
    summarizeHybridAnalysisExecution,
  },
};

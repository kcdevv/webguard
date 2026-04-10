const test = require("node:test");
const assert = require("node:assert/strict");

const {
  HYBRID_ANALYSIS_UPLOAD_ERROR_MESSAGE,
  assertHybridAnalysisUpload,
  hasHybridAnalysisSupportedExtension,
  prepareHybridAnalysisSubmission,
} = require("../src/lib/hybrid-analysis-upload");
const {
  extractHybridAnalysisChildReports,
} = require("../src/services/hybrid-analysis-service");
const { _internal } = require("../src/services/file-analysis-service");

function createHybridSummary() {
  return {
    job_id: "65f1e0c7f33a6c0012345678",
    submission_id: "sub-123",
    environment_id: 160,
    environment_description: "Windows 10 64 bit",
    state: "SUCCESS",
    analysis_start_time: "2026-03-23 10:00:00",
    sha256: "abc",
    sha1: "def",
    sha512: "ghi",
    md5: "jkl",
    size: 102400,
    type: "PE32 executable",
    type_short: ["peexe"],
    imphash: "imp-hash",
    ssdeep: "ssdeep",
    threat_score: 91,
    threat_level: 2,
    threat_level_human: "malicious",
    verdict: "malicious",
    vx_family: "TestFamily",
    interesting: true,
    av_detect: "Win.Malware.Test",
    total_processes: 2,
    total_network_connections: 3,
    total_signatures: 6,
    tags: ["process injection", "credential access"],
    classification_tags: ["T1055", "persistence"],
    mitre_attcks: [
      { attck_id: "T1055", name: "Process Injection" },
      { attck_id: "T1547", name: "Boot or Logon Autostart Execution" },
    ],
    domains: [{ domain: "evil.example" }],
    hosts: [{ ip: "10.0.0.12" }],
    compromised_hosts: [{ host: "workstation-12" }],
    processes: [
      {
        process_name: "sample.exe",
        pid: 1200,
        command_line: "C:\\sample.exe",
      },
      {
        process_name: "cmd.exe",
        pid: 1300,
        command_line: "cmd.exe /c schtasks /create /tn Updater",
      },
    ],
    extracted_files: [
      {
        path: "C:\\Users\\analyst\\AppData\\Local\\Temp\\payload.dll",
        sha256: "payload-sha",
      },
    ],
    certificates: [
      {
        subject: "CN=Test Publisher",
        issuer: "CN=Test Root",
      },
    ],
  };
}

test("hybrid analysis behavior summary captures file, network, persistence, and injection signals", () => {
  const behavior = _internal.summarizeHybridAnalysisBehavior(createHybridSummary());

  assert.equal(behavior.file_access, true);
  assert.equal(behavior.network_activity, true);
  assert.equal(behavior.persistence_attempt, true);
  assert.equal(behavior.code_injection, true);
  assert.ok(behavior.network_samples.includes("evil.example"));
  assert.ok(behavior.file_samples.some(item => /payload\.dll/i.test(item)));
  assert.ok(behavior.signature_samples.some(item => /TestFamily|T1055/i.test(item)));
});

test("hybrid analysis execution summary records task metadata and observed processes", () => {
  const summary = createHybridSummary();
  const behavior = _internal.summarizeHybridAnalysisBehavior(summary);
  const execution = _internal.summarizeHybridAnalysisExecution(
    {
      jobId: "65f1e0c7f33a6c0012345678",
      submissionId: "sub-123",
      environmentId: 160,
      sha256: "abc",
    },
    { state: "SUCCESS" },
    summary,
    behavior
  );

  assert.equal(execution.provider, "hybrid-analysis");
  assert.equal(execution.task_id, "65f1e0c7f33a6c0012345678");
  assert.equal(execution.task_status, "SUCCESS");
  assert.equal(execution.execution_completed, true);
  assert.equal(execution.timed_out, false);
  assert.equal(execution.environment_description, "Windows 10 64 bit");
  assert.equal(execution.threat_score, 91);
  assert.equal(execution.targets.length, 2);
  assert.equal(execution.targets[0].label, "sample.exe");
  assert.equal(execution.targets[0].pid, 1200);
});

test("successful hybrid analysis verdict mapping stays on the provider verdict", () => {
  const summary = createHybridSummary();
  const behavior = _internal.summarizeHybridAnalysisBehavior(summary);
  const execution = _internal.summarizeHybridAnalysisExecution(
    {
      jobId: "65f1e0c7f33a6c0012345678",
      submissionId: "sub-123",
      environmentId: 160,
      sha256: "abc",
    },
    { state: "SUCCESS" },
    summary,
    behavior
  );
  const aiAnalysis = _internal.buildHybridAnalysisAiAnalysis(
    summary,
    behavior,
    execution
  );

  assert.equal(aiAnalysis.source, "hybrid-analysis");
  assert.equal(aiAnalysis.model_used, "Hybrid Analysis");
  assert.equal(aiAnalysis.verdict, "Malicious");
  assert.ok(aiAnalysis.confidence >= 78);
});

test("ai analysis sanitization preserves Gemini verdict and partial-evidence note", () => {
  const analysis = _internal.sanitizeAiAnalysis(
    {
      verdict: "Safe",
      confidence: 91,
      summary: "The sample looked safe in the sandbox.",
      analysis: "Only expected startup behavior was visible in the observed execution.",
      normal_behavior: ["Expected startup activity"],
      suspicious_behavior: [],
      limitations: "Dynamic analysis only.",
    },
    {
      timed_out: false,
      timeout_seconds: 120,
      execution_incomplete: true,
    }
  );

  assert.equal(analysis.verdict, "Safe");
  assert.equal(analysis.confidence, 91);
  assert.match(analysis.limitations, /Execution evidence is partial\./);
});

test("evidence bundle keeps vendor verdict cues out of Gemini input", () => {
  const bundle = _internal.buildEvidenceBundle(
    {
      filename: "uploaded.exe",
      originalName: "sample.exe",
      submittedName: "sample.exe",
      fileType: ".exe",
      fileSizeBytes: 1024,
      extractedFromArchive: false,
      extractedEntryName: null,
      preparationWarning: "",
    },
    {
      file_access: true,
      process_spawn: true,
      network_activity: false,
      persistence_attempt: false,
      privilege_escalation: false,
      code_injection: false,
      anti_debug: false,
      installer_like_behavior: true,
      observed_indicator_count: 3,
      direct_indicator_count: 2,
      heuristic_indicator_count: 1,
      process_samples: ["setup.exe - /S"],
      network_samples: [],
      file_samples: ["C:\\Program Files\\Vendor\\app.exe"],
      registry_samples: ["HKLM\\Software\\Vendor"],
      mutex_samples: [],
      executed_commands: ["setup.exe /S"],
      scheduled_tasks: [],
      service_samples: [],
      resolved_api_samples: [],
      api_call_samples: [],
      high_risk_samples: [],
      installer_samples: ["setup.exe /S"],
      signature_samples: ["AV label: Something.Generic"],
      mitre_techniques: ["T1547 - Boot or Logon Autostart Execution"],
      certificate_samples: ["CN=Vendor"],
      debug_notes: [],
    },
    {
      provider: "hybrid-analysis",
      task_status: "SUCCESS",
      environment_description: "Windows 10 64 bit",
      timeout_seconds: 120,
      started_at: "2026-03-23 10:00:00",
      analysis_completed: true,
      execution_completed: true,
      execution_incomplete: false,
      timed_out: false,
      had_meaningful_execution: true,
      targets: [{ label: "setup.exe" }],
      report_excerpt: "setup.exe /S",
      threat_score: 91,
      verdict: "malicious",
    },
    {
      type: "PE32 executable",
      sha256: "abc",
    }
  );

  assert.equal(bundle.execution.threat_score, undefined);
  assert.equal(bundle.execution.verdict, undefined);
  assert.equal(bundle.behavioral_summary.installer_like_behavior, true);
  assert.deepEqual(bundle.secondary_context.indicator_matches, [
    "AV label: Something.Generic",
  ]);
});

test("hybrid analysis failure builder explains unsupported client-side file types", () => {
  const failure = _internal.buildHybridAnalysisFailure(
    "69c107c3c049f2cf1f0cf737",
    {
      state: "ERROR",
      error_type: "FILE_TYPE_BAD_ERROR",
      error_origin: "CLIENT",
    },
    {
      type: "Zip archive data",
      warnings: ["No supported runnable payload found"],
    },
    {
      originalName: "sample.zip",
      fileType: ".zip",
    }
  );

  assert.equal(failure.status, 400);
  assert.match(failure.message, /unsupported analysis target/i);
  assert.match(failure.message, /detected type: Zip archive data/i);
});

test("hybrid analysis failure builder explains archive detonation failures", () => {
  const failure = _internal.buildHybridAnalysisFailure(
    "69c10c66183d733cf80276dc",
    {
      state: "ERROR",
      error_type: "UNKNOWN_ERROR",
      error_origin: "SERVER",
    },
    {
      type: "Zip archive data, at least v1.0 to extract, compression method=store",
    },
    {
      originalName: "sample.zip",
      fileType: ".zip",
      extractedFromArchive: false,
      preparationWarning: "",
    }
  );

  assert.equal(failure.status, 502);
  assert.match(failure.message, /without a usable child detonation report/i);
  assert.match(failure.message, /checked for child reports/i);
});

test("hybrid analysis child extraction keeps only archive children and skips the parent job", () => {
  const children = extractHybridAnalysisChildReports(
    {
      job_id: "parent-job",
      state: "SUCCESS",
      children: [
        {
          job_id: "child-success",
          state: "SUCCESS",
          file_name: "inner.exe",
        },
        {
          job_id: "child-running",
          state: "IN_PROGRESS",
          file_name: "setup.exe",
        },
      ],
      reports: [
        {
          job_id: "child-success",
          state: "SUCCESS",
        },
      ],
    },
    "parent-job"
  );

  assert.deepEqual(
    children.map(child => child.jobId),
    ["child-success", "child-running"]
  );
  assert.equal(children[0].filename, "inner.exe");
});

test("docker sandbox behavior summary captures process, file, and network evidence", () => {
  const behavior = _internal.summarizeDockerSandboxBehavior({
    containerExitCode: 0,
    combinedOutput: [
      "[runner]\ttarget_start\tsample.exe",
      "[runner]\ttarget_exit\tsample.exe\t0",
      '1234 openat(AT_FDCWD, "/tmp/payload.dll", O_RDONLY) = 3',
      '1234 connect(5, {sa_family=AF_INET, sin_port=htons(443)}, 16) = 0',
    ].join("\n"),
    runnerEvents: [
      { name: "target_start", args: ["sample.exe"] },
      { name: "target_exit", args: ["sample.exe", "0"] },
    ],
  });

  assert.equal(behavior.process_spawn, true);
  assert.equal(behavior.file_access, true);
  assert.equal(behavior.network_activity, true);
  assert.ok(behavior.process_samples.some(item => /sample\.exe/i.test(item)));
  assert.ok(behavior.file_samples.some(item => /payload\.dll/i.test(item)));
  assert.ok(behavior.network_samples.some(item => /connect/i.test(item)));
});

test("archive inspection behavior summary stays static-only and records suspicious entries", () => {
  const behavior = _internal.summarizeArchiveInspectionBehavior(
    {
      entries: [
        {
          relativePath: "docs/readme.txt",
          extension: ".txt",
          size: 1200,
          magicLabel: "",
          hasDoubleExtension: false,
        },
        {
          relativePath: "payload.invoice.pdf.exe",
          extension: ".exe",
          size: 20480,
          magicLabel: "MZ executable",
          hasDoubleExtension: true,
        },
      ],
      applicationCandidates: [],
    },
    {
      hybridFailureMessage: "Hybrid Analysis archive detonation failed.",
      candidateFailureMessages: [],
    }
  );

  assert.equal(behavior.process_spawn, false);
  assert.ok(behavior.file_samples.some(item => /readme\.txt/i.test(item)));
  assert.ok(behavior.high_risk_samples.some(item => /pdf\.exe/i.test(item)));
  assert.ok(
    behavior.signature_samples.some(item => /archive contains 2 extracted file/i.test(item))
  );
});

test("hybrid analysis upload helpers recognize supported extensions", () => {
  assert.equal(hasHybridAnalysisSupportedExtension("sample.zip"), true);
  assert.equal(hasHybridAnalysisSupportedExtension("sample.ZIP"), true);
  assert.equal(hasHybridAnalysisSupportedExtension("sample.exe"), true);
  assert.equal(hasHybridAnalysisSupportedExtension("sample.pdf"), false);
});

test("hybrid analysis upload validation rejects unsupported extensions", async () => {
  await assert.rejects(
    assertHybridAnalysisUpload({
      originalname: "sample.txt",
      path: "d:/tmp/sample.txt",
    }),
    error => {
      assert.equal(error.status, 400);
      assert.equal(error.message, HYBRID_ANALYSIS_UPLOAD_ERROR_MESSAGE);
      return true;
    }
  );
});

test("hybrid analysis upload validation accepts direct zip and exe submissions", async () => {
  await assert.doesNotReject(
    assertHybridAnalysisUpload({
      originalname: "sample.zip",
      path: "d:/tmp/sample.zip",
    })
  );
  await assert.doesNotReject(
    assertHybridAnalysisUpload({
      originalname: "sample.exe",
      path: "d:/tmp/sample.exe",
    })
  );
});

test("hybrid analysis submission preparation forwards the original upload", async () => {
  const zipSubmission = await prepareHybridAnalysisSubmission({
    originalname: "sample.zip",
    path: "d:/tmp/sample.zip",
    size: 123,
  });
  const exeSubmission = await prepareHybridAnalysisSubmission({
    originalname: "sample.exe",
    path: "d:/tmp/sample.exe",
    size: 456,
  });

  assert.equal(zipSubmission.uploadedFileType, ".zip");
  assert.equal(zipSubmission.submissionFile.path, "d:/tmp/sample.zip");
  assert.equal(zipSubmission.extractedFromArchive, false);
  assert.equal(zipSubmission.preparationWarning, "");

  assert.equal(exeSubmission.uploadedFileType, ".exe");
  assert.equal(exeSubmission.submissionFile.path, "d:/tmp/sample.exe");
  assert.equal(exeSubmission.extractedFromArchive, false);
});

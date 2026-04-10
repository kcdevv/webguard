const fs = require("fs/promises");
const path = require("path");

const {
  hybridAnalysisApiKey,
  hybridAnalysisApiUrl,
  hybridAnalysisCustomRunTimeSeconds,
  hybridAnalysisDocumentPassword,
  hybridAnalysisEnvironmentId,
  hybridAnalysisNetworkSettings,
  hybridAnalysisPollIntervalMs,
  hybridAnalysisPollTimeoutSeconds,
  hybridAnalysisUserAgent,
  sandboxTimeoutSeconds,
} = require("../config");
const { createError } = require("../lib/http");

const SUCCESS_STATES = new Set(["SUCCESS"]);
const ACTIVE_STATES = new Set(["IN_PROGRESS", "IN_QUEUE", "STARTED"]);
const FAILED_STATES = new Set([
  "ERROR",
  "FAILED",
  "FAILURE",
  "NO_REPORT",
  "UNKNOWN",
]);
const ENVIRONMENT_CACHE_TTL_MS = 10 * 60 * 1000;
const HYBRID_ANALYSIS_DEFAULT_CONTENT_TYPE = "application/octet-stream";
const CHILD_REPORT_KEYS = [
  "children",
  "children_reports",
  "child_reports",
  "reports",
  "items",
  "nodes",
];
let cachedEnvironmentLookup = {
  expiresAt: 0,
  value: null,
};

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

function getHybridAnalysisContentType(filename) {
  const extension = path.extname(toText(filename)).toLowerCase();

  if (extension === ".zip") {
    return "application/zip";
  }

  return HYBRID_ANALYSIS_DEFAULT_CONTENT_TYPE;
}

function collectUniqueStrings(values) {
  return [...new Set(values.map(value => toText(value)).filter(Boolean))];
}

function ensureRuntimeApis() {
  if (
    typeof fetch !== "function" ||
    typeof FormData !== "function" ||
    typeof Blob !== "function"
  ) {
    throw createError(
      500,
      "The current Node.js runtime does not expose fetch/FormData/Blob, which are required for Hybrid Analysis integration."
    );
  }
}

function ensureConfigured() {
  if (!hybridAnalysisApiKey) {
    throw createError(
      503,
      "Hybrid Analysis is not configured. Set HYBRID_ANALYSIS_API_KEY to enable file execution."
    );
  }
}

function normalizeBaseUrl(value) {
  return String(value || "")
    .trim()
    .replace(/\/+$/, "")
    .replace("://www.hybrid-analysis.com", "://hybrid-analysis.com");
}

function buildUrl(resourcePath) {
  const normalizedBaseUrl = normalizeBaseUrl(hybridAnalysisApiUrl);
  const normalizedPath = String(resourcePath || "").trim();

  if (!normalizedBaseUrl || !normalizedPath) {
    throw createError(500, "Hybrid Analysis URL configuration is incomplete.");
  }

  return `${normalizedBaseUrl}${normalizedPath.startsWith("/") ? "" : "/"}${normalizedPath}`;
}

function buildHeaders(extraHeaders = {}) {
  return {
    Accept: "application/json",
    "api-key": hybridAnalysisApiKey,
    "User-Agent": hybridAnalysisUserAgent || "Falcon Sandbox",
    ...extraHeaders,
  };
}

async function parseResponse(response) {
  const text = await response.text();
  if (!text.trim()) {
    return null;
  }

  try {
    return JSON.parse(text);
  } catch {
    if (response.ok) {
      throw createError(502, "Hybrid Analysis returned a non-JSON response.");
    }

    return {
      message: text.trim(),
    };
  }
}

function extractErrorMessage(payload) {
  if (!payload) {
    return "";
  }

  const validationErrors = Array.isArray(payload.validation_errors)
    ? payload.validation_errors
        .map(entry => {
          if (!entry) return "";
          if (typeof entry === "string") return entry.trim();

          const field = toText(entry.field || entry.name);
          const message = collectUniqueStrings([
            ...(Array.isArray(entry.errors) ? entry.errors : []),
            ...(Array.isArray(entry.messages) ? entry.messages : []),
            entry.message,
            entry.error,
            entry.description,
            entry.reason,
            entry.detail,
          ]).join("; ");

          if (field && message) {
            return `${field}: ${message}`;
          }

          return field || message;
        })
        .filter(Boolean)
    : [];

  return toText(
    payload.message ||
      payload.error ||
      payload.errors?.[0]?.message ||
      payload.errors?.[0] ||
      payload.detail ||
      payload.details
  )
    .concat(validationErrors.length > 0 ? ` Validation errors: ${validationErrors.join("; ")}` : "")
    .trim();
}

async function requestJson(url, options, failureLabel) {
  ensureRuntimeApis();
  ensureConfigured();

  let response;
  try {
    response = await fetch(url, {
      ...options,
      headers: buildHeaders(options?.headers),
    });
  } catch (error) {
    throw createError(
      502,
      `Unable to reach Hybrid Analysis for ${failureLabel}: ${error.message || error}.`
    );
  }

  const payload = await parseResponse(response);
  if (!response.ok) {
    const errorMessage = extractErrorMessage(payload);
    const officialBaseUrl = "https://hybrid-analysis.com/api/v2";
    const notFoundHint =
      response.status === 404
        ? ` Check HYBRID_ANALYSIS_API_URL; the official v2 base URL is ${officialBaseUrl}.`
        : "";
    const error = createError(
      response.status >= 500 ? 502 : response.status,
      errorMessage
        ? `Hybrid Analysis ${failureLabel} failed: ${errorMessage}.${notFoundHint}`.replace(
            /\.\s+\./g,
            ". "
          )
        : `Hybrid Analysis ${failureLabel} failed with status ${response.status}.${notFoundHint}`
    );

    error.upstreamStatus = response.status;
    error.upstreamPayload = payload;
    throw error;
  }

  return payload;
}

function normalizeJobId(value) {
  const normalized = String(value || "").trim();
  if (!normalized) {
    throw createError(502, "Hybrid Analysis did not return a valid job id.");
  }

  return normalized;
}

function normalizeState(value) {
  return String(value || "")
    .trim()
    .toUpperCase();
}

function isSuccessfulState(state) {
  return SUCCESS_STATES.has(normalizeState(state));
}

function isFailedState(state) {
  return FAILED_STATES.has(normalizeState(state));
}

function isActiveState(state) {
  return ACTIVE_STATES.has(normalizeState(state));
}

function delay(ms) {
  return new Promise(resolve => {
    setTimeout(resolve, ms);
  });
}

function normalizeSummaryPayload(payload) {
  if (Array.isArray(payload)) {
    return payload[0] || {};
  }

  if (Array.isArray(payload?.data)) {
    return payload.data[0] || {};
  }

  if (payload?.data && typeof payload.data === "object") {
    return payload.data;
  }

  return payload && typeof payload === "object" ? payload : {};
}

function collectChildReportCandidates(value, results) {
  if (!value) {
    return;
  }

  if (Array.isArray(value)) {
    value.forEach(item => collectChildReportCandidates(item, results));
    return;
  }

  if (typeof value !== "object") {
    return;
  }

  const jobId = toText(
    value.job_id || value.report_id || value.id || value.task_id || value._id
  );
  if (jobId) {
    results.push({
      jobId,
      state: normalizeState(value.state || value.status || value.task_status),
      environmentId: toFiniteNumber(value.environment_id || value.env_id),
      sha256: toText(value.sha256),
      filename: toText(
        value.submit_name || value.file_name || value.filename || value.name
      ),
      type: toText(value.type || value.filetype || value.filetype_desc),
      raw: value,
    });
  }

  CHILD_REPORT_KEYS.forEach(key => {
    if (Object.prototype.hasOwnProperty.call(value, key)) {
      collectChildReportCandidates(value[key], results);
    }
  });

  if (value.data && value.data !== value) {
    collectChildReportCandidates(value.data, results);
  }
}

function extractHybridAnalysisChildReports(payload, parentJobId = "") {
  const candidates = [];

  if (Array.isArray(payload)) {
    collectChildReportCandidates(payload, candidates);
  } else if (payload && typeof payload === "object") {
    CHILD_REPORT_KEYS.forEach(key => {
      if (Object.prototype.hasOwnProperty.call(payload, key)) {
        collectChildReportCandidates(payload[key], candidates);
      }
      if (
        payload.data &&
        typeof payload.data === "object" &&
        Object.prototype.hasOwnProperty.call(payload.data, key)
      ) {
        collectChildReportCandidates(payload.data[key], candidates);
      }
    });
  }

  const normalizedParentJobId = toText(parentJobId);
  const seen = new Set();

  return candidates.filter(candidate => {
    const jobId = toText(candidate?.jobId);
    if (!jobId || jobId === normalizedParentJobId || seen.has(jobId)) {
      return false;
    }

    seen.add(jobId);
    return true;
  });
}

async function fetchHybridAnalysisEnvironments() {
  if (
    cachedEnvironmentLookup.value &&
    cachedEnvironmentLookup.expiresAt > Date.now()
  ) {
    return cachedEnvironmentLookup.value;
  }

  const payload = await requestJson(
    buildUrl("/system/environments"),
    { method: "GET" },
    "environment lookup"
  );

  const environments = Array.isArray(payload)
    ? payload
    : Array.isArray(payload?.data)
      ? payload.data
      : [];

  cachedEnvironmentLookup = {
    value: environments,
    expiresAt: Date.now() + ENVIRONMENT_CACHE_TTL_MS,
  };

  return environments;
}

async function resolveEnvironmentId() {
  try {
    const environments = await fetchHybridAnalysisEnvironments();
    if (!Array.isArray(environments) || environments.length === 0) {
      return hybridAnalysisEnvironmentId;
    }

    const match = environments.find(environment => {
      const environmentId = Number(
        environment?.environment_id ?? environment?.id
      );
      return environmentId === hybridAnalysisEnvironmentId;
    });

    if (match) {
      return hybridAnalysisEnvironmentId;
    }

    const availableEnvironmentList = environments
      .map(environment => {
        const environmentId = Number(
          environment?.environment_id ?? environment?.id
        );
        const description = String(environment?.description || "").trim();

        if (!Number.isFinite(environmentId)) {
          return "";
        }

        return description
          ? `${environmentId} (${description})`
          : String(environmentId);
      })
      .filter(Boolean)
      .join(", ");

    throw createError(
      400,
      `HYBRID_ANALYSIS_ENVIRONMENT_ID=${hybridAnalysisEnvironmentId} is not available for this API key. Available environments: ${availableEnvironmentList || "none reported"}.`
    );
  } catch (error) {
    if (error?.status && error.status < 500) {
      throw error;
    }

    // If environment discovery is unavailable, fall back to the configured id
    // so submissions can still proceed.
    return hybridAnalysisEnvironmentId;
  }
}

async function submitFileToHybridAnalysis(file, options = {}) {
  ensureConfigured();

  const environmentId = await resolveEnvironmentId();
  const fileBuffer = await fs.readFile(file.path);
  const form = new FormData();
  const uploadFilename = path.basename(
    toText(file.originalname || path.basename(file.path)) || "submission.bin"
  );
  const submissionName = toText(options.submissionName);

  form.set(
    "file",
    new Blob([fileBuffer], {
      type: getHybridAnalysisContentType(uploadFilename),
    }),
    uploadFilename
  );
  form.set("environment_id", String(environmentId));
  if (submissionName && submissionName !== uploadFilename) {
    form.set("submit_name", submissionName);
  }
  if (hybridAnalysisCustomRunTimeSeconds) {
    form.set("custom_run_time", String(hybridAnalysisCustomRunTimeSeconds));
  }
  if (hybridAnalysisDocumentPassword) {
    form.set("document_password", hybridAnalysisDocumentPassword);
  }

  // The official API only requires `file` and `environment_id`.
  // Optional fields are sent only when explicitly configured to avoid validation errors.
  if (hybridAnalysisNetworkSettings) {
    form.set("network_settings", hybridAnalysisNetworkSettings);
  }

  const payload = await requestJson(
    buildUrl("/submit/file"),
    {
      method: "POST",
      body: form,
    },
    "file submission"
  );

  return {
    jobId: normalizeJobId(payload?.job_id || payload?.data?.job_id),
    submissionId: String(payload?.submission_id || payload?.data?.submission_id || "").trim() || null,
    environmentId: Number(payload?.environment_id || payload?.data?.environment_id) || environmentId,
    sha256: String(payload?.sha256 || payload?.data?.sha256 || "").trim() || null,
  };
}

async function waitForHybridAnalysisJob(jobId, options = {}) {
  const startedAt = Date.now();
  const timeoutMs = Math.max(
    toFiniteNumber(options.timeoutMs) || hybridAnalysisPollTimeoutSeconds * 1000,
    hybridAnalysisPollIntervalMs
  );

  while (Date.now() - startedAt <= timeoutMs) {
    const payload = await requestJson(
      buildUrl(`/report/${encodeURIComponent(jobId)}/state`),
      { method: "GET" },
      `job ${jobId} state lookup`
    );
    const state = normalizeState(payload?.state || payload?.data?.state);

    if (isSuccessfulState(state) || isFailedState(state)) {
      return payload;
    }

    if (!isActiveState(state) && state) {
      return payload;
    }

    await delay(hybridAnalysisPollIntervalMs);
  }

  throw createError(
    504,
    `Hybrid Analysis job ${jobId} did not finish within ${Math.ceil(timeoutMs / 1000)} seconds.`
  );
}

async function fetchHybridAnalysisChildren(jobId) {
  try {
    const payload = await requestJson(
      buildUrl(`/report/${encodeURIComponent(jobId)}/children`),
      { method: "GET" },
      `job ${jobId} child report lookup`
    );

    return extractHybridAnalysisChildReports(payload, jobId);
  } catch (error) {
    if (error?.status === 400 || error?.status === 404) {
      return [];
    }

    throw error;
  }
}

async function fetchHybridAnalysisSummary(jobId) {
  let payload;

  try {
    payload = await requestJson(
      buildUrl(`/report/${encodeURIComponent(jobId)}/summary`),
      { method: "GET" },
      `job ${jobId} summary download`
    );
  } catch (error) {
    if (error?.upstreamStatus !== 410) {
      throw error;
    }

    return {
      payload: error.upstreamPayload || null,
      summary: normalizeSummaryPayload(error.upstreamPayload),
      isContainer: true,
    };
  }

  return {
    payload,
    summary: normalizeSummaryPayload(payload),
    isContainer: false,
  };
}

module.exports = {
  extractHybridAnalysisChildReports,
  fetchHybridAnalysisChildren,
  fetchHybridAnalysisSummary,
  isActiveState,
  isFailedState,
  isSuccessfulState,
  normalizeState,
  submitFileToHybridAnalysis,
  waitForHybridAnalysisJob,
};

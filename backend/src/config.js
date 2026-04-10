const path = require("path");
const fs = require("fs");
const dotenv = require("dotenv");

dotenv.config();

const projectRoot = path.join(__dirname, "..");
const uploadDir = path.join(projectRoot, "uploads");

for (const directory of [uploadDir]) {
  if (!fs.existsSync(directory)) {
    fs.mkdirSync(directory, { recursive: true });
  }
}

const frontendOrigins = String(
  process.env.FRONTEND_ORIGIN || "http://localhost:3000"
)
  .split(",")
  .map(value => value.trim())
  .filter(Boolean);

function positiveNumber(value, fallback, minimum = 1) {
  const numericValue = Number(value);

  if (!Number.isFinite(numericValue)) {
    return fallback;
  }

  return Math.max(numericValue, minimum);
}

function optionalPositiveNumber(value, minimum = 1) {
  const normalized = String(value ?? "").trim();
  if (!normalized) {
    return null;
  }

  const numericValue = Number(normalized);
  if (!Number.isFinite(numericValue)) {
    return null;
  }

  return Math.max(numericValue, minimum);
}

const uploadMaxFileSizeMb = positiveNumber(
  process.env.UPLOAD_MAX_FILE_SIZE_MB,
  100,
  1
);
const sandboxTimeoutSeconds = positiveNumber(
  process.env.SANDBOX_TIMEOUT_SECONDS,
  120,
  5
);
const hybridAnalysisCustomRunTimeSeconds = optionalPositiveNumber(
  process.env.HYBRID_ANALYSIS_CUSTOM_RUN_TIME_SECONDS,
  5
);

module.exports = {
  port: Number(process.env.PORT) || 5000,
  uploadDir,
  dockerSandboxImage:
    String(process.env.DOCKER_SANDBOX_IMAGE || "webguard-sandbox:latest").trim() ||
    "webguard-sandbox:latest",
  uploadMaxFileSizeMb,
  uploadMaxFileSizeBytes: uploadMaxFileSizeMb * 1024 * 1024,
  mongoUri: process.env.MONGODB_URI || "mongodb://127.0.0.1:27017/webguard",
  jwtSecret: process.env.JWT_SECRET || "development-secret-change-me",
  jwtExpirySeconds: Number(process.env.JWT_EXPIRY_SECONDS) || 60 * 60 * 24 * 7,
  frontendOrigins,
  googleApiKey: process.env.GOOGLE_API_KEY || "",
  sandboxTimeoutSeconds,
  geminiModelCandidates: [
    process.env.GEMINI_MODEL,
    "gemini-2.5-pro",
    "gemini-2.5-flash",
  ].filter((value, index, values) => value && values.indexOf(value) === index),
  hybridAnalysisApiUrl: String(
    process.env.HYBRID_ANALYSIS_API_URL || "https://hybrid-analysis.com/api/v2"
  )
    .trim()
    .replace(/\/+$/, ""),
  hybridAnalysisApiKey: process.env.HYBRID_ANALYSIS_API_KEY || "",
  hybridAnalysisUserAgent:
    process.env.HYBRID_ANALYSIS_USER_AGENT || "Falcon Sandbox",
  hybridAnalysisEnvironmentId: positiveNumber(
    process.env.HYBRID_ANALYSIS_ENVIRONMENT_ID,
    160,
    100
  ),
  hybridAnalysisNetworkSettings:
    String(process.env.HYBRID_ANALYSIS_NETWORK_SETTINGS || "").trim(),
  hybridAnalysisDocumentPassword:
    String(process.env.HYBRID_ANALYSIS_DOCUMENT_PASSWORD || "").trim(),
  hybridAnalysisCustomRunTimeSeconds,
  hybridAnalysisPollIntervalMs: positiveNumber(
    process.env.HYBRID_ANALYSIS_POLL_INTERVAL_MS,
    5000,
    1000
  ),
  hybridAnalysisPollTimeoutSeconds: positiveNumber(
    process.env.HYBRID_ANALYSIS_POLL_TIMEOUT_SECONDS,
    300,
    30
  ),
};

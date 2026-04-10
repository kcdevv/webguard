function clamp(value, min, max) {
  return Math.min(Math.max(value, min), max);
}

function uniqueStrings(values, limit = 8) {
  const output = [];

  for (const value of values) {
    const normalized = String(value || "").trim();
    if (!normalized || output.includes(normalized)) continue;

    output.push(normalized);
    if (output.length >= limit) break;
  }

  return output;
}

function sanitizeText(value, fallback = "") {
  const normalized = String(value || "").trim();
  return normalized || fallback;
}

function sanitizeStringArray(value, limit = 8) {
  if (!Array.isArray(value)) return [];
  return uniqueStrings(
    value.map(item => (typeof item === "string" ? item : "")),
    limit
  );
}

function normalizeVerdict(verdict, fallback = "Inconclusive") {
  const normalized = String(verdict || "").trim().toLowerCase();

  if (normalized === "safe" || normalized === "clean") return "Safe";
  if (normalized === "malicious") return "Malicious";
  if (normalized === "risky" || normalized === "suspicious") return "Risky";
  if (
    normalized === "likely benign" ||
    normalized === "benign" ||
    normalized === "low risk"
  ) {
    return "Likely Benign";
  }
  if (normalized === "inconclusive") return "Inconclusive";

  return fallback;
}

function truncateText(text, maxChars = 6000) {
  const normalized = typeof text === "string" ? text.trim() : "";
  if (!normalized || normalized.length <= maxChars) {
    return normalized;
  }

  return `${normalized.slice(0, maxChars)}\n...[truncated]`;
}

module.exports = {
  clamp,
  normalizeVerdict,
  sanitizeStringArray,
  sanitizeText,
  truncateText,
  uniqueStrings,
};

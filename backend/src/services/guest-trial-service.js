const { createSha256 } = require("../lib/auth");
const { createError } = require("../lib/http");
const { hasGuestTrialUsage } = require("./scan-service");

function getClientIp(req) {
  const forwardedHeader = String(req.headers["x-forwarded-for"] || "")
    .split(",")
    .map(value => value.trim())
    .filter(Boolean);

  return forwardedHeader[0] || req.ip || req.socket?.remoteAddress || "unknown";
}

function getGuestIpHash(req) {
  return createSha256(getClientIp(req));
}

async function enforceGuestTrialLimit(req) {
  const guestIpHash = getGuestIpHash(req);
  const alreadyUsed = await hasGuestTrialUsage(guestIpHash);

  if (alreadyUsed) {
    throw createError(
      429,
      "Guest trial already used for this IP. Sign in to unlock unlimited scans, file uploads, and dashboard analysis."
    );
  }

  return guestIpHash;
}

module.exports = {
  enforceGuestTrialLimit,
};

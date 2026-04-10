const {
  createHash,
  createHmac,
  randomBytes,
  scryptSync,
  timingSafeEqual,
} = require("crypto");

const { jwtExpirySeconds, jwtSecret } = require("../config");
const { createError } = require("./http");

function base64UrlEncode(input) {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function base64UrlDecode(input) {
  const normalized = String(input)
    .replace(/-/g, "+")
    .replace(/_/g, "/")
    .padEnd(Math.ceil(input.length / 4) * 4, "=");

  return Buffer.from(normalized, "base64");
}

function signJwt(payload, options = {}) {
  const now = Math.floor(Date.now() / 1000);
  const completePayload = {
    ...payload,
    iat: now,
    exp: now + (options.expiresInSeconds || jwtExpirySeconds),
  };

  const headerSegment = base64UrlEncode(
    JSON.stringify({ alg: "HS256", typ: "JWT" })
  );
  const payloadSegment = base64UrlEncode(JSON.stringify(completePayload));
  const unsignedToken = `${headerSegment}.${payloadSegment}`;
  const signature = createHmac("sha256", options.secret || jwtSecret)
    .update(unsignedToken)
    .digest();

  return `${unsignedToken}.${base64UrlEncode(signature)}`;
}

function verifyJwt(token, secret = jwtSecret) {
  const [headerSegment, payloadSegment, signatureSegment] = String(
    token || ""
  ).split(".");

  if (!headerSegment || !payloadSegment || !signatureSegment) {
    throw createError(401, "Authentication token is malformed.");
  }

  const expectedSignature = createHmac("sha256", secret)
    .update(`${headerSegment}.${payloadSegment}`)
    .digest();
  const actualSignature = base64UrlDecode(signatureSegment);

  if (
    expectedSignature.length !== actualSignature.length ||
    !timingSafeEqual(expectedSignature, actualSignature)
  ) {
    throw createError(401, "Authentication token is invalid.");
  }

  const payload = JSON.parse(base64UrlDecode(payloadSegment).toString("utf8"));

  if (payload.exp && Math.floor(Date.now() / 1000) >= payload.exp) {
    throw createError(401, "Authentication token has expired.");
  }

  return payload;
}

function hashPassword(password) {
  const salt = randomBytes(16).toString("hex");
  const hash = scryptSync(password, salt, 64).toString("hex");
  return `scrypt$${salt}$${hash}`;
}

function verifyPassword(password, storedHash) {
  const [algorithm, salt, hash] = String(storedHash || "").split("$");
  if (algorithm !== "scrypt" || !salt || !hash) {
    return false;
  }

  const derivedHash = scryptSync(password, salt, 64);
  const storedBuffer = Buffer.from(hash, "hex");

  return (
    storedBuffer.length === derivedHash.length &&
    timingSafeEqual(storedBuffer, derivedHash)
  );
}

function issueAuthToken(user) {
  return signJwt({
    sub: user.id,
    email: user.email,
    name: user.name,
  });
}

function createSha256(input) {
  return createHash("sha256")
    .update(String(input || ""))
    .digest("hex");
}

module.exports = {
  createSha256,
  hashPassword,
  issueAuthToken,
  signJwt,
  verifyJwt,
  verifyPassword,
};

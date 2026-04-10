const { verifyJwt } = require("../lib/auth");
const { sendError } = require("../lib/http");
const { getUserById } = require("../services/user-service");

function extractBearerToken(req) {
  const authorization = String(req.headers.authorization || "");
  const [, token] = authorization.match(/^Bearer\s+(.+)$/i) || [];
  return token || null;
}

async function hydrateRequestAuth(req, { required }) {
  const token = extractBearerToken(req);

  if (!token) {
    if (required) {
      const error = new Error("Authentication required.");
      error.status = 401;
      throw error;
    }

    req.auth = null;
    req.user = null;
    return;
  }

  const payload = verifyJwt(token);
  const user = await getUserById(payload.sub);

  if (!user) {
    const error = new Error("Authentication token is no longer valid.");
    error.status = 401;
    throw error;
  }

  req.auth = payload;
  req.user = user;
}

async function authenticateRequest(req, res, next) {
  try {
    await hydrateRequestAuth(req, { required: true });
    next();
  } catch (error) {
    return sendError(res, error.status || 401, error.message);
  }
}

async function optionallyAuthenticateRequest(req, res, next) {
  try {
    await hydrateRequestAuth(req, { required: false });
    next();
  } catch (error) {
    return sendError(res, error.status || 401, error.message);
  }
}

module.exports = {
  authenticateRequest,
  optionallyAuthenticateRequest,
};

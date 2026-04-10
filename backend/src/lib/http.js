function createError(status, message, details) {
  const error = new Error(message);
  error.status = status;
  error.details = details;
  return error;
}

function ensure(condition, status, message, details) {
  if (!condition) {
    throw createError(status, message, details);
  }
}

function asyncHandler(handler) {
  return (req, res, next) => {
    Promise.resolve(handler(req, res, next)).catch(next);
  };
}

function sendSuccess(res, data, status = 200) {
  res.status(status).json({ success: true, data });
}

function sendError(res, status, message, details) {
  res.status(status).json({
    success: false,
    error: message,
    details: details || undefined,
  });
}

module.exports = {
  asyncHandler,
  createError,
  ensure,
  sendError,
  sendSuccess,
};

const express = require("express");
const multer = require("multer");
const { randomUUID } = require("crypto");

const {
  frontendOrigins,
  uploadDir,
  uploadMaxFileSizeBytes,
  uploadMaxFileSizeMb,
} = require("./config");
const {
  authenticateRequest,
  optionallyAuthenticateRequest,
} = require("./middleware/authenticate");
const {
  asyncHandler,
  createError,
  sendError,
  sendSuccess,
} = require("./lib/http");
const {
  HYBRID_ANALYSIS_UPLOAD_ERROR_MESSAGE,
  assertHybridAnalysisUpload,
  hasHybridAnalysisSupportedExtension,
} = require("./lib/hybrid-analysis-upload");
const { buildDashboard } = require("./services/dashboard-service");
const {
  cleanupUploadedFile,
} = require("./services/file-analysis-service");
const { enforceGuestTrialLimit } = require("./services/guest-trial-service");
const {
  createGuestCompletedUrlScan,
  createGuestQueuedFileScan,
  createQueuedFileScan,
  createScanRecord,
  getGuestTrialScan,
  getScanForUser,
  listScansForUser,
} = require("./services/scan-service");
const { analyzeUrl } = require("./services/url-analysis-service");
const { getUserById, loginUser, registerUser } = require("./services/user-service");
const { enqueueFileScan } = require("./services/file-scan-queue-service");

function applyCors(req, res, next) {
  const origin = req.headers.origin;

  if (origin && frontendOrigins.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
  }

  res.setHeader(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization, X-Trial-Access-Token"
  );
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");

  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }

  next();
}

function applySecurityHeaders(req, res, next) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "same-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  next();
}

const storage = multer.diskStorage({
  destination: uploadDir,
  filename: (_, file, callback) => {
    callback(null, `${randomUUID()}-${file.originalname}`);
  },
});

const upload = multer({
  storage,
  fileFilter: (_, file, callback) => {
    if (!hasHybridAnalysisSupportedExtension(file.originalname)) {
      return callback(createError(400, HYBRID_ANALYSIS_UPLOAD_ERROR_MESSAGE));
    }

    callback(null, true);
  },
  limits: {
    fileSize: uploadMaxFileSizeBytes,
  },
});

async function enforceGuestTrialBeforeProcessing(req, res, next) {
  try {
    if (req.user) {
      req.guestTrialIpHash = null;
      return next();
    }

    req.guestTrialIpHash = await enforceGuestTrialLimit(req);
    next();
  } catch (error) {
    return sendError(res, error.status || 429, error.message, error.details);
  }
}

function createApp() {
  const app = express();
  app.set("trust proxy", true);

  app.use(applyCors);
  app.use(applySecurityHeaders);
  app.use(express.json({ limit: "1mb" }));

  app.get("/api/health", (req, res) => {
    sendSuccess(res, { status: "ok" });
  });

  app.post(
    "/api/auth/register",
    asyncHandler(async (req, res) => {
      const result = await registerUser(req.body || {});
      sendSuccess(res, result, 201);
    })
  );

  app.post(
    "/api/auth/login",
    asyncHandler(async (req, res) => {
      const result = await loginUser(req.body || {});
      sendSuccess(res, result);
    })
  );

  app.get(
    "/api/auth/me",
    authenticateRequest,
    asyncHandler(async (req, res) => {
      const user = await getUserById(req.user.id);
      if (!user) {
        throw createError(401, "Authentication token is no longer valid.");
      }

      sendSuccess(res, { user });
    })
  );

  app.post(
    "/api/analyze/url",
    optionallyAuthenticateRequest,
    enforceGuestTrialBeforeProcessing,
    asyncHandler(async (req, res) => {
      if (!req.user) {
        const analysis = await analyzeUrl(req.body?.url);
        const { scan, trialAccessToken } = await createGuestCompletedUrlScan({
          guestIpHash: req.guestTrialIpHash,
          analysis,
        });

        return sendSuccess(
          res,
          {
            scan,
            trial: {
              isGuestTrial: true,
              accessToken: trialAccessToken,
            },
          },
          201
        );
      }

      const analysis = await analyzeUrl(req.body?.url);
      const scan = await createScanRecord({
        userId: req.user.id,
        type: "url",
        status: "completed",
        category: "Phishing URL Analysis",
        title: analysis.hostname,
        target: analysis.normalized_url,
        verdict: analysis.ai_analysis.verdict,
        confidence: analysis.ai_analysis.confidence,
        summary: analysis.ai_analysis.summary,
        details: analysis,
        startedAt: new Date(),
        completedAt: new Date(),
      });

      sendSuccess(res, { scan }, 201);
    })
  );

  const handleFileAnalysis = async (req, res) => {
    if (!req.file) {
      throw createError(400, "No file uploaded.");
    }

    try {
      await assertHybridAnalysisUpload(req.file);

      if (!req.user) {
        const { scan, trialAccessToken } = await createGuestQueuedFileScan({
          file: req.file,
          guestIpHash: req.guestTrialIpHash,
        });

        enqueueFileScan(scan.id);
        return sendSuccess(
          res,
          {
            scan,
            trial: {
              isGuestTrial: true,
              accessToken: trialAccessToken,
            },
          },
          202
        );
      }

      const scan = await createQueuedFileScan({
        userId: req.user.id,
        file: req.file,
      });

      enqueueFileScan(scan.id);
      sendSuccess(res, { scan }, 202);
    } catch (error) {
      await cleanupUploadedFile(req.file?.path);
      throw error;
    }
  };

  app.post(
    "/api/analyze/file",
    optionallyAuthenticateRequest,
    enforceGuestTrialBeforeProcessing,
    upload.single("file"),
    asyncHandler(handleFileAnalysis)
  );

  app.post(
    "/run",
    authenticateRequest,
    upload.single("file"),
    asyncHandler(handleFileAnalysis)
  );

  app.get(
    "/api/trial/scans/:scanId",
    asyncHandler(async (req, res) => {
      const accessToken =
        String(req.query.token || "").trim() ||
        String(req.headers["x-trial-access-token"] || "").trim();

      if (!accessToken) {
        throw createError(401, "Trial access token is required.");
      }

      const scan = await getGuestTrialScan(req.params.scanId, accessToken);

      if (!scan) {
        throw createError(404, "Trial scan not found.");
      }

      sendSuccess(res, { scan });
    })
  );

  app.get(
    "/api/dashboard/summary",
    authenticateRequest,
    asyncHandler(async (req, res) => {
      const dashboard = await buildDashboard(req.user.id);
      sendSuccess(res, { dashboard });
    })
  );

  app.get(
    "/api/scans",
    authenticateRequest,
    asyncHandler(async (req, res) => {
      const limit = Math.min(Number(req.query.limit) || 25, 100);
      const scans = await listScansForUser(req.user.id, limit);
      sendSuccess(res, { scans });
    })
  );

  app.get(
    "/api/scans/:scanId",
    authenticateRequest,
    asyncHandler(async (req, res) => {
      const scan = await getScanForUser(req.user.id, req.params.scanId);

      if (!scan) {
        throw createError(404, "Scan not found.");
      }

      sendSuccess(res, { scan });
    })
  );

  app.use((req, res) => {
    sendError(res, 404, "Route not found.");
  });

  app.use((error, req, res, next) => {
    if (error instanceof multer.MulterError) {
      if (error.code === "LIMIT_FILE_SIZE") {
        return sendError(
          res,
          400,
          `Uploaded file exceeds the ${uploadMaxFileSizeMb} MB limit for this deployment.`
        );
      }

      return sendError(res, 400, error.message);
    }

    return sendError(
      res,
      error.status || 500,
      error.message || "Internal server error.",
      error.details
    );
  });

  return app;
}

module.exports = { createApp };

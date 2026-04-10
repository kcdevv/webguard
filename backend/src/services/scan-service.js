const mongoose = require("mongoose");
const { randomBytes } = require("crypto");

const { createSha256 } = require("../lib/auth");
const { createError } = require("../lib/http");
const { ScanModel } = require("../models/scan-model");

const ACTIVE_FILE_SCAN_STATUSES = ["queued", "processing"];
const TERMINAL_FILE_SCAN_STATUSES = ["completed", "failed"];

function toIsoString(value) {
  return value ? new Date(value).toISOString() : null;
}

function serializeUploadedFile(uploadedFile) {
  if (!uploadedFile) {
    return null;
  }

  return {
    originalName: uploadedFile.originalName || null,
    storedName: uploadedFile.storedName || null,
    size: Number(uploadedFile.size) || 0,
    deletedAt: toIsoString(uploadedFile.deletedAt),
    isDeleted: Boolean(uploadedFile.deletedAt),
  };
}

function serializeScanSummary(scan) {
  return {
    id:
      typeof scan.id === "string"
        ? scan.id
        : scan._id && typeof scan._id.toString === "function"
          ? scan._id.toString()
          : null,
    type: scan.type,
    status: scan.status,
    category: scan.category,
    title: scan.title,
    target: scan.target,
    verdict: scan.verdict || null,
    confidence: Number.isFinite(Number(scan.confidence)) ? Number(scan.confidence) : 0,
    summary: scan.summary || "",
    error: scan.error || null,
    createdAt: toIsoString(scan.createdAt),
    updatedAt: toIsoString(scan.updatedAt),
    startedAt: toIsoString(scan.startedAt),
    completedAt: toIsoString(scan.completedAt),
    uploadedFile: serializeUploadedFile(scan.uploadedFile),
  };
}

function serializeScanDetail(scan) {
  return {
    ...serializeScanSummary(scan),
    details: scan.details || null,
  };
}

function ensureObjectId(value, message) {
  if (!mongoose.isValidObjectId(value)) {
    throw createError(400, message);
  }

  return new mongoose.Types.ObjectId(value);
}

function createTrialAccessToken() {
  return randomBytes(24).toString("hex");
}

async function createScanRecord({
  ownerKind = "user",
  userId,
  guestIpHash = null,
  trialAccessToken = null,
  type,
  status = "completed",
  category,
  title,
  target,
  verdict = null,
  confidence = 0,
  summary = "",
  error = null,
  details = null,
  uploadedFile = null,
  startedAt = null,
  completedAt = null,
}) {
  const scanPayload = {
    ownerKind,
    guestIpHash,
    trialAccessHash: trialAccessToken ? createSha256(trialAccessToken) : null,
    type,
    status,
    category,
    title,
    target,
    verdict,
    confidence,
    summary,
    error,
    details,
    uploadedFile,
    startedAt,
    completedAt,
  };

  if (ownerKind === "user") {
    scanPayload.userId = ensureObjectId(userId, "Invalid user reference.");
  } else {
    scanPayload.userId = null;
  }

  const scan = await ScanModel.create({
    ...scanPayload,
  });

  return serializeScanDetail(scan);
}

async function createQueuedFileScan({ userId, file }) {
  return createScanRecord({
    ownerKind: "user",
    userId,
    type: "file",
    status: "queued",
    category: "Sandbox File Analysis",
    title: file.originalname,
    target: file.originalname,
    summary:
      "File queued for analysis. WebGuard will try Hybrid Analysis first, then fall back to extracted archive inspection for ZIP files or the local Docker sandbox for EXE files only if Hybrid Analysis fails.",
    uploadedFile: {
      originalName: file.originalname,
      storedName: file.filename,
      path: file.path,
      size: file.size,
    },
  });
}

async function createGuestQueuedFileScan({ file, guestIpHash }) {
  const trialAccessToken = createTrialAccessToken();
  const scan = await createScanRecord({
    ownerKind: "guest",
    guestIpHash,
    trialAccessToken,
    type: "file",
    status: "queued",
    category: "Guest Trial File Analysis",
    title: file.originalname,
    target: file.originalname,
    summary:
      "Guest file trial queued for analysis. WebGuard will try Hybrid Analysis first, then fall back to extracted archive inspection for ZIP files or the local Docker sandbox for EXE files only if Hybrid Analysis fails.",
    uploadedFile: {
      originalName: file.originalname,
      storedName: file.filename,
      path: file.path,
      size: file.size,
    },
  });

  return {
    scan,
    trialAccessToken,
  };
}

async function createGuestCompletedUrlScan({ guestIpHash, analysis }) {
  const trialAccessToken = createTrialAccessToken();
  const scan = await createScanRecord({
    ownerKind: "guest",
    guestIpHash,
    trialAccessToken,
    type: "url",
    status: "completed",
    category: "Guest Trial URL Analysis",
    title: analysis.hostname,
    target: analysis.normalized_url,
    verdict: analysis.ai_analysis.verdict,
    confidence: analysis.ai_analysis.confidence,
    summary: analysis.ai_analysis.summary,
    details: analysis,
    startedAt: new Date(),
    completedAt: new Date(),
  });

  return {
    scan,
    trialAccessToken,
  };
}

async function updateScanStatus(scanId, payload) {
  if (!mongoose.isValidObjectId(scanId)) {
    return null;
  }

  const update = {
    ...payload,
  };

  if (Object.prototype.hasOwnProperty.call(update, "uploadedFile")) {
    delete update.uploadedFile;
  }

  const scan = await ScanModel.findByIdAndUpdate(scanId, update, {
    new: true,
  });

  return scan ? serializeScanDetail(scan) : null;
}

async function markScanProcessing(scanId) {
  return updateScanStatus(scanId, {
    status: "processing",
    startedAt: new Date(),
    summary: "File analysis is in progress. WebGuard is collecting the best available runtime or archive evidence before Gemini assigns the verdict.",
    error: null,
  });
}

async function completeFileScan(scanId, analysis) {
  return updateScanStatus(scanId, {
    status: "completed",
    verdict: analysis.ai_analysis?.verdict || "Inconclusive",
    confidence: Number(analysis.ai_analysis?.confidence) || 0,
    summary:
      analysis.ai_analysis?.summary ||
      "File analysis completed and behavior evidence is available.",
    error: null,
    details: analysis,
    completedAt: new Date(),
  });
}

async function failFileScan(scanId, error) {
  return updateScanStatus(scanId, {
    status: "failed",
    verdict: "Inconclusive",
    confidence: 0,
    summary: "File analysis did not complete successfully.",
    error: error ? String(error.message || error) : "Unknown analysis failure.",
    completedAt: new Date(),
  });
}

async function markUploadedFileDeleted(scanId) {
  if (!mongoose.isValidObjectId(scanId)) {
    return null;
  }

  const scan = await ScanModel.findByIdAndUpdate(
    scanId,
    {
      $set: {
        "uploadedFile.path": null,
        "uploadedFile.deletedAt": new Date(),
      },
    },
    { new: true }
  );

  return scan ? serializeScanDetail(scan) : null;
}

async function listRawScansForUser(userId) {
  if (!mongoose.isValidObjectId(userId)) {
    return [];
  }

  return ScanModel.find({ userId })
    .sort({ createdAt: -1 })
    .lean();
}

async function listScansForUser(userId, limit = 25) {
  const scans = await listRawScansForUser(userId);
  return scans.slice(0, limit).map(serializeScanSummary);
}

async function getScanForUser(userId, scanId) {
  if (!mongoose.isValidObjectId(userId) || !mongoose.isValidObjectId(scanId)) {
    return null;
  }

  const scan = await ScanModel.findOne({
    _id: scanId,
    userId,
  }).lean();

  return scan ? serializeScanDetail(scan) : null;
}

async function getScanById(scanId) {
  if (!mongoose.isValidObjectId(scanId)) {
    return null;
  }

  return ScanModel.findById(scanId).lean();
}

async function getGuestTrialScan(scanId, trialAccessToken) {
  if (!mongoose.isValidObjectId(scanId) || !trialAccessToken) {
    return null;
  }

  const scan = await ScanModel.findOne({
    _id: scanId,
    ownerKind: "guest",
    trialAccessHash: createSha256(trialAccessToken),
  }).lean();

  return scan ? serializeScanDetail(scan) : null;
}

async function hasGuestTrialUsage(guestIpHash) {
  if (!guestIpHash) {
    return false;
  }

  const count = await ScanModel.countDocuments({
    ownerKind: "guest",
    guestIpHash,
  });

  return count > 0;
}

async function listPendingFileScans() {
  return ScanModel.find({
    type: "file",
    status: { $in: ACTIVE_FILE_SCAN_STATUSES },
  })
    .sort({ createdAt: 1 })
    .lean();
}

async function listScansWithUploadArtifacts(statuses = ACTIVE_FILE_SCAN_STATUSES) {
  return ScanModel.find({
    type: "file",
    status: { $in: statuses },
    "uploadedFile.path": { $exists: true, $ne: null },
  }).lean();
}

module.exports = {
  ACTIVE_FILE_SCAN_STATUSES,
  TERMINAL_FILE_SCAN_STATUSES,
  completeFileScan,
  createScanRecord,
  createGuestCompletedUrlScan,
  createGuestQueuedFileScan,
  createQueuedFileScan,
  failFileScan,
  getGuestTrialScan,
  getScanForUser,
  getScanById,
  hasGuestTrialUsage,
  listRawScansForUser,
  listScansForUser,
  listPendingFileScans,
  listScansWithUploadArtifacts,
  markScanProcessing,
  markUploadedFileDeleted,
  serializeScanSummary,
};

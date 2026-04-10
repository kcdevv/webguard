const fs = require("fs/promises");
const path = require("path");

const { uploadDir } = require("../config");
const { analyzeUploadedFile, cleanupUploadedFile } = require("./file-analysis-service");
const {
  ACTIVE_FILE_SCAN_STATUSES,
  TERMINAL_FILE_SCAN_STATUSES,
  completeFileScan,
  failFileScan,
  getScanById,
  listPendingFileScans,
  listScansWithUploadArtifacts,
  markScanProcessing,
  markUploadedFileDeleted,
} = require("./scan-service");

const pendingScanIds = [];
const pendingScanIdSet = new Set();
let workerPromise = null;

function getUploadPath(scan) {
  const storedPath = scan?.uploadedFile?.path;
  return typeof storedPath === "string" && storedPath.trim() ? storedPath : null;
}

function scheduleWorker() {
  if (workerPromise) {
    return;
  }

  workerPromise = drainQueue().finally(() => {
    workerPromise = null;

    if (pendingScanIds.length > 0) {
      scheduleWorker();
    }
  });
}

function enqueueFileScan(scanId) {
  const normalizedScanId = String(scanId || "").trim();
  if (!normalizedScanId || pendingScanIdSet.has(normalizedScanId)) {
    return false;
  }

  pendingScanIds.push(normalizedScanId);
  pendingScanIdSet.add(normalizedScanId);
  scheduleWorker();
  return true;
}

async function drainQueue() {
  while (pendingScanIds.length > 0) {
    const scanId = pendingScanIds.shift();
    pendingScanIdSet.delete(scanId);
    await processFileScan(scanId);
  }
}

async function deleteUploadAndRecord(scanId, filePath) {
  if (!filePath) {
    return;
  }

  await cleanupUploadedFile(filePath);
  await markUploadedFileDeleted(scanId);
}

async function processFileScan(scanId) {
  const scan = await getScanById(scanId);
  if (!scan || scan.type !== "file") {
    return;
  }

  if (!ACTIVE_FILE_SCAN_STATUSES.includes(scan.status)) {
    return;
  }

  const filePath = getUploadPath(scan);

  if (!filePath) {
    await failFileScan(scanId, "The uploaded file is no longer available for analysis.");
    return;
  }

  await markScanProcessing(scanId);

  try {
    await fs.access(filePath);

    const analysis = await analyzeUploadedFile({
      path: filePath,
      filename: scan.uploadedFile?.storedName || path.basename(filePath),
      originalname: scan.uploadedFile?.originalName || scan.title,
      size: Number(scan.uploadedFile?.size) || 0,
    });

    await completeFileScan(scanId, analysis);
  } catch (error) {
    await failFileScan(scanId, error);
  } finally {
    await deleteUploadAndRecord(scanId, filePath);
  }
}

async function cleanupTerminalScanUploads() {
  const terminalScans = await listScansWithUploadArtifacts(TERMINAL_FILE_SCAN_STATUSES);

  for (const scan of terminalScans) {
    await deleteUploadAndRecord(scan._id.toString(), getUploadPath(scan));
  }
}

async function cleanupOrphanedUploads() {
  const activeScans = await listScansWithUploadArtifacts(ACTIVE_FILE_SCAN_STATUSES);
  const referencedFiles = new Set(
    activeScans
      .map(scan => getUploadPath(scan))
      .filter(Boolean)
      .map(filePath => path.basename(filePath))
  );

  let uploadEntries = [];

  try {
    uploadEntries = await fs.readdir(uploadDir, { withFileTypes: true });
  } catch {
    return;
  }

  for (const entry of uploadEntries) {
    if (!entry.isFile()) {
      continue;
    }

    if (referencedFiles.has(entry.name)) {
      continue;
    }

    await cleanupUploadedFile(path.join(uploadDir, entry.name));
  }
}

async function bootstrapFileScanQueue() {
  await cleanupTerminalScanUploads();
  await cleanupOrphanedUploads();

  const pendingScans = await listPendingFileScans();
  for (const scan of pendingScans) {
    enqueueFileScan(scan._id.toString());
  }
}

module.exports = {
  bootstrapFileScanQueue,
  enqueueFileScan,
};

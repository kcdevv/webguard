const ZIP_MIME_TYPES = new Set([
  "application/zip",
  "application/x-zip",
  "application/x-zip-compressed",
  "application/zip-compressed",
  "multipart/x-zip",
]);

export const HYBRID_ANALYSIS_ACCEPT =
  ".exe,.zip,application/octet-stream,application/zip,application/x-zip-compressed";
export const HYBRID_ANALYSIS_MAX_FILE_SIZE_MB =
  Number(process.env.NEXT_PUBLIC_UPLOAD_MAX_FILE_SIZE_MB) || 100;
export const HYBRID_ANALYSIS_UPLOAD_ERROR_MESSAGE =
  "Only .exe and .zip files are allowed for Hybrid Analysis.";
export const HYBRID_ANALYSIS_ZIP_CONTENT_ERROR_MESSAGE =
  "This file does not look like a real .zip archive. Please choose the original archive.";
export const HYBRID_ANALYSIS_FILE_SIZE_ERROR_MESSAGE = `Files larger than ${HYBRID_ANALYSIS_MAX_FILE_SIZE_MB} MB are not supported by this WebGuard deployment.`;

export function validateHybridAnalysisUploadSelection(file) {
  if (!file) {
    return "";
  }

  if (Number(file.size) > HYBRID_ANALYSIS_MAX_FILE_SIZE_MB * 1024 * 1024) {
    return HYBRID_ANALYSIS_FILE_SIZE_ERROR_MESSAGE;
  }

  const fileName = String(file.name || "").trim().toLowerCase();
  if (fileName.endsWith(".exe")) {
    return "";
  }

  if (!fileName.endsWith(".zip")) {
    return HYBRID_ANALYSIS_UPLOAD_ERROR_MESSAGE;
  }

  const mimeType = String(file.type || "").trim().toLowerCase();
  if (
    mimeType &&
    mimeType !== "application/octet-stream" &&
    !ZIP_MIME_TYPES.has(mimeType)
  ) {
    return HYBRID_ANALYSIS_ZIP_CONTENT_ERROR_MESSAGE;
  }

  return "";
}

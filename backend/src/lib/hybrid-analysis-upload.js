const path = require("path");

const { createError } = require("./http");

const HYBRID_ANALYSIS_UPLOAD_ERROR_MESSAGE =
  "Only .exe and .zip files are allowed for Hybrid Analysis.";

function getUploadExtension(filename) {
  return path.extname(String(filename || "")).toLowerCase();
}

function hasHybridAnalysisSupportedExtension(filename) {
  const extension = getUploadExtension(filename);
  return extension === ".exe" || extension === ".zip";
}

async function assertHybridAnalysisUpload(file) {
  const extension = getUploadExtension(file?.originalname);

  if (extension === ".exe" || extension === ".zip") {
    return extension;
  }

  throw createError(400, HYBRID_ANALYSIS_UPLOAD_ERROR_MESSAGE);
}

async function prepareHybridAnalysisSubmission(file) {
  const uploadedFileType = await assertHybridAnalysisUpload(file);

  return {
    uploadedFileType,
    submissionFile: file,
    submissionName: file.originalname || path.basename(file.path),
    extractedFromArchive: false,
    extractedEntryName: null,
    cleanup: async () => {},
    preparationWarning: "",
  };
}

module.exports = {
  HYBRID_ANALYSIS_UPLOAD_ERROR_MESSAGE,
  assertHybridAnalysisUpload,
  getUploadExtension,
  hasHybridAnalysisSupportedExtension,
  prepareHybridAnalysisSubmission,
};

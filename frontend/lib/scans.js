export const ACTIVE_SCAN_STATUSES = new Set(["queued", "processing"]);

export function isActiveScan(scan) {
  return ACTIVE_SCAN_STATUSES.has(String(scan?.status || "").toLowerCase());
}

export function formatScanStatus(status) {
  const normalizedStatus = String(status || "").toLowerCase();

  if (normalizedStatus === "queued") return "Queued";
  if (normalizedStatus === "processing") return "Processing";
  if (normalizedStatus === "completed") return "Completed";
  if (normalizedStatus === "failed") return "Failed";
  return "Unknown";
}

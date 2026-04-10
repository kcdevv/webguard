"use client";

import { formatScanStatus } from "@/lib/scans";

const STATUS_CLASSES = {
  queued: "badge badge-neutral",
  processing: "badge badge-info",
  completed: "badge badge-safe",
  failed: "badge badge-danger",
};

export function StatusBadge({ status }) {
  const normalizedStatus = String(status || "").toLowerCase();

  return (
    <span className={STATUS_CLASSES[normalizedStatus] || "badge badge-neutral"}>
      {formatScanStatus(normalizedStatus)}
    </span>
  );
}

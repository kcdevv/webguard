"use client";

const VERDICT_CLASSES = {
  Safe: "badge badge-safe",
  Malicious: "badge badge-danger",
  Risky: "badge badge-warn",
  Suspicious: "badge badge-warn",
  "Likely Benign": "badge badge-safe",
  Inconclusive: "badge badge-neutral",
};

export function RiskBadge({ verdict }) {
  return (
    <span className={VERDICT_CLASSES[verdict] || "badge badge-neutral"}>
      {verdict || "Unknown"}
    </span>
  );
}

"use client";

import Link from "next/link";

import { RiskBadge } from "@/components/risk-badge";
import { StatusBadge } from "@/components/status-badge";

const createdAtFormatter = new Intl.DateTimeFormat("en-US", {
  dateStyle: "medium",
});

function formatCreatedAt(value) {
  if (!value) {
    return "--";
  }

  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "--" : createdAtFormatter.format(date);
}

export function ScanTable({ scans, showHeader = true }) {
  return (
    <section className="panel panel-section scan-table-panel">
      {showHeader ? (
        <div className="section-head">
          <h3>Recent investigations</h3>
        </div>
      ) : null}

      {(scans || []).length === 0 ? (
        <p className="muted">No scan history yet.</p>
      ) : (
        <div className="table-wrap">
          <table className="scan-table">
            <thead>
              <tr>
                <th className="scan-col-target">Target</th>
                <th className="scan-col-category">Category</th>
                <th className="scan-col-status">Status</th>
                <th className="scan-col-verdict">Verdict</th>
                <th className="scan-col-confidence">Confidence</th>
                <th className="scan-col-created">Created</th>
                <th className="scan-col-action" aria-label="Details" />
              </tr>
            </thead>
            <tbody>
              {scans.map(scan => (
                <tr key={scan.id}>
                  <td className="scan-col-target scan-cell-target">
                    <strong title={scan.title}>{scan.title}</strong>
                    <p className="table-subtle" title={scan.target}>
                      {scan.target}
                    </p>
                  </td>
                  <td className="scan-col-category">{scan.category}</td>
                  <td className="scan-col-status">
                    <StatusBadge status={scan.status} />
                  </td>
                  <td className="scan-col-verdict">
                    {scan.status === "completed" && scan.verdict ? (
                      <RiskBadge verdict={scan.verdict} />
                    ) : scan.status === "failed" ? (
                      <span className="muted">Unavailable</span>
                    ) : (
                      <span className="muted">Pending</span>
                    )}
                  </td>
                  <td className="scan-col-confidence">
                    {scan.status === "completed" ? `${scan.confidence}%` : "--"}
                  </td>
                  <td className="scan-col-created">
                    {formatCreatedAt(scan.createdAt)}
                  </td>
                  <td className="scan-col-action">
                    <Link
                      href={`/dashboard/scan/${scan.id}`}
                      className="inline-link table-action-link"
                    >
                      View
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

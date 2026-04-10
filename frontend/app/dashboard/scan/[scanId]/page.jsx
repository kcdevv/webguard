"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";

import { AppShell } from "@/components/app-shell";
import { LoadingPanel } from "@/components/loading-panel";
import { RiskBadge } from "@/components/risk-badge";
import { StatusBadge } from "@/components/status-badge";
import { useAuth } from "@/components/auth-provider";
import { apiRequest } from "@/lib/api";
import { isActiveScan } from "@/lib/scans";

function DetailList({ title, items }) {
  return (
    <section className="panel panel-section">
      <div className="section-head">
        <h3>{title}</h3>
      </div>
      <ul className="detail-list">
        {(items || []).length === 0 ? (
          <li className="muted">No entries.</li>
        ) : (
          items.map((item, index) => <li key={`${item}-${index}`}>{item}</li>)
        )}
      </ul>
    </section>
  );
}

function MetaCard({ label, value }) {
  return (
    <article className="panel meta-card">
      <span>{label}</span>
      <strong>{value}</strong>
    </article>
  );
}

function EvidenceBlock({ title, value, emptyLabel }) {
  return (
    <section className="panel panel-section">
      <div className="section-head">
        <h3>{title}</h3>
      </div>
      {value ? <pre className="evidence-block">{value}</pre> : <p className="muted">{emptyLabel}</p>}
    </section>
  );
}

function formatTimestamp(value, fallback = "Pending") {
  return value ? new Date(value).toLocaleString() : fallback;
}

function formatIndicatorLabel(key) {
  return String(key || "")
    .replace(/_/g, " ")
    .replace(/\b\w/g, match => match.toUpperCase())
    .replace(/\bIp\b/g, "IP")
    .replace(/\bUrl\b/g, "URL")
    .replace(/\bHttps\b/g, "HTTPS");
}

function formatIndicatorValue(key, value) {
  if (Array.isArray(value)) {
    return value.length > 0 ? value.join(", ") : "None";
  }

  if (typeof value === "boolean") {
    return value ? "Yes" : "No";
  }

  if (value === null || typeof value === "undefined") {
    return "None";
  }

  if (typeof value === "object") {
    if (key === "official_brand_domain") {
      return value.brand && value.officialDomain
        ? `${value.brand} (${value.officialDomain})`
        : "None";
    }

    if (key === "brand_impersonation") {
      return value.brand
        ? `${value.brand} (${value.observedRootDomain || "unverified domain"})`
        : "None";
    }

    return Object.keys(value).length > 0 ? JSON.stringify(value) : "None";
  }

  const text = String(value).trim();
  return text ? text : "None";
}

function formatTargetExecution(target) {
  if (!target) {
    return "Unknown target";
  }

  const parts = [target.label || "unknown"];

  if (typeof target.pid === "number" && Number.isFinite(target.pid)) {
    parts.push(`PID ${target.pid}`);
  }

  if (target.command_line) {
    parts.push(target.command_line);
  }

  if (typeof target.exit_code === "number" && Number.isFinite(target.exit_code)) {
    parts.push(`exit ${target.exit_code}`);
  }

  if (target.timed_out) {
    parts.push("timed out");
  } else if (target.nonzero_exit) {
    parts.push("non-zero exit");
  } else {
    parts.push("completed");
  }

  return parts.join(" - ");
}

export default function ScanDetailPage() {
  const params = useParams();
  const router = useRouter();
  const { status, token } = useAuth();
  const [scan, setScan] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    if (status === "guest") {
      router.replace("/login");
    }
  }, [router, status]);

  useEffect(() => {
    if (status !== "authenticated" || !token || !params.scanId) return;

    let cancelled = false;

    async function loadScan(showLoadingState) {
      if (showLoadingState) {
        setLoading(true);
      }
      try {
        const response = await apiRequest(`/api/scans/${params.scanId}`, { token });
        if (cancelled) return;

        setScan(response.scan);
        setError("");
      } catch (loadError) {
        if (cancelled) return;
        setError(loadError.message);
      } finally {
        if (!cancelled && showLoadingState) {
          setLoading(false);
        }
      }
    }

    loadScan(true);

    return () => {
      cancelled = true;
    };
  }, [params.scanId, status, token]);

  useEffect(() => {
    if (
      status !== "authenticated" ||
      !token ||
      !params.scanId ||
      !isActiveScan(scan)
    ) {
      return undefined;
    }

    let cancelled = false;

    const intervalId = window.setInterval(async () => {
      try {
        const response = await apiRequest(`/api/scans/${params.scanId}`, { token });
        if (cancelled) return;

        setScan(response.scan);
      } catch {}
    }, 4000);

    return () => {
      cancelled = true;
      window.clearInterval(intervalId);
    };
  }, [params.scanId, scan, status, token]);

  if (status === "loading" || loading) {
    return <LoadingPanel label="Loading scan detail..." />;
  }

  if (status !== "authenticated") {
    return null;
  }

  if (error) {
    return (
      <AppShell title="Scan detail" subtitle="Unable to load this investigation.">
        <p className="form-error">{error}</p>
        <Link href="/dashboard" className="inline-link">
          Back to dashboard
        </Link>
      </AppShell>
    );
  }

  const details = scan?.details || {};
  const ai = details.ai_analysis || {};
  const upload = scan?.uploadedFile || null;
  const showCompletedDetails = scan?.status === "completed";
  const showFailedDetails = scan?.status === "failed";
  const executionProvider = details.execution?.provider || "";
  const isHybridAnalysisExecution =
    scan?.type === "file" && executionProvider === "hybrid-analysis";
  const isCuckooExecution = scan?.type === "file" && executionProvider === "cuckoo";
  const isDockerSandboxExecution =
    scan?.type === "file" && executionProvider === "docker-sandbox";
  const isArchivePropertyAnalysis =
    scan?.type === "file" && executionProvider === "archive-properties";
  const usesHostedSandboxReport = isHybridAnalysisExecution || isCuckooExecution;
  const behaviorIndicatorCount =
    details.behavior?.observed_indicator_count ?? details.behavior?.observed_syscall_count ?? 0;
  const apiCallSampleText = (details.behavior?.api_call_samples || []).join("\n");
  const hybridIndicatorText = [
    ...(details.behavior?.mitre_techniques || []),
    ...(details.behavior?.certificate_samples || []),
  ].join("\n");
  const submittedSampleName =
    details.submitted_file_name || upload?.originalName || scan?.title || "N/A";
  const dockerFallbackUsed = Boolean(details.execution?.fallback_used);
  const usesHybridAnalysisVerdict =
    isHybridAnalysisExecution && ai.source === "hybrid-analysis";
  const submissionModeLabel = details.execution?.extracted_from_archive
    ? "Extracted sample"
    : isArchivePropertyAnalysis
      ? "Archive property fallback"
      : isDockerSandboxExecution
        ? dockerFallbackUsed
          ? "Docker sandbox fallback"
          : "Direct to Docker sandbox"
        : "Direct to Hybrid Analysis";
  const evidenceMetricLabel = usesHostedSandboxReport || isArchivePropertyAnalysis
    ? "Observed indicators"
    : "Observed trace signals";

  return (
    <AppShell
      title={scan?.title || "Scan detail"}
      subtitle="Evidence, observed runtime activity, and verdict for a single investigation."
    >
      <div className="detail-topbar">
        <Link href="/dashboard" className="inline-link detail-back-link">
          Back to dashboard
        </Link>
      </div>

      <section className="panel detail-hero">
        <div className="detail-hero-copy">
          <p className="eyebrow">{scan?.category}</p>
          <h2>{scan?.target}</h2>
          <p className="muted">{scan?.summary}</p>
        </div>
        <div className="detail-hero-aside">
          <div className="detail-hero-badges">
            <StatusBadge status={scan?.status} />
            {showCompletedDetails && scan?.verdict ? <RiskBadge verdict={scan.verdict} /> : null}
          </div>
          <div className="detail-hero-facts">
            <article className="detail-hero-fact">
              <span>
                {showCompletedDetails
                  ? usesHybridAnalysisVerdict
                    ? "Verdict confidence"
                    : "Gemini confidence"
                  : "Scan state"}
              </span>
              <strong>
                {showCompletedDetails
                  ? `${scan?.confidence}%`
                  : showFailedDetails
                    ? "Failed"
                    : "Awaiting result"}
              </strong>
            </article>
            <article className="detail-hero-fact">
              <span>Created</span>
              <strong>{formatTimestamp(scan?.createdAt, "Pending")}</strong>
            </article>
            {scan?.type === "file" ? (
              <article className="detail-hero-fact">
                <span>Submitted sample</span>
                <strong>{submittedSampleName}</strong>
              </article>
            ) : null}
            {scan?.type === "file" ? (
              <article className="detail-hero-fact">
                <span>Submission mode</span>
                <strong>{submissionModeLabel}</strong>
              </article>
            ) : null}
          </div>
        </div>
      </section>

      <section className="meta-grid">
        <MetaCard
          label="Scan type"
          value={scan?.type === "file" ? "Sandbox file analysis" : "Phishing URL analysis"}
        />
        <MetaCard label="Created" value={formatTimestamp(scan?.createdAt)} />
        <MetaCard label="Started" value={formatTimestamp(scan?.startedAt)} />
        <MetaCard label="Completed" value={formatTimestamp(scan?.completedAt)} />
      </section>

      {isActiveScan(scan) ? (
        <section className="panel panel-section">
          <div className="section-head">
            <h3>Analysis in progress</h3>
          </div>
          <p className="muted">
            This job is running on the backend. You can leave this page or close the frontend and
            come back later; the completed analysis will appear in your history after it finishes.
          </p>
        </section>
      ) : null}

      {showFailedDetails ? (
        <section className="panel panel-section">
          <div className="section-head">
            <h3>Execution failure</h3>
          </div>
          <p className="form-error">{scan?.error || "The scan failed before a verdict was produced."}</p>
        </section>
      ) : null}

      {scan?.type === "file" ? (
        <section className="panel panel-section">
          <div className="section-head">
            <h3>Upload lifecycle</h3>
          </div>
          <div className="indicator-grid">
            <article className="indicator-card">
              <span>Original file</span>
              <strong>{upload?.originalName || scan?.title}</strong>
            </article>
            <article className="indicator-card">
              <span>Submitted sample</span>
              <strong>{submittedSampleName}</strong>
            </article>
            <article className="indicator-card">
              <span>Uploaded size</span>
              <strong>{upload?.size ? `${Math.round(upload.size / 1024)} KB` : "N/A"}</strong>
            </article>
            <article className="indicator-card">
              <span>Submission mode</span>
              <strong>{submissionModeLabel}</strong>
            </article>
            <article className="indicator-card">
              <span>Stored artifact removed</span>
              <strong>{upload?.isDeleted ? "Yes" : "No"}</strong>
            </article>
            <article className="indicator-card">
              <span>Cleanup time</span>
              <strong>{upload?.deletedAt ? new Date(upload.deletedAt).toLocaleString() : "Pending"}</strong>
            </article>
          </div>
        </section>
      ) : null}

      {scan?.type === "url" ? (
        <section className="meta-grid">
          <MetaCard label="Hostname" value={details.hostname || "N/A"} />
          <MetaCard label="Root domain" value={details.root_domain || "N/A"} />
          <MetaCard label="Protocol" value={details.protocol || "N/A"} />
          <MetaCard label="Normalized URL" value={details.normalized_url || scan?.target || "N/A"} />
        </section>
      ) : null}

      {showCompletedDetails ? (
        <>
          <section className="overview-grid">
          <section className="panel panel-section analysis-panel">
              <div className="section-head">
                <h3>{usesHybridAnalysisVerdict ? "Hybrid Analysis verdict" : "Gemini analysis"}</h3>
              </div>
              {scan?.type === "file" ? (
                <p className="muted">
                  {usesHybridAnalysisVerdict
                    ? "This final verdict comes directly from the completed Hybrid Analysis report. Gemini is only used for fallback archive or Docker paths."
                    : isHybridAnalysisExecution
                    ? "Gemini assigns the verdict and confidence from the observed behavior in the Hybrid Analysis report. Hybrid Analysis telemetry is shown separately and is not copied as the final verdict."
                    : isCuckooExecution
                    ? "This interpretation is based on behavior captured by the Cuckoo sandbox report."
                    : isArchivePropertyAnalysis
                    ? "This interpretation is based on extracted archive contents and file properties because no dynamic execution path produced a usable report."
                    : isDockerSandboxExecution
                    ? dockerFallbackUsed
                      ? "This interpretation is based on Docker sandbox logs collected after Hybrid Analysis failed to complete the sample."
                      : "This interpretation is based on the direct Docker sandbox execution path used for EXE samples."
                    : "This interpretation is based on behavior captured while the file ran inside the sandbox."}
                </p>
              ) : null}
              <p>{ai.summary}</p>
              <p className="muted">{ai.analysis}</p>
              <p className="muted">Limitations: {ai.limitations}</p>
            </section>

            {details.recommendations?.length ? (
              <DetailList title="Recommendations" items={details.recommendations} />
            ) : null}
          </section>

          {scan?.type === "url" ? (
            <section className="panel panel-section">
              <div className="section-head">
                <h3>URL indicators</h3>
              </div>
              <div className="indicator-grid">
                {Object.entries(details.indicators || {}).map(([key, value]) => (
                  <article className="indicator-card" key={key}>
                    <span>{formatIndicatorLabel(key)}</span>
                    <strong>{formatIndicatorValue(key, value)}</strong>
                  </article>
                ))}
              </div>
            </section>
          ) : null}

          {scan?.type === "file" ? (
            <section className="panel panel-section">
              <div className="section-head">
                <h3>
                  {isHybridAnalysisExecution
                    ? "Hybrid Analysis execution"
                    : isCuckooExecution
                      ? "Cuckoo execution"
                      : isArchivePropertyAnalysis
                        ? "Archive property analysis"
                        : "Sandbox execution"}
                </h3>
              </div>
              <div className="indicator-grid">
                <article className="indicator-card">
                  <span>Execution completed</span>
                  <strong>{details.execution?.execution_completed ? "Yes" : "No"}</strong>
                </article>
                <article className="indicator-card">
                  <span>Timed out</span>
                  <strong>{details.execution?.timed_out ? "Yes" : "No"}</strong>
                </article>
                <article className="indicator-card">
                  <span>{evidenceMetricLabel}</span>
                  <strong>{behaviorIndicatorCount}</strong>
                </article>
                <article className="indicator-card">
                  <span>Time budget</span>
                  <strong>
                    {details.execution?.timeout_seconds
                      ? `${details.execution.timeout_seconds}s`
                      : "N/A"}
                  </strong>
                </article>
                <article className="indicator-card">
                  <span>
                    {isArchivePropertyAnalysis
                      ? "Extracted files"
                      : isHybridAnalysisExecution
                      ? "Hybrid Analysis threat score"
                      : isCuckooExecution
                        ? "Task score"
                        : "Container exit code"}
                  </span>
                  <strong>
                    {isArchivePropertyAnalysis
                      ? details.execution?.archive_file_count ?? "N/A"
                      : isHybridAnalysisExecution
                      ? details.execution?.threat_score ?? "N/A"
                      : isCuckooExecution
                        ? details.execution?.score ?? "N/A"
                      : details.execution?.container_exit_code ?? "N/A"}
                  </strong>
                </article>
                {isArchivePropertyAnalysis ? (
                  <article className="indicator-card">
                    <span>Application candidates</span>
                    <strong>{details.execution?.archive_candidate_count ?? "N/A"}</strong>
                  </article>
                ) : null}
                {isHybridAnalysisExecution ? (
                  <article className="indicator-card">
                    <span>Hybrid Analysis job</span>
                    <strong>{details.execution?.task_id ?? "N/A"}</strong>
                  </article>
                ) : null}
                {isHybridAnalysisExecution ? (
                  <article className="indicator-card">
                    <span>Environment</span>
                    <strong>{details.execution?.environment_description || "N/A"}</strong>
                  </article>
                ) : null}
                {isCuckooExecution ? (
                  <article className="indicator-card">
                    <span>Cuckoo task</span>
                    <strong>{details.execution?.task_id ?? "N/A"}</strong>
                  </article>
                ) : null}
                {isCuckooExecution ? (
                  <article className="indicator-card">
                    <span>Machine</span>
                    <strong>{details.execution?.machine || "N/A"}</strong>
                  </article>
                ) : null}
              </div>
            </section>
          ) : null}

          <section className="overview-grid">
            <DetailList title="Suspicious behavior" items={ai.suspicious_behavior} />
            <DetailList title="Normal behavior" items={ai.normal_behavior} />
          </section>

          {scan?.type === "file" ? (
            <>
              <DetailList
                title={
                  usesHostedSandboxReport
                    ? "Observed processes"
                    : isArchivePropertyAnalysis
                      ? "Extracted archive contents"
                      : "Executed targets"
                }
                items={
                  isArchivePropertyAnalysis
                    ? details.behavior?.file_samples || []
                    : (details.execution?.targets || []).map(formatTargetExecution)
                }
              />

              {usesHostedSandboxReport ? (
                <>
                  <section className="overview-grid">
                    <DetailList
                      title="Network evidence"
                      items={details.behavior?.network_samples || []}
                    />
                    <DetailList
                      title="File system evidence"
                      items={details.behavior?.file_samples || []}
                    />
                  </section>

                  <section className="overview-grid">
                    <DetailList
                      title="Registry evidence"
                      items={details.behavior?.registry_samples || []}
                    />
                    <DetailList
                      title={isHybridAnalysisExecution ? "Indicator matches" : "Signature matches"}
                      items={details.behavior?.signature_samples || []}
                    />
                  </section>

                  <section className="overview-grid">
                    <EvidenceBlock
                      title="Report notes"
                      value={details.execution?.report_excerpt}
                      emptyLabel={
                        isHybridAnalysisExecution
                          ? "No Hybrid Analysis report notes were captured."
                          : "No Cuckoo report notes were captured."
                      }
                    />
                    <EvidenceBlock
                      title={isHybridAnalysisExecution ? "Additional indicators" : "API call samples"}
                      value={isHybridAnalysisExecution ? hybridIndicatorText : apiCallSampleText}
                      emptyLabel={
                        isHybridAnalysisExecution
                          ? "No additional Hybrid Analysis indicators were captured."
                          : "No API call samples were captured from the Cuckoo report."
                      }
                    />
                  </section>
                </>
              ) : isArchivePropertyAnalysis ? (
                <section className="overview-grid">
                  <EvidenceBlock
                    title="Fallback notes"
                    value={details.execution?.report_excerpt}
                    emptyLabel="No archive fallback notes were captured."
                  />
                  <EvidenceBlock
                    title="Additional indicators"
                    value={(details.behavior?.signature_samples || []).join("\n")}
                    emptyLabel="No additional archive indicators were captured."
                  />
                </section>
              ) : (
                <section className="overview-grid">
                  <EvidenceBlock
                    title="Stdout excerpt"
                    value={details.execution?.stdout_excerpt}
                    emptyLabel="No stdout was captured from the sandbox run."
                  />
                  <EvidenceBlock
                    title="Trace excerpt"
                    value={details.execution?.stderr_excerpt}
                    emptyLabel="No strace output was captured from the sandbox run."
                  />
                </section>
              )}
            </>
          ) : null}
        </>
      ) : null}
    </AppShell>
  );
}

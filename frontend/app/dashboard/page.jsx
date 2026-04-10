"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";

import { AppShell } from "@/components/app-shell";
import { DashboardOverview } from "@/components/dashboard-overview";
import { FileAnalysisForm } from "@/components/file-analysis-form";
import { LoadingPanel } from "@/components/loading-panel";
import { ScanTable } from "@/components/scan-table";
import { useAuth } from "@/components/auth-provider";
import { UrlAnalysisForm } from "@/components/url-analysis-form";
import { apiRequest } from "@/lib/api";
import { isActiveScan } from "@/lib/scans";

export default function DashboardPage() {
  const router = useRouter();
  const { status, token } = useAuth();
  const [dashboard, setDashboard] = useState(null);
  const [scans, setScans] = useState([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (status === "guest") {
      router.replace("/login");
    }
  }, [router, status]);

  useEffect(() => {
    if (status !== "authenticated" || !token) return;

    let cancelled = false;

    async function loadDashboard(showLoadingState) {
      if (showLoadingState) {
        setLoading(true);
      }
      try {
        const [dashboardResponse, scansResponse] = await Promise.all([
          apiRequest("/api/dashboard/summary", { token }),
          apiRequest("/api/scans?limit=20", { token }),
        ]);

        if (cancelled) return;

        setDashboard(dashboardResponse.dashboard);
        setScans(scansResponse.scans);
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

    loadDashboard(true);

    return () => {
      cancelled = true;
    };
  }, [status, token]);

  useEffect(() => {
    if (status !== "authenticated" || !token || !scans.some(isActiveScan)) {
      return undefined;
    }

    let cancelled = false;

    const intervalId = window.setInterval(async () => {
      try {
        const [dashboardResponse, scansResponse] = await Promise.all([
          apiRequest("/api/dashboard/summary", { token }),
          apiRequest("/api/scans?limit=20", { token }),
        ]);

        if (cancelled) return;

        setDashboard(dashboardResponse.dashboard);
        setScans(scansResponse.scans);
      } catch {}
    }, 4000);

    return () => {
      cancelled = true;
      window.clearInterval(intervalId);
    };
  }, [scans, status, token]);

  async function refreshDashboard() {
    if (!token) return;

    const [dashboardResponse, scansResponse] = await Promise.all([
      apiRequest("/api/dashboard/summary", { token }),
      apiRequest("/api/scans?limit=20", { token }),
    ]);

    setDashboard(dashboardResponse.dashboard);
    setScans(scansResponse.scans);
    setError("");
  }

  if (status === "loading" || (status === "authenticated" && loading)) {
    return <LoadingPanel label="Loading dashboard..." />;
  }

  if (status !== "authenticated") {
    return null;
  }

  const summary = dashboard?.summary || {};
  const activeScans = scans.filter(isActiveScan);
  const latestCompletedScan = scans.find(scan => scan.status === "completed");

  return (
    <AppShell
      title="Analyst dashboard"
      subtitle="Run new investigations, review verdicts, and monitor detection signals."
    >
      {error ? <p className="form-error">{error}</p> : null}

      <section className="dashboard-brief-grid">
        <article className="panel dashboard-brief dashboard-brief-primary">
          <p className="eyebrow">Queue state</p>
          <h3>
            {activeScans.length > 0
              ? `${activeScans.length} investigations still running`
              : "No active investigations"}
          </h3>
          <p className="muted">
            Background file analysis continues on the backend even when the frontend is closed.
          </p>
        </article>
        <article className="panel dashboard-brief">
          <p className="eyebrow">Latest completed</p>
          <h3>{latestCompletedScan?.title || "No completed scans yet"}</h3>
          <p className="muted">
            {latestCompletedScan
              ? `${latestCompletedScan.verdict} at ${latestCompletedScan.confidence}% confidence`
              : "The next completed investigation will appear here."}
          </p>
        </article>
        <article className="panel dashboard-brief">
          <p className="eyebrow">Current posture</p>
          <h3>{summary.malicious || 0} high-risk findings</h3>
          <p className="muted">
            {summary.phishingDetections || 0} phishing detections and{" "}
            {summary.failed || 0} failed scans require follow-up.
          </p>
        </article>
      </section>

      <div className="section-head page-section-head" id="new-investigation">
        <div>
          <p className="eyebrow">New Investigation</p>
          <h2>Submit a file or URL for review.</h2>
        </div>
        <p className="muted section-copy">
          File scans accept `.exe` and `.zip` samples for Hybrid Analysis and queue in the
          backend. URL scans complete immediately and still land in the same historical workflow.
        </p>
      </div>

      <section className="action-grid dashboard-action-grid">
        <UrlAnalysisForm onComplete={refreshDashboard} />
        <FileAnalysisForm onComplete={refreshDashboard} />
      </section>

      <DashboardOverview dashboard={dashboard} />

      <div className="section-head page-section-head">
        <div>
          <p className="eyebrow">Investigation History</p>
          <h2>Review recent activity and re-open prior results.</h2>
        </div>
      </div>
      <ScanTable scans={scans} showHeader={false} />
    </AppShell>
  );
}

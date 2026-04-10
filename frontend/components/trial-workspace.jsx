"use client";

import Link from "next/link";
import { useEffect, useState } from "react";

import { RiskBadge } from "@/components/risk-badge";
import { StatusBadge } from "@/components/status-badge";
import { apiRequest } from "@/lib/api";
import {
  HYBRID_ANALYSIS_ACCEPT,
  HYBRID_ANALYSIS_MAX_FILE_SIZE_MB,
  HYBRID_ANALYSIS_UPLOAD_ERROR_MESSAGE,
  validateHybridAnalysisUploadSelection,
} from "@/lib/file-upload";
import { isActiveScan } from "@/lib/scans";

const STORAGE_KEY = "webguard-guest-trial";

function uniqueItems(items, limit = 4) {
  return Array.from(
    new Set(
      (items || [])
        .map(item => String(item || "").trim())
        .filter(Boolean)
    )
  ).slice(0, limit);
}

function formatTimestamp(value) {
  return value ? new Date(value).toLocaleString() : "Pending";
}

function getTrialHighlights(scan) {
  const details = scan?.details || {};
  const aiSignals = details.ai_analysis?.suspicious_behavior || [];
  const recommendations = details.recommendations || [];

  return uniqueItems([...aiSignals, ...recommendations]);
}

export function TrialWorkspace() {
  const [url, setUrl] = useState("");
  const [file, setFile] = useState(null);
  const [trialScan, setTrialScan] = useState(null);
  const [trialAccessToken, setTrialAccessToken] = useState("");
  const [loadingMode, setLoadingMode] = useState("");
  const [error, setError] = useState("");
  const [hydrated, setHydrated] = useState(false);
  const [restoring, setRestoring] = useState(true);
  const [limitReached, setLimitReached] = useState(false);

  async function fetchTrialScan(scanId, accessToken) {
    const response = await apiRequest(
      `/api/trial/scans/${scanId}?token=${encodeURIComponent(accessToken)}`
    );

    setTrialScan(response.scan);
    return response.scan;
  }

  useEffect(() => {
    let cancelled = false;

    async function restoreTrial() {
      const storedValue = window.localStorage.getItem(STORAGE_KEY);

      if (!storedValue) {
        setHydrated(true);
        setRestoring(false);
        return;
      }

      try {
        const parsed = JSON.parse(storedValue);
        if (!parsed?.scanId || !parsed?.accessToken) {
          window.localStorage.removeItem(STORAGE_KEY);
          setHydrated(true);
          setRestoring(false);
          return;
        }

        setTrialAccessToken(parsed.accessToken);
        const scan = await fetchTrialScan(parsed.scanId, parsed.accessToken);
        if (cancelled) return;

        setTrialScan(scan);
      } catch {
        if (cancelled) return;
        window.localStorage.removeItem(STORAGE_KEY);
      } finally {
        if (!cancelled) {
          setHydrated(true);
          setRestoring(false);
        }
      }
    }

    restoreTrial();

    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!hydrated) return;

    if (trialScan?.id && trialAccessToken) {
      window.localStorage.setItem(
        STORAGE_KEY,
        JSON.stringify({
          scanId: trialScan.id,
          accessToken: trialAccessToken,
        })
      );
      return;
    }

    window.localStorage.removeItem(STORAGE_KEY);
  }, [hydrated, trialAccessToken, trialScan]);

  useEffect(() => {
    if (!trialScan?.id || !trialAccessToken || !isActiveScan(trialScan)) {
      return undefined;
    }

    let cancelled = false;

    const intervalId = window.setInterval(async () => {
      try {
        const scan = await fetchTrialScan(trialScan.id, trialAccessToken);
        if (cancelled) return;

        setTrialScan(scan);
      } catch {}
    }, 4000);

    return () => {
      cancelled = true;
      window.clearInterval(intervalId);
    };
  }, [trialAccessToken, trialScan]);

  async function handleUrlSubmit(event) {
    event.preventDefault();
    setLoadingMode("url");
    setError("");
    setLimitReached(false);

    try {
      const response = await apiRequest("/api/analyze/url", {
        method: "POST",
        body: { url },
      });

      setUrl("");
      setTrialScan(response.scan);
      setTrialAccessToken(response.trial?.accessToken || "");
    } catch (submissionError) {
      setError(submissionError.message);
      setLimitReached(/guest trial already used/i.test(submissionError.message));
    } finally {
      setLoadingMode("");
    }
  }

  async function handleFileSubmit(event) {
    event.preventDefault();
    if (!file) {
      setError(HYBRID_ANALYSIS_UPLOAD_ERROR_MESSAGE);
      return;
    }

    setLoadingMode("file");
    setError("");
    setLimitReached(false);

    try {
      const formData = new FormData();
      formData.append("file", file);

      const response = await apiRequest("/api/analyze/file", {
        method: "POST",
        formData,
      });

      setFile(null);
      event.target.reset();
      setTrialScan(response.scan);
      setTrialAccessToken(response.trial?.accessToken || "");
    } catch (submissionError) {
      setError(submissionError.message);
      setLimitReached(/guest trial already used/i.test(submissionError.message));
    } finally {
      setLoadingMode("");
    }
  }

  function handleFileChange(event) {
    const nextFile = event.target.files?.[0] || null;
    const validationError = validateHybridAnalysisUploadSelection(nextFile);

    if (validationError) {
      setFile(null);
      setError(validationError);
      event.target.value = "";
      return;
    }

    setFile(nextFile);
    setError("");
  }

  const highlights = getTrialHighlights(trialScan);
  const isTrialActive = isActiveScan(trialScan);

  return (
    <section className="panel trial-shell">
      <div className="section-head marketing-section-head">
        <div>
          <p className="eyebrow">Guest Trial</p>
          <h2>Run one analysis without creating an account.</h2>
        </div>
        <p className="muted section-copy">
          Guests can run a single `.exe`, `.zip`, or URL investigation per IP. Sign in for
          unlimited scans, persistent history, and the full analyst dashboard.
        </p>
      </div>

      <div className="trial-grid">
        <form className="panel panel-soft form-card trial-form" onSubmit={handleUrlSubmit}>
          <div className="section-head">
            <h3>Try phishing URL analysis</h3>
            <span className="muted">One guest investigation per IP.</span>
          </div>

          <label className="field">
            <span>URL</span>
            <input
              type="url"
              name="trial-url"
              placeholder="https://example.com/login"
              value={url}
              onChange={event => setUrl(event.target.value)}
              disabled={Boolean(loadingMode) || limitReached}
              required
            />
          </label>

          <button
            type="submit"
            className="button"
            disabled={Boolean(loadingMode) || limitReached}
          >
            {loadingMode === "url" ? "Analyzing..." : "Run URL trial"}
          </button>
        </form>

        <form className="panel panel-soft form-card trial-form" onSubmit={handleFileSubmit}>
          <div className="section-head">
            <h3>Try file sandbox analysis</h3>
            <span className="muted">
              Files go to Hybrid Analysis first, then fall back to extracted archive inspection for
              ZIP files or the local Docker sandbox for EXE files only when needed. Files up to{" "}
              {HYBRID_ANALYSIS_MAX_FILE_SIZE_MB} MB are accepted.
            </span>
          </div>

          <label className="field">
            <span>Sample file</span>
            <input
              type="file"
              accept={HYBRID_ANALYSIS_ACCEPT}
              onChange={handleFileChange}
              disabled={Boolean(loadingMode) || limitReached}
              required
            />
          </label>

          <button
            type="submit"
            className="button button-secondary"
            disabled={Boolean(loadingMode) || !file || limitReached}
          >
            {loadingMode === "file" ? "Queueing..." : "Run file trial"}
          </button>
        </form>
      </div>

      {error ? <p className="form-error">{error}</p> : null}

      {limitReached ? (
        <div className="guest-cta">
          <Link href="/register" className="button">
            Create account for unlimited access
          </Link>
          <Link href="/login" className="button button-ghost">
            Sign in
          </Link>
        </div>
      ) : null}

      {restoring ? <p className="muted">Restoring guest trial...</p> : null}

      {trialScan ? (
        <section className="panel panel-soft trial-result">
          <div className="trial-result-header">
            <div>
              <p className="eyebrow">{trialScan.category}</p>
              <h3>{trialScan.title}</h3>
              <p className="muted">{trialScan.summary}</p>
            </div>
            <div className="trial-result-badges">
              <StatusBadge status={trialScan.status} />
              {trialScan.status === "completed" && trialScan.verdict ? (
                <RiskBadge verdict={trialScan.verdict} />
              ) : null}
            </div>
          </div>

          <div className="trial-result-meta">
            <article className="panel meta-card">
              <span>Target</span>
              <strong>{trialScan.target}</strong>
            </article>
            <article className="panel meta-card">
              <span>Created</span>
              <strong>{formatTimestamp(trialScan.createdAt)}</strong>
            </article>
            <article className="panel meta-card">
              <span>Confidence</span>
              <strong>
                {trialScan.status === "completed" ? `${trialScan.confidence}%` : "Pending"}
              </strong>
            </article>
          </div>

          {isTrialActive ? (
            <p className="muted">
              Your guest trial is still running. Keep this page open or come back later on the
              same browser to see the result.
            </p>
          ) : highlights.length > 0 ? (
            <ul className="detail-list trial-highlights">
              {highlights.map((item, index) => (
                <li key={`${item}-${index}`}>{item}</li>
              ))}
            </ul>
          ) : null}

          <div className="guest-cta">
            <Link href="/register" className="button">
              Unlock unlimited analysis
            </Link>
            <Link href="/login" className="button button-ghost">
              Sign in
            </Link>
          </div>
        </section>
      ) : null}
    </section>
  );
}

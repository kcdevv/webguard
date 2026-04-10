"use client";

import Link from "next/link";

import { useAuth } from "@/components/auth-provider";
import { TrialWorkspace } from "@/components/trial-workspace";

const CAPABILITY_CARDS = [
  {
    eyebrow: "Sandbox",
    title: "Background file analysis",
    description:
      "Queue suspicious `.exe` or `.zip` samples, close the frontend, and return later to a persisted verdict with execution evidence and cleanup metadata.",
  },
  {
    eyebrow: "Phishing",
    title: "URL triage with analyst-grade signals",
    description:
      "Review impersonation attempts, redirect chains, suspicious parameters, risky TLDs, and Gemini-backed explanations in one workflow.",
  },
  {
    eyebrow: "Operations",
    title: "Decision support for repeat investigations",
    description:
      "Track recent activity, high-risk verdicts, queue state, detection confidence, and historical investigations from a single dashboard.",
  },
];

const WORKFLOW_STEPS = [
  {
    step: "01",
    title: "Submit",
    description: "Use the one-time guest trial or sign in to work from the analyst dashboard.",
  },
  {
    step: "02",
    title: "Analyze",
    description: "The backend executes queued file jobs and stores every finished result in MongoDB.",
  },
  {
    step: "03",
    title: "Review",
    description: "Analysts get verdicts, evidence summaries, timestamps, and cleanup status without babysitting the page.",
  },
  {
    step: "04",
    title: "Return",
    description: "Reopen the app later and continue from the same scan history and dashboard state.",
  },
];

const COVERAGE_PANELS = [
  {
    title: "Evidence that survives the session",
    description:
      "Closing the browser no longer interrupts long-running file analysis. Completed and failed jobs stay visible after relogin.",
  },
  {
    title: "Storage designed for investigation history",
    description:
      "MongoDB stores users, scans, statuses, summaries, timestamps, and detail payloads instead of temporary server JSON files.",
  },
  {
    title: "Upload hygiene after execution",
    description:
      "File artifacts are deleted once the backend reaches a terminal scan state, while the verdict and metadata remain available.",
  },
];

export default function HomePage() {
  const { status, user } = useAuth();
  const isAuthenticated = status === "authenticated";

  return (
    <main className="marketing-shell marketing-layout">
      <section className="marketing-hero panel">
        <div className="hero-copy">
          <p className="eyebrow">
            {isAuthenticated ? "Welcome Back" : "Threat Review Platform"}
          </p>
          <h1>Persistent malware triage, phishing analysis, and analyst workflow management.</h1>
          <p className="muted">
            WebGuard is built for security teams that need file execution, phishing URL detection,
            historical investigations, and a dashboard that reflects what is still running right
            now, not just what finished five minutes ago.
          </p>
          {isAuthenticated ? (
            <p className="hero-session">
              Session restored for <strong>{user?.name}</strong>. Continue from the dashboard and
              pick up where the last investigation left off.
            </p>
          ) : null}
          <div className="hero-actions">
            {isAuthenticated ? (
              <Link href="/dashboard" className="button">
                Open dashboard
              </Link>
            ) : status === "loading" ? (
              <p className="muted">Restoring your session...</p>
            ) : (
              <>
                <Link href="/register" className="button">
                  Create account
                </Link>
                <Link href="/login" className="button button-ghost">
                  Sign in
                </Link>
              </>
            )}
          </div>
          <div className="hero-metrics">
            <article className="panel panel-soft metric-tile">
              <span className="eyebrow">Persistence</span>
              <strong>Mongo-backed scan history</strong>
            </article>
            <article className="panel panel-soft metric-tile">
              <span className="eyebrow">Execution</span>
              <strong>Background file queue</strong>
            </article>
            <article className="panel panel-soft metric-tile">
              <span className="eyebrow">Retention</span>
              <strong>Uploads cleaned after analysis</strong>
            </article>
          </div>
        </div>
        <div className="hero-card-cluster">
          <article className="panel panel-soft feature-card">
            <span className="eyebrow">Authentication</span>
            <h3>JWT-protected analyst sessions</h3>
            <p>Account creation, login, local session restore, and protected API access.</p>
          </article>
          <article className="panel panel-soft feature-card">
            <span className="eyebrow">URL Defense</span>
            <h3>Phishing signals with Gemini review</h3>
            <p>Brand impersonation, obfuscation, risky parameters, redirect hints, and model-based confidence scoring.</p>
          </article>
          <article className="panel panel-soft feature-card">
            <span className="eyebrow">Operations</span>
            <h3>Queue-aware investigation history</h3>
            <p>Queued, processing, completed, and failed scans stay visible with timestamps and prior verdicts.</p>
          </article>
          <article className="panel panel-soft feature-card">
            <span className="eyebrow">Sandbox Hygiene</span>
            <h3>Artifact cleanup after execution</h3>
            <p>Uploaded samples are removed after the backend finishes with them, while the analysis record remains.</p>
          </article>
        </div>
      </section>

      {!isAuthenticated && status !== "loading" ? <TrialWorkspace /> : null}

      <section className="marketing-section">
        <div className="section-head marketing-section-head">
          <div>
            <p className="eyebrow">Platform Coverage</p>
            <h2>Built for real analyst workflows, not one-off demos.</h2>
          </div>
          <p className="muted section-copy">
            The product now covers the full path from authentication to queued execution to
            historical review, with UI surfaces that reflect both completed verdicts and in-flight
            investigations.
          </p>
        </div>
        <div className="marketing-grid">
          {CAPABILITY_CARDS.map(card => (
            <article key={card.title} className="panel feature-card feature-card-tall">
              <span className="eyebrow">{card.eyebrow}</span>
              <h3>{card.title}</h3>
              <p className="muted">{card.description}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="marketing-section">
        <div className="section-head marketing-section-head">
          <div>
            <p className="eyebrow">Workflow</p>
            <h2>How WebGuard supports an investigation lifecycle.</h2>
          </div>
        </div>
        <div className="workflow-grid">
          {WORKFLOW_STEPS.map(item => (
            <article key={item.step} className="panel workflow-step">
              <span className="workflow-index">{item.step}</span>
              <h3>{item.title}</h3>
              <p className="muted">{item.description}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="marketing-grid">
        {COVERAGE_PANELS.map(panel => (
          <article key={panel.title} className="panel feature-card feature-card-tall">
            <p className="eyebrow">Operational Detail</p>
            <h3>{panel.title}</h3>
            <p className="muted">{panel.description}</p>
          </article>
        ))}
      </section>
    </main>
  );
}

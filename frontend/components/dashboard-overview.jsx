"use client";

function StatCard({ label, value, accent }) {
  return (
    <article className={`panel stat-card ${accent || ""}`}>
      <span className="stat-label">{label}</span>
      <strong className="stat-value">{value}</strong>
    </article>
  );
}

function DistributionList({ title, items }) {
  const total = items.reduce((sum, item) => sum + item.value, 0) || 1;

  return (
    <section className="panel panel-section">
      <div className="section-head">
        <h3>{title}</h3>
      </div>
      <div className="distribution-list">
        {items.length === 0 ? (
          <p className="muted">No data yet.</p>
        ) : (
          items.map((item, index) => (
            <div key={`${item.label}-${index}`} className="distribution-row">
              <div className="distribution-meta">
                <span>{item.label}</span>
                <strong>{item.value}</strong>
              </div>
              <div className="distribution-bar">
                <div
                  className="distribution-fill"
                  style={{ width: `${Math.max((item.value / total) * 100, 6)}%` }}
                />
              </div>
            </div>
          ))
        )}
      </div>
    </section>
  );
}

export function DashboardOverview({ dashboard }) {
  const summary = dashboard?.summary || {};

  return (
    <div className="dashboard-overview">
      <section className="stats-grid">
        <StatCard label="Total scans" value={summary.totalScans || 0} accent="stat-accent-1" />
        <StatCard label="Completed" value={summary.completedScans || 0} />
        <StatCard label="Queued" value={summary.queued || 0} />
        <StatCard label="Processing" value={summary.processing || 0} />
        <StatCard label="Failed" value={summary.failed || 0} />
        <StatCard label="Safe" value={summary.safe || 0} />
        <StatCard label="High risk" value={summary.malicious || 0} accent="stat-accent-2" />
        <StatCard label="Risky" value={summary.risky || summary.suspicious || 0} accent="stat-accent-3" />
        <StatCard
          label="Phishing detections"
          value={summary.phishingDetections || 0}
          accent="stat-accent-4"
        />
        <StatCard label="File scans" value={summary.fileScans || 0} />
        <StatCard label="URL scans" value={summary.urlScans || 0} />
        <StatCard label="Average confidence" value={`${summary.averageConfidence || 0}%`} />
        <StatCard label="Inconclusive" value={summary.inconclusive || 0} />
      </section>

      <section className="overview-grid">
        <DistributionList
          title="Verdict distribution"
          items={dashboard?.verdictDistribution || []}
        />
        <DistributionList title="Scan types" items={dashboard?.scanTypeDistribution || []} />
      </section>

      <section className="overview-grid">
        <section className="panel panel-section">
          <div className="section-head">
            <h3>Daily activity</h3>
          </div>
          <div className="activity-bars">
            {(dashboard?.dailyActivity || []).map(entry => (
              <div key={entry.date} className="activity-bar-card">
                <div
                  className="activity-bar"
                  style={{ height: `${entry.total > 0 ? Math.max(entry.total * 24, 12) : 4}px` }}
                />
                <strong>{entry.total}</strong>
                <span>{String(entry.date || "").slice(5)}</span>
              </div>
            ))}
          </div>
        </section>

        <section className="panel panel-section">
          <div className="section-head">
            <h3>Top signals</h3>
          </div>
          <ul className="signal-list">
            {(dashboard?.topSignals || []).length === 0 ? (
              <li className="muted">Signals will appear after a few scans.</li>
            ) : (
              dashboard.topSignals.map((signal, index) => (
                <li key={`${signal.label}-${index}`}>
                  <span>{signal.label}</span>
                  <strong>{signal.value}</strong>
                </li>
              ))
            )}
          </ul>
        </section>
      </section>

      <section className="panel panel-section">
        <div className="section-head">
          <h3>Analyst highlights</h3>
        </div>
        <ul className="highlight-list">
          {(dashboard?.highlights || []).map((item, index) => (
            <li key={`${item}-${index}`}>{item}</li>
          ))}
        </ul>
      </section>
    </div>
  );
}

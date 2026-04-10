const { listRawScansForUser, serializeScanSummary } = require("./scan-service");

function emptyDashboard() {
  return {
    summary: {
      totalScans: 0,
      completedScans: 0,
      queued: 0,
      processing: 0,
      failed: 0,
      safe: 0,
      risky: 0,
      malicious: 0,
      suspicious: 0,
      likelyBenign: 0,
      inconclusive: 0,
      phishingDetections: 0,
      fileScans: 0,
      urlScans: 0,
      averageConfidence: 0,
    },
    verdictDistribution: [],
    scanTypeDistribution: [],
    dailyActivity: [],
    recentScans: [],
    topSignals: [],
    highlights: ["No scans yet. Run a file or URL analysis to populate the dashboard."],
  };
}

function buildDateWindow(days) {
  const dates = [];

  for (let index = days - 1; index >= 0; index -= 1) {
    const date = new Date();
    date.setHours(0, 0, 0, 0);
    date.setDate(date.getDate() - index);
    dates.push(date.toISOString().slice(0, 10));
  }

  return dates;
}

function toDateKey(value) {
  if (!value) {
    return "";
  }

  if (value instanceof Date) {
    return value.toISOString().slice(0, 10);
  }

  const normalized = new Date(value);
  if (Number.isNaN(normalized.getTime())) {
    return String(value).slice(0, 10);
  }

  return normalized.toISOString().slice(0, 10);
}

function collectSignals(scan) {
  const aiSignals = scan.details?.ai_analysis?.suspicious_behavior || [];
  const counts = new Map();

  for (const signal of aiSignals) {
    const normalized = String(signal || "").trim();
    if (!normalized) continue;
    counts.set(normalized, (counts.get(normalized) || 0) + 1);
  }

  return counts;
}

async function buildDashboard(userId) {
  const scans = await listRawScansForUser(userId);

  if (scans.length === 0) {
    return emptyDashboard();
  }

  const summary = {
    totalScans: scans.length,
    completedScans: 0,
    queued: 0,
    processing: 0,
    failed: 0,
    safe: 0,
    risky: 0,
    malicious: 0,
    suspicious: 0,
    likelyBenign: 0,
    inconclusive: 0,
    phishingDetections: 0,
    fileScans: 0,
    urlScans: 0,
    averageConfidence: 0,
  };

  const verdictCounts = new Map();
  const typeCounts = new Map();
  const signalCounts = new Map();
  const dateWindow = buildDateWindow(7);
  const activityMap = new Map(
    dateWindow.map(date => [
      date,
      { date, total: 0, malicious: 0, suspicious: 0 },
    ])
  );

  let confidenceTotal = 0;
  let completedConfidenceCount = 0;

  for (const scan of scans) {
    const normalizedVerdict = scan.verdict === "Suspicious" ? "Risky" : scan.verdict;
    typeCounts.set(scan.type, (typeCounts.get(scan.type) || 0) + 1);

    if (scan.status === "queued") summary.queued += 1;
    if (scan.status === "processing") summary.processing += 1;
    if (scan.status === "failed") summary.failed += 1;
    if (scan.status === "completed") summary.completedScans += 1;

    if (scan.type === "file") summary.fileScans += 1;
    if (scan.type === "url") summary.urlScans += 1;

    if (scan.status !== "completed") {
      const dayKey = toDateKey(scan.createdAt);
      const day = activityMap.get(dayKey);
      if (day) {
        day.total += 1;
      }
      continue;
    }

    confidenceTotal += Number(scan.confidence) || 0;
    completedConfidenceCount += 1;
    verdictCounts.set(normalizedVerdict, (verdictCounts.get(normalizedVerdict) || 0) + 1);

    if (normalizedVerdict === "Safe") summary.safe += 1;
    if (normalizedVerdict === "Risky") {
      summary.risky += 1;
      summary.suspicious += 1;
    }
    if (normalizedVerdict === "Malicious") summary.malicious += 1;
    if (normalizedVerdict === "Likely Benign") summary.likelyBenign += 1;
    if (normalizedVerdict === "Inconclusive") summary.inconclusive += 1;
    if (scan.type === "url" && (normalizedVerdict === "Malicious" || normalizedVerdict === "Risky")) {
      summary.phishingDetections += 1;
    }

    const dayKey = toDateKey(scan.createdAt);
    const day = activityMap.get(dayKey);
    if (day) {
      day.total += 1;
      if (normalizedVerdict === "Malicious") day.malicious += 1;
      if (normalizedVerdict === "Risky") day.suspicious += 1;
    }

    const signals = collectSignals(scan);
    for (const [label, count] of signals.entries()) {
      signalCounts.set(label, (signalCounts.get(label) || 0) + count);
    }
  }

  summary.averageConfidence =
    completedConfidenceCount > 0
      ? Math.round(confidenceTotal / completedConfidenceCount)
      : 0;

  const verdictDistribution = Array.from(verdictCounts.entries()).map(
    ([label, value]) => ({ label, value })
  );
  const scanTypeDistribution = Array.from(typeCounts.entries()).map(
    ([label, value]) => ({ label, value })
  );
  const dailyActivity = dateWindow.map(date => activityMap.get(date));
  const topSignals = Array.from(signalCounts.entries())
    .sort((left, right) => right[1] - left[1])
    .slice(0, 6)
    .map(([label, value]) => ({ label, value }));

  const highlights = [];

  if (summary.malicious > 0) {
    highlights.push(`${summary.malicious} scans were classified as high risk.`);
  }
  if (summary.safe > 0) {
    highlights.push(`${summary.safe} investigations were classified as safe.`);
  }
  if (summary.phishingDetections > 0) {
    highlights.push(`${summary.phishingDetections} URLs were flagged as likely phishing.`);
  }
  if (summary.averageConfidence >= 75) {
    highlights.push("Recent detections are arriving with high model confidence.");
  }
  if (summary.queued + summary.processing > 0) {
    highlights.push(
      `${summary.queued + summary.processing} file analyses are still running in the backend.`
    );
  }
  if (summary.failed > 0) {
    highlights.push(`${summary.failed} scans failed and may need to be retried.`);
  }
  if (highlights.length === 0) {
    highlights.push("Most recent activity sits in the low-to-medium risk range.");
  }

  return {
    summary,
    verdictDistribution,
    scanTypeDistribution,
    dailyActivity,
    recentScans: scans.slice(0, 6).map(serializeScanSummary),
    topSignals,
    highlights,
  };
}

module.exports = { buildDashboard };

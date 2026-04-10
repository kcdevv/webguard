const { Type } = require("@google/genai");

const {
  clamp,
  normalizeVerdict,
  sanitizeStringArray,
  sanitizeText,
  uniqueStrings,
} = require("../lib/analysis-utils");
const { createError, ensure } = require("../lib/http");
const geminiService = require("./gemini-service");

const VERDICTS = ["Safe", "Likely Benign", "Risky", "Malicious", "Inconclusive"];
const SUSPICIOUS_TLDS = new Set([
  "zip",
  "mov",
  "click",
  "top",
  "shop",
  "country",
  "gq",
  "work",
  "support",
  "live",
]);
const URL_SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "goo.gl",
  "t.co",
  "ow.ly",
  "is.gd",
  "buff.ly",
  "rebrand.ly",
  "shorturl.at",
]);
const COMMON_SAFE_TLDS = new Set(["com", "in", "org", "net", "edu", "gov"]);
const TRUSTED_PLATFORM_DOMAINS = new Set(["devtunnels.ms"]);
const SUSPICIOUS_KEYWORDS = [
  "login",
  "signin",
  "verify",
  "secure",
  "account",
  "update",
  "password",
  "payment",
  "invoice",
  "wallet",
  "mfa",
  "reset",
  "gift",
  "bonus",
  "unlock",
  "recover",
  "sso",
];
const OFFICIAL_BRANDS = {
  microsoft: ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com"],
  google: ["google.com", "gmail.com"],
  apple: ["apple.com", "icloud.com"],
  amazon: ["amazon.com", "amazon.in"],
  paypal: ["paypal.com"],
  netflix: ["netflix.com"],
  coinbase: ["coinbase.com"],
  binance: ["binance.com"],
  meta: ["facebook.com", "instagram.com", "meta.com"],
  whatsapp: ["whatsapp.com"],
  chase: ["chase.com"],
};

const ANALYSIS_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    verdict: { type: Type.STRING, enum: VERDICTS },
    is_malicious: { type: Type.BOOLEAN },
    confidence: { type: Type.NUMBER },
    summary: { type: Type.STRING },
    analysis: { type: Type.STRING },
    normal_behavior: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
    },
    suspicious_behavior: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
    },
    limitations: { type: Type.STRING },
  },
  required: [
    "verdict",
    "is_malicious",
    "confidence",
    "summary",
    "analysis",
    "normal_behavior",
    "suspicious_behavior",
    "limitations",
  ],
};

function getRootDomain(hostname) {
  const labels = String(hostname || "")
    .split(".")
    .filter(Boolean);

  if (labels.length <= 2) {
    return labels.join(".");
  }

  return labels.slice(-2).join(".");
}

function detectOfficialBrandDomain(hostname) {
  const lowerHost = String(hostname || "").toLowerCase();

  for (const [brand, officialDomains] of Object.entries(OFFICIAL_BRANDS)) {
    for (const domain of officialDomains) {
      if (lowerHost === domain || lowerHost.endsWith(`.${domain}`)) {
        return {
          brand,
          officialDomain: domain,
        };
      }
    }
  }

  return null;
}

function detectBrandImpersonation(hostname, rootDomain) {
  const lowerHost = String(hostname || "").toLowerCase();

  for (const [brand, officialDomains] of Object.entries(OFFICIAL_BRANDS)) {
    const mentionsBrand = lowerHost.includes(brand);
    const isOfficial = officialDomains.some(
      domain => lowerHost === domain || lowerHost.endsWith(`.${domain}`)
    );

    if (mentionsBrand && !isOfficial) {
      return {
        brand,
        officialDomains,
        observedRootDomain: rootDomain,
      };
    }
  }

  return null;
}

function buildRecommendations(verdict) {
  if (verdict === "Safe") {
    return [
      "The URL structure appears safe based on the observed evidence.",
      "Continue normal caution if the link arrived in an unexpected context or message.",
    ];
  }

  if (verdict === "Malicious") {
    return [
      "Do not open the URL in a normal browser session.",
      "Block or quarantine the domain in perimeter controls if it is not business critical.",
      "Review inbound messages or referrals that delivered this link.",
    ];
  }

  if (verdict === "Risky") {
    return [
      "Open only in an isolated browser or remote analysis environment if review is necessary.",
      "Verify the destination with the brand or sender through a separate trusted channel.",
      "Treat any credential request on the page as hostile until proven otherwise.",
    ];
  }

  if (verdict === "Likely Benign") {
    return [
      "No strong phishing signals were detected, but continue to validate the business context.",
      "If the link arrived unexpectedly, confirm the sender before interacting with sensitive workflows.",
    ];
  }

  return [
    "The URL needs more context before a strong verdict is justified.",
    "Inspect the destination in a disposable environment if you must continue the investigation.",
  ];
}

function defaultSummaryForVerdict(verdict) {
  switch (verdict) {
    case "Safe":
      return "The URL appears legitimate and structurally safe based on the available evidence.";
    case "Malicious":
      return "The URL shows multiple phishing indicators and should be treated as hostile.";
    case "Risky":
      return "The URL contains risky patterns that justify caution and manual review.";
    case "Likely Benign":
      return "The URL did not show strong phishing indicators in this pass.";
    default:
      return "The URL evidence is too limited for a decisive phishing verdict.";
  }
}

function analyzeUrlHeuristics(rawUrl) {
  ensure(typeof rawUrl === "string" && rawUrl.trim().length > 0, 400, "URL is required.");

  let parsedUrl;

  try {
    parsedUrl = new URL(rawUrl);
  } catch {
    throw createError(400, "Provide a valid absolute URL.");
  }

  ensure(
    ["http:", "https:"].includes(parsedUrl.protocol),
    400,
    "Only http and https URLs are supported."
  );

  const normalizedUrl = parsedUrl.toString();
  const hostname = parsedUrl.hostname.toLowerCase();
  const rootDomain = getRootDomain(hostname);
  const labels = hostname.split(".").filter(Boolean);
  const tld = labels[labels.length - 1] || "";
  const lowerUrl = normalizedUrl.toLowerCase();
  const queryKeys = Array.from(parsedUrl.searchParams.keys()).map(value =>
    value.toLowerCase()
  );
  const suspiciousKeywords = SUSPICIOUS_KEYWORDS.filter(keyword =>
    lowerUrl.includes(keyword)
  );
  const sensitiveQueryParams = queryKeys.filter(key =>
    /(password|token|session|login|verify|redirect|next|email|otp|code)/i.test(key)
  );
  const officialBrandDomain = detectOfficialBrandDomain(hostname);
  const brandImpersonation = detectBrandImpersonation(hostname, rootDomain);
  const hasIpAddress = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
  const usesHttps = parsedUrl.protocol === "https:";
  const hasPunycode = hostname.includes("xn--");
  const hasAtSymbol = normalizedUrl.includes("@");
  const excessiveSubdomains = labels.length >= 5;
  const suspiciousTld = SUSPICIOUS_TLDS.has(tld);
  const urlShortener =
    URL_SHORTENERS.has(rootDomain) || URL_SHORTENERS.has(hostname);
  const manyHyphens = (hostname.match(/-/g) || []).length >= 2;
  const encodedCharacterCount = (normalizedUrl.match(/%[0-9a-f]{2}/gi) || []).length;
  const redirectHints =
    /[?&](redirect|url|next|return|target)=/i.test(normalizedUrl) ||
    /(redirect|continue)=https?:/i.test(normalizedUrl);
  const longUrl = normalizedUrl.length >= 120;
  const commonSafeTld = COMMON_SAFE_TLDS.has(tld);
  const trustedPlatformDomain = TRUSTED_PLATFORM_DOMAINS.has(rootDomain)
    ? rootDomain
    : null;

  const safeSignals = [];
  const suspiciousFindings = [];
  const contextualNotes = [];

  if (usesHttps) {
    safeSignals.push("Uses HTTPS");
  } else {
    suspiciousFindings.push("URL uses plain HTTP");
  }

  if (officialBrandDomain) {
    safeSignals.push(
      `Hostname matches the official ${officialBrandDomain.brand} domain ${officialBrandDomain.officialDomain}`
    );
  }

  if (commonSafeTld) {
    safeSignals.push(`Uses a common production TLD (.${tld})`);
  }

  if (trustedPlatformDomain) {
    safeSignals.push(`Hosted on known platform ${trustedPlatformDomain}`);
  }

  if (hasIpAddress) {
    suspiciousFindings.push("Hostname is a raw IP address");
  }
  if (hasPunycode) {
    suspiciousFindings.push("Hostname contains punycode");
  }
  if (hasAtSymbol) {
    suspiciousFindings.push("URL contains an @ symbol, which can hide the real destination");
  }
  if (urlShortener) {
    suspiciousFindings.push("URL uses a shortening service");
  }
  if (suspiciousTld) {
    suspiciousFindings.push(`TLD .${tld} is frequently abused in phishing campaigns`);
  }
  if (excessiveSubdomains) {
    suspiciousFindings.push("Hostname uses an unusual number of subdomains");
  }
  if (manyHyphens) {
    suspiciousFindings.push("Hostname uses multiple hyphens");
  }
  if (encodedCharacterCount >= 4) {
    suspiciousFindings.push("URL uses encoded characters that may hide intent");
  }
  if (longUrl) {
    suspiciousFindings.push("URL is unusually long");
  }
  if (redirectHints) {
    suspiciousFindings.push("URL includes redirect-style parameters");
  }
  if (suspiciousKeywords.length > 0) {
    if (officialBrandDomain) {
      contextualNotes.push(
        `Credential-related keywords appear on an official ${officialBrandDomain.brand} domain`
      );
    } else {
      suspiciousFindings.push(
        `URL contains credential or urgency keywords: ${suspiciousKeywords.join(", ")}`
      );
    }
  }
  if (sensitiveQueryParams.length > 0) {
    if (officialBrandDomain) {
      contextualNotes.push(
        `Official domain uses account workflow parameters: ${sensitiveQueryParams.join(", ")}`
      );
    } else {
      suspiciousFindings.push(
        `Query string contains sensitive-looking parameters: ${sensitiveQueryParams.join(", ")}`
      );
    }
  }
  if (brandImpersonation) {
    suspiciousFindings.push(
      `Hostname references ${brandImpersonation.brand} but is not an official domain`
    );
  }

  if (
    usesHttps &&
    !hasIpAddress &&
    !hasPunycode &&
    !urlShortener &&
    !brandImpersonation &&
    suspiciousKeywords.length === 0 &&
    sensitiveQueryParams.length === 0
  ) {
    safeSignals.push("No obvious phishing indicators were detected in the URL structure");
  }

  return {
    normalized_url: normalizedUrl,
    hostname,
    root_domain: rootDomain,
    protocol: parsedUrl.protocol,
    indicators: {
      uses_https: usesHttps,
      has_ip_address: hasIpAddress,
      has_punycode: hasPunycode,
      has_at_symbol: hasAtSymbol,
      excessive_subdomains: excessiveSubdomains,
      common_safe_tld: commonSafeTld,
      suspicious_tld: suspiciousTld,
      url_shortener: urlShortener,
      many_hyphens: manyHyphens,
      encoded_character_count: encodedCharacterCount,
      suspicious_keywords: suspiciousKeywords,
      sensitive_query_params: sensitiveQueryParams,
      redirect_hints: redirectHints,
      official_brand_domain: officialBrandDomain,
      trusted_platform_domain: trustedPlatformDomain,
      brand_impersonation: brandImpersonation,
      safe_signals: safeSignals,
      suspicious_findings: suspiciousFindings,
      contextual_notes: contextualNotes,
    },
    evidence: {
      safe_signals: safeSignals,
      suspicious_findings: suspiciousFindings,
      contextual_notes: contextualNotes,
      summary: uniqueStrings([...safeSignals, ...contextualNotes, ...suspiciousFindings], 12),
    },
  };
}

function sanitizeAiAnalysis(rawAnalysis) {
  const analysis =
    rawAnalysis && typeof rawAnalysis === "object" ? rawAnalysis : {};
  const verdict = normalizeVerdict(analysis.verdict, "Inconclusive");
  const numericConfidence = Math.round(Number(analysis.confidence));

  return {
    verdict,
    is_malicious: verdict === "Malicious",
    confidence: Number.isFinite(numericConfidence) ? clamp(numericConfidence, 0, 99) : 0,
    summary: sanitizeText(analysis.summary, defaultSummaryForVerdict(verdict)),
    analysis: sanitizeText(analysis.analysis, "No explanation was returned."),
    normal_behavior: sanitizeStringArray(analysis.normal_behavior, 6),
    suspicious_behavior: sanitizeStringArray(analysis.suspicious_behavior, 8),
    limitations:
      sanitizeText(analysis.limitations) || "No additional limitations were reported.",
  };
}

async function explainUrlWithGemini(heuristicResult) {
  if (!geminiService.isGeminiAvailable) {
    throw createError(503, "Gemini is required for URL analysis but is not configured.");
  }

  const prompt = `
You are a senior phishing analyst reviewing a single URL.

Use only the evidence below. Do not infer page content, live DNS data, reputation feeds, or domain age.

Rules:
- Return "Safe" when the URL structure is clearly legitimate and the evidence strongly supports normal use.
- Return "Likely Benign" when the structure looks clean but the evidence is not strong enough to guarantee safety.
- Return "Risky" when the URL is suspicious or potentially phishing, but not decisively malicious.
- Return "Malicious" only if the URL structure strongly supports a phishing conclusion.
- Return "Inconclusive" when the available evidence is too limited.
- HTTPS and common production TLDs such as .com, .in, .org, .net, .gov, and .edu are positive signals, but they are not proof by themselves.
- If the hostname exactly matches a known official brand domain or its real subdomain and there are no risky indicators, "Safe" with high confidence is appropriate.
- Known developer tunnel platforms can be legitimate. Random subdomains on them should usually be "Likely Benign" or "Inconclusive" unless stronger phishing indicators exist.
- Confidence must be calibrated from your own explanation. If the URL looks safe from the observed evidence, return "Safe" with a confidence that matches that explanation.
- Confidence rubric:
  - 0 to 25: insufficient or highly uncertain evidence.
  - 26 to 45: weak confidence with limited structural support.
  - 46 to 65: moderate confidence with mixed or incomplete evidence.
  - 66 to 80: strong confidence from mostly consistent indicators.
  - 81 to 95: very strong confidence from clearly legitimate structure or multiple strong phishing indicators.

Evidence JSON:
${JSON.stringify(heuristicResult, null, 2)}
`;

  const response = await geminiService.generateStructuredAnalysis({
    prompt,
    schema: ANALYSIS_SCHEMA,
  });

  return {
    ...sanitizeAiAnalysis(response.data),
    model_used: response.model,
  };
}

async function analyzeUrl(inputUrl) {
  const heuristic = analyzeUrlHeuristics(inputUrl);
  const aiAnalysis = await explainUrlWithGemini(heuristic);

  return {
    analysis_kind: "url",
    analyzed_url: inputUrl,
    normalized_url: heuristic.normalized_url,
    hostname: heuristic.hostname,
    root_domain: heuristic.root_domain,
    protocol: heuristic.protocol,
    indicators: heuristic.indicators,
    evidence: heuristic.evidence,
    recommendations: buildRecommendations(aiAnalysis.verdict),
    ai_analysis: aiAnalysis,
  };
}

module.exports = {
  analyzeUrl,
  analyzeUrlHeuristics,
};

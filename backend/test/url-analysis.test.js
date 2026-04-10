const test = require("node:test");
const assert = require("node:assert/strict");

const geminiService = require("../src/services/gemini-service");
const { analyzeUrl, analyzeUrlHeuristics } = require("../src/services/url-analysis-service");

async function withMockedGemini(mockImplementation, callback) {
  const originalGenerateStructuredAnalysis = geminiService.generateStructuredAnalysis;
  const originalAvailability = geminiService.isGeminiAvailable;

  geminiService.isGeminiAvailable = true;
  geminiService.generateStructuredAnalysis = mockImplementation;

  try {
    await callback();
  } finally {
    geminiService.generateStructuredAnalysis = originalGenerateStructuredAnalysis;
    geminiService.isGeminiAvailable = originalAvailability;
  }
}

test("clean https URL collects safe structural evidence", () => {
  const result = analyzeUrlHeuristics("https://example.com/products");

  assert.equal(result.indicators.uses_https, true);
  assert.ok(result.evidence.safe_signals.includes("Uses HTTPS"));
});

test("brand impersonation URL records suspicious evidence", () => {
  const result = analyzeUrlHeuristics(
    "http://paypal-login-secure.top/verify?redirect=https://paypal.com&token=abc"
  );

  assert.equal(result.indicators.brand_impersonation.brand, "paypal");
  assert.ok(
    result.evidence.suspicious_findings.some(item => item.includes("not an official domain"))
  );
});

test("official brand domains receive stronger benign confidence than generic clean domains", async () => {
  await withMockedGemini(
    async ({ prompt }) => {
      if (prompt.includes('"hostname": "google.com"')) {
        return {
          model: "test-model",
          data: {
            verdict: "Safe",
            is_malicious: false,
            confidence: 93,
            summary: "The domain is the official Google domain and the URL structure is clean.",
            analysis: "The hostname matches Google and no risky structural indicators are present.",
            normal_behavior: ["Official brand domain"],
            suspicious_behavior: [],
            limitations: "This is a structure-only review.",
          },
        };
      }

      return {
        model: "test-model",
        data: {
          verdict: "Likely Benign",
          is_malicious: false,
          confidence: 67,
          summary: "The URL structure looks clean.",
          analysis: "No strong structural phishing indicators were present, but it is not a known official domain.",
          normal_behavior: ["Uses HTTPS"],
          suspicious_behavior: [],
          limitations: "This is a structure-only review.",
        },
      };
    },
    async () => {
      const official = await analyzeUrl("https://google.com");
      const generic = await analyzeUrl("https://example.com/products");

      assert.equal(official.ai_analysis.verdict, "Safe");
      assert.equal(official.indicators.official_brand_domain.brand, "google");
      assert.ok(official.ai_analysis.confidence > generic.ai_analysis.confidence);
    }
  );
});

test("official login paths keep their official brand evidence", () => {
  const result = analyzeUrlHeuristics("https://accounts.google.com/signin/v2/identifier");

  assert.equal(result.indicators.official_brand_domain.brand, "google");
  assert.ok(
    result.evidence.contextual_notes.some(item => item.includes("official google domain"))
  );
});

test("trusted tunnel domains stay distinct from official brand domains", async () => {
  await withMockedGemini(
    async () => ({
      model: "test-model",
      data: {
        verdict: "Likely Benign",
        is_malicious: false,
        confidence: 61,
        summary: "The URL is hosted on a known developer tunnel platform without stronger phishing indicators.",
        analysis: "Random subdomains on devtunnels.ms can be legitimate, so the evidence supports a low-concern verdict.",
        normal_behavior: ["Trusted platform domain"],
        suspicious_behavior: [],
        limitations: "This is a structure-only review.",
      },
    }),
    async () => {
      const result = await analyzeUrl("https://gsf0tz8z-3000.inc1.devtunnels.ms/api/v1/auth");

      assert.equal(result.ai_analysis.verdict, "Likely Benign");
      assert.equal(result.indicators.trusted_platform_domain, "devtunnels.ms");
      assert.ok(result.ai_analysis.confidence < 90);
    }
  );
});

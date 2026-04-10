const { GoogleGenAI } = require("@google/genai");

const { geminiModelCandidates, googleApiKey } = require("../config");

const ai = googleApiKey ? new GoogleGenAI({ apiKey: googleApiKey }) : null;

function parseGeminiJson(rawText) {
  const text = String(rawText || "").trim();
  if (!text) {
    throw new Error("Gemini returned an empty response.");
  }

  try {
    return JSON.parse(text);
  } catch {}

  const fencedMatch = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fencedMatch) {
    return JSON.parse(fencedMatch[1]);
  }

  const firstBrace = text.indexOf("{");
  const lastBrace = text.lastIndexOf("}");
  if (firstBrace !== -1 && lastBrace > firstBrace) {
    return JSON.parse(text.slice(firstBrace, lastBrace + 1));
  }

  throw new Error("Gemini response was not valid JSON.");
}

async function generateStructuredAnalysis({ prompt, schema, temperature = 0.1 }) {
  if (!ai) {
    throw new Error("GOOGLE_API_KEY is not configured.");
  }

  let lastError = null;

  for (const model of geminiModelCandidates) {
    try {
      const response = await ai.models.generateContent({
        model,
        contents: prompt,
        config: {
          temperature,
          responseMimeType: "application/json",
          responseSchema: schema,
        },
      });

      const responseText =
        typeof response.text === "function" ? response.text() : response.text;

      return {
        data: parseGeminiJson(responseText),
        model,
      };
    } catch (error) {
      lastError = error;
    }
  }

  throw lastError || new Error("Gemini analysis failed.");
}

module.exports = {
  generateStructuredAnalysis,
  isGeminiAvailable: Boolean(ai),
};

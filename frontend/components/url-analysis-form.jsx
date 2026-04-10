"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";

import { useAuth } from "@/components/auth-provider";
import { apiRequest } from "@/lib/api";

export function UrlAnalysisForm({ onComplete }) {
  const router = useRouter();
  const { token } = useAuth();
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleSubmit(event) {
    event.preventDefault();
    setLoading(true);
    setError("");

    try {
      const response = await apiRequest("/api/analyze/url", {
        method: "POST",
        token,
        body: { url },
      });

      setUrl("");
      onComplete?.(response.scan);
      router.push(`/dashboard/scan/${response.scan.id}`);
    } catch (submissionError) {
      setError(submissionError.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <form className="panel form-card" onSubmit={handleSubmit}>
      <div className="section-head">
        <h3>Phishing URL analysis</h3>
        <span className="muted">Heuristic scoring plus Gemini narrative review.</span>
      </div>

      <label className="field">
        <span>URL</span>
        <input
          type="url"
          name="url"
          placeholder="https://example.com/login"
          value={url}
          onChange={event => setUrl(event.target.value)}
          required
        />
      </label>

      {error ? <p className="form-error">{error}</p> : null}

      <button type="submit" className="button" disabled={loading}>
        {loading ? "Analyzing..." : "Analyze URL"}
      </button>
    </form>
  );
}

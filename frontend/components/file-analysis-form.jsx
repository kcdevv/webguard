"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";

import { useAuth } from "@/components/auth-provider";
import { apiRequest } from "@/lib/api";
import {
  HYBRID_ANALYSIS_ACCEPT,
  HYBRID_ANALYSIS_MAX_FILE_SIZE_MB,
  HYBRID_ANALYSIS_UPLOAD_ERROR_MESSAGE,
  validateHybridAnalysisUploadSelection,
} from "@/lib/file-upload";

export function FileAnalysisForm({ onComplete }) {
  const router = useRouter();
  const { token } = useAuth();
  const [file, setFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleSubmit(event) {
    event.preventDefault();
    if (!file) {
      setError(HYBRID_ANALYSIS_UPLOAD_ERROR_MESSAGE);
      return;
    }

    setLoading(true);
    setError("");

    try {
      const formData = new FormData();
      formData.append("file", file);

      const response = await apiRequest("/api/analyze/file", {
        method: "POST",
        token,
        formData,
      });

      setFile(null);
      event.target.reset();
      onComplete?.(response.scan);
      router.push(`/dashboard/scan/${response.scan.id}`);
    } catch (submissionError) {
      setError(submissionError.message);
    } finally {
      setLoading(false);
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

  return (
    <form className="panel form-card" onSubmit={handleSubmit}>
      <div className="section-head">
        <h3>Sandbox file analysis</h3>
        <span className="muted">
          Upload an `.exe` or `.zip` sample. WebGuard tries Hybrid Analysis first, then falls back
          to extracted archive inspection for ZIP files or the local Docker sandbox for EXE files
          only when Hybrid Analysis does not complete successfully. The resulting behavior report
          is saved to your history even if you close the frontend. Files up to{" "}
          {HYBRID_ANALYSIS_MAX_FILE_SIZE_MB} MB are accepted.
        </span>
      </div>

      <label className="field">
        <span>Sample file</span>
        <input
          type="file"
          accept={HYBRID_ANALYSIS_ACCEPT}
          onChange={handleFileChange}
          required
        />
      </label>

      {error ? <p className="form-error">{error}</p> : null}

      <button type="submit" className="button button-secondary" disabled={loading || !file}>
        {loading ? "Queueing Hybrid Analysis..." : "Run file in sandbox"}
      </button>
    </form>
  );
}

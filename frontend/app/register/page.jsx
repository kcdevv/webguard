"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

import { useAuth } from "@/components/auth-provider";

export default function RegisterPage() {
  const router = useRouter();
  const { isAuthenticated, register, status } = useAuth();
  const [form, setForm] = useState({
    name: "",
    email: "",
    password: "",
  });
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (status === "authenticated" && isAuthenticated) {
      router.replace("/dashboard");
    }
  }, [isAuthenticated, router, status]);

  async function handleSubmit(event) {
    event.preventDefault();
    setLoading(true);
    setError("");

    try {
      await register(form);
      router.push("/dashboard");
    } catch (submissionError) {
      setError(submissionError.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="auth-page">
      <form className="panel auth-card" onSubmit={handleSubmit}>
        <p className="eyebrow">Create account</p>
        <h1>Open a dedicated WebGuard analyst workspace.</h1>

        <label className="field">
          <span>Name</span>
          <input
            type="text"
            value={form.name}
            onChange={event => setForm({ ...form, name: event.target.value })}
            required
          />
        </label>

        <label className="field">
          <span>Email</span>
          <input
            type="email"
            value={form.email}
            onChange={event => setForm({ ...form, email: event.target.value })}
            required
          />
        </label>

        <label className="field">
          <span>Password</span>
          <input
            type="password"
            value={form.password}
            onChange={event => setForm({ ...form, password: event.target.value })}
            required
          />
        </label>

        <p className="muted form-hint">
          Minimum 8 characters, with upper, lower, and numeric characters.
        </p>

        {error ? <p className="form-error">{error}</p> : null}

        <button type="submit" className="button" disabled={loading}>
          {loading ? "Creating account..." : "Create account"}
        </button>

        <p className="muted auth-footer">
          Already registered? <Link href="/login">Sign in</Link>
        </p>
      </form>
    </main>
  );
}

"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";

import { useAuth } from "@/components/auth-provider";

export function AppShell({ title, subtitle, children }) {
  const pathname = usePathname();
  const router = useRouter();
  const { logout, user } = useAuth();

  return (
    <div className="shell">
      <header className="shell-header">
        <div>
          <Link href="/" className="brand-mark">
            WebGuard
          </Link>
          <p className="brand-caption">Threat review for files, URLs, and analyst workflows.</p>
        </div>
        <nav className="shell-nav">
          <Link
            href="/dashboard"
            className={pathname.startsWith("/dashboard") ? "nav-link nav-link-active" : "nav-link"}
          >
            Dashboard
          </Link>
          <button
            type="button"
            className="button button-ghost"
            onClick={() => {
              logout();
              router.push("/login");
            }}
          >
            Sign out
          </button>
        </nav>
      </header>

      <section className="hero-strip panel">
        <div>
          <p className="eyebrow">Operations Console</p>
          <h1>{title}</h1>
          <p className="muted">{subtitle}</p>
        </div>
        <div className="hero-meta">
          <span className="meta-label">Signed in as</span>
          <strong>{user?.name}</strong>
          <span className="muted">{user?.email}</span>
        </div>
      </section>

      <main className="shell-main">{children}</main>
    </div>
  );
}

"use client";

import { useRouter } from "next/navigation";
import { FormEvent, useState } from "react";
import { Logo } from "@/components/Logo";
import { api, setToken } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const res = mode === "login" ? await api.login(email, password) : await api.register(name, email, password);
      setToken(res.token);
      router.replace("/");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="auth">
      <div className="card auth__card">
        <div className="auth__brand">
          <Logo />
          <div>
            <h1>Sentinel IDS</h1>
            <p className="muted" style={{ margin: 0, fontSize: 12 }}>Intrusion detection · CICIDS 2017</p>
          </div>
        </div>

        <nav className="tabs" role="tablist">
          <button type="button" className={`tab ${mode === "login" ? "is-active" : ""}`} onClick={() => setMode("login")}>
            Sign in
          </button>
          <button type="button" className={`tab ${mode === "register" ? "is-active" : ""}`} onClick={() => setMode("register")}>
            Create account
          </button>
        </nav>

        <form onSubmit={submit}>
          {mode === "register" && (
            <div className="field">
              <label htmlFor="name">Name</label>
              <input id="name" className="input input--text" value={name} onChange={(e) => setName(e.target.value)} required minLength={2} autoComplete="name" />
            </div>
          )}
          <div className="field">
            <label htmlFor="email">Email</label>
            <input id="email" type="email" className="input input--text" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="email" />
          </div>
          <div className="field">
            <label htmlFor="password">Password</label>
            <input id="password" type="password" className="input input--text" value={password} onChange={(e) => setPassword(e.target.value)} required minLength={8}
              autoComplete={mode === "login" ? "current-password" : "new-password"} />
          </div>
          <button type="submit" className="btn btn--primary btn--block" disabled={busy}>
            {busy ? <span className="spinner" /> : mode === "login" ? "Sign in" : "Create account"}
          </button>
          {error && <div className="alert" role="alert">{error}</div>}
        </form>
      </div>
    </main>
  );
}

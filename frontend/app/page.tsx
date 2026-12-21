"use client";

import { useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import { AnalyseFlow } from "@/components/AnalyseFlow";
import { BatchUpload } from "@/components/BatchUpload";
import { Logo } from "@/components/Logo";
import { ModelPanel } from "@/components/ModelPanel";
import { Records } from "@/components/Records";
import { api, getToken, setToken, type ModelInfo, type Sample, type Stats, type User } from "@/lib/api";
import { fmt, pct } from "@/lib/format";

type Tab = "analyse" | "batch" | "records" | "model";
const TABS: [Tab, string][] = [["analyse", "Analyse a flow"], ["batch", "Batch CSV"], ["records", "Records"], ["model", "Model"]];

export default function Dashboard() {
  const router = useRouter();
  const [user, setUser] = useState<User | null>(null);
  const [tab, setTab] = useState<Tab>("analyse");
  const [features, setFeatures] = useState<string[]>([]);
  const [samples, setSamples] = useState<Record<string, Sample>>({});
  const [model, setModel] = useState<ModelInfo | null>(null);
  const [stats, setStats] = useState<Stats | null>(null);
  const [health, setHealth] = useState<{ ok: boolean; text: string }>({ ok: false, text: "Connecting…" });
  const [refreshKey, setRefreshKey] = useState(0);

  const refreshStats = useCallback(() => {
    api.stats().then(setStats).catch(() => undefined);
    setRefreshKey((k) => k + 1);
  }, []);

  useEffect(() => {
    if (!getToken()) {
      router.replace("/login");
      return;
    }
    api.me()
      .then(({ user }) => {
        setUser(user);
        refreshStats();
      })
      .catch(() => router.replace("/login"));

    api.health()
      .then((h) => setHealth({ ok: h.status === "ok", text: `PHP API v${h.version} · ML ${h.ml_service}` }))
      .catch((e: Error) => setHealth({ ok: false, text: e.message.includes("503") ? "ML service unavailable" : "API unavailable" }));
    Promise.all([api.features(), api.samples(), api.model()])
      .then(([f, s, m]) => {
        setFeatures(f.features);
        setSamples(s);
        setModel(m);
      })
      .catch(() => undefined);
  }, [router, refreshStats]);

  async function logout() {
    await api.logout().catch(() => undefined);
    setToken(null);
    router.replace("/login");
  }

  if (!user) return <main className="auth"><p className="muted">Loading…</p></main>;

  return (
    <>
      <header className="topbar">
        <div className="brand">
          <Logo />
          <div>
            <h1>Sentinel IDS</h1>
            <p>Network intrusion detection · trained on CICIDS 2017</p>
          </div>
        </div>
        <div className="topbar__right">
          <span className={`status ${health.ok ? "status--ok" : "status--err"}`} data-testid="health">
            <span className="dot" />{health.text}
          </span>
          <span className="user-chip">{user.name}</span>
          <button type="button" className="btn btn--sm btn--ghost" onClick={logout}>Sign out</button>
        </div>
      </header>

      <main className="wrap">
        <section className="stats">
          <div className="stat"><span className="stat__label">Flows analysed</span><span className="stat__value">{fmt(stats?.flows ?? 0)}</span></div>
          <div className="stat stat--danger"><span className="stat__label">Attacks detected</span><span className="stat__value">{fmt(stats?.attacks ?? 0)}</span></div>
          <div className="stat stat--ok"><span className="stat__label">Benign</span><span className="stat__value">{fmt(stats?.benign ?? 0)}</span></div>
          <div className="stat"><span className="stat__label">Attack rate</span><span className="stat__value">{pct(stats?.attack_rate ?? 0)}</span></div>
        </section>

        <nav className="tabs" role="tablist">
          {TABS.map(([id, label]) => (
            <button key={id} type="button" role="tab" aria-selected={tab === id}
              className={`tab ${tab === id ? "is-active" : ""}`} onClick={() => setTab(id)}>
              {label}
            </button>
          ))}
        </nav>

        <div hidden={tab !== "analyse"}><AnalyseFlow features={features} samples={samples} onSaved={refreshStats} /></div>
        <div hidden={tab !== "batch"}><BatchUpload onSaved={refreshStats} /></div>
        <div hidden={tab !== "records"}><Records refreshKey={refreshKey} onChanged={refreshStats} /></div>
        <div hidden={tab !== "model"}><ModelPanel info={model} /></div>
      </main>
      <footer className="foot">Sentinel IDS · Next.js + PHP + Python ML · DevOps capstone</footer>
    </>
  );
}

"use client";

import { useCallback, useEffect, useState } from "react";
import { api, type DetectionRecord, type RecordList } from "@/lib/api";
import { compactNumber, fmt, pct, predictionClass } from "@/lib/format";
import { BatchResults } from "./BatchResults";
import { Verdict } from "./Verdict";

export function Records({ refreshKey, onChanged }: { refreshKey: number; onChanged: () => void }) {
  const [list, setList] = useState<RecordList | null>(null);
  const [page, setPage] = useState(1);
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState<DetectionRecord | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      setList(await api.records(page, filter));
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load records.");
    }
  }, [page, filter]);

  useEffect(() => { void load(); }, [load, refreshKey]);

  async function open(id: number) {
    try {
      setSelected(await api.record(id));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load the record.");
    }
  }

  async function remove(id: number) {
    if (!window.confirm("Delete this detection record?")) return;
    try {
      await api.deleteRecord(id);
      setSelected(null);
      onChanged();
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Delete failed.");
    }
  }

  const pages = list ? Math.max(1, Math.ceil(list.total / list.per_page)) : 1;
  const d = selected?.details;

  return (
    <section className="grid grid--full">
      <div className="card">
        <div className="card__head">
          <h2>Detection records</h2>
          <span className="muted">{list ? `${fmt(list.total)} total` : ""}</span>
        </div>
        <div className="toolbar">
          {[["", "All"], ["ATTACK", "Attacks"], ["BENIGN", "Benign"]].map(([value, label]) => (
            <button key={value} type="button" className={`btn btn--sm ${filter === value ? "btn--primary" : "btn--ghost"}`}
              onClick={() => { setFilter(value); setPage(1); }}>
              {label}
            </button>
          ))}
        </div>
        {error && <div className="alert">{error}</div>}
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr><th>#</th><th>Type</th><th>Label / file</th><th>Result</th><th>Flows</th><th>Attack prob.</th><th>Risk</th><th>When</th></tr>
            </thead>
            <tbody>
              {list?.items.length === 0 && (
                <tr><td colSpan={8} className="muted">No records yet. Analyse a flow or upload a CSV.</td></tr>
              )}
              {list?.items.map((r) => (
                <tr key={r.id} className={`clickable ${selected?.id === r.id ? "is-selected" : ""}`} onClick={() => open(r.id)}>
                  <td className="num">{r.id}</td>
                  <td><span className="pill pill--kind">{r.kind}</span></td>
                  <td>{r.label}</td>
                  <td><span className={`pill pill--${predictionClass(r.prediction)}`}>{r.prediction}</span></td>
                  <td className="num">{r.kind === "batch" ? `${fmt(r.attacks)}/${fmt(r.flows)}` : "1"}</td>
                  <td className="num">{pct(r.attack_probability)}</td>
                  <td className={`risk-${r.risk}`}>{r.risk}</td>
                  <td className="muted">{new Date(r.created_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="pager">
          <button type="button" className="btn btn--sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button>
          <span className="muted">Page {page} of {pages}</span>
          <button type="button" className="btn btn--sm" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</button>
        </div>
      </div>

      {selected && (
        <div className="card" data-testid="record-detail">
          <div className="card__head">
            <h2>Record #{selected.id} · {selected.label}</h2>
            <div style={{ display: "flex", gap: 8 }}>
              <button type="button" className="btn btn--sm btn--ghost btn--danger" onClick={() => remove(selected.id)}>Delete</button>
              <button type="button" className="btn btn--sm btn--ghost" onClick={() => setSelected(null)}>Close</button>
            </div>
          </div>
          {selected.kind === "single" && d?.result && (
            <div className="grid">
              <Verdict result={d.result} />
              <div className="table-wrap">
                <table className="table">
                  <thead><tr><th>Feature sent</th><th>Value</th></tr></thead>
                  <tbody>
                    {Object.entries(d.features ?? {}).map(([k, v]) => (
                      <tr key={k}><td>{k}</td><td className="num">{compactNumber(v)}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
          {selected.kind === "batch" && d?.summary && d.results && (
            <BatchResults summary={d.summary} results={d.results} truncated={d.truncated} />
          )}
        </div>
      )}
    </section>
  );
}

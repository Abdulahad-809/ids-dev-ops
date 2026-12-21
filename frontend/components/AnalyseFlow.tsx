"use client";

import { FormEvent, useMemo, useState } from "react";
import { api, type FlowResult, type Sample } from "@/lib/api";
import { compactNumber, parseFeatureInputs } from "@/lib/format";
import { Verdict } from "./Verdict";

// The model's most influential inputs, shown up front.
const KEY_FEATURES = [
  "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
  "Total Length of Fwd Packets", "Total Length of Bwd Packets",
  "Bwd Packet Length Max", "Bwd Packet Length Mean", "Bwd Packet Length Std",
  "Max Packet Length", "Avg Fwd Segment Size", "Flow IAT Mean", "Fwd IAT Std",
  "Init_Win_bytes_forward", "Init_Win_bytes_backward",
];

interface Props {
  features: string[];
  samples: Record<string, Sample>;
  onSaved: () => void;
}

export function AnalyseFlow({ features, samples, onSaved }: Props) {
  const [values, setValues] = useState<Record<string, string>>({});
  const [preset, setPreset] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [result, setResult] = useState<FlowResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const keyFeatures = useMemo(() => KEY_FEATURES.filter((f) => features.includes(f)), [features]);
  const filled = Object.values(values).filter((v) => v.trim() !== "").length;

  function setValue(name: string, value: string) {
    setValues((v) => ({ ...v, [name]: value }));
    setPreset(null);
  }

  function loadSample(key: string) {
    const s = samples[key];
    setValues(Object.fromEntries(Object.entries(s.features).map(([k, v]) => [k, compactNumber(v)])));
    setPreset(key);
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    const { features: parsed, errors } = parseFeatureInputs(values);
    if (errors.length) return setError(errors[0]);
    if (!Object.keys(parsed).length) return setError("Enter at least one feature value or load an example flow.");
    setError("");
    setBusy(true);
    try {
      const record = await api.analyzeFlow(parsed, preset ? samples[preset].name : "Custom flow");
      setResult(record.details?.result ?? null);
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Analysis failed.");
    } finally {
      setBusy(false);
    }
  }

  const field = (f: string, prefix: string) => (
    <div className="field" key={prefix + f} hidden={prefix === "a" && filter !== "" && !f.toLowerCase().includes(filter.toLowerCase())}>
      <label htmlFor={`${prefix}-${f}`} title={f}>{f}</label>
      <input id={`${prefix}-${f}`} className="input" inputMode="decimal" placeholder="0"
        value={values[f] ?? ""} onChange={(e) => setValue(f, e.target.value)} />
    </div>
  );

  return (
    <section className="grid">
      <div className="card">
        <div className="card__head">
          <h2>Flow features</h2>
          <button type="button" className="btn btn--ghost btn--sm" onClick={() => { setValues({}); setPreset(null); }}>
            Clear
          </button>
        </div>
        <p className="muted">Load an example flow or enter CICFlowMeter values. Blank fields are treated as 0.</p>
        <div className="presets">
          {Object.entries(samples).map(([key, s]) => (
            <button key={key} type="button" title={s.description} data-sample={key}
              className={`preset ${s.expected === "ATTACK" ? "preset--attack" : ""} ${preset === key ? "is-active" : ""}`}
              onClick={() => loadSample(key)}>
              {s.name}
            </button>
          ))}
        </div>

        <form onSubmit={submit} autoComplete="off">
          <h3 className="subhead">Most influential features</h3>
          <div className="fields">{keyFeatures.map((f) => field(f, "k"))}</div>
          <details className="all-fields">
            <summary>All {features.length} features {filled > 0 && <span className="muted">· {filled} filled</span>}</summary>
            <input type="search" className="input input--text" placeholder="Filter features…" value={filter} onChange={(e) => setFilter(e.target.value)} />
            <div className="fields fields--dense">{features.map((f) => field(f, "a"))}</div>
          </details>
          <button type="submit" className="btn btn--primary btn--block" disabled={busy}>
            {busy ? <><span className="spinner" /> Analysing…</> : "Analyse flow"}
          </button>
        </form>
      </div>

      <div className="col">
        <Verdict result={result} error={error} />
        <div className="card">
          <h2>How it works</h2>
          <p className="muted" style={{ margin: 0 }}>
            The browser sends the flow to the <strong>PHP API</strong>, which validates it, asks the
            <strong> Python ML service</strong> for a prediction over the internal Docker network, assigns the
            risk level and saves it as a detection record in your history.
          </p>
        </div>
      </div>
    </section>
  );
}

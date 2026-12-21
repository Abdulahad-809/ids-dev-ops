"use client";

import { DragEvent, useState } from "react";
import { api, type DetectionRecord } from "@/lib/api";
import { BatchResults } from "./BatchResults";

export function BatchUpload({ onSaved }: { onSaved: () => void }) {
  const [over, setOver] = useState(false);
  const [fileInfo, setFileInfo] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [record, setRecord] = useState<DetectionRecord | null>(null);

  async function upload(file: File) {
    setFileInfo(`${file.name} · ${(file.size / 1024).toFixed(1)} KB`);
    setError("");
    setRecord(null);
    setBusy(true);
    try {
      setRecord(await api.analyzeCsv(file));
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed.");
    } finally {
      setBusy(false);
    }
  }

  function onDrop(e: DragEvent) {
    e.preventDefault();
    setOver(false);
    const file = e.dataTransfer.files[0];
    if (file) void upload(file);
  }

  const details = record?.details;
  return (
    <section className="grid grid--full">
      <div className="card">
        <h2>Batch analysis</h2>
        <p className="muted">
          Upload a CICIDS 2017 / CICFlowMeter CSV. The PHP API trims column names, rejects rows with missing or
          infinite values and ignores <code>Destination Port</code>, just like training. If a <code>Label</code> column
          is present it also computes accuracy, precision, recall, F1 and the confusion matrix. Try{" "}
          <code>dataset/sample_flows.csv</code> from the repository.
        </p>
        <label className={`drop ${over ? "is-over" : ""}`}
          onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={onDrop}>
          <input type="file" accept=".csv" hidden data-testid="csv-input"
            onChange={(e) => { const f = e.target.files?.[0]; if (f) void upload(f); e.target.value = ""; }} />
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M12 16V4m0 0-4 4m4-4 4 4M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span><strong>Drop a CSV here</strong> or click to choose</span>
          <span className="muted">{fileInfo}</span>
        </label>
        {busy && <p className="muted">Analysing flows…</p>}
        {error && <div className="alert" role="alert">{error}</div>}
        {details?.summary && details.results && (
          <BatchResults summary={details.summary} results={details.results} truncated={details.truncated} />
        )}
      </div>
    </section>
  );
}

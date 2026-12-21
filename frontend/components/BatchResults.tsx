import type { BatchSummary, FlowResult } from "@/lib/api";
import { fmt, pct, predictionClass } from "@/lib/format";

export function BatchResults({ summary: s, results, truncated }: { summary: BatchSummary; results: FlowResult[]; truncated?: boolean }) {
  const valid = s.valid_rows || 1;
  const hasActual = results.some((r) => r.actual);

  return (
    <div data-testid="batch-results">
      <div className="summary">
        <div><span>Rows</span><strong>{fmt(s.rows)}</strong></div>
        <div><span>Attacks</span><strong style={{ color: "var(--danger)" }}>{fmt(s.attacks)}</strong></div>
        <div><span>Benign</span><strong style={{ color: "var(--ok)" }}>{fmt(s.benign)}</strong></div>
        <div><span>Invalid rows</span><strong>{fmt(s.invalid_rows)}</strong></div>
        <div><span>Time</span><strong>{s.seconds}s</strong></div>
      </div>
      <div className="bar-split" title={`${pct(s.attacks / valid)} attacks`}>
        <div className="a" style={{ width: `${(s.attacks / valid) * 100}%` }} />
        <div className="b" style={{ width: `${(s.benign / valid) * 100}%` }} />
      </div>

      {s.metrics && (
        <>
          <h3 className="subhead">Evaluation against the Label column ({fmt(s.labelled_rows ?? 0)} rows)</h3>
          <div className="metrics-grid">
            <div className="summary summary--4">
              <div><span>Accuracy</span><strong>{pct(s.metrics.accuracy, 2)}</strong></div>
              <div><span>Precision</span><strong>{pct(s.metrics.precision, 2)}</strong></div>
              <div><span>Recall</span><strong>{pct(s.metrics.recall, 2)}</strong></div>
              <div><span>F1 score</span><strong>{pct(s.metrics.f1_score, 2)}</strong></div>
            </div>
            <div className="cm">
              <div className="h" /><div className="h">Pred benign</div><div className="h">Pred attack</div>
              <div className="h">Benign</div><div className="good">TN {fmt(s.metrics.confusion_matrix.tn)}</div><div className="bad">FP {fmt(s.metrics.confusion_matrix.fp)}</div>
              <div className="h">Attack</div><div className="bad">FN {fmt(s.metrics.confusion_matrix.fn)}</div><div className="good">TP {fmt(s.metrics.confusion_matrix.tp)}</div>
            </div>
          </div>
        </>
      )}

      <h3 className="subhead">Per-flow results{truncated ? ` (first ${results.length}, attacks first)` : ""}</h3>
      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr><th>Row</th><th>Prediction</th>{hasActual && <th>Actual</th>}<th>Attack prob.</th><th>Risk</th></tr>
          </thead>
          <tbody>
            {results.map((r) => (
              <tr key={r.row}>
                <td className="num">{(r.row ?? 0) + 1}</td>
                <td><span className={`pill pill--${predictionClass(r.prediction)}`}>{r.prediction}</span></td>
                {hasActual && <td>{r.actual && <span className={`pill pill--${predictionClass(r.actual)}`}>{r.actual}</span>}</td>}
                <td className="num">{r.attack_probability !== undefined ? pct(r.attack_probability) : "—"}</td>
                <td className={r.risk ? `risk-${r.risk}` : "muted"}>{r.risk ?? r.error}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

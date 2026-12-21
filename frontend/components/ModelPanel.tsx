import type { ModelInfo } from "@/lib/api";
import { pct } from "@/lib/format";

export function ModelPanel({ info }: { info: ModelInfo | null }) {
  if (!info) return <p className="muted">Loading model information…</p>;
  const max = Math.max(...info.top_features.map((f) => f.importance)) || 1;

  return (
    <section className="grid">
      <div className="card">
        <h2>Deployed model</h2>
        <dl className="kv">
          <dt>Algorithm</dt><dd>{info.type}</dd>
          <dt>Trees</dt><dd>{info.n_estimators}</dd>
          <dt>Max depth</dt><dd>{info.max_depth}</dd>
          <dt>Input features</dt><dd>{info.n_features}</dd>
          <dt>Classes</dt><dd>0 = BENIGN, 1 = ATTACK</dd>
          <dt>Dataset</dt><dd>{info.dataset}</dd>
        </dl>
        <h3 className="subhead">Notebook test-set results</h3>
        <p className="muted">80/20 stratified split, random_state=42, 442,406 test flows. The model with the higher F1 is deployed.</p>
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Model</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th></tr></thead>
            <tbody>
              {info.notebook_results.map((r) => (
                <tr key={r.model}>
                  <td>{r.model}{r.deployed && <span className="deployed-tag">deployed</span>}</td>
                  <td className="num">{pct(r.accuracy, 2)}</td>
                  <td className="num">{pct(r.precision, 2)}</td>
                  <td className="num">{pct(r.recall, 2)}</td>
                  <td className="num">{pct(r.f1_score, 2)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <div className="card">
        <h2>Top feature importances</h2>
        {info.top_features.map((f) => (
          <div className="imp" key={f.feature}>
            <span className="name" title={f.feature}>{f.feature}</span>
            <div className="track"><div className="fill" style={{ width: `${(f.importance / max) * 100}%` }} /></div>
            <span className="val">{f.importance.toFixed(3)}</span>
          </div>
        ))}
        <h3 className="subhead">Architecture</h3>
        <p className="muted" style={{ margin: 0 }}>
          Next.js UI → PHP 8.3 REST API (users, records, CSV validation, metrics) → Python Flask ML service
          (scikit-learn Random Forest). The three services run as separate containers on one Docker bridge network.
        </p>
      </div>
    </section>
  );
}

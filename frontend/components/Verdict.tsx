import type { FlowResult } from "@/lib/api";
import { pct } from "@/lib/format";

const C = 2 * Math.PI * 45;

export function Verdict({ result, error }: { result: FlowResult | null; error?: string }) {
  if (error) {
    return (
      <div className="card verdict">
        <div className="alert" role="alert">{error}</div>
      </div>
    );
  }
  if (!result || result.attack_probability === undefined) {
    return (
      <div className="card verdict">
        <p className="verdict__empty">Run an analysis to see the verdict.</p>
      </div>
    );
  }

  const p = result.attack_probability;
  const attack = result.prediction === "ATTACK";
  return (
    <div className={`card verdict ${attack ? "verdict--attack" : "verdict--benign"}`} data-testid="verdict">
      <div className="verdict__top">
        <svg className="gauge" viewBox="0 0 110 110" role="img" aria-label={`Attack probability ${pct(p)}`}>
          <circle className="track" cx="55" cy="55" r="45" />
          <circle className="bar" cx="55" cy="55" r="45" stroke={attack ? "var(--danger)" : "var(--ok)"}
            strokeDasharray={C} strokeDashoffset={C * (1 - p)} />
          <text x="55" y="58" textAnchor="middle">{pct(p, 0)}</text>
          <text className="sub" x="55" y="73" textAnchor="middle">attack prob.</text>
        </svg>
        <div>
          <div className="muted">Verdict</div>
          <div className="verdict__label">{attack ? "INTRUSION" : "BENIGN"}</div>
          <div className="muted">
            {attack ? "This flow matches attack traffic patterns." : "No malicious pattern detected in this flow."}
          </div>
        </div>
      </div>
      <div className="meta">
        <div><span>Risk level</span><strong className={`risk-${result.risk}`}>{result.risk}</strong></div>
        <div><span>Confidence</span><strong>{pct(result.confidence ?? 0)}</strong></div>
        <div><span>Benign prob.</span><strong>{pct(1 - p)}</strong></div>
      </div>
    </div>
  );
}

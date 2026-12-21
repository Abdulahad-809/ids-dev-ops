export const pct = (x: number, digits = 1): string => `${(x * 100).toFixed(digits)}%`;

export const fmt = (n: number): string => n.toLocaleString("en-US");

export function predictionClass(prediction: string): "attack" | "benign" | "invalid" {
  if (prediction === "ATTACK") return "attack";
  if (prediction === "BENIGN") return "benign";
  return "invalid";
}

/**
 * Turn the form's text inputs into numeric features.
 * Blank fields are skipped (the model treats them as 0); anything else must be a finite number.
 */
export function parseFeatureInputs(values: Record<string, string>): {
  features: Record<string, number>;
  errors: string[];
} {
  const features: Record<string, number> = {};
  const errors: string[] = [];
  for (const [name, raw] of Object.entries(values)) {
    const text = raw.trim();
    if (text === "") continue;
    const n = Number(text);
    if (!Number.isFinite(n)) errors.push(`${name} must be a number`);
    else features[name] = n;
  }
  return { features, errors };
}

/** Display a feature value compactly (sample flows have long floats). */
export function compactNumber(value: number): string {
  return String(Number(value.toFixed(4)));
}

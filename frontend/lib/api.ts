// Client for the PHP backend REST API (backend-php/src/App.php).

export type Prediction = "ATTACK" | "BENIGN" | "INVALID";
export type Risk = "Low" | "Medium" | "High" | "Critical";

export interface User {
  id: number;
  name: string;
  email: string;
}

export interface AuthResponse {
  token: string;
  expires_at: number;
  user: User;
}

export interface FlowResult {
  row?: number;
  prediction: Prediction;
  attack_probability?: number;
  confidence?: number;
  risk?: Risk;
  actual?: "ATTACK" | "BENIGN";
  error?: string;
}

export interface Metrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  confusion_matrix: { tn: number; fp: number; fn: number; tp: number };
}

export interface BatchSummary {
  file: string;
  rows: number;
  valid_rows: number;
  invalid_rows: number;
  attacks: number;
  benign: number;
  risk_counts: Partial<Record<Risk, number>>;
  seconds: number;
  metrics?: Metrics;
  labelled_rows?: number;
}

export interface DetectionRecord {
  id: number;
  kind: "single" | "batch";
  label: string;
  prediction: "ATTACK" | "BENIGN";
  attack_probability: number;
  risk: Risk;
  flows: number;
  attacks: number;
  created_at: string;
  details?: {
    features?: Record<string, number>;
    result?: FlowResult;
    summary?: BatchSummary;
    results?: FlowResult[];
    truncated?: boolean;
  };
}

export interface RecordList {
  items: DetectionRecord[];
  total: number;
  page: number;
  per_page: number;
}

export interface Stats {
  records: number;
  flows: number;
  attacks: number;
  benign: number;
  attack_rate: number;
}

export interface Sample {
  name: string;
  description: string;
  expected: "ATTACK" | "BENIGN";
  features: Record<string, number>;
}

export interface ModelInfo {
  type: string;
  n_features: number;
  n_estimators: number | null;
  max_depth: number | null;
  dataset: string;
  top_features: { feature: string; importance: number }[];
  notebook_results: {
    model: string;
    accuracy: number;
    precision: number;
    recall: number;
    f1_score: number;
    deployed: boolean;
  }[];
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

const TOKEN_KEY = "sentinel.token";

/**
 * Where the PHP API lives. NEXT_PUBLIC_API_URL wins when set at build time;
 * otherwise use the same host as the page on port 8080, so one build works
 * locally (localhost:8080) and on EC2 (<public-ip>:8080) without rebuilding.
 */
export function apiBase(
  envUrl: string | undefined = process.env.NEXT_PUBLIC_API_URL,
  loc: Pick<Location, "protocol" | "hostname"> | undefined = typeof window === "undefined"
    ? undefined
    : window.location,
): string {
  if (envUrl) return envUrl.replace(/\/+$/, "");
  if (!loc) return "http://localhost:8080";
  return `${loc.protocol}//${loc.hostname}:8080`;
}

export function getToken(): string | null {
  try {
    return window.localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setToken(token: string | null): void {
  try {
    if (token) window.localStorage.setItem(TOKEN_KEY, token);
    else window.localStorage.removeItem(TOKEN_KEY);
  } catch {
    /* storage unavailable: session lasts for this page only */
  }
}

interface RequestOptions {
  method?: string;
  json?: unknown;
  form?: FormData;
  auth?: boolean;
}

export async function request<T>(
  path: string,
  { method = "GET", json, form, auth = true }: RequestOptions = {},
  fetchImpl: typeof fetch = fetch,
): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  const token = auth ? getToken() : null;
  if (token) headers.Authorization = `Bearer ${token}`;
  let body: BodyInit | undefined;
  if (json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(json);
  } else if (form) {
    body = form;
  }

  let res: Response;
  try {
    res = await fetchImpl(`${apiBase()}${path}`, { method, headers, body });
  } catch {
    throw new ApiError(0, `Cannot reach the API at ${apiBase()}.`);
  }
  const data = (await res.json().catch(() => ({}))) as { error?: string };
  if (!res.ok) {
    if (res.status === 401 && auth) setToken(null);
    throw new ApiError(res.status, data.error || `Request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  health: () => request<{ status: string; ml_service: string; version: string }>("/api/health", { auth: false }),
  register: (name: string, email: string, password: string) =>
    request<AuthResponse>("/api/auth/register", { method: "POST", json: { name, email, password }, auth: false }),
  login: (email: string, password: string) =>
    request<AuthResponse>("/api/auth/login", { method: "POST", json: { email, password }, auth: false }),
  me: () => request<{ user: User }>("/api/auth/me"),
  logout: () => request<{ status: string }>("/api/auth/logout", { method: "POST" }),
  model: () => request<ModelInfo>("/api/model", { auth: false }),
  features: () => request<{ features: string[] }>("/api/features", { auth: false }),
  samples: () => request<Record<string, Sample>>("/api/samples", { auth: false }),
  stats: () => request<Stats>("/api/stats"),
  analyzeFlow: (features: Record<string, number>, label: string) =>
    request<DetectionRecord>("/api/detections", { method: "POST", json: { features, label } }),
  analyzeCsv: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    return request<DetectionRecord>("/api/detections/batch", { method: "POST", form });
  },
  records: (page = 1, prediction = "") =>
    request<RecordList>(`/api/detections?page=${page}&per_page=10${prediction ? `&prediction=${prediction}` : ""}`),
  record: (id: number) => request<DetectionRecord>(`/api/detections/${id}`),
  deleteRecord: (id: number) => request<{ status: string }>(`/api/detections/${id}`, { method: "DELETE" }),
};

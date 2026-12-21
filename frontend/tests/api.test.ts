import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, apiBase, getToken, request, setToken } from "@/lib/api";

const jsonResponse = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

afterEach(() => {
  setToken(null);
  vi.restoreAllMocks();
});

describe("apiBase", () => {
  it("prefers the build-time URL and trims trailing slashes", () => {
    expect(apiBase("http://api.example.com/", undefined)).toBe("http://api.example.com");
  });

  it("uses the page host on port 8080 otherwise", () => {
    expect(apiBase(undefined, { protocol: "http:", hostname: "13.60.1.2" })).toBe("http://13.60.1.2:8080");
  });

  it("falls back to localhost without a window", () => {
    expect(apiBase(undefined, undefined)).toBe("http://localhost:8080");
  });
});

describe("request", () => {
  it("sends the bearer token and JSON body", async () => {
    setToken("abc123");
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(201, { id: 7 }));
    const data = await request<{ id: number }>("/api/detections", { method: "POST", json: { a: 1 } }, fetchMock);

    expect(data.id).toBe(7);
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toMatch(/\/api\/detections$/);
    expect(init.headers.Authorization).toBe("Bearer abc123");
    expect(init.headers["Content-Type"]).toBe("application/json");
    expect(init.body).toBe('{"a":1}');
  });

  it("raises ApiError with the server message and clears the token on 401", async () => {
    setToken("expired");
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(401, { error: "Sign in required." }));
    await expect(request("/api/stats", {}, fetchMock)).rejects.toEqual(new ApiError(401, "Sign in required."));
    expect(getToken()).toBeNull();
  });

  it("reports network failures clearly", async () => {
    const fetchMock = vi.fn().mockRejectedValue(new TypeError("Failed to fetch"));
    await expect(request("/api/health", { auth: false }, fetchMock)).rejects.toMatchObject({ status: 0 });
  });
});

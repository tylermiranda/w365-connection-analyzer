import { describe, expect, it } from "vitest";
import { handleAnalyze, estimateNeurons } from "../src/worker/ai";
import { handleEdge, handleHealth, handleSpeed, type WorkerEnv } from "../src/worker/edge";
import { handleCreateSession, handleGetSession, handleUploadSession } from "../src/worker/sessions";

/**
 * Lightweight deterministic in-memory SQLite-like D1 mock for testing Worker handlers
 * including atomic neuron cap reservation, rate limits, and session lifecycle.
 */
function createMockD1() {
  const sessions = new Map<
    string,
    {
      id: string;
      write_token_hash: string;
      status: "pending" | "ready";
      payload_json: string | null;
      created_at: number;
      expires_at: number;
    }
  >();
  const aiDaily = new Map<string, { neurons_used: number; requests_count: number; updated_at: number }>();
  const rateLimits = new Map<string, { count: number; expires_at: number }>();

  const db = {
    prepare(sql: string) {
      let bindings: unknown[] = [];
      const stmt = {
        bind(...args: unknown[]) {
          bindings = args;
          return stmt;
        },
        async run() {
          if (sql.includes("INSERT INTO sessions")) {
            const [id, hash, created, expires] = bindings as [string, string, number, number];
            sessions.set(id, {
              id,
              write_token_hash: hash,
              status: "pending",
              payload_json: null,
              created_at: created,
              expires_at: expires,
            });
            return { success: true, meta: { changes: 1 } };
          }
          if (sql.includes("UPDATE sessions SET status = 'ready'")) {
            const [payload, id, nowSec] = bindings as [string, string, number];
            const row = sessions.get(id);
            if (!row || row.expires_at <= nowSec) return { success: true, meta: { changes: 0 } };
            row.status = "ready";
            row.payload_json = payload;
            return { success: true, meta: { changes: 1 } };
          }
          if (sql.includes("DELETE FROM sessions WHERE id = ?")) {
            const [id] = bindings as [string];
            const deleted = sessions.delete(id) ? 1 : 0;
            return { success: true, meta: { changes: deleted } };
          }
          if (sql.includes("INSERT INTO rate_limits")) {
            const [key, expires] = bindings as [string, number];
            const prev = rateLimits.get(key);
            rateLimits.set(key, { count: (prev?.count ?? 0) + 1, expires_at: expires });
            return { success: true, meta: { changes: 1 } };
          }
          if (sql.includes("INSERT INTO ai_daily_usage")) {
            const [day, now] = bindings as [string, number];
            if (!aiDaily.has(day)) {
              aiDaily.set(day, { neurons_used: 0, requests_count: 0, updated_at: now });
            }
            return { success: true, meta: { changes: 1 } };
          }
          if (sql.includes("neurons_used = neurons_used + ?")) {
            const [add, now, day, checkAdd, cap] = bindings as [number, number, string, number, number];
            const row = aiDaily.get(day);
            if (!row || row.neurons_used + checkAdd > cap) {
              return { success: true, meta: { changes: 0 } };
            }
            row.neurons_used += add;
            row.requests_count += 1;
            row.updated_at = now;
            return { success: true, meta: { changes: 1 } };
          }
          if (sql.includes("MAX(0, neurons_used - ?)")) {
            const [sub, now, day] = bindings as [number, number, string];
            const row = aiDaily.get(day);
            if (row) {
              row.neurons_used = Math.max(0, row.neurons_used - sub);
              row.updated_at = now;
            }
            return { success: true, meta: { changes: 1 } };
          }
          return { success: true, meta: { changes: 0 } };
        },
        async first<T>() {
          if (sql.includes("FROM sessions WHERE id = ?")) {
            const [id] = bindings as [string];
            return (sessions.get(id) ?? null) as T | null;
          }
          if (sql.includes("FROM rate_limits WHERE bucket_key = ?")) {
            const [key] = bindings as [string];
            return (rateLimits.get(key) ?? null) as T | null;
          }
          if (sql.includes("FROM ai_daily_usage WHERE day_utc = ?")) {
            const [day] = bindings as [string];
            return (aiDaily.get(day) ?? null) as T | null;
          }
          return null;
        },
      };
      return stmt;
    },
    async batch() {
      return [];
    },
  };

  return { db: db as unknown as D1Database, sessions, aiDaily, rateLimits };
}

function makeEnv(overrides: Partial<WorkerEnv> = {}): WorkerEnv {
  const { db } = createMockD1();
  return {
    ASSETS: { fetch: async () => new Response("ok") } as unknown as Fetcher,
    DB: db,
    AI: {
      run: async () => ({
        response: "All paths look healthy. Windows 365 UDP 3478 and Citrix EDT UDP 443 are open.",
        usage: { prompt_tokens: 450, completion_tokens: 180 },
      }),
    } as unknown as Ai,
    AI_DAILY_NEURON_CAP: "8000",
    AI_RATE_LIMIT_PER_HOUR: "20",
    SESSION_TTL_SECONDS: "900",
    TURNSTILE_SITE_KEY: "1x00000000000000000000BB",
    TURNSTILE_SECRET_KEY: "1x0000000000000000000000000000000AA",
    IP_HASH_SALT: "test-salt",
    ...overrides,
  };
}

describe("Worker Edge, Speed & Health routes", () => {
  it("returns health metadata including script hashes and 8000 neuron cap", async () => {
    const env = makeEnv();
    const res = handleHealth(env);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.ok).toBe(true);
    expect(body.dailyNeuronCap).toBe(8000);
    expect(body.scriptHashes).toBeTruthy();
  });

  it("reads edge telemetry and clamps speed payload size", async () => {
    const edgeReq = new Request("https://w365check.tylermiranda.com/api/edge", {
      headers: { "CF-Connecting-IP": "198.51.100.42" },
    });
    const edgeRes = handleEdge(edgeReq);
    const edgeBody = (await edgeRes.json()) as { ip: string };
    expect(edgeBody.ip).toBe("198.51.100.42");

    const speedRes = handleSpeed(new Request("https://w365check.tylermiranda.com/api/speed?bytes=10240"));
    expect(speedRes.status).toBe(200);
    expect(speedRes.headers.get("Content-Length")).toBe("10240");
    const buf = await speedRes.arrayBuffer();
    expect(buf.byteLength).toBe(10240);
  });
});

describe("Worker D1 Ephemeral Sessions", () => {
  it("supports create -> upload -> strongly consistent consume lifecycle", async () => {
    const env = makeEnv();
    const createRes = await handleCreateSession(env);
    expect(createRes.status).toBe(201);
    const { sessionId, writeToken } = (await createRes.json()) as {
      sessionId: string;
      writeToken: string;
    };

    // Pending before upload
    const pendingRes = await handleGetSession(
      new Request(`https://w365check.tylermiranda.com/api/sessions/${sessionId}`),
      env,
      sessionId,
    );
    expect(((await pendingRes.json()) as { status: string }).status).toBe("pending");

    // Upload with valid token
    const uploadRes = await handleUploadSession(
      new Request(`https://w365check.tylermiranda.com/api/sessions/${sessionId}`, {
        method: "PUT",
        headers: { "X-Write-Token": writeToken },
        body: JSON.stringify({ schemaVersion: "1.0", checks: [] }),
      }),
      env,
      sessionId,
    );
    expect(uploadRes.status).toBe(200);

    // Consume deletes immediately after read
    const readyRes = await handleGetSession(
      new Request(`https://w365check.tylermiranda.com/api/sessions/${sessionId}?consume=1`),
      env,
      sessionId,
    );
    const readyBody = (await readyRes.json()) as { status: string; payload: { schemaVersion: string } };
    expect(readyBody.status).toBe("ready");
    expect(readyBody.payload.schemaVersion).toBe("1.0");

    // Second read returns 404
    const afterConsume = await handleGetSession(
      new Request(`https://w365check.tylermiranda.com/api/sessions/${sessionId}`),
      env,
      sessionId,
    );
    expect(afterConsume.status).toBe(404);
  });

  it("rejects invalid write token with 403 and oversized payload with 413", async () => {
    const env = makeEnv();
    const createRes = await handleCreateSession(env);
    const { sessionId, writeToken } = (await createRes.json()) as {
      sessionId: string;
      writeToken: string;
    };

    const badTokenRes = await handleUploadSession(
      new Request(`https://w365check.tylermiranda.com/api/sessions/${sessionId}`, {
        method: "PUT",
        headers: { "X-Write-Token": "00000000000000000000000000000000" },
        body: JSON.stringify({ checks: [] }),
      }),
      env,
      sessionId,
    );
    expect(badTokenRes.status).toBe(403);

    const hugePayload = JSON.stringify({ pad: "x".repeat(300_000) });
    const hugeRes = await handleUploadSession(
      new Request(`https://w365check.tylermiranda.com/api/sessions/${sessionId}`, {
        method: "PUT",
        headers: { "X-Write-Token": writeToken },
        body: hugePayload,
      }),
      env,
      sessionId,
    );
    expect(hugeRes.status).toBe(413);
  });
});

describe("Worker AI Turnstile & Hard Daily Neuron Cap", () => {
  it("estimates llama-3.1-8b-instruct-fp8-fast neurons using official rates", () => {
    expect(estimateNeurons(1000, 500)).toBe(22);
  });

  it("rejects invalid Turnstile token with 403 and returns fallback prompt", async () => {
    const env = makeEnv();
    const res = await handleAnalyze(
      new Request("https://w365check.tylermiranda.com/api/analyze", {
        method: "POST",
        body: JSON.stringify({
          mode: "summary",
          scanSummary: "W365 TCP 443 PASS 14ms",
          turnstileToken: "bad-token",
        }),
      }),
      env,
      async () => false,
    );
    expect(res.status).toBe(403);
    const body = (await res.json()) as { reason: string; fallbackPrompt: string };
    expect(body.reason).toBe("turnstile_failed");
    expect(body.fallbackPrompt).toContain("W365 TCP 443 PASS 14ms");
  });

  it("enforces hard daily neuron cap with 429 and graceful fallback", async () => {
    const mock = createMockD1();
    const env = makeEnv({ DB: mock.db, AI_DAILY_NEURON_CAP: "100" });

    // Pre-fill daily usage near cap so next reservation exceeds 100
    const today = new Date().toISOString().slice(0, 10);
    mock.aiDaily.set(today, { neurons_used: 95, requests_count: 3, updated_at: 1 });

    const res = await handleAnalyze(
      new Request("https://w365check.tylermiranda.com/api/analyze", {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.10" },
        body: JSON.stringify({
          mode: "ticket",
          scanSummary: "Citrix UDP 443 timed out; TLS inspected on *.wvd.microsoft.com",
          turnstileToken: "valid-token",
        }),
      }),
      env,
      async () => true,
    );
    expect(res.status).toBe(429);
    const body = (await res.json()) as { reason: string; fallbackPrompt: string; budgetRemainingPct: number };
    expect(body.reason).toBe("daily_budget_exhausted");
    expect(body.budgetRemainingPct).toBe(0);
    expect(body.fallbackPrompt).toContain("Citrix UDP 443 timed out");
  });

  it("returns Workers AI summary and updates remaining budget on valid call", async () => {
    const env = makeEnv();
    const res = await handleAnalyze(
      new Request("https://w365check.tylermiranda.com/api/analyze", {
        method: "POST",
        headers: { "CF-Connecting-IP": "198.51.100.11" },
        body: JSON.stringify({
          mode: "summary",
          scanSummary: "W365 UDP 3478 PASS 22ms; Citrix EDT UDP 443 PASS 24ms",
          turnstileToken: "valid-token",
        }),
      }),
      env,
      async () => true,
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as { ok: boolean; content: string; budgetRemainingPct: number };
    expect(body.ok).toBe(true);
    expect(body.content).toContain("Windows 365");
    expect(body.budgetRemainingPct).toBeGreaterThanOrEqual(99);
  });
});

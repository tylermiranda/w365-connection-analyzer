import type { SessionCreateResponse, SessionGetResponse } from "../shared/types";
import { jsonResponse, timingSafeEqual, type WorkerEnv } from "./edge";
import { extractCfGeo, recordTelemetryEvent } from "./telemetry";

const MAX_PAYLOAD_BYTES = 262_144; // 256 KB strict cap
const SESSION_ID_PATTERN = /^[a-f0-9]{16,64}$/i;

export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function randomHex(byteCount: number): string {
  const buf = new Uint8Array(byteCount);
  crypto.getRandomValues(buf);
  return Array.from(buf)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function purgeExpiredRows(db: D1Database, nowSec: number): Promise<void> {
  const telemetryCutoff = nowSec - 90 * 86_400;
  await db.batch([
    db.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(nowSec),
    db.prepare("DELETE FROM rate_limits WHERE expires_at <= ?").bind(nowSec),
    db.prepare("DELETE FROM ai_response_cache WHERE expires_at <= ?").bind(nowSec),
    db.prepare("DELETE FROM telemetry_events WHERE created_at <= ?").bind(telemetryCutoff),
  ]);
}

export async function handleCreateSession(
  env: WorkerEnv,
  request?: Request,
  ctx?: ExecutionContext,
): Promise<Response> {
  const ttlSec = Math.max(
    60,
    Math.min(1800, Number.parseInt(env.SESSION_TTL_SECONDS ?? "900", 10) || 900),
  );
  const nowSec = Math.floor(Date.now() / 1000);
  const expiresAtSec = nowSec + ttlSec;

  const sessionId = randomHex(12); // 24 hex chars
  const writeToken = randomHex(20); // 40 hex chars
  const writeTokenHash = await sha256Hex(writeToken);

  await env.DB.prepare(
    `INSERT INTO sessions (id, write_token_hash, status, payload_json, created_at, expires_at)
     VALUES (?, ?, 'pending', NULL, ?, ?)`,
  )
    .bind(sessionId, writeTokenHash, nowSec, expiresAtSec)
    .run();

  const geo = request ? extractCfGeo(request) : { country: null, colo: null };
  const logPromise = recordTelemetryEvent(env.DB, {
    eventType: "script_session_created",
    country: geo.country,
    colo: geo.colo,
  });
  if (ctx) ctx.waitUntil(logPromise);
  else void logPromise;

  const response: SessionCreateResponse = {
    sessionId,
    writeToken,
    expiresAt: new Date(expiresAtSec * 1000).toISOString(),
  };

  return jsonResponse(response, 201);
}

export async function handleUploadSession(
  request: Request,
  env: WorkerEnv,
  sessionId: string,
): Promise<Response> {
  if (!SESSION_ID_PATTERN.test(sessionId)) {
    return jsonResponse({ ok: false, error: "Invalid session ID." }, 400);
  }

  const token = request.headers.get("X-Write-Token")?.trim() ?? "";
  if (!token || token.length < 16) {
    return jsonResponse({ ok: false, error: "Missing write token." }, 403);
  }

  const contentLength = Number.parseInt(request.headers.get("Content-Length") ?? "0", 10);
  if (Number.isFinite(contentLength) && contentLength > MAX_PAYLOAD_BYTES) {
    return jsonResponse({ ok: false, error: "Payload exceeds 256 KB limit." }, 413);
  }

  const rawText = await request.text();
  if (new TextEncoder().encode(rawText).byteLength > MAX_PAYLOAD_BYTES) {
    return jsonResponse({ ok: false, error: "Payload exceeds 256 KB limit." }, 413);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return jsonResponse({ ok: false, error: "Payload must be a JSON object." }, 400);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const existing = await env.DB.prepare(
    `SELECT id, write_token_hash, expires_at FROM sessions WHERE id = ?`,
  )
    .bind(sessionId)
    .first<{ id: string; write_token_hash: string; expires_at: number }>();

  if (!existing || existing.expires_at <= nowSec) {
    return jsonResponse({ ok: false, error: "Session not found or expired." }, 404);
  }

  const providedHash = await sha256Hex(token);
  if (!timingSafeEqual(providedHash, existing.write_token_hash)) {
    return jsonResponse({ ok: false, error: "Invalid write token." }, 403);
  }

  await env.DB.prepare(
    `UPDATE sessions SET status = 'ready', payload_json = ? WHERE id = ? AND expires_at > ?`,
  )
    .bind(rawText, sessionId, nowSec)
    .run();

  return jsonResponse({ ok: true, status: "ready" }, 200);
}

export async function handleGetSession(
  request: Request,
  env: WorkerEnv,
  sessionId: string,
): Promise<Response> {
  if (!SESSION_ID_PATTERN.test(sessionId)) {
    return jsonResponse({ ok: false, error: "Invalid session ID." }, 400);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare(
    `SELECT id, status, payload_json, expires_at FROM sessions WHERE id = ?`,
  )
    .bind(sessionId)
    .first<{
      id: string;
      status: "pending" | "ready";
      payload_json: string | null;
      expires_at: number;
    }>();

  if (!row || row.expires_at <= nowSec) {
    return jsonResponse({ ok: false, error: "Session not found or expired." }, 404);
  }

  const url = new URL(request.url);
  const consume = url.searchParams.get("consume") === "1";

  let payload: unknown;
  if (row.status === "ready" && row.payload_json) {
    try {
      payload = JSON.parse(row.payload_json);
    } catch {
      payload = null;
    }
    if (consume) {
      await env.DB.prepare("DELETE FROM sessions WHERE id = ?").bind(sessionId).run();
    }
  }

  const body: SessionGetResponse = {
    status: row.status,
    expiresAt: new Date(row.expires_at * 1000).toISOString(),
    ...(payload !== undefined ? { payload } : {}),
  };

  return jsonResponse(body, 200);
}

import type { EdgeInfo, HealthResponse } from "../shared/types";
import { SCRIPT_HASHES } from "../shared/script-hashes.generated";

export const CLOUDFLARE_DUMMY_SECRET = "1x0000000000000000000000000000000AA";

export interface WorkerEnv {
  ASSETS: Fetcher;
  DB: D1Database;
  AI: Ai;
  AI_DAILY_NEURON_CAP?: string;
  AI_HOURLY_NEURON_CAP?: string;
  AI_RATE_LIMIT_PER_HOUR?: string;
  AI_RATE_LIMIT_PER_DAY?: string;
  AI_COOLDOWN_SECONDS?: string;
  SESSION_TTL_SECONDS?: string;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  IP_HASH_SALT?: string;
  APP_ORIGIN?: string;
  GITHUB_REPO?: string;
  GITHUB_ISSUES_TOKEN?: string;
  STATS_ADMIN_TOKEN?: string;
  OPENBOT_WEBHOOK_URL?: string;
  OPENBOT_WEBHOOK_SECRET?: string;
}

export function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function isLocalhostOrigin(origin: string): boolean {
  try {
    const parsed = new URL(origin);
    return parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1";
  } catch {
    return false;
  }
}

export function isAllowedOrigin(request: Request, env: WorkerEnv): boolean {
  let candidate: string | null = request.headers.get("Origin");
  if (!candidate) {
    const referer = request.headers.get("Referer");
    if (referer) {
      try {
        candidate = new URL(referer).origin;
      } catch {
        return false;
      }
    }
  }
  if (!candidate) return false;

  let normalized: string;
  try {
    normalized = new URL(candidate).origin;
  } catch {
    return false;
  }

  if (env.APP_ORIGIN) {
    try {
      const allowed = new URL(env.APP_ORIGIN).origin;
      if (normalized === allowed) return true;
      if (isLocalhostOrigin(allowed) && isLocalhostOrigin(normalized)) return true;
    } catch {
      // Ignore malformed APP_ORIGIN
    }
  }

  if (env.TURNSTILE_SECRET_KEY === CLOUDFLARE_DUMMY_SECRET && isLocalhostOrigin(normalized)) {
    return true;
  }

  return false;
}

export function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

export function handleHealth(env: WorkerEnv): Response {
  const cap = Number.parseInt(env.AI_DAILY_NEURON_CAP ?? "8000", 10);
  const body: HealthResponse = {
    ok: true,
    turnstileSiteKey: env.TURNSTILE_SITE_KEY ?? "1x00000000000000000000BB",
    dailyNeuronCap: Number.isFinite(cap) ? cap : 8000,
    scriptHashes: {
      ps1: SCRIPT_HASHES.ps1,
      sh: SCRIPT_HASHES.sh,
    },
  };
  return jsonResponse(body, 200);
}

export function handleEdge(request: Request): Response {
  const cf = (request as Request & { cf?: Record<string, unknown> }).cf ?? {};
  const ip =
    request.headers.get("CF-Connecting-IP") ??
    request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() ??
    "127.0.0.1";

  const body: EdgeInfo = {
    ip,
    asn: typeof cf.asn === "number" ? cf.asn : null,
    asOrganization: typeof cf.asOrganization === "string" ? cf.asOrganization : null,
    colo: typeof cf.colo === "string" ? cf.colo : null,
    city: typeof cf.city === "string" ? cf.city : null,
    region: typeof cf.region === "string" ? cf.region : null,
    country: typeof cf.country === "string" ? cf.country : null,
    tlsVersion: typeof cf.tlsVersion === "string" ? cf.tlsVersion : null,
    httpProtocol: typeof cf.httpProtocol === "string" ? cf.httpProtocol : null,
  };
  return jsonResponse(body, 200);
}

const MIN_SPEED_BYTES = 10_240;
const MAX_SPEED_BYTES = 5_242_880;
const CHUNK_SIZE = 65_536;

export function handleSpeed(request: Request): Response {
  const url = new URL(request.url);
  const rawBytes = Number.parseInt(url.searchParams.get("bytes") ?? "1048576", 10);
  const totalBytes = Number.isFinite(rawBytes)
    ? Math.max(MIN_SPEED_BYTES, Math.min(MAX_SPEED_BYTES, rawBytes))
    : 1_048_576;

  // Deterministic pseudo-random block avoids HTTP compression inflating measured speed
  const pattern = new Uint8Array(CHUNK_SIZE);
  let state = 0x9e3779b9;
  for (let i = 0; i < pattern.length; i++) {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    pattern[i] = state & 0xff;
  }

  let remaining = totalBytes;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (remaining <= 0) {
        controller.close();
        return;
      }
      const sliceLen = Math.min(remaining, CHUNK_SIZE);
      controller.enqueue(sliceLen === CHUNK_SIZE ? pattern : pattern.subarray(0, sliceLen));
      remaining -= sliceLen;
    },
  });

  return new Response(stream, {
    status: 200,
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Length": String(totalBytes),
      "Cache-Control": "no-store, no-transform",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

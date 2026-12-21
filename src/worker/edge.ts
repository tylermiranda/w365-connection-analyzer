import type { EdgeInfo, HealthResponse, PopHintResponse } from "../shared/types";
import { parseAzureEdgeRefHeader, parseAzureWvdRegionHeader } from "../shared/pops";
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
  MAX_ACTIVE_SESSIONS?: string;
  SESSION_CREATE_RATE_LIMIT_PER_HOUR?: string;
  SESSION_UPLOAD_RATE_LIMIT_PER_HOUR?: string;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  IP_HASH_SALT?: string;
  APP_ORIGIN?: string;
  GITHUB_REPO?: string;
  GITHUB_ISSUES_TOKEN?: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
  CF_ACCESS_DEV_BYPASS?: string;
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

const IPV4_EXACT_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

/**
 * Normalizes a client IP for rate-limit bucketing:
 * - IPv4 and IPv4-mapped IPv6 (::ffff:a.b.c.d) resolve to canonical IPv4.
 * - IPv6 addresses collapse to their canonical /64 network prefix so rotating
 *   interface identifiers within a /64 cannot bypass per-network rate limits.
 */
export function normalizeRateLimitIp(rawIp: string | null | undefined): string {
  const trimmed = (rawIp ?? "").trim().replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();
  if (!trimmed) return "local";

  if (IPV4_EXACT_RE.test(trimmed)) return trimmed;

  const mappedMatch = trimmed.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (mappedMatch && IPV4_EXACT_RE.test(mappedMatch[1])) {
    return mappedMatch[1];
  }

  if (!trimmed.includes(":")) return trimmed;

  // Expand IPv6 shorthand (::) and optional trailing embedded IPv4 into 8 16-bit groups
  const halves = trimmed.split("::");
  if (halves.length > 2) return trimmed;

  const parseGroups = (part: string): string[] | null => {
    if (!part) return [];
    const tokens = part.split(":");
    const out: string[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (i === tokens.length - 1 && tok.includes(".") && IPV4_EXACT_RE.test(tok)) {
        const octets = tok.split(".").map((n) => Number.parseInt(n, 10));
        out.push(((octets[0] << 8) | octets[1]).toString(16).padStart(4, "0"));
        out.push(((octets[2] << 8) | octets[3]).toString(16).padStart(4, "0"));
      } else if (/^[0-9a-f]{1,4}$/.test(tok)) {
        out.push(tok.padStart(4, "0"));
      } else {
        return null;
      }
    }
    return out;
  };

  const left = parseGroups(halves[0]);
  const right = halves.length === 2 ? parseGroups(halves[1]) : [];
  if (!left || !right) return trimmed;

  let full: string[];
  if (halves.length === 1) {
    if (left.length !== 8) return trimmed;
    full = left;
  } else {
    const missing = 8 - (left.length + right.length);
    if (missing < 0) return trimmed;
    full = [...left, ...Array<string>(missing).fill("0000"), ...right];
  }

  return `${full.slice(0, 4).join(":")}::/64`;
}

export function hasJsonContentType(request: Request): boolean {
  const raw = request.headers.get("Content-Type") ?? "";
  const mime = raw.split(";")[0]?.trim().toLowerCase() ?? "";
  return mime === "application/json" || mime.endsWith("+json");
}

export async function readRequestTextBounded(
  request: Request,
  maxBytes: number,
  tooLargeMessage: string,
): Promise<{ ok: true; text: string } | { ok: false; status: 413; error: string }> {
  const contentLength = Number.parseInt(request.headers.get("Content-Length") ?? "", 10);
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    return { ok: false, status: 413, error: tooLargeMessage };
  }

  if (!request.body) {
    return { ok: true, text: "" };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, status: 413, error: tooLargeMessage };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, text: new TextDecoder().decode(merged) };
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

function parseRoundedCoord(raw: unknown): number | null {
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return Math.round(raw * 100) / 100;
  }
  if (typeof raw === "string" && raw.trim()) {
    const parsed = Number.parseFloat(raw);
    if (Number.isFinite(parsed) && parsed >= -180 && parsed <= 180) {
      return Math.round(parsed * 100) / 100;
    }
  }
  return null;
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
    latitude: parseRoundedCoord(cf.latitude),
    longitude: parseRoundedCoord(cf.longitude),
    continent: typeof cf.continent === "string" ? cf.continent : null,
    timezone: typeof cf.timezone === "string" ? cf.timezone : null,
    tlsVersion: typeof cf.tlsVersion === "string" ? cf.tlsVersion : null,
    httpProtocol: typeof cf.httpProtocol === "string" ? cf.httpProtocol : null,
  };
  return jsonResponse(body, 200);
}

/**
 * Performs lightweight edge-local HEAD probes to Microsoft's public WVD / AFD health endpoints
 * from the user's nearest Cloudflare Edge colo so browser-only scans can estimate the user's
 * Azure Front Door Edge PoP (x-msedge-ref IATA) and W365 service region (x-ms-wvd-service-region).
 * Deep Local Script upgrades these to 100% device-verified values.
 */
export async function handlePopHint(
  request: Request,
  fetchFn: typeof fetch = fetch,
): Promise<Response> {
  const cf = (request as Request & { cf?: Record<string, unknown> }).cf ?? {};
  const colo = typeof cf.colo === "string" ? cf.colo : null;

  const probeHead = async (url: string): Promise<Headers | null> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2500);
    try {
      const res = await fetchFn(url, {
        method: "HEAD",
        redirect: "manual",
        signal: controller.signal,
      });
      return res.headers;
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  };

  const [afdHeaders, rdwebHeaders] = await Promise.all([
    probeHead("https://afdfp-rdgateway-r1.wvd.microsoft.com/api/health"),
    probeHead("https://rdweb.wvd.microsoft.com/api/health"),
  ]);

  const afdEdgeIata = parseAzureEdgeRefHeader(afdHeaders?.get("x-msedge-ref"));
  const w365GatewayRegion = parseAzureWvdRegionHeader(
    afdHeaders?.get("x-ms-wvd-service-region"),
    afdHeaders?.get("set-cookie"),
  );
  const rdwebRegion = parseAzureWvdRegionHeader(
    rdwebHeaders?.get("x-ms-wvd-service-region"),
    rdwebHeaders?.get("set-cookie"),
  );

  const body: PopHintResponse = {
    ok: true,
    colo,
    afdEdgeIata,
    w365GatewayRegion,
    rdwebRegion,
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

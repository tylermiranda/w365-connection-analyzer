import { CLOUDFLARE_DUMMY_SECRET, type WorkerEnv } from "./edge";

const JWKS_TTL_MS = 10 * 60 * 1000;
const CLOCK_SKEW_SECONDS = 60;

interface AccessJwk extends JsonWebKey {
  kid?: string;
}

interface JwksPayload {
  keys?: AccessJwk[];
}

interface JwtHeader {
  alg?: unknown;
  kid?: unknown;
  typ?: unknown;
}

interface JwtPayload {
  aud?: unknown;
  iss?: unknown;
  exp?: unknown;
  nbf?: unknown;
  iat?: unknown;
  sub?: unknown;
  email?: unknown;
  common_name?: unknown;
  type?: unknown;
}

export interface CloudflareAccessIdentity {
  email: string | null;
  commonName: string | null;
  sub: string | null;
  devBypass?: boolean;
}

export type AccessVerifyResult =
  | { ok: true; identity: CloudflareAccessIdentity }
  | { ok: false; status: 401 | 503; error: string };

const jwksCache = new Map<string, { keys: AccessJwk[]; fetchedAt: number }>();

export function clearAccessJwksCache(): void {
  jwksCache.clear();
}

function normalizeTeamDomain(raw: string | undefined): string | null {
  const trimmed = (raw ?? "").trim().replace(/\/+$/, "");
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" || !parsed.hostname) return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

function isLocalhostRequest(request: Request): boolean {
  try {
    const parsed = new URL(request.url);
    return parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1";
  } catch {
    return false;
  }
}

function isLocalDevBypassAllowed(request: Request, env: WorkerEnv): boolean {
  return (
    env.CF_ACCESS_DEV_BYPASS === "true" &&
    env.TURNSTILE_SECRET_KEY === CLOUDFLARE_DUMMY_SECRET &&
    isLocalhostRequest(request)
  );
}

function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> | null {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) return null;
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  try {
    const binary = atob(padded);
    const buf = new ArrayBuffer(binary.length);
    const bytes = new Uint8Array(buf);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

function parseJsonSegment<T>(segment: string): T | null {
  const bytes = base64UrlToBytes(segment);
  if (!bytes) return null;
  try {
    return JSON.parse(new TextDecoder().decode(bytes)) as T;
  } catch {
    return null;
  }
}

async function fetchJwksKeys(
  teamDomain: string,
  forceRefresh: boolean,
  fetchFn: typeof fetch,
): Promise<AccessJwk[] | null> {
  const cached = jwksCache.get(teamDomain);
  const now = Date.now();
  if (!forceRefresh && cached && now - cached.fetchedAt < JWKS_TTL_MS) {
    return cached.keys;
  }

  let res: Response;
  try {
    res = await fetchFn(`${teamDomain}/cdn-cgi/access/certs`, {
      method: "GET",
      headers: { Accept: "application/json" },
    });
  } catch {
    return cached?.keys ?? null;
  }

  if (!res.ok) {
    return cached?.keys ?? null;
  }

  let body: JwksPayload;
  try {
    body = (await res.json()) as JwksPayload;
  } catch {
    return cached?.keys ?? null;
  }

  if (!Array.isArray(body.keys)) {
    return cached?.keys ?? null;
  }

  jwksCache.set(teamDomain, { keys: body.keys, fetchedAt: now });
  return body.keys;
}

async function resolveSigningKey(
  teamDomain: string,
  kid: string,
  fetchFn: typeof fetch,
): Promise<AccessJwk | null> {
  const keys = await fetchJwksKeys(teamDomain, false, fetchFn);
  const match = keys?.find((k) => k.kid === kid && k.kty === "RSA");
  if (match) return match;

  // Refresh once on unknown kid to handle Cloudflare Access signing key rotation
  const refreshed = await fetchJwksKeys(teamDomain, true, fetchFn);
  return refreshed?.find((k) => k.kid === kid && k.kty === "RSA") ?? null;
}

function audienceMatches(audClaim: unknown, expectedAud: string): boolean {
  if (typeof audClaim === "string") return audClaim === expectedAud;
  if (Array.isArray(audClaim)) {
    return audClaim.some((entry) => typeof entry === "string" && entry === expectedAud);
  }
  return false;
}

/**
 * Cryptographically verifies Cloudflare Access's `Cf-Access-Jwt-Assertion` RS256 JWT.
 * Supports both interactive browser user identities (`email`) and Cloudflare Access
 * Service Token identities (`common_name`, empty `sub`).
 */
export async function verifyCloudflareAccessJwt(
  request: Request,
  env: WorkerEnv,
  fetchFn: typeof fetch = fetch,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<AccessVerifyResult> {
  if (isLocalDevBypassAllowed(request, env)) {
    return {
      ok: true,
      identity: {
        email: "local-dev@localhost",
        commonName: null,
        sub: "local-dev",
        devBypass: true,
      },
    };
  }

  const teamDomain = normalizeTeamDomain(env.CF_ACCESS_TEAM_DOMAIN);
  const expectedAud = (env.CF_ACCESS_AUD ?? "").trim();
  if (!teamDomain || !expectedAud) {
    return { ok: false, status: 503, error: "Cloudflare Access is not configured." };
  }

  const token = (request.headers.get("Cf-Access-Jwt-Assertion") ?? "").trim();
  if (!token) {
    return { ok: false, status: 401, error: "Unauthorized." };
  }

  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    return { ok: false, status: 401, error: "Unauthorized." };
  }
  const [encodedHeader, encodedPayload, encodedSig] = parts;

  const header = parseJsonSegment<JwtHeader>(encodedHeader);
  if (
    !header ||
    header.alg !== "RS256" ||
    typeof header.kid !== "string" ||
    !header.kid.trim()
  ) {
    return { ok: false, status: 401, error: "Unauthorized." };
  }

  const payload = parseJsonSegment<JwtPayload>(encodedPayload);
  if (!payload || typeof payload !== "object") {
    return { ok: false, status: 401, error: "Unauthorized." };
  }

  if (typeof payload.iss !== "string" || payload.iss.replace(/\/+$/, "") !== teamDomain) {
    return { ok: false, status: 401, error: "Unauthorized." };
  }

  if (!audienceMatches(payload.aud, expectedAud)) {
    return { ok: false, status: 401, error: "Unauthorized." };
  }

  if (
    typeof payload.exp !== "number" ||
    !Number.isFinite(payload.exp) ||
    nowSec > payload.exp + CLOCK_SKEW_SECONDS
  ) {
    return { ok: false, status: 401, error: "Unauthorized." };
  }

  if (payload.nbf !== undefined) {
    if (
      typeof payload.nbf !== "number" ||
      !Number.isFinite(payload.nbf) ||
      nowSec + CLOCK_SKEW_SECONDS < payload.nbf
    ) {
      return { ok: false, status: 401, error: "Unauthorized." };
    }
  }

  const sigBytes = base64UrlToBytes(encodedSig);
  if (!sigBytes) {
    return { ok: false, status: 401, error: "Unauthorized." };
  }

  const jwk = await resolveSigningKey(teamDomain, header.kid, fetchFn);
  if (!jwk) {
    return { ok: false, status: 401, error: "Unauthorized." };
  }

  try {
    const cryptoKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    const signingInput = new TextEncoder().encode(`${encodedHeader}.${encodedPayload}`);
    const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", cryptoKey, sigBytes, signingInput);
    if (!valid) {
      return { ok: false, status: 401, error: "Unauthorized." };
    }
  } catch {
    return { ok: false, status: 401, error: "Unauthorized." };
  }

  return {
    ok: true,
    identity: {
      email: typeof payload.email === "string" && payload.email ? payload.email : null,
      commonName:
        typeof payload.common_name === "string" && payload.common_name ? payload.common_name : null,
      sub: typeof payload.sub === "string" && payload.sub ? payload.sub : null,
    },
  };
}

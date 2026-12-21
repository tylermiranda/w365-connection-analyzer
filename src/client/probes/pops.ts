import {
  buildPopFromAzureRegion,
  buildPopFromIata,
  hydratePopDistances,
  parseCitrixCnameChain,
  parseRdwebCnameRegion,
} from "../../shared/pops";
import type {
  DiagnosticCheck,
  EdgeInfo,
  PopHintResponse,
  PopLocation,
  PopRoutingTelemetry,
  ProtocolProfile,
} from "../../shared/types";

interface DohAnswer {
  name?: string;
  type?: number;
  data?: string;
}

interface DohResult {
  cnames: string[];
  resolvedIp: string | null;
}

async function queryDohJson(
  url: string,
  headers: Record<string, string>,
  timeoutMs = 2800,
): Promise<DohResult | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: "GET",
      headers,
      cache: "no-store",
      signal: controller.signal,
    });
    if (!res.ok) return null;
    const json = (await res.json()) as { Answer?: DohAnswer[] };
    const answers = Array.isArray(json.Answer) ? json.Answer : [];
    const cnames: string[] = [];
    let resolvedIp: string | null = null;
    for (const ans of answers) {
      if (ans.type === 5 && typeof ans.data === "string") {
        cnames.push(ans.data.replace(/\.$/, ""));
      } else if (ans.type === 1 && typeof ans.data === "string" && !resolvedIp) {
        resolvedIp = ans.data.trim();
      }
    }
    if (cnames.length === 0 && !resolvedIp) return null;
    return { cnames, resolvedIp };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Resolves DNS CNAME chain + A record directly from the user's browser via CORS DoH.
 * Uses Google Public DNS first (supports ECS from caller IP), falling back to Cloudflare DoH.
 */
export async function resolveHostViaDoh(hostname: string): Promise<DohResult | null> {
  const encoded = encodeURIComponent(hostname);
  const google = await queryDohJson(
    `https://dns.google/resolve?name=${encoded}&type=A`,
    { Accept: "application/json" },
  );
  if (google && (google.cnames.length > 0 || google.resolvedIp)) {
    return google;
  }

  return queryDohJson(
    `https://cloudflare-dns.com/dns-query?name=${encoded}&type=A`,
    { Accept: "application/dns-json" },
  );
}

async function fetchWorkerPopHint(): Promise<PopHintResponse | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3200);
  try {
    const res = await fetch("/api/pop-hint", {
      cache: "no-store",
      signal: controller.signal,
    });
    if (!res.ok) return null;
    return (await res.json()) as PopHintResponse;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Discovers user's Azure Front Door / W365 Gateway PoP and Citrix Gateway Service PoP
 * during a browser-only scan using Hybrid DoH + Worker Edge Hint.
 */
export async function runBrowserPopDiscovery(
  profile: ProtocolProfile,
  edge: EdgeInfo | null,
): Promise<PopRoutingTelemetry> {
  const wantW365 = profile === "all" || profile === "w365";
  const wantCitrix = profile === "all" || profile === "citrix";

  const [popHint, rdwebDoh, ctxPrimaryDoh, ctxScDoh] = await Promise.all([
    wantW365 ? fetchWorkerPopHint() : Promise.resolve(null),
    wantW365 ? resolveHostViaDoh("rdweb.wvd.microsoft.com") : Promise.resolve(null),
    wantCitrix ? resolveHostViaDoh("global.g.nssvc.net") : Promise.resolve(null),
    wantCitrix ? resolveHostViaDoh("global-s.g.nssvc.net") : Promise.resolve(null),
  ]);

  let azureAfdEdge: PopLocation | null = null;
  if (popHint?.afdEdgeIata) {
    azureAfdEdge = buildPopFromIata(
      popHint.afdEdgeIata,
      "azure_afd",
      "edge_estimated",
      "afdfp-rdgateway-r1.wvd.microsoft.com",
    );
  }

  let azureW365Gateway: PopLocation | null = null;
  // Prefer DoH RDWeb region if it resolved directly from the user's network, or Worker AFD header
  const rdwebEntry = rdwebDoh?.cnames ? parseRdwebCnameRegion(rdwebDoh.cnames) : null;
  if (popHint?.w365GatewayRegion) {
    azureW365Gateway = buildPopFromAzureRegion(
      popHint.w365GatewayRegion,
      "azure_w365",
      "edge_estimated",
      "afdfp-rdgateway-r1.wvd.microsoft.com",
    );
  }
  if (!azureW365Gateway && rdwebEntry) {
    azureW365Gateway = {
      provider: "azure_w365",
      code: rdwebEntry.code,
      label: rdwebEntry.label,
      cloudVendor: "Azure",
      region: rdwebEntry.region ?? rdwebEntry.code,
      city: rdwebEntry.city,
      country: rdwebEntry.country,
      latitude: rdwebEntry.lat,
      longitude: rdwebEntry.lon,
      cnameChain: rdwebDoh?.cnames.slice(0, 8),
      resolvedIp: rdwebDoh?.resolvedIp ?? null,
      confidence: "doh_resolved",
      sourceHost: "rdweb.wvd.microsoft.com",
    };
  } else if (!azureW365Gateway && popHint?.rdwebRegion) {
    azureW365Gateway = buildPopFromAzureRegion(
      popHint.rdwebRegion,
      "azure_w365",
      "edge_estimated",
      "rdweb.wvd.microsoft.com",
    );
  }

  const citrixPrimaryPop = ctxPrimaryDoh
    ? parseCitrixCnameChain(ctxPrimaryDoh.cnames, {
        sourceHost: "global.g.nssvc.net",
        resolvedIp: ctxPrimaryDoh.resolvedIp,
        confidence: "doh_resolved",
      })
    : null;

  const citrixContinuityPop = ctxScDoh
    ? parseCitrixCnameChain(ctxScDoh.cnames, {
        sourceHost: "global-s.g.nssvc.net",
        resolvedIp: ctxScDoh.resolvedIp,
        confidence: "doh_resolved",
      })
    : null;

  const cloudflareEdge = edge?.colo
    ? buildPopFromIata(edge.colo, "cloudflare", "edge_estimated", "Cloudflare Edge")
    : null;

  const raw: PopRoutingTelemetry = {
    userLocation: edge
      ? {
          city: edge.city,
          region: edge.region,
          country: edge.country,
          latitude: edge.latitude ?? null,
          longitude: edge.longitude ?? null,
          isp: edge.asOrganization,
          colo: edge.colo,
        }
      : null,
    cloudflareEdge,
    azureAfdEdge,
    azureW365Gateway,
    citrixPrimaryPop,
    citrixContinuityPop,
    hostCloudRegion: null,
  };

  return hydratePopDistances(raw, edge);
}

/**
 * Attaches measured latencies from endpoint checks onto discovered PoP nodes.
 */
export function attachPopLatencies(
  routing: PopRoutingTelemetry | null | undefined,
  checks: DiagnosticCheck[],
  edgeRttMs?: number | null,
): PopRoutingTelemetry | null {
  if (!routing) return null;

  const findLatency = (ids: string[]): number | null => {
    for (const id of ids) {
      const hit = checks.find((c) => c.id === id && typeof c.latencyMs === "number" && Number.isFinite(c.latencyMs) && c.latencyMs > 0);
      if (hit && hit.latencyMs !== null) return hit.latencyMs;
    }
    return null;
  };

  const w365Ms = findLatency([
    "L-W365-SHORTPATH-UDP",
    "L-W365-GW-TLS",
    "B-W365-GATEWAY",
    "L-W365-RDWEB-TLS",
    "B-W365-RDWEB",
  ]);
  const ctxPrimaryMs = findLatency([
    "L-CTX-EDT-UDP443",
    "L-CTX-POP-TLS",
    "B-CTX-POP-GLOBAL",
  ]);
  const ctxScMs = findLatency([
    "L-CTX-EDT-SC-UDP443",
    "B-CTX-POP-SC",
  ]);
  const hostMs = findLatency([
    "C-W365-SHORTPATH-UDP",
    "C-CTX-EDT-UDP443",
    "C-W365-GW-TLS",
    "C-CTX-POP-TLS",
  ]);

  const withLat = (node: PopLocation | null | undefined, ms: number | null): PopLocation | null => {
    if (!node) return null;
    return {
      ...node,
      latencyMs: ms ?? node.latencyMs ?? null,
    };
  };

  return {
    ...routing,
    cloudflareEdge: withLat(routing.cloudflareEdge, edgeRttMs ?? null),
    azureAfdEdge: withLat(routing.azureAfdEdge, w365Ms),
    azureW365Gateway: withLat(routing.azureW365Gateway, w365Ms),
    citrixPrimaryPop: withLat(routing.citrixPrimaryPop, ctxPrimaryMs),
    citrixContinuityPop: withLat(routing.citrixContinuityPop, ctxScMs),
    hostCloudRegion: withLat(routing.hostCloudRegion, hostMs),
  };
}

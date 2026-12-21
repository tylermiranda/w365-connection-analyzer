import type { DiagnosticCheck, ProtocolProfile } from "../../shared/types";
import { validateCustomFqdn } from "../../shared/fqdn";
import {
  CITRIX_BROWSER_ENDPOINTS,
  DOC_LINKS,
  THRESHOLDS,
  W365_BROWSER_ENDPOINTS,
  type EndpointSpec,
} from "../config";

const PROBE_TIMEOUT_MS = 4500;

async function probeHttpsEndpoint(
  url: string,
  timeoutMs = PROBE_TIMEOUT_MS,
): Promise<{ reachable: boolean; latencyMs: number | null; error?: string }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  const singleFetch = async (tag: string) => {
    const bustUrl = `${url}${url.includes("?") ? "&" : "?"}_w365t=${Date.now()}_${tag}`;
    const t0 = performance.now();
    await fetch(bustUrl, {
      method: "GET",
      mode: "no-cors",
      cache: "no-store",
      credentials: "omit",
      redirect: "follow",
      signal: controller.signal,
    });
    return Math.round((performance.now() - t0) * 10) / 10;
  };

  try {
    // First probe warms DNS/TCP/TLS; second timed probe reflects real warm HTTPS RTT
    const coldMs = await singleFetch("w");
    try {
      const warmMs = await singleFetch("m");
      return { reachable: true, latencyMs: Math.min(coldMs, warmMs) };
    } catch {
      return { reachable: true, latencyMs: coldMs };
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : "Connection failed";
    return { reachable: false, latencyMs: null, error: message };
  } finally {
    clearTimeout(timer);
  }
}

function buildEndpointCheck(
  spec: EndpointSpec,
  result: { reachable: boolean; latencyMs: number | null; error?: string },
): DiagnosticCheck {
  if (!result.reachable) {
    if (spec.softCheck) {
      return {
        id: spec.id,
        origin: "browser",
        category: spec.category,
        name: spec.name,
        target: spec.host,
        protocol: spec.protocol,
        status: "info",
        latencyMs: null,
        tlsInspection: "unverified",
        summary: "Blocked in browser (usually tracking protection or ad blocker; does not prevent sign-in).",
        remediation: spec.remediation,
        docUrl: spec.docUrl,
        softCheck: true,
      };
    }

    return {
      id: spec.id,
      origin: "browser",
      category: spec.category,
      name: spec.name,
      target: spec.host,
      protocol: spec.protocol,
      status: "fail",
      latencyMs: null,
      tlsInspection: "unverified",
      summary: `Unreachable over HTTPS (${result.error ?? "timeout or blocked"}).`,
      remediation: spec.remediation,
      docUrl: spec.docUrl,
    };
  }

  const ms = result.latencyMs ?? 0;
  const status =
    ms <= THRESHOLDS.endpointGoodMs
      ? "pass"
      : ms <= THRESHOLDS.endpointWarnMs
        ? "warn"
        : "warn";

  return {
    id: spec.id,
    origin: "browser",
    category: spec.category,
    name: spec.name,
    target: spec.host,
    protocol: spec.protocol,
    status,
    latencyMs: ms,
    tlsInspection: "unverified",
    summary:
      ms <= THRESHOLDS.endpointGoodMs
        ? `Reachable over HTTPS (${ms} ms). Run Deep Local Script to verify TLS certificate issuer.`
        : `Reachable over HTTPS with elevated latency (${ms} ms).`,
    remediation: ms > THRESHOLDS.endpointGoodMs ? spec.remediation : undefined,
    docUrl: spec.docUrl,
    softCheck: spec.softCheck,
  };
}

export async function runBrowserEndpointProbes(
  profile: ProtocolProfile,
  workspaceFqdn?: string,
  netscalerFqdn?: string,
): Promise<DiagnosticCheck[]> {
  const specs: EndpointSpec[] = [];

  if (profile === "all" || profile === "w365") {
    specs.push(...W365_BROWSER_ENDPOINTS);
  }
  if (profile === "all" || profile === "citrix") {
    specs.push(...CITRIX_BROWSER_ENDPOINTS);
  }

  const customSpecs: Array<Omit<EndpointSpec, "category"> & { category: "citrix_custom" }> = [];
  const allowCustomCitrix = profile !== "w365";

  if (allowCustomCitrix && workspaceFqdn) {
    const valid = validateCustomFqdn(workspaceFqdn);
    if (valid.valid && valid.normalized) {
      customSpecs.push({
        id: "B-CTX-CUSTOM-WORKSPACE",
        name: "Custom Citrix Workspace URL",
        host: valid.normalized,
        url: `https://${valid.normalized}/`,
        category: "citrix_custom",
        protocol: "TCP 443",
        remediation: `Allow outbound TCP 443 to ${valid.normalized} and bypass proxy authentication.`,
        docUrl: DOC_LINKS.citrixGatewayPops,
      });
    }
  }

  if (allowCustomCitrix && netscalerFqdn) {
    const valid = validateCustomFqdn(netscalerFqdn);
    if (valid.valid && valid.normalized) {
      customSpecs.push({
        id: "B-CTX-CUSTOM-NETSCALER",
        name: "Custom NetScaler Gateway VIP",
        host: valid.normalized,
        url: `https://${valid.normalized}/`,
        category: "citrix_custom",
        protocol: "TCP 443",
        remediation: `Allow outbound TCP 443 and UDP 443 (EDT/DTLS) to ${valid.normalized} without SSL inspection. Run the Deep Local Script to test UDP 443 EDT and TLS cert directly.`,
        docUrl: DOC_LINKS.citrixRendezvous,
      });
    }
  }

  const standardPromises = specs.map(async (spec) => {
    const res = await probeHttpsEndpoint(spec.url);
    return buildEndpointCheck(spec, res);
  });

  const customPromises = customSpecs.map(async (spec) => {
    const res = await probeHttpsEndpoint(spec.url);
    return {
      ...buildEndpointCheck(
        { ...spec, category: "citrix_gateway" },
        res,
      ),
      category: "citrix_custom" as const,
    };
  });

  return Promise.all([...standardPromises, ...customPromises]);
}

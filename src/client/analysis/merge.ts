import {
  ALL_PLUGIN_CHECKS,
  type AnalysisResult,
  type CheckCategory,
  type CheckOrigin,
  type CheckStatus,
  type DiagnosticCheck,
  type EdgeInfo,
  type HostClientTelemetry,
  type HostEnvironmentType,
  type LocalClientTelemetry,
  type NatType,
  type PluginCheckId,
  type PluginDetectionInfo,
  type PopConfidence,
  type PopLocation,
  type PopProvider,
  type PopRoutingTelemetry,
  type ProtocolProfile,
  type ScanReport,
  type SpeedTelemetry,
  type TlsInspectionStatus,
  type WebRtcNatTelemetry,
} from "../../shared/types";
import {
  buildPopFromAzureRegion,
  buildPopFromIata,
  hydratePopDistances,
  parseCitrixCnameChain,
  parseRdwebCnameRegion,
  popConfidenceRank,
} from "../../shared/pops";
import { attachPopLatencies } from "../probes/pops";
import { analyzeScanReport } from "./engine";
import { sanitizeReportForExport, scrubFreeText } from "./redact";

const ALLOWED_PROFILES = new Set<ProtocolProfile>(["all", "w365", "citrix"]);
const ALLOWED_ORIGINS = new Set<CheckOrigin>(["browser", "local_script", "host_script", "imported"]);
const ALLOWED_CATEGORIES = new Set<CheckCategory>([
  "local_network",
  "w365_native",
  "citrix_gateway",
  "citrix_hdx_direct",
  "citrix_custom",
  "client_host",
]);
const ALLOWED_STATUSES = new Set<CheckStatus>(["pass", "warn", "fail", "info", "skipped"]);
const ALLOWED_TLS = new Set<TlsInspectionStatus>([
  "direct",
  "inspected",
  "unverified",
  "not_applicable",
]);
const ALLOWED_NAT = new Set<NatType>([
  "endpoint_independent",
  "symmetric",
  "host_only",
  "blocked",
  "unknown",
]);
const ALLOWED_PLUGINS = new Set<PluginCheckId>(ALL_PLUGIN_CHECKS);
const ALLOWED_HOST_TYPES = new Set<HostEnvironmentType>([
  "w365_cloud_pc",
  "avd",
  "citrix_vda",
  "windows_host",
]);
const ALLOWED_POP_PROVIDERS = new Set<PopProvider>([
  "azure_afd",
  "azure_w365",
  "citrix_gateway",
  "cloudflare",
  "cloud_pc_host",
]);
const ALLOWED_POP_CONFIDENCES = new Set<PopConfidence>([
  "device_verified",
  "doh_resolved",
  "edge_estimated",
  "inferred",
]);
const ALLOWED_CLOUD_VENDORS = new Set(["Azure", "AWS", "Cloudflare", "Custom"]);
const ALLOWED_DOC_HOSTS = new Set([
  "learn.microsoft.com",
  "docs.citrix.com",
  "support.zoom.com",
  "help.webex.com",
  "support.controlup.com",
  "www.cloudflare.com",
]);

const MAX_IMPORTED_CHECKS = 200;
const MAX_ZRESULTS_ENCODED_CHARS = 131_072; // 128 KB
const MAX_ZRESULTS_DECOMPRESSED_BYTES = 524_288; // 512 KB

export function sanitizeDocUrl(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:") return undefined;
    if (parsed.username || parsed.password) return undefined;
    if (!ALLOWED_DOC_HOSTS.has(parsed.hostname.toLowerCase())) return undefined;
    return parsed.toString();
  } catch {
    return undefined;
  }
}

function finiteOrNull(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function optStr(value: unknown, maxLen = 512): string | undefined {
  return typeof value === "string" ? value.slice(0, maxLen) : undefined;
}

function strOrNull(value: unknown, maxLen = 512): string | null {
  return typeof value === "string" ? value.slice(0, maxLen) : null;
}

function strOrDefault(value: unknown, fallback: string, maxLen = 512): string {
  return typeof value === "string" ? value.slice(0, maxLen) : fallback;
}

function strArray(value: unknown, maxItems = 32, maxLen = 256): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  return value
    .filter((v): v is string => typeof v === "string")
    .slice(0, maxItems)
    .map((v) => v.slice(0, maxLen));
}

function normalizeEdge(raw: unknown): EdgeInfo | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const e = raw as Record<string, unknown>;
  return {
    ip: strOrDefault(e.ip, "", 128),
    asn: finiteOrNull(e.asn),
    asOrganization: strOrNull(e.asOrganization, 128),
    colo: strOrNull(e.colo, 16),
    city: strOrNull(e.city, 128),
    region: strOrNull(e.region, 128),
    country: strOrNull(e.country, 16),
    ...(e.latitude !== undefined ? { latitude: finiteOrNull(e.latitude) } : {}),
    ...(e.longitude !== undefined ? { longitude: finiteOrNull(e.longitude) } : {}),
    ...(e.continent !== undefined ? { continent: strOrNull(e.continent, 16) } : {}),
    ...(e.timezone !== undefined ? { timezone: strOrNull(e.timezone, 64) } : {}),
    tlsVersion: strOrNull(e.tlsVersion, 32),
    httpProtocol: strOrNull(e.httpProtocol, 32),
  };
}

function normalizePopLocation(raw: unknown): PopLocation | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const p = raw as Record<string, unknown>;
  const provider: PopProvider =
    typeof p.provider === "string" && ALLOWED_POP_PROVIDERS.has(p.provider as PopProvider)
      ? (p.provider as PopProvider)
      : "azure_w365";
  const confidence: PopConfidence =
    typeof p.confidence === "string" && ALLOWED_POP_CONFIDENCES.has(p.confidence as PopConfidence)
      ? (p.confidence as PopConfidence)
      : "inferred";
  const cloudVendor =
    typeof p.cloudVendor === "string" && ALLOWED_CLOUD_VENDORS.has(p.cloudVendor)
      ? (p.cloudVendor as PopLocation["cloudVendor"])
      : null;

  const cnameChain = strArray(p.cnameChain, 10, 256);
  const resolvedIp = strOrNull(p.resolvedIp, 128);
  const latencyMs = finiteOrNull(p.latencyMs);
  const sourceHost = strOrNull(p.sourceHost, 128);
  const rawLat = finiteOrNull(p.latitude);
  const rawLon = finiteOrNull(p.longitude);

  // Enrich raw script-emitted PoPs that omit coordinates/labels using our shared catalog
  if (rawLat === null || rawLon === null) {
    if (provider === "citrix_gateway" && cnameChain && cnameChain.length > 0) {
      const parsed = parseCitrixCnameChain(cnameChain, {
        sourceHost: sourceHost ?? "global.g.nssvc.net",
        resolvedIp,
        confidence,
        latencyMs,
      });
      if (parsed) return parsed;
    }
    if (provider === "azure_afd" || provider === "cloudflare") {
      const iataPop = buildPopFromIata(
        strOrNull(p.code, 16) ?? strOrNull(p.region, 16),
        provider,
        confidence,
        sourceHost,
      );
      if (iataPop) {
        return {
          ...iataPop,
          resolvedIp,
          latencyMs,
          ...(cnameChain ? { cnameChain } : {}),
        };
      }
    }
    if (provider === "azure_w365" || provider === "cloud_pc_host") {
      const azPop = buildPopFromAzureRegion(
        strOrNull(p.region, 64) ?? strOrNull(p.code, 64),
        provider,
        confidence,
        sourceHost,
      );
      if (azPop) {
        return {
          ...azPop,
          resolvedIp,
          latencyMs,
          ...(cnameChain ? { cnameChain } : {}),
        };
      }
      if (cnameChain && cnameChain.length > 0) {
        const rdEntry = parseRdwebCnameRegion(cnameChain);
        if (rdEntry) {
          return {
            provider,
            code: rdEntry.code,
            label: rdEntry.label,
            cloudVendor: "Azure",
            region: rdEntry.region ?? rdEntry.code,
            city: rdEntry.city,
            country: rdEntry.country,
            latitude: rdEntry.lat,
            longitude: rdEntry.lon,
            cnameChain,
            resolvedIp,
            latencyMs,
            confidence,
            sourceHost,
          };
        }
      }
    }
  }

  return {
    provider,
    code: strOrDefault(p.code, "POP", 48),
    label: strOrDefault(p.label, strOrDefault(p.code, "PoP", 48), 160),
    cloudVendor,
    region: strOrNull(p.region, 64),
    city: strOrNull(p.city, 128),
    country: strOrNull(p.country, 16),
    latitude: rawLat,
    longitude: rawLon,
    ...(cnameChain ? { cnameChain } : {}),
    resolvedIp,
    latencyMs,
    distanceKm: finiteOrNull(p.distanceKm),
    fiberFloorMs: finiteOrNull(p.fiberFloorMs),
    confidence,
    sourceHost,
  };
}

function normalizePopRouting(raw: unknown): PopRoutingTelemetry | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  const rawUser =
    r.userLocation && typeof r.userLocation === "object" && !Array.isArray(r.userLocation)
      ? (r.userLocation as Record<string, unknown>)
      : null;

  return {
    userLocation: rawUser
      ? {
          city: strOrNull(rawUser.city, 128),
          region: strOrNull(rawUser.region, 128),
          country: strOrNull(rawUser.country, 16),
          latitude: finiteOrNull(rawUser.latitude),
          longitude: finiteOrNull(rawUser.longitude),
          isp: strOrNull(rawUser.isp, 128),
          colo: strOrNull(rawUser.colo, 16),
        }
      : null,
    cloudflareEdge: normalizePopLocation(r.cloudflareEdge),
    azureAfdEdge: normalizePopLocation(r.azureAfdEdge),
    azureW365Gateway: normalizePopLocation(r.azureW365Gateway),
    citrixPrimaryPop: normalizePopLocation(r.citrixPrimaryPop),
    citrixContinuityPop: normalizePopLocation(r.citrixContinuityPop),
    hostCloudRegion: normalizePopLocation(r.hostCloudRegion),
  };
}

function pickHigherConfidencePop(
  basePop: PopLocation | null | undefined,
  incomingPop: PopLocation | null | undefined,
): PopLocation | null {
  if (!basePop) return incomingPop ?? null;
  if (!incomingPop) return basePop;
  return popConfidenceRank(incomingPop.confidence) >= popConfidenceRank(basePop.confidence)
    ? incomingPop
    : basePop;
}

function mergePopRouting(
  base: PopRoutingTelemetry | null | undefined,
  incoming: PopRoutingTelemetry | null | undefined,
  edge: EdgeInfo | null,
  hostRegion: string | null | undefined,
  checks: DiagnosticCheck[],
  edgeRttMs: number | null | undefined,
): PopRoutingTelemetry | null {
  if (!base && !incoming && !hostRegion) return null;

  const derivedHostPop =
    hostRegion ? buildPopFromAzureRegion(hostRegion, "cloud_pc_host", "device_verified", "Cloud PC / VDA Host") : null;

  const merged: PopRoutingTelemetry = {
    userLocation: base?.userLocation ?? incoming?.userLocation ?? null,
    cloudflareEdge: pickHigherConfidencePop(base?.cloudflareEdge, incoming?.cloudflareEdge),
    azureAfdEdge: pickHigherConfidencePop(base?.azureAfdEdge, incoming?.azureAfdEdge),
    azureW365Gateway: pickHigherConfidencePop(base?.azureW365Gateway, incoming?.azureW365Gateway),
    citrixPrimaryPop: pickHigherConfidencePop(base?.citrixPrimaryPop, incoming?.citrixPrimaryPop),
    citrixContinuityPop: pickHigherConfidencePop(base?.citrixContinuityPop, incoming?.citrixContinuityPop),
    hostCloudRegion: pickHigherConfidencePop(
      base?.hostCloudRegion,
      incoming?.hostCloudRegion ?? derivedHostPop,
    ),
  };

  const hydrated = hydratePopDistances(merged, edge);
  return attachPopLatencies(hydrated, checks, edgeRttMs);
}

function normalizeSpeed(raw: unknown): SpeedTelemetry | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const s = raw as Record<string, unknown>;
  const samplesMs = Array.isArray(s.samplesMs)
    ? s.samplesMs
        .filter((v): v is number => typeof v === "number" && Number.isFinite(v))
        .slice(0, 64)
    : [];
  return {
    downloadMbps: finiteOrNull(s.downloadMbps),
    edgeRttMs: finiteOrNull(s.edgeRttMs),
    jitterMs: finiteOrNull(s.jitterMs),
    samplesMs,
    periodicSpikesDetected: s.periodicSpikesDetected === true,
    maxSpikeMs: finiteOrNull(s.maxSpikeMs),
  };
}

function normalizeWebRtc(raw: unknown): WebRtcNatTelemetry | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const w = raw as Record<string, unknown>;
  const natType: NatType =
    typeof w.natType === "string" && ALLOWED_NAT.has(w.natType as NatType)
      ? (w.natType as NatType)
      : "unknown";
  const reflexiveIps = strArray(w.reflexiveIps, 16, 128) ?? [];
  const stunResults = Array.isArray(w.stunResults)
    ? w.stunResults
        .filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === "object" && !Array.isArray(item))
        .slice(0, 16)
        .map((item) => ({
          server: strOrDefault(item.server, "stun", 128),
          reachable: item.reachable === true,
          rttMs: finiteOrNull(item.rttMs),
          ...(item.mappedAddress !== undefined ? { mappedAddress: strOrNull(item.mappedAddress, 128) } : {}),
          ...(typeof item.note === "string" ? { note: item.note.slice(0, 256) } : {}),
        }))
    : [];
  return {
    natType,
    reflexiveIps,
    hasIpv4: w.hasIpv4 === true,
    hasIpv6: w.hasIpv6 === true,
    stunResults,
  };
}

function normalizePluginsMap(
  raw: unknown,
): Partial<Record<PluginCheckId, PluginDetectionInfo>> | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const out: Partial<Record<PluginCheckId, PluginDetectionInfo>> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (!ALLOWED_PLUGINS.has(k as PluginCheckId)) continue;
    if (!v || typeof v !== "object" || Array.isArray(v)) continue;
    const p = v as Record<string, unknown>;
    out[k as PluginCheckId] = {
      enabled: p.enabled === true,
      installed: p.installed === true,
      ...(p.version !== undefined ? { version: strOrNull(p.version, 64) } : {}),
      ...(strArray(p.registrations, 16, 128) ? { registrations: strArray(p.registrations, 16, 128) } : {}),
      ...(typeof p.stagingReady === "boolean" || p.stagingReady === null ? { stagingReady: p.stagingReady } : {}),
      ...(typeof p.hostReady === "boolean" || p.hostReady === null ? { hostReady: p.hostReady } : {}),
      ...(typeof p.detail === "string" ? { detail: p.detail.slice(0, 512) } : {}),
    };
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function normalizeLocalClient(raw: unknown): LocalClientTelemetry | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const lc = raw as Record<string, unknown>;
  const plugins = normalizePluginsMap(lc.plugins);

  return {
    ...(optStr(lc.osName, 128) !== undefined ? { osName: optStr(lc.osName, 128) } : {}),
    ...(optStr(lc.osBuild, 64) !== undefined ? { osBuild: optStr(lc.osBuild, 64) } : {}),
    ...(optStr(lc.deviceHostname, 128) !== undefined ? { deviceHostname: optStr(lc.deviceHostname, 128) } : {}),
    ...(lc.wifiBand !== undefined ? { wifiBand: strOrNull(lc.wifiBand, 64) } : {}),
    ...(lc.wifiChannel !== undefined ? { wifiChannel: finiteOrNull(lc.wifiChannel) } : {}),
    ...(lc.wifiSignalPct !== undefined ? { wifiSignalPct: finiteOrNull(lc.wifiSignalPct) } : {}),
    ...(lc.wifiLinkMbps !== undefined ? { wifiLinkMbps: finiteOrNull(lc.wifiLinkMbps) } : {}),
    ...(lc.gatewayRttMs !== undefined ? { gatewayRttMs: finiteOrNull(lc.gatewayRttMs) } : {}),
    ...(lc.pathMtu !== undefined ? { pathMtu: finiteOrNull(lc.pathMtu) } : {}),
    ...(strArray(lc.vpnOrSwgDetected, 16, 64) ? { vpnOrSwgDetected: strArray(lc.vpnOrSwgDetected, 16, 64) } : {}),
    ...(typeof lc.proxyConfigured === "boolean" ? { proxyConfigured: lc.proxyConfigured } : {}),
    ...(lc.proxyPacUrl !== undefined ? { proxyPacUrl: strOrNull(lc.proxyPacUrl, 512) } : {}),
    ...(strArray(lc.dnsServers, 16, 128) ? { dnsServers: strArray(lc.dnsServers, 16, 128) } : {}),
    ...(lc.windowsAppVersion !== undefined ? { windowsAppVersion: strOrNull(lc.windowsAppVersion, 64) } : {}),
    ...(lc.citrixWorkspaceVersion !== undefined
      ? { citrixWorkspaceVersion: strOrNull(lc.citrixWorkspaceVersion, 64) }
      : {}),
    ...(typeof lc.teamsOptimizationReady === "boolean" || lc.teamsOptimizationReady === null
      ? { teamsOptimizationReady: lc.teamsOptimizationReady }
      : {}),
    ...(plugins ? { plugins } : {}),
    ...(typeof lc.hostMode === "boolean" ? { hostMode: lc.hostMode } : {}),
    ...(lc.vdaVersion !== undefined ? { vdaVersion: strOrNull(lc.vdaVersion, 64) } : {}),
    ...(typeof lc.rendezvousV2Enabled === "boolean" || lc.rendezvousV2Enabled === null
      ? { rendezvousV2Enabled: lc.rendezvousV2Enabled }
      : {}),
    ...(typeof lc.hdxDirectFirewallReady === "boolean" || lc.hdxDirectFirewallReady === null
      ? { hdxDirectFirewallReady: lc.hdxDirectFirewallReady }
      : {}),
  };
}

function normalizeHostClient(raw: unknown): HostClientTelemetry | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const hc = raw as Record<string, unknown>;
  const plugins = normalizePluginsMap(hc.plugins);
  const hostType: HostEnvironmentType | undefined =
    typeof hc.hostType === "string" && ALLOWED_HOST_TYPES.has(hc.hostType as HostEnvironmentType)
      ? (hc.hostType as HostEnvironmentType)
      : undefined;

  return {
    ...(optStr(hc.osName, 128) !== undefined ? { osName: optStr(hc.osName, 128) } : {}),
    ...(optStr(hc.osBuild, 64) !== undefined ? { osBuild: optStr(hc.osBuild, 64) } : {}),
    ...(optStr(hc.deviceHostname, 128) !== undefined ? { deviceHostname: optStr(hc.deviceHostname, 128) } : {}),
    ...(hostType ? { hostType } : {}),
    ...(hc.pathMtu !== undefined ? { pathMtu: finiteOrNull(hc.pathMtu) } : {}),
    ...(strArray(hc.vpnOrSwgDetected, 16, 64) ? { vpnOrSwgDetected: strArray(hc.vpnOrSwgDetected, 16, 64) } : {}),
    ...(typeof hc.proxyConfigured === "boolean" ? { proxyConfigured: hc.proxyConfigured } : {}),
    ...(hc.proxyPacUrl !== undefined ? { proxyPacUrl: strOrNull(hc.proxyPacUrl, 512) } : {}),
    ...(strArray(hc.dnsServers, 16, 128) ? { dnsServers: strArray(hc.dnsServers, 16, 128) } : {}),
    ...(hc.vdaVersion !== undefined ? { vdaVersion: strOrNull(hc.vdaVersion, 64) } : {}),
    ...(hc.vdaServiceStatus !== undefined ? { vdaServiceStatus: strOrNull(hc.vdaServiceStatus, 32) } : {}),
    ...(typeof hc.rendezvousV2Enabled === "boolean" || hc.rendezvousV2Enabled === null
      ? { rendezvousV2Enabled: hc.rendezvousV2Enabled }
      : {}),
    ...(typeof hc.hdxDirectFirewallReady === "boolean" || hc.hdxDirectFirewallReady === null
      ? { hdxDirectFirewallReady: hc.hdxDirectFirewallReady }
      : {}),
    ...(typeof hc.rdpShortpathConfigured === "boolean" || hc.rdpShortpathConfigured === null
      ? { rdpShortpathConfigured: hc.rdpShortpathConfigured }
      : {}),
    ...(hc.avdAgentStatus !== undefined ? { avdAgentStatus: strOrNull(hc.avdAgentStatus, 32) } : {}),
    ...(hc.hostRegion !== undefined ? { hostRegion: strOrNull(hc.hostRegion, 64) } : {}),
    ...(plugins ? { plugins } : {}),
  };
}

function normalizeCheck(raw: unknown, idx: number): DiagnosticCheck | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const c = raw as Record<string, unknown>;
  const id = strOrDefault(c.id, `L-IMPORT-${idx + 1}`, 64);
  const target = strOrDefault(c.target, "Local", 256);
  const origin: CheckOrigin =
    typeof c.origin === "string" && ALLOWED_ORIGINS.has(c.origin as CheckOrigin)
      ? (c.origin as CheckOrigin)
      : "imported";
  const category: CheckCategory =
    typeof c.category === "string" && ALLOWED_CATEGORIES.has(c.category as CheckCategory)
      ? (c.category as CheckCategory)
      : inferCategoryFromTarget(id, target);
  const status: CheckStatus =
    typeof c.status === "string" && ALLOWED_STATUSES.has(c.status as CheckStatus)
      ? (c.status as CheckStatus)
      : "info";
  const tlsInspection: TlsInspectionStatus =
    typeof c.tlsInspection === "string" && ALLOWED_TLS.has(c.tlsInspection as TlsInspectionStatus)
      ? (c.tlsInspection as TlsInspectionStatus)
      : "unverified";
  const safeDocUrl = sanitizeDocUrl(c.docUrl);

  return {
    id,
    origin,
    category,
    name: strOrDefault(c.name, id, 160),
    target,
    protocol: strOrDefault(c.protocol, "TCP 443", 64),
    status,
    latencyMs: finiteOrNull(c.latencyMs),
    tlsInspection,
    ...(c.tlsIssuer !== undefined ? { tlsIssuer: strOrNull(c.tlsIssuer, 256) } : {}),
    summary: strOrDefault(c.summary, "", 1024),
    ...(optStr(c.detail, 1024) !== undefined ? { detail: optStr(c.detail, 1024) } : {}),
    ...(optStr(c.remediation, 1024) !== undefined ? { remediation: optStr(c.remediation, 1024) } : {}),
    ...(safeDocUrl ? { docUrl: safeDocUrl } : {}),
    ...(typeof c.softCheck === "boolean" ? { softCheck: c.softCheck } : {}),
    ...(typeof c.hostOnly === "boolean" ? { hostOnly: c.hostOnly } : {}),
  };
}

/**
 * Merges an incoming report (e.g. from the static local PS1/Bash script or imported JSON)
 * into an existing browser report, preserving provenance (`B-*` / `L-*` / `C-*`) cleanly.
 */
export function mergeReports(base: ScanReport | null, incoming: ScanReport): ScanReport {
  if (!base) return incoming;

  const byId = new Map<string, DiagnosticCheck>();
  for (const c of base.checks) {
    byId.set(c.id, c);
  }
  for (const c of incoming.checks) {
    byId.set(c.id, c);
  }

  const sources = Array.from(
    new Set<CheckOrigin>([...base.context.sources, ...incoming.context.sources]),
  );

  const mergedEdge = incoming.edge ?? base.edge;
  const mergedSpeed = incoming.speed ?? base.speed;
  const mergedChecks = Array.from(byId.values());
  const mergedHostClient = incoming.hostClient
    ? {
        ...(base.hostClient ?? {}),
        ...incoming.hostClient,
        plugins:
          base.hostClient?.plugins || incoming.hostClient.plugins
            ? {
                ...(base.hostClient?.plugins ?? {}),
                ...(incoming.hostClient.plugins ?? {}),
              }
            : undefined,
      }
    : (base.hostClient ?? null);

  return {
    schemaVersion: "1.0",
    context: {
      ...base.context,
      ...incoming.context,
      profile: base.context.profile,
      enabledPlugins: incoming.context.enabledPlugins ?? base.context.enabledPlugins,
      workspaceFqdn: incoming.context.workspaceFqdn || base.context.workspaceFqdn,
      netscalerFqdn: incoming.context.netscalerFqdn || base.context.netscalerFqdn,
      completedAt: incoming.context.completedAt || new Date().toISOString(),
      sources,
    },
    edge: mergedEdge,
    speed: mergedSpeed,
    webrtc: incoming.webrtc ?? base.webrtc,
    localClient: incoming.localClient
      ? {
          ...(base.localClient ?? {}),
          ...incoming.localClient,
          plugins:
            base.localClient?.plugins || incoming.localClient.plugins
              ? {
                  ...(base.localClient?.plugins ?? {}),
                  ...(incoming.localClient.plugins ?? {}),
                }
              : undefined,
        }
      : base.localClient,
    hostClient: mergedHostClient,
    popRouting: mergePopRouting(
      base.popRouting,
      incoming.popRouting,
      mergedEdge,
      mergedHostClient?.hostRegion,
      mergedChecks,
      mergedSpeed?.edgeRttMs,
    ),
    checks: mergedChecks,
  };
}

function mapLegacyStatus(raw: unknown): CheckStatus {
  const s = String(raw ?? "").toLowerCase();
  if (s === "pass" || s === "ok" || s === "success" || s === "healthy") return "pass";
  if (s === "warn" || s === "warning" || s === "degraded") return "warn";
  if (s === "fail" || s === "failed" || s === "error" || s === "blocked") return "fail";
  if (s === "skipped") return "skipped";
  return "info";
}

function inferCategoryFromTarget(id: string, target: string): CheckCategory {
  const lower = `${id} ${target}`.toLowerCase();
  if (lower.includes("nssvc") || lower.includes("citrix") || lower.includes("cloud.com") || lower.includes("xendesktop")) {
    return "citrix_gateway";
  }
  if (lower.includes("stun")) return "citrix_hdx_direct";
  if (lower.includes("wvd") || lower.includes("avd") || lower.includes("microsoft") || lower.includes("w365")) {
    return "w365_native";
  }
  if (lower.includes("vda") || lower.includes("imds") || lower.includes("app")) {
    return "client_host";
  }
  return "local_network";
}

/**
 * Accepts either native `w365check` ScanReport JSON OR Paul Collinge's `W365ScanResults.json`
 * format and normalizes it cleanly into a ScanReport.
 */
export function parseImportedScanJson(raw: unknown): ScanReport {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Expected a JSON object.");
  }

  const rawObj = raw as Record<string, unknown>;
  // Seamlessly unwrap exported Agent Diagnostic Bundle (agent-report.json)
  const obj =
    rawObj.schemaVersion === "1.0-agent-bundle" &&
    rawObj.rawScanReport &&
    typeof rawObj.rawScanReport === "object" &&
    !Array.isArray(rawObj.rawScanReport)
      ? (rawObj.rawScanReport as Record<string, unknown>)
      : rawObj;

  // Native w365check v1.0 schema — validate and normalize all fields strictly
  if (obj.schemaVersion === "1.0" && Array.isArray(obj.checks) && obj.context && typeof obj.context === "object" && !Array.isArray(obj.context)) {
    const rawCtx = obj.context as Record<string, unknown>;
    const now = new Date().toISOString();
    const profile: ProtocolProfile =
      typeof rawCtx.profile === "string" && ALLOWED_PROFILES.has(rawCtx.profile as ProtocolProfile)
        ? (rawCtx.profile as ProtocolProfile)
        : "all";
    const sourcesRaw = Array.isArray(rawCtx.sources)
      ? rawCtx.sources.filter((s): s is CheckOrigin => typeof s === "string" && ALLOWED_ORIGINS.has(s as CheckOrigin))
      : [];
    const sources: CheckOrigin[] = sourcesRaw.length > 0 ? Array.from(new Set(sourcesRaw)) : ["imported"];
    const enabledPlugins = Array.isArray(rawCtx.enabledPlugins)
      ? rawCtx.enabledPlugins.filter(
          (p): p is PluginCheckId => typeof p === "string" && ALLOWED_PLUGINS.has(p as PluginCheckId),
        )
      : undefined;

    const checks: DiagnosticCheck[] = [];
    for (let i = 0; i < Math.min(obj.checks.length, MAX_IMPORTED_CHECKS); i++) {
      const normalized = normalizeCheck(obj.checks[i], i);
      if (normalized) checks.push(normalized);
    }

    const normalizedReport: ScanReport = {
      schemaVersion: "1.0",
      context: {
        profile,
        ...(enabledPlugins ? { enabledPlugins } : {}),
        ...(optStr(rawCtx.workspaceFqdn, 253) ? { workspaceFqdn: optStr(rawCtx.workspaceFqdn, 253) } : {}),
        ...(optStr(rawCtx.netscalerFqdn, 253) ? { netscalerFqdn: optStr(rawCtx.netscalerFqdn, 253) } : {}),
        startedAt: strOrDefault(rawCtx.startedAt, now, 64),
        completedAt: strOrDefault(rawCtx.completedAt, now, 64),
        ...(optStr(rawCtx.browserUserAgent, 256) ? { browserUserAgent: optStr(rawCtx.browserUserAgent, 256) } : {}),
        ...(optStr(rawCtx.screenInfo, 64) ? { screenInfo: optStr(rawCtx.screenInfo, 64) } : {}),
        sources,
      },
      edge: normalizeEdge(obj.edge),
      speed: normalizeSpeed(obj.speed),
      webrtc: normalizeWebRtc(obj.webrtc),
      localClient: normalizeLocalClient(obj.localClient),
      hostClient: normalizeHostClient(obj.hostClient),
      popRouting: normalizePopRouting(obj.popRouting),
      checks,
    };

    const hydratedPop = normalizedReport.popRouting
      ? attachPopLatencies(
          hydratePopDistances(normalizedReport.popRouting, normalizedReport.edge),
          normalizedReport.checks,
          normalizedReport.speed?.edgeRttMs,
        )
      : normalizedReport.hostClient?.hostRegion
        ? mergePopRouting(
            null,
            null,
            normalizedReport.edge,
            normalizedReport.hostClient.hostRegion,
            normalizedReport.checks,
            normalizedReport.speed?.edgeRttMs,
          )
        : null;
    if (hydratedPop) {
      normalizedReport.popRouting = hydratedPop;
    }

    return sanitizeReportForExport(normalizedReport, false);
  }

  // Paul Collinge W365ScanResults.json compatibility mapper
  const legacyItems = (obj.results ?? obj.tests ?? obj.checks ?? obj.Tests ?? obj.Results) as
    | Array<Record<string, unknown>>
    | undefined;

  if (!Array.isArray(legacyItems)) {
    throw new Error("Unrecognized scan JSON format. Expected w365check or W365ScanResults.json.");
  }

  const checks: DiagnosticCheck[] = legacyItems.map((item, idx) => {
    const id = String(item.id ?? item.Id ?? `L-IMPORT-${idx + 1}`);
    const name = String(item.name ?? item.Name ?? item.title ?? id);
    const target = String(item.target ?? item.Target ?? item.endpoint ?? item.Endpoint ?? "Local");
    const protocol = String(item.protocol ?? item.Protocol ?? "TCP 443");
    const rawLatency = item.latencyMs ?? item.LatencyMs ?? item.rttMs ?? item.ms;
    const latencyMs =
      typeof rawLatency === "number" && Number.isFinite(rawLatency) ? rawLatency : null;
    const inspected = Boolean(item.tlsInspected ?? item.sslInspection ?? false);
    const tlsInspection: TlsInspectionStatus = inspected
      ? "inspected"
      : item.tlsIssuer
        ? "direct"
        : "unverified";

    return {
      id,
      origin: "imported",
      category: inferCategoryFromTarget(id, target),
      name,
      target,
      protocol,
      status: mapLegacyStatus(item.status ?? item.Status ?? item.result),
      latencyMs,
      tlsInspection,
      tlsIssuer: typeof item.tlsIssuer === "string" ? item.tlsIssuer : null,
      summary: String(item.summary ?? item.Summary ?? item.message ?? item.detail ?? "Imported check result."),
      remediation: typeof item.remediation === "string" ? item.remediation : undefined,
    };
  });

  const now = new Date().toISOString();
  return {
    schemaVersion: "1.0",
    context: {
      profile: "all",
      startedAt: typeof obj.timestamp === "string" ? obj.timestamp : now,
      completedAt: typeof obj.timestamp === "string" ? obj.timestamp : now,
      sources: ["imported"],
    },
    edge: null,
    speed: null,
    webrtc: null,
    localClient: null,
    checks,
  };
}

export interface ComparisonDiffRow {
  id: string;
  name: string;
  beforeStatus: CheckStatus | "missing";
  afterStatus: CheckStatus | "missing";
  beforeMs: number | null;
  afterMs: number | null;
  deltaMs: number | null;
  change: "improved" | "regressed" | "unchanged";
}

const STATUS_RANK: Record<CheckStatus | "missing", number> = {
  fail: 0,
  warn: 1,
  info: 2,
  skipped: 2,
  missing: 2,
  pass: 3,
};

export function compareReports(baseline: ScanReport, current: ScanReport): ComparisonDiffRow[] {
  const baseMap = new Map(baseline.checks.map((c) => [c.id, c]));
  const currMap = new Map(current.checks.map((c) => [c.id, c]));
  const allIds = Array.from(new Set([...baseMap.keys(), ...currMap.keys()]));

  return allIds.map((id) => {
    const b = baseMap.get(id);
    const c = currMap.get(id);
    const beforeStatus = b?.status ?? "missing";
    const afterStatus = c?.status ?? "missing";
    const beforeMs = finiteOrNull(b?.latencyMs);
    const afterMs = finiteOrNull(c?.latencyMs);
    const deltaMs =
      beforeMs !== null && afterMs !== null ? Math.round((afterMs - beforeMs) * 10) / 10 : null;

    let change: ComparisonDiffRow["change"] = "unchanged";
    if (STATUS_RANK[afterStatus] > STATUS_RANK[beforeStatus]) {
      change = "improved";
    } else if (STATUS_RANK[afterStatus] < STATUS_RANK[beforeStatus]) {
      change = "regressed";
    } else if (deltaMs !== null && deltaMs <= -15) {
      change = "improved";
    } else if (deltaMs !== null && deltaMs >= 20) {
      change = "regressed";
    }

    return {
      id,
      name: c?.name ?? b?.name ?? id,
      beforeStatus,
      afterStatus,
      beforeMs,
      afterMs,
      deltaMs,
      change,
    };
  });
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(b64url: string): Uint8Array {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function streamTransform(
  input: Uint8Array,
  stream: { writable: WritableStream<BufferSource>; readable: ReadableStream<Uint8Array> },
  maxOutputBytes?: number,
): Promise<Uint8Array> {
  const writer = stream.writable.getWriter();
  const writePromise = writer
    .write(input as BufferSource)
    .then(() => writer.close())
    .catch(() => {});
  const reader = stream.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (maxOutputBytes !== undefined && total > maxOutputBytes) {
        await reader.cancel().catch(() => {});
        await writer.abort().catch(() => {});
        throw new Error("Shared report exceeds maximum allowed decompressed size.");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  await writePromise;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export async function encodeZResults(report: ScanReport, redact: boolean): Promise<string> {
  const safe = sanitizeReportForExport(report, redact);
  const rawBytes = new TextEncoder().encode(JSON.stringify(safe));
  if (typeof CompressionStream !== "undefined") {
    const compressed = await streamTransform(rawBytes, new CompressionStream("deflate-raw"));
    return `z1.${bytesToBase64Url(compressed)}`;
  }
  return `p1.${bytesToBase64Url(rawBytes)}`;
}

export async function decodeZResults(fragmentValue: string): Promise<ScanReport> {
  const trimmed = fragmentValue.trim();
  if (!trimmed) throw new Error("Empty share payload.");
  if (trimmed.length > MAX_ZRESULTS_ENCODED_CHARS) {
    throw new Error("Shared report link exceeds maximum allowed length.");
  }

  let jsonStr: string;
  if (trimmed.startsWith("z1.")) {
    if (typeof DecompressionStream === "undefined") {
      throw new Error("Browser does not support DecompressionStream.");
    }
    const bytes = base64UrlToBytes(trimmed.slice(3));
    const decompressed = await streamTransform(
      bytes,
      new DecompressionStream("deflate-raw"),
      MAX_ZRESULTS_DECOMPRESSED_BYTES,
    );
    jsonStr = new TextDecoder().decode(decompressed);
  } else if (trimmed.startsWith("p1.")) {
    const bytes = base64UrlToBytes(trimmed.slice(3));
    if (bytes.byteLength > MAX_ZRESULTS_DECOMPRESSED_BYTES) {
      throw new Error("Shared report exceeds maximum allowed size.");
    }
    jsonStr = new TextDecoder().decode(bytes);
  } else {
    // Support plain deflate-raw base64url from companion scripts
    const bytes = base64UrlToBytes(trimmed);
    if (typeof DecompressionStream !== "undefined") {
      const decompressed = await streamTransform(
        bytes,
        new DecompressionStream("deflate-raw"),
        MAX_ZRESULTS_DECOMPRESSED_BYTES,
      );
      jsonStr = new TextDecoder().decode(decompressed);
    } else {
      if (bytes.byteLength > MAX_ZRESULTS_DECOMPRESSED_BYTES) {
        throw new Error("Shared report exceeds maximum allowed size.");
      }
      jsonStr = new TextDecoder().decode(bytes);
    }
  }

  return parseImportedScanJson(JSON.parse(jsonStr));
}

export function buildItMarkdownSummary(
  report: ScanReport,
  analysis: AnalysisResult,
  redact: boolean,
): string {
  const safe = sanitizeReportForExport(report, redact);
  const hostToScrub = redact ? report.localClient?.deviceHostname : undefined;
  const hostSideNameToScrub = redact ? report.hostClient?.deviceHostname : undefined;
  const scrubText = (s: string) => {
    let out = scrubFreeText(s, hostToScrub);
    if (hostSideNameToScrub) out = scrubFreeText(out, hostSideNameToScrub);
    return out;
  };
  const effectiveAnalysis = redact ? analyzeScanReport(safe) : analysis;
  const lines: string[] = [
    `# W365 & Citrix Connection Diagnostic Summary`,
    `- **Verdict**: ${effectiveAnalysis.headline} (${effectiveAnalysis.overallScore}/100)`,
  ];

  if (effectiveAnalysis.w365Verdict.status !== "not_tested") {
    lines.push(
      `- **Windows 365 Native**: ${effectiveAnalysis.w365Verdict.headline} (${effectiveAnalysis.w365Verdict.transportLabel})`,
    );
  }
  if (effectiveAnalysis.citrixVerdict.status !== "not_tested") {
    lines.push(
      `- **Citrix Gateway & HDX**: ${effectiveAnalysis.citrixVerdict.headline} (${effectiveAnalysis.citrixVerdict.transportLabel})`,
    );
  }

  if (effectiveAnalysis.customNetScalerVerdict) {
    lines.push(
      `- **Custom Citrix Target**: ${effectiveAnalysis.customNetScalerVerdict.headline} (${effectiveAnalysis.customNetScalerVerdict.transportLabel})`,
    );
  }

  lines.push(
    `- **Sources**: ${safe.context.sources.join(", ")} | **Completed**: ${safe.context.completedAt}`,
  );

  if (safe.edge) {
    lines.push(
      `- **Network Edge**: ${safe.edge.ip} | ${safe.edge.asOrganization ?? "Unknown ISP"} (AS${safe.edge.asn ?? "?"}) | CF PoP ${safe.edge.colo ?? "?"}`,
    );
  }
  if (safe.speed) {
    lines.push(
      `- **Performance**: ${safe.speed.edgeRttMs ?? "?"} ms RTT | ${safe.speed.jitterMs ?? "?"} ms jitter | ${safe.speed.downloadMbps ?? "?"} Mbps down`,
    );
  }
  if (safe.webrtc) {
    lines.push(`- **NAT Classification**: ${safe.webrtc.natType}`);
  }
  if (safe.localClient) {
    const lc = safe.localClient;
    lines.push(
      `- **Local Environment**: ${lc.osName ?? "Unknown OS"} | Gateway RTT ${lc.gatewayRttMs ?? "?"} ms | MTU ${lc.pathMtu ?? "?"} | VPN/SWG: ${lc.vpnOrSwgDetected?.join(", ") || "None detected"}`,
    );
    if (lc.windowsAppVersion || lc.citrixWorkspaceVersion) {
      lines.push(
        `- **Installed Clients**: Windows App ${lc.windowsAppVersion ?? "Not found"} | Citrix Workspace ${lc.citrixWorkspaceVersion ?? "Not found"}`,
      );
    }
    if (lc.plugins && Object.keys(lc.plugins).length > 0) {
      const pluginSummary = Object.entries(lc.plugins)
        .map(([key, info]) => {
          if (!info) return null;
          const label =
            key === "zoom"
              ? "Zoom VDI"
              : key === "teams"
                ? "Teams SlimCore"
                : key === "webex"
                  ? "Webex VDI"
                  : key === "remotedx"
                    ? "RemoteDX"
                    : key;
          const stateText = info.installed
            ? info.version
              ? `v${info.version}`
              : "Installed"
            : info.stagingReady
              ? "Ready (on-demand MSIX)"
              : "Not found";
          return `${label}: ${stateText}`;
        })
        .filter(Boolean)
        .join(" | ");
      if (pluginSummary) {
        lines.push(`- **VDI Plugins**: ${pluginSummary}`);
      }
    }
  }

  if (safe.hostClient) {
    const hc = safe.hostClient;
    const roleLabel =
      hc.hostType === "citrix_vda"
        ? "Citrix VDA"
        : hc.hostType === "w365_cloud_pc"
          ? "Windows 365 Cloud PC"
          : hc.hostType === "avd"
            ? "Azure Virtual Desktop"
            : "Windows Host";
    const extras: string[] = [];
    if (hc.vdaVersion) extras.push(`VDA ${hc.vdaVersion}`);
    if (hc.rendezvousV2Enabled === true) extras.push("Rendezvous v2 ON");
    if (hc.rendezvousV2Enabled === false) extras.push("Rendezvous v2 OFF");
    if (hc.rdpShortpathConfigured === true) extras.push("RDP Shortpath Allowed");
    if (hc.rdpShortpathConfigured === false) extras.push("RDP Shortpath Restricted");
    lines.push(
      `- **Cloud PC / VDA Host**: ${roleLabel} | ${hc.osName ?? "Windows"} | MTU ${hc.pathMtu ?? "?"} | VPN/SWG: ${hc.vpnOrSwgDetected?.join(", ") || "None detected"}${extras.length > 0 ? ` | ${extras.join(" | ")}` : ""}`,
    );
  }

  if (effectiveAnalysis.priorityActions.length > 0) {
    lines.push("", "## Priority Findings");
    for (const act of effectiveAnalysis.priorityActions) {
      const title = redact ? scrubText(act.title) : act.title;
      const remediation = redact ? scrubText(act.itRemediation) : act.itRemediation;
      lines.push(`- **[${act.severity.toUpperCase()}] ${title}**: ${remediation}`);
    }
  }

  lines.push("", "## Endpoint Checks", "| Check | Target | Protocol | TLS | Status | Latency |", "|---|---|---|---|---|---|");
  for (const c of safe.checks) {
    lines.push(
      `| ${c.name} | \`${c.target}\` | ${c.protocol} | ${c.tlsInspection} | ${c.status.toUpperCase()} | ${c.latencyMs !== null ? `${c.latencyMs} ms` : "n/a"} |`,
    );
  }

  return lines.join("\n");
}

export function buildChecksCsv(report: ScanReport, redact: boolean): string {
  const safe = sanitizeReportForExport(report, redact);
  const esc = (v: unknown) => {
    if (typeof v === "number" && Number.isFinite(v)) {
      return `"${v}"`;
    }
    let str = String(v ?? "");
    // Neutralize Excel/LibreOffice formula injection triggers
    if (/^[\t\r\n ]*[=+\-@]|^[\t\r]/.test(str)) {
      str = `'${str}`;
    }
    return `"${str.replace(/"/g, '""')}"`;
  };
  const rows = [
    ["id", "origin", "category", "name", "target", "protocol", "tlsInspection", "status", "latencyMs", "summary"].map(esc).join(","),
    ...safe.checks.map((c) =>
      [c.id, c.origin, c.category, c.name, c.target, c.protocol, c.tlsInspection, c.status, c.latencyMs ?? "", c.summary]
        .map(esc)
        .join(","),
    ),
  ];
  return rows.join("\n");
}

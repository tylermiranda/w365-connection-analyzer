import type {
  AiScanCheckSnapshot,
  AiScanSnapshot,
  AnalysisResult,
  ScanReport,
} from "../../shared/types";
import { sanitizeReportForExport } from "./redact";

const CHECK_ID_PATTERN = /^[BLC]-[A-Z0-9-]{2,32}$/;
const TARGET_SAFE_PATTERN = /^[A-Za-z0-9._:/[\]-]{1,96}$/;

function scrubTarget(target: string, isCustom: boolean, redact: boolean): string {
  if (redact && isCustom) return "custom-target";
  const cleaned = target.replace(/[^A-Za-z0-9._:/[\]-]/g, "").slice(0, 96);
  return TARGET_SAFE_PATTERN.test(cleaned) ? cleaned : "endpoint";
}

function scrubSummary(text: string | undefined): string | undefined {
  if (!text) return undefined;
  const cleaned = text
    .replace(/[\u0000-\u001f\u007f<>`]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 120);
  return cleaned || undefined;
}

export function buildAiScanSnapshot(
  report: ScanReport,
  analysis: AnalysisResult,
  redact: boolean,
): AiScanSnapshot {
  const safe = sanitizeReportForExport(report, redact);

  const checks: AiScanCheckSnapshot[] = safe.checks
    .filter((c) => CHECK_ID_PATTERN.test(c.id))
    .slice(0, 50)
    .map((c) => ({
      id: c.id,
      category: c.category,
      status: c.status,
      protocol: c.protocol.replace(/[^A-Za-z0-9 ./()-]/g, "").trim().slice(0, 32) || "TCP 443",
      tlsInspection: c.tlsInspection,
      latencyMs:
        typeof c.latencyMs === "number" && Number.isFinite(c.latencyMs)
          ? Math.max(0, Math.min(60_000, Math.round(c.latencyMs * 10) / 10))
          : null,
      target: scrubTarget(c.target, c.category === "citrix_custom", redact),
      ...(scrubSummary(c.summary) ? { summary: scrubSummary(c.summary) } : {}),
      ...(c.hostOnly ? { hostOnly: true } : {}),
    }));

  return {
    profile: safe.context.profile,
    overallScore: Math.max(0, Math.min(100, Math.round(analysis.overallScore))),
    overallVerdict: analysis.overallVerdict,
    w365Status: analysis.w365Verdict.status,
    w365Transport: analysis.w365Verdict.transportLabel.slice(0, 48),
    citrixStatus: analysis.citrixVerdict.status,
    citrixTransport: analysis.citrixVerdict.transportLabel.slice(0, 48),
    customTargetStatus: analysis.customNetScalerVerdict?.status ?? null,
    tlsInspectionDetected: analysis.tlsInspectionDetected,
    isSatelliteOrAviation: analysis.isSatelliteOrAviation,
    sources: safe.context.sources.slice(0, 4),
    edge: safe.edge
      ? {
          asn: safe.edge.asn,
          asOrganization: safe.edge.asOrganization
            ? safe.edge.asOrganization.replace(/[\u0000-\u001f\u007f<>`]/g, " ").trim().slice(0, 60)
            : null,
          colo: safe.edge.colo,
          country: safe.edge.country,
          tlsVersion: safe.edge.tlsVersion,
          httpProtocol: safe.edge.httpProtocol,
        }
      : null,
    speed: safe.speed
      ? {
          downloadMbps: safe.speed.downloadMbps,
          edgeRttMs: safe.speed.edgeRttMs,
          jitterMs: safe.speed.jitterMs,
          periodicSpikesDetected: safe.speed.periodicSpikesDetected,
          maxSpikeMs: safe.speed.maxSpikeMs,
        }
      : null,
    natType: safe.webrtc?.natType ?? null,
    localClient: safe.localClient
      ? {
          osName: safe.localClient.osName?.slice(0, 48) ?? null,
          gatewayRttMs: safe.localClient.gatewayRttMs ?? null,
          pathMtu: safe.localClient.pathMtu ?? null,
          vpnOrSwgDetected: (safe.localClient.vpnOrSwgDetected ?? []).slice(0, 5),
          proxyConfigured: Boolean(safe.localClient.proxyConfigured),
          windowsAppVersion: safe.localClient.windowsAppVersion?.slice(0, 32) ?? null,
          citrixWorkspaceVersion: safe.localClient.citrixWorkspaceVersion?.slice(0, 32) ?? null,
          hostMode: Boolean(safe.localClient.hostMode),
        }
      : null,
    hostClient: safe.hostClient
      ? {
          osName: safe.hostClient.osName?.slice(0, 48) ?? null,
          hostType: safe.hostClient.hostType ?? null,
          pathMtu: safe.hostClient.pathMtu ?? null,
          vpnOrSwgDetected: (safe.hostClient.vpnOrSwgDetected ?? []).slice(0, 5),
          proxyConfigured: Boolean(safe.hostClient.proxyConfigured),
          vdaVersion: safe.hostClient.vdaVersion?.slice(0, 32) ?? null,
          vdaServiceStatus: safe.hostClient.vdaServiceStatus?.slice(0, 24) ?? null,
          rendezvousV2Enabled: safe.hostClient.rendezvousV2Enabled ?? null,
          hdxDirectFirewallReady: safe.hostClient.hdxDirectFirewallReady ?? null,
          rdpShortpathConfigured: safe.hostClient.rdpShortpathConfigured ?? null,
          avdAgentStatus: safe.hostClient.avdAgentStatus?.slice(0, 24) ?? null,
        }
      : null,
    pops: safe.popRouting
      ? {
          azureAfdColo: safe.popRouting.azureAfdEdge?.code?.slice(0, 24) ?? null,
          w365GatewayRegion: safe.popRouting.azureW365Gateway?.code?.slice(0, 24) ?? null,
          citrixPrimaryPop: safe.popRouting.citrixPrimaryPop?.label?.slice(0, 48) ?? null,
          hostCloudRegion: safe.popRouting.hostCloudRegion?.code?.slice(0, 24) ?? null,
        }
      : null,
    checks,
  };
}

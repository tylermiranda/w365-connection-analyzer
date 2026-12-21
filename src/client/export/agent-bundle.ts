import {
  computeFiberEfficiency,
  kmToMiles,
  type FiberEfficiencyResult,
} from "../../shared/pops";
import type {
  AiMode,
  AnalysisResult,
  CheckCategory,
  CheckOrigin,
  CheckStatus,
  DiagnosticCheck,
  EdgeInfo,
  HostClientTelemetry,
  LocalClientTelemetry,
  PopLocation,
  PopRoutingTelemetry,
  PriorityAction,
  ProtocolProfile,
  ProtocolVerdict,
  ScanContext,
  ScanReport,
  SpeedTelemetry,
  TlsInspectionStatus,
  WebRtcNatTelemetry,
} from "../../shared/types";
import { analyzeScanReport } from "../analysis/engine";
import { compareReports, type ComparisonDiffRow } from "../analysis/merge";
import { sanitizeReportForExport, scrubFreeText } from "../analysis/redact";
import {
  buildEndpointWaterfall,
  computeVdiExperience,
  type VdiExperienceCard,
  type WaterfallRow,
} from "../analysis/visual-metrics";
import { PLUGIN_CHECK_META, REPO_URL } from "../config";
import { hasDeepLocalData } from "../ui/deep-scan-panel";

export interface GlobeSnapshotAsset {
  dataUrl: string;
  width: number;
  height: number;
  projectionMode: "globe" | "flat";
}

export interface ExportAiOutput {
  mode: AiMode;
  content: string;
  model?: string;
  cached?: boolean;
}

export interface ExportBundleInput {
  report: ScanReport;
  analysis: AnalysisResult;
  redact: boolean;
  baselineReport?: ScanReport | null;
  aiOutput?: ExportAiOutput | null;
  globeSnapshot?: GlobeSnapshotAsset | null;
  exportedAt?: string;
}

export interface LatencySampleStats {
  count: number;
  minMs: number;
  medianMs: number;
  p95Ms: number;
  maxMs: number;
  jitterMs: number | null;
  spikeThresholdMs: number;
  periodicSpikesDetected: boolean;
  maxSpikeMs: number | null;
}

export interface AgentDiagnosticBundle {
  schemaVersion: "1.0-agent-bundle";
  exportedAt: string;
  redacted: boolean;
  redactionNotice: string;
  tool: {
    name: string;
    url: string;
    repo: string;
  };
  agentGuidance: {
    summary: string;
    checkIdConventions: Record<string, string>;
    keyDiagnosticSignals: string[];
  };
  executiveSummary: {
    profile: ProtocolProfile;
    profileLabel: string;
    overallScore: number;
    overallVerdict: AnalysisResult["overallVerdict"];
    headline: string;
    subheadline: string;
    counts: AnalysisResult["counts"] & { total: number };
    tlsInspectionDetected: boolean;
    isSatelliteOrAviation: boolean;
    sources: CheckOrigin[];
    hasDeepLocalData: boolean;
    hasHostData: boolean;
    verdicts: {
      w365: ProtocolVerdict;
      citrix: ProtocolVerdict;
      customNetScaler: ProtocolVerdict | null;
    };
  };
  vdiExperiencePredictions: VdiExperienceCard[];
  popRoutingAndFiberEfficiency: {
    confidence: string;
    routing: PopRoutingTelemetry | null;
    fiberEfficiency: {
      w365: FiberEfficiencyResult | null;
      citrix: FiberEfficiencyResult | null;
    };
  };
  latencyAnalytics: {
    speed: SpeedTelemetry | null;
    sampleStats: LatencySampleStats | null;
    endpointWaterfall: WaterfallRow[];
  };
  environment: {
    context: ScanContext;
    edge: EdgeInfo | null;
    webrtc: WebRtcNatTelemetry | null;
    localClient: LocalClientTelemetry | null;
    hostClient: HostClientTelemetry | null;
  };
  priorityActions: PriorityAction[];
  checkSummary: {
    byStatus: Record<CheckStatus, number>;
    byOrigin: Record<CheckOrigin, number>;
    byCategory: Record<CheckCategory, number>;
    byTlsInspection: Record<TlsInspectionStatus, number>;
    failedCheckIds: string[];
    warningCheckIds: string[];
    tlsInspectedCheckIds: string[];
  };
  checks: DiagnosticCheck[];
  baselineComparison: {
    summary: {
      improved: number;
      regressed: number;
      unchanged: number;
    };
    rows: ComparisonDiffRow[];
  } | null;
  aiAssistantOutput: ExportAiOutput | null;
  rawScanReport: ScanReport;
}

export function profileDisplayLabel(profile: ProtocolProfile): string {
  if (profile === "w365") return "Windows 365 Native";
  if (profile === "citrix") return "Citrix HDX Plus (Gateway & Rendezvous v2)";
  return "Windows 365 Native + Citrix HDX Plus";
}

function scrubWithHostnames(text: string, report: ScanReport, redact: boolean): string {
  if (!redact) return text;
  let out = scrubFreeText(text, report.localClient?.deviceHostname);
  if (report.hostClient?.deviceHostname) {
    out = scrubFreeText(out, report.hostClient.deviceHostname);
  }
  return out;
}

function computePopConfidenceSummary(pops: PopRoutingTelemetry | null | undefined): string {
  if (!pops) return "none";
  const nodes = [
    pops.azureAfdEdge,
    pops.azureW365Gateway,
    pops.citrixPrimaryPop,
    pops.hostCloudRegion,
  ].filter((n): n is PopLocation => Boolean(n));
  if (nodes.some((n) => n.confidence === "device_verified")) return "device_verified";
  if (nodes.some((n) => n.confidence === "doh_resolved")) return "doh_resolved";
  if (nodes.length > 0 || pops.userLocation) return "edge_estimated";
  return "none";
}

export function computeLatencySampleStats(speed: SpeedTelemetry | null): LatencySampleStats | null {
  const samples =
    speed?.samplesMs?.filter((n) => typeof n === "number" && Number.isFinite(n) && n > 0) ?? [];
  if (samples.length === 0) return null;
  const sorted = [...samples].sort((a, b) => a - b);
  const minMs = sorted[0];
  const maxMs = sorted[sorted.length - 1];
  const medianMs = speed?.edgeRttMs ?? sorted[Math.floor(sorted.length / 2)];
  const p95Ms = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))];
  const spikeThresholdMs = Math.round(Math.max(medianMs * 2.2, medianMs + 45, 35));
  return {
    count: samples.length,
    minMs,
    medianMs,
    p95Ms,
    maxMs,
    jitterMs: speed?.jitterMs ?? null,
    spikeThresholdMs,
    periodicSpikesDetected: Boolean(speed?.periodicSpikesDetected),
    maxSpikeMs: speed?.maxSpikeMs ?? null,
  };
}

/**
 * Builds a complete, verbose, self-describing JSON bundle optimized for AI agents,
 * automation pipelines, and support engineers.
 */
export function buildAgentBundleJson(input: ExportBundleInput): AgentDiagnosticBundle {
  const exportedAt = input.exportedAt ?? new Date().toISOString();
  const safeReport = sanitizeReportForExport(input.report, input.redact);
  const effectiveAnalysis = input.redact ? analyzeScanReport(safeReport) : input.analysis;

  const scrub = (s: string) => scrubWithHostnames(s, input.report, input.redact);

  const priorityActions: PriorityAction[] = effectiveAnalysis.priorityActions.map((a) => ({
    ...a,
    title: scrub(a.title),
    plainEnglish: scrub(a.plainEnglish),
    itRemediation: scrub(a.itRemediation),
  }));

  const vdiExperiencePredictions = computeVdiExperience(safeReport, effectiveAnalysis);
  const endpointWaterfall = buildEndpointWaterfall(safeReport);
  const sampleStats = computeLatencySampleStats(safeReport.speed);

  const pops = safeReport.popRouting ?? null;
  const w365Primary = pops?.azureAfdEdge ?? pops?.azureW365Gateway ?? null;
  const ctxPrimary = pops?.citrixPrimaryPop ?? pops?.citrixContinuityPop ?? null;
  const isSat = Boolean(effectiveAnalysis.isSatelliteOrAviation);

  const w365Eff =
    w365Primary &&
    typeof w365Primary.distanceKm === "number" &&
    typeof w365Primary.latencyMs === "number"
      ? computeFiberEfficiency(w365Primary.distanceKm, w365Primary.latencyMs, isSat)
      : null;

  const ctxEff =
    ctxPrimary &&
    typeof ctxPrimary.distanceKm === "number" &&
    typeof ctxPrimary.latencyMs === "number"
      ? computeFiberEfficiency(ctxPrimary.distanceKm, ctxPrimary.latencyMs, isSat)
      : null;

  const byStatus: Record<CheckStatus, number> = {
    pass: 0,
    warn: 0,
    fail: 0,
    info: 0,
    skipped: 0,
  };
  const byOrigin: Record<CheckOrigin, number> = {
    browser: 0,
    local_script: 0,
    host_script: 0,
    imported: 0,
  };
  const byCategory: Record<CheckCategory, number> = {
    local_network: 0,
    w365_native: 0,
    citrix_gateway: 0,
    citrix_hdx_direct: 0,
    citrix_custom: 0,
    client_host: 0,
  };
  const byTlsInspection: Record<TlsInspectionStatus, number> = {
    direct: 0,
    inspected: 0,
    unverified: 0,
    not_applicable: 0,
  };

  const failedCheckIds: string[] = [];
  const warningCheckIds: string[] = [];
  const tlsInspectedCheckIds: string[] = [];

  for (const c of safeReport.checks) {
    byStatus[c.status] = (byStatus[c.status] ?? 0) + 1;
    byOrigin[c.origin] = (byOrigin[c.origin] ?? 0) + 1;
    byCategory[c.category] = (byCategory[c.category] ?? 0) + 1;
    byTlsInspection[c.tlsInspection] = (byTlsInspection[c.tlsInspection] ?? 0) + 1;
    if (c.status === "fail") failedCheckIds.push(c.id);
    if (c.status === "warn") warningCheckIds.push(c.id);
    if (c.tlsInspection === "inspected") tlsInspectedCheckIds.push(c.id);
  }

  let baselineComparison: AgentDiagnosticBundle["baselineComparison"] = null;
  if (input.baselineReport) {
    const safeBaseline = sanitizeReportForExport(input.baselineReport, input.redact);
    const rows = compareReports(safeBaseline, safeReport);
    baselineComparison = {
      summary: {
        improved: rows.filter((r) => r.change === "improved").length,
        regressed: rows.filter((r) => r.change === "regressed").length,
        unchanged: rows.filter((r) => r.change === "unchanged").length,
      },
      rows,
    };
  }

  const aiAssistantOutput: ExportAiOutput | null =
    input.aiOutput && input.aiOutput.content.trim()
      ? {
          mode: input.aiOutput.mode,
          content: scrub(input.aiOutput.content.trim()),
          ...(input.aiOutput.model ? { model: input.aiOutput.model } : {}),
          ...(typeof input.aiOutput.cached === "boolean" ? { cached: input.aiOutput.cached } : {}),
        }
      : null;

  const hasHostData = Boolean(
    safeReport.hostClient ||
      safeReport.context.sources.includes("host_script") ||
      safeReport.checks.some((c) => c.hostOnly || c.origin === "host_script"),
  );

  return {
    schemaVersion: "1.0-agent-bundle",
    exportedAt,
    redacted: input.redact,
    redactionNotice: input.redact
      ? "Public IPs are masked to /24 (IPv4) or /32 (IPv6), LAN IPs to [REDACTED-LAN-IP], device hostnames to [REDACTED-HOST], proxy PAC URLs to [REDACTED-PAC-URL], and geo coordinates rounded to 0.1 deg. OS usernames and Wi-Fi SSIDs are never collected."
      : "IP/hostname redaction was disabled by the user for this export. OS usernames and Wi-Fi SSIDs are still never collected.",
    tool: {
      name: "W365 & Citrix Connection Analyzer",
      url: "https://w365check.tylermiranda.com",
      repo: REPO_URL,
    },
    agentGuidance: {
      summary:
        "Complete, lossless diagnostic bundle exported from W365 & Citrix Connection Analyzer. Read executiveSummary and priorityActions first for immediate root-cause triage, then inspect checks, popRoutingAndFiberEfficiency, and environment for evidence.",
      checkIdConventions: {
        "B-*":
          "Browser probe (HTTPS reachability, Cloudflare edge RTT/jitter/bandwidth, WebRTC STUN NAT). Browsers cannot read TLS certificate issuers or send raw UDP 3478/443.",
        "L-*":
          "Local client companion script probe (raw UDP 3478 RDP Shortpath, DTLS UDP 443 Citrix EDT, TLS certificate issuer inspection, gateway RTT, Path MTU, Wi-Fi quality, VPN/SWG detection, installed clients and VDI media plugins).",
        "C-*":
          "Cloud PC / VDA host-side probe (-HostMode: outbound host TLS/UDP/EDT, VDA registration, Rendezvous v2 registry state, RDP Shortpath host policy, host VDI plugins).",
      },
      keyDiagnosticSignals: [
        "tlsInspection === 'inspected' means a Secure Web Gateway or proxy (e.g. Zscaler, Netskope, Palo Alto) is performing SSL/TLS decryption (MITM), which breaks RDP Shortpath / Citrix EDT and degrades session responsiveness.",
        "softCheck === true indicates a transport optimization check (e.g. UDP Shortpath or EDT); failure means TCP 443 fallback rather than a complete login outage.",
        "fiberEfficiency.verdict === 'detour' indicates measured RTT far exceeds physical speed-of-light fiber latency, commonly caused by VPN hairpinning or suboptimal PoP egress.",
        "rawScanReport at the bottom of this JSON is a canonical ScanReport v1.0 object and can be re-imported directly into W365 Connection Analyzer.",
      ],
    },
    executiveSummary: {
      profile: safeReport.context.profile,
      profileLabel: profileDisplayLabel(safeReport.context.profile),
      overallScore: effectiveAnalysis.overallScore,
      overallVerdict: effectiveAnalysis.overallVerdict,
      headline: scrub(effectiveAnalysis.headline),
      subheadline: scrub(effectiveAnalysis.subheadline),
      counts: {
        ...effectiveAnalysis.counts,
        total: safeReport.checks.length,
      },
      tlsInspectionDetected: effectiveAnalysis.tlsInspectionDetected,
      isSatelliteOrAviation: effectiveAnalysis.isSatelliteOrAviation,
      sources: safeReport.context.sources,
      hasDeepLocalData: hasDeepLocalData(safeReport),
      hasHostData,
      verdicts: {
        w365: effectiveAnalysis.w365Verdict,
        citrix: effectiveAnalysis.citrixVerdict,
        customNetScaler: effectiveAnalysis.customNetScalerVerdict,
      },
    },
    vdiExperiencePredictions,
    popRoutingAndFiberEfficiency: {
      confidence: computePopConfidenceSummary(pops),
      routing: pops,
      fiberEfficiency: {
        w365: w365Eff,
        citrix: ctxEff,
      },
    },
    latencyAnalytics: {
      speed: safeReport.speed,
      sampleStats,
      endpointWaterfall,
    },
    environment: {
      context: safeReport.context,
      edge: safeReport.edge,
      webrtc: safeReport.webrtc,
      localClient: safeReport.localClient,
      hostClient: safeReport.hostClient ?? null,
    },
    priorityActions,
    checkSummary: {
      byStatus,
      byOrigin,
      byCategory,
      byTlsInspection,
      failedCheckIds,
      warningCheckIds,
      tlsInspectedCheckIds,
    },
    checks: safeReport.checks,
    baselineComparison,
    aiAssistantOutput,
    rawScanReport: safeReport,
  };
}

function mdCell(value: unknown): string {
  return String(value ?? "--")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ")
    .trim();
}

function formatDistanceText(km: number | null | undefined): string {
  if (typeof km !== "number" || !Number.isFinite(km)) return "--";
  return `${km.toLocaleString()} km (${kmToMiles(km).toLocaleString()} mi)`;
}

/**
 * Generates a verbose, structured Markdown dossier designed to be dropped directly
 * into an LLM agent prompt, support ticket, or engineering review.
 */
export function buildAgentMarkdownDossier(bundle: AgentDiagnosticBundle): string {
  const { executiveSummary: ex, environment: env, popRoutingAndFiberEfficiency: popInfo } = bundle;
  const lines: string[] = [];

  lines.push("# W365 & Citrix Connection Analyzer — Agent Diagnostic Dossier");
  lines.push("");
  lines.push("## 1. Metadata & Executive Verdict");
  lines.push(`- **Exported At**: ${bundle.exportedAt}`);
  lines.push(`- **Profile**: ${ex.profileLabel} (\`${ex.profile}\`)`);
  lines.push(`- **Overall Verdict**: **${ex.overallVerdict.toUpperCase()}** — ${ex.headline} (**${ex.overallScore}/100**)`);
  if (ex.subheadline) lines.push(`- **Assessment**: ${ex.subheadline}`);
  lines.push(`- **Check Counts**: ${ex.counts.pass} pass, ${ex.counts.warn} warn, ${ex.counts.fail} fail, ${ex.counts.info} info (${ex.counts.total} total)`);
  lines.push(`- **Data Sources**: ${ex.sources.join(", ")} (Deep Local: ${ex.hasDeepLocalData ? "yes" : "no"}, Cloud PC / VDA Host: ${ex.hasHostData ? "yes" : "no"})`);
  lines.push(`- **TLS Inspection (MITM) Detected**: ${ex.tlsInspectionDetected ? "YES (CRITICAL)" : "No"}`);
  lines.push(`- **Satellite / Aviation Link Detected**: ${ex.isSatelliteOrAviation ? "Yes" : "No"}`);
  lines.push(`- **Redaction Mode**: ${bundle.redacted ? "REDACTED (IPs, hostnames, PAC URLs scrubbed)" : "UNREDACTED (full network identifiers included)"}`);
  if (env.context.workspaceFqdn) lines.push(`- **Custom Citrix Workspace FQDN**: \`${env.context.workspaceFqdn}\``);
  if (env.context.netscalerFqdn) lines.push(`- **Custom NetScaler Gateway FQDN**: \`${env.context.netscalerFqdn}\``);
  lines.push("");

  lines.push("### Protocol Verdicts");
  if (ex.verdicts.citrix.status !== "not_tested") {
    lines.push(`- **Citrix Rendezvous & HDX**: \`${ex.verdicts.citrix.status.toUpperCase()}\` — ${ex.verdicts.citrix.headline} | Transport: **${ex.verdicts.citrix.transportLabel}** — ${ex.verdicts.citrix.detail}`);
  }
  if (ex.verdicts.w365.status !== "not_tested") {
    lines.push(`- **Windows 365 Native**: \`${ex.verdicts.w365.status.toUpperCase()}\` — ${ex.verdicts.w365.headline} | Transport: **${ex.verdicts.w365.transportLabel}** — ${ex.verdicts.w365.detail}`);
  }
  if (ex.verdicts.customNetScaler) {
    lines.push(`- **Custom Citrix Target**: \`${ex.verdicts.customNetScaler.status.toUpperCase()}\` — ${ex.verdicts.customNetScaler.headline} | Transport: **${ex.verdicts.customNetScaler.transportLabel}** — ${ex.verdicts.customNetScaler.detail}`);
  }
  lines.push("");

  lines.push("## 2. Priority Findings & IT Remediation");
  if (bundle.priorityActions.length === 0) {
    lines.push("No blocking or degraded priority findings were flagged across the executed checks.");
  } else {
    for (const act of bundle.priorityActions) {
      lines.push(`### [${act.severity.toUpperCase()}] ${act.title}`);
      lines.push(`- **Impact**: ${act.plainEnglish}`);
      lines.push(`- **IT Remediation / Bypass Rules**: ${act.itRemediation}`);
      if (act.relatedCheckIds.length > 0) {
        lines.push(`- **Related Checks**: ${act.relatedCheckIds.map((id) => `\`${id}\``).join(", ")}`);
      }
      if (act.docUrl) {
        lines.push(`- **Official Documentation**: ${act.docUrl}`);
      }
      lines.push("");
    }
  }
  lines.push("");

  lines.push("## 3. VDI Session Experience Predictions");
  lines.push("| Dimension | Score | Grade | Verdict | Primary Driver | Key Metric |");
  lines.push("|---|---:|---|---|---|---|");
  for (const card of bundle.vdiExperiencePredictions) {
    lines.push(
      `| ${mdCell(card.title)} | ${card.score !== null ? `${card.score}/100` : "--"} | ${mdCell(card.grade)} | ${mdCell(card.verdictLabel)} | ${mdCell(card.driver)} | ${mdCell(card.metricPill)} |`,
    );
  }
  lines.push("");

  lines.push("## 4. Network Edge, Latency & NAT Telemetry");
  if (env.edge) {
    const loc = [env.edge.city, env.edge.region, env.edge.country].filter(Boolean).join(", ");
    lines.push(`- **Cloudflare Edge**: Colo \`${env.edge.colo ?? "?"}\` | ISP: ${env.edge.asOrganization ?? "Unknown"} (AS${env.edge.asn ?? "?"}) | IP: \`${env.edge.ip}\` | Location: ${loc || "Unknown"}`);
    lines.push(`- **Edge Transport**: ${env.edge.tlsVersion ?? "?"} / ${env.edge.httpProtocol ?? "?"}`);
  }
  if (bundle.latencyAnalytics.speed) {
    const s = bundle.latencyAnalytics.speed;
    lines.push(`- **Throughput & RTT**: Download ${s.downloadMbps ?? "--"} Mbps | Median Edge RTT ${s.edgeRttMs ?? "--"} ms | Jitter ${s.jitterMs ?? "--"} ms`);
    if (bundle.latencyAnalytics.sampleStats) {
      const st = bundle.latencyAnalytics.sampleStats;
      lines.push(
        `- **RTT Sample Distribution (${st.count} samples)**: Min ${st.minMs} ms | Median ${st.medianMs} ms | P95 ${st.p95Ms} ms | Max ${st.maxMs} ms | Spike Threshold ${st.spikeThresholdMs} ms | Spikes Detected: ${st.periodicSpikesDetected ? `Yes (max ${st.maxSpikeMs ?? st.maxMs} ms)` : "No"}`,
      );
      lines.push(`- **Raw RTT Samples (ms)**: \`[${s.samplesMs.join(", ")}]\``);
    }
  }
  if (env.webrtc) {
    lines.push(`- **WebRTC / STUN NAT Classification**: \`${env.webrtc.natType}\` (IPv4: ${env.webrtc.hasIpv4 ? "yes" : "no"}, IPv6: ${env.webrtc.hasIpv6 ? "yes" : "no"})`);
    if (env.webrtc.stunResults.length > 0) {
      for (const st of env.webrtc.stunResults) {
        lines.push(
          `  - STUN \`${st.server}\`: ${st.reachable ? `Reachable (${st.rttMs ?? "?"} ms${st.mappedAddress ? `, mapped ${st.mappedAddress}` : ""})` : `Unreachable (${st.note ?? "timeout"})`}`,
        );
      }
    }
  }
  lines.push("");

  if (popInfo.routing) {
    lines.push("## 5. Global PoP Routing & Speed-of-Light Fiber Efficiency");
    lines.push(`- **Discovery Confidence**: \`${popInfo.confidence}\``);
    if (popInfo.routing.userLocation) {
      const u = popInfo.routing.userLocation;
      const uLoc = [u.city, u.region, u.country].filter(Boolean).join(", ");
      lines.push(`- **User Approx. Location**: ${uLoc || "Unknown"} (${u.isp ?? "Unknown ISP"}, CF Colo ${u.colo ?? "?"})`);
    }
    const popEntries: Array<[string, PopLocation | null | undefined]> = [
      ["Azure Front Door Edge", popInfo.routing.azureAfdEdge],
      ["Azure W365 Gateway", popInfo.routing.azureW365Gateway],
      ["Citrix Primary PoP", popInfo.routing.citrixPrimaryPop],
      ["Citrix Service Continuity PoP", popInfo.routing.citrixContinuityPop],
      ["Cloud PC / VDA Host Region", popInfo.routing.hostCloudRegion],
    ];
    const presentPops = popEntries.filter(([, node]) => Boolean(node)) as Array<[string, PopLocation]>;
    if (presentPops.length > 0) {
      lines.push("");
      lines.push("| Hop / Role | Code | Location / Label | Vendor | Distance | Fiber Floor | Measured RTT | Confidence |");
      lines.push("|---|---|---|---|---|---:|---:|---|");
      for (const [role, node] of presentPops) {
        lines.push(
          `| ${mdCell(role)} | \`${mdCell(node.code)}\` | ${mdCell(node.label)} | ${mdCell(node.cloudVendor ?? "--")} | ${mdCell(formatDistanceText(node.distanceKm))} | ${node.fiberFloorMs !== null && node.fiberFloorMs !== undefined ? `${node.fiberFloorMs} ms` : "--"} | ${node.latencyMs !== null && node.latencyMs !== undefined ? `${node.latencyMs} ms` : "--"} | ${mdCell(node.confidence)} |`,
        );
      }
      for (const [role, node] of presentPops) {
        if (node.cnameChain && node.cnameChain.length > 0) {
          lines.push(`- **${role} CNAME Chain**: \`${node.cnameChain.join(" -> ")}\``);
        }
      }
    }
    if (popInfo.fiberEfficiency.w365) {
      const e = popInfo.fiberEfficiency.w365;
      lines.push(`- **W365 Fiber Efficiency**: **${e.badgeLabel}** (${e.verdict}, ratio ${e.ratio}x) — ${e.explanation}`);
    }
    if (popInfo.fiberEfficiency.citrix) {
      const e = popInfo.fiberEfficiency.citrix;
      lines.push(`- **Citrix Fiber Efficiency**: **${e.badgeLabel}** (${e.verdict}, ratio ${e.ratio}x) — ${e.explanation}`);
    }
    lines.push("");
  }

  if (env.localClient) {
    const lc = env.localClient;
    lines.push("## 6. Local Device & Client Environment (Deep Scan)");
    lines.push(`- **OS**: ${lc.osName ?? "Unknown"}${lc.osBuild ? ` (Build ${lc.osBuild})` : ""}`);
    if (lc.deviceHostname) lines.push(`- **Device Hostname**: \`${lc.deviceHostname}\``);
    if (lc.gatewayRttMs !== undefined && lc.gatewayRttMs !== null) lines.push(`- **Default Gateway RTT**: ${lc.gatewayRttMs} ms`);
    if (lc.pathMtu !== undefined && lc.pathMtu !== null) lines.push(`- **Path MTU**: ${lc.pathMtu} bytes (Citrix EDT min: 1400 B)`);
    if (lc.wifiSignalPct !== undefined && lc.wifiSignalPct !== null) {
      lines.push(
        `- **Wi-Fi**: ${lc.wifiSignalPct}% signal${lc.wifiBand ? ` · ${lc.wifiBand}` : ""}${lc.wifiChannel ? ` · Ch ${lc.wifiChannel}` : ""}${lc.wifiLinkMbps ? ` · ${lc.wifiLinkMbps} Mbps` : ""}`,
      );
    }
    lines.push(`- **VPN / SWG Detected**: ${lc.vpnOrSwgDetected && lc.vpnOrSwgDetected.length > 0 ? lc.vpnOrSwgDetected.join(", ") : "None detected"}`);
    if (typeof lc.proxyConfigured === "boolean") {
      lines.push(`- **System Proxy**: ${lc.proxyConfigured ? `Configured${lc.proxyPacUrl ? ` (${lc.proxyPacUrl})` : ""}` : "Direct / No Proxy"}`);
    }
    if (lc.dnsServers && lc.dnsServers.length > 0) {
      lines.push(`- **DNS Servers**: ${lc.dnsServers.map((d) => `\`${d}\``).join(", ")}`);
    }
    lines.push(`- **Windows App**: ${lc.windowsAppVersion ? `v${lc.windowsAppVersion}` : "Not detected"}`);
    lines.push(`- **Citrix Workspace App**: ${lc.citrixWorkspaceVersion ? `v${lc.citrixWorkspaceVersion}` : "Not detected"}`);
    if (lc.plugins && Object.keys(lc.plugins).length > 0) {
      lines.push("- **VDI Plugins**:");
      for (const meta of PLUGIN_CHECK_META) {
        const info = lc.plugins[meta.id];
        if (!info) continue;
        const st = info.installed
          ? info.version
            ? `Installed (v${info.version})`
            : "Installed"
          : info.stagingReady
            ? "Auto-stage ready (MSIX)"
            : "Not detected";
        lines.push(`  - **${meta.label}**: ${st}${info.detail ? ` — ${info.detail}` : ""}`);
      }
    }
    lines.push("");
  }

  if (env.hostClient) {
    const hc = env.hostClient;
    lines.push("## 7. Cloud PC / VDA Host Environment (-HostMode)");
    lines.push(`- **Host Role**: \`${hc.hostType ?? "windows_host"}\` | **OS**: ${hc.osName ?? "Windows"}${hc.osBuild ? ` (Build ${hc.osBuild})` : ""}`);
    if (hc.deviceHostname) lines.push(`- **Host Name**: \`${hc.deviceHostname}\``);
    if (hc.hostRegion) lines.push(`- **Host Cloud Region**: \`${hc.hostRegion}\``);
    if (hc.vdaVersion) lines.push(`- **Citrix VDA**: v${hc.vdaVersion}${hc.vdaServiceStatus ? ` (BrokerAgent: ${hc.vdaServiceStatus})` : ""}`);
    if (typeof hc.rendezvousV2Enabled === "boolean") lines.push(`- **Rendezvous v2 Policy**: ${hc.rendezvousV2Enabled ? "Enabled" : "Disabled"}`);
    if (typeof hc.hdxDirectFirewallReady === "boolean") lines.push(`- **HDX Direct Firewall Ready**: ${hc.hdxDirectFirewallReady ? "Yes" : "No"}`);
    if (typeof hc.rdpShortpathConfigured === "boolean") lines.push(`- **RDP Shortpath Host Policy**: ${hc.rdpShortpathConfigured ? "Allowed" : "Restricted"}`);
    if (hc.avdAgentStatus) lines.push(`- **AVD / W365 Agent Status**: ${hc.avdAgentStatus}`);
    if (hc.pathMtu !== undefined && hc.pathMtu !== null) lines.push(`- **Host Path MTU**: ${hc.pathMtu} bytes`);
    lines.push(`- **Host VPN / SWG**: ${hc.vpnOrSwgDetected && hc.vpnOrSwgDetected.length > 0 ? hc.vpnOrSwgDetected.join(", ") : "None detected"}`);
    if (hc.plugins && Object.keys(hc.plugins).length > 0) {
      lines.push("- **Host VDI Plugins**:");
      for (const meta of PLUGIN_CHECK_META) {
        const info = hc.plugins[meta.id];
        if (!info) continue;
        lines.push(`  - **${meta.label}**: ${info.hostReady ? "Ready" : info.installed ? "Installed" : "Not ready"}${info.version ? ` (v${info.version})` : ""}${info.detail ? ` — ${info.detail}` : ""}`);
      }
    }
    lines.push("");
  }

  lines.push("## 8. Complete Endpoint Diagnostics Ledger");
  lines.push("| ID | Origin | Check Name | Target | Protocol | TLS | Status | Latency | Summary |");
  lines.push("|---|---|---|---|---|---|---|---:|---|");
  for (const c of bundle.checks) {
    lines.push(
      `| \`${mdCell(c.id)}\` | ${mdCell(c.origin)} | ${mdCell(c.name)} | \`${mdCell(c.target)}\` | ${mdCell(c.protocol)} | ${mdCell(c.tlsInspection)} | **${mdCell(c.status.toUpperCase())}** | ${c.latencyMs !== null ? `${c.latencyMs} ms` : "--"} | ${mdCell(c.summary)} |`,
    );
  }
  lines.push("");

  const detailedChecks = bundle.checks.filter(
    (c) => c.status !== "pass" || c.tlsInspection === "inspected" || c.tlsIssuer || c.detail || c.remediation,
  );
  if (detailedChecks.length > 0) {
    lines.push("### Expanded Check Details, TLS Issuers & Remediation Notes");
    for (const c of detailedChecks) {
      lines.push(`- **\`${c.id}\` ${c.name}** (\`${c.status.toUpperCase()}\`, \`${c.protocol}\`, target \`${c.target}\`${c.latencyMs !== null ? `, ${c.latencyMs} ms` : ""}): ${c.summary}`);
      if (c.tlsIssuer) lines.push(`  - TLS Issuer: \`${c.tlsIssuer}\``);
      if (c.detail) lines.push(`  - Detail: ${c.detail}`);
      if (c.remediation) lines.push(`  - Remediation: ${c.remediation}`);
      if (c.docUrl) lines.push(`  - Docs: ${c.docUrl}`);
    }
    lines.push("");
  }

  if (bundle.baselineComparison) {
    lines.push("## 9. Before / After Baseline Comparison");
    const s = bundle.baselineComparison.summary;
    lines.push(`Summary: **${s.improved} improved**, **${s.regressed} regressed**, **${s.unchanged} unchanged**.`);
    lines.push("");
    lines.push("| Check | Before | After | Delta | Change |");
    lines.push("|---|---|---|---:|---|");
    for (const row of bundle.baselineComparison.rows) {
      const bStr = `${row.beforeStatus}${row.beforeMs !== null ? ` (${row.beforeMs} ms)` : ""}`;
      const aStr = `${row.afterStatus}${row.afterMs !== null ? ` (${row.afterMs} ms)` : ""}`;
      const dStr = row.deltaMs !== null ? `${row.deltaMs > 0 ? "+" : ""}${row.deltaMs} ms` : "--";
      lines.push(`| ${mdCell(row.name)} | ${mdCell(bStr)} | ${mdCell(aStr)} | ${mdCell(dStr)} | **${mdCell(row.change.toUpperCase())}** |`);
    }
    lines.push("");
  }

  if (bundle.aiAssistantOutput) {
    lines.push("## 10. Diagnostic Assistant Output");
    lines.push(`- **Mode**: \`${bundle.aiAssistantOutput.mode}\`${bundle.aiAssistantOutput.model ? ` | **Model**: \`${bundle.aiAssistantOutput.model}\`` : ""}`);
    lines.push("");
    lines.push(bundle.aiAssistantOutput.content);
    lines.push("");
  }

  return lines.join("\n");
}

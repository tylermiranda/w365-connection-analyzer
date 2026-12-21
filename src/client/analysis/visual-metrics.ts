import type { AnalysisResult, DiagnosticCheck, ScanReport } from "../../shared/types";
import { THRESHOLDS } from "../config";

export type ExperienceGrade = "crisp" | "smooth" | "fair" | "degraded" | "untested";

export interface VdiExperienceCard {
  id: "cursor" | "video" | "multimonitor" | "stability";
  title: string;
  score: number | null;
  grade: ExperienceGrade;
  verdictLabel: string;
  driver: string;
  metricPill: string;
}

export interface WaterfallRow {
  id: string;
  name: string;
  target: string;
  lane: "local" | "w365" | "citrix" | "stun";
  laneLabel: string;
  latencyMs: number;
  status: DiagnosticCheck["status"];
  protocol: string;
}

function finiteOrNull(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

function scoreToGrade(score: number): ExperienceGrade {
  if (score >= 88) return "crisp";
  if (score >= 72) return "smooth";
  if (score >= 52) return "fair";
  return "degraded";
}

function bestActiveLatencyMs(report: ScanReport): number | null {
  const candidates: number[] = [];
  const edgeRtt = finiteOrNull(report.speed?.edgeRttMs);
  if (edgeRtt !== null && edgeRtt > 0) candidates.push(edgeRtt);

  for (const id of [
    "L-W365-SHORTPATH-UDP",
    "L-CTX-EDT-UDP443",
    "L-CTX-EDT-SC-UDP443",
    "B-W365-GATEWAY",
    "B-CTX-POP-GLOBAL",
    "L-W365-GW-TLS",
    "L-CTX-POP-TLS",
  ]) {
    const hit = report.checks.find((c) => c.id === id && c.status !== "fail");
    const ms = finiteOrNull(hit?.latencyMs);
    if (ms !== null && ms > 0) candidates.push(ms);
  }
  if (candidates.length === 0) return null;
  return Math.min(...candidates);
}

/**
 * Translates raw network & client telemetry into four concrete user-experience
 * predictions for Cloud PC / Citrix VDI sessions.
 */
export function computeVdiExperience(
  report: ScanReport | null,
  analysis: AnalysisResult | null,
): VdiExperienceCard[] {
  if (!report || !analysis) {
    return [
      {
        id: "cursor",
        title: "Cursor & Typing Feel",
        score: null,
        grade: "untested",
        verdictLabel: "Awaiting Scan",
        driver: "Driven by round-trip latency, jitter, and UDP transport.",
        metricPill: "-- ms",
      },
      {
        id: "video",
        title: "Teams & Zoom Video",
        score: null,
        grade: "untested",
        verdictLabel: "Awaiting Scan",
        driver: "Driven by jitter, bandwidth, STUN NAT, and VDI media plugins.",
        metricPill: "--",
      },
      {
        id: "multimonitor",
        title: "Multi-Monitor / 4K",
        score: null,
        grade: "untested",
        verdictLabel: "Awaiting Scan",
        driver: "Driven by downstream throughput, Path MTU, and UDP Shortpath / EDT.",
        metricPill: "-- Mbps",
      },
      {
        id: "stability",
        title: "Stability & Headroom",
        score: null,
        grade: "untested",
        verdictLabel: "Awaiting Scan",
        driver: "Driven by spike absence, direct TLS, gateway RTT, and Wi-Fi quality.",
        metricPill: "--",
      },
    ];
  }

  const rtt = bestActiveLatencyMs(report);
  const jitter = finiteOrNull(report.speed?.jitterMs);
  const mbps = finiteOrNull(report.speed?.downloadMbps);
  const mtu = finiteOrNull(report.localClient?.pathMtu);
  const gwRtt = finiteOrNull(report.localClient?.gatewayRttMs);
  const wifiPct = finiteOrNull(report.localClient?.wifiSignalPct);
  const spikes = Boolean(report.speed?.periodicSpikesDetected);

  const hasUdpPass = report.checks.some(
    (c) =>
      !c.hostOnly &&
      c.status === "pass" &&
      (c.id === "L-W365-SHORTPATH-UDP" || c.id === "L-CTX-EDT-UDP443" || c.id === "L-CTX-EDT-SC-UDP443"),
  );
  const hasUdpFail =
    !hasUdpPass &&
    report.checks.some(
      (c) =>
        !c.hostOnly &&
        c.status !== "pass" &&
        (c.id === "L-W365-SHORTPATH-UDP" || c.id === "L-CTX-EDT-UDP443"),
    );

  // 1. Cursor & Typing Feel
  let cursorScore = 96;
  if (rtt !== null) {
    if (rtt > 180) cursorScore -= 42;
    else if (rtt > 120) cursorScore -= 28;
    else if (rtt > 75) cursorScore -= 16;
    else if (rtt > 40) cursorScore -= 7;
  } else {
    cursorScore -= 14;
  }
  if (jitter !== null) {
    if (jitter > 35) cursorScore -= 20;
    else if (jitter > 15) cursorScore -= 10;
    else if (jitter > 6) cursorScore -= 4;
  }
  if (spikes) cursorScore -= 12;
  if (hasUdpPass) cursorScore = Math.min(100, cursorScore + 4);
  if (hasUdpFail) cursorScore -= 8;
  if (analysis.overallVerdict === "blocked") cursorScore = Math.min(cursorScore, 30);
  cursorScore = Math.max(10, Math.min(100, Math.round(cursorScore)));
  const cursorGrade = scoreToGrade(cursorScore);
  const cursorLabel =
    cursorGrade === "crisp"
      ? "Crisp & Instant"
      : cursorGrade === "smooth"
        ? "Smooth"
        : cursorGrade === "fair"
          ? "Slight Delay"
          : "Lag Likely";
  const cursorDriver =
    rtt !== null
      ? `${rtt} ms best RTT${hasUdpPass ? " · Direct UDP" : hasUdpFail ? " · TCP fallback" : ""}${spikes ? " · Spikes seen" : ""}`
      : "No RTT measured yet";

  // 2. Teams & Zoom Video
  let videoScore = 92;
  if (jitter !== null) {
    if (jitter > 35) videoScore -= 30;
    else if (jitter > 15) videoScore -= 15;
    else if (jitter > 8) videoScore -= 6;
  }
  if (mbps !== null) {
    if (mbps < 8) videoScore -= 28;
    else if (mbps < 20) videoScore -= 12;
  }
  if (spikes) videoScore -= 12;
  const nat = report.webrtc?.natType;
  if (nat === "endpoint_independent") videoScore = Math.min(100, videoScore + 4);
  else if (nat === "symmetric") videoScore -= 8;
  else if (nat === "blocked") videoScore -= 16;

  const teamsPlugin = report.localClient?.plugins?.teams;
  const zoomPlugin = report.localClient?.plugins?.zoom;
  const mediaPluginReady =
    Boolean(teamsPlugin?.installed || teamsPlugin?.stagingReady) ||
    Boolean(zoomPlugin?.installed);
  if (mediaPluginReady) videoScore = Math.min(100, videoScore + 4);
  if (analysis.tlsInspectionDetected) videoScore -= 18;
  if (analysis.overallVerdict === "blocked") videoScore = Math.min(videoScore, 35);
  videoScore = Math.max(10, Math.min(100, Math.round(videoScore)));
  const videoGrade = scoreToGrade(videoScore);
  const videoLabel =
    videoGrade === "crisp"
      ? "HD Call Ready"
      : videoGrade === "smooth"
        ? "Smooth Audio/Video"
        : videoGrade === "fair"
          ? "Occasional Artifacts"
          : "Choppy Calls Likely";
  const videoDriverParts: string[] = [];
  if (jitter !== null) videoDriverParts.push(`${jitter} ms jitter`);
  if (mediaPluginReady) videoDriverParts.push("VDI media offload ready");
  else if (nat === "endpoint_independent") videoDriverParts.push("Full-cone STUN");
  else if (nat === "symmetric") videoDriverParts.push("Symmetric NAT");
  if (videoDriverParts.length === 0) videoDriverParts.push("Standard browser path");

  // 3. Multi-Monitor / 4K Fluidity
  let mmScore = 94;
  if (mbps !== null) {
    if (mbps >= 100) mmScore = 98;
    else if (mbps >= 40) mmScore = 92;
    else if (mbps >= 25) mmScore = 82;
    else if (mbps >= 10) mmScore = 66;
    else mmScore = 40;
  } else {
    mmScore = hasUdpPass ? 86 : 74;
  }
  if (mtu !== null && mtu < THRESHOLDS.minEdtMtu) mmScore -= 16;
  if (hasUdpFail) mmScore -= 10;
  if (rtt !== null && rtt > 130) mmScore -= 12;
  if (analysis.overallVerdict === "blocked") mmScore = Math.min(mmScore, 30);
  mmScore = Math.max(10, Math.min(100, Math.round(mmScore)));
  const mmGrade = scoreToGrade(mmScore);
  const mmLabel =
    mmGrade === "crisp"
      ? "Dual 4K Fluid"
      : mmGrade === "smooth"
        ? "Dual 1080p Smooth"
        : mmGrade === "fair"
          ? "Single Screen Best"
          : "Bandwidth Limited";
  const mmDriver = [
    mbps !== null ? `${mbps} Mbps down` : "Run browser speed check",
    mtu !== null ? `MTU ${mtu} B` : hasUdpPass ? "UDP Ready" : null,
  ]
    .filter(Boolean)
    .join(" · ");

  // 4. Stability & Headroom
  let stabScore = 95;
  if (analysis.tlsInspectionDetected) stabScore -= 35;
  if (spikes) stabScore -= 20;
  if (analysis.isSatelliteOrAviation) stabScore -= 14;
  if (gwRtt !== null) {
    if (gwRtt > THRESHOLDS.gatewayRttWarnMs) stabScore -= 18;
    else if (gwRtt > THRESHOLDS.gatewayRttGoodMs) stabScore -= 7;
  }
  if (wifiPct !== null) {
    if (wifiPct < THRESHOLDS.wifiSignalWarnPct) stabScore -= 20;
    else if (wifiPct < THRESHOLDS.wifiSignalGoodPct) stabScore -= 8;
  }
  if (analysis.counts.fail > 0) stabScore -= 25;
  stabScore = Math.max(10, Math.min(100, Math.round(stabScore)));
  const stabGrade = scoreToGrade(stabScore);
  const stabLabel =
    stabGrade === "crisp"
      ? "Rock Solid"
      : stabGrade === "smooth"
        ? "Steady Path"
        : stabGrade === "fair"
          ? "Minor Jitter Risk"
          : "Disconnect Risk";
  const stabDriver = analysis.tlsInspectionDetected
    ? "TLS inspection (MITM) detected"
    : spikes
      ? `Spikes up to ${report.speed?.maxSpikeMs ?? "?"} ms`
      : analysis.isSatelliteOrAviation
        ? "Satellite handoff variance"
        : gwRtt !== null
          ? `Gateway ${gwRtt} ms · 0 drops`
          : "0 latency spikes detected";

  return [
    {
      id: "cursor",
      title: "Cursor & Typing Feel",
      score: cursorScore,
      grade: cursorGrade,
      verdictLabel: cursorLabel,
      driver: cursorDriver,
      metricPill: rtt !== null ? `${rtt} ms` : "--",
    },
    {
      id: "video",
      title: "Teams & Zoom Video",
      score: videoScore,
      grade: videoGrade,
      verdictLabel: videoLabel,
      driver: videoDriverParts.join(" · "),
      metricPill: jitter !== null ? `${jitter} ms jitter` : mediaPluginReady ? "Offload OK" : "Browser",
    },
    {
      id: "multimonitor",
      title: "Multi-Monitor / 4K",
      score: mmScore,
      grade: mmGrade,
      verdictLabel: mmLabel,
      driver: mmDriver,
      metricPill: mbps !== null ? `${mbps} Mbps` : mtu !== null ? `${mtu} B MTU` : "--",
    },
    {
      id: "stability",
      title: "Stability & Headroom",
      score: stabScore,
      grade: stabGrade,
      verdictLabel: stabLabel,
      driver: stabDriver,
      metricPill: analysis.tlsInspectionDetected
        ? "MITM"
        : spikes
          ? `Spike ${report.speed?.maxSpikeMs ?? ""}ms`
          : "Clean",
    },
  ];
}

/**
 * Extracts timed checks into a clean sorted list for the Endpoint Latency Waterfall.
 */
export function buildEndpointWaterfall(report: ScanReport | null): WaterfallRow[] {
  if (!report) return [];

  const rows: WaterfallRow[] = [];
  for (const c of report.checks) {
    if (c.hostOnly) continue;
    const ms = finiteOrNull(c.latencyMs);
    if (ms === null || ms <= 0) continue;
    if (c.protocol === "Browser" || c.protocol === "Client" || c.protocol === "VDI Plugin") {
      continue;
    }

    let lane: WaterfallRow["lane"] = "local";
    let laneLabel = "Local";
    if (c.category === "w365_native") {
      lane = "w365";
      laneLabel = "W365";
    } else if (c.category === "citrix_gateway" || c.category === "citrix_custom") {
      lane = "citrix";
      laneLabel = "Citrix";
    } else if (c.category === "citrix_hdx_direct") {
      lane = "stun";
      laneLabel = "STUN";
    }

    rows.push({
      id: c.id,
      name: c.name,
      target: c.target,
      lane,
      laneLabel,
      latencyMs: Math.round(ms * 10) / 10,
      status: c.status,
      protocol: c.protocol,
    });
  }

  // Sort fastest to slowest, capped at 10 highest-signal rows so the waterfall stays crisp
  rows.sort((a, b) => a.latencyMs - b.latencyMs);
  return rows.slice(0, 10);
}

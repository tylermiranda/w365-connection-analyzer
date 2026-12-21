import type { DiagnosticCheck, EdgeInfo, SpeedTelemetry } from "../../shared/types";
import { DOC_LINKS, THRESHOLDS } from "../config";

export async function fetchEdgeInfo(): Promise<EdgeInfo | null> {
  try {
    const res = await fetch("/api/edge", { cache: "no-store" });
    if (!res.ok) return null;
    return (await res.json()) as EdgeInfo;
  } catch {
    return null;
  }
}

export function detectLatencySpikes(samplesMs: number[]): {
  periodicSpikesDetected: boolean;
  maxSpikeMs: number | null;
  jitterMs: number | null;
  medianMs: number | null;
} {
  if (samplesMs.length === 0) {
    return {
      periodicSpikesDetected: false,
      maxSpikeMs: null,
      jitterMs: null,
      medianMs: null,
    };
  }

  const sorted = [...samplesMs].sort((a, b) => a - b);
  const medianMs = sorted[Math.floor(sorted.length / 2)];
  const maxSpikeMs = sorted[sorted.length - 1];

  let diffSum = 0;
  for (let i = 1; i < samplesMs.length; i++) {
    diffSum += Math.abs(samplesMs[i] - samplesMs[i - 1]);
  }
  const jitterMs =
    samplesMs.length > 1 ? Math.round((diffSum / (samplesMs.length - 1)) * 10) / 10 : 0;

  const spikeCount = samplesMs.filter((s) => s > Math.max(medianMs * 2.2, medianMs + 45)).length;
  const periodicSpikesDetected = spikeCount >= 1 && maxSpikeMs >= 80;

  return {
    periodicSpikesDetected,
    maxSpikeMs: Math.round(maxSpikeMs * 10) / 10,
    jitterMs,
    medianMs: Math.round(medianMs * 10) / 10,
  };
}

export async function runSpeedAndLatencyProbes(): Promise<SpeedTelemetry> {
  const samplesMs: number[] = [];

  // Warm up connection once so cold TCP/TLS handshake does not register as a false latency spike
  try {
    const warm = await fetch(`/api/speed?bytes=10240&warm=1&t=${Date.now()}`, { cache: "no-store" });
    if (warm.ok) await warm.arrayBuffer();
  } catch {
    // Continue to timed samples
  }

  for (let i = 0; i < 10; i++) {
    const t0 = performance.now();
    try {
      const res = await fetch(`/api/speed?bytes=10240&n=${i}&t=${Date.now()}`, {
        cache: "no-store",
      });
      if (res.ok) {
        await res.arrayBuffer();
        const elapsed = Math.round((performance.now() - t0) * 10) / 10;
        samplesMs.push(elapsed);
      }
    } catch {
      // Ignore failed individual sample; caught by summary stats
    }
  }

  const stats = detectLatencySpikes(samplesMs);

  let downloadMbps: number | null = null;
  try {
    const payloadBytes = 2_097_152; // 2 MB
    const t0 = performance.now();
    const res = await fetch(`/api/speed?bytes=${payloadBytes}&t=${Date.now()}`, {
      cache: "no-store",
    });
    if (res.ok) {
      const buf = await res.arrayBuffer();
      const elapsedSec = Math.max(0.01, (performance.now() - t0) / 1000);
      downloadMbps = Math.round(((buf.byteLength * 8) / elapsedSec / 1_000_000) * 10) / 10;
    }
  } catch {
    downloadMbps = null;
  }

  return {
    downloadMbps,
    edgeRttMs: stats.medianMs,
    jitterMs: stats.jitterMs,
    samplesMs,
    periodicSpikesDetected: stats.periodicSpikesDetected,
    maxSpikeMs: stats.maxSpikeMs,
  };
}

export function runBrowserCapabilityCheck(): DiagnosticCheck {
  const hasWebSocket = typeof WebSocket !== "undefined";
  const hasWebRtc = typeof RTCPeerConnection !== "undefined";
  const hasWasm = typeof WebAssembly !== "undefined";
  const isSecureContext = typeof window !== "undefined" ? window.isSecureContext : true;

  const missing: string[] = [];
  if (!hasWebSocket) missing.push("WebSockets");
  if (!hasWebRtc) missing.push("WebRTC");
  if (!hasWasm) missing.push("WebAssembly");
  if (!isSecureContext) missing.push("HTTPS secure context");

  const status = missing.length === 0 ? "pass" : hasWebSocket && hasWasm ? "warn" : "fail";

  return {
    id: "B-LOCAL-BROWSER",
    origin: "browser",
    category: "local_network",
    name: "Browser Web Client APIs",
    target: "WebSocket / WebRTC / WASM",
    protocol: "Browser",
    status,
    latencyMs: 0,
    tlsInspection: "not_applicable",
    summary:
      missing.length === 0
        ? "Browser supports Windows App Web Client and Citrix HTML5 Workspace APIs."
        : `Missing or restricted browser APIs: ${missing.join(", ")}.`,
    remediation:
      missing.length > 0
        ? "Use current Microsoft Edge, Google Chrome, or Safari, or connect with the native Windows App / Citrix Workspace app."
        : undefined,
    docUrl: DOC_LINKS.windowsApp,
  };
}

export function buildEdgeChecks(edge: EdgeInfo | null, speed: SpeedTelemetry): DiagnosticCheck[] {
  const checks: DiagnosticCheck[] = [];

  if (speed.edgeRttMs !== null) {
    const rttStatus =
      speed.edgeRttMs <= THRESHOLDS.edgeRttGoodMs
        ? "pass"
        : speed.edgeRttMs <= THRESHOLDS.edgeRttWarnMs
          ? "warn"
          : "fail";

    checks.push({
      id: "B-LOCAL-EDGE-RTT",
      origin: "browser",
      category: "local_network",
      name: "Internet Edge Latency & Jitter",
      target: edge?.colo ? `Cloudflare ${edge.colo} (${edge.asOrganization ?? "ISP"})` : "Cloudflare Edge",
      protocol: edge?.httpProtocol ?? "HTTPS",
      status: speed.periodicSpikesDetected && rttStatus === "pass" ? "warn" : rttStatus,
      latencyMs: speed.edgeRttMs,
      tlsInspection: "unverified",
      summary:
        speed.periodicSpikesDetected
          ? `Median RTT ${speed.edgeRttMs} ms with latency spike to ${speed.maxSpikeMs} ms (jitter ${speed.jitterMs ?? 0} ms).`
          : `Median RTT ${speed.edgeRttMs} ms and jitter ${speed.jitterMs ?? 0} ms to nearest edge.`,
      remediation:
        rttStatus !== "pass" || speed.periodicSpikesDetected
          ? "High latency or jitter causes choppy audio and cursor lag. Switch from congested Wi-Fi to wired Ethernet or bypass full-tunnel VPN hairpins."
          : undefined,
    });
  }

  if (speed.downloadMbps !== null) {
    const bwStatus =
      speed.downloadMbps >= THRESHOLDS.downloadGoodMbps
        ? "pass"
        : speed.downloadMbps >= THRESHOLDS.downloadWarnMbps
          ? "warn"
          : "fail";

    checks.push({
      id: "B-LOCAL-BANDWIDTH",
      origin: "browser",
      category: "local_network",
      name: "Download Throughput",
      target: "2 MB uncached edge stream",
      protocol: "HTTPS",
      status: bwStatus,
      latencyMs: speed.edgeRttMs,
      tlsInspection: "not_applicable",
      summary: `Measured ${speed.downloadMbps} Mbps downstream throughput.`,
      remediation:
        bwStatus !== "pass"
          ? "Multi-monitor Cloud PC and Teams video sessions perform best above 25 Mbps. Pause large downloads or move closer to your router."
          : undefined,
    });
  }

  return checks;
}

import type { DiagnosticCheck, NatType, WebRtcNatTelemetry } from "../../shared/types";
import { CITRIX_HDX_DIRECT_STUN_SERVERS, DOC_LINKS } from "../config";

interface SingleStunOutcome {
  server: string;
  reachable: boolean;
  rttMs: number | null;
  mappedAddress: string | null;
  mappedPort: number | null;
  isIpv6: boolean;
  note?: string;
}

function parseSrflxCandidate(candidateLine: string): { ip: string; port: number; isIpv6: boolean } | null {
  if (!candidateLine.includes("typ srflx")) return null;
  const parts = candidateLine.trim().split(/\s+/);
  // RFC 5245 candidate:<foundation> <component> <protocol> <priority> <ip> <port> typ srflx ...
  if (parts.length < 8) return null;
  const ip = parts[4];
  const port = Number.parseInt(parts[5], 10);
  if (!ip || !Number.isFinite(port)) return null;
  return { ip, port, isIpv6: ip.includes(":") };
}

async function probeSingleStunServer(
  iceUrl: string,
  hostLabel: string,
  timeoutMs = 2800,
): Promise<SingleStunOutcome> {
  if (typeof RTCPeerConnection === "undefined") {
    return {
      server: hostLabel,
      reachable: false,
      rttMs: null,
      mappedAddress: null,
      mappedPort: null,
      isIpv6: false,
      note: "WebRTC unavailable in this browser",
    };
  }

  return new Promise((resolve) => {
    let settled = false;
    const t0 = performance.now();
    const pc = new RTCPeerConnection({ iceServers: [{ urls: iceUrl }] });

    const finish = (outcome: SingleStunOutcome) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        pc.close();
      } catch {
        // Ignore close errors
      }
      resolve(outcome);
    };

    const timer = setTimeout(() => {
      finish({
        server: hostLabel,
        reachable: false,
        rttMs: null,
        mappedAddress: null,
        mappedPort: null,
        isIpv6: false,
        note: "Timed out",
      });
    }, timeoutMs);

    pc.onicecandidate = (evt) => {
      if (!evt.candidate) {
        finish({
          server: hostLabel,
          reachable: false,
          rttMs: null,
          mappedAddress: null,
          mappedPort: null,
          isIpv6: false,
          note: "No server-reflexive candidate returned (UDP STUN may be blocked or mDNS-masked)",
        });
        return;
      }

      const parsed = parseSrflxCandidate(evt.candidate.candidate);
      if (parsed) {
        finish({
          server: hostLabel,
          reachable: true,
          rttMs: Math.round((performance.now() - t0) * 10) / 10,
          mappedAddress: parsed.ip,
          mappedPort: parsed.port,
          isIpv6: parsed.isIpv6,
        });
      }
    };

    try {
      pc.createDataChannel("w365check-stun");
      pc.createOffer()
        .then((offer) => pc.setLocalDescription(offer))
        .catch(() => {
          finish({
            server: hostLabel,
            reachable: false,
            rttMs: null,
            mappedAddress: null,
            mappedPort: null,
            isIpv6: false,
            note: "Offer creation failed",
          });
        });
    } catch {
      finish({
        server: hostLabel,
        reachable: false,
        rttMs: null,
        mappedAddress: null,
        mappedPort: null,
        isIpv6: false,
        note: "RTCPeerConnection blocked",
      });
    }
  });
}

export function classifyNatFromStunOutcomes(outcomes: SingleStunOutcome[]): {
  natType: NatType;
  reflexiveIps: string[];
  hasIpv4: boolean;
  hasIpv6: boolean;
} {
  const reachable = outcomes.filter((o) => o.reachable && o.mappedAddress);
  if (reachable.length === 0) {
    return {
      natType: "blocked",
      reflexiveIps: [],
      hasIpv4: false,
      hasIpv6: false,
    };
  }

  const ips = Array.from(new Set(reachable.map((o) => o.mappedAddress as string)));
  const hasIpv4 = ips.some((ip) => !ip.includes(":"));
  const hasIpv6 = ips.some((ip) => ip.includes(":"));

  // Browser creates separate local UDP sockets per RTCPeerConnection, so we compare mapped IP consistency
  // and mark true port-mapping classification as verified by the local script when available.
  const ipv4Mappings = reachable.filter((o) => !o.isIpv6);
  const uniqueIpv4 = new Set(ipv4Mappings.map((o) => o.mappedAddress));
  const natType: NatType =
    uniqueIpv4.size > 1 ? "symmetric" : reachable.length >= 1 ? "endpoint_independent" : "unknown";

  return { natType, reflexiveIps: ips, hasIpv4, hasIpv6 };
}

export async function runWebRtcStunProbe(): Promise<{
  telemetry: WebRtcNatTelemetry;
  checks: DiagnosticCheck[];
}> {
  const outcomes = await Promise.all(
    CITRIX_HDX_DIRECT_STUN_SERVERS.map((s) => probeSingleStunServer(s.url, s.host)),
  );

  const classified = classifyNatFromStunOutcomes(outcomes);
  const telemetry: WebRtcNatTelemetry = {
    natType: classified.natType,
    reflexiveIps: classified.reflexiveIps,
    hasIpv4: classified.hasIpv4,
    hasIpv6: classified.hasIpv6,
    stunResults: outcomes.map((o) => ({
      server: o.server,
      reachable: o.reachable,
      rttMs: o.rttMs,
      mappedAddress: o.mappedAddress,
      note: o.note,
    })),
  };

  const reachableCount = outcomes.filter((o) => o.reachable).length;
  const fastestMs =
    outcomes
      .filter((o) => o.reachable && o.rttMs !== null)
      .map((o) => o.rttMs as number)
      .sort((a, b) => a - b)[0] ?? null;

  const cloudStun = outcomes.find((o) => o.server.startsWith("stun.cloud.com"));
  const fallbackReplied = outcomes.some(
    (o) => !o.server.startsWith("stun.cloud.com") && o.reachable,
  );

  const checks: DiagnosticCheck[] = [];

  if (reachableCount >= 1) {
    const fallbackNote =
      cloudStun && !cloudStun.reachable && fallbackReplied
        ? " Primary stun.cloud.com timed out; official Citrix fallback STUN servers replied cleanly."
        : "";

    checks.push({
      id: "B-CTX-HDX-STUN",
      origin: "browser",
      category: "citrix_hdx_direct",
      name: "HDX Direct STUN / UDP Traversal",
      target:
        outcomes
          .filter((o) => o.reachable)
          .map((o) => o.server)
          .join(", ") || "STUN UDP 3478/19302",
      protocol: "UDP 3478 / 19302",
      status: classified.natType === "symmetric" ? "warn" : "pass",
      latencyMs: fastestMs,
      tlsInspection: "not_applicable",
      summary:
        classified.natType === "symmetric"
          ? `STUN replied (${reachableCount}/3), but multiple egress IPs suggest Symmetric NAT; HDX Direct may fall back to Citrix Gateway.${fallbackNote}`
          : `UDP STUN reachable (${reachableCount}/3 servers, ${fastestMs} ms). Network allows UDP NAT traversal for Citrix HDX Direct and hints W365 STUN Shortpath readiness.${fallbackNote}`,
      remediation:
        classified.natType === "symmetric"
          ? "Endpoint-Independent (Full Cone) NAT is required for external HDX Direct. Otherwise sessions stay fast over Citrix Gateway Service EDT (UDP 443)."
          : undefined,
      docUrl: DOC_LINKS.citrixHdxDirect,
      meta: {
        reachableCount,
        dualStack: classified.hasIpv4 && classified.hasIpv6,
      },
    });
  } else {
    checks.push({
      id: "B-CTX-HDX-STUN",
      origin: "browser",
      category: "citrix_hdx_direct",
      name: "HDX Direct STUN / UDP Traversal",
      target: "stun.cloud.com / cloudflare / google",
      protocol: "UDP 3478 / 19302",
      status: "warn",
      latencyMs: null,
      tlsInspection: "not_applicable",
      summary:
        "No STUN server returned a public UDP mapping in the browser. UDP 3478/19302 may be blocked by firewall or browser WebRTC privacy policy.",
      remediation:
        "Allow outbound UDP 3478 (stun.cloud.com, stun.cloudflare.com) and UDP 19302 (stun.l.google.com), or run the Deep Local Script to test raw UDP sockets outside the browser sandbox.",
      docUrl: DOC_LINKS.citrixHdxDirect,
      softCheck: true,
    });
  }

  return { telemetry, checks };
}

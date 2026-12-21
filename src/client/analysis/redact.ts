import type { ScanReport } from "../../shared/types";

const IPV4_EXACT_WITH_PORT =
  /^((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d))(?::\d{1,5})?$/;
const IPV4_GLOBAL_WITH_PORT =
  /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b/g;
const PRIVATE_IPV4 = /^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)/;
const IPV6_GLOBAL = /\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b/gi;

export function maskIpString(ip: string): string {
  if (!ip) return ip;
  const trimmed = ip.trim();
  if (!trimmed) return ip;

  // Match IPv4 with optional :port BEFORE checking ':' for IPv6
  const ipv4Match = trimmed.match(IPV4_EXACT_WITH_PORT);
  if (ipv4Match) {
    const addr = ipv4Match[1];
    if (PRIVATE_IPV4.test(addr)) return "[REDACTED-LAN-IP]";
    const octets = addr.split(".");
    return `${octets[0]}.${octets[1]}.${octets[2]}.0/24`;
  }

  // Handle bracketed IPv6 with optional :port, e.g. [2001:db8::1]:54321
  const bracketV6 = trimmed.match(/^\[([0-9a-f:]+)\](?::\d{1,5})?$/i);
  const candidate = bracketV6 ? bracketV6[1] : trimmed;

  if (candidate.includes(":")) {
    const parts = candidate.split(":");
    return `${parts.slice(0, 2).join(":")}::/32 [redacted]`;
  }

  return "[REDACTED-IP]";
}

export function scrubFreeText(text: string, hostname?: string): string {
  let out = text
    .replace(IPV4_GLOBAL_WITH_PORT, (match) => maskIpString(match))
    .replace(IPV6_GLOBAL, (match) =>
      match.includes("::") || match.split(":").length >= 3 ? "[REDACTED-IPV6]" : match,
    );

  if (hostname && hostname.trim().length >= 3) {
    const escaped = hostname.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    out = out.replace(new RegExp(escaped, "gi"), "[REDACTED-HOST]");
  }

  return out;
}

/**
 * Returns a deep-cloned ScanReport with public/private IPs, device hostname, and proxy PAC URL
 * redacted when `redact` is true. Never leaks OS usernames or Wi-Fi SSIDs regardless of flag.
 */
export function sanitizeReportForExport(report: ScanReport, redact: boolean): ScanReport {
  const clone: ScanReport = JSON.parse(JSON.stringify(report));

  // Enforce standing privacy guarantee: strip any accidental username or SSID properties if imported
  if (clone.localClient) {
    const raw = clone.localClient as Record<string, unknown>;
    delete raw.username;
    delete raw.osUsername;
    delete raw.wifiSsid;
    delete raw.ssid;
  }
  if (clone.hostClient) {
    const raw = clone.hostClient as Record<string, unknown>;
    delete raw.username;
    delete raw.osUsername;
    delete raw.wifiSsid;
    delete raw.ssid;
  }

  if (!redact) {
    return clone;
  }

  const hostToScrub = clone.localClient?.deviceHostname;
  const hostSideToScrub = clone.hostClient?.deviceHostname;
  const scrubAll = (text: string): string => {
    let out = scrubFreeText(text, hostToScrub);
    if (hostSideToScrub) {
      out = scrubFreeText(out, hostSideToScrub);
    }
    return out;
  };

  if (clone.edge) {
    clone.edge.ip = maskIpString(clone.edge.ip);
    if (typeof clone.edge.latitude === "number" && Number.isFinite(clone.edge.latitude)) {
      clone.edge.latitude = Math.round(clone.edge.latitude * 10) / 10;
    }
    if (typeof clone.edge.longitude === "number" && Number.isFinite(clone.edge.longitude)) {
      clone.edge.longitude = Math.round(clone.edge.longitude * 10) / 10;
    }
  }

  if (clone.popRouting) {
    if (clone.popRouting.userLocation) {
      const ul = clone.popRouting.userLocation;
      if (typeof ul.latitude === "number" && Number.isFinite(ul.latitude)) {
        ul.latitude = Math.round(ul.latitude * 10) / 10;
      }
      if (typeof ul.longitude === "number" && Number.isFinite(ul.longitude)) {
        ul.longitude = Math.round(ul.longitude * 10) / 10;
      }
    }
    for (const key of [
      "cloudflareEdge",
      "azureAfdEdge",
      "azureW365Gateway",
      "citrixPrimaryPop",
      "citrixContinuityPop",
      "hostCloudRegion",
    ] as const) {
      const node = clone.popRouting[key];
      if (node && node.resolvedIp) {
        node.resolvedIp = maskIpString(node.resolvedIp);
      }
    }
  }

  if (clone.webrtc) {
    clone.webrtc.reflexiveIps = clone.webrtc.reflexiveIps.map(maskIpString);
    clone.webrtc.stunResults = clone.webrtc.stunResults.map((s) => ({
      ...s,
      mappedAddress: s.mappedAddress ? maskIpString(s.mappedAddress) : null,
    }));
  }

  if (clone.localClient) {
    if (clone.localClient.deviceHostname) {
      clone.localClient.deviceHostname = "[REDACTED-HOST]";
    }
    if (clone.localClient.dnsServers) {
      clone.localClient.dnsServers = clone.localClient.dnsServers.map(maskIpString);
    }
    if (clone.localClient.proxyPacUrl) {
      clone.localClient.proxyPacUrl = "[REDACTED-PAC-URL]";
    }
    if (clone.localClient.plugins) {
      for (const info of Object.values(clone.localClient.plugins)) {
        if (info?.detail) {
          info.detail = scrubAll(info.detail);
        }
      }
    }
  }

  if (clone.hostClient) {
    if (clone.hostClient.deviceHostname) {
      clone.hostClient.deviceHostname = "[REDACTED-HOST]";
    }
    if (clone.hostClient.dnsServers) {
      clone.hostClient.dnsServers = clone.hostClient.dnsServers.map(maskIpString);
    }
    if (clone.hostClient.proxyPacUrl) {
      clone.hostClient.proxyPacUrl = "[REDACTED-PAC-URL]";
    }
    if (clone.hostClient.plugins) {
      for (const info of Object.values(clone.hostClient.plugins)) {
        if (info?.detail) {
          info.detail = scrubAll(info.detail);
        }
      }
    }
  }

  clone.checks = clone.checks.map((c) => ({
    ...c,
    summary: scrubAll(c.summary),
    detail: c.detail ? scrubAll(c.detail) : undefined,
    remediation: c.remediation ? scrubAll(c.remediation) : undefined,
    target: scrubAll(c.target),
  }));

  return clone;
}

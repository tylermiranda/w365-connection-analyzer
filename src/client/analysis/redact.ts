import type { ScanReport } from "../../shared/types";

const IPV4_GLOBAL = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const PRIVATE_IPV4 = /^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)/;
const IPV6_GLOBAL = /\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b/gi;

export function maskIpString(ip: string): string {
  if (!ip) return ip;
  if (ip.includes(":")) {
    const parts = ip.split(":");
    return `${parts.slice(0, 2).join(":")}::/32 [redacted]`;
  }
  const octets = ip.split(".");
  if (octets.length === 4) {
    if (PRIVATE_IPV4.test(ip)) return "[REDACTED-LAN-IP]";
    return `${octets[0]}.${octets[1]}.${octets[2]}.0/24`;
  }
  return "[REDACTED-IP]";
}

export function scrubFreeText(text: string, hostname?: string): string {
  let out = text
    .replace(IPV4_GLOBAL, (match) => (PRIVATE_IPV4.test(match) ? "[REDACTED-LAN-IP]" : maskIpString(match)))
    .replace(IPV6_GLOBAL, (match) => (match.includes("::") || match.split(":").length >= 3 ? "[REDACTED-IPV6]" : match));

  if (hostname && hostname.trim().length >= 3) {
    const escaped = hostname.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    out = out.replace(new RegExp(escaped, "gi"), "[REDACTED-HOST]");
  }

  return out;
}

/**
 * Returns a deep-cloned ScanReport with public/private IPs and device hostname redacted
 * when `redact` is true. Never leaks OS usernames or Wi-Fi SSIDs regardless of flag.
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

  if (!redact) {
    return clone;
  }

  const hostToScrub = clone.localClient?.deviceHostname;

  if (clone.edge) {
    clone.edge.ip = maskIpString(clone.edge.ip);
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
      clone.localClient.proxyPacUrl = scrubFreeText(clone.localClient.proxyPacUrl, hostToScrub);
    }
    if (clone.localClient.plugins) {
      for (const info of Object.values(clone.localClient.plugins)) {
        if (info?.detail) {
          info.detail = scrubFreeText(info.detail, hostToScrub);
        }
      }
    }
  }

  clone.checks = clone.checks.map((c) => ({
    ...c,
    summary: scrubFreeText(c.summary, hostToScrub),
    detail: c.detail ? scrubFreeText(c.detail, hostToScrub) : undefined,
    target: PRIVATE_IPV4.test(c.target) ? "[REDACTED-LAN-IP]" : c.target,
  }));

  return clone;
}

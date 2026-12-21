import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, unlinkSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { analyzeScanReport } from "../src/client/analysis/engine";
import {
  buildChecksCsv,
  buildItMarkdownSummary,
  compareReports,
  decodeZResults,
  encodeZResults,
  mergeReports,
  parseImportedScanJson,
  sanitizeDocUrl,
} from "../src/client/analysis/merge";
import { maskIpString, sanitizeReportForExport } from "../src/client/analysis/redact";
import { detectLatencySpikes } from "../src/client/probes/network";
import {
  buildCompanionCommand,
  buildHomeOneLiner,
  buildOfflineCommand,
  renderCompanionCard,
} from "../src/client/ui/companion-panel";
import {
  hasDeepLocalData,
  renderAllClearBanner,
  renderDeepScanScorecard,
} from "../src/client/ui/deep-scan-panel";
import { renderVerdictAndSchematic } from "../src/client/ui/path-map";
import { renderPopGlobePanel } from "../src/client/ui/pop-map-panel";
import { createInitialScanStages } from "../src/client/ui/scan-stage";
import {
  parseSessionUploadHash,
  renderSessionUploadDialogInner,
} from "../src/client/ui/session-upload";
import { buildAiScanSnapshot } from "../src/client/analysis/ai-snapshot";
import { DOC_LINKS, REPO_URL } from "../src/client/config";
import { validateCustomFqdn } from "../src/shared/fqdn";
import { DEFAULT_ENABLED_PLUGINS, type ScanReport } from "../src/shared/types";

function sampleReport(): ScanReport {
  return {
    schemaVersion: "1.0",
    context: {
      profile: "all",
      startedAt: "2026-12-21T14:00:00Z",
      completedAt: "2026-12-21T14:00:05Z",
      sources: ["browser", "local_script"],
    },
    edge: {
      ip: "203.0.113.88",
      asn: 7922,
      asOrganization: "Comcast Cable Communications",
      colo: "ORD",
      city: "Chicago",
      region: "Illinois",
      country: "US",
      tlsVersion: "TLSv1.3",
      httpProtocol: "h3",
    },
    speed: {
      downloadMbps: 340,
      edgeRttMs: 14,
      jitterMs: 2.1,
      samplesMs: [13, 14, 15, 14, 16, 13],
      periodicSpikesDetected: false,
      maxSpikeMs: 16,
    },
    webrtc: {
      natType: "endpoint_independent",
      reflexiveIps: ["203.0.113.88"],
      hasIpv4: true,
      hasIpv6: false,
      stunResults: [
        { server: "stun.cloud.com:3478", reachable: false, rttMs: null, note: "Timed out" },
        { server: "stun.cloudflare.com:3478", reachable: true, rttMs: 31, mappedAddress: "203.0.113.88:51000" },
        { server: "stun.l.google.com:19302", reachable: true, rttMs: 41, mappedAddress: "203.0.113.88:51000" },
      ],
    },
    localClient: {
      osName: "Windows 11 Enterprise",
      deviceHostname: "CORP-LT-402",
      gatewayRttMs: 2.4,
      pathMtu: 1500,
      vpnOrSwgDetected: [],
      citrixWorkspaceVersion: "24.9.0.10",
      windowsAppVersion: "2.0.340.0",
    },
    checks: [
      {
        id: "B-W365-RDWEB",
        origin: "browser",
        category: "w365_native",
        name: "Windows 365 Web Feed",
        target: "rdweb.wvd.microsoft.com",
        protocol: "TCP 443",
        status: "pass",
        latencyMs: 18,
        tlsInspection: "direct",
        summary: "Reachable.",
      },
      {
        id: "L-W365-SHORTPATH-UDP",
        origin: "local_script",
        category: "w365_native",
        name: "W365 RDP Shortpath TURN/STUN",
        target: "world.relay.avd.microsoft.com:3478",
        protocol: "UDP 3478",
        status: "pass",
        latencyMs: 22,
        tlsInspection: "not_applicable",
        summary: "STUN succeeded.",
        softCheck: true,
      },
      {
        id: "L-CTX-EDT-UDP443",
        origin: "local_script",
        category: "citrix_gateway",
        name: "Citrix Gateway EDT",
        target: "global.g.nssvc.net:443",
        protocol: "UDP 443",
        status: "pass",
        latencyMs: 26,
        tlsInspection: "direct",
        summary: "DTLS 1.2 HelloVerifyRequest received.",
        softCheck: true,
      },
    ],
  };
}

describe("Custom FQDN Validation (Client-Side Safety)", () => {
  it("normalizes valid HTTPS URLs and hostnames", () => {
    expect(validateCustomFqdn("https://Citrix.Company.com/vpn/index.html")).toEqual({
      valid: true,
      normalized: "citrix.company.com",
    });
    expect(validateCustomFqdn("tenant.cloud.com")).toEqual({
      valid: true,
      normalized: "tenant.cloud.com",
    });
  });

  it("rejects localhost, raw IPs, .local, and http:// URLs", () => {
    expect(validateCustomFqdn("localhost").valid).toBe(false);
    expect(validateCustomFqdn("192.168.1.5").valid).toBe(false);
    expect(validateCustomFqdn("printer.local").valid).toBe(false);
    expect(validateCustomFqdn("http://citrix.company.com").valid).toBe(false);
  });
});

describe("Deterministic Analysis, Correlation & Host Separation", () => {
  it("scores healthy dual-protocol scan as ready", () => {
    const analysis = analyzeScanReport(sampleReport());
    expect(analysis.overallScore).toBe(100);
    expect(analysis.overallVerdict).toBe("ready");
    expect(analysis.w365Verdict.transportLabel).toBe("Direct UDP 3478");
    expect(analysis.citrixVerdict.transportLabel).toBe("EDT UDP 443 + HDX");
  });

  it("flags TLS MITM inspection and generates Zscaler/SWG bypass action", () => {
    const r = sampleReport();
    r.checks[0].tlsInspection = "inspected";
    r.checks[0].status = "fail";
    const analysis = analyzeScanReport(r);
    expect(analysis.tlsInspectionDetected).toBe(true);
    expect(analysis.overallVerdict).toBe("blocked");
    expect(analysis.priorityActions.some((a) => a.id === "ACT-TLS-INSPECTION")).toBe(true);
  });

  it("never lets -HostMode VDA checks penalize laptop readiness score", () => {
    const r = sampleReport();
    r.checks.push({
      id: "C-CTX-HDXPLUS-REG",
      origin: "host_script",
      category: "client_host",
      name: "HDX Plus Registration",
      target: "api.cloud.com",
      protocol: "TCP 443",
      status: "fail",
      latencyMs: null,
      tlsInspection: "unverified",
      summary: "VDA could not reach api.cloud.com",
      hostOnly: true,
    });
    const analysis = analyzeScanReport(r);
    expect(analysis.overallScore).toBe(100);
    expect(analysis.priorityActions.some((a) => a.id === "ACT-C-CTX-HDXPLUS-REG")).toBe(true);
  });

  it("detects latency spikes accurately", () => {
    const spike = detectLatencySpikes([14, 15, 13, 145, 16, 15]);
    expect(spike.periodicSpikesDetected).toBe(true);
    expect(spike.maxSpikeMs).toBe(145);
  });

  it("keeps Citrix EDT ready when Service Continuity PoP passes even if primary PoP blips", () => {
    const r = sampleReport();
    r.checks[2].status = "warn";
    r.checks[2].latencyMs = null;
    r.checks.push({
      id: "L-CTX-EDT-SC-UDP443",
      origin: "local_script",
      category: "citrix_gateway",
      name: "Citrix Service Continuity EDT",
      target: "global-s.g.nssvc.net:443",
      protocol: "UDP 443 (DTLS 1.2)",
      status: "pass",
      latencyMs: 28,
      tlsInspection: "direct",
      summary: "Citrix EDT UDP 443 DTLS 1.2 HelloVerifyRequest received.",
      softCheck: true,
    });
    const analysis = analyzeScanReport(r);
    expect(analysis.citrixVerdict.status).toBe("ready");
    expect(analysis.citrixVerdict.transportLabel).toBe("EDT UDP 443 + HDX");
    expect(analysis.overallScore).toBe(100);
    expect(analysis.priorityActions.some((a) => a.id === "ACT-CTX-EDT-UDP443")).toBe(false);
  });

  it("flags Citrix EDT TCP fallback when all tested Citrix EDT PoPs time out", () => {
    const r = sampleReport();
    r.checks[2].status = "warn";
    r.checks[2].latencyMs = null;
    r.checks.push({
      id: "L-CTX-EDT-SC-UDP443",
      origin: "local_script",
      category: "citrix_gateway",
      name: "Citrix Service Continuity EDT",
      target: "global-s.g.nssvc.net:443",
      protocol: "UDP 443",
      status: "warn",
      latencyMs: null,
      tlsInspection: "not_applicable",
      summary: "UDP 443 DTLS probe timed out after 3 attempts.",
      softCheck: true,
    });
    const analysis = analyzeScanReport(r);
    expect(analysis.citrixVerdict.status).toBe("degraded");
    expect(analysis.citrixVerdict.transportLabel).toBe("TCP 443 Fallback");
    expect(analysis.priorityActions.some((a) => a.id === "ACT-CTX-EDT-UDP443")).toBe(true);
  });
});

describe("Privacy Redaction, Importer, Merge, Diff & #zresults= Codec", () => {
  it("redacts public IP and device hostname and strips any stray username/SSID", () => {
    const r = sampleReport();
    (r.localClient as Record<string, unknown>).username = "jdoe";
    (r.localClient as Record<string, unknown>).wifiSsid = "Home-5G";
    const safe = sanitizeReportForExport(r, true);

    expect(safe.edge?.ip).toBe("203.0.113.0/24");
    expect(safe.localClient?.deviceHostname).toBe("[REDACTED-HOST]");
    expect((safe.localClient as Record<string, unknown>).username).toBeUndefined();
    expect((safe.localClient as Record<string, unknown>).wifiSsid).toBeUndefined();
  });

  it("imports Paul Collinge W365ScanResults.json cleanly", () => {
    const imported = parseImportedScanJson({
      timestamp: "2026-12-21T12:00:00Z",
      results: [
        {
          Id: "L-RDWEB",
          Name: "RD Web",
          Target: "rdweb.wvd.microsoft.com",
          Status: "Pass",
          LatencyMs: 21,
          Summary: "OK",
        },
      ],
    });
    expect(imported.checks).toHaveLength(1);
    expect(imported.checks[0].category).toBe("w365_native");
    expect(imported.checks[0].status).toBe("pass");
  });

  it("round-trips #zresults= encoding with redaction and compares baseline diffs", async () => {
    const base = sampleReport();
    const encoded = await encodeZResults(base, true);
    const decoded = await decodeZResults(encoded);
    expect(decoded.edge?.ip).toBe("203.0.113.0/24");
    expect(decoded.checks).toHaveLength(base.checks.length);

    const improved = mergeReports(base, {
      ...base,
      checks: [{ ...base.checks[2], latencyMs: 8 }],
    });
    const diff = compareReports(base, improved);
    const edtDiff = diff.find((d) => d.id === "L-CTX-EDT-UDP443");
    expect(edtDiff?.change).toBe("improved");

    const md = buildItMarkdownSummary(base, analyzeScanReport(base), true);
    expect(md).toContain("203.0.113.0/24");
    expect(buildChecksCsv(base, true)).toContain("B-W365-RDWEB");
  });
});

describe("Companion Script Panel UX", () => {
  it("builds session-wired one-liners as the primary option and keeps manual download secondary", () => {
    const session = {
      sessionId: "abc123def4567890abcd1234",
      writeToken: "tok9876543210fedcba9876543210fedcba12345",
      expiresAt: "2026-12-21T15:30:00Z",
    };

    const winOneLiner = buildHomeOneLiner("windows", session, "citrix", "ws.corp.com", "gw.corp.com");
    expect(winOneLiner).toContain("irm https://w365check.tylermiranda.com/scripts/w365check.ps1");
    expect(winOneLiner).toContain("-Profile Citrix");
    expect(winOneLiner).toContain(`-Session ${session.sessionId} -Token ${session.writeToken}`);
    expect(winOneLiner).toContain("-WorkspaceFqdn ws.corp.com -NetScalerFqdn gw.corp.com");

    const macOneLiner = buildHomeOneLiner("macos", session, "all");
    expect(macOneLiner).toContain("curl -fsSL https://w365check.tylermiranda.com/scripts/w365check.sh");
    expect(macOneLiner).toContain(`--session ${session.sessionId} --token ${session.writeToken}`);

    const html = renderCompanionCard(
      {
        osTab: "windows",
        selectedPlugins: [...DEFAULT_ENABLED_PLUGINS],
        session,
        polling: false,
        mergedNotice: null,
        showSource: false,
        sourceCode: null,
        showOneLiner: false,
      },
      "all",
      "",
      "",
    );
    expect(html).toContain(`id="companion-cmd-text">${winOneLiner.replace("-Profile Citrix", "-Profile All").replace(" -WorkspaceFqdn ws.corp.com -NetScalerFqdn gw.corp.com", "")}</code>`);
    expect(html).toContain("Download &amp; verify first / blocked by corporate firewall?");
    expect(html).toContain(`id="companion-offline-cmd-text"`);
    expect(html).toContain(`data-trigger-import`);
    expect(html).toContain(`id="companion-manual-cmd-text"`);
    expect(html).toContain(`data-plugin-toggle="zoom" checked`);
    expect(html).toContain(`data-plugin-toggle="teams" checked`);
    expect(html).toContain(`data-plugin-toggle="webex" `);
    expect(html).not.toContain(`data-plugin-toggle="webex" checked`);
    expect(html).not.toContain(`data-plugin-toggle="remotedx" checked`);
  });

  it("emits -Plugins / --plugins flags only when diverging from default (zoom,teams) or none", () => {
    // Default omits redundant flag
    const winDefault = buildHomeOneLiner("windows", null, "all", "", "", ["zoom", "teams"]);
    expect(winDefault).not.toContain("-Plugins");

    // Opt-in plugins added in canonical order
    const winWithWebex = buildCompanionCommand("windows", null, "all", "", "", [
      "webex",
      "zoom",
      "teams",
    ]);
    expect(winWithWebex).toContain("-Plugins zoom,teams,webex");

    const macAll = buildHomeOneLiner("macos", null, "citrix", "", "", [
      "remotedx",
      "webex",
      "teams",
      "zoom",
    ]);
    expect(macAll).toContain("--plugins zoom,teams,webex,remotedx");

    // Empty selection emits explicit none
    const winNone = buildHomeOneLiner("windows", null, "all", "", "", []);
    expect(winNone).toContain("-Plugins none");
    const macNone = buildCompanionCommand("macos", null, "all", "", "", []);
    expect(macNone).toContain("--plugins none");
  });
});

describe("Optional VDI Plugin Scoring, HostMode Isolation & Export", () => {
  it("applies soft warning nudge for missing enabled plugin without blocking readiness", () => {
    const r = sampleReport();
    r.checks.push({
      id: "L-PLUGIN-ZOOM",
      origin: "local_script",
      category: "client_host",
      name: "Zoom VDI Plugin",
      target: "ZoomVDIUniversalPlugin / Registry",
      protocol: "VDI Plugin",
      status: "warn",
      latencyMs: 0,
      tlsInspection: "not_applicable",
      summary: "Zoom VDI Plugin not detected on this Windows endpoint.",
      remediation: "Install the Zoom VDI Universal Plugin.",
      softCheck: true,
    });
    const analysis = analyzeScanReport(r);
    expect(analysis.overallScore).toBe(96);
    expect(analysis.overallVerdict).toBe("ready");
    const act = analysis.priorityActions.find((a) => a.id === "ACT-L-PLUGIN-ZOOM");
    expect(act?.severity).toBe("warn");
    expect(act?.docUrl).toBe(DOC_LINKS.zoomVdi);
  });

  it("applies zero penalty and no warning card for informational macOS W365-only RemoteDX row", () => {
    const r = sampleReport();
    r.checks.push({
      id: "L-PLUGIN-REMOTEDX",
      origin: "local_script",
      category: "client_host",
      name: "ControlUp RemoteDX Plugin",
      target: "macOS Support Matrix",
      protocol: "VDI Plugin",
      status: "info",
      latencyMs: 0,
      tlsInspection: "not_applicable",
      summary: "ControlUp RemoteDX has no native macOS plugin for Windows 365 / AVD.",
      softCheck: true,
    });
    const analysis = analyzeScanReport(r);
    expect(analysis.overallScore).toBe(100);
    expect(analysis.priorityActions.some((a) => a.id === "ACT-L-PLUGIN-REMOTEDX")).toBe(false);
  });

  it("isolates -HostMode plugin warnings from laptop score and includes plugins in redacted export", () => {
    const r = sampleReport();
    r.localClient = {
      ...r.localClient,
      plugins: {
        zoom: { enabled: true, installed: true, version: "6.2.10", detail: "Found on CORP-LT-402" },
        teams: { enabled: true, installed: false, stagingReady: true, detail: "Ready for on-demand MSIX" },
      },
    };
    r.checks.push({
      id: "C-PLUGIN-TEAMS-SLIMCORE",
      origin: "host_script",
      category: "client_host",
      name: "Teams SlimCore Host & VDA Channels",
      target: "MSTeams / IsWVDEnvironment / VCPolicies",
      protocol: "VDI Host",
      status: "warn",
      latencyMs: 0,
      tlsInspection: "not_applicable",
      summary: "Citrix VirtualChannelWhiteList missing: MSTEAMS, MSTEAM1, MSTEAM2.",
      softCheck: true,
      hostOnly: true,
    });

    const analysis = analyzeScanReport(r);
    expect(analysis.overallScore).toBe(100);
    const hostAct = analysis.priorityActions.find((a) => a.id === "ACT-C-PLUGIN-TEAMS-SLIMCORE");
    expect(hostAct?.title).toContain("[Cloud PC / VDA Host]");
    expect(hostAct?.docUrl).toBe(DOC_LINKS.teamsSlimCore);

    const safe = sanitizeReportForExport(r, true);
    expect(safe.localClient?.plugins?.zoom?.detail).toBe("Found on [REDACTED-HOST]");

    const md = buildItMarkdownSummary(r, analysis, true);
    expect(md).toContain("- **VDI Plugins**: Zoom VDI: v6.2.10 | Teams SlimCore: Ready (on-demand MSIX)");
  });
});

describe("GitHub Repo Link & Structured AI Snapshot", () => {
  it("points REPO_URL directly at the project repository and strips sensitive fields in buildAiScanSnapshot", () => {
    expect(REPO_URL).toBe("https://github.com/tylermiranda/w365-connection-analyzer");
    const r = sampleReport();
    r.checks.push({
      id: "B-CTX-CUSTOM-NETSCALER",
      origin: "browser",
      category: "citrix_custom",
      name: "Custom NetScaler",
      target: "secret-gw.internal.example",
      protocol: "TCP 443",
      status: "pass",
      latencyMs: 32,
      tlsInspection: "direct",
      summary: "Reachable.",
    });
    const snap = buildAiScanSnapshot(r, analyzeScanReport(r), true);
    expect("ip" in (snap.edge ?? {})).toBe(false);
    const custom = snap.checks.find((c) => c.id === "B-CTX-CUSTOM-NETSCALER");
    expect(custom?.target).toBe("custom-target");
    expect(snap.overallScore).toBe(100);
  });
});

describe("Security Audit Hardening Regressions", () => {
  it("normalizes untrusted v1.0 JSON, blocks HTML/CSS injection in metrics/status, and allowlists docUrl", () => {
    const crafted = {
      schemaVersion: "1.0",
      context: {
        profile: "all",
        startedAt: "2026-12-21T00:00:00Z",
        completedAt: "2026-12-21T00:00:05Z",
        sources: ["imported"],
      },
      edge: { ip: "203.0.113.10", asn: "not-a-number", asOrganization: "ISP", colo: "ORD", city: null, region: null, country: "US", tlsVersion: "TLSv1.3", httpProtocol: "h3" },
      speed: {
        downloadMbps: "<style>body{display:none}</style>",
        edgeRttMs: "<img src=x onerror=alert(1)>",
        jitterMs: 3,
        samplesMs: [10, "bad"],
        periodicSpikesDetected: false,
        maxSpikeMs: null,
      },
      webrtc: null,
      localClient: {
        pathMtu: "<style>*{color:red}</style>",
        gatewayRttMs: "evil",
      },
      checks: [
        {
          id: "B-W365-RDWEB",
          origin: "imported",
          category: "w365_native",
          name: "Feed",
          target: "rdweb.wvd.microsoft.com",
          protocol: "TCP 443",
          status: 'pass"><style>body{display:none}</style>',
          latencyMs: "<style>.evil{}</style>",
          tlsInspection: "direct",
          summary: "ok",
          docUrl: "https://evil.example/phish",
        },
        {
          id: "L-PLUGIN-ZOOM",
          origin: "imported",
          category: "client_host",
          name: "Zoom",
          target: "Zoom",
          protocol: "VDI Plugin",
          status: "pass",
          latencyMs: 12,
          tlsInspection: "not_applicable",
          summary: "ok",
          docUrl: DOC_LINKS.zoomVdi,
        },
      ],
    };

    const parsed = parseImportedScanJson(crafted);
    expect(parsed.checks[0].status).toBe("info");
    expect(parsed.checks[0].latencyMs).toBeNull();
    expect(parsed.checks[0].docUrl).toBeUndefined();
    expect(parsed.checks[1].docUrl).toBe(DOC_LINKS.zoomVdi);
    expect(parsed.speed?.downloadMbps).toBeNull();
    expect(parsed.speed?.edgeRttMs).toBeNull();
    expect(parsed.localClient?.pathMtu).toBeNull();

    expect(sanitizeDocUrl("javascript:alert(1)")).toBeUndefined();
    expect(sanitizeDocUrl("http://learn.microsoft.com/doc")).toBeUndefined();
    expect(sanitizeDocUrl("https://evil.example/doc")).toBeUndefined();
    expect(sanitizeDocUrl(DOC_LINKS.w365Network)).toBe(DOC_LINKS.w365Network);

    // Even if malformed data reaches compareReports or renderVerdictAndSchematic directly, no raw HTML leaks
    const html = renderVerdictAndSchematic(crafted as unknown as ScanReport, analyzeScanReport(parsed), false);
    expect(html).not.toContain("<style>");
    expect(html).not.toContain("<img");

    const diff = compareReports(crafted as unknown as ScanReport, parsed);
    expect(diff[0].beforeMs).toBeNull();
  });

  it("strips invalid/injected custom FQDNs from companion commands and uses mktemp on macOS", () => {
    const winCmd = buildCompanionCommand("windows", null, "all", "ok.company.com; calc.exe", "$(whoami).corp.com");
    expect(winCmd).not.toContain("-WorkspaceFqdn");
    expect(winCmd).not.toContain("-NetScalerFqdn");
    expect(winCmd).not.toContain("calc.exe");
    expect(winCmd).not.toContain("whoami");

    const macOneLiner = buildHomeOneLiner("macos", null, "all", "ok.company.com | id", "-f/etc/passwd");
    expect(macOneLiner).not.toContain("--workspace-fqdn");
    expect(macOneLiner).not.toContain("--netscaler-fqdn");
    expect(macOneLiner).not.toContain("/etc/passwd");
    expect(macOneLiner).not.toContain("/tmp/w365check.sh");
    expect(macOneLiner).toContain("mktemp");
  });

  it("rejects oversized #zresults= fragments and deflate bombs", async () => {
    await expect(decodeZResults("z1." + "A".repeat(140_000))).rejects.toThrow(/length/i);

    // Construct a ~1 MB repeating payload compressed with deflate-raw into a tiny fragment
    const big = new TextEncoder().encode(JSON.stringify({ pad: "A".repeat(700_000) }));
    const cs = new CompressionStream("deflate-raw");
    const writer = cs.writable.getWriter();
    void writer.write(big).then(() => writer.close());
    const reader = cs.readable.getReader();
    const parts: Uint8Array[] = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      parts.push(value);
      total += value.byteLength;
    }
    const merged = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
      merged.set(p, off);
      off += p.byteLength;
    }
    let bin = "";
    for (let i = 0; i < merged.length; i++) bin += String.fromCharCode(merged[i]);
    const b64url = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    expect(b64url.length).toBeLessThan(10_000);
    await expect(decodeZResults(`z1.${b64url}`)).rejects.toThrow(/size/i);
  });

  it("neutralizes CSV formula injection in buildChecksCsv", () => {
    const r = sampleReport();
    r.checks[0].name = "=HYPERLINK(\"http://evil.example\",\"click\")";
    r.checks[0].summary = "+cmd|' /C calc'!A0";
    r.checks[0].target = "@SUM(1+1)";
    const csv = buildChecksCsv(r, false);
    expect(csv).toContain(`"'=HYPERLINK`);
    expect(csv).toContain(`"'+cmd`);
    expect(csv).toContain(`"'@SUM`);
  });

  it("masks IPv4:port STUN addresses, redacts proxyPacUrl, and scrubs priority action gateway IPs", () => {
    expect(maskIpString("203.0.113.42:54321")).toBe("203.0.113.0/24");
    expect(maskIpString("192.168.1.1:8080")).toBe("[REDACTED-LAN-IP]");
    expect(maskIpString("[2001:db8:85a3::1]:54321")).toBe("2001:db8::/32 [redacted]");

    const r = sampleReport();
    r.localClient = {
      ...r.localClient,
      proxyPacUrl: "https://pac.corp.internal/proxy.pac?tenant=acme&token=secret123",
    };
    r.checks.push({
      id: "L-LOCAL-GATEWAY",
      origin: "local_script",
      category: "local_network",
      name: "Local Router / Gateway RTT",
      target: "192.168.50.1",
      protocol: "ICMP",
      status: "fail",
      latencyMs: 95,
      tlsInspection: "not_applicable",
      summary: "High ping to 192.168.50.1 from CORP-LT-402.",
      remediation: "Check router 192.168.50.1.",
    });

    const safe = sanitizeReportForExport(r, true);
    expect(safe.webrtc?.stunResults[1].mappedAddress).toBe("203.0.113.0/24");
    expect(safe.localClient?.proxyPacUrl).toBe("[REDACTED-PAC-URL]");
    const gwCheck = safe.checks.find((c) => c.id === "L-LOCAL-GATEWAY");
    expect(gwCheck?.target).toBe("[REDACTED-LAN-IP]");
    expect(gwCheck?.remediation).not.toContain("192.168.50.1");

    const md = buildItMarkdownSummary(r, analyzeScanReport(r), true);
    expect(md).not.toContain("192.168.50.1");
    expect(md).not.toContain("CORP-LT-402");
    expect(md).not.toContain("203.0.113.88");
  });
});

function runMacTeamsSlimCoreCheck(cwaVersion: string, teamsPluginVersion = "2026.35.01.1") {
  const shPath = resolve(process.cwd(), "public/scripts/w365check.sh");
  const shSource = readFileSync(shPath, "utf8");
  const startMarker = "<<'PYEOF'\n";
  const endMarker = "\nPYEOF";
  const startIdx = shSource.indexOf(startMarker);
  const endIdx = shSource.indexOf(endMarker, startIdx + startMarker.length);
  if (startIdx < 0 || endIdx < 0) {
    throw new Error("Could not locate embedded Python block in public/scripts/w365check.sh");
  }
  const pyFull = shSource.slice(startIdx + startMarker.length, endIdx);
  const cutoff = pyFull.indexOf("\nif dry_run:");
  if (cutoff < 0) {
    throw new Error("Could not locate dry_run entrypoint in embedded Python block");
  }
  const pyDefs = pyFull.slice(0, cutoff);

  const harness = `
import json, os, sys
script_defs = sys.stdin.read()
sys.argv = ["w365check.sh", "citrix", "teams", "", "", "1", "/dev/null"]
ns = {}
exec(compile(script_defs, "w365check.sh", "exec"), ns)
ns["cwa_ver"] = ${JSON.stringify(cwaVersion)}
ns["win_app_ver"] = None
ns["win_app_is_mas"] = False
ns["read_plist_version"] = lambda p: ${JSON.stringify(teamsPluginVersion)} if "MsTeamsVdi.Plugin.app" in (p or "") else None
orig_exists = os.path.exists
ns["os"].path.exists = lambda p: True if p == "/Applications/Utilities/MsTeamsVdi.Plugin.app" else orig_exists(p)
ns["probe_macos_plugins"]()
teams_check = next(c for c in ns["checks"] if c["id"] == "L-PLUGIN-TEAMS-SLIMCORE")
print(json.dumps(teams_check))
`;

  const stdout = execFileSync("python3", ["-c", harness], {
    input: pyDefs,
    encoding: "utf8",
  });
  return JSON.parse(stdout) as { status: string; summary: string };
}

describe("Citrix Workspace Version Parsing (macOS SlimCore & HDX Direct)", () => {
  it("accepts dotted macOS Citrix Workspace versions >= 2508.10 (including 26.09.0 and 25.08.10)", () => {
    for (const ver of ["26.09.0", "25.08.10", "25.08.10.22", "25.11.0", "25.8.10", "2508.10", "2609"]) {
      const check = runMacTeamsSlimCoreCheck(ver);
      expect(check.status, `Expected CWA ${ver} to pass SlimCore check, got: ${check.summary}`).toBe("pass");
      expect(check.summary).not.toContain("below SlimCore Mac minimum");
    }
  });

  it("warns on macOS Citrix Workspace versions below 2508.10 (e.g. 25.08.0, 25.07.0, 24.11.0)", () => {
    for (const ver of ["25.08.0", "25.08.9", "25.07.0", "24.11.0", "25.8.9", "2508.0"]) {
      const check = runMacTeamsSlimCoreCheck(ver);
      expect(check.status, `Expected CWA ${ver} to warn, got: ${check.summary}`).toBe("warn");
      expect(check.summary).toContain("below SlimCore Mac minimum");
    }
  });

  it("parses both dotted (YY.M / YY.MM) and compact (YYMM) Citrix Workspace versions in engine analysis", () => {
    const macNew = sampleReport();
    macNew.localClient = { ...macNew.localClient, osName: "Darwin 25.0.0", citrixWorkspaceVersion: "26.09.0" };
    expect(analyzeScanReport(macNew).priorityActions.some((a) => a.id === "ACT-CWA-VERSION")).toBe(false);

    const macOld = sampleReport();
    macOld.localClient = { ...macOld.localClient, osName: "Darwin 24.0.0", citrixWorkspaceVersion: "24.10.0" };
    expect(analyzeScanReport(macOld).priorityActions.some((a) => a.id === "ACT-CWA-VERSION")).toBe(true);

    const winOldSingleDigitMonth = sampleReport();
    winOldSingleDigitMonth.localClient = {
      ...winOldSingleDigitMonth.localClient,
      osName: "Windows 11 Enterprise",
      citrixWorkspaceVersion: "24.2.0.172",
    };
    expect(analyzeScanReport(winOldSingleDigitMonth).priorityActions.some((a) => a.id === "ACT-CWA-VERSION")).toBe(true);

    const winMinSingleDigitMonth = sampleReport();
    winMinSingleDigitMonth.localClient = {
      ...winMinSingleDigitMonth.localClient,
      osName: "Windows 11 Enterprise",
      citrixWorkspaceVersion: "24.9.0.10",
    };
    expect(analyzeScanReport(winMinSingleDigitMonth).priorityActions.some((a) => a.id === "ACT-CWA-VERSION")).toBe(false);
  });
});

describe("Deep Local Scan Scorecard, All-Clear Banner & Smart Script-Only Metrics", () => {
  it("renders all 4 passing capability pillars, segmented pass bar, and All-Clear proof banner", () => {
    const r = sampleReport();
    r.localClient = {
      ...r.localClient,
      osBuild: "26100",
      wifiBand: "802.11ax",
      wifiChannel: 149,
      wifiSignalPct: 88,
      wifiLinkMbps: 1200,
      proxyConfigured: false,
      plugins: {
        zoom: {
          enabled: true,
          installed: true,
          version: "6.2.10",
          registrations: ["AVD/W365 (ZoomWVD)", "Citrix (ZoomCitrixMediaPlugin)"],
        },
        teams: {
          enabled: true,
          installed: false,
          stagingReady: true,
          registrations: ["Windows App v2.0.352.0"],
        },
      },
    };
    r.checks[0].tlsIssuer = "CN=Microsoft Azure RSA TLS Issuing CA 07, O=Microsoft Corporation, C=US";
    r.checks[2].tlsIssuer = "CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1, O=DigiCert Inc, C=US";
    r.checks.push({
      id: "L-PLUGIN-ZOOM",
      origin: "local_script",
      category: "client_host",
      name: "Zoom VDI Plugin",
      target: "ZoomVDIUniversalPlugin",
      protocol: "VDI Plugin",
      status: "pass",
      latencyMs: 0,
      tlsInspection: "not_applicable",
      summary: "Zoom VDI Plugin detected.",
      softCheck: true,
    });

    const analysis = analyzeScanReport(r);
    expect(hasDeepLocalData(r)).toBe(true);

    const scorecard = renderDeepScanScorecard(r, analysis, { justMerged: true });
    expect(scorecard).toContain("Deep Local Scan Results");
    expect(scorecard).toContain("just-merged");
    expect(scorecard).toContain("Merged Live");
    expect(scorecard).toContain("Windows 11 Enterprise · Build 26100");
    expect(scorecard).toContain("4 / 4");
    expect(scorecard).toContain("UDP Transport &amp; NAT");
    expect(scorecard).toContain("22 ms Direct UDP");
    expect(scorecard).toContain("26 ms DTLS 1.2");
    expect(scorecard).toContain("stun.cloudflare.com:3478");
    expect(scorecard).toContain("TLS &amp; Security Path");
    expect(scorecard).toContain("Microsoft Azure RSA TLS Issuing CA 07");
    expect(scorecard).toContain("None Detected &middot; Direct Path");
    expect(scorecard).toContain("Direct / No Proxy");
    expect(scorecard).toContain("Local Machine &amp; Network");
    expect(scorecard).toContain("2.4 ms");
    expect(scorecard).toContain("1500 B");
    expect(scorecard).toContain("88%");
    expect(scorecard).toContain("802.11ax · Ch 149 · 1200 Mbps · SSID omitted");
    expect(scorecard).toContain("Installed Clients &amp; VDI Plugins");
    expect(scorecard).toContain("HDX Direct ready");
    expect(scorecard).toContain("v6.2.10");
    expect(scorecard).toContain("Auto-stage ready");

    const allClear = renderAllClearBanner(r, analysis);
    expect(allClear).toContain("All 4 Checks Passed — Ready to Connect");
    expect(allClear).toContain("Direct UDP 3478");
    expect(allClear).toContain("Citrix EDT UDP 443");
    expect(allClear).toContain("Zero TLS Inspection");
    expect(allClear).toContain("Path MTU 1500 B");
    expect(allClear).toContain("Plugins Ready");
  });

  it("renders browser-only upsell prompt when only browser checks exist and omits All-Clear when warnings exist", () => {
    const r = sampleReport();
    r.context.sources = ["browser"];
    r.localClient = null;
    r.checks = [r.checks[0]];
    const analysis = analyzeScanReport(r);

    expect(hasDeepLocalData(r)).toBe(false);
    const upsell = renderDeepScanScorecard(r, analysis);
    expect(upsell).toContain("deep-upsell-banner");
    expect(upsell).toContain("Run Deep Script");
    expect(renderDeepScanScorecard(null, null)).toBe("");

    // Warning present suppresses All-Clear banner
    const rWarn = sampleReport();
    rWarn.checks[1].status = "warn";
    rWarn.checks[1].latencyMs = null;
    const warnAnalysis = analyzeScanReport(rWarn);
    expect(warnAnalysis.priorityActions.length).toBeGreaterThan(0);
    expect(renderAllClearBanner(rWarn, warnAnalysis)).toBe("");
  });

  it("renders HostMode strip cleanly and adapts top metrics on script-only runs without blank -- tiles", () => {
    const r = sampleReport();
    r.context.sources = ["local_script", "host_script"];
    r.edge = null;
    r.speed = null;
    r.checks = r.checks.filter((c) => c.origin !== "browser");
    r.checks.push({
      id: "C-CTX-REG-TLS",
      origin: "host_script",
      category: "client_host",
      name: "VDA Registration PoP (reg.c.nssvc.net)",
      target: "reg.c.nssvc.net",
      protocol: "TCP 443",
      status: "pass",
      latencyMs: 19,
      tlsInspection: "direct",
      summary: "Direct uninspected TLS 443 handshake verified.",
      hostOnly: true,
    });

    const analysis = analyzeScanReport(r);
    const verdictHtml = renderVerdictAndSchematic(r, analysis, false);
    expect(verdictHtml).toContain("readiness-ring ready");
    expect(verdictHtml).toContain("Deep Local Verified");
    expect(verdictHtml).toContain("W365 UDP 3478");
    expect(verdictHtml).toContain("Citrix EDT UDP 443");
    expect(verdictHtml).not.toContain(">-- <span");

    const scorecardHtml = renderDeepScanScorecard(r, analysis);
    expect(scorecardHtml).toContain("Add Browser Speed &amp; Edge Test");
    expect(scorecardHtml).toContain("Cloud PC / VDA Host Results (-HostMode)");
    expect(scorecardHtml).toContain("VDA Reg (reg.c.nssvc.net)");
  });

  it("escapes untrusted HTML across all new scorecard fields", () => {
    const r = sampleReport();
    r.localClient = {
      osName: "<script>alert(1)</script>",
      osBuild: "<img src=x onerror=alert(2)>",
      wifiBand: "<b>802.11ax</b>",
      wifiSignalPct: 75,
      gatewayRttMs: 3.1,
      pathMtu: 1480,
      vpnOrSwgDetected: ["<svg onload=alert(3)>"],
      windowsAppVersion: "2.0\" onclick=\"alert(4)",
      citrixWorkspaceVersion: "24.11<script>",
      plugins: {
        zoom: {
          enabled: true,
          installed: true,
          version: "<img src=x>",
          registrations: ["<script>xss</script>"],
        },
      },
    };
    r.checks[0].tlsIssuer = "CN=<script>evil()</script>, O=BadCA";
    r.webrtc!.stunResults[0].server = "<iframe src=x>";

    const html = renderDeepScanScorecard(r, analyzeScanReport(r));
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img ");
    expect(html).not.toContain("<iframe");
    expect(html).not.toContain("<svg onload=");
  });

  it("emits valid localClient Gateway RTT, Path MTU, and VPN telemetry from w365check.sh --dry-run-json", () => {
    const scriptPath = resolve(process.cwd(), "public/scripts/w365check.sh");
    const tmpOut = resolve(process.cwd(), "w365check-results.json");
    try {
      const stdout = execFileSync("bash", [scriptPath, "--dry-run-json"], { encoding: "utf8" });
      const parsed = parseImportedScanJson(JSON.parse(stdout));
      expect(parsed.localClient?.gatewayRttMs).toBe(2.4);
      expect(parsed.localClient?.pathMtu).toBe(1500);
      expect(parsed.localClient?.vpnOrSwgDetected).toEqual([]);
      expect(parsed.checks.some((c) => c.id === "L-LOCAL-GATEWAY" && c.status === "pass")).toBe(true);
      expect(parsed.checks.some((c) => c.id === "L-LOCAL-MTU" && c.status === "pass")).toBe(true);
    } finally {
      if (existsSync(tmpOut)) unlinkSync(tmpOut);
    }
  });
});

describe("Cloud PC / VDA Host Mode (-HostMode Same-Token Flow)", () => {
  it("builds profile- & plugin-gated -HostMode one-liner and manual commands sharing the same token", () => {
    const session = {
      sessionId: "0123456789abcdef0123456789abcdef",
      writeToken: "tok_abcdefghijklmnopqrstuv",
      expiresAt: "2026-12-21T18:30:00.000Z",
    };

    const citrixOneLiner = buildHomeOneLiner(
      "host",
      session,
      "citrix",
      "ws.company.com",
      "ns.company.com",
      ["teams", "remotedx"],
    );
    expect(citrixOneLiner).toContain("-HostMode");
    expect(citrixOneLiner).toContain("-Profile Citrix");
    expect(citrixOneLiner).toContain("-Plugins teams,remotedx");
    expect(citrixOneLiner).toContain(`-Session ${session.sessionId}`);
    expect(citrixOneLiner).toContain(`-Token ${session.writeToken}`);
    expect(citrixOneLiner).toContain("-NetScalerFqdn ns.company.com");
    expect(citrixOneLiner).not.toContain("-WorkspaceFqdn");

    const w365Manual = buildCompanionCommand("host", session, "w365", "", "", ["zoom", "teams"]);
    expect(w365Manual).toContain('"$HOME\\Downloads\\w365check.ps1" -HostMode -Profile W365');
    expect(w365Manual).toContain(`-Session ${session.sessionId}`);
    expect(w365Manual).toContain(`-Token ${session.writeToken}`);
    expect(w365Manual).not.toContain("-Plugins");

    const hostOffline = buildOfflineCommand("host", "citrix", "", "", ["teams"]);
    expect(hostOffline).toContain("-HostMode -Profile Citrix -Plugins teams -NoUpload");
    expect(hostOffline).not.toContain("-Session");

    const macOffline = buildOfflineCommand("macos", "all", "", "", ["zoom", "teams"]);
    expect(macOffline).toContain("--profile all --no-upload");
    expect(macOffline).not.toContain("--session");
  });

  it("renders 3-tab Companion card and dual-slot live status strip", () => {
    const html = renderCompanionCard(
      {
        osTab: "host",
        selectedPlugins: ["zoom", "teams"],
        session: {
          sessionId: "0123456789abcdef0123456789abcdef",
          writeToken: "tok_abcdefghijklmnopqrstuv",
          expiresAt: "2026-12-21T18:30:00.000Z",
        },
        polling: true,
        mergedNotice: "Merged 14 local checks (14 passed).",
        clientMerged: true,
        hostMerged: false,
        clientCheckCount: 14,
        hostCheckCount: 0,
        showSource: false,
        sourceCode: null,
        showOneLiner: false,
      },
      "citrix",
      "",
      "",
    );

    expect(html).toContain('data-script-os="windows"');
    expect(html).toContain('data-script-os="macos"');
    expect(html).toContain('data-script-os="host"');
    expect(html).toContain("Cloud PC / VDA");
    expect(html).toContain("Citrix HDX Plus host checks");
    expect(html).toContain("Local Device");
    expect(html).toContain("Merged (14 checks)");
    expect(html).toContain("Listening (same 15m token)...");
    expect(html).toContain("Download w365check.ps1");
  });

  it("merges host_script payloads without overwriting localClient or L-* checks, and redacts hostClient", () => {
    const local = sampleReport();
    const hostPayload = parseImportedScanJson({
      schemaVersion: "1.0",
      context: {
        profile: "citrix",
        startedAt: "2026-12-21T18:00:00.000Z",
        completedAt: "2026-12-21T18:00:04.000Z",
        sources: ["host_script"],
      },
      edge: null,
      speed: null,
      webrtc: null,
      localClient: null,
      hostClient: {
        osName: "Windows 11 Enterprise multi-session",
        osBuild: "26100",
        deviceHostname: "CPC-VDA-991",
        hostType: "citrix_vda",
        pathMtu: 1500,
        vpnOrSwgDetected: [],
        proxyConfigured: false,
        proxyPacUrl: "https://pac.internal/vda.pac",
        vdaVersion: "2402.0.100",
        vdaServiceStatus: "Running",
        rendezvousV2Enabled: true,
        hdxDirectFirewallReady: true,
        plugins: {
          teams: { enabled: true, installed: true, version: "25001.1.0", hostReady: true },
        },
      },
      checks: [
        {
          id: "C-CTX-REG-TLS",
          origin: "host_script",
          category: "citrix_gateway",
          name: "VDA Registration PoP (reg.c.nssvc.net)",
          target: "reg.c.nssvc.net",
          protocol: "TCP 443",
          status: "pass",
          latencyMs: 14,
          tlsInspection: "direct",
          summary: "Verified from CPC-VDA-991.",
          hostOnly: true,
        },
        {
          id: "C-CTX-EDT-UDP443",
          origin: "host_script",
          category: "citrix_gateway",
          name: "VDA Outbound Citrix EDT (UDP 443)",
          target: "global.g.nssvc.net:443",
          protocol: "UDP 443 (DTLS 1.2)",
          status: "pass",
          latencyMs: 18,
          tlsInspection: "unverified",
          summary: "Citrix EDT DTLS 1.2 verified.",
          softCheck: true,
          hostOnly: true,
        },
      ],
    });

    const mergedLocalFirst = mergeReports(local, hostPayload);
    expect(mergedLocalFirst.localClient?.deviceHostname).toBe("CORP-LT-402");
    expect(mergedLocalFirst.localClient?.gatewayRttMs).toBe(2.4);
    expect(mergedLocalFirst.hostClient?.deviceHostname).toBe("CPC-VDA-991");
    expect(mergedLocalFirst.hostClient?.vdaVersion).toBe("2402.0.100");
    expect(mergedLocalFirst.context.sources).toEqual(["browser", "local_script", "host_script"]);

    // Reverse order (host first, then local) preserves hostClient
    const mergedHostFirst = mergeReports(hostPayload, local);
    expect(mergedHostFirst.localClient?.deviceHostname).toBe("CORP-LT-402");
    expect(mergedHostFirst.hostClient?.deviceHostname).toBe("CPC-VDA-991");

    // Redaction scrubs hostClient hostname and PAC URL everywhere
    const redacted = sanitizeReportForExport(mergedLocalFirst, true);
    expect(redacted.hostClient?.deviceHostname).toBe("[REDACTED-HOST]");
    expect(redacted.hostClient?.proxyPacUrl).toBe("[REDACTED-PAC-URL]");
    expect(redacted.checks.find((c) => c.id === "C-CTX-REG-TLS")?.summary).not.toContain("CPC-VDA-991");

    const md = buildItMarkdownSummary(mergedLocalFirst, analyzeScanReport(mergedLocalFirst), true);
    expect(md).toContain("Cloud PC / VDA Host");
    expect(md).toContain("VDA 2402.0.100");
    expect(md).toContain("Rendezvous v2 ON");
    expect(md).not.toContain("CPC-VDA-991");

    const aiSnap = buildAiScanSnapshot(mergedLocalFirst, analyzeScanReport(mergedLocalFirst), true);
    expect(aiSnap.hostClient?.hostType).toBe("citrix_vda");
    expect(aiSnap.hostClient?.vdaVersion).toBe("2402.0.100");

    // Upgraded Host Scorecard renders both host pillars & standalone host-only view
    const combinedHtml = renderDeepScanScorecard(mergedLocalFirst, analyzeScanReport(mergedLocalFirst));
    expect(combinedHtml).toContain("Cloud PC / VDA Host Results (-HostMode)");
    expect(combinedHtml).toContain("Host Outbound Network");
    expect(combinedHtml).toContain("Host VDI Config &amp; Plugins");
    expect(combinedHtml).toContain("2402.0.100");
    expect(combinedHtml).toContain("Rendezvous v2 ON");

    const hostOnlyHtml = renderDeepScanScorecard(hostPayload, analyzeScanReport(hostPayload));
    expect(hostOnlyHtml).toContain("Cloud PC / VDA Host Scorecard");
    expect(hostOnlyHtml).toContain("Cloud PC / VDA Host Only");
    expect(hostOnlyHtml).not.toContain("Local Machine &amp; Network");
  });

  it("enforces host-only profile gating and ?slot=host upload in public/scripts/w365check.ps1", () => {
    const ps1 = readFileSync(resolve(process.cwd(), "public/scripts/w365check.ps1"), "utf8");
    expect(ps1).toContain("if (-not $HostMode)");
    expect(ps1).toContain('$slot = if ($HostMode) { "host" } else { "client" }');
    expect(ps1).toContain("/api/sessions/${Session}?slot=${slot}");
    expect(ps1).toContain("C-W365-SHORTPATH-UDP");
    expect(ps1).toContain("C-CTX-EDT-UDP443");
    expect(ps1).toContain("C-CTX-VDA-CONFIG");
    expect(ps1).toContain("C-W365-HOST-CONFIG");
    expect(ps1).toContain("w365check-host-results.json");
  });

  it("correctly interpolates uploadUrl and manualSessionUrl in PowerShell without ?-variable bleed and uses -ErrorAction Stop", () => {
    const ps1 = readFileSync(resolve(process.cwd(), "public/scripts/w365check.ps1"), "utf8");
    const uploadLine = ps1.split(/\r?\n/).find((l) => l.includes("$uploadUrl ="));
    const manualLine = ps1.split(/\r?\n/).find((l) => l.includes("https://w365check.tylermiranda.com/#upload="));
    const irmLine = ps1.split(/\r?\n/).find((l) => l.includes("Invoke-RestMethod -Uri $uploadUrl"));

    expect(uploadLine).toBeTruthy();
    expect(manualLine).toBeTruthy();
    expect(irmLine).toContain("-Method Post");
    expect(irmLine).toContain("-ErrorAction Stop");
    expect(ps1).toContain("Set-Clipboard");

    const evalScript = `
      $Session = "0123456789abcdef01234567"
      $Token = "tok_abcdefghijklmnopqrstuv"
      $slot = "host"
      ${uploadLine}
      $manualUrl = ${manualLine!.trim()}
      Write-Output "UPLOAD=$uploadUrl"
      Write-Output "MANUAL=$manualUrl"
    `;
    const out = execFileSync("pwsh", ["-NoProfile", "-NonInteractive", "-Command", evalScript], {
      encoding: "utf8",
      env: { ...process.env, POWERSHELL_TELEMETRY_OPTOUT: "1" },
    });
    expect(out).toContain(
      "UPLOAD=https://w365check.tylermiranda.com/api/sessions/0123456789abcdef01234567?slot=host",
    );
    expect(out).toContain(
      "MANUAL=https://w365check.tylermiranda.com/#upload=0123456789abcdef01234567&token=tok_abcdefghijklmnopqrstuv&slot=host",
    );

    // Ensure report is saved under user profile (Downloads -> USERPROFILE -> TEMP), never Get-Location / C:\
    expect(ps1).not.toContain("Join-Path (Get-Location)");
    expect(ps1).toContain("Get-OutputDirectoryCandidates");
    expect(ps1).toContain('Join-Path $userProfile "Downloads"');
  }, 15_000);

  it("parses #upload= fragment links and renders the manual session upload modal", () => {
    const parsed = parseSessionUploadHash(
      "#upload=0123456789abcdef01234567&token=tok_abcdefghijklmnopqrstuv&slot=host",
    );
    expect(parsed).toEqual({
      sessionId: "0123456789abcdef01234567",
      writeToken: "tok_abcdefghijklmnopqrstuv",
      slot: "host",
    });

    expect(parseSessionUploadHash("#upload=bad&token=short")).toBeNull();
    expect(parseSessionUploadHash("#zresults=abc")).toBeNull();

    const pendingHtml = renderSessionUploadDialogInner({
      open: true,
      target: parsed,
      uploading: false,
      fileName: null,
      checkCount: null,
      uploaded: false,
      error: null,
      hasParsedFallback: false,
      cachedClientCount: 18,
    });
    expect(pendingHtml).toContain("Cloud PC / VDA Host Slot");
    expect(pendingHtml).toContain("Client results loaded (18 checks)");
    expect(pendingHtml).toContain("w365check-host-results.json");
    expect(pendingHtml).toContain('id="session-upload-dropzone"');
    expect(pendingHtml).toContain('id="session-upload-paste-input"');
    expect(pendingHtml).toContain('id="btn-session-upload-paste-view"');
    expect(pendingHtml).toContain('id="btn-session-upload-paste-submit"');

    const blockedHtml = renderSessionUploadDialogInner({
      open: true,
      target: parsed,
      uploading: false,
      fileName: "w365check-host-results.json",
      checkCount: 9,
      uploaded: false,
      error: "Your corporate proxy or Zscaler DLP policy blocked uploads from this machine.",
      hasParsedFallback: true,
    });
    expect(blockedHtml).toContain("View Results in This Browser");
    expect(blockedHtml).toContain("Zscaler DLP policy blocked uploads");

    const doneHtml = renderSessionUploadDialogInner({
      open: true,
      target: parsed,
      uploading: false,
      fileName: "w365check-host-results.json",
      checkCount: 9,
      uploaded: true,
      error: null,
      hasParsedFallback: true,
    });
    expect(doneHtml).toContain("Uploaded to Your Open Scan Session!");
    expect(doneHtml).toContain("9 checks");
    expect(doneHtml).toContain('id="btn-session-upload-view-here"');
  });
});

describe("Single-Protocol Selector (Citrix Default vs Windows 365 Native)", () => {
  it("defaults to Citrix HDX Plus on the front page and removes the combined W365 + Citrix selector", () => {
    const mainSource = readFileSync(resolve(process.cwd(), "src/client/main.ts"), "utf8");
    expect(mainSource).toContain('profile: "citrix"');
    expect(mainSource).not.toContain('data-profile="all"');
    expect(mainSource).toContain('data-profile="citrix"');
    expect(mainSource).toContain('data-profile="w365"');
    // Citrix button appears before Windows 365 Native button
    expect(mainSource.indexOf('data-profile="citrix"')).toBeLessThan(
      mainSource.indexOf('data-profile="w365"'),
    );

    const ps1 = readFileSync(resolve(process.cwd(), "public/scripts/w365check.ps1"), "utf8");
    const sh = readFileSync(resolve(process.cwd(), "public/scripts/w365check.sh"), "utf8");
    expect(ps1).toContain('[string]$Profile = "Citrix"');
    expect(sh).toContain('PROFILE="citrix"');
  });

  it("tailors scan stages, schematic, PoP panel, and IT summary strictly to Citrix when citrix is selected", () => {
    const stages = createInitialScanStages("citrix");
    expect(stages.map((s) => s.id)).toEqual(["edge", "speed", "pops", "citrix", "webrtc"]);

    const standbyVerdict = renderVerdictAndSchematic(null, null, false, "citrix");
    expect(standbyVerdict).toContain("Citrix Gateway Rendezvous &amp; HDX");
    expect(standbyVerdict).not.toContain("Windows 365 Direct Stream");
    expect(standbyVerdict).not.toContain("Windows 365 Native:");
    expect(standbyVerdict).not.toContain("branch-connector");

    const standbyGlobe = renderPopGlobePanel(null, null, "all", null, "globe", "citrix");
    expect(standbyGlobe).toContain("Citrix Gateway Service PoP");
    expect(standbyGlobe).toContain("Speed-of-Light Efficiency — Citrix Gateway");
    expect(standbyGlobe).toContain("efficiency-ribbon single-col");
    expect(standbyGlobe).not.toContain("Windows 365 / Azure PoP");
    expect(standbyGlobe).not.toContain("Speed-of-Light Efficiency — Azure W365");

    const citrixReport: ScanReport = {
      ...sampleReport(),
      context: { ...sampleReport().context, profile: "citrix" },
      checks: sampleReport().checks.filter((c) => c.category !== "w365_native"),
    };
    const analysis = analyzeScanReport(citrixReport);
    expect(analysis.overallVerdict).toBe("ready");
    expect(analysis.headline).toBe("Ready for Citrix Gateway & HDX");
    expect(analysis.subheadline).toContain("Citrix Cloud Gateway PoPs");
    expect(analysis.subheadline).not.toContain("Microsoft Azure");

    const md = buildItMarkdownSummary(citrixReport, analysis, false);
    expect(md).toContain("- **Citrix Gateway & HDX**:");
    expect(md).not.toContain("- **Windows 365 Native**:");
  });

  it("tailors scan stages, schematic, PoP panel, commands, and analysis strictly to Microsoft native path when w365 is selected", () => {
    const stages = createInitialScanStages("w365");
    expect(stages.map((s) => s.id)).toEqual(["edge", "speed", "pops", "w365"]);

    const standbyVerdict = renderVerdictAndSchematic(null, null, false, "w365");
    expect(standbyVerdict).toContain("Windows 365 Direct Stream");
    expect(standbyVerdict).toContain("Jitter");
    expect(standbyVerdict).not.toContain("NAT Type");
    expect(standbyVerdict).not.toContain("Citrix Gateway Rendezvous &amp; HDX");
    expect(standbyVerdict).not.toContain("Citrix Rendezvous &amp; HDX:");

    const standbyGlobe = renderPopGlobePanel(null, null, "all", null, "globe", "w365");
    expect(standbyGlobe).toContain("Windows 365 / Azure PoP");
    expect(standbyGlobe).toContain("Speed-of-Light Efficiency — Azure W365");
    expect(standbyGlobe).toContain("efficiency-ribbon single-col");
    expect(standbyGlobe).not.toContain("Citrix Gateway Service PoP");
    expect(standbyGlobe).not.toContain("Speed-of-Light Efficiency — Citrix Gateway");

    // Companion commands for w365 omit custom Citrix FQDNs
    const winW365 = buildHomeOneLiner("windows", null, "w365", "ws.corp.com", "gw.corp.com");
    expect(winW365).toContain("-Profile W365");
    expect(winW365).not.toContain("-WorkspaceFqdn");
    expect(winW365).not.toContain("-NetScalerFqdn");

    const macW365 = buildCompanionCommand("macos", null, "w365", "ws.corp.com", "gw.corp.com");
    expect(macW365).toContain("--profile w365");
    expect(macW365).not.toContain("--workspace-fqdn");
    expect(macW365).not.toContain("--netscaler-fqdn");

    // Outdated Citrix Workspace app does not warn on a Windows 365 Native scan
    const w365Report: ScanReport = {
      ...sampleReport(),
      context: { ...sampleReport().context, profile: "w365" },
      webrtc: null,
      localClient: {
        ...sampleReport().localClient,
        citrixWorkspaceVersion: "24.2.0.10",
      },
      checks: sampleReport().checks.filter((c) => c.category === "w365_native"),
    };
    const analysis = analyzeScanReport(w365Report);
    expect(analysis.overallVerdict).toBe("ready");
    expect(analysis.headline).toBe("Ready for Windows 365 Cloud PC");
    expect(analysis.subheadline).toContain("Microsoft Azure / Windows 365 PoPs");
    expect(analysis.priorityActions.some((a) => a.id === "ACT-CWA-VERSION")).toBe(false);

    const md = buildItMarkdownSummary(w365Report, analysis, false);
    expect(md).toContain("- **Windows 365 Native**:");
    expect(md).not.toContain("- **Citrix Gateway & HDX**:");
  });
});

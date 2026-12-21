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
} from "../src/client/analysis/merge";
import { sanitizeReportForExport } from "../src/client/analysis/redact";
import { detectLatencySpikes } from "../src/client/probes/network";
import {
  buildCompanionCommand,
  buildHomeOneLiner,
  renderCompanionCard,
} from "../src/client/ui/companion-panel";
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
    expect(html).toContain("Download &amp; verify first (managed / corporate PCs)");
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

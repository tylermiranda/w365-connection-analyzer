import { strFromU8, unzipSync } from "fflate";
import { describe, expect, it } from "vitest";
import { analyzeScanReport } from "../src/client/analysis/engine";
import { parseImportedScanJson } from "../src/client/analysis/merge";
import {
  buildAgentBundleJson,
  buildAgentMarkdownDossier,
} from "../src/client/export/agent-bundle";
import { buildReportPdfBytes, pdfSafe } from "../src/client/export/pdf-report";
import {
  buildExportZipFilename,
  createExportZipBundle,
} from "../src/client/export/zip-bundle";
import { renderAiAndExportCard } from "../src/client/ui/ai-panel";
import { renderAllClearBanner } from "../src/client/ui/deep-scan-panel";
import { renderVerdictAndSchematic } from "../src/client/ui/path-map";
import type { ScanReport } from "../src/shared/types";

// Valid 1x1 dark PNG data URL for testing canvas snapshot embedding in Node
const TINY_PNG_DATA_URL =
  "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

function richFullReport(): ScanReport {
  return {
    schemaVersion: "1.0",
    context: {
      profile: "all",
      workspaceFqdn: "acme.cloud.com",
      netscalerFqdn: "citrix.acme.com",
      startedAt: "2026-12-21T15:00:00.000Z",
      completedAt: "2026-12-21T15:00:08.000Z",
      browserUserAgent: "Mozilla/5.0 TestAgent",
      screenInfo: "2560x1440@2x",
      sources: ["browser", "local_script", "host_script"],
    },
    edge: {
      ip: "203.0.113.88",
      asn: 7922,
      asOrganization: "Comcast Cable Communications",
      colo: "ORD",
      city: "Chicago",
      region: "Illinois",
      country: "US",
      latitude: 41.8781,
      longitude: -87.6298,
      tlsVersion: "TLSv1.3",
      httpProtocol: "h3",
    },
    speed: {
      downloadMbps: 312,
      edgeRttMs: 14,
      jitterMs: 2.3,
      samplesMs: [12, 14, 15, 13, 14, 16, 13, 15, 14, 17],
      periodicSpikesDetected: false,
      maxSpikeMs: 17,
    },
    webrtc: {
      natType: "endpoint_independent",
      reflexiveIps: ["203.0.113.88"],
      hasIpv4: true,
      hasIpv6: false,
      stunResults: [
        { server: "stun.cloudflare.com:3478", reachable: true, rttMs: 22, mappedAddress: "203.0.113.88:54120" },
        { server: "stun.l.google.com:19302", reachable: true, rttMs: 29, mappedAddress: "203.0.113.88:54120" },
      ],
    },
    localClient: {
      osName: "Windows 11 Enterprise",
      osBuild: "26100",
      deviceHostname: "CORP-LT-402",
      wifiBand: "6 GHz",
      wifiChannel: 37,
      wifiSignalPct: 86,
      wifiLinkMbps: 1200,
      gatewayRttMs: 2.1,
      pathMtu: 1500,
      vpnOrSwgDetected: ["Zscaler Client Connector"],
      proxyConfigured: true,
      proxyPacUrl: "http://10.20.30.40/corp.pac",
      dnsServers: ["10.20.0.10", "10.20.0.11"],
      windowsAppVersion: "2.0.340.0",
      citrixWorkspaceVersion: "25.08.10",
      plugins: {
        zoom: { enabled: true, installed: true, version: "6.2.10", registrations: ["Citrix", "AVD"] },
        teams: { enabled: true, installed: true, version: "25.200.1", stagingReady: true },
      },
    },
    hostClient: {
      osName: "Windows 11 Enterprise multi-session",
      osBuild: "26100",
      deviceHostname: "CPC-TYLER-01",
      hostType: "citrix_vda",
      pathMtu: 1500,
      vpnOrSwgDetected: [],
      proxyConfigured: false,
      vdaVersion: "2503.0.100",
      vdaServiceStatus: "Running",
      rendezvousV2Enabled: true,
      hdxDirectFirewallReady: true,
      rdpShortpathConfigured: true,
      hostRegion: "eastus2",
      plugins: {
        zoom: { enabled: true, installed: true, hostReady: true, version: "6.2.10" },
        teams: { enabled: true, installed: true, hostReady: true, version: "25.200.1" },
      },
    },
    popRouting: {
      userLocation: {
        city: "Chicago",
        region: "Illinois",
        country: "US",
        latitude: 41.88,
        longitude: -87.63,
        isp: "Comcast Cable Communications",
        colo: "ORD",
      },
      azureAfdEdge: {
        provider: "azure_afd",
        code: "ORD",
        label: "Azure Front Door ORD (Chicago)",
        cloudVendor: "Azure",
        city: "Chicago, IL",
        country: "US",
        latitude: 41.98,
        longitude: -87.9,
        latencyMs: 16,
        distanceKm: 25,
        fiberFloorMs: 1,
        confidence: "device_verified",
        sourceHost: "rdweb.wvd.microsoft.com",
      },
      azureW365Gateway: {
        provider: "azure_w365",
        code: "NCUS",
        label: "Azure North Central US (Chicago, IL)",
        cloudVendor: "Azure",
        region: "northcentralus",
        city: "Chicago, IL",
        country: "US",
        latitude: 41.88,
        longitude: -87.63,
        latencyMs: 19,
        distanceKm: 10,
        fiberFloorMs: 1,
        confidence: "device_verified",
      },
      citrixPrimaryPop: {
        provider: "citrix_gateway",
        code: "us-east-2",
        label: "AWS US East 2 (Columbus, OH)",
        cloudVendor: "AWS",
        region: "us-east-2",
        city: "Columbus, OH",
        country: "US",
        latitude: 39.96,
        longitude: -82.99,
        cnameChain: ["global.g.nssvc.net", "us-east-2.g.nssvc.net"],
        resolvedIp: "18.216.10.22",
        latencyMs: 24,
        distanceKm: 445,
        fiberFloorMs: 5,
        confidence: "device_verified",
        sourceHost: "global.g.nssvc.net",
      },
      hostCloudRegion: {
        provider: "cloud_pc_host",
        code: "EUS2",
        label: "Azure East US 2 (Boydton, VA)",
        cloudVendor: "Azure",
        region: "eastus2",
        city: "Boydton, VA",
        country: "US",
        latitude: 36.67,
        longitude: -78.39,
        latencyMs: 28,
        distanceKm: 560,
        fiberFloorMs: 6,
        confidence: "device_verified",
      },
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
        tlsIssuer: "CN=Microsoft Azure RSA TLS Issuing CA 07, O=Microsoft Corporation",
        summary: "Reachable over direct TLS from CORP-LT-402.",
      },
      {
        id: "L-W365-SHORTPATH-UDP",
        origin: "local_script",
        category: "w365_native",
        name: "W365 RDP Shortpath STUN",
        target: "worldaz.turn.wvd.microsoft.com:3478",
        protocol: "UDP 3478",
        status: "pass",
        latencyMs: 21,
        tlsInspection: "not_applicable",
        summary: "Direct UDP 3478 STUN binding succeeded (mapped 203.0.113.88:55123).",
        softCheck: true,
      },
      {
        id: "L-CTX-POP-TLS",
        origin: "local_script",
        category: "citrix_gateway",
        name: "Citrix Gateway Service TLS",
        target: "global.g.nssvc.net",
        protocol: "TCP 443",
        status: "warn",
        latencyMs: 28,
        tlsInspection: "inspected",
        tlsIssuer: "CN=Zscaler Intermediate Root CA, O=Zscaler Inc.",
        summary: "TLS certificate issued by Zscaler Intermediate Root CA on CORP-LT-402.",
        remediation: "Bypass *.g.nssvc.net and *.nssvc.net from Zscaler SSL Inspection.",
        docUrl: "https://docs.citrix.com/en-us/citrix-daas/hdx-transport/rendezvous-protocol/rendezvous-v2.html",
      },
      {
        id: "L-CTX-EDT-UDP443",
        origin: "local_script",
        category: "citrix_gateway",
        name: "Citrix EDT DTLS Probe",
        target: "global.g.nssvc.net:443",
        protocol: "UDP 443",
        status: "warn",
        latencyMs: null,
        tlsInspection: "not_applicable",
        summary: "DTLS 1.2 probe timed out; sessions will fall back to TCP 443.",
        remediation: "Allow outbound UDP 443 to *.g.nssvc.net.",
        softCheck: true,
      },
      {
        id: "C-CTX-REG-TLS",
        origin: "host_script",
        category: "citrix_gateway",
        name: "VDA Registration TLS",
        target: "reg.c.nssvc.net",
        protocol: "TCP 443",
        status: "pass",
        latencyMs: 15,
        tlsInspection: "direct",
        tlsIssuer: "CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1",
        summary: "Host CPC-TYLER-01 reached reg.c.nssvc.net directly without TLS inspection.",
        hostOnly: true,
      },
      {
        id: "C-CTX-EDT-UDP443",
        origin: "host_script",
        category: "citrix_gateway",
        name: "Host Citrix EDT UDP 443",
        target: "global.g.nssvc.net:443",
        protocol: "UDP 443",
        status: "pass",
        latencyMs: 22,
        tlsInspection: "not_applicable",
        summary: "Host DTLS 1.2 HelloVerifyRequest received.",
        hostOnly: true,
      },
    ],
  };
}

describe("Export Bundle (Human PDF + Verbose Agent JSON & Markdown ZIP)", () => {
  it("builds a rich redacted agent JSON bundle with zero raw IP/hostname/PAC leaks", () => {
    const report = richFullReport();
    const analysis = analyzeScanReport(report);
    const baseline: ScanReport = {
      ...report,
      checks: report.checks.map((c) =>
        c.id === "B-W365-RDWEB" ? { ...c, latencyMs: 52 } : c,
      ),
    };

    const bundle = buildAgentBundleJson({
      report,
      analysis,
      redact: true,
      baselineReport: baseline,
      aiOutput: {
        mode: "summary",
        model: "@cf/meta/llama-3.1-8b-instruct",
        content: "Host CORP-LT-402 on 203.0.113.88 has Zscaler TLS inspection on global.g.nssvc.net.",
      },
      exportedAt: "2026-12-21T15:30:00.000Z",
    });

    expect(bundle.schemaVersion).toBe("1.0-agent-bundle");
    expect(bundle.redacted).toBe(true);
    expect(bundle.executiveSummary.hasDeepLocalData).toBe(true);
    expect(bundle.executiveSummary.hasHostData).toBe(true);
    expect(bundle.executiveSummary.tlsInspectionDetected).toBe(true);
    expect(bundle.vdiExperiencePredictions).toHaveLength(4);
    expect(bundle.latencyAnalytics.sampleStats?.count).toBe(10);
    expect(bundle.latencyAnalytics.endpointWaterfall.length).toBeGreaterThan(0);
    expect(bundle.popRoutingAndFiberEfficiency.fiberEfficiency.citrix).not.toBeNull();
    expect(bundle.checkSummary.tlsInspectedCheckIds).toContain("L-CTX-POP-TLS");
    expect(bundle.baselineComparison?.summary.improved).toBe(1);

    const serialized = JSON.stringify(bundle);
    expect(serialized).not.toContain("203.0.113.88");
    expect(serialized).not.toContain("10.20.30.40");
    expect(serialized).not.toContain("CORP-LT-402");
    expect(serialized).not.toContain("CPC-TYLER-01");
    expect(serialized).not.toContain("corp.pac");
    expect(serialized).toContain("203.0.113.0/24");
    expect(serialized).toContain("[REDACTED-HOST]");
    expect(serialized).toContain("[REDACTED-PAC-URL]");
  });

  it("preserves exact identifiers when redaction is explicitly disabled", () => {
    const report = richFullReport();
    const analysis = analyzeScanReport(report);
    const bundle = buildAgentBundleJson({
      report,
      analysis,
      redact: false,
      exportedAt: "2026-12-21T15:30:00.000Z",
    });

    expect(bundle.redacted).toBe(false);
    expect(bundle.environment.edge?.ip).toBe("203.0.113.88");
    expect(bundle.environment.localClient?.deviceHostname).toBe("CORP-LT-402");
    expect(bundle.environment.hostClient?.deviceHostname).toBe("CPC-TYLER-01");
  });

  it("re-imports agent-report.json seamlessly via parseImportedScanJson", () => {
    const report = richFullReport();
    const analysis = analyzeScanReport(report);
    const bundle = buildAgentBundleJson({ report, analysis, redact: true });

    const reimported = parseImportedScanJson(JSON.parse(JSON.stringify(bundle)));
    expect(reimported.schemaVersion).toBe("1.0");
    expect(reimported.checks.length).toBe(report.checks.length);
    expect(reimported.context.profile).toBe("all");
    expect(reimported.hostClient?.vdaVersion).toBe("2503.0.100");
  });

  it("builds a complete verbose Markdown dossier covering every diagnostic section", () => {
    const report = richFullReport();
    const analysis = analyzeScanReport(report);
    const bundle = buildAgentBundleJson({
      report,
      analysis,
      redact: true,
      baselineReport: report,
      aiOutput: {
        mode: "ticket",
        content: "Please exempt *.g.nssvc.net from SSL inspection.",
      },
      exportedAt: "2026-12-21T15:30:00.000Z",
    });

    const md = buildAgentMarkdownDossier(bundle);
    expect(md).toContain("# W365 & Citrix Connection Analyzer");
    expect(md).toContain("## 1. Metadata & Executive Verdict");
    expect(md).toContain("## 2. Priority Findings & IT Remediation");
    expect(md).toContain("## 3. VDI Session Experience Predictions");
    expect(md).toContain("## 4. Network Edge, Latency & NAT Telemetry");
    expect(md).toContain("## 5. Global PoP Routing & Speed-of-Light Fiber Efficiency");
    expect(md).toContain("## 6. Local Device & Client Environment (Deep Scan)");
    expect(md).toContain("## 7. Cloud PC / VDA Host Environment (-HostMode)");
    expect(md).toContain("## 8. Complete Endpoint Diagnostics Ledger");
    expect(md).toContain("## 9. Before / After Baseline Comparison");
    expect(md).toContain("## 10. Diagnostic Assistant Output");
    expect(md).toContain("Zscaler Intermediate Root CA");
    expect(md).not.toContain("203.0.113.88");
    expect(md).not.toContain("CORP-LT-402");
  });

  it("generates a valid multi-page vector PDF and extracts cleanly from the ZIP bundle", () => {
    const report = richFullReport();
    const analysis = analyzeScanReport(report);
    const built = createExportZipBundle({
      report,
      analysis,
      redact: true,
      baselineReport: report,
      aiOutput: {
        mode: "summary",
        model: "@cf/meta/llama-3.1-8b-instruct",
        content: "Root cause: Zscaler TLS inspection on Citrix Gateway Service.",
      },
      globeSnapshot: {
        dataUrl: TINY_PNG_DATA_URL,
        width: 800,
        height: 450,
        projectionMode: "globe",
      },
      exportedAt: "2026-12-21T15:30:00.000Z",
    });

    expect(built.filename).toBe("w365check-report-all-20261221-1530.zip");
    // ZIP local file header magic bytes PK\x03\x04
    expect(built.zipBytes[0]).toBe(0x50);
    expect(built.zipBytes[1]).toBe(0x4b);
    expect(built.zipBytes[2]).toBe(0x03);
    expect(built.zipBytes[3]).toBe(0x04);

    const extracted = unzipSync(built.zipBytes);
    expect(Object.keys(extracted).sort()).toEqual([
      "agent-report.json",
      "agent-report.md",
      "report.pdf",
    ]);

    const pdfBytes = extracted["report.pdf"];
    const pdfHeader = strFromU8(pdfBytes.subarray(0, 8));
    const pdfTail = strFromU8(pdfBytes.subarray(pdfBytes.length - 32));
    expect(pdfHeader).toMatch(/^%PDF-1\./);
    expect(pdfTail).toContain("%%EOF");
    expect(pdfBytes.byteLength).toBeGreaterThan(4000);

    const parsedAgent = JSON.parse(strFromU8(extracted["agent-report.json"]));
    expect(parsedAgent.schemaVersion).toBe("1.0-agent-bundle");
    expect(parsedAgent.checks).toHaveLength(report.checks.length);

    const mdText = strFromU8(extracted["agent-report.md"]);
    expect(mdText).toContain("Agent Diagnostic Dossier");
    expect(mdText).toContain("L-CTX-POP-TLS");
  });

  it("handles minimal browser-only reports without globe snapshot cleanly", () => {
    const minimal: ScanReport = {
      schemaVersion: "1.0",
      context: {
        profile: "citrix",
        startedAt: "2026-12-21T15:00:00.000Z",
        completedAt: "2026-12-21T15:00:03.000Z",
        sources: ["browser"],
      },
      edge: null,
      speed: null,
      webrtc: null,
      localClient: null,
      hostClient: null,
      popRouting: null,
      checks: [
        {
          id: "B-CTX-POP-GLOBAL",
          origin: "browser",
          category: "citrix_gateway",
          name: "Citrix Gateway Service Global",
          target: "global.g.nssvc.net",
          protocol: "TCP 443",
          status: "pass",
          latencyMs: 24,
          tlsInspection: "unverified",
          summary: "Reachable over HTTPS.",
        },
      ],
    };

    const analysis = analyzeScanReport(minimal);
    const bundle = buildAgentBundleJson({ report: minimal, analysis, redact: true });
    const pdfBytes = buildReportPdfBytes(bundle, null);
    expect(strFromU8(pdfBytes.subarray(0, 8))).toMatch(/^%PDF-1\./);
    expect(buildExportZipFilename("citrix", "2026-12-21T15:30:00.000Z")).toBe(
      "w365check-report-citrix-20261221-1530.zip",
    );
  });

  it("normalizes unsupported Unicode glyphs cleanly for built-in PDF fonts", () => {
    expect(pdfSafe("ORD → NCUS — ≥1400 B ✓")).toBe("ORD -> NCUS -- >=1400 B OK");
  });

  it("renders Export ZIP triggers in Verdict, AI/Export Rail, and All-Clear Banner", () => {
    const report = richFullReport();
    const analysis = analyzeScanReport(report);

    const railHtml = renderAiAndExportCard(
      {
        tab: "summary",
        loading: false,
        question: "",
        redactAiAndShare: true,
        lastResponse: null,
        budgetRemainingPct: 100,
      },
      report,
      analysis,
    );
    expect(railHtml).toContain('id="btn-export-bundle"');
    expect(railHtml).toContain("Export Report (.zip)");
    expect(railHtml).toContain("PDF + Agent JSON/MD");

    const verdictHtml = renderVerdictAndSchematic(report, analysis, false, "citrix");
    expect(verdictHtml).toContain('id="btn-verdict-export-bundle"');
    expect(verdictHtml).toContain("Export ZIP");

    const idleVerdictHtml = renderVerdictAndSchematic(null, null, false, "citrix");
    expect(idleVerdictHtml).not.toContain('id="btn-verdict-export-bundle"');

    // Clean report with 0 priority actions renders All-Clear banner with Export button
    const cleanReport: ScanReport = {
      ...report,
      checks: report.checks.filter((c) => c.status === "pass"),
    };
    const cleanAnalysis = analyzeScanReport(cleanReport);
    const allClearHtml = renderAllClearBanner(cleanReport, cleanAnalysis);
    expect(allClearHtml).toContain('id="btn-allclear-export"');
    expect(allClearHtml).toContain("Export Report (.zip)");
  });
});

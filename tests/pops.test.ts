import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, unlinkSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildPopFromAzureRegion,
  buildPopFromIata,
  computeFiberEfficiency,
  computeFiberFloorMs,
  haversineKm,
  hydratePopDistances,
  parseAzureEdgeRefHeader,
  parseAzureWvdRegionHeader,
  parseCitrixCnameChain,
  parseRdwebCnameRegion,
} from "../src/shared/pops";
import type { PopRoutingTelemetry, ScanReport } from "../src/shared/types";
import { analyzeScanReport } from "../src/client/analysis/engine";
import { mergeReports, parseImportedScanJson } from "../src/client/analysis/merge";
import { sanitizeReportForExport } from "../src/client/analysis/redact";
import { buildEndpointWaterfall, computeVdiExperience } from "../src/client/analysis/visual-metrics";
import { buildGlobeSceneData, renderPopGlobePanel } from "../src/client/ui/pop-map-panel";
import { createInitialScanStages, renderLiveScanStage } from "../src/client/ui/scan-stage";
import {
  renderLatencyAndWaterfallCard,
  renderVdiExperiencePredictor,
} from "../src/client/ui/telemetry-visuals";
import { handleEdge, handlePopHint } from "../src/worker/edge";

describe("PoP catalog & parsers", () => {
  it("parses Azure-backed Citrix Gateway CNAME chain", () => {
    const pop = parseCitrixCnameChain(
      [
        "global.g.nssvc.net.akadns.net.",
        "global-usc.g.nssvc.net.akadns.net.",
        "az-us-c.g.nssvc.net.",
        "lb-sn-ngs-production.centralus.cloudapp.azure.com.",
      ],
      {
        sourceHost: "global.g.nssvc.net",
        resolvedIp: "20.12.221.119",
        confidence: "doh_resolved",
        latencyMs: 24,
      },
    );
    expect(pop).not.toBeNull();
    expect(pop?.cloudVendor).toBe("Azure");
    expect(pop?.region).toBe("centralus");
    expect(pop?.city).toBe("Des Moines, IA");
    expect(pop?.latitude).toBeCloseTo(41.59, 1);
    expect(pop?.confidence).toBe("doh_resolved");
  });

  it("parses AWS-backed Citrix Gateway CNAME chain", () => {
    const pop = parseCitrixCnameChain(
      [
        "global.g.nssvc.net.akadns.net.",
        "global-usc.g.nssvc.net.akadns.net.",
        "aws-us-nc.g.nssvc.net.",
        "gwaas-0326-service-nlb-9e911128d0c4a542.elb.us-east-2.amazonaws.com.",
      ],
      {
        sourceHost: "global.g.nssvc.net",
        resolvedIp: "3.14.15.9",
        confidence: "device_verified",
      },
    );
    expect(pop).not.toBeNull();
    expect(pop?.cloudVendor).toBe("AWS");
    expect(pop?.region).toBe("us-east-2");
    expect(pop?.city).toBe("Columbus, OH");
  });

  it("extracts Azure Front Door IATA from x-msedge-ref and WVD region from headers/cookies", () => {
    expect(
      parseAzureEdgeRefHeader(
        "Ref A: 47C7EBC4C42C4C2792F9C2C66FFF9643 Ref B: DFW311000108017 Ref C: 2026-12-21T18:25:43Z",
      ),
    ).toBe("DFW");
    expect(parseAzureWvdRegionHeader("SCUS")).toBe("SCUS");
    expect(
      parseAzureWvdRegionHeader(
        null,
        "x-ms-routing-name=self; path=/; Domain=rdgateway-c220-SCUS-r1.wvd.microsoft.com; Secure",
      ),
    ).toBe("SCUS");
  });

  it("parses RDWeb CNAME region hint", () => {
    const entry = parseRdwebCnameRegion([
      "rdweb.privatelink-global.wvd.microsoft.com",
      "mrs-cusr0c221-rdweb-prod.wvd-ase-cusr0c221-prod.p.azurewebsites.net",
    ]);
    expect(entry?.code).toBe("CUS");
    expect(entry?.city).toBe("Des Moines, IA");
  });

  it("computes accurate Haversine distance and fiber speed-of-light efficiency", () => {
    // Wichita, KS -> Dallas, TX (~540 km)
    const km = haversineKm(37.69, -97.34, 32.9, -97.04);
    expect(km).toBeGreaterThan(500);
    expect(km).toBeLessThan(580);

    const floor = computeFiberFloorMs(km);
    expect(floor).toBeGreaterThanOrEqual(4.5);
    expect(floor).toBeLessThanOrEqual(6.0);

    const optimal = computeFiberEfficiency(km, 11, false);
    expect(optimal.verdict).toBe("optimal");

    const detour = computeFiberEfficiency(km, 110, false);
    expect(detour.verdict).toBe("detour");
    expect(detour.explanation).toContain("VPN hairpins");

    const sat = computeFiberEfficiency(km, 65, true);
    expect(sat.verdict).toBe("satellite");
  });
});

describe("Worker /api/edge coordinates & /api/pop-hint", () => {
  it("rounds cf.latitude and cf.longitude to 2 decimals in /api/edge", async () => {
    const req = new Request("https://w365check.tylermiranda.com/api/edge") as Request & {
      cf?: Record<string, unknown>;
    };
    req.cf = {
      colo: "MCI",
      city: "Wichita",
      region: "Kansas",
      country: "US",
      latitude: "37.687176",
      longitude: "-97.330053",
      continent: "NA",
      timezone: "America/Chicago",
      asn: 7922,
      asOrganization: "Comcast",
    };
    const res = handleEdge(req);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.latitude).toBe(37.69);
    expect(body.longitude).toBe(-97.33);
    expect(body.continent).toBe("NA");
    expect(body.timezone).toBe("America/Chicago");
  });

  it("extracts AFD Edge IATA and WVD service regions in /api/pop-hint", async () => {
    const req = new Request("https://w365check.tylermiranda.com/api/pop-hint") as Request & {
      cf?: Record<string, unknown>;
    };
    req.cf = { colo: "MCI" };

    const mockFetch = async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("afdfp-rdgateway")) {
        return new Response(null, {
          status: 200,
          headers: {
            "x-msedge-ref": "Ref A: AAA Ref B: DFW311000108017 Ref C: 2026-12-21T00:00:00Z",
            "x-ms-wvd-service-region": "SCUS",
          },
        });
      }
      return new Response(null, {
        status: 200,
        headers: { "x-ms-wvd-service-region": "CUS" },
      });
    };

    const res = await handlePopHint(req, mockFetch as typeof fetch);
    const data = (await res.json()) as Record<string, unknown>;
    expect(data).toEqual({
      ok: true,
      colo: "MCI",
      afdEdgeIata: "DFW",
      w365GatewayRegion: "SCUS",
      rdwebRegion: "CUS",
    });
  });

  it("degrades gracefully with null fields if upstream probe fails in /api/pop-hint", async () => {
    const req = new Request("https://w365check.tylermiranda.com/api/pop-hint");
    const failingFetch = async () => {
      throw new Error("network down");
    };
    const res = await handlePopHint(req, failingFetch as typeof fetch);
    expect(res.status).toBe(200);
    const data = (await res.json()) as Record<string, unknown>;
    expect(data.ok).toBe(true);
    expect(data.afdEdgeIata).toBeNull();
    expect(data.w365GatewayRegion).toBeNull();
  });
});

describe("PoP merge precedence, 3-hop host routing, redaction & UI rendering", () => {
  function buildBaseReport(): ScanReport {
    const popRouting: PopRoutingTelemetry = hydratePopDistances(
      {
        userLocation: {
          city: "Wichita",
          region: "Kansas",
          country: "US",
          latitude: 37.69,
          longitude: -97.33,
          isp: "Cox Communications",
          colo: "MCI",
        },
        azureAfdEdge: buildPopFromIata("DFW", "azure_afd", "edge_estimated", "afdfp-rdgateway-r1.wvd.microsoft.com"),
        azureW365Gateway: buildPopFromAzureRegion("SCUS", "azure_w365", "edge_estimated"),
        citrixPrimaryPop: parseCitrixCnameChain(
          ["global-usc.g.nssvc.net.akadns.net", "az-us-c.g.nssvc.net", "lb.centralus.cloudapp.azure.com"],
          { sourceHost: "global.g.nssvc.net", resolvedIp: "20.12.221.119", confidence: "doh_resolved", latencyMs: 24 },
        ),
        hostCloudRegion: null,
      },
      null,
    );

    return {
      schemaVersion: "1.0",
      context: {
        profile: "all",
        startedAt: "2026-12-21T18:00:00Z",
        completedAt: "2026-12-21T18:00:05Z",
        sources: ["browser"],
      },
      edge: {
        ip: "203.0.113.42",
        asn: 22773,
        asOrganization: "Cox Communications",
        colo: "MCI",
        city: "Wichita",
        region: "Kansas",
        country: "US",
        latitude: 37.69,
        longitude: -97.33,
        tlsVersion: "TLSv1.3",
        httpProtocol: "h3",
      },
      speed: {
        downloadMbps: 340,
        edgeRttMs: 14,
        jitterMs: 2.1,
        samplesMs: [13, 14, 15, 14, 16, 13, 18, 14, 15, 14],
        periodicSpikesDetected: false,
        maxSpikeMs: 18,
      },
      webrtc: {
        natType: "endpoint_independent",
        reflexiveIps: ["203.0.113.42"],
        hasIpv4: true,
        hasIpv6: false,
        stunResults: [{ server: "stun.cloudflare.com:3478", reachable: true, rttMs: 28 }],
      },
      localClient: null,
      hostClient: null,
      popRouting,
      checks: [
        {
          id: "B-LOCAL-EDGE-RTT",
          origin: "browser",
          category: "local_network",
          name: "Internet Edge Latency & Jitter",
          target: "Cloudflare MCI",
          protocol: "h3",
          status: "pass",
          latencyMs: 14,
          tlsInspection: "unverified",
          summary: "14 ms",
        },
        {
          id: "B-W365-GATEWAY",
          origin: "browser",
          category: "w365_native",
          name: "Azure Front Door RD Gateway",
          target: "afdfp-rdgateway-r1.wvd.microsoft.com",
          protocol: "TCP 443",
          status: "pass",
          latencyMs: 18,
          tlsInspection: "unverified",
          summary: "18 ms",
        },
        {
          id: "B-CTX-POP-GLOBAL",
          origin: "browser",
          category: "citrix_gateway",
          name: "Citrix Gateway Service PoP",
          target: "global.g.nssvc.net",
          protocol: "TCP 443",
          status: "pass",
          latencyMs: 24,
          tlsInspection: "unverified",
          summary: "24 ms",
        },
      ],
    };
  }

  it("upgrades browser PoPs with device_verified script PoPs and attaches 3rd-hop hostCloudRegion", () => {
    const base = buildBaseReport();
    const hostIncoming = parseImportedScanJson({
      schemaVersion: "1.0",
      context: {
        profile: "all",
        startedAt: "2026-12-21T18:01:00Z",
        completedAt: "2026-12-21T18:01:04Z",
        sources: ["host_script"],
      },
      hostClient: {
        osName: "Windows 11 Enterprise",
        hostType: "w365_cloud_pc",
        hostRegion: "eastus2",
      },
      popRouting: {
        hostCloudRegion: {
          provider: "cloud_pc_host",
          code: "eastus2",
          label: "Cloud PC (eastus2)",
          region: "eastus2",
          latitude: null,
          longitude: null,
          confidence: "device_verified",
        },
      },
      checks: [
        {
          id: "C-W365-SHORTPATH-UDP",
          origin: "host_script",
          category: "w365_native",
          name: "Cloud PC Outbound Shortpath UDP 3478",
          target: "world.relay.avd.microsoft.com:3478",
          protocol: "UDP 3478",
          status: "pass",
          latencyMs: 9,
          tlsInspection: "not_applicable",
          summary: "9 ms",
          hostOnly: true,
        },
      ],
    });

    const merged = mergeReports(base, hostIncoming);
    expect(merged.popRouting?.azureAfdEdge?.code).toBe("DFW");
    expect(merged.popRouting?.citrixPrimaryPop?.region).toBe("centralus");
    expect(merged.popRouting?.hostCloudRegion?.code).toBe("EUS2");
    expect(merged.popRouting?.hostCloudRegion?.latitude).toBeCloseTo(36.67, 1);
    expect(merged.popRouting?.hostCloudRegion?.distanceKm).toBeGreaterThan(1000);

    const scene = buildGlobeSceneData(merged);
    expect(scene.nodes.map((n) => n.id)).toEqual(["user", "w365", "w365-gw", "citrix", "host"]);
    expect(scene.arcs.length).toBe(4);
  });

  it("redacts PoP resolved IPs and coarsens user coordinates when redact=true", () => {
    const report = buildBaseReport();
    const redacted = sanitizeReportForExport(report, true);
    expect(redacted.edge?.ip).toBe("203.0.113.0/24");
    expect(redacted.edge?.latitude).toBe(37.7);
    expect(redacted.popRouting?.userLocation?.longitude).toBe(-97.3);
    expect(redacted.popRouting?.citrixPrimaryPop?.resolvedIp).toBe("20.12.221.0/24");
  });

  it("computes VDI Experience Predictor scores and renders all new visual panels safely (XSS-escaped)", () => {
    const report = buildBaseReport();
    if (report.popRouting?.citrixPrimaryPop) {
      report.popRouting.citrixPrimaryPop.label = `<img src=x onerror=alert(1)>`;
    }
    const analysis = analyzeScanReport(report);
    const exp = computeVdiExperience(report, analysis);
    expect(exp).toHaveLength(4);
    expect(exp[0].score).toBeGreaterThanOrEqual(85);
    expect(exp[2].score).toBeGreaterThanOrEqual(85);

    const waterfall = buildEndpointWaterfall(report);
    expect(waterfall.length).toBe(3);
    expect(waterfall[0].latencyMs).toBeLessThanOrEqual(waterfall[1].latencyMs);

    const globeHtml = renderPopGlobePanel(report, analysis, "all", "w365");
    expect(globeHtml).not.toContain("<img src=x");
    expect(globeHtml).toContain("&lt;img src=x");
    expect(globeHtml).toContain("Speed-of-Light Efficiency");

    const expHtml = renderVdiExperiencePredictor(report, analysis);
    expect(expHtml).toContain("Cursor &amp; Typing Feel");
    expect(expHtml).toContain("Multi-Monitor / 4K");

    const chartsHtml = renderLatencyAndWaterfallCard(report, "B-W365-GATEWAY");
    expect(chartsHtml).toContain("Edge RTT &amp; Jitter Sparkline");
    expect(chartsHtml).toContain("Endpoint Latency Waterfall");

    const stageHtml = renderLiveScanStage(createInitialScanStages("all"), true);
    expect(stageHtml).toContain("LIVE PROBE");
    expect(stageHtml).toContain("PoP Discovery");
  });

  it("w365check.sh --dry-run-json emits device_verified popRouting hydrated by parseImportedScanJson", () => {
    const scriptPath = resolve(process.cwd(), "public/scripts/w365check.sh");
    const outJsonPath = resolve(process.cwd(), "w365check-results.json");
    try {
      const stdout = execFileSync("bash", [scriptPath, "--dry-run-json"], {
        encoding: "utf8",
      });
      const parsed = parseImportedScanJson(JSON.parse(stdout));
      expect(parsed.popRouting?.azureAfdEdge?.code).toBe("DFW");
      expect(parsed.popRouting?.azureAfdEdge?.latitude).toBeCloseTo(32.9, 1);
      expect(parsed.popRouting?.azureW365Gateway?.code).toBe("SCUS");
      expect(parsed.popRouting?.citrixPrimaryPop?.region).toBe("centralus");
      expect(parsed.popRouting?.citrixPrimaryPop?.confidence).toBe("device_verified");
    } finally {
      if (existsSync(outJsonPath)) unlinkSync(outJsonPath);
    }
  });

  it("prevents HiDPI ResizeObserver infinite canvas growth and resizes fresh remounted canvases", () => {
    const css = readFileSync(resolve(process.cwd(), "src/client/styles/main.css"), "utf8");
    const canvasBlock = css.match(/#globe-canvas\s*\{[^}]*\}/)?.[0] ?? "";
    const viewportBlock = css.match(/\.globe-viewport\s*\{[^}]*\}/)?.[0] ?? "";
    expect(canvasBlock).toContain("position: absolute");
    expect(canvasBlock).toContain("inset: 0");
    expect(viewportBlock).toMatch(/\bheight\s*:/);

    const globeSrc = readFileSync(resolve(process.cwd(), "src/client/ui/globe-canvas.ts"), "utf8");
    expect(globeSrc).toContain("this.canvas.width === targetBufW");
    expect(globeSrc).toContain("this.canvas.height === targetBufH");
  });
});

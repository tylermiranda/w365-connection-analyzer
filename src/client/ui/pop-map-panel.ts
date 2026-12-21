import {
  computeFiberEfficiency,
  kmToMiles,
  type FiberEfficiencyResult,
} from "../../shared/pops";
import type { AnalysisResult, PopLocation, ProtocolProfile, ScanReport } from "../../shared/types";
import type { GlobeArc, GlobeNode, GlobeSceneData, MapProjectionMode } from "./globe-canvas";

export type GlobeRouteFilter = "all" | "w365" | "citrix" | "host";

const US_STATE_SHORT: Record<string, string> = {
  alabama: "AL", alaska: "AK", arizona: "AZ", arkansas: "AR", california: "CA",
  colorado: "CO", connecticut: "CT", delaware: "DE", florida: "FL", georgia: "GA",
  hawaii: "HI", idaho: "ID", illinois: "IL", indiana: "IN", iowa: "IA",
  kansas: "KS", kentucky: "KY", louisiana: "LA", maine: "ME", maryland: "MD",
  massachusetts: "MA", michigan: "MI", minnesota: "MN", mississippi: "MS", missouri: "MO",
  montana: "MT", nebraska: "NE", nevada: "NV", "new hampshire": "NH", "new jersey": "NJ",
  "new mexico": "NM", "new york": "NY", "north carolina": "NC", "north dakota": "ND",
  ohio: "OH", oklahoma: "OK", oregon: "OR", pennsylvania: "PA", "rhode island": "RI",
  "south carolina": "SC", "south dakota": "SD", tennessee: "TN", texas: "TX", utah: "UT",
  vermont: "VT", virginia: "VA", washington: "WA", "west virginia": "WV",
  wisconsin: "WI", wyoming: "WY",
};

function formatCompactCity(city: string | null | undefined, region: string | null | undefined, country: string | null | undefined): string {
  const cleanCity = city?.trim() ?? "";
  const regTrim = region?.trim() ?? "";
  const abbr = US_STATE_SHORT[regTrim.toLowerCase()] ?? (regTrim.length === 2 ? regTrim.toUpperCase() : "");
  if (cleanCity && abbr) return `${cleanCity}, ${abbr}`;
  if (cleanCity && country) return `${cleanCity}, ${country}`;
  if (cleanCity) return cleanCity;
  if (abbr) return abbr;
  return country ?? "Your Location";
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function finiteOrNull(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

function formatDistance(km: number | null | undefined): string {
  const n = finiteOrNull(km);
  if (n === null) return "--";
  const mi = kmToMiles(n);
  return `${n.toLocaleString()} km / ${mi.toLocaleString()} mi`;
}

function formatMs(ms: number | null | undefined): string {
  const n = finiteOrNull(ms);
  return n !== null ? `${n} ms` : "--";
}

function confidenceLabel(report: ScanReport | null): { text: string; cls: string } {
  const pops = report?.popRouting;
  if (!pops) return { text: "Standby", cls: "idle" };
  const nodes = [
    pops.azureAfdEdge,
    pops.azureW365Gateway,
    pops.citrixPrimaryPop,
    pops.hostCloudRegion,
  ].filter((n): n is PopLocation => Boolean(n));
  if (nodes.some((n) => n.confidence === "device_verified")) {
    return { text: "Device Verified", cls: "verified" };
  }
  if (nodes.some((n) => n.confidence === "doh_resolved")) {
    return { text: "DoH + Edge Estimated", cls: "estimated" };
  }
  if (nodes.length > 0 || pops.userLocation) {
    return { text: "Edge Estimated", cls: "estimated" };
  }
  return { text: "Standby", cls: "idle" };
}

/**
 * Extracts renderable 3D globe pins and elevated geodesic arcs from the active ScanReport.
 */
export function buildGlobeSceneData(report: ScanReport | null): GlobeSceneData {
  const pops = report?.popRouting;
  if (!pops) {
    return { nodes: [], arcs: [], hasLiveData: false };
  }

  const nodes: GlobeNode[] = [];
  const arcs: GlobeArc[] = [];

  const u = pops.userLocation;
  let userNode: GlobeNode | null = null;
  if (u && u.latitude !== null && u.longitude !== null) {
    const cityLabel = formatCompactCity(u.city, u.region, u.country);
    userNode = {
      id: "user",
      lat: u.latitude,
      lon: u.longitude,
      label: cityLabel,
      shortLabel: cityLabel,
      sub: `Your Approx. Location${u.colo ? ` · CF ${u.colo}` : ""}`,
      color: "#ffffff",
      kind: "user",
    };
    nodes.push(userNode);
  }

  // Prefer Azure AFD Edge for W365 ingress pin if distinct, else W365 Gateway region
  const w365Pop = pops.azureAfdEdge ?? pops.azureW365Gateway ?? null;
  let w365Node: GlobeNode | null = null;
  if (w365Pop && w365Pop.latitude !== null && w365Pop.longitude !== null) {
    const gwNote =
      pops.azureAfdEdge && pops.azureW365Gateway && pops.azureW365Gateway.code !== pops.azureAfdEdge.code
        ? ` → ${pops.azureW365Gateway.code}`
        : "";
    const cityShort = (w365Pop.city ?? w365Pop.code).split(",")[0].trim();
    w365Node = {
      id: "w365",
      lat: w365Pop.latitude,
      lon: w365Pop.longitude,
      label: `${w365Pop.code} · ${w365Pop.city ?? w365Pop.label}`,
      shortLabel: `${w365Pop.code} · ${cityShort}`,
      sub: `Azure / W365${gwNote}${w365Pop.latencyMs ? ` · ${w365Pop.latencyMs} ms` : ""}`,
      color: "#10b981",
      kind: "w365",
    };
    nodes.push(w365Node);
    if (userNode) {
      arcs.push({
        id: "arc-w365",
        routeGroup: "w365",
        from: userNode,
        to: w365Node,
        color: "#10b981",
        glow: "rgba(16, 185, 129, 0.55)",
      });
    }
  }

  // When AFD Edge and W365 Gateway region are in different cities, draw the Azure backbone leg too
  const w365GwPop = pops.azureW365Gateway ?? null;
  let w365GwNode: GlobeNode | null = null;
  if (
    w365Node &&
    pops.azureAfdEdge &&
    w365GwPop &&
    w365GwPop.latitude !== null &&
    w365GwPop.longitude !== null &&
    Math.hypot(w365GwPop.latitude - w365Node.lat, w365GwPop.longitude - w365Node.lon) > 2.2
  ) {
    const gwCityShort = (w365GwPop.city ?? w365GwPop.code).split(",")[0].trim();
    w365GwNode = {
      id: "w365-gw",
      lat: w365GwPop.latitude,
      lon: w365GwPop.longitude,
      label: `${w365GwPop.code} · ${w365GwPop.city ?? w365GwPop.label}`,
      shortLabel: `Azure ${w365GwPop.code} (${gwCityShort})`,
      sub: `W365 Gateway Service Region`,
      color: "#34d399",
      kind: "w365",
    };
    nodes.push(w365GwNode);
    arcs.push({
      id: "arc-w365-backbone",
      routeGroup: "w365",
      from: w365Node,
      to: w365GwNode,
      color: "#34d399",
      glow: "rgba(52, 211, 153, 0.4)",
      dashed: true,
    });
  }

  const ctxPop = pops.citrixPrimaryPop ?? pops.citrixContinuityPop ?? null;
  let ctxNode: GlobeNode | null = null;
  if (ctxPop && ctxPop.latitude !== null && ctxPop.longitude !== null) {
    const ctxCity = ctxPop.city ?? ctxPop.code;
    ctxNode = {
      id: "citrix",
      lat: ctxPop.latitude,
      lon: ctxPop.longitude,
      label: `${ctxCity} · Citrix`,
      shortLabel: `${ctxCity.split(",")[0]} · ${ctxPop.cloudVendor ?? "Citrix"}`,
      sub: `${ctxPop.cloudVendor ?? "Cloud"} ${ctxPop.region ?? ctxPop.code}${ctxPop.latencyMs ? ` · ${ctxPop.latencyMs} ms` : ""}`,
      color: "#38bdf8",
      kind: "citrix",
    };
    nodes.push(ctxNode);
    if (userNode) {
      arcs.push({
        id: "arc-citrix",
        routeGroup: "citrix",
        from: userNode,
        to: ctxNode,
        color: "#38bdf8",
        glow: "rgba(56, 189, 248, 0.55)",
      });
    }
  }

  // 3rd-hop Cloud PC / VDA Host Region (from -HostMode)
  const hostPop = pops.hostCloudRegion ?? null;
  if (hostPop && hostPop.latitude !== null && hostPop.longitude !== null) {
    const hostNode: GlobeNode = {
      id: "host",
      lat: hostPop.latitude,
      lon: hostPop.longitude,
      label: `${hostPop.code} · Cloud PC / VDA`,
      shortLabel: `${hostPop.code} · Host`,
      sub: `${hostPop.label} (3rd Hop)`,
      color: "#f59e0b",
      kind: "host",
    };
    nodes.push(hostNode);
    const anchor = w365GwNode ?? w365Node ?? ctxNode ?? userNode;
    if (anchor) {
      arcs.push({
        id: "arc-host",
        routeGroup: "host",
        from: anchor,
        to: hostNode,
        color: "#f59e0b",
        glow: "rgba(245, 158, 11, 0.55)",
      });
    }
  }

  return {
    nodes,
    arcs,
    hasLiveData: nodes.length > 0,
  };
}

function renderEfficiencyCol(
  title: string,
  accentHex: string,
  barSoftVar: string,
  eff: FiberEfficiencyResult | null,
  emptyHint: string,
): string {
  if (!eff) {
    return `
      <div class="eff-col">
        <div class="eff-head">
          <span class="eff-title">
            <span class="eff-dot" style="background:${accentHex};"></span>
            ${escapeHtml(title)}
          </span>
          <span class="eff-badge idle">Pending</span>
        </div>
        <div class="eff-empty">${escapeHtml(emptyHint)}</div>
      </div>
    `;
  }

  const badgeCls =
    eff.verdict === "optimal"
      ? "optimal"
      : eff.verdict === "normal"
        ? "normal"
        : "detour";
  const maxBar = Math.max(eff.measuredRttMs, eff.fiberFloorMs * 1.4, 25);
  const floorPct = Math.max(8, Math.min(92, Math.round((eff.fiberFloorMs / maxBar) * 100)));
  const totalPct = Math.max(floorPct, Math.min(100, Math.round((eff.measuredRttMs / maxBar) * 100)));
  const overheadPct = Math.max(0, totalPct - floorPct);

  return `
    <div class="eff-col">
      <div class="eff-head">
        <span class="eff-title">
          <span class="eff-dot" style="background:${accentHex};"></span>
          ${escapeHtml(title)}
        </span>
        <span class="eff-badge ${badgeCls}" title="${escapeHtml(eff.explanation)}">${escapeHtml(eff.badgeLabel)}</span>
      </div>
      <div class="eff-metrics">
        <div>
          <div class="eff-stat-label">Great-Circle</div>
          <div class="eff-stat-val mono">${escapeHtml(formatDistance(eff.distanceKm))}</div>
        </div>
        <div>
          <div class="eff-stat-label">Fiber Floor</div>
          <div class="eff-stat-val mono">${escapeHtml(`${eff.fiberFloorMs} ms`)}</div>
        </div>
        <div>
          <div class="eff-stat-label">Measured RTT</div>
          <div class="eff-stat-val mono">${escapeHtml(`${eff.measuredRttMs} ms`)}</div>
        </div>
      </div>
      <div class="eff-bar-track" role="img" aria-label="Fiber floor ${eff.fiberFloorMs} ms vs measured ${eff.measuredRttMs} ms">
        <div class="eff-bar-floor" style="width:${floorPct}%; background:${accentHex};"></div>
        ${
          overheadPct > 0
            ? `<div class="eff-bar-overhead" style="width:${overheadPct}%; background:${barSoftVar};"></div>`
            : ""
        }
      </div>
      <div class="eff-caption">${escapeHtml(eff.explanation)}</div>
    </div>
  `;
}

export function renderPopGlobePanel(
  report: ScanReport | null,
  analysis: AnalysisResult | null,
  routeFilter: GlobeRouteFilter,
  activeFocusNode: string | null,
  projectionMode: MapProjectionMode = "globe",
  activeProfile: ProtocolProfile = "citrix",
): string {
  const effectiveProfile: ProtocolProfile = report?.context.profile ?? activeProfile;
  const pops = report?.popRouting ?? null;
  const conf = confidenceLabel(report);
  const isSat = Boolean(analysis?.isSatelliteOrAviation);

  const u = pops?.userLocation ?? null;
  const userLocText = u
    ? [u.city, u.region, u.country].filter(Boolean).join(", ") || "Approximate Edge Region"
    : "Run Connection Check to locate";
  const userIspText = u?.isp ?? report?.edge?.asOrganization ?? "ISP pending";
  const edgeColoText =
    u?.colo ?? report?.edge?.colo
      ? `${u?.colo ?? report?.edge?.colo}${report?.speed?.edgeRttMs ? ` · ${report.speed.edgeRttMs} ms` : ""}`
      : "--";

  const w365Afd = pops?.azureAfdEdge ?? null;
  const w365Gw = pops?.azureW365Gateway ?? null;
  const w365Primary = w365Afd ?? w365Gw;
  const w365Sub =
    w365Afd && w365Gw && w365Afd.code !== w365Gw.code
      ? `AFD Edge ${w365Afd.code} (${w365Afd.city ?? w365Afd.code}) → ${w365Gw.label}`
      : w365Primary
        ? w365Primary.label
        : "Not discovered yet (Windows 365 / Azure Front Door)";

  const ctxPop = pops?.citrixPrimaryPop ?? pops?.citrixContinuityPop ?? null;
  const ctxScPop = pops?.citrixContinuityPop ?? null;
  const ctxVendorBadge = ctxPop?.cloudVendor ? ctxPop.cloudVendor.toUpperCase() : "CITRIX";
  const ctxSub = ctxPop
    ? `${ctxPop.label}${ctxPop.sourceHost ? ` · ${ctxPop.sourceHost}` : ""}`
    : "Not discovered yet (global.g.nssvc.net CNAME)";

  const hostPop = pops?.hostCloudRegion ?? null;

  const showW365 = effectiveProfile === "all" || effectiveProfile === "w365" || Boolean(w365Primary);
  const showCitrix = effectiveProfile === "all" || effectiveProfile === "citrix" || Boolean(ctxPop);
  const routeGroupCount = (showW365 ? 1 : 0) + (showCitrix ? 1 : 0) + (hostPop ? 1 : 0);
  const efficiencyColCount = (showW365 ? 1 : 0) + (showCitrix ? 1 : 0);

  const subtitleText =
    showW365 && showCitrix
      ? "Interactive 3D globe mapping your approximate IP location to active Azure Front Door / W365 and Citrix Gateway PoPs. Drag to rotate."
      : showW365
        ? "Interactive 3D globe mapping your approximate IP location to your active Azure Front Door / Windows 365 Gateway PoP. Drag to rotate."
        : "Interactive 3D globe mapping your approximate IP location to your active Citrix Gateway Service PoP. Drag to rotate.";

  const w365Eff =
    w365Primary && w365Primary.distanceKm !== null && w365Primary.distanceKm !== undefined && w365Primary.latencyMs
      ? computeFiberEfficiency(w365Primary.distanceKm, w365Primary.latencyMs, isSat)
      : null;

  const ctxEff =
    ctxPop && ctxPop.distanceKm !== null && ctxPop.distanceKm !== undefined && ctxPop.latencyMs
      ? computeFiberEfficiency(ctxPop.distanceKm, ctxPop.latencyMs, isSat)
      : null;

  return `
    <section class="visual-panel pop-globe-panel" aria-label="Global PoP Route and Interactive 3D Globe">
      <div class="globe-header">
        <div>
          <h2 class="visual-panel-title">Global PoP Route &amp; Distance</h2>
          <p class="visual-panel-sub">
            ${escapeHtml(subtitleText)}
          </p>
        </div>

        <div class="globe-controls">
          <span class="pop-conf-pill ${conf.cls}">
            <span class="status-dot ${conf.cls === "verified" ? "pass" : conf.cls === "estimated" ? "info" : ""}"></span>
            ${escapeHtml(conf.text)}
          </span>

          ${
            routeGroupCount > 1
              ? `<div class="route-chips" role="tablist" aria-label="Filter PoP routes on globe">
                  <button type="button" class="route-chip ${routeFilter === "all" ? "active" : ""}" data-globe-route="all" role="tab" aria-selected="${routeFilter === "all"}">All Routes</button>
                  ${
                    showW365
                      ? `<button type="button" class="route-chip ${routeFilter === "w365" ? "active" : ""}" data-globe-route="w365" role="tab" aria-selected="${routeFilter === "w365"}">
                          <span class="route-swatch" style="background:#10b981;"></span>W365 / Azure
                        </button>`
                      : ""
                  }
                  ${
                    showCitrix
                      ? `<button type="button" class="route-chip ${routeFilter === "citrix" ? "active" : ""}" data-globe-route="citrix" role="tab" aria-selected="${routeFilter === "citrix"}">
                          <span class="route-swatch" style="background:#3b82f6;"></span>Citrix Gateway
                        </button>`
                      : ""
                  }
                  ${
                    hostPop
                      ? `<button type="button" class="route-chip ${routeFilter === "host" ? "active" : ""}" data-globe-route="host" role="tab" aria-selected="${routeFilter === "host"}">
                          <span class="route-swatch" style="background:#f59e0b;"></span>+ Cloud PC Host
                        </button>`
                      : ""
                  }
                </div>`
              : ""
          }
        </div>
      </div>

      <div class="globe-split">
        <div class="globe-viewport" id="globe-viewport" role="img" aria-label="Interactive 3D globe displaying network paths from your location to Cloud PC PoPs">
          <canvas id="globe-canvas"></canvas>

          <div class="globe-zoom-controls" aria-label="Globe camera controls">
            <button type="button" class="zoom-btn zoom-mode-btn mono" id="btn-globe-mode" title="Switch between 3D Globe and 2D Flat Map" aria-label="Toggle 3D Globe or 2D Map">
              ${projectionMode === "globe" ? "2D" : "3D"}
            </button>
            <button type="button" class="zoom-btn" id="btn-globe-zoom-in" title="Zoom in" aria-label="Zoom in">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>
            </button>
            <button type="button" class="zoom-btn" id="btn-globe-zoom-out" title="Zoom out" aria-label="Zoom out">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="5" y1="12" x2="19" y2="12"/></svg>
            </button>
            <button type="button" class="zoom-btn" id="btn-globe-reset" title="Refit route view" aria-label="Refit route view">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="1 4 1 10 7 10"/><path d="M3.51 15a9 9 0 1 0 2.13-9.36L1 10"/></svg>
            </button>
          </div>

          <div class="globe-hud" id="globe-hud" style="opacity:0;">
            <div class="globe-tooltip-title">
              <span class="legend-dot" id="globe-hud-dot" style="background:#10b981;"></span>
              <span id="globe-hud-title"></span>
            </div>
            <div class="globe-tooltip-sub" id="globe-hud-sub"></div>
          </div>

          <div class="globe-legend">
            ${showW365 ? `<span class="legend-item"><span class="legend-dot" style="background:#10b981;"></span>W365 / Azure</span>` : ""}
            ${showCitrix ? `<span class="legend-item"><span class="legend-dot" style="background:#38bdf8;"></span>Citrix Gateway</span>` : ""}
            ${
              hostPop
                ? `<span class="legend-item"><span class="legend-dot" style="background:#f59e0b;"></span>Cloud PC / VDA</span>`
                : ""
            }
          </div>
        </div>

        <div class="pop-stack">
          <button type="button" class="pop-card ${activeFocusNode === "user" ? "active" : ""}" data-globe-focus="user">
            <div class="pop-card-head">
              <span class="pop-card-title">Your Approx. Location</span>
              <span class="pop-badge you">YOU</span>
            </div>
            <div class="pop-card-sub">${escapeHtml(userLocText)} &middot; ${escapeHtml(userIspText)}</div>
            <div class="pop-rows">
              <div class="pop-row">
                <span class="pop-row-key">Cloudflare Edge Colo</span>
                <span class="pop-row-val mono">${escapeHtml(edgeColoText)}</span>
              </div>
            </div>
          </button>

          ${
            showW365
              ? `<button type="button" class="pop-card ${activeFocusNode === "w365" ? "active" : ""}" data-globe-focus="w365">
                  <div class="pop-card-head">
                    <span class="pop-card-title">Windows 365 / Azure PoP</span>
                    <span class="pop-badge azure">${escapeHtml(w365Afd?.code ?? w365Gw?.code ?? "AZURE")}</span>
                  </div>
                  <div class="pop-card-sub">${escapeHtml(w365Sub)}</div>
                  <div class="pop-rows">
                    <div class="pop-row">
                      <span class="pop-row-key">Measured RTT</span>
                      <span class="pop-row-val mono">${escapeHtml(formatMs(w365Primary?.latencyMs))}</span>
                    </div>
                    <div class="pop-row">
                      <span class="pop-row-key">Great-Circle Distance</span>
                      <span class="pop-row-val mono">${escapeHtml(formatDistance(w365Primary?.distanceKm))}</span>
                    </div>
                  </div>
                </button>`
              : ""
          }

          ${
            showCitrix
              ? `<button type="button" class="pop-card ${activeFocusNode === "citrix" ? "active" : ""}" data-globe-focus="citrix">
                  <div class="pop-card-head">
                    <span class="pop-card-title">Citrix Gateway Service PoP</span>
                    <span class="pop-badge citrix">${escapeHtml(ctxVendorBadge)}</span>
                  </div>
                  <div class="pop-card-sub">${escapeHtml(ctxSub)}</div>
                  <div class="pop-rows">
                    <div class="pop-row">
                      <span class="pop-row-key">Measured RTT</span>
                      <span class="pop-row-val mono">${escapeHtml(formatMs(ctxPop?.latencyMs))}</span>
                    </div>
                    <div class="pop-row">
                      <span class="pop-row-key">Great-Circle Distance</span>
                      <span class="pop-row-val mono">${escapeHtml(formatDistance(ctxPop?.distanceKm))}</span>
                    </div>
                    ${
                      ctxScPop && ctxScPop.code !== ctxPop?.code
                        ? `<div class="pop-row">
                            <span class="pop-row-key">Service Continuity PoP</span>
                            <span class="pop-row-val mono">${escapeHtml(ctxScPop.city ?? ctxScPop.code)}</span>
                          </div>`
                        : ""
                    }
                  </div>
                </button>`
              : ""
          }

          ${
            hostPop
              ? `<button type="button" class="pop-card ${activeFocusNode === "host" ? "active" : ""}" data-globe-focus="host">
                  <div class="pop-card-head">
                    <span class="pop-card-title">Cloud PC / VDA Host Region</span>
                    <span class="pop-badge host">3RD HOP</span>
                  </div>
                  <div class="pop-card-sub">${escapeHtml(hostPop.label)}</div>
                  <div class="pop-rows">
                    <div class="pop-row">
                      <span class="pop-row-key">PoP &rarr; Host Hop</span>
                      <span class="pop-row-val mono">${escapeHtml(formatDistance(hostPop.distanceKm))}</span>
                    </div>
                    <div class="pop-row">
                      <span class="pop-row-key">Host Outbound RTT</span>
                      <span class="pop-row-val mono">${escapeHtml(formatMs(hostPop.latencyMs))}</span>
                    </div>
                  </div>
                </button>`
              : `<div class="pop-card pop-card-upsell">
                  <div class="pop-card-head">
                    <span class="pop-card-title">Cloud PC / VDA 3rd Hop</span>
                    <span class="pop-badge host-idle">-HostMode</span>
                  </div>
                  <div class="pop-card-sub" style="margin-bottom:0;">
                    Run the Cloud PC / VDA Host tab with your 15-min token to plot your VM's Azure region as the 3rd hop on the globe.
                  </div>
                </div>`
          }
        </div>
      </div>

      <div class="efficiency-ribbon${efficiencyColCount <= 1 ? " single-col" : ""}" aria-label="Speed-of-Light vs Measured RTT Efficiency Meter">
        ${
          showW365
            ? renderEfficiencyCol(
                "Speed-of-Light Efficiency — Azure W365",
                "#10b981",
                "var(--accent-border)",
                w365Eff,
                "Run a check to compare physical fiber speed-of-light RTT vs measured W365 latency.",
              )
            : ""
        }
        ${
          showCitrix
            ? renderEfficiencyCol(
                "Speed-of-Light Efficiency — Citrix Gateway",
                "#3b82f6",
                "var(--info-soft)",
                ctxEff,
                "Run a check to compare physical fiber speed-of-light RTT vs measured Citrix PoP latency.",
              )
            : ""
        }
      </div>
    </section>
  `;
}

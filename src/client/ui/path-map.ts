import type { AnalysisResult, ProtocolProfile, ScanReport } from "../../shared/types";
import { hasDeepLocalData } from "./deep-scan-panel";

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function finiteOrNull(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

const SAFE_STATUS_CLASSES = new Set(["ready", "degraded", "blocked", "not_tested", "running", "idle"]);

function safeStatusClass(status: unknown): string {
  return typeof status === "string" && SAFE_STATUS_CLASSES.has(status) ? status : "";
}

function formatNatShort(nat: string | undefined): string {
  if (nat === "endpoint_independent") return "Full Cone / UDP";
  if (nat === "symmetric") return "Symmetric NAT";
  if (nat === "blocked") return "UDP Blocked";
  return "Pending";
}

function renderScoreRingSvg(scoreNum: number | null, verdict: string): string {
  const radius = 16;
  const circumference = 2 * Math.PI * radius; // ~100.53
  const pct = scoreNum !== null ? Math.max(0, Math.min(100, scoreNum)) / 100 : 0;
  const offset = +(circumference * (1 - pct)).toFixed(2);
  const ringCls =
    scoreNum === null
      ? "idle"
      : verdict === "ready"
        ? "ready"
        : verdict === "blocked"
          ? "blocked"
          : "degraded";

  const centerGlyph =
    ringCls === "ready"
      ? `<polyline class="ring-glyph" points="14.5 20.5 18.2 24 25.5 16.5" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"></polyline>`
      : ringCls === "degraded"
        ? `<path class="ring-glyph" d="M20 14.5v6.5M20 25h.01" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"></path>`
        : ringCls === "blocked"
          ? `<path class="ring-glyph" d="M16 16l8 8M24 16l-8 8" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"></path>`
          : "";

  return `
    <svg class="readiness-ring ${ringCls}" viewBox="0 0 40 40" fill="none" aria-hidden="true">
      <circle class="ring-track" cx="20" cy="20" r="${radius}" stroke-width="3"></circle>
      <circle class="ring-progress" cx="20" cy="20" r="${radius}" stroke-width="3" stroke-linecap="round"
        stroke-dasharray="${circumference.toFixed(2)}" stroke-dashoffset="${offset}"
        transform="rotate(-90 20 20)"></circle>
      ${centerGlyph}
    </svg>
  `;
}

interface MetricCellSpec {
  label: string;
  valueHtml: string;
  compactText?: boolean;
}

function buildMetricsCells(
  report: ScanReport | null,
  analysis: AnalysisResult | null,
  effectiveProfile: ProtocolProfile,
): MetricCellSpec[] {
  const scoreNum = finiteOrNull(analysis?.overallScore);
  const verdictCls = safeStatusClass(analysis?.overallVerdict);
  const scoreText = scoreNum !== null ? `${scoreNum}` : "--";

  const scoreCell: MetricCellSpec = {
    label: "Readiness Score",
    valueHtml: `
      <div class="metric-score-row">
        ${renderScoreRingSvg(scoreNum, verdictCls)}
        <div class="metric-value ${verdictCls}">${escapeHtml(scoreText)}<span class="metric-unit">/100</span></div>
      </div>
    `,
  };

  const isScriptOnly = hasDeepLocalData(report) && !report?.speed;

  if (isScriptOnly && report) {
    const w365Udp = report.checks.find((c) => c.id === "L-W365-SHORTPATH-UDP");
    const ctxEdt =
      report.checks.find(
        (c) => (c.id === "L-CTX-EDT-UDP443" || c.id === "L-CTX-EDT-SC-UDP443") && c.status === "pass",
      ) ??
      report.checks.find(
        (c) => c.id === "L-CTX-EDT-UDP443" || c.id === "L-CTX-EDT-SC-UDP443",
      );
    const gwMs = finiteOrNull(report.localClient?.gatewayRttMs);
    const mtu = finiteOrNull(report.localClient?.pathMtu);
    const directTls = report.checks.filter((c) => !c.hostOnly && c.tlsInspection === "direct").length;
    const inspectedTls = report.checks.filter((c) => !c.hostOnly && c.tlsInspection === "inspected").length;

    let cell2: MetricCellSpec;
    if (w365Udp) {
      const ms = finiteOrNull(w365Udp.latencyMs);
      cell2 = {
        label: "W365 UDP 3478",
        valueHtml:
          w365Udp.status === "pass" && ms !== null
            ? `<div class="metric-value ready">${escapeHtml(String(ms))} <span class="metric-unit">ms</span></div>`
            : `<div class="metric-value degraded" style="font-size:16px;">${w365Udp.status === "pass" ? "Direct UDP" : "TCP Fallback"}</div>`,
      };
    } else if (gwMs !== null) {
      cell2 = {
        label: "Gateway RTT",
        valueHtml: `<div class="metric-value">${escapeHtml(String(gwMs))} <span class="metric-unit">ms</span></div>`,
      };
    } else {
      cell2 = {
        label: "Checks Passed",
        valueHtml: `<div class="metric-value ready">${escapeHtml(String(analysis?.counts.pass ?? 0))}<span class="metric-unit">/${escapeHtml(String(report.checks.filter((c) => !c.hostOnly).length))}</span></div>`,
      };
    }

    let cell3: MetricCellSpec;
    if (ctxEdt) {
      const ms = finiteOrNull(ctxEdt.latencyMs);
      cell3 = {
        label: "Citrix EDT UDP 443",
        valueHtml:
          ctxEdt.status === "pass" && ms !== null
            ? `<div class="metric-value ready">${escapeHtml(String(ms))} <span class="metric-unit">ms</span></div>`
            : `<div class="metric-value degraded" style="font-size:16px;">${ctxEdt.status === "pass" ? "EDT Ready" : "TCP Fallback"}</div>`,
      };
    } else if (mtu !== null) {
      cell3 = {
        label: "Path MTU",
        valueHtml: `<div class="metric-value">${escapeHtml(String(mtu))} <span class="metric-unit">B</span></div>`,
      };
    } else {
      cell3 = {
        label: "TLS Path",
        valueHtml:
          inspectedTls > 0
            ? `<div class="metric-value blocked" style="font-size:16px;">TLS Inspected</div>`
            : `<div class="metric-value ready" style="font-size:16px;">${directTls > 0 ? "Direct TLS" : "Verified"}</div>`,
      };
    }

    let cell4: MetricCellSpec;
    if (report.webrtc && report.webrtc.natType !== "unknown") {
      cell4 = {
        label: "NAT Type",
        valueHtml: `<div class="metric-value" style="font-size:16px;">${escapeHtml(formatNatShort(report.webrtc.natType))}</div>`,
      };
    } else if (inspectedTls > 0 || directTls > 0) {
      cell4 = {
        label: "TLS Inspection",
        valueHtml:
          inspectedTls > 0
            ? `<div class="metric-value blocked" style="font-size:16px;">MITM Detected</div>`
            : `<div class="metric-value ready" style="font-size:16px;">Direct (${directTls})</div>`,
      };
    } else if (mtu !== null) {
      cell4 = {
        label: "Path MTU",
        valueHtml: `<div class="metric-value">${escapeHtml(String(mtu))} <span class="metric-unit">B</span></div>`,
      };
    } else {
      cell4 = {
        label: "NAT Type",
        valueHtml: `<div class="metric-value" style="font-size:16px;">${escapeHtml(formatNatShort(report.webrtc?.natType))}</div>`,
      };
    }

    return [scoreCell, cell2, cell3, cell4];
  }

  const rttNum = finiteOrNull(report?.speed?.edgeRttMs);
  const bwNum = finiteOrNull(report?.speed?.downloadMbps);
  const jitterNum = finiteOrNull(report?.speed?.jitterMs);
  const rttText = rttNum !== null ? `${rttNum}` : "--";
  const bwText = bwNum !== null ? `${bwNum}` : "--";
  const jitterText = jitterNum !== null ? `${jitterNum}` : "--";
  const natText = formatNatShort(report?.webrtc?.natType);

  const fourthCell: MetricCellSpec =
    effectiveProfile === "w365" && !report?.webrtc
      ? {
          label: "Jitter",
          valueHtml: `<div class="metric-value">${escapeHtml(jitterText)} <span class="metric-unit">ms</span></div>`,
        }
      : {
          label: "NAT Type",
          valueHtml: `<div class="metric-value" style="font-size:16px;">${escapeHtml(natText)}</div>`,
        };

  return [
    scoreCell,
    {
      label: "Edge RTT",
      valueHtml: `<div class="metric-value">${escapeHtml(rttText)} <span class="metric-unit">ms</span></div>`,
    },
    {
      label: "Download Speed",
      valueHtml: `<div class="metric-value">${escapeHtml(bwText)} <span class="metric-unit">Mbps</span></div>`,
    },
    fourthCell,
  ];
}

export function renderVerdictAndSchematic(
  report: ScanReport | null,
  analysis: AnalysisResult | null,
  isRunning: boolean,
  activeProfile: ProtocolProfile = "citrix",
  opts?: { isExportingBundle?: boolean },
): string {
  const effectiveProfile: ProtocolProfile = report?.context.profile ?? activeProfile;
  const hasW365Checks = Boolean(report?.checks.some((c) => !c.hostOnly && c.category === "w365_native"));
  const hasCitrixChecks = Boolean(
    report?.checks.some(
      (c) =>
        !c.hostOnly &&
        (c.category === "citrix_gateway" ||
          c.category === "citrix_hdx_direct" ||
          c.category === "citrix_custom"),
    ),
  );
  const showW365 = effectiveProfile === "all" || effectiveProfile === "w365" || hasW365Checks;
  const showCitrix = effectiveProfile === "all" || effectiveProfile === "citrix" || hasCitrixChecks;
  const isDualLane = showW365 && showCitrix;

  const pathMtuNum = finiteOrNull(report?.localClient?.pathMtu);
  const deepPresent = hasDeepLocalData(report);

  const dotClass = isRunning
    ? "running"
    : analysis
      ? safeStatusClass(analysis.overallVerdict)
      : "";

  const headline = isRunning
    ? "Running client-side connectivity checks..."
    : analysis
      ? analysis.headline
      : effectiveProfile === "w365"
        ? "Ready to verify your Windows 365 Native path"
        : effectiveProfile === "citrix"
          ? "Ready to verify your Citrix Gateway & HDX path"
          : "Ready to verify your Cloud PC connection";

  const w365Status = safeStatusClass(analysis?.w365Verdict.status) || "not_tested";
  const ctxStatus = safeStatusClass(analysis?.citrixVerdict.status) || "not_tested";
  const customStatus = safeStatusClass(analysis?.customNetScalerVerdict?.status) || "not_tested";

  const w365Check =
    report?.checks.find((c) => c.id === "L-W365-SHORTPATH-UDP" && c.status === "pass") ??
    report?.checks.find(
      (c) => c.id === "L-W365-SHORTPATH-UDP" || c.id === "B-W365-GATEWAY" || c.id === "B-W365-RDWEB",
    );
  const ctxCheck =
    report?.checks.find(
      (c) => (c.id === "L-CTX-EDT-UDP443" || c.id === "L-CTX-EDT-SC-UDP443") && c.status === "pass",
    ) ??
    report?.checks.find(
      (c) =>
        c.id === "L-CTX-EDT-UDP443" ||
        c.id === "L-CTX-EDT-SC-UDP443" ||
        c.id === "B-CTX-POP-GLOBAL" ||
        c.id === "B-CTX-HDX-STUN",
    );

  const localGwMs = finiteOrNull(report?.localClient?.gatewayRttMs);
  const vpnLabel =
    report?.localClient?.vpnOrSwgDetected && report.localClient.vpnOrSwgDetected.length > 0
      ? report.localClient.vpnOrSwgDetected.join(", ")
      : localGwMs !== null && pathMtuNum !== null
        ? `GW ${localGwMs} ms · MTU ${pathMtuNum}`
        : localGwMs !== null
          ? `Gateway ${localGwMs} ms`
          : pathMtuNum !== null
            ? `MTU ${pathMtuNum} B`
            : "Browser / Local NIC";

  const ispLabel = report?.edge
    ? `${report.edge.colo ?? "Edge"} · ${report.edge.asOrganization ?? "ISP"}`
    : deepPresent
      ? "Direct Local Probes"
      : "Cloudflare Edge";

  const w365Lat = finiteOrNull(w365Check?.latencyMs);
  const ctxLat = finiteOrNull(ctxCheck?.latencyMs);
  const w365MsLabel = w365Lat !== null ? `${w365Lat} ms` : isRunning ? "..." : "Standby";
  const ctxMsLabel = ctxLat !== null ? `${ctxLat} ms` : isRunning ? "..." : "Standby";

  const w365PopBadge =
    report?.popRouting?.azureAfdEdge?.code || report?.popRouting?.azureW365Gateway?.code
      ? `PoP ${[report.popRouting.azureAfdEdge?.code, report.popRouting.azureW365Gateway?.code]
          .filter((v, idx, arr) => Boolean(v) && arr.indexOf(v) === idx)
          .join(" → ")}`
      : null;

  const ctxPopBadge = report?.popRouting?.citrixPrimaryPop
    ? `PoP ${report.popRouting.citrixPrimaryPop.city ?? report.popRouting.citrixPrimaryPop.code}`
    : null;

  const w365TlsNote = report?.checks.some((c) => c.category === "w365_native" && c.tlsInspection === "inspected")
    ? "TLS Inspected"
    : report?.checks.some((c) => c.category === "w365_native" && c.tlsInspection === "direct")
      ? "Direct Uninspected TLS"
      : "TCP 443 / UDP 3478";

  const ctxTlsNote = report?.checks.some(
    (c) => (c.category === "citrix_gateway" || c.category === "citrix_custom") && c.tlsInspection === "inspected",
  )
    ? "TLS Inspected"
    : analysis?.citrixVerdict.transportLabel ?? "TCP+UDP 443 EDT / STUN";

  const provenanceHtml =
    analysis && !isRunning
      ? `<p class="verdict-provenance">
          <strong class="${deepPresent ? "deep" : ""}">${deepPresent ? "Deep Local Verified" : "Browser Scan"}</strong>
          &middot; ${analysis.counts.pass} passed
          &middot; ${analysis.counts.warn} warning${analysis.counts.warn === 1 ? "" : "s"}${
            analysis.counts.fail > 0 ? ` &middot; ${analysis.counts.fail} blocked` : ""
          }
        </p>`
      : "";

  const metricCells = buildMetricsCells(report, analysis, effectiveProfile);
  const schematicTitle = isDualLane
    ? "Dual-Lane Transport Schematic (click any lane to filter checks)"
    : showW365
      ? "Windows 365 Native Transport Schematic (click any hop to filter checks)"
      : "Citrix Gateway Transport Schematic (click any hop to filter checks)";

  const isExporting = Boolean(opts?.isExportingBundle);
  const canExport = Boolean(report && analysis && !isRunning);

  return `
    <section class="verdict-sheet" data-tour-target="verdict" aria-label="Readiness summary and connection schematic">
      <div class="verdict-top">
        <div class="verdict-summary">
          <div class="verdict-title-bar">
            <div class="verdict-title-row">
              <span class="status-dot ${dotClass}"></span>
              <h2 class="verdict-headline">${escapeHtml(headline)}</h2>
            </div>
            ${
              canExport
                ? `<button type="button" class="btn btn-secondary btn-sm verdict-export-btn" id="btn-verdict-export-bundle" data-export-bundle ${isExporting ? "disabled" : ""} title="Download a ZIP containing a print-ready PDF report plus verbose JSON and Markdown for AI agents">
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
                      <polyline points="7 10 12 15 17 10"/>
                      <line x1="12" y1="15" x2="12" y2="3"/>
                    </svg>
                    <span>${isExporting ? "Exporting..." : "Export ZIP"}</span>
                  </button>`
                : ""
            }
          </div>
          ${provenanceHtml}
          <div class="verdict-badges">
            ${
              showCitrix
                ? `<span class="proto-pill ${ctxStatus}">
                    <span class="status-dot ${ctxStatus}"></span>
                    Citrix Rendezvous &amp; HDX: ${escapeHtml(analysis ? analysis.citrixVerdict.transportLabel : "Not run yet")}
                  </span>`
                : ""
            }
            ${
              showW365
                ? `<span class="proto-pill ${w365Status}">
                    <span class="status-dot ${w365Status}"></span>
                    Windows 365 Native: ${escapeHtml(analysis ? analysis.w365Verdict.transportLabel : "Not run yet")}
                  </span>`
                : ""
            }
            ${
              analysis?.customNetScalerVerdict
                ? `<span class="proto-pill ${customStatus}">
                    <span class="status-dot ${customStatus}"></span>
                    Custom Citrix Target: ${escapeHtml(analysis.customNetScalerVerdict.transportLabel)}
                  </span>`
                : ""
            }
          </div>
        </div>

        <div class="metrics-strip">
          ${metricCells
            .map(
              (cell) => `
              <div class="metric-cell">
                <span class="metric-label">${escapeHtml(cell.label)}</span>
                ${cell.valueHtml}
              </div>
            `,
            )
            .join("")}
        </div>
      </div>

      <div class="schematic-wrap">
        <div class="schematic-header">
          <span>${escapeHtml(schematicTitle)}</span>
          <span class="mono">${pathMtuNum !== null ? `MTU ${escapeHtml(String(pathMtuNum))} · ` : ""}${escapeHtml(report?.edge?.tlsVersion ?? "TLS 1.3")}</span>
        </div>

        <div class="schematic-diagram">
          <button type="button" class="hop-node" data-jump-filter="all">
            <div class="hop-title"><span class="status-dot ${report ? "pass" : ""}"></span>This Device</div>
            <div class="hop-sub">${escapeHtml(report?.localClient?.osName ?? "Web Client")}</div>
          </button>

          <div class="hop-connector" aria-hidden="true"></div>

          <button type="button" class="hop-node" data-jump-filter="all">
            <div class="hop-title"><span class="status-dot ${report ? "pass" : ""}"></span>Local Net / VPN</div>
            <div class="hop-sub">${escapeHtml(vpnLabel)}</div>
          </button>

          <div class="hop-connector" aria-hidden="true"></div>

          <button type="button" class="hop-node" data-jump-filter="all">
            <div class="hop-title"><span class="status-dot ${report?.edge || deepPresent ? "pass" : ""}"></span>Internet Edge</div>
            <div class="hop-sub">${escapeHtml(ispLabel)}</div>
          </button>

          ${
            isDualLane
              ? `<div class="branch-connector" aria-hidden="true">
                  <svg viewBox="0 0 36 92" preserveAspectRatio="none">
                    <path d="M 0 46 L 18 46 L 18 22 L 36 22" fill="none" stroke="var(--border-strong)" stroke-width="1.2" />
                    <path d="M 18 46 L 18 70 L 36 70" fill="none" stroke="var(--border-strong)" stroke-width="1.2" />
                  </svg>
                </div>`
              : `<div class="hop-connector" aria-hidden="true"></div>`
          }

          <div class="dual-lanes">
            ${
              showW365
                ? `<button type="button" class="lane-card" data-jump-filter="w365">
                    <div class="lane-left">
                      <span class="status-dot ${w365Status === "not_tested" ? "" : w365Status}" style="margin-top:4px;"></span>
                      <div>
                        <div class="lane-name">Windows 365 Direct Stream</div>
                        <div class="lane-meta">${w365PopBadge ? `${escapeHtml(w365PopBadge)} · ` : ""}TCP 443 / UDP 3478 Shortpath · ${escapeHtml(w365TlsNote)}</div>
                      </div>
                    </div>
                    <span class="lane-badge ${w365Status === "not_tested" ? "idle" : w365Status}">${escapeHtml(w365MsLabel)}</span>
                  </button>`
                : ""
            }

            ${
              showCitrix
                ? `<button type="button" class="lane-card" data-jump-filter="citrix">
                    <div class="lane-left">
                      <span class="status-dot ${ctxStatus === "not_tested" ? "" : ctxStatus}" style="margin-top:4px;"></span>
                      <div>
                        <div class="lane-name">Citrix Gateway Rendezvous &amp; HDX</div>
                        <div class="lane-meta">${ctxPopBadge ? `${escapeHtml(ctxPopBadge)} · ` : ""}TCP+UDP 443 EDT / STUN · ${escapeHtml(ctxTlsNote)}</div>
                      </div>
                    </div>
                    <span class="lane-badge ${ctxStatus === "not_tested" ? "idle" : ctxStatus}">${escapeHtml(ctxMsLabel)}</span>
                  </button>`
                : ""
            }
          </div>
        </div>
      </div>
    </section>
  `;
}

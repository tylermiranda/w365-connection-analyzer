import type { AnalysisResult, ScanReport } from "../../shared/types";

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

export function renderVerdictAndSchematic(
  report: ScanReport | null,
  analysis: AnalysisResult | null,
  isRunning: boolean,
): string {
  const scoreNum = finiteOrNull(analysis?.overallScore);
  const rttNum = finiteOrNull(report?.speed?.edgeRttMs);
  const bwNum = finiteOrNull(report?.speed?.downloadMbps);
  const pathMtuNum = finiteOrNull(report?.localClient?.pathMtu);

  const scoreText = scoreNum !== null ? `${scoreNum}` : "--";
  const rttText = rttNum !== null ? `${rttNum}` : "--";
  const bwText = bwNum !== null ? `${bwNum}` : "--";
  const natText = formatNatShort(report?.webrtc?.natType);

  const dotClass = isRunning
    ? "running"
    : analysis
      ? safeStatusClass(analysis.overallVerdict)
      : "";

  const headline = isRunning
    ? "Running client-side connectivity checks..."
    : analysis
      ? analysis.headline
      : "Ready to verify your Cloud PC connection";

  const w365Status = safeStatusClass(analysis?.w365Verdict.status) || "not_tested";
  const ctxStatus = safeStatusClass(analysis?.citrixVerdict.status) || "not_tested";
  const customStatus = safeStatusClass(analysis?.customNetScalerVerdict?.status) || "not_tested";

  const w365Check = report?.checks.find(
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
      : localGwMs !== null
        ? `Gateway ${localGwMs} ms`
        : "Browser / Local NIC";

  const ispLabel = report?.edge
    ? `${report.edge.colo ?? "Edge"} · ${report.edge.asOrganization ?? "ISP"}`
    : "Cloudflare Edge";

  const w365Lat = finiteOrNull(w365Check?.latencyMs);
  const ctxLat = finiteOrNull(ctxCheck?.latencyMs);
  const w365MsLabel = w365Lat !== null ? `${w365Lat} ms` : isRunning ? "..." : "Standby";
  const ctxMsLabel = ctxLat !== null ? `${ctxLat} ms` : isRunning ? "..." : "Standby";

  const w365TlsNote = report?.checks.some((c) => c.category === "w365_native" && c.tlsInspection === "inspected")
    ? "TLS Inspected"
    : report?.checks.some((c) => c.category === "w365_native" && c.tlsInspection === "direct")
      ? "Uninspected"
      : "TCP 443 / UDP 3478";

  const ctxTlsNote = report?.checks.some(
    (c) => (c.category === "citrix_gateway" || c.category === "citrix_custom") && c.tlsInspection === "inspected",
  )
    ? "TLS Inspected"
    : analysis?.citrixVerdict.transportLabel ?? "TCP+UDP 443 EDT / STUN";

  return `
    <section class="verdict-sheet" data-tour-target="verdict" aria-label="Readiness summary and dual-lane connection schematic">
      <div class="verdict-top">
        <div class="verdict-summary">
          <div class="verdict-title-row">
            <span class="status-dot ${dotClass}"></span>
            <h2 class="verdict-headline">${escapeHtml(headline)}</h2>
          </div>
          <div class="verdict-badges">
            <span class="proto-pill ${w365Status}">
              <span class="status-dot ${w365Status}"></span>
              Windows 365 Native: ${escapeHtml(analysis ? analysis.w365Verdict.transportLabel : "Not run yet")}
            </span>
            <span class="proto-pill ${ctxStatus}">
              <span class="status-dot ${ctxStatus}"></span>
              Citrix Rendezvous &amp; HDX: ${escapeHtml(analysis ? analysis.citrixVerdict.transportLabel : "Not run yet")}
            </span>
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
          <div class="metric-cell">
            <span class="metric-label">Readiness Score</span>
            <div class="metric-value">${escapeHtml(scoreText)}<span class="metric-unit">/100</span></div>
          </div>
          <div class="metric-cell">
            <span class="metric-label">Edge RTT</span>
            <div class="metric-value">${escapeHtml(rttText)} <span class="metric-unit">ms</span></div>
          </div>
          <div class="metric-cell">
            <span class="metric-label">Download Speed</span>
            <div class="metric-value">${escapeHtml(bwText)} <span class="metric-unit">Mbps</span></div>
          </div>
          <div class="metric-cell">
            <span class="metric-label">NAT Type</span>
            <div class="metric-value" style="font-size: 16px;">${escapeHtml(natText)}</div>
          </div>
        </div>
      </div>

      <div class="schematic-wrap">
        <div class="schematic-header">
          <span>Dual-Lane Transport Schematic (click any lane to filter checks)</span>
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
            <div class="hop-title"><span class="status-dot ${report?.edge ? "pass" : ""}"></span>Internet Edge</div>
            <div class="hop-sub">${escapeHtml(ispLabel)}</div>
          </button>

          <div class="branch-connector" aria-hidden="true">
            <svg viewBox="0 0 36 92" preserveAspectRatio="none">
              <path d="M 0 46 L 18 46 L 18 22 L 36 22" fill="none" stroke="var(--border-strong)" stroke-width="1.2" />
              <path d="M 18 46 L 18 70 L 36 70" fill="none" stroke="var(--border-strong)" stroke-width="1.2" />
            </svg>
          </div>

          <div class="dual-lanes">
            <button type="button" class="lane-card" data-jump-filter="w365">
              <div class="lane-left">
                <span class="status-dot ${w365Status === "not_tested" ? "" : w365Status}" style="margin-top:4px;"></span>
                <div>
                  <div class="lane-name">Windows 365 Direct Stream</div>
                  <div class="lane-meta">TCP 443 / UDP 3478 Shortpath · ${escapeHtml(w365TlsNote)}</div>
                </div>
              </div>
              <span class="lane-badge ${w365Status === "not_tested" ? "idle" : w365Status}">${escapeHtml(w365MsLabel)}</span>
            </button>

            <button type="button" class="lane-card" data-jump-filter="citrix">
              <div class="lane-left">
                <span class="status-dot ${ctxStatus === "not_tested" ? "" : ctxStatus}" style="margin-top:4px;"></span>
                <div>
                  <div class="lane-name">Citrix Gateway Rendezvous &amp; HDX</div>
                  <div class="lane-meta">TCP+UDP 443 EDT / STUN · ${escapeHtml(ctxTlsNote)}</div>
                </div>
              </div>
              <span class="lane-badge ${ctxStatus === "not_tested" ? "idle" : ctxStatus}">${escapeHtml(ctxMsLabel)}</span>
            </button>
          </div>
        </div>
      </div>
    </section>
  `;
}

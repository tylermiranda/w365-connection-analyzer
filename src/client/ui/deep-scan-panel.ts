import type {
  AnalysisResult,
  CheckStatus,
  DiagnosticCheck,
  PluginCheckId,
  ScanReport,
} from "../../shared/types";
import { PLUGIN_CHECK_META, THRESHOLDS } from "../config";

type PillarStatus = "pass" | "warn" | "fail" | "info";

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

const SAFE_PILLAR_STATUSES = new Set<PillarStatus>(["pass", "warn", "fail", "info"]);
function safePillarStatus(s: unknown): PillarStatus {
  return typeof s === "string" && SAFE_PILLAR_STATUSES.has(s as PillarStatus)
    ? (s as PillarStatus)
    : "info";
}

function pillarBadgeLabel(status: PillarStatus): string {
  if (status === "pass") return "PASS";
  if (status === "warn") return "WARN";
  if (status === "fail") return "FAIL";
  return "INFO";
}

export function hasDeepLocalData(report: ScanReport | null): boolean {
  if (!report) return false;
  if (
    report.context.sources.includes("local_script") ||
    report.context.sources.includes("host_script") ||
    report.context.sources.includes("imported")
  ) {
    return true;
  }
  if (report.localClient) return true;
  return report.checks.some((c) => c.origin !== "browser");
}

function parseCwaYearMonth(ver: string | null | undefined): number | null {
  if (!ver) return null;
  const dotted = ver.match(/\b(2[0-9])\.(\d{1,2})\b/);
  if (dotted) {
    const mm = Number.parseInt(dotted[2], 10);
    if (mm >= 1 && mm <= 12) {
      return Number.parseInt(`${dotted[1]}${String(mm).padStart(2, "0")}`, 10);
    }
  }
  const compact = ver.match(/\b(2[0-9])([0-1][0-9])\b/);
  if (compact) {
    return Number.parseInt(`${compact[1]}${compact[2]}`, 10);
  }
  return null;
}

function extractIssuerLabel(raw: string): string {
  const cnMatch = raw.match(/CN=([^,]+)/i);
  let candidate = cnMatch ? cnMatch[1].trim() : "";
  if (!candidate) {
    const parts = raw
      .split(",")
      .map((p) => p.trim())
      .filter((p) => p.length > 2 && !/^[A-Z]{2}$/.test(p));
    candidate = parts[parts.length - 1] ?? raw.trim();
  }
  return candidate.length > 42 ? `${candidate.slice(0, 39)}...` : candidate;
}

function checkIconSvg(status: PillarStatus): string {
  if (status === "pass") {
    return `<svg class="inline-status-svg pass" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"></polyline></svg>`;
  }
  if (status === "warn") {
    return `<svg class="inline-status-svg warn" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 9v4"></path><path d="M12 17h.01"></path><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path></svg>`;
  }
  if (status === "fail") {
    return `<svg class="inline-status-svg fail" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line></svg>`;
  }
  return `<svg class="inline-status-svg info" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line></svg>`;
}

function formatNatVerbose(nat: string | undefined): { label: string; status: PillarStatus } {
  if (nat === "endpoint_independent") {
    return { label: "Full Cone / Endpoint-Independent", status: "pass" };
  }
  if (nat === "symmetric") {
    return { label: "Symmetric NAT (Relay Fallback)", status: "warn" };
  }
  if (nat === "blocked") {
    return { label: "UDP Blocked", status: "warn" };
  }
  if (nat === "host_only") {
    return { label: "Host-Only Candidates", status: "warn" };
  }
  return { label: "Not Tested", status: "info" };
}

function resolvePillarStatus(statuses: PillarStatus[]): PillarStatus {
  if (statuses.includes("fail")) return "fail";
  if (statuses.includes("warn")) return "warn";
  if (statuses.includes("pass")) return "pass";
  return "info";
}

function checkStatusToPillar(status: CheckStatus | undefined): PillarStatus {
  if (status === "pass") return "pass";
  if (status === "warn") return "warn";
  if (status === "fail") return "fail";
  return "info";
}

function renderSegmentedPassBar(clientChecks: DiagnosticCheck[]): string {
  const total = clientChecks.length;
  if (total === 0) return "";

  const passCount = clientChecks.filter((c) => c.status === "pass").length;
  const warnCount = clientChecks.filter((c) => c.status === "warn").length;
  const failCount = clientChecks.filter((c) => c.status === "fail").length;
  const infoCount = total - passCount - warnCount - failCount;
  const pct = Math.round((passCount / total) * 100);

  const ordered = [
    ...clientChecks.filter((c) => c.status === "pass"),
    ...clientChecks.filter((c) => c.status === "info" || c.status === "skipped"),
    ...clientChecks.filter((c) => c.status === "warn"),
    ...clientChecks.filter((c) => c.status === "fail"),
  ];

  const statSummary =
    warnCount === 0 && failCount === 0
      ? `<strong>${passCount} / ${total}</strong> Checks Passed &middot; ${pct}%`
      : `<strong>${passCount} / ${total}</strong> Passed${warnCount > 0 ? ` &middot; ${warnCount} warn` : ""}${failCount > 0 ? ` &middot; ${failCount} blocked` : ""}${infoCount > 0 ? ` &middot; ${infoCount} info` : ""}`;

  const barInner =
    total <= 32
      ? `<div class="segmented-bar" style="grid-template-columns: repeat(${total}, minmax(0, 1fr));" role="progressbar" aria-valuenow="${passCount}" aria-valuemin="0" aria-valuemax="${total}" aria-label="${passCount} of ${total} checks passed">
          ${ordered
            .map((c, idx) => {
              const segCls = safePillarStatus(checkStatusToPillar(c.status));
              const delay = Math.min(idx * 24, 360);
              return `<span class="pass-segment ${segCls}" style="animation-delay:${delay}ms;" title="${escapeHtml(`${c.name}: ${c.status}`)}"></span>`;
            })
            .join("")}
        </div>`
      : `<div class="pass-bar-proportional" role="progressbar" aria-valuenow="${passCount}" aria-valuemin="0" aria-valuemax="${total}" aria-label="${passCount} of ${total} checks passed">
          ${passCount > 0 ? `<span class="pass-prop-seg pass" style="width:${(passCount / total) * 100}%"></span>` : ""}
          ${infoCount > 0 ? `<span class="pass-prop-seg info" style="width:${(infoCount / total) * 100}%"></span>` : ""}
          ${warnCount > 0 ? `<span class="pass-prop-seg warn" style="width:${(warnCount / total) * 100}%"></span>` : ""}
          ${failCount > 0 ? `<span class="pass-prop-seg fail" style="width:${(failCount / total) * 100}%"></span>` : ""}
        </div>`;

  return `
    <div class="pass-bar-wrap">
      <div class="pass-bar-header">
        <span class="pass-bar-title">Verification Coverage</span>
        <span class="pass-bar-stat mono">${statSummary}</span>
      </div>
      ${barInner}
    </div>
  `;
}

function renderUdpPillar(report: ScanReport): string {
  const checks = report.checks.filter((c) => !c.hostOnly);
  const w365Udp = checks.find((c) => c.id === "L-W365-SHORTPATH-UDP");
  const edtPrimary = checks.find((c) => c.id === "L-CTX-EDT-UDP443");
  const edtSc = checks.find((c) => c.id === "L-CTX-EDT-SC-UDP443");
  const customEdt = checks.find((c) => c.id === "L-CTX-CUSTOM-NETSCALER-UDP");
  const stunCheck = checks.find((c) => c.id === "L-CTX-HDX-STUN" || c.id === "B-CTX-HDX-STUN");
  const anyCitrixEdtPass = edtPrimary?.status === "pass" || edtSc?.status === "pass";

  const statuses: PillarStatus[] = [];
  const rows: string[] = [];

  if (w365Udp) {
    const st = checkStatusToPillar(w365Udp.status);
    statuses.push(st);
    const ms = finiteOrNull(w365Udp.latencyMs);
    const val =
      st === "pass"
        ? `${ms !== null ? `${ms} ms ` : ""}Direct UDP`
        : "TCP 443 Fallback";
    rows.push(`
      <div class="sc-row">
        <span class="sc-label">W365 Shortpath UDP 3478</span>
        <span class="sc-val sc-inline-val ${st} mono">${checkIconSvg(st)}${escapeHtml(val)}</span>
      </div>
    `);
  }

  if (edtPrimary) {
    const rawSt = checkStatusToPillar(edtPrimary.status);
    const effectiveSt = rawSt === "warn" && anyCitrixEdtPass ? "info" : rawSt;
    statuses.push(effectiveSt);
    const ms = finiteOrNull(edtPrimary.latencyMs);
    const val =
      rawSt === "pass"
        ? `${ms !== null ? `${ms} ms ` : ""}DTLS 1.2`
        : anyCitrixEdtPass
          ? "Primary timed out (SC ready)"
          : "TCP 443 Fallback";
    rows.push(`
      <div class="sc-row">
        <span class="sc-label">Citrix EDT UDP 443</span>
        <span class="sc-val sc-inline-val ${effectiveSt} mono">${checkIconSvg(effectiveSt)}${escapeHtml(val)}</span>
      </div>
    `);
  }

  if (edtSc) {
    const rawSt = checkStatusToPillar(edtSc.status);
    const effectiveSt = rawSt === "warn" && anyCitrixEdtPass ? "info" : rawSt;
    statuses.push(effectiveSt);
    const ms = finiteOrNull(edtSc.latencyMs);
    const val =
      rawSt === "pass"
        ? `${ms !== null ? `${ms} ms ` : ""}DTLS 1.2`
        : anyCitrixEdtPass
          ? "Standby (Primary ready)"
          : "Timed out";
    rows.push(`
      <div class="sc-row">
        <span class="sc-label">Service Continuity EDT</span>
        <span class="sc-val sc-inline-val ${effectiveSt} mono">${checkIconSvg(effectiveSt)}${escapeHtml(val)}</span>
      </div>
    `);
  }

  if (customEdt) {
    const st = checkStatusToPillar(customEdt.status);
    statuses.push(st);
    const ms = finiteOrNull(customEdt.latencyMs);
    const val = st === "pass" ? `${ms !== null ? `${ms} ms ` : ""}DTLS 1.2` : "TCP Fallback";
    rows.push(`
      <div class="sc-row">
        <span class="sc-label">Custom NetScaler EDT</span>
        <span class="sc-val sc-inline-val ${st} mono">${checkIconSvg(st)}${escapeHtml(val)}</span>
      </div>
    `);
  }

  const nat = formatNatVerbose(report.webrtc?.natType);
  if (report.webrtc || stunCheck) {
    statuses.push(nat.status);
    const stunList = report.webrtc?.stunResults ?? [];
    const stunHtml =
      stunList.length > 0
        ? `<div class="stun-mini-list">
            ${stunList
              .slice(0, 4)
              .map((s) => {
                const sMs = finiteOrNull(s.rttMs);
                const sStatus: PillarStatus = s.reachable ? "pass" : "warn";
                return `
                  <div class="stun-mini-row">
                    <span class="stun-mini-host"><span class="status-dot ${sStatus}"></span>${escapeHtml(s.server)}</span>
                    <span class="mono">${s.reachable ? (sMs !== null ? `${sMs} ms` : "OK") : "Timeout"}</span>
                  </div>
                `;
              })
              .join("")}
          </div>`
        : "";
    rows.push(`
      <div class="sc-row">
        <span class="sc-label">HDX Direct NAT</span>
        <div class="sc-val">
          <span class="sc-inline-val ${nat.status} mono">${checkIconSvg(nat.status)}${escapeHtml(nat.label)}</span>
          ${stunHtml}
        </div>
      </div>
    `);
  }

  if (rows.length === 0) {
    rows.push(`
      <div class="sc-row">
        <span class="sc-label">UDP Probes</span>
        <span class="sc-val sc-muted">Not included in current profile</span>
      </div>
    `);
  }

  const pillarStatus = resolvePillarStatus(statuses);
  return `
    <article class="pillar-card ${pillarStatus}">
      <div class="pillar-head">
        <div class="pillar-title-wrap">
          <span class="pillar-square ${pillarStatus}" aria-hidden="true"></span>
          <h3 class="pillar-title">UDP Transport &amp; NAT</h3>
        </div>
        <span class="pillar-badge ${pillarStatus}">${pillarBadgeLabel(pillarStatus)}</span>
      </div>
      <div class="sc-rows">${rows.join("")}</div>
    </article>
  `;
}

function renderTlsSecurityPillar(report: ScanReport): string {
  const checks = report.checks.filter((c) => !c.hostOnly);
  const directChecks = checks.filter((c) => c.tlsInspection === "direct");
  const inspectedChecks = checks.filter((c) => c.tlsInspection === "inspected");
  const verifiedTotal = directChecks.length + inspectedChecks.length;

  const statuses: PillarStatus[] = [];

  let tlsHeadlineHtml: string;
  if (inspectedChecks.length > 0) {
    statuses.push("fail");
    tlsHeadlineHtml = `<span class="sc-inline-val fail mono">${checkIconSvg("fail")}${inspectedChecks.length} of ${verifiedTotal} Inspected (MITM)</span>`;
  } else if (directChecks.length > 0) {
    statuses.push("pass");
    tlsHeadlineHtml = `<span class="sc-inline-val pass mono">${checkIconSvg("pass")}${directChecks.length} / ${verifiedTotal} Direct Uninspected TLS</span>`;
  } else {
    statuses.push("info");
    tlsHeadlineHtml = `<span class="sc-muted">No TLS certificate issuers verified yet</span>`;
  }

  const issuerSet = new Set<string>();
  for (const c of [...directChecks, ...inspectedChecks]) {
    if (c.tlsIssuer && c.tlsIssuer.trim()) {
      issuerSet.add(extractIssuerLabel(c.tlsIssuer));
    }
  }
  const issuers = Array.from(issuerSet).slice(0, 4);

  const vpnList = report.localClient?.vpnOrSwgDetected ?? [];
  const hasVpn = vpnList.length > 0;
  if (report.localClient) {
    statuses.push(hasVpn ? "info" : "pass");
  }

  const proxyConfigured = report.localClient?.proxyConfigured;
  if (typeof proxyConfigured === "boolean") {
    statuses.push(proxyConfigured ? "info" : "pass");
  }

  const pillarStatus = resolvePillarStatus(statuses);
  return `
    <article class="pillar-card ${pillarStatus}">
      <div class="pillar-head">
        <div class="pillar-title-wrap">
          <span class="pillar-square ${pillarStatus}" aria-hidden="true"></span>
          <h3 class="pillar-title">TLS &amp; Security Path</h3>
        </div>
        <span class="pillar-badge ${pillarStatus}">${pillarBadgeLabel(pillarStatus)}</span>
      </div>
      <div class="sc-rows">
        <div class="sc-row">
          <span class="sc-label">TLS Inspection Check</span>
          <div class="sc-val">${tlsHeadlineHtml}</div>
        </div>
        <div class="sc-row">
          <span class="sc-label">${inspectedChecks.length > 0 ? "Detected CA Issuers" : "Verified Public CAs"}</span>
          <div class="sc-val">
            ${
              issuers.length > 0
                ? `<div class="sc-chip-row">${issuers.map((iss) => `<span class="sc-chip ${inspectedChecks.length > 0 ? "fail" : ""}">${escapeHtml(iss)}</span>`).join("")}</div>`
                : `<span class="sc-muted">${directChecks.length > 0 ? "Trusted public roots verified" : "Pending deep TLS probe"}</span>`
            }
          </div>
        </div>
        <div class="sc-row">
          <span class="sc-label">VPN / SWG Client</span>
          <div class="sc-val">
            ${
              hasVpn
                ? `<div class="sc-chip-row">${vpnList.map((v) => `<span class="sc-chip">${escapeHtml(v)}</span>`).join("")}</div>`
                : `<span class="sc-inline-val pass">${checkIconSvg("pass")}None Detected &middot; Direct Path</span>`
            }
          </div>
        </div>
        <div class="sc-row">
          <span class="sc-label">System Proxy</span>
          <div class="sc-val">
            ${
              proxyConfigured === true
                ? `<span class="sc-inline-val info">${checkIconSvg("info")}Configured${report.localClient?.proxyPacUrl ? " (PAC)" : ""}</span>`
                : proxyConfigured === false
                  ? `<span class="sc-inline-val pass">${checkIconSvg("pass")}Direct / No Proxy</span>`
                  : `<span class="sc-muted">Not reported</span>`
            }
          </div>
        </div>
      </div>
    </article>
  `;
}

function renderLocalNetworkPillar(report: ScanReport): string {
  const lc = report.localClient;
  const statuses: PillarStatus[] = [];
  const rows: string[] = [];

  const gwMs = finiteOrNull(lc?.gatewayRttMs);
  if (gwMs !== null) {
    const gwStatus: PillarStatus =
      gwMs <= THRESHOLDS.gatewayRttGoodMs
        ? "pass"
        : gwMs <= THRESHOLDS.gatewayRttWarnMs
          ? "warn"
          : "fail";
    statuses.push(gwStatus);
    const barPct = Math.max(8, Math.min(100, Math.round((gwMs / 30) * 100)));
    const qualityText = gwStatus === "pass" ? "Excellent" : gwStatus === "warn" ? "Elevated" : "High";
    rows.push(`
      <div class="sc-row">
        <span class="sc-label">Default Gateway RTT</span>
        <div class="sc-val sc-meter-col">
          <div class="sc-meter-top">
            <span class="sc-inline-val ${gwStatus} mono">${checkIconSvg(gwStatus)}${escapeHtml(`${gwMs} ms`)}</span>
            <span class="sc-sub-inline">${qualityText}</span>
          </div>
          <div class="sc-mini-track" aria-hidden="true">
            <div class="sc-mini-fill ${gwStatus}" style="width:${barPct}%"></div>
          </div>
        </div>
      </div>
    `);
  }

  const mtu = finiteOrNull(lc?.pathMtu);
  if (mtu !== null) {
    const mtuStatus: PillarStatus = mtu >= THRESHOLDS.minEdtMtu ? "pass" : "warn";
    statuses.push(mtuStatus);
    // Scale 1200..1500 so the 1400 B EDT threshold tick sits at 67%
    const clampedMtu = Math.max(1200, Math.min(1500, mtu));
    const fillPct = Math.max(8, Math.round(((clampedMtu - 1200) / 300) * 100));
    const note =
      mtuStatus === "pass"
        ? "Unfragmented · EDT Ready (1400 B min)"
        : "Below 1400 B EDT minimum · May fragment";
    rows.push(`
      <div class="sc-row">
        <span class="sc-label">Path MTU</span>
        <div class="sc-val sc-meter-col">
          <span class="sc-inline-val ${mtuStatus} mono">${checkIconSvg(mtuStatus)}${escapeHtml(`${mtu} B`)}</span>
          <div class="mtu-track" aria-hidden="true">
            <div class="mtu-fill ${mtuStatus}" style="width:${fillPct}%"></div>
            <div class="mtu-tick" style="left:66.7%;" title="1400 B Citrix EDT threshold"></div>
          </div>
          <span class="sc-sub">${escapeHtml(note)}</span>
        </div>
      </div>
    `);
  }

  const wifiPct = finiteOrNull(lc?.wifiSignalPct);
  if (wifiPct !== null) {
    const wifiStatus: PillarStatus =
      wifiPct >= THRESHOLDS.wifiSignalGoodPct
        ? "pass"
        : wifiPct >= THRESHOLDS.wifiSignalWarnPct
          ? "warn"
          : "fail";
    statuses.push(wifiStatus);
    const metaParts: string[] = [];
    if (lc?.wifiBand) metaParts.push(lc.wifiBand);
    const ch = finiteOrNull(lc?.wifiChannel);
    if (ch !== null) metaParts.push(`Ch ${ch}`);
    const link = finiteOrNull(lc?.wifiLinkMbps);
    if (link !== null) metaParts.push(`${link} Mbps`);
    metaParts.push("SSID omitted");

    rows.push(`
      <div class="sc-row">
        <span class="sc-label">Wi-Fi Radio Quality</span>
        <div class="sc-val sc-meter-col">
          <div class="sc-meter-top">
            <svg class="inline-status-svg ${wifiStatus}" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.55a11 11 0 0 1 14.08 0"></path><path d="M8.53 16.11a6 6 0 0 1 6.95 0"></path><circle cx="12" cy="19.5" r="1" fill="currentColor"></circle></svg>
            <span class="mono" style="font-weight:600;">${escapeHtml(`${wifiPct}%`)}</span>
          </div>
          <div class="sc-mini-track" aria-hidden="true">
            <div class="sc-mini-fill ${wifiStatus}" style="width:${Math.max(4, Math.min(100, wifiPct))}%"></div>
          </div>
          <span class="sc-sub">${escapeHtml(metaParts.join(" · "))}</span>
        </div>
      </div>
    `);
  } else {
    rows.push(`
      <div class="sc-row">
        <span class="sc-label">Interface / Radio</span>
        <span class="sc-val sc-muted">Ethernet / Wired or Wi-Fi stats unavailable</span>
      </div>
    `);
  }

  if (rows.length === 1 && gwMs === null && mtu === null) {
    rows.unshift(`
      <div class="sc-row">
        <span class="sc-label">Endpoint OS</span>
        <span class="sc-val mono">${escapeHtml(lc?.osName ?? "Local Device")}</span>
      </div>
    `);
  }

  const pillarStatus = resolvePillarStatus(statuses);
  return `
    <article class="pillar-card ${pillarStatus}">
      <div class="pillar-head">
        <div class="pillar-title-wrap">
          <span class="pillar-square ${pillarStatus}" aria-hidden="true"></span>
          <h3 class="pillar-title">Local Machine &amp; Network</h3>
        </div>
        <span class="pillar-badge ${pillarStatus}">${pillarBadgeLabel(pillarStatus)}</span>
      </div>
      <div class="sc-rows">${rows.join("")}</div>
    </article>
  `;
}

function renderClientsPluginsPillar(report: ScanReport): string {
  const lc = report.localClient;
  const checks = report.checks.filter((c) => !c.hostOnly);
  const statuses: PillarStatus[] = [];
  const rows: string[] = [];

  const winVer = lc?.windowsAppVersion ?? null;
  const cwaVer = lc?.citrixWorkspaceVersion ?? null;
  const isMac = /mac|darwin/i.test(lc?.osName ?? "");

  rows.push(`
    <div class="sc-row">
      <span class="sc-label">Windows App</span>
      <div class="sc-val">
        ${
          winVer
            ? `<div class="sc-chip-row"><span class="sc-chip mono">v${escapeHtml(winVer)}</span><span class="sc-chip pass">Installed</span></div>`
            : `<span class="sc-muted">Not detected</span>`
        }
      </div>
    </div>
  `);
  if (winVer) statuses.push("pass");

  let cwaHtml = `<span class="sc-muted">Not detected</span>`;
  if (cwaVer) {
    const parsedCwa = parseCwaYearMonth(cwaVer);
    const minReq = isMac ? 2411 : 2409;
    const hdxOk = parsedCwa === null ? true : parsedCwa >= minReq;
    statuses.push(hdxOk ? "pass" : "warn");
    cwaHtml = `<div class="sc-chip-row">
      <span class="sc-chip mono">v${escapeHtml(cwaVer)}</span>
      <span class="sc-chip ${hdxOk ? "pass" : "warn"}">${hdxOk ? "HDX Direct ready" : `Needs ${minReq}+`}</span>
    </div>`;
  }
  rows.push(`
    <div class="sc-row">
      <span class="sc-label">Citrix Workspace</span>
      <div class="sc-val">${cwaHtml}</div>
    </div>
  `);

  const pluginCheckMap: Record<PluginCheckId, string> = {
    zoom: "L-PLUGIN-ZOOM",
    teams: "L-PLUGIN-TEAMS-SLIMCORE",
    webex: "L-PLUGIN-WEBEX",
    remotedx: "L-PLUGIN-REMOTEDX",
  };

  for (const meta of PLUGIN_CHECK_META) {
    const info = lc?.plugins?.[meta.id];
    const check = checks.find((c) => c.id === pluginCheckMap[meta.id]);
    if (!info && !check) continue;

    const st: PillarStatus = check
      ? checkStatusToPillar(check.status)
      : info?.installed || info?.stagingReady
        ? "pass"
        : "warn";
    statuses.push(st);

    let mainText: string;
    if (info?.installed && info.version) {
      mainText = `v${info.version}`;
    } else if (info?.installed) {
      mainText = "Installed";
    } else if (info?.stagingReady) {
      mainText = "Auto-stage ready";
    } else if (st === "info") {
      mainText = "N/A on this OS";
    } else {
      mainText = "Needs attention";
    }

    const hookText =
      info?.registrations && info.registrations.length > 0
        ? info.registrations.slice(0, 2).join(" · ")
        : "";

    rows.push(`
      <div class="sc-row">
        <span class="sc-label">${escapeHtml(meta.shortLabel)}</span>
        <div class="sc-val">
          <span class="sc-inline-val ${st} ${info?.version ? "mono" : ""}">${checkIconSvg(st)}${escapeHtml(mainText)}</span>
          ${hookText ? `<span class="sc-sub">${escapeHtml(hookText)}</span>` : ""}
        </div>
      </div>
    `);
  }

  const pillarStatus = resolvePillarStatus(statuses);
  return `
    <article class="pillar-card ${pillarStatus}">
      <div class="pillar-head">
        <div class="pillar-title-wrap">
          <span class="pillar-square ${pillarStatus}" aria-hidden="true"></span>
          <h3 class="pillar-title">Installed Clients &amp; VDI Plugins</h3>
        </div>
        <span class="pillar-badge ${pillarStatus}">${pillarBadgeLabel(pillarStatus)}</span>
      </div>
      <div class="sc-rows">${rows.join("")}</div>
    </article>
  `;
}

function renderHostModeStrip(report: ScanReport): string {
  const hostChecks = report.checks.filter((c) => c.hostOnly);
  if (hostChecks.length === 0) return "";

  return `
    <div class="host-strip">
      <div class="host-strip-head">
        <span class="host-strip-title">Cloud PC / VDA Host Checks (-HostMode)</span>
        <span class="sc-muted" style="font-size:11.5px;">Isolated from endpoint readiness score</span>
      </div>
      <div class="host-strip-grid">
        ${hostChecks
          .map((hc) => {
            const st = checkStatusToPillar(hc.status);
            return `
              <div class="host-chip ${st}">
                ${checkIconSvg(st)}
                <span class="host-chip-name">${escapeHtml(hc.name)}</span>
              </div>
            `;
          })
          .join("")}
      </div>
    </div>
  `;
}

export function renderDeepScanScorecard(
  report: ScanReport | null,
  analysis: AnalysisResult | null,
  opts?: { justMerged?: boolean },
): string {
  if (!report || !analysis) return "";

  if (!hasDeepLocalData(report)) {
    return `
      <section class="deep-upsell-banner" aria-label="Unlock Deep Local Verification">
        <div class="deep-upsell-left">
          <div class="deep-upsell-title">Browser probes complete &mdash; run the Deep Local Script to verify the rest</div>
          <div class="deep-upsell-items">
            <span class="deep-upsell-chip">Raw UDP 3478 &amp; EDT 443</span>
            <span class="deep-upsell-chip">TLS Inspection (Cert Issuers)</span>
            <span class="deep-upsell-chip">Gateway RTT, Path MTU &amp; Wi-Fi</span>
            <span class="deep-upsell-chip">Installed Clients &amp; VDI Plugins</span>
          </div>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-jump-companion">Run Deep Local Script &rarr;</button>
      </section>
    `;
  }

  const clientChecks = report.checks.filter((c) => !c.hostOnly);
  const lc = report.localClient;
  const osParts = [lc?.osName, lc?.osBuild ? `Build ${lc.osBuild}` : null].filter(Boolean);
  const osLabel = osParts.length > 0 ? osParts.join(" · ") : "Local Endpoint";

  const hasBrowser = report.context.sources.includes("browser") || Boolean(report.speed);
  const hasHost = report.context.sources.includes("host_script") || report.checks.some((c) => c.hostOnly);
  const sourceLabel = hasBrowser
    ? hasHost
      ? "Browser + Deep Script + Host"
      : "Browser + Deep Script"
    : hasHost
      ? "Deep Script + Host Mode"
      : "Deep Script Only";

  const justMergedCls = opts?.justMerged ? " just-merged" : "";

  return `
    <section class="deep-scorecard${justMergedCls}" id="deep-scan-scorecard" aria-label="Deep Local Scan Scorecard">
      <div class="scorecard-header">
        <div class="scorecard-title-group">
          <span class="status-dot ${safePillarStatus(analysis.overallVerdict === "ready" ? "pass" : analysis.overallVerdict === "blocked" ? "fail" : "warn")}"></span>
          <h2 class="scorecard-heading">Deep Local Scan Results</h2>
          ${opts?.justMerged ? `<span class="merged-live-pill">Merged Live</span>` : ""}
        </div>
        <div class="scorecard-meta-chips">
          <span class="meta-chip">${escapeHtml(osLabel)}</span>
          <span class="meta-chip">${escapeHtml(sourceLabel)}</span>
          ${
            !report.speed
              ? `<button type="button" class="btn btn-secondary btn-sm" id="btn-add-browser-probes">Add Browser Speed &amp; Edge Test</button>`
              : ""
          }
        </div>
      </div>

      <div class="scorecard-body">
        ${renderSegmentedPassBar(clientChecks)}

        <div class="pillar-grid">
          ${renderUdpPillar(report)}
          ${renderTlsSecurityPillar(report)}
          ${renderLocalNetworkPillar(report)}
          ${renderClientsPluginsPillar(report)}
        </div>

        ${renderHostModeStrip(report)}
      </div>
    </section>
  `;
}

export function renderAllClearBanner(
  report: ScanReport | null,
  analysis: AnalysisResult | null,
): string {
  if (!report || !analysis || analysis.priorityActions.length > 0) return "";

  const clientChecks = report.checks.filter((c) => !c.hostOnly);
  const total = clientChecks.length;
  const passCount = clientChecks.filter((c) => c.status === "pass").length;

  const proofs: string[] = [];
  const w365Udp = clientChecks.find((c) => c.id === "L-W365-SHORTPATH-UDP" && c.status === "pass");
  const ctxEdt = clientChecks.find(
    (c) => (c.id === "L-CTX-EDT-UDP443" || c.id === "L-CTX-EDT-SC-UDP443") && c.status === "pass",
  );
  const directTlsCount = clientChecks.filter((c) => c.tlsInspection === "direct").length;
  const mtu = finiteOrNull(report.localClient?.pathMtu);
  const pluginChecks = clientChecks.filter((c) => c.id.startsWith("L-PLUGIN-"));
  const allPluginsPass = pluginChecks.length > 0 && pluginChecks.every((c) => c.status === "pass" || c.status === "info");

  if (w365Udp) proofs.push("Direct UDP 3478");
  if (ctxEdt) proofs.push("Citrix EDT UDP 443");
  if (directTlsCount > 0 && !analysis.tlsInspectionDetected) proofs.push("Zero TLS Inspection");
  if (mtu !== null && mtu >= THRESHOLDS.minEdtMtu) proofs.push(`Path MTU ${mtu} B`);
  if (report.webrtc?.natType === "endpoint_independent") proofs.push("Full Cone NAT");
  if (allPluginsPass) proofs.push("Plugins Ready");

  if (proofs.length === 0) {
    if (analysis.w365Verdict.status === "ready") proofs.push(`W365 ${analysis.w365Verdict.transportLabel}`);
    if (analysis.citrixVerdict.status === "ready") proofs.push(`Citrix ${analysis.citrixVerdict.transportLabel}`);
    if (finiteOrNull(report.speed?.edgeRttMs) !== null) proofs.push(`Edge RTT ${report.speed!.edgeRttMs} ms`);
  }

  const heading =
    passCount === total && total > 0
      ? `All ${total} Checks Passed — Ready to Connect`
      : `${passCount} of ${total} Checks Passed — Zero Blocking Issues`;

  return `
    <section class="all-clear-banner" aria-label="All checks passed summary">
      <div class="all-clear-content">
        <div class="all-clear-title-row">
          ${checkIconSvg("pass")}
          <h3 class="all-clear-heading">${escapeHtml(heading)}</h3>
        </div>
        ${
          proofs.length > 0
            ? `<div class="all-clear-proofs">
                ${proofs
                  .map(
                    (p) => `<span class="all-clear-proof-item">${checkIconSvg("pass")}${escapeHtml(p)}</span>`,
                  )
                  .join("")}
              </div>`
            : ""
        }
      </div>
      <div class="all-clear-actions">
        <button type="button" class="btn btn-secondary btn-sm" id="btn-allclear-copy-it">Copy IT Summary</button>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-allclear-share">Share Redacted Link</button>
      </div>
    </section>
  `;
}

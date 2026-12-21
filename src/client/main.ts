import "./styles/main.css";
import {
  DEFAULT_ENABLED_PLUGINS,
  type AiAnalyzeResponse,
  type AiMode,
  type AnalysisResult,
  type DiagnosticCheck,
  type HealthResponse,
  type PluginCheckId,
  type ProtocolProfile,
  type ScanReport,
  type SessionCreateResponse,
  type SessionGetResponse,
} from "../shared/types";
import { validateCustomFqdn } from "../shared/fqdn";
import { analyzeScanReport } from "./analysis/engine";
import {
  buildChecksCsv,
  buildItMarkdownSummary,
  compareReports,
  decodeZResults,
  encodeZResults,
  mergeReports,
  parseImportedScanJson,
} from "./analysis/merge";
import { sanitizeReportForExport } from "./analysis/redact";
import { DOC_LINKS } from "./config";
import { runBrowserEndpointProbes } from "./probes/endpoints";
import {
  buildEdgeChecks,
  fetchEdgeInfo,
  runBrowserCapabilityCheck,
  runSpeedAndLatencyProbes,
} from "./probes/network";
import { runWebRtcStunProbe } from "./probes/webrtc";
import { renderAiAndExportCard, type AiUiState } from "./ui/ai-panel";
import {
  buildCompanionCommand,
  buildHomeOneLiner,
  normalizePluginSelection,
  renderCompanionCard,
  type CompanionUiState,
} from "./ui/companion-panel";
import { renderVerdictAndSchematic } from "./ui/path-map";
import { createWalkthroughController, shouldAutoStartWalkthrough } from "./ui/walkthrough";

interface AppState {
  theme: "light" | "dark";
  profile: ProtocolProfile;
  showCustomTarget: boolean;
  workspaceFqdn: string;
  netscalerFqdn: string;
  customError: string | null;
  isRunning: boolean;
  report: ScanReport | null;
  baselineReport: ScanReport | null;
  analysis: AnalysisResult | null;
  tableFilter: "all" | "warnings" | "w365" | "citrix" | "plugins";
  expandedCheckId: string | null;
  turnstileSiteKey: string;
  companion: CompanionUiState;
  ai: AiUiState;
  toast: string | null;
}

const savedTheme =
  typeof localStorage !== "undefined" && localStorage.getItem("w365check-theme") === "dark"
    ? "dark"
    : "light";

const state: AppState = {
  theme: savedTheme,
  profile: "all",
  showCustomTarget: false,
  workspaceFqdn: "",
  netscalerFqdn: "",
  customError: null,
  isRunning: false,
  report: null,
  baselineReport: null,
  analysis: null,
  tableFilter: "all",
  expandedCheckId: null,
  turnstileSiteKey: "",
  companion: {
    osTab: typeof navigator !== "undefined" && /Mac/i.test(navigator.userAgent) ? "macos" : "windows",
    selectedPlugins: [...DEFAULT_ENABLED_PLUGINS],
    session: null,
    polling: false,
    mergedNotice: null,
    showSource: false,
    sourceCode: null,
    showOneLiner: false,
  },
  ai: {
    tab: "summary",
    loading: false,
    question: "",
    redactAiAndShare: true,
    lastResponse: null,
    budgetRemainingPct: null,
  },
  toast: null,
};

let pollTimer: number | null = null;
let toastTimer: number | null = null;

function getSafeStorage(): Storage | null {
  try {
    return typeof localStorage !== "undefined" ? localStorage : null;
  } catch {
    return null;
  }
}

const walkthrough = createWalkthroughController({
  storage: getSafeStorage(),
  isScanRunning: () => state.isRunning,
  onStartCheck: () => {
    if (!state.isRunning) {
      void runBrowserCheck();
    }
  },
});

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showToast(msg: string) {
  state.toast = msg;
  render();
  if (toastTimer) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    state.toast = null;
    render();
  }, 3200);
}

function applyTheme() {
  document.documentElement.setAttribute("data-theme", state.theme);
  try {
    localStorage.setItem("w365check-theme", state.theme);
  } catch {
    // Ignore storage quota issues
  }
}

function setReport(report: ScanReport) {
  state.report = report;
  state.analysis = analyzeScanReport(report);
}

async function runBrowserCheck() {
  const wsCheck = validateCustomFqdn(state.workspaceFqdn);
  const nsCheck = validateCustomFqdn(state.netscalerFqdn);
  if (!wsCheck.valid) {
    state.customError = wsCheck.error ?? "Invalid Workspace hostname.";
    render();
    return;
  }
  if (!nsCheck.valid) {
    state.customError = nsCheck.error ?? "Invalid NetScaler Gateway hostname.";
    render();
    return;
  }

  state.customError = null;
  state.workspaceFqdn = wsCheck.normalized;
  state.netscalerFqdn = nsCheck.normalized;
  state.isRunning = true;
  state.ai.lastResponse = null;
  render();

  const startedAt = new Date().toISOString();
  const browserCapCheck = runBrowserCapabilityCheck();

  const [edge, speed, endpointChecks, webrtcRes] = await Promise.all([
    fetchEdgeInfo(),
    runSpeedAndLatencyProbes(),
    runBrowserEndpointProbes(state.profile, state.workspaceFqdn, state.netscalerFqdn),
    state.profile === "w365"
      ? Promise.resolve({ telemetry: null, checks: [] as DiagnosticCheck[] })
      : runWebRtcStunProbe(),
  ]);

  const edgeChecks = buildEdgeChecks(edge, speed);
  const allChecks: DiagnosticCheck[] = [
    browserCapCheck,
    ...edgeChecks,
    ...endpointChecks,
    ...webrtcRes.checks,
  ];

  const browserReport: ScanReport = {
    schemaVersion: "1.0",
    context: {
      profile: state.profile,
      workspaceFqdn: state.workspaceFqdn || undefined,
      netscalerFqdn: state.netscalerFqdn || undefined,
      startedAt,
      completedAt: new Date().toISOString(),
      browserUserAgent: navigator.userAgent,
      screenInfo: `${window.screen.width}x${window.screen.height}@${window.devicePixelRatio}x`,
      sources: ["browser"],
    },
    edge,
    speed,
    webrtc: webrtcRes.telemetry,
    localClient: state.report?.localClient ?? null,
    checks: allChecks,
  };

  // Preserve any already-merged local script checks if the user re-runs browser probes
  const existingLocalChecks =
    state.report?.checks.filter((c) => c.origin !== "browser") ?? [];
  if (existingLocalChecks.length > 0 && state.report) {
    const merged = mergeReports(browserReport, {
      ...state.report,
      checks: existingLocalChecks,
    });
    setReport(merged);
  } else {
    setReport(browserReport);
  }

  state.isRunning = false;
  render();

  // Ensure a fresh session token is ready and listening if the user runs the local script next
  void ensureCompanionSession({ startPolling: true });
}

async function mintCompanionSession(opts?: { silent?: boolean; startPolling?: boolean }) {
  const silent = opts?.silent ?? false;
  const shouldPoll = opts?.startPolling ?? true;
  try {
    const res = await fetch("/api/sessions", { method: "POST" });
    if (!res.ok) throw new Error("Could not create ephemeral session.");
    const session = (await res.json()) as SessionCreateResponse;
    state.companion.session = session;
    state.companion.polling = shouldPoll;
    state.companion.mergedNotice = null;
    render();
    if (shouldPoll) {
      startSessionPolling(session.sessionId);
    }
    if (!silent) {
      showToast("15-minute auto-upload token ready. Copy and run the script.");
    }
  } catch (err) {
    if (!silent) {
      showToast(err instanceof Error ? err.message : "Failed to initialize auto-upload session.");
    }
  }
}

async function ensureCompanionSession(opts?: { startPolling?: boolean }) {
  const shouldPoll = opts?.startPolling ?? true;
  const existing = state.companion.session;
  const isFresh =
    existing && Number.isFinite(Date.parse(existing.expiresAt)) && Date.parse(existing.expiresAt) > Date.now() + 15_000;

  if (!isFresh) {
    await mintCompanionSession({ silent: true, startPolling: shouldPoll });
    return;
  }

  if (shouldPoll && !state.companion.polling) {
    state.companion.polling = true;
    render();
    startSessionPolling(existing.sessionId);
  }
}

function startSessionPolling(sessionId: string) {
  if (pollTimer) window.clearInterval(pollTimer);
  pollTimer = window.setInterval(async () => {
    try {
      const res = await fetch(`/api/sessions/${sessionId}?consume=1`, { cache: "no-store" });
      if (res.status === 404) {
        stopSessionPolling();
        return;
      }
      if (!res.ok) return;
      const data = (await res.json()) as SessionGetResponse;
      if (data.status === "ready" && data.payload) {
        stopSessionPolling();
        const incoming = parseImportedScanJson(data.payload);
        const merged = mergeReports(state.report, incoming);
        setReport(merged);
        state.companion.mergedNotice = `Merged ${incoming.checks.length} deep local checks live from your script.`;
        state.companion.session = null;
        render();
        showToast("Deep local script results merged live!");
      }
    } catch {
      // Retry quietly on transient network hiccup
    }
  }, 2000);
}

function stopSessionPolling() {
  if (pollTimer) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
  state.companion.polling = false;
  render();
}

async function loadStaticScriptSource() {
  const path =
    state.companion.osTab === "windows" ? "/scripts/w365check.ps1" : "/scripts/w365check.sh";
  state.companion.sourceCode = "Loading static script source...";
  render();
  try {
    const res = await fetch(path, { cache: "no-store" });
    state.companion.sourceCode = res.ok ? await res.text() : "Could not load script source.";
  } catch {
    state.companion.sourceCode = "Could not load script source.";
  }
  render();
}

async function obtainTurnstileToken(): Promise<string> {
  // Support Cloudflare official Invisible Turnstile when script loads, with clean dummy fallback on localhost
  const isLocal =
    window.location.hostname === "127.0.0.1" || window.location.hostname === "localhost";
  const win = window as unknown as {
    turnstile?: {
      render: (
        el: HTMLElement,
        opts: { sitekey: string; size?: string; callback: (t: string) => void; "error-callback": () => void },
      ) => string;
      reset?: (id: string) => void;
    };
  };

  if (!win.turnstile) {
    await new Promise<void>((resolve) => {
      const script = document.createElement("script");
      script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
      script.async = true;
      script.onload = () => resolve();
      script.onerror = () => resolve();
      document.head.appendChild(script);
      window.setTimeout(resolve, 2500);
    });
  }

  const container = document.getElementById("turnstile-container");
  if (win.turnstile && container) {
    container.innerHTML = "";
    return new Promise((resolve) => {
      const timeout = window.setTimeout(() => resolve(isLocal ? "XXXX.DUMMY.TOKEN.XXXX" : ""), 5000);
      try {
        win.turnstile!.render(container, {
          sitekey: state.turnstileSiteKey,
          callback: (tok: string) => {
            window.clearTimeout(timeout);
            resolve(tok);
          },
          "error-callback": () => {
            window.clearTimeout(timeout);
            resolve(isLocal ? "XXXX.DUMMY.TOKEN.XXXX" : "");
          },
        });
      } catch {
        window.clearTimeout(timeout);
        resolve(isLocal ? "XXXX.DUMMY.TOKEN.XXXX" : "");
      }
    });
  }

  return isLocal ? "XXXX.DUMMY.TOKEN.XXXX" : "";
}

async function runWorkersAi() {
  if (!state.report || !state.analysis) return;
  if (state.ai.tab === "qa" && !state.ai.question.trim()) {
    showToast("Type a question about your scan first.");
    return;
  }

  state.ai.loading = true;
  render();

  const summary = buildItMarkdownSummary(state.report, state.analysis, state.ai.redactAiAndShare);
  const turnstileToken = await obtainTurnstileToken();

  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mode: state.ai.tab,
        scanSummary: summary.slice(0, 7800),
        question: state.ai.tab === "qa" ? state.ai.question.trim() : undefined,
        turnstileToken,
      }),
    });
    const data = (await res.json()) as AiAnalyzeResponse;
    state.ai.lastResponse = data;
    if (typeof data.budgetRemainingPct === "number") {
      state.ai.budgetRemainingPct = data.budgetRemainingPct;
    }
  } catch {
    state.ai.lastResponse = {
      ok: false,
      reason: "ai_unavailable",
      message: "Could not reach /api/analyze.",
      fallbackPrompt: summary,
    };
  } finally {
    state.ai.loading = false;
    render();
  }
}

function filterChecks(checks: DiagnosticCheck[]): DiagnosticCheck[] {
  if (state.tableFilter === "warnings") {
    return checks.filter((c) => c.status === "warn" || c.status === "fail" || c.tlsInspection === "inspected");
  }
  if (state.tableFilter === "w365") {
    return checks.filter((c) => c.category === "w365_native");
  }
  if (state.tableFilter === "citrix") {
    return checks.filter(
      (c) =>
        c.category === "citrix_gateway" ||
        c.category === "citrix_hdx_direct" ||
        c.category === "citrix_custom",
    );
  }
  if (state.tableFilter === "plugins") {
    return checks.filter((c) => c.category === "client_host" || c.id.includes("-PLUGIN-"));
  }
  return checks;
}

function renderStatusLabel(c: DiagnosticCheck): string {
  if (c.status === "pass") {
    if (c.protocol.includes("UDP 3478")) return "Direct UDP";
    if (c.protocol.includes("UDP 443")) return "EDT Ready";
    return "Healthy";
  }
  if (c.status === "warn") return "Warning";
  if (c.status === "fail") return "Blocked";
  if (c.status === "info") return "Info";
  return "Skipped";
}

function renderTlsLabel(tls: DiagnosticCheck["tlsInspection"]): { text: string; cls: string } {
  if (tls === "direct") return { text: "Direct", cls: "direct" };
  if (tls === "inspected") return { text: "Inspected (MITM)", cls: "inspected" };
  if (tls === "not_applicable") return { text: "N/A", cls: "not_applicable" };
  return { text: "Run Script", cls: "unverified" };
}

function renderTable(checks: DiagnosticCheck[]): string {
  const visible = filterChecks(checks);
  if (visible.length === 0) {
    return `<div class="empty-ledger">
      ${
        state.report
          ? "No checks match this filter."
          : 'Click <strong>Start Connection Check</strong> above to run browser probes across Windows 365 Native and Citrix Gateway.'
      }
    </div>`;
  }

  return `
    <div class="table-scroll">
      <table class="ledger-table">
        <thead>
          <tr>
            <th>Check Name</th>
            <th>Target Endpoint</th>
            <th>Protocol / Port</th>
            <th>TLS Inspection</th>
            <th>Status</th>
            <th class="num">Latency</th>
          </tr>
        </thead>
        <tbody>
          ${visible
            .map((c) => {
              const tls = renderTlsLabel(c.tlsInspection);
              const isOpen = state.expandedCheckId === c.id;
              return `
                <tr class="ledger-row" data-expand-check="${escapeHtml(c.id)}">
                  <td>
                    <div class="check-name">${escapeHtml(c.name)}</div>
                    <span class="check-origin">${escapeHtml(c.id)}${c.hostOnly ? " · HOST" : ""}</span>
                  </td>
                  <td class="check-target">${escapeHtml(c.target)}</td>
                  <td class="mono" style="font-size:12.5px; color:var(--muted); white-space:nowrap;">${escapeHtml(c.protocol)}</td>
                  <td><span class="tls-label ${tls.cls}">${tls.text}</span></td>
                  <td>
                    <span class="status-pill ${c.status}">
                      <span class="status-dot ${c.status}"></span>
                      ${escapeHtml(renderStatusLabel(c))}
                    </span>
                  </td>
                  <td class="num mono" style="white-space:nowrap;">${c.latencyMs !== null ? `${c.latencyMs} ms` : "--"}</td>
                </tr>
                ${
                  isOpen
                    ? `<tr>
                        <td colspan="6" class="row-detail-cell">
                          <div><strong>Summary:</strong> ${escapeHtml(c.summary)}</div>
                          ${c.tlsIssuer ? `<div style="margin-top:4px;"><strong>TLS Issuer:</strong> <span class="mono">${escapeHtml(c.tlsIssuer)}</span></div>` : ""}
                          ${c.remediation ? `<div style="margin-top:4px;"><strong>Fix / IT Guidance:</strong> ${escapeHtml(c.remediation)}</div>` : ""}
                          ${c.docUrl ? `<div style="margin-top:6px;"><a href="${escapeHtml(c.docUrl)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); font-weight:600;">Official Documentation &rarr;</a></div>` : ""}
                        </td>
                      </tr>`
                    : ""
                }
              `;
            })
            .join("")}
        </tbody>
      </table>
    </div>
  `;
}

function renderBaselineComparison(): string {
  if (!state.baselineReport || !state.report) return "";
  const diffs = compareReports(state.baselineReport, state.report);
  return `
    <section style="margin-top:32px;" aria-label="Before and after baseline comparison">
      <div class="section-head">
        <h3 class="section-title">Before / After Comparison</h3>
        <button type="button" class="btn btn-ghost btn-sm" id="btn-clear-baseline">Clear Baseline</button>
      </div>
      <div class="table-scroll">
        <table class="ledger-table">
          <thead>
            <tr>
              <th>Check</th>
              <th>Before</th>
              <th>After</th>
              <th class="num">Delta</th>
              <th>Change</th>
            </tr>
          </thead>
          <tbody>
            ${diffs
              .map(
                (d) => `
                <tr>
                  <td class="check-name">${escapeHtml(d.name)}</td>
                  <td class="mono">${escapeHtml(d.beforeStatus)} ${d.beforeMs !== null ? `(${d.beforeMs} ms)` : ""}</td>
                  <td class="mono">${escapeHtml(d.afterStatus)} ${d.afterMs !== null ? `(${d.afterMs} ms)` : ""}</td>
                  <td class="num mono">${d.deltaMs !== null ? `${d.deltaMs > 0 ? "+" : ""}${d.deltaMs} ms` : "--"}</td>
                  <td><span class="status-pill ${d.change === "improved" ? "pass" : d.change === "regressed" ? "fail" : "info"}">${escapeHtml(d.change)}</span></td>
                </tr>`,
              )
              .join("")}
          </tbody>
        </table>
      </div>
    </section>
  `;
}

function render() {
  const app = document.getElementById("app");
  if (!app) return;

  const checks = state.report?.checks ?? [];
  const actions = state.analysis?.priorityActions ?? [];

  app.innerHTML = `
    <header class="topbar">
      <div class="container topbar-inner">
        <div class="brand-lockup">
          <a href="https://tylermiranda.com" target="_blank" rel="noopener noreferrer" class="brand-owner">Tyler Miranda</a>
          <span class="brand-slash" aria-hidden="true">/</span>
          <span class="brand-tool">W365 Connection Analyzer</span>
        </div>
        <nav class="topbar-nav" aria-label="Primary links">
          <button type="button" class="link-btn" id="btn-open-tour">Guide</button>
          <button type="button" class="link-btn" id="btn-open-privacy">Privacy</button>
          <a href="https://github.com/tylermiranda" target="_blank" rel="noopener noreferrer">GitHub</a>
          <a href="https://www.linkedin.com/in/tyler-miranda-pro/" target="_blank" rel="noopener noreferrer">LinkedIn</a>
          <button type="button" class="theme-toggle" id="btn-toggle-theme" aria-label="Toggle dark mode" title="Toggle Dark / Light theme">
            ${
              state.theme === "dark"
                ? `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>`
                : `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>`
            }
          </button>
        </nav>
      </div>
    </header>

    <main class="container">
      <section class="launch-section" aria-label="Connection test setup">
        <div class="launch-grid" data-tour-target="launch">
          <div>
            <h1 class="launch-headline">Verify your Cloud PC path before you connect.</h1>
            <p class="launch-sub">
              Runs directly from your device across Microsoft Windows 365 and Citrix Gateway (Rendezvous v2 EDT &amp; HDX Direct). Zero sign-in required. Nothing is probed until you click Start.
            </p>
            <div class="segmented" role="group" aria-label="Protocol profile">
              <button type="button" data-profile="all" class="${state.profile === "all" ? "active" : ""}">W365 + Citrix</button>
              <button type="button" data-profile="w365" class="${state.profile === "w365" ? "active" : ""}">Windows 365 Native</button>
              <button type="button" data-profile="citrix" class="${state.profile === "citrix" ? "active" : ""}">Citrix HDX Plus</button>
            </div>
            <div>
              <button type="button" class="custom-target-toggle" id="btn-toggle-custom">
                ${state.showCustomTarget ? "Hide custom Workspace or NetScaler FQDN" : "+ Add custom Workspace or NetScaler FQDN"}
              </button>
            </div>
            ${
              state.showCustomTarget
                ? `<div class="custom-target-panel">
                    <div class="field-group">
                      <label for="input-workspace-fqdn">Citrix Workspace URL (optional)</label>
                      <input id="input-workspace-fqdn" type="text" placeholder="company.cloud.com" value="${escapeHtml(state.workspaceFqdn)}" />
                      <span class="field-hint">Tested directly from your browser/script.</span>
                    </div>
                    <div class="field-group">
                      <label for="input-netscaler-fqdn">Custom NetScaler Gateway FQDN (optional)</label>
                      <input id="input-netscaler-fqdn" type="text" placeholder="citrix.company.com" value="${escapeHtml(state.netscalerFqdn)}" />
                      <span class="field-hint">TCP 443 in browser; raw UDP 443 EDT in script.</span>
                    </div>
                    ${state.customError ? `<div class="field-error" style="grid-column:1/-1;">${escapeHtml(state.customError)}</div>` : ""}
                  </div>`
                : ""
            }
          </div>

          <div class="launch-card">
            <button type="button" class="btn btn-primary" id="btn-start-check" ${state.isRunning ? "disabled" : ""}>
              ${state.isRunning ? "Running Checks..." : "Start Connection Check"}
            </button>
            <button type="button" class="btn btn-secondary" id="btn-focus-companion">
              Run Deep Local Script (.ps1 / .sh)
            </button>
            <div style="display:flex; justify-content:center; gap:12px;">
              <button type="button" class="btn btn-ghost" id="btn-import-json">Import JSON</button>
              ${
                state.report
                  ? `<button type="button" class="btn btn-ghost" id="btn-save-baseline">Set as Baseline</button>`
                  : ""
              }
            </div>
            <input type="file" id="file-import-input" accept=".json,application/json" style="display:none;" />
          </div>
        </div>
      </section>

      ${renderVerdictAndSchematic(state.report, state.analysis, state.isRunning)}

      <div class="main-split">
        <div>
          ${
            actions.length > 0
              ? `<section class="priority-stack" aria-label="Priority actions">
                  ${actions
                    .map(
                      (a) => `
                    <article class="priority-card ${a.severity}">
                      <div class="priority-top">
                        <div>
                          <h3 class="priority-title">${escapeHtml(a.title)}</h3>
                          <p class="priority-body">${escapeHtml(a.plainEnglish)}</p>
                        </div>
                      </div>
                      <details class="priority-details">
                        <summary>Show IT Firewall &amp; Zscaler Bypass Rules</summary>
                        <p>
                          ${escapeHtml(a.itRemediation)}
                          ${a.docUrl ? ` <a href="${escapeHtml(a.docUrl)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); font-weight:600;">Official Docs &rarr;</a>` : ""}
                        </p>
                      </details>
                    </article>`,
                    )
                    .join("")}
                </section>`
              : ""
          }

          <section id="diagnostics-ledger" aria-label="Endpoint diagnostics">
            <div class="section-head">
              <h2 class="section-title">Endpoint Diagnostics</h2>
              <div class="filter-pills" role="group" aria-label="Filter checks">
                <button type="button" class="filter-pill ${state.tableFilter === "all" ? "active" : ""}" data-filter="all">All (${checks.length})</button>
                <button type="button" class="filter-pill ${state.tableFilter === "warnings" ? "active" : ""}" data-filter="warnings">Warnings</button>
                <button type="button" class="filter-pill ${state.tableFilter === "w365" ? "active" : ""}" data-filter="w365">Windows 365</button>
                <button type="button" class="filter-pill ${state.tableFilter === "citrix" ? "active" : ""}" data-filter="citrix">Citrix</button>
                <button type="button" class="filter-pill ${state.tableFilter === "plugins" ? "active" : ""}" data-filter="plugins">Plugins &amp; Client</button>
              </div>
            </div>
            ${renderTable(checks)}
          </section>

          ${renderBaselineComparison()}
        </div>

        <aside class="sticky-rail" aria-label="Companion script and assistant">
          ${renderCompanionCard(state.companion, state.profile, state.workspaceFqdn, state.netscalerFqdn)}
          ${renderAiAndExportCard(state.ai, state.report, state.analysis)}
        </aside>
      </div>
    </main>

    <footer class="site-footer">
      <div class="container footer-inner">
        <div>
          &copy; 2026 <a href="https://tylermiranda.com" target="_blank" rel="noopener noreferrer">Tyler Miranda</a>
          &middot; Inspired by <a href="https://github.com/PaulCollinge/W365ConnectivityTool" target="_blank" rel="noopener noreferrer">Paul Collinge's W365ConnectivityTool</a> (MIT)
        </div>
        <div class="footer-links">
          <button type="button" id="btn-footer-privacy" style="background:none;border:none;color:inherit;cursor:pointer;font-size:inherit;">Privacy Policy</button>
          <a href="${DOC_LINKS.turnstilePrivacy}" target="_blank" rel="noopener noreferrer">Cloudflare Turnstile Notice</a>
        </div>
      </div>
    </footer>

    <dialog id="privacy-dialog" class="privacy-dialog">
      <h3 style="margin:0 0 10px;">Privacy &amp; Data Handling</h3>
      <ul style="margin:0 0 16px; padding-left:18px; color:var(--muted); font-size:13.5px;">
        <li><strong>Zero sign-in &amp; zero credentials:</strong> This tool never requests Microsoft, Entra ID, or Citrix credentials.</li>
        <li><strong>Direct device probes:</strong> Endpoint checks run from your browser or local companion script, never proxied from our server.</li>
        <li><strong>Strict script privacy:</strong> The static SHA-256 companion scripts never read your OS username or Wi-Fi SSID.</li>
        <li><strong>15-minute ephemeral auto-upload:</strong> Optional script auto-upload stores JSON in Cloudflare D1 for at most 15 minutes and deletes it immediately after your browser merges it.</li>
        <li><strong>Workers AI &amp; Turnstile:</strong> Optional AI analysis uses zero-data-retention Cloudflare Workers AI with IP and hostname redaction enabled by default, protected by invisible Cloudflare Turnstile subject to the <a href="${DOC_LINKS.turnstilePrivacy}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); font-weight:600;">Cloudflare Turnstile Privacy Addendum</a>.</li>
      </ul>
      <div style="text-align:right;">
        <button type="button" class="btn btn-primary btn-sm" id="btn-close-privacy">Close</button>
      </div>
    </dialog>

    ${state.toast ? `<div class="toast" role="status">${escapeHtml(state.toast)}</div>` : ""}
  `;

  wireEvents();
  walkthrough.syncPosition();
}

function downloadFile(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function wireEvents() {
  document.getElementById("btn-toggle-theme")?.addEventListener("click", () => {
    state.theme = state.theme === "dark" ? "light" : "dark";
    applyTheme();
    render();
  });

  document.querySelectorAll<HTMLButtonElement>("[data-profile]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.profile = btn.dataset.profile as ProtocolProfile;
      render();
    });
  });

  document.getElementById("btn-toggle-custom")?.addEventListener("click", () => {
    state.showCustomTarget = !state.showCustomTarget;
    render();
  });

  document.getElementById("input-workspace-fqdn")?.addEventListener("input", (e) => {
    state.workspaceFqdn = (e.target as HTMLInputElement).value;
    state.customError = null;
  });

  document.getElementById("input-netscaler-fqdn")?.addEventListener("input", (e) => {
    state.netscalerFqdn = (e.target as HTMLInputElement).value;
    state.customError = null;
  });

  document.getElementById("btn-start-check")?.addEventListener("click", () => {
    void runBrowserCheck();
  });

  document.getElementById("btn-focus-companion")?.addEventListener("click", () => {
    document.getElementById("companion-section")?.scrollIntoView({ behavior: "smooth" });
    if (!state.companion.session) {
      void mintCompanionSession();
    }
  });

  document.getElementById("btn-import-json")?.addEventListener("click", () => {
    document.getElementById("file-import-input")?.click();
  });

  document.getElementById("file-import-input")?.addEventListener("change", async (e) => {
    const file = (e.target as HTMLInputElement).files?.[0];
    if (!file) return;
    try {
      const parsed = parseImportedScanJson(JSON.parse(await file.text()));
      const merged = mergeReports(state.report, parsed);
      setReport(merged);
      render();
      showToast(`Imported ${parsed.checks.length} checks from ${file.name}.`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Invalid JSON scan file.");
    }
  });

  document.getElementById("btn-save-baseline")?.addEventListener("click", () => {
    if (state.report) {
      state.baselineReport = JSON.parse(JSON.stringify(state.report));
      render();
      showToast("Saved current scan as Before baseline. Run another check to compare.");
    }
  });

  document.getElementById("btn-clear-baseline")?.addEventListener("click", () => {
    state.baselineReport = null;
    render();
  });

  document.querySelectorAll<HTMLButtonElement>("[data-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.tableFilter = btn.dataset.filter as AppState["tableFilter"];
      render();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-jump-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const f = btn.dataset.jumpFilter as AppState["tableFilter"];
      if (f) state.tableFilter = f;
      render();
      document.getElementById("diagnostics-ledger")?.scrollIntoView({ behavior: "smooth" });
    });
  });

  document.querySelectorAll<HTMLTableRowElement>("[data-expand-check]").forEach((row) => {
    row.addEventListener("click", () => {
      const id = row.dataset.expandCheck ?? null;
      state.expandedCheckId = state.expandedCheckId === id ? null : id;
      render();
    });
  });

  // Companion script rail
  document.querySelectorAll<HTMLButtonElement>("[data-script-os]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.companion.osTab = btn.dataset.scriptOs as "windows" | "macos";
      if (state.companion.showSource) {
        void loadStaticScriptSource();
      } else {
        render();
      }
    });
  });

  document.querySelectorAll<HTMLInputElement>("[data-plugin-toggle]").forEach((input) => {
    input.addEventListener("change", () => {
      const id = input.dataset.pluginToggle as PluginCheckId;
      const next = new Set(state.companion.selectedPlugins);
      if (input.checked) {
        next.add(id);
      } else {
        next.delete(id);
      }
      state.companion.selectedPlugins = normalizePluginSelection(Array.from(next));
      render();
    });
  });

  document.getElementById("btn-mint-session")?.addEventListener("click", () => {
    void mintCompanionSession();
  });

  document.getElementById("btn-copy-cmd")?.addEventListener("click", async () => {
    await ensureCompanionSession({ startPolling: true });
    const cmd = buildHomeOneLiner(
      state.companion.osTab,
      state.companion.session,
      state.profile,
      state.workspaceFqdn,
      state.netscalerFqdn,
      state.companion.selectedPlugins,
    );
    await navigator.clipboard.writeText(cmd);
    const shell = state.companion.osTab === "windows" ? "PowerShell" : "Terminal";
    showToast(`Copied one-liner. Paste into ${shell} to run and upload live.`);
  });

  document.getElementById("btn-copy-manual-cmd")?.addEventListener("click", async () => {
    await ensureCompanionSession({ startPolling: true });
    const cmd = buildCompanionCommand(
      state.companion.osTab,
      state.companion.session,
      state.profile,
      state.workspaceFqdn,
      state.netscalerFqdn,
      state.companion.selectedPlugins,
    );
    await navigator.clipboard.writeText(cmd);
    showToast("Copied manual command to clipboard.");
  });

  const handleManualTextCopy = () => {
    void ensureCompanionSession({ startPolling: true });
  };
  document.getElementById("companion-cmd-text")?.addEventListener("copy", handleManualTextCopy);
  document.getElementById("companion-manual-cmd-text")?.addEventListener("copy", handleManualTextCopy);

  document.getElementById("btn-toggle-source")?.addEventListener("click", () => {
    state.companion.showSource = !state.companion.showSource;
    if (state.companion.showSource) {
      void loadStaticScriptSource();
    } else {
      render();
    }
  });

  // AI & Export rail
  document.querySelectorAll<HTMLButtonElement>("[data-ai-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.ai.tab = btn.dataset.aiTab as AiMode;
      render();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-qa-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.ai.question = btn.dataset.qaPreset ?? "";
      render();
    });
  });

  document.getElementById("ai-question-input")?.addEventListener("input", (e) => {
    state.ai.question = (e.target as HTMLInputElement).value;
  });

  document.getElementById("btn-run-ai")?.addEventListener("click", () => {
    void runWorkersAi();
  });

  document.getElementById("btn-copy-fallback")?.addEventListener("click", async () => {
    if (state.ai.lastResponse?.fallbackPrompt) {
      await navigator.clipboard.writeText(state.ai.lastResponse.fallbackPrompt);
      showToast("Copied fallback prompt to clipboard.");
    }
  });

  document.getElementById("toggle-redact")?.addEventListener("change", (e) => {
    state.ai.redactAiAndShare = (e.target as HTMLInputElement).checked;
    render();
  });

  document.getElementById("btn-copy-it")?.addEventListener("click", async () => {
    if (!state.report || !state.analysis) return;
    // IT Summary defaults to full context unless user explicitly wants redacted copy?
    // Respect user's toggle if they turned it on after inspecting, or use clear non-redacted default when requested.
    const md = buildItMarkdownSummary(state.report, state.analysis, false);
    await navigator.clipboard.writeText(md);
    showToast("Copied IT diagnostic summary (Markdown).");
  });

  document.getElementById("btn-share-link")?.addEventListener("click", async () => {
    if (!state.report) return;
    const encoded = await encodeZResults(state.report, state.ai.redactAiAndShare);
    const shareUrl = `${window.location.origin}${window.location.pathname}#zresults=${encoded}`;
    await navigator.clipboard.writeText(shareUrl);
    showToast(
      state.ai.redactAiAndShare
        ? "Copied redacted share link (#zresults=)."
        : "Copied share link (#zresults=).",
    );
  });

  document.getElementById("btn-download-json")?.addEventListener("click", () => {
    if (!state.report) return;
    const safe = sanitizeReportForExport(state.report, state.ai.redactAiAndShare);
    downloadFile("w365check-results.json", JSON.stringify(safe, null, 2), "application/json");
  });

  document.getElementById("btn-download-csv")?.addEventListener("click", () => {
    if (!state.report) return;
    downloadFile("w365check-results.csv", buildChecksCsv(state.report, state.ai.redactAiAndShare), "text/csv");
  });

  document.getElementById("btn-open-tour")?.addEventListener("click", () => {
    walkthrough.start(0);
  });

  // Privacy modal
  const openPrivacy = () => {
    (document.getElementById("privacy-dialog") as HTMLDialogElement | null)?.showModal();
  };
  document.getElementById("btn-open-privacy")?.addEventListener("click", openPrivacy);
  document.getElementById("btn-footer-privacy")?.addEventListener("click", openPrivacy);
  document.getElementById("btn-close-privacy")?.addEventListener("click", () => {
    (document.getElementById("privacy-dialog") as HTMLDialogElement | null)?.close();
  });
}

async function bootstrap() {
  applyTheme();
  render();

  if (shouldAutoStartWalkthrough(window.location.hash, getSafeStorage())) {
    window.requestAnimationFrame(() => walkthrough.start(0));
  }

  // Fetch non-probing app health metadata (Turnstile sitekey + verified hashes)
  try {
    const res = await fetch("/api/health", { cache: "no-store" });
    if (res.ok) {
      const health = (await res.json()) as HealthResponse;
      state.turnstileSiteKey = health.turnstileSiteKey;
    }
  } catch {
    // Keep default local dummy key
  }

  // Decode shared #zresults= link immediately if present (never runs silent probes on plain visits)
  const hash = window.location.hash;
  if (hash.startsWith("#zresults=")) {
    try {
      const decoded = await decodeZResults(hash.slice("#zresults=".length));
      setReport(decoded);
      render();
      showToast("Loaded shared diagnostic report.");
    } catch {
      showToast("Could not decode shared report link.");
    }
  } else {
    // Pre-mint an ephemeral 15-min token so the default one-liner is immediately copy-ready
    void mintCompanionSession({ silent: true, startPolling: false });
  }
}

void bootstrap();

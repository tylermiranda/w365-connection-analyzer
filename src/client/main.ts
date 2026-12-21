import "./styles/main.css";
import {
  DEFAULT_ENABLED_PLUGINS,
  type AiAnalyzeResponse,
  type AiMode,
  type AnalysisResult,
  type BrowserFamily,
  type DiagnosticCheck,
  type FeedbackCategory,
  type FeedbackResponse,
  type HealthResponse,
  type OsFamily,
  type PluginCheckId,
  type ProtocolProfile,
  type ScanReport,
  type SessionCreateResponse,
  type SessionGetResponse,
  type TelemetryCheckSample,
  type TelemetryEventRequest,
  type UdpProbeState,
} from "../shared/types";
import { validateCustomFqdn } from "../shared/fqdn";
import { buildAiScanSnapshot } from "./analysis/ai-snapshot";
import { analyzeScanReport } from "./analysis/engine";
import {
  buildChecksCsv,
  buildItMarkdownSummary,
  compareReports,
  decodeZResults,
  encodeZResults,
  mergeReports,
  parseImportedScanJson,
  sanitizeDocUrl,
} from "./analysis/merge";
import { sanitizeReportForExport } from "./analysis/redact";
import { DOC_LINKS, PAYPAL_TIP_URL, REPO_URL } from "./config";
import { runBrowserEndpointProbes } from "./probes/endpoints";
import {
  buildEdgeChecks,
  fetchEdgeInfo,
  runBrowserCapabilityCheck,
  runSpeedAndLatencyProbes,
} from "./probes/network";
import { attachPopLatencies, runBrowserPopDiscovery } from "./probes/pops";
import { runWebRtcStunProbe } from "./probes/webrtc";
import { renderAiAndExportCard, type AiUiState } from "./ui/ai-panel";
import {
  buildCompanionCommand,
  buildHomeOneLiner,
  buildOfflineCommand,
  normalizePluginSelection,
  renderCompanionCard,
  type CompanionTab,
  type CompanionUiState,
} from "./ui/companion-panel";
import {
  markDeepScanPromptSuppressed,
  renderDeepScanDialogInner,
  shouldOpenDeepScanPrompt,
  type DeepScanModalStep,
  type DeepScanPromptUiState,
} from "./ui/deep-scan-modal";
import { renderFeedbackDialogInner, type FeedbackUiState } from "./ui/feedback-modal";
import { renderAllClearBanner, renderDeepScanScorecard } from "./ui/deep-scan-panel";
import { GlobeController, type MapProjectionMode } from "./ui/globe-canvas";
import {
  buildGlobeSceneData,
  renderPopGlobePanel,
  type GlobeRouteFilter,
} from "./ui/pop-map-panel";
import { renderVerdictAndSchematic } from "./ui/path-map";
import {
  createInitialScanStages,
  renderLiveScanStage,
  type ScanStageId,
  type ScanStageItem,
} from "./ui/scan-stage";
import {
  parseSessionUploadHash,
  renderSessionUploadDialogInner,
  type SessionUploadTarget,
  type SessionUploadUiState,
} from "./ui/session-upload";
import { mountStatsPage } from "./ui/stats-page";
import {
  renderLatencyAndWaterfallCard,
  renderVdiExperiencePredictor,
} from "./ui/telemetry-visuals";
import {
  parseTipAmountOption,
  renderTipJarCard,
  type TipAmountOption,
} from "./ui/tip-jar";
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
  tableFilter: "all" | "deep" | "host" | "passed" | "warnings" | "w365" | "citrix" | "plugins";
  expandedCheckId: string | null;
  deepScanJustMerged: boolean;
  globeRouteFilter: GlobeRouteFilter;
  globeFocusNode: string | null;
  globeProjection: MapProjectionMode;
  scanStages: ScanStageItem[];
  turnstileSiteKey: string;
  companion: CompanionUiState;
  deepScanPrompt: DeepScanPromptUiState;
  sessionUpload: SessionUploadUiState;
  ai: AiUiState;
  feedback: FeedbackUiState;
  tipAmount: TipAmountOption;
  isExportingBundle: boolean;
  toast: string | null;
}

const savedTheme =
  typeof localStorage !== "undefined" && localStorage.getItem("w365check-theme") === "dark"
    ? "dark"
    : "light";

const state: AppState = {
  theme: savedTheme,
  profile: "citrix",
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
  deepScanJustMerged: false,
  globeRouteFilter: "all",
  globeFocusNode: null,
  globeProjection: "globe",
  scanStages: [],
  turnstileSiteKey: "",
  companion: {
    osTab: typeof navigator !== "undefined" && /Mac/i.test(navigator.userAgent) ? "macos" : "windows",
    selectedPlugins: [...DEFAULT_ENABLED_PLUGINS],
    session: null,
    polling: false,
    mergedNotice: null,
    clientMerged: false,
    hostMerged: false,
    clientCheckCount: 0,
    hostCheckCount: 0,
    showSource: false,
    sourceCode: null,
    showOneLiner: false,
  },
  deepScanPrompt: {
    open: false,
    step: "overview",
    showSource: false,
    dontAskAgain: false,
    copiedTarget: null,
  },
  sessionUpload: {
    open: false,
    target: null,
    uploading: false,
    fileName: null,
    checkCount: null,
    uploaded: false,
    error: null,
    hasParsedFallback: false,
  },
  ai: {
    tab: "summary",
    loading: false,
    question: "",
    redactAiAndShare: true,
    lastResponse: null,
    budgetRemainingPct: null,
    exportingBundle: false,
  },
  feedback: {
    open: false,
    category: "bug",
    title: "",
    description: "",
    contact: "",
    attachDiagnostics: true,
    showPreview: false,
    submitting: false,
    error: null,
    createdIssue: null,
    fallbackUrl: null,
  },
  tipAmount: 5,
  isExportingBundle: false,
  toast: null,
};

let pollTimer: number | null = null;
let toastTimer: number | null = null;
let deepScanCopiedTimer: number | null = null;
let mergeHighlightTimer: number | null = null;
let lastUploadedReportFallback: ScanReport | null = null;
let lastUploadedRawJson: string | null = null;
let snapshotHydrationPromise: Promise<void> | null = null;
let lastLocalOsTab: "windows" | "macos" =
  typeof navigator !== "undefined" && /Mac/i.test(navigator.userAgent) ? "macos" : "windows";
let clientErrorsSent = 0;
const turnstileWidgets = new Map<string, string>();
const CHECK_ID_SAFE_RE = /^[BLC]-[A-Z0-9-]{2,32}$/;
const globeController = new GlobeController({
  onNodeSelect: (node) => {
    state.globeFocusNode = node?.id ?? null;
    document.querySelectorAll<HTMLElement>("[data-globe-focus]").forEach((el) => {
      el.classList.toggle("active", el.dataset.globeFocus === state.globeFocusNode);
    });
  },
});

function updateScanStage(id: ScanStageId, status: ScanStageItem["status"], metric: string) {
  const stage = state.scanStages.find((s) => s.id === id);
  if (!stage) return;
  stage.status = status;
  stage.metric = metric;
  const host = document.getElementById("live-scan-stage-mount");
  if (host) {
    host.innerHTML = renderLiveScanStage(state.scanStages, state.isRunning);
  }
}

function detectClientFamilies(): { osFamily: OsFamily; browserFamily: BrowserFamily } {
  const ua = typeof navigator !== "undefined" ? navigator.userAgent : "";
  const osFamily: OsFamily = /Windows/i.test(ua)
    ? "windows"
    : /iPhone|iPad|iPod/i.test(ua)
      ? "ios"
      : /Android/i.test(ua)
        ? "android"
        : /Mac OS X|Macintosh/i.test(ua)
          ? "macos"
          : /Linux/i.test(ua)
            ? "linux"
            : "other";

  const browserFamily: BrowserFamily = /Edg\//i.test(ua)
    ? "edge"
    : /Firefox\//i.test(ua)
      ? "firefox"
      : /Chrome\//i.test(ua) && !/Edg\//i.test(ua)
        ? "chrome"
        : /Safari\//i.test(ua) && !/Chrome\//i.test(ua)
          ? "safari"
          : "other";

  return { osFamily, browserFamily };
}

function toScoreBucket(score: number): TelemetryEventRequest["scoreBucket"] {
  if (score >= 90) return "90-100";
  if (score >= 80) return "80-89";
  if (score >= 60) return "60-79";
  if (score >= 40) return "40-59";
  return "0-39";
}

function toUdpState(check: DiagnosticCheck | undefined): UdpProbeState {
  if (!check) return "untested";
  if (check.status === "pass") return "pass";
  if (check.status === "warn") return "warn";
  if (check.status === "fail") return "fail";
  return "untested";
}

function toTelemetryChecks(checks: DiagnosticCheck[]): TelemetryCheckSample[] {
  return checks
    .filter((c) => c.category !== "citrix_custom" && CHECK_ID_SAFE_RE.test(c.id))
    .slice(0, 50)
    .map((c) => ({
      id: c.id,
      status: c.status,
      tlsInspected: c.tlsInspection === "inspected",
      latencyMs: c.latencyMs,
    }));
}

function sendTelemetry(payload: TelemetryEventRequest) {
  try {
    void fetch("/api/telemetry", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      keepalive: true,
    }).catch(() => {});
  } catch {
    // Telemetry is strictly best-effort
  }
}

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

const SAFE_CHECK_STATUSES = new Set(["pass", "warn", "fail", "info", "skipped"]);
const SAFE_ACTION_SEVERITIES = new Set(["fail", "warn", "info"]);

function safeCheckStatusClass(status: unknown): string {
  return typeof status === "string" && SAFE_CHECK_STATUSES.has(status) ? status : "info";
}

function safeSeverityClass(severity: unknown): string {
  return typeof severity === "string" && SAFE_ACTION_SEVERITIES.has(severity) ? severity : "info";
}

function formatLatencyMs(value: unknown): string {
  return typeof value === "number" && Number.isFinite(value) ? `${value} ms` : "--";
}

function validateCustomFqdnInputs(): { ok: true; workspaceFqdn: string; netscalerFqdn: string } | { ok: false; error: string } {
  if (state.profile === "w365") {
    return { ok: true, workspaceFqdn: "", netscalerFqdn: "" };
  }
  const wsCheck = validateCustomFqdn(state.workspaceFqdn);
  if (!wsCheck.valid) {
    return { ok: false, error: wsCheck.error ?? "Invalid Workspace hostname." };
  }
  const nsCheck = validateCustomFqdn(state.netscalerFqdn);
  if (!nsCheck.valid) {
    return { ok: false, error: nsCheck.error ?? "Invalid NetScaler Gateway hostname." };
  }
  return { ok: true, workspaceFqdn: wsCheck.normalized, netscalerFqdn: nsCheck.normalized };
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

function triggerDeepScanArrival() {
  state.deepScanJustMerged = true;
  if (mergeHighlightTimer) window.clearTimeout(mergeHighlightTimer);
  mergeHighlightTimer = window.setTimeout(() => {
    state.deepScanJustMerged = false;
    document.getElementById("deep-scan-scorecard")?.classList.remove("just-merged");
  }, 4500);

  window.requestAnimationFrame(() => {
    const el = document.getElementById("deep-scan-scorecard");
    if (!el) return;
    const reduced =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    el.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
  });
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
  const allowCustomCitrix = state.profile !== "w365";
  const wsCheck = allowCustomCitrix ? validateCustomFqdn(state.workspaceFqdn) : { valid: true, normalized: "" };
  const nsCheck = allowCustomCitrix ? validateCustomFqdn(state.netscalerFqdn) : { valid: true, normalized: "" };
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
  if (allowCustomCitrix) {
    state.workspaceFqdn = wsCheck.normalized;
    state.netscalerFqdn = nsCheck.normalized;
  }
  const activeWsFqdn = allowCustomCitrix ? state.workspaceFqdn : "";
  const activeNsFqdn = allowCustomCitrix ? state.netscalerFqdn : "";
  const sameProfileAsReport = state.report?.context.profile === state.profile;
  if (!sameProfileAsReport) {
    state.companion.clientMerged = false;
    state.companion.hostMerged = false;
    state.companion.clientCheckCount = 0;
    state.companion.hostCheckCount = 0;
    state.companion.mergedNotice = null;
  }
  state.isRunning = true;
  state.ai.lastResponse = null;
  state.scanStages = createInitialScanStages(state.profile);
  render();

  const startedPerf = performance.now();
  const startedAt = new Date().toISOString();
  const browserCapCheck = runBrowserCapabilityCheck();

  const edgePromise = fetchEdgeInfo().then((e) => {
    updateScanStage(
      "edge",
      "done",
      e?.colo ? `${e.colo}${e.city ? ` · ${e.city}` : ""}` : "Edge ready",
    );
    return e;
  });

  const speedPromise = runSpeedAndLatencyProbes().then((s) => {
    updateScanStage(
      "speed",
      "done",
      s.downloadMbps !== null
        ? `${s.downloadMbps} Mbps · ${s.edgeRttMs ?? "--"} ms`
        : s.edgeRttMs !== null
          ? `${s.edgeRttMs} ms RTT`
          : "Complete",
    );
    return s;
  });

  const popPromise = edgePromise.then((e) =>
    runBrowserPopDiscovery(state.profile, e).then((p) => {
      const afd = p.azureAfdEdge?.code ?? p.azureW365Gateway?.code;
      const ctx = p.citrixPrimaryPop?.city?.split(",")[0] ?? p.citrixPrimaryPop?.code;
      const label = [afd, ctx].filter(Boolean).join(" / ") || "Estimated";
      updateScanStage("pops", "done", label);
      return p;
    }),
  );

  const endpointsPromise = runBrowserEndpointProbes(
    state.profile,
    activeWsFqdn,
    activeNsFqdn,
  ).then((list) => {
    const w365List = list.filter((c) => c.category === "w365_native");
    const ctxList = list.filter(
      (c) => c.category === "citrix_gateway" || c.category === "citrix_custom",
    );
    if (state.profile !== "citrix") {
      const ok = w365List.filter((c) => c.status === "pass" || c.status === "warn").length;
      updateScanStage("w365", "done", `${ok}/${w365List.length} reachable`);
    }
    if (state.profile !== "w365") {
      const ok = ctxList.filter((c) => c.status === "pass" || c.status === "warn").length;
      updateScanStage("citrix", "done", `${ok}/${ctxList.length} reachable`);
    }
    return list;
  });

  const webrtcPromise =
    state.profile === "w365"
      ? Promise.resolve({ telemetry: null, checks: [] as DiagnosticCheck[] })
      : runWebRtcStunProbe().then((w) => {
          const nat = w.telemetry?.natType;
          const label =
            nat === "endpoint_independent"
              ? "Full Cone"
              : nat === "symmetric"
                ? "Symmetric NAT"
                : nat === "blocked"
                  ? "UDP Blocked"
                  : "Complete";
          updateScanStage("webrtc", "done", label);
          return w;
        });

  const [edge, speed, popRoutingRaw, endpointChecks, webrtcRes] = await Promise.all([
    edgePromise,
    speedPromise,
    popPromise,
    endpointsPromise,
    webrtcPromise,
  ]);

  const edgeChecks = buildEdgeChecks(edge, speed);
  const allChecks: DiagnosticCheck[] = [
    browserCapCheck,
    ...edgeChecks,
    ...endpointChecks,
    ...webrtcRes.checks,
  ];

  const popRouting = attachPopLatencies(popRoutingRaw, allChecks, speed.edgeRttMs);

  const browserReport: ScanReport = {
    schemaVersion: "1.0",
    context: {
      profile: state.profile,
      workspaceFqdn: activeWsFqdn || undefined,
      netscalerFqdn: activeNsFqdn || undefined,
      startedAt,
      completedAt: new Date().toISOString(),
      browserUserAgent: navigator.userAgent,
      screenInfo: `${window.screen.width}x${window.screen.height}@${window.devicePixelRatio}x`,
      sources: ["browser"],
    },
    edge,
    speed,
    webrtc: webrtcRes.telemetry,
    localClient: sameProfileAsReport ? (state.report?.localClient ?? null) : null,
    hostClient: sameProfileAsReport ? (state.report?.hostClient ?? null) : null,
    popRouting,
    checks: allChecks,
  };

  // Preserve any already-merged local script checks if the user re-runs browser probes for the same profile
  const existingLocalChecks = sameProfileAsReport
    ? (state.report?.checks.filter((c) => c.origin !== "browser") ?? [])
    : [];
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
  state.globeFocusNode =
    state.report?.popRouting?.azureAfdEdge || state.report?.popRouting?.azureW365Gateway
      ? "w365"
      : state.report?.popRouting?.citrixPrimaryPop
        ? "citrix"
        : "user";
  render();
  globeController.resetView();

  if (state.report && state.analysis) {
    const { osFamily, browserFamily } = detectClientFamilies();
    sendTelemetry({
      eventType: "scan_complete",
      profile: state.profile,
      verdict: state.analysis.overallVerdict,
      scoreBucket: toScoreBucket(state.analysis.overallScore),
      osFamily,
      browserFamily,
      tlsInspected: state.analysis.tlsInspectionDetected,
      usedScript:
        state.report.context.sources.includes("local_script") ||
        state.report.context.sources.includes("host_script"),
      usedCustomTarget: Boolean(activeWsFqdn || activeNsFqdn),
      durationMs: Math.round(performance.now() - startedPerf),
      checks: toTelemetryChecks(allChecks),
    });
  }

  // Ensure a fresh session token is ready and listening if the user runs the local script next
  void ensureCompanionSession({ startPolling: true });

  const hasOpenDialog = Boolean(
    document.querySelector("dialog[open]") || walkthrough.isActive(),
  );
  if (shouldOpenDeepScanPrompt(state.report, getSafeStorage(), { hasOpenDialog })) {
    openDeepScanDialog();
  }
}

async function syncClientSnapshotToSession() {
  const session = state.companion.session;
  const report = state.report;
  if (!session || !report) return;
  const clientChecks = report.checks.filter((c) => !c.hostOnly && c.origin !== "host_script");
  if (clientChecks.length === 0 && !report.localClient && !report.edge && !report.speed) return;
  try {
    const safe = sanitizeReportForExport(
      {
        ...report,
        hostClient: null,
        checks: clientChecks,
        context: {
          ...report.context,
          sources: report.context.sources.filter((s) => s !== "host_script"),
        },
      },
      false,
    );
    await fetch(`/api/sessions/${session.sessionId}?slot=snapshot`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "X-Write-Token": session.writeToken,
      },
      body: JSON.stringify(safe),
      keepalive: true,
    });
  } catch {
    // Snapshot caching is strictly best-effort
  }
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
    state.companion.clientMerged = false;
    state.companion.hostMerged = false;
    state.companion.clientCheckCount = 0;
    state.companion.hostCheckCount = 0;
    render();
    if (state.deepScanPrompt.open) {
      syncDeepScanDialog(false);
    }
    if (shouldPoll) {
      startSessionPolling(session.sessionId);
    }
    if (state.report) {
      void syncClientSnapshotToSession();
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
    if (state.deepScanPrompt.open) {
      syncDeepScanDialog(false);
    }
    startSessionPolling(existing.sessionId);
  }
  if (state.report) {
    void syncClientSnapshotToSession();
  }
}

function startSessionPolling(sessionId: string) {
  if (pollTimer) window.clearInterval(pollTimer);
  pollTimer = window.setInterval(async () => {
    try {
      const res = await fetch(`/api/sessions/${sessionId}?consume=1`, { cache: "no-store" });
      if (res.status === 404) {
        stopSessionPolling();
        if (!state.companion.clientMerged || !state.companion.hostMerged) {
          state.companion.session = null;
          render();
        }
        return;
      }
      if (!res.ok) return;
      const data = (await res.json()) as SessionGetResponse;
      const hasClientPayload = Boolean(data.payload);
      const hasHostPayload = Boolean(data.hostPayload);

      if (hasClientPayload || hasHostPayload) {
        const { osFamily, browserFamily } = detectClientFamilies();

        if (hasClientPayload) {
          const incoming = parseImportedScanJson(data.payload);
          const merged = mergeReports(state.report, incoming);
          setReport(merged);
          const passCount = incoming.checks.filter((c) => c.status === "pass").length;
          state.companion.clientMerged = true;
          state.companion.clientCheckCount = incoming.checks.length;
          state.companion.mergedNotice = `Merged ${incoming.checks.length} local checks (${passCount} passed).`;
          if (!hasHostPayload && !state.companion.hostMerged) {
            // Cache combined Browser + Client Device snapshot in the ephemeral 15m session so VDA local-view fallback has full context
            void syncClientSnapshotToSession();
          }
          if (state.deepScanPrompt.open && !hasHostPayload && !state.companion.hostMerged) {
            // Keep modal open and seamlessly advance to Cloud PC / VDA Host Check with the same token
            state.deepScanPrompt.step = "host";
            state.companion.osTab = "host";
            state.companion.sourceCode = null;
            state.deepScanPrompt.copiedTarget = null;
            if (state.deepScanPrompt.showSource) {
              void loadStaticScriptSource();
            }
          }

          const w365Udp = incoming.checks.find((c) => c.id === "L-W365-SHORTPATH-UDP");
          const citrixEdt =
            incoming.checks.find((c) => c.id === "L-CTX-EDT-UDP443" && c.status === "pass") ??
            incoming.checks.find((c) => c.id === "L-CTX-EDT-SC-UDP443" && c.status === "pass") ??
            incoming.checks.find((c) => c.id === "L-CTX-EDT-UDP443" || c.id === "L-CTX-EDT-SC-UDP443");
          sendTelemetry({
            eventType: "script_merged",
            profile: state.profile,
            verdict: state.analysis?.overallVerdict,
            scoreBucket: state.analysis ? toScoreBucket(state.analysis.overallScore) : undefined,
            osFamily,
            browserFamily,
            tlsInspected: incoming.checks.some((c) => c.tlsInspection === "inspected"),
            udpW365State: toUdpState(w365Udp),
            udpCitrixState: toUdpState(citrixEdt),
            usedScript: true,
            usedCustomTarget: state.profile !== "w365" && Boolean(state.workspaceFqdn || state.netscalerFqdn),
            outcome: "client",
            checks: toTelemetryChecks(incoming.checks),
          });
        }

        if (hasHostPayload) {
          const incomingHost = parseImportedScanJson(data.hostPayload);
          const merged = mergeReports(state.report, incomingHost);
          setReport(merged);
          const passCount = incomingHost.checks.filter((c) => c.status === "pass").length;
          state.companion.hostMerged = true;
          state.companion.hostCheckCount = incomingHost.checks.length;
          state.companion.mergedNotice = state.companion.clientMerged
            ? `Merged local (${state.companion.clientCheckCount ?? 0}) + Cloud PC / VDA host (${incomingHost.checks.length}) checks.`
            : `Merged ${incomingHost.checks.length} Cloud PC / VDA host checks (${passCount} passed).`;

          sendTelemetry({
            eventType: "script_merged",
            profile: state.profile,
            verdict: state.analysis?.overallVerdict,
            scoreBucket: state.analysis ? toScoreBucket(state.analysis.overallScore) : undefined,
            osFamily,
            browserFamily,
            tlsInspected: incomingHost.checks.some((c) => c.tlsInspection === "inspected"),
            usedScript: true,
            usedCustomTarget: state.profile !== "w365" && Boolean(state.workspaceFqdn || state.netscalerFqdn),
            outcome: "host",
            checks: toTelemetryChecks(incomingHost.checks),
          });
        }

        const bothComplete =
          (state.companion.clientMerged || data.clientStatus === "consumed") &&
          (state.companion.hostMerged || data.hostStatus === "consumed");
        if (bothComplete) {
          state.companion.session = null;
          stopSessionPolling();
          if (state.deepScanPrompt.open) {
            closeDeepScanDialog();
          }
        } else {
          render();
          if (state.deepScanPrompt.open) {
            if (hasHostPayload) {
              closeDeepScanDialog();
            } else {
              syncDeepScanDialog(false, { resetScroll: true });
            }
          }
        }

        triggerDeepScanArrival();
        if (hasClientPayload && hasHostPayload) {
          showToast("Local + Cloud PC / VDA results merged live!");
        } else if (hasHostPayload) {
          showToast(
            state.companion.clientMerged
              ? "Cloud PC / VDA host results merged live!"
              : "Cloud PC / VDA host results merged! Same token still works on your local PC.",
          );
        } else {
          showToast("Local script merged! Run Cloud PC / VDA tab with the same token for host checks.");
        }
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
  if (state.deepScanPrompt.open) {
    syncDeepScanDialog(false);
  }
}

async function loadStaticScriptSource() {
  const requestedOs = state.companion.osTab;
  const path =
    requestedOs === "macos" ? "/scripts/w365check.sh" : "/scripts/w365check.ps1";
  state.companion.sourceCode = "Loading static script source...";
  render();
  if (state.deepScanPrompt.open) {
    syncDeepScanDialog(false);
  }
  try {
    const res = await fetch(path, { cache: "no-store" });
    if (state.companion.osTab !== requestedOs) return;
    state.companion.sourceCode = res.ok ? await res.text() : "Could not load script source.";
  } catch {
    if (state.companion.osTab !== requestedOs) return;
    state.companion.sourceCode = "Could not load script source.";
  }
  render();
  if (state.deepScanPrompt.open) {
    syncDeepScanDialog(false);
  }
}

async function obtainTurnstileToken(
  containerId: string,
  action: "ai_analyze" | "feedback_submit",
): Promise<string> {
  // Support Cloudflare official Invisible Turnstile when script loads, with clean dummy fallback on localhost
  const isLocal =
    window.location.hostname === "127.0.0.1" || window.location.hostname === "localhost";
  const win = window as unknown as {
    turnstile?: {
      render: (
        el: HTMLElement,
        opts: {
          sitekey: string;
          action?: string;
          size?: string;
          callback: (t: string) => void;
          "error-callback": () => void;
        },
      ) => string;
      reset?: (id: string) => void;
      remove?: (id: string) => void;
    };
  };

  if (!win.turnstile) {
    await new Promise<void>((resolve) => {
      const existingScript = document.querySelector('script[src*="challenges.cloudflare.com/turnstile"]');
      if (!existingScript) {
        const script = document.createElement("script");
        script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
        script.async = true;
        script.onload = () => resolve();
        script.onerror = () => resolve();
        document.head.appendChild(script);
      }
      window.setTimeout(resolve, 2500);
    });
  }

  const container = document.getElementById(containerId);
  if (win.turnstile && container) {
    const prevWidgetId = turnstileWidgets.get(containerId);
    if (prevWidgetId && win.turnstile.remove) {
      try {
        win.turnstile.remove(prevWidgetId);
      } catch {
        // Ignore stale widget removal errors
      }
    }
    container.innerHTML = "";
    return new Promise((resolve) => {
      const timeout = window.setTimeout(() => resolve(isLocal ? "XXXX.DUMMY.TOKEN.XXXX" : ""), 5000);
      try {
        const widgetId = win.turnstile!.render(container, {
          sitekey: state.turnstileSiteKey,
          action,
          callback: (tok: string) => {
            window.clearTimeout(timeout);
            resolve(tok);
          },
          "error-callback": () => {
            window.clearTimeout(timeout);
            resolve(isLocal ? "XXXX.DUMMY.TOKEN.XXXX" : "");
          },
        });
        turnstileWidgets.set(containerId, widgetId);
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

  const snapshot = buildAiScanSnapshot(state.report, state.analysis, state.ai.redactAiAndShare);
  const fallbackSummary = buildItMarkdownSummary(
    state.report,
    state.analysis,
    state.ai.redactAiAndShare,
  );
  const turnstileToken = await obtainTurnstileToken("turnstile-container", "ai_analyze");

  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mode: state.ai.tab,
        snapshot,
        question: state.ai.tab === "qa" ? state.ai.question.trim().slice(0, 220) : undefined,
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
      fallbackPrompt: fallbackSummary,
    };
  } finally {
    state.ai.loading = false;
    render();
  }
}

function filterChecks(checks: DiagnosticCheck[]): DiagnosticCheck[] {
  if (state.tableFilter === "deep") {
    return checks.filter((c) => c.origin !== "browser");
  }
  if (state.tableFilter === "host") {
    return checks.filter((c) => c.hostOnly || c.origin === "host_script");
  }
  if (state.tableFilter === "passed") {
    return checks.filter((c) => c.status === "pass");
  }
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

function renderSourceBadge(origin: DiagnosticCheck["origin"]): string {
  if (origin === "local_script") return `<span class="source-badge script">Script</span>`;
  if (origin === "host_script") return `<span class="source-badge host">Host</span>`;
  if (origin === "imported") return `<span class="source-badge script">Imported</span>`;
  return `<span class="source-badge browser">Browser</span>`;
}

function renderLatencyCell(c: DiagnosticCheck, maxLatencyMs: number): string {
  const isNonTimedCheck =
    (c.protocol === "VDI Plugin" || c.protocol === "VDI Host" || c.protocol === "Client") &&
    c.latencyMs === 0;
  if (isNonTimedCheck || typeof c.latencyMs !== "number" || !Number.isFinite(c.latencyMs)) {
    return `<span class="latency-text mono">--</span>`;
  }
  if (c.latencyMs <= 0) {
    return `<span class="latency-text mono">0 ms</span>`;
  }
  const pct = Math.max(8, Math.min(100, Math.round((c.latencyMs / maxLatencyMs) * 100)));
  const fillCls =
    c.status === "fail"
      ? "fail"
      : c.status === "warn" || c.latencyMs > 180
        ? "warn"
        : "pass";
  return `
    <div class="latency-cell">
      <div class="latency-track" aria-hidden="true"><div class="latency-fill ${fillCls}" style="width:${pct}%"></div></div>
      <span class="latency-text mono">${escapeHtml(formatLatencyMs(c.latencyMs))}</span>
    </div>
  `;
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
    const emptyTargetLabel =
      state.profile === "w365"
        ? "the Microsoft Windows 365 native path"
        : "Citrix Gateway (Rendezvous v2 &amp; HDX Direct)";
    return `<div class="empty-ledger">
      ${
        state.report
          ? "No checks match this filter."
          : `Click <strong>Start Connection Check</strong> above to run browser probes across ${emptyTargetLabel}.`
      }
    </div>`;
  }

  const maxLatencyMs = Math.max(
    60,
    ...visible.map((c) =>
      typeof c.latencyMs === "number" && Number.isFinite(c.latencyMs) && c.latencyMs > 0
        ? c.latencyMs
        : 0,
    ),
  );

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
              const statusCls = safeCheckStatusClass(c.status);
              const safeDoc = sanitizeDocUrl(c.docUrl);
              return `
                <tr class="ledger-row" data-expand-check="${escapeHtml(c.id)}">
                  <td>
                    <div class="check-name">${escapeHtml(c.name)}</div>
                    <div class="check-origin-row">
                      <span class="check-origin">${escapeHtml(c.id)}${c.hostOnly ? " · HOST" : ""}</span>
                      ${renderSourceBadge(c.origin)}
                    </div>
                  </td>
                  <td class="check-target">${escapeHtml(c.target)}</td>
                  <td class="mono" style="font-size:12.5px; color:var(--muted); white-space:nowrap;">${escapeHtml(c.protocol)}</td>
                  <td><span class="tls-label ${tls.cls}">${tls.text}</span></td>
                  <td>
                    <span class="status-pill ${statusCls}">
                      <span class="status-dot ${statusCls}"></span>
                      ${escapeHtml(renderStatusLabel(c))}
                    </span>
                  </td>
                  <td class="num">${renderLatencyCell(c, maxLatencyMs)}</td>
                </tr>
                ${
                  isOpen
                    ? `<tr>
                        <td colspan="6" class="row-detail-cell">
                          <div><strong>Summary:</strong> ${escapeHtml(c.summary)}</div>
                          ${c.tlsIssuer ? `<div style="margin-top:4px;"><strong>TLS Issuer:</strong> <span class="mono">${escapeHtml(c.tlsIssuer)}</span></div>` : ""}
                          ${c.remediation ? `<div style="margin-top:4px;"><strong>Fix / IT Guidance:</strong> ${escapeHtml(c.remediation)}</div>` : ""}
                          ${safeDoc ? `<div style="margin-top:6px;"><a href="${escapeHtml(safeDoc)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); font-weight:600;">Official Documentation &rarr;</a></div>` : ""}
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
              .map((d) => {
                const beforeText =
                  typeof d.beforeMs === "number" && Number.isFinite(d.beforeMs)
                    ? `(${d.beforeMs} ms)`
                    : "";
                const afterText =
                  typeof d.afterMs === "number" && Number.isFinite(d.afterMs)
                    ? `(${d.afterMs} ms)`
                    : "";
                const deltaText =
                  typeof d.deltaMs === "number" && Number.isFinite(d.deltaMs)
                    ? `${d.deltaMs > 0 ? "+" : ""}${d.deltaMs} ms`
                    : "--";
                return `
                <tr>
                  <td class="check-name">${escapeHtml(d.name)}</td>
                  <td class="mono">${escapeHtml(d.beforeStatus)} ${escapeHtml(beforeText)}</td>
                  <td class="mono">${escapeHtml(d.afterStatus)} ${escapeHtml(afterText)}</td>
                  <td class="num mono">${escapeHtml(deltaText)}</td>
                  <td><span class="status-pill ${d.change === "improved" ? "pass" : d.change === "regressed" ? "fail" : "info"}">${escapeHtml(d.change)}</span></td>
                </tr>`;
              })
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
  const deepCount = checks.filter((c) => c.origin !== "browser").length;
  const hostCount = checks.filter((c) => c.hostOnly || c.origin === "host_script").length;
  const passedCount = checks.filter((c) => c.status === "pass").length;
  const warningsCount = checks.filter(
    (c) => c.status === "warn" || c.status === "fail" || c.tlsInspection === "inspected",
  ).length;
  const effectiveProfile: ProtocolProfile = state.report?.context.profile ?? state.profile;
  const hasW365Checks = checks.some((c) => c.category === "w365_native");
  const hasCitrixChecks = checks.some(
    (c) =>
      c.category === "citrix_gateway" ||
      c.category === "citrix_hdx_direct" ||
      c.category === "citrix_custom",
  );
  const showW365Filter = effectiveProfile === "all" || effectiveProfile === "w365" || hasW365Checks;
  const showCitrixFilter = effectiveProfile === "all" || effectiveProfile === "citrix" || hasCitrixChecks;
  const launchSubCopy =
    state.profile === "w365"
      ? "Runs directly from your device across the Microsoft Windows 365 Native path (Azure Front Door, RD Gateway &amp; Shortpath). Zero sign-in required. Nothing is probed until you click Start."
      : "Runs directly from your device across Citrix Gateway (Rendezvous v2 EDT &amp; HDX Direct). Switch to Windows 365 Native anytime to check the Microsoft native path instead. Zero sign-in required.";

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
          <button type="button" class="link-btn" id="btn-open-feedback">Report Issue</button>
          <button type="button" class="link-btn" id="btn-open-privacy">Privacy</button>
          <a href="${REPO_URL}" target="_blank" rel="noopener noreferrer">GitHub</a>
          <a href="https://www.linkedin.com/in/tyler-miranda-pro/" target="_blank" rel="noopener noreferrer">LinkedIn</a>
          <a href="${PAYPAL_TIP_URL}" target="_blank" rel="noopener noreferrer" class="topbar-tip-link" title="Support W365 Connection Analyzer via PayPal">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M17 8h1a4 4 0 1 1 0 8h-1"/>
              <path d="M3 8h14v9a4 4 0 0 1-4 4H7a4 4 0 0 1-4-4Z"/>
            </svg>
            <span>Tip Jar</span>
          </a>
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
              ${launchSubCopy}
            </p>
            <div class="segmented" role="group" aria-label="Protocol profile">
              <button type="button" data-profile="citrix" class="${state.profile === "citrix" ? "active" : ""}">Citrix HDX Plus</button>
              <button type="button" data-profile="w365" class="${state.profile === "w365" ? "active" : ""}">Windows 365 Native</button>
            </div>
            ${
              state.profile !== "w365"
                ? `<div>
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
                  }`
                : ""
            }
          </div>

          <div class="launch-card">
            <button type="button" class="btn btn-primary" id="btn-start-check" ${state.isRunning ? "disabled" : ""}>
              ${state.isRunning ? "Running Checks..." : "Start Connection Check"}
            </button>
            <div style="display:flex; justify-content:center; flex-wrap:wrap; gap:10px;">
              <button type="button" class="btn btn-ghost" id="btn-import-json">Import JSON</button>
              <button type="button" class="btn btn-ghost" id="btn-paste-json" data-trigger-paste>Paste JSON</button>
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

      <div id="live-scan-stage-mount">
        ${renderLiveScanStage(state.scanStages, state.isRunning)}
      </div>

      ${renderVerdictAndSchematic(state.report, state.analysis, state.isRunning, state.profile, {
        isExportingBundle: state.isExportingBundle,
      })}

      ${renderPopGlobePanel(state.report, state.analysis, state.globeRouteFilter, state.globeFocusNode, state.globeProjection, state.profile)}

      ${renderVdiExperiencePredictor(state.report, state.analysis)}

      ${renderLatencyAndWaterfallCard(state.report, state.expandedCheckId)}

      ${renderDeepScanScorecard(state.report, state.analysis, { justMerged: state.deepScanJustMerged })}

      <div class="main-split">
        <div>
          ${
            actions.length > 0
              ? `<section class="priority-stack" aria-label="Priority actions">
                  ${actions
                    .map((a) => {
                      const safeDoc = sanitizeDocUrl(a.docUrl);
                      return `
                    <article class="priority-card ${safeSeverityClass(a.severity)}">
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
                          ${safeDoc ? ` <a href="${escapeHtml(safeDoc)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); font-weight:600;">Official Docs &rarr;</a>` : ""}
                        </p>
                      </details>
                    </article>`;
                    })
                    .join("")}
                </section>`
              : renderAllClearBanner(state.report, state.analysis)
          }

          <section id="diagnostics-ledger" aria-label="Endpoint diagnostics">
            <div class="section-head">
              <h2 class="section-title">Endpoint Diagnostics</h2>
              <div class="filter-pills" role="group" aria-label="Filter checks">
                <button type="button" class="filter-pill ${state.tableFilter === "all" ? "active" : ""}" data-filter="all">All (${checks.length})</button>
                ${
                  deepCount > 0
                    ? `<button type="button" class="filter-pill ${state.tableFilter === "deep" ? "active" : ""}" data-filter="deep">Deep Local (${deepCount})</button>`
                    : ""
                }
                ${
                  hostCount > 0
                    ? `<button type="button" class="filter-pill ${state.tableFilter === "host" ? "active" : ""}" data-filter="host">Host / VDA (${hostCount})</button>`
                    : ""
                }
                <button type="button" class="filter-pill ${state.tableFilter === "passed" ? "active" : ""}" data-filter="passed">Passed (${passedCount})</button>
                <button type="button" class="filter-pill ${state.tableFilter === "warnings" ? "active" : ""}" data-filter="warnings">Warnings (${warningsCount})</button>
                ${
                  showCitrixFilter
                    ? `<button type="button" class="filter-pill ${state.tableFilter === "citrix" ? "active" : ""}" data-filter="citrix">Citrix</button>`
                    : ""
                }
                ${
                  showW365Filter
                    ? `<button type="button" class="filter-pill ${state.tableFilter === "w365" ? "active" : ""}" data-filter="w365">Windows 365</button>`
                    : ""
                }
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
          ${renderTipJarCard(state.tipAmount)}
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
          <a href="${PAYPAL_TIP_URL}" target="_blank" rel="noopener noreferrer">Tip Jar (PayPal)</a>
          <button type="button" id="btn-footer-feedback" style="background:none;border:none;color:inherit;cursor:pointer;font-size:inherit;">Report Issue / Suggest Feature</button>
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
        <li><strong>PoP discovery &amp; 3D globe:</strong> Your approximate city-level location comes from Cloudflare Edge (<code class="mono">/api/edge</code>, rounded to ~1 km) solely to render the client-side 3D globe with zero external map tile servers. In browser-only mode, Citrix &amp; RDWeb CNAME PoPs are resolved via public DNS-over-HTTPS (<code class="mono">dns.google</code>, fallback <code class="mono">cloudflare-dns.com</code>) and Azure Front Door headers are estimated from our nearest Cloudflare Worker (<code class="mono">/api/pop-hint</code>); the Deep Local Script verifies both directly on your device.</li>
        <li><strong>Strict script privacy:</strong> The static SHA-256 companion scripts never read your OS username or Wi-Fi SSID.</li>
        <li><strong>15-minute ephemeral auto-upload:</strong> Optional script auto-upload stores JSON in Cloudflare D1 for at most 15 minutes using a dual-slot session token shared between your local device and Cloud PC / VDA host check (including a token-authenticated cache of your browser &amp; client checks so the Cloud PC / VDA upload page can display the combined end-to-end report if corporate firewalls block uploads); each upload slot is scrubbed immediately upon merge and the entire session deletes once both complete or expire.</li>
        <li><strong>Workers AI &amp; Turnstile:</strong> Optional AI analysis uses zero-data-retention Cloudflare Workers AI with IP and hostname redaction enabled by default, protected by invisible Cloudflare Turnstile subject to the <a href="${DOC_LINKS.turnstilePrivacy}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); font-weight:600;">Cloudflare Turnstile Privacy Addendum</a>.</li>
        <li><strong>Anonymous aggregate statistics:</strong> To spot failing endpoints, reliability trends, and abuse attempts, the app logs strictly anonymous counts (verdict, OS/browser family, country/PoP, check pass/fail/latency totals, AI guardrail block counts, and sanitized error codes). Raw IP addresses, hostnames, usernames, Wi-Fi SSIDs, and custom FQDNs are never recorded.</li>
        <li><strong>Issue reporting:</strong> Submitting the Report Issue / Suggest Feature form posts directly to this project's public GitHub repository; attaching a redacted diagnostic summary is optional and previewed before submit.</li>
      </ul>
      <div style="text-align:right;">
        <button type="button" class="btn btn-primary btn-sm" id="btn-close-privacy">Close</button>
      </div>
    </dialog>

    <dialog id="feedback-dialog" class="privacy-dialog feedback-dialog"></dialog>

    ${state.toast ? `<div class="toast" role="status">${escapeHtml(state.toast)}</div>` : ""}
  `;

  wireEvents();
  const globeViewport = document.getElementById("globe-viewport");
  if (globeViewport) {
    globeController.mount(globeViewport);
    globeController.setProjectionMode(state.globeProjection);
    globeController.updateScene(buildGlobeSceneData(state.report));
    globeController.setRouteFilter(state.globeRouteFilter);
    if (state.globeFocusNode) {
      globeController.focusNode(state.globeFocusNode);
    }
  }
  walkthrough.syncPosition();
}

function downloadFile(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function downloadBinaryFile(filename: string, bytes: Uint8Array, mime: string) {
  const blob = new Blob([bytes as BlobPart], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function exportReportBundle() {
  if (!state.report || !state.analysis || state.isExportingBundle) return;

  const globeSnapshot = globeController.captureSnapshot();
  state.isExportingBundle = true;
  state.ai.exportingBundle = true;
  render();

  try {
    const { createExportZipBundle } = await import("./export/zip-bundle");
    const aiOutput =
      state.ai.lastResponse?.ok && state.ai.lastResponse.content
        ? {
            mode: state.ai.tab,
            content: state.ai.lastResponse.content,
            model: state.ai.lastResponse.model,
            cached: state.ai.lastResponse.cached,
          }
        : null;

    const built = createExportZipBundle({
      report: state.report,
      analysis: state.analysis,
      redact: state.ai.redactAiAndShare,
      baselineReport: state.baselineReport,
      aiOutput,
      globeSnapshot,
    });

    downloadBinaryFile(built.filename, built.zipBytes, "application/zip");
    sendTelemetry({ eventType: "export_action", outcome: "export_bundle" });
    showToast(`Exported ${built.filename} (PDF + Agent JSON & Markdown).`);
  } catch (err) {
    showToast(err instanceof Error ? `Export failed: ${err.message}` : "Could not generate export bundle.");
  } finally {
    state.isExportingBundle = false;
    state.ai.exportingBundle = false;
    render();
  }
}

function wireEvents() {
  document.getElementById("btn-toggle-theme")?.addEventListener("click", () => {
    state.theme = state.theme === "dark" ? "light" : "dark";
    applyTheme();
    render();
  });

  document.querySelectorAll<HTMLButtonElement>("[data-profile]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const next = btn.dataset.profile as ProtocolProfile;
      state.profile = next;
      state.customError = null;
      if (next === "w365") {
        state.showCustomTarget = false;
        if (state.tableFilter === "citrix") state.tableFilter = "all";
        if (state.globeRouteFilter === "citrix") state.globeRouteFilter = "all";
      } else if (next === "citrix") {
        if (state.tableFilter === "w365") state.tableFilter = "all";
        if (state.globeRouteFilter === "w365") state.globeRouteFilter = "all";
      }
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

  document.getElementById("btn-jump-companion")?.addEventListener("click", () => {
    document.getElementById("companion-section")?.scrollIntoView({ behavior: "smooth" });
    if (!state.companion.session) {
      void mintCompanionSession();
    }
  });

  document.getElementById("btn-jump-scorecard")?.addEventListener("click", () => {
    document.getElementById("deep-scan-scorecard")?.scrollIntoView({ behavior: "smooth", block: "start" });
  });

  document.getElementById("btn-open-host-tab")?.addEventListener("click", () => {
    state.companion.osTab = "host";
    state.companion.sourceCode = null;
    void ensureCompanionSession({ startPolling: true });
    render();
    openDeepScanDialog("host");
  });

  document.getElementById("btn-add-browser-probes")?.addEventListener("click", () => {
    if (!state.isRunning) {
      void runBrowserCheck();
    }
  });
  const triggerJsonImport = () => {
    document.getElementById("file-import-input")?.click();
  };
  document.getElementById("btn-import-json")?.addEventListener("click", triggerJsonImport);
  document.querySelectorAll<HTMLButtonElement>("[data-trigger-import]").forEach((btn) => {
    btn.addEventListener("click", triggerJsonImport);
  });
  document.querySelectorAll<HTMLButtonElement>("[data-trigger-paste]").forEach((btn) => {
    btn.addEventListener("click", () => openPasteJsonDialog());
  });

  document.getElementById("file-import-input")?.addEventListener("change", async (e) => {
    const inputEl = e.target as HTMLInputElement;
    const file = inputEl.files?.[0];
    if (!file) return;
    try {
      const parsed = parseImportedScanJson(JSON.parse(await file.text()));
      applyManualImportedReport(parsed, file.name);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Invalid JSON scan file.");
    } finally {
      inputEl.value = "";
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

  // 3D Globe controls, route filters, PoP card focus & Waterfall jump
  document.getElementById("btn-globe-mode")?.addEventListener("click", () => {
    state.globeProjection = state.globeProjection === "globe" ? "flat" : "globe";
    globeController.setProjectionMode(state.globeProjection);
    const btn = document.getElementById("btn-globe-mode");
    if (btn) btn.textContent = state.globeProjection === "globe" ? "2D" : "3D";
  });
  document.getElementById("btn-globe-zoom-in")?.addEventListener("click", () => {
    globeController.zoomBy(0.28);
  });
  document.getElementById("btn-globe-zoom-out")?.addEventListener("click", () => {
    globeController.zoomBy(-0.28);
  });
  document.getElementById("btn-globe-reset")?.addEventListener("click", () => {
    state.globeRouteFilter = "all";
    globeController.setRouteFilter("all");
    globeController.resetView();
    document.querySelectorAll<HTMLButtonElement>("[data-globe-route]").forEach((b) => {
      const active = b.dataset.globeRoute === "all";
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", String(active));
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-globe-route]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const route = (btn.dataset.globeRoute ?? "all") as GlobeRouteFilter;
      state.globeRouteFilter = route;
      globeController.setRouteFilter(route);
      if (route !== "all") {
        state.globeFocusNode = route;
      }
      document.querySelectorAll<HTMLButtonElement>("[data-globe-route]").forEach((b) => {
        const active = b.dataset.globeRoute === route;
        b.classList.toggle("active", active);
        b.setAttribute("aria-selected", String(active));
      });
      document.querySelectorAll<HTMLElement>("[data-globe-focus]").forEach((el) => {
        el.classList.toggle("active", el.dataset.globeFocus === state.globeFocusNode);
      });
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-globe-focus]").forEach((card) => {
    card.addEventListener("click", () => {
      const key = card.dataset.globeFocus ?? null;
      if (!key) return;
      state.globeFocusNode = key;
      globeController.focusNode(key);
      document.querySelectorAll<HTMLElement>("[data-globe-focus]").forEach((el) => {
        el.classList.toggle("active", el.dataset.globeFocus === key);
      });
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-wf-check-id]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.dataset.wfCheckId ?? null;
      if (!id) return;
      state.tableFilter = "all";
      state.expandedCheckId = id;
      render();
      document.getElementById("diagnostics-ledger")?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  });

  // Companion script rail
  document.querySelectorAll<HTMLButtonElement>("[data-script-os]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const nextTab = btn.dataset.scriptOs as CompanionTab;
      if (nextTab === "windows" || nextTab === "macos") lastLocalOsTab = nextTab;
      state.companion.osTab = nextTab;
      state.companion.sourceCode = null;
      if (state.companion.showSource || state.deepScanPrompt.showSource) {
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
    const fqdnCheck = validateCustomFqdnInputs();
    if (!fqdnCheck.ok) {
      state.customError = fqdnCheck.error;
      render();
      showToast(fqdnCheck.error);
      return;
    }
    state.customError = null;
    state.workspaceFqdn = fqdnCheck.workspaceFqdn;
    state.netscalerFqdn = fqdnCheck.netscalerFqdn;
    await ensureCompanionSession({ startPolling: true });
    const cmd = buildHomeOneLiner(
      state.companion.osTab,
      state.companion.session,
      state.profile,
      fqdnCheck.workspaceFqdn,
      fqdnCheck.netscalerFqdn,
      state.companion.selectedPlugins,
    );
    await navigator.clipboard.writeText(cmd);
    const shell =
      state.companion.osTab === "macos"
        ? "Terminal"
        : state.companion.osTab === "host"
          ? "PowerShell inside your Cloud PC / VDA"
          : "PowerShell";
    showToast(`Copied one-liner. Paste into ${shell} to run and upload live.`);
  });

  document.getElementById("btn-copy-manual-cmd")?.addEventListener("click", async () => {
    const fqdnCheck = validateCustomFqdnInputs();
    if (!fqdnCheck.ok) {
      state.customError = fqdnCheck.error;
      render();
      showToast(fqdnCheck.error);
      return;
    }
    state.customError = null;
    state.workspaceFqdn = fqdnCheck.workspaceFqdn;
    state.netscalerFqdn = fqdnCheck.netscalerFqdn;
    await ensureCompanionSession({ startPolling: true });
    const cmd = buildCompanionCommand(
      state.companion.osTab,
      state.companion.session,
      state.profile,
      fqdnCheck.workspaceFqdn,
      fqdnCheck.netscalerFqdn,
      state.companion.selectedPlugins,
    );
    await navigator.clipboard.writeText(cmd);
    showToast("Copied manual command to clipboard.");
  });

  document.getElementById("btn-copy-offline-cmd")?.addEventListener("click", async () => {
    const fqdnCheck = validateCustomFqdnInputs();
    if (!fqdnCheck.ok) {
      state.customError = fqdnCheck.error;
      render();
      showToast(fqdnCheck.error);
      return;
    }
    state.customError = null;
    state.workspaceFqdn = fqdnCheck.workspaceFqdn;
    state.netscalerFqdn = fqdnCheck.netscalerFqdn;
    const cmd = buildOfflineCommand(
      state.companion.osTab,
      state.profile,
      fqdnCheck.workspaceFqdn,
      fqdnCheck.netscalerFqdn,
      state.companion.selectedPlugins,
    );
    await navigator.clipboard.writeText(cmd);
    showToast("Copied offline (-NoUpload) command. Import the saved JSON file after it finishes.");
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
    const countEl = document.getElementById("ai-question-count");
    if (countEl) countEl.textContent = `${state.ai.question.length}/220`;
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

  const copyItSummary = async () => {
    if (!state.report || !state.analysis) return;
    // Respect full context unless user explicitly chose redacted link/JSON
    const md = buildItMarkdownSummary(state.report, state.analysis, false);
    await navigator.clipboard.writeText(md);
    sendTelemetry({ eventType: "export_action", outcome: "copy_it" });
    showToast("Copied IT diagnostic summary (Markdown).");
  };

  const copyShareLink = async () => {
    if (!state.report) return;
    const encoded = await encodeZResults(state.report, state.ai.redactAiAndShare);
    const shareUrl = `${window.location.origin}${window.location.pathname}#zresults=${encoded}`;
    await navigator.clipboard.writeText(shareUrl);
    sendTelemetry({ eventType: "export_action", outcome: "share_link" });
    showToast(
      state.ai.redactAiAndShare
        ? "Copied redacted share link (#zresults=)."
        : "Copied share link (#zresults=).",
    );
  };

  document.getElementById("btn-copy-it")?.addEventListener("click", () => {
    void copyItSummary();
  });

  document.getElementById("btn-allclear-copy-it")?.addEventListener("click", () => {
    void copyItSummary();
  });

  document.getElementById("btn-share-link")?.addEventListener("click", () => {
    void copyShareLink();
  });

  document.getElementById("btn-allclear-share")?.addEventListener("click", () => {
    void copyShareLink();
  });

  document.querySelectorAll<HTMLButtonElement>("[data-export-bundle]").forEach((btn) => {
    btn.addEventListener("click", () => {
      void exportReportBundle();
    });
  });

  document.getElementById("btn-download-json")?.addEventListener("click", () => {
    if (!state.report) return;
    const safe = sanitizeReportForExport(state.report, state.ai.redactAiAndShare);
    downloadFile("w365check-results.json", JSON.stringify(safe, null, 2), "application/json");
    sendTelemetry({ eventType: "export_action", outcome: "download_json" });
  });

  document.getElementById("btn-download-csv")?.addEventListener("click", () => {
    if (!state.report) return;
    downloadFile("w365check-results.csv", buildChecksCsv(state.report, state.ai.redactAiAndShare), "text/csv");
    sendTelemetry({ eventType: "export_action", outcome: "download_csv" });
  });

  document.getElementById("btn-open-tour")?.addEventListener("click", () => {
    walkthrough.start(0);
  });

  document.querySelectorAll<HTMLButtonElement>("[data-tip-amount]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.tipAmount = parseTipAmountOption(btn.dataset.tipAmount);
      render();
    });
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

  // Feedback modal
  const openFeedback = () => {
    state.feedback.open = true;
    state.feedback.error = null;
    state.feedback.fallbackUrl = null;
    state.feedback.createdIssue = null;
    state.feedback.attachDiagnostics =
      state.feedback.category === "bug" && Boolean(state.report && state.analysis);
    syncFeedbackDialog(true);
  };
  document.getElementById("btn-open-feedback")?.addEventListener("click", openFeedback);
  document.getElementById("btn-footer-feedback")?.addEventListener("click", openFeedback);

  if (state.feedback.open) {
    syncFeedbackDialog(false);
  }
}

function getRedactedFeedbackSummary(): string {
  if (!state.report || !state.analysis) return "";
  return buildItMarkdownSummary(state.report, state.analysis, true).slice(0, 5800);
}

function getOrCreateDeepScanDialog(): HTMLDialogElement {
  let dlg = document.getElementById("deep-scan-dialog") as HTMLDialogElement | null;
  if (!dlg) {
    dlg = document.createElement("dialog");
    dlg.id = "deep-scan-dialog";
    dlg.className = "privacy-dialog deep-scan-dialog";
    dlg.setAttribute("aria-labelledby", "deep-scan-title");
    document.body.appendChild(dlg);
  }
  return dlg;
}

function openDeepScanDialog(initialStep: DeepScanModalStep = "overview") {
  state.deepScanPrompt.open = true;
  state.deepScanPrompt.step = initialStep;
  state.deepScanPrompt.showSource = false;
  state.deepScanPrompt.dontAskAgain = false;
  state.deepScanPrompt.copiedTarget = null;
  if (initialStep === "host") {
    state.companion.osTab = "host";
  } else if (state.companion.osTab === "host") {
    state.companion.osTab = lastLocalOsTab;
  }
  syncDeepScanDialog(true, { resetScroll: true });
}

function closeDeepScanDialog() {
  if (state.deepScanPrompt.dontAskAgain) {
    markDeepScanPromptSuppressed(getSafeStorage(), true);
  }
  state.deepScanPrompt.open = false;
  state.deepScanPrompt.copiedTarget = null;
  if (deepScanCopiedTimer) {
    window.clearTimeout(deepScanCopiedTimer);
    deepScanCopiedTimer = null;
  }
  const dlg = document.getElementById("deep-scan-dialog") as HTMLDialogElement | null;
  if (dlg?.open) dlg.close();
}

function syncDeepScanDialog(ensureOpen: boolean, opts?: { resetScroll?: boolean }) {
  const dlg = getOrCreateDeepScanDialog();
  const prevScrollTop = opts?.resetScroll ? 0 : dlg.scrollTop;
  const openDisclosures = new Set<string>();
  if (!opts?.resetScroll) {
    dlg.querySelectorAll<HTMLDetailsElement>("details[data-disclosure]").forEach((el) => {
      if (el.open && el.dataset.disclosure) {
        openDisclosures.add(el.dataset.disclosure);
      }
    });
  }

  dlg.innerHTML = renderDeepScanDialogInner(
    state.deepScanPrompt,
    state.companion,
    state.profile,
    state.workspaceFqdn,
    state.netscalerFqdn,
  );

  if (openDisclosures.size > 0) {
    dlg.querySelectorAll<HTMLDetailsElement>("details[data-disclosure]").forEach((el) => {
      if (el.dataset.disclosure && openDisclosures.has(el.dataset.disclosure)) {
        el.open = true;
      }
    });
  }

  if (ensureOpen && !dlg.open) {
    dlg.showModal();
  }
  dlg.scrollTop = prevScrollTop;

  dlg.oncancel = (e) => {
    e.preventDefault();
    closeDeepScanDialog();
  };

  dlg.onclick = (e) => {
    if (e.target === dlg) {
      closeDeepScanDialog();
    }
  };

  dlg.querySelector("#btn-close-deep-scan")?.addEventListener("click", closeDeepScanDialog);
  dlg.querySelector("#btn-deep-scan-later")?.addEventListener("click", closeDeepScanDialog);

  dlg.querySelector<HTMLInputElement>("#deep-scan-dont-ask")?.addEventListener("change", (e) => {
    state.deepScanPrompt.dontAskAgain = (e.target as HTMLInputElement).checked;
  });

  const switchModalTab = (nextTab: CompanionTab, resetScroll = false) => {
    if (nextTab === "windows" || nextTab === "macos") lastLocalOsTab = nextTab;
    if (state.companion.osTab === nextTab) return;
    state.companion.osTab = nextTab;
    state.companion.sourceCode = null;
    state.deepScanPrompt.copiedTarget = null;
    if (nextTab === "host") {
      void ensureCompanionSession({ startPolling: true });
    }
    if (state.deepScanPrompt.showSource || state.companion.showSource) {
      void loadStaticScriptSource();
    } else {
      render();
      syncDeepScanDialog(false, { resetScroll });
    }
  };

  const goToStep = (nextStep: DeepScanModalStep) => {
    const stepChanged = state.deepScanPrompt.step !== nextStep;
    state.deepScanPrompt.step = nextStep;
    state.deepScanPrompt.copiedTarget = null;
    if (stepChanged) {
      state.deepScanPrompt.showSource = false;
    }
    if (nextStep === "host") {
      const tabChanged = state.companion.osTab !== "host";
      state.companion.osTab = "host";
      if (tabChanged) state.companion.sourceCode = null;
      void ensureCompanionSession({ startPolling: true });
      render();
      syncDeepScanDialog(false, { resetScroll: true });
      return;
    }
    if (nextStep === "client") {
      const tabChanged = state.companion.osTab !== lastLocalOsTab;
      state.companion.osTab = lastLocalOsTab;
      if (tabChanged) state.companion.sourceCode = null;
      render();
      syncDeepScanDialog(false, { resetScroll: true });
      return;
    }
    if (stepChanged) {
      syncDeepScanDialog(false, { resetScroll: true });
    }
  };

  dlg.querySelectorAll<HTMLButtonElement>("[data-deep-scan-os]").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchModalTab(btn.dataset.deepScanOs as CompanionTab, false);
    });
  });

  dlg.querySelectorAll<HTMLButtonElement>("[data-deep-scan-step]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const step = btn.dataset.deepScanStep as DeepScanModalStep | undefined;
      if (step === "overview" || step === "client" || step === "host") {
        goToStep(step);
      }
    });
  });

  dlg.querySelector("#btn-deep-scan-start-client")?.addEventListener("click", () => {
    goToStep("client");
  });

  dlg.querySelector("#btn-deep-scan-back-overview")?.addEventListener("click", () => {
    goToStep("overview");
  });

  dlg.querySelector("#btn-deep-scan-switch-host")?.addEventListener("click", () => {
    goToStep("host");
  });

  dlg.querySelector("#btn-deep-scan-back-client")?.addEventListener("click", () => {
    goToStep("client");
  });

  dlg.querySelector("#btn-deep-scan-import")?.addEventListener("click", () => {
    document.getElementById("file-import-input")?.click();
  });

  dlg.querySelector("#btn-deep-scan-paste")?.addEventListener("click", () => {
    openPasteJsonDialog();
  });

  dlg.querySelector("#btn-deep-scan-toggle-source")?.addEventListener("click", () => {
    state.deepScanPrompt.showSource = !state.deepScanPrompt.showSource;
    if (
      state.deepScanPrompt.showSource &&
      (!state.companion.sourceCode ||
        state.companion.sourceCode === "Could not load script source.")
    ) {
      void loadStaticScriptSource();
    } else {
      syncDeepScanDialog(false);
    }
  });

  const flashCopied = (target: "one-liner" | "manual" | "offline") => {
    state.deepScanPrompt.copiedTarget = target;
    syncDeepScanDialog(false);
    if (deepScanCopiedTimer) window.clearTimeout(deepScanCopiedTimer);
    deepScanCopiedTimer = window.setTimeout(() => {
      state.deepScanPrompt.copiedTarget = null;
      if (state.deepScanPrompt.open) {
        syncDeepScanDialog(false);
      }
    }, 2400);
  };

  dlg.querySelector("#btn-deep-scan-copy")?.addEventListener("click", async () => {
    const fqdnCheck = validateCustomFqdnInputs();
    if (!fqdnCheck.ok) {
      state.customError = fqdnCheck.error;
      render();
      showToast(fqdnCheck.error);
      return;
    }
    state.customError = null;
    state.workspaceFqdn = fqdnCheck.workspaceFqdn;
    state.netscalerFqdn = fqdnCheck.netscalerFqdn;
    await ensureCompanionSession({ startPolling: true });
    const cmd = buildHomeOneLiner(
      state.companion.osTab,
      state.companion.session,
      state.profile,
      fqdnCheck.workspaceFqdn,
      fqdnCheck.netscalerFqdn,
      state.companion.selectedPlugins,
    );
    try {
      await navigator.clipboard.writeText(cmd);
      flashCopied("one-liner");
    } catch {
      showToast("Could not access clipboard. Select and copy the command manually.");
    }
  });

  dlg.querySelector("#btn-deep-scan-copy-manual")?.addEventListener("click", async () => {
    const fqdnCheck = validateCustomFqdnInputs();
    if (!fqdnCheck.ok) {
      state.customError = fqdnCheck.error;
      render();
      showToast(fqdnCheck.error);
      return;
    }
    state.customError = null;
    state.workspaceFqdn = fqdnCheck.workspaceFqdn;
    state.netscalerFqdn = fqdnCheck.netscalerFqdn;
    await ensureCompanionSession({ startPolling: true });
    const cmd = buildCompanionCommand(
      state.companion.osTab,
      state.companion.session,
      state.profile,
      fqdnCheck.workspaceFqdn,
      fqdnCheck.netscalerFqdn,
      state.companion.selectedPlugins,
    );
    try {
      await navigator.clipboard.writeText(cmd);
      flashCopied("manual");
    } catch {
      showToast("Could not access clipboard. Select and copy the command manually.");
    }
  });

  dlg.querySelector("#btn-deep-scan-copy-offline")?.addEventListener("click", async () => {
    const fqdnCheck = validateCustomFqdnInputs();
    if (!fqdnCheck.ok) {
      state.customError = fqdnCheck.error;
      render();
      showToast(fqdnCheck.error);
      return;
    }
    state.customError = null;
    state.workspaceFqdn = fqdnCheck.workspaceFqdn;
    state.netscalerFqdn = fqdnCheck.netscalerFqdn;
    const cmd = buildOfflineCommand(
      state.companion.osTab,
      state.profile,
      fqdnCheck.workspaceFqdn,
      fqdnCheck.netscalerFqdn,
      state.companion.selectedPlugins,
    );
    try {
      await navigator.clipboard.writeText(cmd);
      flashCopied("offline");
    } catch {
      showToast("Could not access clipboard. Select and copy the command manually.");
    }
  });

  const handleManualSelectionCopy = () => {
    void ensureCompanionSession({ startPolling: true });
  };
  dlg.querySelector("#deep-scan-cmd-text")?.addEventListener("copy", handleManualSelectionCopy);
  dlg.querySelector("#deep-scan-manual-cmd-text")?.addEventListener("copy", handleManualSelectionCopy);
}

function applyManualImportedReport(parsed: ScanReport, sourceLabel: string) {
  const merged = mergeReports(state.report, parsed);
  setReport(merged);
  const isHostImport =
    Boolean(parsed.hostClient) ||
    parsed.context.sources.includes("host_script") ||
    (parsed.checks.length > 0 &&
      parsed.checks.every((c) => c.hostOnly || c.origin === "host_script"));
  if (isHostImport) {
    state.companion.hostMerged = true;
    state.companion.hostCheckCount = parsed.checks.length;
    state.companion.mergedNotice = state.companion.clientMerged
      ? `Merged local (${state.companion.clientCheckCount ?? 0}) + Cloud PC / VDA host (${parsed.checks.length}) checks.`
      : `Imported ${parsed.checks.length} Cloud PC / VDA host checks from ${sourceLabel}.`;
    if (state.deepScanPrompt.open) {
      closeDeepScanDialog();
    }
  } else {
    state.companion.clientMerged = true;
    state.companion.clientCheckCount = parsed.checks.length;
    state.companion.mergedNotice = `Imported ${parsed.checks.length} local checks from ${sourceLabel}.`;
    if (state.companion.session && !state.companion.hostMerged) {
      void syncClientSnapshotToSession();
    }
    if (state.deepScanPrompt.open && !state.companion.hostMerged) {
      state.deepScanPrompt.step = "host";
      state.companion.osTab = "host";
      state.companion.sourceCode = null;
      state.deepScanPrompt.copiedTarget = null;
      syncDeepScanDialog(false, { resetScroll: true });
    }
  }
  render();
  triggerDeepScanArrival();
  showToast(`Merged ${parsed.checks.length} checks from ${sourceLabel}.`);
}

function openPasteJsonDialog() {
  let dlg = document.getElementById("paste-json-dialog") as HTMLDialogElement | null;
  if (!dlg) {
    dlg = document.createElement("dialog");
    dlg.id = "paste-json-dialog";
    dlg.className = "privacy-dialog deep-scan-dialog";
    dlg.setAttribute("aria-labelledby", "paste-json-title");
    document.body.appendChild(dlg);
  }
  dlg.innerHTML = `
    <div class="deep-scan-head">
      <div>
        <span class="deep-scan-pill">
          <span class="status-dot pass"></span>
          Offline Clipboard Merge
        </span>
        <h3 id="paste-json-title" class="deep-scan-title">Paste JSON Scan Results</h3>
      </div>
      <button type="button" class="btn btn-ghost btn-sm" id="btn-close-paste-json">Close</button>
    </div>
    <p class="deep-scan-lead">
      Paste the contents of <code class="mono">w365check-host-results.json</code> or <code class="mono">w365check-results.json</code> below. It merges cleanly into your current report without overwriting existing results.
    </p>
    <textarea id="paste-json-textarea" rows="8" style="width:100%; font-family:var(--font-mono); font-size:11.5px; padding:10px; border-radius:8px; border:1px solid var(--border); background:var(--well); color:var(--ink); resize:vertical;" placeholder='{"schemaVersion":"1.0","context":...}'></textarea>
    <div id="paste-json-error" class="field-error" style="margin-top:6px; display:none;"></div>
    <div class="deep-scan-footer" style="justify-content:flex-end;">
      <button type="button" class="btn btn-ghost btn-sm" id="btn-cancel-paste-json">Cancel</button>
      <button type="button" class="btn btn-primary btn-sm" id="btn-submit-paste-json">Merge JSON Results</button>
    </div>
  `;

  if (!dlg.open) dlg.showModal();
  const textarea = dlg.querySelector<HTMLTextAreaElement>("#paste-json-textarea");
  const errEl = dlg.querySelector<HTMLDivElement>("#paste-json-error");
  textarea?.focus();

  const close = () => {
    if (dlg?.open) dlg.close();
  };
  dlg.querySelector("#btn-close-paste-json")?.addEventListener("click", close);
  dlg.querySelector("#btn-cancel-paste-json")?.addEventListener("click", close);
  dlg.querySelector("#btn-submit-paste-json")?.addEventListener("click", () => {
    const raw = textarea?.value.trim() ?? "";
    if (!raw) {
      if (errEl) {
        errEl.textContent = "Paste the JSON contents first.";
        errEl.style.display = "block";
      }
      return;
    }
    try {
      const parsed = parseImportedScanJson(JSON.parse(raw));
      close();
      applyManualImportedReport(parsed, "pasted JSON");
    } catch (err) {
      if (errEl) {
        errEl.textContent = err instanceof Error ? err.message : "Invalid JSON format.";
        errEl.style.display = "block";
      }
    }
  });
}

function getOrCreateSessionUploadDialog(): HTMLDialogElement {
  let dlg = document.getElementById("session-upload-dialog") as HTMLDialogElement | null;
  if (!dlg) {
    dlg = document.createElement("dialog");
    dlg.id = "session-upload-dialog";
    dlg.className = "privacy-dialog deep-scan-dialog";
    dlg.setAttribute("aria-labelledby", "session-upload-title");
    document.body.appendChild(dlg);
  }
  return dlg;
}

async function hydrateCachedClientSnapshot(target: SessionUploadTarget) {
  state.sessionUpload.loadingSnapshot = true;
  if (state.sessionUpload.open) syncSessionUploadDialog(false);
  try {
    const res = await fetch(`/api/sessions/${target.sessionId}?includeSnapshot=1`, {
      cache: "no-store",
      headers: { "X-Write-Token": target.writeToken },
    });
    if (!res.ok) return;
    const data = (await res.json()) as SessionGetResponse;
    if (data.clientSnapshot) {
      const snapshot = parseImportedScanJson(data.clientSnapshot);
      const merged = mergeReports(state.report, snapshot);
      setReport(merged);
      state.sessionUpload.cachedClientCount = snapshot.checks.length;
      if (snapshot.context.sources.includes("local_script") || snapshot.localClient) {
        state.companion.clientMerged = true;
        state.companion.clientCheckCount = snapshot.checks.filter((c) => c.origin !== "browser").length || snapshot.checks.length;
      }
      render();
    }
  } catch {
    // Best-effort hydration; modal still works for host-only view
  } finally {
    state.sessionUpload.loadingSnapshot = false;
    if (state.sessionUpload.open) syncSessionUploadDialog(false);
  }
}

function openSessionUploadDialog(target: SessionUploadTarget) {
  lastUploadedReportFallback = null;
  lastUploadedRawJson = null;
  state.sessionUpload = {
    open: true,
    target,
    uploading: false,
    fileName: null,
    checkCount: null,
    uploaded: false,
    error: null,
    hasParsedFallback: false,
    loadingSnapshot: true,
    cachedClientCount: null,
    pastedText: "",
    copiedJson: false,
  };
  try {
    if (window.location.hash.startsWith("#upload=")) {
      window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
    }
  } catch {
    // Ignore history API restrictions
  }
  syncSessionUploadDialog(true);
  snapshotHydrationPromise = hydrateCachedClientSnapshot(target);
}

function closeSessionUploadDialog() {
  state.sessionUpload.open = false;
  const dlg = document.getElementById("session-upload-dialog") as HTMLDialogElement | null;
  if (dlg?.open) dlg.close();
}

async function uploadSessionRawJson(rawText: string, sourceName: string) {
  const target = state.sessionUpload.target;
  if (!target || state.sessionUpload.uploading) return;

  state.sessionUpload.uploading = true;
  state.sessionUpload.fileName = sourceName;
  state.sessionUpload.error = null;
  state.sessionUpload.copiedJson = false;
  syncSessionUploadDialog(false);

  try {
    const parsed = parseImportedScanJson(JSON.parse(rawText));
    lastUploadedReportFallback = parsed;
    lastUploadedRawJson = rawText;
    state.sessionUpload.hasParsedFallback = true;
    state.sessionUpload.checkCount = parsed.checks.length;

    const res = await fetch(`/api/sessions/${target.sessionId}?slot=${target.slot}`, {
      method: "POST",
      redirect: "error",
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "X-Write-Token": target.writeToken,
      },
      body: rawText,
    });

    const contentType = res.headers.get("content-type") ?? "";
    if (res.ok && contentType.includes("application/json")) {
      state.sessionUpload.uploaded = true;
      state.sessionUpload.error = null;
      showToast("Uploaded to your active scan session! Return to your original tab.");
    } else if (res.ok && !contentType.includes("application/json")) {
      state.sessionUpload.error =
        "Your corporate proxy or Zscaler policy intercepted the upload response. Click 'View Results in This Browser' below to inspect your full diagnostics right here—no upload or copy/paste out of your VDA needed.";
    } else if (res.status === 404) {
      state.sessionUpload.error =
        "This 15-minute session expired or already completed. Click 'View Results in This Browser' below to inspect your full diagnostics right here.";
    } else if (res.status === 409) {
      state.sessionUpload.error =
        "This slot was already uploaded for this session. Return to your original browser tab or click 'View Results in This Browser' below.";
    } else if (res.status === 403) {
      state.sessionUpload.error =
        "Upload was blocked (HTTP 403) — either the write token was truncated or a corporate proxy/Zscaler DLP rule blocked POST uploads. Click 'View Results in This Browser' below to inspect your results right here.";
    } else {
      const errBody = (await res.json().catch(() => null)) as { error?: string } | null;
      state.sessionUpload.error =
        errBody?.error ??
        `Upload failed with HTTP ${res.status}. Click 'View Results in This Browser' below to inspect your results right here.`;
    }
  } catch (err) {
    const isNetworkBlock =
      err instanceof TypeError ||
      (err instanceof Error && /failed to fetch|networkerror|load failed|redirect/i.test(err.message));
    state.sessionUpload.error = isNetworkBlock
      ? "Your corporate proxy or Zscaler DLP policy blocked uploads from this machine. Click 'View Results in This Browser' below to inspect your full Cloud PC / VDA diagnostics right here—no upload or copy/paste out of your VDA required."
      : err instanceof Error
        ? `Could not parse or upload JSON: ${err.message}`
        : "Invalid JSON or network error during upload.";
  } finally {
    state.sessionUpload.uploading = false;
    syncSessionUploadDialog(false);
  }
}

async function handleSessionUploadFile(file: File) {
  const rawText = await file.text();
  await uploadSessionRawJson(rawText, file.name);
}

function syncSessionUploadDialog(ensureOpen: boolean) {
  const dlg = getOrCreateSessionUploadDialog();
  dlg.innerHTML = renderSessionUploadDialogInner(state.sessionUpload);

  if (ensureOpen && !dlg.open) {
    dlg.showModal();
  }

  dlg.oncancel = (e) => {
    e.preventDefault();
    closeSessionUploadDialog();
  };

  dlg.querySelector("#btn-close-session-upload")?.addEventListener("click", closeSessionUploadDialog);
  dlg.querySelector("#btn-session-upload-cancel")?.addEventListener("click", closeSessionUploadDialog);
  dlg.querySelector("#btn-session-upload-done")?.addEventListener("click", closeSessionUploadDialog);

  dlg.querySelector("#btn-session-upload-copy-json")?.addEventListener("click", async () => {
    if (!lastUploadedRawJson) return;
    try {
      await navigator.clipboard.writeText(lastUploadedRawJson);
      state.sessionUpload.copiedJson = true;
      syncSessionUploadDialog(false);
      showToast("Copied JSON! Switch to your local browser tab and click Paste JSON.");
    } catch {
      showToast("Clipboard access blocked. Copy the JSON file contents manually.");
    }
  });

  dlg.querySelector("#btn-session-upload-view-here")?.addEventListener("click", async () => {
    if (!lastUploadedReportFallback) return;
    if (snapshotHydrationPromise) await snapshotHydrationPromise;
    closeSessionUploadDialog();
    applyManualImportedReport(lastUploadedReportFallback, state.sessionUpload.fileName ?? "uploaded JSON");
  });

  const pasteInput = dlg.querySelector<HTMLTextAreaElement>("#session-upload-paste-input");
  pasteInput?.addEventListener("input", () => {
    state.sessionUpload.pastedText = pasteInput.value;
  });

  dlg.querySelector("#btn-session-upload-paste-view")?.addEventListener("click", async () => {
    const raw = (pasteInput?.value ?? state.sessionUpload.pastedText ?? "").trim();
    if (!raw) {
      state.sessionUpload.error = "Paste the JSON contents from your saved report file first.";
      syncSessionUploadDialog(false);
      return;
    }
    try {
      const parsed = parseImportedScanJson(JSON.parse(raw));
      lastUploadedReportFallback = parsed;
      lastUploadedRawJson = raw;
      state.sessionUpload.hasParsedFallback = true;
      if (snapshotHydrationPromise) await snapshotHydrationPromise;
      closeSessionUploadDialog();
      applyManualImportedReport(parsed, "pasted JSON");
    } catch (err) {
      state.sessionUpload.error =
        err instanceof Error ? `Invalid JSON: ${err.message}` : "Invalid JSON format.";
      syncSessionUploadDialog(false);
    }
  });

  dlg.querySelector("#btn-session-upload-paste-submit")?.addEventListener("click", () => {
    const raw = (pasteInput?.value ?? state.sessionUpload.pastedText ?? "").trim();
    if (!raw) {
      state.sessionUpload.error = "Paste the JSON contents from your saved report file first.";
      syncSessionUploadDialog(false);
      return;
    }
    state.sessionUpload.pastedText = raw;
    void uploadSessionRawJson(raw, "pasted-results.json");
  });

  const fileInput = dlg.querySelector<HTMLInputElement>("#session-upload-file");
  fileInput?.addEventListener("change", (e) => {
    const inputEl = e.target as HTMLInputElement;
    const file = inputEl.files?.[0];
    inputEl.value = "";
    if (file) void handleSessionUploadFile(file);
  });

  const dropzone = dlg.querySelector<HTMLElement>("#session-upload-dropzone");
  if (dropzone) {
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", () => {
      dropzone.classList.remove("dragover");
    });
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      const file = e.dataTransfer?.files?.[0];
      if (file) void handleSessionUploadFile(file);
    });
  }
}

function closeFeedbackDialog() {
  state.feedback.open = false;
  const dlg = document.getElementById("feedback-dialog") as HTMLDialogElement | null;
  if (dlg?.open) dlg.close();
}

function syncFeedbackDialog(ensureOpen: boolean) {
  const dlg = document.getElementById("feedback-dialog") as HTMLDialogElement | null;
  if (!dlg) return;

  const hasScan = Boolean(state.report && state.analysis);
  const preview = hasScan ? getRedactedFeedbackSummary() : "";
  dlg.innerHTML = renderFeedbackDialogInner(state.feedback, hasScan, preview);

  if (ensureOpen && !dlg.open) {
    dlg.showModal();
  }

  dlg.oncancel = (e) => {
    e.preventDefault();
    closeFeedbackDialog();
  };

  document.getElementById("btn-close-feedback")?.addEventListener("click", closeFeedbackDialog);
  document.getElementById("btn-cancel-feedback")?.addEventListener("click", closeFeedbackDialog);
  document.getElementById("btn-feedback-done")?.addEventListener("click", closeFeedbackDialog);

  dlg.querySelectorAll<HTMLButtonElement>("[data-feedback-cat]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const cat = btn.dataset.feedbackCat as FeedbackCategory;
      state.feedback.category = cat;
      state.feedback.attachDiagnostics = cat === "bug" && hasScan;
      state.feedback.error = null;
      syncFeedbackDialog(false);
    });
  });

  document.getElementById("fb-title")?.addEventListener("input", (e) => {
    state.feedback.title = (e.target as HTMLInputElement).value;
    const hint = (e.target as HTMLInputElement).nextElementSibling;
    if (hint) hint.textContent = `${state.feedback.title.length}/120 characters (min 6)`;
  });

  document.getElementById("fb-description")?.addEventListener("input", (e) => {
    state.feedback.description = (e.target as HTMLTextAreaElement).value;
    const hint = (e.target as HTMLTextAreaElement).nextElementSibling;
    if (hint) hint.textContent = `${state.feedback.description.length}/2500 characters (min 15)`;
  });

  document.getElementById("fb-contact")?.addEventListener("input", (e) => {
    state.feedback.contact = (e.target as HTMLInputElement).value;
  });

  document.getElementById("fb-attach")?.addEventListener("change", (e) => {
    state.feedback.attachDiagnostics = (e.target as HTMLInputElement).checked;
    syncFeedbackDialog(false);
  });

  document.getElementById("fb-preview-details")?.addEventListener("toggle", (e) => {
    state.feedback.showPreview = (e.target as HTMLDetailsElement).open;
  });

  document.getElementById("feedback-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const title = state.feedback.title.trim();
    const description = state.feedback.description.trim();
    const honeypot = (document.getElementById("fb-website") as HTMLInputElement | null)?.value ?? "";

    if (title.length < 6) {
      state.feedback.error = "Please enter a title of at least 6 characters.";
      syncFeedbackDialog(false);
      return;
    }
    if (description.length < 15) {
      state.feedback.error = "Please enter details of at least 15 characters.";
      syncFeedbackDialog(false);
      return;
    }

    state.feedback.submitting = true;
    state.feedback.error = null;
    state.feedback.fallbackUrl = null;
    syncFeedbackDialog(false);

    const turnstileToken = await obtainTurnstileToken(
      "feedback-turnstile-container",
      "feedback_submit",
    );
    const { osFamily, browserFamily } = detectClientFamilies();

    try {
      const res = await fetch("/api/feedback", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          category: state.feedback.category,
          title,
          description,
          contact: state.feedback.contact.trim() || undefined,
          attachDiagnostics: hasScan && state.feedback.attachDiagnostics,
          attachedSummary:
            hasScan && state.feedback.attachDiagnostics ? getRedactedFeedbackSummary() : undefined,
          clientMeta: {
            osFamily,
            browserFamily,
            profile: state.profile,
            verdict: state.analysis?.overallVerdict,
            overallScore: state.analysis?.overallScore,
          },
          website: honeypot,
          turnstileToken,
        }),
      });
      const data = (await res.json()) as FeedbackResponse;
      if (data.ok && data.issueUrl) {
        state.feedback.createdIssue = {
          number: data.issueNumber ?? 0,
          url: data.issueUrl,
          duplicate: data.duplicate,
        };
        state.feedback.title = "";
        state.feedback.description = "";
        showToast(`Created GitHub issue #${data.issueNumber ?? ""}`);
      } else {
        state.feedback.error = data.message ?? "Could not submit report right now.";
        state.feedback.fallbackUrl = data.fallbackUrl ?? null;
      }
    } catch {
      state.feedback.error = "Could not reach /api/feedback.";
      state.feedback.fallbackUrl = `${REPO_URL}/issues/new`;
    } finally {
      state.feedback.submitting = false;
      syncFeedbackDialog(false);
    }
  });
}

function registerErrorTelemetry() {
  window.addEventListener("error", (ev) => {
    if (clientErrorsSent >= 3) return;
    clientErrorsSent += 1;
    const rawName = ev.error?.name ? String(ev.error.name) : "error";
    const code = `js_${rawName.toLowerCase().replace(/[^a-z0-9]+/g, "_").slice(0, 32)}`;
    sendTelemetry({ eventType: "client_error", errorCode: code });
  });
  window.addEventListener("unhandledrejection", () => {
    if (clientErrorsSent >= 3) return;
    clientErrorsSent += 1;
    sendTelemetry({ eventType: "client_error", errorCode: "unhandled_rejection" });
  });
}

async function bootstrap() {
  applyTheme();
  registerErrorTelemetry();

  if (window.location.pathname === "/stats" || window.location.pathname === "/stats/") {
    mountStatsPage(state.theme, (nextTheme) => {
      state.theme = nextTheme;
      applyTheme();
    });
    return;
  }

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

  // Handle fragment-only session upload links (#upload=<id>&token=<token>&slot=<client|host>)
  // or shared #zresults= links immediately (never runs silent probes on plain visits)
  const hash = window.location.hash;
  const uploadTarget = parseSessionUploadHash(hash);
  if (uploadTarget) {
    openSessionUploadDialog(uploadTarget);
  } else if (hash.startsWith("#zresults=")) {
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

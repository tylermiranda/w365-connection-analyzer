import type { AiAnalyzeResponse, AiMode, AnalysisResult, ScanReport } from "../../shared/types";

export interface AiUiState {
  tab: AiMode;
  loading: boolean;
  question: string;
  redactAiAndShare: boolean;
  lastResponse: AiAnalyzeResponse | null;
  budgetRemainingPct: number | null;
  exportingBundle?: boolean;
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

const PRESET_QUESTIONS = [
  "Will Citrix HDX Direct work from here?",
  "Which Zscaler / SWG bypass rules do I need?",
  "Why did UDP fall back to TCP?",
];

export function renderAiAndExportCard(
  state: AiUiState,
  report: ScanReport | null,
  analysis: AnalysisResult | null,
): string {
  const hasScan = Boolean(report && analysis);

  const deterministicPreview = analysis
    ? `${analysis.headline} (${analysis.overallScore}/100).\n` +
      `- Windows 365 Native: ${analysis.w365Verdict.transportLabel}\n` +
      `- Citrix Rendezvous & HDX: ${analysis.citrixVerdict.transportLabel}\n` +
      (analysis.priorityActions.length > 0
        ? `- Top finding: ${analysis.priorityActions[0].title}`
        : "- No blocking issues found in current checks.")
    : "Run a connection check to generate an instant rule-based summary, ask follow-up questions, or draft a helpdesk / firewall request ticket.";

  const aiText = state.loading
    ? "Analyzing your scan with Cloudflare Workers AI (free tier)..."
    : state.lastResponse?.ok && state.lastResponse.content
      ? state.lastResponse.content
      : state.lastResponse && !state.lastResponse.ok
        ? `${state.lastResponse.message ?? "Workers AI unavailable."}\n\n${deterministicPreview}`
        : deterministicPreview;

  const isCached = Boolean(state.lastResponse?.ok && state.lastResponse.cached);
  const isGuardrailBlock =
    state.lastResponse?.reason === "off_topic_or_blocked" ||
    state.lastResponse?.reason === "cooldown_active";

  const ctaLabel =
    state.tab === "summary"
      ? "Generate AI Root-Cause Summary"
      : state.tab === "qa"
        ? "Ask Workers AI"
        : "Draft IT / Firewall Ticket";

  return `
    <section class="rail-card" id="assistant-section" data-tour-target="assistant" aria-label="Diagnostic Assistant and Exports">
      <div class="rail-head">
        <h3 class="rail-title">Diagnostic Assistant &amp; Exports</h3>
        <div style="display:flex; align-items:center; gap:8px;">
          ${isCached ? `<span class="sha-badge" title="Served from 15-minute cache (0 neurons)">Cached</span>` : ""}
          ${
            state.budgetRemainingPct !== null
              ? `<span class="mono" style="font-size:11px; color:var(--quiet);">Free quota ${state.budgetRemainingPct}%</span>`
              : ""
          }
        </div>
      </div>

      <div class="underline-tabs" role="tablist">
        <button type="button" role="tab" data-ai-tab="summary" class="${state.tab === "summary" ? "active" : ""}">Summary</button>
        <button type="button" role="tab" data-ai-tab="qa" class="${state.tab === "qa" ? "active" : ""}">Ask</button>
        <button type="button" role="tab" data-ai-tab="ticket" class="${state.tab === "ticket" ? "active" : ""}">IT Ticket</button>
      </div>

      ${
        state.tab === "qa"
          ? `<div class="qa-chips">
              ${PRESET_QUESTIONS.map(
                (q) => `<button type="button" class="qa-chip" data-qa-preset="${escapeHtml(q)}">${escapeHtml(q)}</button>`,
              ).join("")}
            </div>
            <div class="qa-row" style="flex-direction:column; gap:4px;">
              <input type="text" id="ai-question-input" maxlength="220" placeholder="Ask about W365, Citrix EDT, ports, TLS, or a check..." value="${escapeHtml(state.question)}" />
              <div style="display:flex; justify-content:space-between; font-size:11px; color:var(--quiet);">
                <span>Scan &amp; connectivity questions only</span>
                <span class="mono" id="ai-question-count">${state.question.length}/220</span>
              </div>
            </div>`
          : ""
      }

      <div class="ai-output${isGuardrailBlock ? " ai-output-guardrail" : ""}" id="ai-output-box">${escapeHtml(aiText)}</div>

      <div style="display:flex; gap:8px; margin-bottom:4px;">
        <button type="button" class="btn btn-primary btn-sm" id="btn-run-ai" style="flex:1;" ${!hasScan || state.loading ? "disabled" : ""}>
          ${state.loading ? "Working..." : ctaLabel}
        </button>
        ${
          state.lastResponse?.fallbackPrompt
            ? `<button type="button" class="btn btn-secondary btn-sm" id="btn-copy-fallback">Copy Prompt</button>`
            : ""
        }
      </div>

      <div id="turnstile-container" style="height:0; overflow:hidden;" aria-hidden="true"></div>

      <div class="toggle-row">
        <div>
          <div style="font-weight:600;">Redact public IP &amp; hostname</div>
          <div style="font-size:11.5px; color:var(--quiet);">Applies to Workers AI, Share Links, and Exports (ON by default)</div>
        </div>
        <label class="switch">
          <input type="checkbox" id="toggle-redact" ${state.redactAiAndShare ? "checked" : ""} />
          <span class="slider"></span>
        </label>
      </div>

      <div class="export-grid">
        <button type="button" class="btn btn-primary btn-sm export-bundle-btn" id="btn-export-bundle" data-export-bundle ${!hasScan || state.exportingBundle ? "disabled" : ""}>
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
            <polyline points="7 10 12 15 17 10"/>
            <line x1="12" y1="15" x2="12" y2="3"/>
          </svg>
          <span>${state.exportingBundle ? "Building PDF &amp; ZIP..." : "Export Report (.zip)"}</span>
          <span class="export-bundle-sub">PDF + Agent JSON/MD</span>
        </button>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-copy-it" ${!hasScan ? "disabled" : ""}>Copy IT Summary</button>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-share-link" ${!hasScan ? "disabled" : ""}>Share Redacted Link</button>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-download-json" ${!hasScan ? "disabled" : ""}>Download JSON</button>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-download-csv" ${!hasScan ? "disabled" : ""}>Download CSV</button>
      </div>
    </section>
  `;
}

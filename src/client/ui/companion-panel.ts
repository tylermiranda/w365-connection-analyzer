import {
  ALL_PLUGIN_CHECKS,
  DEFAULT_ENABLED_PLUGINS,
  type PluginCheckId,
  type ProtocolProfile,
  type SessionCreateResponse,
} from "../../shared/types";
import { validateCustomFqdn } from "../../shared/fqdn";
import { PLUGIN_CHECK_META } from "../config";
import { SCRIPT_HASHES } from "../../shared/script-hashes.generated";

const DEFAULT_ORIGIN = "https://w365check.tylermiranda.com";
const SAFE_SESSION_ID_RE = /^[a-f0-9]{16,64}$/i;
const SAFE_WRITE_TOKEN_RE = /^[A-Za-z0-9_-]{16,128}$/;

export interface CompanionUiState {
  osTab: "windows" | "macos";
  selectedPlugins: PluginCheckId[];
  session: SessionCreateResponse | null;
  polling: boolean;
  mergedNotice: string | null;
  showSource: boolean;
  sourceCode: string | null;
  showOneLiner: boolean;
}

export function normalizePluginSelection(selected: readonly PluginCheckId[]): PluginCheckId[] {
  const set = new Set(selected);
  return ALL_PLUGIN_CHECKS.filter((id) => set.has(id));
}

export function formatPluginsCliArg(selected?: readonly PluginCheckId[]): string | null {
  if (!selected) return null;
  const normalized = normalizePluginSelection(selected);
  if (normalized.length === 0) return "none";
  const isDefault =
    normalized.length === DEFAULT_ENABLED_PLUGINS.length &&
    normalized.every((id, i) => id === DEFAULT_ENABLED_PLUGINS[i]);
  if (isDefault) return null;
  return normalized.join(",");
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function getSafeOrigin(): string {
  if (typeof window === "undefined") return DEFAULT_ORIGIN;
  try {
    const parsed = new URL(window.location.origin);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.origin;
    }
  } catch {
    // Fall back to canonical origin
  }
  return DEFAULT_ORIGIN;
}

function sanitizeFqdnForCommand(raw: string): string {
  const res = validateCustomFqdn(raw);
  return res.valid && res.normalized ? res.normalized : "";
}

function sanitizeSessionForCommand(
  session: SessionCreateResponse | null,
): { sessionId: string; writeToken: string } | null {
  if (!session) return null;
  const sessionId = session.sessionId?.trim() ?? "";
  const writeToken = session.writeToken?.trim() ?? "";
  if (!SAFE_SESSION_ID_RE.test(sessionId) || !SAFE_WRITE_TOKEN_RE.test(writeToken)) {
    return null;
  }
  return { sessionId, writeToken };
}

function safeProfileArg(profile: ProtocolProfile): ProtocolProfile {
  return profile === "w365" || profile === "citrix" ? profile : "all";
}

export function buildCompanionCommand(
  osTab: "windows" | "macos",
  session: SessionCreateResponse | null,
  profile: ProtocolProfile,
  workspaceFqdn: string,
  netscalerFqdn: string,
  selectedPlugins?: readonly PluginCheckId[],
): string {
  const origin = getSafeOrigin();
  const pluginsArg = formatPluginsCliArg(selectedPlugins);
  const safeProfile = safeProfileArg(profile);
  const safeSession = sanitizeSessionForCommand(session);
  const safeWs = sanitizeFqdnForCommand(workspaceFqdn);
  const safeNs = sanitizeFqdnForCommand(netscalerFqdn);

  if (osTab === "windows") {
    const parts = [
      `powershell -ExecutionPolicy Bypass -File "$HOME\\Downloads\\w365check.ps1"`,
      `-Profile ${safeProfile === "w365" ? "W365" : safeProfile === "citrix" ? "Citrix" : "All"}`,
    ];
    if (pluginsArg) parts.push(`-Plugins ${pluginsArg}`);
    if (safeSession) {
      parts.push(`-Session ${safeSession.sessionId}`, `-Token ${safeSession.writeToken}`);
      if (origin !== DEFAULT_ORIGIN) {
        parts.push(`-ApiBase "${origin}"`);
      }
    }
    if (safeWs) parts.push(`-WorkspaceFqdn ${safeWs}`);
    if (safeNs) parts.push(`-NetScalerFqdn ${safeNs}`);
    return parts.join(" ");
  }

  const parts = [
    `bash ~/Downloads/w365check.sh`,
    `--profile ${safeProfile}`,
  ];
  if (pluginsArg) parts.push(`--plugins ${pluginsArg}`);
  if (safeSession) {
    parts.push(`--session ${safeSession.sessionId}`, `--token ${safeSession.writeToken}`);
    if (origin !== DEFAULT_ORIGIN) {
      parts.push(`--api-base "${origin}"`);
    }
  }
  if (safeWs) parts.push(`--workspace-fqdn ${safeWs}`);
  if (safeNs) parts.push(`--netscaler-fqdn ${safeNs}`);
  return parts.join(" ");
}

export function buildHomeOneLiner(
  osTab: "windows" | "macos",
  session: SessionCreateResponse | null,
  profile: ProtocolProfile,
  workspaceFqdn = "",
  netscalerFqdn = "",
  selectedPlugins?: readonly PluginCheckId[],
): string {
  const origin = getSafeOrigin();
  const pluginsArg = formatPluginsCliArg(selectedPlugins);
  const safeProfile = safeProfileArg(profile);
  const safeSession = sanitizeSessionForCommand(session);
  const safeWs = sanitizeFqdnForCommand(workspaceFqdn);
  const safeNs = sanitizeFqdnForCommand(netscalerFqdn);

  if (osTab === "windows") {
    const parts = [
      `irm ${origin}/scripts/w365check.ps1 -OutFile $env:TEMP\\w365check.ps1;`,
      `powershell -ExecutionPolicy Bypass -File $env:TEMP\\w365check.ps1`,
      `-Profile ${safeProfile === "w365" ? "W365" : safeProfile === "citrix" ? "Citrix" : "All"}`,
    ];
    if (pluginsArg) parts.push(`-Plugins ${pluginsArg}`);
    if (safeSession) {
      parts.push(`-Session ${safeSession.sessionId}`, `-Token ${safeSession.writeToken}`);
      if (origin !== DEFAULT_ORIGIN) {
        parts.push(`-ApiBase "${origin}"`);
      }
    }
    if (safeWs) parts.push(`-WorkspaceFqdn ${safeWs}`);
    if (safeNs) parts.push(`-NetScalerFqdn ${safeNs}`);
    return parts.join(" ");
  }

  const runArgs = [`--profile ${safeProfile}`];
  if (pluginsArg) runArgs.push(`--plugins ${pluginsArg}`);
  if (safeSession) {
    runArgs.push(`--session ${safeSession.sessionId}`, `--token ${safeSession.writeToken}`);
    if (origin !== DEFAULT_ORIGIN) {
      runArgs.push(`--api-base "${origin}"`);
    }
  }
  if (safeWs) runArgs.push(`--workspace-fqdn ${safeWs}`);
  if (safeNs) runArgs.push(`--netscaler-fqdn ${safeNs}`);
  return `tmp=$(mktemp) && curl -fsSL ${origin}/scripts/w365check.sh -o "$tmp" && bash "$tmp" ${runArgs.join(" ")}; rm -f "$tmp"`;
}

export function renderCompanionCard(
  state: CompanionUiState,
  profile: ProtocolProfile,
  workspaceFqdn: string,
  netscalerFqdn: string,
): string {
  const hash = state.osTab === "windows" ? SCRIPT_HASHES.ps1 : SCRIPT_HASHES.sh;
  const scriptPath = state.osTab === "windows" ? "/scripts/w365check.ps1" : "/scripts/w365check.sh";
  const fileName = state.osTab === "windows" ? "w365check.ps1" : "w365check.sh";
  const shellName = state.osTab === "windows" ? "PowerShell" : "Terminal";
  const oneLiner = buildHomeOneLiner(
    state.osTab,
    state.session,
    profile,
    workspaceFqdn,
    netscalerFqdn,
    state.selectedPlugins,
  );
  const manualCmd = buildCompanionCommand(
    state.osTab,
    state.session,
    profile,
    workspaceFqdn,
    netscalerFqdn,
    state.selectedPlugins,
  );
  const selectedSet = new Set(state.selectedPlugins);

  return `
    <section class="rail-card" id="companion-section" data-tour-target="companion" aria-label="Deep Local Script">
      <div class="rail-head">
        <h3 class="rail-title">Deep Local Script</h3>
        <span class="sha-badge" title="SHA-256: ${escapeHtml(hash)}">SHA-256 ${escapeHtml(hash.slice(0, 8))}</span>
      </div>
      <p style="margin:0 0 12px; font-size:13px; color:var(--muted);">
        Tests raw UDP 3478 (W365), UDP 443 DTLS (Citrix EDT), TLS inspection, MTU, client versions, and optional VDI plugins. Never reads usernames or Wi-Fi SSIDs.
      </p>

      <div class="underline-tabs" role="tablist">
        <button type="button" role="tab" data-script-os="windows" class="${state.osTab === "windows" ? "active" : ""}">Windows .ps1</button>
        <button type="button" role="tab" data-script-os="macos" class="${state.osTab === "macos" ? "active" : ""}">macOS .sh</button>
      </div>

      <div class="plugin-picker" role="group" aria-label="Optional VDI plugin checks">
        <div class="plugin-picker-head">
          <span class="plugin-picker-title">Optional Plugin Checks</span>
          <span class="plugin-picker-hint">Default: Zoom + Teams</span>
        </div>
        <div class="plugin-pill-grid">
          ${PLUGIN_CHECK_META.map((p) => {
            const checked = selectedSet.has(p.id);
            return `
              <label class="plugin-pill ${checked ? "checked" : ""}" title="${escapeHtml(p.description)}">
                <input type="checkbox" data-plugin-toggle="${escapeHtml(p.id)}" ${checked ? "checked" : ""} />
                <span>${escapeHtml(p.shortLabel)}</span>
              </label>
            `;
          }).join("")}
        </div>
      </div>

      <p style="margin:0 0 6px; font-size:12px; color:var(--muted);">
        Copy and paste into ${shellName}. Downloads, runs, and uploads results back here automatically${state.session ? " (15-min token included)" : ""}.
      </p>
      <div class="cmd-box">
        <code class="cmd-code" id="companion-cmd-text">${escapeHtml(oneLiner)}</code>
        <button type="button" class="btn btn-primary btn-sm" id="btn-copy-cmd" title="Copy one-liner">Copy</button>
      </div>

      <div class="rail-actions">
        ${
          !state.session
            ? `<button type="button" class="btn btn-secondary btn-sm" id="btn-mint-session">Generate 15m Token</button>`
            : `<button type="button" class="btn btn-ghost btn-sm" id="btn-mint-session">Refresh 15m Token</button>`
        }
        <button type="button" class="btn btn-ghost btn-sm" id="btn-toggle-source">
          ${state.showSource ? "Hide source" : "Inspect full script source"}
        </button>
      </div>

      ${
        state.polling
          ? `<div class="session-banner">
              <span class="status-dot running"></span>
              <span>Listening for script upload (15-min ephemeral D1 token). Results merge live here.</span>
            </div>`
          : ""
      }

      ${
        state.mergedNotice
          ? `<div class="session-banner session-banner-merged">
              <div style="display:flex; align-items:center; gap:8px; min-width:0;">
                <span class="status-dot pass"></span>
                <span>${escapeHtml(state.mergedNotice)}</span>
              </div>
              <button type="button" class="session-jump-btn" id="btn-jump-scorecard">Scorecard &uarr;</button>
            </div>`
          : ""
      }

      <details style="margin-top:12px; font-size:12.5px; color:var(--muted);">
        <summary style="cursor:pointer; font-weight:600; color:var(--muted);">Download &amp; verify first (managed / corporate PCs)</summary>
        <div style="margin-top:8px;">
          <div style="margin-bottom:8px;">
            <a class="btn btn-secondary btn-sm" href="${scriptPath}" download="${fileName}">Download ${fileName}</a>
          </div>
          <div class="cmd-box" style="margin-bottom:6px;">
            <code class="cmd-code" id="companion-manual-cmd-text">${escapeHtml(manualCmd)}</code>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-copy-manual-cmd" title="Copy manual command">Copy</button>
          </div>
          <div class="mono" style="font-size:11px; color:var(--quiet); word-break:break-all;">
            SHA-256 (${fileName}): ${escapeHtml(hash)}
          </div>
        </div>
      </details>

      ${
        state.showSource
          ? `<pre class="script-preview">${escapeHtml(state.sourceCode ?? "Loading static script source...")}</pre>`
          : ""
      }
    </section>
  `;
}

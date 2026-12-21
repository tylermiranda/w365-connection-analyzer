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

export type CompanionTab = "windows" | "macos" | "host";

export interface CompanionUiState {
  osTab: CompanionTab;
  selectedPlugins: PluginCheckId[];
  session: SessionCreateResponse | null;
  polling: boolean;
  mergedNotice: string | null;
  clientMerged?: boolean;
  hostMerged?: boolean;
  clientCheckCount?: number;
  hostCheckCount?: number;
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
  return profile === "w365" || profile === "all" ? profile : "citrix";
}

export function buildCompanionCommand(
  osTab: CompanionTab,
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
  const safeWs = safeProfile === "w365" ? "" : sanitizeFqdnForCommand(workspaceFqdn);
  const safeNs = safeProfile === "w365" ? "" : sanitizeFqdnForCommand(netscalerFqdn);

  if (osTab === "windows" || osTab === "host") {
    const parts = [
      `powershell -ExecutionPolicy Bypass -File "$HOME\\Downloads\\w365check.ps1"`,
    ];
    if (osTab === "host") parts.push(`-HostMode`);
    parts.push(
      `-Profile ${safeProfile === "w365" ? "W365" : safeProfile === "citrix" ? "Citrix" : "All"}`,
    );
    if (pluginsArg) parts.push(`-Plugins ${pluginsArg}`);
    if (safeSession) {
      parts.push(`-Session ${safeSession.sessionId}`, `-Token ${safeSession.writeToken}`);
      if (origin !== DEFAULT_ORIGIN) {
        parts.push(`-ApiBase "${origin}"`);
      }
    }
    if (safeWs && osTab !== "host") parts.push(`-WorkspaceFqdn ${safeWs}`);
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

export function buildOfflineCommand(
  osTab: CompanionTab,
  profile: ProtocolProfile,
  workspaceFqdn: string,
  netscalerFqdn: string,
  selectedPlugins?: readonly PluginCheckId[],
): string {
  const base = buildCompanionCommand(
    osTab,
    null,
    profile,
    workspaceFqdn,
    netscalerFqdn,
    selectedPlugins,
  );
  return osTab === "macos" ? `${base} --no-upload` : `${base} -NoUpload`;
}

export function buildHomeOneLiner(
  osTab: CompanionTab,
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
  const safeWs = safeProfile === "w365" ? "" : sanitizeFqdnForCommand(workspaceFqdn);
  const safeNs = safeProfile === "w365" ? "" : sanitizeFqdnForCommand(netscalerFqdn);

  if (osTab === "windows" || osTab === "host") {
    const parts = [
      `irm ${origin}/scripts/w365check.ps1 -OutFile $env:TEMP\\w365check.ps1;`,
      `powershell -ExecutionPolicy Bypass -File $env:TEMP\\w365check.ps1`,
    ];
    if (osTab === "host") parts.push(`-HostMode`);
    parts.push(
      `-Profile ${safeProfile === "w365" ? "W365" : safeProfile === "citrix" ? "Citrix" : "All"}`,
    );
    if (pluginsArg) parts.push(`-Plugins ${pluginsArg}`);
    if (safeSession) {
      parts.push(`-Session ${safeSession.sessionId}`, `-Token ${safeSession.writeToken}`);
      if (origin !== DEFAULT_ORIGIN) {
        parts.push(`-ApiBase "${origin}"`);
      }
    }
    if (safeWs && osTab !== "host") parts.push(`-WorkspaceFqdn ${safeWs}`);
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

function profileDisplayLabel(profile: ProtocolProfile): string {
  if (profile === "w365") return "Windows 365";
  if (profile === "citrix") return "Citrix HDX Plus";
  return "W365 + Citrix";
}

function renderDualSlotStatus(state: CompanionUiState): string {
  const clientDone = Boolean(state.clientMerged);
  const hostDone = Boolean(state.hostMerged);
  const anyMerged = clientDone || hostDone || Boolean(state.mergedNotice);

  if (!state.polling && !anyMerged) return "";

  const clientDot = clientDone ? "pass" : state.polling ? "running" : "info";
  const clientStatusText = clientDone
    ? `Merged${state.clientCheckCount ? ` (${state.clientCheckCount} checks)` : ""}`
    : state.polling
      ? "Listening..."
      : "Not run yet";

  const hostDot = hostDone ? "pass" : state.polling ? "running" : "info";
  const hostStatusText = hostDone
    ? `Merged${state.hostCheckCount ? ` (${state.hostCheckCount} checks)` : ""}`
    : state.polling
      ? clientDone
        ? "Listening (same 15m token)..."
        : "Listening..."
      : "Optional · same token";

  return `
    <div class="dual-slot-strip${anyMerged ? " has-merged" : ""}" role="status" aria-live="polite">
      <div class="dual-slot-row">
        <span class="dual-slot-name">
          <span class="status-dot ${clientDot}"></span>
          Local Device
        </span>
        <span class="dual-slot-meta mono">${escapeHtml(clientStatusText)}</span>
      </div>
      <div class="dual-slot-row">
        <span class="dual-slot-name">
          <span class="status-dot ${hostDot}"></span>
          Cloud PC / VDA
        </span>
        <span class="dual-slot-meta mono">${escapeHtml(hostStatusText)}</span>
      </div>
      ${
        anyMerged
          ? `<div class="dual-slot-footer">
              <span class="dual-slot-note">${
                clientDone && hostDone
                  ? "End-to-end local + host checks merged."
                  : clientDone
                    ? "Switch to Cloud PC / VDA tab to fill in host results with this same token."
                    : "Host results merged. Run Windows or macOS tab on your local PC with this same token."
              }</span>
              <button type="button" class="session-jump-btn" id="btn-jump-scorecard">Scorecard &uarr;</button>
            </div>`
          : ""
      }
    </div>
  `;
}

export function renderCompanionCard(
  state: CompanionUiState,
  profile: ProtocolProfile,
  workspaceFqdn: string,
  netscalerFqdn: string,
): string {
  const isMac = state.osTab === "macos";
  const isHost = state.osTab === "host";
  const hash = isMac ? SCRIPT_HASHES.sh : SCRIPT_HASHES.ps1;
  const scriptPath = isMac ? "/scripts/w365check.sh" : "/scripts/w365check.ps1";
  const fileName = isMac ? "w365check.sh" : "w365check.ps1";
  const shellName = isMac ? "Terminal" : "PowerShell";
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
  const offlineCmd = buildOfflineCommand(
    state.osTab,
    profile,
    workspaceFqdn,
    netscalerFqdn,
    state.selectedPlugins,
  );
  const outFileName = isHost ? "w365check-host-results.json" : "w365check-results.json";
  const selectedSet = new Set(state.selectedPlugins);

  const introCopy = isHost
    ? `Run inside your Windows 365 Cloud PC or Citrix VDA using the same 15-minute token. Runs only ${profileDisplayLabel(profile)} host checks & selected VDI plugins without overwriting your local device results.`
    : profile === "w365"
      ? "Tests raw UDP 3478 (W365 Shortpath), TLS inspection, MTU, Windows App version, and optional VDI plugins. Never reads usernames or Wi-Fi SSIDs."
      : profile === "citrix"
        ? "Tests raw UDP 443 DTLS (Citrix EDT), HDX Direct STUN/NAT, TLS inspection, MTU, Citrix Workspace version, and optional VDI plugins. Never reads usernames or Wi-Fi SSIDs."
        : "Tests raw UDP 3478 (W365), UDP 443 DTLS (Citrix EDT), TLS inspection, MTU, client versions, and optional VDI plugins. Never reads usernames or Wi-Fi SSIDs.";

  const cmdPrompt = isHost
    ? `Paste into PowerShell inside your Cloud PC / VDA. Uses the same 15-min token to merge host results live${state.session ? " (token included)" : ""}.`
    : `Copy and paste into ${shellName}. Downloads, runs, and uploads results back here automatically${state.session ? " (15-min token included)" : ""}.`;

  return `
    <section class="rail-card" id="companion-section" data-tour-target="companion" aria-label="Deep Local and Cloud PC Script">
      <div class="rail-head">
        <h3 class="rail-title">Deep Local &amp; VDI Script</h3>
        <span class="sha-badge" title="SHA-256: ${escapeHtml(hash)}">SHA-256 ${escapeHtml(hash.slice(0, 8))}</span>
      </div>
      <p style="margin:0 0 12px; font-size:13px; color:var(--muted);">
        ${escapeHtml(introCopy)}
      </p>

      <div class="underline-tabs companion-tabs" role="tablist">
        <button type="button" role="tab" aria-selected="${state.osTab === "windows" ? "true" : "false"}" data-script-os="windows" class="${state.osTab === "windows" ? "active" : ""}">Windows .ps1</button>
        <button type="button" role="tab" aria-selected="${state.osTab === "macos" ? "true" : "false"}" data-script-os="macos" class="${state.osTab === "macos" ? "active" : ""}">macOS .sh</button>
        <button type="button" role="tab" aria-selected="${state.osTab === "host" ? "true" : "false"}" data-script-os="host" class="${state.osTab === "host" ? "active" : ""}">Cloud PC / VDA</button>
      </div>

      <div class="plugin-picker" role="group" aria-label="Optional VDI plugin checks">
        <div class="plugin-picker-head">
          <span class="plugin-picker-title">${isHost ? "Host Plugin & Channel Checks" : "Optional Plugin Checks"}</span>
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
        ${escapeHtml(cmdPrompt)}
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

      ${renderDualSlotStatus(state)}

      <details style="margin-top:12px; font-size:12.5px; color:var(--muted);">
        <summary style="cursor:pointer; font-weight:600; color:var(--muted);">${
          isHost
            ? "Blocked by corporate firewall or manual upload? (Cloud PC / VDA)"
            : "Download &amp; verify first / blocked by corporate firewall?"
        }</summary>
        <div style="margin-top:8px;">
          <p style="margin:0 0 8px; font-size:12px; line-height:1.45; color:var(--muted);">
            Corporate proxies, Zscaler, or VDA egress rules may block <code class="mono">w365check.tylermiranda.com</code> and prevent auto-upload. Run offline and import manually instead:
          </p>
          <ol class="manual-steps-list">
            <li>
              <strong>Download &amp; copy:</strong>
              <div style="margin-top:4px;">
                <a class="btn btn-secondary btn-sm" href="${scriptPath}" download="${fileName}">Download ${fileName}</a>
              </div>
            </li>
            <li>
              <strong>Run offline (saves <code class="mono">${outFileName}</code>):</strong>
              <div class="cmd-box" style="margin:4px 0 6px;">
                <code class="cmd-code" id="companion-offline-cmd-text">${escapeHtml(offlineCmd)}</code>
                <button type="button" class="btn btn-secondary btn-sm" id="btn-copy-offline-cmd" title="Copy offline command">Copy</button>
              </div>
            </li>
            <li>
              <strong>Import or paste the JSON back here</strong> (merges without overwriting):
              <div style="margin-top:4px; display:flex; flex-wrap:wrap; gap:6px;">
                <button type="button" class="btn btn-secondary btn-sm" data-trigger-import>Import JSON File</button>
                <button type="button" class="btn btn-secondary btn-sm" data-trigger-paste>Paste JSON</button>
              </div>
            </li>
          </ol>
          <div style="margin-top:8px; padding-top:8px; border-top:1px solid var(--border);">
            <div style="font-size:11.5px; font-weight:600; color:var(--ink); margin-bottom:4px;">Or download &amp; run with live auto-upload:</div>
            <div class="cmd-box" style="margin-bottom:6px;">
              <code class="cmd-code" id="companion-manual-cmd-text">${escapeHtml(manualCmd)}</code>
              <button type="button" class="btn btn-secondary btn-sm" id="btn-copy-manual-cmd" title="Copy manual command">Copy</button>
            </div>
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

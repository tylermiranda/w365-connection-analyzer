import type { ProtocolProfile, ScanReport } from "../../shared/types";
import { SCRIPT_HASHES } from "../../shared/script-hashes.generated";
import { REPO_URL } from "../config";
import {
  buildCompanionCommand,
  buildHomeOneLiner,
  buildOfflineCommand,
  type CompanionTab,
  type CompanionUiState,
} from "./companion-panel";

export const DEEP_SCAN_PROMPT_STORAGE_KEY = "w365check-deep-scan-prompt-v1";

export type DeepScanModalStep = "overview" | "client" | "host";

export interface DeepScanPromptUiState {
  open: boolean;
  step: DeepScanModalStep;
  showSource: boolean;
  dontAskAgain: boolean;
  copiedTarget: "one-liner" | "manual" | "offline" | null;
}

export interface StorageLike {
  getItem: (key: string) => string | null;
  setItem: (key: string, value: string) => void;
  removeItem?: (key: string) => void;
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function isDeepScanPromptSuppressed(
  storage: Pick<StorageLike, "getItem"> | null | undefined,
): boolean {
  if (!storage) return false;
  try {
    return storage.getItem(DEEP_SCAN_PROMPT_STORAGE_KEY) === "suppressed";
  } catch {
    return false;
  }
}

export function markDeepScanPromptSuppressed(
  storage: Pick<StorageLike, "setItem" | "removeItem"> | null | undefined,
  suppressed = true,
): void {
  if (!storage) return;
  try {
    if (suppressed) {
      storage.setItem(DEEP_SCAN_PROMPT_STORAGE_KEY, "suppressed");
    } else if (storage.removeItem) {
      storage.removeItem(DEEP_SCAN_PROMPT_STORAGE_KEY);
    } else {
      storage.setItem(DEEP_SCAN_PROMPT_STORAGE_KEY, "");
    }
  } catch {
    // Ignore storage quota or privacy-mode errors
  }
}

export function shouldOpenDeepScanPrompt(
  report: ScanReport | null,
  storage: Pick<StorageLike, "getItem"> | null | undefined,
  opts?: { hasOpenDialog?: boolean },
): boolean {
  if (!report) return false;
  if (opts?.hasOpenDialog) return false;
  const sources = report.context.sources ?? [];
  if (sources.includes("local_script") || sources.includes("host_script")) {
    return false;
  }
  if (isDeepScanPromptSuppressed(storage)) {
    return false;
  }
  return true;
}

const SHIELD_ICON = `<svg class="deep-scan-shield" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
  <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
  <path d="m9 12 2 2 4-4"/>
</svg>`;

export function renderDeepScanDialogInner(
  promptState: DeepScanPromptUiState,
  companion: CompanionUiState,
  profile: ProtocolProfile,
  workspaceFqdn: string,
  netscalerFqdn: string,
): string {
  const step: DeepScanModalStep = promptState.step;
  const isOverview = step === "overview";
  const isHost = step === "host";
  const modalTab: CompanionTab = isHost
    ? "host"
    : companion.osTab === "macos"
      ? "macos"
      : "windows";
  const isMac = modalTab === "macos";
  const isWindows = modalTab === "windows";
  const hash = isMac ? SCRIPT_HASHES.sh : SCRIPT_HASHES.ps1;
  const fileName = isMac ? "w365check.sh" : "w365check.ps1";
  const scriptPath = isMac ? "/scripts/w365check.sh" : "/scripts/w365check.ps1";
  const githubScriptUrl = `${REPO_URL}/blob/main/public/scripts/${fileName}`;
  const shellName = isMac ? "Terminal" : "PowerShell";
  const sessionFlag = isMac ? "--session" : "-Session";
  const tokenFlag = isMac ? "--token" : "-Token";
  const offlineFlag = isMac ? "--no-upload" : "-NoUpload";
  const outFileName = isHost ? "w365check-host-results.json" : "w365check-results.json";
  const clientMerged = Boolean(companion.clientMerged);
  const hostMerged = Boolean(companion.hostMerged);
  const profileLabel =
    profile === "w365" ? "Windows 365" : profile === "citrix" ? "Citrix HDX Plus" : "W365 + Citrix";

  const oneLiner = buildHomeOneLiner(
    modalTab,
    companion.session,
    profile,
    workspaceFqdn,
    netscalerFqdn,
    companion.selectedPlugins,
  );
  const manualCmd = buildCompanionCommand(
    modalTab,
    companion.session,
    profile,
    workspaceFqdn,
    netscalerFqdn,
    companion.selectedPlugins,
  );
  const offlineCmd = buildOfflineCommand(
    modalTab,
    profile,
    workspaceFqdn,
    netscalerFqdn,
    companion.selectedPlugins,
  );

  const overviewDone = !isOverview;
  const overviewCls = isOverview ? "active" : "done";
  const clientCls = step === "client" ? "active" : clientMerged ? "done" : "";
  const hostCls = isHost ? "active" : hostMerged ? "done" : "";

  const overviewBadge = overviewDone ? "&#10003;" : "1";
  const clientBadge = clientMerged ? "&#10003;" : "2";
  const hostBadge = hostMerged ? "&#10003;" : "3";

  const stepperHtml = `
    <nav class="deep-scan-stepper" aria-label="Deep scan steps">
      <button type="button" class="stepper-step ${overviewCls}" data-deep-scan-step="overview" aria-current="${isOverview ? "step" : "false"}">
        <span class="stepper-num${overviewDone ? " done" : ""}">${overviewBadge}</span>
        <span class="stepper-title">Overview</span>
      </button>
      <span class="stepper-connector${overviewDone ? " done" : ""}" aria-hidden="true">&rarr;</span>
      <button type="button" class="stepper-step ${clientCls}" data-deep-scan-step="client" aria-current="${step === "client" ? "step" : "false"}" title="${escapeHtml(clientMerged ? `Completed (${companion.clientCheckCount ?? 0} checks)` : "Run on your local PC or Mac")}">
        <span class="stepper-num${clientMerged ? " done" : ""}">${clientBadge}</span>
        <span class="stepper-title">Client Device</span>
      </button>
      <span class="stepper-connector${clientMerged ? " done" : ""}" aria-hidden="true">&rarr;</span>
      <button type="button" class="stepper-step ${hostCls}" data-deep-scan-step="host" aria-current="${isHost ? "step" : "false"}" title="${escapeHtml(hostMerged ? `Completed (${companion.hostCheckCount ?? 0} checks)` : "Optional · run inside your Cloud PC / VDA")}">
        <span class="stepper-num${hostMerged ? " done" : ""}">${hostBadge}</span>
        <span class="stepper-title">Cloud PC / VDA</span>
      </button>
    </nav>
  `;

  const closeCta =
    clientMerged || hostMerged || isHost ? "Done — View Results" : "View Browser Results";

  const sourcePreviewHtml = promptState.showSource
    ? `<div class="deep-scan-source-wrap">
        <div class="deep-scan-source-meta mono">
          Exact file that runs: ${escapeHtml(scriptPath)} &middot; SHA-256: ${escapeHtml(hash)}
        </div>
        <pre class="script-preview deep-scan-script-preview">${escapeHtml(companion.sourceCode ?? "Loading static script source...")}</pre>
      </div>`
    : "";

  const manualDisclosureHtml = `
    <details class="deep-scan-disclosure deep-scan-manual" data-disclosure="manual">
      <summary class="deep-scan-disclosure-summary">
        <span>Blocked by corporate firewall or want to import manually?</span>
      </summary>
      <div class="deep-scan-disclosure-body">
        <p class="corp-upload-copy">
          ${
            isHost
              ? `Corporate proxies, Zscaler rules, or Cloud PC / VDA egress policies may block PowerShell uploads to <code class="mono">w365check.tylermiranda.com</code>. If your corporate firewall blocks the upload, you will view the results directly on the Cloud PC by following the instructions printed by the script there—or you can run offline and import/paste the JSON back here:`
              : `Corporate proxies, Zscaler rules, or network egress policies may block <code class="mono">w365check.tylermiranda.com</code> from PowerShell. If auto-upload fails, the script prints a direct <strong>browser upload URL</strong> for this session—or you can run offline and import manually:`
          }
        </p>
        <ol class="manual-steps-list">
          <li>
            <strong>Download the script &amp; move it to your ${isHost ? "Cloud PC / VDA" : "PC"}:</strong>
            Copy via clipboard, OneDrive, or a redirected drive if this site is blocked on the target machine.
            <div style="margin-top:6px;">
              <a class="btn btn-secondary btn-sm" href="${scriptPath}" download="${fileName}">Download ${fileName}</a>
            </div>
          </li>
          <li>
            <strong>Run offline with <code class="mono">${offlineFlag}</code>:</strong>
            Skips web upload and saves <code class="mono">${outFileName}</code> in your Downloads folder (or user profile).
            <div class="cmd-box" style="margin:6px 0 0;">
              <code class="cmd-code" id="deep-scan-offline-cmd-text">${escapeHtml(offlineCmd)}</code>
              <button type="button" class="btn btn-secondary btn-sm" id="btn-deep-scan-copy-offline">
                ${promptState.copiedTarget === "offline" ? "Copied!" : "Copy Offline"}
              </button>
            </div>
          </li>
          <li>
            <strong>Import or paste <code class="mono">${outFileName}</code> back here:</strong>
            Merges cleanly without overwriting your other results.
            <div style="margin-top:6px; display:flex; flex-wrap:wrap; gap:8px;">
              <button type="button" class="btn btn-primary btn-sm" id="btn-deep-scan-import" data-trigger-import>Import JSON File</button>
              <button type="button" class="btn btn-secondary btn-sm" id="btn-deep-scan-paste" data-trigger-paste>Paste JSON</button>
            </div>
          </li>
        </ol>
        <div style="margin-top:10px; padding-top:8px; border-top:1px solid var(--border);">
          <div style="font-size:11.5px; font-weight:600; color:var(--ink); margin-bottom:4px;">Or if auto-upload is allowed and you want to review the downloaded file first:</div>
          <div class="cmd-box" style="margin-bottom:0;">
            <code class="cmd-code" id="deep-scan-manual-cmd-text">${escapeHtml(manualCmd)}</code>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-deep-scan-copy-manual">
              ${promptState.copiedTarget === "manual" ? "Copied!" : "Copy"}
            </button>
          </div>
        </div>
      </div>
    </details>
  `;

  if (isOverview) {
    return `
      <div class="deep-scan-head">
        <div>
          <span class="deep-scan-pill">
            <span class="status-dot pass"></span>
            Browser Scan Complete &middot; Step 1 of 3
          </span>
          <h3 id="deep-scan-title" class="deep-scan-title">Run a Deep Scan (2 quick steps)</h3>
        </div>
        <button type="button" class="btn btn-ghost btn-sm" id="btn-close-deep-scan" aria-label="Close">Close</button>
      </div>

      ${stepperHtml}

      <p class="deep-scan-lead">
        Browsers block raw UDP, TLS inspection checks, and local app detection. To get the full end-to-end picture, here is what happens next:
      </p>

      <div class="deep-scan-flow-grid" aria-label="How the deep scan works">
        <div class="deep-scan-flow-card">
          <div class="deep-scan-flow-head">
            <span class="deep-scan-flow-badge">First</span>
            <strong>Run on your Client Device</strong>
          </div>
          <p class="deep-scan-flow-copy">
            ${
              profile === "w365"
                ? "Run a quick command on your local PC or Mac to test raw UDP 3478 Shortpath, SSL inspection, Path MTU, and Windows App / VDI plugins."
                : profile === "citrix"
                  ? "Run a quick command on your local PC or Mac to test raw UDP 443 EDT, HDX STUN/NAT, SSL inspection, Path MTU, and Citrix Workspace / VDI plugins."
                  : "Run a quick command on your local PC or Mac to test raw UDP 3478/443, SSL inspection, Path MTU, and local VDI apps."
            }
          </p>
        </div>
        <div class="deep-scan-flow-card">
          <div class="deep-scan-flow-head">
            <span class="deep-scan-flow-badge optional">Then &middot; Optional</span>
            <strong>Run on your Cloud PC / VDA</strong>
          </div>
          <p class="deep-scan-flow-copy">
            Connect to your Cloud PC or Citrix VDA and run a second command using the same 15-min token to check host egress, policies, and host plugins.
          </p>
        </div>
      </div>

      <div class="deep-scan-trust-inline" aria-label="Script safety summary">
        ${SHIELD_ICON}
        <span><strong>We get it: running a script isn't ideal.</strong> It's read-only, needs no admin rights or passwords, and you can inspect every line before running.</span>
      </div>

      <div class="deep-scan-footer">
        <label class="deep-scan-optout">
          <input type="checkbox" id="deep-scan-dont-ask" ${promptState.dontAskAgain ? "checked" : ""} />
          <span>Don't ask again after browser scans</span>
        </label>
        <div class="deep-scan-footer-actions">
          <button type="button" class="btn btn-ghost btn-sm" id="btn-deep-scan-later">${escapeHtml(closeCta)}</button>
          <button type="button" class="btn btn-primary btn-sm" id="btn-deep-scan-start-client">Start: Client Device &rarr;</button>
        </div>
      </div>
    `;
  }

  if (isHost) {
    return `
      <div class="deep-scan-head">
        <div>
          <span class="deep-scan-pill deep-scan-pill-step2">
            <span class="status-dot pass"></span>
            Step 3 of 3 &middot; Cloud PC / VDA
          </span>
          <h3 id="deep-scan-title" class="deep-scan-title">Run inside your Cloud PC / VDA</h3>
        </div>
        <button type="button" class="btn btn-ghost btn-sm" id="btn-close-deep-scan" aria-label="Close">Close</button>
      </div>

      ${stepperHtml}

      ${
        clientMerged
          ? `<div class="step-complete-banner">
              <span class="status-dot pass"></span>
              <span><strong>Client scan complete!</strong> Merged ${companion.clientCheckCount ?? 0} client checks. Run this inside your Cloud PC or Citrix VDA with the same token—or click <strong>Done — View Results</strong>.</span>
            </div>`
          : ""
      }

      <div class="step2-hero-card">
        <div class="step2-hero-head">
          <strong>Paste into PowerShell <em>inside</em> your Cloud PC or Citrix VDA</strong>
          <span class="step2-profile-badge">${escapeHtml(profileLabel)} &middot; -HostMode</span>
        </div>

        <div class="cmd-box" style="margin-bottom:8px;">
          <code class="cmd-code" id="deep-scan-cmd-text">${escapeHtml(oneLiner)}</code>
          <button type="button" class="btn btn-primary btn-sm" id="btn-deep-scan-copy">
            ${promptState.copiedTarget === "one-liner" ? "Copied!" : "Copy Cloud PC Command"}
          </button>
        </div>

        ${
          hostMerged
            ? `<div class="deep-scan-live-row done">
                <span class="status-dot pass"></span>
                <span>Merged ${companion.hostCheckCount ?? 0} Cloud PC / VDA host checks.</span>
              </div>`
            : companion.polling
              ? `<div class="deep-scan-live-row">
                  <span class="status-dot running"></span>
                  <span>Listening for Cloud PC / VDA upload on the same 15-min token. Closes automatically once merged.</span>
                </div>`
              : ""
        }

        <p class="deep-scan-host-fallback-note">
          <strong>Corporate firewall blocked the upload?</strong> You'll view the results directly on your Cloud PC by following the instructions printed by the script there (or paste/import the JSON below).
        </p>
      </div>

      <div class="deep-scan-disclosures">
        <details class="deep-scan-disclosure" data-disclosure="host-info"${promptState.showSource ? " open" : ""}>
          <summary class="deep-scan-disclosure-summary">
            <span>What this checks &amp; inspect exact script (<code class="mono">${fileName}</code>)</span>
            <span class="sha-badge" title="SHA-256: ${escapeHtml(hash)}">SHA-256 ${escapeHtml(hash.slice(0, 8))}</span>
          </summary>
          <div class="deep-scan-disclosure-body">
            <p class="deep-scan-trust-copy">
              Reuses your exact same 15-minute session token to test host-side TLS inspection, outbound UDP 3478/443, Citrix VDA / Rendezvous v2 / RDP Shortpath policies, and host VDI plugins—without overwriting your client results.
            </p>
            <div class="deep-scan-inspect-row">
              <button type="button" class="btn btn-secondary btn-sm" id="btn-deep-scan-toggle-source" aria-expanded="${promptState.showSource ? "true" : "false"}">
                ${promptState.showSource ? `Hide exact script (${fileName})` : `Show exact script (${fileName})`}
              </button>
              <a href="${escapeHtml(githubScriptUrl)}" target="_blank" rel="noopener noreferrer" class="deep-scan-gh-link">View on GitHub &rarr;</a>
            </div>
            ${sourcePreviewHtml}
          </div>
        </details>

        ${manualDisclosureHtml}
      </div>

      <div class="deep-scan-footer">
        <button type="button" class="btn btn-ghost btn-sm" id="btn-deep-scan-back-client">&larr; Client Device</button>
        <button type="button" class="btn btn-primary btn-sm" id="btn-deep-scan-later">${escapeHtml(closeCta)}</button>
      </div>
    `;
  }

  return `
    <div class="deep-scan-head">
      <div>
        <span class="deep-scan-pill">
          <span class="status-dot pass"></span>
          Step 2 of 3 &middot; Client Device
        </span>
        <h3 id="deep-scan-title" class="deep-scan-title">Run on your Client Device</h3>
      </div>
      <button type="button" class="btn btn-ghost btn-sm" id="btn-close-deep-scan" aria-label="Close">Close</button>
    </div>

    ${stepperHtml}

    <div class="deep-scan-trust-compact" aria-label="Script transparency and safety disclaimer">
      ${SHIELD_ICON}
      <span><strong>We get it: running a script on your computer isn't ideal.</strong> We're not doing anything nefarious—it's read-only, needs no admin or passwords, and never reads usernames or Wi-Fi names.</span>
    </div>

    <div class="deep-scan-run">
      <div class="deep-scan-run-top">
        <div class="underline-tabs deep-scan-os-tabs" role="tablist" aria-label="Client device operating system">
          <button type="button" role="tab" aria-selected="${isWindows ? "true" : "false"}" data-deep-scan-os="windows" class="${isWindows ? "active" : ""}">Windows .ps1</button>
          <button type="button" role="tab" aria-selected="${isMac ? "true" : "false"}" data-deep-scan-os="macos" class="${isMac ? "active" : ""}">macOS .sh</button>
        </div>
        <span class="deep-scan-run-hint">
          Paste into ${shellName}${companion.session ? " (15-min live token included)" : ""}
        </span>
      </div>

      <div class="cmd-box" style="margin-bottom:8px;">
        <code class="cmd-code" id="deep-scan-cmd-text">${escapeHtml(oneLiner)}</code>
        <button type="button" class="btn btn-primary btn-sm" id="btn-deep-scan-copy">
          ${promptState.copiedTarget === "one-liner" ? "Copied!" : "Copy Command"}
        </button>
      </div>

      ${
        clientMerged
          ? `<div class="deep-scan-live-row done">
              <span class="status-dot pass"></span>
              <span>Merged ${companion.clientCheckCount ?? 0} client checks. Continue to Step 3 for Cloud PC / VDA.</span>
            </div>`
          : companion.polling
            ? `<div class="deep-scan-live-row">
                <span class="status-dot running"></span>
                <span>Listening for client upload—advances automatically to Cloud PC / VDA once merged.</span>
              </div>`
            : ""
      }
    </div>

    <div class="deep-scan-disclosures">
      <details class="deep-scan-disclosure" data-disclosure="trust"${promptState.showSource ? " open" : ""}>
        <summary class="deep-scan-disclosure-summary">
          <span>What it checks &amp; inspect exact script (<code class="mono">${fileName}</code>)</span>
          <span class="sha-badge" title="SHA-256: ${escapeHtml(hash)}">SHA-256 ${escapeHtml(hash.slice(0, 8))}</span>
        </summary>
        <div class="deep-scan-disclosure-body">
          <ul class="deep-scan-facts">
            <li><strong>Read-only network probes:</strong> Tests UDP 3478 &amp; 443, checks TLS certificate issuers for SSL inspection, and measures Path MTU and local gateway latency.</li>
            <li><strong>Local VDI version checks:</strong> Reads installed versions of Windows App, Citrix Workspace, and your selected VDI plugins without modifying anything.</li>
            <li><strong>No admin, no credentials, no installs:</strong> Runs as a standard user and never reads passwords, OS usernames, or Wi-Fi SSID names.</li>
            <li><strong>Optional live merge:</strong> Saves <code class="mono">${outFileName}</code> locally and sends it back to this browser tab (or pass <code class="mono">${offlineFlag}</code> to keep it offline and import manually).</li>
          </ul>
          <div class="deep-scan-inspect-row">
            <button type="button" class="btn btn-secondary btn-sm" id="btn-deep-scan-toggle-source" aria-expanded="${promptState.showSource ? "true" : "false"}">
              ${promptState.showSource ? `Hide exact script (${fileName})` : `Show exact script (${fileName})`}
            </button>
            <a href="${escapeHtml(githubScriptUrl)}" target="_blank" rel="noopener noreferrer" class="deep-scan-gh-link">View on GitHub &rarr;</a>
          </div>
          ${sourcePreviewHtml}
        </div>
      </details>

      <details class="deep-scan-disclosure" data-disclosure="token">
        <summary class="deep-scan-disclosure-summary">
          <span>What are <code class="mono">${sessionFlag}</code> &amp; <code class="mono">${tokenFlag}</code>?</span>
        </summary>
        <div class="deep-scan-disclosure-body">
          <p class="deep-scan-token-note" style="margin-bottom:0;">
            <code class="mono">${sessionFlag}</code> is a random temporary mailbox ID for this browser tab, and <code class="mono">${tokenFlag}</code> is a one-time write key so only your script can post results to it. Neither identifies you or your device; each payload is scrubbed immediately on merge, and the same 15-minute token carries into Step 3 for your <strong>Cloud PC / VDA</strong>.
          </p>
        </div>
      </details>

      ${manualDisclosureHtml}
    </div>

    <div class="deep-scan-footer">
      <button type="button" class="btn btn-ghost btn-sm" id="btn-deep-scan-back-overview">&larr; Overview</button>
      <div class="deep-scan-footer-actions">
        <button type="button" class="btn btn-ghost btn-sm" id="btn-deep-scan-later">${escapeHtml(closeCta)}</button>
        <button type="button" class="btn ${clientMerged ? "btn-primary" : "btn-secondary"} btn-sm" id="btn-deep-scan-switch-host">Next: Cloud PC / VDA &rarr;</button>
      </div>
    </div>
  `;
}

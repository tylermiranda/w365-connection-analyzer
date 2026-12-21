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

export interface DeepScanPromptUiState {
  open: boolean;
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

export function renderDeepScanDialogInner(
  promptState: DeepScanPromptUiState,
  companion: CompanionUiState,
  profile: ProtocolProfile,
  workspaceFqdn: string,
  netscalerFqdn: string,
): string {
  const modalTab: CompanionTab = companion.osTab;
  const isMac = modalTab === "macos";
  const isHost = modalTab === "host";
  const isWindows = modalTab === "windows";
  const hash = isMac ? SCRIPT_HASHES.sh : SCRIPT_HASHES.ps1;
  const fileName = isMac ? "w365check.sh" : "w365check.ps1";
  const scriptPath = isMac ? "/scripts/w365check.sh" : "/scripts/w365check.ps1";
  const githubScriptUrl = `${REPO_URL}/blob/main/public/scripts/${fileName}`;
  const shellName = isMac
    ? "Terminal"
    : isHost
      ? "PowerShell inside your Cloud PC / VDA"
      : "PowerShell";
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

  const step1StateCls = !isHost ? "active" : clientMerged ? "done" : "";
  const step2StateCls = isHost ? "active" : hostMerged ? "done" : "";

  const step1Badge = clientMerged ? "&#10003;" : "1";
  const step2Badge = hostMerged ? "&#10003;" : "2";
  const step1Sub = clientMerged
    ? `Completed (${companion.clientCheckCount ?? 0} checks)`
    : "Your local PC or Mac";
  const step2Sub = hostMerged
    ? `Completed (${companion.hostCheckCount ?? 0} checks)`
    : "Optional · inside your VDI";

  const stepperHtml = `
    <nav class="deep-scan-stepper" aria-label="Deep scan steps">
      <button type="button" class="stepper-step ${step1StateCls}" data-deep-scan-step="client" aria-current="${!isHost ? "step" : "false"}">
        <span class="stepper-num${clientMerged ? " done" : ""}">${step1Badge}</span>
        <span class="stepper-text">
          <span class="stepper-title">1. Run on Client Device</span>
          <span class="stepper-sub">${escapeHtml(step1Sub)}</span>
        </span>
      </button>
      <span class="stepper-connector${clientMerged ? " done" : ""}" aria-hidden="true">&rarr;</span>
      <button type="button" class="stepper-step ${step2StateCls}" data-deep-scan-step="host" aria-current="${isHost ? "step" : "false"}">
        <span class="stepper-num${hostMerged ? " done" : ""}">${step2Badge}</span>
        <span class="stepper-text">
          <span class="stepper-title">2. Run on Cloud PC / VDA</span>
          <span class="stepper-sub">${escapeHtml(step2Sub)}</span>
        </span>
      </button>
    </nav>
  `;

  const closeCta = clientMerged || hostMerged || isHost ? "Done — View Results" : "View Browser Results";

  const manualCalloutHtml = `
    <div class="corp-upload-callout" aria-label="Corporate firewall and manual upload notice">
      <div class="corp-upload-head">
        <strong>Corporate firewall or proxy blocking auto-upload?</strong>
      </div>
      <p class="corp-upload-copy">
        Many corporate networks, Zscaler rules, and Cloud PC / VDA egress policies block <code class="mono">w365check.tylermiranda.com</code> from PowerShell. If auto-upload fails, the script prints a direct <strong>browser upload URL</strong> linked to this exact session (or you can run offline and import manually):
      </p>
      <details class="deep-scan-manual">
        <summary>Show step-by-step manual download &amp; offline JSON import walkthrough</summary>
        <div class="deep-scan-manual-body">
          <ol class="manual-steps-list">
            <li>
              <strong>Download the script &amp; move it to your ${isHost ? "Cloud PC / VDA" : "PC"}:</strong>
              Copy the file over via clipboard, OneDrive, or a redirected drive if this site is blocked on the target machine.
              <div style="margin-top:6px;">
                <a class="btn btn-secondary btn-sm" href="${scriptPath}" download="${fileName}">Download ${fileName}</a>
              </div>
            </li>
            <li>
              <strong>Run offline with <code class="mono">${offlineFlag}</code>:</strong>
              This skips the web upload and saves <code class="mono">${outFileName}</code> in your Downloads folder (or user profile).
              <div class="cmd-box" style="margin:6px 0 0;">
                <code class="cmd-code" id="deep-scan-offline-cmd-text">${escapeHtml(offlineCmd)}</code>
                <button type="button" class="btn btn-secondary btn-sm" id="btn-deep-scan-copy-offline">
                  ${promptState.copiedTarget === "offline" ? "Copied!" : "Copy Offline"}
                </button>
              </div>
            </li>
            <li>
              <strong>Import or paste <code class="mono">${outFileName}</code> back here:</strong>
              Copy the file back (or run <code class="mono">Get-Content -Raw $env:USERPROFILE\Downloads\${outFileName} | Set-Clipboard</code>) and merge without overwriting your other results.
              <div style="margin-top:6px; display:flex; flex-wrap:wrap; gap:8px;">
                <button type="button" class="btn btn-primary btn-sm" id="btn-deep-scan-import" data-trigger-import>Import JSON File</button>
                <button type="button" class="btn btn-secondary btn-sm" id="btn-deep-scan-paste" data-trigger-paste>Paste JSON</button>
              </div>
            </li>
          </ol>
          <div style="margin-top:10px; padding-top:8px; border-top:1px solid var(--border);">
            <div style="font-size:11.5px; font-weight:600; color:var(--ink); margin-bottom:4px;">Or if auto-upload is allowed and you just want to review the downloaded file first:</div>
            <div class="cmd-box" style="margin-bottom:0;">
              <code class="cmd-code" id="deep-scan-manual-cmd-text">${escapeHtml(manualCmd)}</code>
              <button type="button" class="btn btn-secondary btn-sm" id="btn-deep-scan-copy-manual">
                ${promptState.copiedTarget === "manual" ? "Copied!" : "Copy"}
              </button>
            </div>
          </div>
        </div>
      </details>
    </div>
  `;

  if (isHost) {
    return `
      <div class="deep-scan-head">
        <div>
          <span class="deep-scan-pill deep-scan-pill-step2">
            <span class="status-dot pass"></span>
            Step 2 of 2 &middot; Inside Your Cloud PC / VDA
          </span>
          <h3 id="deep-scan-title" class="deep-scan-title">Now run this on your Cloud PC / VDA</h3>
        </div>
        <button type="button" class="btn btn-ghost btn-sm" id="btn-close-deep-scan" aria-label="Close">Close</button>
      </div>

      ${stepperHtml}

      ${
        clientMerged
          ? `<div class="step-complete-banner">
              <span class="status-dot pass"></span>
              <span><strong>Step 1 complete!</strong> Merged ${companion.clientCheckCount ?? 0} client device checks. Next, connect to your Cloud PC or Citrix VDA and run Step 2 below—or click <strong>Done — View Results</strong> if you only need client checks.</span>
            </div>`
          : ""
      }

      <div class="step2-hero-card">
        <div class="step2-hero-head">
          <strong>Paste this into PowerShell <em>inside</em> your Cloud PC or Citrix VDA</strong>
          <span class="step2-profile-badge">${escapeHtml(profileLabel)} &middot; -HostMode</span>
        </div>
        <p class="step2-hero-sub">
          Reuses your exact same 15-minute session token to test host-side TLS inspection, outbound UDP 3478/443, Citrix VDA / Rendezvous v2 / RDP Shortpath policies, and host VDI plugins—without overwriting your Step 1 client results.
        </p>

        <div class="cmd-box" style="margin-bottom:8px;">
          <code class="cmd-code" id="deep-scan-cmd-text">${escapeHtml(oneLiner)}</code>
          <button type="button" class="btn btn-primary btn-sm" id="btn-deep-scan-copy">
            ${promptState.copiedTarget === "one-liner" ? "Copied!" : "Copy Cloud PC Command"}
          </button>
        </div>

        ${
          companion.polling
            ? `<div class="session-banner" style="margin-top:0; margin-bottom:10px;">
                <span class="status-dot running"></span>
                <span>Listening for Cloud PC / VDA host upload on the same 15-min token. This window will close automatically once host results merge.</span>
              </div>`
            : ""
        }

        <div class="deep-scan-inspect-row" style="padding-top:8px;">
          <button type="button" class="btn btn-secondary btn-sm" id="btn-deep-scan-toggle-source" aria-expanded="${promptState.showSource ? "true" : "false"}">
            ${promptState.showSource ? `Hide exact script (${fileName})` : `Show exact script (${fileName})`}
          </button>
          <div class="deep-scan-inspect-meta">
            <span class="sha-badge" title="SHA-256: ${escapeHtml(hash)}">SHA-256 ${escapeHtml(hash.slice(0, 8))}</span>
            <a href="${escapeHtml(githubScriptUrl)}" target="_blank" rel="noopener noreferrer" class="deep-scan-gh-link">View on GitHub &rarr;</a>
          </div>
        </div>

        ${
          promptState.showSource
            ? `<div class="deep-scan-source-wrap">
                <div class="deep-scan-source-meta mono">
                  Exact file that runs: ${escapeHtml(scriptPath)} &middot; SHA-256: ${escapeHtml(hash)}
                </div>
                <pre class="script-preview deep-scan-script-preview">${escapeHtml(companion.sourceCode ?? "Loading static script source...")}</pre>
              </div>`
            : ""
        }
      </div>

      ${manualCalloutHtml}

      <div class="deep-scan-footer">
        <button type="button" class="btn btn-ghost btn-sm" id="btn-deep-scan-back-client">&larr; Back to Step 1 (Client Device)</button>
        <button type="button" class="btn btn-primary btn-sm" id="btn-deep-scan-later">${escapeHtml(closeCta)}</button>
      </div>
    `;
  }

  return `
    <div class="deep-scan-head">
      <div>
        <span class="deep-scan-pill">
          <span class="status-dot pass"></span>
          Browser Scan Complete &middot; Step 1 of 2
        </span>
        <h3 id="deep-scan-title" class="deep-scan-title">Want more detail? Run the Deep Scan</h3>
      </div>
      <button type="button" class="btn btn-ghost btn-sm" id="btn-close-deep-scan" aria-label="Close">Close</button>
    </div>

    ${stepperHtml}

    <p class="deep-scan-lead">
      Your browser scan is done, but browsers block raw UDP sockets, TLS certificate inspection, and local app checks. Run Step 1 on your local computer first, then optionally run Step 2 inside your Cloud PC / VDA with the same token.
    </p>

    <div class="deep-scan-trust" aria-label="Script transparency and safety disclaimer">
      <div class="deep-scan-trust-head">
        <svg class="deep-scan-shield" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          <path d="m9 12 2 2 4-4"/>
        </svg>
        <strong>We get it: running a script on your computer isn't ideal.</strong>
      </div>
      <p class="deep-scan-trust-copy">
        We are not doing anything nefarious here. Because web browsers intentionally sandbox low-level network and app checks, a small read-only script is the only way to test them. Here is exactly what the script does, and you can inspect every line before running anything:
      </p>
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
        <div class="deep-scan-inspect-meta">
          <span class="sha-badge" title="SHA-256: ${escapeHtml(hash)}">SHA-256 ${escapeHtml(hash.slice(0, 8))}</span>
          <a href="${escapeHtml(githubScriptUrl)}" target="_blank" rel="noopener noreferrer" class="deep-scan-gh-link">View on GitHub &rarr;</a>
        </div>
      </div>

      ${
        promptState.showSource
          ? `<div class="deep-scan-source-wrap">
              <div class="deep-scan-source-meta mono">
                Exact file that runs: ${escapeHtml(scriptPath)} &middot; SHA-256: ${escapeHtml(hash)}
              </div>
              <pre class="script-preview deep-scan-script-preview">${escapeHtml(companion.sourceCode ?? "Loading static script source...")}</pre>
            </div>`
          : ""
      }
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

      <p class="deep-scan-token-note">
        <strong>What are <code class="mono">${sessionFlag}</code> &amp; <code class="mono">${tokenFlag}</code>?</strong>
        <code class="mono">${sessionFlag}</code> is a random temporary mailbox ID for this browser tab, and <code class="mono">${tokenFlag}</code> is a one-time write key so only your script can post results to it. Neither identifies you or your device; each payload is scrubbed immediately on merge, and the same 15-minute token carries into Step 2 for your <strong>Cloud PC / VDA</strong>.
      </p>

      ${
        companion.polling
          ? `<div class="session-banner" style="margin-top:0; margin-bottom:10px;">
              <span class="status-dot running"></span>
              <span>Listening for client script upload. Once merged, this dialog advances to Step 2 (Cloud PC / VDA).</span>
            </div>`
          : ""
      }

      ${manualCalloutHtml}
    </div>

    <div class="deep-scan-footer">
      <label class="deep-scan-optout">
        <input type="checkbox" id="deep-scan-dont-ask" ${promptState.dontAskAgain ? "checked" : ""} />
        <span>Don't ask again after browser scans</span>
      </label>
      <div style="display:flex; gap:8px; align-items:center;">
        <button type="button" class="btn btn-ghost btn-sm" id="btn-deep-scan-switch-host">Skip to Step 2: Cloud PC / VDA &rarr;</button>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-deep-scan-later">${escapeHtml(closeCta)}</button>
      </div>
    </div>
  `;
}

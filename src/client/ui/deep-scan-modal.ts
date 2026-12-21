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

  const pillText = isHost
    ? clientMerged
      ? `Local Device Merged${companion.clientCheckCount ? ` (${companion.clientCheckCount} checks)` : ""} · Optional Step 2`
      : "Cloud PC / VDA Host Check (-HostMode)"
    : "Browser Scan Complete";

  const headingText = isHost
    ? clientMerged
      ? "Want end-to-end results? Check your Cloud PC / VDA"
      : "Run the Cloud PC / VDA Host Check"
    : "Want more detail? Run the Deep Scan";

  const leadCopy = isHost
    ? `Run this read-only -HostMode check inside your Windows 365 Cloud PC or Citrix VDA using the same 15-minute token. It runs only your selected ${profileLabel} host checks and VDI plugins, merging host-side TLS, UDP 3478/443, VDA/Shortpath config, and virtual channel checks without overwriting your local device results.`
    : "Your browser scan is done, but browsers block raw UDP sockets, TLS certificate inspection, and local app checks. The optional deep scan unlocks W365 Shortpath (UDP 3478), Citrix EDT (UDP 443), SSL/Zscaler inspection detection, Path MTU, gateway latency, and installed VDI client & plugin versions.";

  const closeCta = clientMerged || hostMerged || isHost ? "Done — View Results" : "View Browser Results";

  return `
    <div class="deep-scan-head">
      <div>
        <span class="deep-scan-pill">
          <span class="status-dot pass"></span>
          ${escapeHtml(pillText)}
        </span>
        <h3 id="deep-scan-title" class="deep-scan-title">${escapeHtml(headingText)}</h3>
      </div>
      <button type="button" class="btn btn-ghost btn-sm" id="btn-close-deep-scan" aria-label="Close">Close</button>
    </div>

    <p class="deep-scan-lead">
      ${escapeHtml(leadCopy)}
    </p>

    <div class="deep-scan-trust" aria-label="Script transparency and safety disclaimer">
      <div class="deep-scan-trust-head">
        <svg class="deep-scan-shield" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          <path d="m9 12 2 2 4-4"/>
        </svg>
        <strong>${isHost ? "Read-only host check — safe to inspect before running." : "We get it: running a script on your computer isn't ideal."}</strong>
      </div>
      <p class="deep-scan-trust-copy">
        ${
          isHost
            ? "This runs the exact same open-source, SHA-256-verified script in -HostMode so your IT team only has one file to review. Here is what it checks inside the Cloud PC / VDA:"
            : "We are not doing anything nefarious here. Because web browsers intentionally sandbox low-level network and app checks, a small read-only script is the only way to test them. Here is exactly what the script does, and you can inspect every line before running anything:"
        }
      </p>
      <ul class="deep-scan-facts">
        ${
          isHost
            ? `<li><strong>Profile-gated host probes:</strong> Tests only ${escapeHtml(profileLabel)} outbound TLS (SSL inspection check), UDP 3478 Shortpath / UDP 443 Citrix EDT, and host Path MTU.</li>
               <li><strong>VDA &amp; host plugin readiness:</strong> Reads Citrix VDA version, Rendezvous v2, RDP Shortpath policies, and host Zoom / Teams SlimCore / Webex / RemoteDX &amp; Virtual Channel Allow List entries.</li>
               <li><strong>Zero local overwrite:</strong> Never collects passwords, OS usernames, or Wi-Fi SSIDs, and never overwrites your local device metrics.</li>
               <li><strong>Auto-upload or offline JSON:</strong> Saves <code class="mono">${outFileName}</code> locally and uploads to this tab—or run with <code class="mono">${offlineFlag}</code> and import manually if blocked.</li>`
            : `<li><strong>Read-only network probes:</strong> Tests UDP 3478 &amp; 443, checks TLS certificate issuers for SSL inspection, and measures Path MTU and local gateway latency.</li>
               <li><strong>Local VDI version checks:</strong> Reads installed versions of Windows App, Citrix Workspace, and your selected VDI plugins without modifying anything.</li>
               <li><strong>No admin, no credentials, no installs:</strong> Runs as a standard user and never reads passwords, OS usernames, or Wi-Fi SSID names.</li>
               <li><strong>Optional live merge:</strong> Saves <code class="mono">${outFileName}</code> locally and sends it back to this browser tab (or pass <code class="mono">${offlineFlag}</code> to keep it offline and import manually).</li>`
        }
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
        <div class="underline-tabs deep-scan-os-tabs" role="tablist" aria-label="Script target">
          <button type="button" role="tab" aria-selected="${isWindows ? "true" : "false"}" data-deep-scan-os="windows" class="${isWindows ? "active" : ""}">Windows .ps1</button>
          <button type="button" role="tab" aria-selected="${isMac ? "true" : "false"}" data-deep-scan-os="macos" class="${isMac ? "active" : ""}">macOS .sh</button>
          <button type="button" role="tab" aria-selected="${isHost ? "true" : "false"}" data-deep-scan-os="host" class="${isHost ? "active" : ""}">Cloud PC / VDA</button>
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
        <code class="mono">${sessionFlag}</code> is a random temporary mailbox ID for this browser tab, and <code class="mono">${tokenFlag}</code> is a one-time write key so only your script can post results to it. Neither identifies you or your device; each payload is scrubbed immediately on merge, and the same 15-minute token stays active so you can run both your local device and <strong>Cloud PC / VDA</strong> checks in one session.
      </p>

      ${
        companion.polling
          ? `<div class="session-banner" style="margin-top:0; margin-bottom:10px;">
              <span class="status-dot running"></span>
              <span>${
                isHost
                  ? "Listening for Cloud PC / VDA host upload on the same 15-min token. Results will merge automatically."
                  : "Listening for script upload. Local results merge live and keep this window open if you want to check your Cloud PC / VDA next."
              }</span>
            </div>`
          : ""
      }

      <div class="corp-upload-callout" aria-label="Corporate firewall and manual upload notice">
        <div class="corp-upload-head">
          <strong>Corporate firewall or proxy blocking auto-upload?</strong>
        </div>
        <p class="corp-upload-copy">
          Many corporate networks, Zscaler rules, and Cloud PC / VDA egress policies block <code class="mono">w365check.tylermiranda.com</code> from PowerShell, which can prevent auto-upload from completing. When blocked, the script prints a direct <strong>browser upload URL</strong> linked to this exact session (so any browser with access can upload your JSON straight back into this tab), or you can run offline and import manually:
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
                This skips the web upload and saves <code class="mono">${outFileName}</code> in your current folder.
                <div class="cmd-box" style="margin:6px 0 0;">
                  <code class="cmd-code" id="deep-scan-offline-cmd-text">${escapeHtml(offlineCmd)}</code>
                  <button type="button" class="btn btn-secondary btn-sm" id="btn-deep-scan-copy-offline">
                    ${promptState.copiedTarget === "offline" ? "Copied!" : "Copy Offline"}
                  </button>
                </div>
              </li>
              <li>
                <strong>Copy <code class="mono">${outFileName}</code> back here &amp; import it:</strong>
                It merges cleanly into this exact session without overwriting your other results.
                <div style="margin-top:6px;">
                  <button type="button" class="btn btn-primary btn-sm" id="btn-deep-scan-import" data-trigger-import>Import JSON File</button>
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
    </div>

    <div class="deep-scan-footer">
      <label class="deep-scan-optout">
        <input type="checkbox" id="deep-scan-dont-ask" ${promptState.dontAskAgain ? "checked" : ""} />
        <span>Don't ask again after browser scans</span>
      </label>
      <div style="display:flex; gap:8px; align-items:center;">
        ${
          !isHost
            ? `<button type="button" class="btn btn-ghost btn-sm" id="btn-deep-scan-switch-host">Cloud PC / VDA Check &rarr;</button>`
            : ""
        }
        <button type="button" class="btn btn-secondary btn-sm" id="btn-deep-scan-later">${escapeHtml(closeCta)}</button>
      </div>
    </div>
  `;
}

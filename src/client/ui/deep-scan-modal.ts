import type { ProtocolProfile, ScanReport } from "../../shared/types";
import { SCRIPT_HASHES } from "../../shared/script-hashes.generated";
import { REPO_URL } from "../config";
import {
  buildCompanionCommand,
  buildHomeOneLiner,
  type CompanionUiState,
} from "./companion-panel";

export const DEEP_SCAN_PROMPT_STORAGE_KEY = "w365check-deep-scan-prompt-v1";

export interface DeepScanPromptUiState {
  open: boolean;
  showSource: boolean;
  dontAskAgain: boolean;
  copiedTarget: "one-liner" | "manual" | null;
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
  const modalOsTab: "windows" | "macos" = companion.osTab === "macos" ? "macos" : "windows";
  const isWindows = modalOsTab === "windows";
  const hash = isWindows ? SCRIPT_HASHES.ps1 : SCRIPT_HASHES.sh;
  const fileName = isWindows ? "w365check.ps1" : "w365check.sh";
  const scriptPath = isWindows ? "/scripts/w365check.ps1" : "/scripts/w365check.sh";
  const githubScriptUrl = `${REPO_URL}/blob/main/public/scripts/${fileName}`;
  const shellName = isWindows ? "PowerShell" : "Terminal";
  const sessionFlag = isWindows ? "-Session" : "--session";
  const tokenFlag = isWindows ? "-Token" : "--token";
  const offlineFlag = isWindows ? "-NoUpload" : "--no-upload";

  const oneLiner = buildHomeOneLiner(
    modalOsTab,
    companion.session,
    profile,
    workspaceFqdn,
    netscalerFqdn,
    companion.selectedPlugins,
  );
  const manualCmd = buildCompanionCommand(
    modalOsTab,
    companion.session,
    profile,
    workspaceFqdn,
    netscalerFqdn,
    companion.selectedPlugins,
  );

  return `
    <div class="deep-scan-head">
      <div>
        <span class="deep-scan-pill">
          <span class="status-dot pass"></span>
          Browser Scan Complete
        </span>
        <h3 id="deep-scan-title" class="deep-scan-title">Want more detail? Run the Deep Scan</h3>
      </div>
      <button type="button" class="btn btn-ghost btn-sm" id="btn-close-deep-scan" aria-label="Close">Close</button>
    </div>

    <p class="deep-scan-lead">
      Your browser scan is done, but browsers block raw UDP sockets, TLS certificate inspection, and local app checks. The optional deep scan unlocks W365 Shortpath (UDP 3478), Citrix EDT (UDP 443), SSL/Zscaler inspection detection, Path MTU, gateway latency, and installed VDI client &amp; plugin versions.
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
        <li><strong>Optional live merge:</strong> Saves <code class="mono">w365check-results.json</code> locally and sends it back to this browser tab (or pass <code class="mono">${offlineFlag}</code> to keep it offline and import manually).</li>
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
        <div class="underline-tabs deep-scan-os-tabs" role="tablist" aria-label="Script operating system">
          <button type="button" role="tab" aria-selected="${isWindows ? "true" : "false"}" data-deep-scan-os="windows" class="${isWindows ? "active" : ""}">Windows .ps1</button>
          <button type="button" role="tab" aria-selected="${!isWindows ? "true" : "false"}" data-deep-scan-os="macos" class="${!isWindows ? "active" : ""}">macOS .sh</button>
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
        <code class="mono">${sessionFlag}</code> is a random temporary mailbox ID for this browser tab, and <code class="mono">${tokenFlag}</code> is a one-time write key so only your script can post results to it. Neither identifies you or your device; each payload is scrubbed immediately on merge, and the same 15-minute token stays active so you can also run the <strong>Cloud PC / VDA</strong> tab inside your virtual desktop.
      </p>

      ${
        companion.polling
          ? `<div class="session-banner" style="margin-top:0; margin-bottom:10px;">
              <span class="status-dot running"></span>
              <span>Listening for script upload. Results will merge automatically and close this window.</span>
            </div>`
          : ""
      }

      <details class="deep-scan-manual">
        <summary>Prefer to download &amp; review the file locally first? (corporate / managed PCs)</summary>
        <div class="deep-scan-manual-body">
          <div style="margin-bottom:8px;">
            <a class="btn btn-secondary btn-sm" href="${scriptPath}" download="${fileName}">Download ${fileName}</a>
          </div>
          <div class="cmd-box" style="margin-bottom:0;">
            <code class="cmd-code" id="deep-scan-manual-cmd-text">${escapeHtml(manualCmd)}</code>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-deep-scan-copy-manual">
              ${promptState.copiedTarget === "manual" ? "Copied!" : "Copy"}
            </button>
          </div>
        </div>
      </details>
    </div>

    <div class="deep-scan-footer">
      <label class="deep-scan-optout">
        <input type="checkbox" id="deep-scan-dont-ask" ${promptState.dontAskAgain ? "checked" : ""} />
        <span>Don't ask again after browser scans</span>
      </label>
      <button type="button" class="btn btn-secondary btn-sm" id="btn-deep-scan-later">View Browser Results</button>
    </div>
  `;
}

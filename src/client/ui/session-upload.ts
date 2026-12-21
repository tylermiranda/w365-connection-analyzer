export interface SessionUploadTarget {
  sessionId: string;
  writeToken: string;
  slot: "client" | "host";
}

export interface SessionUploadUiState {
  open: boolean;
  target: SessionUploadTarget | null;
  uploading: boolean;
  fileName: string | null;
  checkCount: number | null;
  uploaded: boolean;
  error: string | null;
  hasParsedFallback: boolean;
  loadingSnapshot?: boolean;
  cachedClientCount?: number | null;
  pastedText?: string;
  copiedJson?: boolean;
}

const SAFE_SESSION_ID_RE = /^[a-f0-9]{16,64}$/i;
const SAFE_WRITE_TOKEN_RE = /^[A-Za-z0-9_-]{16,128}$/;

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/**
 * Parses a fragment-only session upload link:
 * `#upload=<sessionId>&token=<writeToken>&slot=<client|host>`
 * Using the URL fragment keeps the write token out of HTTP requests and server/proxy logs.
 */
export function parseSessionUploadHash(hash: string): SessionUploadTarget | null {
  if (!hash || !hash.startsWith("#upload=")) return null;
  const params = new URLSearchParams(hash.slice(1));
  const sessionId = params.get("upload")?.trim() ?? "";
  const writeToken = params.get("token")?.trim() ?? "";
  const rawSlot = params.get("slot")?.trim().toLowerCase() ?? "client";

  if (!SAFE_SESSION_ID_RE.test(sessionId) || !SAFE_WRITE_TOKEN_RE.test(writeToken)) {
    return null;
  }

  const slot: "client" | "host" = rawSlot === "host" ? "host" : "client";
  return { sessionId, writeToken, slot };
}

export function renderSessionUploadDialogInner(state: SessionUploadUiState): string {
  const target = state.target;
  if (!target) return "";

  const isHost = target.slot === "host";
  const expectedFile = isHost ? "w365check-host-results.json" : "w365check-results.json";
  const slotLabel = isHost ? "Cloud PC / VDA Host Slot" : "Local Device Slot";

  return `
    <div class="deep-scan-head">
      <div>
        <span class="deep-scan-pill">
          <span class="status-dot ${state.uploaded ? "pass" : state.error ? "fail" : "running"}"></span>
          ${escapeHtml(slotLabel)} &middot; Session ${escapeHtml(target.sessionId.slice(0, 8))}
        </span>
        <h3 id="session-upload-title" class="deep-scan-title">
          ${state.uploaded ? "Uploaded to Your Open Scan Session!" : "Upload Script Results to Your Open Session"}
        </h3>
      </div>
      <button type="button" class="btn btn-ghost btn-sm" id="btn-close-session-upload" aria-label="Close">Close</button>
    </div>

    ${
      state.uploaded
        ? `<div class="session-banner session-banner-merged" style="margin:12px 0;">
            <div style="display:flex; align-items:center; gap:8px;">
              <span class="status-dot pass"></span>
              <span>
                Uploaded <strong>${escapeHtml(state.fileName ?? expectedFile)}</strong>${
                  state.checkCount !== null ? ` (${state.checkCount} checks)` : ""
                }. Switch back to your original browser tab—your results merge live alongside your browser &amp; local checks within 2 seconds.
              </span>
            </div>
          </div>
          <div class="deep-scan-footer" style="justify-content:flex-end;">
            ${
              state.hasParsedFallback
                ? `<button type="button" class="btn btn-secondary btn-sm" id="btn-session-upload-view-here">View Uploaded File Here</button>`
                : ""
            }
            <button type="button" class="btn btn-primary btn-sm" id="btn-session-upload-done">Done</button>
          </div>`
        : `<p class="deep-scan-lead">
            Select or drop your saved <code class="mono">${escapeHtml(expectedFile)}</code> file below to send it directly into your active 15-minute scan session. Your original browser tab (with all of your browser &amp; local results) will merge it automatically.
          </p>

          ${
            state.cachedClientCount && state.cachedClientCount > 0
              ? `<div class="step-complete-banner" style="margin-bottom:12px;">
                  <span class="status-dot pass"></span>
                  <span><strong>Client results loaded (${state.cachedClientCount} checks):</strong> Your browser &amp; local device checks from this session are cached and will merge automatically when you paste or view your Cloud PC / VDA results here.</span>
                </div>`
              : state.loadingSnapshot
                ? `<div class="session-banner" style="margin-top:0; margin-bottom:12px;">
                    <span class="status-dot running"></span>
                    <span>Loading cached browser &amp; client results from your active session...</span>
                  </div>`
                : ""
          }

          <label class="upload-dropzone${state.uploading ? " uploading" : ""}" id="session-upload-dropzone" for="session-upload-file">
            <input type="file" id="session-upload-file" accept=".json,application/json" ${state.uploading ? "disabled" : ""} style="display:none;" />
            <div class="upload-dropzone-title">
              ${
                state.uploading
                  ? `Uploading ${escapeHtml(state.fileName ?? expectedFile)}...`
                  : `Drop ${escapeHtml(expectedFile)} here or click to browse`
              }
            </div>
            <div class="upload-dropzone-sub">
              Uses your temporary 15-minute write token (kept in the URL fragment, never logged). Payload is scrubbed immediately after your open tab merges it.
            </div>
          </label>

          <div class="upload-or-divider" aria-hidden="true"><span>or paste JSON directly</span></div>

          <div class="upload-paste-box">
            <label for="session-upload-paste-input" class="upload-paste-label">
              Paste <code class="mono">${escapeHtml(expectedFile)}</code> contents here (works even when Zscaler blocks uploads and copy/paste out of your VDA is restricted)
            </label>
            <textarea
              id="session-upload-paste-input"
              class="upload-paste-textarea"
              rows="4"
              ${state.uploading ? "disabled" : ""}
              placeholder='{"schemaVersion":"1.0","context":...}'
            >${escapeHtml(state.pastedText ?? "")}</textarea>
            <div class="upload-paste-actions">
              <button type="button" class="btn btn-primary btn-sm" id="btn-session-upload-paste-view" ${state.uploading ? "disabled" : ""}>View Results in This Browser</button>
              <button type="button" class="btn btn-secondary btn-sm" id="btn-session-upload-paste-submit" ${state.uploading ? "disabled" : ""}>Upload to Open Session</button>
            </div>
          </div>

          ${
            state.error
              ? `<div class="corp-upload-callout" role="alert" style="margin-top:12px;">
                  <div class="corp-upload-head"><strong>Upload blocked or could not complete</strong></div>
                  <p class="corp-upload-copy" style="margin-bottom:0;">${escapeHtml(state.error)}</p>
                </div>`
              : ""
          }

          <div class="deep-scan-footer" style="justify-content:flex-end;">
            ${
              state.hasParsedFallback
                ? `<button type="button" class="btn btn-primary btn-sm" id="btn-session-upload-view-here">View Results in This Browser</button>
                   <button type="button" class="btn btn-secondary btn-sm" id="btn-session-upload-copy-json">${
                     state.copiedJson ? "Copied JSON!" : "Copy JSON for Local Tab"
                   }</button>`
                : ""
            }
            <button type="button" class="btn btn-ghost btn-sm" id="btn-session-upload-cancel">Cancel</button>
          </div>`
    }
  `;
}

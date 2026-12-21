import type { FeedbackCategory } from "../../shared/types";

export interface FeedbackUiState {
  open: boolean;
  category: FeedbackCategory;
  title: string;
  description: string;
  contact: string;
  attachDiagnostics: boolean;
  showPreview: boolean;
  submitting: boolean;
  error: string | null;
  createdIssue: { number: number; url: string; duplicate?: boolean } | null;
  fallbackUrl: string | null;
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function renderFeedbackDialogInner(
  state: FeedbackUiState,
  hasScan: boolean,
  redactedPreview: string,
): string {
  if (state.createdIssue) {
    return `
      <div class="feedback-head">
        <div>
          <h3 style="margin:0;">${state.createdIssue.duplicate ? "Report already received" : "GitHub issue created"}</h3>
          <p style="margin:4px 0 0; font-size:13px; color:var(--muted);">
            Thanks for helping improve W365 Connection Analyzer.
          </p>
        </div>
        <button type="button" class="btn btn-ghost btn-sm" id="btn-close-feedback" aria-label="Close">Close</button>
      </div>
      <div class="session-banner" style="margin-top:16px;">
        <span class="status-dot pass"></span>
        <span>
          Issue <strong>#${state.createdIssue.number}</strong> has been logged for triage.
        </span>
      </div>
      <div style="display:flex; justify-content:flex-end; gap:10px; margin-top:20px;">
        <a href="${escapeHtml(state.createdIssue.url)}" target="_blank" rel="noopener noreferrer" class="btn btn-primary btn-sm">
          Open GitHub Issue #${state.createdIssue.number} &rarr;
        </a>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-feedback-done">Done</button>
      </div>
    `;
  }

  const descPlaceholder =
    state.category === "bug"
      ? "What happened, what did you expect, and which browser/OS or script mode were you using?"
      : "Describe the feature, check, or workflow improvement you would like to see.";

  return `
    <div class="feedback-head">
      <div>
        <h3 style="margin:0;">Report Issue / Suggest Feature</h3>
        <p style="margin:4px 0 0; font-size:13px; color:var(--muted);">
          Submits directly to GitHub (no GitHub account required). Never include passwords or private URLs.
        </p>
      </div>
      <button type="button" class="btn btn-ghost btn-sm" id="btn-close-feedback" aria-label="Close">Close</button>
    </div>

    <form id="feedback-form" class="feedback-form" novalidate>
      <div class="segmented" role="group" aria-label="Feedback category" style="margin-top:14px;">
        <button type="button" data-feedback-cat="bug" class="${state.category === "bug" ? "active" : ""}">Report a Bug</button>
        <button type="button" data-feedback-cat="feature" class="${state.category === "feature" ? "active" : ""}">Suggest a Feature</button>
      </div>

      <div class="field-group" style="margin-top:14px;">
        <label for="fb-title">Title</label>
        <input id="fb-title" type="text" maxlength="120" required placeholder="${state.category === "bug" ? "e.g., macOS script times out on custom NetScaler probe" : "e.g., Add AVD WebSocket transport check"}" value="${escapeHtml(state.title)}" />
        <span class="field-hint">${state.title.length}/120 characters (min 6)</span>
      </div>

      <div class="field-group" style="margin-top:12px;">
        <label for="fb-description">Details</label>
        <textarea id="fb-description" rows="4" maxlength="2500" required placeholder="${escapeHtml(descPlaceholder)}">${escapeHtml(state.description)}</textarea>
        <span class="field-hint">${state.description.length}/2500 characters (min 15)</span>
      </div>

      <div class="field-group" style="margin-top:12px;">
        <label for="fb-contact">Optional contact or GitHub handle</label>
        <input id="fb-contact" type="text" maxlength="80" placeholder="e.g., @yourhandle or optional email" value="${escapeHtml(state.contact)}" />
      </div>

      <div class="honeypot-wrap" aria-hidden="true">
        <label for="fb-website">Leave blank</label>
        <input id="fb-website" name="website" type="text" tabindex="-1" autocomplete="off" value="" />
      </div>

      ${
        hasScan
          ? `<div class="toggle-row" style="margin-top:14px;">
              <div>
                <div style="font-weight:600;">Attach redacted diagnostic summary</div>
                <div style="font-size:11.5px; color:var(--quiet);">Removes public/LAN IPs and hostnames before posting publicly to GitHub</div>
              </div>
              <label class="switch">
                <input type="checkbox" id="fb-attach" ${state.attachDiagnostics ? "checked" : ""} />
                <span class="slider"></span>
              </label>
            </div>
            ${
              state.attachDiagnostics
                ? `<details ${state.showPreview ? "open" : ""} id="fb-preview-details" style="margin-bottom:10px; font-size:12px; color:var(--muted);">
                    <summary style="cursor:pointer; font-weight:600; color:var(--accent);">Preview redacted summary</summary>
                    <pre class="script-preview" style="max-height:140px; margin-top:6px;">${escapeHtml(redactedPreview)}</pre>
                  </details>`
                : ""
            }`
          : ""
      }

      <div id="feedback-turnstile-container" style="height:0; overflow:hidden;" aria-hidden="true"></div>

      ${
        state.error
          ? `<div class="feedback-error-box">
              <div>${escapeHtml(state.error)}</div>
              ${
                state.fallbackUrl
                  ? `<div style="margin-top:8px;">
                      <a href="${escapeHtml(state.fallbackUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-secondary btn-sm">Open Pre-Filled GitHub Issue &rarr;</a>
                    </div>`
                  : ""
              }
            </div>`
          : ""
      }

      <div style="display:flex; justify-content:flex-end; gap:10px; margin-top:16px;">
        <button type="button" class="btn btn-secondary btn-sm" id="btn-cancel-feedback">Cancel</button>
        <button type="submit" class="btn btn-primary btn-sm" id="btn-submit-feedback" ${state.submitting ? "disabled" : ""}>
          ${state.submitting ? "Submitting..." : state.category === "bug" ? "Submit Bug Report" : "Submit Feature Request"}
        </button>
      </div>
    </form>
  `;
}

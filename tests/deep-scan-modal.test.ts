import { describe, expect, it } from "vitest";
import { REPO_URL } from "../src/client/config";
import type { CompanionUiState } from "../src/client/ui/companion-panel";
import {
  DEEP_SCAN_PROMPT_STORAGE_KEY,
  isDeepScanPromptSuppressed,
  markDeepScanPromptSuppressed,
  renderDeepScanDialogInner,
  shouldOpenDeepScanPrompt,
  type DeepScanPromptUiState,
} from "../src/client/ui/deep-scan-modal";
import { SCRIPT_HASHES } from "../src/shared/script-hashes.generated";
import { DEFAULT_ENABLED_PLUGINS, type ScanReport } from "../src/shared/types";

function makeMemoryStorage(initial: Record<string, string> = {}) {
  const map = new Map<string, string>(Object.entries(initial));
  return {
    getItem(key: string) {
      return map.has(key) ? map.get(key)! : null;
    },
    setItem(key: string, value: string) {
      map.set(key, value);
    },
    removeItem(key: string) {
      map.delete(key);
    },
  };
}

function makeReport(sources: ScanReport["context"]["sources"]): ScanReport {
  return {
    schemaVersion: "1.0",
    context: {
      profile: "all",
      startedAt: "2026-12-21T17:00:00.000Z",
      completedAt: "2026-12-21T17:00:05.000Z",
      sources,
    },
    edge: null,
    speed: null,
    webrtc: null,
    localClient: null,
    checks: [],
  };
}

function makeCompanion(overrides: Partial<CompanionUiState> = {}): CompanionUiState {
  return {
    osTab: "windows",
    selectedPlugins: [...DEFAULT_ENABLED_PLUGINS],
    session: {
      sessionId: "0123456789abcdef0123456789abcdef",
      writeToken: "tok_abcdefghijklmnopqrstuv",
      expiresAt: "2026-12-21T17:30:00.000Z",
    },
    polling: false,
    mergedNotice: null,
    showSource: false,
    sourceCode: null,
    showOneLiner: false,
    ...overrides,
  };
}

function makePrompt(overrides: Partial<DeepScanPromptUiState> = {}): DeepScanPromptUiState {
  return {
    open: true,
    step: "overview",
    showSource: false,
    dontAskAgain: false,
    copiedTarget: null,
    ...overrides,
  };
}

describe("Deep Scan Prompt Gating & Persistence", () => {
  it("opens after a browser-only scan when not suppressed", () => {
    const storage = makeMemoryStorage();
    expect(shouldOpenDeepScanPrompt(makeReport(["browser"]), storage)).toBe(true);
  });

  it("skips when report is missing, another dialog is open, or local/host script is already merged", () => {
    const storage = makeMemoryStorage();
    expect(shouldOpenDeepScanPrompt(null, storage)).toBe(false);
    expect(
      shouldOpenDeepScanPrompt(makeReport(["browser"]), storage, { hasOpenDialog: true }),
    ).toBe(false);
    expect(shouldOpenDeepScanPrompt(makeReport(["browser", "local_script"]), storage)).toBe(false);
    expect(shouldOpenDeepScanPrompt(makeReport(["browser", "host_script"]), storage)).toBe(false);
  });

  it("respects and toggles persisted opt-out preference", () => {
    const storage = makeMemoryStorage();
    expect(isDeepScanPromptSuppressed(storage)).toBe(false);

    markDeepScanPromptSuppressed(storage, true);
    expect(storage.getItem(DEEP_SCAN_PROMPT_STORAGE_KEY)).toBe("suppressed");
    expect(isDeepScanPromptSuppressed(storage)).toBe(true);
    expect(shouldOpenDeepScanPrompt(makeReport(["browser"]), storage)).toBe(false);

    markDeepScanPromptSuppressed(storage, false);
    expect(isDeepScanPromptSuppressed(storage)).toBe(false);
    expect(shouldOpenDeepScanPrompt(makeReport(["browser"]), storage)).toBe(true);
  });

  it("handles missing or throwing storage without crashing", () => {
    const broken = {
      getItem() {
        throw new Error("SecurityError");
      },
      setItem() {
        throw new Error("QuotaExceededError");
      },
      removeItem() {
        throw new Error("SecurityError");
      },
    };
    expect(isDeepScanPromptSuppressed(null)).toBe(false);
    expect(isDeepScanPromptSuppressed(broken)).toBe(false);
    expect(() => markDeepScanPromptSuppressed(broken, true)).not.toThrow();
    expect(shouldOpenDeepScanPrompt(makeReport(["browser"]), broken)).toBe(true);
  });
});

describe("Deep Scan 3-Step Modal Rendering", () => {
  it("renders Step 1 (Overview) explaining Client Device -> Cloud PC flow upfront without command clutter", () => {
    const html = renderDeepScanDialogInner(
      makePrompt({ step: "overview" }),
      makeCompanion({ osTab: "windows" }),
      "all",
      "",
      "",
    );

    expect(html).toContain("Browser Scan Complete");
    expect(html).toContain("Step 1 of 3");
    expect(html).toContain('data-deep-scan-step="overview" aria-current="step"');
    expect(html).toContain('data-deep-scan-step="client"');
    expect(html).toContain('data-deep-scan-step="host"');
    expect(html).toContain("Run on your Client Device");
    expect(html).toContain("Run on your Cloud PC / VDA");
    expect(html).toContain("We get it: running a script isn't ideal.");
    expect(html).toContain('id="deep-scan-dont-ask"');
    expect(html).toContain('id="btn-deep-scan-start-client"');
    expect(html).toContain("Start: Client Device");
    expect(html).not.toContain('id="deep-scan-cmd-text"');
    expect(html).not.toContain("<pre class=\"script-preview");
  });

  it("reflects opt-out checkbox state on Step 1 (Overview)", () => {
    const html = renderDeepScanDialogInner(
      makePrompt({ step: "overview", dontAskAgain: true }),
      makeCompanion(),
      "all",
      "",
      "",
    );

    expect(html).toContain('id="deep-scan-dont-ask" checked');
  });

  it("renders Step 2 (Client Device) with compact disclaimer, Windows one-liner, and collapsed disclosures", () => {
    const html = renderDeepScanDialogInner(
      makePrompt({ step: "client" }),
      makeCompanion({ osTab: "windows" }),
      "all",
      "",
      "",
    );

    expect(html).toContain("Step 2 of 3");
    expect(html).toContain('data-deep-scan-step="client" aria-current="step"');
    expect(html).toContain("running a script on your computer isn't ideal");
    expect(html).toContain("not doing anything nefarious");
    expect(html).toContain("Paste into PowerShell (15-min live token included)");
    expect(html).toContain("0123456789abcdef0123456789abcdef");
    expect(html).toContain('<details class="deep-scan-disclosure" data-disclosure="trust">');
    expect(html).toContain('<details class="deep-scan-disclosure" data-disclosure="token">');
    expect(html).toContain('<details class="deep-scan-disclosure deep-scan-manual" data-disclosure="manual">');
    expect(html).toContain("Show exact script (w365check.ps1)");
    expect(html).toContain(SCRIPT_HASHES.ps1.slice(0, 8));
    expect(html).toContain(`${REPO_URL}/blob/main/public/scripts/w365check.ps1`);
    expect(html).toContain("-NoUpload");
    expect(html).toContain("-Session");
    expect(html).toContain("-Token");
    expect(html).toContain("random temporary mailbox ID");
    expect(html).toContain("one-time write key");
    expect(html).toContain('id="btn-deep-scan-back-overview"');
    expect(html).toContain('id="btn-deep-scan-switch-host"');
    expect(html).not.toContain("<pre class=\"script-preview");
  });

  it("switches Step 2 copy, hash, and GitHub link to macOS .sh when osTab is macos", () => {
    const html = renderDeepScanDialogInner(
      makePrompt({ step: "client" }),
      makeCompanion({ osTab: "macos" }),
      "citrix",
      "company.cloud.com",
      "",
    );

    expect(html).toContain("Show exact script (w365check.sh)");
    expect(html).toContain(SCRIPT_HASHES.sh.slice(0, 8));
    expect(html).toContain(`${REPO_URL}/blob/main/public/scripts/w365check.sh`);
    expect(html).toContain("--no-upload");
    expect(html).toContain("--session");
    expect(html).toContain("--token");
    expect(html).toContain("Paste into Terminal");
    expect(html).toContain("--workspace-fqdn company.cloud.com");
  });

  it("opens trust disclosure and renders escaped inline script source when showSource is enabled", () => {
    const html = renderDeepScanDialogInner(
      makePrompt({ step: "client", showSource: true }),
      makeCompanion({
        osTab: "windows",
        sourceCode: 'Write-Host "<script>alert(1)</script> & ok"',
      }),
      "all",
      "",
      "",
    );

    expect(html).toContain('<details class="deep-scan-disclosure" data-disclosure="trust" open>');
    expect(html).toContain("Hide exact script (w365check.ps1)");
    expect(html).toContain(`SHA-256: ${SCRIPT_HASHES.ps1}`);
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt; &amp; ok");
    expect(html).not.toContain("<script>alert(1)</script>");
  });

  it("renders live listening indicator and copied button state on Step 2", () => {
    const html = renderDeepScanDialogInner(
      makePrompt({ step: "client", copiedTarget: "one-liner" }),
      makeCompanion({ polling: true }),
      "all",
      "",
      "",
    );

    expect(html).toContain("Listening for client upload");
    expect(html).toContain("Copied!");
  });

  it("renders Step 3 (Cloud PC / VDA) with -HostMode command, client completion banner, and collapsed disclosures", () => {
    const html = renderDeepScanDialogInner(
      makePrompt({ step: "host" }),
      makeCompanion({ osTab: "host", clientMerged: true, clientCheckCount: 14 }),
      "citrix",
      "",
      "",
    );

    expect(html).toContain("Step 3 of 3");
    expect(html).toContain('data-deep-scan-step="host" aria-current="step"');
    expect(html).toContain("Completed (14 checks)");
    expect(html).toContain("Client scan complete!");
    expect(html).toContain("Run inside your Cloud PC / VDA");
    expect(html).toContain("-HostMode -Profile Citrix");
    expect(html).toContain("Copy Cloud PC Command");
    expect(html).toContain('<details class="deep-scan-disclosure" data-disclosure="host-info">');
    expect(html).toContain('<details class="deep-scan-disclosure deep-scan-manual" data-disclosure="manual">');
    expect(html).toContain("Show exact script (w365check.ps1)");
    expect(html).toContain("Corporate firewall blocked the upload?");
    expect(html).toContain("view the results directly on your Cloud PC by following the instructions printed by the script");
    expect(html).toContain("Blocked by corporate firewall or want to import manually?");
    expect(html).toContain("w365check-host-results.json");
    expect(html).toContain("-NoUpload");
    expect(html).toContain('id="btn-deep-scan-import"');
    expect(html).toContain('id="btn-deep-scan-back-client"');
    expect(html).toContain("Done — View Results");
  });
});

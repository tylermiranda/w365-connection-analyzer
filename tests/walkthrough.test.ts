import { describe, expect, it } from "vitest";
import { renderAiAndExportCard } from "../src/client/ui/ai-panel";
import { renderCompanionCard } from "../src/client/ui/companion-panel";
import { renderVerdictAndSchematic } from "../src/client/ui/path-map";
import {
  WALKTHROUGH_STEPS,
  WALKTHROUGH_STORAGE_KEY,
  buildSpotlightMaskPath,
  computePopoverPlacement,
  computeSpotlightCutout,
  markWalkthroughSeen,
  renderWalkthroughPopoverHtml,
  shouldAutoStartWalkthrough,
} from "../src/client/ui/walkthrough";
import { DEFAULT_ENABLED_PLUGINS } from "../src/shared/types";

function makeMemoryStorage(initial: Record<string, string> = {}) {
  const map = new Map<string, string>(Object.entries(initial));
  return {
    getItem(key: string) {
      return map.has(key) ? map.get(key)! : null;
    },
    setItem(key: string, value: string) {
      map.set(key, value);
    },
  };
}

function rect(left: number, top: number, width: number, height: number) {
  return { left, top, width, height, right: left + width, bottom: top + height };
}

describe("Walkthrough Gating & Persistence", () => {
  it("auto-starts only on first visit without #zresults= or #upload=", () => {
    const empty = makeMemoryStorage();
    expect(shouldAutoStartWalkthrough("", empty)).toBe(true);
    expect(shouldAutoStartWalkthrough("#diagnostics-ledger", empty)).toBe(true);
    expect(shouldAutoStartWalkthrough("#zresults=abc123", empty)).toBe(false);
    expect(
      shouldAutoStartWalkthrough("#upload=0123456789abcdef01234567&token=tok1234567890abcdef&slot=host", empty),
    ).toBe(false);
  });

  it("skips auto-start once completed or dismissed", () => {
    expect(
      shouldAutoStartWalkthrough("", makeMemoryStorage({ [WALKTHROUGH_STORAGE_KEY]: "completed" })),
    ).toBe(false);
    expect(
      shouldAutoStartWalkthrough("", makeMemoryStorage({ [WALKTHROUGH_STORAGE_KEY]: "dismissed" })),
    ).toBe(false);
  });

  it("fails closed when storage is missing or throws", () => {
    expect(shouldAutoStartWalkthrough("", null)).toBe(false);
    expect(shouldAutoStartWalkthrough("", undefined)).toBe(false);
    const broken = {
      getItem() {
        throw new Error("SecurityError");
      },
      setItem() {
        throw new Error("QuotaExceededError");
      },
    };
    expect(shouldAutoStartWalkthrough("", broken)).toBe(false);
    expect(() => markWalkthroughSeen(broken, "completed")).not.toThrow();
  });

  it("records completed and dismissed outcomes under WALKTHROUGH_STORAGE_KEY", () => {
    const store = makeMemoryStorage();
    markWalkthroughSeen(store, "completed");
    expect(store.getItem(WALKTHROUGH_STORAGE_KEY)).toBe("completed");
    markWalkthroughSeen(store, "dismissed");
    expect(store.getItem(WALKTHROUGH_STORAGE_KEY)).toBe("dismissed");
  });
});

describe("Walkthrough Steps & Geometry", () => {
  it("defines the 4 workflow steps with matching data-tour-target selectors", () => {
    expect(WALKTHROUGH_STEPS.map((s) => s.id)).toEqual([
      "launch",
      "verdict",
      "companion",
      "assistant",
    ]);
    for (const step of WALKTHROUGH_STEPS) {
      expect(step.selector).toBe(`[data-tour-target="${step.id}"]`);
    }
  });

  it("pads and clamps spotlight cutouts and returns null for offscreen rects", () => {
    const viewport = { width: 1280, height: 800 };
    expect(computeSpotlightCutout(rect(100, 120, 400, 200), viewport, 8)).toEqual(
      rect(92, 112, 416, 216),
    );
    expect(computeSpotlightCutout(rect(0, 0, 1280, 800), viewport, 8)).toEqual(
      rect(4, 4, 1272, 792),
    );
    expect(computeSpotlightCutout(rect(0, -300, 400, 200), viewport)).toBeNull();
    expect(computeSpotlightCutout(rect(0, 900, 400, 200), viewport)).toBeNull();
    expect(computeSpotlightCutout(rect(10, 10, 0, 100), viewport)).toBeNull();
  });

  it("builds valid evenodd SVG mask paths including tiny cutouts", () => {
    const viewport = { width: 1280, height: 800 };
    const outerOnly = buildSpotlightMaskPath(viewport, null);
    expect(outerOnly).toBe("M 0 0 H 1280 V 800 H 0 Z");

    const withCutout = buildSpotlightMaskPath(viewport, rect(100, 100, 200, 120), 12);
    expect(withCutout).toContain("M 0 0 H 1280 V 800 H 0 Z");
    expect(withCutout).toContain("M 112 100");
    expect(withCutout).not.toContain("NaN");

    const tinyCutout = buildSpotlightMaskPath(viewport, rect(50, 50, 10, 6), 12);
    expect(tinyCutout).not.toContain("NaN");
    expect(tinyCutout).toContain("M 53 50");
  });

  it("computes preferred placement, fallbacks, clamping, and mobile/tall sheet mode", () => {
    const popover = { width: 368, height: 220 };
    const desktop = { width: 1280, height: 800 };

    // Full-width top target prefers bottom
    const bottom = computePopoverPlacement(rect(40, 80, 1200, 200), popover, desktop, "bottom");
    expect(bottom.placement).toBe("bottom");
    expect(bottom.top).toBe(294);

    // Right-rail target prefers left
    const left = computePopoverPlacement(rect(860, 160, 380, 360), popover, desktop, "left");
    expect(left.placement).toBe("left");
    expect(left.left).toBe(860 - 14 - popover.width);

    // Falls back to top when bottom has no space
    const topFallback = computePopoverPlacement(
      rect(100, 480, 900, 290),
      popover,
      desktop,
      "bottom",
    );
    expect(topFallback.placement).toBe("top");
    expect(topFallback.top).toBe(480 - 14 - popover.height);

    // Clamps horizontally inside 12px margin
    const clampedLeft = computePopoverPlacement(
      rect(0, 80, 100, 100),
      popover,
      desktop,
      "bottom",
    );
    expect(clampedLeft.left).toBe(12);

    // Mobile falls back to sheet
    expect(
      computePopoverPlacement(rect(16, 80, 358, 220), popover, { width: 390, height: 844 }),
    ).toEqual({ placement: "sheet", top: 0, left: 0 });

    // Tall full-width target with no room on any side falls back to sheet
    expect(
      computePopoverPlacement(rect(40, 70, 1200, 710), popover, desktop, "bottom"),
    ).toEqual({ placement: "sheet", top: 0, left: 0 });
  });
});

describe("Walkthrough Popover HTML & Target Anchor Regressions", () => {
  it("renders expected controls on first, middle, and final steps", () => {
    const first = renderWalkthroughPopoverHtml(0);
    expect(first).toContain("STEP 1 OF 4");
    expect(first).toContain('data-tour-action="skip"');
    expect(first).toContain('data-tour-action="next"');
    expect(first).not.toContain('data-tour-action="prev"');

    const second = renderWalkthroughPopoverHtml(1);
    expect(second).toContain("STEP 2 OF 4");
    expect(second).toContain('data-tour-action="prev"');
    expect(second).toContain('data-tour-action="next"');

    const last = renderWalkthroughPopoverHtml(3);
    expect(last).toContain("STEP 4 OF 4");
    expect(last).toContain('data-tour-action="prev"');
    expect(last).toContain('data-tour-action="done"');
    expect(last).toContain('id="tour-btn-start"');
    expect(last).toContain("Start Connection Check");

    const lastRunning = renderWalkthroughPopoverHtml(3, { isScanRunning: true });
    expect(lastRunning).toContain("disabled");
    expect(lastRunning).toContain("Running...");
  });

  it("mentions Cloud PC / VDA, shared 15-minute session token, and offline JSON import in Step 3", () => {
    const companionStep = WALKTHROUGH_STEPS.find((s) => s.id === "companion");
    expect(companionStep?.title).toContain("Cloud PC / VDA");
    expect(companionStep?.body).toContain("Cloud PC / VDA");
    expect(companionStep?.body).toContain("same 15-minute token");
    expect(companionStep?.body).toContain("Import JSON");
    expect(companionStep?.badge).toContain("offline JSON import");
  });

  it("emits data-tour-target anchors on verdict, companion, and assistant sections", () => {
    expect(renderVerdictAndSchematic(null, null, false)).toContain('data-tour-target="verdict"');

    const companionHtml = renderCompanionCard(
      {
        osTab: "windows",
        selectedPlugins: [...DEFAULT_ENABLED_PLUGINS],
        session: null,
        polling: false,
        mergedNotice: null,
        showSource: false,
        sourceCode: null,
        showOneLiner: false,
      },
      "all",
      "",
      "",
    );
    expect(companionHtml).toContain('data-tour-target="companion"');
    expect(companionHtml).toContain('data-script-os="host"');

    expect(
      renderAiAndExportCard(
        {
          tab: "summary",
          loading: false,
          question: "",
          redactAiAndShare: true,
          lastResponse: null,
          budgetRemainingPct: null,
        },
        null,
        null,
      ),
    ).toContain('data-tour-target="assistant"');
  });
});

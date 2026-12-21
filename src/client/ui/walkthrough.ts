export type PreferredPlacement = "bottom" | "top" | "left" | "right";
export type ResolvedPlacement = PreferredPlacement | "sheet";
export type WalkthroughOutcome = "completed" | "dismissed";

export interface RectLike {
  top: number;
  left: number;
  width: number;
  height: number;
  right: number;
  bottom: number;
}

export interface SizeLike {
  width: number;
  height: number;
}

export interface PopoverLayout {
  placement: ResolvedPlacement;
  top: number;
  left: number;
}

export interface WalkthroughStep {
  id: "launch" | "verdict" | "companion" | "assistant";
  selector: string;
  preferredPlacement: PreferredPlacement;
  title: string;
  body: string;
  badge: string;
}

export interface WalkthroughController {
  start: (stepIndex?: number) => void;
  next: () => void;
  prev: () => void;
  goTo: (index: number) => void;
  close: (outcome?: WalkthroughOutcome, opts?: { restoreFocus?: boolean }) => void;
  syncPosition: () => void;
  isActive: () => boolean;
  destroy: () => void;
}

export interface WalkthroughControllerOptions {
  onStartCheck: () => void;
  isScanRunning: () => boolean;
  storage?: Pick<Storage, "getItem" | "setItem"> | null;
}

export const WALKTHROUGH_STORAGE_KEY = "w365check-walkthrough-v1";

export const WALKTHROUGH_STEPS: readonly WalkthroughStep[] = [
  {
    id: "launch",
    selector: '[data-tour-target="launch"]',
    preferredPlacement: "bottom",
    title: "Pick a target & start a browser scan",
    body: "Choose Windows 365, Citrix HDX Plus, or both—and optionally enter your company's Workspace or NetScaler FQDN. Click Start Connection Check to test latency, speed, WebRTC NAT, and reachability directly from your device.",
    badge: "Zero install · Zero sign-in",
  },
  {
    id: "verdict",
    selector: '[data-tour-target="verdict"]',
    preferredPlacement: "bottom",
    title: "Read your verdict & filter by lane",
    body: "Check your readiness score, Edge RTT, download throughput, and NAT type at a glance. Click either lane on the Dual-Lane Transport Schematic to filter the Endpoint Diagnostics table below, or click any row for IT remediation details.",
    badge: "Interactive path schematic",
  },
  {
    id: "companion",
    selector: '[data-tour-target="companion"]',
    preferredPlacement: "left",
    title: "Go deeper on your PC & Cloud PC / VDA",
    body: "Browsers cannot send raw UDP or inspect TLS certificates. Copy the Windows (.ps1) or macOS (.sh) one-liner on your local device, then switch to the Cloud PC / VDA tab inside your VDI session—both reuse the same 15-minute token to merge live. If corporate firewalls block auto-upload, run offline (-NoUpload / --no-upload) and merge the saved JSON via Import JSON.",
    badge: "Same 15m token · Live or offline JSON import",
  },
  {
    id: "assistant",
    selector: '[data-tour-target="assistant"]',
    preferredPlacement: "left",
    title: "Triage with AI & share with IT",
    body: "Generate an AI root-cause summary, ask follow-up questions, or draft a firewall ticket. Copy an IT Markdown summary or redacted #zresults= share link—public IP and hostname redaction stays ON by default.",
    badge: "IP & hostname redaction ON",
  },
];

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function clamp(val: number, min: number, max: number): number {
  if (max < min) return min;
  return Math.min(Math.max(val, min), max);
}

export function shouldAutoStartWalkthrough(
  hash: string,
  storage: Pick<Storage, "getItem"> | null | undefined,
): boolean {
  if (hash.startsWith("#zresults=") || hash.startsWith("#upload=")) return false;
  if (!storage) return false;
  try {
    const val = storage.getItem(WALKTHROUGH_STORAGE_KEY);
    return val === null || val === "";
  } catch {
    return false;
  }
}

export function markWalkthroughSeen(
  storage: Pick<Storage, "setItem"> | null | undefined,
  outcome: WalkthroughOutcome = "completed",
): void {
  if (!storage) return;
  try {
    storage.setItem(WALKTHROUGH_STORAGE_KEY, outcome);
  } catch {
    // Ignore storage quota or restricted-mode errors
  }
}

export function computeSpotlightCutout(
  rect: RectLike,
  viewport: SizeLike,
  pad = 8,
): RectLike | null {
  if (
    rect.width <= 0 ||
    rect.height <= 0 ||
    rect.bottom <= 0 ||
    rect.top >= viewport.height ||
    rect.right <= 0 ||
    rect.left >= viewport.width
  ) {
    return null;
  }

  const edge = 4;
  const left = Math.max(edge, rect.left - pad);
  const top = Math.max(edge, rect.top - pad);
  const right = Math.min(viewport.width - edge, rect.right + pad);
  const bottom = Math.min(viewport.height - edge, rect.bottom + pad);
  const width = right - left;
  const height = bottom - top;

  if (width <= 0 || height <= 0) return null;

  return { top, left, width, height, right, bottom };
}

export function buildSpotlightMaskPath(
  viewport: SizeLike,
  cutout: RectLike | null,
  radius = 12,
): string {
  const outer = `M 0 0 H ${viewport.width} V ${viewport.height} H 0 Z`;
  if (!cutout || cutout.width <= 0 || cutout.height <= 0) {
    return outer;
  }

  const r = Math.max(0, Math.min(radius, cutout.width / 2, cutout.height / 2));
  const x = cutout.left;
  const y = cutout.top;
  const w = cutout.width;
  const h = cutout.height;

  const inner =
    `M ${x + r} ${y}` +
    ` H ${x + w - r}` +
    ` Q ${x + w} ${y} ${x + w} ${y + r}` +
    ` V ${y + h - r}` +
    ` Q ${x + w} ${y + h} ${x + w - r} ${y + h}` +
    ` H ${x + r}` +
    ` Q ${x} ${y + h} ${x} ${y + h - r}` +
    ` V ${y + r}` +
    ` Q ${x} ${y} ${x + r} ${y}` +
    ` Z`;

  return `${outer} ${inner}`;
}

export function computePopoverPlacement(
  targetRect: RectLike,
  popoverSize: SizeLike,
  viewport: SizeLike,
  preferred: PreferredPlacement = "bottom",
): PopoverLayout {
  const MARGIN = 12;
  const GAP = 14;
  const TOPBAR_CLEARANCE = 64;

  if (viewport.width < 640) {
    return { placement: "sheet", top: 0, left: 0 };
  }

  const candidates: PreferredPlacement[] = [];
  for (const side of [preferred, "bottom", "top", "left", "right"] as const) {
    if (!candidates.includes(side)) candidates.push(side);
  }

  const centeredLeft = clamp(
    targetRect.left + (targetRect.width - popoverSize.width) / 2,
    MARGIN,
    viewport.width - popoverSize.width - MARGIN,
  );
  const sideTop = clamp(
    targetRect.top,
    TOPBAR_CLEARANCE,
    viewport.height - popoverSize.height - MARGIN,
  );
  const fitsVertically = popoverSize.height <= viewport.height - TOPBAR_CLEARANCE - MARGIN;

  for (const side of candidates) {
    if (side === "bottom") {
      if (targetRect.bottom + GAP + popoverSize.height <= viewport.height - MARGIN) {
        return { placement: "bottom", top: targetRect.bottom + GAP, left: centeredLeft };
      }
    } else if (side === "top") {
      if (targetRect.top - GAP - popoverSize.height >= TOPBAR_CLEARANCE) {
        return {
          placement: "top",
          top: targetRect.top - GAP - popoverSize.height,
          left: centeredLeft,
        };
      }
    } else if (side === "left") {
      if (fitsVertically && targetRect.left - GAP - popoverSize.width >= MARGIN) {
        return {
          placement: "left",
          top: sideTop,
          left: targetRect.left - GAP - popoverSize.width,
        };
      }
    } else if (side === "right") {
      if (
        fitsVertically &&
        targetRect.right + GAP + popoverSize.width <= viewport.width - MARGIN
      ) {
        return { placement: "right", top: sideTop, left: targetRect.right + GAP };
      }
    }
  }

  return { placement: "sheet", top: 0, left: 0 };
}

export function renderWalkthroughPopoverHtml(
  stepIndex: number,
  options?: { isScanRunning?: boolean },
): string {
  const total = WALKTHROUGH_STEPS.length;
  const idx = clamp(stepIndex, 0, total - 1);
  const step = WALKTHROUGH_STEPS[idx];
  const isFirst = idx === 0;
  const isLast = idx === total - 1;
  const isScanRunning = options?.isScanRunning ?? false;

  const dots = WALKTHROUGH_STEPS.map((_, i) => {
    const cls = i === idx ? "active" : i < idx ? "done" : "";
    return `<span class="tour-dot${cls ? ` ${cls}` : ""}"></span>`;
  }).join("");

  const actions = isLast
    ? `
        <button type="button" class="btn btn-ghost btn-sm" data-tour-action="prev">Back</button>
        <button type="button" class="btn btn-secondary btn-sm" data-tour-action="done">Done</button>
        <button type="button" class="btn btn-primary btn-sm" id="tour-btn-start" data-tour-action="start-check" ${isScanRunning ? "disabled" : ""}>${isScanRunning ? "Running..." : "Start Connection Check"}</button>
      `
    : `
        ${
          isFirst
            ? `<button type="button" class="btn btn-ghost btn-sm" data-tour-action="skip">Skip</button>`
            : `<button type="button" class="btn btn-ghost btn-sm" data-tour-action="prev">Back</button>`
        }
        <button type="button" class="btn btn-primary btn-sm" data-tour-action="next">Next</button>
      `;

  return `
    <div class="tour-header">
      <span class="tour-step-pill">STEP ${idx + 1} OF ${total}</span>
      <button type="button" class="tour-close" data-tour-action="close" aria-label="Close walkthrough">&times;</button>
    </div>
    <h2 class="tour-title" id="tour-step-title">${escapeHtml(step.title)}</h2>
    <p class="tour-body" id="tour-step-body">${escapeHtml(step.body)}</p>
    <div class="tour-badge">${escapeHtml(step.badge)}</div>
    <div class="tour-footer">
      <div class="tour-dots" aria-hidden="true">${dots}</div>
      <div class="tour-actions">${actions}</div>
    </div>
  `;
}

function prefersReducedMotion(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
}

export function createWalkthroughController(
  options: WalkthroughControllerOptions,
): WalkthroughController {
  let root: HTMLDivElement | null = null;
  let scrimSvg: SVGSVGElement | null = null;
  let scrimPath: SVGPathElement | null = null;
  let ringEl: HTMLDivElement | null = null;
  let popoverEl: HTMLDivElement | null = null;

  let active = false;
  let currentIndex = 0;
  let previouslyFocused: HTMLElement | null = null;
  let listenersAttached = false;
  let settleRafId: number | null = null;

  function ensureRoot(): boolean {
    if (typeof document === "undefined" || !document.body) return false;
    if (root && root.isConnected) return true;

    root = document.createElement("div");
    root.id = "walkthrough-root";
    root.className = "tour-layer";
    root.hidden = true;
    root.innerHTML = `
      <svg class="tour-scrim" aria-hidden="true">
        <path class="tour-scrim-path" fill-rule="evenodd" />
      </svg>
      <div class="tour-ring" aria-hidden="true"></div>
      <div class="tour-popover" role="dialog" aria-modal="true" aria-labelledby="tour-step-title" aria-describedby="tour-step-body" tabindex="-1"></div>
    `;

    scrimSvg = root.querySelector<SVGSVGElement>(".tour-scrim");
    scrimPath = root.querySelector<SVGPathElement>(".tour-scrim-path");
    ringEl = root.querySelector<HTMLDivElement>(".tour-ring");
    popoverEl = root.querySelector<HTMLDivElement>(".tour-popover");

    root.addEventListener("click", handleRootClick);
    document.body.appendChild(root);
    return true;
  }

  function handleRootClick(event: MouseEvent) {
    if (!active) return;
    const target = event.target as Element | null;
    if (!target) return;

    if (target.classList.contains("tour-scrim") || target.classList.contains("tour-scrim-path")) {
      close("dismissed");
      return;
    }

    const actionEl = target.closest<HTMLElement>("[data-tour-action]");
    if (!actionEl) return;

    const action = actionEl.dataset.tourAction;
    if (action === "close" || action === "skip") {
      close("dismissed");
    } else if (action === "prev") {
      prev();
    } else if (action === "next") {
      next();
    } else if (action === "done") {
      close("completed");
    } else if (action === "start-check") {
      if (options.isScanRunning()) return;
      close("completed", { restoreFocus: false });
      window.scrollTo({ top: 0, behavior: prefersReducedMotion() ? "auto" : "smooth" });
      options.onStartCheck();
    }
  }

  function handleKeydown(event: KeyboardEvent) {
    if (!active) return;

    if (event.key === "Escape") {
      event.preventDefault();
      close("dismissed");
      return;
    }

    if (event.key === "ArrowRight") {
      if (currentIndex < WALKTHROUGH_STEPS.length - 1) {
        event.preventDefault();
        next();
      }
      return;
    }

    if (event.key === "ArrowLeft") {
      if (currentIndex > 0) {
        event.preventDefault();
        prev();
      }
      return;
    }

    if (event.key === "Tab" && popoverEl) {
      const focusable = Array.from(
        popoverEl.querySelectorAll<HTMLElement>(
          'button:not([disabled]), [href], input:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      );
      if (focusable.length === 0) {
        event.preventDefault();
        popoverEl.focus();
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const activeEl = document.activeElement;

      if (event.shiftKey) {
        if (activeEl === first || !popoverEl.contains(activeEl)) {
          event.preventDefault();
          last.focus();
        }
      } else {
        if (activeEl === last || !popoverEl.contains(activeEl)) {
          event.preventDefault();
          first.focus();
        }
      }
    }
  }

  function cancelSettleLoop() {
    if (settleRafId !== null) {
      window.cancelAnimationFrame(settleRafId);
      settleRafId = null;
    }
  }

  function runSettleLoop(durationMs = 480) {
    cancelSettleLoop();
    const startTime = performance.now();
    const tick = (now: number) => {
      if (!active) {
        settleRafId = null;
        return;
      }
      syncPosition();
      if (now - startTime < durationMs) {
        settleRafId = window.requestAnimationFrame(tick);
      } else {
        settleRafId = null;
      }
    };
    settleRafId = window.requestAnimationFrame(tick);
  }

  function attachListeners() {
    if (listenersAttached) return;
    window.addEventListener("resize", syncPosition);
    window.addEventListener("scroll", syncPosition, { passive: true });
    document.addEventListener("keydown", handleKeydown);
    listenersAttached = true;
  }

  function detachListeners() {
    if (!listenersAttached) return;
    window.removeEventListener("resize", syncPosition);
    window.removeEventListener("scroll", syncPosition);
    document.removeEventListener("keydown", handleKeydown);
    listenersAttached = false;
  }

  function syncPosition() {
    if (!active || !root || !scrimSvg || !scrimPath || !ringEl || !popoverEl) return;

    const startBtn = popoverEl.querySelector<HTMLButtonElement>("#tour-btn-start");
    if (startBtn) {
      const running = options.isScanRunning();
      startBtn.disabled = running;
      startBtn.textContent = running ? "Running..." : "Start Connection Check";
    }

    const step = WALKTHROUGH_STEPS[currentIndex];
    const target = document.querySelector<HTMLElement>(step.selector);
    const viewport: SizeLike = { width: window.innerWidth, height: window.innerHeight };

    scrimSvg.setAttribute("viewBox", `0 0 ${viewport.width} ${viewport.height}`);

    const targetRect: RectLike | null = target ? target.getBoundingClientRect() : null;
    const cutout = targetRect ? computeSpotlightCutout(targetRect, viewport, 8) : null;

    scrimPath.setAttribute("d", buildSpotlightMaskPath(viewport, cutout, 12));

    if (cutout) {
      ringEl.hidden = false;
      ringEl.style.top = `${cutout.top}px`;
      ringEl.style.left = `${cutout.left}px`;
      ringEl.style.width = `${cutout.width}px`;
      ringEl.style.height = `${cutout.height}px`;
    } else {
      ringEl.hidden = true;
    }

    const popoverSize: SizeLike = {
      width: popoverEl.offsetWidth || 360,
      height: popoverEl.offsetHeight || 240,
    };

    const layout: PopoverLayout = cutout
      ? computePopoverPlacement(cutout, popoverSize, viewport, step.preferredPlacement)
      : { placement: "sheet", top: 0, left: 0 };

    popoverEl.dataset.placement = layout.placement;
    if (layout.placement === "sheet") {
      popoverEl.classList.add("sheet");
      popoverEl.style.top = "";
      popoverEl.style.left = "";
    } else {
      popoverEl.classList.remove("sheet");
      popoverEl.style.top = `${layout.top}px`;
      popoverEl.style.left = `${layout.left}px`;
    }
  }

  function scrollTargetIntoView(step: WalkthroughStep) {
    const target = document.querySelector<HTMLElement>(step.selector);
    if (!target) return;

    const rect = target.getBoundingClientRect();
    const viewH = window.innerHeight;
    if (rect.top >= 68 && rect.bottom <= viewH - 24) {
      return;
    }

    const topOffset = 80;
    const desiredTop =
      rect.height > viewH - 140
        ? window.scrollY + rect.top - topOffset
        : window.scrollY + rect.top - Math.max(topOffset, (viewH - rect.height) / 2);

    window.scrollTo({
      top: Math.max(0, desiredTop),
      behavior: prefersReducedMotion() ? "auto" : "smooth",
    });
  }

  function renderStep(focusPrimary: boolean) {
    if (!popoverEl) return;
    const step = WALKTHROUGH_STEPS[currentIndex];
    popoverEl.innerHTML = renderWalkthroughPopoverHtml(currentIndex, {
      isScanRunning: options.isScanRunning(),
    });
    scrollTargetIntoView(step);
    syncPosition();
    runSettleLoop();

    if (focusPrimary) {
      const nextFocus =
        popoverEl.querySelector<HTMLElement>('[data-tour-action="next"]:not([disabled])') ??
        popoverEl.querySelector<HTMLElement>('[data-tour-action="done"]:not([disabled])') ??
        popoverEl.querySelector<HTMLElement>("button:not([disabled])") ??
        popoverEl;
      nextFocus.focus({ preventScroll: true });
    }
  }

  function start(stepIndex = 0) {
    if (!ensureRoot() || !root) return;
    if (!active) {
      previouslyFocused =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
    }
    active = true;
    currentIndex = clamp(stepIndex, 0, WALKTHROUGH_STEPS.length - 1);
    root.hidden = false;
    attachListeners();
    renderStep(true);
  }

  function goTo(index: number) {
    if (!active) {
      start(index);
      return;
    }
    currentIndex = clamp(index, 0, WALKTHROUGH_STEPS.length - 1);
    renderStep(true);
  }

  function next() {
    if (!active) return;
    if (currentIndex >= WALKTHROUGH_STEPS.length - 1) {
      close("completed");
      return;
    }
    goTo(currentIndex + 1);
  }

  function prev() {
    if (!active || currentIndex <= 0) return;
    goTo(currentIndex - 1);
  }

  function close(
    outcome: WalkthroughOutcome = "dismissed",
    opts?: { restoreFocus?: boolean },
  ) {
    if (!active && (!root || root.hidden)) return;
    active = false;
    cancelSettleLoop();
    detachListeners();
    if (root) root.hidden = true;
    markWalkthroughSeen(options.storage, outcome);

    const shouldRestore = opts?.restoreFocus ?? true;
    const focusTarget = previouslyFocused;
    previouslyFocused = null;
    if (shouldRestore && focusTarget && focusTarget.isConnected) {
      focusTarget.focus({ preventScroll: true });
    }
  }

  function destroy() {
    active = false;
    cancelSettleLoop();
    detachListeners();
    if (root) {
      root.removeEventListener("click", handleRootClick);
      root.remove();
      root = null;
    }
    scrimSvg = null;
    scrimPath = null;
    ringEl = null;
    popoverEl = null;
    previouslyFocused = null;
  }

  return {
    start,
    next,
    prev,
    goTo,
    close,
    syncPosition,
    isActive: () => active,
    destroy,
  };
}

export type ScanStageId = "edge" | "speed" | "pops" | "w365" | "citrix" | "webrtc";

export type ScanStageStatus = "pending" | "running" | "done" | "skipped";

export interface ScanStageItem {
  id: ScanStageId;
  label: string;
  status: ScanStageStatus;
  metric: string;
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function createInitialScanStages(profile: "all" | "w365" | "citrix"): ScanStageItem[] {
  const stages: ScanStageItem[] = [
    { id: "edge", label: "Edge & Geo", status: "running", metric: "Locating..." },
    { id: "speed", label: "Speed & Jitter", status: "running", metric: "10 RTT probes" },
    {
      id: "pops",
      label: "PoP Discovery",
      status: "running",
      metric: profile === "citrix" ? "DoH CNAME" : "DoH + AFD",
    },
  ];
  if (profile !== "citrix") {
    stages.push({
      id: "w365",
      label: "W365 Endpoints",
      status: "running",
      metric: "Probing...",
    });
  }
  if (profile !== "w365") {
    stages.push(
      {
        id: "citrix",
        label: "Citrix PoPs",
        status: "running",
        metric: "Probing...",
      },
      {
        id: "webrtc",
        label: "WebRTC STUN",
        status: "running",
        metric: "ICE gather...",
      },
    );
  }
  return stages;
}

export function renderLiveScanStage(
  stages: ScanStageItem[],
  isRunning: boolean,
): string {
  if (!isRunning && stages.length === 0) return "";
  if (!isRunning) return "";

  const activeStages = stages.filter((s) => s.status !== "skipped");
  const doneCount = activeStages.filter((s) => s.status === "done").length;

  return `
    <section class="visual-panel scan-stage-panel" aria-live="polite" aria-label="Live Scan Progress Telemetry">
      <div class="scan-stage-header">
        <div class="scan-stage-title-group">
          <span class="scan-stage-title">Live Scan Progress Telemetry</span>
          <span class="live-pill mono">
            <span class="pulse-dot" aria-hidden="true"></span>
            LIVE PROBE
          </span>
        </div>
        <span class="scan-stage-meta mono">${doneCount}/${activeStages.length} stages complete</span>
      </div>

      <div class="scan-tray" style="--stage-count:${stages.length};" role="list">
        ${stages
          .map((s) => {
            const cls =
              s.status === "running"
                ? "is-active"
                : s.status === "done"
                  ? "is-done"
                  : s.status === "skipped"
                    ? "is-skipped"
                    : "";
            const iconHtml =
              s.status === "done"
                ? `<span class="step-icon done" aria-hidden="true">
                    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="8 12.5 10.8 15.2 16 9.5"/></svg>
                  </span>`
                : s.status === "running"
                  ? `<span class="step-icon active" aria-hidden="true"><span class="step-active-dot"></span></span>`
                  : `<span class="step-icon skipped" aria-hidden="true">
                      <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/></svg>
                    </span>`;
            return `
              <div class="scan-step ${cls}" role="listitem" ${s.status === "running" ? 'aria-current="step"' : ""}>
                <div class="scan-step-top">
                  ${iconHtml}
                  <span class="step-label">${escapeHtml(s.label)}</span>
                </div>
                <span class="step-metric mono">${escapeHtml(s.metric)}</span>
              </div>
            `;
          })
          .join("")}
      </div>
    </section>
  `;
}

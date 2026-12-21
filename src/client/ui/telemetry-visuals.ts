import {
  buildEndpointWaterfall,
  computeVdiExperience,
  type ExperienceGrade,
  type VdiExperienceCard,
} from "../analysis/visual-metrics";
import type { AnalysisResult, ScanReport } from "../../shared/types";

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function expCardIcon(id: VdiExperienceCard["id"]): string {
  if (id === "cursor") {
    return `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 3l7.07 16.97 2.51-7.39 7.39-2.51L3 3z"/><path d="M13 13l6 6"/></svg>`;
  }
  if (id === "video") {
    return `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="23 7 16 12 23 17 23 7"/><rect x="1" y="5" width="15" height="14" rx="2" ry="2"/></svg>`;
  }
  if (id === "multimonitor") {
    return `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>`;
  }
  return `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>`;
}

const SAFE_GRADES = new Set<ExperienceGrade>(["crisp", "smooth", "fair", "degraded", "untested"]);

function safeGradeCls(g: ExperienceGrade): string {
  return SAFE_GRADES.has(g) ? g : "untested";
}

export function renderVdiExperiencePredictor(
  report: ScanReport | null,
  analysis: AnalysisResult | null,
): string {
  const cards = computeVdiExperience(report, analysis);
  const radius = 31;
  const circumference = 2 * Math.PI * radius; // ~194.78

  return `
    <section class="experience-section" aria-label="VDI Session Experience Predictor">
      <div class="visual-section-head">
        <h2 class="visual-section-title">VDI Session Experience Predictor</h2>
        <span class="visual-section-note">Translates RTT, jitter, bandwidth, UDP/EDT, and MTU into real-world session feel</span>
      </div>
      <div class="experience-grid">
        ${cards
          .map((c) => {
            const cls = safeGradeCls(c.grade);
            const pct = c.score !== null ? Math.max(0, Math.min(100, c.score)) / 100 : 0;
            const offset = (circumference * (1 - pct)).toFixed(2);
            return `
              <article class="exp-card ${cls}">
                <div class="exp-top">
                  <div class="exp-meta">
                    <h3 class="exp-title">${expCardIcon(c.id)}${escapeHtml(c.title)}</h3>
                    <span class="exp-verdict ${cls}">${escapeHtml(c.verdictLabel)}</span>
                  </div>
                  <div class="gauge-wrap">
                    <svg class="gauge-svg" viewBox="0 0 76 76" aria-hidden="true">
                      <circle class="gauge-track" cx="38" cy="38" r="${radius}" />
                      <circle class="gauge-arc ${cls}" cx="38" cy="38" r="${radius}"
                        stroke-dasharray="${circumference.toFixed(2)}"
                        stroke-dashoffset="${offset}" />
                    </svg>
                    <div class="gauge-center">
                      <span class="gauge-score mono">${c.score !== null ? escapeHtml(String(c.score)) : "--"}</span>
                      <span class="gauge-max mono">/100</span>
                    </div>
                  </div>
                </div>
                <div class="exp-foot">
                  <span class="exp-driver">${escapeHtml(c.driver)}</span>
                  <span class="exp-pill mono">${escapeHtml(c.metricPill)}</span>
                </div>
              </article>
            `;
          })
          .join("")}
      </div>
    </section>
  `;
}

function buildSmoothSparkPaths(
  points: Array<{ x: number; y: number }>,
  bottomY: number,
): { lineD: string; areaD: string } {
  if (points.length === 0) return { lineD: "", areaD: "" };
  if (points.length === 1) {
    const p = points[0];
    return {
      lineD: `M ${p.x.toFixed(1)} ${p.y.toFixed(1)}`,
      areaD: `M ${p.x.toFixed(1)} ${p.y.toFixed(1)} L ${p.x.toFixed(1)} ${bottomY} Z`,
    };
  }

  let lineD = `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  for (let i = 1; i < points.length; i++) {
    const prev = points[i - 1];
    const curr = points[i];
    const cx = ((prev.x + curr.x) / 2).toFixed(1);
    lineD += ` C ${cx} ${prev.y.toFixed(1)}, ${cx} ${curr.y.toFixed(1)}, ${curr.x.toFixed(1)} ${curr.y.toFixed(1)}`;
  }

  const first = points[0];
  const last = points[points.length - 1];
  const areaD = `${lineD} L ${last.x.toFixed(1)} ${bottomY} L ${first.x.toFixed(1)} ${bottomY} Z`;
  return { lineD, areaD };
}

function renderSparklineCard(report: ScanReport | null): string {
  const samples = report?.speed?.samplesMs?.filter((n) => typeof n === "number" && Number.isFinite(n) && n > 0) ?? [];

  if (samples.length === 0) {
    return `
      <article class="telemetry-card">
        <div class="telemetry-head">
          <h3 class="telemetry-title">Edge RTT &amp; Jitter Sparkline</h3>
          <span class="telemetry-tag mono">10 RTT SAMPLES</span>
        </div>
        <div class="telemetry-empty">
          Run a browser connection check to chart individual RTT samples, jitter band, and spike threshold.
        </div>
      </article>
    `;
  }

  const sorted = [...samples].sort((a, b) => a - b);
  const minMs = sorted[0];
  const maxMs = sorted[sorted.length - 1];
  const medianMs = report?.speed?.edgeRttMs ?? sorted[Math.floor(sorted.length / 2)];
  const p95Ms = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))];
  const jitterMs = report?.speed?.jitterMs ?? 0;

  const spikeThreshold = Math.round(Math.max(medianMs * 2.2, medianMs + 45, 35));
  const yMax = Math.max(spikeThreshold * 1.15, maxMs * 1.15, 40);
  const yMin = Math.max(0, Math.floor(minMs * 0.6));
  const yRange = Math.max(10, yMax - yMin);

  const leftX = 42;
  const rightX = 526;
  const topY = 20;
  const bottomY = 170;
  const plotW = rightX - leftX;
  const plotH = bottomY - topY;

  const toY = (val: number) => bottomY - ((val - yMin) / yRange) * plotH;

  const pts = samples.map((val, idx) => ({
    x: samples.length === 1 ? leftX + plotW / 2 : leftX + (idx / (samples.length - 1)) * plotW,
    y: Math.max(topY, Math.min(bottomY, toY(val))),
    val,
    isSpike: val > spikeThreshold,
  }));

  const { lineD, areaD } = buildSmoothSparkPaths(pts, bottomY);
  const bandTop = Math.max(topY, toY(medianMs + Math.max(jitterMs, 1.5)));
  const bandBot = Math.min(bottomY, toY(Math.max(yMin, medianMs - Math.max(jitterMs, 1.5))));
  const spikeY = Math.max(topY, Math.min(bottomY, toY(spikeThreshold)));

  const yTicks = [0, 0.33, 0.66, 1].map((frac) => {
    const val = Math.round(yMin + frac * yRange);
    return { val, y: toY(val) };
  });

  return `
    <article class="telemetry-card">
      <div class="telemetry-head">
        <h3 class="telemetry-title">Edge RTT &amp; Jitter Sparkline</h3>
        <span class="telemetry-tag mono">SPIKE THRESHOLD &middot; ${escapeHtml(`${spikeThreshold} MS`)}</span>
      </div>

      <div class="sparkline-box">
        <svg class="sparkline-svg" viewBox="0 0 540 192" preserveAspectRatio="none" role="img" aria-label="Edge RTT sparkline plotting ${samples.length} samples with median ${medianMs} ms and jitter ${jitterMs} ms">
          <defs>
            <linearGradient id="w365SparkFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stop-color="var(--accent)" stop-opacity="0.24" />
              <stop offset="100%" stop-color="var(--accent)" stop-opacity="0.01" />
            </linearGradient>
          </defs>

          ${yTicks
            .map(
              (t) => `
              <line x1="${leftX}" y1="${t.y.toFixed(1)}" x2="${rightX}" y2="${t.y.toFixed(1)}" stroke="var(--border)" stroke-width="1" />
              <text x="${leftX - 6}" y="${(t.y + 3).toFixed(1)}" text-anchor="end" font-family="JetBrains Mono, monospace" font-size="9.5" fill="var(--quiet)">${escapeHtml(`${t.val}ms`)}</text>
            `,
            )
            .join("")}

          <rect x="${leftX}" y="${bandTop.toFixed(1)}" width="${plotW}" height="${Math.max(4, bandBot - bandTop).toFixed(1)}" fill="var(--accent)" fill-opacity="0.09" />
          <line x1="${leftX}" y1="${spikeY.toFixed(1)}" x2="${rightX}" y2="${spikeY.toFixed(1)}" stroke="var(--warn)" stroke-width="1.25" stroke-dasharray="5 4" />

          <path d="${areaD}" fill="url(#w365SparkFill)" />
          <path d="${lineD}" fill="none" stroke="var(--accent)" stroke-width="2.25" stroke-linecap="round" />

          ${pts
            .map(
              (p, i) => `
              <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${p.isSpike ? 4.4 : 3.4}"
                fill="${p.isSpike ? "var(--fail)" : "var(--accent)"}"
                stroke="var(--surface)" stroke-width="2">
                <title>${escapeHtml(`Sample ${i + 1}: ${p.val} ms`)}</title>
              </circle>
            `,
            )
            .join("")}
        </svg>
      </div>

      <div class="stat-strip">
        <span class="stat-strip-left mono">${samples.length} RTT Samples</span>
        <div class="stat-strip-metrics">
          <span class="stat-kv mono">Min <strong>${escapeHtml(`${minMs} ms`)}</strong></span>
          <span class="stat-kv mono">Median <strong>${escapeHtml(`${medianMs} ms`)}</strong></span>
          <span class="stat-kv mono">P95 <strong>${escapeHtml(`${p95Ms} ms`)}</strong></span>
          <span class="stat-kv mono">Jitter <strong>${escapeHtml(`${jitterMs} ms`)}</strong></span>
        </div>
      </div>
    </article>
  `;
}

function renderWaterfallCard(report: ScanReport | null, expandedCheckId: string | null): string {
  const rows = buildEndpointWaterfall(report);

  if (rows.length === 0) {
    return `
      <article class="telemetry-card">
        <div class="telemetry-head">
          <h3 class="telemetry-title">Endpoint Latency Waterfall</h3>
          <span class="telemetry-tag mono">CLICK ROW TO INSPECT</span>
        </div>
        <div class="telemetry-empty">
          Timed latency breakdown across Local Edge, Windows 365, Citrix PoPs, and STUN will appear here after your scan.
        </div>
      </article>
    `;
  }

  const maxMs = Math.max(150, ...rows.map((r) => r.latencyMs));
  const tick55Pct = Math.min(95, (55 / maxMs) * 100);
  const tick150Pct = Math.min(100, (150 / maxMs) * 100);

  return `
    <article class="telemetry-card">
      <div class="telemetry-head">
        <h3 class="telemetry-title">Endpoint Latency Waterfall</h3>
        <span class="telemetry-tag mono">CLICK ROW TO JUMP TO LEDGER</span>
      </div>

      <div class="waterfall-wrap">
        <div class="wf-gridlines" aria-hidden="true">
          <div class="wf-gridline threshold" style="left:${tick55Pct.toFixed(1)}%;"></div>
          <div class="wf-gridline" style="left:${tick150Pct.toFixed(1)}%;"></div>
        </div>

        ${rows
          .map((r) => {
            const pct = Math.max(4, Math.min(100, (r.latencyMs / maxMs) * 100));
            const isSelected = expandedCheckId === r.id;
            const laneCls = r.lane;
            return `
              <button type="button" class="wf-row ${isSelected ? "selected" : ""}" data-wf-check-id="${escapeHtml(r.id)}" title="${escapeHtml(`${r.name} (${r.target}) — ${r.latencyMs} ms`)}">
                <span class="wf-label">
                  <span class="wf-lane-dot ${laneCls}" aria-hidden="true"></span>
                  ${escapeHtml(r.name)}
                </span>
                <div class="wf-bar-track">
                  <div class="wf-bar-fill ${laneCls} ${r.status === "warn" ? "is-warn" : r.status === "fail" ? "is-fail" : ""}" style="width:${pct.toFixed(1)}%;"></div>
                </div>
                <span class="wf-val mono">${escapeHtml(`${r.latencyMs} ms`)}</span>
              </button>
            `;
          })
          .join("")}

        <div class="wf-axis" aria-hidden="true">
          <span></span>
          <div class="wf-axis-labels mono">
            <span style="left:0%;">0 ms</span>
            <span style="left:${tick55Pct.toFixed(1)}%; color:var(--warn);">55 ms</span>
            <span style="left:100%;">${Math.round(maxMs)} ms</span>
          </div>
          <span></span>
        </div>
      </div>
    </article>
  `;
}

export function renderLatencyAndWaterfallCard(
  report: ScanReport | null,
  expandedCheckId: string | null,
): string {
  return `
    <section class="telemetry-grid" aria-label="Latency Sparkline and Endpoint Waterfall">
      ${renderSparklineCard(report)}
      ${renderWaterfallCard(report, expandedCheckId)}
    </section>
  `;
}

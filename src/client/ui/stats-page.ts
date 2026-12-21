import type { StatsSummaryResponse } from "../../shared/types";
import { REPO_URL } from "../config";

interface StatsPageState {
  windowDays: 7 | 30 | 90;
  loading: boolean;
  sessionExpired: boolean;
  error: string | null;
  data: StatsSummaryResponse | null;
  theme: "light" | "dark";
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function ensureNoIndexMeta() {
  if (document.querySelector('meta[name="robots"]')) return;
  const meta = document.createElement("meta");
  meta.name = "robots";
  meta.content = "noindex, nofollow";
  document.head.appendChild(meta);
}

function renderBarList(entries: Array<{ key: string; count: number }>, emptyText: string): string {
  if (entries.length === 0) {
    return `<div style="font-size:13px; color:var(--quiet); padding:8px 0;">${escapeHtml(emptyText)}</div>`;
  }
  const max = Math.max(1, ...entries.map((e) => e.count));
  return `<div class="stats-bar-list">
    ${entries
      .map((e) => {
        const pctWidth = Math.max(2, Math.round((e.count / max) * 100));
        return `<div class="stats-bar-row">
          <div class="stats-bar-label mono">${escapeHtml(e.key)}</div>
          <div class="stats-bar-track"><div class="stats-bar-fill" style="width:${pctWidth}%;"></div></div>
          <div class="stats-bar-val mono">${e.count}</div>
        </div>`;
      })
      .join("")}
  </div>`;
}

function renderTrendSvg(trend: StatsSummaryResponse["dailyTrend"]): string {
  if (trend.length === 0) {
    return `<div style="font-size:13px; color:var(--quiet); padding:20px 0;">No daily data yet.</div>`;
  }
  const width = 760;
  const height = 180;
  const padL = 32;
  const padR = 12;
  const padT = 16;
  const padB = 28;
  const innerW = width - padL - padR;
  const innerH = height - padT - padB;
  const maxVal = Math.max(
    1,
    ...trend.map((d) => Math.max(d.scans, d.aiBlocked + d.clientErrors)),
  );
  const step = innerW / trend.length;
  const barW = Math.max(3, Math.min(18, step * 0.56));

  const bars = trend
    .map((d, i) => {
      const x = padL + i * step + (step - barW) / 2;
      const scanH = Math.round((d.scans / maxVal) * innerH);
      const alertVal = d.aiBlocked + d.clientErrors;
      const alertH = Math.round((alertVal / maxVal) * innerH);
      const showLabel =
        trend.length <= 10 || i === 0 || i === trend.length - 1 || i % Math.ceil(trend.length / 6) === 0;
      const label = d.dayUtc.slice(5);
      return `
        <g>
          <title>${escapeHtml(d.dayUtc)}: ${d.scans} scans, ${d.scriptMerges} script merges, ${d.aiOk} AI ok/cache, ${d.aiBlocked} AI blocked, ${d.clientErrors} errors</title>
          <rect x="${x.toFixed(1)}" y="${(padT + innerH - scanH).toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(0, scanH).toFixed(1)}" rx="2" fill="var(--accent)" opacity="0.88" />
          ${
            alertH > 0
              ? `<rect x="${(x + barW * 0.2).toFixed(1)}" y="${(padT + innerH - alertH).toFixed(1)}" width="${Math.max(2, barW * 0.6).toFixed(1)}" height="${alertH.toFixed(1)}" rx="1" fill="var(--fail)" opacity="0.85" />`
              : ""
          }
          ${
            showLabel
              ? `<text x="${(x + barW / 2).toFixed(1)}" y="${height - 8}" text-anchor="middle" font-size="10" fill="var(--quiet)" font-family="var(--font-mono)">${escapeHtml(label)}</text>`
              : ""
          }
        </g>
      `;
    })
    .join("");

  return `
    <div style="overflow-x:auto;">
      <svg viewBox="0 0 ${width} ${height}" class="stats-trend-svg" role="img" aria-label="Daily scans and blocked or error activity">
        <line x1="${padL}" y1="${padT}" x2="${width - padR}" y2="${padT}" stroke="var(--border)" stroke-dasharray="3 3" />
        <line x1="${padL}" y1="${padT + innerH}" x2="${width - padR}" y2="${padT + innerH}" stroke="var(--border-strong)" />
        <text x="${padL - 6}" y="${padT + 4}" text-anchor="end" font-size="10" fill="var(--quiet)" font-family="var(--font-mono)">${maxVal}</text>
        <text x="${padL - 6}" y="${padT + innerH + 3}" text-anchor="end" font-size="10" fill="var(--quiet)" font-family="var(--font-mono)">0</text>
        ${bars}
      </svg>
    </div>
    <div style="display:flex; gap:16px; font-size:12px; color:var(--quiet); margin-top:6px;">
      <span><span class="status-dot pass" style="display:inline-block; vertical-align:middle; margin-right:5px;"></span>Scans</span>
      <span><span class="status-dot fail" style="display:inline-block; vertical-align:middle; margin-right:5px;"></span>AI blocks + client errors</span>
    </div>
  `;
}

function recordToSorted(obj: Record<string, number>): Array<{ key: string; count: number }> {
  return Object.entries(obj)
    .map(([key, count]) => ({ key, count }))
    .sort((a, b) => b.count - a.count);
}

export function mountStatsPage(initialTheme: "light" | "dark", applyTheme: (t: "light" | "dark") => void) {
  ensureNoIndexMeta();
  document.title = "Stats Admin | W365 Connection Analyzer";

  const state: StatsPageState = {
    windowDays: 30,
    loading: true,
    sessionExpired: false,
    error: null,
    data: null,
    theme: initialTheme,
  };

  async function loadStats() {
    state.loading = true;
    state.sessionExpired = false;
    state.error = null;
    render();
    try {
      const res = await fetch(`/api/stats?days=${state.windowDays}`, {
        credentials: "same-origin",
        cache: "no-store",
        redirect: "manual",
      });
      if (res.type === "opaqueredirect" || res.status === 401 || res.status === 403) {
        state.sessionExpired = true;
        state.error = "Your Cloudflare Access session expired or is unauthorized. Re-authenticate to continue.";
        return;
      }
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { error?: string };
        state.error = body.error ?? `Failed to load stats (HTTP ${res.status}).`;
        return;
      }
      state.data = (await res.json()) as StatsSummaryResponse;
    } catch {
      state.error = "Could not reach /api/stats.";
    } finally {
      state.loading = false;
      render();
    }
  }

  function renderHeader(): string {
    return `
      <header class="topbar">
        <div class="container topbar-inner">
          <div class="brand-lockup">
            <a href="/" class="brand-owner">W365 Connection Analyzer</a>
            <span class="brand-slash" aria-hidden="true">/</span>
            <span class="brand-tool">Anonymous Stats Admin</span>
          </div>
          <nav class="topbar-nav" aria-label="Stats navigation">
            <a href="/">Back to Analyzer</a>
            <a href="${REPO_URL}" target="_blank" rel="noopener noreferrer">GitHub</a>
            <button type="button" class="theme-toggle" id="btn-stats-theme" aria-label="Toggle dark mode">
              ${
                state.theme === "dark"
                  ? `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>`
                  : `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>`
              }
            </button>
          </nav>
        </div>
      </header>
    `;
  }

  function renderStatusView(): string {
    if (state.loading && !state.error) {
      return `
        ${renderHeader()}
        <main class="container" style="max-width:480px; padding-top:72px;">
          <div class="rail-card">
            <h1 style="margin:0 0 8px; font-size:22px; letter-spacing:-0.02em;">Loading Admin Stats</h1>
            <p style="margin:0; font-size:13.5px; color:var(--muted);">
              Fetching anonymous aggregate diagnostics protected by Cloudflare Access...
            </p>
          </div>
        </main>
      `;
    }
    return `
      ${renderHeader()}
      <main class="container" style="max-width:480px; padding-top:72px;">
        <div class="rail-card">
          <h1 style="margin:0 0 8px; font-size:22px; letter-spacing:-0.02em;">
            ${state.sessionExpired ? "Cloudflare Access Session Required" : "Unable to Load Stats"}
          </h1>
          <p style="margin:0 0 16px; font-size:13.5px; color:var(--muted);">
            ${escapeHtml(state.error ?? "Could not load admin statistics.")}
          </p>
          <div style="display:flex; gap:8px; flex-wrap:wrap;">
            ${
              state.sessionExpired
                ? `<button type="button" class="btn btn-primary" id="btn-stats-reauth">Re-authenticate via Cloudflare Access</button>`
                : `<button type="button" class="btn btn-primary" id="btn-stats-retry">Retry</button>`
            }
            <a href="/" class="btn btn-ghost">Back to Analyzer</a>
          </div>
        </div>
      </main>
    `;
  }

  function renderDashboard(d: StatsSummaryResponse): string {
    const dailyPct = Math.min(100, Math.round((d.aiHealth.todayNeuronsUsed / d.aiHealth.dailyNeuronCap) * 100));
    const hourlyPct = Math.min(100, Math.round((d.aiHealth.currentHourNeuronsUsed / d.aiHealth.hourlyNeuronCap) * 100));

    return `
      ${renderHeader()}
      <main class="container" style="padding-top:28px; padding-bottom:56px;">
        <div class="section-head" style="margin-bottom:20px;">
          <div>
            <h1 class="section-title" style="font-size:24px;">Anonymous Diagnostics &amp; Reliability</h1>
            <div style="font-size:12.5px; color:var(--quiet); margin-top:2px;">
              Zero raw IPs, hostnames, usernames, SSIDs, or custom FQDNs stored &middot; Updated ${escapeHtml(d.generatedAt.replace("T", " ").slice(0, 19))} UTC
            </div>
          </div>
          <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
            <div class="segmented" role="group" aria-label="Time window">
              ${([7, 30, 90] as const)
                .map(
                  (w) =>
                    `<button type="button" data-stats-days="${w}" class="${state.windowDays === w ? "active" : ""}">${w}d</button>`,
                )
                .join("")}
            </div>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-stats-refresh" ${state.loading ? "disabled" : ""}>Refresh</button>
            <a href="/cdn-cgi/access/logout" class="btn btn-ghost btn-sm">Sign out</a>
          </div>
        </div>

        ${
          state.error
            ? `<div class="feedback-error-box" style="margin-bottom:18px; display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap;">
                <span>${escapeHtml(state.error)}</span>
                ${state.sessionExpired ? `<button type="button" class="btn btn-secondary btn-sm" id="btn-stats-reauth">Re-authenticate</button>` : ""}
              </div>`
            : ""
        }

        <section class="verdict-sheet" style="margin-bottom:24px;">
          <div class="metrics-strip" style="grid-template-columns: repeat(5, minmax(0, 1fr));">
            <div class="metric-cell">
              <div class="metric-label">Scans (${d.windowDays}d)</div>
              <div class="metric-value">${d.totals.scans}</div>
              <div class="metric-unit">${d.totals.exports} exports</div>
            </div>
            <div class="metric-cell">
              <div class="metric-label">Script Adoption</div>
              <div class="metric-value">${d.rates.scriptMergeRatePct}%</div>
              <div class="metric-unit">${d.totals.scriptMerges}/${d.totals.scriptSessions} merged/sessions</div>
            </div>
            <div class="metric-cell">
              <div class="metric-label">TLS Inspection</div>
              <div class="metric-value">${d.rates.tlsInspectedPct}%</div>
              <div class="metric-unit">W365 UDP ${d.rates.w365UdpPassPct}% · EDT ${d.rates.citrixEdtPassPct}%</div>
            </div>
            <div class="metric-cell">
              <div class="metric-label">Workers AI (${d.windowDays}d)</div>
              <div class="metric-value">${d.totals.aiSuccess + d.totals.aiCacheHits}</div>
              <div class="metric-unit">${d.rates.aiCacheHitPct}% cache · ${d.totals.aiBlocked} blocked</div>
            </div>
            <div class="metric-cell">
              <div class="metric-label">Errors &amp; Reports</div>
              <div class="metric-value">${d.totals.clientErrors}</div>
              <div class="metric-unit">${d.totals.feedbackSubmitted} GH issues filed</div>
            </div>
          </div>
        </section>

        <section class="rail-card" style="margin-bottom:24px;">
          <div class="rail-head">
            <h2 class="rail-title">Daily Activity Trend (${d.windowDays}d)</h2>
          </div>
          ${renderTrendSvg(d.dailyTrend)}
        </section>

        <div class="stats-grid-2">
          <section class="rail-card">
            <div class="rail-head">
              <h2 class="rail-title">AI Quota &amp; Guardrail Outcomes</h2>
            </div>
            <div style="display:flex; flex-direction:column; gap:10px; margin-bottom:16px;">
              <div>
                <div style="display:flex; justify-content:space-between; font-size:12px; margin-bottom:4px;">
                  <span>Daily Budget (UTC)</span>
                  <span class="mono">${d.aiHealth.todayNeuronsUsed} / ${d.aiHealth.dailyNeuronCap} neurons (${dailyPct}%)</span>
                </div>
                <div class="stats-bar-track"><div class="stats-bar-fill ${dailyPct > 80 ? "warn" : ""}" style="width:${dailyPct}%;"></div></div>
              </div>
              <div>
                <div style="display:flex; justify-content:space-between; font-size:12px; margin-bottom:4px;">
                  <span>Current Hour Burst Breaker</span>
                  <span class="mono">${d.aiHealth.currentHourNeuronsUsed} / ${d.aiHealth.hourlyNeuronCap} neurons (${hourlyPct}%)</span>
                </div>
                <div class="stats-bar-track"><div class="stats-bar-fill ${hourlyPct > 80 ? "warn" : ""}" style="width:${hourlyPct}%;"></div></div>
              </div>
            </div>
            ${renderBarList(recordToSorted(d.aiHealth.outcomes), "No AI requests recorded yet.")}
          </section>

          <section class="rail-card">
            <div class="rail-head">
              <h2 class="rail-title">Verdicts, Profiles &amp; Clients</h2>
            </div>
            <div class="stats-mini-grid">
              <div>
                <div class="metric-label" style="margin-bottom:6px;">Verdicts</div>
                ${renderBarList(recordToSorted(d.verdictBreakdown).filter((x) => x.count > 0), "No scans yet.")}
              </div>
              <div>
                <div class="metric-label" style="margin-bottom:6px;">Profiles</div>
                ${renderBarList(recordToSorted(d.profileBreakdown).filter((x) => x.count > 0), "No scans yet.")}
              </div>
              <div>
                <div class="metric-label" style="margin-bottom:6px;">OS Family</div>
                ${renderBarList(recordToSorted(d.osBreakdown), "No scans yet.")}
              </div>
              <div>
                <div class="metric-label" style="margin-bottom:6px;">Browser</div>
                ${renderBarList(recordToSorted(d.browserBreakdown), "No scans yet.")}
              </div>
            </div>
          </section>
        </div>

        <section class="rail-card" style="margin-top:24px;">
          <div class="rail-head">
            <h2 class="rail-title">Endpoint Reliability Ledger</h2>
            <span style="font-size:12px; color:var(--quiet);">Sorted by fail + warn + TLS inspection volume</span>
          </div>
          ${
            d.checkHealth.length === 0
              ? `<div style="font-size:13px; color:var(--quiet);">No per-check telemetry recorded yet.</div>`
              : `<div class="table-scroll">
                  <table class="ledger-table">
                    <thead>
                      <tr>
                        <th>Check ID</th>
                        <th class="num">Total</th>
                        <th class="num">Pass</th>
                        <th class="num">Warn</th>
                        <th class="num">Fail</th>
                        <th class="num">TLS MITM</th>
                        <th class="num">Issue %</th>
                        <th class="num">Avg RTT</th>
                      </tr>
                    </thead>
                    <tbody>
                      ${d.checkHealth
                        .map(
                          (c) => `<tr>
                            <td class="mono" style="font-weight:600;">${escapeHtml(c.checkId)}</td>
                            <td class="num mono">${c.total}</td>
                            <td class="num mono" style="color:var(--accent);">${c.passCount}</td>
                            <td class="num mono" style="color:var(--warn);">${c.warnCount}</td>
                            <td class="num mono" style="color:var(--fail);">${c.failCount}</td>
                            <td class="num mono" style="color:var(--fail);">${c.tlsInspectedCount}</td>
                            <td class="num mono">${c.issueRatePct}%</td>
                            <td class="num mono">${c.avgLatencyMs !== null ? `${c.avgLatencyMs} ms` : "--"}</td>
                          </tr>`,
                        )
                        .join("")}
                    </tbody>
                  </table>
                </div>`
          }
        </section>

        <div class="stats-grid-2" style="margin-top:24px;">
          <section class="rail-card">
            <div class="rail-head">
              <h2 class="rail-title">Top Regions &amp; PoPs</h2>
            </div>
            <div class="stats-mini-grid">
              <div>
                <div class="metric-label" style="margin-bottom:6px;">Countries</div>
                ${renderBarList(d.topCountries, "No geo data yet.")}
              </div>
              <div>
                <div class="metric-label" style="margin-bottom:6px;">Cloudflare PoPs</div>
                ${renderBarList(d.topColos, "No PoP data yet.")}
              </div>
            </div>
          </section>

          <section class="rail-card">
            <div class="rail-head">
              <h2 class="rail-title">Recent Client Errors</h2>
            </div>
            ${
              d.recentErrors.length === 0
                ? `<div style="font-size:13px; color:var(--quiet);">Zero client errors recorded in window.</div>`
                : `<div class="table-scroll">
                    <table class="ledger-table">
                      <thead><tr><th>Error Code</th><th class="num">Count</th><th class="num">Last Seen</th></tr></thead>
                      <tbody>
                        ${d.recentErrors
                          .map(
                            (e) => `<tr>
                              <td class="mono">${escapeHtml(e.errorCode)}</td>
                              <td class="num mono">${e.count}</td>
                              <td class="num mono" style="color:var(--quiet);">${escapeHtml(e.lastSeenAt.slice(0, 16).replace("T", " "))}</td>
                            </tr>`,
                          )
                          .join("")}
                      </tbody>
                    </table>
                  </div>`
            }
          </section>
        </div>

        <section class="rail-card" style="margin-top:24px;">
          <div class="rail-head">
            <h2 class="rail-title">Recent GitHub Feedback Submissions</h2>
          </div>
          ${
            d.recentFeedback.length === 0
              ? `<div style="font-size:13px; color:var(--quiet);">No in-app feedback reports submitted yet.</div>`
              : `<div class="table-scroll">
                  <table class="ledger-table">
                    <thead><tr><th>Date (UTC)</th><th>Type</th><th>GitHub Issue</th><th>Webhook Status</th></tr></thead>
                    <tbody>
                      ${d.recentFeedback
                        .map(
                          (f) => `<tr>
                            <td class="mono" style="color:var(--quiet);">${escapeHtml(f.createdAt.slice(0, 16).replace("T", " "))}</td>
                            <td><span class="status-pill ${f.category === "bug" ? "fail" : "info"}">${escapeHtml(f.category)}</span></td>
                            <td class="mono">${
                              f.githubIssueUrl && f.githubIssueNumber
                                ? `<a href="${escapeHtml(f.githubIssueUrl)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent); font-weight:600;">#${f.githubIssueNumber} &rarr;</a>`
                                : "--"
                            }</td>
                            <td class="mono" style="color:var(--muted);">${escapeHtml(f.webhookStatus)}</td>
                          </tr>`,
                        )
                        .join("")}
                    </tbody>
                  </table>
                </div>`
          }
        </section>
      </main>
    `;
  }

  function wire() {
    document.getElementById("btn-stats-theme")?.addEventListener("click", () => {
      state.theme = state.theme === "dark" ? "light" : "dark";
      applyTheme(state.theme);
      render();
    });

    document.getElementById("btn-stats-reauth")?.addEventListener("click", () => {
      window.location.reload();
    });

    document.getElementById("btn-stats-retry")?.addEventListener("click", () => {
      void loadStats();
    });

    document.querySelectorAll<HTMLButtonElement>("[data-stats-days]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const w = Number.parseInt(btn.dataset.statsDays ?? "30", 10);
        if (w === 7 || w === 30 || w === 90) {
          state.windowDays = w;
          void loadStats();
        }
      });
    });

    document.getElementById("btn-stats-refresh")?.addEventListener("click", () => {
      void loadStats();
    });
  }

  function render() {
    const app = document.getElementById("app");
    if (!app) return;
    app.innerHTML = state.data ? renderDashboard(state.data) : renderStatusView();
    wire();
  }

  void loadStats();
}

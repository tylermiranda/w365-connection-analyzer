import type {
  CheckStatus,
  FeedbackCategory,
  OsFamily,
  BrowserFamily,
  ProtocolProfile,
  StatsSummaryResponse,
  TelemetryCheckSample,
  TelemetryEventRequest,
  TelemetryEventType,
  UdpProbeState,
} from "../shared/types";
import {
  hasJsonContentType,
  isAllowedOrigin,
  jsonResponse,
  normalizeRateLimitIp,
  readRequestTextBounded,
  timingSafeEqual,
  type WorkerEnv,
} from "./edge";
import { sha256Hex } from "./sessions";

const MAX_TELEMETRY_BYTES = 8_192;
const TELEMETRY_RATE_LIMIT_PER_HOUR = 60;
const MAX_CHECKS_PER_EVENT = 40;

const ALLOWED_CLIENT_EVENTS = new Set<TelemetryEventType>([
  "scan_complete",
  "script_merged",
  "export_action",
  "client_error",
]);
const ALLOWED_PROFILES = new Set<ProtocolProfile>(["all", "w365", "citrix"]);
const ALLOWED_VERDICTS = new Set(["ready", "degraded", "blocked"]);
const ALLOWED_SCORE_BUCKETS = new Set(["90-100", "80-89", "60-79", "40-59", "0-39"]);
const ALLOWED_OS = new Set<OsFamily>(["windows", "macos", "linux", "ios", "android", "other"]);
const ALLOWED_BROWSER = new Set<BrowserFamily>(["edge", "chrome", "safari", "firefox", "other"]);
const ALLOWED_UDP_STATE = new Set<UdpProbeState>(["pass", "warn", "fail", "untested"]);
const ALLOWED_STATUS = new Set<CheckStatus>(["pass", "warn", "fail", "info", "skipped"]);
const ALLOWED_EXPORT_OUTCOMES = new Set(["copy_it", "share_link", "download_json", "download_csv"]);
const CHECK_ID_PATTERN = /^[BLC]-[A-Z0-9-]{2,32}$/;
const SAFE_CODE_PATTERN = /^[a-zA-Z0-9_-]{1,48}$/;

export interface InternalTelemetryRecord {
  eventType: TelemetryEventType;
  profile?: string | null;
  verdict?: string | null;
  scoreBucket?: string | null;
  osFamily?: string | null;
  browserFamily?: string | null;
  country?: string | null;
  colo?: string | null;
  tlsInspected?: boolean;
  udpW365State?: string | null;
  udpCitrixState?: string | null;
  usedScript?: boolean;
  usedCustomTarget?: boolean;
  aiMode?: string | null;
  outcome?: string | null;
  errorCode?: string | null;
  durationMs?: number | null;
}

export function extractCfGeo(request: Request): { country: string | null; colo: string | null } {
  const cf = (request as Request & { cf?: Record<string, unknown> }).cf ?? {};
  const country =
    typeof cf.country === "string" && /^[A-Z]{2}$/.test(cf.country.toUpperCase())
      ? cf.country.toUpperCase()
      : null;
  const colo =
    typeof cf.colo === "string" && /^[A-Z0-9]{3}$/.test(cf.colo.toUpperCase())
      ? cf.colo.toUpperCase()
      : null;
  return { country, colo };
}

function utcDayKey(now = new Date()): string {
  return now.toISOString().slice(0, 10);
}

function utcHourBucket(now = new Date()): string {
  return now.toISOString().slice(0, 13);
}

export async function recordTelemetryEvent(
  db: D1Database,
  record: InternalTelemetryRecord,
): Promise<void> {
  try {
    const nowSec = Math.floor(Date.now() / 1000);
    const dayUtc = utcDayKey();
    const duration =
      typeof record.durationMs === "number" && Number.isFinite(record.durationMs)
        ? Math.max(0, Math.min(600_000, Math.round(record.durationMs)))
        : null;

    await db
      .prepare(
        `INSERT INTO telemetry_events (
          created_at, day_utc, event_type, profile, verdict, score_bucket,
          os_family, browser_family, country, colo, tls_inspected,
          udp_w365_state, udp_citrix_state, used_script, used_custom_target,
          ai_mode, outcome, error_code, duration_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        nowSec,
        dayUtc,
        record.eventType,
        record.profile ?? null,
        record.verdict ?? null,
        record.scoreBucket ?? null,
        record.osFamily ?? null,
        record.browserFamily ?? null,
        record.country ?? null,
        record.colo ?? null,
        record.tlsInspected ? 1 : 0,
        record.udpW365State ?? null,
        record.udpCitrixState ?? null,
        record.usedScript ? 1 : 0,
        record.usedCustomTarget ? 1 : 0,
        record.aiMode ?? null,
        record.outcome ?? null,
        record.errorCode ?? null,
        duration,
      )
      .run();
  } catch {
    // Telemetry must never break primary request handling
  }
}

export async function handleTelemetry(request: Request, env: WorkerEnv): Promise<Response> {
  if (!isAllowedOrigin(request, env)) {
    return jsonResponse({ ok: false, error: "Forbidden origin." }, 403);
  }

  if (!hasJsonContentType(request)) {
    return jsonResponse({ ok: false, error: "Content-Type must be application/json." }, 415);
  }

  const bodyRes = await readRequestTextBounded(
    request,
    MAX_TELEMETRY_BYTES,
    "Telemetry payload too large.",
  );
  if (!bodyRes.ok) {
    return jsonResponse({ ok: false, error: bodyRes.error }, bodyRes.status);
  }
  const rawText = bodyRes.text;

  let body: TelemetryEventRequest;
  try {
    body = JSON.parse(rawText) as TelemetryEventRequest;
  } catch {
    return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400);
  }

  if (!body || typeof body !== "object" || !ALLOWED_CLIENT_EVENTS.has(body.eventType)) {
    return jsonResponse({ ok: false, error: "Unsupported event type." }, 400);
  }

  // Per-IP-hash hourly rate limit (zero raw IP persisted)
  const nowSec = Math.floor(Date.now() / 1000);
  const dayUtc = utcDayKey();
  const hourBucket = utcHourBucket();
  const remoteIp = normalizeRateLimitIp(request.headers.get("CF-Connecting-IP"));
  const salt = env.IP_HASH_SALT ?? "w365check-default-salt";
  const ipHash = await sha256Hex(`${salt}:${dayUtc}:${remoteIp}`);
  const rateKey = `tel_hr:${hourBucket}:${ipHash.slice(0, 24)}`;

  await env.DB.prepare(
    `INSERT INTO rate_limits (bucket_key, count, expires_at)
     VALUES (?, 1, ?)
     ON CONFLICT(bucket_key) DO UPDATE SET count = count + 1`,
  )
    .bind(rateKey, nowSec + 3700)
    .run();

  const rateRow = await env.DB.prepare(`SELECT count FROM rate_limits WHERE bucket_key = ?`)
    .bind(rateKey)
    .first<{ count: number }>();

  if ((rateRow?.count ?? 0) > TELEMETRY_RATE_LIMIT_PER_HOUR) {
    return jsonResponse({ ok: false, error: "Rate limited." }, 429);
  }

  const { country, colo } = extractCfGeo(request);
  const profile = body.profile && ALLOWED_PROFILES.has(body.profile) ? body.profile : null;
  const verdict = body.verdict && ALLOWED_VERDICTS.has(body.verdict) ? body.verdict : null;
  const scoreBucket =
    body.scoreBucket && ALLOWED_SCORE_BUCKETS.has(body.scoreBucket) ? body.scoreBucket : null;
  const osFamily = body.osFamily && ALLOWED_OS.has(body.osFamily) ? body.osFamily : null;
  const browserFamily =
    body.browserFamily && ALLOWED_BROWSER.has(body.browserFamily) ? body.browserFamily : null;
  const udpW365State =
    body.udpW365State && ALLOWED_UDP_STATE.has(body.udpW365State) ? body.udpW365State : null;
  const udpCitrixState =
    body.udpCitrixState && ALLOWED_UDP_STATE.has(body.udpCitrixState) ? body.udpCitrixState : null;

  let outcome: string | null = null;
  if (body.eventType === "export_action") {
    outcome =
      typeof body.outcome === "string" && ALLOWED_EXPORT_OUTCOMES.has(body.outcome)
        ? body.outcome
        : null;
  }

  let errorCode: string | null = null;
  if (body.eventType === "client_error") {
    errorCode =
      typeof body.errorCode === "string" && SAFE_CODE_PATTERN.test(body.errorCode)
        ? body.errorCode
        : "unknown_error";
  }

  await recordTelemetryEvent(env.DB, {
    eventType: body.eventType,
    profile,
    verdict,
    scoreBucket,
    osFamily,
    browserFamily,
    country,
    colo,
    tlsInspected: Boolean(body.tlsInspected),
    udpW365State,
    udpCitrixState,
    usedScript: Boolean(body.usedScript),
    usedCustomTarget: Boolean(body.usedCustomTarget),
    outcome,
    errorCode,
    durationMs: typeof body.durationMs === "number" ? body.durationMs : null,
  });

  // Atomically upsert per-check daily counters (only standard enum check IDs; never custom FQDNs)
  if (
    (body.eventType === "scan_complete" || body.eventType === "script_merged") &&
    Array.isArray(body.checks)
  ) {
    const validChecks: TelemetryCheckSample[] = [];
    for (const item of body.checks.slice(0, MAX_CHECKS_PER_EVENT)) {
      if (!item || typeof item !== "object") continue;
      if (typeof item.id !== "string" || !CHECK_ID_PATTERN.test(item.id)) continue;
      if (!ALLOWED_STATUS.has(item.status)) continue;
      validChecks.push(item);
    }

    if (validChecks.length > 0) {
      const statements = validChecks.map((c) => {
        const passAdd = c.status === "pass" ? 1 : 0;
        const warnAdd = c.status === "warn" ? 1 : 0;
        const failAdd = c.status === "fail" ? 1 : 0;
        const tlsAdd = c.tlsInspected ? 1 : 0;
        const hasLat =
          typeof c.latencyMs === "number" &&
          Number.isFinite(c.latencyMs) &&
          c.latencyMs >= 0 &&
          c.latencyMs <= 60_000;
        const latSum = hasLat ? Math.round(c.latencyMs as number) : 0;
        const latSamples = hasLat ? 1 : 0;

        return env.DB.prepare(
          `INSERT INTO check_daily_stats (
            day_utc, check_id, pass_count, warn_count, fail_count,
            tls_inspected_count, latency_sum_ms, latency_samples
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(day_utc, check_id) DO UPDATE SET
            pass_count = pass_count + excluded.pass_count,
            warn_count = warn_count + excluded.warn_count,
            fail_count = fail_count + excluded.fail_count,
            tls_inspected_count = tls_inspected_count + excluded.tls_inspected_count,
            latency_sum_ms = latency_sum_ms + excluded.latency_sum_ms,
            latency_samples = latency_samples + excluded.latency_samples`,
        ).bind(dayUtc, c.id, passAdd, warnAdd, failAdd, tlsAdd, latSum, latSamples);
      });

      try {
        await env.DB.batch(statements);
      } catch {
        // Non-fatal
      }
    }
  }

  return jsonResponse({ ok: true }, 202);
}

function pct(part: number, whole: number): number {
  if (!whole || whole <= 0) return 0;
  return Math.round((part / whole) * 1000) / 10;
}

function buildDayList(days: number, now = new Date()): string[] {
  const list: string[] = [];
  for (let i = days - 1; i >= 0; i--) {
    const dt = new Date(now.getTime() - i * 86_400_000);
    list.push(dt.toISOString().slice(0, 10));
  }
  return list;
}

export async function handleStats(request: Request, env: WorkerEnv): Promise<Response> {
  const expectedToken = (env.STATS_ADMIN_TOKEN ?? "").trim();
  if (!expectedToken) {
    return jsonResponse({ ok: false, error: "Stats endpoint is not configured." }, 503);
  }

  const authHeader = request.headers.get("Authorization") ?? "";
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  const providedToken = match?.[1]?.trim() ?? "";

  if (!providedToken || !timingSafeEqual(providedToken, expectedToken)) {
    return jsonResponse({ ok: false, error: "Unauthorized." }, 401);
  }

  const url = new URL(request.url);
  const rawDays = Number.parseInt(url.searchParams.get("days") ?? "30", 10);
  const windowDays = Number.isFinite(rawDays) ? Math.max(1, Math.min(90, rawDays)) : 30;
  const now = new Date();
  const nowSec = Math.floor(now.getTime() / 1000);
  const cutoffSec = nowSec - windowDays * 86_400;
  const todayUtc = utcDayKey(now);
  const currentHourUtc = utcHourBucket(now);
  const days = buildDayList(windowDays, now);
  const earliestDay = days[0];

  const [
    eventRowsRes,
    checkRowsRes,
    aiDailyRow,
    aiHourlyRow,
    feedbackRowsRes,
  ] = await Promise.all([
    env.DB.prepare(
      `SELECT created_at, day_utc, event_type, profile, verdict, os_family, browser_family,
              country, colo, tls_inspected, udp_w365_state, udp_citrix_state, outcome, error_code
       FROM telemetry_events
       WHERE created_at >= ?
       ORDER BY created_at DESC`,
    )
      .bind(cutoffSec)
      .all<{
        created_at: number;
        day_utc: string;
        event_type: TelemetryEventType;
        profile: string | null;
        verdict: string | null;
        os_family: string | null;
        browser_family: string | null;
        country: string | null;
        colo: string | null;
        tls_inspected: number;
        udp_w365_state: string | null;
        udp_citrix_state: string | null;
        outcome: string | null;
        error_code: string | null;
      }>(),
    env.DB.prepare(
      `SELECT check_id,
              SUM(pass_count) AS pass_count,
              SUM(warn_count) AS warn_count,
              SUM(fail_count) AS fail_count,
              SUM(tls_inspected_count) AS tls_inspected_count,
              SUM(latency_sum_ms) AS latency_sum_ms,
              SUM(latency_samples) AS latency_samples
       FROM check_daily_stats
       WHERE day_utc >= ?
       GROUP BY check_id`,
    )
      .bind(earliestDay)
      .all<{
        check_id: string;
        pass_count: number;
        warn_count: number;
        fail_count: number;
        tls_inspected_count: number;
        latency_sum_ms: number;
        latency_samples: number;
      }>(),
    env.DB.prepare(`SELECT neurons_used FROM ai_daily_usage WHERE day_utc = ?`)
      .bind(todayUtc)
      .first<{ neurons_used: number }>(),
    env.DB.prepare(`SELECT neurons_used FROM ai_hourly_usage WHERE hour_utc = ?`)
      .bind(currentHourUtc)
      .first<{ neurons_used: number }>(),
    env.DB.prepare(
      `SELECT id, created_at, category, github_issue_number, github_issue_url, webhook_status
       FROM feedback_reports
       ORDER BY created_at DESC
       LIMIT 20`,
    ).all<{
      id: number;
      created_at: number;
      category: FeedbackCategory;
      github_issue_number: number | null;
      github_issue_url: string | null;
      webhook_status: string;
    }>(),
  ]);

  const events = eventRowsRes.results ?? [];
  const checkRows = checkRowsRes.results ?? [];
  const feedbackRows = feedbackRowsRes.results ?? [];

  let scans = 0;
  let scriptSessions = 0;
  let scriptMerges = 0;
  let aiRequests = 0;
  let aiSuccess = 0;
  let aiCacheHits = 0;
  let aiBlocked = 0;
  let feedbackSubmitted = 0;
  let clientErrors = 0;
  let exports = 0;

  let tlsInspectedScans = 0;
  let w365UdpTested = 0;
  let w365UdpPass = 0;
  let citrixEdtTested = 0;
  let citrixEdtPass = 0;

  const verdictBreakdown: Record<string, number> = { ready: 0, degraded: 0, blocked: 0 };
  const profileBreakdown: Record<string, number> = { all: 0, w365: 0, citrix: 0 };
  const osBreakdown: Record<string, number> = {};
  const browserBreakdown: Record<string, number> = {};
  const countryMap = new Map<string, number>();
  const coloMap = new Map<string, number>();
  const aiOutcomes: Record<string, number> = {};
  const errorMap = new Map<string, { count: number; lastSeenAt: number }>();

  const trendMap = new Map<
    string,
    { dayUtc: string; scans: number; scriptMerges: number; aiOk: number; aiBlocked: number; clientErrors: number }
  >();
  for (const d of days) {
    trendMap.set(d, { dayUtc: d, scans: 0, scriptMerges: 0, aiOk: 0, aiBlocked: 0, clientErrors: 0 });
  }

  for (const e of events) {
    const trend = trendMap.get(e.day_utc);
    if (e.event_type === "scan_complete") {
      scans++;
      if (trend) trend.scans++;
      if (e.tls_inspected) tlsInspectedScans++;
      if (e.verdict && e.verdict in verdictBreakdown) verdictBreakdown[e.verdict]++;
      if (e.profile && e.profile in profileBreakdown) profileBreakdown[e.profile]++;
      if (e.os_family) osBreakdown[e.os_family] = (osBreakdown[e.os_family] ?? 0) + 1;
      if (e.browser_family) browserBreakdown[e.browser_family] = (browserBreakdown[e.browser_family] ?? 0) + 1;
      if (e.country) countryMap.set(e.country, (countryMap.get(e.country) ?? 0) + 1);
      if (e.colo) coloMap.set(e.colo, (coloMap.get(e.colo) ?? 0) + 1);
    } else if (e.event_type === "script_session_created") {
      scriptSessions++;
    } else if (e.event_type === "script_merged") {
      scriptMerges++;
      if (trend) trend.scriptMerges++;
      if (e.tls_inspected) tlsInspectedScans++;
      if (e.udp_w365_state && e.udp_w365_state !== "untested") {
        w365UdpTested++;
        if (e.udp_w365_state === "pass") w365UdpPass++;
      }
      if (e.udp_citrix_state && e.udp_citrix_state !== "untested") {
        citrixEdtTested++;
        if (e.udp_citrix_state === "pass") citrixEdtPass++;
      }
    } else if (e.event_type === "ai_request") {
      aiRequests++;
      const out = e.outcome ?? "unknown";
      aiOutcomes[out] = (aiOutcomes[out] ?? 0) + 1;
      if (out === "ok") {
        aiSuccess++;
        if (trend) trend.aiOk++;
      } else if (out === "cache_hit") {
        aiCacheHits++;
        if (trend) trend.aiOk++;
      } else if (out !== "ai_unavailable") {
        aiBlocked++;
        if (trend) trend.aiBlocked++;
      }
    } else if (e.event_type === "feedback_submit") {
      if (e.outcome === "ok") feedbackSubmitted++;
    } else if (e.event_type === "client_error") {
      clientErrors++;
      if (trend) trend.clientErrors++;
      const code = e.error_code ?? "unknown_error";
      const prev = errorMap.get(code);
      if (!prev || e.created_at > prev.lastSeenAt) {
        errorMap.set(code, { count: (prev?.count ?? 0) + 1, lastSeenAt: e.created_at });
      } else {
        prev.count += 1;
      }
    } else if (e.event_type === "export_action") {
      exports++;
    }
  }

  const checkHealth = checkRows
    .map((r) => {
      const passCount = Number(r.pass_count ?? 0);
      const warnCount = Number(r.warn_count ?? 0);
      const failCount = Number(r.fail_count ?? 0);
      const tlsInspectedCount = Number(r.tls_inspected_count ?? 0);
      const latencySum = Number(r.latency_sum_ms ?? 0);
      const latencySamples = Number(r.latency_samples ?? 0);
      const total = passCount + warnCount + failCount;
      const issueCount = warnCount + failCount + tlsInspectedCount;
      return {
        checkId: r.check_id,
        total,
        passCount,
        warnCount,
        failCount,
        tlsInspectedCount,
        issueRatePct: pct(issueCount, total),
        avgLatencyMs: latencySamples > 0 ? Math.round(latencySum / latencySamples) : null,
      };
    })
    .sort(
      (a, b) =>
        b.failCount + b.warnCount + b.tlsInspectedCount - (a.failCount + a.warnCount + a.tlsInspectedCount) ||
        b.total - a.total,
    )
    .slice(0, 25);

  const topMap = (m: Map<string, number>) =>
    Array.from(m.entries())
      .map(([key, count]) => ({ key, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);

  const recentErrors = Array.from(errorMap.entries())
    .map(([errorCode, info]) => ({
      errorCode,
      count: info.count,
      lastSeenAt: new Date(info.lastSeenAt * 1000).toISOString(),
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 20);

  const dailyNeuronCap = Math.max(100, Number.parseInt(env.AI_DAILY_NEURON_CAP ?? "8000", 10) || 8000);
  const hourlyNeuronCap = Math.max(100, Number.parseInt(env.AI_HOURLY_NEURON_CAP ?? "2000", 10) || 2000);

  const payload: StatsSummaryResponse = {
    ok: true,
    windowDays,
    generatedAt: now.toISOString(),
    totals: {
      scans,
      scriptSessions,
      scriptMerges,
      aiRequests,
      aiSuccess,
      aiCacheHits,
      aiBlocked,
      feedbackSubmitted,
      clientErrors,
      exports,
    },
    rates: {
      scriptMergeRatePct: pct(scriptMerges, scans),
      tlsInspectedPct: pct(tlsInspectedScans, Math.max(scans, 1)),
      w365UdpPassPct: pct(w365UdpPass, w365UdpTested),
      citrixEdtPassPct: pct(citrixEdtPass, citrixEdtTested),
      aiCacheHitPct: pct(aiCacheHits, aiSuccess + aiCacheHits),
    },
    dailyTrend: Array.from(trendMap.values()),
    verdictBreakdown,
    profileBreakdown,
    osBreakdown,
    browserBreakdown,
    topCountries: topMap(countryMap),
    topColos: topMap(coloMap),
    checkHealth,
    aiHealth: {
      todayNeuronsUsed: aiDailyRow?.neurons_used ?? 0,
      dailyNeuronCap,
      currentHourNeuronsUsed: aiHourlyRow?.neurons_used ?? 0,
      hourlyNeuronCap,
      outcomes: aiOutcomes,
    },
    recentErrors,
    recentFeedback: feedbackRows.map((r) => ({
      id: Number(r.id),
      createdAt: new Date(Number(r.created_at) * 1000).toISOString(),
      category: r.category,
      githubIssueNumber: r.github_issue_number ?? null,
      githubIssueUrl: r.github_issue_url ?? null,
      webhookStatus: r.webhook_status,
    })),
  };

  return jsonResponse(payload, 200);
}

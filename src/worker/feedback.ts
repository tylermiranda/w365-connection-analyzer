import type {
  BrowserFamily,
  FeedbackCategory,
  FeedbackClientMeta,
  FeedbackRequest,
  FeedbackResponse,
  OsFamily,
  ProtocolProfile,
} from "../shared/types";
import {
  hasJsonContentType,
  isAllowedOrigin,
  jsonResponse,
  normalizeRateLimitIp,
  readRequestTextBounded,
  type WorkerEnv,
} from "./edge";
import { sha256Hex } from "./sessions";
import { extractCfGeo, recordTelemetryEvent } from "./telemetry";
import {
  extractExpectedHostname,
  verifyTurnstileToken,
  type TurnstileVerifier,
} from "./turnstile";

const MAX_FEEDBACK_BYTES = 16_384;
const FEEDBACK_RATE_HOUR = 3;
const FEEDBACK_RATE_DAY = 6;
const DEDUP_WINDOW_SECONDS = 600;
const DEFAULT_REPO = "tylermiranda/w365-connection-analyzer";

const ALLOWED_OS = new Set<OsFamily>(["windows", "macos", "linux", "ios", "android", "other"]);
const ALLOWED_BROWSER = new Set<BrowserFamily>(["edge", "chrome", "safari", "firefox", "other"]);
const ALLOWED_PROFILES = new Set<ProtocolProfile>(["all", "w365", "citrix"]);
const ALLOWED_VERDICTS = new Set(["ready", "degraded", "blocked"]);

const IPV4_GLOBAL = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const PRIVATE_IPV4 = /^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)/;
const IPV6_PATTERN = /\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b/gi;
const SECRET_PATTERN =
  /\b(?:Bearer\s+[A-Za-z0-9._~+/=-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|whsec_[A-Za-z0-9+/=]{16,}|(?:token|secret|password|apikey|api_key)\s*[:=]\s*[^\s,;]{8,})\b/gi;

function scrubSensitiveText(input: string): string {
  return input
    .replace(SECRET_PATTERN, "[REDACTED-SECRET]")
    .replace(IPV4_GLOBAL, (m) => {
      if (PRIVATE_IPV4.test(m)) return "[REDACTED-LAN-IP]";
      const p = m.split(".");
      return `${p[0]}.${p[1]}.${p[2]}.0/24`;
    })
    .replace(IPV6_PATTERN, (m) =>
      m.includes("::") || m.split(":").length >= 3 ? "[REDACTED-IPV6]" : m,
    );
}

export function sanitizeGitHubMarkdown(input: string): string {
  return input
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u200b-\u200f\ufeff]/g, "")
    .replace(/```/g, "'''")
    .replace(/(^|[\s(])@([a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?)/gi, "$1`@$2`")
    .trim();
}

function buildFallbackIssueUrl(
  repo: string,
  category: FeedbackCategory,
  title: string,
  description: string,
): string {
  const labels = category === "bug" ? "bug,user-reported" : "enhancement,user-reported";
  const prefix = category === "bug" ? "[Bug] " : "[Feature] ";
  const safeTitle = (prefix + title).slice(0, 120);
  const safeBody = description.slice(0, 1400);
  const url = `https://github.com/${repo}/issues/new?labels=${encodeURIComponent(labels)}&title=${encodeURIComponent(safeTitle)}&body=${encodeURIComponent(safeBody)}`;
  return url.slice(0, 3500);
}

export async function signStandardWebhook(
  secret: string,
  msgId: string,
  timestamp: string,
  payload: string,
): Promise<string> {
  const b64 = secret.trim().replace(/^whsec_/, "");
  const raw = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(`${msgId}.${timestamp}.${payload}`),
  );
  let binary = "";
  for (const byte of new Uint8Array(sig)) {
    binary += String.fromCharCode(byte);
  }
  return `v1,${btoa(binary)}`;
}

async function incrementRateBucket(
  db: D1Database,
  key: string,
  expiresAt: number,
): Promise<number> {
  await db
    .prepare(
      `INSERT INTO rate_limits (bucket_key, count, expires_at)
       VALUES (?, 1, ?)
       ON CONFLICT(bucket_key) DO UPDATE SET count = count + 1`,
    )
    .bind(key, expiresAt)
    .run();
  const row = await db
    .prepare(`SELECT count FROM rate_limits WHERE bucket_key = ?`)
    .bind(key)
    .first<{ count: number }>();
  return row?.count ?? 1;
}

function sanitizeClientMeta(raw: unknown): FeedbackClientMeta | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const out: FeedbackClientMeta = {};
  if (typeof obj.osFamily === "string" && ALLOWED_OS.has(obj.osFamily as OsFamily)) {
    out.osFamily = obj.osFamily as OsFamily;
  }
  if (
    typeof obj.browserFamily === "string" &&
    ALLOWED_BROWSER.has(obj.browserFamily as BrowserFamily)
  ) {
    out.browserFamily = obj.browserFamily as BrowserFamily;
  }
  if (typeof obj.profile === "string" && ALLOWED_PROFILES.has(obj.profile as ProtocolProfile)) {
    out.profile = obj.profile as ProtocolProfile;
  }
  if (typeof obj.verdict === "string" && ALLOWED_VERDICTS.has(obj.verdict)) {
    out.verdict = obj.verdict as FeedbackClientMeta["verdict"];
  }
  if (typeof obj.overallScore === "number" && Number.isFinite(obj.overallScore)) {
    out.overallScore = Math.max(0, Math.min(100, Math.round(obj.overallScore)));
  }
  return Object.keys(out).length > 0 ? out : null;
}

export async function handleFeedback(
  request: Request,
  env: WorkerEnv,
  ctx?: ExecutionContext,
  verifyTurnstile: TurnstileVerifier = verifyTurnstileToken,
  fetchImpl: typeof fetch = fetch,
): Promise<Response> {
  const { country, colo } = extractCfGeo(request);
  const track = (outcome: string) => {
    const p = recordTelemetryEvent(env.DB, {
      eventType: "feedback_submit",
      outcome,
      country,
      colo,
    });
    if (ctx) ctx.waitUntil(p);
    else void p;
  };

  if (!isAllowedOrigin(request, env)) {
    track("origin_forbidden");
    return jsonResponse(
      {
        ok: false,
        reason: "origin_forbidden",
        message: "Feedback must be submitted directly from the W365 Connection Analyzer web app.",
      } satisfies FeedbackResponse,
      403,
    );
  }

  if (!hasJsonContentType(request)) {
    return jsonResponse(
      { ok: false, reason: "invalid_request", message: "Content-Type must be application/json." } satisfies FeedbackResponse,
      415,
    );
  }

  const bodyRes = await readRequestTextBounded(
    request,
    MAX_FEEDBACK_BYTES,
    "Submission payload is too large.",
  );
  if (!bodyRes.ok) {
    return jsonResponse(
      { ok: false, reason: "invalid_request", message: bodyRes.error } satisfies FeedbackResponse,
      bodyRes.status,
    );
  }
  const rawText = bodyRes.text;

  let body: Partial<FeedbackRequest>;
  try {
    body = JSON.parse(rawText) as Partial<FeedbackRequest>;
  } catch {
    return jsonResponse(
      { ok: false, reason: "invalid_request", message: "Invalid JSON body." } satisfies FeedbackResponse,
      400,
    );
  }

  // Honeypot field must remain empty
  if (typeof body.website === "string" && body.website.trim().length > 0) {
    track("blocked_honeypot");
    return jsonResponse(
      { ok: false, reason: "honeypot_triggered", message: "Submission rejected." } satisfies FeedbackResponse,
      400,
    );
  }

  const repo =
    typeof env.GITHUB_REPO === "string" && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(env.GITHUB_REPO)
      ? env.GITHUB_REPO
      : DEFAULT_REPO;

  const category: FeedbackCategory | null =
    body.category === "bug" || body.category === "feature" ? body.category : null;
  const title =
    typeof body.title === "string"
      ? body.title.replace(/[\r\n\t]+/g, " ").replace(/\s+/g, " ").trim()
      : "";
  const description = typeof body.description === "string" ? body.description.trim() : "";
  const contact =
    typeof body.contact === "string"
      ? body.contact
          .replace(/[\r\n\t<>[\]()]/g, " ")
          .replace(/https?:\/\/\S+/gi, "")
          .trim()
          .slice(0, 80)
      : "";

  if (!category) {
    return jsonResponse(
      { ok: false, reason: "invalid_request", message: "Select Bug Report or Feature Request." } satisfies FeedbackResponse,
      400,
    );
  }
  if (title.length < 6 || title.length > 120) {
    return jsonResponse(
      { ok: false, reason: "invalid_request", message: "Title must be between 6 and 120 characters." } satisfies FeedbackResponse,
      400,
    );
  }
  if (description.length < 15 || description.length > 2500) {
    return jsonResponse(
      { ok: false, reason: "invalid_request", message: "Description must be between 15 and 2,500 characters." } satisfies FeedbackResponse,
      400,
    );
  }

  const attachDiagnostics = body.attachDiagnostics === true;
  const rawSummary =
    attachDiagnostics && typeof body.attachedSummary === "string"
      ? body.attachedSummary.trim().slice(0, 6000)
      : "";
  const safeSummary = rawSummary ? sanitizeGitHubMarkdown(scrubSensitiveText(rawSummary)) : "";
  const clientMeta = sanitizeClientMeta(body.clientMeta);
  const safeTitle = sanitizeGitHubMarkdown(title).slice(0, 120);
  const safeDescription = sanitizeGitHubMarkdown(scrubSensitiveText(description)).slice(0, 2500);
  const safeContact = contact ? sanitizeGitHubMarkdown(scrubSensitiveText(contact)).slice(0, 80) : "";

  const fallbackUrl = buildFallbackIssueUrl(repo, category, safeTitle, safeDescription);
  const turnstileToken = typeof body.turnstileToken === "string" ? body.turnstileToken.trim() : "";
  const remoteIp = request.headers.get("CF-Connecting-IP");
  const secretKey = env.TURNSTILE_SECRET_KEY ?? "";
  const expectedHostname = extractExpectedHostname(env.APP_ORIGIN);

  const turnstileOk = await verifyTurnstile(
    turnstileToken,
    secretKey,
    remoteIp,
    expectedHostname,
    "feedback_submit",
  );
  if (!turnstileOk) {
    track("turnstile_failed");
    return jsonResponse(
      {
        ok: false,
        reason: "turnstile_failed",
        message: "Automated verification check did not pass. Try again or submit directly on GitHub.",
        fallbackUrl,
      } satisfies FeedbackResponse,
      403,
    );
  }

  const now = new Date();
  const nowSec = Math.floor(now.getTime() / 1000);
  const dayKey = now.toISOString().slice(0, 10);
  const hourBucket = now.toISOString().slice(0, 13);
  const salt = env.IP_HASH_SALT ?? "w365check-default-salt";
  const rateIp = normalizeRateLimitIp(remoteIp);
  const ipHash = await sha256Hex(`${salt}:${dayKey}:${rateIp}`);
  const shortIp = ipHash.slice(0, 24);

  const hourCount = await incrementRateBucket(env.DB, `fb_hr:${hourBucket}:${shortIp}`, nowSec + 3700);
  if (hourCount > FEEDBACK_RATE_HOUR) {
    track("rate_limited");
    return jsonResponse(
      {
        ok: false,
        reason: "rate_limited",
        message: "Hourly report limit reached for this network. You can submit directly on GitHub below.",
        fallbackUrl,
      } satisfies FeedbackResponse,
      429,
    );
  }

  const dayCount = await incrementRateBucket(env.DB, `fb_day:${dayKey}:${shortIp}`, nowSec + 86_500);
  if (dayCount > FEEDBACK_RATE_DAY) {
    track("rate_limited");
    return jsonResponse(
      {
        ok: false,
        reason: "rate_limited",
        message: "Daily report limit reached for this network. You can submit directly on GitHub below.",
        fallbackUrl,
      } satisfies FeedbackResponse,
      429,
    );
  }

  const contentHash = await sha256Hex(`${category}:${title.toLowerCase()}:${description.toLowerCase()}`);
  const dup = await env.DB.prepare(
    `SELECT github_issue_number, github_issue_url, created_at
     FROM feedback_reports
     WHERE content_hash = ? AND created_at > ? AND github_issue_url IS NOT NULL
     ORDER BY created_at DESC
     LIMIT 1`,
  )
    .bind(contentHash, nowSec - DEDUP_WINDOW_SECONDS)
    .first<{ github_issue_number: number | null; github_issue_url: string | null; created_at: number }>();

  if (dup && dup.github_issue_url) {
    track("duplicate");
    return jsonResponse(
      {
        ok: true,
        duplicate: true,
        issueNumber: dup.github_issue_number ?? undefined,
        issueUrl: dup.github_issue_url,
        message: "This report was already submitted moments ago.",
      } satisfies FeedbackResponse,
      200,
    );
  }

  const ghToken = (env.GITHUB_ISSUES_TOKEN ?? "").trim();
  if (!ghToken) {
    track("token_missing");
    return jsonResponse(
      {
        ok: false,
        reason: "github_unconfigured",
        message:
          "Direct GitHub submission is temporarily unavailable. Click below to open a pre-filled GitHub issue instead.",
        fallbackUrl,
      } satisfies FeedbackResponse,
      503,
    );
  }

  const issueLabels =
    category === "bug"
      ? ["user-reported", "bug", "triage"]
      : ["user-reported", "enhancement", "triage"];
  const issueTitle = `${category === "bug" ? "[Bug]" : "[Feature]"} ${safeTitle}`;

  const metaLines = [
    `- **Category**: \`${category}\``,
    `- **Source**: \`w365check.tylermiranda.com\``,
  ];
  if (safeContact) metaLines.push(`- **Contact / Handle**: ${safeContact}`);
  if (clientMeta) {
    const bits: string[] = [];
    if (clientMeta.osFamily) bits.push(`os=${clientMeta.osFamily}`);
    if (clientMeta.browserFamily) bits.push(`browser=${clientMeta.browserFamily}`);
    if (clientMeta.profile) bits.push(`profile=${clientMeta.profile}`);
    if (clientMeta.verdict) bits.push(`verdict=${clientMeta.verdict}`);
    if (typeof clientMeta.overallScore === "number") bits.push(`score=${clientMeta.overallScore}/100`);
    if (bits.length > 0) metaLines.push(`- **Client Context**: \`${bits.join(", ")}\``);
  }

  const bodySections = [
    "> **Untrusted Public Submission** — Submitted via in-app feedback form. Triage and verify before making changes.",
    "",
    ...metaLines,
    "",
    "### Description",
    safeDescription,
  ];

  if (safeSummary) {
    bodySections.push(
      "",
      "<details>",
      "<summary>Attached Redacted Diagnostic Summary</summary>",
      "",
      "```markdown",
      safeSummary,
      "```",
      "",
      "</details>",
    );
  }

  const issueBody = bodySections.join("\n");

  let ghIssueNumber: number;
  let ghIssueUrl: string;
  try {
    const ghResp = await fetchImpl(`https://api.github.com/repos/${repo}/issues`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${ghToken}`,
        Accept: "application/vnd.github+json",
        "User-Agent": "w365check-worker/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        title: issueTitle,
        body: issueBody,
        labels: issueLabels,
      }),
    });

    if (!ghResp.ok) {
      track("github_error");
      return jsonResponse(
        {
          ok: false,
          reason: "github_error",
          message:
            "GitHub could not accept this issue right now. Click below to open a pre-filled GitHub issue instead.",
          fallbackUrl,
        } satisfies FeedbackResponse,
        502,
      );
    }

    const ghData = (await ghResp.json()) as { number?: number; html_url?: string };
    if (typeof ghData.number !== "number" || typeof ghData.html_url !== "string") {
      throw new Error("Malformed GitHub response");
    }
    ghIssueNumber = ghData.number;
    ghIssueUrl = ghData.html_url;
  } catch {
    track("github_error");
    return jsonResponse(
      {
        ok: false,
        reason: "github_error",
        message:
          "Could not reach GitHub right now. Click below to open a pre-filled GitHub issue instead.",
        fallbackUrl,
      } satisfies FeedbackResponse,
      502,
    );
  }

  const webhookUrl = (env.OPENBOT_WEBHOOK_URL ?? "").trim();
  const webhookSecret = (env.OPENBOT_WEBHOOK_SECRET ?? "").trim();
  const initialWebhookStatus = webhookUrl ? "pending" : "github_created";
  const insertRes = await env.DB.prepare(
    `INSERT INTO feedback_reports (created_at, category, content_hash, github_issue_number, github_issue_url, webhook_status)
     VALUES (?, ?, ?, ?, ?, ?)`,
  )
    .bind(nowSec, category, contentHash, ghIssueNumber, ghIssueUrl, initialWebhookStatus)
    .run();

  const reportRowId =
    typeof insertRes.meta?.last_row_id === "number" ? insertRes.meta.last_row_id : null;

  if (webhookUrl) {
    const updateWebhookStatus = async (status: string) => {
      if (reportRowId === null) return;
      try {
        await env.DB.prepare(`UPDATE feedback_reports SET webhook_status = ? WHERE id = ?`)
          .bind(status, reportRowId)
          .run();
      } catch {
        // Ignore non-fatal D1 status update failures inside waitUntil
      }
    };

    const notifyWebhook = async () => {
      try {
        const nowIso = new Date().toISOString();
        const eventData = {
          event: "w365check.issue_reported",
          repo,
          issue_number: ghIssueNumber,
          issue_url: ghIssueUrl,
          category,
          labels: issueLabels,
          title: issueTitle,
        };
        const payload = JSON.stringify({
          type: "w365check.issue_reported",
          occurredAt: nowIso,
          timestamp: nowIso,
          data: eventData,
          ...eventData,
        });
        const msgId = `msg_${crypto.randomUUID()}`;
        const ts = Math.floor(Date.now() / 1000).toString();
        const headers: Record<string, string> = { "Content-Type": "application/json" };
        if (webhookSecret) {
          headers["webhook-id"] = msgId;
          headers["webhook-timestamp"] = ts;
          headers["webhook-signature"] = await signStandardWebhook(
            webhookSecret,
            msgId,
            ts,
            payload,
          );
        }

        let lastStatus: number | null = null;
        for (let attempt = 0; attempt < 2; attempt++) {
          try {
            const whResp = await fetchImpl(webhookUrl, {
              method: "POST",
              headers,
              body: payload,
            });
            if (whResp.ok) {
              await updateWebhookStatus("github_and_openbot_notified");
              return;
            }
            lastStatus = whResp.status;
            // Only retry transient server or rate-limit responses; keep same webhook-id for idempotency
            if (whResp.status < 500 && whResp.status !== 429) {
              break;
            }
          } catch {
            lastStatus = null;
          }
        }

        await updateWebhookStatus(
          lastStatus !== null ? `webhook_http_${lastStatus}` : "webhook_error",
        );
      } catch {
        await updateWebhookStatus("webhook_error");
      }
    };
    if (ctx) ctx.waitUntil(notifyWebhook());
    else void notifyWebhook();
  }

  track("ok");

  return jsonResponse(
    {
      ok: true,
      issueNumber: ghIssueNumber,
      issueUrl: ghIssueUrl,
    } satisfies FeedbackResponse,
    201,
  );
}

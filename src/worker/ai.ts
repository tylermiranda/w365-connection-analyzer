import type { AiAnalyzeRequest, AiAnalyzeResponse, AiMode } from "../shared/types";
import { jsonResponse, type WorkerEnv } from "./edge";
import { sha256Hex } from "./sessions";

export const WORKERS_AI_MODEL = "@cf/meta/llama-3.1-8b-instruct-fp8-fast";
// Official Cloudflare Workers AI pricing rates verified 2026-12-21:
// 4,119 neurons per 1M input tokens | 34,868 neurons per 1M output tokens
export const INPUT_NEURONS_PER_M = 4119;
export const OUTPUT_NEURONS_PER_M = 34868;
export const MAX_OUTPUT_TOKENS = 650;
const MAX_SUMMARY_CHARS = 8000;
const MAX_QUESTION_CHARS = 400;

export interface TurnstileVerifier {
  (token: string, secret: string, remoteIp: string | null, expectedHostname: string | null): Promise<boolean>;
}

const CLOUDFLARE_DUMMY_SECRET = "1x0000000000000000000000000000000AA";

export async function defaultTurnstileVerify(
  token: string,
  secret: string,
  remoteIp: string | null,
  expectedHostname: string | null,
): Promise<boolean> {
  if (!token || !secret) return false;
  const form = new FormData();
  form.append("secret", secret);
  form.append("response", token);
  if (remoteIp) form.append("remoteip", remoteIp);

  const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    body: form,
  });
  if (!res.ok) return false;
  const data = (await res.json()) as { success?: boolean; hostname?: string };
  if (data.success !== true) return false;

  // Bind verified Turnstile token to our expected production hostname (skip only for CF official dummy test secret)
  if (expectedHostname && secret !== CLOUDFLARE_DUMMY_SECRET && data.hostname) {
    const actual = data.hostname.toLowerCase();
    const expected = expectedHostname.toLowerCase();
    if (actual !== expected && !actual.endsWith(".workers.dev")) {
      return false;
    }
  }
  return true;
}

export function estimateNeurons(inputTokens: number, outputTokens: number): number {
  const inputNeurons = (inputTokens / 1_000_000) * INPUT_NEURONS_PER_M;
  const outputNeurons = (outputTokens / 1_000_000) * OUTPUT_NEURONS_PER_M;
  return Math.max(1, Math.ceil(inputNeurons + outputNeurons));
}

export function estimateTokensFromText(text: string): number {
  return Math.ceil(text.length / 4);
}

export function buildFallbackPrompt(mode: AiMode, scanSummary: string, question?: string): string {
  const header =
    mode === "ticket"
      ? "Draft a concise IT helpdesk / firewall change request ticket based on this Windows 365 & Citrix Gateway scan:"
      : mode === "qa"
        ? `Answer this question using only the diagnostic scan below: "${question ?? ""}"`
        : "Summarize the root cause and ordered fix steps from this Windows 365 & Citrix Gateway connectivity scan:";
  return `${header}\n\n${scanSummary}`;
}

function buildSystemPrompt(mode: AiMode): string {
  const base =
    "You are a senior Windows 365 and Citrix Gateway (Rendezvous v2, EDT UDP 443, HDX Direct) network diagnostics engineer. " +
    "Use plain, direct English with zero hype, zero emojis, and zero em dashes. Never invent metrics, IPs, or findings not present in the scan.";

  if (mode === "ticket") {
    return (
      base +
      " Output a concise, copy-ready IT Helpdesk / Firewall Change Request ticket with sections: Subject, Impact Summary, Verified Findings, Required Firewall/SWG Bypasses (exact FQDNs and TCP/UDP ports), and Next Diagnostic Step."
    );
  }
  if (mode === "qa") {
    return (
      base +
      " Answer the user's specific question directly in 3 to 6 short bullets grounded strictly in the provided scan data. State clearly if a deeper local script check is needed."
    );
  }
  return (
    base +
    " Provide a concise Root-Cause Summary: 1-sentence overall verdict, followed by 3 to 5 prioritized bullets explaining what works, what is degraded or blocked (distinguishing Windows 365 Direct Stream vs Citrix EDT/HDX Direct), and the exact next fix."
  );
}

function utcDayKey(now = new Date()): string {
  return now.toISOString().slice(0, 10);
}

function utcHourBucket(now = new Date()): string {
  return now.toISOString().slice(0, 13);
}

export async function handleAnalyze(
  request: Request,
  env: WorkerEnv,
  verifyTurnstile: TurnstileVerifier = defaultTurnstileVerify,
): Promise<Response> {
  let body: AiAnalyzeRequest;
  try {
    body = (await request.json()) as AiAnalyzeRequest;
  } catch {
    return jsonResponse({ ok: false, reason: "invalid_request", message: "Invalid JSON body." }, 400);
  }

  const mode: AiMode =
    body.mode === "summary" || body.mode === "qa" || body.mode === "ticket" ? body.mode : "summary";
  const scanSummary = typeof body.scanSummary === "string" ? body.scanSummary.trim() : "";
  const question = typeof body.question === "string" ? body.question.trim().slice(0, MAX_QUESTION_CHARS) : "";
  const turnstileToken = typeof body.turnstileToken === "string" ? body.turnstileToken.trim() : "";

  if (!scanSummary || scanSummary.length > MAX_SUMMARY_CHARS) {
    return jsonResponse(
      {
        ok: false,
        reason: "invalid_request",
        message: "Scan summary is required and must be under 8,000 characters.",
      } satisfies AiAnalyzeResponse,
      400,
    );
  }

  if (mode === "qa" && !question) {
    return jsonResponse(
      {
        ok: false,
        reason: "invalid_request",
        message: "Enter a question about your scan results.",
      } satisfies AiAnalyzeResponse,
      400,
    );
  }

  const fallbackPrompt = buildFallbackPrompt(mode, scanSummary, question);
  const remoteIp = request.headers.get("CF-Connecting-IP");
  const secretKey = env.TURNSTILE_SECRET_KEY ?? "";
  let expectedHostname: string | null = null;
  if (env.APP_ORIGIN) {
    try {
      expectedHostname = new URL(env.APP_ORIGIN).hostname;
    } catch {
      expectedHostname = null;
    }
  }

  const turnstileOk = await verifyTurnstile(turnstileToken, secretKey, remoteIp, expectedHostname);
  if (!turnstileOk) {
    return jsonResponse(
      {
        ok: false,
        reason: "turnstile_failed",
        message: "Automated verification check did not pass. Retry or copy the prompt below.",
        fallbackPrompt,
      } satisfies AiAnalyzeResponse,
      403,
    );
  }

  // Per-IP-hash hourly rate limit (zero raw IP stored)
  const rateLimitPerHour = Math.max(
    1,
    Number.parseInt(env.AI_RATE_LIMIT_PER_HOUR ?? "20", 10) || 20,
  );
  const nowSec = Math.floor(Date.now() / 1000);
  const dayKey = utcDayKey();
  const hourBucket = utcHourBucket();
  const salt = env.IP_HASH_SALT ?? "w365check-default-salt";
  const ipHash = await sha256Hex(`${salt}:${dayKey}:${remoteIp ?? "local"}`);
  const rateKey = `ai:${hourBucket}:${ipHash.slice(0, 24)}`;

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

  if ((rateRow?.count ?? 0) > rateLimitPerHour) {
    return jsonResponse(
      {
        ok: false,
        reason: "rate_limited",
        message: "Hourly analysis limit reached for this network. Copy the prompt below or try again shortly.",
        fallbackPrompt,
      } satisfies AiAnalyzeResponse,
      429,
    );
  }

  // Atomic global daily neuron budget reservation BEFORE invoking Workers AI
  const dailyCap = Math.max(
    100,
    Number.parseInt(env.AI_DAILY_NEURON_CAP ?? "8000", 10) || 8000,
  );

  const systemPrompt = buildSystemPrompt(mode);
  const userMessage =
    mode === "qa"
      ? `Scan summary:\n${scanSummary}\n\nQuestion: ${question}`
      : `Scan summary:\n${scanSummary}`;

  const estimatedInputTokens = estimateTokensFromText(systemPrompt + userMessage) + 60;
  const reservedNeurons = estimateNeurons(estimatedInputTokens, MAX_OUTPUT_TOKENS);

  await env.DB.prepare(
    `INSERT INTO ai_daily_usage (day_utc, neurons_used, requests_count, updated_at)
     VALUES (?, 0, 0, ?)
     ON CONFLICT(day_utc) DO NOTHING`,
  )
    .bind(dayKey, nowSec)
    .run();

  const reserveResult = await env.DB.prepare(
    `UPDATE ai_daily_usage
     SET neurons_used = neurons_used + ?,
         requests_count = requests_count + 1,
         updated_at = ?
     WHERE day_utc = ? AND (neurons_used + ?) <= ?`,
  )
    .bind(reservedNeurons, nowSec, dayKey, reservedNeurons, dailyCap)
    .run();

  if ((reserveResult.meta?.changes ?? 0) === 0) {
    return jsonResponse(
      {
        ok: false,
        reason: "daily_budget_exhausted",
        message:
          "Today's free Cloudflare Workers AI allowance has been reached. Your instant rule-based report is complete, and you can copy the prompt below into any assistant.",
        budgetRemainingPct: 0,
        fallbackPrompt,
      } satisfies AiAnalyzeResponse,
      429,
    );
  }

  try {
    const aiResult = (await env.AI.run(WORKERS_AI_MODEL as keyof AiModels, {
      messages: [
        { role: "system", content: systemPrompt },
        { role: "user", content: userMessage },
      ],
      max_tokens: MAX_OUTPUT_TOKENS,
      temperature: 0.2,
    })) as { response?: string; usage?: { prompt_tokens?: number; completion_tokens?: number } };

    const content = typeof aiResult?.response === "string" ? aiResult.response.trim() : "";
    if (!content) {
      throw new Error("Empty model response");
    }

    const actualInputTokens = aiResult.usage?.prompt_tokens ?? estimatedInputTokens;
    const actualOutputTokens =
      aiResult.usage?.completion_tokens ?? estimateTokensFromText(content);
    const actualNeurons = estimateNeurons(actualInputTokens, actualOutputTokens);
    const refund = Math.max(0, reservedNeurons - actualNeurons);

    if (refund > 0) {
      await env.DB.prepare(
        `UPDATE ai_daily_usage
         SET neurons_used = MAX(0, neurons_used - ?), updated_at = ?
         WHERE day_utc = ?`,
      )
        .bind(refund, nowSec, dayKey)
        .run();
    }

    const usageRow = await env.DB.prepare(
      `SELECT neurons_used FROM ai_daily_usage WHERE day_utc = ?`,
    )
      .bind(dayKey)
      .first<{ neurons_used: number }>();

    const used = usageRow?.neurons_used ?? reservedNeurons;
    const remainingPct = Math.max(0, Math.round(((dailyCap - used) / dailyCap) * 100));

    return jsonResponse(
      {
        ok: true,
        model: WORKERS_AI_MODEL,
        content,
        neuronsEstimated: actualNeurons,
        budgetRemainingPct: remainingPct,
      } satisfies AiAnalyzeResponse,
      200,
    );
  } catch {
    // Refund reserved neurons on upstream error so failed calls do not waste daily quota
    await env.DB.prepare(
      `UPDATE ai_daily_usage
       SET neurons_used = MAX(0, neurons_used - ?), updated_at = ?
       WHERE day_utc = ?`,
    )
      .bind(reservedNeurons, nowSec, dayKey)
      .run();

    return jsonResponse(
      {
        ok: false,
        reason: "ai_unavailable",
        message: "Workers AI is temporarily unavailable. Use the copyable prompt below or retry in a moment.",
        fallbackPrompt,
      } satisfies AiAnalyzeResponse,
      503,
    );
  }
}

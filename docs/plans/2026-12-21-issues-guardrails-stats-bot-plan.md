# Execution Plan: GitHub Issues, AI Abuse Guardrails, Anonymous Statistics & Specialized OpenBot Desk

> **Target**: `https://w365check.tylermiranda.com` (`tylermiranda/w365-connection-analyzer`) + Tower OpenBot (`openbot-openbot-1`)
> **Approved**: 2026-12-21

## Decisions
1. **Top-right GitHub link**: Points directly to `https://github.com/tylermiranda/w365-connection-analyzer`.
2. **Report Issue / Suggest Feature**: In-app `<dialog>` modal -> `POST /api/feedback` creates GitHub issues directly via repo-scoped fine-grained PAT (`GITHUB_ISSUES_TOKEN`), protected by Turnstile (`action: "feedback_submit"`), honeypot, rate limits, 10-min dedup, `@mention`/injection sanitization, opt-in redacted scan summary, optional Standard Webhooks OpenBot ping, and pre-filled GitHub new-issue URL fallback.
3. **AI Guardrails**: Structured `AiScanSnapshot` (replaces free-text `scanSummary`) with server-side prompt rendering, `qa` 220-char cap + deterministic injection/off-topic pre-filter + XML delimiters + 450-token cap, strict `Origin` + Turnstile `action: "ai_analyze"` (no `.workers.dev` bypass), 8s cooldown + 6/hr + 12/day per-IP-hash limits + 2,000/hr global burst breaker + 8,000/day global cap, 15-min D1 dedup cache, and telemetry.
4. **Anonymous Statistics**: Zero-PII D1 telemetry (`telemetry_events`, `check_daily_stats`, 90-day retention), `POST /api/telemetry`, Bearer-protected `GET /api/stats`, protected `/stats` admin dashboard, transparent Privacy modal disclosure, and OpenBot access.
5. **Specialized OpenBot Desk (`W365 Issues`)**: Triage + PR-only default (auto-push/merge ONLY when `tylermiranda` applies `auto-fix`), replies on GitHub, verifies deploys & closes issues, 512x512 emerald mascot avatar, 3 baseline essential memories, 15-min zero-token `check_script` routine + weekly Monday `/api/stats` digest routine.

## Phases
- **Phase 1**: D1 migration `0002_telemetry_feedback_guardrails.sql`, `wrangler.jsonc` SPA routing & caps, shared types, `turnstile.ts`, `edge.ts` helpers, `sessions.ts` purge, top-right GitHub link.
- **Phase 2**: Hardened `src/worker/ai.ts`, client `AiScanSnapshot` builder, Turnstile action support, `ai-panel.ts` char counter & cache/block UX.
- **Phase 3**: `src/worker/feedback.ts` (`POST /api/feedback`), `src/client/ui/feedback-modal.ts`, topbar/footer buttons.
- **Phase 4**: `src/worker/telemetry.ts` (`POST /api/telemetry`, `GET /api/stats`), server-side & client telemetry hooks, `src/client/ui/stats-page.ts` (`/stats`), Privacy modal update.
- **Phase 5**: GitHub labels, `W365 Issues` OpenBot desk + avatar + `.env.w365-issues` + hardened `AGENTS.md`/`CLAUDE.md` + `check_w365_issues.py` + 2 routines on Tower.
- **Phase 6**: Full Vitest test expansion, local D1/typecheck/build verification, Worker secrets (`STATS_ADMIN_TOKEN`, optional `GITHUB_ISSUES_TOKEN`), push + deploy watch + live smoke verification, board & journal wrap-up.

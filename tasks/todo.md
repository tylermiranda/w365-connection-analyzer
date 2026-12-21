# Todo: Switch W365 Issues OpenBot Desk from 15m Polling to Event-Driven Webhook

- [x] Phase 1: Harden OpenBot webhook delivery in `src/worker/feedback.ts` (trim secrets/URL, 1x transient retry on 5xx/429/network error, explicit failure `webhook_status` in D1, support both token-in-URL and Standard Webhooks HMAC routes) and add unit tests in `tests/worker.test.ts`
- [x] Phase 2: Rebase onto `origin/main` (`8204c31`) and verify `npm run typecheck`, `npm test` (73/73), and `npm run build`
- [x] Phase 3: Update Tower `W365 Issues` desk (`AGENTS.md`, `CLAUDE.md`, `routine-w365-github-issues-triage` activated with `check_script=NULL` + webhook-aware instruction, `routine-w365-weekly-stats-digest` updated to Cloudflare Access Service Token headers, repo fast-forwarded)
- [x] Phase 4: Upload encrypted `OPENBOT_WEBHOOK_URL` secret to `w365check` Cloudflare Worker and push/deploy to `w365check.tylermiranda.com`
- [ ] Phase 5: Verify GitHub Actions deploy, `/api/health`, and live OpenBot webhook receipt (`status: started`)

## Review
- **Auth Model Verified**: OpenBot's new webhook route (`18fb9d24-6431-41c0-837e-1b9a695fb27f`) uses a capability token embedded in the URL (`OPENBOT_WEBHOOK_URL`, stored as an encrypted Cloudflare Worker secret) with `Content-Type: application/json` only (adding unsigned `webhook-id` / `X-OpenBot-Delivery-Id` triggers HTTP 401 HMAC mode).
- **Tests**: `npm run typecheck`, `npm test` (73/73 across 4 files), and `npm run build` all green.

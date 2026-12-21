# Todo: Move `/stats` Behind Cloudflare Access & Remove Token Password

- [x] Phase 1: Add WebCrypto RS256 Cloudflare Access JWT verification (`src/worker/access.ts`), update `WorkerEnv` (`src/worker/edge.ts`) and `handleStats` (`src/worker/telemetry.ts`)
- [x] Phase 2: Remove token password gate & `sessionStorage` unlock form from `src/client/ui/stats-page.ts`, add `/stats/` route support in `src/client/main.ts`, add `no-store`/`noindex` headers in `public/_headers`, update `.dev.vars.example`
- [x] Phase 3: Expand `tests/worker.test.ts` with real WebCrypto RS256 JWT tests (user + service token, JWKS key rotation, invalid claims/signature, fail-closed 503, strict localhost dev bypass) and verify `typecheck`, `test`, and `build`
- [x] Phase 4: Provision Cloudflare Access self-hosted app `W365 Check Stats` (`w365check.tylermiranda.com/stats` + `w365check.tylermiranda.com/api/stats`) with `Allow Tyler` + `Allow OpenBot Service Token` policies; upload `CF_ACCESS_TEAM_DOMAIN` and `CF_ACCESS_AUD` as Worker secrets
- [x] Phase 5: Deploy `w365check` Worker + Static Assets and delete legacy `STATS_ADMIN_TOKEN` secret
- [x] Phase 6: Update Tower `W365 Issues` desk (`.env.w365-issues`, `AGENTS.md`, `CLAUDE.md`) and verify live unauth redirects (`302`), public routes (`200`), and service-token `/api/stats` (`200`)

## Review
- **Automated checks**: `npm run typecheck`, `npm test` (3 files, 51 tests passed), `npm run build` all green. Zero `STATS_ADMIN_TOKEN` references left in `src/`, `tests/`, or `.dev.vars.example`.
- **Cloudflare Access App**: `W365 Check Stats` (`7933c07b-a0b3-4e4d-9cd0-31d482aa18fa`), destinations `w365check.tylermiranda.com/stats` & `w365check.tylermiranda.com/api/stats`, policies `Allow Tyler` (`tyler.miranda@gmail.com`) and `Allow OpenBot Service Token` (`e16b1a92-200a-42f4-a0c8-d1112361e723`).
- **Live deploy**: Worker `w365check` version `3e8e878b-935b-41fc-8cb6-8034623c4923`; secrets `CF_ACCESS_TEAM_DOMAIN` and `CF_ACCESS_AUD` active; `STATS_ADMIN_TOKEN` deleted.
- **Live smoke verification**:
  - `GET https://w365check.tylermiranda.com/stats` (unauth) -> `302` to `miranda.cloudflareaccess.com`
  - `GET https://w365check.tylermiranda.com/api/stats?days=7` (unauth) -> `302` to `miranda.cloudflareaccess.com`
  - `GET /`, `/api/health`, `/scripts/w365check.ps1` -> `200`
  - `GET https://w365check.tylermiranda.com/api/stats?days=7` with Tower `CF-Access-Client-Id` + `CF-Access-Client-Secret` -> `200` valid JSON
- **Follow-up note**: Update OpenBot routine `w365-weekly-stats-digest` instruction via OpenBot UI/tool (`openbot.update_routine`) to swap its step 2 curl snippet from `Bearer $STATS_ADMIN_TOKEN` to `CF-Access-Client-Id` / `CF-Access-Client-Secret` (desk `AGENTS.md`/`CLAUDE.md` and `.env.w365-issues` are already updated).

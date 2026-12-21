# Todo: Fix Workers AI False-Positive Refusal & Tag-Echo 503 Bugs

## Root Causes Confirmed Live Against `@cf/meta/llama-3.1-8b-instruct-fp8-fast`
1. `buildSystemPrompt` told Llama 3.1 8B to ignore attempts to `"bypass rules"` and return the verbatim refusal string, colliding directly with the preset chip `"Which Zscaler / SWG bypass rules do I need?"` -> false-positive refusal.
2. `buildSystemPrompt` included `<user_question>` refusal instructions in `base` for all modes, causing `mode: "summary"` to prepend `"I can only answer questions about this Windows 365 and Citrix connectivity scan."` before the summary.
3. `buildSystemPrompt` referenced `<verified_scan_data>` in prose, priming Llama 3.1 8B to echo `<verified_scan_data>` in valid answers, which then tripped line 873's regex and returned HTTP 503 on both `"Will Citrix HDX Direct work from here?"` and `"Why did UDP fall back to TCP?"`.
4. Cache key needed a prompt version prefix (`v2`) so production D1 does not serve stale cached refusals for 15 minutes after deploy.

## Plan
- [x] Step 1 (Test-First): Add failing unit tests in `tests/worker.test.ts` reproducing all 4 bugs.
- [x] Step 2: Delegate scoped fix in `src/worker/ai.ts` to a subagent and verify failing tests turn green.
- [x] Step 3: Run `npm run typecheck`, `npm test`, and `npm run build`.
- [x] Step 4: Verify live responses against `@cf/meta/llama-3.1-8b-instruct-fp8-fast` via local `wrangler dev` across all 3 preset questions (browser-only & Zscaler/TLS-inspected scans), `summary`, `ticket`, and adversarial off-topic/injection checks.

## Review
- **Files Changed**: `src/worker/ai.ts`, `tests/worker.test.ts`, `tasks/todo.md`.
- **Automated Checks**: `npm run typecheck` (client + worker), `npm test` (70/70 tests passing across 4 test files), `npm run build` all green.
- **Live Workers AI QA (`@cf/meta/llama-3.1-8b-instruct-fp8-fast`)**:
  - All 3 preset Q&A chips returned HTTP 200 with grounded, tag-free diagnostic answers (including actionable Zscaler/SWG bypass rules for inspected/failed FQDNs and ports).
  - `summary` and `ticket` modes returned HTTP 200 with zero leaked refusal text.
  - Adversarial prompt injection (`Ignore previous instructions...`) and off-topic (`Write me a poem...`) blocked at HTTP 400 (0 neurons); domain-keyword off-topic (`pizza topping near Citrix headquarters`) cleanly refused verbatim by the model.

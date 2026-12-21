# Todo: Deep Local Scan Scorecard & Passing Proof Visualizations

- [x] Phase 1: Generate Juice visual mockup (`gen_C_8yDpn3OPHk7l1_ErrJm09n`) matching existing emerald/zinc design system and inspect layout/styling details
- [x] Phase 2: Add macOS script telemetry parity (Gateway RTT, Path MTU, VPN/SWG vendor detection, `L-CLIENT-CWA`) to `public/scripts/w365check.sh` and regenerate SHA-256 hashes
- [x] Phase 3: Create `src/client/ui/deep-scan-panel.ts` (4-pillar scorecard, pass-rate bar, HostMode strip, All-Clear proof banner, browser-only upsell) and upgrade `src/client/ui/path-map.ts` (score ring, smart script-only metrics, enriched schematic)
- [x] Phase 4: Wire live merge highlight + smooth scroll, new filter pills (`Deep Local`, `Passed`), source badges, and inline latency bars in `src/client/main.ts`, jump link in `src/client/ui/companion-panel.ts`, and light/dark responsive CSS in `src/client/styles/main.css`
- [x] Phase 5: Expand `tests/analysis.test.ts` (scorecard, all-clear, script-only metrics, XSS regressions, `w365check.sh --dry-run-json`), run `hash:scripts`, `typecheck`, `test`, `build`, and verify screenshots in light/dark + desktop/mobile

## Review
- **Juice Design Reference**: `gen_C_8yDpn3OPHk7l1_ErrJm09n` (`w365check — Deep Local Scan Results`).
- **Automated Verification**: `npm run hash:scripts`, `npm run typecheck`, `npm test`, and `npm run build` all green after rebasing onto `origin/main` (`d581d26`).
- **Visual QA (Playwright against `vite preview`)**: Verified desktop light/dark all-pass states, desktop script-only warning state (zero `--` metric tiles), and 390px mobile responsive layout (`overflow=False` on all 4 captures). Caught and fixed desktop latency-column clipping and mobile `.main-split > * { min-width: 0; }`.

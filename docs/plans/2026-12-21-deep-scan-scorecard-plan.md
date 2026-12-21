# Execution Plan: Deep Local Scan Scorecard & Passing Proof Visualizations

> **Target**: `https://w365check.tylermiranda.com` (`tylermiranda/w365-connection-analyzer`, branch `tylermiranda/layout`)
> **Approved**: 2026-12-21

## Decisions
1. **Visualization Direction**: Deep Scan Scorecard + Passing Proof Cards below the Verdict & Schematic (pass-rate bar, 4 capability pillars: UDP Transport & NAT, TLS & Security Path, Local Machine & Network, Installed Clients & VDI Plugins), All-Clear proof banner when `priorityActions` is empty, live merge highlight + smooth scroll, and inline latency bars + source badges + `Deep Local`/`Passed` filter pills in the diagnostics table.
2. **Script-Only & macOS Parity**: Dynamically adapt top metrics strip on script-only runs so no cells show `--` (with inline CTA to run browser speed/edge check), and add read-only Gateway RTT, Path MTU, VPN/SWG vendor detection, and `L-CLIENT-CWA` parity to `public/scripts/w365check.sh` with auto-updated SHA-256 hashes.
3. **Visual Design Workflow**: Match existing emerald/zinc light & dark token system (`Plus Jakarta Sans` + `JetBrains Mono`) with a Juice visual mockup generated first.

## Phases
- **Phase 1**: Generate Juice visual mockup (`juice_914e4766`) and inspect layout/visual hierarchy.
- **Phase 2**: Add macOS Gateway RTT, Path MTU, VPN/SWG vendor detection, and `L-CLIENT-CWA` parity to `public/scripts/w365check.sh`, regenerate SHA-256 hashes, verify `--dry-run-json`.
- **Phase 3**: Implement `src/client/ui/deep-scan-panel.ts` and upgrade `src/client/ui/path-map.ts`.
- **Phase 4**: Wire live merge transitions, filters, source badges, and inline latency bars in `src/client/main.ts` and add light/dark responsive styles in `src/client/styles/main.css`.
- **Phase 5**: Expand `tests/analysis.test.ts` (including XSS & dry-run contract tests), run `hash:scripts`, `typecheck`, `test`, `build`, and run visual screenshot QA.

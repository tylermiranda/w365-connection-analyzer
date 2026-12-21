# Todo: Export Bundle (.zip with Human PDF + Verbose Agent JSON/Markdown)

- [x] Phase 1: Install dependencies (`jspdf`, `fflate`) and verify baseline `npm test` + `npm run typecheck`
- [x] Phase 2: Build verbose agent export generator (`src/client/export/agent-bundle.ts`) producing self-describing `agent-report.json` + `agent-report.md`, and teach `parseImportedScanJson` to seamlessly re-import `agent-report.json`
- [x] Phase 3: Build publication-grade client-side vector PDF generator (`src/client/export/pdf-report.ts`) covering every section of the page (verdict + score ring, transport schematic, live globe snapshot + PoP cards + fiber efficiency, VDI experience gauges, RTT sparkline, latency waterfall, deep scan scorecard + host strip, expanded priority findings, full endpoint diagnostics ledger, baseline comparison, AI assistant output)
- [x] Phase 4: Build lazy-loaded ZIP packager (`src/client/export/zip-bundle.ts`) combining `report.pdf`, `agent-report.json`, and `agent-report.md` into a timestamped `.zip`, plus add `captureSnapshot()` to `GlobeController`
- [x] Phase 5: Wire Export Report (.zip) buttons in Verdict band, Diagnostic Assistant & Exports rail, and All-Clear banner (`src/client/ui/path-map.ts`, `src/client/ui/ai-panel.ts`, `src/client/ui/deep-scan-panel.ts`, `src/client/main.ts`, `src/client/styles/main.css`), plus allow `"export_bundle"` outcome in `src/worker/telemetry.ts`
- [x] Phase 6: Add comprehensive unit tests (`tests/export-bundle.test.ts`), run `npm run typecheck`, `npm test`, `npm run build`, and visually inspect rendered PDF pages + live UI in light/dark mode

## Review
- **Client-side & Zero Initial Bundle Cost**: `jspdf` and `fflate` are dynamically imported on click (`dist/assets/zip-bundle-*.js`), keeping initial page load unchanged and keeping all report generation 100% client-side with zero server upload required.
- **Privacy & Redaction**: Respects the existing `Redact public IP & hostname` toggle (ON by default) across all three files in the ZIP (`report.pdf`, `agent-report.json`, `agent-report.md`), scrubbing public/LAN IPs, local & host device hostnames, proxy PAC URLs, and AI/priority free text.
- **Visual QA Verified**: Tested in Chrome (2x HiDPI, light & dark modes) with a live merged report; verified actual `.zip` download, extracted all 3 files, and rendered every page of `report.pdf` via Ghostscript (`150 DPI`) to catch and fix text truncation, MITM CA issuer prioritization, remediation callout padding, and orphaned section headings across page breaks.
- **Checks**: `npm run typecheck`, `npm test` (110/110 across 6 test files), and `npm run build` all pass cleanly.

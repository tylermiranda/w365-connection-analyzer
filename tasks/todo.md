# Todo: Post-Browser-Scan Deep Scan Prompt Modal

- [x] Phase 1: Create `src/client/ui/deep-scan-modal.ts` with gating/persistence helpers (`shouldOpenDeepScanPrompt`, `isDeepScanPromptSuppressed`, `markDeepScanPromptSuppressed`) and `renderDeepScanDialogInner` featuring:
  - Plain-English pitch explaining what browser scans cannot see (raw UDP 3478/443, SSL/TLS inspection, Path MTU, gateway RTT, local VDI clients & plugins)
  - Honest "we get it" transparency disclaimer reassuring users nothing nefarious is happening, with a 4-point plain-English summary of exactly what the script does and never touches
  - Inline **"Show exact script source"** toggle that fetches and displays the live `/scripts/w365check.ps1` or `/scripts/w365check.sh` file, plus its SHA-256 hash and direct GitHub source link
  - OS tabs (`Windows .ps1` / `macOS .sh`), copyable one-liner with 15-minute live-upload token, collapsible `Download & verify first` option, live listening indicator, and a `Don't ask again after browser scans` checkbox
- [x] Phase 2: Add modal styles (`dialog.deep-scan-dialog`, `.deep-scan-trust`, `.deep-scan-facts`, responsive rules, light/dark tokens) in `src/client/styles/main.css`
- [x] Phase 3: Wire the `<dialog id="deep-scan-dialog">` lifecycle into `src/client/main.ts`:
  - Auto-open after `runBrowserCheck()` finishes when eligible (no local/host script results merged yet, not suppressed, no other dialog open)
  - Sync OS tab, source loading, command copy, session minting, and auto-close when live script results merge
  - Keep existing right-rail Deep Local Script panel and walkthrough untouched and in sync
- [x] Phase 4: Add unit tests in `tests/deep-scan-modal.test.ts` covering gating rules, storage error handling, OS switching, script source preview, SHA-256/GitHub links, and escaping
- [x] Phase 5: Run `npm run typecheck`, `npm test`, `npm run build`, and verify the live post-scan modal flow (light/dark, expanded script source, copy, dismiss, "don't ask again") in a browser

## Review
- **Automated checks**: `npm run typecheck`, `npm test` (4 files, 59 tests passed including 8 new modal tests), and `npm run build` all green.
- **Browser E2E & visual QA**: Verified against live Vite dev server in Chrome (1280×860, light + dark themes):
  - Modal auto-opens right after browser scan finishes with zero vertical clipping (`scrollHeight === clientHeight === 777`).
  - "Show exact script" loads live `/scripts/w365check.sh` & `/scripts/w365check.ps1` inline with full SHA-256 checksum and GitHub source link, and switches live when changing OS tabs.
  - "Don't ask again after browser scans" persists `w365check-deep-scan-prompt-v1 = "suppressed"` and prevents reopening on subsequent browser scans.
  - Zero page errors; existing right-rail Deep Local Script panel and walkthrough remain intact and synced.

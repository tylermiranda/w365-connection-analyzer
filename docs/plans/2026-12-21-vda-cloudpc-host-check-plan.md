# Execution Plan: Cloud PC / VDA Host Check (`-HostMode` Same-Token Live Merge)

> **Target**: `https://w365check.tylermiranda.com` (`tylermiranda/w365-connection-analyzer`, branch `tylermiranda/vda/cloudpc-check`)
> **Approved**: 2026-12-21

## Decisions
1. **Script Packaging**: Reuse `public/scripts/w365check.ps1` with `-HostMode` refactored to be strictly host-only (single Windows script for IT allowlisting; skips laptop-only Wi-Fi/gateway/client probes and emits dedicated `hostClient` + `C-*` checks).
2. **Profile- & Plugin-Gated Host Checks**: Comprehensive Windows 365 Cloud PC / AVD + Citrix VDA + host-side plugin & virtual-channel checks strictly scoped to `-Profile` (`All`, `W365`, `Citrix`) and `-Plugins`.
3. **Dual-Slot Same-Token Session & UI**: Extend D1 `sessions` (`migrations/0003_session_host_slot.sql`) with independent single-use `client` and `host` slots sharing one 15-minute `sessionId` + `writeToken`. Add a 3rd `Cloud PC / VDA` tab to the right-rail Companion card with a live dual-slot status bar, upgrade the Deep Scan Scorecard Host section, add a `Host / VDA` table filter, and update the initial walkthrough, Deep Scan modal, Privacy dialog, and `README.md`.

## Phases
- **Phase 1**: Add D1 migration `0003_session_host_slot.sql`, `HostClientTelemetry` & dual-slot `SessionGetResponse` types, dual-slot `sessions.ts` handlers, and `ai.ts` `hostClient` validation (cap raised to 50 checks).
- **Phase 2**: Refactor `public/scripts/w365check.ps1` `-HostMode` to be strictly host-only and profile-/plugin-gated, targeting `?slot=host`, and regenerate SHA-256 hashes.
- **Phase 3**: Update `merge.ts`, `redact.ts`, `engine.ts`, and `ai-snapshot.ts` for zero-clobber `hostClient` merge, redaction, scoring isolation, AI snapshot, and Markdown summary parity.
- **Phase 4**: Generate Juice design reference, implement 3-tab Companion card + dual-slot polling & status bar + upgraded Cloud PC / VDA Host Scorecard + `Host / VDA` filter + light/dark CSS.
- **Phase 5**: Update initial walkthrough (`walkthrough.ts`), Deep Scan modal note (`deep-scan-modal.ts`), Privacy dialog (`main.ts`), and `README.md`.
- **Phase 6**: Expand unit/integration tests (`worker.test.ts`, `analysis.test.ts`, `walkthrough.test.ts`), apply local D1 migration, run `hash:scripts`, `typecheck`, `test`, `build`, and verify visually.

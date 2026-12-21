# Execution Plan: Interactive 3D PoP Globe & VDI Telemetry Visualizations

> **Target**: `https://w365check.tylermiranda.com` (`tylermiranda/w365-connection-analyzer`, branch `tylermiranda/visuals`)
> **Completed**: 2026-12-21

## Decisions
1. **Map Style**: Zero-dependency HTML5 Canvas **Interactive 3D Orthographic Globe** with bundled simplified global land geometry (`src/client/ui/world-land-data.ts`), drag-to-rotate, zoom/auto-focus camera framing, elevated glowing geodesic arcs (emerald W365/Azure, blue Citrix Gateway, amber 3rd-hop Cloud PC/VDA Host), pulsing pins, smart floating tooltip, and zero external map tile servers.
2. **PoP Discovery Strategy (Hybrid)**:
   - User approximate location from Cloudflare Worker `/api/edge` (`request.cf.latitude`, `longitude` rounded to 2 decimals, city/region/country/colo).
   - Browser-only Citrix & RDWeb PoPs via CORS DoH (`dns.google/resolve` with `cloudflare-dns.com/dns-query` fallback) resolving `global.g.nssvc.net`, `global-s.g.nssvc.net`, and `rdweb.wvd.microsoft.com` CNAME chains (Azure vs AWS region detection).
   - Browser-only Azure Front Door Edge IATA (`x-msedge-ref`) & W365 service region (`x-ms-wvd-service-region`) via edge-local Worker endpoint `GET /api/pop-hint`.
   - Deep Local Script (`w365check.ps1` / `w365check.sh`) & `-HostMode` (with Azure IMDS region detection) upgrade PoPs to `device_verified` and add the 3rd-hop Cloud PC / VDA Host region.
3. **Additional Visualizations**:
   - **Speed-of-Light vs Measured RTT Efficiency Meter** (great-circle km/mi, physical fiber floor RTT, overhead factor, peering/VPN hairpin vs satellite diagnosis).
   - **VDI Session Experience Predictor** (4 radial gauge cards: Cursor & Typing Feel, Teams & Zoom Video, Multi-Monitor / 4K, Stability & Headroom).
   - **Edge RTT & Jitter Sparkline** (10 RTT samples, shaded jitter band, spike threshold) + **Endpoint Latency Waterfall** (clickable rows jumping to diagnostics ledger).
   - **Live Scan Progress Telemetry Stage** (real-time incremental 6-stage progress pipeline during browser checks).

## Verification
- `npm run hash:scripts && npm run typecheck && npm test && npm run build`: **93/93 tests passed** across 5 test files (`tests/pops.test.ts`, `tests/worker.test.ts`, `tests/analysis.test.ts`, `tests/deep-scan-modal.test.ts`, `tests/walkthrough.test.ts`), zero TypeScript errors, production bundle built cleanly (`76.36 kB` gzipped JS).
- Visual Playwright screenshot QA verified in Light Mode, Dark Mode, and Mobile (`390x844`).

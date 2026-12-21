# W365 & Citrix Connection Analyzer

Self-service client connectivity analyzer for **Microsoft Windows 365 Cloud PC** and **Citrix Gateway / HDX Plus** (`Rendezvous v2`, `EDT UDP 443`, `HDX Direct`, and optional custom NetScaler Gateway FQDNs).

Live tool: [https://w365check.tylermiranda.com](https://w365check.tylermiranda.com)

## What It Checks

- **In-Browser Quick Scan (zero install)**:
  - Client platform, browser API readiness (WebSockets, WebRTC, WebAssembly, Clipboard, Audio), display/DPI
  - Cloudflare edge latency, jitter, and throughput probe (`/api/edge`, `/api/speed`)
  - WebRTC STUN / NAT topology and UDP path hints
  - Reachability and latency to Microsoft Windows 365 / Azure Virtual Desktop and Citrix Cloud Gateway Service endpoints
  - Optional custom Citrix Workspace URL and/or NetScaler Gateway FQDN checks (executed directly from the user's browser)
- **Optional Deep Local Companion Scripts (`w365check.ps1` / `w365check.sh`)**:
  - Static, inspectable, SHA-256-verifiable scripts for checks browsers cannot perform
  - Raw UDP `3478` STUN (RDP Shortpath) and raw UDP `443` DTLS 1.2 (Citrix EDT) reachability
  - TLS certificate issuer inspection (detects SSL decryption / MITM proxies on W365 & Citrix endpoints)
  - Local proxy / PAC / VPN split-tunnel hints and optional `-HostMode` for Citrix VDA checks
  - Optional ephemeral 15-minute session upload to auto-merge deep results into the open browser tab
- **Reporting & AI Triage**:
  - Plain-English Pass / Warning / Fail cards + Dual-Lane Connection Topology map
  - One-click **Copy IT Diagnostic Summary** (Markdown / JSON) and `#zresults=` shareable links
  - Privacy-first defaults: companion scripts never read OS usernames or Wi-Fi SSIDs; IP & hostname redaction defaults ON for share links and Workers AI
  - Built-in Workers AI summary, Q&A, and helpdesk ticket generator protected by Invisible Cloudflare Turnstile and an atomic D1 daily neuron budget cap

## Architecture

- **Frontend**: TypeScript + Vite static assets served directly by Cloudflare Workers Static Assets (`run_worker_first: ["/api/*"]`)
- **Backend**: Cloudflare Worker (`src/worker/`) + Cloudflare D1 (`w365check_db`) + Workers AI (`@cf/meta/llama-3.1-8b-instruct-fp8-fast`) + Invisible Cloudflare Turnstile
- **CI/CD**: GitHub Actions (`.github/workflows/deploy.yml`) runs typecheck, Vitest unit tests, Vite build, remote D1 migrations, and `wrangler deploy` automatically on pushes to `main`

## Local Development

```bash
npm ci
cp .dev.vars.example .dev.vars
npx wrangler d1 migrations apply w365check_db --local
npm run typecheck
npm test
npm run dev:worker
```

## Attribution & License

- Built by [Tyler Miranda](https://tylermiranda.com).
- Inspired in part by Paul Collinge's MIT-licensed `W365ConnectivityTool` (including compatible `W365ScanResults.json` import support).
- Licensed under the [MIT License](LICENSE).

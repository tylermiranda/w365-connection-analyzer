# Lessons Learned

## 2026-12-21 — Never Ask Users to Paste Secrets Into Plain Chat
- **Mistake**: Asked Tyler to paste an OpenBot webhook signing secret (`whsec_...`) directly into the chat prompt.
- **Rule**: NEVER ask the user to paste signing secrets, API keys, tokens, or passwords into plain chat messages.
- **Correct approach**: Use a secure out-of-band path — e.g., a native masked secret prompt if supported by the harness, direct `wrangler secret put` in a local terminal, Cloudflare Dashboard Secrets UI, or piping directly from 1Password (`op`) / Tower Memory Vault into the target CLI without printing or logging the secret.

## 2026-12-21 — Never Hand-Code Coarse Polygons for Geographic Maps or Float Tooltips Over Pins
- **Mistake**: Shipped a 3D globe using a tiny hand-coded ~35-vertex continent polygon list with no country/state borders, no Great Lakes, and an unguarded floating tooltip that overlapped adjacent city labels and arcs.
- **Rule**: Never approximate world geography with coarse hand-drawn polygons. Always use real Natural Earth TopoJSON (`world-atlas` + `us-atlas`) with `d3-geo` (or a full vector map engine) so coastlines, lakes, country borders, and US states are crisp at regional zoom.
- **Correct approach**: Bundle real Natural Earth TopoJSON geometry, render 3D ground-projected arc shadows + comet trails, format city labels concisely without arbitrary slicing, run screen-space label collision avoidance, and dock the active node inspector HUD cleanly in a viewport corner so it never obscures routes or pins.

## 2026-12-21 — Always Position ResizeObserver-Driven HiDPI `<canvas>` Elements Out-of-Flow (`position: absolute; inset: 0`)
- **Mistake**: Left `#globe-canvas` in normal document flow inside a CSS Grid cell that only specified `min-height` (no explicit `height`). On Retina/HiDPI displays (`devicePixelRatio >= 2`), setting `canvas.height = rect.height * dpr` expanded the intrinsic height of the in-flow canvas, stretching the container, firing `ResizeObserver` again, and creating an infinite vertical growth loop that forced the page to scroll.
- **Rule**: Whenever a `<canvas>` is resized via `ResizeObserver` using `devicePixelRatio`, ALWAYS style the canvas `position: absolute; inset: 0; width: 100%; height: 100%` inside a parent with an explicit `height` (and bail out of `resize()` when rounded dimensions + DPR are unchanged). Always test Playwright visual QA with `device_scale_factor=2`.

## 2026-12-21 — PowerShell `?` Variable-Name Bleed & `SilentlyContinue` Swallowing `try/catch`
- **Mistake**: In `public/scripts/w365check.ps1`, wrote `"https://.../api/sessions/$Session?slot=$slot"` and called `Invoke-RestMethod` inside `try/catch` without `-ErrorAction Stop` while `$ErrorActionPreference = "SilentlyContinue"` was set globally.
- **Root cause**:
  1. In PowerShell, `?` is a valid character inside variable names, so `$Session?slot` parsed as a single undefined variable (`$null`), producing `/api/sessions/=host`.
  2. `Invoke-RestMethod` emits a non-terminating error; with `$ErrorActionPreference = "SilentlyContinue"`, `try/catch` silently skipped the `catch` block and hid both the HTTP error and the fallback `#upload=` URL.
- **Rule**: Always brace variables in PowerShell double-quoted URLs (`${Session}?slot=${slot}`), always pass `-ErrorAction Stop` on cmdlets inside `try/catch` when `$ErrorActionPreference` is `"SilentlyContinue"`, and test URL interpolation with actual `pwsh` execution.

## 2026-12-21 — Keep `package-lock.json` Compatible with CI's Node 22 / npm 10 `npm ci`
- **Mistake**: Ran `npm install` locally under Node 26 / npm 11, which updated `package-lock.json` in a way that caused `npm ci` under GitHub Actions (Node 22 / npm 10) to fail with `Missing: vitest@5.1.2 from lock file` due to optional peer dependency resolution differences in `wrangler` (`@cloudflare/workers-utils`).
- **Rule**: Whenever modifying `package.json` dependencies locally on npm 11+, always regenerate/verify `package-lock.json` with `npx -y npm@10.9.2 install && npx -y npm@10.9.2 ci` (matching `.github/workflows/deploy.yml` Node 22) and watch the GitHub Actions deploy run to completion.

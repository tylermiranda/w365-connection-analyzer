#!/usr/bin/env bash
# ==============================================================================
# W365 & Citrix Connection Analyzer - Transparent Local Companion Script (macOS/POSIX)
#
# Transparency & Privacy Guarantees:
# - Plain text and SHA-256 verifiable at https://w365check.tylermiranda.com
# - Zero admin rights required; zero third-party installs; zero credentials touched.
# - Never collects your OS username or Wi-Fi SSID name.
# - Tests raw UDP 3478 (W365 Shortpath STUN), raw UDP 443 (Citrix EDT DTLS 1.2),
#   HDX Direct STUN NAT mapping, TLS cert issuers (SSL inspection check),
#   Path MTU, default gateway RTT, proxy config, and macOS Windows App / Citrix Workspace versions.
# ==============================================================================
set -euo pipefail

SESSION=""
TOKEN=""
PROFILE="citrix"
PLUGINS="zoom,teams"
WORKSPACE_FQDN=""
NETSCALER_FQDN=""
NO_UPLOAD="0"
DRY_RUN_JSON="0"
API_BASE="https://w365check.tylermiranda.com"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --session) SESSION="${2:-}"; shift 2 ;;
    --token) TOKEN="${2:-}"; shift 2 ;;
    --profile) PROFILE="$(printf '%s' "${2:-citrix}" | tr '[:upper:]' '[:lower:]')"; shift 2 ;;
    --plugins) PLUGINS="$(printf '%s' "${2:-zoom,teams}" | tr '[:upper:]' '[:lower:]')"; shift 2 ;;
    --workspace-fqdn) WORKSPACE_FQDN="${2:-}"; shift 2 ;;
    --netscaler-fqdn) NETSCALER_FQDN="${2:-}"; shift 2 ;;
    --no-upload) NO_UPLOAD="1"; shift ;;
    --dry-run-json) DRY_RUN_JSON="1"; NO_UPLOAD="1"; shift ;;
    --api-base) API_BASE="${2:-$API_BASE}"; shift 2 ;;
    -h|--help)
      echo "Usage: bash w365check.sh [--session ID --token TOK] [--profile citrix|w365|all] [--plugins zoom,teams|all|none] [--workspace-fqdn FQDN] [--netscaler-fqdn FQDN] [--no-upload] [--dry-run-json]"
      exit 0
      ;;
    *) shift ;;
  esac
done

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required to run raw UDP STUN/DTLS and TLS probes." >&2
  exit 1
fi

if [[ "$DRY_RUN_JSON" == "1" ]]; then
  OUT_FILE="w365check-results.json"
elif [[ -n "${HOME:-}" && -d "$HOME/Downloads" && -w "$HOME/Downloads" ]]; then
  OUT_FILE="$HOME/Downloads/w365check-results.json"
elif [[ -n "${HOME:-}" && -d "$HOME" && -w "$HOME" ]]; then
  OUT_FILE="$HOME/w365check-results.json"
else
  OUT_FILE="${TMPDIR:-/tmp}/w365check-results.json"
fi

python3 - "$PROFILE" "$PLUGINS" "$WORKSPACE_FQDN" "$NETSCALER_FQDN" "$DRY_RUN_JSON" "$OUT_FILE" <<'PYEOF'
import datetime, glob, json, os, platform, re, socket, ssl, stat, struct, subprocess, sys, time, urllib.error, urllib.request

profile, raw_plugins, workspace_fqdn, netscaler_fqdn, dry_run_flag, out_file = sys.argv[1:7]
dry_run = dry_run_flag == "1"
started_at = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
checks = []
plugin_telemetry = {}
teams_opt_ready = None

BLOCKED_HOSTS = {"localhost", "localhost.localdomain", "ip6-localhost", "metadata.google.internal"}
FQDN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
TLD_RE = re.compile(r"^[a-z]{2,24}$")

def validate_public_fqdn(raw, flag_name):
    val = (raw or "").strip().lower().rstrip(".")
    if not val:
        return ""
    if len(val) < 4 or len(val) > 253 or val in BLOCKED_HOSTS or IPV4_RE.match(val) or ":" in val:
        print(f"Error: {flag_name} must be a valid public DNS hostname.", file=sys.stderr)
        sys.exit(1)
    labels = val.split(".")
    if len(labels) < 2:
        print(f"Error: {flag_name} must include a public domain suffix.", file=sys.stderr)
        sys.exit(1)
    tld = labels[-1]
    if not TLD_RE.match(tld) or tld in ("local", "internal", "localhost"):
        print(f"Error: {flag_name} must use a publicly routable TLD.", file=sys.stderr)
        sys.exit(1)
    for label in labels:
        if not FQDN_LABEL_RE.match(label):
            print(f"Error: {flag_name} contains invalid hostname characters.", file=sys.stderr)
            sys.exit(1)
    return val

workspace_fqdn = validate_public_fqdn(workspace_fqdn, "--workspace-fqdn")
netscaler_fqdn = validate_public_fqdn(netscaler_fqdn, "--netscaler-fqdn")

CANONICAL_PLUGINS = ("zoom", "teams", "webex", "remotedx")

def resolve_plugins(raw):
    tokens = [t.strip().lower() for t in (raw or "").split(",") if t.strip()]
    if "none" in tokens:
        return []
    if "all" in tokens:
        return list(CANONICAL_PLUGINS)
    return [p for p in CANONICAL_PLUGINS if p in tokens]

enabled_plugins = resolve_plugins(raw_plugins)

def version_at_least(actual, minimum):
    if not actual or not minimum:
        return False
    a = [int(x) for x in re.findall(r"\d+", actual)]
    m = [int(x) for x in re.findall(r"\d+", minimum)]
    if not a or not m:
        return False
    n = max(len(a), len(m))
    a += [0] * (n - len(a))
    m += [0] * (n - len(m))
    return a >= m

def normalize_cwa_version(ver):
    if not ver:
        return []
    parts = [int(x) for x in re.findall(r"\d+", ver)]
    if not parts:
        return []
    first = parts[0]
    if 1900 <= first <= 9912 and 1 <= (first % 100) <= 12:
        return [first // 100, first % 100, *parts[1:]]
    return parts

def cwa_version_at_least(actual, minimum):
    a = normalize_cwa_version(actual)
    m = normalize_cwa_version(minimum)
    if not a or not m:
        return False
    n = max(len(a), len(m))
    a += [0] * (n - len(a))
    m += [0] * (n - len(m))
    return a >= m

def read_plist_version(plist_path):
    if not plist_path or not os.path.exists(plist_path):
        return None
    try:
        return subprocess.check_output(
            ["defaults", "read", plist_path, "CFBundleShortVersionString"],
            stderr=subprocess.DEVNULL, text=True
        ).strip() or None
    except Exception:
        return None

TRUSTED_ISSUERS = (
    "Microsoft", "DigiCert", "GlobalSign", "Sectigo", "Entrust",
    "Baltimore", "Let's Encrypt", "Amazon", "Google Trust", "Cloudflare",
    "Go Daddy", "GoDaddy", "Starfield", "Comodo", "USERTrust", "IdenTrust", "QuoVadis",
)

def add_check(cid, category, name, target, protocol, status, latency_ms,
              tls_inspection="not_applicable", tls_issuer=None, summary="", remediation=None, soft=False):
    checks.append({
        "id": cid,
        "origin": "local_script",
        "category": category,
        "name": name,
        "target": target,
        "protocol": protocol,
        "status": status,
        "latencyMs": latency_ms,
        "tlsInspection": tls_inspection,
        "tlsIssuer": tls_issuer,
        "summary": summary,
        "remediation": remediation,
        "softCheck": soft,
        "hostOnly": False,
    })
    if not dry_run:
        lat = f"{latency_ms} ms" if latency_ms is not None else "n/a"
        print(f"  [{status.upper():4s}] {name} ({lat}) - {summary}")

def resolve_ipv4(host):
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)
        for info in infos:
            addr = info[4][0]
            if addr and re.match(r"^\d+\.\d+\.\d+\.\d+$", addr):
                return addr
    except Exception:
        pass
    return None

def probe_tls(cid, category, name, host, remediation):
    t0 = time.monotonic()
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=4.5) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                ms = round((time.monotonic() - t0) * 1000, 1)
                cert = s.getpeercert()
                issuer_parts = [v for rdn in cert.get("issuer", ()) for (_, v) in rdn]
                issuer = ", ".join(issuer_parts)
                trusted = any(t.lower() in issuer.lower() for t in TRUSTED_ISSUERS)
                tls_state = "direct" if trusted else "inspected"
                status = "fail" if not trusted else ("warn" if ms > 220 else "pass")
                summary = (
                    f"Direct uninspected TLS 443 handshake verified ({ms} ms)."
                    if trusted
                    else f"TLS issuer appears to be a corporate proxy/SWG ({issuer}). Bypass SSL inspection for {host}."
                )
                add_check(cid, category, name, host, "TCP 443", status, ms, tls_state, issuer, summary, remediation)
    except Exception as exc:
        add_check(cid, category, name, host, "TCP 443", "fail", None, "unverified", None,
                  f"TLS/TCP 443 check failed: {exc}", remediation)

def invoke_stun(sock, host, port):
    ip = resolve_ipv4(host)
    if not ip:
        return {"ok": False, "rttMs": None, "mapped": None, "ip": None, "err": "DNS failed"}
    txid = os.urandom(12)
    req = struct.pack("!HHI", 0x0001, 0, 0x2112A442) + txid
    prev_timeout = sock.gettimeout()
    sock.settimeout(1.4)
    data = None
    ms = None
    last_err = "timed out"
    try:
        for _ in range(2):
            t0 = time.monotonic()
            try:
                sock.sendto(req, (ip, port))
                data, _ = sock.recvfrom(1024)
                ms = round((time.monotonic() - t0) * 1000, 1)
                break
            except socket.timeout:
                last_err = "timed out"
            except Exception as exc:
                return {"ok": False, "rttMs": None, "mapped": None, "ip": ip, "err": str(exc)}
    finally:
        sock.settimeout(prev_timeout)
    if data is None:
        return {"ok": False, "rttMs": None, "mapped": None, "ip": ip, "err": last_err}
    if len(data) < 20 or data[0:2] != b"\x01\x01" or data[8:20] != txid:
        return {"ok": False, "rttMs": ms, "mapped": None, "ip": ip, "err": "Invalid STUN response"}
    mapped = None
    off = 20
    while off + 4 <= len(data):
        atype, alen = struct.unpack("!HH", data[off:off+4])
        if atype == 0x0020 and alen >= 8 and off + 4 + alen <= len(data):
            fam = data[off + 5]
            if fam == 0x01:
                xport = struct.unpack("!H", data[off+6:off+8])[0] ^ 0x2112
                xip = struct.unpack("!I", data[off+8:off+12])[0] ^ 0x2112A442
                mapped = f"{socket.inet_ntoa(struct.pack('!I', xip))}:{xport}"
        off += 4 + alen + ((4 - (alen % 4)) % 4)
    return {"ok": True, "rttMs": ms, "mapped": mapped, "ip": ip, "err": None}

def probe_dtls_udp443(cid, category, name, host, remediation):
    ip = resolve_ipv4(host)
    if not ip:
        add_check(cid, category, name, f"{host}:443", "UDP 443", "warn", None,
                  summary="DNS resolution failed for UDP 443 EDT probe.", remediation=remediation, soft=True)
        return
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.1)
    try:
        rand = os.urandom(32)
        ciphers = struct.pack("!HHH", 4, 0xC02F, 0xC030)
        body = b"\xfe\xfd" + rand + b"\x00\x00" + ciphers + b"\x01\x00"
        blen = len(body).to_bytes(3, "big")
        hs = struct.pack("!B3sH3s3s", 1, blen, 0, b"\x00\x00\x00", blen) + body
        rec = struct.pack("!BHH6sH", 22, 0xFEFD, 0, b"\x00\x00\x00\x00\x00\x00", len(hs)) + hs

        # RFC 6347 same-socket DTLS retransmission (up to 3 attempts) to handle transient UDP drops
        resp = None
        ms = None
        for _ in range(3):
            t0 = time.monotonic()
            deadline = t0 + 1.1
            try:
                sock.sendto(rec, (ip, 443))
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    sock.settimeout(remaining)
                    candidate, sender = sock.recvfrom(2048)
                    if sender == (ip, 443):
                        resp = candidate
                        ms = round((time.monotonic() - t0) * 1000, 1)
                        break
                if resp is not None:
                    break
            except socket.timeout:
                continue

        if resp is None:
            add_check(cid, category, name, f"{host}:443", "UDP 443", "warn", None,
                      summary="UDP 443 DTLS probe timed out after 3 attempts; Citrix sessions may fall back to TCP 443.", remediation=remediation, soft=True)
            return

        # Verify DTLS 1.2 Handshake record (0x16, 0xFEFD/0xFEFF) with HelloVerifyRequest (0x03 at byte 13)
        if len(resp) >= 14 and resp[0] == 22 and resp[1] == 0xFE and resp[2] in (0xFD, 0xFF) and resp[13] == 0x03:
            add_check(cid, category, name, f"{host}:443", "UDP 443 (DTLS 1.2)", "pass", ms,
                      tls_inspection="unverified", summary=f"Citrix EDT UDP 443 DTLS 1.2 HelloVerifyRequest received ({ms} ms via {ip}; certificate verified via TCP 443 check).", soft=True)
        else:
            add_check(cid, category, name, f"{host}:443", "UDP 443", "warn", ms,
                      summary="Unexpected UDP 443 reply; Citrix may fall back to TCP 443.", remediation=remediation, soft=True)
    except Exception as exc:
        add_check(cid, category, name, f"{host}:443", "UDP 443", "warn", None,
                  summary=f"UDP 443 DTLS probe error: {exc}", remediation=remediation, soft=True)
    finally:
        sock.close()

mac_ver = platform.mac_ver()[0] if platform.system() == "Darwin" else ""
os_name = f"macOS {mac_ver}" if mac_ver else f"{platform.system()} {platform.release()}"
hostname = socket.gethostname()
win_app_ver = None
win_app_is_mas = False
cwa_ver = None
proxy_configured = False
proxy_pac_url = None
gateway_rtt_ms = None
path_mtu = None
vpn_detected = []

if platform.system() == "Darwin" and not dry_run:
    win_plist = "/Applications/Windows App.app/Contents/Info.plist"
    cwa_plist = "/Applications/Citrix Workspace.app/Contents/Info.plist"
    win_app_ver = read_plist_version(win_plist)
    win_app_is_mas = os.path.exists("/Applications/Windows App.app/Contents/_MASReceipt/receipt")
    cwa_ver = read_plist_version(cwa_plist)
    try:
        sc = subprocess.check_output(["scutil", "--proxy"], stderr=subprocess.DEVNULL, text=True, timeout=3)
        proxy_configured = ("HTTPEnable : 1" in sc) or ("ProxyAutoConfigEnable : 1" in sc)
        pac_m = re.search(r"ProxyAutoConfigURLString\s*:\s*(\S+)", sc)
        if pac_m and "ProxyAutoConfigEnable : 1" in sc:
            proxy_pac_url = pac_m.group(1).strip()
    except Exception:
        pass

def probe_local_network():
    global gateway_rtt_ms, path_mtu, vpn_detected
    sys_name = platform.system()

    # 1. Default Gateway RTT (ICMP)
    gw_ip = None
    try:
        if sys_name == "Darwin":
            rt = subprocess.check_output(["route", "-n", "get", "default"], stderr=subprocess.DEVNULL, text=True, timeout=3)
            m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", rt)
            if m:
                gw_ip = m.group(1)
        else:
            rt = subprocess.check_output(["ip", "route", "show", "default"], stderr=subprocess.DEVNULL, text=True, timeout=3)
            m = re.search(r"via\s+(\d+\.\d+\.\d+\.\d+)", rt)
            if m:
                gw_ip = m.group(1)
    except Exception:
        pass

    if gw_ip:
        try:
            ping_cmd = ["ping", "-c", "3", "-W", "1000", gw_ip] if sys_name == "Darwin" else ["ping", "-c", "3", "-W", "1", gw_ip]
            p_out = subprocess.check_output(ping_cmd, stderr=subprocess.DEVNULL, text=True, timeout=6)
            m = re.search(r"=\s*[\d.]+/([\d.]+)/[\d.]+", p_out)
            if m:
                gateway_rtt_ms = round(float(m.group(1)), 1)
                gw_status = "pass" if gateway_rtt_ms <= 5 else ("warn" if gateway_rtt_ms <= 20 else "fail")
                add_check("L-LOCAL-GATEWAY", "local_network", "Local Router / Gateway RTT", gw_ip, "ICMP", gw_status, gateway_rtt_ms,
                          summary=f"Average local router ping {gateway_rtt_ms} ms.",
                          remediation="High local gateway latency indicates Wi-Fi congestion or interference; test Ethernet or 5/6 GHz Wi-Fi.")
        except Exception:
            pass

    # 2. Path MTU Discovery (DF bit set against 1.1.1.1)
    for payload_size in (1472, 1440, 1400, 1372, 1280):
        try:
            mtu_cmd = (
                ["ping", "-D", "-c", "1", "-W", "1200", "-s", str(payload_size), "1.1.1.1"]
                if sys_name == "Darwin"
                else ["ping", "-M", "do", "-c", "1", "-W", "2", "-s", str(payload_size), "1.1.1.1"]
            )
            res = subprocess.run(mtu_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
            if res.returncode == 0:
                path_mtu = payload_size + 28
                break
        except Exception:
            break

    if path_mtu is not None:
        mtu_status = "pass" if path_mtu >= 1400 else "warn"
        add_check("L-LOCAL-MTU", "local_network", "Path MTU Discovery", "1.1.1.1 (DF bit set)", "ICMP / IP", mtu_status, None,
                  summary=f"Unfragmented Path MTU is {path_mtu} bytes.",
                  remediation="MTU below 1400 bytes can fragment Citrix EDT and RDP Shortpath UDP packets; verify VPN MTU clamping and Citrix EDT MTU Discovery.",
                  soft=True)

    # 3. VPN / SWG Vendor Detection (vendor names only; never collects tunnel names, usernames, or SSIDs)
    vendor_patterns = [
        ("Zscaler", re.compile(r"zscaler|zsatunnel|zsatray", re.I)),
        ("GlobalProtect", re.compile(r"pangpa|pangps|globalprotect", re.I)),
        ("Cisco Secure", re.compile(r"vpnagentd|anyconnect|cisco.*secure", re.I)),
        ("Netskope", re.compile(r"stagent|netskope", re.I)),
        ("Cloudflare WARP", re.compile(r"cloudflare.*warp|warp-svc", re.I)),
        ("Tailscale", re.compile(r"tailscaled|ipnextension", re.I)),
        ("WireGuard", re.compile(r"wireguard", re.I)),
        ("Fortinet", re.compile(r"forticlient|fctserv", re.I)),
        ("Pulse Secure", re.compile(r"pulsesecure|dsaccessservice", re.I)),
    ]
    found_vendors = []
    try:
        ps_out = subprocess.check_output(["ps", "-eo", "comm="], stderr=subprocess.DEVNULL, text=True, timeout=3)
        for label, pat in vendor_patterns:
            if pat.search(ps_out) and label not in found_vendors:
                found_vendors.append(label)
    except Exception:
        pass
    vpn_detected = found_vendors

    if cwa_ver:
        add_check("L-CLIENT-CWA", "client_host", "Citrix Workspace App Version", "Local macOS Application", "Client", "pass", 0,
                  summary=f"Installed Citrix Workspace app version {cwa_ver} (HDX Direct on macOS requires 2411+).")

def probe_macos_plugins():
    global teams_opt_ready
    home = os.path.expanduser("~")
    has_win = bool(win_app_ver)
    has_cwa = bool(cwa_ver)
    scope_w365 = (profile == "w365") or (profile == "all" and (has_win or not has_cwa))
    scope_citrix = (profile == "citrix") or (profile == "all" and (has_cwa or not has_win))

    if "zoom" in enabled_plugins:
        candidates = [
            (os.path.join(home, "Library/Application Support/Citrix/PlugIns/ZoomMedia.plugin"), "~/Library/Application Support/Citrix/PlugIns/ZoomMedia.plugin"),
            ("/Library/Application Support/Citrix/PlugIns/ZoomMedia.plugin", "/Library/Application Support/Citrix/PlugIns/ZoomMedia.plugin"),
        ]
        found_label = None
        zoom_ver = None
        for full_p, display_p in candidates:
            if os.path.exists(full_p):
                found_label = display_p
                zoom_ver = read_plist_version(os.path.join(full_p, "Contents/Info.plist"))
                break
        if not found_label:
            for extra in glob.glob("/Library/Application Support/ZoomVDI*") + glob.glob("/Applications/ZoomVDI*.app"):
                found_label = extra
                zoom_ver = read_plist_version(os.path.join(extra, "Contents/Info.plist"))
                break
        has_plist = any(os.path.exists(p) for p in (
            "/Library/Preferences/us.zoom.vdi.config.plist",
            "/Library/Managed Preferences/us.zoom.vdi.config.plist",
        ))
        installed = bool(found_label)
        status = "pass" if installed else "warn"
        v_txt = f"v{zoom_ver}" if zoom_ver else "detected"
        summary = (
            f"Zoom VDI Plugin ({v_txt}) found at {found_label}" + (" (managed/local plist present)." if has_plist else ".")
            if installed
            else "Zoom VDI Plugin bundle not detected under Citrix PlugIns or /Library/Application Support."
        )
        plugin_telemetry["zoom"] = {
            "enabled": True,
            "installed": installed,
            "version": zoom_ver,
            "registrations": [found_label] if found_label else [],
            "detail": summary,
        }
        add_check("L-PLUGIN-ZOOM", "client_host", "Zoom VDI Plugin", found_label or "~/Library/Application Support/Citrix/PlugIns",
                  "VDI Plugin", status, 0, summary=summary,
                  remediation="Install the Zoom VDI Universal Plugin (.pkg) for macOS matching your Citrix Workspace or Windows App client.", soft=True)

    if "teams" in enabled_plugins:
        issues = []
        regs = []
        teams_plugin_plist = "/Applications/Utilities/MsTeamsVdi.Plugin.app/Contents/Info.plist"
        teams_plugin_ver = read_plist_version(teams_plugin_plist)

        if scope_w365 and (has_win or profile == "w365"):
            if not has_win:
                issues.append("Windows App for Mac (>= 11.3.4 standalone .pkg) not detected")
            else:
                if win_app_is_mas:
                    issues.append("Windows App is the Mac App Store build (_MASReceipt present); Teams SlimCore requires the standalone .pkg installer")
                if not version_at_least(win_app_ver, "11.3.4"):
                    issues.append(f"Windows App v{win_app_ver} is below SlimCore minimum 11.3.4")
                elif not win_app_is_mas:
                    regs.append(f"Windows App v{win_app_ver} (standalone)")

        if scope_citrix and (has_cwa or profile == "citrix"):
            if not has_cwa:
                issues.append("Citrix Workspace for Mac (>= 2508.10) not detected")
            elif not cwa_version_at_least(cwa_ver, "2508.10"):
                issues.append(f"Citrix Workspace v{cwa_ver} is below SlimCore Mac minimum 2508.10 (25.08.10)")
            if not os.path.exists("/Applications/Utilities/MsTeamsVdi.Plugin.app"):
                issues.append("MsTeamsVdi.Plugin.app missing from /Applications/Utilities")
            elif teams_plugin_ver and not version_at_least(teams_plugin_ver, "2025.49"):
                issues.append(f"MsTeamsVdi.Plugin.app v{teams_plugin_ver} is below minimum 2025.49")
            else:
                regs.append(f"MsTeamsVdi.Plugin.app {('v' + teams_plugin_ver) if teams_plugin_ver else 'installed'}")

        status = "pass" if (len(issues) == 0 and len(regs) > 0) else "warn"
        teams_opt_ready = (status == "pass")
        summary = (
            f"Teams SlimCore macOS prerequisites verified ({', '.join(regs)})."
            if status == "pass"
            else f"Teams SlimCore macOS issue(s): {'; '.join(issues) or 'No supported VDI client detected'}."
        )
        plugin_telemetry["teams"] = {
            "enabled": True,
            "installed": os.path.exists("/Applications/Utilities/MsTeamsVdi.Plugin.app") or (has_win and not win_app_is_mas),
            "version": teams_plugin_ver or win_app_ver,
            "registrations": regs,
            "stagingReady": status == "pass",
            "detail": summary,
        }
        add_check("L-PLUGIN-TEAMS-SLIMCORE", "client_host", "Microsoft Teams SlimCore (VDI 2.0)",
                  "/Applications/Utilities/MsTeamsVdi.Plugin.app", "VDI Plugin", status, 0, summary=summary,
                  remediation="For W365 use standalone Windows App for Mac 11.3.4+ (.pkg, not Mac App Store); for Citrix use CWA 2508.10+ with MsTeamsVdi.Plugin.app 2025.49+.",
                  soft=True)

    if "webex" in enabled_plugins:
        patterns = [
            (os.path.join(home, "Library/Application Support/Citrix/PlugIns/*[Ww]ebex*"), "~/Library/Application Support/Citrix/PlugIns"),
            (os.path.join(home, "Library/Application Support/Citrix/PlugIns/*[Cc]isco*"), "~/Library/Application Support/Citrix/PlugIns"),
            ("/Library/Application Support/Citrix/PlugIns/*[Ww]ebex*", "/Library/Application Support/Citrix/PlugIns"),
            ("/Library/Application Support/Cisco/*VDI*", "/Library/Application Support/Cisco"),
        ]
        found_disp = None
        webex_ver = None
        for pat, disp_base in patterns:
            hits = glob.glob(pat)
            if hits:
                found_disp = f"{disp_base}/{os.path.basename(hits[0])}"
                webex_ver = read_plist_version(os.path.join(hits[0], "Contents/Info.plist"))
                break
        installed = bool(found_disp)
        status = "pass" if installed else "warn"
        summary = (
            f"Webex VDI Plugin ({('v' + webex_ver) if webex_ver else 'detected'}) found at {found_disp}."
            if installed
            else "Cisco Webex VDI Plugin bundle not detected (standalone /Applications/Webex.app is not a VDI plugin)."
        )
        plugin_telemetry["webex"] = {
            "enabled": True,
            "installed": installed,
            "version": webex_ver,
            "registrations": [found_disp] if found_disp else [],
            "detail": summary,
        }
        add_check("L-PLUGIN-WEBEX", "client_host", "Cisco Webex VDI Plugin",
                  found_disp or "~/Library/Application Support/Citrix/PlugIns", "VDI Plugin", status, 0,
                  summary=summary,
                  remediation="Install the Cisco Webex App VDI macOS thin-client plugin (.pkg) matching your Citrix Workspace version.",
                  soft=True)

    if "remotedx" in enabled_plugins:
        if profile == "w365" or (platform.system() == "Darwin" and not has_cwa):
            summary = "ControlUp RemoteDX has no native macOS plugin for Windows 365 / AVD (supported on Windows for W365 and on macOS for Citrix Workspace)."
            plugin_telemetry["remotedx"] = {
                "enabled": True,
                "installed": False,
                "version": None,
                "registrations": [],
                "detail": summary,
            }
            add_check("L-PLUGIN-REMOTEDX", "client_host", "ControlUp RemoteDX Plugin",
                      "macOS Support Matrix", "VDI Plugin", "info", 0, summary=summary, soft=True)
        else:
            patterns = [
                ("/Library/Application Support/ControlUp/*", "/Library/Application Support/ControlUp"),
                (os.path.join(home, "Library/Application Support/Citrix/Modules/*cuepux*"), "~/Library/Application Support/Citrix/Modules"),
                (os.path.join(home, "Library/Application Support/Citrix/PlugIns/*cuepux*"), "~/Library/Application Support/Citrix/PlugIns"),
            ]
            found_disp = None
            rdx_ver = None
            for pat, disp_base in patterns:
                hits = glob.glob(pat)
                if hits:
                    found_disp = f"{disp_base}/{os.path.basename(hits[0])}"
                    rdx_ver = read_plist_version(os.path.join(hits[0], "Contents/Info.plist"))
                    break
            installed = bool(found_disp)
            status = "pass" if installed else "warn"
            summary = (
                f"ControlUp RemoteDX ({('v' + rdx_ver) if rdx_ver else 'detected'}) found at {found_disp}."
                if installed
                else "ControlUp RemoteDX Citrix plugin not detected on this macOS endpoint."
            )
            plugin_telemetry["remotedx"] = {
                "enabled": True,
                "installed": installed,
                "version": rdx_ver,
                "registrations": [found_disp] if found_disp else [],
                "detail": summary,
            }
            add_check("L-PLUGIN-REMOTEDX", "client_host", "ControlUp RemoteDX Plugin",
                      found_disp or "/Library/Application Support/ControlUp", "VDI Plugin", status, 0,
                      summary=summary,
                      remediation="Install ControlUp Remote Clients (RemoteDX) for macOS Citrix Workspace (.pkg).",
                      soft=True)

stun_results = []
nat_type = "unknown"
pop_routing = None

def resolve_cname_and_ip(hostname):
    cnames = []
    resolved_ip = None
    try:
        out = subprocess.check_output(["dig", "+short", hostname, "A"], stderr=subprocess.DEVNULL, timeout=3).decode("utf-8", "ignore")
        for line in out.splitlines():
            tok = line.strip().rstrip(".")
            if not tok:
                continue
            if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", tok):
                if not resolved_ip:
                    resolved_ip = tok
            elif "." in tok:
                cnames.append(tok)
    except Exception:
        try:
            resolved_ip = socket.gethostbyname(hostname)
        except Exception:
            pass
    return cnames, resolved_ip

def probe_azure_health_headers(url):
    edge_ref = None
    wvd_region = None
    set_cookie = None
    try:
        req = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(req, timeout=3) as resp:
            edge_ref = resp.headers.get("x-msedge-ref")
            wvd_region = resp.headers.get("x-ms-wvd-service-region")
            set_cookie = resp.headers.get("set-cookie")
    except urllib.error.HTTPError as err:
        if err.headers:
            edge_ref = err.headers.get("x-msedge-ref")
            wvd_region = err.headers.get("x-ms-wvd-service-region")
            set_cookie = err.headers.get("set-cookie")
    except Exception:
        pass
    afd_iata = None
    if edge_ref:
        m = re.search(r"Ref\s+B:\s*([A-Z]{3})", edge_ref, re.I)
        if m:
            afd_iata = m.group(1).upper()
    if not wvd_region and set_cookie:
        mc = re.search(r"rdgateway-[^-]+-([A-Z0-9]{2,8})-r\d+\.wvd\.microsoft\.com", set_cookie, re.I)
        if mc:
            wvd_region = mc.group(1).upper()
    return afd_iata, wvd_region

def build_device_pop_routing():
    azure_afd = None
    azure_w365 = None
    ctx_primary = None
    ctx_sc = None
    if profile in ("all", "w365"):
        afd_iata, afd_reg = probe_azure_health_headers("https://afdfp-rdgateway-r1.wvd.microsoft.com/api/health")
        _, rdw_reg = probe_azure_health_headers("https://rdweb.wvd.microsoft.com/api/health")
        rdw_cnames, rdw_ip = resolve_cname_and_ip("rdweb.wvd.microsoft.com")
        if afd_iata:
            azure_afd = {
                "provider": "azure_afd",
                "code": afd_iata,
                "label": f"Azure Front Door {afd_iata}",
                "region": afd_iata,
                "latitude": None,
                "longitude": None,
                "confidence": "device_verified",
                "sourceHost": "afdfp-rdgateway-r1.wvd.microsoft.com",
            }
        gw_code = afd_reg or rdw_reg
        if gw_code or rdw_cnames:
            azure_w365 = {
                "provider": "azure_w365",
                "code": gw_code or "W365",
                "label": f"Azure {gw_code}" if gw_code else "Windows 365 Gateway",
                "region": gw_code,
                "latitude": None,
                "longitude": None,
                "cnameChain": rdw_cnames,
                "resolvedIp": rdw_ip,
                "confidence": "device_verified",
                "sourceHost": "afdfp-rdgateway-r1.wvd.microsoft.com",
            }
    if profile in ("all", "citrix"):
        c1_cnames, c1_ip = resolve_cname_and_ip("global.g.nssvc.net")
        if c1_cnames or c1_ip:
            ctx_primary = {
                "provider": "citrix_gateway",
                "code": "citrix-pop",
                "label": "Citrix Gateway PoP",
                "region": None,
                "latitude": None,
                "longitude": None,
                "cnameChain": c1_cnames,
                "resolvedIp": c1_ip,
                "confidence": "device_verified",
                "sourceHost": "global.g.nssvc.net",
            }
        c2_cnames, c2_ip = resolve_cname_and_ip("global-s.g.nssvc.net")
        if c2_cnames or c2_ip:
            ctx_sc = {
                "provider": "citrix_gateway",
                "code": "citrix-sc-pop",
                "label": "Citrix Service Continuity PoP",
                "region": None,
                "latitude": None,
                "longitude": None,
                "cnameChain": c2_cnames,
                "resolvedIp": c2_ip,
                "confidence": "device_verified",
                "sourceHost": "global-s.g.nssvc.net",
            }
    return {
        "userLocation": None,
        "cloudflareEdge": None,
        "azureAfdEdge": azure_afd,
        "azureW365Gateway": azure_w365,
        "citrixPrimaryPop": ctx_primary,
        "citrixContinuityPop": ctx_sc,
        "hostCloudRegion": None,
    }

if dry_run:
    gateway_rtt_ms = 2.4
    path_mtu = 1500
    vpn_detected = []
    pop_routing = {
        "userLocation": None,
        "cloudflareEdge": None,
        "azureAfdEdge": {
            "provider": "azure_afd",
            "code": "DFW",
            "label": "Azure Front Door DFW",
            "region": "DFW",
            "latitude": None,
            "longitude": None,
            "confidence": "device_verified",
            "sourceHost": "afdfp-rdgateway-r1.wvd.microsoft.com",
        },
        "azureW365Gateway": {
            "provider": "azure_w365",
            "code": "SCUS",
            "label": "Azure SCUS",
            "region": "SCUS",
            "latitude": None,
            "longitude": None,
            "confidence": "device_verified",
            "sourceHost": "afdfp-rdgateway-r1.wvd.microsoft.com",
        },
        "citrixPrimaryPop": {
            "provider": "citrix_gateway",
            "code": "az-us-c",
            "label": "Citrix Gateway PoP",
            "region": "centralus",
            "latitude": None,
            "longitude": None,
            "cnameChain": [
                "global-usc.g.nssvc.net.akadns.net",
                "az-us-c.g.nssvc.net",
                "lb-sn-ngs-production.centralus.cloudapp.azure.com",
            ],
            "resolvedIp": "20.12.221.119",
            "confidence": "device_verified",
            "sourceHost": "global.g.nssvc.net",
        },
        "citrixContinuityPop": None,
        "hostCloudRegion": None,
    }
    add_check("L-LOCAL-GATEWAY", "local_network", "Local Router / Gateway RTT", "192.168.1.1", "ICMP", "pass", 2.4, "not_applicable", None, "Dry-run synthetic check.")
    add_check("L-LOCAL-MTU", "local_network", "Path MTU Discovery", "1.1.1.1 (DF bit set)", "ICMP / IP", "pass", None, "not_applicable", None, "Unfragmented Path MTU is 1500 bytes.", soft=True)
    add_check("L-W365-SHORTPATH-UDP", "w365_native", "W365 RDP Shortpath TURN/STUN", "world.relay.avd.microsoft.com:3478", "UDP 3478", "pass", 22.0, "not_applicable", None, "Dry-run synthetic check.", soft=True)
    add_check("L-CTX-EDT-UDP443", "citrix_gateway", "Citrix Gateway EDT (DTLS UDP 443)", "global.g.nssvc.net:443", "UDP 443 (DTLS 1.2)", "pass", 24.0, "unverified", None, "Dry-run synthetic check.", soft=True)
    for pid, cid, pname in [
        ("zoom", "L-PLUGIN-ZOOM", "Zoom VDI Plugin"),
        ("teams", "L-PLUGIN-TEAMS-SLIMCORE", "Microsoft Teams SlimCore (VDI 2.0)"),
        ("webex", "L-PLUGIN-WEBEX", "Cisco Webex VDI Plugin"),
        ("remotedx", "L-PLUGIN-REMOTEDX", "ControlUp RemoteDX Plugin"),
    ]:
        if pid in enabled_plugins:
            plugin_telemetry[pid] = {
                "enabled": True,
                "installed": True,
                "version": "dry-run",
                "registrations": ["synthetic"],
                "detail": "Dry-run synthetic plugin check.",
            }
            add_check(cid, "client_host", pname, "Local Plugin (Dry-Run)", "VDI Plugin", "pass", 0, summary="Dry-run synthetic plugin check.", soft=True)
    nat_type = "endpoint_independent"
else:
    print("\nW365 & Citrix Connection Analyzer (macOS/POSIX Companion Script)")
    print("Read-only diagnostics | Zero credentials | Never collects OS username or Wi-Fi SSID\n")

    probe_local_network()
    probe_macos_plugins()

    if profile in ("all", "w365"):
        probe_tls("L-W365-RDWEB-TLS", "w365_native", "W365 Web Feed TLS & Cert", "rdweb.wvd.microsoft.com",
                  "Allow TCP 443 to *.wvd.microsoft.com without TLS inspection.")
        probe_tls("L-W365-GW-TLS", "w365_native", "W365 AFD Gateway TLS & Cert", "afdfp-rdgateway-r1.wvd.microsoft.com",
                  "Bypass SSL inspection on *.wvd.microsoft.com.")
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2.8)
        r = invoke_stun(s, "world.relay.avd.microsoft.com", 3478)
        s.close()
        if r["ok"]:
            add_check("L-W365-SHORTPATH-UDP", "w365_native", "W365 RDP Shortpath TURN/STUN", "world.relay.avd.microsoft.com:3478",
                      "UDP 3478", "pass", r["rttMs"], summary=f"Raw UDP 3478 STUN binding succeeded ({r['rttMs']} ms via {r['ip']}).", soft=True)
        else:
            add_check("L-W365-SHORTPATH-UDP", "w365_native", "W365 RDP Shortpath TURN/STUN", "world.relay.avd.microsoft.com:3478",
                      "UDP 3478", "warn", None, summary=f"Raw UDP 3478 timed out ({r['err']}); W365 will fall back to TCP 443.",
                      remediation="Allow outbound UDP 3478 to 51.5.0.0/16.", soft=True)

    if profile in ("all", "citrix"):
        probe_tls("L-CTX-ACCOUNTS-TLS", "citrix_gateway", "Citrix Accounts TLS & Cert", "accounts.cloud.com",
                  "Allow TCP 443 to accounts.cloud.com without SSL inspection.")
        probe_tls("L-CTX-POP-TLS", "citrix_gateway", "Citrix Gateway PoP TLS & Cert", "global.g.nssvc.net",
                  "Allow TCP/UDP 443 to *.g.nssvc.net (+ *.akadns.net) without TLS inspection.")
        probe_dtls_udp443("L-CTX-EDT-UDP443", "citrix_gateway", "Citrix Gateway EDT (DTLS UDP 443)", "global.g.nssvc.net",
                          "Allow outbound UDP 443 (DTLS 1.2) to *.g.nssvc.net.")
        probe_dtls_udp443("L-CTX-EDT-SC-UDP443", "citrix_gateway", "Citrix Service Continuity EDT", "global-s.g.nssvc.net",
                          "Allow outbound UDP 443 (DTLS 1.2) to global-s.g.nssvc.net.")

        shared = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        shared.settimeout(2.5)
        mapped_set = set()
        fastest = None
        for h, p in [("stun.cloud.com", 3478), ("stun.cloudflare.com", 3478), ("stun.l.google.com", 19302)]:
            res = invoke_stun(shared, h, p)
            stun_results.append({
                "server": f"{h}:{p}",
                "reachable": bool(res["ok"]),
                "rttMs": res["rttMs"],
                "mappedAddress": res["mapped"],
            })
            if res["ok"]:
                if fastest is None or res["rttMs"] < fastest:
                    fastest = res["rttMs"]
                if res["mapped"]:
                    mapped_set.add(res["mapped"])
        shared.close()

        ok_cnt = sum(1 for x in stun_results if x["reachable"])
        if ok_cnt == 0:
            nat_type = "blocked"
            add_check("L-CTX-HDX-STUN", "citrix_hdx_direct", "HDX Direct Raw STUN & NAT Mapping",
                      "stun.cloud.com / cloudflare / google", "UDP 3478 / 19302", "warn", None,
                      summary="All 3 Citrix HDX Direct STUN servers timed out over UDP.", remediation="Allow outbound UDP 3478 and 19302.", soft=True)
        else:
            nat_type = "endpoint_independent" if len(mapped_set) <= 1 else "symmetric"
            st = "pass" if nat_type == "endpoint_independent" else "warn"
            fb = " Primary stun.cloud.com timed out; official fallback STUN servers replied cleanly." if (not stun_results[0]["reachable"] and ok_cnt >= 1) else ""
            add_check("L-CTX-HDX-STUN", "citrix_hdx_direct", "HDX Direct Raw STUN & NAT Mapping",
                      f"STUN UDP 3478 / 19302 ({ok_cnt}/3)", "UDP 3478 / 19302", st, fastest,
                      summary=f"NAT classified as {nat_type} ({ok_cnt}/3 STUN servers replied, {fastest} ms).{fb}", soft=True)

    if workspace_fqdn:
        probe_tls("L-CTX-CUSTOM-WS-TLS", "citrix_custom", "Custom Citrix Workspace TLS", workspace_fqdn,
                  f"Allow TCP 443 to {workspace_fqdn} without TLS inspection.")
    if netscaler_fqdn:
        probe_tls("L-CTX-CUSTOM-NS-TLS", "citrix_custom", "Custom NetScaler Gateway TLS", netscaler_fqdn,
                  f"Allow TCP 443 to {netscaler_fqdn} without TLS inspection.")
        probe_dtls_udp443("L-CTX-CUSTOM-NETSCALER-UDP", "citrix_custom", "Custom NetScaler Gateway EDT", netscaler_fqdn,
                          f"Allow outbound UDP 443 (DTLS 1.2) to {netscaler_fqdn}.")

    pop_routing = build_device_pop_routing()

completed_at = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
report = {
    "schemaVersion": "1.0",
    "context": {
        "profile": profile,
        "enabledPlugins": enabled_plugins,
        "workspaceFqdn": workspace_fqdn,
        "netscalerFqdn": netscaler_fqdn,
        "startedAt": started_at,
        "completedAt": completed_at,
        "sources": ["local_script"],
    },
    "edge": None,
    "speed": None,
    "webrtc": {
        "natType": nat_type,
        "reflexiveIps": [],
        "hasIpv4": True,
        "hasIpv6": False,
        "stunResults": stun_results,
    } if stun_results or dry_run else None,
    "localClient": {
        "osName": os_name,
        "deviceHostname": hostname,
        "gatewayRttMs": gateway_rtt_ms,
        "pathMtu": path_mtu,
        "vpnOrSwgDetected": vpn_detected,
        "proxyConfigured": proxy_configured,
        "proxyPacUrl": proxy_pac_url,
        "windowsAppVersion": win_app_ver,
        "citrixWorkspaceVersion": cwa_ver,
        "teamsOptimizationReady": teams_opt_ready,
        "plugins": plugin_telemetry,
        "hostMode": False,
    },
    "popRouting": pop_routing,
    "checks": checks,
}

flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
try:
    fd = os.open(out_file, flags, 0o600)
except OSError as exc:
    print(f"Error: refusing to write {out_file} ({exc}).", file=sys.stderr)
    sys.exit(1)

try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        print(f"Error: refusing to write non-regular file {out_file}.", file=sys.stderr)
        sys.exit(1)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        fd = -1
        json.dump(report, f, indent=2)
finally:
    if fd >= 0:
        os.close(fd)

if dry_run:
    print(json.dumps(report))
else:
    print(f"\nSaved local report: {out_file}")
PYEOF

if [[ "$NO_UPLOAD" == "0" && -n "$SESSION" && -n "$TOKEN" ]]; then
  if [[ ! "$SESSION" =~ ^[a-fA-F0-9]{16,64}$ ]]; then
    echo "Auto-upload skipped: --session must be 16 to 64 hexadecimal characters." >&2
    exit 1
  fi
  if [[ ! "$API_BASE" =~ ^https://w365check\.tylermiranda\.com/?$ ]]; then
    echo "Auto-upload skipped: --api-base must be https://w365check.tylermiranda.com." >&2
    exit 1
  fi
  UPLOAD_URL="https://w365check.tylermiranda.com/api/sessions/${SESSION}?slot=client"
  MANUAL_SESSION_URL="https://w365check.tylermiranda.com/#upload=${SESSION}&token=${TOKEN}&slot=client"
  echo "Uploading ephemeral results (15-min TTL) to ${UPLOAD_URL} ..."
  if curl -fsS --proto =https --globoff --max-redirs 0 -X POST \
    -H "Content-Type: application/json; charset=utf-8" \
    -H "X-Write-Token: ${TOKEN}" \
    --data-binary "@${OUT_FILE}" -- "$UPLOAD_URL" >/dev/null; then
    echo "Uploaded! Check your open browser tab to view the merged report."
  else
    echo "Auto-upload failed (corporate firewalls or proxies may block w365check.tylermiranda.com)." >&2
    echo "" >&2
    echo "Option 1 - Upload directly into your active scan session (with all browser checks):" >&2
    echo "  Open this URL in any browser and drop/select ${OUT_FILE}:" >&2
    echo "  ${MANUAL_SESSION_URL}" >&2
    echo "" >&2
    echo "Option 2 - Import locally into your open browser tab:" >&2
    echo "  Copy ${OUT_FILE} to your browser device and click 'Import JSON' at https://w365check.tylermiranda.com." >&2
  fi
fi

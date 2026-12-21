<#
.SYNOPSIS
  W365 & Citrix Connection Analyzer - Transparent Local Companion Script (Windows)

.DESCRIPTION
  Read-only, zero-admin diagnostic script for Windows 10/11 endpoints (and optional
  Windows 365 Cloud PC / Citrix VDA host mode via -HostMode).

  Transparency & Privacy Guarantees:
  - Plain text and SHA-256 verifiable at https://w365check.tylermiranda.com
  - Never asks for Microsoft, Entra, or Citrix credentials.
  - Never collects your Windows username or Wi-Fi SSID name (only radio band/channel/signal).
  - Tests raw UDP 3478 (W365 Shortpath STUN/TURN), raw UDP 443 (Citrix EDT DTLS 1.2),
    HDX Direct STUN NAT mapping, TLS certificate issuers (SSL/MITM inspection check),
    Path MTU, default gateway RTT, VPN/SWG adapters, and Windows App / Citrix Workspace versions.
  - Saves local w365check-results.json (or w365check-host-results.json in -HostMode).
    If -Session and -Token are passed (without -NoUpload), uploads the JSON to a 15-minute
    ephemeral dual-slot session so your open browser tab merges local and Cloud PC / VDA
    results live using the same token.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File "$HOME\Downloads\w365check.ps1" -Session <id> -Token <token>
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File "$HOME\Downloads\w365check.ps1" -HostMode -Profile Citrix -Session <id> -Token <token>
#>
[CmdletBinding()]
param(
  [string]$Session = "",
  [string]$Token = "",
  [ValidateSet("Citrix", "W365", "All")]
  [string]$Profile = "Citrix",
  [string[]]$Plugins = @("zoom", "teams"),
  [string]$WorkspaceFqdn = "",
  [string]$NetScalerFqdn = "",
  [switch]$HostMode,
  [switch]$NoUpload,
  [string]$ApiBase = "https://w365check.tylermiranda.com"
)

$ErrorActionPreference = "SilentlyContinue"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

$StartedAt = (Get-Date).ToUniversalTime().ToString("o")
$Checks = New-Object System.Collections.ArrayList
$PluginTelemetry = [ordered]@{}

function Test-PublicFqdn {
  param([string]$Raw)
  if ([string]::IsNullOrWhiteSpace($Raw)) { return "" }
  $candidate = $Raw.Trim().ToLowerInvariant().TrimEnd(".")
  if ($candidate.Length -lt 4 -or $candidate.Length -gt 253) { return $null }
  if ($candidate -in @("localhost", "localhost.localdomain", "ip6-localhost", "metadata.google.internal")) { return $null }
  if ($candidate -match '^\d{1,3}(\.\d{1,3}){3}$' -or $candidate.Contains(":")) { return $null }
  $labels = $candidate -split "\."
  if ($labels.Count -lt 2) { return $null }
  $tld = $labels[$labels.Count - 1]
  if ($tld -notmatch '^[a-z]{2,24}$' -or $tld -in @("local", "internal", "localhost")) { return $null }
  foreach ($label in $labels) {
    if ($label -notmatch '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$') { return $null }
  }
  return $candidate
}

if (-not [string]::IsNullOrWhiteSpace($WorkspaceFqdn)) {
  $validatedWs = Test-PublicFqdn -Raw $WorkspaceFqdn
  if ($null -eq $validatedWs) {
    Write-Host "Error: -WorkspaceFqdn must be a valid public DNS hostname." -ForegroundColor Red
    exit 1
  }
  $WorkspaceFqdn = $validatedWs
}

if (-not [string]::IsNullOrWhiteSpace($NetScalerFqdn)) {
  $validatedNs = Test-PublicFqdn -Raw $NetScalerFqdn
  if ($null -eq $validatedNs) {
    Write-Host "Error: -NetScalerFqdn must be a valid public DNS hostname." -ForegroundColor Red
    exit 1
  }
  $NetScalerFqdn = $validatedNs
}

function Resolve-EnabledPlugins {
  param([string[]]$RawPlugins)
  $canonical = @("zoom", "teams", "webex", "remotedx")
  $tokens = New-Object System.Collections.Generic.List[string]
  foreach ($entry in $RawPlugins) {
    if ([string]::IsNullOrWhiteSpace($entry)) { continue }
    foreach ($part in ($entry -split ",")) {
      $clean = $part.Trim().ToLowerInvariant()
      if ($clean) { [void]$tokens.Add($clean) }
    }
  }
  if ($tokens.Contains("none")) { return @() }
  if ($tokens.Contains("all")) { return $canonical }
  $out = New-Object System.Collections.Generic.List[string]
  foreach ($id in $canonical) {
    if ($tokens.Contains($id)) { [void]$out.Add($id) }
  }
  return @($out)
}

$EnabledPlugins = @(Resolve-EnabledPlugins -RawPlugins $Plugins)

function Compare-VersionAtLeast {
  param([string]$Actual, [string]$Minimum)
  if ([string]::IsNullOrWhiteSpace($Actual) -or [string]::IsNullOrWhiteSpace($Minimum)) { return $false }
  $aParts = [regex]::Matches($Actual, "\d+") | ForEach-Object { [int]$_.Value }
  $mParts = [regex]::Matches($Minimum, "\d+") | ForEach-Object { [int]$_.Value }
  if ($aParts.Count -eq 0 -or $mParts.Count -eq 0) { return $false }
  $len = [math]::Max($aParts.Count, $mParts.Count)
  for ($i = 0; $i -lt $len; $i++) {
    $av = if ($i -lt $aParts.Count) { $aParts[$i] } else { 0 }
    $mv = if ($i -lt $mParts.Count) { $mParts[$i] } else { 0 }
    if ($av -gt $mv) { return $true }
    if ($av -lt $mv) { return $false }
  }
  return $true
}

function Get-FileVersionSafe {
  param([string]$Path)
  if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path $Path)) { return $null }
  try {
    $vi = (Get-Item $Path -ErrorAction Stop).VersionInfo
    if (-not [string]::IsNullOrWhiteSpace($vi.ProductVersion)) { return $vi.ProductVersion.Trim() }
    if (-not [string]::IsNullOrWhiteSpace($vi.FileVersion)) { return $vi.FileVersion.Trim() }
  } catch {}
  return $null
}

function Get-UninstallMatches {
  param([string]$RegexPattern)
  $roots = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
  )
  $matches = New-Object System.Collections.ArrayList
  foreach ($r in $roots) {
    $items = Get-ItemProperty $r -ErrorAction SilentlyContinue
    foreach ($it in $items) {
      if ($it.DisplayName -and ($it.DisplayName -match $RegexPattern)) {
        [void]$matches.Add($it)
      }
    }
  }
  return @($matches)
}

function Get-CitrixVirtualDriverExList {
  $list = New-Object System.Collections.Generic.List[string]
  foreach ($regPath in @(
    "HKLM:\SOFTWARE\WOW6432Node\Citrix\ICA Client\Engine\Configuration\Advanced\Modules\ICA 3.0",
    "HKLM:\SOFTWARE\Citrix\ICA Client\Engine\Configuration\Advanced\Modules\ICA 3.0"
  )) {
    $val = (Get-ItemProperty $regPath -ErrorAction SilentlyContinue).VirtualDriverEx
    if (-not [string]::IsNullOrWhiteSpace($val)) {
      foreach ($p in ($val -split ",")) {
        $t = $p.Trim()
        if ($t -and -not $list.Contains($t.ToLowerInvariant())) {
          [void]$list.Add($t.ToLowerInvariant())
        }
      }
    }
  }
  return @($list)
}

function Get-CitrixVdaAllowListState {
  $isVda = (Test-Path "HKLM:\SOFTWARE\Citrix\VirtualDesktopAgent") -or
           (Test-Path "HKLM:\SOFTWARE\Citrix\XdServices") -or
           ($null -ne (Get-Service -Name "BrokerAgent" -ErrorAction SilentlyContinue))
  $entries = New-Object System.Collections.Generic.List[string]
  $disabled = $false
  foreach ($vcPath in @(
    "HKLM:\SOFTWARE\Policies\Citrix\VCPolicies",
    "HKLM:\SOFTWARE\WOW6432Node\Policies\Citrix\VCPolicies"
  )) {
    $raw = (Get-ItemProperty $vcPath -ErrorAction SilentlyContinue).VirtualChannelWhiteList
    if ($null -ne $raw) {
      foreach ($line in @($raw)) {
        $s = [string]$line
        if ($s.Trim().ToLowerInvariant() -eq "=disabled=") { $disabled = $true }
        elseif (-not [string]::IsNullOrWhiteSpace($s)) { [void]$entries.Add($s.Trim()) }
      }
    }
  }
  return @{ isVda = [bool]$isVda; disabled = [bool]$disabled; entries = @($entries) }
}

function Test-CitrixVdaChannelsAllowed {
  param(
    [hashtable]$State,
    [string[]]$RequiredPrefixes,
    [bool]$AnyMatch = $false
  )
  if (-not $State.isVda -or $State.disabled) {
    return @{ ok = $true; missing = @(); disabled = $State.disabled }
  }
  $matched = New-Object System.Collections.Generic.List[string]
  $missing = New-Object System.Collections.Generic.List[string]
  foreach ($pref in $RequiredPrefixes) {
    $found = $false
    foreach ($e in $State.entries) {
      if ($e -match ("^" + [regex]::Escape($pref) + "(,|$)")) { $found = $true; break }
    }
    if ($found) { [void]$matched.Add($pref) } else { [void]$missing.Add($pref) }
  }
  $ok = if ($AnyMatch) { $matched.Count -gt 0 } else { $missing.Count -eq 0 }
  return @{ ok = $ok; missing = @($missing); disabled = $false }
}

Write-Host ""
if ($HostMode) {
  Write-Host "W365 & Citrix Connection Analyzer (Cloud PC / VDA Host Mode)" -ForegroundColor Green
  Write-Host "Read-only host diagnostics | Profile: $Profile | Zero credentials | Preserves local device results" -ForegroundColor DarkGray
} else {
  Write-Host "W365 & Citrix Connection Analyzer (Local Companion Script)" -ForegroundColor Green
  Write-Host "Read-only diagnostics | Zero credentials | Never collects OS username or Wi-Fi SSID" -ForegroundColor DarkGray
}
Write-Host ""

function Add-Check {
  param(
    [string]$Id,
    [string]$Category,
    [string]$Name,
    [string]$Target,
    [string]$Protocol,
    [string]$Status,
    [object]$LatencyMs,
    [string]$TlsInspection = "not_applicable",
    [string]$TlsIssuer = $null,
    [string]$Summary,
    [string]$Remediation = $null,
    [bool]$SoftCheck = $false,
    [bool]$IsHostOnly = $false
  )
  $origin = if ($IsHostOnly) { "host_script" } else { "local_script" }
  $item = [ordered]@{
    id            = $Id
    origin        = $origin
    category      = $Category
    name          = $Name
    target        = $Target
    protocol      = $Protocol
    status        = $Status
    latencyMs     = $LatencyMs
    tlsInspection = $TlsInspection
    tlsIssuer     = $TlsIssuer
    summary       = $Summary
    remediation   = $Remediation
    softCheck     = $SoftCheck
    hostOnly      = $IsHostOnly
  }
  [void]$Checks.Add($item)
  $tag = $Status.ToUpper().PadRight(4)
  $lat = if ($null -ne $LatencyMs) { "$LatencyMs ms" } else { "n/a" }
  Write-Host ("  [{0}] {1} ({2}) - {3}" -f $tag, $Name, $lat, $Summary)
}

function Test-TrustedPublicIssuer {
  param([string]$Issuer)
  if ([string]::IsNullOrWhiteSpace($Issuer)) { return $false }
  $trustedPatterns = @(
    "Microsoft", "DigiCert", "GlobalSign", "Sectigo", "Entrust",
    "Baltimore", "Let's Encrypt", "Amazon", "Google Trust", "Cloudflare",
    "Go Daddy", "GoDaddy", "Starfield", "Comodo", "USERTrust", "IdenTrust", "QuoVadis"
  )
  foreach ($pat in $trustedPatterns) {
    if ($Issuer -match [regex]::Escape($pat)) { return $true }
  }
  return $false
}

function Test-TlsEndpoint {
  param(
    [string]$Id,
    [string]$Category,
    [string]$Name,
    [string]$HostName,
    [string]$Remediation,
    [bool]$IsHostOnly = $false
  )
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  try {
    $tcp = New-Object System.Net.Sockets.TcpClient
    $iar = $tcp.BeginConnect($HostName, 443, $null, $null)
    if (-not $iar.AsyncWaitHandle.WaitOne(4500, $false)) {
      $tcp.Close()
      Add-Check -Id $Id -Category $Category -Name $Name -Target $HostName -Protocol "TCP 443" `
        -Status "fail" -LatencyMs $null -TlsInspection "unverified" `
        -Summary "TCP 443 connection timed out." -Remediation $Remediation -IsHostOnly $IsHostOnly
      return
    }
    $tcp.EndConnect($iar)
    $tlsState = @{
      invoked = $false
      errors  = [System.Net.Security.SslPolicyErrors]::None
    }
    $valCb = [System.Net.Security.RemoteCertificateValidationCallback]{
      param($sender, $certificate, $chain, $sslPolicyErrors)
      $tlsState.invoked = $true
      $tlsState.errors = $sslPolicyErrors
      return $true
    }
    $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $valCb)
    $ssl.ReadTimeout = 4500
    $tlsProtocols = [System.Security.Authentication.SslProtocols]::Tls12
    try {
      $tlsProtocols = $tlsProtocols -bor [System.Security.Authentication.SslProtocols]::Tls13
    } catch {}
    try {
      $ssl.AuthenticateAsClient($HostName, $null, $tlsProtocols, $false)
    } catch [System.NotSupportedException] {
      $ssl.AuthenticateAsClient($HostName, $null, [System.Security.Authentication.SslProtocols]::Tls12, $false)
    }
    $sw.Stop()
    $ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
    $issuer = $cert.Issuer
    $ssl.Close()
    $tcp.Close()

    if (-not $tlsState.invoked -or $tlsState.errors -ne [System.Net.Security.SslPolicyErrors]::None) {
      $errLabel = if ($tlsState.invoked) { "$($tlsState.errors)" } else { "ValidationCallbackNotInvoked" }
      Add-Check -Id $Id -Category $Category -Name $Name -Target $HostName -Protocol "TCP 443" `
        -Status "fail" -LatencyMs $ms -TlsInspection "unverified" -TlsIssuer $issuer `
        -Summary "TLS certificate validation failed ($errLabel) for $HostName (issuer: $issuer)." `
        -Remediation $Remediation -IsHostOnly $IsHostOnly
      return
    }

    $trusted = Test-TrustedPublicIssuer -Issuer $issuer
    $tlsStateStr = if ($trusted) { "direct" } else { "inspected" }
    $status = if (-not $trusted) { "fail" } elseif ($ms -gt 220) { "warn" } else { "pass" }
    $summary = if (-not $trusted) {
      "TLS certificate issuer appears to be a proxy/SWG ($issuer). Bypass SSL inspection for $HostName."
    } else {
      "Direct uninspected TLS 443 handshake verified ($ms ms)."
    }
    Add-Check -Id $Id -Category $Category -Name $Name -Target $HostName -Protocol "TCP 443" `
      -Status $status -LatencyMs $ms -TlsInspection $tlsStateStr -TlsIssuer $issuer `
      -Summary $summary -Remediation $Remediation -IsHostOnly $IsHostOnly
  } catch {
    $sw.Stop()
    Add-Check -Id $Id -Category $Category -Name $Name -Target $HostName -Protocol "TCP 443" `
      -Status "fail" -LatencyMs $null -TlsInspection "unverified" `
      -Summary ("TLS/TCP 443 check failed: " + $_.Exception.Message) -Remediation $Remediation -IsHostOnly $IsHostOnly
  }
}

function Invoke-StunBinding {
  param(
    [System.Net.Sockets.UdpClient]$Udp,
    [string]$HostName,
    [int]$Port
  )
  try {
    $ips = @([System.Net.Dns]::GetHostAddresses($HostName) | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork })
    if ($ips.Count -eq 0) { return @{ ok = $false; rttMs = $null; mapped = $null; err = "DNS failed" } }
    $ip = $ips[0]

    $txId = New-Object byte[] 12
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($txId)
    $req = New-Object byte[] 20
    $req[0] = 0x00; $req[1] = 0x01; $req[2] = 0x00; $req[3] = 0x00
    $req[4] = 0x21; $req[5] = 0x12; $req[6] = 0xA4; $req[7] = 0x42
    [Array]::Copy($txId, 0, $req, 8, 12)

    $ep = New-Object System.Net.IPEndPoint($ip, $Port)
    $remoteEp = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    $resp = $null
    $ms = $null
    $lastErr = "Timed out"
    $prevTimeout = $Udp.Client.ReceiveTimeout
    $Udp.Client.ReceiveTimeout = 1400
    try {
      for ($attempt = 1; $attempt -le 2; $attempt++) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
          [void]$Udp.Send($req, $req.Length, $ep)
          $resp = $Udp.Receive([ref]$remoteEp)
          $sw.Stop()
          $ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
          break
        } catch [System.Net.Sockets.SocketException] {
          $sw.Stop()
          $lastErr = $_.Exception.Message
        }
      }
    } finally {
      $Udp.Client.ReceiveTimeout = $prevTimeout
    }

    if ($null -eq $resp) {
      return @{ ok = $false; rttMs = $null; mapped = $null; err = $lastErr }
    }

    if ($resp.Length -lt 20 -or $resp[0] -ne 0x01 -or $resp[1] -ne 0x01) {
      return @{ ok = $false; rttMs = $ms; mapped = $null; err = "Unexpected STUN header" }
    }

    # Parse XOR-MAPPED-ADDRESS (0x0020) when present
    $mapped = $null
    $offset = 20
    while ($offset + 4 -le $resp.Length) {
      $attrType = ($resp[$offset] -shl 8) -bor $resp[$offset + 1]
      $attrLen  = ($resp[$offset + 2] -shl 8) -bor $resp[$offset + 3]
      if ($attrType -eq 0x0020 -and $attrLen -ge 8 -and ($offset + 4 + $attrLen) -le $resp.Length) {
        $family = $resp[$offset + 5]
        if ($family -eq 0x01) {
          $xPort = (($resp[$offset + 6] -shl 8) -bor $resp[$offset + 7]) -bxor 0x2112
          $b1 = $resp[$offset + 8] -bxor 0x21
          $b2 = $resp[$offset + 9] -bxor 0x12
          $b3 = $resp[$offset + 10] -bxor 0xA4
          $b4 = $resp[$offset + 11] -bxor 0x42
          $mapped = "$b1.$b2.$b3.$b4`:$xPort"
        }
      }
      $pad = (4 - ($attrLen % 4)) % 4
      $offset += 4 + $attrLen + $pad
    }
    return @{ ok = $true; rttMs = $ms; mapped = $mapped; ip = $ip.IPAddressToString }
  } catch {
    return @{ ok = $false; rttMs = $null; mapped = $null; err = $_.Exception.Message }
  }
}

function Test-CitrixDtlsUdp443 {
  param(
    [string]$Id,
    [string]$Category,
    [string]$Name,
    [string]$HostName,
    [string]$Remediation,
    [bool]$IsHostOnly = $false
  )
  $udp = New-Object System.Net.Sockets.UdpClient
  $udp.Client.ReceiveTimeout = 1100
  try {
    $ips = @([System.Net.Dns]::GetHostAddresses($HostName) | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork })
    if ($ips.Count -eq 0) {
      Add-Check -Id $Id -Category $Category -Name $Name -Target "$HostName`:443" -Protocol "UDP 443" `
        -Status "warn" -LatencyMs $null -Summary "DNS resolution failed for UDP 443 EDT probe." -Remediation $Remediation -SoftCheck $true -IsHostOnly $IsHostOnly
      return
    }
    $ip = $ips[0]

    # Minimal DTLS 1.2 ClientHello packet (expecting DTLS HelloVerifyRequest ctype=22 ver=0xFEFD/0xFEFF)
    $rand = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rand)
    $body = New-Object System.Collections.Generic.List[byte]
    $body.AddRange([byte[]]@(0xFE, 0xFD))
    $body.AddRange($rand)
    $body.Add(0x00) # session_id len
    $body.Add(0x00) # cookie len
    $body.AddRange([byte[]]@(0x00, 0x04, 0xC0, 0x2F, 0xC0, 0x30)) # cipher suites
    $body.AddRange([byte[]]@(0x01, 0x00)) # compression methods

    $bodyLen = $body.Count
    $bLenHi  = [byte](($bodyLen -shr 16) -band 0xFF)
    $bLenMid = [byte](($bodyLen -shr 8) -band 0xFF)
    $bLenLo  = [byte]($bodyLen -band 0xFF)

    $hs = New-Object System.Collections.Generic.List[byte]
    $hs.Add(0x01) # ClientHello
    $hs.AddRange([byte[]]@($bLenHi, $bLenMid, $bLenLo))
    $hs.AddRange([byte[]]@(0x00, 0x00)) # message_seq
    $hs.AddRange([byte[]]@(0x00, 0x00, 0x00)) # fragment_offset
    $hs.AddRange([byte[]]@($bLenHi, $bLenMid, $bLenLo))
    $hs.AddRange($body)

    $hsLen = $hs.Count
    $hsLenHi = [byte](($hsLen -shr 8) -band 0xFF)
    $hsLenLo = [byte]($hsLen -band 0xFF)

    $rec = New-Object System.Collections.Generic.List[byte]
    $rec.Add(0x16) # Handshake
    $rec.AddRange([byte[]]@(0xFE, 0xFD)) # DTLS 1.2
    $rec.AddRange([byte[]]@(0x00, 0x00)) # epoch
    $rec.AddRange([byte[]]@(0x00, 0x00, 0x00, 0x00, 0x00, 0x00)) # seq
    $rec.AddRange([byte[]]@($hsLenHi, $hsLenLo))
    $rec.AddRange($hs)

    $pkt = $rec.ToArray()
    $ep = New-Object System.Net.IPEndPoint($ip, 443)
    $remoteEp = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)

    # RFC 6347 same-socket DTLS retransmission (up to 3 attempts) to handle transient UDP drops
    $resp = $null
    $ms = $null
    $timedOut = $false
    $lastErr = $null
    for ($attempt = 1; $attempt -le 3; $attempt++) {
      $sw = [System.Diagnostics.Stopwatch]::StartNew()
      try {
        [void]$udp.Send($pkt, $pkt.Length, $ep)
        while ($sw.ElapsedMilliseconds -lt 1100) {
          $remaining = [math]::Max(100, 1100 - [int]$sw.ElapsedMilliseconds)
          $udp.Client.ReceiveTimeout = $remaining
          $candidate = $udp.Receive([ref]$remoteEp)
          if ($remoteEp.Address.Equals($ip) -and $remoteEp.Port -eq 443) {
            $resp = $candidate
            $sw.Stop()
            $ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
            break
          }
        }
        if ($null -ne $resp) { break }
        $timedOut = $true
      } catch [System.Net.Sockets.SocketException] {
        $sw.Stop()
        if ($_.Exception.SocketErrorCode -eq [System.Net.Sockets.SocketError]::TimedOut) {
          $timedOut = $true
        } else {
          $lastErr = $_.Exception.Message
          break
        }
      }
    }

    if ($null -eq $resp) {
      $reason = if ($lastErr) { "UDP 443 DTLS probe failed ($lastErr)." } elseif ($timedOut) { "UDP 443 DTLS probe timed out after 3 attempts; Citrix sessions may fall back to TCP 443." } else { "UDP 443 DTLS probe did not receive a reply." }
      Add-Check -Id $Id -Category $Category -Name $Name -Target "$HostName`:443" -Protocol "UDP 443" `
        -Status "warn" -LatencyMs $null -Summary $reason -Remediation $Remediation -SoftCheck $true -IsHostOnly $IsHostOnly
      return
    }

    # Verify DTLS 1.2 Handshake record (0x16, 0xFEFD/0xFEFF) with HelloVerifyRequest (0x03 at byte 13)
    $validDtls = ($resp.Length -ge 14 -and $resp[0] -eq 0x16 -and $resp[1] -eq 0xFE -and ($resp[2] -eq 0xFD -or $resp[2] -eq 0xFF) -and $resp[13] -eq 0x03)
    if ($validDtls) {
      Add-Check -Id $Id -Category $Category -Name $Name -Target "$HostName`:443" -Protocol "UDP 443 (DTLS 1.2)" `
        -Status "pass" -LatencyMs $ms -TlsInspection "unverified" `
        -Summary "Citrix EDT UDP 443 DTLS 1.2 HelloVerifyRequest received ($ms ms via $ip; certificate verified via TCP 443 check)." -SoftCheck $true -IsHostOnly $IsHostOnly
    } else {
      Add-Check -Id $Id -Category $Category -Name $Name -Target "$HostName`:443" -Protocol "UDP 443" `
        -Status "warn" -LatencyMs $ms -Summary "Received non-DTLS reply on UDP 443; Citrix may fall back to TCP 443." `
        -Remediation $Remediation -SoftCheck $true -IsHostOnly $IsHostOnly
    }
  } catch {
    Add-Check -Id $Id -Category $Category -Name $Name -Target "$HostName`:443" -Protocol "UDP 443" `
      -Status "warn" -LatencyMs $null -Summary ("UDP 443 DTLS probe error: " + $_.Exception.Message) `
      -Remediation $Remediation -SoftCheck $true -IsHostOnly $IsHostOnly
  } finally {
    $udp.Close()
  }
}

# Shared OS, Path MTU, and VPN/SWG/Proxy helpers (NEVER reads OS username or Wi-Fi SSID)
$osCaption = (Get-CimInstance Win32_OperatingSystem).Caption
$osBuild = (Get-CimInstance Win32_OperatingSystem).BuildNumber

function Measure-PathMtu {
  foreach ($payloadSize in @(1472, 1440, 1400, 1372, 1280)) {
    $null = ping.exe -n 1 -f -l $payloadSize -w 1200 1.1.1.1 2>$null
    if ($LASTEXITCODE -eq 0) {
      return ($payloadSize + 28)
    }
  }
  return $null
}

function Get-VpnAndProxyState {
  $vpns = New-Object System.Collections.Generic.List[string]
  $adapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" }
  foreach ($a in $adapters) {
    $desc = "$($a.Name) $($a.InterfaceDescription)"
    foreach ($vendor in @("Zscaler", "GlobalProtect", "AnyConnect", "Cisco Secure", "Netskope", "Cloudflare WARP", "Tailscale", "WireGuard", "Global Secure Access", "Fortinet", "Pulse Secure")) {
      if ($desc -match $vendor -and -not $vpns.Contains($vendor)) { $vpns.Add($vendor) }
    }
  }
  $inetKey = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
  $proxyOn = ($inetKey.ProxyEnable -eq 1) -or (-not [string]::IsNullOrWhiteSpace($inetKey.AutoConfigURL))
  return @{
    vpnList      = $vpns
    proxyEnabled = [bool]$proxyOn
    pacUrl       = $inetKey.AutoConfigURL
  }
}

$pathMtu = Measure-PathMtu
$netEnv = Get-VpnAndProxyState
$vpnList = $netEnv.vpnList
$proxyEnabled = $netEnv.proxyEnabled
$pacUrl = $netEnv.pacUrl

$gwRttMs = $null
$wifiBand = $null; $wifiChannel = $null; $wifiSignal = $null; $wifiLink = $null
$winAppVer = $null; $cwaVer = $null; $teamsOptReady = $null
$natType = "unknown"
$stunResults = New-Object System.Collections.ArrayList
$hostClientPayload = $null
$hostRegion = $null
$popRoutingPayload = $null

function Get-DnsCnameAndIp {
  param([string]$HostName)
  $cnames = New-Object System.Collections.Generic.List[string]
  $resolvedIp = $null
  try {
    $recs = Resolve-DnsName -Name $HostName -Type A -ErrorAction Stop
    foreach ($r in $recs) {
      if ($r.QueryType -eq "CNAME" -and $r.NameHost) {
        [void]$cnames.Add(([string]$r.NameHost).TrimEnd("."))
      } elseif ($r.QueryType -eq "A" -and $r.IPAddress -and -not $resolvedIp) {
        $resolvedIp = [string]$r.IPAddress
      }
    }
  } catch {}
  return @{ cnames = @($cnames); ip = $resolvedIp }
}

function Get-AzureHealthPopHeaders {
  param([string]$Url)
  $edgeRef = $null; $wvdRegion = $null; $setCookie = $null
  try {
    $req = [System.Net.HttpWebRequest]::Create($Url)
    $req.Method = "HEAD"
    $req.Timeout = 3000
    $req.ReadWriteTimeout = 3000
    $req.AllowAutoRedirect = $false
    $resp = $req.GetResponse()
    try {
      $edgeRef = $resp.Headers["x-msedge-ref"]
      $wvdRegion = $resp.Headers["x-ms-wvd-service-region"]
      $setCookie = $resp.Headers["Set-Cookie"]
    } finally {
      $resp.Close()
    }
  } catch [System.Net.WebException] {
    if ($_.Exception.Response) {
      try {
        $edgeRef = $_.Exception.Response.Headers["x-msedge-ref"]
        $wvdRegion = $_.Exception.Response.Headers["x-ms-wvd-service-region"]
        $setCookie = $_.Exception.Response.Headers["Set-Cookie"]
      } catch {}
    }
  } catch {}
  $afdIata = $null
  if ($edgeRef -and ($edgeRef -match "Ref\s+B:\s*([A-Z]{3})")) { $afdIata = $Matches[1].ToUpperInvariant() }
  if (-not $wvdRegion -and $setCookie -and ($setCookie -match "rdgateway-[^-]+-([A-Z0-9]{2,8})-r\d+\.wvd\.microsoft\.com")) {
    $wvdRegion = $Matches[1].ToUpperInvariant()
  }
  return @{ afdIata = $afdIata; wvdRegion = $wvdRegion }
}

function Get-AzureImdsLocation {
  try {
    $req = [System.Net.HttpWebRequest]::Create("http://169.254.169.254/metadata/instance/compute/location?api-version=2021-02-01&format=text")
    $req.Method = "GET"
    $req.Headers.Add("Metadata", "true")
    $req.Timeout = 900
    $req.ReadWriteTimeout = 900
    $resp = $req.GetResponse()
    try {
      $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
      $loc = $reader.ReadToEnd().Trim()
      $reader.Close()
      if ($loc -match "^[a-z0-9]{3,32}$") { return $loc }
    } finally {
      $resp.Close()
    }
  } catch {}
  return $null
}

function Build-DevicePopRouting {
  param([string]$ActiveProfile, [bool]$IsHost, [string]$DetectedHostRegion)
  $azureAfd = $null; $azureW365 = $null; $ctxPrimary = $null; $ctxSc = $null; $hostPop = $null
  if (-not $IsHost) {
    if ($ActiveProfile -eq "All" -or $ActiveProfile -eq "W365") {
      $afd = Get-AzureHealthPopHeaders -Url "https://afdfp-rdgateway-r1.wvd.microsoft.com/api/health"
      $rdw = Get-AzureHealthPopHeaders -Url "https://rdweb.wvd.microsoft.com/api/health"
      $rdwDns = Get-DnsCnameAndIp -HostName "rdweb.wvd.microsoft.com"
      if ($afd.afdIata) {
        $azureAfd = [ordered]@{
          provider   = "azure_afd"
          code       = $afd.afdIata
          label      = "Azure Front Door $($afd.afdIata)"
          region     = $afd.afdIata
          latitude   = $null
          longitude  = $null
          confidence = "device_verified"
          sourceHost = "afdfp-rdgateway-r1.wvd.microsoft.com"
        }
      }
      $gwCode = if ($afd.wvdRegion) { $afd.wvdRegion } elseif ($rdw.wvdRegion) { $rdw.wvdRegion } else { $null }
      if ($gwCode -or $rdwDns.cnames.Count -gt 0) {
        $azureW365 = [ordered]@{
          provider   = "azure_w365"
          code       = if ($gwCode) { $gwCode } else { "W365" }
          label      = if ($gwCode) { "Azure $gwCode" } else { "Windows 365 Gateway" }
          region     = $gwCode
          latitude   = $null
          longitude  = $null
          cnameChain = $rdwDns.cnames
          resolvedIp = $rdwDns.ip
          confidence = "device_verified"
          sourceHost = "afdfp-rdgateway-r1.wvd.microsoft.com"
        }
      }
    }
    if ($ActiveProfile -eq "All" -or $ActiveProfile -eq "Citrix") {
      $c1 = Get-DnsCnameAndIp -HostName "global.g.nssvc.net"
      if ($c1.cnames.Count -gt 0 -or $c1.ip) {
        $ctxPrimary = [ordered]@{
          provider   = "citrix_gateway"
          code       = "citrix-pop"
          label      = "Citrix Gateway PoP"
          region     = $null
          latitude   = $null
          longitude  = $null
          cnameChain = $c1.cnames
          resolvedIp = $c1.ip
          confidence = "device_verified"
          sourceHost = "global.g.nssvc.net"
        }
      }
      $c2 = Get-DnsCnameAndIp -HostName "global-s.g.nssvc.net"
      if ($c2.cnames.Count -gt 0 -or $c2.ip) {
        $ctxSc = [ordered]@{
          provider   = "citrix_gateway"
          code       = "citrix-sc-pop"
          label      = "Citrix Service Continuity PoP"
          region     = $null
          latitude   = $null
          longitude  = $null
          cnameChain = $c2.cnames
          resolvedIp = $c2.ip
          confidence = "device_verified"
          sourceHost = "global-s.g.nssvc.net"
        }
      }
    }
  } else {
    $resolvedHostReg = $DetectedHostRegion
    if (-not $resolvedHostReg) {
      $hostHdr = Get-AzureHealthPopHeaders -Url "https://afdfp-rdgateway-r1.wvd.microsoft.com/api/health"
      if ($hostHdr.wvdRegion) { $resolvedHostReg = $hostHdr.wvdRegion }
    }
    if ($resolvedHostReg) {
      $hostPop = [ordered]@{
        provider   = "cloud_pc_host"
        code       = $resolvedHostReg
        label      = "Cloud PC / VDA ($resolvedHostReg)"
        region     = $resolvedHostReg
        latitude   = $null
        longitude  = $null
        confidence = "device_verified"
        sourceHost = "Cloud PC / VDA Host"
      }
    }
  }
  return [ordered]@{
    userLocation        = $null
    cloudflareEdge      = $null
    azureAfdEdge        = $azureAfd
    azureW365Gateway    = $azureW365
    citrixPrimaryPop    = $ctxPrimary
    citrixContinuityPop = $ctxSc
    hostCloudRegion     = $hostPop
  }
}

if (-not $HostMode) {
# 1. Local Environment (NEVER reads username or Wi-Fi SSID)
$gatewayIp = (Get-NetRoute -DestinationPrefix "0.0.0.0/0" | Sort-Object RouteMetric | Select-Object -First 1).NextHop
if ($gatewayIp) {
  $ping = Test-Connection -ComputerName $gatewayIp -Count 3 -ErrorAction SilentlyContinue
  if ($ping) {
    $gwRttMs = [math]::Round(($ping | Measure-Object -Property ResponseTime -Average).Average, 1)
    $gwStatus = if ($gwRttMs -le 5) { "pass" } elseif ($gwRttMs -le 20) { "warn" } else { "fail" }
    Add-Check -Id "L-LOCAL-GATEWAY" -Category "local_network" -Name "Local Router / Gateway RTT" `
      -Target $gatewayIp -Protocol "ICMP" -Status $gwStatus -LatencyMs $gwRttMs `
      -Summary "Average local router ping $gwRttMs ms." `
      -Remediation "High local gateway latency indicates Wi-Fi congestion or interference; test Ethernet or 5/6 GHz Wi-Fi."
  }
}

# Wi-Fi signal/band/channel ONLY (explicitly skips SSID/BSSID)
$wlanOut = netsh wlan show interfaces 2>$null
if ($wlanOut) {
  foreach ($line in $wlanOut) {
    if ($line -match "^\s*Radio type\s*:\s*(.+)$") { $wifiBand = $Matches[1].Trim() }
    if ($line -match "^\s*Channel\s*:\s*(\d+)$") { $wifiChannel = [int]$Matches[1] }
    if ($line -match "^\s*Signal\s*:\s*(\d+)%") { $wifiSignal = [int]$Matches[1] }
    if ($line -match "^\s*Receive rate \(Mbps\)\s*:\s*([\d\.]+)") { $wifiLink = [double]$Matches[1] }
  }
  if ($null -ne $wifiSignal) {
    $wStatus = if ($wifiSignal -ge 65) { "pass" } elseif ($wifiSignal -ge 40) { "warn" } else { "fail" }
    Add-Check -Id "L-LOCAL-WIFI" -Category "local_network" -Name "Wi-Fi Radio Quality" `
      -Target "$wifiBand (Ch $wifiChannel)" -Protocol "802.11" -Status $wStatus -LatencyMs $gwRttMs `
      -Summary "Signal $wifiSignal% on $wifiBand channel $wifiChannel ($wifiLink Mbps link). SSID intentionally omitted."
  }
}

# Path MTU discovery (critical for Citrix EDT)
if ($null -ne $pathMtu) {
  $mtuStatus = if ($pathMtu -ge 1400) { "pass" } else { "warn" }
  Add-Check -Id "L-LOCAL-MTU" -Category "local_network" -Name "Path MTU Discovery" `
    -Target "1.1.1.1 (DF bit set)" -Protocol "ICMP / IP" -Status $mtuStatus -LatencyMs $null `
    -Summary "Unfragmented Path MTU is $pathMtu bytes." `
    -Remediation "MTU below 1400 bytes can fragment Citrix EDT and RDP Shortpath UDP packets; verify VPN MTU clamping and Citrix EDT MTU Discovery." -SoftCheck $true
}

# Installed Client Versions (Windows App / MSRDC & Citrix Workspace app)
$winAppPkg = Get-AppxPackage -Name "*Windows365*","*MicrosoftCorporationII.Windows365*","*WindowsApp*" | Select-Object -First 1
$winAppVer = if ($winAppPkg) { $winAppPkg.Version } else { $null }
$msrdcExe = @("$env:ProgramFiles\Remote Desktop\msrdcw.exe", "${env:ProgramFiles(x86)}\Remote Desktop\msrdcw.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
$msrdcVer = if ($msrdcExe) { Get-FileVersionSafe -Path $msrdcExe } else { $null }
$cwaKey = Get-ItemProperty "HKLM:\SOFTWARE\WOW6432Node\Citrix\ICA Client","HKLM:\SOFTWARE\Citrix\ICA Client" -ErrorAction SilentlyContinue | Select-Object -First 1
$cwaVer = if ($cwaKey) { $cwaKey.Version } else { $null }
if ($cwaVer) {
  Add-Check -Id "L-CLIENT-CWA" -Category "client_host" -Name "Citrix Workspace App Version" `
    -Target "Local Windows Registry" -Protocol "Client" -Status "pass" -LatencyMs 0 `
    -Summary "Installed Citrix Workspace app version $cwaVer (HDX Direct requires 2409+)."
}

# 1b. Optional VDI Plugin Checks (Default: zoom, teams | Opt-in: webex, remotedx)
$teamsOptReady = $null
$hasWinApp = -not [string]::IsNullOrWhiteSpace($winAppVer)
$hasMsrdc = -not [string]::IsNullOrWhiteSpace($msrdcVer)
$hasCitrix = -not [string]::IsNullOrWhiteSpace($cwaVer)
$scopeW365 = if ($Profile -eq "W365") { $true } elseif ($Profile -eq "Citrix") { $false } else { $hasWinApp -or $hasMsrdc -or (-not $hasCitrix) }
$scopeCitrix = if ($Profile -eq "Citrix") { $true } elseif ($Profile -eq "W365") { $false } else { $hasCitrix -or (-not ($hasWinApp -or $hasMsrdc)) }
$citrixDrivers = @(Get-CitrixVirtualDriverExList)

if ($EnabledPlugins -contains "zoom") {
  $zoomDirs = @("$env:ProgramFiles\ZoomVDIUniversalPlugin", "${env:ProgramFiles(x86)}\ZoomVDIUniversalPlugin") | Where-Object { Test-Path $_ }
  $zoomDll = @(
    "$env:ProgramFiles\ZoomVDIUniversalPlugin\x64\ZoomMedia.dll",
    "$env:ProgramFiles\ZoomVDIUniversalPlugin\ZoomMedia.dll",
    "${env:ProgramFiles(x86)}\ZoomVDIUniversalPlugin\ZoomMedia.dll"
  ) | Where-Object { Test-Path $_ } | Select-Object -First 1
  $zoomVer = Get-FileVersionSafe -Path $zoomDll
  $zoomUninstall = @(Get-UninstallMatches -RegexPattern "Zoom.*VDI.*Plugin|ZoomVDIUniversalPlugin")
  if (-not $zoomVer -and $zoomUninstall.Count -gt 0) { $zoomVer = $zoomUninstall[0].DisplayVersion }
  $zoomReg = (Test-Path "HKLM:\SOFTWARE\ZoomVDIUniversalPlugin") -or (Test-Path "HKLM:\SOFTWARE\Zoom\Vdi\AllInOneMSI")
  $zoomInstalled = ($zoomDirs.Count -gt 0) -or ($null -ne $zoomDll) -or ($zoomUninstall.Count -gt 0) -or $zoomReg

  $zoomAvdHook = Test-Path "HKLM:\SOFTWARE\Microsoft\Terminal Server Client\Default\AddIns\ZoomWVD"
  $zoomCtxMod = (Test-Path "HKLM:\SOFTWARE\WOW6432Node\Citrix\ICA Client\Engine\Configuration\Advanced\Modules\ZoomCitrixMediaPlugin") -or
                (Test-Path "HKLM:\SOFTWARE\Citrix\ICA Client\Engine\Configuration\Advanced\Modules\ZoomCitrixMediaPlugin")
  $zoomCtxDriverEx = $citrixDrivers -contains "zoomcitrixmediaplugin"
  $zoomCtxHook = $zoomCtxMod -and $zoomCtxDriverEx

  $regs = New-Object System.Collections.Generic.List[string]
  if ($zoomAvdHook) { [void]$regs.Add("AVD/W365 (ZoomWVD)") }
  if ($zoomCtxHook) { [void]$regs.Add("Citrix (ZoomCitrixMediaPlugin)") }
  elseif ($zoomCtxMod) { [void]$regs.Add("Citrix (subkey only, missing VirtualDriverEx)") }

  $missingHooks = New-Object System.Collections.Generic.List[string]
  if ($scopeW365 -and ($hasWinApp -or $hasMsrdc -or $Profile -eq "W365") -and -not $zoomAvdHook) { [void]$missingHooks.Add("AVD/W365 AddIn (ZoomWVD)") }
  if ($scopeCitrix -and ($hasCitrix -or $Profile -eq "Citrix") -and -not $zoomCtxHook) { [void]$missingHooks.Add("Citrix VirtualDriverEx (ZoomCitrixMediaPlugin)") }

  $zStatus = if ($zoomInstalled -and $missingHooks.Count -eq 0) { "pass" } else { "warn" }
  $zVerLabel = if ($zoomVer) { "v$zoomVer" } else { "version unknown" }
  $zSummary = if (-not $zoomInstalled) {
    "Zoom VDI Plugin not detected on this Windows endpoint."
  } elseif ($missingHooks.Count -gt 0) {
    "Zoom VDI Plugin ($zVerLabel) installed, but missing hook(s) for active client(s): $($missingHooks -join ', ')."
  } else {
    $regText = if ($regs.Count -gt 0) { " Hooks: $($regs -join ', ')." } else { "" }
    "Zoom VDI Plugin ($zVerLabel) detected.$regText"
  }
  $PluginTelemetry["zoom"] = [ordered]@{
    enabled       = $true
    installed     = [bool]$zoomInstalled
    version       = $zoomVer
    registrations = @($regs)
    detail        = $zSummary
  }
  Add-Check -Id "L-PLUGIN-ZOOM" -Category "client_host" -Name "Zoom VDI Plugin" `
    -Target "ZoomVDIUniversalPlugin / Registry" -Protocol "VDI Plugin" -Status $zStatus -LatencyMs 0 `
    -Summary $zSummary `
    -Remediation "Install the Zoom VDI Universal Plugin for Windows with AVD and/or Citrix components enabled (INSTALLFORAVD / INSTALLFORCITRIX) and verify VirtualDriverEx includes ZoomCitrixMediaPlugin." `
    -SoftCheck $true
}

if ($EnabledPlugins -contains "teams") {
  $slimPkg = Get-AppxPackage -Name "Microsoft.Teams.SlimCore*" | Select-Object -First 1
  $slimInstalled = ($null -ne $slimPkg) -and ($slimPkg.Status -eq "Ok")
  $slimVer = if ($slimPkg) { $slimPkg.Version } else { $null }

  $ctxTeamsDll = @(
    "${env:ProgramFiles(x86)}\Citrix\ICA Client\MsTeamsPluginCitrix.dll",
    "$env:ProgramFiles\Citrix\ICA Client\MsTeamsPluginCitrix.dll"
  ) | Where-Object { Test-Path $_ } | Select-Object -First 1
  $ctxTeamsVer = Get-FileVersionSafe -Path $ctxTeamsDll

  $appxPol = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Appx" -ErrorAction SilentlyContinue
  $appxBlocked = ($appxPol.AllowAllTrustedApps -eq 0) -or ($appxPol.BlockNonAdminUserInstall -eq 1)
  $arsSvc = Get-Service -Name "AppReadiness" -ErrorAction SilentlyContinue
  $arsDisabled = ($null -ne $arsSvc) -and ($arsSvc.StartType -eq "Disabled")

  $issues = New-Object System.Collections.Generic.List[string]
  $regs = New-Object System.Collections.Generic.List[string]
  $clientPrereqOk = $false

  if ($scopeW365 -and ($hasWinApp -or $hasMsrdc -or $Profile -eq "W365")) {
    if ($hasWinApp -and (Compare-VersionAtLeast -Actual $winAppVer -Minimum "2.0.352.0")) {
      [void]$regs.Add("Windows App v$winAppVer")
      $clientPrereqOk = $true
    } elseif ($hasWinApp) {
      [void]$issues.Add("Windows App v$winAppVer is below SlimCore minimum 2.0.352.0")
    } elseif ($hasMsrdc) {
      [void]$issues.Add("Legacy Remote Desktop Client (MSRDC) detected; SlimCore requires Windows App 2.0.352.0+")
    } else {
      [void]$issues.Add("Windows App 2.0.352.0+ not detected")
    }
  }

  if ($scopeCitrix -and ($hasCitrix -or $Profile -eq "Citrix")) {
    if ($ctxTeamsDll) {
      if ($ctxTeamsVer -and -not (Compare-VersionAtLeast -Actual $ctxTeamsVer -Minimum "2024.41.1.1")) {
        [void]$issues.Add("MsTeamsPluginCitrix.dll v$ctxTeamsVer is below minimum 2024.41.1.1")
      } else {
        [void]$regs.Add("Citrix MsTeamsPluginCitrix $(if ($ctxTeamsVer) { "v$ctxTeamsVer" } else { 'installed' })")
        $clientPrereqOk = $true
      }
    } else {
      [void]$issues.Add("MsTeamsPluginCitrix.dll missing from Citrix ICA Client (install via CitrixWorkspaceApp.exe /installMSTeamsPlugin)")
    }
  }

  if ($appxBlocked) { [void]$issues.Add("AppX policy restricts non-admin MSIX staging (HKLM\SOFTWARE\Policies\Microsoft\Windows\Appx)") }
  if ($arsDisabled) { [void]$issues.Add("Windows App Readiness Service (AppReadiness) is Disabled") }

  $stagingReady = $clientPrereqOk -and (-not $appxBlocked) -and (-not $arsDisabled)
  $tStatus = if (($slimInstalled -or $stagingReady) -and $issues.Count -eq 0) { "pass" } else { "warn" }
  $teamsOptReady = ($tStatus -eq "pass")

  $tSummary = if ($issues.Count -gt 0) {
    "Teams SlimCore readiness issue(s): $($issues -join '; ')."
  } elseif ($slimInstalled) {
    "Teams SlimCore MSIX v$slimVer staged (Status: Ok). Client hooks: $($regs -join ', ')."
  } else {
    "Client/plugin prerequisites ready ($($regs -join ', ')); SlimCore MSIX will auto-stage on demand on first Teams VDI call."
  }
  $PluginTelemetry["teams"] = [ordered]@{
    enabled       = $true
    installed     = [bool]$slimInstalled
    version       = if ($slimVer) { $slimVer } else { $ctxTeamsVer }
    registrations = @($regs)
    stagingReady  = [bool]$stagingReady
    detail        = $tSummary
  }
  Add-Check -Id "L-PLUGIN-TEAMS-SLIMCORE" -Category "client_host" -Name "Microsoft Teams SlimCore (VDI 2.0)" `
    -Target "Microsoft.Teams.SlimCore* / Client Plugin" -Protocol "VDI Plugin" -Status $tStatus -LatencyMs 0 `
    -Summary $tSummary `
    -Remediation "Install Windows App 2.0.352.0+ (for W365/AVD) or Citrix Workspace with /installMSTeamsPlugin (MsTeamsPluginCitrix.dll 2024.41.1.1+), allow non-admin MSIX staging, and keep AppReadiness enabled." `
    -SoftCheck $true
}

if ($EnabledPlugins -contains "webex") {
  $webexUninstall = @(Get-UninstallMatches -RegexPattern "Webex.*VDI|Cisco.*VDI.*Plugin|Cisco Teams VDI")
  $webexVer = if ($webexUninstall.Count -gt 0) { $webexUninstall[0].DisplayVersion } else { $null }
  $webexDirs = @(
    "$env:ProgramFiles\Cisco Teams VDI Client",
    "${env:ProgramFiles(x86)}\Cisco Teams VDI Client",
    "$env:ProgramFiles\Cisco Spark VDI",
    "${env:ProgramFiles(x86)}\Cisco Spark VDI"
  ) | Where-Object { Test-Path $_ }

  $avdAddInKeys = Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Terminal Server Client\Default\AddIns" -ErrorAction SilentlyContinue
  $webexAvdHook = $null -ne ($avdAddInKeys | Where-Object { $_.PSChildName -match "Webex|Cisco" } | Select-Object -First 1)
  $webexCtxDriverEx = $null -ne ($citrixDrivers | Where-Object { $_ -match "webex|cisco" } | Select-Object -First 1)
  $webexCtxMod = $false
  foreach ($mRoot in @(
    "HKLM:\SOFTWARE\WOW6432Node\Citrix\ICA Client\Engine\Configuration\Advanced\Modules",
    "HKLM:\SOFTWARE\Citrix\ICA Client\Engine\Configuration\Advanced\Modules"
  )) {
    if (Get-ChildItem $mRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match "Webex|Cisco" }) {
      $webexCtxMod = $true
    }
  }
  $webexCtxHook = $webexCtxMod -or $webexCtxDriverEx
  $webexInstalled = ($webexUninstall.Count -gt 0) -or ($webexDirs.Count -gt 0) -or $webexAvdHook -or $webexCtxHook

  $regs = New-Object System.Collections.Generic.List[string]
  if ($webexAvdHook) { [void]$regs.Add("AVD/W365 AddIn") }
  if ($webexCtxHook) { [void]$regs.Add("Citrix VirtualDriver") }

  $missingHooks = New-Object System.Collections.Generic.List[string]
  if ($scopeW365 -and ($hasWinApp -or $hasMsrdc -or $Profile -eq "W365") -and -not $webexAvdHook) { [void]$missingHooks.Add("AVD/W365 AddIn") }
  if ($scopeCitrix -and ($hasCitrix -or $Profile -eq "Citrix") -and -not $webexCtxHook) { [void]$missingHooks.Add("Citrix VirtualDriverEx") }

  $wStatus = if ($webexInstalled -and $missingHooks.Count -eq 0) { "pass" } else { "warn" }
  $wVerLabel = if ($webexVer) { "v$webexVer" } else { "detected" }
  $wSummary = if (-not $webexInstalled) {
    "Cisco Webex VDI Plugin not detected (standalone desktop Webex App is not a VDI plugin)."
  } elseif ($missingHooks.Count -gt 0) {
    "Webex VDI Plugin ($wVerLabel) found, but missing registration hook(s): $($missingHooks -join ', ')."
  } else {
    "Webex VDI Plugin ($wVerLabel) detected. Hooks: $($regs -join ', ')."
  }
  $PluginTelemetry["webex"] = [ordered]@{
    enabled       = $true
    installed     = [bool]$webexInstalled
    version       = $webexVer
    registrations = @($regs)
    detail        = $wSummary
  }
  Add-Check -Id "L-PLUGIN-WEBEX" -Category "client_host" -Name "Cisco Webex VDI Plugin" `
    -Target "Webex VDI Plugin / VirtualDriverEx" -Protocol "VDI Plugin" -Status $wStatus -LatencyMs 0 `
    -Summary $wSummary `
    -Remediation "Install the Cisco Webex App VDI thin-client plugin matching your VDI platform (Windows App/AVD or Citrix Workspace)." `
    -SoftCheck $true
}

if ($EnabledPlugins -contains "remotedx") {
  $rdxAvdDll = @(
    "$env:ProgramFiles\ControlUp Remote DX - Microsoft\CUEPUX-Plugin.dll",
    "${env:ProgramFiles(x86)}\ControlUp Remote DX - Microsoft\CUEPUX-Plugin.dll"
  ) | Where-Object { Test-Path $_ } | Select-Object -First 1
  $rdxCtxDll = @(
    "${env:ProgramFiles(x86)}\Citrix\ICA Client\cuepux.dll",
    "$env:ProgramFiles\Citrix\ICA Client\cuepux.dll"
  ) | Where-Object { Test-Path $_ } | Select-Object -First 1
  $rdxVer = if ($rdxAvdDll) { Get-FileVersionSafe -Path $rdxAvdDll } elseif ($rdxCtxDll) { Get-FileVersionSafe -Path $rdxCtxDll } else { $null }
  $rdxReg = Test-Path "HKLM:\SOFTWARE\ControlUp\Remote DX"
  $rdxCtxDriver = ($citrixDrivers -contains "cuepux") -or ($null -ne $rdxCtxDll)
  $rdxAvdHook = ($null -ne $rdxAvdDll) -or ($null -ne (Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Terminal Server Client\Default\AddIns" -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match "CUEPUX|ControlUp" } | Select-Object -First 1))
  $rdxInstalled = ($null -ne $rdxAvdDll) -or ($null -ne $rdxCtxDll) -or $rdxReg

  $regs = New-Object System.Collections.Generic.List[string]
  if ($rdxAvdHook) { [void]$regs.Add("W365/AVD (CUEPUX-Plugin.dll)") }
  if ($rdxCtxDriver) { [void]$regs.Add("Citrix (cuepux.dll)") }

  $missingHooks = New-Object System.Collections.Generic.List[string]
  if ($scopeW365 -and ($hasWinApp -or $hasMsrdc -or $Profile -eq "W365") -and -not $rdxAvdHook) { [void]$missingHooks.Add("W365/AVD CUEPUX-Plugin.dll") }
  if ($scopeCitrix -and ($hasCitrix -or $Profile -eq "Citrix") -and -not $rdxCtxDriver) { [void]$missingHooks.Add("Citrix cuepux.dll") }

  $rStatus = if ($rdxInstalled -and $missingHooks.Count -eq 0) { "pass" } else { "warn" }
  $rVerLabel = if ($rdxVer) { "v$rdxVer" } else { "detected" }
  $rSummary = if (-not $rdxInstalled) {
    "ControlUp RemoteDX plugin not detected on this Windows endpoint."
  } elseif ($missingHooks.Count -gt 0) {
    "ControlUp RemoteDX ($rVerLabel) partially installed; missing $($missingHooks -join ', ')."
  } else {
    "ControlUp RemoteDX ($rVerLabel) detected. Hooks: $($regs -join ', ')."
  }
  $PluginTelemetry["remotedx"] = [ordered]@{
    enabled       = $true
    installed     = [bool]$rdxInstalled
    version       = $rdxVer
    registrations = @($regs)
    detail        = $rSummary
  }
  Add-Check -Id "L-PLUGIN-REMOTEDX" -Category "client_host" -Name "ControlUp RemoteDX Plugin" `
    -Target "cuepux.dll / CUEPUX-Plugin.dll" -Protocol "VDI Plugin" -Status $rStatus -LatencyMs 0 `
    -Summary $rSummary `
    -Remediation "Install ControlUp Remote Clients (RemoteDX) for Microsoft AVD/W365 (curdx_windows_microsoft.exe) and/or Citrix Workspace (curdx-windows-citrix.msi)." `
    -SoftCheck $true
}

# 2. Windows 365 Native Deep Probes
if ($Profile -eq "All" -or $Profile -eq "W365") {
  Test-TlsEndpoint -Id "L-W365-RDWEB-TLS" -Category "w365_native" -Name "W365 Web Feed TLS & Cert" `
    -HostName "rdweb.wvd.microsoft.com" -Remediation "Allow TCP 443 to *.wvd.microsoft.com without TLS inspection."
  Test-TlsEndpoint -Id "L-W365-GW-TLS" -Category "w365_native" -Name "W365 AFD Gateway TLS & Cert" `
    -HostName "afdfp-rdgateway-r1.wvd.microsoft.com" -Remediation "Bypass SSL inspection on *.wvd.microsoft.com."

  $udpW365 = New-Object System.Net.Sockets.UdpClient
  $udpW365.Client.ReceiveTimeout = 2800
  $stunW365 = Invoke-StunBinding -Udp $udpW365 -HostName "world.relay.avd.microsoft.com" -Port 3478
  $udpW365.Close()
  if ($stunW365.ok) {
    Add-Check -Id "L-W365-SHORTPATH-UDP" -Category "w365_native" -Name "W365 RDP Shortpath TURN/STUN" `
      -Target "world.relay.avd.microsoft.com:3478" -Protocol "UDP 3478" -Status "pass" -LatencyMs $stunW365.rttMs `
      -Summary "Raw UDP 3478 STUN binding succeeded ($($stunW365.rttMs) ms via $($stunW365.ip))." -SoftCheck $true
  } else {
    Add-Check -Id "L-W365-SHORTPATH-UDP" -Category "w365_native" -Name "W365 RDP Shortpath TURN/STUN" `
      -Target "world.relay.avd.microsoft.com:3478" -Protocol "UDP 3478" -Status "warn" -LatencyMs $null `
      -Summary "Raw UDP 3478 probe timed out ($($stunW365.err)); W365 will fall back to TCP 443." `
      -Remediation "Allow outbound UDP 3478 to 51.5.0.0/16 and bypass VPN/SWG." -SoftCheck $true
  }
}

# 3. Citrix Gateway Rendezvous & HDX Direct Deep Probes
if ($Profile -eq "All" -or $Profile -eq "Citrix") {
  Test-TlsEndpoint -Id "L-CTX-ACCOUNTS-TLS" -Category "citrix_gateway" -Name "Citrix Accounts TLS & Cert" `
    -HostName "accounts.cloud.com" -Remediation "Allow TCP 443 to accounts.cloud.com without SSL inspection."
  Test-TlsEndpoint -Id "L-CTX-POP-TLS" -Category "citrix_gateway" -Name "Citrix Gateway PoP TLS & Cert" `
    -HostName "global.g.nssvc.net" -Remediation "Allow TCP/UDP 443 to *.g.nssvc.net (+ *.akadns.net) without TLS inspection."
  Test-CitrixDtlsUdp443 -Id "L-CTX-EDT-UDP443" -Category "citrix_gateway" -Name "Citrix Gateway EDT (DTLS UDP 443)" `
    -HostName "global.g.nssvc.net" -Remediation "Allow outbound UDP 443 (DTLS 1.2) to *.g.nssvc.net."
  Test-CitrixDtlsUdp443 -Id "L-CTX-EDT-SC-UDP443" -Category "citrix_gateway" -Name "Citrix Service Continuity EDT" `
    -HostName "global-s.g.nssvc.net" -Remediation "Allow outbound UDP 443 (DTLS 1.2) to global-s.g.nssvc.net."

  # Single shared local UDP socket across all 3 official HDX Direct STUN servers to classify NAT mapping accurately
  $sharedUdp = New-Object System.Net.Sockets.UdpClient(0)
  $sharedUdp.Client.ReceiveTimeout = 2500
  $mappedEndpoints = New-Object System.Collections.Generic.List[string]
  $fastestStunMs = $null
  foreach ($srv in @(
    @{ h = "stun.cloud.com"; p = 3478 },
    @{ h = "stun.cloudflare.com"; p = 3478 },
    @{ h = "stun.l.google.com"; p = 19302 }
  )) {
    $res = Invoke-StunBinding -Udp $sharedUdp -HostName $srv.h -Port $srv.p
    [void]$stunResults.Add([ordered]@{
      server        = "$($srv.h):$($srv.p)"
      reachable     = [bool]$res.ok
      rttMs         = $res.rttMs
      mappedAddress = $res.mapped
    })
    if ($res.ok) {
      if ($null -eq $fastestStunMs -or $res.rttMs -lt $fastestStunMs) { $fastestStunMs = $res.rttMs }
      if ($res.mapped -and -not $mappedEndpoints.Contains($res.mapped)) { $mappedEndpoints.Add($res.mapped) }
    }
  }
  $sharedUdp.Close()

  $okCount = ($stunResults | Where-Object { $_.reachable }).Count
  if ($okCount -eq 0) {
    $natType = "blocked"
    Add-Check -Id "L-CTX-HDX-STUN" -Category "citrix_hdx_direct" -Name "HDX Direct Raw STUN & NAT Mapping" `
      -Target "stun.cloud.com / cloudflare / google" -Protocol "UDP 3478 / 19302" -Status "warn" -LatencyMs $null `
      -Summary "All 3 Citrix HDX Direct STUN servers timed out over UDP; HDX Direct will fall back to Gateway." `
      -Remediation "Allow outbound UDP 3478 and 19302." -SoftCheck $true
  } else {
    $natType = if ($mappedEndpoints.Count -le 1) { "endpoint_independent" } else { "symmetric" }
    $st = if ($natType -eq "endpoint_independent") { "pass" } else { "warn" }
    $cloudMissed = (-not $stunResults[0].reachable) -and ($okCount -ge 1)
    $fbNote = if ($cloudMissed) { " Primary stun.cloud.com timed out; official fallback STUN servers succeeded." } else { "" }
    Add-Check -Id "L-CTX-HDX-STUN" -Category "citrix_hdx_direct" -Name "HDX Direct Raw STUN & NAT Mapping" `
      -Target "STUN UDP 3478 / 19302 ($okCount/3)" -Protocol "UDP 3478 / 19302" -Status $st -LatencyMs $fastestStunMs `
      -Summary ("NAT classified as $natType ($okCount/3 STUN servers replied, $fastestStunMs ms).$fbNote") -SoftCheck $true
  }
}

# 4. Optional Custom Citrix Workspace & NetScaler Gateway FQDN
if (-not [string]::IsNullOrWhiteSpace($WorkspaceFqdn)) {
  Test-TlsEndpoint -Id "L-CTX-CUSTOM-WS-TLS" -Category "citrix_custom" -Name "Custom Citrix Workspace TLS" `
    -HostName $WorkspaceFqdn -Remediation "Allow TCP 443 to $WorkspaceFqdn without TLS inspection."
}
if (-not [string]::IsNullOrWhiteSpace($NetScalerFqdn)) {
  Test-TlsEndpoint -Id "L-CTX-CUSTOM-NS-TLS" -Category "citrix_custom" -Name "Custom NetScaler Gateway TLS" `
    -HostName $NetScalerFqdn -Remediation "Allow TCP 443 to $NetScalerFqdn without TLS inspection."
  Test-CitrixDtlsUdp443 -Id "L-CTX-CUSTOM-NETSCALER-UDP" -Category "citrix_custom" -Name "Custom NetScaler Gateway EDT" `
    -HostName $NetScalerFqdn -Remediation "Allow outbound UDP 443 (DTLS 1.2) to $NetScalerFqdn."
}

} else {
# 5. Cloud PC / Citrix VDA Host Mode (-HostMode: strictly host-only, profile- & plugin-gated)
$vdaState = Get-CitrixVdaAllowListState
$rdAgentSvc = Get-Service -Name "RDAgentBootLoader","RDAgent" -ErrorAction SilentlyContinue | Select-Object -First 1
$avdAgentStatus = if ($rdAgentSvc) { [string]$rdAgentSvc.Status } else { $null }
$isCloudPcMarker = (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows365") -or
                   (Test-Path "HKLM:\SOFTWARE\Microsoft\CloudPC") -or
                   ($null -ne (Get-Service -Name "CloudPCRedirector","W365*" -ErrorAction SilentlyContinue | Select-Object -First 1))
$isAvdMarker = ($null -ne $rdAgentSvc) -or ((Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Teams" -ErrorAction SilentlyContinue).IsWVDEnvironment -eq 1)
$hostType = if ($vdaState.isVda) {
  "citrix_vda"
} elseif ($isCloudPcMarker) {
  "w365_cloud_pc"
} elseif ($isAvdMarker) {
  "avd"
} else {
  "windows_host"
}

$vdaVersion = $null
$vdaServiceStatus = $null
$rendezvousV2Enabled = $null
$hdxDirectFwReady = $null
$rdpShortpathConfigured = $null
$hostRegion = Get-AzureImdsLocation

# Host Path MTU discovery
if ($null -ne $pathMtu) {
  $mtuStatus = if ($pathMtu -ge 1400) { "pass" } else { "warn" }
  Add-Check -Id "C-HOST-MTU" -Category "local_network" -Name "Host Path MTU Discovery" `
    -Target "1.1.1.1 (DF bit set)" -Protocol "ICMP / IP" -Status $mtuStatus -LatencyMs $null `
    -Summary "Unfragmented host Path MTU is $pathMtu bytes." `
    -Remediation "MTU below 1400 bytes on the Cloud PC / VDA can fragment Citrix EDT and RDP Shortpath UDP packets; review virtual NIC and VPN/SWG MTU settings." `
    -SoftCheck $true -IsHostOnly $true
}

# 5a. Windows 365 / AVD Host Checks (ONLY when Profile is All or W365)
if ($Profile -eq "All" -or $Profile -eq "W365") {
  Test-TlsEndpoint -Id "C-W365-RDWEB-TLS" -Category "w365_native" -Name "Cloud PC Outbound W365 Web Feed TLS" `
    -HostName "rdweb.wvd.microsoft.com" -Remediation "Allow outbound TCP 443 from the Cloud PC / AVD host to *.wvd.microsoft.com without TLS inspection." -IsHostOnly $true
  Test-TlsEndpoint -Id "C-W365-RDBROKER-TLS" -Category "w365_native" -Name "Cloud PC Outbound AVD Broker TLS" `
    -HostName "rdbroker.wvd.microsoft.com" -Remediation "Allow outbound TCP 443 from the Cloud PC / AVD host to rdbroker.wvd.microsoft.com without TLS inspection." -IsHostOnly $true
  Test-TlsEndpoint -Id "C-W365-GW-TLS" -Category "w365_native" -Name "Cloud PC Outbound RD Gateway TLS" `
    -HostName "afdfp-rdgateway-r1.wvd.microsoft.com" -Remediation "Allow outbound TCP 443 from the Cloud PC / AVD host to *.wvd.microsoft.com without SSL/SWG inspection." -IsHostOnly $true

  $udpHostW365 = New-Object System.Net.Sockets.UdpClient
  $udpHostW365.Client.ReceiveTimeout = 2800
  $stunHostW365 = Invoke-StunBinding -Udp $udpHostW365 -HostName "world.relay.avd.microsoft.com" -Port 3478
  $udpHostW365.Close()
  if ($stunHostW365.ok) {
    Add-Check -Id "C-W365-SHORTPATH-UDP" -Category "w365_native" -Name "Cloud PC Outbound Shortpath UDP 3478" `
      -Target "world.relay.avd.microsoft.com:3478" -Protocol "UDP 3478" -Status "pass" -LatencyMs $stunHostW365.rttMs `
      -Summary "Cloud PC outbound UDP 3478 STUN binding succeeded ($($stunHostW365.rttMs) ms via $($stunHostW365.ip))." `
      -SoftCheck $true -IsHostOnly $true
  } else {
    Add-Check -Id "C-W365-SHORTPATH-UDP" -Category "w365_native" -Name "Cloud PC Outbound Shortpath UDP 3478" `
      -Target "world.relay.avd.microsoft.com:3478" -Protocol "UDP 3478" -Status "warn" -LatencyMs $null `
      -Summary "Cloud PC outbound UDP 3478 timed out ($($stunHostW365.err)); sessions will fall back to TCP 443." `
      -Remediation "Allow outbound UDP 3478 from the Cloud PC / AVD subnet to 51.5.0.0/16 (world.relay.avd.microsoft.com) and bypass firewall/SWG UDP inspection." `
      -SoftCheck $true -IsHostOnly $true
  }

  $tsPol = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" -ErrorAction SilentlyContinue
  $udpDisabled = ($null -ne $tsPol) -and ($tsPol.SelectTransport -eq 1 -or $tsPol.fClientDisableUDP -eq 1)
  $iceExplicitOff = ($null -ne $tsPol) -and ($tsPol.ICEPolicy -eq 1)
  $rdpShortpathConfigured = (-not $udpDisabled) -and (-not $iceExplicitOff)
  $w365HostIssues = New-Object System.Collections.Generic.List[string]
  if ($udpDisabled) { [void]$w365HostIssues.Add("Terminal Services policy disables UDP transport (SelectTransport=1)") }
  if ($iceExplicitOff) { [void]$w365HostIssues.Add("RDP Shortpath ICEPolicy explicitly disables Shortpath") }
  if ($rdAgentSvc -and $rdAgentSvc.Status -ne "Running") { [void]$w365HostIssues.Add("AVD Agent service ($($rdAgentSvc.Name)) is $($rdAgentSvc.Status)") }

  $w365CfgStatus = if ($w365HostIssues.Count -eq 0) { "pass" } else { "warn" }
  $agentNote = if ($rdAgentSvc) { "$($rdAgentSvc.Name): $($rdAgentSvc.Status)" } else { "Standard Windows/Cloud PC RDP stack" }
  $w365CfgSummary = if ($w365HostIssues.Count -eq 0) {
    "W365 / AVD host UDP & Shortpath policies are not blocked ($agentNote)."
  } else {
    "W365 / AVD host config issue(s): $($w365HostIssues -join '; ')."
  }
  Add-Check -Id "C-W365-HOST-CONFIG" -Category "client_host" -Name "Cloud PC / AVD RDP Shortpath Config" `
    -Target "Terminal Services Policy / RDAgent" -Protocol "VDI Host" -Status $w365CfgStatus -LatencyMs 0 `
    -Summary $w365CfgSummary `
    -Remediation "Ensure Terminal Services policy allows UDP/RDP Shortpath (avoid SelectTransport=1 or ICEPolicy=1) and confirm RDAgentBootLoader is running on AVD/Cloud PC hosts." `
    -SoftCheck $true -IsHostOnly $true
}

# 5b. Citrix VDA Host Checks (ONLY when Profile is All or Citrix)
if ($Profile -eq "All" -or $Profile -eq "Citrix") {
  Test-TlsEndpoint -Id "C-CTX-REG-TLS" -Category "citrix_gateway" -Name "VDA Registration PoP (reg.c.nssvc.net)" `
    -HostName "reg.c.nssvc.net" -Remediation "Allow VDA outbound TCP 443 to reg.c.nssvc.net (*.c.nssvc.net) without TLS inspection." -IsHostOnly $true
  Test-TlsEndpoint -Id "C-CTX-HDXPLUS-REG" -Category "citrix_gateway" -Name "HDX Plus Cloud PC Registration" `
    -HostName "api.cloud.com" -Remediation "Allow Cloud PC / VDA outbound TCP 443 to api.cloud.com (/cloudpcregistration) and *.apps.cloud.com." -IsHostOnly $true
  Test-TlsEndpoint -Id "C-CTX-GW-TLS" -Category "citrix_gateway" -Name "VDA Outbound Citrix Gateway PoP TLS" `
    -HostName "global.g.nssvc.net" -Remediation "Allow VDA outbound TCP 443 to *.g.nssvc.net without SSL inspection." -IsHostOnly $true
  Test-CitrixDtlsUdp443 -Id "C-CTX-EDT-UDP443" -Category "citrix_gateway" -Name "VDA Outbound Citrix EDT (UDP 443)" `
    -HostName "global.g.nssvc.net" -Remediation "Allow VDA outbound UDP 443 (DTLS 1.2) to *.g.nssvc.net for Rendezvous v2 EDT." -IsHostOnly $true

  if (-not [string]::IsNullOrWhiteSpace($NetScalerFqdn)) {
    Test-TlsEndpoint -Id "C-CTX-CUSTOM-NS-TLS" -Category "citrix_custom" -Name "VDA Outbound Custom NetScaler TLS" `
      -HostName $NetScalerFqdn -Remediation "Allow VDA outbound TCP 443 to $NetScalerFqdn without TLS inspection." -IsHostOnly $true
  }

  $vdaReg = Get-ItemProperty "HKLM:\SOFTWARE\Citrix\VirtualDesktopAgent" -ErrorAction SilentlyContinue
  $vdaUninstall = @(Get-UninstallMatches -RegexPattern "Citrix Virtual Delivery Agent|Citrix VDA|Citrix XenDesktop.*VDA")
  $vdaVersion = if ($vdaReg.ProductVersion) { [string]$vdaReg.ProductVersion } elseif ($vdaReg.Version) { [string]$vdaReg.Version } elseif ($vdaUninstall.Count -gt 0) { [string]$vdaUninstall[0].DisplayVersion } else { $null }
  $brokerSvc = Get-Service -Name "BrokerAgent" -ErrorAction SilentlyContinue
  $vdaServiceStatus = if ($brokerSvc) { [string]$brokerSvc.Status } else { $null }

  # Read-only Rendezvous v2 and HDX Direct policy/firewall checks
  $icaPol = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Citrix\ICAPolicies" -ErrorAction SilentlyContinue
  if ($null -ne $icaPol) {
    if ($null -ne $icaPol.RendezvousProtocol) {
      $rendezvousV2Enabled = ([int]$icaPol.RendezvousProtocol -ge 2)
    } elseif ($null -ne $icaPol.EnableRendezvous) {
      $rendezvousV2Enabled = ([int]$icaPol.EnableRendezvous -eq 1)
    }
  }
  $hdxFwRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
    ($_.DisplayName -match "HDX Direct|Citrix.*EDT|Citrix.*CGP|Citrix.*ICA") -and $_.Enabled -eq "True"
  })
  $hdxDirectFwReady = if ($vdaState.isVda) { ($hdxFwRules.Count -gt 0) } else { $null }

  $vdaIssues = New-Object System.Collections.Generic.List[string]
  if (-not $vdaState.isVda) {
    [void]$vdaIssues.Add("Citrix Virtual Delivery Agent (VDA) not detected on this host")
  } else {
    if ($brokerSvc -and $brokerSvc.Status -ne "Running") {
      [void]$vdaIssues.Add("Citrix Desktop Service (BrokerAgent) is $($brokerSvc.Status)")
    }
    if ($rendezvousV2Enabled -eq $false) {
      [void]$vdaIssues.Add("Rendezvous v2 policy appears disabled in HKLM\SOFTWARE\Policies\Citrix\ICAPolicies")
    }
  }
  $vdaCfgStatus = if ($vdaIssues.Count -eq 0) { "pass" } else { "warn" }
  $vdaVerText = if ($vdaVersion) { "VDA v$vdaVersion" } else { "VDA detected" }
  $vdaSvcLabel = if ($vdaServiceStatus) { $vdaServiceStatus } else { "installed" }
  $rdvText = if ($rendezvousV2Enabled -eq $true) { "Rendezvous v2 enabled" } elseif ($rendezvousV2Enabled -eq $false) { "Rendezvous disabled" } else { "Rendezvous policy not set locally (Studio/DaaS managed)" }
  $vdaCfgSummary = if ($vdaIssues.Count -eq 0) {
    "$vdaVerText ($vdaSvcLabel). $rdvText."
  } else {
    "Citrix VDA host issue(s): $($vdaIssues -join '; ')."
  }
  Add-Check -Id "C-CTX-VDA-CONFIG" -Category "client_host" -Name "Citrix VDA, Rendezvous v2 & Firewall" `
    -Target "BrokerAgent / ICAPolicies / Firewall" -Protocol "VDI Host" -Status $vdaCfgStatus -LatencyMs 0 `
    -Summary $vdaCfgSummary `
    -Remediation "Install/verify Citrix VDA, ensure BrokerAgent is Running, enable Rendezvous v2 in Citrix Studio/Web Studio, and verify VDA firewall rules allow HDX/EDT and HDX Direct." `
    -SoftCheck $true -IsHostOnly $true
}

# 5c. Host-Side VDI Plugin & Virtual Channel Checks (strictly scoped by -Profile and -Plugins)
$hostCheckCitrixVc = ($Profile -eq "All" -or $Profile -eq "Citrix") -and $vdaState.isVda
$hostCheckW365Env = ($Profile -eq "W365") -or ($Profile -eq "All" -and (-not $vdaState.isVda -or $isCloudPcMarker -or $isAvdMarker))

if ($EnabledPlugins -contains "zoom") {
  $zoomHostInstall = (@(Get-UninstallMatches -RegexPattern "Zoom.*VDI" | Where-Object { $_.DisplayName -notmatch "Plugin" }).Count -gt 0) -or
                     (Test-Path "$env:ProgramFiles\ZoomVDI\bin\Zoom.exe") -or
                     (Test-Path "${env:ProgramFiles(x86)}\ZoomVDI\bin\Zoom.exe")
  $vcZoom = Test-CitrixVdaChannelsAllowed -State $vdaState -RequiredPrefixes @("ZOOMHDX", "ZOOMHDC", "ZOOMHDA", "ZOOMHDS", "ZOOMHDV")
  $zhIssues = New-Object System.Collections.Generic.List[string]
  if (-not $zoomHostInstall) { [void]$zhIssues.Add("Zoom VDI host client not detected") }
  if ($hostCheckCitrixVc -and -not $vcZoom.ok) { [void]$zhIssues.Add("Citrix VirtualChannelWhiteList missing: $($vcZoom.missing -join ', ')") }
  $zhStatus = if ($zhIssues.Count -eq 0) { "pass" } else { "warn" }
  $zhSummary = if ($zhIssues.Count -eq 0) {
    if ($hostCheckCitrixVc) { "Zoom VDI host client installed and Citrix VirtualChannelWhiteList allows Zoom channels." } else { "Zoom VDI host client installed." }
  } else {
    "Zoom VDI host issue(s): $($zhIssues -join '; ')."
  }
  $PluginTelemetry["zoom"] = [ordered]@{
    enabled   = $true
    installed = [bool]$zoomHostInstall
    hostReady = ($zhStatus -eq "pass")
    detail    = $zhSummary
  }
  Add-Check -Id "C-PLUGIN-ZOOM" -Category "client_host" -Name "Zoom VDI Host & Virtual Channels" `
    -Target "ZoomVDI / VCPolicies" -Protocol "VDI Host" -Status $zhStatus -LatencyMs 0 `
    -Summary $zhSummary `
    -Remediation "Install the Zoom VDI host client on the Cloud PC/VDA and allow ZOOMHDX, ZOOMHDC, ZOOMHDA, ZOOMHDS, ZOOMHDV (plus 1ZOOMAUS for plugin management) in Citrix Virtual Channel Allow List." `
    -SoftCheck $true -IsHostOnly $true
}

if ($EnabledPlugins -contains "teams") {
  $teamsHostPkg = Get-AppxPackage -Name "MSTeams" | Select-Object -First 1
  $teamsHostVer = if ($teamsHostPkg) { $teamsHostPkg.Version } else { $null }
  $isWvdReg = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Teams" -ErrorAction SilentlyContinue).IsWVDEnvironment
  $vcTeams = Test-CitrixVdaChannelsAllowed -State $vdaState -RequiredPrefixes @("MSTEAMS", "MSTEAM1", "MSTEAM2")
  $thIssues = New-Object System.Collections.Generic.List[string]
  if (-not $teamsHostVer) {
    [void]$thIssues.Add("New Microsoft Teams (MSTeams) package not detected on host")
  } else {
    $minHostVer = if ($Profile -eq "Citrix" -or $hostCheckCitrixVc) { "24295.605.3225.8804" } else { "24193.1805.3040.8975" }
    if (-not (Compare-VersionAtLeast -Actual $teamsHostVer -Minimum $minHostVer)) {
      [void]$thIssues.Add("Host Teams v$teamsHostVer is below SlimCore minimum $minHostVer")
    }
  }
  if ($hostCheckW365Env -and $isWvdReg -ne 1) {
    [void]$thIssues.Add("HKLM\SOFTWARE\Microsoft\Teams\IsWVDEnvironment is not set to 1")
  }
  if ($hostCheckCitrixVc -and -not $vcTeams.ok) {
    [void]$thIssues.Add("Citrix VirtualChannelWhiteList missing: $($vcTeams.missing -join ', ')")
  }
  $thStatus = if ($thIssues.Count -eq 0) { "pass" } else { "warn" }
  $thSummary = if ($thIssues.Count -eq 0) {
    "Teams SlimCore host prerequisites verified (MSTeams v$teamsHostVer)."
  } else {
    "Teams SlimCore host issue(s): $($thIssues -join '; ')."
  }
  $PluginTelemetry["teams"] = [ordered]@{
    enabled   = $true
    installed = [bool](-not [string]::IsNullOrWhiteSpace($teamsHostVer))
    version   = $teamsHostVer
    hostReady = ($thStatus -eq "pass")
    detail    = $thSummary
  }
  Add-Check -Id "C-PLUGIN-TEAMS-SLIMCORE" -Category "client_host" -Name "Teams SlimCore Host & VDA Channels" `
    -Target "MSTeams / IsWVDEnvironment / VCPolicies" -Protocol "VDI Host" -Status $thStatus -LatencyMs 0 `
    -Summary $thSummary `
    -Remediation "Update New Teams on the host (24193.1805.3040.8975+ W365 / 24295.605.3225.8804+ Citrix), set HKLM\SOFTWARE\Microsoft\Teams\IsWVDEnvironment=1 on W365/AVD, and allow MSTEAMS, MSTEAM1, MSTEAM2 in Citrix Studio." `
    -SoftCheck $true -IsHostOnly $true
}

if ($EnabledPlugins -contains "webex") {
  $vdi64 = (Get-ItemProperty "HKLM:\SOFTWARE\Webex\NativeVDI" -ErrorAction SilentlyContinue).VDIFeatureEnabled
  $vdi32 = (Get-ItemProperty "HKLM:\SOFTWARE\WOW6432Node\Webex\NativeVDI" -ErrorAction SilentlyContinue).VDIFeatureEnabled
  $vdiFlagOn = ($vdi64 -eq 1) -or ($vdi32 -eq 1)
  $vcWebex = Test-CitrixVdaChannelsAllowed -State $vdaState -RequiredPrefixes @("CSCOMT", "CISCO") -AnyMatch $true
  $whIssues = New-Object System.Collections.Generic.List[string]
  if (-not $vdiFlagOn) { [void]$whIssues.Add("Webex NativeVDI VDIFeatureEnabled=1 registry value not detected") }
  if ($hostCheckCitrixVc -and -not $vcWebex.ok) { [void]$whIssues.Add("Citrix VirtualChannelWhiteList does not include CSCOMT or CISCO") }
  $whStatus = if ($whIssues.Count -eq 0) { "pass" } else { "warn" }
  $whSummary = if ($whIssues.Count -eq 0) {
    "Webex VDI host configuration verified (VDIFeatureEnabled=1)."
  } else {
    "Webex VDI host issue(s): $($whIssues -join '; ')."
  }
  $PluginTelemetry["webex"] = [ordered]@{
    enabled   = $true
    installed = [bool]$vdiFlagOn
    hostReady = ($whStatus -eq "pass")
    detail    = $whSummary
  }
  Add-Check -Id "C-PLUGIN-WEBEX" -Category "client_host" -Name "Webex VDI Host & Virtual Channels" `
    -Target "Webex\NativeVDI / VCPolicies" -Protocol "VDI Host" -Status $whStatus -LatencyMs 0 `
    -Summary $whSummary `
    -Remediation "Install Webex App with ENABLEVDI=1, verify HKLM\SOFTWARE\Webex\NativeVDI\VDIFeatureEnabled=1, and allow CSCOMT/CISCO in Citrix Virtual Channel Allow List." `
    -SoftCheck $true -IsHostOnly $true
}

if ($EnabledPlugins -contains "remotedx") {
  $cuHelper = Get-ChildItem "$env:ProgramFiles\Smart-X\ControlUpAgent" -Filter "cuAgentHelper.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
  $vcRdx = Test-CitrixVdaChannelsAllowed -State $vdaState -RequiredPrefixes @("CUEPUX")
  $rhIssues = New-Object System.Collections.Generic.List[string]
  if (-not $cuHelper) { [void]$rhIssues.Add("ControlUp Agent helper (cuAgentHelper.exe) not found") }
  if ($hostCheckCitrixVc -and -not $vcRdx.ok) { [void]$rhIssues.Add("Citrix VirtualChannelWhiteList missing CUEPUX") }
  $rhStatus = if ($rhIssues.Count -eq 0) { "pass" } else { "warn" }
  $rhSummary = if ($rhIssues.Count -eq 0) {
    "ControlUp Agent & CUEPUX virtual channel host readiness verified."
  } else {
    "ControlUp RemoteDX host issue(s): $($rhIssues -join '; ')."
  }
  $PluginTelemetry["remotedx"] = [ordered]@{
    enabled   = $true
    installed = [bool]($null -ne $cuHelper)
    hostReady = ($rhStatus -eq "pass")
    detail    = $rhSummary
  }
  Add-Check -Id "C-PLUGIN-REMOTEDX" -Category "client_host" -Name "ControlUp RemoteDX Host & CUEPUX Channel" `
    -Target "ControlUpAgent / VCPolicies" -Protocol "VDI Host" -Status $rhStatus -LatencyMs 0 `
    -Summary $rhSummary `
    -Remediation "Ensure ControlUp Agent is installed on the host and add CUEPUX,C:\Program Files\Smart-X\ControlUpAgent\Version *\cuAgentHelper.exe to the Citrix Virtual Channel Allow List." `
    -SoftCheck $true -IsHostOnly $true
}

$hostClientPayload = [ordered]@{
  osName                 = $osCaption
  osBuild                = $osBuild
  deviceHostname         = $env:COMPUTERNAME
  hostType               = $hostType
  pathMtu                = $pathMtu
  vpnOrSwgDetected       = $vpnList
  proxyConfigured        = [bool]$proxyEnabled
  proxyPacUrl            = $pacUrl
  vdaVersion             = $vdaVersion
  vdaServiceStatus       = $vdaServiceStatus
  rendezvousV2Enabled    = $rendezvousV2Enabled
  hdxDirectFirewallReady = $hdxDirectFwReady
  rdpShortpathConfigured = $rdpShortpathConfigured
  avdAgentStatus         = $avdAgentStatus
  hostRegion             = $hostRegion
  plugins                = $PluginTelemetry
}
}

$popRoutingPayload = Build-DevicePopRouting -ActiveProfile $Profile -IsHost ([bool]$HostMode) -DetectedHostRegion $hostRegion

$CompletedAt = (Get-Date).ToUniversalTime().ToString("o")
$sources = if ($HostMode) { @("host_script") } else { @("local_script") }

$report = [ordered]@{
  schemaVersion = "1.0"
  context       = [ordered]@{
    profile        = $Profile.ToLower()
    enabledPlugins = $EnabledPlugins
    workspaceFqdn  = $WorkspaceFqdn
    netscalerFqdn  = $NetScalerFqdn
    startedAt      = $StartedAt
    completedAt    = $CompletedAt
    sources        = $sources
  }
  edge          = $null
  speed         = $null
  webrtc        = if (-not $HostMode -and $stunResults.Count -gt 0) {
    [ordered]@{
      natType      = $natType
      reflexiveIps = @()
      hasIpv4      = $true
      hasIpv6      = $false
      stunResults  = $stunResults
    }
  } else { $null }
  localClient   = if (-not $HostMode) {
    [ordered]@{
      osName                 = $osCaption
      osBuild                = $osBuild
      deviceHostname         = $env:COMPUTERNAME
      wifiBand               = $wifiBand
      wifiChannel            = $wifiChannel
      wifiSignalPct          = $wifiSignal
      wifiLinkMbps           = $wifiLink
      gatewayRttMs           = $gwRttMs
      pathMtu                = $pathMtu
      vpnOrSwgDetected       = $vpnList
      proxyConfigured        = [bool]$proxyEnabled
      proxyPacUrl            = $pacUrl
      windowsAppVersion      = $winAppVer
      citrixWorkspaceVersion = $cwaVer
      teamsOptimizationReady = $teamsOptReady
      plugins                = $PluginTelemetry
      hostMode               = $false
    }
  } else { $null }
  hostClient    = $hostClientPayload
  popRouting    = $popRoutingPayload
  checks        = $Checks
}

$json = $report | ConvertTo-Json -Depth 8 -Compress
$prettyJson = $report | ConvertTo-Json -Depth 8
$outFileName = if ($HostMode) { "w365check-host-results.json" } else { "w365check-results.json" }

function Get-OutputDirectoryCandidates {
  $dirs = New-Object System.Collections.Generic.List[string]
  $userProfile = if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
    $env:USERPROFILE
  } else {
    [Environment]::GetFolderPath("UserProfile")
  }
  if (-not [string]::IsNullOrWhiteSpace($userProfile)) {
    $downloads = Join-Path $userProfile "Downloads"
    if (Test-Path -LiteralPath $downloads) { [void]$dirs.Add($downloads) }
    if (Test-Path -LiteralPath $userProfile) { [void]$dirs.Add($userProfile) }
  }
  if (-not [string]::IsNullOrWhiteSpace($env:TEMP) -and (Test-Path -LiteralPath $env:TEMP)) {
    [void]$dirs.Add($env:TEMP)
  }
  if ($dirs.Count -eq 0) {
    [void]$dirs.Add([System.IO.Path]::GetTempPath())
  }
  return @($dirs)
}

$outFile = $null
$writeErr = $null
foreach ($outDir in @(Get-OutputDirectoryCandidates)) {
  $candidate = Join-Path $outDir $outFileName
  if (Test-Path -LiteralPath $candidate) {
    $existingItem = Get-Item -LiteralPath $candidate -Force -ErrorAction SilentlyContinue
    if ($existingItem -and (($existingItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
      Write-Host "Refusing to write output: $candidate is a symbolic link or reparse point." -ForegroundColor Red
      exit 1
    }
  }
  try {
    [System.IO.File]::WriteAllText($candidate, $prettyJson, (New-Object System.Text.UTF8Encoding($false)))
    $outFile = $candidate
    break
  } catch {
    $writeErr = $_.Exception.Message
  }
}

if ($null -eq $outFile) {
  Write-Host ("Could not save local report to user profile or temp folder: " + $writeErr) -ForegroundColor Red
  exit 1
}

try {
  $acl = Get-Acl -LiteralPath $outFile
  $acl.SetAccessRuleProtection($true, $false)
  $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
  $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($me, "FullControl", "Allow")
  $acl.SetAccessRule($rule)
  Set-Acl -LiteralPath $outFile -AclObject $acl
} catch {}
Write-Host ""
Write-Host "Saved local report: $outFile" -ForegroundColor Cyan

$slot = if ($HostMode) { "host" } else { "client" }
$hasSessionCreds = (-not [string]::IsNullOrWhiteSpace($Session)) -and (-not [string]::IsNullOrWhiteSpace($Token))
$manualSessionUrl = if ($hasSessionCreds -and ($Session -match '^[a-fA-F0-9]{16,64}$')) {
  "https://w365check.tylermiranda.com/#upload=${Session}&token=${Token}&slot=${slot}"
} else {
  $null
}

if (-not $NoUpload -and $hasSessionCreds) {
  if ($Session -notmatch '^[a-fA-F0-9]{16,64}$') {
    Write-Host "Auto-upload skipped: -Session must be 16 to 64 hexadecimal characters." -ForegroundColor Red
    exit 1
  }
  $apiUri = $null
  $validApi = [System.Uri]::TryCreate($ApiBase.Trim(), [System.UriKind]::Absolute, [ref]$apiUri) -and
              $apiUri.Scheme -eq "https" -and
              $apiUri.Host.ToLowerInvariant() -eq "w365check.tylermiranda.com" -and
              $apiUri.IsDefaultPort -and
              [string]::IsNullOrEmpty($apiUri.UserInfo) -and
              [string]::IsNullOrEmpty($apiUri.Query) -and
              [string]::IsNullOrEmpty($apiUri.Fragment) -and
              ($apiUri.AbsolutePath -eq "" -or $apiUri.AbsolutePath -eq "/")
  if (-not $validApi) {
    Write-Host "Auto-upload skipped: -ApiBase must be https://w365check.tylermiranda.com." -ForegroundColor Red
    exit 1
  }
  $uploadUrl = "https://w365check.tylermiranda.com/api/sessions/${Session}?slot=${slot}"
  Write-Host "Uploading ephemeral $slot results (15-min TTL) to $uploadUrl ..." -ForegroundColor Yellow
  try {
    $resp = Invoke-RestMethod -Uri $uploadUrl -Method Post -Body $json -ContentType "application/json; charset=utf-8" -Headers @{ "X-Write-Token" = $Token } -MaximumRedirection 0 -TimeoutSec 15 -ErrorAction Stop
    if ($resp -and $resp.ok) {
      Write-Host "Uploaded ($slot)! Check your open browser tab to view the merged report." -ForegroundColor Green
      exit 0
    }
    throw "Upload endpoint returned an unexpected response."
  } catch {
    Write-Host ("Auto-upload failed: " + $_.Exception.Message) -ForegroundColor Red
    Write-Host "Corporate firewalls, Zscaler, or proxies may block uploads to w365check.tylermiranda.com." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Option 1 - Upload or view results in browser (even inside this Cloud PC / VDA):" -ForegroundColor Cyan
    Write-Host "  Open this URL in your browser, then drop/select OR paste $outFile :" -ForegroundColor White
    Write-Host "  $manualSessionUrl" -ForegroundColor Green
    Write-Host ""
    Write-Host "Option 2 - Copy JSON to clipboard & paste into your open browser tab (works even if all uploads are blocked):" -ForegroundColor Cyan
    Write-Host "  Run:  Get-Content -Raw `"$outFile`" | Set-Clipboard" -ForegroundColor Green
    Write-Host "  Then click 'Paste JSON' in your open browser tab at https://w365check.tylermiranda.com" -ForegroundColor White
    Write-Host ""
    Write-Host "Option 3 - Import file directly:" -ForegroundColor Cyan
    Write-Host "  Copy $outFile to your browser device and click 'Import JSON' at https://w365check.tylermiranda.com" -ForegroundColor White
  }
} else {
  if ($manualSessionUrl) {
    Write-Host "Offline mode (-NoUpload): open this URL in a browser to upload $outFile into your active scan session:" -ForegroundColor Cyan
    Write-Host "  $manualSessionUrl" -ForegroundColor Green
    Write-Host "Or copy $outFile to your browser device and click 'Import JSON' at https://w365check.tylermiranda.com" -ForegroundColor Yellow
  } else {
    Write-Host "Offline / standalone mode: copy $outFile to your browser device and click 'Import JSON' at https://w365check.tylermiranda.com (or re-run with -Session and -Token)." -ForegroundColor Green
  }
}

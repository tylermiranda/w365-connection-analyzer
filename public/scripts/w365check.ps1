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
  - Saves local w365check-results.json. If -Session and -Token are passed (without -NoUpload),
    uploads the JSON to a 15-minute ephemeral session so your open browser tab updates live.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File "$HOME\Downloads\w365check.ps1" -Session <id> -Token <token>
#>
[CmdletBinding()]
param(
  [string]$Session = "",
  [string]$Token = "",
  [ValidateSet("All", "W365", "Citrix")]
  [string]$Profile = "All",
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

Write-Host ""
Write-Host "W365 & Citrix Connection Analyzer (Local Companion Script)" -ForegroundColor Green
Write-Host "Read-only diagnostics | Zero credentials | Never collects OS username or Wi-Fi SSID" -ForegroundColor DarkGray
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
    $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, { $true })
    $ssl.ReadTimeout = 4500
    $ssl.AuthenticateAsClient($HostName)
    $sw.Stop()
    $ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
    $issuer = $cert.Issuer
    $ssl.Close()
    $tcp.Close()

    $trusted = Test-TrustedPublicIssuer -Issuer $issuer
    $tlsState = if ($trusted) { "direct" } else { "inspected" }
    $status = if (-not $trusted) { "fail" } elseif ($ms -gt 220) { "warn" } else { "pass" }
    $summary = if (-not $trusted) {
      "TLS certificate issuer appears to be a proxy/SWG ($issuer). Bypass SSL inspection for $HostName."
    } else {
      "Direct uninspected TLS 443 handshake verified ($ms ms)."
    }
    Add-Check -Id $Id -Category $Category -Name $Name -Target $HostName -Protocol "TCP 443" `
      -Status $status -LatencyMs $ms -TlsInspection $tlsState -TlsIssuer $issuer `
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
    [string]$Remediation
  )
  $udp = New-Object System.Net.Sockets.UdpClient
  $udp.Client.ReceiveTimeout = 1100
  try {
    $ips = @([System.Net.Dns]::GetHostAddresses($HostName) | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork })
    if ($ips.Count -eq 0) {
      Add-Check -Id $Id -Category $Category -Name $Name -Target "$HostName`:443" -Protocol "UDP 443" `
        -Status "warn" -LatencyMs $null -Summary "DNS resolution failed for UDP 443 EDT probe." -Remediation $Remediation -SoftCheck $true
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
        $resp = $udp.Receive([ref]$remoteEp)
        $sw.Stop()
        $ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
        break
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
        -Status "warn" -LatencyMs $null -Summary $reason -Remediation $Remediation -SoftCheck $true
      return
    }

    $validDtls = ($resp.Length -ge 14 -and $resp[0] -eq 0x16 -and $resp[1] -eq 0xFE -and ($resp[2] -eq 0xFD -or $resp[2] -eq 0xFF))
    if ($validDtls) {
      Add-Check -Id $Id -Category $Category -Name $Name -Target "$HostName`:443" -Protocol "UDP 443 (DTLS 1.2)" `
        -Status "pass" -LatencyMs $ms -TlsInspection "direct" `
        -Summary "Citrix EDT UDP 443 DTLS 1.2 HelloVerifyRequest received ($ms ms via $ip)." -SoftCheck $true
    } else {
      Add-Check -Id $Id -Category $Category -Name $Name -Target "$HostName`:443" -Protocol "UDP 443" `
        -Status "warn" -LatencyMs $ms -Summary "Received non-DTLS reply on UDP 443; Citrix may fall back to TCP 443." `
        -Remediation $Remediation -SoftCheck $true
    }
  } catch {
    Add-Check -Id $Id -Category $Category -Name $Name -Target "$HostName`:443" -Protocol "UDP 443" `
      -Status "warn" -LatencyMs $null -Summary ("UDP 443 DTLS probe error: " + $_.Exception.Message) `
      -Remediation $Remediation -SoftCheck $true
  } finally {
    $udp.Close()
  }
}

# 1. Local Environment (NEVER reads username or Wi-Fi SSID)
$osCaption = (Get-CimInstance Win32_OperatingSystem).Caption
$osBuild = (Get-CimInstance Win32_OperatingSystem).BuildNumber
$gatewayIp = (Get-NetRoute -DestinationPrefix "0.0.0.0/0" | Sort-Object RouteMetric | Select-Object -First 1).NextHop
$gwRttMs = $null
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
$wifiBand = $null; $wifiChannel = $null; $wifiSignal = $null; $wifiLink = $null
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
$pathMtu = $null
foreach ($payloadSize in @(1472, 1440, 1400, 1372, 1280)) {
  $pOut = ping.exe -n 1 -f -l $payloadSize -w 1200 1.1.1.1 2>$null
  if ($LASTEXITCODE -eq 0) {
    $pathMtu = $payloadSize + 28
    break
  }
}
if ($null -ne $pathMtu) {
  $mtuStatus = if ($pathMtu -ge 1400) { "pass" } else { "warn" }
  Add-Check -Id "L-LOCAL-MTU" -Category "local_network" -Name "Path MTU Discovery" `
    -Target "1.1.1.1 (DF bit set)" -Protocol "ICMP / IP" -Status $mtuStatus -LatencyMs $null `
    -Summary "Unfragmented Path MTU is $pathMtu bytes." `
    -Remediation "MTU below 1400 bytes can fragment Citrix EDT and RDP Shortpath UDP packets; verify VPN MTU clamping and Citrix EDT MTU Discovery." -SoftCheck $true
}

# VPN / SWG / Proxy detection
$vpnList = New-Object System.Collections.Generic.List[string]
$adapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" }
foreach ($a in $adapters) {
  $desc = "$($a.Name) $($a.InterfaceDescription)"
  foreach ($vendor in @("Zscaler", "GlobalProtect", "AnyConnect", "Cisco Secure", "Netskope", "Cloudflare WARP", "Tailscale", "WireGuard", "Global Secure Access", "Fortinet", "Pulse Secure")) {
    if ($desc -match $vendor -and -not $vpnList.Contains($vendor)) { $vpnList.Add($vendor) }
  }
}
$inetKey = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
$proxyEnabled = ($inetKey.ProxyEnable -eq 1) -or (-not [string]::IsNullOrWhiteSpace($inetKey.AutoConfigURL))
$pacUrl = $inetKey.AutoConfigURL

# Installed Client Versions (Windows App / MSRDC & Citrix Workspace app)
$winAppVer = (Get-AppxPackage -Name "*Windows365*","*MicrosoftCorporationII.Windows365*","*WindowsApp*" | Select-Object -First 1).Version
$cwaKey = Get-ItemProperty "HKLM:\SOFTWARE\WOW6432Node\Citrix\ICA Client","HKLM:\SOFTWARE\Citrix\ICA Client" -ErrorAction SilentlyContinue | Select-Object -First 1
$cwaVer = if ($cwaKey) { $cwaKey.Version } else { $null }
if ($cwaVer) {
  Add-Check -Id "L-CLIENT-CWA" -Category "client_host" -Name "Citrix Workspace App Version" `
    -Target "Local Windows Registry" -Protocol "Client" -Status "pass" -LatencyMs 0 `
    -Summary "Installed Citrix Workspace app version $cwaVer (HDX Direct requires 2409+)."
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
$natType = "unknown"
$stunResults = New-Object System.Collections.ArrayList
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

# 5. Optional Cloud PC / Citrix VDA Host Mode (-HostMode, strictly isolated from laptop scoring)
if ($HostMode) {
  Test-TlsEndpoint -Id "C-CTX-REG-TLS" -Category "client_host" -Name "VDA Registration PoP (reg.c.nssvc.net)" `
    -HostName "reg.c.nssvc.net" -Remediation "Allow VDA outbound TCP 443 to reg.c.nssvc.net (*.c.nssvc.net)." -IsHostOnly $true
  Test-TlsEndpoint -Id "C-CTX-HDXPLUS-REG" -Category "client_host" -Name "HDX Plus Cloud PC Registration" `
    -HostName "api.cloud.com" -Remediation "Allow Cloud PC outbound TCP 443 to api.cloud.com (/cloudpcregistration) and *.apps.cloud.com." -IsHostOnly $true
}

$CompletedAt = (Get-Date).ToUniversalTime().ToString("o")
$sources = if ($HostMode) { @("local_script", "host_script") } else { @("local_script") }

$report = [ordered]@{
  schemaVersion = "1.0"
  context       = [ordered]@{
    profile       = $Profile.ToLower()
    workspaceFqdn = $WorkspaceFqdn
    netscalerFqdn = $NetScalerFqdn
    startedAt     = $StartedAt
    completedAt   = $CompletedAt
    sources       = $sources
  }
  edge          = $null
  speed         = $null
  webrtc        = if ($stunResults.Count -gt 0) {
    [ordered]@{
      natType      = $natType
      reflexiveIps = @()
      hasIpv4      = $true
      hasIpv6      = $false
      stunResults  = $stunResults
    }
  } else { $null }
  localClient   = [ordered]@{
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
    hostMode               = [bool]$HostMode
  }
  checks        = $Checks
}

$json = $report | ConvertTo-Json -Depth 8 -Compress
$outFile = Join-Path (Get-Location) "w365check-results.json"
[System.IO.File]::WriteAllText($outFile, ($report | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
Write-Host ""
Write-Host "Saved local report: $outFile" -ForegroundColor Cyan

if (-not $NoUpload -and -not [string]::IsNullOrWhiteSpace($Session) -and -not [string]::IsNullOrWhiteSpace($Token)) {
  $uploadUrl = "$($ApiBase.TrimEnd('/'))/api/sessions/$Session"
  Write-Host "Uploading ephemeral results (15-min TTL) to $uploadUrl ..." -ForegroundColor Yellow
  try {
    $resp = Invoke-RestMethod -Uri $uploadUrl -Method Put -Body $json -ContentType "application/json; charset=utf-8" -Headers @{ "X-Write-Token" = $Token } -TimeoutSec 15
    if ($resp.ok) {
      Write-Host "Uploaded! Check your open browser tab to view the merged report." -ForegroundColor Green
      exit 0
    }
  } catch {
    Write-Host ("Auto-upload failed: " + $_.Exception.Message) -ForegroundColor Red
    Write-Host "Fallback: drag and drop $outFile directly into $ApiBase" -ForegroundColor Yellow
  }
} else {
  Write-Host "Standalone mode: import $outFile into $ApiBase (or re-run with -Session and -Token)." -ForegroundColor Green
}

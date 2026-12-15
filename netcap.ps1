<#
.SYNOPSIS
    EFD network tools: device discovery on the local subnet, or a packet capture with netsh trace.
.DESCRIPTION
    -Mode Discover
        Only scan networks you own or administer.
        Finds devices on the subnet of one adapter (-Adapter, a Wi-Fi or Ethernet adapter that is up):
          - ping sweep of the subnet (capped at a /24: 254 addresses; larger subnets are reduced to the
            /24 around this computer, with a warning) plus the ARP / neighbor table;
          - reverse DNS and NetBIOS names (NetBIOS node-status query, UDP 137);
          - OS guess from the ping TTL (64 Linux/Android/iOS/macOS, 128 Windows, 255 network device);
          - optional quick TCP probe (-PortProbe) of 135, 139, 445 (Windows), 22 (SSH) and 62078 (iPhone/iPad);
          - device-type guess (laptop/desktop, phone/tablet, network device, printer, virtual machine, other)
            from a small offline vendor (OUI) list in iocs\oui_vendors.csv, randomized (private) MAC
            addresses, host names and open ports;
          - this computer's own row is enriched with the exact Windows version, the device type (battery =
            laptop) and the installed browsers. Exact OS and browsers of other enrolled computers are
            reported by their EFD Agent and shown per endpoint in the EFD Admin Console.
        Output: Network_Devices.csv and Network_Discovery_Summary.txt in NetDiscover_<host>_<time>.
    -Mode Capture (default, as in earlier versions)
        Packet capture with the built-in netsh trace for -Duration seconds (always stopped, even on Ctrl+C).
        Output is an .etl file; convert it to .pcapng with Microsoft's etl2pcapng for Wireshark.
    Requires Administrator.
.PARAMETER Mode
    Discover or Capture. Default Capture (the EFD Dashboard defaults to Discover).
.PARAMETER Adapter
    Adapter name (as in Get-NetAdapter / the Dashboard list). Default: the adapter of the default route.
.PARAMETER PortProbe
    Discover mode: also try TCP 135, 139, 445, 22 and 62078 on each live device (300 ms each).
.PARAMETER Duration
    Capture length in seconds. Default 60.
.PARAMETER MaxSizeMB
    Maximum size of the trace file in MB. Default 512.
.PARAMETER OutputRoot
    Folder under which the timestamped collection folder is created. Defaults to .\IR_Collection next to this script.
#>
[CmdletBinding()]
param(
    [ValidateSet('Discover', 'Capture')]
    [string]$Mode = 'Capture',
    [string]$Adapter,
    [switch]$PortProbe,
    [ValidateRange(1, 86400)]
    [int]$Duration = 60,
    [ValidateRange(16, 65536)]
    [int]$MaxSizeMB = 512,
    [string]$OutputRoot
)

# $PSScriptRoot can be empty while parameter defaults are evaluated (Windows
# PowerShell 5.1 with -File), so resolve script-relative defaults here.
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot }
             elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path }
             elseif ($env:ProgramFiles -and (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'EFD\scripts'))) { Join-Path $env:ProgramFiles 'EFD\scripts' }
             else { (Get-Location).ProviderPath }
if (-not $OutputRoot) { $OutputRoot = Join-Path $scriptDir 'IR_Collection' }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'

# =====================================================================================================
#  Capture
# =====================================================================================================
if ($Mode -eq 'Capture') {
    if (-not $isAdmin) { throw 'netsh trace requires an elevated (Administrator) PowerShell session.' }
    $outputPath = Join-Path $OutputRoot "NetCap_$($env:COMPUTERNAME)_$timestamp"
    New-Item -ItemType Directory -Path $outputPath -Force | Out-Null
    # netsh needs an absolute path.
    $traceFile = Join-Path (Resolve-Path -LiteralPath $outputPath).ProviderPath 'netcap.etl'

    Write-Host "[*] Starting network capture for $Duration seconds..." -ForegroundColor Cyan
    netsh trace start capture=yes report=no overwrite=yes maxsize=$MaxSizeMB tracefile="$traceFile"
    if ($LASTEXITCODE -ne 0) { throw "netsh trace start failed (exit $LASTEXITCODE). Is another trace already running? Try: netsh trace stop" }

    try {
        Start-Sleep -Seconds $Duration
    } finally {
        Write-Host '[*] Stopping capture (this can take a minute)...' -ForegroundColor Cyan
        netsh trace stop | Out-Null
    }

    if (Test-Path -LiteralPath $traceFile) {
        $hash = (Get-FileHash -LiteralPath $traceFile -Algorithm SHA256).Hash
        Write-Host "[+] Network capture saved to $traceFile" -ForegroundColor Green
        Write-Host "[+] SHA256: $hash" -ForegroundColor Green
    } else {
        Write-Host "[!] Trace file not found at $traceFile" -ForegroundColor Red
    }
    return
}

# =====================================================================================================
#  Discover
# =====================================================================================================
Write-Host '[!] Only scan networks you own or administer.' -ForegroundColor Yellow

# ---- adapter and subnet
if (-not $Adapter) {
    # Default route on an adapter that is Up (a disconnected Wi-Fi can keep a stale default route), lowest total metric.
    $upIdx = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up' | ForEach-Object { $_.ifIndex })
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $upIdx -contains $_.ifIndex } |
        Sort-Object { $_.RouteMetric + [int]$_.InterfaceMetric } | Select-Object -First 1
    if ($route) { $Adapter = (Get-NetAdapter -InterfaceIndex $route.ifIndex -ErrorAction SilentlyContinue).Name }
}
$nic = Get-NetAdapter -Name $Adapter -ErrorAction SilentlyContinue
if (-not $nic) { throw "Adapter '$Adapter' not found. Up adapters: $((Get-NetAdapter | Where-Object Status -eq 'Up').Name -join ', ')" }
if ($nic.Status -ne 'Up') { throw "Adapter '$Adapter' is $($nic.Status)." }
$ip4 = Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1
if (-not $ip4) { throw "Adapter '$Adapter' has no IPv4 address." }

function ConvertTo-UInt32([string]$ip) { $b = ([Net.IPAddress]::Parse($ip)).GetAddressBytes(); [Array]::Reverse($b); [BitConverter]::ToUInt32($b, 0) }
function ConvertTo-IpString([uint32]$n) { $b = [BitConverter]::GetBytes($n); [Array]::Reverse($b); (New-Object Net.IPAddress (, $b)).ToString() }

$prefix = [int]$ip4.PrefixLength
$warning = ''
if ($prefix -lt 24) {
    $warning = "The subnet is /$prefix (more than 254 addresses). Only the /24 around this computer was scanned."
    Write-Host "[!] $warning" -ForegroundColor Yellow
    $prefix = 24
}
if ($prefix -gt 30) { throw "Subnet /$prefix has no other hosts to scan." }
# 64-bit arithmetic: in Windows PowerShell 0xFFFFFFFF is the Int32 -1.
$all = [int64]4294967295
$self = [int64](ConvertTo-UInt32 $ip4.IPAddress)
$mask = ([int64]$all -shl (32 - $prefix)) -band $all
$network = $self -band $mask
$broadcast = $network -bor ($all -bxor $mask)
$targets = @(for ($n = $network + 1; $n -lt $broadcast; $n++) { ConvertTo-IpString ([uint32]$n) })
$subnet = "$(ConvertTo-IpString $network)/$prefix"
$gateway = (Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop

$outputPath = Join-Path $OutputRoot "NetDiscover_$($env:COMPUTERNAME)_$timestamp"
New-Item -ItemType Directory -Path $outputPath -Force | Out-Null
Write-Host "[*] Discovering devices on $subnet via $($nic.Name) ($($ip4.IPAddress)), $($targets.Count) addresses" -ForegroundColor Cyan

# ---- ping sweep (parallel, 64 at a time)
$alive = @{}   # ip -> ttl
for ($i = 0; $i -lt $targets.Count; $i += 64) {
    $batch = $targets[$i..([Math]::Min($i + 63, $targets.Count - 1))]
    $tasks = foreach ($t in $batch) { $p = New-Object Net.NetworkInformation.Ping; [PSCustomObject]@{ Ip = $t; Task = $p.SendPingAsync($t, 700) } }
    foreach ($t in $tasks) {
        try {
            $r = $t.Task.GetAwaiter().GetResult()
            if ($r.Status -eq 'Success') { $alive[$t.Ip] = $(if ($r.Options) { $r.Options.Ttl } else { 0 }) }
        } catch {}
    }
    Write-Host ("    [.] pinged {0} of {1}, {2} answered" -f [Math]::Min($i + 64, $targets.Count), $targets.Count, $alive.Count)
}

# ---- ARP / neighbor table (also finds devices that do not answer ping)
$macs = @{}
Get-NetNeighbor -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.State -in 'Reachable', 'Stale', 'Delay', 'Probe', 'Permanent' -and $_.LinkLayerAddress -and $_.LinkLayerAddress -notmatch '^(00-00-00-00-00-00|FF-FF-FF-FF-FF-FF)$' } |
    ForEach-Object {
        $n = [int64](ConvertTo-UInt32 $_.IPAddress)
        if ($n -gt $network -and $n -lt $broadcast) { $macs[$_.IPAddress] = ($_.LinkLayerAddress -replace '-', ':').ToUpperInvariant() }
    }
$hosts = @(@($alive.Keys) + @($macs.Keys) + @($ip4.IPAddress) | Sort-Object { ConvertTo-UInt32 $_ } -Unique)
Write-Host "[+] $($hosts.Count) device(s): $($alive.Count) answered ping, $($macs.Count) in the ARP table" -ForegroundColor Green

# ---- reverse DNS (parallel, 2 s budget)
$dns = @{}
$dnsTasks = foreach ($h in $hosts) { [PSCustomObject]@{ Ip = $h; Task = [Net.Dns]::GetHostEntryAsync($h) } }
$deadline = (Get-Date).AddSeconds(3)
foreach ($t in $dnsTasks) {
    $left = [int][Math]::Max(0, ($deadline - (Get-Date)).TotalMilliseconds)
    try { if ($t.Task.Wait($left) -and $t.Task.Result.HostName -and $t.Task.Result.HostName -ne $t.Ip) { $dns[$t.Ip] = $t.Task.Result.HostName } } catch {}
}

# ---- NetBIOS node status (UDP 137), all hosts at once
$nbt = @{}
try {
    $udp = New-Object Net.Sockets.UdpClient 0
    $udp.Client.ReceiveTimeout = 400
    # Node-status query for the wildcard name "*".
    $query = [byte[]](@(0x45, 0x46, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x43, 0x4B) + @(0x41) * 30 + @(0x00, 0x00, 0x21, 0x00, 0x01))
    foreach ($h in $hosts) { if ($h -ne $ip4.IPAddress) { try { [void]$udp.Send($query, $query.Length, $h, 137) } catch {} } }
    $until = (Get-Date).AddSeconds(2)
    while ((Get-Date) -lt $until) {
        try {
            $ep = New-Object Net.IPEndPoint ([Net.IPAddress]::Any), 0
            $resp = $udp.Receive([ref]$ep)
            if ($resp.Length -gt 57) {
                $count = $resp[56]
                for ($k = 0; $k -lt $count; $k++) {
                    $off = 57 + 18 * $k
                    if ($off + 18 -gt $resp.Length) { break }
                    $name = [Text.Encoding]::ASCII.GetString($resp, $off, 15).Trim()
                    $suffix = $resp[$off + 15]; $flags = ($resp[$off + 16] -shl 8) -bor $resp[$off + 17]
                    if ($suffix -eq 0 -and -not ($flags -band 0x8000) -and $name) { $nbt[$ep.Address.ToString()] = $name; break }
                }
            }
        } catch [Net.Sockets.SocketException] { } catch { break }
    }
    $udp.Close()
} catch { Write-Host "[!] NetBIOS query failed: $_" -ForegroundColor Yellow }

# ---- optional TCP probe
$ports = @{}
if ($PortProbe) {
    Write-Host '[*] Quick TCP probe: 135, 139, 445, 22, 62078' -ForegroundColor Cyan
    $probe = foreach ($h in $hosts) {
        if ($h -eq $ip4.IPAddress) { continue }
        foreach ($port in 135, 139, 445, 22, 62078) {
            $c = New-Object Net.Sockets.TcpClient
            [PSCustomObject]@{ Ip = $h; Port = $port; Client = $c; Task = $c.ConnectAsync($h, $port) }
        }
    }
    $deadline = (Get-Date).AddMilliseconds(1500)
    foreach ($p in $probe) {
        $left = [int][Math]::Max(0, ($deadline - (Get-Date)).TotalMilliseconds)
        try { if ($p.Task.Wait($left) -and $p.Client.Connected) { if (-not $ports.ContainsKey($p.Ip)) { $ports[$p.Ip] = @() }; $ports[$p.Ip] += $p.Port } } catch {}
        try { $p.Client.Close() } catch {}
    }
}

# ---- vendor list
$oui = @{}
$ouiFile = Join-Path $scriptDir 'iocs\oui_vendors.csv'
if (Test-Path -LiteralPath $ouiFile) { foreach ($r in Import-Csv -LiteralPath $ouiFile) { if ($r.Prefix) { $oui[$r.Prefix.ToUpperInvariant()] = $r } } }

# ---- this computer: exact OS, device type and browsers (the same data the EFD Agent reports to the console)
function Get-LocalInventory {
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $build = "$($cv.CurrentBuild).$($cv.UBR)"
    $product = [string]$cv.ProductName
    if ([int]$cv.CurrentBuild -ge 22000) { $product = $product -replace 'Windows 10', 'Windows 11' }
    $os = "$product $($cv.DisplayVersion) (build $build)".Trim()
    $type = 'desktop'
    try { if (@(Get-CimInstance Win32_Battery -ErrorAction Stop).Count) { $type = 'laptop' } } catch {}
    $browsers = foreach ($b in @(
        @{ N = 'Google Chrome'; E = 'chrome.exe' }, @{ N = 'Microsoft Edge'; E = 'msedge.exe' }, @{ N = 'Mozilla Firefox'; E = 'firefox.exe' },
        @{ N = 'Brave'; E = 'brave.exe' }, @{ N = 'Opera'; E = 'opera.exe' }, @{ N = 'Vivaldi'; E = 'vivaldi.exe' })) {
        $ap = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$($b.E)" -ErrorAction SilentlyContinue
        $exe = if ($ap) { [string]$ap.'(default)' } else { '' }
        if ($exe -and (Test-Path -LiteralPath $exe.Trim('"'))) { "$($b.N) $((Get-Item -LiteralPath $exe.Trim('"')).VersionInfo.ProductVersion)" }
    }
    foreach ($u in @(Get-ChildItem (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue)) {
        foreach ($tb in (Join-Path $u.FullName 'Desktop\Tor Browser\Browser\firefox.exe'), (Join-Path $u.FullName 'AppData\Local\Tor Browser\Browser\firefox.exe')) {
            if (Test-Path -LiteralPath $tb) { "Tor Browser ($($u.Name)) $((Get-Item -LiteralPath $tb).VersionInfo.ProductVersion)" }
        }
    }
    [PSCustomObject]@{ Os = $os; Type = $type; Browsers = (@($browsers) -join '; ') }
}
$local = $null
try { $local = Get-LocalInventory } catch {}

# ---- classify
$rows = foreach ($h in $hosts) {
    $mac = if ($h -eq $ip4.IPAddress) { ($nic.MacAddress -replace '-', ':').ToUpperInvariant() } else { [string]$macs[$h] }
    $ttl = if ($alive.ContainsKey($h)) { [int]$alive[$h] } else { $null }
    $name = [string]$dns[$h]; $nb = [string]$nbt[$h]
    $open = if ($ports.ContainsKey($h)) { @($ports[$h]) } else { @() }
    $vendor = ''; $hint = ''; $notes = New-Object System.Collections.Generic.List[string]
    if ($mac.Length -ge 8) {
        $v = $oui[$mac.Substring(0, 8)]
        if ($v) { $vendor = $v.Vendor; $hint = $v.TypeHint }
        $second = [Convert]::ToInt32($mac.Substring(1, 1), 16)
        if (-not $v -and ($second -band 2)) { $vendor = '(randomized / private MAC)'; $hint = 'private-mac'; $notes.Add('Randomized MAC: typical of phones, tablets and laptops with private Wi-Fi addresses') }
    }
    $os = if ($null -eq $ttl -or $ttl -eq 0) { 'unknown (no ping reply)' } elseif ($ttl -le 64) { 'Linux / Android / iOS / macOS (TTL 64)' } elseif ($ttl -le 128) { 'Windows (TTL 128)' } else { 'Network device (TTL 255)' }
    if ($open -contains 62078) { $os = 'iOS / iPadOS (port 62078)' }
    elseif (($open -contains 445 -or $open -contains 135) -and $ttl -gt 64 -and $ttl -le 128) { $os = 'Windows (TTL 128, SMB/RPC open)' }
    $label = ($name + ' ' + $nb).ToLowerInvariant()
    $type =
        if ($h -eq $gateway) { 'network device (gateway)' }
        elseif ($hint -eq 'virtual machine') { 'virtual machine' }
        elseif ($open -contains 62078 -or $label -match 'iphone|ipad|android|galaxy|pixel|redmi|xiaomi|oneplus|huawei|phone|tablet') { 'phone/tablet' }
        elseif ($hint -eq 'printer' -or $label -match 'printer|print|brn|epson|canon|hp[0-9a-f]{6}') { 'printer' }
        elseif ($hint -eq 'network device' -or ($ttl -gt 128)) { 'network device' }
        elseif ($label -match 'laptop|notebook|book|nb-|-lt\b|thinkpad|latitude|elitebook|surface') { 'laptop' }
        elseif ($label -match 'desktop|-pc\b|-ws\b|workstation|optiplex|imac') { 'desktop' }
        elseif ($hint -eq 'laptop/desktop' -or ($open -contains 445) -or ($os -like 'Windows*')) { 'laptop/desktop' }
        elseif ($hint -eq 'apple') { 'Apple device (Mac, iPhone or iPad)' }
        elseif ($hint -eq 'private-mac') { 'phone/tablet (likely)' }
        elseif ($hint -eq 'phone/tablet') { 'phone/tablet' }
        else { 'other' }
    $osExact = ''; $browsers = ''; $isSelf = $h -eq $ip4.IPAddress
    if ($isSelf -and $local) { $osExact = $local.Os; $type = "$($local.Type) (this computer)"; $browsers = $local.Browsers; $os = 'Windows (this computer)' }
    [PSCustomObject]@{
        IP = $h; MAC = $mac; Vendor = $vendor; Hostname = $name; NetBIOS = $nb; TTL = $ttl; OSGuess = $os; DeviceType = $type
        OpenPorts = ($open -join ' '); OSExact = $osExact; Browsers = $browsers
        Seen = (@($(if ($alive.ContainsKey($h)) { 'ping' }), $(if ($macs.ContainsKey($h)) { 'arp' }), $(if ($isSelf) { 'self' })) | Where-Object { $_ }) -join '+'
        Notes = ($notes -join '; ')
    }
}
$rows = @($rows)
$rows | Export-Csv -Path (Join-Path $outputPath 'Network_Devices.csv') -NoTypeInformation -Encoding UTF8

# ---------------------------------------------------------------- deeper analysis (round 16)
# Active connections of this computer by process, matched with the local threat-intel store (Threat Intel Feeds),
# plus network-level warnings: ARP spoofing (one MAC for several addresses / the gateway), new devices since the
# previous discovery, and risky services this computer exposes on the network. Read-only.
$iocDir = Join-Path $scriptDir 'iocs'
$badIp = @{}; $relays = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($f in @((Join-Path $iocDir 'feeds\combined_iocs.csv'), (Join-Path $iocDir 'updates\darkweb_iocs.csv'), (Join-Path $iocDir 'darkweb_iocs.csv'))) {
    if (-not (Test-Path -LiteralPath $f)) { continue }
    try { foreach ($line in [IO.File]::ReadLines($f)) { $m = [regex]::Match($line, '^"?ip"?\s*,\s*"?([^",]+)"?\s*,\s*"?([^"]*)'); if ($m.Success -and $m.Groups[1].Value -notmatch '^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)') { $badIp[$m.Groups[1].Value.Trim()] = $m.Groups[2].Value } } } catch { }
}
foreach ($f in @((Join-Path $iocDir 'feeds\combined_relays.txt'), (Join-Path $iocDir 'updates\tor_relays.txt'), (Join-Path $iocDir 'tor_relays.txt'))) {
    if (Test-Path -LiteralPath $f) { try { foreach ($l in [IO.File]::ReadLines($f)) { $v = $l.Trim(); if ($v -match '^\d{1,3}(\.\d{1,3}){3}$') { [void]$relays.Add($v) } } } catch { } }
}
$ind = New-Object System.Collections.Generic.List[object]
function Add-NetFinding([string]$cat, [string]$sev, [string]$indicator, [string]$evidence, [string]$path, $procId, [string]$remote, [string]$action) {
    $script:ind.Add([PSCustomObject]@{ TimeUtc = (Get-Date).ToUniversalTime().ToString('o'); Category = $cat; Severity = $sev; Indicator = $indicator; Evidence = $evidence; Path = $path; ProcessId = $procId; RemoteAddress = $remote; Action = $action })
}
$procs = @{}; try { foreach ($p in Get-CimInstance Win32_Process -ErrorAction Stop) { $procs[[int]$p.ProcessId] = $p } } catch { }
$conns = New-Object System.Collections.Generic.List[object]
try {
    foreach ($c in Get-NetTCPConnection -State Established, SynSent -ErrorAction Stop) {
        $ra = [string]$c.RemoteAddress
        if ($ra -match '^(127\.|::1$|0\.0\.0\.0)') { continue }
        $pr = $procs[[int]$c.OwningProcess]; $exe = if ($pr) { [string]$pr.ExecutablePath } else { '' }; $pn = if ($pr) { $pr.Name } else { "PID $($c.OwningProcess)" }
        $feed = if ($badIp.ContainsKey($ra)) { $badIp[$ra] } else { '' }
        $tor = $relays.Contains($ra) -or $c.RemotePort -in 9001, 9030, 9050, 9150
        $private = $ra -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80:|fd)'
        $conns.Add([PSCustomObject]@{ Process = $pn; ProcessId = $c.OwningProcess; Path = $exe; LocalPort = $c.LocalPort; RemoteAddress = $ra; RemotePort = $c.RemotePort; State = [string]$c.State
            Scope = $(if ($private) { 'local network' } else { 'internet' }); ThreatFeed = $feed; TorRelay = $(if ($tor) { 'yes' } else { '' }) })
        if ($feed) { Add-NetFinding 'C2Beacon' 'High' "Connection to an address on a threat feed: ${ra}:$($c.RemotePort) by $pn" $feed $exe $c.OwningProcess $ra 'Block the address (Quarantine > Block IP), stop the process and run a malware scan.' }
        elseif ($tor) { Add-NetFinding 'Darkweb' 'Medium' "Connection to a Tor relay or Tor port: ${ra}:$($c.RemotePort) by $pn" 'Tor relay list / Tor port' $exe $c.OwningProcess $ra 'Check that Tor use is allowed on this computer.' }
        if ($exe -match '(?i)\\(Temp|AppData\\Local\\Temp|Downloads|Users\\Public)\\' -and -not $private) { Add-NetFinding 'Malware' 'High' "Program in a temporary or download folder talks to the internet: $pn -> ${ra}:$($c.RemotePort)" $exe $exe $c.OwningProcess $ra 'Check the file (Check file / VirusTotal) and quarantine it if unknown.' }
        if ($c.RemotePort -in 4444, 1337, 31337, 6667, 50050, 3333, 5555, 7777, 14444 -and -not $private) { Add-NetFinding 'C2Beacon' 'Medium' "Connection to a port used by C2 / miners: ${ra}:$($c.RemotePort) by $pn" "port $($c.RemotePort)" $exe $c.OwningProcess $ra 'Identify the program; block the address if it is not expected.' }
    }
} catch { Write-Host "    [!] Connection list failed: $($_.Exception.Message)" -ForegroundColor Yellow }
$conns | Sort-Object Scope, Process | Export-Csv -Path (Join-Path $outputPath 'Network_Connections.csv') -NoTypeInformation -Encoding UTF8

# ARP spoofing: one MAC answering for several addresses (the gateway especially).
foreach ($g in $rows | Where-Object { $_.MAC -and $_.MAC -notmatch '^(FF:|00:00:00)' } | Group-Object MAC | Where-Object Count -gt 1) {
    $ips = ($g.Group.IP -join ', ')
    $sev = if ($gateway -and $g.Group.IP -contains $gateway) { 'High' } else { 'Medium' }
    Add-NetFinding 'Network' $sev "One MAC address ($($g.Name)) answers for several addresses: $ips$(if ($sev -eq 'High') { ' including the gateway (possible ARP spoofing / man-in-the-middle)' })" 'ARP table' '' '' $g.Group[0].IP 'Check the device with this MAC; if it is not a router or VPN, disconnect it and clear the ARP cache (arp -d *).'
}
# New devices since the previous discovery of this subnet.
$prev = Get-ChildItem -LiteralPath $OutputRoot -Directory -Filter 'NetDiscover_*' -ErrorAction SilentlyContinue | Where-Object { $_.FullName -ne $outputPath -and (Test-Path (Join-Path $_.FullName 'Network_Devices.csv')) } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($prev) {
    $known = @{}; foreach ($r in Import-Csv (Join-Path $prev.FullName 'Network_Devices.csv')) { if ($r.MAC) { $known[$r.MAC] = $r.IP } }
    foreach ($r in $rows | Where-Object { $_.MAC -and -not $known.ContainsKey($_.MAC) -and $_.IP -ne $ip4.IPAddress }) {
        Add-NetFinding 'Network' 'Low' "New device on the network since $($prev.LastWriteTime.ToString('yyyy-MM-dd HH:mm')): $($r.IP) $($r.Hostname) ($($r.DeviceType), $($r.Vendor))".Replace(' ()', '') 'compared with the previous discovery' '' '' $r.IP 'Make sure you know this device.'
    }
}
# Risky services this computer exposes to the network.
try {
    $risky = @{ 21 = 'FTP'; 23 = 'Telnet'; 135 = 'RPC'; 139 = 'NetBIOS'; 445 = 'SMB'; 3389 = 'RDP'; 5900 = 'VNC'; 5985 = 'WinRM'; 1433 = 'SQL Server'; 3306 = 'MySQL'; 11434 = 'Ollama AI API' }
    foreach ($l in Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalAddress -in '0.0.0.0', '::' -and $risky.ContainsKey([int]$_.LocalPort) } | Sort-Object LocalPort -Unique) {
        $pn = if ($procs[[int]$l.OwningProcess]) { $procs[[int]$l.OwningProcess].Name } else { "PID $($l.OwningProcess)" }
        $sev = if ($l.LocalPort -in 21, 23, 5900, 11434) { 'Medium' } else { 'Low' }
        Add-NetFinding 'ExposedService' $sev "$($risky[[int]$l.LocalPort]) (port $($l.LocalPort)) is open to the network ($pn)" 'listening on all addresses' '' $l.OwningProcess '' 'Turn the service off if unused, or allow it only from trusted addresses in Windows Firewall.'
    }
} catch { }
if ($ind.Count) { $ind | Export-Csv -Path (Join-Path $outputPath 'Network_Indicators.csv') -NoTypeInformation -Encoding UTF8 }
else { '"TimeUtc","Category","Severity","Indicator","Evidence","Path","ProcessId","RemoteAddress","Action"' | Out-File -FilePath (Join-Path $outputPath 'Network_Indicators.csv') -Encoding UTF8 }

$byType = $rows | Group-Object DeviceType | Sort-Object Count -Descending
@(
    'EFD - network device discovery'
    '=============================='
    "Host        : $env:COMPUTERNAME"
    "Scanned     : $((Get-Date).ToUniversalTime().ToString('o')) UTC"
    "Adapter     : $($nic.Name) ($($nic.InterfaceDescription)), $($ip4.IPAddress)/$($ip4.PrefixLength)"
    "Subnet      : $subnet ($($targets.Count) addresses)$(if ($gateway) { ", gateway $gateway" })"
    $(if ($warning) { "Warning     : $warning" })
    "Port probe  : $(if ($PortProbe) { '135, 139, 445, 22, 62078' } else { 'off' })"
    "Devices     : $($rows.Count)"
    "Connections : $($conns.Count) active ($(@($conns | Where-Object Scope -eq 'internet').Count) to the internet), threat-feed matches $(@($conns | Where-Object ThreatFeed).Count), Tor $(@($conns | Where-Object TorRelay).Count)$(if (-not $badIp.Count) { ' (no threat feeds downloaded: run Threat Intel Feeds)' })"
    "Findings    : $($ind.Count) (see Network_Indicators.csv)"
    ''
    'By device type (guesses from TTL, vendor list, names and ports)'
    ($byType | ForEach-Object { '  {0,-34} {1}' -f $_.Name, $_.Count })
    ''
    'Exact OS versions and browsers of other computers come from their EFD Agent: see each endpoint in the EFD Admin Console.'
    'Only scan networks you own or administer.'
) | Where-Object { $null -ne $_ } | ForEach-Object { $_ } | Out-File (Join-Path $outputPath 'Network_Discovery_Summary.txt') -Encoding UTF8

Get-ChildItem -LiteralPath $outputPath -File | Where-Object Name -ne 'SHA256_Manifest.csv' | Get-FileHash -Algorithm SHA256 |
    Select-Object @{n = 'File'; e = { Split-Path $_.Path -Leaf } }, Hash |
    Export-Csv -Path (Join-Path $outputPath 'SHA256_Manifest.csv') -NoTypeInformation -Encoding UTF8
Write-Host "[+] $($rows.Count) device(s) written to $(Join-Path $outputPath 'Network_Devices.csv')" -ForegroundColor Green

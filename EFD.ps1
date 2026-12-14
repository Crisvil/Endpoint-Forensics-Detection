<#
.SYNOPSIS
    EFD - Endpoint Forensics & Detection: detects darkweb-related indicators on a Windows endpoint.
.DESCRIPTION
    Read-only collection. Nothing on the host is changed, killed, blocked or deleted.

    Looks for:
      - Tor / I2P software on disk in every user profile (Tor Browser folders, tor.exe, torrc)
      - Evidence of execution (Prefetch) and installation (Uninstall registry keys)
      - Running anonymizer processes (tor, obfs4proxy, lyrebird, snowflake-client, i2p)
      - Local Tor SOCKS/control listeners and connections to Tor relays
      - .onion and tor2web references in the DNS cache, hosts file and browser history
      - Matches against an analyst-supplied IOC list

    Outputs (prefixed Darkweb_ so they can share a folder with WE_IR.ps1):
      Darkweb_Indicators.csv          every finding, with severity and recommended action
      Darkweb_Quarantine_Candidates.csv  processes, files and remote IPs to contain
      Darkweb_Summary.txt             counts per category/severity and an overall verdict
      Darkweb_TorRelays.txt           the relay list used (only with -FetchTorRelays)
.PARAMETER OutputRoot
    Folder under which a timestamped EFD_<HOST>_<timestamp> folder is created.
.PARAMETER OutputPath
    Write directly into this existing folder instead (used by WE_IR.ps1).
.PARAMETER IocFile
    CSV with columns Type,Value[,Description]. Type is one of sha256, ip, domain, path, filename.
    path and filename accept * and ? wildcards. See iocs\darkweb_iocs.sample.csv.
.PARAMETER TorRelayList
    Text file of Tor relay IP addresses (any format: every IPv4/IPv6 address found is used),
    e.g. https://check.torproject.org/torbulkexitlist or an Onionoo export. Works offline.
.PARAMETER FetchTorRelays
    Download the current running relay list from the Tor Project's Onionoo service.
.PARAMETER MaxHistoryMB
    Skip browser history files larger than this. Default 256.
.EXAMPLE
    .\EFD.ps1
.EXAMPLE
    .\EFD.ps1 -OutputRoot E:\Evidence -IocFile .\iocs\case42.csv -TorRelayList .\relays.txt
#>
[CmdletBinding()]
param(
    [string]$OutputRoot,
    [string]$OutputPath,
    [string]$IocFile,
    [string]$TorRelayList,
    [switch]$FetchTorRelays,
    [ValidateRange(1, 4096)]
    [int]$MaxHistoryMB = 256
)

# Folder of this script. Not used in param() defaults: Windows PowerShell 5.1 leaves $PSScriptRoot empty
# there when an advanced script is started with "powershell.exe -File" (as the EFD Agent and Dashboard do).
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot }
             elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path }
             elseif ($env:ProgramFiles -and (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'EFD\scripts'))) { Join-Path $env:ProgramFiles 'EFD\scripts' }
             else { (Get-Location).ProviderPath }
if (-not $OutputRoot) { $OutputRoot = Join-Path $scriptDir 'IR_Collection' }

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$standalone = -not $OutputPath
if ($standalone) {
    $timestamp  = Get-Date -Format 'yyyyMMdd_HHmmss'
    $OutputPath = Join-Path $OutputRoot "EFD_$($env:COMPUTERNAME)_$timestamp"
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$errorLog = Join-Path $OutputPath 'Darkweb_Errors.txt'

Write-Host "[*] EFD - Endpoint Forensics & Detection. Output: $OutputPath" -ForegroundColor Green

# ---------------------------------------------------------------- helpers

$findings   = New-Object System.Collections.Generic.List[object]
$quarantine = New-Object System.Collections.Generic.List[object]
$seenQuarantine = @{}

function Add-Finding {
    param(
        [string]$Category, [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')][string]$Severity,
        [string]$Indicator, [string]$Evidence, [string]$Path, $ProcessId, [string]$RemoteAddress,
        [string]$Action
    )
    $script:findings.Add([PSCustomObject]@{
        TimeUtc       = (Get-Date).ToUniversalTime().ToString('o')
        Category      = $Category
        Severity      = $Severity
        Indicator     = $Indicator
        Evidence      = $Evidence
        Path          = $Path
        ProcessId     = $ProcessId
        RemoteAddress = $RemoteAddress
        Action        = $Action
    })
}

function Add-QuarantineCandidate {
    param([ValidateSet('Process', 'File', 'RemoteIP', 'Domain')][string]$Type, [string]$Value,
          [string]$Detail, [string]$Severity, [string]$Reason)
    if (-not $Value) { return }
    $key = "$Type|$Value".ToLowerInvariant()
    if ($script:seenQuarantine.ContainsKey($key)) { return }
    $script:seenQuarantine[$key] = $true
    $script:quarantine.Add([PSCustomObject]@{
        Type = $Type; Value = $Value; Detail = $Detail; Severity = $Severity; Reason = $Reason
    })
}

function Invoke-Check {
    param([string]$Name, [scriptblock]$Action)
    Write-Host "[*] $Name" -ForegroundColor Cyan
    try { & $Action }
    catch {
        Write-Host "[!] $Name failed: $_" -ForegroundColor Red
        "[$(Get-Date -Format o)] $Name : $_" | Out-File $errorLog -Append -Encoding UTF8
    }
}

function Get-Sha256 {
    param([string]$Path)
    try { (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $null }
}

function Get-IpAddressesFromText {
    param([string]$Text)
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $ipv4 = '\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b'
    foreach ($m in [regex]::Matches($Text, $ipv4)) { [void]$set.Add($m.Value) }
    # IPv6 inside Onionoo brackets: [2001:db8::1]
    foreach ($m in [regex]::Matches($Text, '\[([0-9a-fA-F:]{3,39})\]')) { [void]$set.Add($m.Groups[1].Value) }
    return , $set
}

# Tor/anonymizer names and locations.
$anonProcRegex   = '^(tor|obfs4proxy|lyrebird|snowflake-client|meek-client|conjure-client|i2p|i2pd|i2psvc)(\.exe)?$'
$torPathRegex    = '\\Tor Browser\\|\\TorBrowser\\|\\tor\\tor\.exe$|\\I2P\\|\\i2pd\\'
$onionRegex      = '\b(?:[a-z2-7]{56}|[a-z2-7]{16})\.onion\b'
# Well-known legitimate onion services, reported as Low instead of High.
$knownOnions = @{
    'facebookwkhpilnemxj7asaniu7vnjjbiltxjqhye3mhbshg7kx5tfyd.onion' = 'Facebook'
    'duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion' = 'DuckDuckGo'
    'protonmailrmez3lotccipshtkleegetolb73fuirgj7r4o4vfu7ozyd.onion' = 'Proton Mail'
    'protonirockerxow.onion' = 'Proton Mail (legacy v2)'
    'bbcnewsd73hkzno2ini43t4gblxvycyac5aw4gnv7t2rccijh7745uqd.onion' = 'BBC News'
    'nytimesn7cgmftshazwhfgzm37qxb44r64ytbb2dj3x62d2lljsciiyd.onion' = 'New York Times'
    'ciadotgov4sjwlzihbbgxnqg3xiyrg7so2r2o3lt5wz5ypk4sxyjstad.onion' = 'CIA'
    '2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion' = 'Tor Project'
}
$tor2webRegex    = '\.onion\.[a-z0-9.-]+$|tor2web'
$torSocksPorts   = 9050, 9051, 9150, 9151
$torOrPorts      = 9001, 9030

$userProfiles = @(Get-ChildItem -Path (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notin 'All Users', 'Default User', 'Public' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) })

# Process snapshot, shared by several checks.
$processes = @()
$procById  = @{}
Invoke-Check 'Process snapshot' {
    $hashCache = @{}
    $script:processes = @(Get-CimInstance Win32_Process | ForEach-Object {
        $hash = $null
        if ($_.ExecutablePath) {
            if (-not $hashCache.ContainsKey($_.ExecutablePath)) { $hashCache[$_.ExecutablePath] = Get-Sha256 $_.ExecutablePath }
            $hash = $hashCache[$_.ExecutablePath]
        }
        [PSCustomObject]@{
            ProcessId = [int]$_.ProcessId; ParentProcessId = [int]$_.ParentProcessId; Name = $_.Name
            ExecutablePath = $_.ExecutablePath; CommandLine = $_.CommandLine; SHA256 = $hash
        }
    })
    foreach ($p in $script:processes) { $script:procById[$p.ProcessId] = $p }
}

$tcp = @()
Invoke-Check 'TCP connection snapshot' { $script:tcp = @(Get-NetTCPConnection -ErrorAction Stop) }

$dnsEntries = @()
Invoke-Check 'DNS cache snapshot' {
    if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) {
        $script:dnsEntries = @(Get-DnsClientCache -ErrorAction Stop | Select-Object Entry, RecordName, Data)
    }
}

$foundFiles = New-Object System.Collections.Generic.List[object]

# ---------------------------------------------------------------- 1. software on disk

Invoke-Check 'Tor / I2P software on disk' {
    $candidates = New-Object System.Collections.Generic.List[string]
    foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData) | Where-Object { $_ }) {
        foreach ($d in 'Tor Browser', 'Tor', 'I2P', 'i2pd') { $candidates.Add((Join-Path $pf $d)) }
    }
    foreach ($u in $userProfiles) {
        foreach ($rel in 'Desktop\Tor Browser', 'Downloads\Tor Browser', 'Documents\Tor Browser',
                         'OneDrive\Desktop\Tor Browser', 'AppData\Local\Tor Browser', 'AppData\Roaming\tor',
                         'AppData\Roaming\I2P', 'AppData\Local\I2P', 'AppData\Roaming\i2pd') {
            $candidates.Add((Join-Path $u.FullName $rel))
        }
    }
    foreach ($dir in $candidates) {
        if (Test-Path -LiteralPath $dir) {
            $item = Get-Item -LiteralPath $dir -Force
            Add-Finding -Category 'Software' -Severity 'Medium' -Indicator 'Anonymizer folder present' `
                -Evidence "Created $($item.CreationTimeUtc.ToString('o')) UTC, modified $($item.LastWriteTimeUtc.ToString('o')) UTC" `
                -Path $dir -Action 'Confirm whether Tor/I2P use is authorized on this endpoint'
        }
    }

    # tor.exe / torrc anywhere under the usual user-writable roots (bounded depth for speed).
    $roots = foreach ($u in $userProfiles) {
        foreach ($rel in 'Desktop', 'Downloads', 'Documents', 'AppData', 'OneDrive') { Join-Path $u.FullName $rel }
    }
    $roots = @($roots) + @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, (Join-Path $env:SystemDrive 'Users\Public')) |
        Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    # Note: -Include is ignored with -LiteralPath on Windows PowerShell 5.1 (it returned every file),
    # so names are filtered with Where-Object instead.
    $anonNames = 'tor.exe', 'torrc', 'torrc-defaults', 'obfs4proxy.exe', 'lyrebird.exe', 'snowflake-client.exe', 'conjure-client.exe', 'i2pd.exe', 'i2psvc.exe'
    $seen = @{}
    foreach ($root in $roots) {
        Get-ChildItem -LiteralPath $root -Recurse -Depth 6 -Force -File -ErrorAction SilentlyContinue |
            Where-Object { $anonNames -contains $_.Name.ToLowerInvariant() } |
            ForEach-Object {
                if ($seen.ContainsKey($_.FullName)) { return }
                $seen[$_.FullName] = $true
                $hash = if ($_.Extension -eq '.exe') { Get-Sha256 $_.FullName } else { $null }
                $script:foundFiles.Add([PSCustomObject]@{ Path = $_.FullName; Name = $_.Name; SHA256 = $hash; Item = $_ })
                if ($_.Name -eq 'torrc') {
                    $hs = Select-String -LiteralPath $_.FullName -Pattern '^\s*HiddenServiceDir|^\s*HiddenServicePort' -ErrorAction SilentlyContinue
                    if ($hs) {
                        Add-Finding -Category 'Software' -Severity 'High' -Indicator 'torrc configures an onion (hidden) service' `
                            -Evidence (($hs | ForEach-Object { $_.Line.Trim() }) -join ' | ') -Path $_.FullName `
                            -Action 'This host may be serving a .onion site: preserve torrc and the HiddenServiceDir contents'
                    }
                }
            }
    }

    # One finding per install, not per file: group by the Tor Browser / I2P root folder (or the file's folder).
    $groups = $foundFiles | Group-Object {
        if ($_.Path -match '^(.*?\\(Tor Browser|TorBrowser|I2P|i2pd))(\\|$)') { $Matches[1] } else { Split-Path $_.Path -Parent }
    }
    foreach ($g in $groups) {
        $exes = @($g.Group | Where-Object { $_.Name -like '*.exe' })
        $sev = if ($exes.Count) { 'Medium' } else { 'Low' }
        $names = ($g.Group | ForEach-Object { $_.Name } | Sort-Object -Unique) -join ', '
        $newest = ($g.Group | ForEach-Object { $_.Item.LastWriteTimeUtc } | Sort-Object -Descending | Select-Object -First 1)
        $hashes = ($exes | ForEach-Object { "$($_.Name)=$($_.SHA256)" }) -join '; '
        Add-Finding -Category 'Software' -Severity $sev -Indicator "Anonymizer install: $($g.Name) ($names)" `
            -Evidence "Newest file $($newest.ToString('o')) UTC; $hashes" -Path $g.Name `
            -Action 'Confirm whether Tor/I2P use is authorized; review torrc for bridges, hidden services or ExitNodes'
        $main = $exes | Where-Object { $_.Name -in 'tor.exe', 'i2pd.exe', 'i2psvc.exe' } | Select-Object -First 1
        if (-not $main) { $main = $exes | Select-Object -First 1 }
        if ($main) { Add-QuarantineCandidate -Type File -Value $main.Path -Detail "SHA256=$($main.SHA256); install $($g.Name)" -Severity $sev -Reason 'Anonymizer install on disk' }
    }
}

# ---------------------------------------------------------------- 2. execution and install evidence

Invoke-Check 'Prefetch execution evidence' {
    $prefetch = Join-Path $env:SystemRoot 'Prefetch'
    if (Test-Path -LiteralPath $prefetch) {
        Get-ChildItem -LiteralPath $prefetch -Filter '*.pf' -Force -ErrorAction Stop |
            Where-Object { $_.Name -match '^(TOR|OBFS4PROXY|LYREBIRD|SNOWFLAKE-CLIENT|MEEK-CLIENT|I2P|I2PD|I2PSVC|TOR BROWSER.*|TORBROWSER.*)\.EXE-[0-9A-F]{8}\.pf$' } |
            ForEach-Object {
                Add-Finding -Category 'Execution' -Severity 'Medium' -Indicator "Prefetch: $($_.Name)" `
                    -Evidence "First run ~ $($_.CreationTimeUtc.ToString('o')) UTC, last run ~ $($_.LastWriteTimeUtc.ToString('o')) UTC" `
                    -Path $_.FullName -Action 'Anonymizer executed on this host; parse with PECmd for run count and loaded files'
            }
    }
}

Invoke-Check 'Installed anonymizer software (Uninstall keys)' {
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
              'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
    if (Test-Path 'Registry::HKEY_USERS') {
        foreach ($sid in Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue) {
            $keys += "Registry::$($sid.Name)\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
        }
    }
    foreach ($k in $keys) {
        Get-ItemProperty -Path $k -ErrorAction SilentlyContinue | ForEach-Object {
            $props = $_.PSObject.Properties
            $name = if ($props['DisplayName']) { [string]$_.DisplayName } else { '' }
            if ($name -match 'Tor Browser|\bI2P\b|i2pd|Tails|Whonix') {
                $loc = if ($props['InstallLocation']) { [string]$_.InstallLocation } else { '' }
                $ver = if ($props['DisplayVersion']) { [string]$_.DisplayVersion } else { '' }
                Add-Finding -Category 'Software' -Severity 'Medium' -Indicator "Installed: $name $ver" `
                    -Evidence $_.PSPath -Path $loc -Action 'Confirm authorization; note install date for the timeline'
            }
        }
    }
}

# ---------------------------------------------------------------- 3. running processes

Invoke-Check 'Running anonymizer processes' {
    foreach ($p in $processes) {
        $byName = $p.Name -match $anonProcRegex
        $byPath = $p.ExecutablePath -and $p.ExecutablePath -match $torPathRegex
        $byCmd  = $p.CommandLine -and $p.CommandLine -match $onionRegex
        if ($byName -or $byPath -or $byCmd) {
            $why = @(); if ($byName) { $why += 'name' }; if ($byPath) { $why += 'path' }; if ($byCmd) { $why += '.onion in command line' }
            Add-Finding -Category 'Process' -Severity 'High' -Indicator "Anonymizer process: $($p.Name) (matched $($why -join ', '))" `
                -Evidence "PPID=$($p.ParentProcessId); SHA256=$($p.SHA256); CmdLine=$($p.CommandLine)" `
                -Path $p.ExecutablePath -ProcessId $p.ProcessId -Action 'Capture memory (memdump.ps1 -ProcessId) before containment'
            Add-QuarantineCandidate -Type Process -Value "$($p.ProcessId)" -Detail "$($p.Name) $($p.ExecutablePath)" -Severity 'High' -Reason 'Running anonymizer process'
            if ($p.ExecutablePath) {
                Add-QuarantineCandidate -Type File -Value $p.ExecutablePath -Detail "SHA256=$($p.SHA256)" -Severity 'High' -Reason 'Image of running anonymizer process'
            }
        }
    }
}

# ---------------------------------------------------------------- 4. network

$relaySet = $null
Invoke-Check 'Tor relay list' {
    $text = ''
    if ($TorRelayList) {
        $text = Get-Content -LiteralPath $TorRelayList -Raw -ErrorAction Stop
    } elseif ($FetchTorRelays) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $resp = Invoke-WebRequest -Uri 'https://onionoo.torproject.org/summary?running=true' -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
        $text = $resp.Content
        $text | Out-File (Join-Path $OutputPath 'Darkweb_TorRelays.txt') -Encoding UTF8
    }
    if ($text) {
        $script:relaySet = Get-IpAddressesFromText $text
        Write-Host "    [+] $($script:relaySet.Count) relay addresses loaded" -ForegroundColor Green
    } else {
        Write-Host '    [-] No relay list (use -TorRelayList or -FetchTorRelays); relay matching skipped' -ForegroundColor Yellow
    }
}

Invoke-Check 'Tor network activity' {
    foreach ($c in $tcp) {
        $proc = $procById[[int]$c.OwningProcess]
        $pname = if ($proc) { $proc.Name } else { '' }
        $state = [string]$c.State
        if ($state -eq 'Listen' -and [int]$c.LocalPort -in $torSocksPorts) {
            Add-Finding -Category 'Network' -Severity 'High' -Indicator "Tor SOCKS/control port listening: $($c.LocalAddress):$($c.LocalPort)" `
                -Evidence "Process $pname" -ProcessId $c.OwningProcess -Action 'Tor client is active; identify which applications proxy through it'
            continue
        }
        if ($state -ne 'Established' -or [string]$c.RemoteAddress -match '^(127\.|::1$|0\.0\.0\.0$)') { continue }
        if ($relaySet -and $relaySet.Contains([string]$c.RemoteAddress)) {
            Add-Finding -Category 'Network' -Severity 'High' -Indicator 'Connection to known Tor relay' `
                -Evidence "$($c.LocalAddress):$($c.LocalPort) -> $($c.RemoteAddress):$($c.RemotePort) by $pname" `
                -ProcessId $c.OwningProcess -RemoteAddress $c.RemoteAddress -Action 'Block at perimeter after evidence capture'
            Add-QuarantineCandidate -Type RemoteIP -Value ([string]$c.RemoteAddress) -Detail "port $($c.RemotePort), $pname" -Severity 'High' -Reason 'Known Tor relay'
        } elseif ([int]$c.RemotePort -in $torOrPorts) {
            Add-Finding -Category 'Network' -Severity 'Low' -Indicator "Outbound connection to common Tor ORPort/DirPort $($c.RemotePort)" `
                -Evidence "$($c.LocalAddress):$($c.LocalPort) -> $($c.RemoteAddress):$($c.RemotePort) by $pname" `
                -ProcessId $c.OwningProcess -RemoteAddress $c.RemoteAddress -Action 'Verify against a Tor relay list (-TorRelayList)'
        } elseif ($pname -match $anonProcRegex) {
            Add-Finding -Category 'Network' -Severity 'High' -Indicator "Anonymizer process connection ($pname)" `
                -Evidence "$($c.LocalAddress):$($c.LocalPort) -> $($c.RemoteAddress):$($c.RemotePort)" `
                -ProcessId $c.OwningProcess -RemoteAddress $c.RemoteAddress -Action 'Likely guard relay or bridge; record for blocking'
            Add-QuarantineCandidate -Type RemoteIP -Value ([string]$c.RemoteAddress) -Detail "port $($c.RemotePort), $pname" -Severity 'High' -Reason 'Contacted by anonymizer process'
        }
    }
}

# ---------------------------------------------------------------- 5. .onion / tor2web references

Invoke-Check 'DNS cache and hosts file' {
    # Names inside EFD's own Web & App Protection section of the hosts file are blocks (0.0.0.0), not darkweb use.
    # Windows also loads them into the DNS cache, so they are skipped in both places.
    $hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $efdBlocked = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $efdLines = New-Object 'System.Collections.Generic.HashSet[int]'
    $inEfd = $false; $ln = 0
    foreach ($line in @(Get-Content -LiteralPath $hosts -ErrorAction SilentlyContinue)) {
        $ln++
        if ($line -like '# >>> EFD Web & App Protection*') { $inEfd = $true }
        if ($inEfd) {
            [void]$efdLines.Add($ln)
            if ($line -notmatch '^\s*#') { foreach ($p in @($line.Trim() -split '\s+' | Select-Object -Skip 1)) { [void]$efdBlocked.Add($p) } }
        }
        if ($line -like '# <<< EFD Web & App Protection*') { $inEfd = $false }
    }
    foreach ($d in $dnsEntries) {
        foreach ($n in @([string]$d.Entry, [string]$d.RecordName) | Select-Object -Unique) {
            if (-not $n) { continue }
            if ($efdBlocked.Contains($n)) { continue }
            if ($n -match '\.onion$' -or $n -match $tor2webRegex) {
                Add-Finding -Category 'DNS' -Severity 'High' -Indicator "Darkweb name resolved: $n" -Evidence "Data=$($d.Data)" `
                    -Action 'A .onion leak or tor2web gateway means darkweb access outside Tor Browser'
                Add-QuarantineCandidate -Type Domain -Value $n -Detail "Data=$($d.Data)" -Severity 'High' -Reason 'Onion/tor2web name in DNS cache'
            } elseif ($n -match '(^|\.)torproject\.org$') {
                Add-Finding -Category 'DNS' -Severity 'Low' -Indicator "Tor Project site resolved: $n" -Evidence "Data=$($d.Data)" `
                    -Action 'Possible Tor Browser download or update check'
            }
        }
    }
    Select-String -LiteralPath $hosts -Pattern '\.onion\b|tor2web' -ErrorAction SilentlyContinue | Where-Object { -not $efdLines.Contains($_.LineNumber) } | ForEach-Object {
        Add-Finding -Category 'DNS' -Severity 'High' -Indicator 'Onion/tor2web entry in hosts file' -Evidence $_.Line.Trim() -Path $hosts `
            -Action 'Preserve hosts file; investigate who modified it'
    }
}

Invoke-Check 'Browser history (.onion and tor2web references)' {
    $histFiles = New-Object System.Collections.Generic.List[object]
    foreach ($u in $userProfiles) {
        foreach ($vendor in 'Google\Chrome', 'Microsoft\Edge', 'BraveSoftware\Brave-Browser', 'Vivaldi', 'Opera Software\Opera Stable') {
            $ud = Join-Path $u.FullName "AppData\Local\$vendor\User Data"
            if (Test-Path -LiteralPath $ud) {
                Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                    $h = Join-Path $_.FullName 'History'
                    if (Test-Path -LiteralPath $h) { $histFiles.Add([PSCustomObject]@{ User = $u.Name; Browser = $vendor; Path = $h }) }
                }
            }
        }
        $ff = Join-Path $u.FullName 'AppData\Roaming\Mozilla\Firefox\Profiles'
        if (Test-Path -LiteralPath $ff) {
            Get-ChildItem -LiteralPath $ff -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $h = Join-Path $_.FullName 'places.sqlite'
                if (Test-Path -LiteralPath $h) { $histFiles.Add([PSCustomObject]@{ User = $u.Name; Browser = 'Firefox'; Path = $h }) }
            }
        }
    }
    # Tor Browser's own profile (history is off by default, but bookmarks and session data may remain).
    foreach ($f in $foundFiles | Where-Object { $_.Name -eq 'tor.exe' -and $_.Path -match '\\Tor Browser\\' }) {
        $root = $f.Path -replace '\\Browser\\TorBrowser\\Tor\\tor\.exe$', ''
        $p = Join-Path $root 'Browser\TorBrowser\Data\Browser\profile.default\places.sqlite'
        if (Test-Path -LiteralPath $p) { $histFiles.Add([PSCustomObject]@{ User = ''; Browser = 'Tor Browser'; Path = $p }) }
    }

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("EFD_" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    try {
        foreach ($h in $histFiles) {
            $len = (Get-Item -LiteralPath $h.Path -Force).Length
            if ($len -gt $MaxHistoryMB * 1MB) {
                Add-Finding -Category 'Browser' -Severity 'Info' -Indicator 'History file skipped (too large)' -Evidence "$len bytes" -Path $h.Path -Action 'Collect with KAPE and parse offline'
                continue
            }
            # Copy first: the live file is locked while the browser runs.
            $copy = Join-Path $tmp ([guid]::NewGuid().ToString('N'))
            try {
                Copy-Item -LiteralPath $h.Path -Destination $copy -Force -ErrorAction Stop
                foreach ($side in '-wal', '-journal') {
                    if (Test-Path -LiteralPath ($h.Path + $side)) { Copy-Item -LiteralPath ($h.Path + $side) -Destination ($copy + $side) -ErrorAction SilentlyContinue }
                }
            } catch {
                Add-Finding -Category 'Browser' -Severity 'Info' -Indicator 'History file locked, not scanned' -Evidence "$_" -Path $h.Path -Action 'Re-run after the browser is closed, or collect with KAPE (VSS)'
                continue
            }
            $text = ''
            foreach ($f in @($copy, ($copy + '-wal'), ($copy + '-journal'))) {
                if (Test-Path -LiteralPath $f) { $text += $latin1.GetString([IO.File]::ReadAllBytes($f)) }
            }
            $onions = @([regex]::Matches($text.ToLowerInvariant(), $onionRegex) | ForEach-Object { $_.Value } | Sort-Object -Unique)
            $gateways = @([regex]::Matches($text.ToLowerInvariant(), '\b[a-z2-7]{16,56}\.onion\.[a-z0-9-]+(?:\.[a-z]{2,})?\b|[a-z0-9.-]*tor2web[a-z0-9.-]*') |
                ForEach-Object { $_.Value } | Sort-Object -Unique)
            $lower = $text.ToLowerInvariant()
            # Printable runs that look like URLs, used to tell a visited onion URL from an onion address
            # that only appears inside another URL (a search query, a link-list page, a redirect).
            $urls = @([regex]::Matches($lower, '(?:https?|ftp)://[\x21-\x7e]{4,600}') | ForEach-Object { $_.Value })
            foreach ($o in $onions) {
                $esc = [regex]::Escape($o)
                $visit = @($urls | Where-Object { $_ -match "^https?://(?:[a-z0-9-]+\.)*$esc(?:[:/?#]|$)" }) | Select-Object -First 1
                $mention = @($urls | Where-Object { $_.Contains($o) -and $_ -notmatch "^https?://(?:[a-z0-9-]+\.)*$esc" }) | Select-Object -First 1
                $context = if ($visit) { $visit } elseif ($mention) { $mention } else { '' }
                if ($context.Length -gt 200) { $context = $context.Substring(0, 200) + '...' }
                $known = $knownOnions[$o]
                if ($known) {
                    Add-Finding -Category 'BrowserKnown' -Severity 'Low' -Indicator "Well-known public onion service ($known) in $($h.Browser) data: $o" `
                        -Evidence "User=$($h.User); Context=$context" -Path $h.Path -Action 'Legitimate service; still shows Tor awareness. Note for the timeline only'
                } elseif ($visit) {
                    Add-Finding -Category 'Browser' -Severity 'High' -Indicator "Onion URL visited or typed in $($h.Browser): $o" `
                        -Evidence "User=$($h.User); URL=$context" -Path $h.Path -Action 'Look up the onion service in threat intel; parse the history DB for visit times and counts'
                } else {
                    Add-Finding -Category 'BrowserMention' -Severity 'Medium' -Indicator "Onion address mentioned in $($h.Browser) data (not a visit): $o" `
                        -Evidence "User=$($h.User); Inside=$context" -Path $h.Path -Action 'Appears in a search, link list or other page URL; review the context before treating it as access'
                }
            }
            foreach ($g in $gateways) {
                Add-Finding -Category 'Browser' -Severity 'High' -Indicator "tor2web gateway in $($h.Browser) data: $g" `
                    -Evidence "User=$($h.User)" -Path $h.Path -Action 'Darkweb accessed from a normal browser; block the gateway domain'
                Add-QuarantineCandidate -Type Domain -Value $g -Detail "$($h.Browser) $($h.User)" -Severity 'High' -Reason 'tor2web gateway in browser history'
            }
        }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------------- 6. IOC matching

Invoke-Check 'IOC matching' {
    if (-not $IocFile) { Write-Host '    [-] No -IocFile given; skipped' -ForegroundColor Yellow; return }
    $iocs = @(Import-Csv -LiteralPath $IocFile -ErrorAction Stop | Where-Object { $_.PSObject.Properties['Type'] -and $_.Type -and $_.Value -and $_.Type -notmatch '^\s*#' })
    Write-Host "    [+] $($iocs.Count) IOCs loaded" -ForegroundColor Green
    # Threat-intel feeds can hold many thousands of IOCs: index what this host has, so each IOC is a quick lookup.
    $haveHash = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($x in @($processes) + @($foundFiles)) { if ($x -and $x.PSObject.Properties['SHA256'] -and $x.SHA256) { [void]$haveHash.Add([string]$x.SHA256) } }
    $haveIp = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($c in $tcp) { [void]$haveIp.Add([string]$c.RemoteAddress) }
    foreach ($d in $dnsEntries) { [void]$haveIp.Add([string]$d.Data) }
    $haveDomain = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($d in $dnsEntries) {
        foreach ($n in @([string]$d.Entry, [string]$d.RecordName)) {
            $parts = $n.ToLowerInvariant().TrimEnd('.').Split('.')
            for ($i = 0; $i -lt $parts.Count; $i++) { [void]$haveDomain.Add(($parts[$i..($parts.Count - 1)] -join '.')) }
        }
    }
    foreach ($ioc in $iocs) {
        $type  = $ioc.Type.Trim().ToLowerInvariant()
        $value = $ioc.Value.Trim()
        if ($type -eq 'url') { continue }   # URLs are matched by EFD_Check.ps1
        if ($type -eq 'sha256' -and -not $haveHash.Contains($value)) { continue }
        if ($type -eq 'ip' -and -not $haveIp.Contains($value)) { continue }
        if ($type -eq 'domain' -and -not $value.EndsWith('.onion') -and -not $haveDomain.Contains($value.TrimStart('.').ToLowerInvariant())) { continue }
        $desc  = if ($ioc.PSObject.Properties['Description']) { $ioc.Description } else { '' }
        $label = "IOC $type=$value" + $(if ($desc) { " ($desc)" } else { '' })
        switch ($type) {
            'sha256' {
                foreach ($p in $processes | Where-Object { $_.SHA256 -eq $value }) {
                    Add-Finding -Category 'IOC' -Severity 'Critical' -Indicator $label -Evidence "Running process $($p.Name)" -Path $p.ExecutablePath -ProcessId $p.ProcessId -Action 'Known-bad binary running: capture memory, then contain'
                    Add-QuarantineCandidate -Type Process -Value "$($p.ProcessId)" -Detail $p.Name -Severity 'Critical' -Reason $label
                    Add-QuarantineCandidate -Type File -Value $p.ExecutablePath -Detail "SHA256=$value" -Severity 'Critical' -Reason $label
                }
                foreach ($f in $foundFiles | Where-Object { $_.SHA256 -eq $value }) {
                    Add-Finding -Category 'IOC' -Severity 'Critical' -Indicator $label -Evidence 'File on disk' -Path $f.Path -Action 'Known-bad binary on disk'
                    Add-QuarantineCandidate -Type File -Value $f.Path -Detail "SHA256=$value" -Severity 'Critical' -Reason $label
                }
            }
            'ip' {
                foreach ($c in $tcp | Where-Object { [string]$_.RemoteAddress -eq $value }) {
                    $proc = $procById[[int]$c.OwningProcess]
                    $pname = if ($proc) { $proc.Name } else { '' }
                    Add-Finding -Category 'IOC' -Severity 'Critical' -Indicator $label -Evidence "$($c.State) $($c.LocalAddress):$($c.LocalPort) -> ${value}:$($c.RemotePort) by $pname" -ProcessId $c.OwningProcess -RemoteAddress $value -Action 'Connection to known-bad address'
                    Add-QuarantineCandidate -Type RemoteIP -Value $value -Detail $pname -Severity 'Critical' -Reason $label
                }
                foreach ($d in $dnsEntries | Where-Object { [string]$_.Data -eq $value }) {
                    Add-Finding -Category 'IOC' -Severity 'Critical' -Indicator $label -Evidence "DNS cache: $($d.Entry) -> $value" -RemoteAddress $value -Action 'Known-bad address resolved'
                }
            }
            'domain' {
                $v = $value.TrimStart('.').ToLowerInvariant()
                foreach ($d in $dnsEntries) {
                    foreach ($n in @([string]$d.Entry, [string]$d.RecordName) | Select-Object -Unique) {
                        if ($n -and ($n.ToLowerInvariant() -eq $v -or $n.ToLowerInvariant().EndsWith(".$v"))) {
                            Add-Finding -Category 'IOC' -Severity 'Critical' -Indicator $label -Evidence "DNS cache: $n -> $($d.Data)" -Action 'Known-bad domain resolved'
                            Add-QuarantineCandidate -Type Domain -Value $n -Detail "$($d.Data)" -Severity 'Critical' -Reason $label
                        }
                    }
                }
                if ($v.EndsWith('.onion')) {
                    foreach ($f in $findings | Where-Object { $_.Category -like 'Browser*' -and $_.Indicator -like "*$v*" }) {
                        Add-Finding -Category 'IOC' -Severity 'Critical' -Indicator $label -Evidence 'Onion address found in browser data' -Path $f.Path -Action 'Known-bad onion service visited'
                    }
                }
            }
            { $_ -in 'path', 'filename' } {
                $prop = if ($type -eq 'path') { 'ExecutablePath' } else { 'Name' }
                foreach ($p in $processes | Where-Object { $_.$prop -and $_.$prop -like $value }) {
                    Add-Finding -Category 'IOC' -Severity 'Critical' -Indicator $label -Evidence "Running process $($p.Name)" -Path $p.ExecutablePath -ProcessId $p.ProcessId -Action 'Process matches IOC path/name'
                    Add-QuarantineCandidate -Type Process -Value "$($p.ProcessId)" -Detail $p.Name -Severity 'Critical' -Reason $label
                }
                $fprop = if ($type -eq 'path') { 'Path' } else { 'Name' }
                foreach ($f in $foundFiles | Where-Object { $_.$fprop -like $value }) {
                    Add-Finding -Category 'IOC' -Severity 'Critical' -Indicator $label -Evidence 'File on disk' -Path $f.Path -Action 'File matches IOC path/name'
                    Add-QuarantineCandidate -Type File -Value $f.Path -Detail '' -Severity 'Critical' -Reason $label
                }
            }
            default { "[$(Get-Date -Format o)] IOC skipped, unknown type '$type': $value" | Out-File $errorLog -Append -Encoding UTF8 }
        }
    }
}

# ---------------------------------------------------------------- outputs

$sevRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
$sorted = @($findings | Sort-Object @{ e = { $sevRank[$_.Severity] } }, Category)
# Export-Csv writes nothing for empty input; always leave a file with headers for the report.
function Save-Rows {
    param([object[]]$Rows, [string]$Name, [string[]]$Header)
    $path = Join-Path $OutputPath $Name
    if ($Rows.Count) { $Rows | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8 }
    else { ('"' + ($Header -join '","') + '"') | Out-File -FilePath $path -Encoding UTF8 }
}
Save-Rows -Rows $sorted -Name 'Darkweb_Indicators.csv' `
    -Header 'TimeUtc', 'Category', 'Severity', 'Indicator', 'Evidence', 'Path', 'ProcessId', 'RemoteAddress', 'Action'
Save-Rows -Rows @($quarantine | Sort-Object @{ e = { $sevRank[$_.Severity] } }, Type) -Name 'Darkweb_Quarantine_Candidates.csv' `
    -Header 'Type', 'Value', 'Detail', 'Severity', 'Reason'

$counts = @{}
foreach ($s in 'Critical', 'High', 'Medium', 'Low', 'Info') { $counts[$s] = @($findings | Where-Object Severity -eq $s).Count }
$verdict = if ($counts.Critical) { 'CRITICAL - IOC match: escalate and contain' }
           elseif ($counts.High) { 'HIGH - active darkweb/Tor use or onion access found' }
           elseif ($counts.Medium) { 'MEDIUM - anonymizer software present or previously run' }
           elseif ($counts.Low) { 'LOW - weak indicators only, review manually' }
           else { 'NONE - no darkweb indicators found' }

$summary = @(
    'EFD - Endpoint Forensics & Detection summary'
    '======================================='
    "Host        : $env:COMPUTERNAME"
    "Collected   : $((Get-Date).ToUniversalTime().ToString('o')) UTC"
    "Verdict     : $verdict"
    "IOC file    : $(if ($IocFile) { $IocFile } else { '(none)' })"
    "Relay list  : $(if ($relaySet) { "$($relaySet.Count) addresses" } else { '(none)' })"
    ''
    'Findings by severity'
    ($counts.GetEnumerator() | Sort-Object { $sevRank[$_.Key] } | ForEach-Object { '  {0,-9} {1}' -f $_.Key, $_.Value })
    ''
    'Findings by category'
    ($findings | Group-Object Category | Sort-Object Name | ForEach-Object { '  {0,-9} {1}' -f $_.Name, $_.Count })
    ''
    "Quarantine candidates: $($quarantine.Count) (see Darkweb_Quarantine_Candidates.csv)"
    ($quarantine | Group-Object Type | ForEach-Object { '  {0,-9} {1}' -f $_.Name, $_.Count })
    ''
    'Top findings'
    ($sorted | Where-Object { $_.Severity -in 'Critical', 'High' } | Select-Object -First 15 |
        ForEach-Object { "  [$($_.Severity)] $($_.Category): $($_.Indicator)" })
    ''
    'This collection is read-only. Containment is a separate, deliberate step:'
    'capture memory (memdump.ps1) and network (netcap.ps1) first, then act on the candidates list.'
)
# Flatten the nested sections into plain lines.
$summary | ForEach-Object { $_ } | Out-File (Join-Path $OutputPath 'Darkweb_Summary.txt') -Encoding UTF8

$color = if ($counts.Critical -or $counts.High) { 'Red' } elseif ($counts.Medium) { 'Yellow' } else { 'Green' }
Write-Host "[!] EFD verdict: $verdict" -ForegroundColor $color
Write-Host "    $($findings.Count) finding(s), $($quarantine.Count) quarantine candidate(s). See Darkweb_Summary.txt" -ForegroundColor $color

if ($standalone) {
    Get-ChildItem -LiteralPath $OutputPath -File | Where-Object Name -ne 'SHA256_Manifest.csv' | Get-FileHash -Algorithm SHA256 |
        Select-Object @{n = 'File'; e = { Split-Path $_.Path -Leaf } }, Hash |
        Export-Csv -Path (Join-Path $OutputPath 'SHA256_Manifest.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "[+] EFD collection complete: $OutputPath" -ForegroundColor Green
}

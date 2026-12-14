<#
.SYNOPSIS
    EFD - Endpoint Forensics & Detection: response actions on this endpoint.
.DESCRIPTION
    Run by the EFD Agent (actions an Admin requested in the EFD Admin Console) and by the EFD Dashboard.
    Every action writes a line to C:\EFD_Quarantine\response_log.csv and prints one result line:
        EFD_RESULT:{json}
    Actions
      Isolate        Network isolation with Windows Firewall: only the EFD Admin Console (and loopback/DHCP) stay reachable.
                     The previous firewall state is saved and comes back with Release. Survives a reboot.
      Release        Undo Isolate.
      IsolationStatus
      Quarantine     Move a file into C:\EFD_Quarantine\<id> (hashed, metadata.json, locked ACL). Restorable.
      Delete         Delete a file permanently (its hash and metadata are kept in C:\EFD_Quarantine\deleted).
      Restore        Put a quarantined file back (-Id).
      ListQuarantine
      Kill           Stop a process (-ProcessId). Core Windows processes and EFD itself are refused.
      RegSearch      Search registry key names, value names and data (-Query) under -Key (default: common autostart and software keys).
      RegDelete      Delete a registry value (-Key -ValueName) or key (-Key). A .reg backup is exported first.
    -WhatIf on the state-changing actions reports what would happen and changes nothing.
.EXAMPLE
    .\EFD_Respond.ps1 -Action RegSearch -Query onion
.EXAMPLE
    .\EFD_Respond.ps1 -Action Quarantine -Path C:\Users\Public\evil.exe -Reason "Known-bad hash"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Isolate', 'Release', 'IsolationStatus', 'Quarantine', 'Delete', 'Restore', 'ListQuarantine', 'Kill', 'RegSearch', 'RegDelete')]
    [string]$Action,
    [string]$Path,
    [int]$ProcessId,
    [string]$Key,
    [string]$ValueName,
    [string]$Query,
    [string]$Id,
    [string]$Reason,
    [string]$ConsoleHost,
    [int]$ConsolePort = 8443,
    [string]$QuarantineRoot,
    [string]$OutputRoot,
    [string]$OutputPath,
    [ValidateRange(1, 5000)]
    [int]$MaxResults = 500,
    [string]$RequestedBy,
    [switch]$WhatIf
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if (-not $QuarantineRoot) { $QuarantineRoot = Join-Path $env:SystemDrive 'EFD_Quarantine' }
if (-not $RequestedBy) { $RequestedBy = "$env:USERDOMAIN\$env:USERNAME" }
$stateDir = Join-Path $env:ProgramData 'EFD'

function Out-Result([hashtable]$r) {
    $r['action'] = $Action
    $r['host'] = $env:COMPUTERNAME
    $r['timeUtc'] = (Get-Date).ToUniversalTime().ToString('o')
    if ($WhatIf) { $r['whatIf'] = $true }
    # Only changes are logged; searches and status reads leave nothing behind.
    if ($Action -notin 'RegSearch', 'IsolationStatus', 'ListQuarantine') { try {
        New-Item -ItemType Directory -Path $QuarantineRoot -Force | Out-Null
        $log = Join-Path $QuarantineRoot 'response_log.csv'
        [PSCustomObject]@{ TimeUtc = $r.timeUtc; By = $RequestedBy; Action = $Action; Target = "$Path$Key$(if ($ValueName) { '\' + $ValueName })$(if ($ProcessId) { "PID $ProcessId" })$Id"
            Ok = $r.ok; Message = $r.message; WhatIf = [bool]$WhatIf } | Export-Csv -Path $log -Append -NoTypeInformation -Encoding UTF8
    } catch {} }
    'EFD_RESULT:' + ($r | ConvertTo-Json -Compress -Depth 6)
}

function Assert-Admin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'This action needs administrator rights (the EFD Agent runs as SYSTEM).' }
}

function Protect-Folder([string]$dir) {
    # SYSTEM and Administrators only: quarantined files cannot be read or run by users.
    & icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' 2>&1 | Out-Null
}

function Test-ProtectedPath([string]$p) {
    $full = [IO.Path]::GetFullPath($p)
    $deny = @(
        (Join-Path $env:SystemRoot 'System32'), (Join-Path $env:SystemRoot 'SysWOW64'), (Join-Path $env:SystemRoot 'WinSxS'),
        (Join-Path $env:SystemRoot 'explorer.exe'), (Join-Path $env:ProgramFiles 'EFD'), (Join-Path $env:ProgramFiles 'EFD Server'),
        (Join-Path $env:ProgramData 'EFD Agent'))
    foreach ($d in $deny) { if ($full.StartsWith($d, [StringComparison]::OrdinalIgnoreCase)) { return $d } }
    return $null
}

# SHA-256 that also works while another program (e.g. a browser) has the file open for writing.
function Get-SharedHash([string]$p) {
    $fs = [System.IO.File]::Open($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
    try { $sha = [System.Security.Cryptography.SHA256]::Create(); try { return ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '') } finally { $sha.Dispose() } }
    finally { $fs.Dispose() }
}

function Get-FileFacts([string]$p) {
    $f = Get-Item -LiteralPath $p -Force
    $sig = ''; try { $sig = [string](Get-AuthenticodeSignature -LiteralPath $p).Status } catch {}
    [ordered]@{
        originalPath = $f.FullName; sha256 = (Get-SharedHash $p); size = $f.Length
        created = $f.CreationTimeUtc.ToString('o'); modified = $f.LastWriteTimeUtc.ToString('o'); signature = $sig
    }
}

# Browser profile databases (History, Cookies, places.sqlite ...) are held open while the browser runs, so a move
# fails with "being used by another process". For those files the browser is closed (windows first, then the
# process) and the move is retried. Returns the browser name when it had to be closed.
function Move-WithBrowserClose([string]$From, [string]$To) {
    $browsers = @(
        @{ m = '\Microsoft\Edge\'; n = 'Microsoft Edge'; p = @('msedge') },
        @{ m = '\Google\Chrome\'; n = 'Google Chrome'; p = @('chrome') },
        @{ m = '\BraveSoftware\'; n = 'Brave'; p = @('brave') },
        @{ m = '\Opera Software\'; n = 'Opera'; p = @('opera', 'opera_gx') },
        @{ m = '\Vivaldi\'; n = 'Vivaldi'; p = @('vivaldi') },
        @{ m = '\Mozilla\Firefox\'; n = 'Mozilla Firefox'; p = @('firefox') },
        @{ m = '\Tor Browser\'; n = 'Tor Browser'; p = @('firefox', 'tor') })
    try { Move-Item -LiteralPath $From -Destination $To -Force -ErrorAction Stop; return $null }
    catch [System.IO.IOException] {
        $b = $browsers | Where-Object { $From -match $_.m } | Select-Object -First 1
        if (-not $b) { throw }
        $procs = @(Get-Process -Name $b.p -ErrorAction SilentlyContinue)
        foreach ($p in $procs) { try { if ($p.MainWindowHandle -ne [IntPtr]::Zero) { [void]$p.CloseMainWindow() } } catch {} }
        $until = (Get-Date).AddSeconds(6)
        while ((Get-Date) -lt $until -and @(Get-Process -Name $b.p -ErrorAction SilentlyContinue).Count) { Start-Sleep -Milliseconds 300 }
        Get-Process -Name $b.p -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        for ($i = 0; $i -lt 10; $i++) {
            try { Move-Item -LiteralPath $From -Destination $To -Force -ErrorAction Stop; return $b.n }
            catch [System.IO.IOException] { if ($i -eq 9) { throw } ; Start-Sleep -Milliseconds 500 }
        }
    }
}

try {
    switch ($Action) {

        # ------------------------------------------------------------ network isolation
        'IsolationStatus' {
            $st = Join-Path $stateDir 'isolation.json'
            $on = Test-Path -LiteralPath $st
            $info = if ($on) { Get-Content -LiteralPath $st -Raw | ConvertFrom-Json } else { $null }
            Out-Result @{ ok = $true; isolated = $on; message = $(if ($on) { "Isolated since $($info.since) (console $($info.console -join ', '))" } else { 'Not isolated' }) }
        }

        'Isolate' {
            Assert-Admin
            $st = Join-Path $stateDir 'isolation.json'
            if (Test-Path -LiteralPath $st) { Out-Result @{ ok = $true; message = 'Already isolated.' }; break }
            if (-not $ConsoleHost) { throw 'Isolation needs the EFD Admin Console address (-ConsoleHost) so the endpoint stays manageable.' }
            $ips = @()
            $parsed = $null
            if ([Net.IPAddress]::TryParse($ConsoleHost, [ref]$parsed)) { $ips = @($ConsoleHost) }
            else { $ips = @([Net.Dns]::GetHostAddresses($ConsoleHost) | Where-Object { $_.AddressFamily -in 'InterNetwork', 'InterNetworkV6' } | ForEach-Object { $_.IPAddressToString }) }
            $ips = @($ips | Where-Object { $_ -notin '127.0.0.1', '::1' } | Sort-Object -Unique)
            if (-not $ips.Count) { throw "Cannot resolve the console address '$ConsoleHost'; isolation refused so the endpoint is not cut off." }
            $profiles = @(Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction)
            $allow = @(Get-NetFirewallRule -Enabled True -Action Allow -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
                Where-Object { $_.Group -ne 'EFD Isolation' -and $_.PolicyStoreSourceType -eq 'Local' } | Select-Object -ExpandProperty Name)
            if ($WhatIf) { Out-Result @{ ok = $true; message = "Would block all traffic except the console ($($ips -join ', ')), loopback and DHCP; $($allow.Count) local allow rules would be disabled."; console = $ips }; break }
            New-Item -ItemType Directory -Path $stateDir -Force | Out-Null
            [ordered]@{ since = (Get-Date).ToUniversalTime().ToString('o'); by = $RequestedBy; console = $ips; consoleHost = $ConsoleHost; port = $ConsolePort
                profiles = @($profiles | ForEach-Object { [ordered]@{ name = [string]$_.Name; enabled = [string]$_.Enabled; inbound = [string]$_.DefaultInboundAction; outbound = [string]$_.DefaultOutboundAction } })
                disabledRules = $allow } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $st -Encoding UTF8
            $g = 'EFD Isolation'
            New-NetFirewallRule -DisplayName 'EFD Isolation - console out' -Group $g -Direction Outbound -Action Allow -RemoteAddress $ips -Protocol TCP -RemotePort $ConsolePort | Out-Null
            New-NetFirewallRule -DisplayName 'EFD Isolation - console in' -Group $g -Direction Inbound -Action Allow -RemoteAddress $ips | Out-Null
            New-NetFirewallRule -DisplayName 'EFD Isolation - loopback out' -Group $g -Direction Outbound -Action Allow -RemoteAddress '127.0.0.0/8', '::1' | Out-Null
            New-NetFirewallRule -DisplayName 'EFD Isolation - loopback in' -Group $g -Direction Inbound -Action Allow -RemoteAddress '127.0.0.0/8', '::1' | Out-Null
            New-NetFirewallRule -DisplayName 'EFD Isolation - DHCP' -Group $g -Direction Outbound -Action Allow -Protocol UDP -LocalPort 68 -RemotePort 67 | Out-Null
            foreach ($n in $allow) { try { Disable-NetFirewallRule -Name $n -ErrorAction Stop } catch {} }
            Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block
            Out-Result @{ ok = $true; message = "Isolated: only the EFD Admin Console ($($ips -join ', ') port $ConsolePort), loopback and DHCP are allowed. $($allow.Count) allow rules disabled."; console = $ips }
        }

        'Release' {
            Assert-Admin
            $st = Join-Path $stateDir 'isolation.json'
            if (-not (Test-Path -LiteralPath $st)) {
                if (-not $WhatIf) { Get-NetFirewallRule -Group 'EFD Isolation' -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
                Out-Result @{ ok = $true; message = 'Not isolated (nothing to release).' }; break
            }
            $info = Get-Content -LiteralPath $st -Raw | ConvertFrom-Json
            if ($WhatIf) { Out-Result @{ ok = $true; message = "Would restore the firewall profiles and re-enable $(@($info.disabledRules).Count) rules." }; break }
            foreach ($p in @($info.profiles)) {
                $en = if ($p.enabled -eq 'False') { 'False' } else { 'True' }
                Set-NetFirewallProfile -Name $p.name -Enabled $en -DefaultInboundAction $p.inbound -DefaultOutboundAction $p.outbound
            }
            $n = 0
            foreach ($r in @($info.disabledRules)) { try { Enable-NetFirewallRule -Name $r -ErrorAction Stop; $n++ } catch {} }
            Get-NetFirewallRule -Group 'EFD Isolation' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
            Move-Item -LiteralPath $st -Destination (Join-Path $stateDir ("isolation_released_{0:yyyyMMdd_HHmmss}.json" -f (Get-Date))) -Force
            Out-Result @{ ok = $true; message = "Isolation released: firewall profiles restored and $n rules re-enabled." }
        }

        # ------------------------------------------------------------ files
        'Quarantine' {
            Assert-Admin
            if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "File not found: $Path" }
            if (Test-ProtectedPath $Path) { throw "Refused: $Path is inside a protected Windows or EFD folder." }
            $facts = Get-FileFacts $Path
            if ($WhatIf) { Out-Result @{ ok = $true; message = "Would quarantine $($facts.originalPath)"; file = $facts }; break }
            $qid = (Get-Date -Format 'yyyyMMdd_HHmmss') + '_' + $facts.sha256.Substring(0, 12)
            $dir = Join-Path $QuarantineRoot $qid
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Protect-Folder $QuarantineRoot
            Get-Process -ErrorAction SilentlyContinue | Where-Object { try { $_.Path -eq $facts.originalPath } catch { $false } } | Stop-Process -Force -ErrorAction SilentlyContinue
            $dest = Join-Path $dir ((Split-Path $Path -Leaf) + '.quarantined')
            $closed = Move-WithBrowserClose -From $Path -To $dest
            if ($closed) { $Reason = "$Reason ($closed was closed first because it had the file open)" }
            $facts['id'] = $qid; $facts['quarantinedUtc'] = (Get-Date).ToUniversalTime().ToString('o'); $facts['reason'] = $Reason; $facts['by'] = $RequestedBy; $facts['storedAs'] = $dest
            $facts | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $dir 'metadata.json') -Encoding UTF8
            Out-Result @{ ok = $true; message = "Quarantined $($facts.originalPath) as $qid (SHA256 $($facts.sha256))"; file = $facts }
        }

        'Delete' {
            Assert-Admin
            if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "File not found: $Path" }
            if (Test-ProtectedPath $Path) { throw "Refused: $Path is inside a protected Windows or EFD folder." }
            $facts = Get-FileFacts $Path
            if ($WhatIf) { Out-Result @{ ok = $true; message = "Would delete $($facts.originalPath)"; file = $facts }; break }
            Get-Process -ErrorAction SilentlyContinue | Where-Object { try { $_.Path -eq $facts.originalPath } catch { $false } } | Stop-Process -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $Path -Force
            $dir = Join-Path $QuarantineRoot 'deleted'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Protect-Folder $QuarantineRoot
            $facts['deletedUtc'] = (Get-Date).ToUniversalTime().ToString('o'); $facts['reason'] = $Reason; $facts['by'] = $RequestedBy
            [PSCustomObject]$facts | Export-Csv -Path (Join-Path $dir 'deleted_files.csv') -Append -NoTypeInformation -Encoding UTF8
            Out-Result @{ ok = $true; message = "Deleted $($facts.originalPath) (SHA256 $($facts.sha256))"; file = $facts }
        }

        'Restore' {
            Assert-Admin
            if ($Id -notmatch '^[0-9_A-Fa-f]{10,40}$') { throw 'Give the quarantine -Id (see ListQuarantine).' }
            $dir = Join-Path $QuarantineRoot $Id
            $meta = Get-Content -LiteralPath (Join-Path $dir 'metadata.json') -Raw | ConvertFrom-Json
            if (Test-Path -LiteralPath $meta.originalPath) { throw "A file already exists at $($meta.originalPath); not overwritten." }
            if ($WhatIf) { Out-Result @{ ok = $true; message = "Would restore $($meta.originalPath)" }; break }
            New-Item -ItemType Directory -Path (Split-Path $meta.originalPath -Parent) -Force | Out-Null
            Move-Item -LiteralPath $meta.storedAs -Destination $meta.originalPath
            Move-Item -LiteralPath $dir -Destination (Join-Path $QuarantineRoot ("restored_" + $Id)) -Force
            Out-Result @{ ok = $true; message = "Restored $($meta.originalPath)" }
        }

        'ListQuarantine' {
            $items = @()
            if (Test-Path -LiteralPath $QuarantineRoot) {
                $items = @(Get-ChildItem -LiteralPath $QuarantineRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                    $m = Join-Path $_.FullName 'metadata.json'
                    if (Test-Path -LiteralPath $m) { Get-Content -LiteralPath $m -Raw | ConvertFrom-Json | Select-Object id, originalPath, sha256, size, quarantinedUtc, reason, by }
                })
            }
            Out-Result @{ ok = $true; message = "$($items.Count) file(s) in quarantine"; items = $items }
        }

        # ------------------------------------------------------------ processes
        'Kill' {
            Assert-Admin
            if ($ProcessId -le 4) { throw 'Refused: system process.' }
            $p = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId"
            if (-not $p) { throw "No process with PID $ProcessId." }
            $core = 'csrss.exe', 'wininit.exe', 'winlogon.exe', 'smss.exe', 'services.exe', 'lsass.exe', 'lsaiso.exe', 'svchost.exe', 'dwm.exe', 'system', 'registry', 'fontdrvhost.exe', 'MsMpEng.exe', 'EFD_Agent.exe', 'EFD_Tray.exe', 'EFDDashboard.exe', 'EFD_Dashboard.exe', 'EFD.Server.exe'
            if ($core -contains $p.Name -or $ProcessId -eq $PID) { throw "Refused: $($p.Name) is a core Windows or EFD process." }
            $hash = ''; if ($p.ExecutablePath -and (Test-Path -LiteralPath $p.ExecutablePath)) { $hash = (Get-FileHash -LiteralPath $p.ExecutablePath -Algorithm SHA256).Hash }
            $info = [ordered]@{ pid = $ProcessId; name = $p.Name; path = $p.ExecutablePath; commandLine = $p.CommandLine; sha256 = $hash }
            if ($WhatIf) { Out-Result @{ ok = $true; message = "Would stop $($p.Name) (PID $ProcessId)"; process = $info }; break }
            Stop-Process -Id $ProcessId -Force
            Out-Result @{ ok = $true; message = "Stopped $($p.Name) (PID $ProcessId)"; process = $info }
        }

        # ------------------------------------------------------------ registry
        'RegSearch' {
            if (-not $Query -or $Query.Length -lt 2) { throw 'Give a -Query of at least 2 characters.' }
            $roots = if ($Key) { @($Key) } else { @(
                'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
                'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'HKLM\SYSTEM\CurrentControlSet\Services',
                'HKLM\SOFTWARE\Policies', 'HKLM\SOFTWARE\Classes\CLSID', 'HKLM\SOFTWARE', 'HKU') }
            $hits = New-Object System.Collections.Generic.List[object]
            $seen = @{}
            $deadline = (Get-Date).AddSeconds(150)
            $q = $Query
            function Open-Root([string]$r) {
                $parts = $r -split '\\', 2
                $base = switch -Regex ($parts[0]) { '^(HKLM|HKEY_LOCAL_MACHINE)$' { [Microsoft.Win32.Registry]::LocalMachine } '^(HKU|HKEY_USERS)$' { [Microsoft.Win32.Registry]::Users }
                    '^(HKCU|HKEY_CURRENT_USER)$' { [Microsoft.Win32.Registry]::CurrentUser } '^(HKCR|HKEY_CLASSES_ROOT)$' { [Microsoft.Win32.Registry]::ClassesRoot } default { $null } }
                if (-not $base) { return $null }
                if ($parts.Count -lt 2 -or -not $parts[1]) { return $base }
                return $base.OpenSubKey($parts[1])
            }
            function Search-Key($k, [int]$depth) {
                if ($null -eq $k -or $hits.Count -ge $MaxResults -or (Get-Date) -gt $deadline) { return }
                $name = $k.Name -replace '^HKEY_LOCAL_MACHINE', 'HKLM' -replace '^HKEY_USERS', 'HKU' -replace '^HKEY_CURRENT_USER', 'HKCU' -replace '^HKEY_CLASSES_ROOT', 'HKCR'
                if ($script:seen.ContainsKey($name)) { return }
                $script:seen[$name] = $true
                if ((Split-Path $name -Leaf) -like "*$q*") { $hits.Add([PSCustomObject]@{ Key = $name; ValueName = ''; Data = ''; Match = 'Key name' }) }
                try {
                    foreach ($v in $k.GetValueNames()) {
                        if ($hits.Count -ge $MaxResults) { return }
                        $d = try { $k.GetValue($v, $null, 'DoNotExpandEnvironmentNames') } catch { $null }
                        $ds = if ($d -is [byte[]]) { '' } elseif ($d -is [array]) { $d -join '; ' } else { [string]$d }
                        if ($v -like "*$q*" -or $ds -like "*$q*") {
                            $hits.Add([PSCustomObject]@{ Key = $name; ValueName = $v; Data = $(if ($ds.Length -gt 400) { $ds.Substring(0, 400) + '...' } else { $ds }); Match = $(if ($v -like "*$q*") { 'Value name' } else { 'Value data' }) })
                        }
                    }
                    if ($depth -gt 0) { foreach ($s in $k.GetSubKeyNames()) { $c = $null; try { $c = $k.OpenSubKey($s) } catch {}; if ($c) { Search-Key $c ($depth - 1); $c.Close() } } }
                } catch {}
            }
            foreach ($r in $roots) { $k = $null; try { $k = Open-Root $r } catch {}; if ($k) { Search-Key $k 12 } }
            $truncated = $hits.Count -ge $MaxResults -or (Get-Date) -gt $deadline
            if ($OutputPath -or $OutputRoot) {
                if (-not $OutputPath) { $OutputPath = Join-Path $OutputRoot ("Registry_{0}_{1:yyyyMMdd_HHmmss}" -f $env:COMPUTERNAME, (Get-Date)) }
                New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
                $hits | Export-Csv -Path (Join-Path $OutputPath 'Registry_Search.csv') -NoTypeInformation -Encoding UTF8
                "Registry search for '$Query' on $env:COMPUTERNAME at $(Get-Date -Format o): $($hits.Count) match(es)$(if ($truncated) { ' (stopped at the limit)' })" | Set-Content (Join-Path $OutputPath 'Registry_Summary.txt') -Encoding UTF8
                Write-Host "[+] $($hits.Count) match(es). Output: $OutputPath" -ForegroundColor Green
            }
            Out-Result @{ ok = $true; message = "$($hits.Count) match(es) for '$Query'$(if ($truncated) { ' (limit or time reached)' })"; items = $hits.ToArray(); truncated = $truncated }
        }

        'RegDelete' {
            Assert-Admin
            if (-not $Key) { throw 'Give -Key (and -ValueName to delete one value).' }
            $k = $Key -replace '^HKEY_LOCAL_MACHINE', 'HKLM' -replace '^HKEY_USERS', 'HKU' -replace '^HKEY_CURRENT_USER', 'HKCU' -replace '^Registry::', '' -replace '^(HKLM|HKU|HKCU):', '$1'
            if ($k -notmatch '^(HKLM|HKU|HKCU)\\') { throw "Unsupported key: $Key" }
            $depth = ($k -split '\\').Count
            if (-not $ValueName -and $depth -lt 4) { throw "Refused: $k is too close to the hive root to delete as a whole key." }
            $crit = '^HKLM\\(SYSTEM\\CurrentControlSet\\Control|SAM|SECURITY|SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon$)'
            if (-not $ValueName -and $k -match $crit) { throw "Refused: $k is a critical system key." }
            $ps = 'Registry::' + ($k -replace '^HKLM', 'HKEY_LOCAL_MACHINE' -replace '^HKU', 'HKEY_USERS' -replace '^HKCU', 'HKEY_CURRENT_USER')
            if (-not (Test-Path -LiteralPath $ps)) { throw "Key not found: $k" }
            if ($ValueName) { $null = Get-ItemProperty -LiteralPath $ps -Name $ValueName -ErrorAction Stop }
            if ($WhatIf) { Out-Result @{ ok = $true; message = "Would delete $(if ($ValueName) { "value '$ValueName' in " })$k (after a .reg backup)" }; break }
            $bdir = Join-Path $QuarantineRoot 'registry'
            New-Item -ItemType Directory -Path $bdir -Force | Out-Null
            Protect-Folder $QuarantineRoot
            $backup = Join-Path $bdir ("{0:yyyyMMdd_HHmmss}_{1}.reg" -f (Get-Date), (($k -split '\\')[-1] -replace '[^\w.-]', '_'))
            & reg.exe export $k $backup /y 2>&1 | Out-Null
            if (-not (Test-Path -LiteralPath $backup)) { throw "Backup failed ($k); nothing deleted." }
            if ($ValueName) { Remove-ItemProperty -LiteralPath $ps -Name $ValueName -Force }
            else { Remove-Item -LiteralPath $ps -Recurse -Force }
            Out-Result @{ ok = $true; message = "Deleted $(if ($ValueName) { "value '$ValueName' in " })$k. Backup: $backup (double-click it to restore)"; backup = $backup }
        }
    }
    exit 0
} catch {
    Out-Result @{ ok = $false; message = "$($_.Exception.Message)" }
    exit 1
}

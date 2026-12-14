<#
.SYNOPSIS
    EFD - Endpoint Forensics & Detection: forensic timeline of this endpoint.
.DESCRIPTION
    Builds one sorted timeline (Timeline.csv) from:
      Prefetch (program runs), Security 4688 (process creation), finding file times (from an EFD run folder),
      Microsoft Defender detections, USB / removable device events, Security 4624 logons,
      System 7045 (service installs), scheduled tasks (registered / last run) and browser-history hits
      (Browser and IOC findings of an EFD run).
    Read-only. Sources that need administrator rights (Prefetch, Security log) are skipped with a note when not elevated.
    Columns: TimeUtc, TimeLocal, Source, Event, Detail, Path, User, Severity
.PARAMETER Days
    How far back to look (default 30).
.PARAMETER RunFolder
    An EFD collection folder whose *_Indicators.csv findings are added (file times, browser hits). Default: newest under -CaseRoot.
.EXAMPLE
    .\EFD_Timeline.ps1 -OutputRoot C:\EFD_Cases\Case1 -Days 14
#>
[CmdletBinding()]
param(
    [string]$OutputRoot,
    [string]$OutputPath,
    [ValidateRange(1, 3650)]
    [int]$Days = 30,
    [string]$RunFolder,
    [string]$CaseRoot,
    [ValidateRange(100, 200000)]
    [int]$MaxEvents = 5000
)

$ErrorActionPreference = 'Continue'
if (-not $OutputRoot) { $OutputRoot = Join-Path $env:SystemDrive 'EFD_Cases\Timeline' }
if (-not $OutputPath) { $OutputPath = Join-Path $OutputRoot ("Timeline_{0}_{1:yyyyMMdd_HHmmss}" -f $env:COMPUTERNAME, (Get-Date)) }
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$errorLog = Join-Path $OutputPath 'Timeline_Errors.txt'
$since = (Get-Date).AddDays(-$Days)
$isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$rows = New-Object System.Collections.Generic.List[object]
$counts = [ordered]@{}

Write-Host "[*] EFD timeline for $env:COMPUTERNAME, last $Days day(s). Output: $OutputPath" -ForegroundColor Green
if (-not $isAdmin) { Write-Host '    [!] Not elevated: Prefetch and the Security log are skipped.' -ForegroundColor Yellow }

function Add-Row([datetime]$t, [string]$src, [string]$ev, [string]$detail, [string]$path, [string]$user, [string]$sev) {
    if ($t -lt $since) { return }
    $script:rows.Add([PSCustomObject]@{
        TimeUtc = $t.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'); TimeLocal = $t.ToString('yyyy-MM-dd HH:mm:ss')
        Source = $src; Event = $ev; Detail = $(if ($detail -and $detail.Length -gt 600) { $detail.Substring(0, 600) + '...' } else { $detail }); Path = $path; User = $user; Severity = $sev })
    if (-not $script:counts.Contains($src)) { $script:counts[$src] = 0 }
    $script:counts[$src]++
}

function Invoke-Source([string]$name, [scriptblock]$sb) {
    Write-Host "[*] $name" -ForegroundColor Cyan
    try { & $sb } catch { Write-Host "    [!] $name failed: $($_.Exception.Message)" -ForegroundColor Yellow; "[$(Get-Date -Format o)] $name : $_" | Out-File $errorLog -Append -Encoding UTF8 }
}

function Get-Events([hashtable]$filter) {
    $filter['StartTime'] = $since
    try { @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop) }
    catch { if ($_.Exception.Message -notmatch 'No events were found') { throw } ; @() }
}

function Get-EventData($e) {
    $h = @{}
    try { $x = [xml]$e.ToXml(); foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $h[$d.Name] = [string]$d.'#text' } } } catch {}
    return $h
}

Invoke-Source 'Prefetch (program runs)' {
    if (-not $isAdmin) { return }
    $pf = Join-Path $env:SystemRoot 'Prefetch'
    foreach ($f in Get-ChildItem -LiteralPath $pf -Filter '*.pf' -ErrorAction Stop) {
        $exe = ($f.BaseName -replace '-[0-9A-F]{8}$', '')
        Add-Row $f.LastWriteTime 'Prefetch' 'Program last run' "$exe (prefetch $($f.Name))" $f.FullName '' 'Info'
        if ($f.CreationTime -lt $f.LastWriteTime.AddMinutes(-1)) { Add-Row $f.CreationTime 'Prefetch' 'Program first run' $exe $f.FullName '' 'Info' }
    }
}

Invoke-Source 'Process creation (Security 4688)' {
    if (-not $isAdmin) { return }
    foreach ($e in Get-Events @{ LogName = 'Security'; Id = 4688 }) {
        $d = Get-EventData $e
        Add-Row $e.TimeCreated 'Process 4688' 'Process created' ("$($d['NewProcessName']) $($d['CommandLine'])").Trim() $d['NewProcessName'] ("$($d['SubjectDomainName'])\$($d['SubjectUserName'])") 'Info'
    }
}

Invoke-Source 'Logons (Security 4624)' {
    if (-not $isAdmin) { return }
    $types = @{ '2' = 'Interactive'; '3' = 'Network'; '4' = 'Batch'; '5' = 'Service'; '7' = 'Unlock'; '8' = 'NetworkCleartext'; '9' = 'NewCredentials'; '10' = 'RemoteInteractive (RDP)'; '11' = 'CachedInteractive' }
    foreach ($e in Get-Events @{ LogName = 'Security'; Id = 4624 }) {
        $d = Get-EventData $e
        $lt = [string]$d['LogonType']
        if ($lt -in '0', '5') { continue }   # skip system and service logons (noise)
        if ($d['TargetUserName'] -match '^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|DWM-\d+|UMFD-\d+|ANONYMOUS LOGON)$') { continue }
        $sev = if ($lt -eq '10' -or ($lt -eq '3' -and $d['IpAddress'] -and $d['IpAddress'] -notin '-', '127.0.0.1', '::1')) { 'Low' } else { 'Info' }
        Add-Row $e.TimeCreated 'Logon 4624' ("Logon " + $(if ($types.ContainsKey($lt)) { $types[$lt] } else { "type $lt" })) ("from $($d['IpAddress']) $($d['WorkstationName']) via $($d['AuthenticationPackageName'])").Trim() '' ("$($d['TargetDomainName'])\$($d['TargetUserName'])") $sev
    }
}

Invoke-Source 'Service installs (System 7045)' {
    foreach ($e in Get-Events @{ LogName = 'System'; Id = 7045 }) {
        $d = Get-EventData $e
        $img = [string]$d['ImagePath']
        $sev = if ($img -match '(?i)\\(Users|Temp|ProgramData|AppData)\\|powershell|cmd\.exe|%COMSPEC%') { 'High' } else { 'Low' }
        Add-Row $e.TimeCreated 'Service 7045' 'Service installed' "$($d['ServiceName']) ($($d['StartType']))" $img $d['AccountName'] $sev
    }
}

Invoke-Source 'Microsoft Defender detections' {
    foreach ($e in Get-Events @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117, 1006, 1007 }) {
        $d = Get-EventData $e
        $what = switch ($e.Id) { 1116 { 'Malware detected' } 1117 { 'Action taken on malware' } 1006 { 'Malware detected (scan)' } default { 'Action taken (scan)' } }
        Add-Row $e.TimeCreated 'Defender' $what ("$($d['Threat Name']) $($d['Severity Name']) $($d['Action Name'])").Trim() ([string]$d['Path'] -replace '^file:_', '') $d['Detection User'] 'High'
    }
}

Invoke-Source 'USB and removable devices' {
    foreach ($e in Get-Events @{ LogName = 'Microsoft-Windows-Partition/Diagnostic'; Id = 1006 }) {
        $d = Get-EventData $e
        $name = ("$($d['Manufacturer']) $($d['Model'])").Trim()
        if (-not $name) { continue }
        Add-Row $e.TimeCreated 'USB' 'Storage device connected' ("$name serial $($d['SerialNumber']) bus $($d['BusType'])").Trim() '' '' 'Low'
    }
    foreach ($e in Get-Events @{ LogName = 'Microsoft-Windows-Kernel-PnP/Configuration'; Id = 400, 410 }) {
        $msg = [string]$e.Message
        if ($msg -notmatch '(?i)USBSTOR|SWD\\WPDBUSENUM|USB\\VID_') { continue }
        $dev = if ($msg -match '(?i)Device\s+(\S+)') { $Matches[1] } else { '' }
        Add-Row $e.TimeCreated 'USB' $(if ($e.Id -eq 400) { 'Device configured' } else { 'Device started' }) $dev '' '' 'Info'
    }
    foreach ($e in Get-Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-UserPnp'; Id = 20001, 20003 }) {
        $msg = [string]$e.Message
        if ($msg -match '(?i)USBSTOR|USB\\VID_') { Add-Row $e.TimeCreated 'USB' 'Driver installed for device' ($msg -replace '\s+', ' ').Substring(0, [Math]::Min(300, $msg.Length)) '' '' 'Info' }
    }
}

Invoke-Source 'Scheduled tasks' {
    foreach ($t in Get-ScheduledTask -ErrorAction Stop) {
        if ($t.TaskPath -like '\Microsoft\*') { continue }
        $action = (@($t.Actions) | ForEach-Object { if ($_.PSObject.Properties['Execute']) { ("$($_.Execute) $($_.Arguments)").Trim() } }) -join ' ; '
        $sev = if ($action -match '(?i)\\(Users|Temp|AppData|ProgramData)\\|powershell.*-e(nc)?\s|mshta|regsvr32|rundll32|wscript|cscript') { 'Medium' } else { 'Info' }
        $reg = $null
        if ($t.Date) { try { $reg = [datetime]$t.Date } catch {} }
        if ($reg) { Add-Row $reg 'Scheduled task' 'Task registered' ($t.TaskPath + $t.TaskName) $action $t.Author $sev }
        try {
            $i = Get-ScheduledTaskInfo -InputObject $t -ErrorAction Stop
            if ($i.LastRunTime -and $i.LastRunTime.Year -gt 2000) { Add-Row $i.LastRunTime 'Scheduled task' 'Task last run' ("$($t.TaskPath)$($t.TaskName) result 0x{0:X}" -f $i.LastTaskResult) $action '' $sev }
        } catch {}
    }
}

# ------------------------------------------------------------ an EFD run: finding file times and browser-history hits
if (-not $RunFolder -and $CaseRoot -and (Test-Path -LiteralPath $CaseRoot)) {
    $RunFolder = Get-ChildItem -LiteralPath $CaseRoot -Directory -ErrorAction SilentlyContinue |
        Where-Object { Get-ChildItem -LiteralPath $_.FullName -Filter '*_Indicators.csv' -ErrorAction SilentlyContinue } |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
}
Invoke-Source 'Findings of the EFD run (file times, browser history)' {
    if (-not $RunFolder -or -not (Test-Path -LiteralPath $RunFolder)) { Write-Host '    [-] No EFD run folder given; skipped' -ForegroundColor Yellow; return }
    foreach ($csv in Get-ChildItem -LiteralPath $RunFolder -Filter '*_Indicators.csv' -Recurse -Depth 1) {
        foreach ($f in Import-Csv -LiteralPath $csv.FullName) {
            $sev = if ($f.PSObject.Properties['Severity']) { $f.Severity } else { '' }
            $cat = if ($f.PSObject.Properties['Category']) { $f.Category } else { '' }
            $ind = if ($f.PSObject.Properties['Indicator']) { $f.Indicator } else { '' }
            $p = if ($f.PSObject.Properties['Path']) { ([string]$f.Path -split ' \| ')[0].Trim() } else { '' }
            if ($p -and $p -match '^[A-Za-z]:\\' -and (Test-Path -LiteralPath $p -PathType Leaf)) {
                $fi = Get-Item -LiteralPath $p -Force
                Add-Row $fi.CreationTime 'Finding file' 'File created' "$cat - $ind" $p '' $sev
                if ($fi.LastWriteTime -gt $fi.CreationTime.AddSeconds(2)) { Add-Row $fi.LastWriteTime 'Finding file' 'File modified' "$cat - $ind" $p '' $sev }
            }
            if ($cat -match '(?i)browser|history|url|onion|IOC') {
                $t = $null
                foreach ($c in 'LastVisit', 'VisitTime', 'TimeUtc', 'Time') { if ($f.PSObject.Properties[$c] -and $f.$c) { try { $t = [datetime]$f.$c; break } catch {} } }
                if (-not $t) { $t = $csv.LastWriteTime }
                Add-Row $t 'Browser history hit' $cat $ind $p '' $sev
            }
        }
    }
}

$sorted = @($rows | Sort-Object TimeUtc -Descending)
$sorted | Export-Csv -Path (Join-Path $OutputPath 'Timeline.csv') -NoTypeInformation -Encoding UTF8
$sum = @(
    'EFD - Endpoint Forensics & Detection: forensic timeline'
    '======================================================='
    "Host        : $env:COMPUTERNAME ($(if ($isAdmin) { 'elevated' } else { 'not elevated: Prefetch and Security log skipped' }))"
    "Period      : $($since.ToString('yyyy-MM-dd HH:mm')) to $((Get-Date).ToString('yyyy-MM-dd HH:mm')) ($Days days)"
    "EFD run     : $(if ($RunFolder) { $RunFolder } else { '(none)' })"
    "Events      : $($sorted.Count)"
    ''
    'By source'
) + @($counts.Keys | ForEach-Object { "  {0,-22} {1}" -f $_, $counts[$_] })
$sum | Set-Content -Path (Join-Path $OutputPath 'Timeline_Summary.txt') -Encoding UTF8
$sum | ForEach-Object { Write-Host $_ }
Write-Host "[+] Timeline.csv: $($sorted.Count) events. Output: $OutputPath" -ForegroundColor Green
exit 0

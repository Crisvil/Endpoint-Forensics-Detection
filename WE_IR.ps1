<#
.SYNOPSIS
    EFD - Endpoint Forensics & Detection: Windows endpoint triage collection for incident response.
.DESCRIPTION
    Collects key volatile and semi-volatile artifacts into a timestamped folder,
    highlights potentially suspicious processes, exports event logs, writes a
    SHA-256 manifest of every collected file and (optionally) zips the result.
    Darkweb indicators (Tor/I2P, .onion traces, IOC matches) are collected by
    EFD.ps1 into the same folder when it sits next to this script.
    Each section runs independently, so one failure does not stop the collection.
    Run as Administrator for best results.
.PARAMETER OutputRoot
    Folder under which the timestamped collection folder is created.
    Defaults to <SystemDrive>\IR_Collection.
.PARAMETER MaxEvents
    Number of most recent events to export from each event log. Default 5000.
.PARAMETER NoZip
    Skip creating a .zip of the collection folder.
.PARAMETER IocFile
    IOC CSV passed to EFD.ps1 (Type,Value,Description).
.PARAMETER TorRelayList
    Tor relay IP list passed to EFD.ps1 for offline relay matching.
.PARAMETER FetchTorRelays
    Let EFD.ps1 download the current Tor relay list.
.PARAMETER SkipDarkweb
    Do not run the EFD darkweb indicator checks.
.PARAMETER MalwareScan
    Also run EFD_Scan.ps1 (heuristics, hash list, YARA, Microsoft Defender scan).
    Defender may quarantine files it detects, so this is opt-in.
.PARAMETER ScanType
    Defender scan type for -MalwareScan: Quick (default), Full or None (read-only checks only).
.PARAMETER HashListFile
    Known-bad SHA-256 list passed to EFD_Scan.ps1.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\WE_IR.ps1
.EXAMPLE
    .\WE_IR.ps1 -OutputRoot D:\Cases -MaxEvents 20000
.EXAMPLE
    .\WE_IR.ps1 -IocFile .\iocs\case42.csv -FetchTorRelays
.EXAMPLE
    .\WE_IR.ps1 -MalwareScan -ScanType Full -HashListFile .\iocs\bad_hashes.txt
#>
[CmdletBinding()]
param(
    [string]$OutputRoot = (Join-Path $env:SystemDrive 'IR_Collection'),
    [ValidateRange(1, 1000000)]
    [int]$MaxEvents = 5000,
    [switch]$NoZip,
    [string]$IocFile,
    [string]$TorRelayList,
    [switch]$FetchTorRelays,
    [switch]$SkipDarkweb,
    [switch]$MalwareScan,
    [ValidateSet('Quick', 'Full', 'None')]
    [string]$ScanType = 'Quick',
    [string]$HashListFile
)

# Folder of this script. Not used in param() defaults: Windows PowerShell 5.1 leaves $PSScriptRoot empty
# there when an advanced script is started with "powershell.exe -File" (as the EFD Agent and Dashboard do).
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot }
             elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path }
             elseif ($env:ProgramFiles -and (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'EFD\scripts'))) { Join-Path $env:ProgramFiles 'EFD\scripts' }
             else { (Get-Location).ProviderPath }

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

# -NoTypeInformation is the default in PowerShell 7+ and warns as obsolete there.
$csvArgs = @{ Encoding = 'UTF8' }
if ($PSVersionTable.PSVersion.Major -lt 6) { $csvArgs.NoTypeInformation = $true }

# Scheduled-task actions can be COM handlers (no Execute) and triggers can be
# empty; read properties defensively so StrictMode does not blank the columns.
function Format-TaskActions {
    param($Task)
    (@($Task.Actions) | Where-Object { $null -ne $_ } | ForEach-Object {
        $props = $_.PSObject.Properties
        if ($props['Execute'] -and $_.Execute) {
            $taskArgs = if ($props['Arguments']) { $_.Arguments } else { '' }
            ('{0} {1}' -f $_.Execute, $taskArgs).Trim()
        } elseif ($props['ClassId'] -and $_.ClassId) {
            $data = if ($props['Data']) { $_.Data } else { '' }
            ('COM:{0} {1}' -f $_.ClassId, $data).Trim()
        } else { ($_.PSObject.TypeNames[0] -split '[/#]')[-1] }
    }) -join '; '
}
function Format-TaskTriggers {
    param($Task)
    (@($Task.Triggers) | Where-Object { $null -ne $_ } | ForEach-Object {
        ($_.PSObject.TypeNames[0] -split '[/#]')[-1] -replace '^MSFT_Task', ''
    }) -join '; '
}

$timestamp  = Get-Date -Format 'yyyyMMdd_HHmmss'
$outputPath = Join-Path $OutputRoot "$($env:COMPUTERNAME)_$timestamp"
New-Item -ItemType Directory -Path $outputPath -Force | Out-Null

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Warning 'Not running as Administrator: some artifacts (process owners, Security log) will be incomplete.'
}

Start-Transcript -Path (Join-Path $outputPath 'transcript.txt') -Force | Out-Null
Write-Host "[*] Collecting data to: $outputPath" -ForegroundColor Green

function Invoke-Section {
    param([string]$Name, [scriptblock]$Action)
    Write-Host "[*] $Name" -ForegroundColor Cyan
    try { & $Action }
    catch {
        Write-Host "[!] $Name failed: $_" -ForegroundColor Red
        "[$(Get-Date -Format o)] $Name : $_" | Out-File (Join-Path $outputPath 'Errors.txt') -Append -Encoding UTF8
    }
}

function Out-Artifact {
    param([Parameter(ValueFromPipeline)]$InputObject, [string]$Name)
    begin   { $items = New-Object System.Collections.Generic.List[object] }
    process { if ($null -ne $InputObject) { $items.Add($InputObject) } }
    end {
        if ($items.Count -eq 0) { return }   # nothing found: no empty file
        $path = Join-Path $outputPath $Name
        if ($Name -like '*.csv') { $items | Export-Csv -Path $path @csvArgs }
        else { $items | Format-List * | Out-File -FilePath $path -Encoding UTF8 -Width 4096 }
    }
}

# Friendly OS name, e.g. "Windows 11 Pro 64-bit (25H2, build 26300)". ProductName still says Windows 10 on Windows 11.
function Get-EfdOsName {
    try {
        $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        $build = [string]$cv.CurrentBuild; $b = 0; [void][int]::TryParse($build, [ref]$b)
        $family = if ($cv.ProductName -match 'Server') { ($cv.ProductName -split ' ')[0..2] -join ' ' } elseif ($b -ge 22000) { 'Windows 11' } elseif ($b -ge 10240) { 'Windows 10' } else { $cv.ProductName }
        $map = @{ Professional = 'Pro'; Core = 'Home'; CoreSingleLanguage = 'Home Single Language'; ProfessionalWorkstation = 'Pro for Workstations'; ProfessionalEducation = 'Pro Education'; EnterpriseS = 'Enterprise LTSC'; ServerStandard = 'Standard'; ServerDatacenter = 'Datacenter' }
        $ed = if ($map.ContainsKey([string]$cv.EditionID)) { $map[[string]$cv.EditionID] } else { [string]$cv.EditionID }
        $disp = $null; if ($cv.PSObject.Properties['DisplayVersion']) { $disp = $cv.DisplayVersion } elseif ($cv.PSObject.Properties['ReleaseId']) { $disp = $cv.ReleaseId }
        $bits = if ([Environment]::Is64BitOperatingSystem) { '64-bit' } else { '32-bit' }
        $inner = if ($disp) { "$disp, build $build" } else { "build $build" }
        return ("$family $ed $bits ($inner)" -replace '\s+', ' ')
    } catch { return [string](Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption }
}

Invoke-Section 'System information' {
    Get-CimInstance Win32_OperatingSystem |
        Select-Object CSName, @{ n = 'OSName'; e = { Get-EfdOsName } }, Caption, Version, BuildNumber, OSArchitecture, InstallDate, LastBootUpTime, LocalDateTime |
        Out-Artifact -Name 'SystemInfo.txt'
    Get-CimInstance Win32_ComputerSystem |
        Select-Object Name, Domain, Manufacturer, Model, UserName, TotalPhysicalMemory |
        Out-Artifact -Name 'ComputerSystem.txt'
    Get-TimeZone | Out-Artifact -Name 'TimeZone.txt'
}

Invoke-Section 'Hotfixes' {
    Get-HotFix | Select-Object HotFixID, Description, InstalledBy, InstalledOn |
        Sort-Object InstalledOn -Descending | Out-Artifact -Name 'Hotfixes.csv'
}

Invoke-Section 'Local users, groups and administrators' {
    Get-LocalUser | Select-Object Name, Enabled, Description, LastLogon, PasswordLastSet, SID |
        Out-Artifact -Name 'LocalUsers.csv'
    Get-LocalGroup | Select-Object Name, Description, SID | Out-Artifact -Name 'LocalGroups.csv'
    # Get-LocalGroupMember throws on orphaned SIDs; fall back to net.exe output.
    try {
        Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop |
            Select-Object Name, ObjectClass, PrincipalSource, SID | Out-Artifact -Name 'LocalAdministrators.csv'
    } catch {
        net localgroup Administrators | Out-File (Join-Path $outputPath 'LocalAdministrators.txt') -Encoding UTF8
    }
    query user 2>&1 | Out-File (Join-Path $outputPath 'LoggedOnSessions.txt') -Encoding UTF8
}

$processes = @()
Invoke-Section 'Processes' {
    $script:processes = @(Get-CimInstance Win32_Process | ForEach-Object {
        $p = $_
        $owner = 'N/A'
        try {
            $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop
            if ($o.User) { $owner = if ($o.Domain) { "$($o.Domain)\$($o.User)" } else { $o.User } }
        } catch {}
        $hash = $null
        if ($p.ExecutablePath -and (Test-Path -LiteralPath $p.ExecutablePath)) {
            try { $hash = (Get-FileHash -LiteralPath $p.ExecutablePath -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
        }
        [PSCustomObject]@{
            ProcessId       = $p.ProcessId
            ParentProcessId = $p.ParentProcessId
            Name            = $p.Name
            ExecutablePath  = $p.ExecutablePath
            CommandLine     = $p.CommandLine
            Owner           = $owner
            CreationDate    = $p.CreationDate
            SHA256          = $hash
        }
    })
    $script:processes | Out-Artifact -Name 'Processes_Full.csv'

    $suspiciousPaths = '\\Temp\\|\\AppData\\|\\Downloads\\|\\Users\\Public\\|\\PerfLogs\\|\\ProgramData\\[^\\]+\.exe$|\\Windows\\Tasks\\|\$Recycle\.Bin'
    $lolbins = '^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|wmic)\.exe$'
    # Without elevation, other users' and system processes have no ExecutablePath,
    # so a missing path is only treated as suspicious when running as Administrator.
    if (-not $isAdmin) { Write-Host '    [-] Not elevated: processes with no visible path are not flagged.' -ForegroundColor Yellow }
    $suspicious = $script:processes | Where-Object {
        ($isAdmin -and $null -eq $_.ExecutablePath -and $_.ProcessId -notin 0, 4) -or
        ($_.ExecutablePath -match $suspiciousPaths) -or
        ($_.Name -match $lolbins -and $_.CommandLine -match '-enc|-encodedcommand|frombase64string|downloadstring|iex|invoke-expression|http[s]?://|/i:http|scrobj\.dll|urlcache')
    }
    if ($suspicious) {
        $suspicious | Out-Artifact -Name 'Suspicious_Processes.csv'
        Write-Host "[!] $(@($suspicious).Count) suspicious process(es) flagged. See Suspicious_Processes.csv" -ForegroundColor Yellow
    }
}

Invoke-Section 'Network connections' {
    $procNames = @{}
    foreach ($p in $script:processes) { $procNames[[int]$p.ProcessId] = $p.Name }
    Get-NetTCPConnection |
        Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess,
            @{n = 'ProcessName'; e = { $procNames[[int]$_.OwningProcess] } }, CreationTime |
        Out-Artifact -Name 'TCP_Connections.csv'
    Get-NetUDPEndpoint |
        Select-Object LocalAddress, LocalPort, OwningProcess,
            @{n = 'ProcessName'; e = { $procNames[[int]$_.OwningProcess] } }, CreationTime |
        Out-Artifact -Name 'UDP_Endpoints.csv'
    Get-NetIPConfiguration -Detailed | Out-Artifact -Name 'IPConfiguration.txt'
    Get-NetNeighbor -ErrorAction SilentlyContinue |
        Select-Object InterfaceAlias, IPAddress, LinkLayerAddress, State | Out-Artifact -Name 'ARPCache.csv'
    Get-SmbSession -ErrorAction SilentlyContinue | Out-Artifact -Name 'SMBSessions.csv'
    Get-SmbShare -ErrorAction SilentlyContinue | Select-Object Name, Path, Description | Out-Artifact -Name 'SMBShares.csv'
    Get-Content -Path (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts') -ErrorAction SilentlyContinue |
        Out-File (Join-Path $outputPath 'HostsFile.txt') -Encoding UTF8
}

Invoke-Section 'DNS cache' {
    if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) {
        Get-DnsClientCache | Select-Object Entry, RecordName, Type, Status, TimeToLive, Data |
            Out-Artifact -Name 'DNSCache.csv'
    }
    ipconfig /displaydns | Out-File (Join-Path $outputPath 'DNSCache.txt') -Encoding UTF8
}

Invoke-Section 'Services' {
    Get-CimInstance Win32_Service |
        Select-Object Name, DisplayName, State, StartMode, StartName, PathName, ProcessId |
        Out-Artifact -Name 'Services.csv'
}

Invoke-Section 'Scheduled tasks' {
    Get-ScheduledTask | Where-Object State -ne 'Disabled' |
        Select-Object TaskName, TaskPath, State, Author,
            @{n = 'Actions';  e = { Format-TaskActions $_ } },
            @{n = 'Triggers'; e = { Format-TaskTriggers $_ } },
            @{n = 'RunAs';    e = { $_.Principal.UserId } } |
        Out-Artifact -Name 'ScheduledTasks.csv'
}

Invoke-Section 'Registry Run keys' {
    $runKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    )
    $entries = foreach ($key in $runKeys) {
        if (Test-Path $key) {
            $props = Get-ItemProperty -Path $key
            foreach ($prop in $props.PSObject.Properties) {
                if ($prop.Name -notlike 'PS*') {
                    [PSCustomObject]@{ Key = $key; Name = $prop.Name; Value = $prop.Value }
                }
            }
        }
    }
    $entries | Out-Artifact -Name 'RunKeys.csv'
}

Invoke-Section 'Startup folders' {
    $startupFolders = @(Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
    # Every user profile, not just the account running the script.
    Get-ChildItem -Path (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $startupFolders += Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
    }
    $startupFolders | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object {
        Get-ChildItem -LiteralPath $_ -Force | Select-Object Name, FullName, CreationTimeUtc, LastWriteTimeUtc, Length
    } | Out-Artifact -Name 'StartupItems.csv'
}

Invoke-Section 'Defender status' {
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        Get-MpComputerStatus | Out-Artifact -Name 'DefenderStatus.txt'
        Get-MpPreference | Select-Object ExclusionPath, ExclusionProcess, ExclusionExtension, DisableRealtimeMonitoring |
            Out-Artifact -Name 'DefenderExclusions.txt'
        Get-MpThreatDetection -ErrorAction SilentlyContinue | Out-Artifact -Name 'DefenderDetections.csv'
    }
}

if (-not $SkipDarkweb) {
    Invoke-Section 'Darkweb indicators (EFD)' {
        $efd = Join-Path $scriptDir 'EFD.ps1'
        if (-not (Test-Path -LiteralPath $efd)) { throw "EFD.ps1 not found next to WE_IR.ps1 ($efd)" }
        $efdArgs = @{ OutputPath = $outputPath }
        if ($IocFile)        { $efdArgs.IocFile = $IocFile }
        if ($TorRelayList)   { $efdArgs.TorRelayList = $TorRelayList }
        if ($FetchTorRelays) { $efdArgs.FetchTorRelays = $true }
        & $efd @efdArgs
    }
}

if ($MalwareScan) {
    Invoke-Section 'Malware scan (EFD_Scan)' {
        $scan = Join-Path $scriptDir 'EFD_Scan.ps1'
        if (-not (Test-Path -LiteralPath $scan)) { throw "EFD_Scan.ps1 not found next to WE_IR.ps1 ($scan)" }
        $scanArgs = @{ OutputPath = $outputPath; ScanType = $ScanType }
        if ($HashListFile) { $scanArgs.HashListFile = $HashListFile }
        & $scan @scanArgs
    }
}

Invoke-Section 'EFD combined verdict' {
    $rank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
    # Counts come only from the indicator CSVs, so they match the Dashboard, the PDF and the Admin Console.
    # (Suspicious_Processes.csv is listed separately and no longer adds a synthetic Medium finding.)
    $rows = @(Get-ChildItem -LiteralPath $outputPath -Filter '*_Indicators.csv' -File -ErrorAction SilentlyContinue | ForEach-Object {
        Import-Csv -LiteralPath $_.FullName | Where-Object { $_.PSObject.Properties['Severity'] -and $rank.ContainsKey([string]$_.Severity) }
    })
    $graded = @($rows | Where-Object { $_.Severity -ne 'Info' })
    $worst = if ($graded.Count) { ($graded | Sort-Object { $rank[$_.Severity] } | Select-Object -First 1).Severity } else { 'None' }
    $lines = @(
        'EFD - Endpoint Forensics & Detection: combined verdict'
        "Host    : $env:COMPUTERNAME"
        "Verdict : $($worst.ToUpper())"
        ''
        $(foreach ($s in 'Critical', 'High', 'Medium', 'Low', 'Info') { '  {0,-9} {1}' -f $s, @($rows | Where-Object { $_.Severity -eq $s }).Count })
        "  {0,-9} {1}" -f 'Total', $rows.Count
        ''
        'Details: Darkweb_Summary.txt, Malware_Summary.txt (with -MalwareScan), Suspicious_Processes.csv'
    )
    $lines | ForEach-Object { $_ } | Out-File (Join-Path $outputPath 'EFD_Verdict.txt') -Encoding UTF8
    Write-Host "[!] EFD combined verdict: $($worst.ToUpper())" -ForegroundColor $(if ($worst -in 'Critical', 'High') { 'Red' } elseif ($worst -eq 'Medium') { 'Yellow' } else { 'Green' })
}

Invoke-Section 'Event logs' {
    foreach ($log in 'Security', 'System', 'Application', 'Microsoft-Windows-PowerShell/Operational',
                     'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-TaskScheduler/Operational') {
        $file = Join-Path $outputPath (($log -replace '[\\/ ]', '_') + '_Events.csv')
        try {
            # Collect first so an access-denied or empty log leaves no empty file.
            $events = @(Get-WinEvent -LogName $log -MaxEvents $MaxEvents -ErrorAction Stop |
                Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, MachineName, Message)
            $events | Export-Csv -Path $file @csvArgs
            Write-Host "    [+] $log exported" -ForegroundColor Green
        } catch {
            Write-Host "    [-] $log skipped: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
}

Stop-Transcript | Out-Null

# Hash manifest for chain of custody.
# List the files first so the manifest being written is not hashed (and locked) too.
$manifest = Join-Path $outputPath 'SHA256_Manifest.csv'
@(Get-ChildItem -LiteralPath $outputPath -File | Where-Object FullName -ne $manifest) |
    Get-FileHash -Algorithm SHA256 |
    Select-Object @{n = 'File'; e = { Split-Path $_.Path -Leaf } }, Hash |
    Export-Csv -Path $manifest @csvArgs

if (-not $NoZip) {
    $zip = "$outputPath.zip"
    try {
        Compress-Archive -Path (Join-Path $outputPath '*') -DestinationPath $zip -Force
        $zipHash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
        Write-Host "[+] Archive: $zip" -ForegroundColor Green
        Write-Host "[+] Archive SHA256: $zipHash" -ForegroundColor Green
    } catch {
        Write-Host "[!] Failed to create archive: $_" -ForegroundColor Red
    }
}

Write-Host "[+] Collection complete: $outputPath" -ForegroundColor Green

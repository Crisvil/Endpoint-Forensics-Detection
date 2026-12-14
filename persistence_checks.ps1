<#
.SYNOPSIS
    Enumerates common Windows persistence mechanisms.
.DESCRIPTION
    Collects scheduled tasks, services, WMI event subscriptions, registry
    autostart locations (Run/RunOnce, Winlogon, IFEO debuggers, AppInit_DLLs,
    Active Setup, LSA packages) and startup folders. If Sysinternals
    autorunsc.exe / autorunsc64.exe is present in the Tools folder, a full
    Autoruns CSV (with hashes and signature checks) is also produced.
.PARAMETER OutputRoot
    Folder under which the timestamped collection folder is created.
    Defaults to .\IR_Collection next to this script.
.PARAMETER ToolsPath
    Folder containing Sysinternals tools. Defaults to .\Tools next to this script.
#>
[CmdletBinding()]
param(
    [string]$OutputRoot,
    [string]$ToolsPath
)

# $PSScriptRoot can be empty while parameter defaults are evaluated (Windows
# PowerShell 5.1 with -File), so resolve script-relative defaults here.
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot }
             elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path }
             elseif ($env:ProgramFiles -and (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'EFD\scripts'))) { Join-Path $env:ProgramFiles 'EFD\scripts' }
             else { (Get-Location).ProviderPath }
if (-not $OutputRoot) { $OutputRoot = Join-Path $scriptDir 'IR_Collection' }
if (-not $ToolsPath)  { $ToolsPath  = Join-Path $scriptDir 'Tools' }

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
$outputPath = Join-Path $OutputRoot "Persistence_$($env:COMPUTERNAME)_$timestamp"
New-Item -ItemType Directory -Path $outputPath -Force | Out-Null

function Save-Csv {
    param([Parameter(ValueFromPipeline)]$InputObject, [string]$Name)
    begin   { $items = New-Object System.Collections.Generic.List[object] }
    process { if ($null -ne $InputObject) { $items.Add($InputObject) } }
    end     { if ($items.Count -gt 0) { $items | Export-Csv -Path (Join-Path $outputPath $Name) @csvArgs } }
}

Write-Host '[*] Enumerating scheduled tasks...' -ForegroundColor Cyan
try {
    Get-ScheduledTask |
        Select-Object TaskName, TaskPath, State, Author,
            @{n = 'Actions';  e = { Format-TaskActions $_ } },
            @{n = 'Triggers'; e = { Format-TaskTriggers $_ } },
            @{n = 'RunAs';    e = { $_.Principal.UserId } } |
        Save-Csv -Name 'ScheduledTasks.csv'
} catch { Write-Host "[!] Scheduled tasks: $_" -ForegroundColor Red }

Write-Host '[*] Enumerating services...' -ForegroundColor Cyan
try {
    Get-CimInstance -ClassName Win32_Service |
        Select-Object Name, DisplayName, State, StartMode, StartName, PathName |
        Save-Csv -Name 'Services.csv'
} catch { Write-Host "[!] Services: $_" -ForegroundColor Red }

Write-Host '[*] Enumerating WMI event subscriptions...' -ForegroundColor Cyan
try {
    $ns = 'root\subscription'
    Get-CimInstance -Namespace $ns -ClassName __EventFilter -ErrorAction Stop |
        Select-Object Name, Query, QueryLanguage, EventNamespace | Save-Csv -Name 'WMI_EventFilters.csv'
    Get-CimInstance -Namespace $ns -ClassName __EventConsumer -ErrorAction Stop |
        Select-Object @{n = 'Class'; e = { $_.CimClass.CimClassName } }, Name, CommandLineTemplate, ExecutablePath, ScriptText, ScriptingEngine |
        Save-Csv -Name 'WMI_EventConsumers.csv'
    Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction Stop |
        Select-Object @{n = 'Filter'; e = { $_.Filter.Name } }, @{n = 'Consumer'; e = { $_.Consumer.Name } } |
        Save-Csv -Name 'WMI_Bindings.csv'
} catch { Write-Host "[!] WMI subscriptions: $_" -ForegroundColor Red }

Write-Host '[*] Enumerating registry autostart locations...' -ForegroundColor Cyan
$valueKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows',
    'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa',
    'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
)
$interesting = '^(Shell|Userinit|AppInit_DLLs|LoadAppInit_DLLs|Authentication Packages|Security Packages|Notification Packages|BootExecute)$'
$rows = @(foreach ($key in $valueKeys) {
    if (-not (Test-Path $key)) { continue }
    $isRunKey = $key -match '\\Run(Once)?$'
    $props = Get-ItemProperty -Path $key
    foreach ($p in $props.PSObject.Properties) {
        if ($p.Name -like 'PS*') { continue }
        if ($isRunKey -or $p.Name -match $interesting) {
            [PSCustomObject]@{ Key = $key; Name = $p.Name; Value = ($p.Value -join ' ') }
        }
    }
})
# Image File Execution Options debuggers / SilentProcessExit monitors.
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
if (Test-Path $ifeo) {
    $rows += Get-ChildItem $ifeo -ErrorAction SilentlyContinue | ForEach-Object {
        $d = Get-ItemProperty -Path $_.PSPath -Name Debugger -ErrorAction SilentlyContinue
        if ($d) { [PSCustomObject]@{ Key = $_.Name; Name = 'Debugger'; Value = $d.Debugger } }
    }
}
# Active Setup StubPath entries.
$activeSetup = 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components'
if (Test-Path $activeSetup) {
    $rows += Get-ChildItem $activeSetup -ErrorAction SilentlyContinue | ForEach-Object {
        $s = Get-ItemProperty -Path $_.PSPath -Name StubPath -ErrorAction SilentlyContinue
        if ($s) { [PSCustomObject]@{ Key = $_.Name; Name = 'StubPath'; Value = $s.StubPath } }
    }
}
$rows | Save-Csv -Name 'Registry_Autostarts.csv'

Write-Host '[*] Enumerating startup folders...' -ForegroundColor Cyan
$startupFolders = @(Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
Get-ChildItem -Path (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    $startupFolders += Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
}
$startupFolders | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object {
    Get-ChildItem -LiteralPath $_ -Force | Select-Object Name, FullName, CreationTimeUtc, LastWriteTimeUtc, Length
} | Save-Csv -Name 'StartupItems.csv'

$autoruns = @('autorunsc64.exe', 'autorunsc.exe') |
    ForEach-Object { Join-Path $ToolsPath $_ } |
    Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if ($autoruns) {
    Write-Host "[*] Running $autoruns ..." -ForegroundColor Cyan
    # -a * : all entry types, -c : CSV, -h : hashes, -s : verify signatures, -nobanner
    & $autoruns -accepteula -nobanner -a * -c -h -s '*' |
        Out-File -FilePath (Join-Path $outputPath 'Autoruns.csv') -Encoding UTF8
    Write-Host '[+] Autoruns exported.' -ForegroundColor Green
} else {
    Write-Host "[-] autorunsc not found in $ToolsPath; skipped full Autoruns export." -ForegroundColor Yellow
}

Write-Host "[+] Persistence checks complete: $outputPath" -ForegroundColor Green

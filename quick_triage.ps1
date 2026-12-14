<#
.SYNOPSIS
    Very fast first-look triage (processes, connections, users, sessions).
.DESCRIPTION
    Runs in seconds and writes CSVs you can open immediately. Use WE_IR.ps1
    for a full collection.
.PARAMETER OutputRoot
    Folder under which the timestamped collection folder is created.
    Defaults to .\IR_Collection next to this script.
#>
[CmdletBinding()]
param(
    [string]$OutputRoot
)

# $PSScriptRoot can be empty while parameter defaults are evaluated (Windows
# PowerShell 5.1 with -File), so resolve script-relative defaults here.
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot }
             elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path }
             elseif ($env:ProgramFiles -and (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'EFD\scripts'))) { Join-Path $env:ProgramFiles 'EFD\scripts' }
             else { (Get-Location).ProviderPath }
if (-not $OutputRoot) { $OutputRoot = Join-Path $scriptDir 'IR_Collection' }

# -NoTypeInformation is the default in PowerShell 7+ and warns as obsolete there.
$csvArgs = @{ Encoding = 'UTF8' }
if ($PSVersionTable.PSVersion.Major -lt 6) { $csvArgs.NoTypeInformation = $true }

$timestamp  = Get-Date -Format 'yyyyMMdd_HHmmss'
$outputPath = Join-Path $OutputRoot "Quick_$($env:COMPUTERNAME)_$timestamp"
New-Item -ItemType Directory -Path $outputPath -Force | Out-Null

Write-Host '[*] Collecting quick triage data...' -ForegroundColor Cyan

$procs = Get-CimInstance Win32_Process
$names = @{}
foreach ($p in $procs) { $names[[int]$p.ProcessId] = $p.Name }

$procs | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate |
    Export-Csv (Join-Path $outputPath 'Processes.csv') @csvArgs

Get-NetTCPConnection -State Established, Listen -ErrorAction SilentlyContinue |
    Select-Object State, LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess,
        @{n = 'ProcessName'; e = { $names[[int]$_.OwningProcess] } } |
    Export-Csv (Join-Path $outputPath 'TCP_Connections.csv') @csvArgs

Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet |
    Export-Csv (Join-Path $outputPath 'LocalUsers.csv') @csvArgs

query user 2>&1 | Out-File (Join-Path $outputPath 'LoggedOnSessions.txt') -Encoding UTF8

Write-Host "[+] Quick triage complete. Output: $outputPath" -ForegroundColor Green

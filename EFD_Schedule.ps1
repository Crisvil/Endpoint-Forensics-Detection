<#
.SYNOPSIS
    EFD - Endpoint Forensics & Detection: scheduled scans and the local EFD policy.
.DESCRIPTION
    Register  creates or replaces a Windows Scheduled Task (\EFD\<Name>) that runs as SYSTEM with highest privileges.
              The task runs this script with -RunJob <Name>; the scan options are kept in C:\ProgramData\EFD\schedule.json
              (writable by SYSTEM and Administrators only).
    Unregister removes the task.  Status prints the tasks and the policy.
    RunJob    is what the task runs: Malware -> EFD_Scan.ps1, Updates -> EFD_Software.ps1, Feeds -> EFD_Feeds.ps1.
              Results go to C:\EFD_Cases\Scheduled\..., which the EFD Agent uploads to the EFD Admin Console.
    SetPolicy writes C:\ProgramData\EFD\policy.json (UsbScan on/off), read by the EFD Agent.
    Frequency: Off, Hourly, Daily, Weekly (-Day), TwiceMonthly (1st and 15th).
.EXAMPLE
    .\EFD_Schedule.ps1 -Action Register -Name Malware -Frequency Daily -Time 02:00 -ScanType Quick
.EXAMPLE
    .\EFD_Schedule.ps1 -Action SetPolicy -UsbScan On
#>
[CmdletBinding()]
param(
    [ValidateSet('Register', 'Unregister', 'Status', 'RunJob', 'SetPolicy', 'GetPolicy')]
    [string]$Action = 'Status',
    [ValidateSet('Malware', 'Updates', 'Feeds')]
    [string]$Name = 'Malware',
    [ValidateSet('Off', 'Hourly', 'Daily', 'Weekly', 'TwiceMonthly')]
    [string]$Frequency = 'Daily',
    [ValidatePattern('^([01]?\d|2[0-3]):[0-5]\d$')]
    [string]$Time = '02:00',
    [ValidateSet('MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT', 'SUN')]
    [string]$Day = 'SUN',
    [ValidateSet('Quick', 'Full', 'Custom', 'None')]
    [string]$ScanType = 'Quick',
    [string]$ScanPath,
    [switch]$SkipSignatureUpdate,
    [ValidateSet('On', 'Off', '')]
    [string]$UsbScan = '',
    [string]$OutputRoot,
    [string]$ScriptsDir
)

$ErrorActionPreference = 'Stop'
if (-not $ScriptsDir) {
    $ScriptsDir = if ($PSScriptRoot) { $PSScriptRoot } elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path }
                  elseif ($env:ProgramFiles -and (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'EFD\scripts'))) { Join-Path $env:ProgramFiles 'EFD\scripts' }
                  else { (Get-Location).ProviderPath }
}
if (-not $OutputRoot) { $OutputRoot = Join-Path $env:SystemDrive 'EFD_Cases\Scheduled' }
$stateDir = Join-Path $env:ProgramData 'EFD'
$schedFile = Join-Path $stateDir 'schedule.json'
$policyFile = Join-Path $stateDir 'policy.json'
$taskFolder = '\EFD\'
$taskNames = @{ Malware = 'EFD Scheduled Malware Scan'; Updates = 'EFD Scheduled App Updates Check'; Feeds = 'EFD Threat Intel Feeds Update' }

function Initialize-StateDir {
    if (-not (Test-Path -LiteralPath $stateDir)) { New-Item -ItemType Directory -Path $stateDir -Force | Out-Null }
    # SYSTEM and Administrators write; Users may only read (the tray shows notifications from here).
    & icacls.exe $stateDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' 2>&1 | Out-Null
}

function Read-Json([string]$p) {
    if (Test-Path -LiteralPath $p) { try { return (Get-Content -LiteralPath $p -Raw | ConvertFrom-Json) } catch {} }
    return $null
}

function Get-Schedules {
    $h = @{}
    $j = Read-Json $schedFile
    if ($j) { foreach ($p in $j.PSObject.Properties) { $h[$p.Name] = $p.Value } }
    return $h
}

function Save-Schedules([hashtable]$h) {
    Initialize-StateDir
    ($h | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath $schedFile -Encoding UTF8
}

function Get-TaskInfo([string]$n) {
    $full = $taskFolder + $taskNames[$n]
    $out = & schtasks.exe /Query /TN $full /FO CSV /V 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $out) { return $null }
    $row = $out | ConvertFrom-Csv | Select-Object -First 1
    [PSCustomObject]@{ Name = $n; Task = $full; Status = $row.Status; NextRun = $row.'Next Run Time'; LastRun = $row.'Last Run Time'; LastResult = $row.'Last Result'; Schedule = $row.'Schedule Type' }
}

function Assert-Admin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as administrator (scheduled tasks run as SYSTEM).' }
}

switch ($Action) {
    'Register' {
        Assert-Admin
        if ($Frequency -eq 'Off') { & $PSCommandPath -Action Unregister -Name $Name -ScriptsDir $ScriptsDir; return }
        $paths = @("$ScanPath" -split '\|' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        foreach ($p in $paths) { if ($p -notmatch '^[A-Za-z]:\\' -or $p -match '["`$;&|<>]') { throw "Not a local folder or drive: $p" } }
        $s = Get-Schedules
        $s[$Name] = [ordered]@{ frequency = $Frequency; time = $Time; day = $Day; scanType = $ScanType; scanPath = ($paths -join '|'); skipSignatureUpdate = [bool]$SkipSignatureUpdate
            outputRoot = $OutputRoot; saved = (Get-Date).ToUniversalTime().ToString('o'); by = "$env:USERDOMAIN\$env:USERNAME" }
        Save-Schedules $s
        $self = Join-Path $ScriptsDir 'EFD_Schedule.ps1'
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $tr = "`"$ps`" -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$self`" -Action RunJob -Name $Name"
        if ($tr.Length -gt 261) { throw "Task command too long ($($tr.Length) chars); install EFD in a shorter folder." }
        $a = @('/Create', '/F', '/TN', ($taskFolder + $taskNames[$Name]), '/TR', $tr, '/RU', 'SYSTEM', '/RL', 'HIGHEST', '/ST', $Time)
        switch ($Frequency) {
            'Hourly'       { $a += @('/SC', 'HOURLY') }
            'Daily'        { $a += @('/SC', 'DAILY') }
            'Weekly'       { $a += @('/SC', 'WEEKLY', '/D', $Day) }
            'TwiceMonthly' { $a += @('/SC', 'MONTHLY', '/D', '1,15') }
        }
        $o = & schtasks.exe @a 2>&1
        if ($LASTEXITCODE -ne 0) { throw "schtasks failed: $o" }
        $when = switch ($Frequency) { 'Hourly' { "every hour from $Time" } 'Daily' { "daily at $Time" } 'Weekly' { "every $Day at $Time" } 'TwiceMonthly' { "on the 1st and 15th at $Time" } }
        Write-Host "[+] $($taskNames[$Name]) scheduled $when (SYSTEM, highest privileges). Results: $OutputRoot" -ForegroundColor Green
        'EFD_RESULT:' + (@{ ok = $true; message = "$Name scheduled $when"; name = $Name; frequency = $Frequency; time = $Time } | ConvertTo-Json -Compress)
    }

    'Unregister' {
        Assert-Admin
        & schtasks.exe /Delete /F /TN ($taskFolder + $taskNames[$Name]) 2>&1 | Out-Null
        $s = Get-Schedules
        if ($s.ContainsKey($Name)) { $s.Remove($Name); Save-Schedules $s }
        Write-Host "[+] $($taskNames[$Name]) removed" -ForegroundColor Green
        'EFD_RESULT:' + (@{ ok = $true; message = "$Name schedule turned off"; name = $Name; frequency = 'Off' } | ConvertTo-Json -Compress)
    }

    'Status' {
        $s = Get-Schedules
        $list = foreach ($n in 'Malware', 'Updates', 'Feeds') {
            $t = Get-TaskInfo $n
            $c = if ($s.ContainsKey($n)) { $s[$n] } else { $null }
            [PSCustomObject]@{ Name = $n; Frequency = $(if ($t -and $c) { $c.frequency } else { 'Off' }); Time = $(if ($c) { $c.time } else { '' }); Day = $(if ($c) { $c.day } else { '' })
                ScanType = $(if ($c) { $c.scanType } else { '' }); ScanPath = $(if ($c) { $c.scanPath } else { '' }); NextRun = $(if ($t) { $t.NextRun } else { '' }); LastRun = $(if ($t) { $t.LastRun } else { '' }); LastResult = $(if ($t) { $t.LastResult } else { '' }) }
        }
        $pol = Read-Json $policyFile
        $list | Format-Table -AutoSize | Out-String | Write-Host
        'EFD_RESULT:' + (@{ ok = $true; schedules = @($list); usbScan = [bool]($pol -and $pol.usbScan) } | ConvertTo-Json -Compress -Depth 4)
    }

    'SetPolicy' {
        Assert-Admin
        Initialize-StateDir
        $pol = Read-Json $policyFile
        $h = [ordered]@{ usbScan = $false }
        if ($pol) { foreach ($p in $pol.PSObject.Properties) { $h[$p.Name] = $p.Value } }
        if ($UsbScan) { $h['usbScan'] = ($UsbScan -eq 'On') }
        $h['changed'] = (Get-Date).ToUniversalTime().ToString('o')
        ($h | ConvertTo-Json) | Set-Content -LiteralPath $policyFile -Encoding UTF8
        Write-Host "[+] USB auto-scan: $(if ($h.usbScan) { 'on' } else { 'off' })" -ForegroundColor Green
        'EFD_RESULT:' + (@{ ok = $true; message = "USB auto-scan $(if ($h.usbScan) { 'on' } else { 'off' })"; usbScan = [bool]$h.usbScan } | ConvertTo-Json -Compress)
    }

    'GetPolicy' {
        $pol = Read-Json $policyFile
        'EFD_RESULT:' + (@{ ok = $true; usbScan = [bool]($pol -and $pol.usbScan) } | ConvertTo-Json -Compress)
    }

    'RunJob' {
        $s = Get-Schedules
        $c = if ($s.ContainsKey($Name)) { $s[$Name] } else { $null }
        $root = if ($c -and $c.outputRoot -and "$($c.outputRoot)" -match '^[A-Za-z]:\\EFD_Cases(\\|$)') { $c.outputRoot } else { $OutputRoot }
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $iocDir = Join-Path $ScriptsDir 'iocs'
        function Find-Best([string]$base, [string]$combined) {
            $b = Join-Path $iocDir $base; $cb = Join-Path $iocDir ('feeds\' + $combined)
            if ((Test-Path -LiteralPath $cb) -and ((-not (Test-Path -LiteralPath $b)) -or (Get-Item -LiteralPath $cb).LastWriteTime -ge (Get-Item -LiteralPath $b).LastWriteTime)) { return $cb }
            if (Test-Path -LiteralPath $b) { return $b }
            return $null
        }
        switch ($Name) {
            'Malware' {
                $args2 = @('-OutputRoot', $root, '-ScanType', $(if ($c) { $c.scanType } else { 'Quick' }))
                if ($c -and $c.scanPath) { $args2 += @('-ScanPath', $c.scanPath) }
                if ($c -and $c.skipSignatureUpdate) { $args2 += '-SkipSignatureUpdate' }
                $hl = Find-Best 'bad_hashes.txt' 'combined_hashes.txt'; if ($hl) { $args2 += @('-HashListFile', $hl) }
                & $ps -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $ScriptsDir 'EFD_Scan.ps1') @args2
            }
            'Updates' { & $ps -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $ScriptsDir 'EFD_Software.ps1') -OutputRoot $root }
            'Feeds'   { & $ps -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $ScriptsDir 'EFD_Feeds.ps1') -IocDir $iocDir }
        }
        exit $LASTEXITCODE
    }
}

<#
.SYNOPSIS
    EFD - installed applications inventory and update check.
.DESCRIPTION
    Reads every installed application from the Uninstall registry keys (64-bit, 32-bit/WOW6432Node and each
    loaded user hive under HKEY_USERS), then:
      - compares versions with the bundled minimum safe versions (iocs\min_versions.json);
      - adds the updates winget reports ("winget upgrade", winget source only) when winget is installed.
    Outdated applications become findings: High when the family has known exploited vulnerabilities, else Medium.
    Read-only: nothing is installed or changed unless -UpdateId is given.
    Output (in a new Software_<host>_<time> folder):
      Installed_Software.csv   Name, Version, Publisher, InstallDate, InstallLocation, Scope
      Software_Updates.csv     outdated apps with the version needed, winget id and vendor page
      Software_Indicators.csv  findings (same columns as the other EFD indicator lists, plus WingetId, VendorUrl)
      Software_Summary.txt     verdict and counts
.PARAMETER UpdateId
    Update one application with winget (winget upgrade --id <id> --exact --source winget) and exit.
    Used by the Update button in the EFD Dashboard after the examiner confirms.
.EXAMPLE
    .\EFD_Software.ps1
.EXAMPLE
    .\EFD_Software.ps1 -UpdateId 7zip.7zip
#>
[CmdletBinding()]
param(
    [string]$OutputRoot,
    [string]$OutputPath,
    [string]$MinVersionsFile,
    [switch]$SkipWinget,
    [string]$UpdateId
)

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path } elseif ($env:ProgramFiles -and (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'EFD\scripts'))) { Join-Path $env:ProgramFiles 'EFD\scripts' } else { (Get-Location).ProviderPath }
if (-not $MinVersionsFile) { $MinVersionsFile = Join-Path $scriptDir 'iocs\min_versions.json' }

function Get-Winget {
    $w = Get-Command winget.exe -ErrorAction SilentlyContinue
    if ($w) { return $w.Source }
    # winget is an App Execution Alias; an elevated session may not have it on PATH.
    $alias = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winget.exe'
    if (Test-Path -LiteralPath $alias) { return $alias }
    $pkg = Get-ChildItem -Path (Join-Path $env:ProgramFiles 'WindowsApps') -Filter 'Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe' -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending | Select-Object -First 1
    if ($pkg -and (Test-Path (Join-Path $pkg.FullName 'winget.exe'))) { return (Join-Path $pkg.FullName 'winget.exe') }
    return $null
}

# ---------------------------------------------------------------- update mode
if ($UpdateId) {
    if ($UpdateId -notmatch '^[A-Za-z0-9][A-Za-z0-9.+_-]{1,127}$') { throw "Not a winget package id: $UpdateId" }
    $wg = Get-Winget
    if (-not $wg) { throw 'winget is not installed on this computer. Use the vendor download page instead.' }
    Write-Host "[*] winget upgrade --id $UpdateId --exact --source winget" -ForegroundColor Cyan
    & $wg upgrade --id $UpdateId --exact --source winget --silent --disable-interactivity --accept-package-agreements --accept-source-agreements 2>&1 |
        ForEach-Object { "$_" } | Where-Object { $_ -match '\S' -and $_ -notmatch '^[\s\-\\|/]+$' } | ForEach-Object { Write-Host "    $_" }
    $code = $LASTEXITCODE
    if ($code -eq 0) { Write-Host "[+] $UpdateId updated. Re-run the App updates check to confirm." -ForegroundColor Green }
    else { Write-Host "[!] winget exited with code $code (0x$('{0:X8}' -f $code))" -ForegroundColor Yellow }
    exit $code
}

# ---------------------------------------------------------------- collection folder
if (-not $OutputPath) {
    if (-not $OutputRoot) { $OutputRoot = Join-Path $scriptDir 'IR_Collection' }
    $OutputPath = Join-Path $OutputRoot ("Software_{0}_{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss'))
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$errorLog = Join-Path $OutputPath 'Software_Errors.log'
Write-Host "[*] EFD installed applications and updates. Output: $OutputPath" -ForegroundColor Green

# ---------------------------------------------------------------- inventory
function Get-InstalledSoftware {
    $keys = @(
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; Scope = 'Machine (64-bit)' },
        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'; Scope = 'Machine (32-bit)' }
    )
    if (-not (Get-PSDrive -Name HKU -ErrorAction SilentlyContinue)) { New-PSDrive -Name HKU -PSProvider Registry -Root HKEY_USERS -ErrorAction SilentlyContinue | Out-Null }
    foreach ($sid in @(Get-ChildItem 'HKU:\' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $user = $sid.PSChildName
        try { $user = (New-Object Security.Principal.SecurityIdentifier $sid.PSChildName).Translate([Security.Principal.NTAccount]).Value } catch {}
        $keys += @{ Path = "HKU:\$($sid.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Uninstall"; Scope = "User $user" }
        $keys += @{ Path = "HKU:\$($sid.PSChildName)\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"; Scope = "User $user (32-bit)" }
    }
    $seen = @{}
    foreach ($k in $keys) {
        foreach ($item in @(Get-ChildItem -LiteralPath $k.Path -ErrorAction SilentlyContinue)) {
            $p = $null
            try { $p = Get-ItemProperty -LiteralPath $item.PSPath -ErrorAction Stop } catch { continue }
            $name = [string]$p.DisplayName
            if (-not $name.Trim()) { continue }
            if ($p.SystemComponent -eq 1 -or $p.ParentKeyName) { continue }   # updates and hidden components
            if ($name -match '^(Security Update|Update for|Hotfix for) ') { continue }
            $ver = [string]$p.DisplayVersion
            $key = "$name|$ver|$($k.Scope)".ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $date = [string]$p.InstallDate
            if ($date -match '^(\d{4})(\d{2})(\d{2})$') { $date = "$($Matches[1])-$($Matches[2])-$($Matches[3])" }
            [PSCustomObject]@{
                Name = $name.Trim(); Version = $ver.Trim(); Publisher = ([string]$p.Publisher).Trim(); InstallDate = $date
                InstallLocation = ([string]$p.InstallLocation).Trim('"', ' '); Scope = $k.Scope
            }
        }
    }
}

function ConvertTo-VersionKey {
    # "124.0.6367.91" -> [version]; tolerant of "7.13.0 beta", "2025.1.0.27937", "8u441".
    param([string]$Text)
    $nums = @([regex]::Matches(([string]$Text), '\d+') | Select-Object -First 4 | ForEach-Object { [int64]::Parse($_.Value) })
    if (-not $nums.Count) { return $null }
    while ($nums.Count -lt 4) { $nums += 0 }
    try { return New-Object Version ([int][Math]::Min($nums[0], 2147483647)), ([int][Math]::Min($nums[1], 2147483647)), ([int][Math]::Min($nums[2], 2147483647)), ([int][Math]::Min($nums[3], 2147483647)) } catch { return $null }
}

$apps = @()
try {
    $apps = @(Get-InstalledSoftware | Sort-Object Name, Version)
    Write-Host "[+] $($apps.Count) installed application(s)" -ForegroundColor Green
} catch { Write-Host "[!] Inventory failed: $_" -ForegroundColor Red; "[$(Get-Date -Format o)] inventory: $_" | Out-File $errorLog -Append -Encoding UTF8 }
$apps | Export-Csv -Path (Join-Path $OutputPath 'Installed_Software.csv') -NoTypeInformation -Encoding UTF8

# ---------------------------------------------------------------- minimum safe versions
$updates = New-Object System.Collections.Generic.List[object]
$rules = @()
$baseline = ''
if (Test-Path -LiteralPath $MinVersionsFile) {
    try { $j = Get-Content -LiteralPath $MinVersionsFile -Raw | ConvertFrom-Json; $rules = @($j.apps); $baseline = $j.baseline }
    catch { Write-Host "[!] $MinVersionsFile not read: $_" -ForegroundColor Yellow }
} else { Write-Host "[-] $MinVersionsFile not found; only winget results are used" -ForegroundColor Yellow }

foreach ($a in $apps) {
    foreach ($r in $rules) {
        if ($a.Name -notmatch $r.name) { continue }
        $installed = $a.Version
        if ($r.versionFromName -and $a.Name -match $r.versionFromName) { $installed = $Matches[1] }
        $outdated = $false
        if ($r.min -eq '*') { $outdated = $true }
        else {
            $iv = ConvertTo-VersionKey $installed; $mv = ConvertTo-VersionKey $r.min
            if ($iv -and $mv -and $iv -lt $mv) { $outdated = $true }
        }
        if ($outdated) {
            $updates.Add([PSCustomObject]@{
                Name = $a.Name; Installed = $a.Version; Required = $(if ($r.min -eq '*') { 'replace (end of support)' } else { ">= $($r.min)" }); Available = ''
                Family = $r.family; KnownExploited = [bool]$r.exploited; Source = "EFD minimum versions $baseline"
                WingetId = [string]$r.winget; VendorUrl = [string]$r.url; InstallLocation = $a.InstallLocation; Scope = $a.Scope
            })
        }
        break
    }
}
Write-Host "[+] $($updates.Count) application(s) below the minimum safe version" -ForegroundColor $(if ($updates.Count) { 'Yellow' } else { 'Green' })

# ---------------------------------------------------------------- winget upgrade
$wingetState = 'skipped (-SkipWinget)'
if (-not $SkipWinget) {
    $wg = Get-Winget
    if (-not $wg) { $wingetState = 'not installed'; Write-Host '[-] winget not found; skipped' -ForegroundColor Yellow }
    else {
        Write-Host '[*] winget upgrade (winget source, read-only listing)' -ForegroundColor Cyan
        try {
            $prev = [Console]::OutputEncoding
            [Console]::OutputEncoding = [Text.Encoding]::UTF8
            $out = @(& $wg upgrade --source winget --include-unknown --disable-interactivity 2>&1 | ForEach-Object { "$_" })
            [Console]::OutputEncoding = $prev
            # The table: a header line, a line of dashes, then fixed-width rows. Column starts come from the header.
            $sep = -1
            for ($i = 0; $i -lt $out.Count; $i++) { if ($out[$i] -match '^-{10,}\s*$') { $sep = $i; break } }
            $n = 0
            if ($sep -gt 0) {
                $head = ("$($out[$sep - 1])" -split "`r")[-1]   # progress spinners are overwritten with carriage returns
                $starts = @([regex]::Matches($head, '\S+') | ForEach-Object { $_.Index })
                if ($starts.Count -ge 4) {
                    for ($i = $sep + 1; $i -lt $out.Count; $i++) {
                        $line = $out[$i]
                        if ($line.Length -lt $starts[3] -or $line -match '^\d+ (upgrades?|package)') { continue }
                        $cell = { param($c) $s = $starts[$c]; $e = if ($c + 1 -lt $starts.Count) { $starts[$c + 1] } else { $line.Length }
                                  if ($s -ge $line.Length) { '' } else { $line.Substring($s, [Math]::Min($e, $line.Length) - $s).Trim() } }
                        $name = (& $cell 0); $id = (& $cell 1); $ver = (& $cell 2); $avail = (& $cell 3)
                        if (-not $id -or $id -notmatch '^[A-Za-z0-9][A-Za-z0-9.+_-]+$' -or -not $avail) { continue }
                        $n++
                        $existing = $updates | Where-Object { $_.WingetId -eq $id -or $_.Name -eq $name } | Select-Object -First 1
                        if ($existing) { $existing.Available = $avail; if (-not $existing.WingetId) { $existing.WingetId = $id }; continue }
                        $rule = $rules | Where-Object { $name -match $_.name -or $_.winget -eq $id } | Select-Object -First 1
                        $updates.Add([PSCustomObject]@{
                            Name = $name; Installed = $ver; Required = ''; Available = $avail
                            Family = $(if ($rule) { $rule.family } else { '' }); KnownExploited = [bool]($rule -and $rule.exploited); Source = 'winget upgrade'
                            WingetId = $id; VendorUrl = $(if ($rule) { [string]$rule.url } else { '' }); InstallLocation = ''; Scope = ''
                        })
                    }
                }
            }
            $wingetState = "$n update(s) listed"
            Write-Host "    [+] winget lists $n update(s)" -ForegroundColor Green
        } catch {
            $wingetState = "failed: $_"
            Write-Host "[!] winget failed: $_" -ForegroundColor Yellow
            "[$(Get-Date -Format o)] winget: $_" | Out-File $errorLog -Append -Encoding UTF8
        }
    }
}

# ---------------------------------------------------------------- findings
$findings = New-Object System.Collections.Generic.List[object]
foreach ($u in $updates) {
    $sev = if ($u.KnownExploited) { 'High' } else { 'Medium' }
    $need = @($u.Required, $(if ($u.Available) { "available $($u.Available)" })) | Where-Object { $_ }
    $findings.Add([PSCustomObject]@{
        TimeUtc = (Get-Date).ToUniversalTime().ToString('o'); Category = 'OutdatedApp'; Severity = $sev
        Indicator = "Outdated: $($u.Name) $($u.Installed)" + $(if ($need) { " (" + ($need -join ', ') + ")" } else { '' })
        Evidence = $u.Source + $(if ($u.KnownExploited) { "; $($u.Family) has known exploited vulnerabilities (CISA KEV)" } else { '' })
        Path = $u.InstallLocation; ProcessId = ''; RemoteAddress = ''; Action = 'Update'; WingetId = $u.WingetId; VendorUrl = $u.VendorUrl
    })
}
$findings.Add([PSCustomObject]@{
    TimeUtc = (Get-Date).ToUniversalTime().ToString('o'); Category = 'Software'; Severity = 'Info'
    Indicator = "$($apps.Count) installed application(s), $($updates.Count) outdated"; Evidence = "Minimum versions $baseline; winget $wingetState"
    Path = 'Installed_Software.csv'; ProcessId = ''; RemoteAddress = ''; Action = 'Context'; WingetId = ''; VendorUrl = ''
})

$sevRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
$findings | Sort-Object @{ e = { $sevRank[$_.Severity] } }, Indicator |
    Select-Object TimeUtc, Category, Severity, Indicator, Evidence, Path, ProcessId, RemoteAddress, Action, WingetId, VendorUrl |
    Export-Csv -Path (Join-Path $OutputPath 'Software_Indicators.csv') -NoTypeInformation -Encoding UTF8
if ($updates.Count) {
    $updates | Sort-Object @{ e = { -not $_.KnownExploited } }, Name |
        Select-Object @{ n = 'Severity'; e = { if ($_.KnownExploited) { 'High' } else { 'Medium' } } }, Name, Installed, Required, Available, Family, KnownExploited, Source, WingetId, VendorUrl, InstallLocation, Scope |
        Export-Csv -Path (Join-Path $OutputPath 'Software_Updates.csv') -NoTypeInformation -Encoding UTF8
} else {
    '"Severity","Name","Installed","Required","Available","Family","KnownExploited","Source","WingetId","VendorUrl","InstallLocation","Scope"' | Out-File (Join-Path $OutputPath 'Software_Updates.csv') -Encoding UTF8
}

$high = @($updates | Where-Object KnownExploited).Count; $med = $updates.Count - $high
$verdict = if ($high) { 'HIGH - outdated applications with known exploited vulnerabilities' } elseif ($med) { 'MEDIUM - outdated applications' } else { 'NONE - no outdated applications found' }
@(
    'EFD - installed applications and updates'
    '========================================'
    "Host        : $env:COMPUTERNAME"
    "Checked     : $((Get-Date).ToUniversalTime().ToString('o')) UTC"
    "Verdict     : $verdict"
    "Installed   : $($apps.Count) application(s)"
    "Outdated    : $($updates.Count) (High $high, Medium $med)"
    "Baseline    : $MinVersionsFile ($baseline)"
    "winget      : $wingetState"
    ''
    'Outdated applications'
    ($updates | Sort-Object Name | ForEach-Object { "  [$(if ($_.KnownExploited) { 'High' } else { 'Medium' })] $($_.Name) $($_.Installed)  $($_.Required) $($_.Available)" })
) | ForEach-Object { $_ } | Out-File (Join-Path $OutputPath 'Software_Summary.txt') -Encoding UTF8

Get-ChildItem -LiteralPath $OutputPath -File | Where-Object Name -ne 'SHA256_Manifest.csv' | Get-FileHash -Algorithm SHA256 |
    Select-Object @{n = 'File'; e = { Split-Path $_.Path -Leaf } }, Hash |
    Export-Csv -Path (Join-Path $OutputPath 'SHA256_Manifest.csv') -NoTypeInformation -Encoding UTF8
Write-Host "[!] Verdict: $verdict" -ForegroundColor $(if ($high) { 'Red' } elseif ($med) { 'Yellow' } else { 'Green' })
Write-Host "[+] App updates check complete: $OutputPath" -ForegroundColor Green

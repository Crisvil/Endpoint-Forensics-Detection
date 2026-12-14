<#
.SYNOPSIS
    EFD - AI-assisted vulnerability assessment of THIS computer: missing patches, weak configuration and exposed services.
.DESCRIPTION
    Defensive and local only. EFD looks at the computer it runs on; it never scans other machines, never sends
    exploit traffic and never changes a setting (each finding carries the fix for an administrator to apply).
      Patch           last Windows update, pending updates (Windows Update), Windows version support, outdated apps
      Hardening       Defender, firewall, SMBv1/signing, RDP/NLA, LLMNR, NetBIOS, UAC, PowerShell v2, AutoRun,
                      BitLocker, TLS 1.0/1.1, LSA protection, WDigest, Credential Guard, Secure Boot, driver blocklist
      ExposedService  ports listening on all interfaces, their program, and whether the firewall lets them in
      AccessControl   open shares, unquoted service paths, extra local administrators
      Authentication  guest account, accounts without a password, logon-failure bursts
      Logging         audit policy, PowerShell logging, security log size, cleared logs
    Each finding gets a 0-100 risk score, its OWASP Top 10:2025 category and the exact fix. The computer gets an
    overall score (100 = nothing found) and a grade.
    AI analyst: a built-in summary (no network) is always written. With -LlmProvider an LLM also writes a summary:
      ollama             a local Ollama server (default http://localhost:11434), nothing leaves the network
      openai-compatible  a local LM Studio / llama.cpp server (default http://localhost:1234)
      claude             Anthropic Claude API (API key in -LlmApiKey or EFD_LLM_KEY); findings are redacted first
                         (host, user names, IPs, paths) unless -NoRedact
    Output: Assessment_Indicators.csv, Assessment_Summary.txt, Assessment_AI_Summary.txt (when an LLM answered),
            Assessment_Score.json, and Software_Indicators.csv (outdated apps, from EFD_Software.ps1).
.EXAMPLE
    .\EFD_Assess.ps1 -LlmProvider ollama -LlmModel llama3.1
#>
[CmdletBinding()]
param(
    [string]$OutputRoot,
    [string]$OutputPath,
    [switch]$SkipWindowsUpdate,
    [switch]$SkipApps,
    [ValidateSet('none', 'ollama', 'openai-compatible', 'claude')]
    [string]$LlmProvider = 'none',
    [string]$LlmEndpoint,
    [string]$LlmModel,
    [string]$LlmApiKey,
    [switch]$NoRedact
)

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot }
             elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path }
             else { (Get-Location).ProviderPath }
if (-not $OutputRoot) { $OutputRoot = Join-Path $scriptDir 'IR_Collection' }
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'
$standalone = -not $OutputPath
if ($standalone) { $OutputPath = Join-Path $OutputRoot ("Assessment_{0}_{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss')) }
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$errorLog = Join-Path $OutputPath 'Assessment_Errors.txt'
Write-Host "[*] EFD vulnerability assessment (local, read-only). Output: $OutputPath" -ForegroundColor Green

$findings = New-Object System.Collections.Generic.List[object]
$passed = New-Object System.Collections.Generic.List[string]
$coverage = New-Object System.Collections.Generic.List[object]
$script:curCheck = ''
$base = @{ Critical = 95; High = 80; Medium = 55; Low = 25; Info = 0 }
# Confidence: how sure EFD is that the weakness is real. Settings read directly from Windows are 95; findings that
# depend on interpretation (exposure through the firewall, account state, writable folders) carry lower values.
function Add-Finding {
    param([string]$Category, [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')][string]$Severity, [string]$Indicator, [string]$Evidence,
          [string]$Fix, [string]$Owasp, [string]$Check, [int]$Bump = 0, [string]$Path = '', [ValidateRange(0, 100)][int]$Confidence = 95)
    $script:findings.Add([PSCustomObject]@{
        TimeUtc = (Get-Date).ToUniversalTime().ToString('o'); Category = $Category; Severity = $Severity; Confidence = $Confidence; Indicator = $Indicator; Evidence = $Evidence
        Path = $Path; Action = $Fix; RiskScore = [Math]::Min(100, $script:base[$Severity] + $Bump); Owasp = $Owasp; Check = $Check })
    $script:coverage.Add([PSCustomObject]@{ Area = $script:curCheck; Check = $Check; Result = 'Finding'; Detail = "[$Severity] $Indicator" })
}
function Pass([string]$what) { $script:passed.Add($what); $script:coverage.Add([PSCustomObject]@{ Area = $script:curCheck; Check = $what; Result = 'Pass'; Detail = '' }) }
function Skip([string]$what, [string]$why) { $script:coverage.Add([PSCustomObject]@{ Area = $script:curCheck; Check = $what; Result = 'Skipped'; Detail = $why }) }
function Invoke-Check {
    param([string]$Name, [scriptblock]$Action)
    Write-Host "[*] $Name" -ForegroundColor Cyan
    $script:curCheck = $Name
    try { & $Action } catch { Write-Host "[!] $Name failed: $_" -ForegroundColor Red; "[$(Get-Date -Format o)] $Name : $_" | Out-File $errorLog -Append -Encoding UTF8
        $script:coverage.Add([PSCustomObject]@{ Area = $Name; Check = $Name; Result = 'Error'; Detail = "$_" }) }
    $script:curCheck = ''
}
function RegValue([string]$Path, [string]$Name) { try { (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { $null } }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host '[!] Not elevated: some checks (BitLocker, audit policy, Windows features) need administrator rights.' -ForegroundColor Yellow }

# ---------------------------------------------------------------- patches
Invoke-Check 'Windows updates' {
    $hf = @(Get-CimInstance Win32_QuickFixEngineering -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn })
    $last = ($hf | Sort-Object InstalledOn -Descending | Select-Object -First 1)
    if ($last) {
        $days = [int]((Get-Date) - [datetime]$last.InstalledOn).TotalDays
        $sev = if ($days -gt 90) { 'Critical' } elseif ($days -gt 60) { 'High' } elseif ($days -gt 35) { 'Medium' } else { $null }
        if ($sev) { Add-Finding -Category 'Patch' -Severity $sev -Indicator "Missing updates: last Windows update was installed $days days ago" -Evidence "$($last.HotFixID) on $(([datetime]$last.InstalledOn).ToString('yyyy-MM-dd'))" `
                -Fix 'Settings > Windows Update > Check for updates, install all, restart. Or: UsoClient StartInteractiveScan' -Owasp 'A03' -Check 'Update age' }
        else { Pass "Windows updates are recent ($($last.HotFixID), $days days ago)" }
    }
    if (-not $SkipWindowsUpdate) {
        # Windows Update agent search, limited to 3 minutes (it can hang when the service is busy).
        $job = Start-Job -ScriptBlock {
            $s = New-Object -ComObject Microsoft.Update.Session
            $r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and Type='Software' and IsHidden=0")
            foreach ($u in $r.Updates) { [PSCustomObject]@{ Title = $u.Title; Severity = [string]$u.MsrcSeverity; KB = (@($u.KBArticleIDs) -join ','); Security = [bool](@($u.Categories | Where-Object { $_.Name -match 'Security|Critical' }).Count) } }
        }
        if (Wait-Job $job -Timeout 180) {
            $pending = @(Receive-Job $job -ErrorAction SilentlyContinue)
            foreach ($u in $pending | Select-Object -First 25) {
                $sev = switch ($u.Severity) { 'Critical' { 'High' } 'Important' { 'High' } 'Moderate' { 'Medium' } default { if ($u.Security) { 'Medium' } else { 'Low' } } }
                Add-Finding -Category 'Patch' -Severity $sev -Indicator "Missing update: $($u.Title)" -Evidence "KB$($u.KB); MSRC severity $(if ($u.Severity) { $u.Severity } else { 'n/a' })" `
                    -Fix "Install it from Windows Update (Settings > Windows Update), or: UsoClient StartInstall" -Owasp 'A03' -Check 'Pending updates' -Bump $(if ($u.Severity -eq 'Critical') { 10 } else { 0 })
            }
            if (-not $pending.Count) { Pass 'No pending Windows updates' }
        }
        else { Add-Finding -Category 'Patch' -Severity 'Info' -Indicator 'Windows Update search timed out (3 min); pending updates not listed' -Evidence 'Windows Update agent busy or offline' -Fix 'Check Windows Update manually.' -Owasp 'A10' -Check 'Pending updates'; Stop-Job $job -ErrorAction SilentlyContinue }
        Remove-Job $job -Force -ErrorAction SilentlyContinue
    }
    # Windows version support (Home/Pro and Enterprise/Education end dates by build).
    $os = Get-CimInstance Win32_OperatingSystem
    $build = [int]$os.BuildNumber; $caption = [string]$os.Caption
    $ent = $caption -match 'Enterprise|Education'
    $eos = @{ 19045 = @('Windows 10 22H2', '2025-10-14', '2025-10-14'); 22000 = @('Windows 11 21H2', '2023-10-10', '2024-10-08'); 22621 = @('Windows 11 22H2', '2024-10-08', '2025-10-14')
              22631 = @('Windows 11 23H2', '2025-11-11', '2026-11-10'); 26100 = @('Windows 11 24H2', '2026-10-13', '2027-10-12'); 26200 = @('Windows 11 25H2', '2027-10-12', '2028-10-10') }
    if ($caption -notmatch 'Server' -and $eos.ContainsKey($build)) {
        $e = $eos[$build]; $end = [datetime]$(if ($ent) { $e[2] } else { $e[1] })
        if ($end -lt (Get-Date)) { Add-Finding -Category 'Patch' -Severity 'High' -Indicator "$($e[0]) is no longer supported (security updates ended $($end.ToString('yyyy-MM-dd')))" -Evidence "$caption build $build" `
                -Fix 'Upgrade to a supported Windows version (Settings > Windows Update > feature update), or enrol in Extended Security Updates where available.' -Owasp 'A03' -Check 'OS support' -Bump 5 }
        elseif (($end - (Get-Date)).TotalDays -lt 90) { Add-Finding -Category 'Patch' -Severity 'Low' -Indicator "$($e[0]) support ends on $($end.ToString('yyyy-MM-dd'))" -Evidence "$caption build $build" -Fix 'Plan the feature update before that date.' -Owasp 'A03' -Check 'OS support' }
        else { Pass "$($e[0]) is supported until $($end.ToString('yyyy-MM-dd'))" }
    }
    elseif ($build -lt 19045 -and $caption -notmatch 'Server') { Add-Finding -Category 'Patch' -Severity 'Critical' -Indicator "Windows build $build is long out of support" -Evidence $caption -Fix 'Upgrade to Windows 11.' -Owasp 'A03' -Check 'OS support' }
}

if (-not $SkipApps) {
    Invoke-Check 'Outdated applications (EFD_Software.ps1)' {
        $sw = Join-Path $scriptDir 'EFD_Software.ps1'
        if (-not (Test-Path -LiteralPath $sw)) { Skip 'Outdated applications' 'EFD_Software.ps1 not found'; return }
        & $sw -OutputPath $OutputPath -SkipWinget *>&1 | Out-Null
        $swCsv = Join-Path $OutputPath 'Software_Indicators.csv'
        $n = if (Test-Path -LiteralPath $swCsv) { @(Import-Csv -LiteralPath $swCsv | Where-Object { $_.Category -eq 'OutdatedApp' }).Count } else { 0 }
        if ($n) { $script:coverage.Add([PSCustomObject]@{ Area = 'Outdated applications (EFD_Software.ps1)'; Check = 'Installed applications'; Result = 'Finding'; Detail = "$n outdated application(s): see Software_Indicators.csv" }) } else { Pass 'Installed applications are up to date' }
    }
}

# ---------------------------------------------------------------- hardening
Invoke-Check 'Microsoft Defender' {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    if (-not $mp.AntivirusEnabled) { Add-Finding -Category 'Hardening' -Severity 'High' -Indicator 'Microsoft Defender Antivirus is not the active antivirus' -Evidence 'AntivirusEnabled = False' -Fix 'Make sure another supported antivirus is installed and up to date, or turn Defender back on.' -Owasp 'A02' -Check 'Defender' -Confidence 70 }
    if (-not $mp.RealTimeProtectionEnabled) { Add-Finding -Category 'Hardening' -Severity 'High' -Indicator 'Defender real-time protection off' -Evidence 'Get-MpComputerStatus' -Fix 'Set-MpPreference -DisableRealtimeMonitoring $false' -Owasp 'A02' -Check 'Defender' } else { Pass 'Defender real-time protection on' }
    if ($mp.PSObject.Properties['IsTamperProtected']) { if (-not $mp.IsTamperProtected) { Add-Finding -Category 'Hardening' -Severity 'Medium' -Indicator 'Defender tamper protection off' -Evidence 'IsTamperProtected = False' -Fix 'Windows Security > Virus & threat protection > Manage settings > Tamper Protection: On' -Owasp 'A02' -Check 'Defender' } else { Pass 'Defender tamper protection on' } }
    $age = [int]$mp.AntivirusSignatureAge
    if ($age -gt 3) { Add-Finding -Category 'Hardening' -Severity 'Medium' -Indicator "Defender signatures are $age days old" -Evidence "Version $($mp.AntivirusSignatureVersion)" -Fix 'Update-MpSignature' -Owasp 'A02' -Check 'Defender' } else { Pass "Defender signatures current ($age day(s))" }
    if ($mp.PSObject.Properties['BehaviorMonitorEnabled'] -and -not $mp.BehaviorMonitorEnabled) { Add-Finding -Category 'Hardening' -Severity 'Medium' -Indicator 'Defender behavior monitoring off' -Evidence 'BehaviorMonitorEnabled = False' -Fix 'Set-MpPreference -DisableBehaviorMonitoring $false' -Owasp 'A02' -Check 'Defender' }
    $pref = Get-MpPreference -ErrorAction Stop
    if ([int]$pref.MAPSReporting -eq 0) { Add-Finding -Category 'Hardening' -Severity 'Medium' -Indicator 'Defender cloud protection off (new malware is caught later)' -Evidence 'MAPSReporting = 0' -Fix 'Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples' -Owasp 'A02' -Check 'Defender cloud' } else { Pass 'Defender cloud protection on' }
    if ([int]$pref.PUAProtection -ne 1) { Add-Finding -Category 'Hardening' -Severity 'Low' -Indicator 'Defender potentially-unwanted-app (PUA) blocking off' -Evidence "PUAProtection = $($pref.PUAProtection)" -Fix 'Set-MpPreference -PUAProtection Enabled' -Owasp 'A02' -Check 'Defender PUA' } else { Pass 'Defender PUA blocking on' }
    if ([int]$pref.EnableNetworkProtection -ne 1) { Add-Finding -Category 'Hardening' -Severity 'Low' -Indicator 'Defender network protection off (malicious sites and C2 not blocked)' -Evidence "EnableNetworkProtection = $($pref.EnableNetworkProtection)" -Fix 'Set-MpPreference -EnableNetworkProtection Enabled' -Owasp 'A02' -Check 'Defender network protection' } else { Pass 'Defender network protection on' }
    $asr = @(for ($i = 0; $i -lt @($pref.AttackSurfaceReductionRules_Ids).Count; $i++) { if (@($pref.AttackSurfaceReductionRules_Actions)[$i] -in 1, 6) { $pref.AttackSurfaceReductionRules_Ids[$i] } })
    if ($asr.Count -eq 0) { Add-Finding -Category 'Hardening' -Severity 'Medium' -Indicator 'No attack surface reduction (ASR) rules in block mode' -Evidence "$(@($pref.AttackSurfaceReductionRules_Ids).Count) rule(s) configured, none blocking" -Fix "Turn on the standard ASR rules, e.g. block credential stealing from LSASS: Add-MpPreference -AttackSurfaceReductionRules_Ids 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 -AttackSurfaceReductionRules_Actions Enabled (test in Audit mode first)" -Owasp 'A02' -Check 'ASR rules' -Confidence 90 }
    else { Pass "$($asr.Count) ASR rule(s) blocking" }
    # Broad exclusions are a favourite trick of ransomware operators: everything in them is never scanned.
    $broad = '(?i)^([a-z]:\\?|[a-z]:\\users(\\[^\\]+)?\\?|[a-z]:\\users\\[^\\]+\\(appdata|downloads|desktop|documents)(\\local|\\roaming)?\\?|[a-z]:\\windows(\\temp)?\\?|[a-z]:\\programdata\\?|%temp%|%appdata%|%userprofile%.*|[a-z]:\\temp\\?|\*)$'
    $ex = @($pref.ExclusionPath) | Where-Object { $_ }
    if ($ex.Count -eq 1 -and [string]$ex[0] -match '^N/A') { Skip 'Defender exclusions' 'exclusions are hidden from non-administrators'; $ex = @() }
    foreach ($e in $ex) {
        if ([string]$e -match $broad) { Add-Finding -Category 'Hardening' -Severity 'High' -Indicator "Defender exclusion covers a whole folder tree: $e" -Evidence 'Get-MpPreference ExclusionPath' -Fix "Remove-MpPreference -ExclusionPath '$e' (and find out who added it: Defender event 5007)" -Owasp 'A02' -Check 'Defender exclusions' -Bump 5 }
    }
    foreach ($e in @($pref.ExclusionProcess | Where-Object { $_ -match '(?i)(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)\.exe$' })) { Add-Finding -Category 'Hardening' -Severity 'High' -Indicator "Defender exclusion for a script host: $e" -Evidence 'Get-MpPreference ExclusionProcess' -Fix "Remove-MpPreference -ExclusionProcess '$e'" -Owasp 'A02' -Check 'Defender exclusions' }
    foreach ($e in @($pref.ExclusionExtension | Where-Object { $_ -match '(?i)^\.?(exe|dll|ps1|bat|cmd|vbs|js|hta|scr)$' })) { Add-Finding -Category 'Hardening' -Severity 'High' -Indicator "Defender exclusion for executable files: *.$($e.TrimStart('.'))" -Evidence 'Get-MpPreference ExclusionExtension' -Fix "Remove-MpPreference -ExclusionExtension '$e'" -Owasp 'A02' -Check 'Defender exclusions' }
    if ($ex.Count -and -not @($findings | Where-Object Check -eq 'Defender exclusions').Count) { Pass "Defender exclusions are narrow ($($ex.Count))" } elseif (-not $ex.Count) { Pass 'No Defender folder exclusions' }
}
Invoke-Check 'Windows Firewall' {
    foreach ($p in @(Get-NetFirewallProfile -ErrorAction Stop)) {
        if (-not $p.Enabled) { Add-Finding -Category 'Hardening' -Severity 'High' -Indicator "Windows Firewall off ($($p.Name) profile)" -Evidence 'Get-NetFirewallProfile' -Fix "Set-NetFirewallProfile -Profile $($p.Name) -Enabled True" -Owasp 'A02' -Check 'Firewall' -Bump 5 }
        elseif ($p.DefaultInboundAction -eq 'Allow') { Add-Finding -Category 'Hardening' -Severity 'High' -Indicator "Firewall allows all inbound traffic by default ($($p.Name) profile)" -Evidence 'DefaultInboundAction = Allow' -Fix "Set-NetFirewallProfile -Profile $($p.Name) -DefaultInboundAction Block" -Owasp 'A02' -Check 'Firewall' }
        else { Pass "Firewall on ($($p.Name))" }
    }
}
Invoke-Check 'SMB' {
    $smb = Get-SmbServerConfiguration -ErrorAction Stop
    if ($smb.EnableSMB1Protocol) { Add-Finding -Category 'Hardening' -Severity 'High' -Indicator 'SMBv1 enabled (used by WannaCry-style worms)' -Evidence 'EnableSMB1Protocol = True' -Fix 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart; Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force' -Owasp 'A02' -Check 'SMBv1' -Bump 5 } else { Pass 'SMBv1 server off' }
    if (-not $smb.RequireSecuritySignature) { Add-Finding -Category 'Hardening' -Severity 'Low' -Indicator 'SMB signing not required (relay attacks)' -Evidence 'RequireSecuritySignature = False' -Fix 'Set-SmbServerConfiguration -RequireSecuritySignature $true -Force' -Owasp 'A04' -Check 'SMB signing' } else { Pass 'SMB server signing required' }
    $cli = Get-SmbClientConfiguration -ErrorAction SilentlyContinue
    if ($cli -and -not $cli.RequireSecuritySignature) { Add-Finding -Category 'Hardening' -Severity 'Low' -Indicator 'SMB client signing not required' -Evidence 'Client RequireSecuritySignature = False' -Fix 'Set-SmbClientConfiguration -RequireSecuritySignature $true -Force' -Owasp 'A04' -Check 'SMB signing' -Confidence 90 } elseif ($cli) { Pass 'SMB client signing required' }
    if ((RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start') -in 1, 2, 3) { Add-Finding -Category 'Hardening' -Severity 'Medium' -Indicator 'SMBv1 client driver enabled' -Evidence 'mrxsmb10 Start is not 4' -Fix 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol-Client -NoRestart' -Owasp 'A02' -Check 'SMBv1' } else { Pass 'SMBv1 client off' }
}
Invoke-Check 'Remote Desktop' {
    $deny = RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    if ($deny -eq 0) {
        $nla = RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
        if ($nla -eq 0) { Add-Finding -Category 'Hardening' -Severity 'High' -Indicator 'RDP enabled without Network Level Authentication (NLA)' -Evidence 'UserAuthentication = 0' -Fix "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' UserAuthentication 1" -Owasp 'A02' -Check 'RDP' -Bump 5 }
        else { Add-Finding -Category 'Hardening' -Severity 'Low' -Indicator 'RDP enabled (with NLA)' -Evidence 'fDenyTSConnections = 0' -Fix 'Turn Remote Desktop off if it is not needed (Settings > System > Remote Desktop), or allow it only from the admin network.' -Owasp 'A02' -Check 'RDP' }
    } else { Pass 'Remote Desktop off' }
}
Invoke-Check 'Name resolution (LLMNR, NetBIOS)' {
    if ((RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast') -ne 0) { Add-Finding -Category 'Hardening' -Severity 'Medium' -Indicator 'LLMNR enabled (credential capture with Responder)' -Evidence 'EnableMulticast policy not 0' -Fix "New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Force | Out-Null; Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' EnableMulticast 0 -Type DWord" -Owasp 'A02' -Check 'LLMNR' } else { Pass 'LLMNR off' }
    $nb = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = True' -ErrorAction SilentlyContinue | Where-Object { $_.TcpipNetbiosOptions -ne 2 })
    if ($nb.Count) { Add-Finding -Category 'Hardening' -Severity 'Low' -Indicator "NetBIOS over TCP/IP on $($nb.Count) adapter(s)" -Evidence (($nb | ForEach-Object { $_.Description }) -join '; ') -Fix 'Network adapter > IPv4 > Advanced > WINS > Disable NetBIOS over TCP/IP (or DHCP option 001).' -Owasp 'A02' -Check 'NetBIOS' } else { Pass 'NetBIOS over TCP/IP off' }
}
Invoke-Check 'UAC, AutoRun, PowerShell v2, installer and script policies' {
    if ((RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA') -eq 0) { Add-Finding -Category 'AccessControl' -Severity 'High' -Indicator 'User Account Control (UAC) disabled' -Evidence 'EnableLUA = 0' -Fix "Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' EnableLUA 1; restart" -Owasp 'A01' -Check 'UAC' } else { Pass 'UAC on' }
    if ((RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin') -eq 0) { Add-Finding -Category 'AccessControl' -Severity 'Medium' -Indicator 'UAC elevates administrators without asking' -Evidence 'ConsentPromptBehaviorAdmin = 0' -Fix "Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' ConsentPromptBehaviorAdmin 5" -Owasp 'A01' -Check 'UAC' } else { Pass 'UAC prompts administrators' }
    # A remote admin token without UAC filtering lets stolen local-admin passwords move laterally (pass-the-hash).
    if ((RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'LocalAccountTokenFilterPolicy') -eq 1) { Add-Finding -Category 'AccessControl' -Severity 'Medium' -Indicator 'Remote UAC filtering off for local accounts (eases pass-the-hash)' -Evidence 'LocalAccountTokenFilterPolicy = 1' -Fix "Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' LocalAccountTokenFilterPolicy 0" -Owasp 'A01' -Check 'Remote UAC' } else { Pass 'Remote UAC filtering on' }
    $nd = RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
    if ($nd -ne 255 -and $nd -ne 0xFF) { Add-Finding -Category 'Hardening' -Severity 'Low' -Indicator 'AutoRun/AutoPlay not disabled for all drives' -Evidence "NoDriveTypeAutoRun = $(if ($null -eq $nd) { 'not set (Windows default 0x91)' } else { $nd })" -Fix "Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' NoDriveTypeAutoRun 255 -Type DWord" -Owasp 'A02' -Check 'AutoRun' -Confidence 90 } else { Pass 'AutoRun off for all drives' }
    $aie = @((RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'))
    $aieUser = @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { RegValue "Registry::HKEY_USERS\$($_.PSChildName)\SOFTWARE\Policies\Microsoft\Windows\Installer" 'AlwaysInstallElevated' } | Where-Object { $_ -eq 1 })
    if ($aie[0] -eq 1 -and $aieUser.Count) { Add-Finding -Category 'AccessControl' -Severity 'Critical' -Indicator 'AlwaysInstallElevated is on: any user can install an MSI as SYSTEM' -Evidence 'HKLM and HKCU AlwaysInstallElevated = 1' -Fix "Set both to 0: Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' AlwaysInstallElevated 0 (and the same under HKCU), or remove the Group Policy." -Owasp 'A01' -Check 'AlwaysInstallElevated' }
    else { Pass 'AlwaysInstallElevated off' }
    if ($isAdmin) {
        $f = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -ErrorAction SilentlyContinue
        if ($f -and $f.State -eq 'Enabled') { Add-Finding -Category 'Hardening' -Severity 'Medium' -Indicator 'PowerShell v2 enabled (bypasses script logging and AMSI)' -Evidence 'MicrosoftWindowsPowerShellV2Root = Enabled' -Fix 'Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart' -Owasp 'A02' -Check 'PowerShell v2' } else { Pass 'PowerShell v2 off' }
    } else { Skip 'PowerShell v2' 'needs administrator rights' }
}
Invoke-Check 'Encryption (BitLocker, TLS)' {
    if ($isAdmin) {
        $vols = @(Get-BitLockerVolume -ErrorAction SilentlyContinue | Where-Object { $_.VolumeType -in 'OperatingSystem', 'FixedData' })
        if (-not $vols.Count) { Skip 'BitLocker' 'BitLocker is not available on this edition of Windows (Home): use Device Encryption if the hardware supports it' }
        foreach ($bl in $vols) {
            if ($bl.ProtectionStatus -ne 'On') { Add-Finding -Category 'Hardening' -Severity $(if ($bl.VolumeType -eq 'OperatingSystem') { 'High' } else { 'Medium' }) -Indicator "BitLocker off on $($bl.MountPoint) ($($bl.VolumeType))" -Evidence "ProtectionStatus = $($bl.ProtectionStatus), $($bl.VolumeStatus)" -Fix "Enable-BitLocker -MountPoint $($bl.MountPoint) -EncryptionMethod XtsAes256 $(if ($bl.VolumeType -eq 'OperatingSystem') { '-TpmProtector' } else { '-RecoveryPasswordProtector' }) (back up the recovery key first)" -Owasp 'A04' -Check 'BitLocker' }
            else { Pass "BitLocker on $($bl.MountPoint)" }
        }
    } else { Skip 'BitLocker' 'needs administrator rights' }
    foreach ($v in 'TLS 1.0', 'TLS 1.1', 'SSL 3.0', 'SSL 2.0') {
        $en = RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$v\Server" 'Enabled'
        if ($en -eq 1) { Add-Finding -Category 'Hardening' -Severity 'Medium' -Indicator "$v enabled for servers on this computer" -Evidence 'SCHANNEL Enabled = 1' -Fix "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\$v\Server' Enabled 0" -Owasp 'A04' -Check 'TLS' } else { Pass "$v not forced on" }
    }
}
Invoke-Check 'Credential protection (LSA, WDigest, NTLM, Credential Guard, core isolation)' {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $isHomeEd = [string]$os.Caption -match 'Home'
    if ((RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL') -notin 1, 2) { Add-Finding -Category 'Authentication' -Severity 'Medium' -Indicator 'LSA protection off (LSASS can be dumped by Mimikatz-style tools)' -Evidence 'RunAsPPL not set' -Fix "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' RunAsPPL 1 -Type DWord; restart" -Owasp 'A07' -Check 'LSA protection' -Confidence 90 } else { Pass 'LSA protection on' }
    if ((RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential') -eq 1) { Add-Finding -Category 'Authentication' -Severity 'High' -Indicator 'WDigest stores plain-text passwords in memory' -Evidence 'UseLogonCredential = 1' -Fix "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' UseLogonCredential 0" -Owasp 'A07' -Check 'WDigest' } else { Pass 'WDigest plain-text passwords off' }
    $lm = RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel'
    if ($null -ne $lm -and $lm -lt 3) { Add-Finding -Category 'Authentication' -Severity 'High' -Indicator "LM / NTLMv1 authentication allowed (LmCompatibilityLevel $lm)" -Evidence 'NTLMv1 responses can be cracked in minutes' -Fix "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' LmCompatibilityLevel 5 -Type DWord" -Owasp 'A07' -Check 'NTLM' } else { Pass "NTLMv2 only (LmCompatibilityLevel $(if ($null -eq $lm) { 'default 3' } else { $lm }))" }
    if ((RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'NoLMHash') -eq 0) { Add-Finding -Category 'Authentication' -Severity 'High' -Indicator 'LM password hashes are stored' -Evidence 'NoLMHash = 0' -Fix "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' NoLMHash 1 -Type DWord, then change passwords" -Owasp 'A04' -Check 'LM hash' } else { Pass 'LM hashes not stored' }
    if ((RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RestrictAnonymousSAM') -eq 0) { Add-Finding -Category 'AccessControl' -Severity 'Medium' -Indicator 'Anonymous users can list accounts (RestrictAnonymousSAM = 0)' -Evidence 'RestrictAnonymousSAM = 0' -Fix "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' RestrictAnonymousSAM 1" -Owasp 'A01' -Check 'Anonymous enumeration' } else { Pass 'Anonymous account listing blocked' }
    if ((RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'EveryoneIncludesAnonymous') -eq 1) { Add-Finding -Category 'AccessControl' -Severity 'Medium' -Indicator 'Anonymous users get Everyone permissions' -Evidence 'EveryoneIncludesAnonymous = 1' -Fix "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' EveryoneIncludesAnonymous 0" -Owasp 'A01' -Check 'Anonymous enumeration' }
    $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue
    if ($isHomeEd) { Skip 'Credential Guard' 'not available on Windows Home' }
    elseif ($dg -and -not (@($dg.SecurityServicesRunning) -contains 1)) {
        $capable = @($dg.AvailableSecurityProperties) -contains 1
        Add-Finding -Category 'Authentication' -Severity 'Low' -Indicator 'Credential Guard not running' -Evidence "SecurityServicesRunning has no 1; virtualization-based security $(if ($capable) { 'available' } else { 'not reported as available' })" -Fix 'Turn on Credential Guard (Group Policy: System > Device Guard > Turn On Virtualization Based Security) where the hardware supports it.' -Owasp 'A07' -Check 'Credential Guard' -Confidence $(if ($capable) { 90 } else { 60 })
    } elseif ($dg) { Pass 'Credential Guard running' }
    if ($dg -and -not (@($dg.SecurityServicesRunning) -contains 2)) { Add-Finding -Category 'Hardening' -Severity 'Low' -Indicator 'Memory integrity (core isolation / HVCI) off' -Evidence 'SecurityServicesRunning has no 2' -Fix 'Windows Security > Device security > Core isolation > Memory integrity: On (check driver compatibility first)' -Owasp 'A02' -Check 'Memory integrity' -Confidence 90 } elseif ($dg) { Pass 'Memory integrity (HVCI) on' }
    try { if (-not (Confirm-SecureBootUEFI -ErrorAction Stop)) { Add-Finding -Category 'Hardening' -Severity 'Medium' -Indicator 'Secure Boot off' -Evidence 'Confirm-SecureBootUEFI = False' -Fix 'Turn on Secure Boot in the UEFI firmware settings.' -Owasp 'A02' -Check 'Secure Boot' } else { Pass 'Secure Boot on' } }
    catch { Skip 'Secure Boot' $(if ($isAdmin) { 'legacy BIOS or not supported' } else { 'needs administrator rights' }) }
    if ((RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable') -eq 0) { Add-Finding -Category 'Hardening' -Severity 'Medium' -Indicator 'Microsoft vulnerable driver blocklist off' -Evidence 'VulnerableDriverBlocklistEnable = 0' -Fix 'Windows Security > Device security > Core isolation > Microsoft Vulnerable Driver Blocklist: On' -Owasp 'A02' -Check 'Driver blocklist' } else { Pass 'Vulnerable driver blocklist on' }
}
# ---------------------------------------------------------------- accounts and access
Invoke-Check 'Local accounts and password policy' {
    $users = @(Get-LocalUser -ErrorAction Stop)
    $g = $users | Where-Object { $_.SID -like '*-501' }
    if ($g -and $g.Enabled) { Add-Finding -Category 'Authentication' -Severity 'High' -Indicator 'Guest account enabled' -Evidence $g.Name -Fix "Disable-LocalUser -Name '$($g.Name)'" -Owasp 'A07' -Check 'Guest' } else { Pass 'Guest account off' }
    $a = $users | Where-Object { $_.SID -like '*-500' }
    if ($a -and $a.Enabled) { Add-Finding -Category 'Authentication' -Severity 'Low' -Indicator "Built-in Administrator account enabled: $($a.Name)" -Evidence 'SID ...-500 enabled (a known name to brute-force)' -Fix "Disable-LocalUser -Name '$($a.Name)' and use a named admin account (with LAPS for the local password)." -Owasp 'A07' -Check 'Built-in admin' } else { Pass 'Built-in Administrator disabled' }
    # PasswordRequired = False alone only means a blank password is ALLOWED (common for accounts made during Windows setup or
    # linked to a Microsoft account). It is reported as a real weakness only when there is also no sign a password was ever set.
    $blankOk = (RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LimitBlankPasswordUse') -eq 0
    foreach ($u in $users | Where-Object { $_.Enabled -and -not $_.PasswordRequired -and $_.SID -notlike '*-501' -and $_.SID -notlike '*-503' -and $_.SID -notlike '*-504' }) {
        $msa = [string]$u.PrincipalSource -eq 'MicrosoftAccount'
        if ($msa) { Pass "$($u.Name) signs in with a Microsoft account"; continue }
        if (-not $u.PasswordLastSet) {
            Add-Finding -Category 'Authentication' -Severity $(if ($blankOk) { 'High' } else { 'Medium' }) -Indicator "Account may have no password: $($u.Name)" -Evidence "PasswordRequired = False and no password was ever set$(if ($blankOk) { '; blank passwords allowed over the network (LimitBlankPasswordUse = 0)' })" `
                -Fix "Set a strong password: Set-LocalUser -Name '$($u.Name)' -Password (Read-Host -AsSecureString); net user $($u.Name) /passwordreq:yes" -Owasp 'A07' -Check 'Passwords' -Confidence 75
        } else {
            Add-Finding -Category 'Authentication' -Severity 'Low' -Indicator "Account allows a blank password: $($u.Name)" -Evidence "PasswordRequired = False (a password was set on $($u.PasswordLastSet.ToString('yyyy-MM-dd')), so it is probably not blank)" `
                -Fix "net user $($u.Name) /passwordreq:yes" -Owasp 'A07' -Check 'Passwords' -Confidence 60
        }
    }
    if ($blankOk) { Add-Finding -Category 'Authentication' -Severity 'Medium' -Indicator 'Accounts with blank passwords can sign in over the network' -Evidence 'LimitBlankPasswordUse = 0' -Fix "Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' LimitBlankPasswordUse 1" -Owasp 'A07' -Check 'Blank passwords' } else { Pass 'Blank passwords limited to the console' }
    $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue)
    if ($admins.Count -gt 3) { Add-Finding -Category 'AccessControl' -Severity 'Low' -Indicator "$($admins.Count) members in the local Administrators group" -Evidence (($admins | ForEach-Object { $_.Name }) -join ', ') -Fix 'Remove accounts that do not need administrator rights (least privilege); use LAPS for the local admin password.' -Owasp 'A01' -Check 'Local admins' } else { Pass "$($admins.Count) local administrator(s)" }
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if ((RegValue $wl 'DefaultPassword') -and (RegValue $wl 'AutoAdminLogon') -eq '1') { Add-Finding -Category 'Authentication' -Severity 'High' -Indicator "Automatic logon with a stored plain-text password ($(RegValue $wl 'DefaultUserName'))" -Evidence 'Winlogon DefaultPassword is set' -Fix "Remove-ItemProperty '$wl' DefaultPassword; Set-ItemProperty '$wl' AutoAdminLogon 0 (use Sysinternals Autologon, which stores it encrypted, if auto logon is required)" -Owasp 'A04' -Check 'Autologon' } else { Pass 'No plain-text autologon password' }
    if ($isAdmin) {
        $cfg = Join-Path ([IO.Path]::GetTempPath()) "efd_sec_$([guid]::NewGuid().ToString('N')).inf"
        try {
            secedit /export /cfg $cfg /areas SECURITYPOLICY 2>$null | Out-Null
            $t = if (Test-Path -LiteralPath $cfg) { Get-Content -LiteralPath $cfg -Raw -Encoding Unicode } else { '' }
            function Pol([string]$n) { $m = [regex]::Match($t, "(?im)^\s*$n\s*=\s*(-?\d+)"); if ($m.Success) { [int]$m.Groups[1].Value } else { $null } }
            $min = Pol 'MinimumPasswordLength'; $lock = Pol 'LockoutBadCount'; $cx = Pol 'PasswordComplexity'
            if ($null -eq $min) { Skip 'Password policy' 'secedit export unreadable' }
            else {
                if ($min -lt 8) { Add-Finding -Category 'Authentication' -Severity 'Medium' -Indicator "Minimum password length is $min" -Evidence 'Local security policy' -Fix 'net accounts /minpwlen:12' -Owasp 'A07' -Check 'Password policy' } else { Pass "Minimum password length $min" }
                if ($lock -eq 0) { Add-Finding -Category 'Authentication' -Severity 'Medium' -Indicator 'No account lockout (unlimited password guessing)' -Evidence 'LockoutBadCount = 0' -Fix 'net accounts /lockoutthreshold:10 /lockoutduration:15 /lockoutwindow:15' -Owasp 'A07' -Check 'Account lockout' } else { Pass "Account lockout after $lock attempts" }
                if ($cx -eq 0) { Add-Finding -Category 'Authentication' -Severity 'Low' -Indicator 'Password complexity not required' -Evidence 'PasswordComplexity = 0' -Fix 'Local Security Policy > Account Policies > Password Policy > Password must meet complexity requirements: Enabled' -Owasp 'A07' -Check 'Password policy' } else { Pass 'Password complexity required' }
            }
        } finally { Remove-Item -LiteralPath $cfg -Force -ErrorAction SilentlyContinue }
    } else { Skip 'Password policy' 'needs administrator rights' }
}
# Can a normal (non-admin) user write here? Checks the folder's ACL for write rights given to broad groups.
$weakSids = 'S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4', 'S-1-5-7'   # Everyone, Authenticated Users, Users, Interactive, Anonymous
function Test-UserWritable([string]$p) {
    try {
        $acl = Get-Acl -LiteralPath $p -ErrorAction Stop
        foreach ($r in $acl.Access) {
            if ($r.AccessControlType -ne 'Allow' -or ($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
            $sid = try { $r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { '' }
            if ($sid -notin $script:weakSids) { continue }
            $v = [long][int]$r.FileSystemRights
            # 0x2 = WriteData/CreateFiles (plant a file); 0x40000000 GENERIC_WRITE; 0x10000000 GENERIC_ALL. AppendData alone (create folders) is not enough.
            if (($v -band 0x2) -or ($v -band 0x40000000) -or ($v -band 0x10000000)) { return "$($r.IdentityReference): $($r.FileSystemRights)" }
        }
    } catch { }
    return $null
}
Invoke-Check 'Shares, service permissions and search path' {
    foreach ($s in @(Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^(ADMIN|IPC|print|[A-Z])\$$' })) {
        $acc = @(Get-SmbShareAccess -Name $s.Name -ErrorAction SilentlyContinue | Where-Object { $_.AccountName -match 'Everyone|Guest|ANONYMOUS|Authenticated Users' -and $_.AccessControlType -eq 'Allow' })
        if ($acc.Count) {
            $full = @($acc | Where-Object { $_.AccessRight -in 'Full', 'Change' }).Count
            Add-Finding -Category 'AccessControl' -Severity $(if ($full) { 'High' } else { 'Medium' }) -Indicator "Share open to everyone: \\$env:COMPUTERNAME\$($s.Name)" -Evidence (($acc | ForEach-Object { "$($_.AccountName): $($_.AccessRight)" }) -join '; ') -Path $s.Path `
                -Fix "Revoke-SmbShareAccess -Name '$($s.Name)' -AccountName Everyone -Force; grant only the groups that need it" -Owasp 'A01' -Check 'Shares'
        } else { Pass "Share $($s.Name) is not open to everyone" }
    }
    $svcs = @(Get-CimInstance Win32_Service -ErrorAction Stop)
    $unq = 0; $weak = 0
    foreach ($svc in $svcs) {
        $pn = [string]$svc.PathName
        if (-not $pn) { continue }
        $exe = if ($pn -match '^\s*"([^"]+)"') { $Matches[1] } elseif ($pn -match '^\s*([A-Za-z]:\\.*?\.(exe|com|bat|cmd))(\s|$)') { $Matches[1] } else { $null }
        if (-not $exe -or $exe -match '(?i)^[a-z]:\\windows\\(system32|syswow64)\\(svchost|lsass|services)\.exe$') { continue }
        # Unquoted path with spaces: only exploitable when a user can write a file in one of the folders Windows tries first.
        if ($pn -notmatch '^\s*"' -and $exe -match ' ' -and $exe -notmatch '(?i)^[a-z]:\\windows\\') {
            $unq++
            # Windows tries "<text before each space>.exe" first, so a user who can write in that folder can plant a program.
            $hit = $null
            foreach ($m in [regex]::Matches($exe, ' ')) {
                $prefix = $exe.Substring(0, $m.Index); $dir = Split-Path $prefix -Parent
                if ($dir -and (Test-Path -LiteralPath $dir)) { $w = Test-UserWritable $dir; if ($w) { $hit = "$dir ($w) -> $prefix.exe"; break } }
            }
            if ($hit) { Add-Finding -Category 'AccessControl' -Severity 'High' -Indicator "Unquoted service path a user can hijack: $($svc.Name)" -Evidence "$pn; writable folder: $hit" -Path $exe -Fix "Quote the path: sc.exe config `"$($svc.Name)`" binPath= `"\`"$exe\`"`" and remove write access for users on that folder" -Owasp 'A01' -Check 'Service paths' -Confidence 90 }
            else { Add-Finding -Category 'AccessControl' -Severity 'Low' -Indicator "Unquoted service path with spaces: $($svc.Name)" -Evidence "$pn (no folder on the path is writable by normal users, so it cannot be abused today)" -Path $exe -Fix "Quote the path: sc.exe config `"$($svc.Name)`" binPath= `"\`"$exe\`"`"" -Owasp 'A01' -Check 'Service paths' -Confidence 90 }
        }
        # Service program or its folder writable by normal users = privilege escalation to SYSTEM.
        if ($exe -notmatch '(?i)^[a-z]:\\windows\\' -and (Test-Path -LiteralPath $exe)) {
            $w = Test-UserWritable $exe; $where = $exe
            if (-not $w) { $d = Split-Path $exe -Parent; $w = Test-UserWritable $d; $where = $d }
            if ($w) { $weak++; Add-Finding -Category 'AccessControl' -Severity 'High' -Indicator "Service $($svc.Name) runs a program that normal users can replace" -Evidence "$where ($w); runs as $($svc.StartName)" -Path $exe -Fix "Remove write access for users: icacls `"$where`" /remove:g *S-1-5-32-545 *S-1-5-11 *S-1-1-0 (then re-grant read/execute only)" -Owasp 'A01' -Check 'Service permissions' -Confidence 90 }
        }
    }
    if (-not $unq) { Pass 'No unquoted service paths' }
    if (-not $weak) { Pass "No user-writable service programs ($($svcs.Count) services checked)" }
    # Folders in the machine PATH that users can write to let them plant DLLs/programs that SYSTEM processes load.
    $wp = 0
    foreach ($d in @(([Environment]::GetEnvironmentVariable('Path', 'Machine')) -split ';' | Where-Object { $_ } | Select-Object -Unique)) {
        $dx = [Environment]::ExpandEnvironmentVariables($d).TrimEnd('\')
        if (-not (Test-Path -LiteralPath $dx) -or $dx -match '(?i)\\Users\\') { continue }
        $w = Test-UserWritable $dx
        if ($w) { $wp++; Add-Finding -Category 'AccessControl' -Severity 'Medium' -Indicator "Folder in the system PATH is writable by normal users: $dx" -Evidence $w -Path $dx -Fix "icacls `"$dx`" /remove:g *S-1-5-32-545 *S-1-5-11 *S-1-1-0, then grant read/execute only" -Owasp 'A01' -Check 'PATH folders' -Confidence 85 }
    }
    if (-not $wp) { Pass 'System PATH folders not writable by users' }
}
# ---------------------------------------------------------------- exposed services
Invoke-Check 'Exposed services (listening ports and firewall reach)' {
    $risky = @{ 21 = 'FTP'; 23 = 'Telnet'; 135 = 'RPC'; 139 = 'NetBIOS'; 445 = 'SMB'; 1433 = 'SQL Server'; 1521 = 'Oracle'; 3306 = 'MySQL'; 3389 = 'RDP'; 5432 = 'PostgreSQL'
                5900 = 'VNC'; 5985 = 'WinRM HTTP'; 5986 = 'WinRM HTTPS'; 6379 = 'Redis'; 9200 = 'Elasticsearch'; 27017 = 'MongoDB'; 11434 = 'Ollama API'; 1234 = 'LM Studio API'; 8080 = 'HTTP alt'; 5000 = 'HTTP dev' }
    # Firewall rules that can let traffic in right now: enabled, inbound, allow, for an active network profile.
    $active = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { switch ([string]$_.NetworkCategory) { 'DomainAuthenticated' { 'Domain' } 'Private' { 'Private' } default { 'Public' } } } | Select-Object -Unique)
    if (-not $active.Count) { $active = @('Public') }
    $rules = @{}
    foreach ($r in @(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction Stop)) {
        $prof = [string]$r.Profile
        if ($prof -ne 'Any' -and -not @($active | Where-Object { $prof -match $_ }).Count) { continue }
        $rules[$r.InstanceID] = [PSCustomObject]@{ Name = $r.DisplayName; Ports = @(); Remote = @('Any'); Program = 'Any' }
    }
    foreach ($f in @(Get-NetFirewallPortFilter -All -ErrorAction SilentlyContinue)) { if ($rules.ContainsKey($f.InstanceID) -and $f.Protocol -in 'TCP', 'Any') { $rules[$f.InstanceID].Ports = @($f.LocalPort) } }
    foreach ($f in @(Get-NetFirewallAddressFilter -All -ErrorAction SilentlyContinue)) { if ($rules.ContainsKey($f.InstanceID)) { $rules[$f.InstanceID].Remote = @($f.RemoteAddress) } }
    foreach ($f in @(Get-NetFirewallApplicationFilter -All -ErrorAction SilentlyContinue)) { if ($rules.ContainsKey($f.InstanceID)) { $rules[$f.InstanceID].Program = [string]$f.Program } }
    function Get-Reach([int]$port, [string]$exe) {
        $best = $null
        foreach ($r in $script:rulesNow.Values) {
            $portOk = (@($r.Ports) -contains 'Any') -or (@($r.Ports) -contains [string]$port) -or @($r.Ports | Where-Object { $_ -match '^(\d+)-(\d+)$' -and $port -ge [int]$Matches[1] -and $port -le [int]$Matches[2] }).Count -or (@($r.Ports) -contains 'RPC' -and $port -eq 135) -or (@($r.Ports) -contains 'RPCEPMap' -and $port -eq 135)
            if (-not $portOk) { continue }
            $prog = [Environment]::ExpandEnvironmentVariables($r.Program)
            if ($prog -ne 'Any' -and $prog -ne 'System' -and $exe -and $prog -ne $exe) { continue }
            if ($prog -ne 'Any' -and -not $exe -and $prog -ne 'System') { continue }
            $wide = (@($r.Remote) -contains 'Any') -or (@($r.Remote) -contains '*')
            $cand = [PSCustomObject]@{ Rule = $r.Name; Wide = $wide; Remote = (@($r.Remote) -join ',') }
            if ($wide) { return $cand }
            if (-not $best) { $best = $cand }
        }
        return $best
    }
    $script:rulesNow = $rules
    $procs = @{}; foreach ($p in Get-CimInstance Win32_Process -ErrorAction SilentlyContinue) { $procs[[int]$p.ProcessId] = $p }
    $seen = @{}; $n = 0
    foreach ($l in @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -in '0.0.0.0', '::' })) {
        $port = [int]$l.LocalPort
        if ($seen.ContainsKey($port) -or $port -ge 49152) { continue }
        $seen[$port] = $true; $n++
        $pr = if ($procs.ContainsKey([int]$l.OwningProcess)) { $procs[[int]$l.OwningProcess] } else { $null }
        $pn = if ($pr) { $pr.Name } else { "PID $($l.OwningProcess)" }; $exe = if ($pr) { [string]$pr.ExecutablePath } else { '' }
        if ([int]$l.OwningProcess -eq 4) { $exe = '' }
        $reach = Get-Reach $port $exe
        $ev = if (-not $reach) { "No firewall rule lets it in on the active network profile ($($active -join ', ')); the firewall blocks it" } elseif ($reach.Wide) { "Allowed from any address by firewall rule '$($reach.Rule)' (profile $($active -join ', '))" } else { "Allowed only from $($reach.Remote) by firewall rule '$($reach.Rule)'" }
        if ($risky.ContainsKey($port)) {
            $sev = if ($reach -and $reach.Wide -and $port -in 21, 23, 445, 3389, 5900, 5985, 6379, 9200, 27017, 11434, 1234) { 'High' } elseif ($reach -and $reach.Wide) { 'Medium' } else { 'Low' }
            $conf = if (-not $reach) { 60 } elseif ($reach.Wide) { 85 } else { 70 }
            Add-Finding -Category 'ExposedService' -Severity $sev -Indicator "$($risky[$port]) listening on all interfaces (port $port) by $pn" -Evidence $ev -Path $exe `
                -Fix "Stop the service if it is not needed, bind it to 127.0.0.1, or limit the firewall rule to trusted addresses: Set-NetFirewallRule -DisplayName '$(if ($reach) { $reach.Rule } else { '<rule>' })' -RemoteAddress <admin subnet>" -Owasp 'A02' -Check 'Listening ports' -Bump $(if ($reach -and $reach.Wide) { 10 } else { 0 }) -Confidence $conf
        }
        elseif ($exe -match '\\Users\\[^\\]+\\(AppData|Downloads|Desktop)\\|\\Temp\\') {
            Add-Finding -Category 'ExposedService' -Severity $(if ($reach) { 'Medium' } else { 'Low' }) -Indicator "Program in a user folder listens on all interfaces (port $port): $pn" -Evidence $ev -Path $exe -Fix 'Check what the program is; remove it or block it in the firewall.' -Owasp 'A02' -Check 'Listening ports' -Confidence 70
        }
    }
    Pass "$n listening port(s) checked against the firewall ($($rules.Count) inbound allow rule(s) active on $($active -join ', '))"
}
Invoke-Check 'Remote-access services (Spooler, WinRM, Remote Registry, SNMP, Telnet)' {
    $svc = @{}; foreach ($s in @(Get-Service -ErrorAction Stop)) { $svc[$s.Name] = $s }
    $printers = @(Get-CimInstance Win32_Printer -ErrorAction SilentlyContinue | Where-Object { -not $_.Local -or $_.Shared }).Count
    if ($svc['Spooler'] -and $svc['Spooler'].Status -eq 'Running' -and (RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' 'RestrictDriverInstallationToAdministrators') -eq 0) { Add-Finding -Category 'Hardening' -Severity 'High' -Indicator 'Point-and-Print lets non-admins install printer drivers (PrintNightmare)' -Evidence 'RestrictDriverInstallationToAdministrators = 0' -Fix "Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' RestrictDriverInstallationToAdministrators 1" -Owasp 'A02' -Check 'Print Spooler' } else { Pass 'Printer driver installs limited to administrators' }
    if ($svc['RemoteRegistry'] -and $svc['RemoteRegistry'].Status -eq 'Running') { Add-Finding -Category 'Hardening' -Severity 'Low' -Indicator 'Remote Registry service running' -Evidence 'Status = Running' -Fix 'Stop-Service RemoteRegistry; Set-Service RemoteRegistry -StartupType Disabled' -Owasp 'A02' -Check 'Remote Registry' } else { Pass 'Remote Registry stopped' }
    if ($svc['WinRM'] -and $svc['WinRM'].Status -eq 'Running') {
        $basic = RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service' 'auth_basic'
        $unenc = RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowUnencryptedTraffic'
        if ($unenc -eq 1) { Add-Finding -Category 'Hardening' -Severity 'High' -Indicator 'WinRM accepts unencrypted traffic' -Evidence 'AllowUnencryptedTraffic = 1' -Fix 'winrm set winrm/config/service @{AllowUnencrypted="false"}' -Owasp 'A04' -Check 'WinRM' }
        else { Add-Finding -Category 'Hardening' -Severity 'Low' -Indicator 'WinRM (PowerShell remoting) service running' -Evidence "Status = Running$(if ($basic -eq 1) { '; Basic authentication on' })" -Fix 'If remote management is not used: Disable-PSRemoting -Force; Stop-Service WinRM; Set-Service WinRM -StartupType Disabled' -Owasp 'A02' -Check 'WinRM' -Confidence 90 }
    } else { Pass 'WinRM stopped' }
    foreach ($n in 'SNMP', 'TlntSvr', 'SSDPSRV', 'upnphost') {
        if ($svc[$n] -and $svc[$n].Status -eq 'Running' -and $n -in 'SNMP', 'TlntSvr') { Add-Finding -Category 'Hardening' -Severity 'Medium' -Indicator "Legacy network service running: $($svc[$n].DisplayName)" -Evidence 'Status = Running' -Fix "Stop-Service $n; Set-Service $n -StartupType Disabled (or remove the Windows feature)" -Owasp 'A02' -Check 'Legacy services' }
    }
    if ($printers -eq 0 -and $svc['Spooler'] -and $svc['Spooler'].Status -eq 'Running') { Pass 'Print Spooler running (needed for local printing)' }
}
# ---------------------------------------------------------------- logging and authentication events
Invoke-Check 'Logging (audit policy, PowerShell, event logs)' {
    if ($isAdmin) {
        # auditpol /r is a CSV whose column names are translated on non-English Windows, so it is read by position:
        # the GUID column identifies the subcategory and the last column is the numeric setting (0 none, 1 success, 2 failure, 3 both).
        $want = [ordered]@{ '{0CCE922B-69AE-11D9-BED3-505054503030}' = 'Process Creation'; '{0CCE9215-69AE-11D9-BED3-505054503030}' = 'Logon'; '{0CCE9237-69AE-11D9-BED3-505054503030}' = 'Security Group Management'
                            '{0CCE9235-69AE-11D9-BED3-505054503030}' = 'User Account Management'; '{0CCE9216-69AE-11D9-BED3-505054503030}' = 'Logoff'; '{0CCE9227-69AE-11D9-BED3-505054503030}' = 'Other Object Access Events'
                            '{0CCE9230-69AE-11D9-BED3-505054503030}' = 'Authentication Policy Change'; '{0CCE923F-69AE-11D9-BED3-505054503030}' = 'Credential Validation' }
        $got = @{}
        foreach ($line in @(auditpol /get /category:* /r 2>$null)) {
            $g = [regex]::Match([string]$line, '\{[0-9A-Fa-f-]{36}\}')
            if (-not $g.Success) { continue }
            $last = (([string]$line).TrimEnd().Split(',') | Select-Object -Last 1).Trim().Trim('"')
            if ($last -match '^\d$') { $got[$g.Value.ToUpperInvariant()] = [int]$last }
        }
        if (-not $got.Count) { Skip 'Audit policy' 'auditpol returned no readable settings' }
        foreach ($k in $want.Keys) {
            if (-not $got.ContainsKey($k)) { continue }
            if ($got[$k] -eq 0) { Add-Finding -Category 'Logging' -Severity $(if ($want[$k] -in 'Process Creation', 'Logon', 'Credential Validation') { 'Medium' } else { 'Low' }) -Indicator "Audit policy off: $($want[$k])" -Evidence 'auditpol: No Auditing' -Fix "auditpol /set /subcategory:`"$($want[$k])`" /success:enable /failure:enable" -Owasp 'A09' -Check 'Audit policy' }
            else { Pass "Auditing on: $($want[$k])" }
        }
        if ($got.ContainsKey('{0CCE922B-69AE-11D9-BED3-505054503030}') -and $got['{0CCE922B-69AE-11D9-BED3-505054503030}'] -ne 0 -and (RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled') -ne 1) {
            Add-Finding -Category 'Logging' -Severity 'Low' -Indicator 'Process creation events do not record command lines' -Evidence 'ProcessCreationIncludeCmdLine_Enabled not 1' -Fix "New-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Force | Out-Null; Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' ProcessCreationIncludeCmdLine_Enabled 1 -Type DWord" -Owasp 'A09' -Check 'Audit policy'
        }
    } else { Skip 'Audit policy' 'needs administrator rights' }
    if ((RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging') -ne 1) { Add-Finding -Category 'Logging' -Severity 'Medium' -Indicator 'PowerShell script block logging is off' -Evidence 'EnableScriptBlockLogging not 1' -Fix "New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Force | Out-Null; Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' EnableScriptBlockLogging 1 -Type DWord" -Owasp 'A09' -Check 'PowerShell logging' } else { Pass 'PowerShell script block logging on' }
    $sec = try { Get-WinEvent -ListLog Security -ErrorAction Stop } catch { $null }
    if ($sec -and $sec.MaximumSizeInBytes -lt 64MB) { Add-Finding -Category 'Logging' -Severity 'Low' -Indicator "Security log size is small ($([Math]::Round($sec.MaximumSizeInBytes / 1MB)) MB): evidence is overwritten quickly" -Evidence 'Get-WinEvent -ListLog Security' -Fix 'wevtutil sl Security /ms:268435456' -Owasp 'A09' -Check 'Log size' }
    elseif ($sec) { Pass "Security log size $([Math]::Round($sec.MaximumSizeInBytes / 1MB)) MB" } else { Skip 'Log size' 'Security log not readable without administrator rights' }
    try {
        $cleared = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 1102 ; StartTime = (Get-Date).AddDays(-30) } -MaxEvents 10 -ErrorAction Stop)
        if ($cleared.Count) { Add-Finding -Category 'Logging' -Severity 'High' -Indicator "Security log was cleared $($cleared.Count) time(s) in the last 30 days" -Evidence (($cleared | ForEach-Object { $_.TimeCreated.ToString('yyyy-MM-dd HH:mm') }) -join ', ') -Fix 'Find who cleared it (event 1102 shows the account) and why; forward logs to a central collector (EFD Admin Console SIEM).' -Owasp 'A09' -Check 'Log cleared' -Bump 5 }
    } catch { if ("$_" -match 'No events were found|NoMatchingEventsFound') { Pass 'Security log not cleared in 30 days' } else { Skip 'Log cleared' 'Security log not readable without administrator rights' } }
    if (-not (Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue)) { Add-Finding -Category 'Logging' -Severity 'Low' -Indicator 'Sysmon not installed (no detailed process/network logging)' -Evidence 'No Sysmon service' -Fix 'Install Sysinternals Sysmon with a community configuration (e.g. SwiftOnSecurity or Olaf Hartong).' -Owasp 'A09' -Check 'Sysmon' } else { Pass 'Sysmon installed' }
}
Invoke-Check 'Failed logons (last 24 h)' {
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = (Get-Date).AddHours(-24) } -MaxEvents 5000 -ErrorAction Stop)
        $bySrc = $ev | Group-Object { $x = [xml]$_.ToXml(); (($x.Event.EventData.Data | Where-Object { $_.Name -eq 'IpAddress' }).'#text') } | Sort-Object Count -Descending
        foreach ($g in $bySrc | Where-Object { $_.Count -ge 20 } | Select-Object -First 5) {
            Add-Finding -Category 'Authentication' -Severity 'High' -Indicator "Logon-failure burst: $($g.Count) failed logons from $(if ($g.Name -and $g.Name -ne '-') { $g.Name } else { 'local/unknown' }) in 24 h" -Evidence 'Security event 4625' -Fix 'Block the source address, check the targeted accounts, and enable account lockout (net accounts /lockoutthreshold:10).' -Owasp 'A07' -Check 'Brute force' -Bump 5 -Confidence 85
        }
        if (-not @($bySrc | Where-Object { $_.Count -ge 20 }).Count) { Pass "No logon-failure bursts ($($ev.Count) failed logon(s) in 24 h)" }
    } catch { if ("$_" -match 'No events were found|NoMatchingEventsFound') { Pass 'No failed logons in 24 h' } else { Skip 'Brute force' 'Security log not readable without administrator rights' } }
}

# ---------------------------------------------------------------- score, built-in analyst, optional LLM
$sevRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
# Outdated apps from EFD_Software.ps1 count in the score too.
$apps = @()
$swCsv = Join-Path $OutputPath 'Software_Indicators.csv'
if (Test-Path -LiteralPath $swCsv) { $apps = @(Import-Csv -LiteralPath $swCsv | Where-Object { $_.Category -eq 'OutdatedApp' }) }
$weights = @{ Critical = 22; High = 10; Medium = 4; Low = 1; Info = 0 }
$penalty = 0.0
foreach ($f in $findings) { $penalty += $weights[$f.Severity] * [Math]::Max(0.5, [int]$f.Confidence / 100.0) }
foreach ($a in $apps) { $penalty += $weights[$a.Severity] * 0.6 }
$score = [int][Math]::Max(0, [Math]::Round(100 - $penalty))
$grade = if ($score -ge 90) { 'A' } elseif ($score -ge 75) { 'B' } elseif ($score -ge 60) { 'C' } elseif ($score -ge 40) { 'D' } else { 'F' }
$sorted = @($findings | Sort-Object @{ e = { - $_.RiskScore } }, @{ e = { $sevRank[$_.Severity] } })
$csvOut = Join-Path $OutputPath 'Assessment_Indicators.csv'
if ($sorted.Count) { $sorted | Export-Csv -Path $csvOut -NoTypeInformation -Encoding UTF8 }
else { '"TimeUtc","Category","Severity","Confidence","Indicator","Evidence","Path","Action","RiskScore","Owasp","Check"' | Out-File -FilePath $csvOut -Encoding UTF8 }
# Coverage: every check with its result (Pass, Finding, Skipped, Error), so a short list is clearly a clean result and not a silent failure.
$coverage | Export-Csv -Path (Join-Path $OutputPath 'Assessment_Coverage.csv') -NoTypeInformation -Encoding UTF8
$cov = @{}; foreach ($r in 'Pass', 'Finding', 'Skipped', 'Error') { $cov[$r] = @($coverage | Where-Object Result -eq $r).Count }
$counts = @{}; foreach ($s in 'Critical', 'High', 'Medium', 'Low', 'Info') { $counts[$s] = @($findings | Where-Object Severity -eq $s).Count }
$byOwasp = $findings | Where-Object { $_.Owasp } | Group-Object Owasp | Sort-Object Name

# Built-in analyst: a plain-language summary written from the findings (no network, always available).
$top = @($sorted | Where-Object { $_.Severity -ne 'Info' } | Select-Object -First 8)
$area = @{ Patch = 'patching'; Hardening = 'hardening'; ExposedService = 'exposed services'; AccessControl = 'access control'; Authentication = 'authentication'; Logging = 'logging' }
$weak = @($findings | Where-Object { $_.Severity -in 'Critical', 'High' } | Group-Object Category | Sort-Object Count -Descending | ForEach-Object { $area[$_.Name] } | Where-Object { $_ })
$analyst = New-Object System.Collections.Generic.List[string]
$analyst.Add("Security score $score/100 (grade $grade). $($counts.Critical) critical, $($counts.High) high, $($counts.Medium) medium and $($counts.Low) low finding(s)$(if ($apps.Count) { ", plus $($apps.Count) outdated application(s)" }).")
if ($weak.Count) { $analyst.Add("The weakest areas are $(($weak | Select-Object -Unique) -join ', '). Fix those first: they are the ones attackers use to get in or to spread.") }
elseif ($findings.Count) { $analyst.Add('No critical or high weaknesses were found; the remaining items are hardening improvements.') }
else { $analyst.Add('No weaknesses were found by the checks EFD runs. Keep updates and signatures current and re-run the assessment monthly.') }
if ($top.Count) { $analyst.Add('Do these first (highest risk first):'); $i = 1; foreach ($t in $top) { $analyst.Add("  $i. [$($t.Severity), risk $($t.RiskScore)] $($t.Indicator). Fix: $($t.Action)"); $i++ } }
if ($apps.Count) { $analyst.Add("Update the outdated applications listed in Software_Indicators.csv (EFD Dashboard > App Updates can update them with winget).") }

$llmText = ''
if ($LlmProvider -ne 'none') {
    Invoke-Check "AI analyst summary ($LlmProvider)" {
        $redact = -not $NoRedact
        function Clean([string]$t) {
            if (-not $redact -or -not $t) { return $t }
            $t = $t -replace [regex]::Escape($env:COMPUTERNAME), '<host>'
            $t = $t -replace '(?i)\\Users\\[^\\]+', '\Users\<user>'
            $t = $t -replace '\b(?:\d{1,3}\.){3}\d{1,3}\b', '<ip>'
            $t = $t -replace '[\w.+-]+@[\w-]+\.[\w.-]+', '<email>'
            return $t
        }
        $items = @($sorted | Where-Object { $_.Severity -ne 'Info' } | Select-Object -First 40 | ForEach-Object {
            [ordered]@{ severity = $_.Severity; risk = $_.RiskScore; owasp = $_.Owasp; category = $_.Category; finding = (Clean $_.Indicator); evidence = (Clean $_.Evidence); fix = (Clean $_.Action) } })
        $osName = (Get-CimInstance Win32_OperatingSystem).Caption
        $payload = [ordered]@{ os = $osName; score = $score; grade = $grade; outdatedApps = $apps.Count; findings = $items } | ConvertTo-Json -Depth 5
        $prompt = "You are a defensive security analyst. Below is a local vulnerability assessment of one Windows computer (JSON). " +
                  "Write a short report for the IT administrator: 1) a two-sentence risk summary, 2) the five most important fixes in priority order with the reason for each, " +
                  "3) quick wins that take under five minutes. Only recommend defensive configuration changes and updates; do not describe how to exploit anything. Plain text, no markdown tables.`n`n$payload"
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        switch ($LlmProvider) {
            'ollama' {
                $ep = if ($LlmEndpoint) { $LlmEndpoint.TrimEnd('/') } else { 'http://localhost:11434' }
                $m = if ($LlmModel) { $LlmModel } else { 'llama3.1' }
                $body = @{ model = $m; stream = $false; messages = @(@{ role = 'user'; content = $prompt }) } | ConvertTo-Json -Depth 5
                $r = Invoke-RestMethod -Uri "$ep/api/chat" -Method Post -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($body)) -TimeoutSec 300
                $script:llmText = "AI analyst (local Ollama, model $m):`r`n" + [string]$r.message.content
            }
            'openai-compatible' {
                $ep = if ($LlmEndpoint) { $LlmEndpoint.TrimEnd('/') } else { 'http://localhost:1234' }
                $m = if ($LlmModel) { $LlmModel } else { 'local-model' }
                $body = @{ model = $m; messages = @(@{ role = 'user'; content = $prompt }); temperature = 0.2 } | ConvertTo-Json -Depth 5
                $r = Invoke-RestMethod -Uri "$ep/v1/chat/completions" -Method Post -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($body)) -TimeoutSec 300
                $script:llmText = "AI analyst (local model $m):`r`n" + [string]$r.choices[0].message.content
            }
            'claude' {
                $key = if ($LlmApiKey) { $LlmApiKey } else { $env:EFD_LLM_KEY }
                if (-not $key) { throw 'No Claude API key (Settings > AI analyst, or EFD_LLM_KEY).' }
                $m = if ($LlmModel) { $LlmModel } else { 'claude-opus-5-5' }
                $ep = if ($LlmEndpoint) { $LlmEndpoint.TrimEnd('/') } else { 'https://api.anthropic.com' }
                # Server-side fallback: a refused request is re-served by the recommended model in the same call.
                $body = [ordered]@{ model = $m; max_tokens = 4000; fallbacks = 'default'; messages = @(@{ role = 'user'; content = $prompt }) } | ConvertTo-Json -Depth 5
                $h = @{ 'x-api-key' = $key; 'anthropic-version' = '2026-10-21'; 'anthropic-beta' = 'server-side-fallback-2026-07-01' }
                $r = Invoke-RestMethod -Uri "$ep/v1/messages" -Method Post -Headers $h -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($body)) -TimeoutSec 300
                if ($r.stop_reason -eq 'refusal') { throw 'Claude declined this request (refusal).' }
                $text = (@($r.content | Where-Object { $_.type -eq 'text' } | ForEach-Object { $_.text }) -join "`r`n")
                $script:llmText = "AI analyst (Claude, model $($r.model); findings $(if ($redact) { 'redacted' } else { 'not redacted' })):`r`n" + $text
            }
        }
        if ($script:llmText) { $script:llmText | Out-File (Join-Path $OutputPath 'Assessment_AI_Summary.txt') -Encoding UTF8 }
    }
}

@{ score = $score; grade = $grade; critical = $counts.Critical; high = $counts.High; medium = $counts.Medium; low = $counts.Low; outdatedApps = $apps.Count
   passed = @($passed); checksPassed = $cov.Pass; checksFailed = $cov.Finding; checksSkipped = $cov.Skipped; checksError = $cov.Error; collected = (Get-Date).ToUniversalTime().ToString('o'); llm = $(if ($llmText) { $LlmProvider } else { '' }) } |
    ConvertTo-Json -Depth 3 | Out-File (Join-Path $OutputPath 'Assessment_Score.json') -Encoding UTF8
$verdict = if ($counts.Critical) { 'CRITICAL - severe weaknesses: fix today' } elseif ($counts.High) { 'HIGH - important weaknesses to fix this week' }
           elseif ($counts.Medium) { 'MEDIUM - hardening needed' } elseif ($counts.Low) { 'LOW - minor improvements' } else { 'NONE - no weaknesses found' }
@(
    'EFD - Endpoint Forensics & Detection: vulnerability assessment'
    '==============================================================='
    "Host        : $env:COMPUTERNAME"
    "Collected   : $((Get-Date).ToUniversalTime().ToString('o')) UTC"
    "Score       : $score/100 (grade $grade)"
    "Verdict     : $verdict"
    'Scope       : this computer only, read-only (no exploitation, no network scanning)'
    "Checks      : $($cov.Pass) passed, $($cov.Finding) found a weakness, $($cov.Skipped) skipped, $($cov.Error) could not run (see Assessment_Coverage.csv); administrator $isAdmin"
    ''
    'Findings by severity'
    ($counts.GetEnumerator() | Sort-Object { $sevRank[$_.Key] } | ForEach-Object { '  {0,-9} {1}' -f $_.Key, $_.Value })
    "  Outdated apps $($apps.Count)"
    ''
    'OWASP Top 10:2025'
    ($byOwasp | ForEach-Object { '  {0}  {1}' -f $_.Name, $_.Count })
    ''
    'AI analyst (built-in, offline)'
    ($analyst | ForEach-Object { "  $_" })
    ''
    $(if ($llmText) { $llmText; '' })
    "Passed checks ($($passed.Count))"
    ($passed | ForEach-Object { "  OK  $_" })
    ''
    "Skipped or failed checks ($($cov.Skipped + $cov.Error))"
    ($coverage | Where-Object { $_.Result -in 'Skipped', 'Error' } | ForEach-Object { "  $($_.Result.ToUpper().PadRight(7)) $($_.Check): $($_.Detail)" })
) | ForEach-Object { $_ } | Out-File (Join-Path $OutputPath 'Assessment_Summary.txt') -Encoding UTF8
$color = if ($counts.Critical -or $counts.High) { 'Red' } elseif ($counts.Medium) { 'Yellow' } else { 'Green' }
Write-Host "[!] Assessment score $score/100 (grade $grade): $verdict" -ForegroundColor $color
Write-Host "    $($findings.Count) finding(s). See Assessment_Summary.txt" -ForegroundColor $color

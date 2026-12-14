<#
.SYNOPSIS
    EFD - Endpoint Forensics & Detection: malware scan (viruses, trojans, spyware, ransomware, new threats).
.DESCRIPTION
    Combines engines that stay current instead of re-implementing an antivirus:

      1. Suspicious-file heuristics over high-risk folders and running process images:
         double extensions, right-to-left-override names, unsigned or tampered signatures
         in user-writable folders, implausible timestamps, hidden executables, recent drops.
      2. Known-bad hash list (-HashListFile) and optional VirusTotal hash lookups
         (-VirusTotalApiKey). Only SHA-256 hashes are sent to VirusTotal, never files.
      3. YARA rules (-YaraRules, default .\rules) when yara64.exe / yara.exe is in -ToolsPath.
      4. Microsoft Defender: signature update, quick/full/custom scan, then every detection
         with threat name, category (Trojan, Spyware, Ransom...), severity and file path.

    Steps 1-3 are read-only and run first, so evidence is recorded before Defender acts.
    Step 4 lets Defender apply its configured actions (it may quarantine files it detects).
    Use -ScanType None to skip it on a host where nothing may change.

    Outputs (prefixed Malware_, same columns as EFD.ps1's Darkweb_ files):
      Malware_Indicators.csv, Malware_Quarantine_Candidates.csv, Malware_Summary.txt,
      Malware_FileInventory.csv (every file examined, with SHA-256 and signature status)
.PARAMETER OutputRoot
    Folder under which a timestamped EFD_Scan_<HOST>_<timestamp> folder is created.
.PARAMETER OutputPath
    Write directly into this existing folder instead (used by WE_IR.ps1).
.PARAMETER ScanType
    Defender scan: Quick (default), Full, Custom (uses -ScanPath) or None.
.PARAMETER ScanPath
    Extra folders to examine. With -ScanType Custom they are also what Defender scans.
.PARAMETER SkipSignatureUpdate
    Do not update Defender signatures before scanning (offline hosts).
.PARAMETER ToolsPath
    Folder containing yara64.exe or yara.exe. Defaults to .\Tools next to this script.
.PARAMETER YaraRules
    Folder of .yar / .yara rule files (searched recursively). Defaults to .\rules.
.PARAMETER HashListFile
    Text/CSV file of known-bad SHA-256 hashes (every 64-hex-character string is used).
.PARAMETER VirusTotalApiKey
    VirusTotal API key for hash lookups. Also read from the EFD_VT_API_KEY environment variable.
.PARAMETER VirusTotalMax
    Maximum VirusTotal lookups per run. Default 20.
.PARAMETER VirusTotalDelaySec
    Seconds between lookups (the free API allows 4 per minute). Default 16.
.PARAMETER MaxFileMB
    Files larger than this are listed but not hashed. Default 100.
.PARAMETER MaxFiles
    Stop collecting candidate files after this many. Default 20000.
.PARAMETER RecentDays
    Executables created within this many days in user-writable folders are flagged. Default 7.
.EXAMPLE
    .\EFD_Scan.ps1
.EXAMPLE
    .\EFD_Scan.ps1 -ScanType Full -HashListFile .\iocs\bad_hashes.txt -VirusTotalApiKey $key
.EXAMPLE
    .\EFD_Scan.ps1 -ScanType None      # read-only: heuristics, hashes and YARA only
#>
[CmdletBinding()]
param(
    [string]$OutputRoot,
    [string]$OutputPath,
    [ValidateSet('Quick', 'Full', 'Custom', 'None')]
    [string]$ScanType = 'Quick',
    [string[]]$ScanPath = @(),
    [switch]$SkipSignatureUpdate,
    [string]$ToolsPath,
    [string]$YaraRules,
    [string]$HashListFile,
    [string]$VirusTotalApiKey = $env:EFD_VT_API_KEY,
    [ValidateRange(0, 10000)]
    [int]$VirusTotalMax = 20,
    [ValidateRange(0, 600)]
    [int]$VirusTotalDelaySec = 16,
    [ValidateRange(1, 4096)]
    [int]$MaxFileMB = 100,
    [ValidateRange(100, 1000000)]
    [int]$MaxFiles = 20000,
    [ValidateRange(1, 365)]
    [int]$RecentDays = 7
)

# Folder of this script. Not used in param() defaults: Windows PowerShell 5.1 leaves $PSScriptRoot empty
# there when an advanced script is started with "powershell.exe -File" (as the EFD Agent and Dashboard do).
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot }
             elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path }
             elseif ($env:ProgramFiles -and (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'EFD\scripts'))) { Join-Path $env:ProgramFiles 'EFD\scripts' }
             else { (Get-Location).ProviderPath }
if (-not $OutputRoot) { $OutputRoot = Join-Path $scriptDir 'IR_Collection' }
if (-not $ToolsPath)  { $ToolsPath  = Join-Path $scriptDir 'Tools' }
if (-not $YaraRules)  { $YaraRules  = Join-Path $scriptDir 'rules' }

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$standalone = -not $OutputPath
if ($standalone) {
    $timestamp  = Get-Date -Format 'yyyyMMdd_HHmmss'
    $OutputPath = Join-Path $OutputRoot "EFD_Scan_$($env:COMPUTERNAME)_$timestamp"
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$errorLog = Join-Path $OutputPath 'Malware_Errors.txt'
$scanStart = Get-Date

Write-Host "[*] EFD malware scan. Output: $OutputPath" -ForegroundColor Green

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

$sevRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }

# ---------------------------------------------------------------- candidate files

$execExt      = '\.(exe|dll|scr|com|pif|cpl|sys|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|lnk|msi|jar|iso|img)$'
$peExt        = '\.(exe|dll|scr|com|cpl|sys)$'
$userWritable = '\\Users\\|\\ProgramData\\|\\Windows\\Temp\\|\\\$Recycle\.Bin\\|\\PerfLogs\\'
$doubleExt    = '\.(pdf|docx?|xlsx?|pptx?|rtf|txt|csv|jpe?g|png|gif|mp3|mp4|zip|rar|7z)\s*\.(exe|scr|com|pif|cpl|bat|cmd|vbs|js|jse|wsf|hta|lnk)$'
$rtlo         = [string][char]0x202E

$roots = New-Object System.Collections.Generic.List[object]
function Add-Root { param([string]$Path, [int]$Depth) if ($Path -and (Test-Path -LiteralPath $Path)) { $script:roots.Add([PSCustomObject]@{ Path = $Path; Depth = $Depth }) } }

# The Dashboard passes several drives or folders as one value separated by '|' (powershell -File cannot bind an array).
$ScanPath = @($ScanPath | ForEach-Object { "$_" -split '\|' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$folderOnly = $ScanPath.Count -gt 0
if ($folderOnly) {
    # Folder/drive scan: examine ONLY the given roots. No default user/system folders, no running-process sweep.
    Write-Host "    [*] Scope: only the chosen folder(s)/drive(s): $($ScanPath -join ', ')" -ForegroundColor Cyan
    Write-Host '    [*] Default system folders and running process images are NOT included in this scan.' -ForegroundColor Cyan
    foreach ($p in $ScanPath) {
        if ($p -match '^[A-Za-z]:\\?$') { $p = $p.Substring(0, 2) + '\'; Write-Host "    [*] Whole-drive scan: $p" -ForegroundColor Cyan }
        if (-not (Test-Path -LiteralPath $p)) { Write-Host "    [!] Not found: $p" -ForegroundColor Yellow; "[$(Get-Date -Format o)] ScanPath not found: $p" | Out-File $errorLog -Append -Encoding UTF8 }
        Add-Root $p 64
    }
} else {
    Write-Host '    [*] Scope: default system and user folders plus running process images' -ForegroundColor Cyan
    $userProfiles = @(Get-ChildItem -Path (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin 'All Users', 'Default User' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) })
    foreach ($u in $userProfiles) {
        Add-Root (Join-Path $u.FullName 'AppData\Local\Temp') 6
        Add-Root (Join-Path $u.FullName 'AppData\Roaming') 4
        Add-Root (Join-Path $u.FullName 'AppData\Local') 3
        Add-Root (Join-Path $u.FullName 'Downloads') 4
        Add-Root (Join-Path $u.FullName 'Desktop') 3
        Add-Root (Join-Path $u.FullName 'Documents') 2
    }
    Add-Root (Join-Path $env:SystemRoot 'Temp') 6
    Add-Root $env:ProgramData 3
    if ($env:ProgramData) { Add-Root (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup') 1 }
    Add-Root (Join-Path $env:SystemDrive 'PerfLogs') 3
}
# Defender follows the scope: a folder scan runs a Defender custom scan on that folder unless Full (or None) was chosen.
if ($folderOnly -and $ScanType -eq 'Quick') { $ScanType = 'Custom'; Write-Host '    [*] Defender: custom scan of the chosen folder(s) instead of a quick scan' -ForegroundColor Cyan }

$files = @{}   # path -> FileInfo
Invoke-Check "Collecting candidate files from $($roots.Count) folders/drives (limit $MaxFiles)" {
    $script:nextReport = 5000
    foreach ($r in $roots) {
        if ($files.Count -ge $MaxFiles) { break }
        Write-Host "    [*] Enumerating $($r.Path)" -ForegroundColor DarkCyan
        Get-ChildItem -LiteralPath $r.Path -Recurse -Depth $r.Depth -Force -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match $execExt -or $_.Name.Contains($rtlo) } |
            ForEach-Object {
                if ($files.Count -lt $MaxFiles) { $files[$_.FullName] = $_ }
                if ($files.Count -ge $script:nextReport) { Write-Host "    [.] $($files.Count) candidate files so far ($($r.Path))"; $script:nextReport += 5000 }
            }
    }
    Write-Host "    [+] $($files.Count) candidate files" -ForegroundColor Green
    if ($files.Count -ge $MaxFiles) {
        Add-Finding -Category 'Coverage' -Severity 'Info' -Indicator "File limit reached ($MaxFiles)" -Evidence 'Some files were not examined' -Action 'Re-run with a larger -MaxFiles or a narrower -ScanPath'
    }
}

$processes = @()
Invoke-Check 'Running process images' {
    if ($folderOnly) { Write-Host '    [-] Folder scan: running process images skipped (outside the chosen scope)' -ForegroundColor Yellow; return }
    $script:processes = @(Get-CimInstance Win32_Process | Select-Object ProcessId, Name, ExecutablePath, CommandLine)
    foreach ($p in $script:processes) {
        if ($p.ExecutablePath -and -not $files.ContainsKey($p.ExecutablePath) -and (Test-Path -LiteralPath $p.ExecutablePath)) {
            $files[$p.ExecutablePath] = Get-Item -LiteralPath $p.ExecutablePath -Force
        }
    }
}
$procByPath = @{}
foreach ($p in $processes) { if ($p.ExecutablePath) { $procByPath[$p.ExecutablePath.ToLowerInvariant()] = $p } }

# ---------------------------------------------------------------- 1. inventory and heuristics

$inventory = New-Object System.Collections.Generic.List[object]
$flagged   = @{}   # path -> $true, files worth a VirusTotal lookup
Invoke-Check "Hashing, signature checks and heuristics ($($files.Count) files)" {
    $now = Get-Date
    $done = 0; $total = $files.Count
    foreach ($f in @($files.Values)) {
        $done++
        if ($total -ge 2000 -and $done % 2000 -eq 0) { Write-Host ("    [.] {0} of {1} files examined ({2:N0}%)" -f $done, $total, (100 * $done / $total)) }
        $path = $f.FullName
        $hash = $null
        if ($f.Length -le $MaxFileMB * 1MB) {
            try { $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
        }
        $sigStatus = ''; $signer = ''
        if ($f.Name -match $peExt -or $f.Name -match '\.(ps1|psm1|vbs|js|msi)$') {
            try {
                $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
                $sigStatus = [string]$sig.Status
                if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject }
            } catch { $sigStatus = 'Error' }
        }
        $proc = $procByPath[$path.ToLowerInvariant()]
        $pidValue = if ($proc) { $proc.ProcessId } else { $null }
        $inventory.Add([PSCustomObject]@{
            Path = $path; SizeBytes = $f.Length; SHA256 = $hash; Signature = $sigStatus; Signer = $signer
            CreationTimeUtc = $f.CreationTimeUtc.ToString('o'); LastWriteTimeUtc = $f.LastWriteTimeUtc.ToString('o')
            Attributes = [string]$f.Attributes; RunningPid = $pidValue
        })

        $inUserArea = $path -match $userWritable
        $ev = "SHA256=$hash; Signature=$sigStatus; Signer=$signer; Created=$($f.CreationTimeUtc.ToString('o'))"

        if ($f.Name -match $doubleExt) {
            Add-Finding -Category 'Heuristic' -Severity 'High' -Indicator "Double extension: $($f.Name)" -Evidence $ev -Path $path -ProcessId $pidValue -Action 'Classic trojan lure: preserve and analyze'
            Add-QuarantineCandidate -Type File -Value $path -Detail "SHA256=$hash" -Severity 'High' -Reason 'Double extension'
            $flagged[$path] = $true
        }
        if ($f.Name.Contains($rtlo)) {
            Add-Finding -Category 'Heuristic' -Severity 'High' -Indicator 'Right-to-left override character in file name' -Evidence $ev -Path $path -ProcessId $pidValue -Action 'Name is disguised to hide the real extension'
            Add-QuarantineCandidate -Type File -Value $path -Detail "SHA256=$hash" -Severity 'High' -Reason 'RTLO file name'
            $flagged[$path] = $true
        }
        if ($sigStatus -in 'HashMismatch', 'NotTrusted') {
            Add-Finding -Category 'Heuristic' -Severity 'High' -Indicator "Tampered or untrusted signature ($sigStatus): $($f.Name)" -Evidence $ev -Path $path -ProcessId $pidValue -Action 'Binary modified after signing or signed with an untrusted certificate'
            Add-QuarantineCandidate -Type File -Value $path -Detail "SHA256=$hash" -Severity 'High' -Reason "Signature $sigStatus"
            $flagged[$path] = $true
        } elseif ($inUserArea -and $f.Name -match $peExt -and $sigStatus -eq 'NotSigned') {
            $sev = if ($proc) { 'High' } else { 'Medium' }
            $what = if ($proc) { 'Running unsigned executable' } else { 'Unsigned executable' }
            Add-Finding -Category 'Heuristic' -Severity $sev -Indicator "${what} in user-writable folder: $($f.Name)" -Evidence $ev -Path $path -ProcessId $pidValue -Action 'Check reputation (hash list / VirusTotal) and origin (Zone.Identifier)'
            if ($proc) { Add-QuarantineCandidate -Type Process -Value "$($proc.ProcessId)" -Detail $proc.Name -Severity $sev -Reason $what }
            $flagged[$path] = $true
        }
        if ($inUserArea -and $f.Name -match $peExt -and ($f.Attributes -band [IO.FileAttributes]::Hidden) -and ($f.Attributes -band [IO.FileAttributes]::System)) {
            Add-Finding -Category 'Heuristic' -Severity 'Medium' -Indicator "Hidden+System executable: $($f.Name)" -Evidence $ev -Path $path -ProcessId $pidValue -Action 'Malware often hides itself with these attributes'
            $flagged[$path] = $true
        }
        if ($f.LastWriteTime -gt $now.AddDays(1) -or $f.LastWriteTime.Year -lt 2000 -or $f.CreationTime -gt $now.AddDays(1)) {
            Add-Finding -Category 'Heuristic' -Severity 'Medium' -Indicator "Implausible timestamp: $($f.Name)" -Evidence $ev -Path $path -ProcessId $pidValue -Action 'Possible timestomping: compare with $MFT ($STANDARD_INFORMATION vs $FILE_NAME)'
            $flagged[$path] = $true
        } elseif ($inUserArea -and $f.Name -match $peExt -and $f.CreationTime.Ticks % 10000000 -eq 0 -and $f.LastWriteTime.Ticks % 10000000 -eq 0 -and $f.CreationTime -eq $f.LastWriteTime) {
            Add-Finding -Category 'Heuristic' -Severity 'Low' -Indicator "Whole-second identical timestamps: $($f.Name)" -Evidence $ev -Path $path -ProcessId $pidValue -Action 'Often set by timestomping tools: verify against $MFT'
        }
        if ($inUserArea -and $f.Name -match $peExt -and $f.CreationTime -gt $now.AddDays(-$RecentDays) -and $sigStatus -ne 'Valid') {
            Add-Finding -Category 'Heuristic' -Severity 'Low' -Indicator "Recently dropped executable: $($f.Name)" -Evidence $ev -Path $path -ProcessId $pidValue -Action 'Correlate with downloads, email attachments and process start times'
        }
    }
    $inventory | Export-Csv -Path (Join-Path $OutputPath 'Malware_FileInventory.csv') -NoTypeInformation -Encoding UTF8
}

# ---------------------------------------------------------------- 2. hash reputation

Invoke-Check 'Known-bad hash list' {
    if (-not $HashListFile) { Write-Host '    [-] No -HashListFile given; skipped' -ForegroundColor Yellow; return }
    $text = Get-Content -LiteralPath $HashListFile -Raw -ErrorAction Stop
    $bad = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($m in [regex]::Matches($text, '\b[0-9a-fA-F]{64}\b')) { [void]$bad.Add($m.Value) }
    Write-Host "    [+] $($bad.Count) hashes loaded" -ForegroundColor Green
    foreach ($i in $inventory | Where-Object { $_.SHA256 -and $bad.Contains($_.SHA256) }) {
        Add-Finding -Category 'Hash' -Severity 'Critical' -Indicator "Known-bad hash: $(Split-Path $i.Path -Leaf)" -Evidence "SHA256=$($i.SHA256)" -Path $i.Path -ProcessId $i.RunningPid -Action 'Known malware: capture memory if running, then contain'
        Add-QuarantineCandidate -Type File -Value $i.Path -Detail "SHA256=$($i.SHA256)" -Severity 'Critical' -Reason 'Known-bad hash'
        if ($i.RunningPid) { Add-QuarantineCandidate -Type Process -Value "$($i.RunningPid)" -Detail $i.Path -Severity 'Critical' -Reason 'Known-bad hash' }
    }
}

Invoke-Check 'VirusTotal hash lookups' {
    if (-not $VirusTotalApiKey) { Write-Host '    [-] No VirusTotal API key; skipped' -ForegroundColor Yellow; return }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    # Look up flagged files first, then other unsigned running images. Hashes only; no file content leaves the host.
    $queue = @($inventory | Where-Object { $_.SHA256 -and $flagged.ContainsKey($_.Path) }) +
             @($inventory | Where-Object { $_.SHA256 -and $_.RunningPid -and $_.Signature -ne 'Valid' -and -not $flagged.ContainsKey($_.Path) })
    $queue = @($queue | Sort-Object SHA256 -Unique | Select-Object -First $VirusTotalMax)
    $n = 0
    foreach ($i in $queue) {
        if ($n -gt 0 -and $VirusTotalDelaySec) { Start-Sleep -Seconds $VirusTotalDelaySec }
        $n++
        try {
            $r = Invoke-RestMethod -Uri "https://www.virustotal.com/api/v3/files/$($i.SHA256)" -Headers @{ 'x-apikey' = $VirusTotalApiKey } -TimeoutSec 60 -ErrorAction Stop
            $stats = $r.data.attributes.last_analysis_stats
            $mal = [int]$stats.malicious; $sus = [int]$stats.suspicious
            $label = ''
            if ($r.data.attributes.PSObject.Properties['popular_threat_classification'] -and $r.data.attributes.popular_threat_classification.PSObject.Properties['suggested_threat_label']) {
                $label = $r.data.attributes.popular_threat_classification.suggested_threat_label
            }
            $ev = "malicious=$mal suspicious=$sus label=$label SHA256=$($i.SHA256)"
            if ($mal -ge 5) {
                Add-Finding -Category 'VirusTotal' -Severity 'Critical' -Indicator "VirusTotal: $mal engines detect $(Split-Path $i.Path -Leaf)" -Evidence $ev -Path $i.Path -ProcessId $i.RunningPid -Action 'Confirmed malware: contain'
                Add-QuarantineCandidate -Type File -Value $i.Path -Detail $ev -Severity 'Critical' -Reason 'VirusTotal detections'
                if ($i.RunningPid) { Add-QuarantineCandidate -Type Process -Value "$($i.RunningPid)" -Detail $i.Path -Severity 'Critical' -Reason 'VirusTotal detections' }
            } elseif ($mal -gt 0 -or $sus -gt 0) {
                Add-Finding -Category 'VirusTotal' -Severity 'High' -Indicator "VirusTotal: $mal malicious / $sus suspicious for $(Split-Path $i.Path -Leaf)" -Evidence $ev -Path $i.Path -ProcessId $i.RunningPid -Action 'Low detection count: review engines and behavior'
                Add-QuarantineCandidate -Type File -Value $i.Path -Detail $ev -Severity 'High' -Reason 'VirusTotal detections'
            } else {
                Add-Finding -Category 'VirusTotal' -Severity 'Info' -Indicator "VirusTotal: no detections for $(Split-Path $i.Path -Leaf)" -Evidence $ev -Path $i.Path -Action 'Zero detections does not prove the file is safe'
            }
        } catch {
            $code = $null
            if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
            if ($code -eq 404) {
                Add-Finding -Category 'VirusTotal' -Severity 'Medium' -Indicator "Unknown to VirusTotal: $(Split-Path $i.Path -Leaf)" -Evidence "SHA256=$($i.SHA256)" -Path $i.Path -ProcessId $i.RunningPid -Action 'Never-seen file plus other flags suggests new or targeted malware: analyze in a sandbox'
            } else {
                "[$(Get-Date -Format o)] VirusTotal lookup $($i.SHA256): $_" | Out-File $errorLog -Append -Encoding UTF8
                if ($code -in 401, 403, 429) { Write-Host "    [!] VirusTotal returned $code; stopping lookups" -ForegroundColor Yellow; break }
            }
        }
    }
    Write-Host "    [+] $n VirusTotal lookup(s)" -ForegroundColor Green
}

# ---------------------------------------------------------------- 3. YARA

Invoke-Check 'YARA rules' {
    $yara = @('yara64.exe', 'yara.exe') | ForEach-Object { Join-Path $ToolsPath $_ } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $yara) { Write-Host "    [-] yara64.exe not found in $ToolsPath; skipped" -ForegroundColor Yellow; return }
    if (-not (Test-Path -LiteralPath $YaraRules)) { Write-Host "    [-] Rules folder $YaraRules not found; skipped" -ForegroundColor Yellow; return }
    # -Include is ignored with -LiteralPath on Windows PowerShell 5.1, so filter by extension explicitly.
    $ruleFiles = @(Get-ChildItem -LiteralPath $YaraRules -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.yar', '.yara' } | ForEach-Object { $_.FullName })
    if (-not $ruleFiles.Count) { Write-Host "    [-] No .yar files in $YaraRules; skipped" -ForegroundColor Yellow; return }
    $list = Join-Path ([IO.Path]::GetTempPath()) ("EFD_yara_" + [guid]::NewGuid().ToString('N') + '.txt')
    try {
        $files.Keys | Out-File -FilePath $list -Encoding ASCII
        # --scan-list: the target is a file listing paths (YARA 4.1+). -w: no warnings.
        $out = & $yara -w --scan-list @ruleFiles $list 2>&1
        foreach ($line in $out) {
            $s = [string]$line
            if ($line -is [System.Management.Automation.ErrorRecord] -or $s -notmatch '^(\S+) (.+)$') {
                if ($s) { "[$(Get-Date -Format o)] yara: $s" | Out-File $errorLog -Append -Encoding UTF8 }
                continue
            }
            $rule = $Matches[1]; $path = $Matches[2]
            $proc = $procByPath[$path.ToLowerInvariant()]
            $pidValue = if ($proc) { $proc.ProcessId } else { $null }
            $sev = if ($rule -match '(?i)test|info') { 'Low' } else { 'High' }
            Add-Finding -Category 'YARA' -Severity $sev -Indicator "YARA rule $rule" -Evidence "Rules: $YaraRules" -Path $path -ProcessId $pidValue -Action 'Review the rule and the file; preserve a copy'
            if ($sev -eq 'High') { Add-QuarantineCandidate -Type File -Value $path -Detail "YARA $rule" -Severity 'High' -Reason "YARA rule $rule" }
        }
        Write-Host "    [+] $($ruleFiles.Count) rule file(s) run against $($files.Count) files" -ForegroundColor Green
    } finally {
        Remove-Item -LiteralPath $list -Force -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------------- 4. Microsoft Defender

$defenderCategories = @{
    1 = 'Adware'; 2 = 'Spyware'; 3 = 'PasswordStealer'; 4 = 'TrojanDownloader'; 5 = 'Worm'; 6 = 'Backdoor'
    7 = 'RemoteAccessTrojan'; 8 = 'Trojan'; 9 = 'EmailFlooder'; 10 = 'Keylogger'; 11 = 'Dialer'; 12 = 'MonitoringSoftware'
    13 = 'BrowserModifier'; 19 = 'JokeProgram'; 21 = 'SoftwareBundler'; 23 = 'SettingsModifier'; 25 = 'RemoteControlSoftware'
    27 = 'PotentiallyUnwantedSoftware'; 30 = 'Exploit'; 32 = 'MalwareCreationTool'; 34 = 'Tool'; 36 = 'TrojanDenialOfService'
    37 = 'TrojanDropper'; 38 = 'TrojanMassMailer'; 39 = 'TrojanMonitoringSoftware'; 40 = 'TrojanProxyServer'; 42 = 'Virus'
    44 = 'Unknown'; 46 = 'Behavior'; 47 = 'Vulnerability'; 48 = 'Policy'; 50 = 'Ransomware'; 51 = 'ASRRule'
}
$defenderSeverity = @{ 1 = 'Low'; 2 = 'Medium'; 4 = 'High'; 5 = 'Critical' }

Invoke-Check 'Microsoft Defender health' {
    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) {
        Add-Finding -Category 'Defender' -Severity 'Medium' -Indicator 'Defender cmdlets not available' -Evidence 'Third-party AV or Defender removed' -Action 'Run the installed AV product scan manually'
        return
    }
    $st = Get-MpComputerStatus -ErrorAction Stop
    if (-not $st.AntivirusEnabled -or -not $st.RealTimeProtectionEnabled) {
        Add-Finding -Category 'Defender' -Severity 'High' -Indicator 'Defender antivirus or real-time protection is off' -Evidence "AntivirusEnabled=$($st.AntivirusEnabled); RealTimeProtectionEnabled=$($st.RealTimeProtectionEnabled)" -Action 'Malware commonly disables Defender: check DefenderExclusions and event ID 5001'
    }
    if ($st.PSObject.Properties['IsTamperProtected'] -and -not $st.IsTamperProtected) {
        Add-Finding -Category 'Defender' -Severity 'Low' -Indicator 'Tamper protection is off' -Evidence '' -Action 'Enable tamper protection after the investigation'
    }
    if ($st.AntivirusSignatureAge -gt 7) {
        Add-Finding -Category 'Defender' -Severity 'Medium' -Indicator "Defender signatures are $($st.AntivirusSignatureAge) days old" -Evidence "Version $($st.AntivirusSignatureVersion)" -Action 'Update signatures (remove -SkipSignatureUpdate) so new threats are detected'
    }
    $pref = Get-MpPreference -ErrorAction SilentlyContinue
    if ($pref) {
        foreach ($prop in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension') {
            foreach ($x in @($pref.$prop) | Where-Object { $_ }) {
                $sev = if ($x -match $userWritable -or $x -match '^\.?(exe|dll|ps1|bat)$' -or $x -match '^[A-Z]:\\?$') { 'High' } else { 'Low' }
                Add-Finding -Category 'Defender' -Severity $sev -Indicator "Defender exclusion ($prop): $x" -Evidence '' -Path $x -Action 'Attackers add exclusions to hide malware: confirm who added it'
            }
        }
    }
}

Invoke-Check "Microsoft Defender scan ($ScanType)" {
    if ($ScanType -eq 'None') { Write-Host '    [-] -ScanType None; Defender scan skipped' -ForegroundColor Yellow; return }
    if (-not (Get-Command Start-MpScan -ErrorAction SilentlyContinue)) { Write-Host '    [-] Start-MpScan not available; skipped' -ForegroundColor Yellow; return }
    if (-not $SkipSignatureUpdate) {
        Write-Host '    [*] Updating Defender signatures...' -ForegroundColor Cyan
        try { Update-MpSignature -ErrorAction Stop } catch { "[$(Get-Date -Format o)] Update-MpSignature: $_" | Out-File $errorLog -Append -Encoding UTF8 }
    }
    switch ($ScanType) {
        'Quick' { Start-MpScan -ScanType QuickScan -ErrorAction Stop }
        'Full'  { Start-MpScan -ScanType FullScan -ErrorAction Stop }
        'Custom' {
            $targets = @($ScanPath | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
            if (-not $targets.Count) { throw '-ScanType Custom needs at least one existing -ScanPath' }
            foreach ($t in $targets) {
                Write-Host "    [*] Defender custom scan: $t (a whole drive can take a long time)" -ForegroundColor Cyan
                Start-MpScan -ScanType CustomScan -ScanPath $t -ErrorAction Stop
                Write-Host "    [+] Defender custom scan finished: $t" -ForegroundColor Green
            }
        }
    }
    Write-Host '    [+] Defender scan finished' -ForegroundColor Green
}

Invoke-Check 'Microsoft Defender detections' {
    if (-not (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue)) { return }
    $threats = @{}
    foreach ($t in @(Get-MpThreat -ErrorAction SilentlyContinue)) { $threats[[long]$t.ThreatID] = $t }
    foreach ($d in @(Get-MpThreatDetection -ErrorAction SilentlyContinue)) {
        $t = $threats[[long]$d.ThreatID]
        $name = if ($t) { $t.ThreatName } else { "ThreatID $($d.ThreatID)" }
        $sevId = if ($t) { [int]$t.SeverityID } else { 0 }
        $catId = if ($t) { [int]$t.CategoryID } else { 0 }
        $sev = if ($defenderSeverity.ContainsKey($sevId)) { $defenderSeverity[$sevId] } else { 'Medium' }
        $cat = if ($defenderCategories.ContainsKey($catId)) { $defenderCategories[$catId] } else { "Category $catId" }
        $when = $d.InitialDetectionTime
        $isNew = $when -and $when -ge $scanStart.AddMinutes(-1)
        $resources = @($d.Resources | Where-Object { $_ })
        $paths = @($resources | ForEach-Object { ([string]$_) -replace '^(file|process|containerfile):_', '' })
        $done = if ($d.ActionSuccess) { 'remediated by Defender' } else { 'NOT remediated' }
        $ev = "Category=$cat; Detected=$when; $done; Process=$($d.ProcessName); User=$($d.DomainUser); Resources=$($resources -join ' | ')"
        $action = if ($d.ActionSuccess) { 'Defender acted; confirm in Protection history and look for the infection vector' } else { 'Active threat: contain the host and remediate' }
        if (-not $d.ActionSuccess -and $sevRank[$sev] -gt 1) { $sev = 'High' }
        $prefix = if ($isNew) { 'Defender (this scan)' } else { 'Defender (history)' }
        Add-Finding -Category 'Defender' -Severity $sev -Indicator "${prefix}: $name" -Evidence $ev -Path ($paths -join ' | ') -Action $action
        foreach ($p in $paths) {
            if ($p -match '^[A-Za-z]:\\') { Add-QuarantineCandidate -Type File -Value $p -Detail "$name ($done)" -Severity $sev -Reason "Defender: $cat" }
        }
    }
}

# ---------------------------------------------------------------- outputs

function Save-Rows {
    param([object[]]$Rows, [string]$Name, [string[]]$Header)
    $path = Join-Path $OutputPath $Name
    if ($Rows.Count) { $Rows | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8 }
    else { ('"' + ($Header -join '","') + '"') | Out-File -FilePath $path -Encoding UTF8 }
}

$sorted = @($findings | Sort-Object @{ e = { $sevRank[$_.Severity] } }, Category)
Save-Rows -Rows $sorted -Name 'Malware_Indicators.csv' `
    -Header 'TimeUtc', 'Category', 'Severity', 'Indicator', 'Evidence', 'Path', 'ProcessId', 'RemoteAddress', 'Action'
Save-Rows -Rows @($quarantine | Sort-Object @{ e = { $sevRank[$_.Severity] } }, Type) -Name 'Malware_Quarantine_Candidates.csv' `
    -Header 'Type', 'Value', 'Detail', 'Severity', 'Reason'

$counts = @{}
foreach ($s in 'Critical', 'High', 'Medium', 'Low', 'Info') { $counts[$s] = @($findings | Where-Object Severity -eq $s).Count }
$verdict = if ($counts.Critical) { 'CRITICAL - confirmed malware: escalate and contain' }
           elseif ($counts.High) { 'HIGH - likely malware or a disabled defense' }
           elseif ($counts.Medium) { 'MEDIUM - suspicious files to review' }
           elseif ($counts.Low) { 'LOW - weak indicators only, review manually' }
           else { 'NONE - no malware indicators found' }

$summary = @(
    'EFD - Endpoint Forensics & Detection: malware scan summary'
    '======================================================'
    "Host          : $env:COMPUTERNAME"
    "Collected     : $((Get-Date).ToUniversalTime().ToString('o')) UTC"
    "Verdict       : $verdict"
    "Files examined: $($files.Count) (see Malware_FileInventory.csv)"
    "Defender scan : $ScanType"
    "Scope         : $(if ($folderOnly) { 'Only ' + ($ScanPath -join ', ') } else { 'Default system and user folders + running processes' })"
    "Hash list     : $(if ($HashListFile) { $HashListFile } else { '(none)' })"
    "VirusTotal    : $(if ($VirusTotalApiKey) { 'hash lookups enabled' } else { '(off)' })"
    ''
    'Findings by severity'
    ($counts.GetEnumerator() | Sort-Object { $sevRank[$_.Key] } | ForEach-Object { '  {0,-10} {1}' -f $_.Key, $_.Value })
    ''
    'Findings by source'
    ($findings | Group-Object Category | Sort-Object Name | ForEach-Object { '  {0,-10} {1}' -f $_.Name, $_.Count })
    ''
    "Quarantine candidates: $($quarantine.Count) (see Malware_Quarantine_Candidates.csv)"
    ''
    'Top findings'
    ($sorted | Where-Object { $_.Severity -in 'Critical', 'High' } | Select-Object -First 20 |
        ForEach-Object { "  [$($_.Severity)] $($_.Category): $($_.Indicator)" })
    ''
    'EFD itself deletes nothing. Defender may have quarantined what it detected (see Protection history).'
)
$summary | ForEach-Object { $_ } | Out-File (Join-Path $OutputPath 'Malware_Summary.txt') -Encoding UTF8

$color = if ($counts.Critical -or $counts.High) { 'Red' } elseif ($counts.Medium) { 'Yellow' } else { 'Green' }
Write-Host "[!] EFD malware verdict: $verdict" -ForegroundColor $color
Write-Host "    $($findings.Count) finding(s), $($quarantine.Count) quarantine candidate(s). See Malware_Summary.txt" -ForegroundColor $color

if ($standalone) {
    Get-ChildItem -LiteralPath $OutputPath -File | Where-Object Name -ne 'SHA256_Manifest.csv' | Get-FileHash -Algorithm SHA256 |
        Select-Object @{n = 'File'; e = { Split-Path $_.Path -Leaf } }, Hash |
        Export-Csv -Path (Join-Path $OutputPath 'SHA256_Manifest.csv') -NoTypeInformation -Encoding UTF8
    Write-Host "[+] EFD malware scan complete: $OutputPath" -ForegroundColor Green
}

<#
.SYNOPSIS
    EFD - threat hunt for botnet / C2 beaconing, current ransomware, unsanctioned AI / LLM tools and cryptocurrency (miners and wallets).
.DESCRIPTION
    Read-only. Nothing is stopped, deleted or sent anywhere; findings go to the output folder.
      C2Beacon        programs opening connections to the same address at a regular interval (sampled for -SampleSeconds),
                      random-looking (DGA) names in the DNS cache, connections on ports used by remote-access trojans.
      Ransomware      ransom notes of current families in user folders, files renamed to ransomware extensions,
                      shadow-copy / backup deletion commands in the logs, drivers known to be abused to kill security
                      tools (BYOVD).
      AIUse           AI / LLM apps and local model runners, AI websites in browser history, local model files.
                      Tools on the sanctioned list (-SanctionedAi, or the list from the EFD Admin Console) are skipped.
      SecretExposure  AI service API keys in environment variables and .env files (shown masked).
      CryptoMiner     miner programs, stratum command lines, mining-pool names, connections on mining ports.
      CryptoWallet    desktop wallets, wallet.dat files and wallet browser extensions (Info: not malicious by itself).
    Output (in the -OutputPath folder, or a new Threats_<host>_<time> folder):
      Threats_Indicators.csv   findings (same columns as the other EFD indicator lists)
      Threats_Summary.txt      counts and verdict
.PARAMETER SampleSeconds
    How long to watch new connections for beaconing (default 60; 0 skips the sampling).
.PARAMETER SanctionedAi
    AI tools that are approved (names or domains, comma separated). Default: the list pushed by the EFD Admin Console.
.EXAMPLE
    .\EFD_Threats.ps1 -SampleSeconds 120
#>
[CmdletBinding()]
param(
    [string]$OutputRoot,
    [string]$OutputPath,
    [ValidateRange(0, 3600)]
    [int]$SampleSeconds = 60,
    [string]$SanctionedAi,
    # Extra folders scanned first and fully by the file checks (used by EFD_TestBench.ps1).
    [string[]]$ExtraScanPath = @()
)

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot }
             elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path }
             else { (Get-Location).ProviderPath }
if (-not $OutputRoot) { $OutputRoot = Join-Path $scriptDir 'IR_Collection' }
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'
$standalone = -not $OutputPath
if ($standalone) { $OutputPath = Join-Path $OutputRoot ("Threats_{0}_{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss')) }
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$errorLog = Join-Path $OutputPath 'Threats_Errors.txt'
Write-Host "[*] EFD threat hunt (botnet/C2, ransomware, AI/LLM, crypto). Output: $OutputPath" -ForegroundColor Green

$findings = New-Object System.Collections.Generic.List[object]
$coverage = New-Object System.Collections.Generic.List[object]
$script:curCheck = ''; $script:skipWhy = ''; $script:checkNote = New-Object System.Collections.Generic.List[string]
# Confidence: how sure EFD is that the finding is real (0-100). Each check gives a base value from how specific its
# signal is; Invoke-Corroboration then adds or removes points for independent evidence about the same program or
# address (signature, location, Defender, threat feeds, YARA, persistence). Signals lists every point given.
function Add-Finding {
    param([string]$Category, [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')][string]$Severity,
          [string]$Indicator, [string]$Evidence, [string]$Path, $ProcessId, [string]$RemoteAddress, [string]$Action,
          [ValidateRange(0, 100)][int]$Confidence = 50, [string[]]$Signals = @())
    $script:findings.Add([PSCustomObject]@{
        TimeUtc = (Get-Date).ToUniversalTime().ToString('o'); Category = $Category; Severity = $Severity; Confidence = $Confidence; Indicator = $Indicator
        Evidence = $Evidence; Signals = (@($Signals | Where-Object { $_ }) -join '; '); Path = $Path; ProcessId = $ProcessId; RemoteAddress = $RemoteAddress; Action = $Action; Check = $script:curCheck })
}
function Skip([string]$Why) { $script:skipWhy = $Why }
function Note([string]$Text) { $script:checkNote.Add($Text) }
function Invoke-Check {
    param([string]$Name, [scriptblock]$Action)
    Write-Host "[*] $Name" -ForegroundColor Cyan
    $script:curCheck = $Name; $script:skipWhy = ''; $script:checkNote.Clear()
    $before = $script:findings.Count; $sw = [Diagnostics.Stopwatch]::StartNew(); $err = $null
    try { & $Action } catch { $err = "$_"; Write-Host "[!] $Name failed: $_" -ForegroundColor Red; "[$(Get-Date -Format o)] $Name : $_" | Out-File $errorLog -Append -Encoding UTF8 }
    $n = $script:findings.Count - $before
    $status = if ($err) { 'Error' } elseif ($n -gt 0) { 'Findings' } elseif ($script:skipWhy) { 'Skipped' } else { 'Clean' }
    $detail = (@($(if ($err) { $err } elseif ($script:skipWhy) { $script:skipWhy } elseif ($n -gt 0) { "$n finding(s)" } else { 'Nothing found' })) + @($script:checkNote)) -join '; '
    $script:coverage.Add([PSCustomObject]@{ Check = $Name; Status = $status; Findings = $n; Seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1); Detail = $detail })
    $script:curCheck = ''
}
function Mask([string]$s) { if (-not $s) { return '' }; if ($s.Length -le 10) { return ('*' * $s.Length) }; return $s.Substring(0, 6) + ('*' * [Math]::Min(12, $s.Length - 10)) + $s.Substring($s.Length - 4) }

# ---------------------------------------------------------------- catalog (same lists as shared/ThreatCatalog.cs)
$aiTools = @(
    @{ N = 'ChatGPT (OpenAI)'; K = 'AI chat service'; P = @('chatgpt.exe'); D = @('chatgpt.com', 'chat.openai.com', 'api.openai.com', 'openai.com') }
    @{ N = 'Claude (Anthropic)'; K = 'AI chat service'; P = @('claude.exe'); D = @('claude.ai', 'api.anthropic.com') }
    @{ N = 'Microsoft Copilot'; K = 'AI chat service'; P = @('copilot.exe', 'm365copilot.exe'); D = @('copilot.microsoft.com', 'copilot.cloud.microsoft') }
    @{ N = 'Google Gemini'; K = 'AI chat service'; P = @('gemini.exe'); D = @('gemini.google.com', 'aistudio.google.com', 'generativelanguage.googleapis.com') }
    @{ N = 'Perplexity'; K = 'AI search service'; P = @('perplexity.exe', 'comet.exe'); D = @('perplexity.ai') }
    @{ N = 'DeepSeek'; K = 'AI chat service'; P = @('deepseek.exe'); D = @('deepseek.com', 'chat.deepseek.com', 'api.deepseek.com') }
    @{ N = 'Mistral Le Chat'; K = 'AI chat service'; P = @(); D = @('chat.mistral.ai', 'api.mistral.ai') }
    @{ N = 'Grok (xAI)'; K = 'AI chat service'; P = @('grok.exe'); D = @('grok.com', 'api.x.ai') }
    @{ N = 'Meta AI'; K = 'AI chat service'; P = @(); D = @('meta.ai') }
    @{ N = 'Poe'; K = 'AI chat service'; P = @('poe.exe'); D = @('poe.com') }
    @{ N = 'Character.AI'; K = 'AI chat service'; P = @(); D = @('character.ai') }
    @{ N = 'Hugging Face'; K = 'AI model hub'; P = @(); D = @('huggingface.co') }
    @{ N = 'Ollama'; K = 'local model runner'; P = @('ollama.exe', 'ollama app.exe', 'ollama_llama_server.exe'); D = @('ollama.com', 'registry.ollama.ai') }
    @{ N = 'LM Studio'; K = 'local model runner'; P = @('lm studio.exe', 'lmstudio.exe', 'lms.exe'); D = @('lmstudio.ai') }
    @{ N = 'GPT4All'; K = 'local model runner'; P = @('gpt4all.exe'); D = @('gpt4all.io') }
    @{ N = 'Jan'; K = 'local model runner'; P = @('jan.exe'); D = @('jan.ai') }
    @{ N = 'llama.cpp / KoboldCpp'; K = 'local model runner'; P = @('llama-server.exe', 'llama-cli.exe', 'koboldcpp.exe', 'llamafile.exe'); D = @() }
    @{ N = 'AnythingLLM'; K = 'local model runner'; P = @('anythingllm.exe'); D = @('anythingllm.com') }
    @{ N = 'Msty'; K = 'local model runner'; P = @('msty.exe'); D = @('msty.app') }
    @{ N = 'Cursor'; K = 'AI code editor'; P = @('cursor.exe'); D = @('cursor.com', 'cursor.sh') }
    @{ N = 'Windsurf / Codeium'; K = 'AI code editor'; P = @('windsurf.exe'); D = @('windsurf.com', 'codeium.com') }
    @{ N = 'GitHub Copilot'; K = 'AI code assistant'; P = @(); D = @('api.githubcopilot.com', 'copilot-proxy.githubusercontent.com') }
)
$minerPrograms = 'xmrig.exe', 'xmrig-notls.exe', 'xmr-stak.exe', 'xmr-stak-rx.exe', 'nbminer.exe', 't-rex.exe', 'trex.exe', 'phoenixminer.exe', 'lolminer.exe', 'gminer.exe',
    'teamredminer.exe', 'nanominer.exe', 'srbminer-multi.exe', 'cpuminer.exe', 'cpuminer-opt.exe', 'cgminer.exe', 'bfgminer.exe', 'ethminer.exe', 'ethdcrminer64.exe',
    'nicehashquickminer.exe', 'excavator.exe', 'minergate.exe', 'rigel.exe', 'bzminer.exe', 'onezerominer.exe', 'wildrig.exe', 'kawpowminer.exe'
$poolDomains = 'supportxmr.com', 'nanopool.org', '2miners.com', 'f2pool.com', 'ethermine.org', 'hashvault.pro', 'moneroocean.stream', 'c3pool.com', 'herominers.com',
    'nicehash.com', 'unmineable.com', 'viabtc.com', 'antpool.com', 'poolin.com', 'braiins.com', 'slushpool.com', 'kryptex.network', 'woolypooly.com',
    'minergate.com', 'xmrpool.eu', 'monerohash.com', 'minexmr.com', 'zpool.ca', 'zergpool.com', 'miningpoolhub.com', 'p2pool.io'
$miningPorts = 3333, 4444, 5555, 7777, 9999, 13333, 14433, 14444, 3357, 45560, 45700, 10128, 10343, 20535
$c2Ports = 1604, 2222, 4443, 4782, 5552, 6666, 6667, 6697, 7443, 8081, 9001, 9030, 31337, 50050, 1177, 1337, 3460, 5050, 7000
$minerCmd = 'stratum\+(tcp|ssl|tls)://|--donate-level|--algo[ =](rx|randomx|cn|cryptonight|kawpow|ethash|etchash|autolykos)|cryptonight|randomx'
$quiet = 'msedge', 'chrome', 'firefox', 'brave', 'opera', 'msedgewebview2', 'teams', 'ms-teams', 'onedrive', 'outlook', 'olk', 'slack', 'zoom', 'discord', 'spotify',
    'dropbox', 'googledrivefs', 'steam', 'steamwebhelper', 'msmpeng', 'mpdefendercoreservice', 'nissrv', 'svchost', 'system', 'idle', 'searchapp', 'searchhost', 'explorer',
    'backgroundtaskhost', 'wmiprvse', 'officeclicktorun', 'efd_agent', 'efd dashboard', 'efd_tray', 'smartscreen', 'msedgeupdate', 'googleupdate', 'lsass', 'runtimebroker',
    'phoneexperiencehost', 'widgets', 'whatsapp', 'telegram', 'signal', 'code', 'devenv', 'git-remote-https', 'ssh'
$cdn = 'amazonaws.com', 'cloudfront.net', 'akamai.net', 'akamaiedge.net', 'akamaihd.net', 'azureedge.net', 'azurefd.net', 'windows.net', 'msedge.net', 'trafficmanager.net',
    'googleusercontent.com', 'gvt1.com', 'gvt2.com', '1e100.net', 'office.net', 'office.com', 'microsoft.com', 'live.com', 'fastly.net', 'cloudflare.net', 'edgekey.net',
    'edgesuite.net', 'llnwd.net', 'apple.com', 'icloud.com', 'googlevideo.com', 'doubleclick.net', 'msftncsi.com', 'digicert.com', 'sentry.io'
$knownNote = 'akira_readme|readme-recover|!!!read_me_medusa!!!|!__readme__!|criticalbreachdetected|inc-readme|readme_safepay|cactus\.readme|everest locker|readmefordecrypt|restore-my-files|instructions_read_me|readme\.blacksuit|readme_lynx|recover_your_files|how_to_decrypt|decrypt_instructions|readme_to_decrypt'
$ransomExt = '.lockbit', '.lockbit3', '.akira', '.qilin', '.play', '.medusa', '.rhysida', '.blacksuit', '.basta', '.safepay', '.interlock', '.lynx', '.fog', '.flocked',
    '.cts1', '.dragonforce_encrypted', '.direwolf', '.mallox', '.bianlian', '.trigona', '.royal', '.8base', '.cactus', '.hive', '.alphv', '.blackcat', '.cl0p', '.clop',
    '.phobos', '.makop', '.djvu', '.stop', '.wncry', '.ryuk', '.conti', '.locky', '.encrypted', '.locked', '.crypted'
$byovd = 'rtcore64.sys', 'dbutil_2_3.sys', 'gdrv.sys', 'aswarpot.sys', 'zam64.sys', 'zamguard64.sys', 'kprocesshacker.sys', 'iqvw64e.sys', 'mhyprot2.sys', 'ene.sys',
    'truesight.sys', 'wsftprm.sys', 'probmon.sys', 'viragt64.sys', 'rentdrv2.sys', 'ktgn.sys', 'termdd.sys.bak', 'tfsysmon.sys', 'hwrwdrv.sys', 'speedfan.sys', 'winring0x64.sys'
$sabotage = 'vssadmin(\.exe)?\s+.*delete\s+shadows|vssadmin(\.exe)?\s+.*resize\s+shadowstorage|wmic(\.exe)?\s+.*shadowcopy\s+.*delete|bcdedit(\.exe)?\s+.*recoveryenabled\s+no|wbadmin(\.exe)?\s+.*delete\s+(catalog|systemstatebackup|backup)|Win32_Shadowcopy.*Delete'

# Sanctioned AI tools: parameter, else the list pushed by the EFD Admin Console (webguard.json).
$sanctioned = @()
if ($SanctionedAi) { $sanctioned = @($SanctionedAi -split '[,;\r\n]+' | ForEach-Object { $_.Trim() } | Where-Object { $_.Length -gt 1 }) }
else {
    $pol = Join-Path $env:ProgramData 'EFD\webguard.json'
    try { if (Test-Path -LiteralPath $pol) { $j = Get-Content -LiteralPath $pol -Raw | ConvertFrom-Json; if ($j.PSObject.Properties['sanctionedAi']) { $sanctioned = @($j.sanctionedAi) } } } catch { }
}
function Test-Sanctioned($tool) {
    foreach ($s in $script:sanctioned) {
        if ($tool.N -like "*$s*") { return $true }
        if ($tool.D -contains $s.ToLowerInvariant() -or $tool.P -contains $s.ToLowerInvariant()) { return $true }
    }
    return $false
}
function Get-AiByDomain([string]$d) {
    $d = $d.Trim().TrimEnd('.').ToLowerInvariant()
    foreach ($t in $script:aiTools) { foreach ($x in $t.D) { if ($d -eq $x -or $d.EndsWith(".$x")) { return $t } } }
    return $null
}
function Get-Pool([string]$d) {
    $d = $d.Trim().TrimEnd('.').ToLowerInvariant()
    foreach ($p in $script:poolDomains) { if ($d -eq $p -or $d.EndsWith(".$p")) { return $p } }
    return $null
}
function Get-DgaScore([string]$domain) {
    # Calibrated on 100,000 popular domains and generated DGA samples (see docs/EFD_Detection_Accuracy.md).
    $d = $domain.Trim().TrimEnd('.').ToLowerInvariant()
    foreach ($c in $script:cdn) { if ($d -eq $c -or $d.EndsWith(".$c")) { return 0 } }
    if ($d -match '\.(onion|local|arpa|internal|lan|home)$') { return 0 }
    $parts = $d.Split('.')
    if ($parts.Count -lt 2) { return 0 }
    $label = if ($parts.Count -ge 3 -and $parts[-2].Length -le 3 -and $parts[-1].Length -eq 2) { $parts[-3] } else { $parts[-2] }
    if ($label.Length -lt 8 -or $label.StartsWith('xn--')) { return 0 }
    $bits = Get-BigramBits $label
    $digits = @($label.ToCharArray() | Where-Object { [char]::IsDigit($_) }).Count / $label.Length
    $maxCons = 0; foreach ($m in [regex]::Matches($label, '[bcdfghjklmnpqrstvwxz]+')) { if ($m.Length -gt $maxCons) { $maxCons = $m.Length } }
    $vowels = @($label.ToCharArray() | Where-Object { 'aeiou'.Contains([string]$_) }).Count / $label.Length
    $s = [Math]::Min(1.0, [Math]::Max(0.0, ($bits - 4.6) / 2.2)) * 0.55 + [Math]::Min(1.0, [Math]::Max(0.0, ($label.Length - 8) / 16.0)) * 0.15
    if ($digits -gt 0.1 -and $digits -lt 0.7) { $s += 0.15 }
    $s += [Math]::Min(1.0, [Math]::Max(0.0, ($maxCons - 3) / 4.0)) * 0.1
    if ($vowels -lt 0.25) { $s += 0.05 }
    if ($label -match '^[0-9a-f]{12,}$' -and $label -match '[0-9]' -and $label -match '[a-f]') { $s = [Math]::Max([double]$s, 0.75) }
    return [Math]::Round([Math]::Min(1.0, $s), 2)
}

$userProfiles = @(Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notin 'Default', 'Default User', 'All Users', 'defaultuser0' })
$procs = @{}
try { foreach ($p in Get-CimInstance Win32_Process -ErrorAction Stop) { $procs[[int]$p.ProcessId] = $p } } catch { }
function ProcLabel([int]$id) { if ($script:procs.ContainsKey($id)) { "$($script:procs[$id].Name) (PID $id)" } else { "PID $id" } }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$selfPids = @($PID); try { $pp = (Get-CimInstance Win32_Process -Filter "ProcessId = $PID" -ErrorAction Stop).ParentProcessId; if ($pp) { $selfPids += [int]$pp } } catch { }
# ---------------------------------------------------------------- evidence sources used to corroborate findings
$iocDir = Join-Path $scriptDir 'iocs'
$badIp = @{}; $badDomain = @{}; $badHash = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$feedFile = Join-Path $iocDir 'feeds\combined_iocs.csv'
foreach ($f in @($feedFile, (Join-Path $iocDir 'updates\darkweb_iocs.csv'), (Join-Path $iocDir 'darkweb_iocs.csv'))) {
    if (-not (Test-Path -LiteralPath $f)) { continue }
    try {
        foreach ($line in [IO.File]::ReadLines($f)) {
            $m = [regex]::Match($line, '^"?(ip|domain|sha256)"?\s*,\s*"?([^",]+)"?\s*,\s*"?([^"]*)')
            if (-not $m.Success) { continue }
            $v = $m.Groups[2].Value.Trim().ToLowerInvariant(); $d = $m.Groups[3].Value
            switch ($m.Groups[1].Value) {
                'ip' { if ($v -notmatch '^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)') { $badIp[$v] = $d } }
                'domain' { if ($v -notmatch '\.(example|test|invalid)$') { $badDomain[$v.TrimEnd('.')] = $d } }
                'sha256' { if ($v -notmatch '^0{64}$') { [void]$badHash.Add($v) } }
            }
        }
    } catch { }
}
foreach ($f in @((Join-Path $iocDir 'feeds\combined_hashes.txt'), (Join-Path $iocDir 'updates\bad_hashes.txt'), (Join-Path $iocDir 'bad_hashes.txt'))) {
    if (Test-Path -LiteralPath $f) { try { foreach ($m in [regex]::Matches([IO.File]::ReadAllText($f), '\b[0-9a-fA-F]{64}\b')) { if ($m.Value -notmatch '^0{64}$') { [void]$badHash.Add($m.Value) } } } catch { } }
}
$feedNote = if ($badIp.Count -or $badDomain.Count -or $badHash.Count) { "threat feeds: $($badIp.Count) IPs, $($badDomain.Count) domains, $($badHash.Count) hashes" } else { 'no threat feeds downloaded (run Threat Intel Feeds for feed matching)' }
function Get-BadDomain([string]$d) {
    $d = $d.Trim().TrimEnd('.').ToLowerInvariant()
    while ($d.Contains('.')) { if ($script:badDomain.ContainsKey($d)) { return $script:badDomain[$d] }; $d = $d.Substring($d.IndexOf('.') + 1) }
    return $null
}

# Defender detections (last 90 days), by file path, to corroborate findings about the same file.
$defenderHits = @{}
try {
    $names = @{}; foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { $names[[string]$t.ThreatID] = $t.ThreatName }
    foreach ($d in @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddDays(-90) })) {
        foreach ($r in @($d.Resources)) { if ([string]$r -match '^(file|process):_(.+)$') { $defenderHits[$Matches[2].ToLowerInvariant()] = "$($names[[string]$d.ThreatID]) ($($d.InitialDetectionTime.ToString('yyyy-MM-dd')))" } }
    }
} catch { }

# YARA engine (shipped in scripts\Tools) and EFD rules, used on flagged files only.
$yaraExe = @('yara64.exe', 'yara.exe') | ForEach-Object { Join-Path (Join-Path $scriptDir 'Tools') $_ } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
$yaraRules = @(Get-ChildItem -LiteralPath (Join-Path $scriptDir 'rules') -Filter '*.yar' -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })

# Programs started automatically (Run keys, services, scheduled tasks), to tell which flagged files persist.
$autoStart = @{}
function Add-AutoStart([string]$cmd, [string]$how) {
    if (-not $cmd) { return }
    $m = [regex]::Match([Environment]::ExpandEnvironmentVariables($cmd), '(?i)([a-z]:\\[^"*?<>|]+?\.(exe|dll|ps1|vbs|js|bat|cmd|scr))')
    if ($m.Success) { $autoStart[$m.Groups[1].Value.ToLowerInvariant()] = $how }
}
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
    try { $p = Get-ItemProperty -LiteralPath $k -ErrorAction Stop; foreach ($n in $p.PSObject.Properties) { if ($n.Name -notlike 'PS*') { Add-AutoStart ([string]$n.Value) "Run key $($n.Name)" } } } catch { }
}
foreach ($sid in @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
    foreach ($k in 'Run', 'RunOnce') { try { $p = Get-ItemProperty -LiteralPath "Registry::HKEY_USERS\$($sid.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\$k" -ErrorAction Stop; foreach ($n in $p.PSObject.Properties) { if ($n.Name -notlike 'PS*') { Add-AutoStart ([string]$n.Value) "user $k key $($n.Name)" } } } catch { } }
}
try { foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction Stop)) { Add-AutoStart ([string]$s.PathName) "service $($s.Name)" } } catch { }
try { foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) { foreach ($a in @($t.Actions)) { if ($a.PSObject.Properties['Execute']) { Add-AutoStart ("$($a.Execute) $($a.Arguments)") "scheduled task $($t.TaskPath)$($t.TaskName)" } } } } catch { }

$sigCache = @{}
function Get-Sig([string]$path) {
    if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    $k = $path.ToLowerInvariant()
    if (-not $sigCache.ContainsKey($k)) {
        $s = $null; try { $s = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop } catch { }
        $subj = if ($s -and $s.SignerCertificate) { ([regex]::Match($s.SignerCertificate.Subject, 'CN=("[^"]+"|[^,]+)')).Groups[1].Value.Trim('"') } else { '' }
        $sigCache[$k] = [PSCustomObject]@{ Status = $(if ($s) { [string]$s.Status } else { 'Unknown' }); Signer = $subj; Os = [bool]($s -and $s.PSObject.Properties['IsOSBinary'] -and $s.IsOSBinary) }
    }
    return $sigCache[$k]
}
$userWritable = '(?i)\\(Users\\[^\\]+\\(AppData|Downloads|Desktop|Documents|Music|Videos|Pictures)|Users\\Public|Windows\\Temp|ProgramData|PerfLogs|\$Recycle\.Bin)\\|\\Temp\\'
function IsUserWritable([string]$p) { return [bool]($p -and $p -match $script:userWritable -and $p -notmatch '(?i)\\ProgramData\\(Microsoft|Package Cache)\\') }
$bigram = 'ja89hdaf9jc695jak686bcdgbg6bfg5kmi7fo5gi6jp7ae7iksbr6kbi6lk68r89jk5kj8d79optdn7ggb3gcg4hkbde7hm98h9deqbp8f96accgdlh8a6ebg569gbdbdi6jhk67jn5om8jl5kx7d97rkncx6hlh4ia77qm9e97ip69e8pirco5gjg4inh5qmddd5jmad99ngrbn9c7a8camjmf8a47cja77haohod5jjk5ilk8hjjlk4fmghk4jjsms8fig3fhc4lhaf9afvc6fclevav6gga5egk5re6ei7fziaaaeiu7p49ek4hkl6rpg9f67thai9lkpcp8h876d5g8hcfhb9ijh76ddimdiccaafcbgcjc8849ao6997b9gej6jhh5kj97pk7gk68s5a99mlrerdghrkkrrdrrgrrljijhj0rrrrr6eba4fch6nccbb7ema78adhoan9g9h5gi76pdbbe89gh748ldpds7hdk5hl74tobfh7it78a9lepaj9a9a9dai9lg786g9n567nhnhgh6pkj2mln4qqjmo8jxihkgmoqfx4fhe5gm75ngch86iwa9fjnhwfw7g6i6fsb5ssfhmb4ikj5agjdcs7b9b6feh7ni98969ua5acicklf5gsj3jid5sjbhk7ilhihbilla8'
$b36 = '0123456789abcdefghijklmnopqrstuvwxyz'
function Get-BigramBits([string]$label) {
    $t = 0.0; $n = 0
    foreach ($seg in [regex]::Matches($label, '[a-z]{2,}')) {
        $s = $seg.Value
        for ($i = 1; $i -lt $s.Length; $i++) { $t += $script:b36.IndexOf($script:bigram[([int]$s[$i - 1] - 97) * 26 + ([int]$s[$i] - 97)]) / 2.0; $n++ }
    }
    if ($n) { return $t / $n } else { return 0 }
}

# ---------------------------------------------------------------- programs
Invoke-Check 'Running programs: miners and AI tools' {
    foreach ($p in $procs.Values) {
        $n = [string]$p.Name; $cmd = [string]$p.CommandLine; $exe = [string]$p.ExecutablePath
        if ($minerPrograms -contains $n.ToLowerInvariant() -or ($cmd -and $cmd -match $minerCmd)) {
            Add-Finding -Confidence $(if ($cmd -and $cmd -match $minerCmd) { 90 } else { 70 }) -Category 'CryptoMiner' -Severity 'High' -Indicator "Cryptocurrency miner running: $n" -Evidence ($cmd -replace '(-p|--pass|-u|--user)\s+\S+', '$1 ***') `
                -Path $exe -ProcessId $p.ProcessId -Action 'Confirm whether mining is approved. If not: stop the process, quarantine the program and look for how it was installed (scheduled task, service, Run key).'
            continue
        }
        foreach ($t in $aiTools) {
            if ($t.P -contains $n.ToLowerInvariant() -and -not (Test-Sanctioned $t)) {
                $sev = if ($t.K -eq 'local model runner') { 'Medium' } else { 'Low' }
                Add-Finding -Confidence 90 -Category 'AIUse' -Severity $sev -Indicator "AI / LLM tool running (not sanctioned): $($t.N)" -Evidence "$($t.K); $n" -Path $exe -ProcessId $p.ProcessId `
                    -Action 'Check it against the AI acceptable-use policy. Add it to the sanctioned AI list in EFD Admin Console > Settings if approved, otherwise remove it.'
                break
            }
        }
    }
}

Invoke-Check 'Installed AI tools and crypto wallets' {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $sids = @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*" })
    $apps = @(Get-ItemProperty -Path ($keys + $sids) -ErrorAction SilentlyContinue | Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName })
    $seen = @{}
    foreach ($a in $apps) {
        $dn = [string]$a.DisplayName
        foreach ($t in $aiTools) {
            $short = ($t.N -split ' ')[0]
            if ($short.Length -ge 3 -and $dn -match ('^' + [regex]::Escape($short) + '\b') -and -not $seen.ContainsKey($t.N) -and -not (Test-Sanctioned $t)) {
                $seen[$t.N] = $true
                $ver = if ($a.PSObject.Properties['DisplayVersion']) { $a.DisplayVersion } else { '' }
                Add-Finding -Confidence 85 -Category 'AIUse' -Severity 'Low' -Indicator "AI / LLM tool installed (not sanctioned): $($t.N)" -Evidence "$dn $ver" `
                    -Action 'Check it against the AI acceptable-use policy; add it to the sanctioned list if approved.'
            }
        }
        if ($dn -match '^(Exodus|Electrum|Atomic Wallet|Bitcoin Core|Ledger Live|Trezor Suite|Wasabi Wallet|Guarda|Coinomi|Monero GUI|MetaMask|Trust Wallet)') {
            Add-Finding -Confidence 95 -Category 'CryptoWallet' -Severity 'Info' -Indicator "Cryptocurrency wallet installed: $dn" -Evidence 'Installed program' -Action 'Context: wallets are not malicious, but they are targets for info-stealers and may break policy on company devices.'
        }
    }
}

# ---------------------------------------------------------------- network: beaconing, mining and C2 ports
Invoke-Check "Connections (sampling new connections for $SampleSeconds s)" {
    if ($SampleSeconds -lt 10) { Note 'sampling under 10 s: beaconing and CPU use not measured' }
    $starts = @{}; $seen = @{}; $meta = @{}; $remotes = @{}
    $cpu0 = @{}; foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { try { $cpu0[$p.Id] = $p.TotalProcessorTime.TotalSeconds } catch { } }
    $t0 = Get-Date
    $end = (Get-Date).AddSeconds($SampleSeconds)
    $first = $true
    do {
        $now = Get-Date
        $cur = @{}
        foreach ($c in @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)) {
            $ra = [string]$c.RemoteAddress
            if ($ra -match '^(127\.|10\.|192\.168\.|169\.254\.|::1|0\.0\.0\.0|fe80)' -or $ra -match '^172\.(1[6-9]|2\d|3[01])\.') { continue }
            if ([int]$c.OwningProcess -in $script:selfPids) { continue }
            $key = "$ra|$($c.RemotePort)|$($c.LocalPort)|$($c.OwningProcess)"
            $cur[$key] = $true
            if ($seen.ContainsKey($key)) { continue }
            $pn = if ($procs.ContainsKey([int]$c.OwningProcess)) { ([string]$procs[[int]$c.OwningProcess].Name) -replace '\.exe$', '' } else { "PID$($c.OwningProcess)" }
            $flow = "$pn|$ra|$($c.RemotePort)"
            if (-not $first) { if (-not $starts.ContainsKey($flow)) { $starts[$flow] = New-Object System.Collections.Generic.List[datetime] }; $starts[$flow].Add($now) }
            $meta[$flow] = $c
            $pidKey = [int]$c.OwningProcess
            if (-not $remotes.ContainsKey($pidKey)) { $remotes[$pidKey] = @{} }; $remotes[$pidKey]["${ra}:$($c.RemotePort)"] = $true
            if (-not $seen.ContainsKey("once|$flow")) {
                $seen["once|$flow"] = $true
                $exe = if ($procs.ContainsKey($pidKey)) { [string]$procs[$pidKey].ExecutablePath } else { '' }
                if ($badIp.ContainsKey($ra)) {
                    Add-Finding -Confidence 85 -Category 'C2Beacon' -Severity 'High' -Indicator "Connection to an address on a threat feed: ${ra}:$($c.RemotePort) by $pn" -Evidence $badIp[$ra] -Path $exe -ProcessId $c.OwningProcess -RemoteAddress $ra `
                        -Signals @('remote address listed in threat feed (+)') -Action 'Isolate the computer from the network, capture memory of the process, then block the address and remove the program.'
                }
                elseif ($miningPorts -contains [int]$c.RemotePort -and $quiet -notcontains $pn.ToLowerInvariant()) {
                    Add-Finding -Confidence 35 -Category 'CryptoMiner' -Severity 'Medium' -Indicator "Connection on a crypto-mining pool port ($($c.RemotePort)) by $pn" -Evidence "$($c.LocalAddress):$($c.LocalPort) -> ${ra}:$($c.RemotePort)" `
                        -Path $exe -ProcessId $c.OwningProcess -RemoteAddress $ra -Action 'Check the program; stratum mining pools listen on these ports.'
                }
                elseif ($c2Ports -contains [int]$c.RemotePort -and $quiet -notcontains $pn.ToLowerInvariant()) {
                    Add-Finding -Confidence 20 -Category 'C2Beacon' -Severity 'Low' -Indicator "Connection on a port used by remote-access trojans ($($c.RemotePort)) by $pn" -Evidence "$($c.LocalAddress):$($c.LocalPort) -> ${ra}:$($c.RemotePort)" `
                        -Path $exe -ProcessId $c.OwningProcess -RemoteAddress $ra -Action 'Review the program and the destination; on its own this is only a hint.'
                }
            }
        }
        foreach ($k in @($cur.Keys)) { $seen[$k] = $true }
        foreach ($k in @($seen.Keys)) { if (-not $k.StartsWith('once|') -and -not $cur.ContainsKey($k)) { $seen.Remove($k) } }
        $first = $false
        if ($SampleSeconds -gt 0) { Start-Sleep -Seconds 2 }
    } while ((Get-Date) -lt $end)
    $script:netRemotes = $remotes
    foreach ($flow in $starts.Keys) {
        $t = $starts[$flow]
        if ($t.Count -lt 4) { continue }
        $gaps = @(); for ($i = 1; $i -lt $t.Count; $i++) { $gaps += ($t[$i] - $t[$i - 1]).TotalSeconds }
        $mean = ($gaps | Measure-Object -Average).Average
        if ($mean -lt 4 -or $mean -gt 3600) { continue }
        $sd = [Math]::Sqrt((($gaps | ForEach-Object { ($_ - $mean) * ($_ - $mean) }) | Measure-Object -Sum).Sum / $gaps.Count)
        $cv = $sd / $mean
        $pn, $ra, $rp = $flow.Split('|')
        if ($cv -le 0.25 -and $quiet -notcontains $pn.ToLowerInvariant()) {
            $c = $meta[$flow]
            $exe = if ($procs.ContainsKey([int]$c.OwningProcess)) { [string]$procs[[int]$c.OwningProcess].ExecutablePath } else { '' }
            $risky = ($c2Ports -contains [int]$rp) -or (IsUserWritable $exe)
            # More check-ins and steadier timing make the pattern more certain; sampling is 2 s, so very short intervals are less exact.
            $conf = 40 + [Math]::Min(20, ($t.Count - 4) * 4) + $(if ($cv -le 0.1) { 10 } else { 0 }) + $(if ($risky) { 10 } else { 0 })
            Add-Finding -Confidence $conf -Category 'C2Beacon' -Severity $(if ($risky) { 'High' } else { 'Medium' }) -Indicator "Beaconing: $pn connects to ${ra}:$rp every $([Math]::Round($mean)) s" `
                -Evidence "$($t.Count) new connections in $SampleSeconds s, jitter $([Math]::Round($cv, 2))$(if ($risky) { '; program in a user/temp folder or a RAT port' })" -Path $exe -ProcessId $c.OwningProcess -RemoteAddress $ra `
                -Signals @("$($t.Count) check-ins, jitter $([Math]::Round($cv, 2)) (+)") -Action 'Regular check-ins are typical of botnets and remote-access trojans. Look the address up in threat intel, capture memory, and block the address if it is not expected.'
        }
    }
    # Sustained CPU use over the sampling window (miners keep all cores busy).
    $secs = ((Get-Date) - $t0).TotalSeconds
    $script:cpuPct = @{}
    if ($secs -ge 10) {
        $cores = [Environment]::ProcessorCount
        foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
            if (-not $cpu0.ContainsKey($p.Id)) { continue }
            try { $pct = (($p.TotalProcessorTime.TotalSeconds - $cpu0[$p.Id]) / $secs) / $cores * 100 } catch { continue }
            $script:cpuPct[$p.Id] = [Math]::Round($pct)
        }
    }
}

Invoke-Check 'Beaconing in Sysmon network events (last 60 minutes)' {
    # Short check-ins (connect, send, close within a second) are invisible to connection sampling; Sysmon event 3 records each one.
    $ev = $null
    try { $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 3; StartTime = (Get-Date).AddMinutes(-60) } -MaxEvents 30000 -ErrorAction Stop) }
    catch { Skip $(if ("$_" -match 'No events were found|NoMatchingEventsFound') { 'no Sysmon network events in the last hour' } else { 'Sysmon not installed (or its network logging is off)' }); return }
    $flows = @{}
    foreach ($e in $ev) {
        $x = [xml]$e.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }
        if ($d['Initiated'] -ne 'true') { continue }
        $ip = $d['DestinationIp']
        if (-not $ip -or $ip -match '^(127\.|10\.|192\.168\.|169\.254\.|::1|0\.0\.0\.0|fe80)' -or $ip -match '^172\.(1[6-9]|2\d|3[01])\.') { continue }
        $img = $d['Image']; $pn = ([IO.Path]::GetFileNameWithoutExtension($img)).ToLowerInvariant()
        if ($quiet -contains $pn) { continue }
        $k = "$img|$ip|$($d['DestinationPort'])"
        if (-not $flows.ContainsKey($k)) { $flows[$k] = New-Object System.Collections.Generic.List[datetime] }
        $flows[$k].Add($e.TimeCreated)
    }
    Note "$($ev.Count) Sysmon network event(s), $($flows.Count) flow(s)"
    foreach ($k in $flows.Keys) {
        $t = @($flows[$k] | Sort-Object)
        if ($t.Count -lt 6) { continue }
        $gaps = @(); for ($i = 1; $i -lt $t.Count; $i++) { $gaps += ($t[$i] - $t[$i - 1]).TotalSeconds }
        $mean = ($gaps | Measure-Object -Average).Average
        if ($mean -lt 4 -or $mean -gt 1800) { continue }
        $sd = [Math]::Sqrt((($gaps | ForEach-Object { ($_ - $mean) * ($_ - $mean) }) | Measure-Object -Sum).Sum / $gaps.Count)
        $cv = $sd / $mean
        if ($cv -gt 0.25) { continue }
        $img, $ip, $port = $k.Split('|')
        $risky = ($c2Ports -contains [int]$port) -or (IsUserWritable $img)
        $conf = 45 + [Math]::Min(25, ($t.Count - 6) * 2) + $(if ($cv -le 0.1) { 10 } else { 0 }) + $(if ($risky) { 10 } else { 0 })
        Add-Finding -Confidence $conf -Category 'C2Beacon' -Severity $(if ($risky) { 'High' } else { 'Medium' }) -Indicator "Beaconing: $([IO.Path]::GetFileNameWithoutExtension($img)) connects to ${ip}:$port every $([Math]::Round($mean)) s (Sysmon)" `
            -Evidence "$($t.Count) connections in 60 min, jitter $([Math]::Round($cv, 2))" -Path $img -RemoteAddress $ip -Signals @("$($t.Count) check-ins, jitter $([Math]::Round($cv, 2)) (+)") `
            -Action 'Regular check-ins are typical of botnets and remote-access trojans. Look the address up in threat intel, capture memory, and block the address if it is not expected.'
    }
}

Invoke-Check 'Unknown programs using the internet (unsigned, from user folders)' {
    if (-not $script:netRemotes -or -not $script:netRemotes.Count) { Skip 'no internet connections seen during sampling'; return }
    foreach ($pidKey in $script:netRemotes.Keys) {
        if (-not $procs.ContainsKey($pidKey)) { continue }
        $p = $procs[$pidKey]; $exe = [string]$p.ExecutablePath
        if (-not (IsUserWritable $exe)) { continue }
        $sig = Get-Sig $exe
        if (-not $sig -or $sig.Status -eq 'Valid') { continue }
        $dest = @($script:netRemotes[$pidKey].Keys | Select-Object -First 5) -join ', '
        Add-Finding -Confidence 40 -Category 'C2Beacon' -Severity 'Medium' -Indicator "Unsigned program from a user folder talks to the internet: $($p.Name)" -Evidence "Signature: $($sig.Status); destinations: $dest" `
            -Path $exe -ProcessId $pidKey -RemoteAddress (@($script:netRemotes[$pidKey].Keys)[0] -replace ':\d+$', '') -Signals @("unsigned ($($sig.Status)) (+)", 'runs from a user-writable folder (+)') `
            -Action 'Implants usually run unsigned from AppData, Temp or ProgramData. Check what installed it and whether the user knows it; if not, capture memory and quarantine it.'
    }
}

Invoke-Check 'Sustained CPU use (crypto mining)' {
    if (-not $script:cpuPct -or -not $script:cpuPct.Count) { Skip 'needs connection sampling of 10 s or more'; return }
    foreach ($id in $script:cpuPct.Keys) {
        $pct = $script:cpuPct[$id]
        if ($pct -lt 25 -or -not $procs.ContainsKey([int]$id) -or [int]$id -in $script:selfPids) { continue }
        $p = $procs[[int]$id]; $n = ([string]$p.Name).ToLowerInvariant(); $exe = [string]$p.ExecutablePath
        if ($n -in 'system', 'idle', 'memory compression', 'msmpeng.exe', 'mpdefendercoreservice.exe', 'tiworker.exe', 'trustedinstaller.exe', 'searchindexer.exe', 'compattelrunner.exe', 'mrt.exe') { continue }
        $sig = Get-Sig $exe
        $sigs = @("$pct% of all CPU cores for the sampling window")
        $conf = 20
        if ($sig -and $sig.Status -ne 'Valid') { $conf += 20; $sigs += "unsigned ($($sig.Status)) (+)" }
        if (IsUserWritable $exe) { $conf += 15; $sigs += 'runs from a user-writable folder (+)' }
        $pool = @($script:netRemotes[[int]$id].Keys | Where-Object { $miningPorts -contains [int](($_ -split ':')[-1]) })
        if ($pool.Count) { $conf += 30; $sigs += "connected on a mining port: $($pool[0]) (+)" }
        if ($conf -lt 40) { continue }
        Add-Finding -Confidence $conf -Category 'CryptoMiner' -Severity $(if ($conf -ge 70) { 'High' } else { 'Medium' }) -Indicator "Sustained high CPU by $($p.Name) ($pct% of all cores)" -Evidence "Command line: $(([string]$p.CommandLine) -replace '(-p|--pass|-u|--user)\s+\S+', '$1 ***')" `
            -Path $exe -ProcessId $id -Signals $sigs -Action 'Cryptojackers keep the CPU busy all the time. Confirm what the program is; if it is not expected, stop it, quarantine it and find how it starts.'
    }
}

Invoke-Check 'DNS: random-looking (DGA) names, failed lookups, threat-feed domains, mining pools and AI services' {
    $cache = @(Get-DnsClientCache -ErrorAction SilentlyContinue)
    $aiSeen = @{}; $dga = New-Object System.Collections.Generic.List[object]
    $names = @{}
    foreach ($e in $cache) { $n = ([string]$e.Entry).ToLowerInvariant().TrimEnd('.'); if ($n) { if (-not $names.ContainsKey($n)) { $names[$n] = @{ Nx = $false; Src = 'DNS cache'; Pid = $null } }; if ([int]$e.Status -ne 0) { $names[$n].Nx = $true } } }
    # The DNS client log (when enabled) names the program behind each lookup and keeps failed ones.
    try {
        foreach ($ev in @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-DNS-Client/Operational'; Id = 3008; StartTime = (Get-Date).AddHours(-24) } -MaxEvents 20000 -ErrorAction Stop)) {
            $x = [xml]$ev.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }
            $q = ([string]$d['QueryName']).ToLowerInvariant().TrimEnd('.'); if (-not $q) { continue }
            if (-not $names.ContainsKey($q)) { $names[$q] = @{ Nx = $false; Src = 'DNS client log'; Pid = $null } }
            if ($d['QueryStatus'] -in '9003', '123') { $names[$q].Nx = $true }
            if (-not $names[$q].Pid) { $names[$q].Pid = [int]$x.Event.System.Execution.ProcessID }
        }
        Note 'DNS client log read'
    } catch { Note 'DNS client log off (enable Microsoft-Windows-DNS-Client/Operational to see which program made each lookup)' }
    foreach ($n in $names.Keys) {
        $info = $names[$n]
        $bad = Get-BadDomain $n
        if ($bad) { Add-Finding -Confidence 85 -Category 'C2Beacon' -Severity 'High' -Indicator "Domain on a threat feed was looked up: $n" -Evidence "$($info.Src): $bad" -ProcessId $info.Pid -Signals @('domain listed in threat feed (+)') -Action 'Find the program that looked it up, isolate the computer if it is malware, and block the domain.'; continue }
        $pool = Get-Pool $n
        if ($pool) { Add-Finding -Confidence 85 -Category 'CryptoMiner' -Severity 'High' -Indicator "Mining pool resolved: $n" -Evidence "$($info.Src) ($pool)" -ProcessId $info.Pid -Action 'A program on this computer contacted a mining pool. Find it (connections, processes) and remove it if not approved.'; continue }
        $ai = Get-AiByDomain $n
        if ($ai) {
            if (-not $aiSeen.ContainsKey($ai.N) -and -not (Test-Sanctioned $ai)) { $aiSeen[$ai.N] = $true; Add-Finding -Confidence 90 -Category 'AIUse' -Severity 'Low' -Indicator "AI service used (not sanctioned): $($ai.N)" -Evidence "$($info.Src): $n" -Action 'Check the AI acceptable-use policy; add it to the sanctioned list if approved.' }
            continue
        }
        $score = Get-DgaScore $n
        if ($score -ge 0.6) { $dga.Add([PSCustomObject]@{ Name = $n; Score = $score; Nx = $info.Nx; Pid = $info.Pid; Src = $info.Src }) }
    }
    # One random-looking name is often a CDN or tracking host; many of them, or ones that fail to resolve, is how DGA malware looks for its server.
    $nx = @($dga | Where-Object Nx)
    if ($nx.Count -ge 5) {
        $byPid = @($nx | Where-Object Pid | Group-Object Pid | Sort-Object Count -Descending | Select-Object -First 1)
        $who = if ($byPid.Count) { ProcLabel ([int]$byPid[0].Name) } else { 'unknown program' }
        $path = if ($byPid.Count -and $procs.ContainsKey([int]$byPid[0].Name)) { [string]$procs[[int]$byPid[0].Name].ExecutablePath } else { '' }
        Add-Finding -Confidence $([Math]::Min(90, 60 + $nx.Count * 2)) -Category 'C2Beacon' -Severity 'High' -Indicator "DGA pattern: $($nx.Count) random-looking names failed to resolve (by $who)" `
            -Evidence ((@($nx | Sort-Object Score -Descending | Select-Object -First 6 | ForEach-Object { "$($_.Name) ($($_.Score))" })) -join ', ') -Path $path -ProcessId $(if ($byPid.Count) { $byPid[0].Name } else { $null }) `
            -Signals @("$($nx.Count) failed lookups of random-looking names (+)") -Action 'Botnets try many generated names until one resolves. Isolate the computer, find the program (DNS client log or Sysmon event 22) and capture its memory.'
    }
    foreach ($d in @($dga | Where-Object { -not ($nx.Count -ge 5 -and $_.Nx) } | Sort-Object Score -Descending | Select-Object -First 15)) {
        $conf = [int](30 + ($d.Score - 0.6) * 75) + $(if ($d.Nx) { 15 } else { 0 })
        Add-Finding -Confidence $conf -Category 'C2Beacon' -Severity $(if ($dga.Count -ge 3) { 'Medium' } else { 'Low' }) -Indicator "Random-looking domain name (possible botnet DGA): $($d.Name)" `
            -Evidence "$($d.Src), DGA score $($d.Score)$(if ($d.Nx) { ', did not resolve' })" -ProcessId $d.Pid -Signals @("$($dga.Count) random-looking name(s) in total") `
            -Action 'Find the program that looked it up (DNS client log, Sysmon event 22 or the EFD Agent live events) and check the name in threat intel.'
    }
}

# ---------------------------------------------------------------- AI: browser history, model files, API keys
Invoke-Check 'Browser history: AI services and mining pools' {
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('EFD_' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    $allAi = @($aiTools | ForEach-Object { $_.D }) | Where-Object { $_ -notin 'openai.com' }
    $rx = New-Object regex ('(?i)https?://(?:[a-z0-9-]+\.)*(' + (($allAi + $poolDomains | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')[/:"]'), 'Compiled'
    try {
        foreach ($u in $userProfiles) {
            $files = @()
            foreach ($v in 'Google\Chrome', 'Microsoft\Edge', 'BraveSoftware\Brave-Browser', 'Vivaldi', 'Opera Software\Opera Stable') {
                $ud = Join-Path $u.FullName "AppData\Local\$v\User Data"
                if (Test-Path -LiteralPath $ud) { $files += @(Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'History' } | Where-Object { Test-Path -LiteralPath $_ }) }
            }
            $ff = Join-Path $u.FullName 'AppData\Roaming\Mozilla\Firefox\Profiles'
            if (Test-Path -LiteralPath $ff) { $files += @(Get-ChildItem -LiteralPath $ff -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'places.sqlite' } | Where-Object { Test-Path -LiteralPath $_ }) }
            $hits = @{}
            foreach ($h in $files) {
                if ((Get-Item -LiteralPath $h -Force).Length -gt 256MB) { continue }
                $copy = Join-Path $tmp ([guid]::NewGuid().ToString('N'))
                try { Copy-Item -LiteralPath $h -Destination $copy -Force -ErrorAction Stop } catch { continue }
                $text = $latin1.GetString([IO.File]::ReadAllBytes($copy))
                foreach ($m in $rx.Matches($text)) { $d = $m.Groups[1].Value.ToLowerInvariant(); if ($hits.ContainsKey($d)) { $hits[$d]++ } else { $hits[$d] = 1 } }
                Remove-Item -LiteralPath $copy -Force -ErrorAction SilentlyContinue
            }
            $byTool = @{}
            foreach ($d in $hits.Keys) {
                $pool = Get-Pool $d
                if ($pool) { Add-Finding -Confidence 80 -Category 'CryptoMiner' -Severity 'Medium' -Indicator "Mining pool website in $($u.Name)'s browser history: $d" -Evidence "$($hits[$d]) reference(s)" -Action 'Ask the user; check for miner software.'; continue }
                $t = Get-AiByDomain $d
                if ($t -and -not (Test-Sanctioned $t)) { if ($byTool.ContainsKey($t.N)) { $byTool[$t.N] += $hits[$d] } else { $byTool[$t.N] = $hits[$d] } }
            }
            foreach ($n in $byTool.Keys) {
                Add-Finding -Confidence 90 -Category 'AIUse' -Severity 'Low' -Indicator "AI service in $($u.Name)'s browser history (not sanctioned): $n" -Evidence "$($byTool[$n]) reference(s) in browser history (page contents are not read)" `
                    -Action 'Remind the user of the AI acceptable-use policy (no confidential data in unapproved AI tools); add it to the sanctioned list if approved.'
            }
        }
    }
    finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

Invoke-Check 'Local AI model files' {
    foreach ($u in $userProfiles) {
        $total = 0L; $count = 0; $examples = @()
        $roots = 'Downloads', 'Documents', 'Desktop', '.cache\huggingface', '.ollama\models', '.lmstudio\models', '.cache\lm-studio\models', 'AppData\Local\nomic.ai', 'jan\models', 'AppData\Roaming\Jan\data\models' |
            ForEach-Object { Join-Path $u.FullName $_ } | Where-Object { Test-Path -LiteralPath $_ }
        foreach ($r in $roots) {
            foreach ($f in @(Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue | Select-Object -First 20000)) {
                $isModel = ($f.Extension -in '.gguf', '.ggml', '.safetensors', '.llamafile') -or ($f.FullName -match '\\\.ollama\\models\\blobs\\sha256-' -and $f.Length -gt 100MB)
                if ($isModel -and $f.Length -gt 50MB) { $total += $f.Length; $count++; if ($examples.Count -lt 3) { $examples += $f.FullName } }
            }
        }
        if ($count -gt 0) {
            Add-Finding -Confidence 90 -Category 'AIUse' -Severity 'Medium' -Indicator "Local LLM model files in $($u.Name)'s profile: $count file(s), $([Math]::Round($total / 1GB, 1)) GB" -Evidence ($examples -join ' | ') -Path $examples[0] `
                -Action 'Local models run outside company controls (no logging, unknown licences, possible malicious weights). Confirm they are approved; remove them if not.'
        }
    }
}

Invoke-Check 'AI service API keys (environment and .env files)' {
    $names = 'OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GEMINI_API_KEY', 'GOOGLE_API_KEY', 'HF_TOKEN', 'HUGGINGFACE_TOKEN', 'HUGGING_FACE_HUB_TOKEN', 'MISTRAL_API_KEY', 'GROQ_API_KEY',
        'DEEPSEEK_API_KEY', 'XAI_API_KEY', 'COHERE_API_KEY', 'PERPLEXITY_API_KEY', 'OPENROUTER_API_KEY', 'AZURE_OPENAI_API_KEY', 'TOGETHER_API_KEY'
    $envs = @(@{ Where = 'Machine'; Get = { param($n) [Environment]::GetEnvironmentVariable($n, 'Machine') } })
    foreach ($sid in @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $path = "Registry::HKEY_USERS\$($sid.PSChildName)\Environment"
        $envs += @{ Where = "User $($sid.PSChildName)"; Get = [scriptblock]::Create("param(`$n) (Get-ItemProperty -LiteralPath '$path' -Name `$n -ErrorAction SilentlyContinue).`$n") }
    }
    foreach ($e in $envs) {
        foreach ($n in $names) {
            $v = & $e.Get $n
            if ($v) { Add-Finding -Confidence 90 -Category 'SecretExposure' -Severity 'Medium' -Indicator "AI API key in an environment variable: $n" -Evidence "$($e.Where): $(Mask $v)" -Action 'Keys in plain environment variables can be stolen by any program. Move it to a secrets manager and rotate it if it may have leaked.' }
        }
    }
    $keyRx = '(sk-ant-[A-Za-z0-9_\-]{20,}|sk-proj-[A-Za-z0-9_\-]{20,}|sk-[A-Za-z0-9]{32,}|AIza[0-9A-Za-z_\-]{35}|hf_[A-Za-z0-9]{30,}|gsk_[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,})'
    $envRoots = @($ExtraScanPath) + @(foreach ($u in $userProfiles) { foreach ($r in 'Documents', 'Desktop', 'source', 'repos', 'projects', 'Downloads', 'OneDrive\Documents', 'OneDrive\Desktop') { Join-Path $u.FullName $r } })
    $seenEnv = @{}
    foreach ($p in @($envRoots | Where-Object { $_ -and (Test-Path -LiteralPath $_) })) {
        $files = @(Get-ChildItem -LiteralPath $p -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { ($_.Name -like '*.env' -or $_.Name -like '.env*') -and $_.Length -lt 1MB -and $_.FullName -notmatch '\\node_modules\\' -and -not $seenEnv.ContainsKey($_.FullName) } | Select-Object -First 500)
        foreach ($f in $files) { $seenEnv[$f.FullName] = $true }
        foreach ($f in @($files)) {
            try { $m = [regex]::Match([IO.File]::ReadAllText($f.FullName), $keyRx) } catch { continue }
            if ($m.Success) { Add-Finding -Confidence 85 -Category 'SecretExposure' -Severity 'High' -Indicator "AI service API key in a file: $($f.Name)" -Evidence "Key $(Mask $m.Value)" -Path $f.FullName -Action 'Rotate the key at the provider, remove it from the file and keep it in a secrets manager. Check the file was not shared or committed to git.' }
        }
    }
}

# ---------------------------------------------------------------- crypto wallets
Invoke-Check 'Cryptocurrency wallets' {
    foreach ($u in $userProfiles) {
        $map = @{ 'Exodus' = 'AppData\Roaming\Exodus\exodus.wallet'; 'Electrum' = 'AppData\Roaming\Electrum\wallets'; 'Atomic Wallet' = 'AppData\Roaming\atomic'
                  'Bitcoin Core' = 'AppData\Roaming\Bitcoin\wallets'; 'Ethereum keystore' = 'AppData\Roaming\Ethereum\keystore'; 'Monero GUI' = 'Documents\Monero\wallets'
                  'Ledger Live' = 'AppData\Roaming\Ledger Live'; 'Trezor Suite' = 'AppData\Roaming\@trezor\suite-desktop'; 'Wasabi Wallet' = 'AppData\Roaming\WalletWasabi'
                  'Guarda' = 'AppData\Roaming\Guarda'; 'Coinomi' = 'AppData\Local\Coinomi'; 'Jaxx Liberty' = 'AppData\Roaming\com.liberty.jaxx'; 'Armory' = 'AppData\Roaming\Armory' }
        foreach ($k in $map.Keys) {
            $p = Join-Path $u.FullName $map[$k]
            if (Test-Path -LiteralPath $p) { Add-Finding -Confidence 95 -Category 'CryptoWallet' -Severity 'Info' -Indicator "Cryptocurrency wallet data ($k) in $($u.Name)'s profile" -Evidence 'Wallet folder present' -Path $p -Action 'Context only. Wallet files are a top target for info-stealers; check the policy for personal wallets on company devices.' }
        }
        $ext = @{ 'nkbihfbeogaeaoehlefnkodbefgpgknn' = 'MetaMask'; 'ejbalbakoplchlghecdalmeeeajnimhm' = 'MetaMask (Edge)'; 'bfnaelmomeimhlpmgjnjophhpkkoljpa' = 'Phantom'
                  'hnfanknocfeofbddgcijnmhnfnkdnaad' = 'Coinbase Wallet'; 'fhbohimaelbohpjbbldcngcnapndodjp' = 'Binance Wallet'; 'ibnejdfjmmkpcnlpebklmnkoeoihofec' = 'TronLink'
                  'egjidjbpglichdcondbcbdnbeeppgdph' = 'Trust Wallet'; 'acmacodkjbdgmoleebolmdjonilkdbch' = 'Rabby'; 'mcohilncbfahbmgdjkbpemcciiolgcge' = 'OKX Wallet' }
        foreach ($v in 'Google\Chrome', 'Microsoft\Edge', 'BraveSoftware\Brave-Browser') {
            $ud = Join-Path $u.FullName "AppData\Local\$v\User Data"
            if (-not (Test-Path -LiteralPath $ud)) { continue }
            foreach ($prof in @(Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue)) {
                foreach ($id in $ext.Keys) {
                    $p = Join-Path $prof.FullName "Extensions\$id"
                    if (Test-Path -LiteralPath $p) { Add-Finding -Confidence 95 -Category 'CryptoWallet' -Severity 'Info' -Indicator "Wallet browser extension ($($ext[$id])) in $($u.Name)'s $($v.Split('\')[-1])" -Evidence "Profile $($prof.Name)" -Path $p -Action 'Context only; wallet extensions are targeted by info-stealers and clipboard hijackers.' }
                }
            }
        }
        foreach ($r in 'Documents', 'Desktop', 'Downloads') {
            $p = Join-Path $u.FullName $r
            if (Test-Path -LiteralPath $p) {
                foreach ($f in @(Get-ChildItem -LiteralPath $p -Recurse -Force -File -Filter 'wallet.dat' -ErrorAction SilentlyContinue | Select-Object -First 10)) {
                    Add-Finding -Confidence 90 -Category 'CryptoWallet' -Severity 'Low' -Indicator "wallet.dat outside a wallet program folder" -Evidence "$($f.Length) bytes" -Path $f.FullName -Action 'Loose wallet files are easy to steal; check whether it belongs to the user and is protected.'
                }
            }
        }
    }
}

# ---------------------------------------------------------------- ransomware (current families)
Invoke-Check 'Ransomware: notes, encrypted files, recovery sabotage, abused drivers' {
    $dirs = @($ExtraScanPath | Where-Object { $_ -and (Test-Path -LiteralPath $_) }) + @(Join-Path $env:SystemDrive '\') + @(Join-Path $env:SystemDrive 'Users\Public')
    foreach ($u in $userProfiles) { foreach ($r in 'Desktop', 'Documents', 'Downloads', 'Pictures', 'OneDrive') { $p = Join-Path $u.FullName $r; if (Test-Path -LiteralPath $p) { $dirs += $p } } }
    $seenFile = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $encrypted = 0; $encExample = ''; $extSeen = @{}; $noteFiles = New-Object System.Collections.Generic.List[object]
    foreach ($d in $dirs) {
        $depth = if ($d -match '^[A-Za-z]:\\$') { 0 } else { 3 }
        $files = if ($depth -eq 0) { Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue } else { Get-ChildItem -LiteralPath $d -Recurse -Depth 5 -File -Force -ErrorAction SilentlyContinue | Select-Object -First 50000 }
        foreach ($f in @($files)) {
            if (-not $seenFile.Add($f.FullName)) { continue }
            if ($f.Name -match $knownNote) { $noteFiles.Add($f) }
            $e = $f.Extension.ToLowerInvariant()
            if ($ransomExt -contains $e) { $encrypted++; $extSeen[$e] = $true; if (-not $encExample) { $encExample = $f.FullName } }
        }
    }
    # One note in Downloads can be a sample or an article; the same note in several folders is how encryption leaves it.
    $noteDirs = @($noteFiles | ForEach-Object { $_.DirectoryName } | Select-Object -Unique).Count
    foreach ($f in @($noteFiles | Select-Object -First 10)) {
        $conf = if ($noteDirs -ge 3) { 92 } elseif ($f.DirectoryName -match '\\Downloads(\\|$)') { 45 } else { 70 }
        Add-Finding -Confidence $conf -Category 'Ransomware' -Severity 'Critical' -Indicator "Ransom note: $($f.Name)" -Evidence "$($f.Length) bytes, written $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')); notes in $noteDirs folder(s)" -Path $f.FullName `
            -Signals @("known ransom note name (+)", $(if ($noteDirs -ge 3) { "same note in $noteDirs folders (+)" })) -Action 'Isolate the computer now, keep it powered on for memory capture, and start incident response. Do not pay or contact the attackers without legal advice.'
    }
    if ($encrypted -ge 5) { Add-Finding -Confidence 80 -Category 'Ransomware' -Severity 'Critical' -Indicator "$encrypted file(s) with ransomware extensions ($((@($extSeen.Keys) | Sort-Object) -join ', '))" -Evidence 'User folders' -Path $encExample -Action 'Isolate the computer, identify the family (ID Ransomware), and restore from offline backups.' }
    elseif ($encrypted -gt 0) { Add-Finding -Confidence 35 -Category 'Ransomware' -Severity 'Medium' -Indicator "$encrypted file(s) with ransomware-like extensions" -Evidence ((@($extSeen.Keys)) -join ', ') -Path $encExample -Action 'Check these files: a few may be legitimate (e.g. .locked); many in one folder means encryption.' }

    $since = (Get-Date).AddDays(-7)
    $events = @()
    try { $events += @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $since } -MaxEvents 20000 -ErrorAction Stop | Where-Object { $_.Message -match $sabotage }) } catch { }
    try { $events += @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $since } -MaxEvents 5000 -ErrorAction Stop | Where-Object { $_.Message -match $sabotage }) } catch { }
    try { $events += @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $since } -MaxEvents 20000 -ErrorAction Stop | Where-Object { $_.Message -match $sabotage }) } catch { }
    foreach ($ev in $events | Select-Object -First 10) {
        $cmd = ([regex]::Match($ev.Message, $sabotage)).Value
        Add-Finding -Confidence 90 -Category 'Ransomware' -Severity 'Critical' -Indicator "Recovery sabotage command (shadow copies / backups deleted): $cmd" -Evidence "$($ev.LogName) event $($ev.Id) at $($ev.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))" -Action 'Ransomware deletes backups right before encrypting. Isolate the computer and investigate the parent process now.'
    }
    foreach ($drv in @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Running' -and $_.PathName })) {
        $leaf = Split-Path ([string]$drv.PathName -replace '^\\\?\?\\', '') -Leaf
        if ($byovd -contains $leaf.ToLowerInvariant()) {
            Add-Finding -Confidence 70 -Category 'Ransomware' -Severity 'Medium' -Indicator "Driver known to be abused to disable security tools (BYOVD): $leaf" -Evidence "Service $($drv.Name), $($drv.DisplayName)" -Path $drv.PathName `
                -Action 'Ransomware gangs load these signed but vulnerable drivers to kill antivirus. If no installed tool needs it (e.g. overclocking or hardware utilities), remove it and turn on the Microsoft vulnerable driver blocklist.'
        }
    }
}

# ---------------------------------------------------------------- deeper hunts: Defender, attack frameworks, command lines, masquerading
Invoke-Check 'Microsoft Defender detections (last 90 days)' {
    $det = $null
    try { $det = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddDays(-90) }) } catch { Skip "Defender not available: $_"; return }
    $names = @{}; try { foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { $names[[string]$t.ThreatID] = $t } } catch { }
    foreach ($d in $det | Sort-Object InitialDetectionTime -Descending | Select-Object -First 30) {
        $t = $names[[string]$d.ThreatID]; $tn = if ($t) { [string]$t.ThreatName } else { "ThreatID $($d.ThreatID)" }
        $cat = if ($tn -match '(?i)ransom') { 'Ransomware' } elseif ($tn -match '(?i)coinminer|miner') { 'CryptoMiner' } elseif ($tn -match '(?i)backdoor|cobalt|sliver|meterpreter|bruteratel|havoc|rat\b|botnet|mirai|emotet|qakbot|icedid|trojan') { 'C2Beacon' } else { 'Malware' }
        $active = [int]$d.ThreatStatusID -notin 2, 3, 4, 6, 103, 105   # quarantined / removed / cleaned / allowed states
        $res = @($d.Resources | Select-Object -First 3) -join ' | '
        $sev = if ($active) { 'Critical' } elseif ($cat -in 'Ransomware', 'C2Beacon') { 'High' } else { 'Medium' }
        Add-Finding -Confidence 95 -Category $cat -Severity $sev -Indicator "Defender detected $tn$(if ($active) { ' (still active)' } else { ' (handled)' })" `
            -Evidence "$($d.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm')); status $($d.ThreatStatusID); by $($d.ProcessName)" -Path (([string]$res) -replace '^(file|process):_', '') `
            -Signals @('Microsoft Defender verdict (+)') -Action $(if ($active) { 'Run a Defender full scan now (Start-MpScan -ScanType FullScan), isolate the computer if it is ransomware or a backdoor, and investigate how it arrived.' } else { 'Defender handled it. Check how it arrived (download, USB, e-mail) and whether anything ran before it was caught.' })
    }
}

Invoke-Check 'Named pipes of attack frameworks (Cobalt Strike, Metasploit, Sliver and others)' {
    $pipes = @([IO.Directory]::GetFiles('\\.\pipe\') | ForEach-Object { $_.Substring(9) })
    $rx = '^(msagent_[0-9a-f]{2,4}|MSSE-\d{1,5}-server|postex_[0-9a-f]{4}|postex_ssh_[0-9a-f]{4}|status_[0-9a-f]{2}|interprocess_[0-9a-f]{2,4}|win_svc|ntsvcs_[0-9a-f]{2,4}|scerpc_[0-9a-f]{2,4}|DserNamePipe\d*|demoagent_\d+|wkssvc_?[0-9a-f]{2}|srvsvc_[0-9a-f]{2}|halfduplex_[0-9a-f]+|fullduplex_[0-9a-f]+|PSEXESVC-.+|RemCom_communicaton|csexecsvc|paexec\w*|svcctl_[0-9a-f]+|isapi_http|isapi_dg|isapi_dg2|sdlrpc|aheec|winsession|lsassw|rpchlp_\d|NamePipe_MoreWindows|pcheap_reuse|spoolssvc_[0-9a-f]+|imaliveinterprocess)$'
    $remote = '^(PSEXESVC-.+|RemCom_communicaton|csexecsvc|paexec\w*)$'
    foreach ($p in $pipes) {
        if ($p -notmatch $rx) { continue }
        $isAdminTool = $p -match $remote
        Add-Finding -Confidence $(if ($isAdminTool) { 45 } else { 80 }) -Category 'C2Beacon' -Severity $(if ($isAdminTool) { 'Medium' } else { 'High' }) -Indicator "Named pipe used by $(if ($isAdminTool) { 'remote-execution tools (PsExec-style, also used by ransomware for spreading)' } else { 'attack frameworks (default C2 pipe name)' }): \\.\pipe\$p" `
            -Evidence 'Open named pipe' -Signals @('default pipe name of a known tool (+)') -Action 'Find the process that owns the pipe (Sysinternals handle.exe -a "\Device\NamedPipe\<name>" or Process Explorer), capture its memory and isolate the computer.'
    }
}

$susCmd = [ordered]@{
    'Encoded PowerShell command'                        = '(?i)\bpowershell(\.exe)?\b.*\s-(e|ec|en|enc|enco|encod|encode|encodedcommand)\s+[A-Za-z0-9+/=]{40,}'
    'PowerShell download cradle'                        = '(?i)(iex|invoke-expression)\s*\(?\s*\(?\s*(new-object\s+(system\.)?net\.webclient|iwr|invoke-webrequest|irm|invoke-restmethod)|downloadstring\s*\(|downloaddata\s*\(|net\.webclient\).download'
    'Hidden, no-profile PowerShell with a web request' = '(?i)powershell.*-w(indowstyle)?\s+h(idden)?.*(http|ftp)s?://'
    'certutil used to download or decode'               = '(?i)certutil(\.exe)?\s+.*(-urlcache|-verifyctl|-decode|-decodehex)'
    'mshta running remote or inline script'             = '(?i)mshta(\.exe)?\s+.*(https?://|javascript:|vbscript:)'
    'rundll32 running script or a DLL from a user folder' = '(?i)rundll32(\.exe)?\s+.*(javascript:|\\(appdata|temp|users\\public|programdata)\\[^,]+\.(dll|dat|tmp|bin)\b)'
    'regsvr32 loading a remote scriptlet (Squiblydoo)'  = '(?i)regsvr32(\.exe)?\s+.*/i:\s*https?://|regsvr32.*scrobj\.dll'
    'bitsadmin download'                                = '(?i)bitsadmin(\.exe)?\s+.*/(transfer|addfile)\s+.*https?://'
    'Script host running a file from a user folder'     = '(?i)(wscript|cscript)(\.exe)?\s+.*\\(appdata|temp|downloads|users\\public)\\.*\.(js|jse|vbs|vbe|wsf|hta)\b'
    'Defender turned off or excluded by command'        = '(?i)(set|add)-mppreference\s+.*(-disablerealtimemonitoring\s+(\$true|1)|-exclusionpath|-exclusionprocess|-exclusionextension)'
    'Credential dumping tool or technique'              = '(?i)(sekurlsa::|lsadump::|comsvcs(\.dll)?[ ,]+#?24\s|comsvcs(\.dll)?,\s*minidump|procdump(64)?(\.exe)?\s+.*-ma\s+.*lsass|ntdsutil.*ifm|reg(\.exe)?\s+save\s+hklm\\(sam|security|system))'
}
$officeParents = 'winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'onenote.exe', 'msaccess.exe', 'mspub.exe', 'visio.exe', 'acrord32.exe', 'acrobat.exe'
$shellKids = 'cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'certutil.exe', 'bitsadmin.exe', 'msbuild.exe', 'installutil.exe'
Invoke-Check 'Suspicious command lines (running programs)' {
    foreach ($p in $procs.Values) {
        $cmd = [string]$p.CommandLine
        if (-not $cmd -or [int]$p.ProcessId -in $script:selfPids) { continue }
        foreach ($k in $susCmd.Keys) {
            if ($cmd -match $susCmd[$k]) {
                $cat = if ($k -match 'Credential') { 'CredentialTheft' } else { 'C2Beacon' }
                Add-Finding -Confidence 65 -Category $cat -Severity 'High' -Indicator "$k (running): $($p.Name)" -Evidence ($cmd.Substring(0, [Math]::Min(400, $cmd.Length))) -Path ([string]$p.ExecutablePath) -ProcessId $p.ProcessId `
                    -Signals @("command line matches: $k (+)") -Action 'Attackers use these built-in tools to download and run their payload ("living off the land"). Check the parent program, capture the process memory, and isolate the computer if it is not an admin task.'
                break
            }
        }
        $parent = if ($procs.ContainsKey([int]$p.ParentProcessId)) { $procs[[int]$p.ParentProcessId] } else { $null }
        if ($parent -and ([string]$parent.Name).ToLowerInvariant() -in $officeParents -and ([string]$p.Name).ToLowerInvariant() -in $shellKids) {
            Add-Finding -Confidence 75 -Category 'C2Beacon' -Severity 'High' -Indicator "Office/PDF app started a command shell: $($parent.Name) -> $($p.Name)" -Evidence ($cmd.Substring(0, [Math]::Min(400, $cmd.Length))) -Path ([string]$p.ExecutablePath) -ProcessId $p.ProcessId `
                -Signals @('document app spawned a shell or script host (+)') -Action 'This is how malicious documents (macros, exploits) start malware. Isolate the computer, keep the document as evidence and capture memory.'
        }
    }
}
Invoke-Check 'Suspicious command lines (event logs, last 7 days)' {
    $since = (Get-Date).AddDays(-7); $got = 0; $srcs = @()
    $logs = @(@{ LogName = 'Security'; Id = 4688 }, @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1 }, @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 })
    $hits = @{}
    foreach ($l in $logs) {
        try { $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $l.LogName; Id = $l.Id; StartTime = $since } -MaxEvents 20000 -ErrorAction Stop); $got += $ev.Count; $srcs += "$($l.LogName) $($l.Id)" } catch { continue }
        foreach ($e in $ev) {
            $m = [string]$e.Message
            if ($m -match 'EFD_Threats\.ps1|EFD_Assess\.ps1') { continue }
            foreach ($k in $susCmd.Keys) {
                if ($m -match $susCmd[$k]) {
                    $line = ([regex]::Match($m, $susCmd[$k])).Value
                    $key = "$k|$line"
                    if (-not $hits.ContainsKey($key)) { $hits[$key] = [PSCustomObject]@{ K = $k; Line = $line; First = $e.TimeCreated; Count = 0; Src = "$($l.LogName) $($l.Id)" } }
                    $hits[$key].Count++; if ($e.TimeCreated -lt $hits[$key].First) { $hits[$key].First = $e.TimeCreated }
                    break
                }
            }
        }
    }
    if (-not $srcs.Count) { Skip 'no process-creation or script-block logs (turn on audit Process Creation with command lines, PowerShell script block logging, or install Sysmon)'; return }
    Note "$got event(s) read from $($srcs -join ', ')"
    foreach ($h in $hits.Values | Sort-Object First -Descending | Select-Object -First 20) {
        $cat = if ($h.K -match 'Credential') { 'CredentialTheft' } else { 'C2Beacon' }
        Add-Finding -Confidence 60 -Category $cat -Severity 'High' -Indicator "$($h.K) (in the logs): $($h.Line)" -Evidence "$($h.Count) time(s), first $($h.First.ToString('yyyy-MM-dd HH:mm')) ($($h.Src))" `
            -Signals @("logged command matches: $($h.K) (+)") -Action 'Check who ran it and from which parent program; if no administrator did, treat the computer as compromised.'
    }
}

Invoke-Check 'Masquerading system processes (wrong folder or parent)' {
    $sys = "$env:SystemRoot\System32\".ToLowerInvariant(); $wow = "$env:SystemRoot\SysWOW64\".ToLowerInvariant()
    $core = @{ 'svchost.exe' = 'services.exe'; 'lsass.exe' = 'wininit.exe'; 'services.exe' = 'wininit.exe'; 'lsm.exe' = 'wininit.exe'; 'winlogon.exe' = ''; 'csrss.exe' = ''; 'smss.exe' = ''; 'wininit.exe' = ''; 'spoolsv.exe' = 'services.exe'; 'taskhostw.exe' = ''; 'dllhost.exe' = ''; 'conhost.exe' = ''; 'rundll32.exe' = ''; 'runtimebroker.exe' = '' }
    $lsass = 0
    foreach ($p in $procs.Values) {
        $n = ([string]$p.Name).ToLowerInvariant(); $exe = [string]$p.ExecutablePath
        if (-not $core.ContainsKey($n)) {
            # Look-alike names (svch0st, lsas, scvhost...) of the core processes.
            if ($n -match '^(svch[o0]st|scvhost|svhost|svchosts|lsas|lsasss|isass|csrsss|crss|winl[o0]gon|expl[o0]rer[^.]|explore|spools?v32)\.exe$' -and $n -notin 'explorer.exe') {
                Add-Finding -Confidence 85 -Category 'C2Beacon' -Severity 'High' -Indicator "Process name imitates a Windows process: $($p.Name)" -Evidence $exe -Path $exe -ProcessId $p.ProcessId -Signals @('look-alike of a core Windows process name (+)') -Action 'Malware uses look-alike names to hide. Capture memory, then quarantine the file and find how it starts.'
            }
            continue
        }
        if ($n -eq 'lsass.exe') { $lsass++ }
        if ($exe -and -not ($exe.ToLowerInvariant().StartsWith($sys) -or $exe.ToLowerInvariant().StartsWith($wow))) {
            Add-Finding -Confidence 85 -Category 'C2Beacon' -Severity 'High' -Indicator "$($p.Name) running outside System32: $exe" -Evidence "PID $($p.ProcessId)" -Path $exe -ProcessId $p.ProcessId -Signals @('core Windows process name in the wrong folder (+)') -Action 'The real one only runs from C:\Windows\System32. Capture memory, quarantine the file and isolate the computer.'
        }
        $want = $core[$n]
        if ($want -and $procs.ContainsKey([int]$p.ParentProcessId)) {
            $par = ([string]$procs[[int]$p.ParentProcessId].Name).ToLowerInvariant()
            if ($par -ne $want -and -not ($n -eq 'svchost.exe' -and $par -in 'svchost.exe', 'msmpeng.exe')) {
                Add-Finding -Confidence 60 -Category 'C2Beacon' -Severity 'Medium' -Indicator "$($p.Name) started by $par (normally $want)" -Evidence "PID $($p.ProcessId), parent PID $($p.ParentProcessId)" -Path $exe -ProcessId $p.ProcessId -Signals @('unexpected parent process (+)') -Action 'Check the parent program; malware starts look-alike system processes to hide in them.'
            }
        }
    }
    if ($lsass -gt 1) { Add-Finding -Confidence 80 -Category 'CredentialTheft' -Severity 'High' -Indicator "$lsass lsass.exe processes running (there should be one)" -Evidence 'Process list' -Signals @('duplicate lsass (+)') -Action 'A second lsass is a classic credential-theft disguise. Capture memory and isolate the computer.' }
}

Invoke-Check 'Ransomware: mass renames in the file system journal (last hours)' {
    if (-not $isAdmin) { Skip 'needs administrator rights (the NTFS change journal)'; return }
    $vol = $env:SystemDrive
    $q = (fsutil usn queryjournal $vol 2>$null) -join "`n"
    $next = [regex]::Match($q, '(?im)^\s*Next Usn\s*:\s*(0x[0-9a-f]+)').Groups[1].Value
    if (-not $next) { $next = [regex]::Match($q, '(?im)^[^:]*Usn[^:]*:\s*(0x[0-9a-f]+)\s*$').Groups[1].Value }
    if (-not $next) { Skip 'NTFS change journal not readable on this drive'; return }
    $start = [Math]::Max([long]0, [Convert]::ToInt64($next, 16) - 24MB)
    $renames = 0; $newExt = @{}; $notes = 0; $rows = 0
    $rxReason = [regex]'0x([0-9a-fA-F]{8}):'
    foreach ($line in @(fsutil usn readjournal $vol "startusn=$start" csv 2>$null)) {
        $m = $rxReason.Match($line)
        if (-not $m.Success) { continue }
        $c = $line.Split(',')
        if ($c.Count -lt 4) { continue }
        $rows++
        $reason = [Convert]::ToInt64($m.Groups[1].Value, 16)
        $name = $c[1].Trim().Trim('"')
        if ($reason -band 0x2000) {
            $renames++
            $e = [IO.Path]::GetExtension($name).ToLowerInvariant()
            if ($e) { if ($newExt.ContainsKey($e)) { $newExt[$e]++ } else { $newExt[$e] = 1 } }
        }
        elseif (($reason -band 0x100) -and $name -match $knownNote) { $notes++ }
    }
    if (-not $rows) { Skip 'NTFS change journal could not be read (fsutil usn readjournal)'; return }
    Note "$rows journal record(s) read"
    $common = '.tmp', '.log', '.etl', '.db', '.dat', '.json', '.xml', '.txt', '.lnk', '.pf', '.partial', '.crdownload', '.part', '.bak', '.old', '.new', '.jpg', '.png', '.ini', '.cab', '.msi', '.exe', '.dll', '.manifest', '.cat', '.mui', '.sqlite', '.journal', '.wal', '.cache', '.ldb'
    foreach ($e in $newExt.Keys) {
        $n = $newExt[$e]
        if ($n -lt 200 -or $e -in $common) { continue }
        $known = $ransomExt -contains $e
        Add-Finding -Confidence $(if ($known) { 90 } else { 55 }) -Category 'Ransomware' -Severity $(if ($known) { 'Critical' } else { 'High' }) -Indicator "Mass rename: $n files renamed to *$e recently" -Evidence "NTFS change journal of $vol (last ~24 MB of records)" `
            -Signals @("$n renames to one extension (+)", $(if ($known) { 'extension used by a known ransomware family (+)' })) -Action 'Encryption renames thousands of files to one new extension. Isolate the computer now (unplug the network), keep it powered on, and start incident response.'
    }
    if ($notes -ge 3) { Add-Finding -Confidence 90 -Category 'Ransomware' -Severity 'Critical' -Indicator "$notes ransom notes created recently (file system journal)" -Evidence "NTFS change journal of $vol" -Signals @('ransom note files created in many folders (+)') -Action 'Isolate the computer now and start incident response.' }
}

Invoke-Check 'AI services exposed to the network (local model servers)' {
    $aiPorts = @{ 11434 = 'Ollama'; 1234 = 'LM Studio'; 8080 = 'llama.cpp / LocalAI'; 5001 = 'KoboldCpp'; 7860 = 'Gradio / text-generation-webui'; 3001 = 'AnythingLLM'; 1337 = 'Jan' }
    foreach ($l in @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -in '0.0.0.0', '::' })) {
        $port = [int]$l.LocalPort
        if (-not $aiPorts.ContainsKey($port) -or -not $procs.ContainsKey([int]$l.OwningProcess)) { continue }
        $pn = ([string]$procs[[int]$l.OwningProcess].Name).ToLowerInvariant()
        $tool = $aiTools | Where-Object { $_.P -contains $pn } | Select-Object -First 1
        if (-not $tool -and $pn -notmatch 'python|node|ollama|lms|kobold|llama') { continue }
        Add-Finding -Confidence 85 -Category 'AIUse' -Severity 'High' -Indicator "AI model server open to the network: $($aiPorts[$port]) on port $port ($pn)" -Evidence "Listening on $($l.LocalAddress):$port (all interfaces, no authentication by default)" -Path ([string]$procs[[int]$l.OwningProcess].ExecutablePath) -ProcessId $l.OwningProcess `
            -Signals @('local AI API reachable from other computers (+)') -Action 'Anyone on the network can use the model and read prompts. Bind it to 127.0.0.1 (e.g. OLLAMA_HOST=127.0.0.1) or block the port in the firewall.'
    }
    foreach ($scope in 'Machine', 'User') {
        $v = [Environment]::GetEnvironmentVariable('OLLAMA_HOST', $scope)
        if ($v -and $v -match '^(https?://)?0\.0\.0\.0') { Add-Finding -Confidence 80 -Category 'AIUse' -Severity 'Medium' -Indicator 'Ollama is set to listen on all interfaces' -Evidence "OLLAMA_HOST=$v ($scope)" -Action 'Set OLLAMA_HOST=127.0.0.1 unless the server is meant to be shared, and then put authentication in front of it.' }
    }
}

# ---------------------------------------------------------------- corroboration: independent evidence for each finding
Invoke-Check 'Corroboration (signature, Defender, threat feeds, YARA, persistence)' {
    Note $feedNote
    if ($yaraExe) { Note "YARA: $($yaraRules.Count) rule file(s)" } else { Note 'YARA engine not found in scripts\Tools (YARA corroboration off)' }
    $hashCache = @{}; $yaraCache = @{}
    $before = $script:findings.Count
    Note "$([Math]::Min(300, $script:findings.Count)) finding(s) checked"
    foreach ($f in @($script:findings | Select-Object -First 300)) {
        if ($f.Category -in 'AIUse', 'CryptoWallet', 'SecretExposure') { continue }   # policy findings: the fact itself is the evidence
        $conf = [int]$f.Confidence; $sig = New-Object System.Collections.Generic.List[string]
        foreach ($x in ([string]$f.Signals -split '; ')) { if ($x) { $sig.Add($x) } }
        $path = [string]$f.Path
        if ((-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) -and $f.ProcessId -and $procs.ContainsKey([int]$f.ProcessId)) { $path = [string]$procs[[int]$f.ProcessId].ExecutablePath }
        if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) {
            $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
            $k = $path.ToLowerInvariant()
            if ($item -and $item.Extension -match '^\.(exe|dll|sys|scr|cpl|ocx)$') {
                $s = Get-Sig $path
                # A trusted signature lowers confidence only when the file itself is the suspect. For command lines, pipes,
                # look-alike names and Defender verdicts the evidence is the behaviour, and attackers abuse signed Windows tools.
                $behaviour = [string]$f.Check -match 'command lines|Masquerading|Named pipes|Defender detections|Running programs'
                if ($behaviour) { }
                elseif ($s.Status -eq 'Valid' -and ($s.Os -or $s.Signer -match '^Microsoft ')) { $conf -= 30; $sig.Add("signed by $($s.Signer) (-)") }
                elseif ($s.Status -eq 'Valid') { $conf -= 15; $sig.Add("signed by $($s.Signer) (-)") }
                elseif ($s.Status -eq 'HashMismatch') { $conf += 25; $sig.Add('signature does not match the file (tampered) (+)') }
                elseif ($s.Status -eq 'NotSigned' -and -not ($sig -match '^unsigned')) { $conf += 10; $sig.Add('unsigned (+)') }
                if ((IsUserWritable $path) -and -not ($sig -match 'user-writable')) { $conf += 10; $sig.Add('runs from a user-writable folder (+)') }
                if ($autoStart.ContainsKey($k)) { $conf += 10; $sig.Add("starts automatically: $($autoStart[$k]) (+)") }
                if ($yaraExe -and $yaraRules.Count -and $item.Length -lt 100MB) {
                    if (-not $yaraCache.ContainsKey($k)) { $out = @(& $yaraExe -w @yaraRules $path 2>$null); $yaraCache[$k] = @($out | ForEach-Object { ($_ -split ' ')[0] } | Where-Object { $_ } | Select-Object -Unique) }
                    if ($yaraCache[$k].Count) { $conf += 30; $sig.Add("YARA: $($yaraCache[$k] -join ', ') (+)") }
                }
            }
            if ($defenderHits.ContainsKey($k) -and -not ($sig -match 'Defender')) { $conf += 30; $sig.Add("Defender detected it: $($defenderHits[$k]) (+)") }
            if ($badHash.Count -and $item -and $item.Length -lt 200MB) {
                if (-not $hashCache.ContainsKey($k)) { try { $hashCache[$k] = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $hashCache[$k] = '' } }
                if ($hashCache[$k] -and $badHash.Contains($hashCache[$k])) { $conf += 40; $sig.Add('SHA-256 is on a threat feed (+)') }
            }
            if ($item -and $item.CreationTime -gt (Get-Date).AddDays(-7)) { $conf += 5; $sig.Add("new file (created $($item.CreationTime.ToString('yyyy-MM-dd'))) (+)") }
        }
        if ($f.RemoteAddress -and $badIp.ContainsKey([string]$f.RemoteAddress) -and -not ($sig -match 'threat feed')) { $conf += 30; $sig.Add("remote address on threat feed: $($badIp[[string]$f.RemoteAddress]) (+)") }
        $conf = [Math]::Max(1, [Math]::Min(99, $conf))
        # Severity follows the evidence: weak single signals are not reported as Critical/High.
        $sev = $f.Severity
        if ($conf -lt 35 -and $sev -in 'Critical', 'High', 'Medium') { $sev = 'Low'; $sig.Add('severity lowered: weak evidence') }
        elseif ($conf -lt 50 -and $sev -in 'Critical', 'High') { $sev = 'Medium'; $sig.Add('severity lowered: needs more evidence') }
        elseif ($conf -ge 85 -and $sev -eq 'Medium' -and $f.Category -in 'C2Beacon', 'CryptoMiner', 'Ransomware', 'CredentialTheft', 'Malware' -and [string]$f.Check -notmatch 'Defender detections') { $sev = 'High'; $sig.Add('severity raised: several independent signals agree') }
        $f.Confidence = $conf; $f.Severity = $sev; $f.Signals = ($sig | Select-Object -Unique) -join '; '
    }
    if ($script:findings.Count -eq $before -and -not $script:findings.Count) { Skip 'no findings to corroborate' }
}

# ---------------------------------------------------------------- output
$sevRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
$sorted = @($findings | Sort-Object @{ e = { $sevRank[$_.Severity] } }, @{ e = { - [int]$_.Confidence } }, Category)
$csv = Join-Path $OutputPath 'Threats_Indicators.csv'
if ($sorted.Count) { $sorted | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8 }
else { '"TimeUtc","Category","Severity","Confidence","Indicator","Evidence","Signals","Path","ProcessId","RemoteAddress","Action","Check"' | Out-File -FilePath $csv -Encoding UTF8 }
# Coverage: every check with its result, so an empty or short list is clearly a clean result and not a silent failure.
$coverage | Export-Csv -Path (Join-Path $OutputPath 'Threats_Coverage.csv') -NoTypeInformation -Encoding UTF8
$counts = @{}; foreach ($s in 'Critical', 'High', 'Medium', 'Low', 'Info') { $counts[$s] = @($findings | Where-Object Severity -eq $s).Count }
$verdict = if ($counts.Critical) { 'CRITICAL - ransomware or active compromise signs: isolate and escalate' }
           elseif ($counts.High) { 'HIGH - botnet/C2, miner or exposed secret found' }
           elseif ($counts.Medium) { 'MEDIUM - suspicious behaviour or unsanctioned local AI' }
           elseif ($counts.Low) { 'LOW - policy findings only (AI use, hints)' }
           else { 'NONE - no botnet, ransomware, AI or crypto indicators found' }
@(
    'EFD - Endpoint Forensics & Detection: threat hunt summary'
    '========================================================='
    "Host        : $env:COMPUTERNAME"
    "Collected   : $((Get-Date).ToUniversalTime().ToString('o')) UTC"
    "Verdict     : $verdict"
    "Sampling    : $SampleSeconds s of new connections"
    "Sanctioned AI tools: $(if ($sanctioned.Count) { $sanctioned -join ', ' } else { '(none set)' })"
    "Evidence    : $feedNote; YARA $(if ($yaraExe) { 'on' } else { 'off' }); Defender history $(if ($defenderHits.Count) { "$($defenderHits.Count) file(s)" } else { 'none' }); administrator $isAdmin"
    "Checks      : $(@($coverage | Where-Object Status -eq 'Clean').Count) clean, $(@($coverage | Where-Object Status -eq 'Findings').Count) with findings, $(@($coverage | Where-Object Status -eq 'Skipped').Count) skipped, $(@($coverage | Where-Object Status -eq 'Error').Count) failed (see Threats_Coverage.csv)"
    "Confidence  : $(@($findings | Where-Object { $_.Confidence -ge 70 }).Count) high (70+), $(@($findings | Where-Object { $_.Confidence -ge 40 -and $_.Confidence -lt 70 }).Count) medium, $(@($findings | Where-Object { $_.Confidence -lt 40 }).Count) low"
    ''
    'Findings by severity'
    ($counts.GetEnumerator() | Sort-Object { $sevRank[$_.Key] } | ForEach-Object { '  {0,-9} {1}' -f $_.Key, $_.Value })
    ''
    'Findings by category'
    ($findings | Group-Object Category | Sort-Object Name | ForEach-Object { '  {0,-15} {1}' -f $_.Name, $_.Count })
    ''
    'Top findings'
    ($sorted | Where-Object { $_.Severity -in 'Critical', 'High', 'Medium' } | Select-Object -First 15 | ForEach-Object { "  [$($_.Severity), confidence $($_.Confidence)] $($_.Category): $($_.Indicator)" })
    ''
    'Checks run'
    ($coverage | ForEach-Object { '  {0,-9} {1} ({2})' -f $_.Status, $_.Check, $_.Detail })
) | ForEach-Object { $_ } | Out-File (Join-Path $OutputPath 'Threats_Summary.txt') -Encoding UTF8
$color = if ($counts.Critical -or $counts.High) { 'Red' } elseif ($counts.Medium) { 'Yellow' } else { 'Green' }
Write-Host "[!] Threat hunt verdict: $verdict" -ForegroundColor $color
Write-Host "    $($findings.Count) finding(s). See Threats_Summary.txt" -ForegroundColor $color

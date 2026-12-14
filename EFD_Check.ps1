<#
.SYNOPSIS
    EFD - static check of one URL or of the URLs inside a file (darkweb, tor2web, IOC and phishing traits).
.DESCRIPTION
    Static analysis only. The URL is NEVER opened, fetched or resolved, and Tor is never started.
      - Onion services: v3 (56 characters), v2 (16 characters, deprecated) and malformed .onion names.
      - tor2web / onion gateways (*.onion.ly, *.onion.ws, ... and "tor2web" in the host).
      - I2P (.i2p) addresses.
      - IOC matches from the EFD IOC file (Type,Value: domain, ip, url, sha256).
      - Heuristics: IP-literal host, punycode (xn--) host, suspicious TLD, user info before the host,
        unusual port, URL shortener, very deep subdomains.
    Input:
      -Url        one URL or bare domain.
      -InputFile  a text-like file (txt, csv, html, json, history export) or a browser database such as
                  Tor Browser / Firefox places.sqlite or Chrome "History". Databases are read as raw bytes and
                  every URL-looking string is extracted, so no SQLite library is needed (deleted records that are
                  still in the file are found too; visit times are not available this way - export the history
                  from the browser for times). Any other file is hashed (SHA-256) for a VirusTotal lookup.
    Optional VirusTotal lookup (only with an API key, from -VirusTotalApiKey or EFD_VT_API_KEY): the URL id
    (base64 of the URL) or the file SHA-256 is looked up at virustotal.com. Nothing is uploaded or submitted.
    Output (in a new UrlCheck_<host>_<time> folder):
      UrlCheck_Indicators.csv  findings with severity (same columns as the other EFD indicator lists)
      UrlCheck_Urls.csv        every URL examined with its traits
      UrlCheck_Summary.txt     verdict and counts
.EXAMPLE
    .\EFD_Check.ps1 -Url 'http://exampleexampleexample.onion/login'
.EXAMPLE
    .\EFD_Check.ps1 -InputFile "$env:APPDATA\Tor Browser\...\places.sqlite" -IocFile .\iocs\darkweb_iocs.csv
#>
[CmdletBinding()]
param(
    [string]$Url,
    [string]$InputFile,
    [string]$IocFile,
    [string]$OutputRoot,
    [string]$OutputPath,
    [string]$VirusTotalApiKey = $env:EFD_VT_API_KEY,
    [ValidateRange(0, 500)]
    [int]$VirusTotalMax = 20,
    [ValidateRange(0, 600)]
    [int]$VirusTotalDelaySec = 16,
    [ValidateRange(1, 1000000)]
    [int]$MaxUrls = 20000,
    [ValidateRange(1, 2048)]
    [int]$MaxFileMB = 512
)

$ErrorActionPreference = 'Stop'
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path } elseif ($env:ProgramFiles -and (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'EFD\scripts'))) { Join-Path $env:ProgramFiles 'EFD\scripts' } else { (Get-Location).ProviderPath }
if (-not $Url -and -not $InputFile) { throw 'Give -Url or -InputFile.' }
if ($InputFile -and -not (Test-Path -LiteralPath $InputFile -PathType Leaf)) { throw "Input file not found: $InputFile" }
if (-not $OutputPath) {
    if (-not $OutputRoot) { $OutputRoot = Join-Path $scriptDir 'IR_Collection' }
    $OutputPath = Join-Path $OutputRoot ("UrlCheck_{0}_{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss'))
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$errorLog = Join-Path $OutputPath 'UrlCheck_Errors.log'
Write-Host "[*] EFD file/URL check (static: nothing is opened or fetched). Output: $OutputPath" -ForegroundColor Green

$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding {
    param([string]$Category, [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')][string]$Severity,
          [string]$Indicator, [string]$Evidence, [string]$Path, [string]$RemoteAddress, [string]$Action)
    $script:findings.Add([PSCustomObject]@{
        TimeUtc = (Get-Date).ToUniversalTime().ToString('o'); Category = $Category; Severity = $Severity
        Indicator = $Indicator; Evidence = $Evidence; Path = $Path; ProcessId = ''; RemoteAddress = $RemoteAddress; Action = $Action
    })
}

# ---------------------------------------------------------------- reference data

$knownOnions = @{
    'facebookwkhpilnemxj7asaniu7vnjjbiltxjqhye3mhbshg7kx5tfyd.onion' = 'Facebook'
    'duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion' = 'DuckDuckGo'
    'protonmailrmez3lotccipshtkleegetolb73fuirgj7r4o4vfu7ozyd.onion' = 'Proton Mail'
    'bbcnewsd73hkzno2ini43t4gblxvycyac5aw4gnv7t2rccijh7745uqd.onion' = 'BBC News'
    'nytimesn7cgmftshazwhfgzm37qxb44r64ytbb2dj3x62d2lljsciiyd.onion' = 'New York Times'
    'ciadotgov4sjwlzihbbgxnqg3xiyrg7so2r2o3lt5wz5ypk4sxyjstad.onion' = 'CIA'
    '2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion' = 'Tor Project'
}
$tor2webHosts = '\.onion\.(ly|ws|pet|city|cab|link|to|sh|moe|re|top|lu|dog|in\.net|direct|live|nz|si)$|\.onion\.[a-z0-9-]+\.[a-z]{2,}$|\.onion\.[a-z]{2,}$|tor2web|onion\.to$|onion\.cab$|onion\.city$'
$suspiciousTlds = 'zip', 'mov', 'top', 'xyz', 'tk', 'ml', 'ga', 'cf', 'gq', 'icu', 'cyou', 'rest', 'click', 'country', 'kim', 'work', 'buzz', 'lol', 'quest', 'cam', 'sbs', 'bond', 'cfd', 'monster', 'support', 'live'
$shorteners = 'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'ow.ly', 'rebrand.ly', 'shorturl.at', 'tiny.cc', 'rb.gy', 'v.gd', 'buff.ly'

$ioc = @{ domain = @{}; ip = @{}; url = @{}; sha256 = @{} }
if ($IocFile -and (Test-Path -LiteralPath $IocFile)) {
    try {
        foreach ($r in @(Import-Csv -LiteralPath $IocFile | Where-Object { $_.PSObject.Properties['Type'] -and $_.Type -and $_.Value -and $_.Type -notmatch '^\s*#' })) {
            $t = $r.Type.Trim().ToLowerInvariant(); $v = $r.Value.Trim().ToLowerInvariant()
            $desc = if ($r.PSObject.Properties['Description']) { $r.Description } else { '' }
            if ($ioc.ContainsKey($t)) { $ioc[$t][$v] = $desc }
        }
        Write-Host "[+] IOC file loaded: $IocFile" -ForegroundColor Green
    } catch { Write-Host "[!] IOC file not read: $_" -ForegroundColor Yellow }
}

# ---------------------------------------------------------------- gather URLs

$urlRegex = '(?i)\b(?:(?:https?|ftp|wss?)://[^\s"''<>\x00-\x1f\\^`{|}]{3,2048}|[a-z2-7]{56}\.onion\b[^\s"''<>\x00-\x1f]*|[a-z2-7]{16}\.onion\b[^\s"''<>\x00-\x1f]*|[a-z0-9.-]+\.i2p\b[^\s"''<>\x00-\x1f]*)'
$urls = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$source = ''
$fileSha = $null

if ($Url) {
    [void]$urls.Add($Url.Trim())
    $source = 'Pasted URL'
}
if ($InputFile) {
    $fi = Get-Item -LiteralPath $InputFile
    $source = $fi.FullName
    if ($fi.Length -gt $MaxFileMB * 1MB) { throw "File is larger than $MaxFileMB MB." }
    $fileSha = (Get-FileHash -LiteralPath $fi.FullName -Algorithm SHA256).Hash
    Write-Host "[*] Reading $($fi.Name) ($([math]::Round($fi.Length / 1KB)) KB, SHA-256 $fileSha)" -ForegroundColor Cyan
    # Read a copy so a browser that has the database open is not disturbed (and a locked file can still be read).
    $bytes = $null
    try { $bytes = [IO.File]::ReadAllBytes($fi.FullName) }
    catch {
        $fs = [IO.File]::Open($fi.FullName, 'Open', 'Read', 'ReadWrite')
        try { $bytes = New-Object byte[] $fs.Length; [void]$fs.Read($bytes, 0, $bytes.Length) } finally { $fs.Dispose() }
    }
    $isSqlite = $bytes.Length -ge 16 -and [Text.Encoding]::ASCII.GetString($bytes, 0, 15) -eq 'SQLite format 3'
    # Latin-1 maps every byte to one character, so URLs stored as UTF-8/ASCII inside binary files are kept intact.
    $text = [Text.Encoding]::GetEncoding(28591).GetString($bytes)
    if (-not $isSqlite -and $bytes.Length -ge 2 -and $bytes[1] -eq 0) { $text += "`n" + [Text.Encoding]::Unicode.GetString($bytes) }
    foreach ($m in [regex]::Matches($text, $urlRegex)) {
        if ($urls.Count -ge $MaxUrls) { break }
        [void]$urls.Add($m.Value.TrimEnd('.', ',', ';', ')', ']', "'"))
    }
    $kind = if ($isSqlite) { 'SQLite database (read raw; places.sqlite / History)' } else { 'file' }
    Add-Finding -Category 'UrlCheck' -Severity 'Info' -Indicator "Input: $($fi.Name)" -Evidence "$kind, $($urls.Count) URL(s) found, SHA256=$fileSha" -Path $fi.FullName -Action 'Context'
    if ($urls.Count -ge $MaxUrls) { Add-Finding -Category 'Coverage' -Severity 'Info' -Indicator "URL limit reached ($MaxUrls)" -Evidence 'Some URLs were not examined' -Path $fi.FullName -Action 'Re-run with a larger -MaxUrls' }
}
Write-Host "[+] $($urls.Count) URL(s) to examine" -ForegroundColor Green

# ---------------------------------------------------------------- examine (static)

function Split-Url {
    param([string]$U)
    $s = $U.Trim()
    if ($s -notmatch '^[a-z][a-z0-9+.-]*://') { $s = 'http://' + $s }
    $m = [regex]::Match($s, '^(?<scheme>[a-z][a-z0-9+.-]*)://(?:(?<user>[^@/?#]*)@)?(?<host>\[[0-9a-f:.]+\]|[^:/?#]+)(?::(?<port>\d{1,5}))?(?<rest>[/?#].*)?$', 'IgnoreCase')
    if (-not $m.Success) { return $null }
    [PSCustomObject]@{
        Scheme = $m.Groups['scheme'].Value.ToLowerInvariant(); User = $m.Groups['user'].Value
        Host = $m.Groups['host'].Value.ToLowerInvariant().TrimEnd('.'); Port = $m.Groups['port'].Value; Rest = $m.Groups['rest'].Value
    }
}

$rows = New-Object System.Collections.Generic.List[object]
$seenFinding = @{}
$rankOf = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
$sev = 'Info'
function Up([string]$s) { if ($script:rankOf[$s] -lt $script:rankOf[$script:sev]) { $script:sev = $s } }
function Add-UrlFinding {
    param($Severity, $Category, $Indicator, $UrlText, $Host_, $Action)
    $key = "$Category|$Host_|$Indicator"
    if ($script:seenFinding.ContainsKey($key)) { return }
    $script:seenFinding[$key] = $true
    $ra = if ($Host_ -match '^\d{1,3}(\.\d{1,3}){3}$') { $Host_ } else { '' }
    Add-Finding -Category $Category -Severity $Severity -Indicator $Indicator -Evidence ("URL: " + $UrlText.Substring(0, [Math]::Min(300, $UrlText.Length))) -Path $source -RemoteAddress $ra -Action $Action
}

foreach ($u in $urls) {
    $p = Split-Url $u
    if (-not $p) { continue }
    $h = $p.Host
    $traits = New-Object System.Collections.Generic.List[string]
    $sev = 'Info'

    if ($h -match '(^|\.)([a-z2-7]{56})\.onion$') {
        $name = $Matches[2] + '.onion'
        if ($knownOnions.ContainsKey($name)) { $traits.Add("Known onion ($($knownOnions[$name]))"); Up 'Low'; Add-UrlFinding 'Low' 'Onion' "Onion v3 service of $($knownOnions[$name]): $name" $u $h 'Known legitimate onion mirror: record and review policy' }
        else { $traits.Add('Onion v3'); Up 'High'; Add-UrlFinding 'High' 'Onion' "Onion v3 service: $name" $u $h 'Darkweb address: check it in threat intelligence and find who used it' }
    } elseif ($h -match '(^|\.)([a-z2-7]{16})\.onion$') {
        $traits.Add('Onion v2 (deprecated)'); Up 'High'
        Add-UrlFinding 'High' 'Onion' "Onion v2 service (deprecated since 2021, unreachable on current Tor): $($Matches[2]).onion" $u $h 'Old darkweb address: likely from an old list, history or malware config'
    } elseif ($h -match '\.onion$') {
        $traits.Add('Malformed onion'); Up 'Medium'
        Add-UrlFinding 'Medium' 'Onion' "Malformed .onion name: $h" $u $h 'Not a valid onion address: check for typos or obfuscation'
    } elseif ($h -match $tor2webHosts -or $h -match '\.onion\.') {
        $traits.Add('tor2web gateway'); Up 'High'
        Add-UrlFinding 'High' 'Tor2web' "tor2web gateway (onion service reached from the normal web): $h" $u $h 'Block the gateway domain at the proxy/DNS filter and find who used it'
    } elseif ($h -match '\.i2p$') {
        $traits.Add('I2P'); Up 'High'
        Add-UrlFinding 'High' 'I2P' "I2P eepsite: $h" $u $h 'Anonymity network address: check I2P software and policy'
    }

    # IOC matches (exact host, parent domains, IP, full URL)
    $labels = $h.Split('.')
    for ($i = 0; $i -lt $labels.Count - 1; $i++) {
        $d = ($labels[$i..($labels.Count - 1)] -join '.')
        if ($ioc.domain.ContainsKey($d)) { $traits.Add("IOC domain $d"); Up 'Critical'; Add-UrlFinding 'Critical' 'IOC' ("IOC domain=$d" + $(if ($ioc.domain[$d]) { " ($($ioc.domain[$d]))" } else { '' })) $u $h 'Known-bad address from threat intel: block and investigate' }
    }
    if ($ioc.ip.ContainsKey($h.Trim('[', ']'))) { $traits.Add('IOC ip'); Up 'Critical'; Add-UrlFinding 'Critical' 'IOC' "IOC ip=$h" $u $h 'Known-bad address from threat intel: block and investigate' }
    $ul = $u.ToLowerInvariant()
    foreach ($k in $ioc.url.Keys) { if ($ul.StartsWith($k)) { $traits.Add('IOC url'); Up 'Critical'; Add-UrlFinding 'Critical' 'IOC' "IOC url=$k" $u $h 'Known-bad URL from threat intel: block and investigate'; break } }

    # phishing / evasion heuristics
    if ($h -match '^\d{1,3}(\.\d{1,3}){3}$' -or $h -match '^\[[0-9a-f:.]+\]$') { $traits.Add('IP-literal host'); Up 'Medium'; Add-UrlFinding 'Medium' 'UrlCheck' "IP-literal host in URL: $h" $u $h 'Links to a raw IP are common in malware and phishing: check the IP reputation' }
    if ($h -match '(^|\.)xn--') { $traits.Add('Punycode'); Up 'Medium'; Add-UrlFinding 'Medium' 'UrlCheck' "Punycode (xn--) host, possible look-alike domain: $h" $u $h 'Decode the name and compare with the brand it imitates' }
    if ($p.User) { $traits.Add('User info before host'); Up 'Medium'; Add-UrlFinding 'Medium' 'UrlCheck' "URL with userinfo before the host (@ trick): $h" $u $h 'The real host is after the @: treat as phishing' }
    $tld = $labels[-1]
    if ($suspiciousTlds -contains $tld) { $traits.Add("Suspicious TLD .$tld"); Up 'Low'; Add-UrlFinding 'Low' 'UrlCheck' "Suspicious TLD .$tld (often abused): $h" $u $h 'Check the domain age and reputation' }
    if ($shorteners -contains $h) { $traits.Add('URL shortener'); Up 'Low'; Add-UrlFinding 'Low' 'UrlCheck' "URL shortener hides the destination: $h" $u $h 'Expand it with a safe preview service before anyone opens it' }
    if ($p.Port -and $p.Port -notin '80', '443', '8080', '8443') { $traits.Add("Port $($p.Port)"); Up 'Low'; Add-UrlFinding 'Low' 'UrlCheck' "Unusual port $($p.Port): $h" $u $h 'Check what service the link points to' }
    if ($labels.Count -ge 6) { $traits.Add('Deep subdomains'); Up 'Low'; Add-UrlFinding 'Low' 'UrlCheck' "Very deep subdomain chain ($($labels.Count) labels): $h" $u $h 'Long host names often hide the real domain' }

    $rows.Add([PSCustomObject]@{ Url = $u; Host = $h; Scheme = $p.Scheme; Port = $p.Port; Severity = $sev; Traits = ($traits -join '; '); VirusTotal = '' })
}

# ---------------------------------------------------------------- optional VirusTotal lookups (no submission)

if ($VirusTotalApiKey) {
    Write-Host '[*] VirusTotal lookups (URL id / SHA-256 only; nothing is submitted)' -ForegroundColor Cyan
    $n = 0
    $queue = @()
    if ($fileSha) { $queue += [PSCustomObject]@{ Kind = 'file'; Id = $fileSha; Label = (Split-Path $InputFile -Leaf); Row = $null } }
    foreach ($r in @($rows | Sort-Object { @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }[$_.Severity] })) {
        if ($r.Host -match '\.onion$|\.i2p$') { continue }    # VirusTotal has nothing useful for these; keep them private
        $id = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($r.Url)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        $queue += [PSCustomObject]@{ Kind = 'url'; Id = $id; Label = $r.Url; Row = $r }
    }
    foreach ($q in @($queue | Select-Object -First $VirusTotalMax)) {
        if ($n -gt 0 -and $VirusTotalDelaySec) { Start-Sleep -Seconds $VirusTotalDelaySec }
        $n++
        $api = if ($q.Kind -eq 'file') { "https://www.virustotal.com/api/v3/files/$($q.Id)" } else { "https://www.virustotal.com/api/v3/urls/$($q.Id)" }
        try {
            $resp = Invoke-RestMethod -Uri $api -Headers @{ 'x-apikey' = $VirusTotalApiKey } -TimeoutSec 60 -ErrorAction Stop
            $st = $resp.data.attributes.last_analysis_stats
            $mal = [int]$st.malicious; $sus = [int]$st.suspicious
            $ev = "VirusTotal: $mal malicious, $sus suspicious, $([int]$st.harmless) harmless, $([int]$st.undetected) undetected"
            if ($q.Row) { $q.Row.VirusTotal = "$mal/$sus" }
            if ($mal -ge 5) { Add-Finding -Category 'VirusTotal' -Severity 'Critical' -Indicator "VirusTotal: $mal engines flag $($q.Label)" -Evidence $ev -Path $source -Action 'Confirmed malicious: block and investigate who received or opened it' }
            elseif ($mal -gt 0 -or $sus -gt 0) { Add-Finding -Category 'VirusTotal' -Severity 'High' -Indicator "VirusTotal: $mal malicious / $sus suspicious for $($q.Label)" -Evidence $ev -Path $source -Action 'Low detection count: review the engines and the context' }
            else { Add-Finding -Category 'VirusTotal' -Severity 'Info' -Indicator "VirusTotal: no detections for $($q.Label)" -Evidence $ev -Path $source -Action 'Zero detections does not prove it is safe' }
        } catch {
            $code = $null; try { $code = [int]$_.Exception.Response.StatusCode } catch {}
            if ($code -eq 404) {
                if ($q.Row) { $q.Row.VirusTotal = 'unknown' }
                Add-Finding -Category 'VirusTotal' -Severity 'Info' -Indicator "Unknown to VirusTotal: $($q.Label)" -Evidence 'Not in the VirusTotal database (it was not submitted)' -Path $source -Action 'Never-seen items deserve a closer look'
            } else {
                "[$(Get-Date -Format o)] VirusTotal $($q.Kind) $($q.Id): $_" | Out-File $errorLog -Append -Encoding UTF8
                if ($code -in 401, 403, 429) { Write-Host "    [!] VirusTotal returned $code; stopping lookups" -ForegroundColor Yellow; break }
            }
        }
    }
    Write-Host "    [+] $n VirusTotal lookup(s)" -ForegroundColor Green
} else {
    Write-Host '[-] No VirusTotal API key (Dashboard Settings); lookups skipped' -ForegroundColor Yellow
}

if (-not ($findings | Where-Object { $_.Severity -ne 'Info' })) {
    Add-Finding -Category 'UrlCheck' -Severity 'Info' -Indicator 'No darkweb, IOC or phishing traits found' -Evidence "$($rows.Count) URL(s) examined statically" -Path $source -Action 'No action needed'
}

# ---------------------------------------------------------------- output

$sevRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
$header = 'TimeUtc', 'Category', 'Severity', 'Indicator', 'Evidence', 'Path', 'ProcessId', 'RemoteAddress', 'Action'
$sorted = @($findings | Sort-Object @{ e = { $sevRank[$_.Severity] } }, Category)
$sorted | Select-Object $header | Export-Csv -Path (Join-Path $OutputPath 'UrlCheck_Indicators.csv') -NoTypeInformation -Encoding UTF8
if ($rows.Count) { $rows | Sort-Object @{ e = { $sevRank[$_.Severity] } }, Host | Export-Csv -Path (Join-Path $OutputPath 'UrlCheck_Urls.csv') -NoTypeInformation -Encoding UTF8 }
else { '"Url","Host","Scheme","Port","Severity","Traits","VirusTotal"' | Out-File (Join-Path $OutputPath 'UrlCheck_Urls.csv') -Encoding UTF8 }

$counts = @{}
foreach ($s in 'Critical', 'High', 'Medium', 'Low', 'Info') { $counts[$s] = @($findings | Where-Object Severity -eq $s).Count }
$verdict = if ($counts.Critical) { 'CRITICAL - IOC match or confirmed malicious' }
           elseif ($counts.High) { 'HIGH - darkweb (onion / tor2web / I2P) address' }
           elseif ($counts.Medium) { 'MEDIUM - phishing or evasion traits' }
           elseif ($counts.Low) { 'LOW - weak traits only, review manually' }
           else { 'NONE - no darkweb, IOC or phishing traits found' }
@(
    'EFD - file / URL check (static)'
    '==============================='
    "Host        : $env:COMPUTERNAME"
    "Checked     : $((Get-Date).ToUniversalTime().ToString('o')) UTC"
    "Input       : $source"
    "Verdict     : $verdict"
    "URLs        : $($rows.Count)"
    "VirusTotal  : $(if ($VirusTotalApiKey) { 'lookups enabled (no submission)' } else { '(off)' })"
    ''
    'Findings by severity'
    $(foreach ($s in 'Critical', 'High', 'Medium', 'Low', 'Info') { '  {0,-9} {1}' -f $s, $counts[$s] })
    ''
    'The URL(s) were not opened, fetched or resolved, and Tor was not started.'
) | ForEach-Object { $_ } | Out-File (Join-Path $OutputPath 'UrlCheck_Summary.txt') -Encoding UTF8

Get-ChildItem -LiteralPath $OutputPath -File | Where-Object Name -ne 'SHA256_Manifest.csv' | Get-FileHash -Algorithm SHA256 |
    Select-Object @{n = 'File'; e = { Split-Path $_.Path -Leaf } }, Hash |
    Export-Csv -Path (Join-Path $OutputPath 'SHA256_Manifest.csv') -NoTypeInformation -Encoding UTF8

$color = if ($counts.Critical -or $counts.High) { 'Red' } elseif ($counts.Medium) { 'Yellow' } else { 'Green' }
Write-Host "[!] Verdict: $verdict" -ForegroundColor $color
Write-Host "[+] File/URL check complete: $OutputPath" -ForegroundColor Green

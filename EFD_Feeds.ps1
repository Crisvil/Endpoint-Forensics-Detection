<#
.SYNOPSIS
    EFD - Endpoint Forensics & Detection: threat intelligence feeds into the local IOC store.
.DESCRIPTION
    Downloads public feeds and merges them with the bundled / signature-pack IOCs:
      URLhaus recent URLs, ThreatFox recent IOCs (IP:port, domains, URLs, SHA-256),
      MalwareBazaar recent SHA-256, Feodo Tracker botnet C2 IPs, Tor Project exit-node list.
    Output (in <IocDir>\feeds):
      combined_iocs.csv     Type,Value,Description  (used by EFD.ps1 and EFD_Check.ps1)
      combined_hashes.txt   SHA-256 list            (used by EFD_Scan.ps1)
      combined_relays.txt   Tor relay / exit IPs     (used by EFD.ps1)
      feeds_status.json     per-feed result and counts
      cache\*.txt           last good download of each feed (used when a download fails: offline cache)
    A failing feed never stops the others; it falls back to its cache.
    Only the feed files are downloaded. Nothing from the feeds is opened, visited or executed.
.PARAMETER IocDir
    The scripts\iocs folder (default: next to this script). Write access needed (the EFD Agent runs as SYSTEM).
.PARAMETER AuthKey
    Optional abuse.ch Auth-Key, sent as the Auth-Key header to the abuse.ch feeds.
.PARAMETER Offline
    Rebuild the combined files from the cache only (no downloads).
.EXAMPLE
    .\EFD_Feeds.ps1
.EXAMPLE
    .\EFD_Feeds.ps1 -IocDir C:\Temp\iocs -Only Feodo,TorExits
#>
[CmdletBinding()]
param(
    [string]$IocDir,
    [string]$AuthKey = $env:EFD_ABUSECH_KEY,
    [string[]]$Only = @(),
    [switch]$Offline,
    [ValidateRange(5, 600)]
    [int]$TimeoutSec = 90,
    [string]$OutputRoot,
    [string]$OutputPath
)

$ErrorActionPreference = 'Continue'
$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path } elseif ($env:ProgramFiles -and (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'EFD\scripts'))) { Join-Path $env:ProgramFiles 'EFD\scripts' } else { (Get-Location).ProviderPath }
if (-not $IocDir) { $IocDir = Join-Path $scriptDir 'iocs' }
$Only = @($Only | ForEach-Object { "$_" -split '[,|]' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$feedDir = Join-Path $IocDir 'feeds'
$cacheDir = Join-Path $feedDir 'cache'
New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$feeds = @(
    @{ Name = 'URLhaus';       Url = 'https://urlhaus.abuse.ch/downloads/csv_recent/';            AbuseCh = $true }
    @{ Name = 'ThreatFox';     Url = 'https://threatfox.abuse.ch/export/csv/recent/';             AbuseCh = $true }
    @{ Name = 'MalwareBazaar'; Url = 'https://bazaar.abuse.ch/export/txt/sha256/recent/';         AbuseCh = $true }
    @{ Name = 'Feodo';         Url = 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt';   AbuseCh = $true }
    @{ Name = 'TorExits';      Url = 'https://check.torproject.org/torbulkexitlist';              AbuseCh = $false }
)

$iocs = New-Object System.Collections.Generic.List[object]
$hashes = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$relays = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$seenIoc = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$status = New-Object System.Collections.Generic.List[object]
$ipRe = '^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$'
$shaRe = '^[0-9a-fA-F]{64}$'
$domRe = '^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z][a-z0-9-]{1,62}$'

function Add-Ioc([string]$t, [string]$v, [string]$d) {
    if (-not $v) { return 0 }
    $v = $v.Trim()
    switch ($t) {
        'ip' { if ($v -notmatch $ipRe) { return 0 } }
        'domain' { $v = $v.ToLowerInvariant().TrimEnd('.'); if ($v -notmatch $domRe) { return 0 } }
        'url' { if ($v -notmatch '^(?i)(https?|ftp)://\S{4,2048}$') { return 0 } }
    }
    if (-not $script:seenIoc.Add("$t|$v")) { return 0 }
    $script:iocs.Add([PSCustomObject]@{ Type = $t; Value = $v; Description = $d })
    return 1
}

function Get-Feed($f) {
    $cache = Join-Path $cacheDir ($f.Name + '.txt')
    $r = [ordered]@{ Feed = $f.Name; Url = $f.Url; Downloaded = $false; FromCache = $false; Error = ''; Bytes = 0; Added = 0; CacheTimeUtc = '' }
    if (-not $Offline) {
        try {
            $h = @{ 'User-Agent' = 'EFD-ThreatIntel/3.5' }
            if ($f.AbuseCh -and $AuthKey) { $h['Auth-Key'] = $AuthKey }
            $tmp = $cache + '.part'
            Invoke-WebRequest -Uri $f.Url -Headers $h -UseBasicParsing -TimeoutSec $TimeoutSec -OutFile $tmp -ErrorAction Stop
            $len = (Get-Item -LiteralPath $tmp).Length
            if ($len -lt 20) { throw "feed answered with only $len bytes" }
            $head = Get-Content -LiteralPath $tmp -TotalCount 3 -ErrorAction SilentlyContinue | Out-String
            if ($head -match '(?i)<html|unauthori[sz]ed|auth-key') { throw 'feed answered with an error page (an abuse.ch Auth-Key may be required)' }
            Move-Item -LiteralPath $tmp -Destination $cache -Force
            $r.Downloaded = $true
        } catch {
            $r.Error = $_.Exception.Message
            if ($f.AbuseCh -and $r.Error -match '\((401|403|410)\)') { $r.Error += $(if ($AuthKey) { ' - check the abuse.ch Auth-Key' } else { ' - abuse.ch now requires a free Auth-Key (https://auth.abuse.ch); enter it in EFD Settings > Threat intel' }) }
            Remove-Item -LiteralPath ($cache + '.part') -Force -ErrorAction SilentlyContinue
        }
    }
    if (Test-Path -LiteralPath $cache) {
        $r.FromCache = -not $r.Downloaded
        $r.Bytes = (Get-Item -LiteralPath $cache).Length
        $r.CacheTimeUtc = (Get-Item -LiteralPath $cache).LastWriteTimeUtc.ToString('o')
        return @{ Status = $r; Lines = [IO.File]::ReadAllLines($cache) }
    }
    if (-not $r.Error) { $r.Error = 'no download (offline) and no cache yet' }
    return @{ Status = $r; Lines = @() }
}

foreach ($f in $feeds) {
    if ($Only.Count -and $Only -notcontains $f.Name) { continue }
    Write-Host "[*] $($f.Name): $($f.Url)" -ForegroundColor Cyan
    $res = Get-Feed $f
    $st = $res.Status
    $n = 0
    try {
        $data = @($res.Lines | Where-Object { $_ -and -not $_.StartsWith('#') })
        switch ($f.Name) {
            'URLhaus' {
                foreach ($row in ($data | ConvertFrom-Csv -Header 'id', 'dateadded', 'url', 'url_status', 'last_online', 'threat', 'tags', 'urlhaus_link', 'reporter')) {
                    $n += Add-Ioc 'url' $row.url ('URLhaus: ' + ((@($row.threat, $row.tags) | Where-Object { $_ }) -join ' '))
                }
            }
            'ThreatFox' {
                $hdr = 'first_seen_utc', 'ioc_id', 'ioc_value', 'ioc_type', 'threat_type', 'fk_malware', 'malware_alias', 'malware_printable', 'last_seen_utc', 'confidence_level', 'reference', 'tags', 'anonymous', 'reporter'
                foreach ($row in ($data | ForEach-Object { $_ -replace '",\s+"', '","' } | ConvertFrom-Csv -Header $hdr)) {
                    $v = "$($row.ioc_value)".Trim(); $desc = "ThreatFox: $($row.malware_printable) $($row.threat_type)".Trim()
                    switch ("$($row.ioc_type)".Trim()) {
                        'ip:port'     { $n += Add-Ioc 'ip' (($v -split ':')[0]) $desc }
                        'domain'      { $n += Add-Ioc 'domain' $v $desc }
                        'url'         { $n += Add-Ioc 'url' $v $desc }
                        'sha256_hash' { if ($v -match $shaRe -and $hashes.Add($v.ToUpperInvariant())) { $n++ } }
                    }
                }
            }
            'MalwareBazaar' { foreach ($l in $data) { $v = $l.Trim(); if ($v -match $shaRe -and $hashes.Add($v.ToUpperInvariant())) { $n++ } } }
            'Feodo'         { foreach ($l in $data) { $n += Add-Ioc 'ip' $l.Trim() 'Feodo Tracker: botnet C2 server' } }
            'TorExits'      { foreach ($l in $data) { $v = $l.Trim(); if ($v -match $ipRe -and $relays.Add($v)) { $n++ } } }
        }
    } catch { $st.Error = ($st.Error + ' parse: ' + $_.Exception.Message).Trim() }
    $st.Added = $n
    $msg = if ($st.Downloaded) { 'downloaded' } elseif ($st.FromCache -and $Offline) { "offline: using cache from $($st.CacheTimeUtc)" } elseif ($st.FromCache) { "download failed ($($st.Error)); using cache from $($st.CacheTimeUtc)" } else { "FAILED: $($st.Error)" }
    Write-Host ("    [{0}] {1}: {2} indicators" -f $(if ($st.Downloaded) { '+' } else { '!' }), $msg, $n) -ForegroundColor $(if ($st.Downloaded) { 'Green' } else { 'Yellow' })
    $status.Add([PSCustomObject]$st)
}

# Merge with the bundled and signature-pack lists so one file holds everything.
foreach ($base in @((Join-Path $IocDir 'updates\darkweb_iocs.csv'), (Join-Path $IocDir 'darkweb_iocs.csv'))) {
    if (Test-Path -LiteralPath $base) {
        try { foreach ($r in Import-Csv -LiteralPath $base) { if ($r.Type -and $r.Value -and $r.Type -notmatch '^\s*#') { [void](Add-Ioc $r.Type.Trim().ToLowerInvariant() $r.Value $r.Description) } } } catch {}
    }
}
foreach ($base in @((Join-Path $IocDir 'updates\bad_hashes.txt'), (Join-Path $IocDir 'bad_hashes.txt'))) {
    if (Test-Path -LiteralPath $base) { foreach ($m in [regex]::Matches((Get-Content -LiteralPath $base -Raw), '\b[0-9a-fA-F]{64}\b')) { [void]$hashes.Add($m.Value.ToUpperInvariant()) } }
}
foreach ($base in @((Join-Path $IocDir 'updates\tor_relays.txt'), (Join-Path $IocDir 'tor_relays.txt'))) {
    if (Test-Path -LiteralPath $base) { foreach ($l in Get-Content -LiteralPath $base) { $v = $l.Trim(); if ($v -match $ipRe) { [void]$relays.Add($v) } } }
}

$okFeeds = @($status | Where-Object { $_.Downloaded -or $_.FromCache }).Count
if ($iocs.Count -or $hashes.Count -or $relays.Count) {
    $iocs | Export-Csv -LiteralPath (Join-Path $feedDir 'combined_iocs.csv') -NoTypeInformation -Encoding UTF8
    $hashes | Sort-Object | Set-Content -LiteralPath (Join-Path $feedDir 'combined_hashes.txt') -Encoding ASCII
    $relays | Sort-Object | Set-Content -LiteralPath (Join-Path $feedDir 'combined_relays.txt') -Encoding ASCII
}
$summary = [ordered]@{ updatedUtc = (Get-Date).ToUniversalTime().ToString('o'); feedsOk = $okFeeds; feedsTotal = $status.Count; iocs = $iocs.Count; hashes = $hashes.Count; relays = $relays.Count; feeds = $status.ToArray() }
$summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $feedDir 'feeds_status.json') -Encoding UTF8
if ($OutputPath -or $OutputRoot) {
    if (-not $OutputPath) { $OutputPath = Join-Path $OutputRoot ("ThreatIntel_{0}_{1:yyyyMMdd_HHmmss}" -f $env:COMPUTERNAME, (Get-Date)) }
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    $status | Export-Csv -LiteralPath (Join-Path $OutputPath 'Feeds_Status.csv') -NoTypeInformation -Encoding UTF8
}
Write-Host ("[+] IOC store: {0} IOCs (IP/domain/URL), {1} SHA-256, {2} Tor relay IPs from {3} of {4} feeds. Folder: {5}" -f $iocs.Count, $hashes.Count, $relays.Count, $okFeeds, $status.Count, $feedDir) -ForegroundColor Green
'EFD_RESULT:' + (@{ ok = ($okFeeds -gt 0); message = "Threat intel: $($iocs.Count) IOCs, $($hashes.Count) hashes, $($relays.Count) relays ($okFeeds/$($status.Count) feeds)"; iocs = $iocs.Count; hashes = $hashes.Count; relays = $relays.Count
    feeds = @($status | ForEach-Object { @{ feed = $_.Feed; downloaded = $_.Downloaded; fromCache = $_.FromCache; added = $_.Added; error = $_.Error } }) } | ConvertTo-Json -Compress -Depth 4)
exit 0

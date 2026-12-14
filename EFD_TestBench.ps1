<#
.SYNOPSIS
    EFD - detection test bench: measures how well EFD Threat Hunt detects threats on THIS computer.
.DESCRIPTION
    1. Baseline: runs EFD_Threats.ps1 on the computer as it is. High/Critical findings here are either real
       problems or false positives; the report lists them so you can judge each one.
    2. Plants harmless test artifacts that look like real threats to the detection logic (nothing malicious runs):
         - the same ransom note file name in three folders, and six files with a ransomware extension
         - a .env file with a fake (invalid) AI API key
         - a named pipe with a Cobalt Strike default name, held open by a PowerShell job
         - a sleeping process whose command line looks like a crypto miner (stratum URL to an .invalid host)
         - a sleeping PowerShell started with -EncodedCommand
         - a copy of PING.EXE named svch0st.exe (look-alike of svchost.exe)
         - DNS lookups of random-looking names that do not exist (DGA pattern)            [network; -NoNetwork skips]
         - a job that connects to example.com every 5 seconds (beaconing)                  [network; -NoNetwork skips]
         - optional: the EICAR antivirus test file (Defender raises a real test alert)     [-IncludeEicar]
    3. Runs EFD_Threats.ps1 again, checks which planted tests were found (and with what confidence), then removes
       everything it planted, stops its helper processes and clears the test names from the DNS cache.
    Output (TestBench_<host>_<time>): TestBench_Results.csv (one row per test), TestBench_Report.txt,
    TestBench_Baseline_Indicators.csv and TestBench_Planted_Indicators.csv.
    The detection rate measures the planted tests only: real attacks vary, so treat it as a check that every
    detection path works on this computer, not as a promise for every possible threat.
.EXAMPLE
    .\EFD_TestBench.ps1 -SampleSeconds 60
#>
[CmdletBinding()]
param(
    [string]$OutputRoot,
    [string]$OutputPath,
    [ValidateRange(30, 300)]
    [int]$SampleSeconds = 60,
    [switch]$NoNetwork,
    [switch]$IncludeEicar
)

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path } else { (Get-Location).ProviderPath }
if (-not $OutputRoot) { $OutputRoot = Join-Path $scriptDir 'IR_Collection' }
$ErrorActionPreference = 'Continue'
if (-not $OutputPath) { $OutputPath = Join-Path $OutputRoot ("TestBench_{0}_{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss')) }
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$hunt = Join-Path $scriptDir 'EFD_Threats.ps1'
if (-not (Test-Path -LiteralPath $hunt)) { throw "EFD_Threats.ps1 not found next to this script ($scriptDir)" }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host '[!] Not elevated: some hunts (file system journal, Security log) will be skipped.' -ForegroundColor Yellow }
Write-Host "[*] EFD detection test bench. Output: $OutputPath" -ForegroundColor Green

function Invoke-Hunt([string]$Name) {
    $tmp = Join-Path $OutputPath "_$Name"
    Write-Host "[*] Threat hunt: $Name ($SampleSeconds s sampling)" -ForegroundColor Cyan
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $hunt, '-OutputPath', $tmp, '-SampleSeconds', $SampleSeconds)
    if ($script:root) { $a += @('-ExtraScanPath', $script:root) }
    & powershell.exe @a *>&1 | Out-Null
    $csv = Join-Path $tmp 'Threats_Indicators.csv'
    $rows = if (Test-Path -LiteralPath $csv) { @(Import-Csv -LiteralPath $csv) } else { @() }
    # Renamed so the Threat Hunt page does not show test-bench runs as real hunts.
    foreach ($f in 'Indicators', 'Coverage', 'Summary') { $src = Join-Path $tmp "Threats_$f.$(if ($f -eq 'Summary') { 'txt' } else { 'csv' })"; if (Test-Path -LiteralPath $src) { Move-Item -LiteralPath $src -Destination (Join-Path $OutputPath "TestBench_${Name}_$f.$(if ($f -eq 'Summary') { 'txt' } else { 'csv' })") -Force } }
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    return $rows
}

# ---------------------------------------------------------------- 1. baseline
$root = $null
$baseline = Invoke-Hunt 'Baseline'

# ---------------------------------------------------------------- 2. plant
$tag = 'EFD_TestBench_' + (Get-Date -Format 'HHmmss')
$docs = [Environment]::GetFolderPath('MyDocuments')
$root = Join-Path $docs $tag
$tmpRoot = Join-Path ([IO.Path]::GetTempPath()) $tag
New-Item -ItemType Directory -Path $root, $tmpRoot -Force | Out-Null
$procsStarted = New-Object System.Collections.Generic.List[object]
$jobs = New-Object System.Collections.Generic.List[object]
$dnsNames = @()
$tests = New-Object System.Collections.Generic.List[object]
function Add-Test([string]$Name, [string]$Category, [string]$Match, [string]$Why) { $script:tests.Add([PSCustomObject]@{ Test = $Name; Category = $Category; Match = $Match; Why = $Why }) }
Write-Host '[*] Planting harmless test artifacts' -ForegroundColor Cyan
try {
    foreach ($d in 'a', 'b', 'c') { $p = Join-Path $root "notes_$d"; New-Item -ItemType Directory -Path $p -Force | Out-Null; Set-Content -LiteralPath (Join-Path $p 'README_TO_DECRYPT.txt') -Value 'EFD TEST BENCH: harmless test file, not a real ransom note.' }
    Add-Test 'Ransom note in several folders' 'Ransomware' 'Ransom note: README_TO_DECRYPT' 'Same note name in 3 folders'
    $enc = Join-Path $root 'encrypted'; New-Item -ItemType Directory -Path $enc -Force | Out-Null
    1..6 | ForEach-Object { Set-Content -LiteralPath (Join-Path $enc "report_$_.docx.akira") -Value 'EFD TEST BENCH' }
    Add-Test 'Files with a ransomware extension' 'Ransomware' 'file\(s\) with ransomware' '6 x .akira'
    Set-Content -LiteralPath (Join-Path $root '.env') -Value ('ANTHROPIC_API_KEY=sk-ant-' + ('EFDTESTBENCHNOTAREALKEY' * 2))
    Add-Test 'AI API key in a .env file' 'SecretExposure' 'API key in a file' 'Fake key with a real key prefix'
    $jobs.Add((Start-Job -Name "$tag-pipe" -ScriptBlock { $s = New-Object IO.Pipes.NamedPipeServerStream('msagent_ef01', [IO.Pipes.PipeDirection]::InOut, 1); Start-Sleep -Seconds 900; $s.Dispose() }))
    Add-Test 'Cobalt Strike default named pipe' 'C2Beacon' 'msagent_ef01' '\\.\pipe\msagent_ef01'
    $procsStarted.Add((Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList '/c ping -n 900 127.0.0.1 >nul & rem xmrig --donate-level 1 -o stratum+tcp://pool.efd-test.invalid:3333' -WindowStyle Hidden -PassThru))
    Add-Test 'Miner-style command line' 'CryptoMiner' 'miner running' 'stratum+tcp URL and --donate-level'
    $enc64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Start-Sleep -Seconds 900 # EFD test bench'))
    $procsStarted.Add((Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList "-NoProfile -WindowStyle Hidden -EncodedCommand $enc64" -WindowStyle Hidden -PassThru))
    Add-Test 'Encoded PowerShell command' 'C2Beacon' 'Encoded PowerShell command \(running\)' 'powershell -EncodedCommand'
    $fake = Join-Path $tmpRoot 'svch0st.exe'; Copy-Item -LiteralPath "$env:SystemRoot\System32\PING.EXE" -Destination $fake -Force
    $procsStarted.Add((Start-Process -FilePath $fake -ArgumentList '-n 900 127.0.0.1' -WindowStyle Hidden -PassThru))
    Add-Test 'Look-alike system process name' 'C2Beacon' 'imitates a Windows process: svch0st' 'svch0st.exe (copy of PING)'
    if (-not $NoNetwork) {
        $rnd = New-Object Random
        $dnsNames = 1..8 | ForEach-Object { (-join (1..(16 + $rnd.Next(6)) | ForEach-Object { [char](97 + $rnd.Next(26)) })) + '.com' }
        foreach ($n in $dnsNames) { try { Resolve-DnsName -Name $n -Type A -DnsOnly -QuickTimeout -ErrorAction Stop | Out-Null } catch { } }
        Add-Test 'Random-looking (DGA) domain lookups' 'C2Beacon' '(DGA pattern|Random-looking domain)' "8 random .com names that do not exist"
        $jobs.Add((Start-Job -Name "$tag-beacon" -ScriptBlock { for ($i = 0; $i -lt 200; $i++) { try { $c = New-Object Net.Sockets.TcpClient; $c.Connect('example.com', 80); Start-Sleep -Seconds 3; $c.Close() } catch { }; Start-Sleep -Seconds 5 } }))
        Add-Test 'Regular check-ins (beaconing)' 'C2Beacon' 'Beaconing: powershell connects to .*:80' 'TCP connection to example.com:80 every 5 s'
    }
    if ($IncludeEicar) {
        $e1 = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR'; $e2 = '-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
        try { Set-Content -LiteralPath (Join-Path $tmpRoot 'eicar_test.com') -Value ($e1 + $e2) -NoNewline -ErrorAction Stop } catch { }
        Start-Sleep -Seconds 5
        Add-Test 'EICAR test file (Defender)' 'Malware' 'Defender detected .*EICAR' 'Defender detection history'
    }
    Start-Sleep -Seconds 3

    # ---------------------------------------------------------------- 3. hunt again and score
    $planted = Invoke-Hunt 'Planted'
}
finally {
    Write-Host '[*] Removing everything the test bench planted' -ForegroundColor Cyan
    foreach ($p in $procsStarted) { try { Stop-Process -Id $p.Id -Force -ErrorAction Stop } catch { } }
    foreach ($j in $jobs) { Stop-Job $j -ErrorAction SilentlyContinue; Remove-Job $j -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 500
    Remove-Item -LiteralPath $root, $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
    if ($dnsNames.Count) { try { Clear-DnsClientCache -ErrorAction Stop } catch { } }
}

$results = foreach ($t in $tests) {
    $hit = @($planted | Where-Object { $_.Indicator -match $t.Match -or ($_.Path -and $_.Path -match $t.Match) } | Sort-Object { - [int]$_.Confidence } | Select-Object -First 1)
    $pre = @($baseline | Where-Object { $_.Indicator -match $t.Match }).Count
    [PSCustomObject]@{
        Test = $t.Test; Category = $t.Category; Planted = $t.Why
        Detected = $(if ($hit.Count) { 'Yes' } else { 'No' }); Severity = $(if ($hit.Count) { $hit[0].Severity } else { '' }); Confidence = $(if ($hit.Count) { $hit[0].Confidence } else { '' })
        Finding = $(if ($hit.Count) { $hit[0].Indicator } else { '' }); InBaseline = $(if ($pre) { 'Yes (already present before planting)' } else { 'No' })
    }
}
$results | Export-Csv -LiteralPath (Join-Path $OutputPath 'TestBench_Results.csv') -NoTypeInformation -Encoding UTF8
$found = @($results | Where-Object Detected -eq 'Yes').Count
$total = @($results).Count
$rate = if ($total) { [Math]::Round(100.0 * $found / $total, 1) } else { 0 }
$hiConf = @($results | Where-Object { $_.Detected -eq 'Yes' -and [int]$_.Confidence -ge 70 }).Count
$fpCand = @($baseline | Where-Object { $_.Severity -in 'Critical', 'High' })
@(
    'EFD - Endpoint Forensics & Detection: detection test bench'
    '==========================================================='
    "Host            : $env:COMPUTERNAME (administrator: $isAdmin)"
    "Run             : $((Get-Date).ToUniversalTime().ToString('o')) UTC, $SampleSeconds s sampling per hunt$(if ($NoNetwork) { ', network tests off' })"
    "Detection rate  : $found of $total planted tests detected ($rate%); $hiConf with confidence 70 or more"
    "Baseline alerts : $($fpCand.Count) High/Critical finding(s) BEFORE anything was planted (real problems or false positives: review each)"
    ''
    'Planted tests'
    ($results | ForEach-Object { '  {0,-4} {1,-40} {2}' -f $_.Detected, $_.Test, $(if ($_.Detected -eq 'Yes') { "[$($_.Severity), confidence $($_.Confidence)] $($_.Finding)" } else { 'NOT DETECTED' }) })
    ''
    'Baseline High/Critical findings (review: is each one real?)'
    $(if ($fpCand.Count) { $fpCand | ForEach-Object { "  [$($_.Severity), confidence $($_.Confidence)] $($_.Category): $($_.Indicator)" } } else { '  none' })
    ''
    'What this measures: whether each EFD detection path works on this computer (the planted look-alikes reach the same'
    'checks real threats do). It is not a promise for every real-world threat: real attacks vary, and the test bench does not run malware.'
    'Everything planted was removed at the end (files, helper processes, the pipe job, the check-in job and the DNS cache entries).'
) | ForEach-Object { $_ } | Out-File (Join-Path $OutputPath 'TestBench_Report.txt') -Encoding UTF8
$color = if ($found -eq $total) { 'Green' } else { 'Yellow' }
Write-Host "[+] Test bench: $found of $total planted tests detected ($rate%). Baseline High/Critical findings: $($fpCand.Count). See TestBench_Report.txt" -ForegroundColor $color

<#
.SYNOPSIS
    Measures EFD's DGA (random domain name) score: false positives on a list of popular domains and detection on
    generated DGA-style names. Lists: one domain per line (-Benign), JSON object of name -> domain array (-Dga).
#>
param([string]$Benign, [string]$Dga, [double[]]$Threshold = @(0.6, 0.7))
. ([scriptblock]::Create((& (Join-Path $PSScriptRoot 'load_funcs.ps1') -Script (Join-Path $PSScriptRoot '..\..\EFD_Threats.ps1') -Functions Get-BigramBits, Get-DgaScore -Variables cdn, bigram, b36)))
$b = Get-Content $Benign; $sets = Get-Content -Raw $Dga | ConvertFrom-Json
$bs = foreach ($d in $b) { Get-DgaScore $d }
foreach ($th in $Threshold) {
    $row = [ordered]@{ threshold = $th; benign = $b.Count; falsePositivePct = [Math]::Round(100.0 * @($bs | Where-Object { $_ -ge $th }).Count / $b.Count, 3) }
    foreach ($p in $sets.PSObject.Properties) { $v = @($p.Value); $row[$p.Name] = [Math]::Round(100.0 * @($v | Where-Object { (Get-DgaScore $_) -ge $th }).Count / $v.Count, 1) }
    [PSCustomObject]$row
}

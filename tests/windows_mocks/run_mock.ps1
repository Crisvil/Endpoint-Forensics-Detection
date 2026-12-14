<#
.SYNOPSIS
    Runs an EFD script on Linux/macOS pwsh against mocked Windows commands (mocks.ps1): a simulated infected and
    misconfigured computer. Used to catch Set-StrictMode errors and check detection, scoring and output files.
.EXAMPLE
    pwsh -c "& ./tests/windows_mocks/run_mock.ps1 -Script ./EFD_Threats.ps1 -Out /tmp/t -Extra @('-SampleSeconds','60')"
#>
param([string]$Script, [string]$Out, [string[]]$Extra = @(), [switch]$Clean)
. (Join-Path $PSScriptRoot 'mocks.ps1')
if ($Clean) { . (Join-Path $PSScriptRoot 'clean_overrides.ps1') }
$src = Get-Content -Raw $Script
$src = $src -replace '\$isAdmin = \(\[Security\.Principal\.WindowsPrincipal\][^\r\n]+', '$isAdmin = $true'
$src = $src.Replace("[IO.Directory]::GetFiles('\\.\pipe\')", $(if ($Clean) { "@('\\.\pipe\wkssvc', '\\.\pipe\lsass', '\\.\pipe\mojo.1234.5678.123456789')" } else { "@('\\.\pipe\msagent_ef01', '\\.\pipe\wkssvc', '\\.\pipe\PSEXESVC-HOST-1234-stdin')" }))
$tmp = Join-Path ([IO.Path]::GetTempPath()) "efd_mock_$([IO.Path]::GetFileName($Script))"
Set-Content -Path $tmp -Value $src
Invoke-Expression "& '$tmp' -OutputPath '$Out' $($Extra -join ' ')"

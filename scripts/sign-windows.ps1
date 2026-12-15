[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string[]] $Path,

    [Parameter(Mandatory)]
    [string] $PfxPath,

    [Parameter(Mandatory)]
    [securestring] $PfxPassword,

    [Parameter(Mandatory)]
    [string] $CertificateThumbprint,

    [Parameter(Mandatory)]
    [uri] $TimestampUrl
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $PfxPath -PathType Leaf)) {
    throw "Signing certificate not found: $PfxPath"
}
if ($TimestampUrl.Scheme -ne 'https') {
    throw 'The timestamp service URL must use HTTPS.'
}

$signTool = Get-Command signtool.exe -ErrorAction SilentlyContinue
if (-not $signTool) {
    throw 'signtool.exe was not found. Install the Windows SDK and add its x64 bin folder to PATH.'
}

$expectedThumbprint = $CertificateThumbprint -replace '\s', ''
$existingThumbprints = @(Get-ChildItem Cert:\CurrentUser\My | ForEach-Object { $_.Thumbprint -replace '\s', '' })
$imported = @()
try {
    $imported = @(Import-PfxCertificate -FilePath $PfxPath -CertStoreLocation Cert:\CurrentUser\My -Password $PfxPassword)
    $certificate = $imported | Where-Object Thumbprint -eq $expectedThumbprint | Select-Object -First 1
    if (-not $certificate -or -not $certificate.HasPrivateKey) {
        throw 'The PFX does not contain the expected signing certificate and private key.'
    }
    if ($certificate.NotBefore -gt (Get-Date) -or $certificate.NotAfter -le (Get-Date)) {
        throw 'The signing certificate is not currently valid.'
    }
    $codeSigningOid = '1.3.6.1.5.5.7.3.3'
    if (-not ($certificate.EnhancedKeyUsageList | Where-Object { $_.ObjectId -eq $codeSigningOid })) {
        throw 'The certificate is not valid for code signing.'
    }

    foreach ($artifact in $Path) {
        if (-not (Test-Path -LiteralPath $artifact -PathType Leaf)) {
            throw "Artifact not found: $artifact"
        }
        & $signTool.Source sign /sha1 $expectedThumbprint /s My /fd SHA256 /tr $TimestampUrl.AbsoluteUri /td SHA256 $artifact
        if ($LASTEXITCODE -ne 0) {
            throw "signtool failed to sign $artifact (exit code $LASTEXITCODE)."
        }

        $signature = Get-AuthenticodeSignature -FilePath $artifact
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $expectedThumbprint) {
            throw "Signature verification failed for $artifact."
        }
    }
}
finally {
    foreach ($certificate in $imported) {
        $thumbprint = $certificate.Thumbprint -replace '\s', ''
        if ($thumbprint -notin $existingThumbprints) {
            Remove-Item -LiteralPath ("Cert:\CurrentUser\My\" + $certificate.Thumbprint) -Force -ErrorAction SilentlyContinue
        }
    }
}

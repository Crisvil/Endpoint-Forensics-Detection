# Code Signing

Unsigned Windows installers trigger SmartScreen warnings. Release signing should use a certificate issued by
a trusted code-signing authority; never commit the certificate or private key to this repository.

## GitHub Actions secrets

Store the PFX and password as protected secrets. The timestamp URL is configuration, not a credential:

- `WINDOWS_SIGNING_CERTIFICATE_BASE64`: Base64-encoded `.pfx`
- `WINDOWS_SIGNING_CERTIFICATE_PASSWORD`: PFX password
- `WINDOWS_SIGNING_TIMESTAMP_URL`: An RFC 3161 timestamp service URL (for example, your CA's endpoint)

Use `scripts/sign-windows.ps1` after publishing. It checks the certificate's validity and code-signing usage,
signs the specified files with SHA-256 and RFC 3161 timestamping, verifies each signature, and removes the
imported certificate from the current user's store:

```powershell
$password = Read-Host 'PFX password' -AsSecureString
.\scripts\sign-windows.ps1 -Path .\EFD_Setup.exe, .\EFD_Server_Setup.exe `
  -PfxPath .\signing.pfx -PfxPassword $password -CertificateThumbprint 'CERTIFICATE_THUMBPRINT' `
  -TimestampUrl 'https://timestamp.example.com'
Remove-Variable password
```

Never commit `signing.pfx`; for CI, materialize it only from a protected secret on an ephemeral Windows runner.

For Linux release archives, optionally sign the SHA-256 manifest with a dedicated GPG private key:

```bash
gpg --detach-sign --armor SHA256SUMS.txt
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
```

Keep signing keys out of source, CI logs, and release artifacts. Rotate them according to organizational policy.

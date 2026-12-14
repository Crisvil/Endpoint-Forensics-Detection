# Publish EFD 3.6.0 / Admin Console 1.3.0 on GitHub (web upload, step by step)

This walkthrough uses only the GitHub website: no git command line, no tokens.
Repository: **https://github.com/Crisvil/EFD---Endpoint-Forensics-Detection** (renamed from
`Windows-Endpoint-Incident-Response`; GitHub redirects the old address).
Build 3.6.0 r13 reads updates from `https://api.github.com/repos/Crisvil/EFD---Endpoint-Forensics-Detection/releases/latest`.

You publish two things:

| Part | What | Where on GitHub |
|---|---|---|
| **Source code** | the contents of `Source\EFD_source_3.6.0_round13.zip` | the repository files (branch `main`) |
| **Installers** | Windows installer package, Admin Console installer, Linux tarball, guide, checksums | a **Release** named `v3.6.0` |

GitHub limits (checked December 2026, see "Sources" at the end):
- Files added to the repository in the browser: **25 MiB per file**, **100 files per upload**.
  The source is small, so this is fine. Never put the installers into the repository itself.
- Release assets: **under 2 GiB per file**, up to 1000 files per release. All EFD installers fit
  (EFD_Setup.exe about 120 MB, EFD_Server_Setup.exe about 180 MB, Linux tarball about 200 MB).

---

## Part A. Prepare the files on your PC (10 minutes)

1. Open `F:\Enpoint Forensic Darkweb\FULL PACKAGE SETUP\(EFD 3.6.0 and Admin Console 1.3.0)\`.
2. Check the downloads are intact. Open PowerShell in that folder (Shift + right-click > *Open PowerShell window here*) and run:
   ```powershell
   Get-FileHash .\EFD_Setup\EFD_Setup.exe, .\EFD_Server_Setup\EFD_Server_Setup.exe, .\EFD_Server_linux.tar.gz -Algorithm SHA256 | Format-List
   ```
   Compare each hash with `SHA256SUMS.txt`. They must match exactly.
3. Make an upload folder for the source: `F:\Enpoint Forensic Darkweb\GitHub\EFD_3.6.0_upload`.
   Right-click `Source\EFD_source_3.6.0_round13.zip` > *Extract All...* into that folder.
4. Remove from the upload folder anything that must never be public (the source zip has none, but check):
   - collected evidence: `IR_Collection`, `EFD_Cases`, `*_Indicators.csv` from real computers, `.dmp`, `.etl`, `.pcap`
   - the console database or data folder (`efd.db`, `C:\ProgramData\EFD Server`), agent keys (`agent.json`)
   - API keys (VirusTotal, Claude, abuse.ch), certificates (`.pfx`, `.key`)
   - build output (`bin`, `obj`, `installer\out`) and the installers themselves
5. Optional: copy your own screenshots into `docs\screenshots\` (PNG, under 25 MiB each).

## Part B. Upload the source code (15 minutes)

GitHub's browser upload keeps folder structure when you **drag folders** (Chrome or Edge).

1. Sign in at https://github.com as **Crisvil** and open the repository.
2. Click **Add file > Upload files**.
3. Open `F:\Enpoint Forensic Darkweb\GitHub\EFD_3.6.0_upload` in Explorer, select **everything inside it**
   (Ctrl+A), and drag it onto the GitHub page.
   - If GitHub says *"Yowza, that's a lot of files"* (more than 100), upload in batches: first the top-level
     files plus `agent`, `assets`, `dashboard`, `docs`; then `installer`, `iocs`, `linux`, `rules`; then
     `server`, `shared`, `tests`, `tray`. Each batch is its own commit.
   - The `installer\yara\yara64.exe` file is a third-party binary: leave it out of the repository
     (the build script downloads it with `installer/get-yara.sh`).
4. Under **Commit changes** write: `EFD 3.6.0 r13: quarantine bulk delete, deep assessment report, install guide`.
5. Choose **Create a new branch for this commit and start a pull request**, branch name `release/v3.6.0`.
   Click **Propose changes**, then **Create pull request**.
6. Wait for the checks (Actions) to turn green. If one fails, send me a screenshot before merging.
7. Click **Merge pull request > Confirm merge**. Files you uploaded replace the old ones with the same name.
   Files that were deleted in 3.6.0 are not removed automatically: open them on GitHub and use the
   **... > Delete file** button if needed.
8. Check the README shows the logo and the new version.

## Part C. Create the Release with the installer package and the Linux tarball (15 minutes)

1. In the repository, click **Releases** (right side) > **Draft a new release**.
2. **Choose a tag**: type `v3.6.0`, click **Create new tag: v3.6.0 on publish**. Target: `main`.
   (If `v3.6.0` already exists from round 11/12, edit that release instead: open it > **Edit**, delete the
   old assets with the trash icon, and upload the new ones. The tag can stay.)
3. **Release title**: `EFD 3.6.0 and Admin Console 1.3.0`.
4. **Description**: paste `RELEASE_NOTES_3.6.0.md` from the release folder. Add this download table at the top:

   | Download | For |
   |---|---|
   | `EFD_Setup.exe` (or `EFD_Setup.zip`) | Windows endpoints: Dashboard, scanners, YARA, Agent, tray |
   | `EFD_Server_Setup.exe` (or `EFD_Server_Setup.zip`) | EFD Admin Console on Windows (service, HTTPS 8443) |
   | `EFD_Server_linux.tar.gz` | EFD Admin Console + Agent for Linux (systemd) |
   | `EFD_User_and_Admin_Guide.docx`, `EFD_Installation_Guide.md` | Documentation |
   | `SHA256SUMS.txt` | Checksums: verify before installing |

5. Drag these files into **Attach binaries by dropping them here**:
   - `EFD_Setup\EFD_Setup.exe` and `EFD_Setup\EFD_Setup.zip`
   - `EFD_Server_Setup\EFD_Server_Setup.exe` and `EFD_Server_Setup\EFD_Server_Setup.zip`
   - `EFD_Server_linux.tar.gz`
   - `SHA256SUMS.txt`
   - `EFD_User_and_Admin_Guide.docx` and `EFD_Installation_Guide.md`
   - if you have a signature pack: `EFD_Signatures_<date>.zip`, its `.sha256` and `efd-update.json`

   Keep the file names exactly as they are: the update check looks for `EFD_Setup.exe`,
   `EFD_Server_Setup.exe` and `EFD_Server_linux.tar.gz` by name. Wait until every file shows a size
   (no progress bar) before you continue; large files take a few minutes.
6. Tick **Set as the latest release**. Leave *pre-release* unticked.
7. Click **Publish release**.

> **Admin Console updates from GitHub.** Consoles on 1.3.0 (round 14 or later) can install a new release themselves
> (Updates > Admin Console updates). For that the release must contain `EFD_Server_Setup.exe` (or `.zip`) **and**
> `SHA256SUMS.txt`; without the checksum file the console refuses to install it. If you re-upload a revised installer
> with the same version, delete the old asset first and upload the new one plus the new `SHA256SUMS.txt`.

## Part D. Check the release (5 minutes)

1. On the release page, download `EFD_Setup.zip` and `EFD_Server_linux.tar.gz` again and compare
   their SHA-256 with `SHA256SUMS.txt` (Part A, step 2). This proves the upload was not damaged.
2. Admin Console > **Updates** > **Check for updates**: it shows `v3.6.0`.
3. EFD Dashboard > **Settings > Updates** > **Check for updates**.
4. On a Linux machine:
   ```bash
   curl -LO https://github.com/Crisvil/EFD---Endpoint-Forensics-Detection/releases/download/v3.6.0/EFD_Server_linux.tar.gz
   curl -LO https://github.com/Crisvil/EFD---Endpoint-Forensics-Detection/releases/download/v3.6.0/SHA256SUMS.txt
   sha256sum -c SHA256SUMS.txt --ignore-missing
   ```

## Part E. Make the project page look finished (optional)

- **About** (gear icon next to About): description *"EFD - Endpoint Forensics & Detection: darkweb
  forensics, threat hunting, vulnerability assessment and incident response for Windows and Linux"*,
  website = the Releases page, topics `dfir`, `incident-response`, `forensics`, `darkweb`, `edr`,
  `vulnerability-assessment`, `owasp`, `siem`.
- **Settings > General > Social preview**: upload `assets/efd-logo-dark.png`.
- **README**: add a *Download* section linking to `releases/latest` and a link to `docs/EFD_Installation_Guide.md`.
- **Security**: Settings > Code security > turn on *Secret scanning* and *Push protection*.

## Troubleshooting

| Problem | Fix |
|---|---|
| "File is too big" when adding files to the repository | You dragged an installer into the code. Installers go only into a Release (Part C). |
| Folder structure lost after upload | Drag the folders themselves (not the files inside) in Chrome or Edge; Firefox flattens some drops. |
| Upload stalls on a large release file | Wait; do not publish until every file shows its size. Retry that one file if it fails. |
| Windows SmartScreen warns on download | Expected for unsigned installers: *More info > Run anyway* after checking the SHA-256. |
| Update check still shows an old version | The release is a draft or a pre-release, or *latest* is another release. Edit it and tick *Set as the latest release*. |

Sources: [About large files on GitHub](https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github),
[About releases](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases).

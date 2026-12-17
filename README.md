<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/efd-logo-dark.png">
    <img src="assets/efd-logo-light.png" alt="COPHER - Cyber Offense Prevention, Hunting & Endpoint Response" width="420">
  </picture>
</p>

<h1 align="center">COPHER - Cyber Offense Prevention, Hunting &amp; Endpoint Response</h1>

<p align="center">
  <b>COPHER 3.7.0</b> &nbsp;|&nbsp; <b>Admin Console 1.4.0</b> &nbsp;|&nbsp; Windows 10/11, Server 2016+ and Linux &nbsp;|&nbsp; MIT license
</p>

<p align="center">
  <a href="https://github.com/Crisvil/Endpoint-Forensics-Detection/releases/tag/3.7.0"><b>Download v3.7.0</b></a> ·
  <a href="docs/EFD_Installation_Guide.md">Installation guide</a> ·
  <a href="docs/EFD_User_and_Admin_Guide.pdf">User and Admin Guide (PDF)</a> ·
  <a href="docs/EFD_Overview_Deck.pptx">Overview slides</a> ·
  <a href="RELEASE_NOTES_3.7.0.md">Release notes</a>
</p>

COPHER is a defensive incident-response toolkit for Windows and Linux endpoints. It collects triage evidence fast,
detects darkweb activity (Tor/I2P use, onion-service access, tor2web, IOC matches), scans for malware, hunts for
C2 beaconing, ransomware, crypto miners and AI tools, scores each computer's security with a read-only vulnerability
assessment, and lets you quarantine and clean up what it finds. A central web **Admin Console** watches every
endpoint, with SIEM search, correlation alerts, assessment reports and remote response.

> COPHER is for computers you own or are authorized to investigate. Everything is read-only by default; every
> containment or delete action asks first and is written to an audit log.

---

## What's in the box

| Part | Download | Runs on |
|---|---|---|
| **COPHER Dashboard** + scanners, YARA, tray, optional **COPHER Agent** | `EFD_Setup.exe` | each Windows 10/11 or Server 2016+ computer (64-bit) |
| **COPHER Admin Console** (web, HTTPS port 8443) | `EFD_Server_Setup.exe` | one Windows server or PC |
| **Admin Console, Agent and COPHER scanner for Linux** | `EFD_Server_linux.tar.gz` | Ubuntu 22.04+, Debian 12, CSI Linux, Fedora 39+ (x86-64, systemd) |

All three are attached to the [v3.7.0 Release](https://github.com/Crisvil/Endpoint-Forensics-Detection/releases/tag/3.7.0)
together with `SHA256SUMS.txt`. Each `.exe` is also offered as a `.zip` for browsers that block `.exe` downloads.

---

## Features

### COPHER Dashboard (Windows)

<img src="docs/screenshots/dashboard-overview.jpg" alt="COPHER Dashboard overview" width="100%">

| Page | What it does |
|---|---|
| **Overview** | Latest verdict, severity donut, findings by category, quick check and full investigation |
| **Darkweb Investigation** | Tor Browser / I2P artifacts, Tor SOCKS listeners and relay connections, `.onion` / tor2web traces in DNS and browser history, IOC matches, a verdict and quarantine candidates |
| **Malware Scan** | Microsoft Defender update + scan, YARA rules, known-bad hash lists, optional VirusTotal hash lookups (hashes only, never files), suspicious-file heuristics |
| **Triage Collection** / **Quick Triage** | Processes, network connections, persistence, users, event logs and system context, with a SHA-256 manifest and zip for chain of custody |
| **Persistence** | Run keys, Winlogon, IFEO, WMI subscriptions, scheduled tasks, services, startup folders (+ Autoruns if installed) |
| **App Updates** | Installed applications compared with minimum safe versions and `winget upgrade` |
| **Threat Hunt** | Botnet / C2 beaconing and DGA-looking domains, ransomware families and recovery sabotage, crypto miners, pools and wallets, AI / LLM tools and exposed AI API keys. Every finding has a 0-100 confidence and the signals behind it |
| **Vulnerability Assessment** | COPHER's own local, read-only assessment (patches, Defender, firewall, SMB/RDP/LLMNR, BitLocker, TLS, LSA, accounts, shares, logging) with a 0-100 score and fixes. Nothing is exploited and no other host is contacted |
| **Detection Test Bench** | Plants harmless look-alike threats, measures the detection rate and baseline false alarms, then removes everything it planted |
| **OWASP Top 10** | Every finding mapped to OWASP Top 10:2025, next to MITRE ATT&CK |
| **Network Capture** / **Memory Dump** | `netsh trace` capture or local subnet discovery; process memory dumps via ProcDump |
| **Forensic Timeline** / **Registry Search** | One timeline across event logs, files and activity; registry search with delete for confirmed entries |
| **Threat Intel Feeds** | Updates IOC lists from public threat feeds |
| **Quarantine** | Highlighted selection, **Delete (n)**, **Select all**, **Delete all**; quarantined files are moved into an Administrators-only folder and lower-severity items can be restored |
| **IOCs & YARA Rules**, **Reports**, **Settings** | Manage indicators and rules; export CSV, Excel and PDF reports; case folder, quarantine folder and updates |
| **COPHER Search** | Click the logo or press **Ctrl+K** to search features, detections, quarantine, reports and IOCs |

### COPHER Agent

- Windows service or Linux systemd unit that reports the endpoint to the Admin Console over HTTPS. It pins the
  console's certificate fingerprint and authenticates with its own key. No inbound port is needed.
- Runs remote jobs from the console within a second (long-poll): scans, threat hunt, assessment, timeline,
  registry search, quarantine, restore, delete from drive.
- **WebGuard** real-time protection policy from the console: darkweb and malicious-site blocking, download
  blocking (off, known-malicious, or risky), sanctioned AI tool list.
- On Linux the agent runs scans and reports; response actions (isolation, quarantine, delete from drive) are Windows only.

### COPHER Admin Console

<img src="docs/screenshots/console-overview.jpg" alt="COPHER Admin Console overview" width="100%">

| Page | What it does |
|---|---|
| **Overview** / **Endpoints** | Fleet status, verdicts, threat graph, per-endpoint reports, scan history and **Respond** actions |
| **Findings** | Search and filter findings from every endpoint, with OWASP and confidence columns, export |
| **Quarantine** | Everything quarantined across the fleet; select, highlight and delete or remove all |
| **SIEM search** | One search over findings, protection events, scan jobs and the audit log (`host:` `sev>=high` `cat:` `kind:` `owasp:` `last:24h`, OR, exclusions), timeline chart, saved searches |
| **Alerts** / **Detection rules** | 14 built-in correlation rules (match, threshold, sequence and spread types) plus your own; alert queue New, Acknowledged, Investigating, Closed |
| **OWASP Top 10** | Heat grid by category and endpoint |
| **Assessment** | Fleet and per-endpoint score with grade and trend, remote **Run**, and a separate **deep assessment report** (explanation, conclusion, prioritized recommendations, percentages, every finding) as HTML or PDF |
| **Remediation** / **Scans** | Fix list per finding; history of every scan and response job |
| **Add endpoints** / **Endpoint installer** | Time-limited enrollment codes with the exact install command; download `EFD_Setup.exe` straight from the console |
| **Updates** | Updates the Admin Console itself without a reinstall (see below) |
| **Audit log** / **Settings** | Every sign-in and admin action; users (Admin or Viewer), AI analyst, retention, theme |

The assessment score starts at 100 and each weakness takes points off by severity (Critical 22, High 10, Medium 4,
Low 1), scaled by confidence. Grades: A 90-100, B 75-89, C 60-74, D 40-59, F below 40.

The optional **AI analyst** writes a plain-language summary using the built-in analyst, a local model
(Ollama / LM Studio, OpenAI-compatible) or, if you opt in, the Claude API. Host names, users, emails and IP
addresses are redacted before anything leaves the console.

### Linux

- `efd` scanner: darkweb indicators and malware scanning (YARA, ClamAV, hash lists, heuristics), same report
  format as Windows. Works on forensic distributions such as CSI Linux.
- Admin Console and Agent as systemd services. See [linux/README.md](linux/README.md).

---

## Screenshots

| Dashboard | | |
|---|---|---|
| <img src="docs/screenshots/dashboard-darkweb-investigation.jpg" alt="Darkweb Investigation" width="280"><br>Darkweb Investigation | <img src="docs/screenshots/dashboard-malware-scan.jpg" alt="Malware Scan" width="280"><br>Malware Scan | <img src="docs/screenshots/dashboard-threat-hunt.jpg" alt="Threat Hunt" width="280"><br>Threat Hunt |
| <img src="docs/screenshots/dashboard-vulnerability-assessment.jpg" alt="Vulnerability Assessment" width="280"><br>Vulnerability Assessment | <img src="docs/screenshots/dashboard-detection-test-bench.jpg" alt="Detection Test Bench" width="280"><br>Detection Test Bench | <img src="docs/screenshots/dashboard-quarantine.jpg" alt="Quarantine" width="280"><br>Quarantine |
| <img src="docs/screenshots/dashboard-forensic-timeline.jpg" alt="Forensic Timeline" width="280"><br>Forensic Timeline | <img src="docs/screenshots/dashboard-owasp-top-10.jpg" alt="OWASP Top 10" width="280"><br>OWASP Top 10 | <img src="docs/screenshots/dashboard-efd-search.jpg" alt="COPHER Search" width="280"><br>COPHER Search |

| Admin Console | | |
|---|---|---|
| <img src="docs/screenshots/console-endpoints.jpg" alt="Endpoints" width="280"><br>Endpoints | <img src="docs/screenshots/console-siem-search.jpg" alt="SIEM search" width="280"><br>SIEM search | <img src="docs/screenshots/console-alerts.jpg" alt="Alerts" width="280"><br>Alerts |
| <img src="docs/screenshots/console-detection-rules.jpg" alt="Detection rules" width="280"><br>Detection rules | <img src="docs/screenshots/console-assessment.jpg" alt="Assessment" width="280"><br>Assessment | <img src="docs/screenshots/console-remediation.jpg" alt="Remediation" width="280"><br>Remediation |
| <img src="docs/screenshots/console-findings.jpg" alt="Findings" width="280"><br>Findings | <img src="docs/screenshots/console-add-endpoints.jpg" alt="Add endpoints" width="280"><br>Add endpoints | <img src="docs/screenshots/console-endpoint-installer.jpg" alt="Endpoint installer" width="280"><br>Endpoint installer |

All 36 screenshots are in [docs/screenshots](docs/screenshots).

---

## Install

Full steps, ports, folders and troubleshooting: **[docs/EFD_Installation_Guide.md](docs/EFD_Installation_Guide.md)**.

**1. Verify the download**

```powershell
Get-FileHash .\EFD_Setup.exe -Algorithm SHA256      # Windows: compare with SHA256SUMS.txt
```
```bash
sha256sum -c SHA256SUMS.txt --ignore-missing         # Linux
```

**2. Windows endpoint** (`EFD_Setup.exe`, run as administrator). SmartScreen may say *Windows protected your PC*:
choose **More info > Run anyway** (the installer is not code-signed). Pick the components (Dashboard, YARA,
Sysinternals, launcher, optional COPHER Agent), then start **COPHER Dashboard** from the Start menu.

Silent install with the agent:
```powershell
EFD_Setup.exe /S /AGENT /SERVER="https://console.example.local:8443" /CODE="XXXXX-XXXXX-XXXXX" /FP="AA:BB:..."
```
Add `/NOSYSINTERNALS` on computers without internet access.

**3. Windows Admin Console** (`EFD_Server_Setup.exe`, or `EFD_Server_Setup.exe /S /PORT=8443`). It installs the
**COPHER Admin Console** service, opens port 8443 in Windows Firewall and creates its own HTTPS certificate.
Open `https://localhost:8443`, create the first administrator, then **Add endpoints > Create enrollment code**.

**4. Linux**
```bash
tar -xzf EFD_Server_linux.tar.gz && cd EFD_Server_linux
sudo ./install-server.sh --port 8443                                   # Admin Console (efd-server)
sudo ./efd-linux/linux/install.sh                                      # efd scanner (YARA + ClamAV)
sudo ./install-agent.sh --server https://<console-host>:8443 \
     --code XXXXX-XXXXX-XXXXX --fingerprint AA:BB:...                  # Agent (efd-agent)
```

### Updates without reinstalling

- **Admin Console:** *Updates > Admin Console updates* installs a newer release from GitHub, checked against its
  SHA-256, or an `EFD_Server_Setup.exe` you upload. The service restarts, all data is kept, and open console pages
  reload by themselves. Tick *Install Admin Console updates automatically* to check every 6 hours.
  For this to work, each Release must include `EFD_Server_Setup.exe` and `SHA256SUMS.txt`.
- **Endpoints:** run the new `EFD_Setup.exe` over the old one; settings, cases, quarantine and enrollment are kept.

---

## Documentation

| Document | Contents |
|---|---|
| [EFD_User_and_Admin_Guide.pdf](docs/EFD_User_and_Admin_Guide.pdf) ([.docx](docs/EFD_User_and_Admin_Guide.docx)) | Full guide: every Dashboard page (chapter 19) and every Admin Console page (chapter 4), with screenshots |
| [EFD_Overview_Deck.pptx](docs/EFD_Overview_Deck.pptx) | 25-slide overview presentation |
| [EFD_Installation_Guide.md](docs/EFD_Installation_Guide.md) | Windows and Linux install, ports, folders, troubleshooting |
| [EFD_Detection_Accuracy.md](docs/EFD_Detection_Accuracy.md) | How confidence, coverage and the Test Bench measure detection |
| [GITHUB_PUBLISH_WALKTHROUGH.md](docs/GITHUB_PUBLISH_WALKTHROUGH.md) | Uploading the source and publishing a Release with the installers |
| [RELEASE_NOTES_3.7.0.md](RELEASE_NOTES_3.7.0.md) | What changed in 3.7.0 (COPHER rebrand); [3.6.0](RELEASE_NOTES_3.6.0.md) before it |
| [WALKTHROUGH.md](WALKTHROUGH.md) | Every PowerShell script's options and outputs |
| [server/README-Server.md](server/README-Server.md) | Admin Console security model and Linux details |

---

## Safety

- **Read-only by default.** Scans, threat hunt and assessment only read. A Defender scan may let Defender apply its
  own configured actions. The assessment never exploits anything and never contacts another host.
- **Confirm before acting.** Quarantine, delete, kill process, registry delete and isolation ask first; remote
  scans need the endpoint's hostname typed to confirm. Every action goes to `actions.csv` and the console audit log.
- **Quarantine before delete.** Files are moved, not deleted, into an Administrators-only folder. Medium and
  lower items can be restored; High and Critical items can only be deleted. *Delete permanently* and
  *Delete all* are separate, confirmed actions.
- **Trusted channel.** Agents pin the console certificate fingerprint; admins sign in with a password; requests
  are CSRF-protected; Viewer accounts cannot change anything.
- **Privacy.** VirusTotal lookups send hashes only. The AI analyst is off the network by default (built-in or local
  model); the Claude API is opt-in and receives redacted findings only.
- **Updates are verified.** Console self-updates are installed only when the SHA-256 matches.
- Only investigate computers and networks you own or are authorized to examine.

---

## Command line (no installer)

```powershell
Set-ExecutionPolicy Bypass -Scope Process
.\WE_IR.ps1 -MalwareScan          # triage + darkweb + malware scan, writes EFD_Verdict.txt
.\EFD.ps1                         # darkweb checks only
.\EFD_Scan.ps1 -ScanType Full     # malware scan only
.\EFD_Threats.ps1                 # threat hunt
.\EFD_Assess.ps1                  # vulnerability assessment
```
Output goes to a timestamped `<HOST>_<timestamp>` folder as CSV/text, with a SHA-256 manifest and a zip.

## Repository layout

| Path | Purpose |
|---|---|
| `dashboard/` | COPHER Dashboard (WPF, .NET 8) |
| `agent/` | COPHER Agent (Windows service / systemd unit), WebGuard real-time protection |
| `server/` | COPHER Admin Console (ASP.NET Core, SQLite, HTTPS), SIEM, assessment report, self-update |
| `shared/` | Code shared by Dashboard, Agent and Console (OWASP map, threat catalog, drive removal) |
| `tray/` | Tray app |
| `*.ps1` | Scanners: `WE_IR`, `EFD`, `EFD_Scan`, `EFD_Threats`, `EFD_Assess`, `EFD_TestBench`, `EFD_Timeline`, `EFD_Feeds`, `EFD_Respond`, `EFD_Software`, `EFD_Check`, `EFD_Schedule` and helpers |
| `linux/` | COPHER scanner for Linux |
| `rules/`, `iocs/` | YARA rules and sample IOC / hash lists |
| `installer/` | NSIS scripts, `build.sh`, `get-yara.sh` |
| `tests/` | Test scripts |
| `assets/`, `docs/` | Logo, icons, guides, slides and screenshots |

## Building

```bash
installer/get-yara.sh && installer/build.sh    # .NET 8 SDK + NSIS, on Linux or Git Bash
```
Produces `EFD_Setup.exe`, `EFD_Server_Setup.exe` and `EFD_Server_linux.tar.gz`. CI
(`.github/workflows/dotnet-desktop.yml`) lints every script with PSScriptAnalyzer and builds the launcher.

## Third-party notices

- YARA (`yara64.exe`): BSD 3-Clause license, installed as `YARA-LICENSE.txt`; not stored in this repository.
- Sysinternals Autoruns and ProcDump: downloaded from Microsoft by Setup only when you pick them; Microsoft's
  Sysinternals license applies. They are not redistributed.
- Dashboard icons are original COPHER drawings; the Darkweb Investigation icon is not the Tor Project logo.
- COPHER logo: supplied by the project owner. PDF reports use COPHER's own PDF code and the standard PDF fonts.

## License

COPHER is released under the [MIT License](LICENSE).
## Credits

Built by Crismar Baste (C0ph3r) with Claude (Anthropic) as AI pair programmer.

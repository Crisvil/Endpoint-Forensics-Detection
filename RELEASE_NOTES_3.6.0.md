# EFD 3.6.0 and EFD Admin Console 1.3.0

## New
- **OWASP Top 10:2025** on every finding (Dashboard and Console), next to MITRE ATT&CK. Dashboard page "OWASP Top 10"; Console heat grid by category and endpoint; OWASP filter, column, PDF and Excel field.
- **Vulnerability assessment** (`EFD_Assess.ps1`, agent job `assess`): EFD's own read-only, local checks with a 0-100 score and grade, each weakness with its fix and OWASP category. Console Assessment page with fleet score, trend, Run and Summarize.
- **AI analyst**: built-in offline summary, or a local model (Ollama, LM Studio / OpenAI-compatible), or the Claude API (`claude-opus-5-5`, refusal fallback enabled) that only receives redacted findings. Keys: console server (Console) or DPAPI (Dashboard).
- **Threat hunt** (`EFD_Threats.ps1`, agent job `threats`, also in Quick check): botnet/C2 beaconing and DGA, current ransomware families, crypto miners, pools and wallets, AI/LLM tools, local models and exposed AI keys.
- **Agent real time**: C2 beaconing on DNS and connections, DGA domains, mining pools and ports, miner programs, unsanctioned AI tools (policy Off / Flag / Block with a sanctioned list from the Console), more ransomware notes and extensions.
- **YARA**: `rules/efd_threats.yar` (miners, C2 implant traits, DGA scripts, recovery sabotage, family ransom notes, EDR-killer driver loaders).
- **SIEM** in the Console: search language, timeline, saved searches, 14 default correlation rules (editable), alert queue with status, assignee and notes, retention setting, live alert count.

## Update: deeper Threat Hunt and Vulnerability Assessment (same version 3.6.0)
- **Fixed:** the Threat Hunt page listed the assessment's results, or nothing at all. Each page now lists only its own runs.
- **Fixed:** the assessment's Logging check failed with "The property 'Setting Value' cannot be found". The audit policy is now read in a way that does not depend on the Windows language.
- **Confidence (0-100) and Signals on every Threat Hunt finding**, also shown in the Admin Console with colour and tooltip.
  - Findings are corroborated with the Authenticode signature, the file location, autostart entries, Defender detections, threat-feed IPs, domains and hashes, YARA and the file age.
  - Weak single signals are lowered to Medium or Low; agreeing independent signals raise a threat.
- **Coverage files** (`Threats_Coverage.csv`, `Assessment_Coverage.csv`) list every check as clean, finding, skipped (with the reason) or failed, so nothing fails silently.
- **New Threat Hunt checks:**
  - Defender detection history (90 days)
  - attack-framework named pipes (Cobalt Strike and others; PsExec-style)
  - living-off-the-land command lines, both running and in the 4688, Sysmon 1 and 4104 logs
  - Office and PDF apps starting shells
  - look-alike or misplaced system processes and duplicate lsass
  - ransomware mass renames from the NTFS change journal
  - sustained CPU use tied to mining
  - unsigned programs in user folders that use the internet
  - beaconing from Sysmon network events
  - threat-feed IP and domain matches
  - failed lookups of random names, with the process taken from the DNS client log
  - AI model servers open to the network
- **Rebuilt DGA scorer:** it catches 80 to 100% of random-style generated domains (up from 1 to 19%) at 0.13% false positives on the top 100,000 domains. See `docs/EFD_Detection_Accuracy.md`.
- **About 40 new assessment checks:**
  - Defender cloud, PUA, network protection, ASR rules and broad exclusions
  - SMB client signing and the SMBv1 client
  - remote UAC filtering, AlwaysInstallElevated and the built-in Administrator
  - blank-password network logon, autologon passwords, and password and lockout policy
  - NTLMv1/LM and anonymous enumeration
  - memory integrity (HVCI) and BitLocker on every fixed drive
  - user-replaceable service programs and writable PATH folders
  - Point-and-Print, WinRM, Remote Registry and legacy services
  - more audit subcategories and command-line auditing
- **Fewer false alarms in the assessment:**
  - Unquoted service paths are High only when a normal user can write in a folder Windows would try.
  - "No password" is reported only when no password was ever set; Microsoft accounts are recognised.
  - A listening port counts as exposed only when a firewall rule lets it in on the active network profile; the address scope is shown.
- **Detection Test Bench** (Dashboard page and `EFD_TestBench.ps1`):
  - measures detection on this computer with harmless look-alikes and a baseline for false alarms
  - removes everything it planted when it finishes

## Update 2: quarantine bulk delete, deep assessment report, install guide (same version 3.6.0 / 1.3.0)
- **Quarantine, EFD Dashboard:**
  - Selected rows are now clearly highlighted: bright violet row, white bold text and a cyan bar on the left, also when the list does not have focus.
  - The toolbar **Delete** button now works on the Quarantine page (it was greyed out there) and shows the count, for example **Delete (12)**. The Delete key works too.
  - **Select all**, **Delete all (n)** for detections and **Delete all files (n)** for quarantined files. Each asks Yes or No first.
  - Zero delay: rows leave the list as soon as you click Yes; the drive clean-up runs in the background, and anything that could not be removed comes back with the reason in the log.
- **Quarantine, Admin Console:** a new **Quarantine** page lists the detections held in the Dashboard quarantine of every endpoint.
  - Select rows with click, Ctrl or Shift, or Ctrl+A. Use **Delete n selected** or **Delete all (n)** (Yes/No), or Export CSV.
  - The endpoint removes each artifact from its drive and closes the detection in its Dashboard.
  - Selected rows are highlighted the same way on every console table.
- **Deep vulnerability assessment report (Admin Console):** click an assessed endpoint, or **Full report**. The report has:
  - the score gauge, and the score after fixing Critical and High findings or everything
  - an explanation of how the score is made
  - percentages by severity, area, OWASP Top 10:2025 and points lost
  - check coverage (passed, weakness, skipped, error)
  - recommendations in priority order (P1 today to P4), with the points each step wins back
  - every finding with why it matters, its evidence, location, fix, risk and confidence
  - the passed and skipped checks, the trend, the AI summary, a conclusion, and the method and limits
  - export as **PDF**, **HTML**, or **Open printable** (print to PDF)
- **Fixed: "not assessed" while the endpoint had been assessed.**
  - An assessment first runs the app update check, which writes its own summary. The agent took that summary as "finished" and uploaded the folder minutes early, as an app-update report with no score.
  - Assessment folders now upload only when `Assessment_Summary.txt` exists.
  - An upgraded agent sends a finished assessment that was uploaded too early once more.
  - The console treats an early-uploaded `Assessment_*` folder as an assessment.
  - The Score column now says *assessing...*, *last run failed: reason* or *not assessed: click Run*. An AI summary without an assessment is labelled as covering threat findings only.
- **Linux tarball** now also contains the EFD Linux scanner (`efd-linux/linux/install.sh`) and `INSTALL.md`.
- **Update feed** points at the renamed repository `Crisvil/Endpoint-Forensics-Detection`.
- **Docs:** `docs/EFD_Installation_Guide.md` covers Windows and Linux. `docs/GITHUB_PUBLISH_WALKTHROUGH.md` explains how to publish by web upload with Releases. The User and Admin Guide has a new chapter.

## Update 3: hover glow everywhere and console updates without reinstalling (same version 3.6.0 / 1.3.0)

- Admin Console hover glow, same style as the EFD Dashboard, on every page: the assessment score gauge (glows in its
  grade colour and lifts), stat tiles, cards, donut charts and slices, percentage bars, the coverage bar, histogram
  bars, recommendation and finding cards, every table row (clickable rows get the cyan bar), severity and status
  badges, chips, input fields and the logo.
- Open console pages reload by themselves within 10 seconds when the console is updated (new program or revised page
  files) and come back on the page you were on. No manual refresh.
- Updates > "Admin Console updates (no reinstall needed)" (Windows):
  - "Install update from GitHub": reads the update feed, downloads EFD_Server_Setup.exe (or .zip) from the latest
    release, checks it against the release's SHA-256 (GitHub's asset digest, EFD_Server_Setup.exe.sha256 or
    SHA256SUMS.txt) and runs it silently. The console restarts in about a minute; database, certificate, users,
    endpoints and settings are kept.
  - "Upload and install": the same with an EFD_Server_Setup.exe or .zip you choose. The file must be the EFD Admin
    Console installer or it is refused.
  - "Install Admin Console updates automatically": checks every 6 hours and installs a newer or revised release
    (a re-uploaded installer with the same version counts) only when it has a published SHA-256.
  - Every install is in the Audit log ("console-update").
- Linux console: shows the one command to run (`sudo ./install-server.sh` from the new tarball, data kept), because
  the service runs as the unprivileged user efd.
- This build still needs one normal install (it adds the update feature). After that, updates come from the
  Updates page.

## Update 4: owner fixes for Dashboard and Admin Console (same version 3.6.0 / 1.3.0)
- **Dashboard icons**: Vulnerability Assessment now has a risk-gauge icon and Quarantine a padlocked vault; they no longer share the shield icon.
- **Stop run** (Dashboard CONSOLE pane) asks Yes/No, then stops at once: the running script and its child processes, the remaining steps of a multi-script run (Quick check no longer moves on to the next script) and a Microsoft Defender scan the run started (`MpCmdRun -Scan -Cancel`).
- **Fresh install**: running `EFD_Server_Setup.exe` by hand always starts clean. Earlier console data in `ProgramData\EFD Server` is moved to `EFD Server_backup_<date>` first, so the console opens on "Create the first administrator". Silent installs (`/S`, used by console self-update) keep the data; `/KEEPDATA` keeps it in a manual install, `/FRESH` forces a clean start when silent.
- **Invitation codes removed**: no "Create an account" link on the sign-in page and no invite card in Settings; Admins add users under Settings > Users. Unused codes in older databases are cleared and `/api/auth/register` is gone.
- **Sticky page headers**: every console page keeps its title row at the top while you scroll; SIEM search keeps the search box, range and event count; table column headers stay visible.
- **Zero delay**: console pages open instantly (last view, then refreshed data); the Endpoint installer's SHA-256 is computed at startup instead of on the first click; the Updates page loads its parts in parallel.
- **Updates**: feed is `https://api.github.com/repos/Crisvil/Endpoint-Forensics-Detection/releases/latest` (consoles and Dashboards that saved an older repository name switch automatically). Installed version, Windows agent, Linux agent and fleet agent versions link to `https://github.com/Crisvil/Endpoint-Forensics-Detection/releases/tag/<version>`. GitHub hides releases of a private repository, so the feed works once the repository is public.
- **Endpoints full screen**: Esc (or the corner button) returns to the normal view, and live refreshes no longer drop out of full screen.

## Update 5: fresh installation, cleanup, personal install packages, Linux features (same version 3.6.0 / 1.3.0)
- **Fresh installation of the Dashboard.** A normal (interactive) EFD_Setup.exe install moves earlier results in `C:\EFD_Cases` to `C:\EFD_Cases_backup_<date>` (kept, never deleted) and clears stale live alerts, so every page opens empty for a new user. Silent installs (`/S`, agent self-update) keep the data; `/KEEPDATA` keeps it interactively, `/FRESH` forces a fresh start.
- **Delete and Delete all** on Forensic Timeline, Network Capture, Vulnerability Assessment and App Updates: in the toolbar, with the Delete key, and in the DETAILS pane. Delete removes the selected rows (or, in Network Capture's file view, the selected `.etl` captures); Delete all removes every result of the page so it is empty again. Both ask Yes or No first.
- **Fixed:** App Updates showed the Vulnerability Assessment's application list after an assessment ran. Each page now only lists its own runs.
- **Personal install packages (Admin Console > Endpoint installer).** An Admin confirms with their password and builds a package for one user: Windows (zip with EFD_Setup.exe and a one-click `Install EFD.cmd`) or Linux (tar.gz with the agent, EFD for Linux and `install.sh`). Each package carries a new one-use enrollment code (1 to 30 days), so the computer enrolls by itself and is named after the user. Every build and download is audited.
- **Laptop / desktop detection.** The agent reads the SMBIOS chassis type (Windows firmware table, Linux DMI), with the battery as fallback, and reports laptop, desktop, server or virtual machine. The Endpoints list shows it with an icon.
- **Linux edition: the Dashboard features for Linux** (`efd timeline | assess | threats | updates | netdiscover`), with the same report files as Windows. The Linux agent runs Threat Hunt and Vulnerability Assessment from the console, and the console's Timeline action works on Linux.
- **Deeper Windows Forensic Timeline:** failed-logon bursts (4625), account and admin-group changes, cleared audit logs (1102/104), RDP connections, suspicious PowerShell script blocks (4104), Defender protection turned off or exclusions added, permanent WMI subscriptions, BITS downloads, scheduled-task creation (106/4698) and UserAssist program runs.
- **Deeper Network Capture:** active connections per process matched with the threat-intel store and Tor relays (`Network_Connections.csv`), ARP-spoofing warning (one MAC for several addresses or the gateway), new devices since the last discovery and risky services this computer exposes, as findings in `Network_Indicators.csv`.

## Not changed
- Nothing is exploited and the assessment never contacts other hosts. Penligent and other third-party AI pentest tools are not included or integrated.

# EFD - Endpoint Forensics & Detection Walkthrough

**Last Updated:** December 9, 2026

This guide provides step-by-step instructions for using the scripts in this repository to perform rapid triage and deeper incident response on Windows endpoints.

---

## 1. Preparation
- Run all scripts from an **elevated** PowerShell session (Run as Administrator). `netcap.ps1` and `memdump.ps1` refuse to run without it; the others warn and collect what they can.
- If the execution policy blocks the scripts: `Set-ExecutionPolicy Bypass -Scope Process`
- Sysinternals tools are optional. Place `procdump64.exe` and `autorunsc64.exe` in a `Tools` folder next to the scripts (or pass `-ToolsPath`).
- Every script accepts `-OutputRoot <folder>` so you can write evidence to external/USB media instead of the suspect disk.
- Output folders are named `<Type>_<COMPUTERNAME>_<yyyyMMdd_HHmmss>`.

---

## 2. Main Triage Script (`WE_IR.ps1`)
- **Purpose:** Collects volatile and semi-volatile artifacts, flags suspicious processes, exports event logs, hashes everything and zips the result.
- **Usage:**
  ```powershell
  .\WE_IR.ps1                                  # default: C:\IR_Collection\<HOST>_<timestamp>
  .\WE_IR.ps1 -OutputRoot E:\Evidence -MaxEvents 20000
  .\WE_IR.ps1 -NoZip
  .\WE_IR.ps1 -IocFile .\iocs\case42.csv -FetchTorRelays
  .\WE_IR.ps1 -MalwareScan -ScanType Full          # adds EFD_Scan.ps1 (section 4)
  ```
- **Key Outputs:**
  - `SystemInfo.txt`, `ComputerSystem.txt`, `TimeZone.txt`, `Hotfixes.csv`
  - `LocalUsers.csv`, `LocalGroups.csv`, `LocalAdministrators.csv`, `LoggedOnSessions.txt`
  - `Processes_Full.csv` (with owner and SHA-256 of each executable), `Suspicious_Processes.csv`
  - `TCP_Connections.csv`, `UDP_Endpoints.csv` (with process names), `IPConfiguration.txt`, `ARPCache.csv`, `SMBSessions.csv`, `SMBShares.csv`, `HostsFile.txt`, `DNSCache.csv`
  - `Services.csv`, `ScheduledTasks.csv`, `RunKeys.csv`, `StartupItems.csv` (all user profiles)
  - `DefenderStatus.txt`, `DefenderExclusions.txt`, `DefenderDetections.csv`
  - Event logs: Security, System, Application, PowerShell/Operational, Defender/Operational, TaskScheduler/Operational
  - `Darkweb_*` files from `EFD.ps1` (see section 3), unless `-SkipDarkweb`
  - `Malware_*` files from `EFD_Scan.ps1` with `-MalwareScan` (see section 4)
  - `EFD_Verdict.txt`: one combined verdict across darkweb, malware and suspicious-process findings
  - `transcript.txt`, `Errors.txt` (if any section failed), `SHA256_Manifest.csv`, and a `.zip` with its SHA-256 printed to the console
- **Suspicious process heuristics:** no image path, image in Temp/AppData/Downloads/Public/PerfLogs/Recycle Bin, or a LOLBin (powershell, mshta, rundll32, certutil, …) with an encoded/download-style command line.

---

## 3. Darkweb Indicators (`EFD.ps1`)
- **Purpose:** Detect darkweb-related activity on the endpoint. Read-only: nothing is killed, blocked or deleted.
- **Usage:**
  ```powershell
  .\EFD.ps1                                              # EFD_<HOST>_<timestamp>
  .\EFD.ps1 -IocFile .\iocs\case42.csv -TorRelayList .\relays.txt
  .\EFD.ps1 -FetchTorRelays                              # downloads the Tor Project's running relay list
  ```
- **Checks:**
  - Tor Browser / Tor / I2P folders and binaries in every user profile and Program Files, with SHA-256; `torrc` files that configure an onion (hidden) service
  - Prefetch (`TOR.EXE-*.pf`, obfs4proxy, snowflake, I2P) and Uninstall registry keys (all users)
  - Running anonymizer processes by name, path, or `.onion` in the command line
  - Tor SOCKS/control listeners (9050/9051/9150/9151), connections to known Tor relays (`-TorRelayList` or `-FetchTorRelays`), ORPort/DirPort heuristics
  - `.onion` and tor2web names in the DNS cache and hosts file
  - `.onion` addresses and tor2web gateways in Chrome, Edge, Brave, Vivaldi, Opera, Firefox and Tor Browser data (files are copied first, so open browsers are fine)
  - IOC matching from a CSV (`sha256`, `ip`, `domain`, `path`, `filename`; wildcards allowed for paths and names). See `iocs/darkweb_iocs.sample.csv`.
- **Outputs:**
  - `Darkweb_Indicators.csv`: every finding with category, severity (Critical/High/Medium/Low/Info), evidence and recommended action
  - `Darkweb_Summary.txt`: verdict, counts by severity and category, top findings (paste into the incident report)
  - `Darkweb_Quarantine_Candidates.csv`: processes, files, remote IPs and domains to contain
  - `Darkweb_TorRelays.txt` (with `-FetchTorRelays`), `Darkweb_Errors.txt` (if a check failed), `SHA256_Manifest.csv` (standalone runs)
- **Verdict:** Critical = IOC match; High = active Tor use, relay connections or onion access; Medium = anonymizer installed or previously run; Low = weak signals only.
- **Response:** capture memory of flagged PIDs (`memdump.ps1 -ProcessId <pid>`) and traffic (`netcap.ps1`) before containing anything on the candidates list.

---

## 4. Malware Scan (`EFD_Scan.ps1`)
- **Purpose:** Detect viruses, trojans, spyware, ransomware and new threats by combining engines that stay up to date.
- **Usage:**
  ```powershell
  .\EFD_Scan.ps1                                   # heuristics + hashes + YARA, then Defender quick scan
  .\EFD_Scan.ps1 -ScanType Full -HashListFile .\iocs\bad_hashes.txt
  .\EFD_Scan.ps1 -ScanType Custom -ScanPath D:\Suspect
  .\EFD_Scan.ps1 -ScanType None                    # read-only: no Defender scan
  $env:EFD_VT_API_KEY = '<key>'; .\EFD_Scan.ps1    # adds VirusTotal hash lookups (hashes only)
  ```
- **Order:** read-only checks run first (so evidence is recorded), then the Defender scan.
  1. Inventory of executables/scripts in Temp, AppData, Downloads, Desktop, Documents, ProgramData, Startup, Windows\Temp and every running process image: SHA-256, Authenticode status, timestamps
  2. Heuristics: double extensions (`invoice.pdf.exe`), right-to-left-override names, tampered/untrusted signatures, unsigned executables in user folders (High if running), Hidden+System executables, implausible or whole-second timestamps, recently dropped binaries
  3. Known-bad hash list (`-HashListFile`) and VirusTotal lookups for flagged files and unsigned running images (`-VirusTotalApiKey` or `EFD_VT_API_KEY`; rate-limited for the free API)
  4. YARA: every `.yar` in `rules\` (or `-YaraRules`) with `Tools\yara64.exe` (YARA 4.1+)
  5. Defender: health (real-time off, old signatures, risky exclusions), signature update, scan, and every detection with category (Trojan, Spyware, Ransomware...) and whether Defender remediated it
- **Outputs:** `Malware_Indicators.csv`, `Malware_Summary.txt` (verdict), `Malware_Quarantine_Candidates.csv`, `Malware_FileInventory.csv`, `Malware_Errors.txt` (if a check failed)
- **Note:** a Defender scan may quarantine files it detects. Use `-ScanType None` first when evidence must not change.

---

## 5. Memory Dump Collection (`memdump.ps1`)
- **Purpose:** Capture a full process memory dump (LSASS by default) with ProcDump.
- **Usage:**
  ```powershell
  .\memdump.ps1                       # dumps lsass
  .\memdump.ps1 -ProcessName explorer
  .\memdump.ps1 -ProcessId 4321
  ```
- **Output:** `MemDump_<HOST>_<timestamp>\<name>_<pid>.dmp` and `SHA256.txt`
- **Notes:**
  - This is a *process* dump, not a physical RAM image. Use WinPmem or Magnet RAM Capture for full memory.
  - LSASS dumps contain credentials — treat them as highly sensitive. LSA protection (RunAsPPL) or EDR may block the dump.

---

## 6. Network Capture (`netcap.ps1`)
- **Purpose:** Capture network traffic for a set duration using built-in `netsh trace`.
- **Usage:**
  ```powershell
  .\netcap.ps1 -Duration 120 -MaxSizeMB 1024
  ```
- **Output:** `NetCap_<HOST>_<timestamp>\netcap.etl` (SHA-256 printed)
- **Notes:** The trace is always stopped, even on Ctrl+C. Convert to pcapng with [etl2pcapng](https://github.com/microsoft/etl2pcapng) for Wireshark.

---

## 7. Persistence Checks (`persistence_checks.ps1`)
- **Purpose:** Enumerate common persistence mechanisms.
- **Usage:**
  ```powershell
  .\persistence_checks.ps1
  ```
- **Output:** `Persistence_<HOST>_<timestamp>\`
  - `ScheduledTasks.csv`, `Services.csv`, `StartupItems.csv`
  - `WMI_EventFilters.csv`, `WMI_EventConsumers.csv`, `WMI_Bindings.csv`
  - `Registry_Autostarts.csv` — Run/RunOnce, Winlogon Shell/Userinit, AppInit_DLLs, LSA packages, BootExecute, IFEO debuggers, Active Setup
  - `Autoruns.csv` (with hashes and signature verification) when autorunsc is in `Tools`

---

## 8. Quick Triage (`quick_triage.ps1`)
- **Purpose:** Seconds-long first look at processes, connections, users and sessions.
- **Usage:**
  ```powershell
  .\quick_triage.ps1
  ```
- **Output:** `Quick_<HOST>_<timestamp>\Processes.csv`, `TCP_Connections.csv`, `LocalUsers.csv`, `LoggedOnSessions.txt`

---

## 9. Compiled Launcher (`EFD_Tool.exe`)
- Built from `IR_Triage_Launcher.cs` (see `IR_Triage_Launcher Walkthrough.md`). CI publishes a self-contained single-file exe as a build artifact.
- Self-elevates, then offers Basic / Advanced Memory / Darkweb / Malware Scan / Full collection. `EFD.ps1` and `EFD_Scan.ps1` are embedded in the exe; put `Tools\yara64.exe` and a `rules\` folder next to the exe for YARA.
- Non-interactive: `EFD_Tool.exe --mode basic|advanced|darkweb|scan|full [--scan-type quick|full|none]`. Darkweb and malware results go to `C:\EFD_Collection`.

---

## 10. Next Steps & Analysis
- Transfer the zip and verify its SHA-256 on the analysis workstation.
- Start with `EFD_Verdict.txt`, `Darkweb_Summary.txt`, `Malware_Summary.txt` and `Suspicious_Processes.csv`, then review autoruns, WMI subscriptions and event logs for indicators of compromise.
- Use KAPE, Velociraptor, or commercial EDR for deeper analysis if available.

---

## 11. References
- [Sysinternals Suite](https://learn.microsoft.com/sysinternals/downloads/sysinternals-suite)
- [SANS Windows IR Poster](https://www.sans.org/posters/windows-incident-response-poster/)
- [KAPE](https://www.kroll.com/en/services/cyber-risk/incident-response-litigation-support/kroll-artifact-parser-extractor-kape)

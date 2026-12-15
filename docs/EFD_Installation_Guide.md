# EFD 3.6.0 / Admin Console 1.3.0: Installation Guide (Windows and Linux)

EFD - Endpoint Forensics & Detection has three parts:

| Part | File | Runs on |
|---|---|---|
| **EFD endpoint package**: Dashboard, scanners (darkweb, malware, threat hunt, assessment), YARA, tray, optional Agent | `EFD_Setup.exe` | each Windows 10/11 or Server 2016+ computer (64-bit) |
| **EFD Admin Console**: central web console (HTTPS 8443), SIEM, assessment reports, quarantine | `EFD_Server_Setup.exe` | one Windows server or PC |
| **Admin Console + Agent for Linux** and the EFD Linux scanner | `EFD_Server_linux.tar.gz` | Ubuntu/Debian/CSI Linux/Fedora (x64, systemd) |

Download them from the GitHub Release `v3.6.0` (Releases > Latest). Each `.exe` is also offered as a `.zip`
for browsers that block direct `.exe` downloads.

## 1. Verify the download

Windows (PowerShell):
```powershell
Get-FileHash .\EFD_Setup.exe -Algorithm SHA256
```
Linux:
```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```
The hash must equal the line in `SHA256SUMS.txt`. If it does not, download again and do not run it.

For signed releases, verify the Windows Authenticode signature and timestamp before installation:
```powershell
Get-AuthenticodeSignature .\EFD_Setup.exe | Format-List Status,StatusMessage,SignerCertificate,TimeStamperCertificate
```

## 2. Windows endpoint: EFD_Setup.exe

Requirements: 64-bit Windows 10/11 or Server 2016+, administrator rights, about 600 MB free disk.

1. Unzip `EFD_Setup.zip` if you downloaded the zip. Right-click `EFD_Setup.exe` > **Run as administrator**.
2. SmartScreen: *Windows protected your PC* > **More info** > **Run anyway** (the installer is not code-signed).
3. Components:
   - **EFD Dashboard and scripts** (required)
   - **YARA scanning engine** (recommended)
   - **Sysinternals Autoruns and ProcDump** (downloaded from Microsoft during setup; needs internet)
   - **Command-line launcher** `EFD_Tool.exe`, **Desktop shortcut**, **Linux edition** (a copy for Linux machines)
   - **EFD Agent** (only if you use an Admin Console): enter the console address
     `https://<console-host>:8443`, the enrollment code and the certificate fingerprint shown in the
     console (**Add endpoints**).
4. Finish. Start **EFD Dashboard** from the Start menu. It asks for administrator rights because the scans read protected system areas.
5. First run: **Settings** (case folder, default `C:\EFD_Cases`; quarantine `C:\EFD_Cases\_Quarantine`), then **Quick scan**.

Silent install with the agent (for software deployment tools):
```powershell
EFD_Setup.exe /S /AGENT /SERVER="https://console.example.local:8443" /CODE="XXXXX-XXXXX-XXXXX" /FP="AA:BB:..."
```
Add `/NOSYSINTERNALS` on computers without internet access.

Upgrade: run the new `EFD_Setup.exe` over the old one. Settings, cases, quarantine and the agent enrollment are kept.
Uninstall: *Settings > Apps > EFD > Uninstall* (cases in `C:\EFD_Cases` are kept).

## 3. Windows Admin Console: EFD_Server_Setup.exe

Requirements: 64-bit Windows 10/11 or Server 2016+, administrator rights, TCP port 8443 reachable from the endpoints.

1. Run `EFD_Server_Setup.exe` as administrator (or `EFD_Server_Setup.exe /S /PORT=8443` silently).
2. Setup installs the Windows service **EFD Admin Console**, opens port 8443 in Windows Firewall (Domain and Private networks; add Public yourself if needed) and creates
   its own HTTPS certificate. Data: `C:\ProgramData\EFD Server` (kept on uninstall).
3. Open `https://localhost:8443`. The browser warns about the self-signed certificate: compare the
   fingerprint shown on the sign-in page with the one in the service log, then continue.
4. Create the first administrator (long password). More users: **Settings > Users** (Admin or Viewer). Installing EFD_Server_Setup.exe by hand always starts fresh: any earlier console data is moved to `ProgramData\EFD Server_backup_<date>` first. Silent updates (`/S`, used by Updates > Admin Console) keep the data; add `/KEEPDATA` to keep it in a manual install too.
5. **Add endpoints** > *Create enrollment code*. Copy the code and the fingerprint into the EFD_Setup Agent page
   (or the silent command above). **Endpoint installer** lets admins download `EFD_Setup.exe` directly from the console.
6. Optional: **Settings > AI analyst** (Ollama/LM Studio on your network, or Claude API with redaction).
7. Later updates need no reinstall: **Updates > Admin Console updates** installs a newer release from GitHub (checked
   against its SHA-256) or an `EFD_Server_Setup.exe` you upload, restarts the service and keeps all data. Tick
   *Install Admin Console updates automatically* to have it check every 6 hours. Open console pages reload by themselves.

## 4. Linux: Admin Console, Agent and EFD scanner (EFD_Server_linux.tar.gz)

Requirements: x86-64 Linux with systemd (Ubuntu 22.04+, Debian 12, CSI Linux, Fedora 39+), sudo.

```bash
tar -xzf EFD_Server_linux.tar.gz
cd EFD_Server_linux
```

**Admin Console** (service `efd-server`, data in `/var/lib/efd-server`):
```bash
sudo ./install-server.sh --port 8443
sudo journalctl -u efd-server -n 30 | grep -i fingerprint   # certificate fingerprint for enrollment
```
Open `https://<this-host>:8443` and create the first administrator. If `ufw` is active, port 8443 is opened for you;
with `firewalld`: `sudo firewall-cmd --add-port=8443/tcp --permanent && sudo firewall-cmd --reload`.

**EFD scanner for Linux** (`efd` command, YARA + ClamAV):
```bash
sudo ./efd-linux/linux/install.sh          # add --no-deps to skip YARA/ClamAV
sudo efd --help
```

**Agent** (service `efd-agent`, reports to any EFD Admin Console):
```bash
sudo ./install-agent.sh --server https://<console-host>:8443 --code XXXXX-XXXXX-XXXXX --fingerprint AA:BB:...
sudo EFD_AGENT_DATA=/var/lib/efd-agent /opt/efd-agent/EFD_Agent status
```
On Linux the agent runs scans and reports; response actions (isolation, quarantine, delete from drive) are Windows only.

Uninstall: `sudo ./install-server.sh --uninstall` (keeps data), `sudo ./install-agent.sh --uninstall`, `sudo ./efd-linux/linux/install.sh --uninstall`.

## 5. After installing: first checks

| Check | Where |
|---|---|
| Endpoint shows **Online** | Admin Console > Endpoints |
| A remote scan works | Endpoints > endpoint > Respond / Scans > *Quick* (type the hostname to confirm) |
| Vulnerability assessment and its full report | Assessment > **Run** (2-5 minutes) > click the endpoint > **Export PDF / HTML** |
| Quarantine | Dashboard > Quarantine (select rows, **Delete**, or **Delete all** with Yes/No); same list in Admin Console > Quarantine |
| Updates | Admin Console > Updates; Dashboard > Settings > Updates |

## 6. Ports and folders

| Item | Value |
|---|---|
| Console port | TCP 8443 (HTTPS), inbound on the console only |
| Agent | outbound HTTPS to the console; no inbound port |
| Windows folders | `C:\Program Files\EFD`, `C:\EFD_Cases`, `C:\ProgramData\EFD`, `C:\ProgramData\EFD Agent`, `C:\ProgramData\EFD Server` |
| Linux folders | `/opt/efd`, `/opt/efd-server`, `/opt/efd-agent`, `/var/lib/efd-server`, `/var/lib/efd-agent` |

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| Endpoint never appears in the console | Check the time on both machines, port 8443 from the endpoint (`Test-NetConnection <host> -Port 8443`), and that the fingerprint was copied exactly. |
| Assessment shows "not assessed" | Click **Run**. "assessing..." means it is running; "last run failed" shows the reason. Agents before 3.6.0 r13 could upload an unfinished assessment; after upgrading the agent, the finished one is sent again automatically. |
| Delete is greyed out in the Dashboard Quarantine | Select rows first (click, Ctrl/Shift+click or Ctrl+A); the button then shows **Delete (n)**. |
| `install-server.sh` says "Run with sudo" | Run it with `sudo`. |
| Browser blocks the `.exe` download | Download the `.zip` instead and extract it. |

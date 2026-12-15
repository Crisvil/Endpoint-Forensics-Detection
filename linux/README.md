# EFD for Linux

`efd.sh` brings the EFD darkweb checks and malware scan to Linux (tested on Ubuntu 24.04; built for Debian/Ubuntu-based forensic distros such as CSI Linux, and works on Fedora/Arch). It writes the same report files as the Windows toolkit.

## Install (optional)

```bash
sudo ./install.sh            # copies EFD to /opt/efd, links `efd`, installs YARA + ClamAV and updates signatures
sudo ./install.sh --no-deps  # EFD only
```

Or run it in place: `sudo ./efd.sh`. Bash, coreutils, findutils and `ss` are enough; YARA and ClamAV are used when installed.

## Run

```bash
sudo efd                                         # darkweb checks + quick malware scan
sudo efd -i ../iocs/darkweb_iocs.sample.csv -f   # + IOC matching and the live Tor relay list
sudo efd -s full -u                              # full-disk ClamAV scan with fresh signatures
sudo efd --darkweb-only
sudo efd --scan-only -H bad_hashes.txt -p /mnt/evidence
EFD_VT_API_KEY=... sudo -E efd -V                # VirusTotal hash lookups (hashes only)
```

## What it checks

**Darkweb:** Tor Browser / Tor / I2P / OnionShare files in every home, `/opt`, `/usr`, temp folders; `torrc` hidden services and bridges; onion services hosted on the machine (`/var/lib/tor/*/hostname`); installed packages, flatpaks and running `tor`/`i2pd` services; proxychains routed through Tor; running anonymizer processes and `torsocks`/`torify`/`proxychains` wrappers; Tor SOCKS/control and I2P listeners, connections to known relays and ORPorts; `.onion` and tor2web traces in `/etc/hosts`, shell history and Firefox / Chromium / Brave / Tor Browser data; IOC matching (sha256, ip, domain, path, filename).

**Malware:** executables in temp folders (High if running), double extensions, hidden executables, SUID/SGID binaries outside system folders, future timestamps, recently dropped code; processes running from deleted files or memfd, user processes disguised as kernel threads; `ld.so.preload` rootkits, download-and-execute cron jobs, systemd units and shell startup lines, recent `authorized_keys` changes, tainted kernel; known-bad hash list, VirusTotal, YARA (`../rules`) and ClamAV (report only, nothing is removed).

## Output

`IR_Collection/EFD_Linux_<host>_<timestamp>/` and a `.tar.gz` with its SHA-256:
`Darkweb_Indicators.csv`, `Darkweb_Summary.txt`, `Darkweb_Quarantine_Candidates.csv`, `Malware_Indicators.csv`, `Malware_Summary.txt`, `Malware_Quarantine_Candidates.csv`, `Malware_FileInventory.csv`, `EFD_Verdict.txt`, `Processes.csv`, `Sockets.txt`, `SHA256_Manifest.txt`.

## Note for CSI Linux

CSI Linux ships Tor and Tor Browser for OSINT work, so a clean CSI Linux box reports them (Medium). That is expected: in the lab, look for what goes beyond that, such as onion addresses in history, hosted onion services, unexpected relay connections and malware findings.

## Feature modules (3.6.0, round 16)

The Linux edition now has the same features as the Windows Dashboard pages, with the same report files, so the
EFD Admin Console reads Linux and Windows results the same way:

| Command | Feature | Main output |
|---|---|---|
| `sudo efd timeline --days 30` | Forensic Timeline: logons and failed logons, SSH, sudo, account changes, services, kernel modules and USB, package changes, cron/systemd/autostart changes, new executables and SUID files, suspicious shell history | `Timeline.csv`, `Timeline_Indicators.csv` |
| `sudo efd assess` | Vulnerability Assessment, score 0-100: pending security updates, unsupported release, firewall, SSH, kernel hardening, AppArmor/SELinux, disk encryption, accounts, sudo, permissions, exposed services, logging, brute force | `Assessment_Indicators.csv`, `Assessment_Score.json` |
| `sudo efd threats --sample 60` | Threat Hunt: C2 beaconing, reverse shells, download-and-run, deleted or temp binaries, crypto miners, ransomware notes and extensions, LD_PRELOAD and hidden processes, exposed AI APIs and API keys, Tor/I2P | `Threats_Indicators.csv` |
| `sudo efd updates` | App Updates: pending apt/dnf/pacman/flatpak updates, security updates first | `Software_Updates.csv` |
| `sudo efd netdiscover` | Network Capture (discovery): devices on your subnet, vendor, OS guess, device type | `Network_Devices.csv` |

All modules are read-only. The EFD Agent on Linux runs Threat Hunt and Vulnerability Assessment from the console,
and the console's Timeline action uses `efd timeline`.

# EFD Admin Console

The EFD Admin Console is the central dashboard for EFD. It shows every laptop and desktop
running the **EFD Agent**: online status, verdict, findings, and scan history. From it you
can request a read-only scan on an endpoint.

## Install

**Windows:** run `EFD_Server_Setup.exe` as administrator. It installs the `EFD Admin Console`
service on HTTPS port 8443 (`/PORT=9443` to change), opens the port in the firewall for
domain and private networks, and opens `https://localhost:8443`.

**Linux:** `sudo ./install-server.sh` from the `EFD_Server_linux` tarball. It runs as the
`efd-server` systemd service under a dedicated `efd` user.

## First run

1. On the server itself, open `https://localhost:8443`. The browser warns about the
   certificate: the console makes its own self-signed certificate. Check that the SHA-256
   fingerprint matches the one in the service log, then continue.
2. Create the first administrator (12+ character password). This only works from the server
   itself, so nobody on the network can claim the console.
3. Go to **Add endpoints**, create an enrollment code, and copy the server URL, code and
   fingerprint.
4. On each laptop or desktop, run `EFD_Setup.exe`, tick **EFD Agent**, and paste the three
   values. Silent install: `EFD_Setup.exe /S /AGENT /SERVER="https://host:8443" /CODE="..." /FP="..."`.

## Security model

- HTTPS only. Agents pin the console's certificate by its SHA-256 fingerprint, so they cannot
  be redirected to another server.
- Each agent gets its own random key at enrollment. The console stores only its SHA-256 hash.
  On Windows the agent keeps the key DPAPI-encrypted in `ProgramData\EFD Agent`, which only
  SYSTEM and Administrators can read.
- Enrollment codes are single-use or limited-use and expire (1 hour to 7 days). Only their
  hash is stored. They are shown once.
- Admins sign in with a password (PBKDF2-SHA256, 210,000 rounds). Sessions are HttpOnly,
  Secure, SameSite=Strict cookies plus a CSRF token, and expire after 8 hours. Five failed
  sign-ins lock the address out for 15 minutes.
- Remote scans and removing an endpoint require typing the endpoint's hostname. Every admin
  action, sign-in and enrollment is written to the **Audit log**.
- The agent only runs the read-only EFD scans. Containment (stop process, quarantine, block
  IP) stays in the EFD Dashboard on the endpoint, done by someone at that machine.

## Data

| What | Windows | Linux |
|---|---|---|
| Database (SQLite) | `C:\ProgramData\EFD Server\efd.db` | `/var/lib/efd-server/efd.db` |
| Certificate | `server.pfx` in the same folder (use your own as `custom.pfx`) | same |

Back up the data folder to keep history. Uninstalling keeps it.

Admins can download a consistent SQLite backup from `POST /api/maintenance/backup`. Restore it only while
the service is stopped, replacing `efd.db` and preserving a copy of the previous database.
Schema changes are applied in numbered, transactional migrations recorded in `schema_migrations`; an interrupted
migration rolls back and is retried at the next service start.

## Scan types

| Scan | Windows agent runs | Linux agent runs |
|---|---|---|
| Quick | `EFD.ps1` + `EFD_Scan.ps1 -ScanType None` | `efd.sh -s none` |
| Darkweb | `EFD.ps1` | `efd.sh --darkweb-only` |
| Malware | `EFD_Scan.ps1 -ScanType Quick` | `efd.sh --scan-only -s quick` |
| Full | `WE_IR.ps1 -MalwareScan` | `efd.sh -s full` |

The agent also uploads runs started locally (EFD Dashboard or EFD_Tool.exe) from
`C:\EFD_Cases` and `C:\EFD_Collection`.

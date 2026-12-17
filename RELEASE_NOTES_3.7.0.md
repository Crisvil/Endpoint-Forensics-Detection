# COPHER 3.7.0 and COPHER Admin Console 1.4.0

EFD is now **COPHER - Cyber Offense Prevention, Hunting & Endpoint Response**.
This release is the rebrand only: the features are the same as EFD 3.6.0 / Admin Console 1.3.0.

## What changed
- **New name everywhere you see it:** installer screens, Add/Remove Programs, Start menu and desktop shortcuts,
  Dashboard window and sidebar, tray icon and menu, Admin Console sign-in page and header, service display names
  (COPHER Agent, COPHER Admin Console), notifications, block notice, PDF and Excel reports, scanner output, README and docs.
- **New logo (Tech Scan):** fingerprint magnifier with a cyan scan line. Used in the Dashboard sidebar, the Console,
  PDF report covers, the installer welcome and header pictures, and the app/installer icon (`assets/efd.ico`).
- **Shortcuts:** the Start menu folder is now `COPHER` (COPHER Dashboard, COPHER Tray Icon, COPHER Command Line,
  Uninstall COPHER). Setup removes the old `EFD` shortcuts; an existing "EFD Dashboard" desktop shortcut is replaced
  by "COPHER Dashboard".
- **YARA self-exclusion** now also skips files that carry the COPHER name, so COPHER's own scripts and programs are
  not flagged by its rules.

## What stays the same (so updates and existing installs keep working)
- File and folder names: `EFD_Setup.exe`, `EFD_Server_Setup.exe`, `EFD_Server_linux.tar.gz`, `EFD Dashboard.exe`,
  `EFD_*.ps1`, `C:\EFD_Cases`, `C:\Program Files\EFD`, `ProgramData\EFD`, `ProgramData\EFD Agent`, `ProgramData\EFD Server`.
- Windows service names (`EFDAgent`, `EFDServer`), registry keys, scheduled task names, firewall rule names
  (EFD Block, EFD Isolation, EFD Web Protection, EFD Admin Console), the hosts-file section marker and the ransomware decoy file.
- The release asset names on GitHub, so Dashboard "Check for updates", agent self-update and console self-update find 3.7.0.
- A 1.3.0 console accepts the 1.4.0 installer as a self-update (the installer still carries the old EFD marker).

## Upgrade
Install over 3.6.0 as usual (`EFD_Setup.exe`, `EFD_Server_Setup.exe`), or publish the new files in the Admin Console
(Updates) so agents update themselves. Evidence, enrollments and settings are kept.

## Purple brand and the approved logo arrangement
- Logo: COPHER on top with the tagline close underneath (the approved 4K arrangement), in the Dashboard sidebar,
  the Admin Console sign-in page, PDF reports and the guide and deck.
- Purple brand colour: installer welcome and header pictures, the Admin Console default theme (purple top bar,
  sidebar and sign-in background, violet buttons, cyan links), the Dashboard colours and the PDF report cover.
- Default case numbers in console reports start with COPHER- instead of EFD-.
- The User and Admin Guide has a new section, "What the name COPHER means".

; EFD - Endpoint Forensics & Detection: Windows installer (NSIS 3).
; Build with installer/build.sh (Linux) or: makensis /DSTAGE=<staged folder> /DVERSION=3.2.0 efd_setup.nsi

; Fresh install (3.6.0 round 16): an interactive install moves an earlier C:\EFD_Cases evidence folder to
; C:\EFD_Cases_backup_<date> (kept, never deleted) and clears stale live alerts, so every Dashboard page opens
; empty for a new user. Silent installs (/S, used by the agent self-update) keep the data; /KEEPDATA keeps it
; interactively and /FRESH forces a fresh start.

Unicode true
!ifndef STAGE
  !define STAGE "stage"
!endif
!ifndef VERSION
  !define VERSION "3.2.0"
!endif
!ifndef OUTFILE
  !define OUTFILE "EFD_Setup.exe"
!endif

!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"
!include "nsDialogs.nsh"
!include "FileFunc.nsh"
!include "Sections.nsh"

Name "EFD - Endpoint Forensics & Detection" "EFD - Endpoint Forensics && Detection"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\EFD"
InstallDirRegKey HKLM "Software\EFD" "InstallDir"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
BrandingText "EFD ${VERSION}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "EFD - Endpoint Forensics & Detection"
VIAddVersionKey "FileDescription" "EFD Setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "EFD"

!define MUI_ICON "${STAGE}\assets\efd.ico"
!define MUI_UNICON "${STAGE}\assets\efd.ico"
!define MUI_ABORTWARNING
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_RIGHT
!define MUI_HEADERIMAGE_BITMAP "${STAGE}\header.bmp"
!define MUI_HEADERIMAGE_UNBITMAP "${STAGE}\header.bmp"
!define MUI_WELCOMEFINISHPAGE_BITMAP "${STAGE}\welcome.bmp"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "${STAGE}\welcome.bmp"
!define MUI_WELCOMEPAGE_TITLE "EFD - Endpoint Forensics && Detection"
!define MUI_WELCOMEPAGE_TEXT "This installs EFD ${VERSION}: endpoint forensics, detection and response for Windows: darkweb investigation, malware scanning, triage and containment.$\r$\n$\r$\nFull package: the EFD Dashboard with its system tray icon, the collection scripts, the YARA engine and rules, Sysinternals Autoruns and ProcDump (downloaded from Microsoft), the Linux edition, and the optional EFD Agent that reports to an EFD Admin Console.$\r$\n$\r$\nEvidence is written to C:\EFD_Cases by default and is never removed by the uninstaller.$\r$\n$\r$\nThis is a fresh install: results from an earlier installation are moved to C:\EFD_Cases_backup_<date>, so every page starts empty."
!define MUI_FINISHPAGE_RUN "$INSTDIR\EFD Dashboard.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Open the EFD Dashboard"
!define MUI_FINISHPAGE_SHOWREADME "$INSTDIR\README.md"
!define MUI_FINISHPAGE_SHOWREADME_TEXT "Show the README"
!define MUI_FINISHPAGE_SHOWREADME_NOTCHECKED

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
Page custom AgentPage AgentPageLeave
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\EFD"

Var AgentServer
Var AgentCode
Var AgentFp
Var hServer
Var hCode
Var hFp
Var Fresh


Function un.onInit
  SetRegView 64
FunctionEnd

Section "EFD Dashboard and scripts (required)" SecCore
  SectionIn RO
  ; Close a running tray icon so its program can be replaced (upgrade).
  nsExec::Exec 'taskkill.exe /F /IM EFD_Tray.exe'
  ${If} $Fresh == "1"
    Call FreshStart
  ${EndIf}
  SetOutPath "$INSTDIR"
  File "${STAGE}\EFD Dashboard.exe"
  File "${STAGE}\EFD_Tray.exe"
  File "${STAGE}\README.md"
  File "${STAGE}\WALKTHROUGH.md"
  SetOutPath "$INSTDIR\assets"
  File /r "${STAGE}\assets\*.*"
  SetOutPath "$INSTDIR\scripts"
  File /r "${STAGE}\scripts\*.*"

  WriteRegStr HKLM "Software\EFD" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "Software\EFD" "Version" "${VERSION}"
  WriteUninstaller "$INSTDIR\Uninstall EFD.exe"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "EFD - Endpoint Forensics & Detection"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "EFD"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\assets\efd.ico"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall EFD.exe"'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "EstimatedSize" 260000

  CreateDirectory "$SMPROGRAMS\EFD"
  CreateShortcut "$SMPROGRAMS\EFD\EFD Dashboard.lnk" "$INSTDIR\EFD Dashboard.exe" "" "$INSTDIR\assets\efd.ico"
  CreateShortcut "$SMPROGRAMS\EFD\EFD Scripts folder.lnk" "$INSTDIR\scripts"
  CreateShortcut "$SMPROGRAMS\EFD\Uninstall EFD.lnk" "$INSTDIR\Uninstall EFD.exe"
  CreateShortcut "$SMPROGRAMS\EFD\EFD Tray Icon.lnk" "$INSTDIR\EFD_Tray.exe" "" "$INSTDIR\assets\efd.ico"

  ; EFD tray icon: starts at logon for every user on this laptop or desktop and stays in the
  ; notification area after the Dashboard is closed.
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "EFD Tray" '"$INSTDIR\EFD_Tray.exe"'
  ; Start it now as the signed-in user (explorer.exe drops the installer's elevation).
  IfSilent +2
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\EFD_Tray.exe"'
SectionEnd

Section "Desktop shortcut" SecDesktop
  CreateShortcut "$DESKTOP\EFD Dashboard.lnk" "$INSTDIR\EFD Dashboard.exe" "" "$INSTDIR\assets\efd.ico"
SectionEnd

Section "Command-line launcher (EFD_Tool.exe)" SecCli
  SetOutPath "$INSTDIR\scripts"
  File "${STAGE}\EFD_Tool.exe"
  CreateShortcut "$SMPROGRAMS\EFD\EFD Command Line.lnk" "$INSTDIR\scripts\EFD_Tool.exe" "" "$INSTDIR\assets\efd.ico"
SectionEnd

Section "YARA scanning engine" SecYara
  SetOutPath "$INSTDIR\scripts\Tools"
  File "${STAGE}\yara\yara64.exe"
  File "/oname=YARA-LICENSE.txt" "${STAGE}\yara\LICENSE"
SectionEnd

Section "Sysinternals Autoruns and ProcDump (download)" SecSysint
  ; Not redistributed: downloaded from Microsoft during setup, then kept only if the
  ; Authenticode signature is valid and issued to Microsoft.
  SetOutPath "$INSTDIR\scripts\Tools"
  DetailPrint "Downloading Autoruns and ProcDump from download.sysinternals.com..."
  nsExec::ExecToLog `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$ErrorActionPreference='Stop'; [Net.ServicePointManager]::SecurityProtocol='Tls12'; $$t='$INSTDIR\scripts\Tools'; $$tmp=Join-Path $$env:TEMP ('efd_'+[guid]::NewGuid()); New-Item -ItemType Directory $$tmp | Out-Null; try { foreach ($$z in 'Autoruns','Procdump') { Invoke-WebRequest -UseBasicParsing -Uri ('https://download.sysinternals.com/files/'+$$z+'.zip') -OutFile (Join-Path $$tmp ($$z+'.zip')); Expand-Archive -Force (Join-Path $$tmp ($$z+'.zip')) (Join-Path $$tmp $$z) }; foreach ($$f in (Get-ChildItem $$tmp -Recurse -Include autorunsc64.exe,procdump64.exe,Eula.txt)) { if ($$f.Extension -eq '.exe') { $$s=Get-AuthenticodeSignature $$f.FullName; if ($$s.Status -ne 'Valid' -or $$s.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw ('Signature check failed: '+$$f.Name) } }; Copy-Item $$f.FullName (Join-Path $$t $$f.Name) -Force }; 'Sysinternals tools installed.' } finally { Remove-Item -Recurse -Force $$tmp }"`
  Pop $0
  ${If} $0 != 0
    DetailPrint "Sysinternals download skipped or failed (no internet?). Place autorunsc64.exe and procdump64.exe in scripts\Tools later."
  ${EndIf}
SectionEnd

Section "Linux edition (for Linux and CSI Linux machines)" SecLinux
  SetOutPath "$INSTDIR\linux-edition"
  File /r "${STAGE}\linux-edition\*.*"
  CreateShortcut "$SMPROGRAMS\EFD\EFD Linux edition.lnk" "$INSTDIR\linux-edition"
SectionEnd

Section /o "EFD Agent (report to an EFD Admin Console)" SecAgent
  SetOutPath "$INSTDIR\agent"
  nsExec::Exec 'sc.exe stop EFDAgent'
  Sleep 1500
  File "${STAGE}\agent\EFD_Agent.exe"
  ; Agent settings: SYSTEM and Administrators only. The agent key inside is also DPAPI-encrypted.
  ReadEnvStr $R9 PROGRAMDATA
  CreateDirectory "$R9\EFD Agent"
  nsExec::ExecToLog 'icacls "$R9\EFD Agent" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F'
  ${If} $AgentServer != ""
    DetailPrint "Enrolling with $AgentServer..."
    nsExec::ExecToStack '"$INSTDIR\agent\EFD_Agent.exe" enroll --server "$AgentServer" --code "$AgentCode" --fingerprint "$AgentFp"'
    Pop $0
    Pop $1
    DetailPrint "$1"
    ${If} $0 != 0
      DetailPrint "Enrollment failed. Details are also in ProgramData\EFD Agent\enroll.log."
      IfSilent +2
      MessageBox MB_ICONEXCLAMATION "The EFD Agent is installed but could not enroll:$\r$\n$\r$\n$1$\r$\nEnroll it later from an admin prompt:$\r$\n$\"$INSTDIR\agent\EFD_Agent.exe$\" enroll --server <url> --code <code> --fingerprint <sha256>"
    ${EndIf}
  ${EndIf}
  nsExec::Exec 'sc.exe delete EFDAgent'
  nsExec::ExecToLog 'sc.exe create EFDAgent binPath= "\"$INSTDIR\agent\EFD_Agent.exe\" run" start= delayed-auto DisplayName= "EFD Agent"'
  nsExec::Exec 'sc.exe description EFDAgent "Reports EFD scan results to the EFD Admin Console and runs scans the console requests. Read-only: never deletes or quarantines."'
  nsExec::Exec 'sc.exe failure EFDAgent reset= 86400 actions= restart/60000/restart/60000/restart/300000'
  nsExec::ExecToLog 'sc.exe start EFDAgent'
  WriteRegDWORD HKLM "Software\EFD" "Agent" 1
SectionEnd

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "EFD requires 64-bit Windows 10/11 or Server 2016+."
    Abort
  ${EndIf}
  SetRegView 64
  ; Silent agent install: EFD_Setup.exe /S /AGENT /SERVER="https://host:8443" /CODE="..." /FP="..."
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/SERVER=" $AgentServer
  ${GetOptions} $R0 "/CODE=" $AgentCode
  ${GetOptions} $R0 "/FP=" $AgentFp
  ClearErrors
  ${GetOptions} $R0 "/AGENT" $R1
  ${IfNot} ${Errors}
    !insertmacro SelectSection ${SecAgent}
  ${EndIf}
  ClearErrors
  ${GetOptions} $R0 "/NOSYSINTERNALS" $R1
  ${IfNot} ${Errors}
    !insertmacro UnselectSection ${SecSysint}
  ${EndIf}
  ; Fresh start unless silent (agent self-update / scripted deployment) or /KEEPDATA; /FRESH forces it.
  StrCpy $Fresh "1"
  ${If} ${Silent}
    StrCpy $Fresh "0"
  ${EndIf}
  ClearErrors
  ${GetOptions} $R0 "/KEEPDATA" $R1
  ${IfNot} ${Errors}
    StrCpy $Fresh "0"
  ${EndIf}
  ClearErrors
  ${GetOptions} $R0 "/FRESH" $R1
  ${IfNot} ${Errors}
    StrCpy $Fresh "1"
  ${EndIf}
  ; Agent self-update from the Admin Console runs: EFD_Setup.exe /S /AGENT /NOSYSINTERNALS /NODESKTOP
  ClearErrors
  ${GetOptions} $R0 "/NODESKTOP" $R1
  ${IfNot} ${Errors}
    !insertmacro UnselectSection ${SecDesktop}
  ${EndIf}
FunctionEnd

; Moves results from an earlier installation aside so the Dashboard starts clean (nothing is deleted).
Function FreshStart
  nsExec::Exec 'taskkill.exe /F /IM "EFD Dashboard.exe"'
  StrCpy $R6 $WINDIR 2
  ${GetTime} "" "L" $0 $1 $2 $3 $4 $5 $6
  ${If} ${FileExists} "$R6\EFD_Cases\*.*"
    StrCpy $R8 "$R6\EFD_Cases_backup_$2$1$0_$4$5$6"
    StrCpy $R7 0
    ${Do}
      ClearErrors
      Rename "$R6\EFD_Cases" "$R8"
      ${IfNot} ${Errors}
        DetailPrint "Fresh install: earlier EFD results moved to $R8"
        ${Break}
      ${EndIf}
      IntOp $R7 $R7 + 1
      ${If} $R7 >= 8
        MessageBox MB_ICONEXCLAMATION|MB_OK "The earlier EFD results in $R6\EFD_Cases could not be moved (a file is in use). Setup keeps them; use Delete all on a page, or close programs using the folder and run setup again for a fresh start."
        ${Break}
      ${EndIf}
      Sleep 1000
    ${Loop}
  ${EndIf}
  ; Live alerts and tray notes of the earlier installation (the admin lock, policy and schedules stay).
  ReadEnvStr $R9 PROGRAMDATA
  ${If} ${FileExists} "$R9\EFD\webguard\events.csv"
    CreateDirectory "$R9\EFD\backup_$2$1$0_$4$5$6"
    Rename "$R9\EFD\webguard\events.csv" "$R9\EFD\backup_$2$1$0_$4$5$6\events.csv"
  ${EndIf}
  ${If} ${FileExists} "$R9\EFD\notify\*.*"
    CreateDirectory "$R9\EFD\backup_$2$1$0_$4$5$6"
    Rename "$R9\EFD\notify" "$R9\EFD\backup_$2$1$0_$4$5$6\notify"
  ${EndIf}
FunctionEnd

Function AgentPage
  ${IfNot} ${SectionIsSelected} ${SecAgent}
    Abort
  ${EndIf}
  !insertmacro MUI_HEADER_TEXT "EFD Agent" "Connect this computer to your EFD Admin Console."
  nsDialogs::Create 1018
  Pop $0
  ${NSD_CreateLabel} 0 0 100% 30u "In the EFD Admin Console, open Add endpoints and create a code. Copy the three values here. You can also leave them empty and enroll later with EFD_Agent.exe enroll."
  Pop $0
  ${NSD_CreateLabel} 0 34u 100% 10u "Server URL (for example https://efd-console:8443)"
  Pop $0
  ${NSD_CreateText} 0 45u 100% 12u "$AgentServer"
  Pop $hServer
  ${NSD_CreateLabel} 0 62u 100% 10u "Enrollment code"
  Pop $0
  ${NSD_CreateText} 0 73u 100% 12u "$AgentCode"
  Pop $hCode
  ${NSD_CreateLabel} 0 90u 100% 10u "Server certificate SHA-256 fingerprint"
  Pop $0
  ${NSD_CreateText} 0 101u 100% 12u "$AgentFp"
  Pop $hFp
  nsDialogs::Show
FunctionEnd

Function AgentPageLeave
  ${NSD_GetText} $hServer $AgentServer
  ${NSD_GetText} $hCode $AgentCode
  ${NSD_GetText} $hFp $AgentFp
  ${If} $AgentServer != ""
  ${AndIf} $AgentCode == ""
    MessageBox MB_ICONEXCLAMATION "Enter the enrollment code too, or clear the server URL to enroll later."
    Abort
  ${EndIf}
  ${If} $AgentServer != ""
  ${AndIf} $AgentFp == ""
    MessageBox MB_ICONEXCLAMATION "Enter the server fingerprint. The agent only trusts the certificate with this fingerprint."
    Abort
  ${EndIf}
FunctionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCore} "The EFD Dashboard app and its system tray icon (starts at logon, stays after the Dashboard is closed) plus the darkweb, malware, triage, persistence, network and memory scripts, YARA rules and sample IOCs."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "Put an EFD Dashboard shortcut on the desktop."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecCli} "The single-file EFD_Tool.exe for command-line and scripted collections (--mode basic|advanced|darkweb|scan|full)."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecYara} "YARA 4.x (yara64.exe, BSD license) so EFD_Scan runs the EFD YARA rules."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecSysint} "Downloads Autoruns and ProcDump from Microsoft (internet needed). Used for full persistence checks and memory dumps. Kept only if Microsoft-signed."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecLinux} "Copies the Linux edition (efd.sh, install.sh, rules, IOCs) so you can take it to Linux or CSI Linux machines."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecAgent} "Installs the EFD Agent service so this computer shows up in your EFD Admin Console. You need the server URL, an enrollment code and the fingerprint."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  nsExec::Exec 'taskkill.exe /F /IM EFD_Tray.exe'
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "EFD Tray"
  nsExec::Exec 'sc.exe stop EFDAgent'
  Sleep 1500
  nsExec::Exec 'sc.exe delete EFDAgent'
  RMDir /r "$INSTDIR\agent"
  RMDir /r "$INSTDIR\linux-edition"
  ; Agent settings in ProgramData\EFD Agent are removed; remove the endpoint in the console too.
  ReadEnvStr $R9 PROGRAMDATA
  StrCmp $R9 "" +2
  RMDir /r "$R9\EFD Agent"
  Delete "$DESKTOP\EFD Dashboard.lnk"
  RMDir /r "$SMPROGRAMS\EFD"
  RMDir /r "$INSTDIR\scripts"
  RMDir /r "$INSTDIR\assets"
  Delete "$INSTDIR\EFD Dashboard.exe"
  Delete "$INSTDIR\EFD_Tray.exe"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\WALKTHROUGH.md"
  Delete "$INSTDIR\Uninstall EFD.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${UNINST_KEY}"
  DeleteRegKey HKLM "Software\EFD"
  ; Evidence (C:\EFD_Cases) and firewall rules created by the dashboard are kept on purpose.
SectionEnd

; EFD Admin Console: Windows installer (NSIS 3).
; Build with installer/build.sh. Silent: EFD_Server_Setup.exe /S [/PORT=8443]

Unicode true
!ifndef STAGE
  !define STAGE "stage-server"
!endif
!ifndef VERSION
  !define VERSION "1.0.0"
!endif
!ifndef OUTFILE
  !define OUTFILE "EFD_Server_Setup.exe"
!endif

!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"

Name "EFD Admin Console - Endpoint Forensics & Detection" "EFD Admin Console - Endpoint Forensics && Detection"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\EFD Server"
InstallDirRegKey HKLM "Software\EFD Server" "InstallDir"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
BrandingText "EFD Admin Console ${VERSION}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "EFD Admin Console - Endpoint Forensics & Detection"
VIAddVersionKey "FileDescription" "EFD Admin Console Setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "EFD"

Var Port

!define MUI_ICON "${STAGE}\efd.ico"
!define MUI_UNICON "${STAGE}\efd.ico"
!define MUI_ABORTWARNING
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_RIGHT
!define MUI_HEADERIMAGE_BITMAP "${STAGE}\header.bmp"
!define MUI_HEADERIMAGE_UNBITMAP "${STAGE}\header.bmp"
!define MUI_WELCOMEFINISHPAGE_BITMAP "${STAGE}\welcome.bmp"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "${STAGE}\welcome.bmp"
!define MUI_WELCOMEPAGE_TITLE "EFD Admin Console"
!define MUI_WELCOMEPAGE_TEXT "This installs the EFD Admin Console ${VERSION}: the central dashboard that monitors your laptops and desktops running the EFD Agent.$\r$\n$\r$\nIt runs as the Windows service $\"EFD Admin Console$\" on HTTPS port 8443 with its own certificate. After setup, open https://localhost:8443 on this computer to create the first administrator.$\r$\n$\r$\nThe EFD endpoint installer (EFD_Setup.exe) is included: download it from the console page $\"Endpoint installer$\".$\r$\n$\r$\nThe database stays in ProgramData\EFD Server and is kept if you uninstall."
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION OpenConsole
!define MUI_FINISHPAGE_RUN_TEXT "Open the Admin Console (https://localhost:8443)"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\EFDServer"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "The EFD Admin Console requires 64-bit Windows 10/11 or Server 2016+."
    Abort
  ${EndIf}
  SetRegView 64
  StrCpy $Port "8443"
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/PORT=" $R1
  ${IfNot} ${Errors}
    StrCpy $Port $R1
  ${EndIf}
FunctionEnd

Function un.onInit
  SetRegView 64
FunctionEnd

Function OpenConsole
  ExecShell "open" "https://localhost:$Port/"
FunctionEnd

Section "EFD Admin Console" SecMain
  SectionIn RO
  nsExec::Exec 'sc.exe stop EFDServer'
  Sleep 2000
  SetOutPath "$INSTDIR"
  File /r "${STAGE}\app\*.*"
  File "${STAGE}\efd.ico"
  File "${STAGE}\README-Server.md"

  ; Database, certificate and keys: SYSTEM and Administrators only.
  ReadEnvStr $R9 PROGRAMDATA
  CreateDirectory "$R9\EFD Server"
  nsExec::ExecToLog 'icacls "$R9\EFD Server" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F'

  nsExec::Exec 'sc.exe delete EFDServer'
  Sleep 1000
  nsExec::ExecToLog 'sc.exe create EFDServer binPath= "\"$INSTDIR\EFD.Server.exe\" --port $Port" start= auto DisplayName= "EFD Admin Console"'
  nsExec::Exec 'sc.exe description EFDServer "EFD Admin Console: monitors EFD Agents on laptops and desktops (HTTPS port $Port)."'
  nsExec::Exec 'sc.exe failure EFDServer reset= 86400 actions= restart/30000/restart/30000/restart/120000'
  nsExec::Exec 'netsh advfirewall firewall delete rule name="EFD Admin Console"'
  nsExec::ExecToLog 'netsh advfirewall firewall add rule name="EFD Admin Console" dir=in action=allow protocol=TCP localport=$Port profile=domain,private'
  nsExec::ExecToLog 'sc.exe start EFDServer'
  Sleep 3000

  WriteRegStr HKLM "Software\EFD Server" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "Software\EFD Server" "Port" "$Port"
  WriteUninstaller "$INSTDIR\Uninstall EFD Server.exe"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "EFD Admin Console"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "EFD"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\efd.ico"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall EFD Server.exe"'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1

  CreateDirectory "$SMPROGRAMS\EFD"
  WriteINIStr "$INSTDIR\EFD Admin Console.url" "InternetShortcut" "URL" "https://localhost:$Port/"
  WriteINIStr "$INSTDIR\EFD Admin Console.url" "InternetShortcut" "IconFile" "$INSTDIR\efd.ico"
  WriteINIStr "$INSTDIR\EFD Admin Console.url" "InternetShortcut" "IconIndex" "0"
  CopyFiles /SILENT "$INSTDIR\EFD Admin Console.url" "$SMPROGRAMS\EFD\EFD Admin Console.url"
  CopyFiles /SILENT "$INSTDIR\EFD Admin Console.url" "$DESKTOP\EFD Admin Console.url"
  CreateShortcut "$SMPROGRAMS\EFD\Uninstall EFD Admin Console.lnk" "$INSTDIR\Uninstall EFD Server.exe"
SectionEnd

Section "Uninstall"
  nsExec::Exec 'sc.exe stop EFDServer'
  Sleep 2000
  nsExec::Exec 'sc.exe delete EFDServer'
  nsExec::Exec 'netsh advfirewall firewall delete rule name="EFD Admin Console"'
  Delete "$DESKTOP\EFD Admin Console.url"
  Delete "$SMPROGRAMS\EFD\EFD Admin Console.url"
  Delete "$SMPROGRAMS\EFD\Uninstall EFD Admin Console.lnk"
  RMDir "$SMPROGRAMS\EFD"
  RMDir /r "$INSTDIR\wwwroot"
  RMDir /r "$INSTDIR\installer"
  Delete "$INSTDIR\EFD.Server.exe"
  Delete "$INSTDIR\*.dll"
  Delete "$INSTDIR\*.pdb"
  Delete "$INSTDIR\*.json"
  Delete "$INSTDIR\efd.ico"
  Delete "$INSTDIR\README-Server.md"
  Delete "$INSTDIR\EFD Admin Console.url"
  Delete "$INSTDIR\Uninstall EFD Server.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${UNINST_KEY}"
  DeleteRegKey HKLM "Software\EFD Server"
  ; The database and certificate in ProgramData\EFD Server are kept on purpose.
SectionEnd

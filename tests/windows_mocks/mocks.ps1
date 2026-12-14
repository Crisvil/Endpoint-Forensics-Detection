# Mocks of Windows-only commands so the EFD scripts' logic can run on Linux pwsh (Set-StrictMode errors, scoring, output).
$env:SystemDrive = '/tmp/efdC'; $env:SystemRoot = 'C:\Windows'; $env:ProgramData = '/tmp/efdC/ProgramData'; $env:COMPUTERNAME = 'TESTPC'
$global:fakeNow = [datetime]'2026-12-14T10:00:00'
function global:Get-Date { param([string]$Format) if ($Format) { $global:fakeNow.ToString($Format) } else { $global:fakeNow } }
function global:Start-Sleep { param([int]$Seconds, [int]$Milliseconds) $global:fakeNow = $global:fakeNow.AddSeconds([Math]::Max(1, $Seconds)) }
function global:mkproc($id, $name, $exe, $cmd, $parent) { [PSCustomObject]@{ ProcessId = $id; Name = $name; ExecutablePath = $exe; CommandLine = $cmd; ParentProcessId = $parent } }
$global:procList = @(
    (mkproc 4 'System' $null $null 0), (mkproc 600 'services.exe' 'C:\Windows\System32\services.exe' 'services.exe' 500), (mkproc 500 'wininit.exe' 'C:\Windows\System32\wininit.exe' '' 400)
    (mkproc 700 'svchost.exe' 'C:\Windows\System32\svchost.exe' 'svchost.exe -k netsvcs' 600)
    (mkproc 1000 'svch0st.exe' 'C:\Users\bob\AppData\Local\Temp\svch0st.exe' 'svch0st.exe -n 900 127.0.0.1' 900)
    (mkproc 1001 'cmd.exe' 'C:\Windows\System32\cmd.exe' 'cmd /c ping & rem xmrig --donate-level 1 -o stratum+tcp://pool.x.invalid:3333 -u WALLET -p x' 900)
    (mkproc 1002 'powershell.exe' 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' ('powershell -NoProfile -WindowStyle Hidden -EncodedCommand ' + ('QQBCAEMA' * 8)) 900)
    (mkproc 1003 'beacon.exe' 'C:\Users\bob\AppData\Roaming\upd\beacon.exe' 'beacon.exe' 900)
    (mkproc 1004 'cmd.exe' 'C:\Windows\System32\cmd.exe' 'cmd.exe /c whoami' 1005)
    (mkproc 1005 'WINWORD.EXE' 'C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE' 'winword' 900)
    (mkproc 1006 'ollama.exe' 'C:\Users\bob\AppData\Local\Programs\Ollama\ollama.exe' 'ollama serve' 900)
    (mkproc 1007 'lsass.exe' 'C:\Windows\System32\lsass.exe' '' 500)
)
function global:Get-CimInstance {
    [CmdletBinding()] param([Parameter(Position = 0)][string]$ClassName, [string]$Filter, [string]$Namespace)
    switch -Regex ($ClassName) {
        'Win32_Process' { if ($Filter) { $global:procList | Select-Object -First 1 } else { $global:procList } }
        'Win32_Service' { [PSCustomObject]@{ Name = 'HKClipSvc'; PathName = 'C:\Program Files (x86)\ControlCenter\Driver\x64\HKClipSvc.exe'; StartName = 'LocalSystem' }; [PSCustomObject]@{ Name = 'EvilSvc'; PathName = 'C:\Users\Public\evil svc\run.exe -k'; StartName = 'LocalSystem' } }
        'Win32_SystemDriver' { [PSCustomObject]@{ Name = 'RTCore64'; DisplayName = 'RTCore64'; State = 'Running'; PathName = '\??\C:\Windows\System32\drivers\RTCore64.sys' } }
        'Win32_OperatingSystem' { [PSCustomObject]@{ Caption = 'Microsoft Windows 11 Pro'; BuildNumber = '26100' } }
        'Win32_QuickFixEngineering' { [PSCustomObject]@{ HotFixID = 'KB5050000'; InstalledOn = $global:fakeNow.AddDays(-50) } }
        'Win32_NetworkAdapterConfiguration' { [PSCustomObject]@{ Description = 'Realtek'; TcpipNetbiosOptions = 0 } }
        'Win32_DeviceGuard' { [PSCustomObject]@{ SecurityServicesRunning = @(0); AvailableSecurityProperties = @(1, 2) } }
        'Win32_Printer' { }
        default { }
    }
}
$global:netCall = 0
function global:Get-NetTCPConnection {
    param([string]$State)
    $global:netCall++
    if ($State -eq 'Listen') {
        [PSCustomObject]@{ LocalAddress = '0.0.0.0'; LocalPort = 135; OwningProcess = 700 }
        [PSCustomObject]@{ LocalAddress = '0.0.0.0'; LocalPort = 445; OwningProcess = 4 }
        [PSCustomObject]@{ LocalAddress = '0.0.0.0'; LocalPort = 11434; OwningProcess = 1006 }
        return
    }
    # beacon.exe opens a new connection every 4th poll (8 s); a long-lived browser connection; a mining port
    [PSCustomObject]@{ LocalAddress = '10.0.0.5'; LocalPort = 50000 + [int][Math]::Floor($global:netCall / 4); RemoteAddress = '203.0.113.50'; RemotePort = 443; OwningProcess = 1003 }
    [PSCustomObject]@{ LocalAddress = '10.0.0.5'; LocalPort = 49001; RemoteAddress = '142.250.1.1'; RemotePort = 443; OwningProcess = 900 }
    [PSCustomObject]@{ LocalAddress = '10.0.0.5'; LocalPort = 49002; RemoteAddress = '45.9.1.2'; RemotePort = 3333; OwningProcess = 1001 }
    [PSCustomObject]@{ LocalAddress = '10.0.0.5'; LocalPort = 49003; RemoteAddress = '185.220.101.1'; RemotePort = 443; OwningProcess = 1003 }
}
function global:Get-Process { param([int]$Id) foreach ($p in $global:procList) { [PSCustomObject]@{ Id = $p.ProcessId; TotalProcessorTime = [TimeSpan]::FromSeconds($(if ($p.ProcessId -eq 1001) { ($global:fakeNow - [datetime]'2026-12-14').TotalSeconds * 4 } else { 1 })) } } }
function global:Get-DnsClientCache {
    foreach ($n in 'www.google.com', 'login.microsoftonline.com', 'chatgpt.com', 'pool.supportxmr.com', 'evil-c2.example-bad.net') { [PSCustomObject]@{ Entry = $n; Status = 0 } }
    foreach ($n in 'qwkzrtbnpxlmvhd.com', 'zxcvbnmlkjhgfds.net', 'plmoknijbuhvygct.org', 'rtyqwexzcvbnmkl.biz', 'vbnhgfdsazxqwerty.info', 'lkjhgfdsapoiuytr.com') { [PSCustomObject]@{ Entry = $n; Status = 9003 } }
}
function global:Get-WinEvent { param($FilterHashtable, [switch]$ListLog, $MaxEvents) throw 'No events were found that match the specified selection criteria.' }
function global:Get-MpThreatDetection { [PSCustomObject]@{ ThreatID = 2147519003; InitialDetectionTime = $global:fakeNow.AddDays(-2); ThreatStatusID = 3; Resources = @('file:_C:\Users\bob\Downloads\eicar.com'); ProcessName = 'explorer.exe' } }
function global:Get-MpThreat { [PSCustomObject]@{ ThreatID = 2147519003; ThreatName = 'Virus:DOS/EICAR_Test_File' } }
function global:Get-AuthenticodeSignature { param([string]$LiteralPath) [PSCustomObject]@{ Status = 'NotSigned'; SignerCertificate = $null } }
function global:Get-ScheduledTask { [PSCustomObject]@{ TaskPath = '\'; TaskName = 'Updater'; Actions = @([PSCustomObject]@{ Execute = 'C:\Users\bob\AppData\Roaming\upd\beacon.exe'; Arguments = '' }) } }
function global:Get-NetFirewallProfile { 'Domain', 'Private', 'Public' | ForEach-Object { [PSCustomObject]@{ Name = $_; Enabled = $true; DefaultInboundAction = 'NotConfigured' } } }
function global:Get-NetFirewallRule { param($Direction, $Enabled, $Action) [PSCustomObject]@{ InstanceID = 'r1'; DisplayName = 'Remote Assistance (DCOM-In)'; Profile = 'Domain' }; [PSCustomObject]@{ InstanceID = 'r2'; DisplayName = 'File and Printer Sharing (SMB-In)'; Profile = 'Private' } }
function global:Get-NetFirewallPortFilter { param([switch]$All) [PSCustomObject]@{ InstanceID = 'r1'; Protocol = 'TCP'; LocalPort = '135' }; [PSCustomObject]@{ InstanceID = 'r2'; Protocol = 'TCP'; LocalPort = '445' } }
function global:Get-NetFirewallAddressFilter { param([switch]$All) [PSCustomObject]@{ InstanceID = 'r1'; RemoteAddress = 'Any' }; [PSCustomObject]@{ InstanceID = 'r2'; RemoteAddress = 'LocalSubnet' } }
function global:Get-NetFirewallApplicationFilter { param([switch]$All) [PSCustomObject]@{ InstanceID = 'r1'; Program = '%SystemRoot%\system32\svchost.exe' }; [PSCustomObject]@{ InstanceID = 'r2'; Program = 'System' } }
function global:Get-NetConnectionProfile { [PSCustomObject]@{ NetworkCategory = 'Private' } }
function global:Get-MpComputerStatus { [PSCustomObject]@{ AntivirusEnabled = $true; RealTimeProtectionEnabled = $true; IsTamperProtected = $true; AntivirusSignatureAge = 0; AntivirusSignatureVersion = '1.1'; BehaviorMonitorEnabled = $true } }
function global:Get-MpPreference { [PSCustomObject]@{ MAPSReporting = 2; PUAProtection = 0; EnableNetworkProtection = 0; AttackSurfaceReductionRules_Ids = @(); AttackSurfaceReductionRules_Actions = @(); ExclusionPath = @('C:\Users\bob\Downloads', 'C:\Tools\scanner'); ExclusionProcess = @(); ExclusionExtension = @() } }
function global:Get-SmbServerConfiguration { [PSCustomObject]@{ EnableSMB1Protocol = $false; RequireSecuritySignature = $false } }
function global:Get-SmbClientConfiguration { [PSCustomObject]@{ RequireSecuritySignature = $false } }
function global:Get-SmbShare { }
function global:Get-LocalUser { [PSCustomObject]@{ Name = 'Cophe'; SID = 'S-1-5-21-1-2-3-1001'; Enabled = $true; PasswordRequired = $false; PasswordLastSet = $global:fakeNow.AddDays(-100); PrincipalSource = 'Local' }; [PSCustomObject]@{ Name = 'Guest'; SID = 'S-1-5-21-1-2-3-501'; Enabled = $false; PasswordRequired = $false; PasswordLastSet = $null; PrincipalSource = 'Local' }; [PSCustomObject]@{ Name = 'kiosk'; SID = 'S-1-5-21-1-2-3-1002'; Enabled = $true; PasswordRequired = $false; PasswordLastSet = $null; PrincipalSource = 'Local' } }
function global:Get-LocalGroupMember { param($SID) [PSCustomObject]@{ Name = 'TESTPC\Cophe' } }
function global:Get-Service { param([string[]]$Name) $all = @([PSCustomObject]@{ Name = 'Spooler'; Status = 'Running'; DisplayName = 'Print Spooler' }, [PSCustomObject]@{ Name = 'WinRM'; Status = 'Stopped'; DisplayName = 'WinRM' }); if ($Name) { $all | Where-Object { $_.Name -in $Name } } else { $all } }
function global:Get-BitLockerVolume { [PSCustomObject]@{ MountPoint = 'C:'; VolumeType = 'OperatingSystem'; ProtectionStatus = 'On'; VolumeStatus = 'FullyEncrypted' }; [PSCustomObject]@{ MountPoint = 'D:'; VolumeType = 'FixedData'; ProtectionStatus = 'Off'; VolumeStatus = 'FullyDecrypted' } }
function global:Confirm-SecureBootUEFI { $true }
function global:Get-WindowsOptionalFeature { [PSCustomObject]@{ State = 'Disabled' } }
function global:Get-Acl { param([string]$LiteralPath) $r = [PSCustomObject]@{ AccessControlType = 'Allow'; PropagationFlags = 0; IdentityReference = [PSCustomObject]@{ Value = 'BUILTIN\Users' } | Add-Member -MemberType ScriptMethod -Name Translate -Value { param($t) [PSCustomObject]@{ Value = 'S-1-5-32-545' } } -PassThru; FileSystemRights = $(if ($LiteralPath -match 'Users\\Public') { 278 } else { 1179817 }) }; [PSCustomObject]@{ Access = @($r) } }
function global:auditpol { '', 'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value', 'TESTPC,System,Prozesserstellung,{0CCE922B-69AE-11D9-BED3-505054503030},Keine Überwachung,,0', 'TESTPC,System,Anmelden,{0CCE9215-69AE-11D9-BED3-505054503030},Erfolg und Fehler,,3' }
function global:fsutil { param([Parameter(ValueFromRemainingArguments)]$a) if ($a[1] -eq 'queryjournal') { 'Usn Journal ID   : 0x01d', 'First Usn        : 0x0000000000000000', 'Next Usn         : 0x0000000004000000' } else { 'Usn,File name,File name length,Reason,Time stamp'; 1..250 | ForEach-Object { "0x$_,""report$_.docx.qilin"",20,0x00002000: Rename new name,12/14/2026 9:00" } } }
function global:secedit { param([Parameter(ValueFromRemainingArguments)]$a) $cfg = $a[2]; "[System Access]`r`nMinimumPasswordLength = 0`r`nPasswordComplexity = 1`r`nLockoutBadCount = 0`r`n" | Out-File -LiteralPath $cfg -Encoding Unicode }

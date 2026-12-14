# A clean computer: normal processes, browser traffic, ordinary DNS names, no detections. Expect no High/Critical threat findings.
$global:procList = @(
    (mkproc 4 'System' $null $null 0), (mkproc 500 'wininit.exe' 'C:\Windows\System32\wininit.exe' '' 400), (mkproc 600 'services.exe' 'C:\Windows\System32\services.exe' '' 500)
    (mkproc 700 'svchost.exe' 'C:\Windows\System32\svchost.exe' 'svchost.exe -k netsvcs' 600), (mkproc 701 'lsass.exe' 'C:\Windows\System32\lsass.exe' '' 500)
    (mkproc 900 'explorer.exe' 'C:\Windows\explorer.exe' 'explorer.exe' 800), (mkproc 901 'msedge.exe' 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe' 'msedge.exe' 900)
    (mkproc 902 'Teams.exe' 'C:\Users\bob\AppData\Local\Microsoft\Teams\current\Teams.exe' 'Teams.exe' 900), (mkproc 903 'powershell.exe' 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' 'powershell.exe -NoProfile -File C:\scripts\backup.ps1' 900)
    (mkproc 904 'OneDrive.exe' 'C:\Users\bob\AppData\Local\Microsoft\OneDrive\OneDrive.exe' 'OneDrive.exe /background' 900), (mkproc 905 'code.exe' 'C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe' 'code.exe' 900)
)
function global:Get-NetTCPConnection {
    param([string]$State)
    $global:netCall++
    if ($State -eq 'Listen') { [PSCustomObject]@{ LocalAddress = '0.0.0.0'; LocalPort = 135; OwningProcess = 700 }; return }
    [PSCustomObject]@{ LocalAddress = '10.0.0.5'; LocalPort = 49001; RemoteAddress = '13.107.42.14'; RemotePort = 443; OwningProcess = 901 }
    [PSCustomObject]@{ LocalAddress = '10.0.0.5'; LocalPort = 50000 + [int][Math]::Floor($global:netCall / 3) + (Get-Random -Maximum 2); RemoteAddress = '52.113.194.132'; RemotePort = 443; OwningProcess = 902 }
    [PSCustomObject]@{ LocalAddress = '10.0.0.5'; LocalPort = 49002; RemoteAddress = '20.190.1.1'; RemotePort = 443; OwningProcess = 904 }
}
function global:Get-DnsClientCache {
    foreach ($n in 'www.google.com', 'login.microsoftonline.com', 'outlook.office365.com', 'github.com', 'd3h4ugr3hfbq9s.cloudfront.net', 'fonts.gstatic.com', 'teams.events.data.microsoft.com', 'wpad.localdomain', 'e12345.dscb.akamaiedge.net', 'stackoverflow.com', 'cdn.jsdelivr.net', 'www.wikipedia.org') { [PSCustomObject]@{ Entry = $n; Status = 0 } }
}
function global:Get-MpThreatDetection { }
function global:Get-CimInstance {
    [CmdletBinding()] param([Parameter(Position = 0)][string]$ClassName, [string]$Filter, [string]$Namespace)
    switch -Regex ($ClassName) { 'Win32_Process' { if ($Filter) { $global:procList | Select-Object -First 1 } else { $global:procList } } 'Win32_Service' { } 'Win32_SystemDriver' { } 'Win32_OperatingSystem' { [PSCustomObject]@{ Caption = 'Microsoft Windows 11 Pro'; BuildNumber = '26200' } } default { } }
}
function global:Get-Process { foreach ($p in $global:procList) { [PSCustomObject]@{ Id = $p.ProcessId; TotalProcessorTime = [TimeSpan]::FromSeconds(1) } } }
function global:Get-ScheduledTask { }
function global:fsutil { param([Parameter(ValueFromRemainingArguments)]$a) if ($a[1] -eq 'queryjournal') { 'Next Usn         : 0x0000000004000000' } else { 'Usn,File name,File name length,Reason,Time stamp'; 1..400 | ForEach-Object { "0x$_,""cache$_.tmp"",20,0x00002000: Rename new name,12/14/2026 9:00" }; 1..300 | ForEach-Object { "0x$_,""f_$_.jpg"",20,0x00002000: Rename new name,12/14/2026 9:00" } } }

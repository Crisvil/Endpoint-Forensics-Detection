using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using System.Text;

namespace IRTriageLauncher
{
    class Program
    {
        // =========================
        // EMBEDDED POWERSHELL SCRIPTS
        // =========================

        private static readonly string BasicTriageScript = @"
# ======================
# Basic Windows Endpoint Triage Collection for Incident Response
# ======================

$timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$outputRoot = Join-Path $env:SystemDrive 'IR_Collection'
$outputPath = Join-Path $outputRoot $timestamp
if (-not (Test-Path $outputPath)) { New-Item -ItemType Directory -Path $outputPath -Force | Out-Null }

Start-Transcript -Path (Join-Path $outputPath 'transcript.txt') -Force | Out-Null

Write-Host '[*] IR Triage Collection Started' -ForegroundColor Cyan
Write-Host ('[*] Output: {0}' -f $outputPath) -ForegroundColor Green

try {
    # System Information
    Get-ComputerInfo |
        Select-Object WindowsProductName, WindowsVersion, OsArchitecture, TotalPhysicalMemory, CsName, CsDomain, BiosBIOSVersion, BiosManufacturer, OsLastBootUpTime |
        Out-File (Join-Path $outputPath 'SystemInfo.txt') -Encoding UTF8

    # Hotfixes
    Get-HotFix |
        Select-Object HotFixID, Description, InstalledBy, InstalledOn |
        Sort-Object InstalledOn -Descending |
        Out-File (Join-Path $outputPath 'Hotfixes.txt') -Encoding UTF8

    # Local Users & Groups
    Get-LocalUser |
        Select-Object Name, Enabled, Description, LastLogon, PasswordLastSet, SID |
        Export-Csv (Join-Path $outputPath 'LocalUsers.csv') -NoTypeInformation -Encoding UTF8

    Get-LocalGroup |
        Select-Object Name, Description, SID |
        Export-Csv (Join-Path $outputPath 'LocalGroups.csv') -NoTypeInformation -Encoding UTF8
}
catch {
    Write-Host ('[!] System/Accounts section error: {0}' -f $_) -ForegroundColor Red
}

# Process Analysis
try {
    $processes = Get-CimInstance Win32_Process | ForEach-Object {
        $p = $_
        $owner = 'N/A'
        try { $owner = (Invoke-CimMethod -InputObject $p -MethodName GetOwner).User } catch {}
        [PSCustomObject]@{
            ProcessId      = $p.ProcessId
            ParentProcessId= $p.ParentProcessId
            Name           = $p.Name
            ExecutablePath = $p.ExecutablePath
            CommandLine    = $p.CommandLine
            Owner          = $owner
            CreationDate   = $p.CreationDate
        }
    }

    $processes | Export-Csv (Join-Path $outputPath 'Processes_Full.csv') -NoTypeInformation -Encoding UTF8

    # Suspicious Process Heuristics
    $suspicious = $processes | Where-Object {
        ($_.ExecutablePath -eq $null) -or
        ($_.ExecutablePath -like '*\Temp\*') -or
        ($_.ExecutablePath -like '*\AppData\*') -or
        ($_.ExecutablePath -like '*\Downloads\*') -or
        ($_.ExecutablePath -like '*\Public\*') -or
        ($_.ExecutablePath -like '*\PerfLogs\*')
    }

    if ($suspicious) {
        $suspicious |
            Sort-Object Name, ProcessId |
            Format-Table ProcessId, Name, ExecutablePath, Owner, CommandLine -Wrap |
            Out-File (Join-Path $outputPath 'Suspicious_Processes.txt') -Encoding UTF8
        Write-Host '[!] Suspicious processes detected!' -ForegroundColor Red
    }
}
catch {
    Write-Host ('[!] Process analysis error: {0}' -f $_) -ForegroundColor Red
}

# Network
try {
    Get-NetTCPConnection | Where-Object State -eq 'Established' |
        Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess, State |
        Export-Csv (Join-Path $outputPath 'TCP_Connections.csv') -NoTypeInformation -Encoding UTF8

    Get-NetUDPEndpoint |
        Select-Object LocalAddress, LocalPort, OwningProcess |
        Export-Csv (Join-Path $outputPath 'UDP_Endpoints.csv') -NoTypeInformation -Encoding UTF8
}
catch {
    Write-Host ('[!] Network query error: {0}' -f $_) -ForegroundColor Red
}

# Services & Tasks
try {
    Get-CimInstance Win32_Service |
        Select-Object Name, DisplayName, State, StartMode, PathName |
        Export-Csv (Join-Path $outputPath 'Services.csv') -NoTypeInformation -Encoding UTF8

    Get-ScheduledTask | Where-Object State -ne 'Disabled' |
        Select-Object TaskName, TaskPath, State, Author,
                      @{n='Actions';e={($_.Actions | ForEach-Object { ('{0} {1}' -f $_.Execute, $_.Arguments).Trim() }) -join '; '}},
                      @{n='Triggers';e={($_.Triggers | ForEach-Object { $_.CimClass.CimClassName -replace '^MSFT_Task', '' }) -join '; '}},
                      @{n='RunAs';e={$_.Principal.UserId}} |
        Export-Csv (Join-Path $outputPath 'ScheduledTasks.csv') -NoTypeInformation -Encoding UTF8
}
catch {
    Write-Host ('[!] Services/Tasks error: {0}' -f $_) -ForegroundColor Red
}

# Registry Run Keys
try {
    $runKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    )

    foreach ($key in $runKeys) {
        if (Test-Path $key) {
            $safeName = ($key -replace '[:\\]', '_')
            Get-ItemProperty $key |
                Out-File (Join-Path $outputPath ('RunKey_{0}.txt' -f $safeName)) -Encoding UTF8
        }
    }
}
catch {
    Write-Host ('[!] Run keys error: {0}' -f $_) -ForegroundColor Red
}

# Startup Folders
try {
    $startupFolders = @(
        (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'),
        (Join-Path $env:PROGRAMDATA 'Microsoft\Windows\Start Menu\Programs\Startup')
    )

    $startupItemsFile = Join-Path $outputPath 'StartupItems.txt'
    'Startup Folder Items:' | Out-File $startupItemsFile -Encoding UTF8
    foreach ($folder in $startupFolders) {
        if (Test-Path $folder) {
            ('{0}' -f $folder) | Out-File $startupItemsFile -Append -Encoding UTF8
            Get-ChildItem $folder |
                Select-Object Name, FullName, CreationTimeUtc, LastWriteTimeUtc |
                Format-Table -AutoSize | Out-File $startupItemsFile -Append -Encoding UTF8
        }
    }
}
catch {
    Write-Host ('[!] Startup items error: {0}' -f $_) -ForegroundColor Red
}

# DNS Cache
try {
    ipconfig /displaydns | Out-File (Join-Path $outputPath 'DNSCache.txt') -Encoding UTF8
}
catch {
    Write-Host ('[!] DNS cache export error: {0}' -f $_) -ForegroundColor Red
}

# Event Logs (top 5000)
try {
    $logs = @('Security', 'System', 'Application')
    foreach ($log in $logs) {
        $file = Join-Path $outputPath ('{0}_Events.csv' -f $log)
        try {
            Get-WinEvent -LogName $log -MaxEvents 5000 -ErrorAction Stop |
              Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, Message |
              Export-Csv $file -NoTypeInformation -Encoding UTF8
            Write-Host ('[+] {0} events exported' -f $log) -ForegroundColor Green
        }
        catch {
            Write-Host ('[-] Failed to export {0} events: {1}' -f $log, $_) -ForegroundColor Yellow
        }
    }
}
catch {
    Write-Host ('[!] Event logs section error: {0}' -f $_) -ForegroundColor Red
}

Write-Host ('[+] Collection complete: {0}' -f $outputPath) -ForegroundColor Green
Stop-Transcript | Out-Null
";

        private static readonly string AdvancedMemoryScript = @"
# ======================
# Advanced Memory Analysis Module
# ======================

$timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$outputRoot = Join-Path $env:SystemDrive 'AdvancedIR_Memory'
$outputPath = Join-Path $outputRoot $timestamp
New-Item -ItemType Directory -Path $outputPath -Force | Out-Null

Start-Transcript -Path (Join-Path $outputPath 'transcript.txt') -Force | Out-Null
Write-Host '[*] Advanced Memory Analysis Started' -ForegroundColor Cyan

# Process Analysis with Anomaly Heuristics
try {
    $processes = Get-CimInstance Win32_Process | ForEach-Object {
        $proc = $_
        $isDotNet = $false
        $isHollowed = $false
        $owner = 'N/A'

        try {
            $procId = $proc.ProcessId
            if ($procId -gt 0 -and $procId -ne 4) {
                $procDetails = Get-Process -Id $procId -ErrorAction SilentlyContinue
                if ($procDetails) {
                    try {
                        $modules = $procDetails.Modules | Where-Object { $_.ModuleName -match 'clr.dll|mscoree.dll' }
                        $isDotNet = [bool]$modules
                    } catch {}
                    $imagePath = $proc.ExecutablePath
                    if ($imagePath) {
                        $expectedName = [System.IO.Path]::GetFileNameWithoutExtension($imagePath)
                        $actualName = $proc.Name -replace '\.exe$', ''
                        if ($expectedName -and $expectedName -ne $actualName) { $isHollowed = $true }
                    }
                }
            }
        } catch {}

        try { $owner = (Invoke-CimMethod -InputObject $proc -MethodName GetOwner).User } catch {}

        [PSCustomObject]@{
            ProcessId             = $proc.ProcessId
            ParentProcessId       = $proc.ParentProcessId
            Name                  = $proc.Name
            ExecutablePath        = $proc.ExecutablePath
            CommandLine           = $proc.CommandLine
            Owner                 = $owner
            CreationDate          = $proc.CreationDate
            IsDotNet              = $isDotNet
            IsPotentiallyHollowed = $isHollowed
            ThreadCount           = $proc.ThreadCount
            HandleCount           = $proc.HandleCount
            WorkingSetSize        = $proc.WorkingSetSize
        }
    }

    $processes | Export-Csv (Join-Path $outputPath 'Advanced_Process_Analysis.csv') -NoTypeInformation -Encoding UTF8

    $injectionIndicators = $processes | Where-Object {
        ($_.ExecutablePath -eq $null -and $_.ProcessId -ne 0) -or
        ($_.IsDotNet -and ($_.ParentProcessId -in @(1, 4, 0))) -or
        ($_.IsPotentiallyHollowed) -or
        ($_.HandleCount -gt 1000 -and $_.ThreadCount -lt 5)
    }

    if ($injectionIndicators) {
        $injectionIndicators | Export-Csv (Join-Path $outputPath 'Injection_Indicators.csv') -NoTypeInformation -Encoding UTF8
        Write-Host '[!] Potential injection artifacts detected!' -ForegroundColor Red
    }
}
catch {
    Write-Host ('[!] Process anomaly section error: {0}' -f $_) -ForegroundColor Red
}

# ETW Sessions
try {
    $etwSessions = logman query -ets |
        Select-String '^\s+(\S+)\s+(\S+)\s+(\S+)' |
        ForEach-Object {
            $m = $_.Matches[0].Groups
            [PSCustomObject]@{ SessionName = $m[1].Value; Type = $m[2].Value; Status = $m[3].Value }
        }
    $etwSessions | Export-Csv (Join-Path $outputPath 'ETW_Sessions.csv') -NoTypeInformation -Encoding UTF8
}
catch {
    Write-Host ('[!] ETW enumeration error: {0}' -f $_) -ForegroundColor Yellow
}

# AMSI-related PowerShell events (last 24h)
try {
    # PowerShell auto-logs script blocks containing these keywords (event 4104),
    # including this script itself. Build the pattern from pieces so this
    # module's own logged text does not match and raise a false alarm.
    $amsiPattern = (('amsi' + 'InitFailed'), ('Amsi' + 'ScanBuffer'), ('Management.Automation.' + 'AmsiUtils')) -join '|'
    $amsiEvents = Get-WinEvent -FilterHashtable @{
        LogName   = 'Microsoft-Windows-PowerShell/Operational'
        ID        = 4104
        StartTime = (Get-Date).AddHours(-24)
    } -ErrorAction SilentlyContinue | Where-Object {
        $_.Message -match $amsiPattern
    } | Select-Object TimeCreated, Id, Message

    if ($amsiEvents) {
        $amsiEvents | Export-Csv (Join-Path $outputPath 'AMSI_Bypass_Indicators.csv') -NoTypeInformation -Encoding UTF8
        Write-Host '[!] AMSI bypass attempts detected!' -ForegroundColor Red
    }
}
catch {
    Write-Host ('[!] AMSI event parsing error: {0}' -f $_) -ForegroundColor Yellow
}

# Credential Protection (LSA PPL & Credential Guard)
try {
    $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'RunAsPPL' -ErrorAction SilentlyContinue
    $lsaStatus = if ($null -ne $lsa -and ($lsa.RunAsPPL -eq 1 -or $lsa.RunAsPPL -eq 2)) { 'Enabled' } else { 'Disabled' }

    $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction SilentlyContinue
    $cgStatus = 'Unknown'
    if ($dg -and $dg.SecurityServicesRunning) {
        $cgStatus = if ($dg.SecurityServicesRunning -contains 1) { 'Running' } else { 'Not Running' }
    }

    [PSCustomObject]@{
        LSAProtection   = $lsaStatus
        CredentialGuard = $cgStatus
    } | Export-Csv (Join-Path $outputPath 'Credential_Protection_Status.csv') -NoTypeInformation -Encoding UTF8
}
catch {
    Write-Host ('[!] Credential protection query error: {0}' -f $_) -ForegroundColor Yellow
}

Write-Host ('[+] Memory Analysis Complete: {0}' -f $outputPath) -ForegroundColor Green
Stop-Transcript | Out-Null
";

        // =========================
        // PROGRAM ENTRY
        // =========================

        static void Main(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            try { Console.Title = "EFD - Endpoint Forensics & Detection"; } catch { } // no console attached (e.g. CI)

            string version = "3.6.0";
            try
            {
                Assembly asm = Assembly.GetExecutingAssembly();
                Version ver = asm != null ? asm.GetName().Version : null;
                if (ver != null) version = ver.ToString();
            }
            catch { }

            const int boxWidth = 62;
            Console.WriteLine();
            Console.WriteLine("╔" + new string('═', boxWidth) + "╗");
            Console.WriteLine("║" + Center("EFD - Endpoint Forensics & Detection", boxWidth) + "║");
            Console.WriteLine("║" + Center("Windows Endpoint Incident Response & Darkweb Forensics", boxWidth) + "║");
            Console.WriteLine("║" + Center("Version " + version, boxWidth) + "║");
            Console.WriteLine("╚" + new string('═', boxWidth) + "╝");
            Console.WriteLine();

            // Self-elevate if not admin
            if (!IsAdministrator())
            {
                Console.ForegroundColor = ConsoleColor.Yellow;
                Console.WriteLine("[!] Administrator privileges required. Elevating...");
                Console.ResetColor();

                try
                {
                    string exe = null;

                    try
                    {
                        Process current = Process.GetCurrentProcess();
                        if (current != null && current.MainModule != null)
                            exe = current.MainModule.FileName;
                    }
                    catch { }

                    if (string.IsNullOrEmpty(exe))
                    {
                        try { exe = Assembly.GetExecutingAssembly().Location; } catch { }
                    }

                    if (string.IsNullOrEmpty(exe))
                        throw new Exception("Unable to determine executable path.");

                    ProcessStartInfo psiElevate = new ProcessStartInfo(exe);
                    psiElevate.UseShellExecute = true;
                    psiElevate.Verb = "runas";
                    psiElevate.Arguments = args != null ? string.Join(" ", Array.ConvertAll(args, QuoteArg)) : "";

                    Process.Start(psiElevate);
                }
                catch (Exception ex)
                {
                    Console.ForegroundColor = ConsoleColor.Red;
                    Console.WriteLine("[!] Elevation failed: " + ex.Message);
                    Console.ResetColor();
                }
                return;
            }

            // Non-interactive use: --mode basic|advanced|darkweb|scan|full  (also accepts 1-5)
            // --scan-type quick|full|none applies to scan mode (full mode always uses quick).
            string choice = GetArgValue(args, "--mode");
            bool interactive = choice == null;

            if (interactive)
            {
                Console.WriteLine("Select operation mode:");
                Console.WriteLine("1. Basic Triage Collection (Standard artifacts)");
                Console.WriteLine("2. Advanced Memory Analysis (Process injection, ETW, AMSI)");
                Console.WriteLine("3. Darkweb Indicators (EFD: Tor/I2P, .onion traces, IOC matching)");
                Console.WriteLine("4. Malware Scan (EFD: Defender, YARA, hashes, heuristics)");
                Console.WriteLine("5. Full Collection (All modules, quick malware scan)");
                Console.WriteLine("6. Exit");
                Console.Write("\nSelection [1-6]: ");
                choice = Console.ReadLine();
            }

            string scriptToRun;
            switch ((choice ?? "").Trim().ToLowerInvariant())
            {
                case "1":
                case "basic":
                    scriptToRun = BasicTriageScript;
                    break;
                case "2":
                case "advanced":
                    scriptToRun = AdvancedMemoryScript;
                    break;
                case "3":
                case "darkweb":
                    scriptToRun = BuildDarkwebScript();
                    break;
                case "4":
                case "scan":
                    string scanType = (GetArgValue(args, "--scan-type") ?? "quick").Trim().ToLowerInvariant();
                    if (scanType != "quick" && scanType != "full" && scanType != "none") scanType = "quick";
                    scriptToRun = BuildScanScript(char.ToUpperInvariant(scanType[0]) + scanType.Substring(1));
                    break;
                case "5":
                case "full":
                    scriptToRun = BasicTriageScript + Environment.NewLine + AdvancedMemoryScript
                                  + Environment.NewLine + BuildDarkwebScript()
                                  + Environment.NewLine + BuildScanScript("Quick");
                    break;
                case "6":
                case "exit":
                    return;
                default:
                    Console.ForegroundColor = ConsoleColor.Red;
                    Console.WriteLine("[!] Invalid selection: '" + choice + "'. Use 1-6 or --mode basic|advanced|darkweb|scan|full.");
                    Console.ResetColor();
                    Environment.ExitCode = 2;
                    return;
            }

            Console.WriteLine("\n[*] Starting collection...");
            Console.WriteLine("[*] Do not close this window until completion.\n");

            try
            {
                ExecutePowerShellScript(scriptToRun);

                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine("\n[+] Collection completed successfully!");
                Console.WriteLine("[+] Results: C:\\IR_Collection, C:\\AdvancedIR_Memory and C:\\EFD_Collection (darkweb and malware scan).");
                Console.ResetColor();
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine("\n[!] Error during execution: " + ex.Message);
                Console.ResetColor();
                Environment.ExitCode = 1;
            }

            if (interactive && !Console.IsInputRedirected)
            {
                Console.WriteLine("\nPress any key to exit...");
                Console.ReadKey(true);
            }
        }

        // =========================
        // HELPERS
        // =========================

        // EFD.ps1 and EFD_Scan.ps1 are embedded at build time (see IRTriageLauncher.csproj) so the exe
        // stays single-file. Each is wrapped in a scriptblock because it has its own param() block.
        static string BuildEmbeddedScript(string resourceName, string extraArgs)
        {
            string body;
            using (Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(resourceName))
            {
                if (stream == null)
                    return "Write-Host '[!] Embedded " + resourceName + " not found: rebuild the launcher. Module skipped.' -ForegroundColor Red\n";
                using (StreamReader reader = new StreamReader(stream, Encoding.UTF8, true))
                    body = reader.ReadToEnd();
            }
            if (body.Contains("\n'@"))
                return "Write-Host '[!] " + resourceName + " contains a here-string terminator and cannot be embedded. Module skipped.' -ForegroundColor Red\n";
            return "& ([scriptblock]::Create(@'\n" + body.TrimEnd() + "\n'@)) -OutputRoot (Join-Path $env:SystemDrive 'EFD_Collection') " + extraArgs + "\n";
        }

        static string BuildDarkwebScript() { return BuildEmbeddedScript("EFD.ps1", ""); }

        // Rules and Tools are looked up next to the exe so analysts can drop in yara64.exe and rule sets.
        static string BuildScanScript(string scanType)
        {
            string dir = AppContext.BaseDirectory.TrimEnd('\\');
            string q(string v) => "'" + v.Replace("'", "''") + "'";
            return BuildEmbeddedScript("EFD_Scan.ps1",
                "-ScanType " + scanType + " -ToolsPath " + q(Path.Combine(dir, "Tools")) + " -YaraRules " + q(Path.Combine(dir, "rules")));
        }

        static string Center(string text, int width)
        {
            if (text.Length >= width) return text.Substring(0, width);
            int left = (width - text.Length) / 2;
            return new string(' ', left) + text + new string(' ', width - text.Length - left);
        }

        static string GetArgValue(string[] args, string name)
        {
            if (args == null) return null;
            for (int i = 0; i < args.Length; i++)
            {
                if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase))
                    return i + 1 < args.Length ? args[i + 1] : "";
                if (args[i].StartsWith(name + "=", StringComparison.OrdinalIgnoreCase))
                    return args[i].Substring(name.Length + 1);
            }
            return null;
        }

        static string QuoteArg(string arg)
        {
            if (string.IsNullOrEmpty(arg)) return "\"\"";
            if (arg.IndexOfAny(new[] { ' ', '\t', '"' }) < 0) return arg;
            return "\"" + arg.Replace("\"", "\\\"") + "\"";
        }

        static bool IsAdministrator()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                if (identity == null) return false;
                WindowsPrincipal principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
        }

        static string ResolvePowerShellPath()
        {
            string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            bool is64OS = Environment.Is64BitOperatingSystem;
            bool is64Proc = Environment.Is64BitProcess;

            if (is64OS && !is64Proc)
            {
                // 32-bit process on 64-bit OS → use Sysnative to reach 64-bit PowerShell
                return Path.Combine(windir, "Sysnative", "WindowsPowerShell", "v1.0", "powershell.exe");
            }
            return Path.Combine(windir, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        }

        static void ExecutePowerShellScript(string script)
        {
            // Run the script from a temporary .ps1 file instead of -EncodedCommand:
            // the encoded "full" mode is ~33,500 characters, which exceeds the
            // 32,767-character Windows command-line limit and makes Process.Start fail.
            string tempDir = Path.Combine(Path.GetTempPath(), "IRTriage_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string scriptFile = Path.Combine(tempDir, "ir_collect.ps1");
            // UTF-8 with BOM so Windows PowerShell 5.1 does not read it as ANSI.
            File.WriteAllText(scriptFile, script, new UTF8Encoding(true));

            try
            {
                RunPowerShellFile(scriptFile);
            }
            finally
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }
        }

        static void RunPowerShellFile(string scriptFile)
        {
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = ResolvePowerShellPath();
            psi.Arguments = "-ExecutionPolicy Bypass -NoProfile -NonInteractive -File \"" + scriptFile + "\"";
            psi.UseShellExecute = false;             // capture output
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.CreateNoWindow = false;
            psi.WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

            using (Process process = new Process())
            {
                process.StartInfo = psi;

                process.OutputDataReceived += (sender, e) =>
                {
                    if (!string.IsNullOrEmpty(e.Data))
                        Console.WriteLine(e.Data);
                };

                process.ErrorDataReceived += (sender, e) =>
                {
                    if (!string.IsNullOrEmpty(e.Data))
                    {
                        Console.ForegroundColor = ConsoleColor.Red;
                        Console.WriteLine("[ERROR] " + e.Data);
                        Console.ResetColor();
                    }
                };

                process.Start();
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();
                process.WaitForExit();

                if (process.ExitCode != 0)
                    throw new Exception("PowerShell exited with code " + process.ExitCode);
            }
        }
    }
}

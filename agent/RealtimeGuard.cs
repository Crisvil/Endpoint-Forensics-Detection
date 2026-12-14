using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;

namespace EFD.Agent;

/// <summary>
/// Real-time ransomware and YARA protection (Windows). Detections are raised the moment they happen and go to the
/// EFD Admin Console at once (Critical/High skip the event batching), to the EFD Dashboard's live alerts and to the
/// EFD tray icon. Nothing here reads file contents except the YARA scan of new program, script and macro files.
///
/// Ransomware behaviour, in the users' Documents, Desktop, Pictures, Downloads, Music, Videos and OneDrive:
///   - decoy files: a hidden "~$EFD_canary" file in Documents and Desktop. Ransomware encrypts everything it finds;
///     a person never opens it. Any change, rename or delete = Critical.
///   - mass renaming of documents to a new, unknown extension (e.g. report.docx -> report.docx.lockbit): 20 in 10 s = Critical,
///     3 renames to a known ransomware extension = Critical.
///   - ransom notes (HOW_TO_DECRYPT.txt, README_RESTORE_FILES.html ...) written into several folders = Critical.
///   - recovery sabotage commands: vssadmin delete shadows, wmic shadowcopy delete, bcdedit recoveryenabled no,
///     wbadmin delete catalog ... = Critical, and the process is stopped when "Stop known malware" is on.
/// YARA: every new or changed program, script, shortcut or macro document in those folders (and new programs
/// started from user folders) is scanned with yara64.exe and the EFD rules (built-in plus the latest signature pack).
/// A match is reported at once and, when "Stop known malware" is on, the file is moved to the EFD quarantine.
/// </summary>
public sealed class RealtimeGuard
{
    readonly ILogger _log;
    readonly WebGuard _guard;
    public RealtimeGuard(ILogger log, WebGuard guard)
    {
        _log = log; _guard = guard;
        _guard.OnUserProgram = path => { try { ScanFile(path, "program started from a user folder"); } catch { } };
    }

    static readonly string[] Folders = { "Documents", "Desktop", "Pictures", "Downloads", "Music", "Videos", "OneDrive" };
    const string Canary = "~$EFD_canary_do_not_open.docx";
    static readonly HashSet<string> DocExt = new(StringComparer.OrdinalIgnoreCase)
    { ".doc", ".docx", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pdf", ".txt", ".rtf", ".odt", ".ods", ".csv", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".heic",
      ".mp3", ".mp4", ".mov", ".avi", ".zip", ".rar", ".7z", ".psd", ".dwg", ".sql", ".mdb", ".accdb", ".pst", ".msg", ".eml", ".xml", ".json", ".html", ".key", ".pages" };
    static readonly HashSet<string> RansomExt = new(StringComparer.OrdinalIgnoreCase)
    { ".locky", ".wncry", ".wnry", ".wcry", ".lockbit", ".conti", ".ryuk", ".encrypted", ".enc", ".crypt", ".crypted", ".cry", ".crypto", ".locked", ".lock", ".cerber",
      ".zepto", ".odin", ".thor", ".aesir", ".zzzzz", ".micro", ".vvv", ".ccc", ".ecc", ".exx", ".ezz", ".xyz", ".abc", ".aaa", ".ttt", ".mp3enc", ".petya", ".djvu",
      ".stop", ".phobos", ".dharma", ".wallet", ".arena", ".java", ".adobe", ".cezar", ".blackcat", ".alphv", ".hive", ".babuk", ".akira", ".royal", ".play", ".rhysida",
      ".medusa", ".blacksuit", ".8base", ".cactus", ".darkside", ".revil", ".sodinokibi", ".maze", ".egregor", ".clop", ".cl0p", ".ragnar", ".avaddon", ".makop", ".rook",
      // 2025-2026 families (round 11): SafePay, Interlock, Black Basta, Lynx, Fog, Cactus, DragonForce, Dire Wolf, Mallox, BianLian, Trigona, Qilin
      ".safepay", ".interlock", ".basta", ".lynx", ".fog", ".flocked", ".cts1", ".dragonforce_encrypted", ".direwolf", ".mallox", ".bianlian", ".trigona", ".qilin", ".lockbit3", ".locker" };
    static readonly Regex NoteRe = new(@"(read[\s_\-.]*me|how[\s_\-.]*to|help|restore|recover|decrypt|instruction|unlock|!!!|attention|warning)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    // Note names of current families (2025-2026: Akira, Qilin/README-RECOVER, Medusa, Interlock, Rhysida, INC, SafePay, Cactus, Everest, LockBit 5.0, Play, Black Basta, Lynx).
    static readonly Regex KnownNote = new(@"(akira_readme|readme-recover|!!!read_me_medusa!!!|!__readme__!|criticalbreachdetected|inc-readme|readme_safepay|cactus\.readme|everest locker|readmefordecrypt|restore-my-files|instructions_read_me|readme\.blacksuit|readme_lynx|recover_your_files)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly Regex NoteRe2 = new(@"(decrypt|restore|recover|files|ransom|locked|encrypt|unlock|key)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly string[] YaraExt = { ".exe", ".dll", ".scr", ".com", ".pif", ".msi", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd", ".lnk", ".jar",
                                         ".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".doc", ".xls", ".iso", ".img", ".cpl", ".sys" };
    static readonly Regex Sabotage = new(
        @"(vssadmin(\.exe)?\s+.*delete\s+shadows|vssadmin(\.exe)?\s+.*resize\s+shadowstorage|wmic(\.exe)?\s+.*shadowcopy\s+.*delete|shadowcopy\s+delete|Win32_ShadowCopy.*Delete|" +
        @"bcdedit(\.exe)?\s+.*recoveryenabled\s+no|bcdedit(\.exe)?\s+.*bootstatuspolicy\s+ignoreallfailures|wbadmin(\.exe)?\s+.*delete\s+(catalog|systemstatebackup|backup)|" +
        @"diskshadow(\.exe)?\s+.*delete\s+shadows|cipher(\.exe)?\s+/w:|Get-WmiObject\s+Win32_Shadowcopy.*Remove|Remove-CimInstance.*ShadowCopy)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    static readonly HashSet<string> SabotageNames = new(StringComparer.OrdinalIgnoreCase) { "vssadmin", "wmic", "bcdedit", "wbadmin", "diskshadow", "cipher", "powershell", "pwsh", "cmd", "mshta", "rundll32" };

    readonly List<FileSystemWatcher> _watchers = new();
    readonly ConcurrentDictionary<string, DateTime> _pendingYara = new(StringComparer.OrdinalIgnoreCase);
    readonly ConcurrentQueue<(DateTime t, string root)> _renames = new();
    readonly ConcurrentQueue<(DateTime t, string name, string dir)> _notes = new();
    readonly ConcurrentDictionary<string, DateTime> _alerted = new();
    readonly ConcurrentDictionary<int, bool> _seenPids = new();

    public async Task RunAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) return;
        Watch();
        _log.LogInformation("Real-time ransomware and YARA protection: watching {n} folders, YARA {y}", _watchers.Count, Yara() != null ? "ready" : "not installed");
        int tick = 0;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                tick++;
                if (tick % 600 == 0) Watch();                 // new user profiles / folders (every ~5 min)
                CheckProcesses();
                if (tick % 2 == 0) SampleWriters();
                ScanPending();
            }
            catch (Exception e) { _log.LogDebug("Real-time guard pass failed: {m}", e.Message); }
            try { await Task.Delay(500, ct); } catch { break; }
        }
        foreach (var w in _watchers) w.Dispose();
    }

    bool Enabled => WebGuard.Policy.Load() is var p && p.Enabled;
    bool Contain => WebGuard.Policy.Load() is var p && p.Enabled && p.KillMalware;

    // ------------------------------------------------------------ folder watching
    void Watch()
    {
        string users = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\", "Users");
        if (!Directory.Exists(users)) return;
        foreach (var u in Directory.EnumerateDirectories(users))
        {
            string n = Path.GetFileName(u);
            if (n is "Default" or "Default User" or "All Users" or "defaultuser0") continue;
            foreach (var f in Folders)
            {
                string dir = Path.Combine(u, f);
                if (!Directory.Exists(dir) || _watchers.Any(w => w.Path.Equals(dir, StringComparison.OrdinalIgnoreCase))) continue;
                try
                {
                    if (f is "Documents" or "Desktop") PlantCanary(dir);   // before watching, so our own write is never seen as an attack
                    var w = new FileSystemWatcher(dir) { IncludeSubdirectories = true, InternalBufferSize = 65536, NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size };
                    w.Created += (_, e) => OnFile(e.FullPath, created: true);
                    w.Changed += (_, e) => OnFile(e.FullPath, created: false);
                    w.Deleted += (_, e) => { if (Path.GetFileName(e.FullPath).Equals(Canary, StringComparison.OrdinalIgnoreCase)) CanaryCheck(e.FullPath, "deleted"); };
                    w.Renamed += (_, e) => OnRename(e.OldFullPath, e.FullPath);
                    w.Error += (_, e) => _log.LogDebug("Real-time watch {d}: {m}", dir, e.GetException()?.Message);
                    w.EnableRaisingEvents = true;
                    _watchers.Add(w);
                }
                catch (Exception e) { _log.LogDebug("Cannot watch {d}: {m}", dir, e.Message); }
            }
        }
    }

    // Hidden decoy. "~$" files are skipped by OneDrive and look like Office lock files, so people leave them alone.
    static readonly byte[] CanaryBytes = System.Text.Encoding.ASCII.GetBytes("EFD ransomware decoy file. Do not open, change or delete it. Endpoint Forensics & Detection uses it to detect ransomware.\r\n");
    static readonly ConcurrentDictionary<string, DateTime> _planted = new(StringComparer.OrdinalIgnoreCase);
    static void PlantCanary(string dir)
    {
        try
        {
            string f = Path.Combine(dir, Canary);
            if (File.Exists(f) && CanaryIntact(f)) return;
            _planted[f] = DateTime.UtcNow;
            if (File.Exists(f)) File.SetAttributes(f, FileAttributes.Normal);
            File.WriteAllBytes(f, CanaryBytes);
            File.SetAttributes(f, FileAttributes.Hidden | FileAttributes.System);
            _planted[f] = DateTime.UtcNow;
        }
        catch { }
    }

    // True when the decoy still holds exactly what EFD wrote (a touch, attribute change or a read is not an attack).
    static bool CanaryIntact(string f)
    {
        for (int i = 0; i < 3; i++)
        {
            try
            {
                using var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                if (fs.Length != CanaryBytes.Length) return false;
                var b = new byte[CanaryBytes.Length]; int n = 0;
                while (n < b.Length) { int r = fs.Read(b, n, b.Length - n); if (r <= 0) break; n += r; }
                return n == b.Length && b.AsSpan().SequenceEqual(CanaryBytes);
            }
            catch (FileNotFoundException) { return false; }
            catch (DirectoryNotFoundException) { return false; }
            catch (IOException) { Thread.Sleep(300); }       // locked by whoever is writing it right now
            catch (UnauthorizedAccessException) { Thread.Sleep(300); }
        }
        return false;
    }

    // A watcher event on a decoy: only a real change of its content, a rename or a delete is an alert.
    void CanaryCheck(string path, string how)
    {
        if (_planted.TryGetValue(path, out var t) && DateTime.UtcNow - t < TimeSpan.FromSeconds(15)) return;   // EFD itself (re)wrote it
        _ = Task.Run(() =>
        {
            try
            {
                Thread.Sleep(400);                                  // let the writer finish
                if (how == "modified" && File.Exists(path) && CanaryIntact(path)) return;
                if (how == "modified" && !File.Exists(path)) how = "deleted";
                CanaryHit(path, how);
                var dir = Path.GetDirectoryName(path);
                if (dir != null && Directory.Exists(dir) && !File.Exists(path)) { Thread.Sleep(5000); PlantCanary(dir); }   // put a fresh decoy back
            }
            catch { }
        });
    }

    void OnFile(string path, bool created)
    {
        try
        {
            string name = Path.GetFileName(path);
            if (name.Equals(Canary, StringComparison.OrdinalIgnoreCase)) { if (!created) CanaryCheck(path, "modified"); return; }
            if (name.StartsWith("~$") || name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".crdownload", StringComparison.OrdinalIgnoreCase)) return;
            string ext = Path.GetExtension(name);
            if (created && (ext.Equals(".txt", StringComparison.OrdinalIgnoreCase) || ext.Equals(".html", StringComparison.OrdinalIgnoreCase) || ext.Equals(".hta", StringComparison.OrdinalIgnoreCase) || ext.Equals(".url", StringComparison.OrdinalIgnoreCase))
                && ((NoteRe.IsMatch(name) && NoteRe2.IsMatch(name)) || KnownNote.IsMatch(name)))
                RansomNote(path);
            else if (created && KnownNote.IsMatch(name)) RansomNote(path);   // e.g. a PDF note
            if (YaraExt.Contains(ext.ToLowerInvariant())) _pendingYara[path] = DateTime.UtcNow;
        }
        catch { }
    }

    void OnRename(string oldPath, string newPath)
    {
        try
        {
            if (Path.GetFileName(oldPath).Equals(Canary, StringComparison.OrdinalIgnoreCase)) { CanaryCheck(oldPath, "renamed to " + Path.GetFileName(newPath)); return; }
            string oe = Path.GetExtension(oldPath), ne = Path.GetExtension(newPath);
            if (YaraExt.Contains(ne.ToLowerInvariant())) _pendingYara[newPath] = DateTime.UtcNow;
            if (string.Equals(oe, ne, StringComparison.OrdinalIgnoreCase) || ne.Length == 0) return;
            bool known = RansomExt.Contains(ne);
            if (!known && (!DocExt.Contains(oe) || DocExt.Contains(ne) || ne.Equals(".tmp", StringComparison.OrdinalIgnoreCase) || ne.Equals(".bak", StringComparison.OrdinalIgnoreCase))) return;
            string root = RootOf(newPath);
            var now = DateTime.UtcNow;
            _renames.Enqueue((now, root + "|" + (known ? "known" : ne.ToLowerInvariant())));
            while (_renames.TryPeek(out var x) && now - x.t > TimeSpan.FromSeconds(10)) _renames.TryDequeue(out _);
            int same = _renames.Count(x => x.root == root + "|" + (known ? "known" : ne.ToLowerInvariant()));
            if ((known && same >= 3) || same >= 20)
                Alert("ransomware|rename|" + root + ne, "Critical", Path.GetDirectoryName(newPath),
                    $"Ransomware behaviour: {same} files renamed to '{ne}' in 10 seconds" + (known ? " (a known ransomware extension)" : ""),
                    $"Example: {Path.GetFileName(oldPath)} -> {Path.GetFileName(newPath)}. Isolate the endpoint from the console and keep it powered on for forensics.");
        }
        catch { }
    }

    static string RootOf(string path)
    {
        var parts = path.Split('\\');
        return parts.Length > 3 ? string.Join("\\", parts.Take(4)) : path;   // C:\Users\<name>\<folder>
    }

    void CanaryHit(string path, string how) =>
        Alert("ransomware|canary|" + path, "Critical", path, $"Ransomware behaviour: the EFD decoy file was {how}",
            "Nobody opens this hidden decoy; encryption software touches every file it finds. Isolate the endpoint from the console, do not shut it down, and run a Full investigation.");

    void RansomNote(string path)
    {
        var now = DateTime.UtcNow;
        string name = Path.GetFileName(path).ToLowerInvariant();
        _notes.Enqueue((now, name, Path.GetDirectoryName(path) ?? ""));
        while (_notes.TryPeek(out var x) && now - x.t > TimeSpan.FromSeconds(60)) _notes.TryDequeue(out _);
        int dirs = _notes.Where(x => x.name == name).Select(x => x.dir).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        if (dirs >= 3)
            Alert("ransomware|note|" + name, "Critical", path, $"Ransomware behaviour: ransom note '{Path.GetFileName(path)}' written into {dirs} folders",
                "Isolate the endpoint from the console. Keep the note: it names the ransomware family.");
        else
            Alert("ransomware|note1|" + path, "High", path, "Possible ransom note created: " + Path.GetFileName(path), "Check the file; if it asks for payment, isolate the endpoint.");
    }

    void Alert(string key, string sev, string target, string verdict, string detail)
    {
        if (!Enabled) return;
        if (_alerted.TryGetValue(key, out var t) && DateTime.UtcNow - t < TimeSpan.FromMinutes(5)) return;
        _alerted[key] = DateTime.UtcNow;
        var (proc, who) = Suspect(target);
        bool stopped = false;
        if (who != null && Contain && sev == "Critical" && who.Pid > 0)
        {
            try { using var p = Process.GetProcessById(who.Pid); p.Kill(true); stopped = true; } catch { }
        }
        _log.LogWarning("{v}: {t} (process {p})", verdict, target, proc);
        _guard.ReportExternal("ransomware", sev, target, stopped ? verdict + " - the writing process was stopped" : verdict, proc,
            detail + (who != null ? " | Suspected process: " + who.Describe() : " | No user process was writing files at that moment (the change may come from a remote share or a short-lived process)."), stopped);
    }

    // ------------------------------------------------------------ which process is doing it
    // FileSystemWatcher does not say who changed a file, so every second the guard samples how many bytes each
    // process has written (GetProcessIoCounters). Encryption software rewrites file after file, so at alert time the
    // process with the most bytes written in the last 15 seconds (EFD, Windows services and system processes
    // excluded) is named as the suspect, with its PID, path, command line, parent and user.
    sealed class Writer
    {
        public int Pid; public string Name = ""; public string Path = ""; public string Cmd = ""; public int Parent; public string ParentName = "";
        public ulong Last; public readonly Queue<(DateTime t, ulong d)> Deltas = new();
        public ulong Recent(TimeSpan w) { var now = DateTime.UtcNow; ulong s = 0; foreach (var (t, d) in Deltas) if (now - t <= w) s += d; return s; }
        public string Describe() => $"{Name} (PID {Pid}) {Path}" + (Cmd.Length > 0 ? " | command line: " + (Cmd.Length > 300 ? Cmd[..300] : Cmd) : "") +
            (Parent > 0 ? $" | parent: {ParentName} (PID {Parent})" : "") + $" | wrote {Recent(TimeSpan.FromSeconds(15)) / 1024:N0} KB in the last 15 s";
    }
    readonly ConcurrentDictionary<int, Writer> _writers = new();
    static readonly HashSet<string> NotSuspects = new(StringComparer.OrdinalIgnoreCase)
    { "System", "Idle", "Registry", "smss", "csrss", "wininit", "services", "lsass", "svchost", "MsMpEng", "MpDefenderCoreService", "SearchIndexer", "SearchProtocolHost",
      "EFD_Agent", "EFD Dashboard", "EFD_Tray", "yara64", "MsSense", "SgrmBroker", "TiWorker", "TrustedInstaller", "OneDrive", "dwm", "Memory Compression" };

    [StructLayout(LayoutKind.Sequential)] struct IO_COUNTERS { public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes; }
    [DllImport("kernel32.dll")] static extern bool GetProcessIoCounters(IntPtr h, out IO_COUNTERS c);

    void SampleWriters() { lock (_writers) SampleWritersCore(); }
    void SampleWritersCore()
    {
        var now = DateTime.UtcNow; var live = new HashSet<int>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                live.Add(p.Id);
                if (p.Id <= 4 || NotSuspects.Contains(p.ProcessName)) continue;
                IntPtr h = OpenProcess(0x1000, false, p.Id);
                if (h == IntPtr.Zero) continue;
                try
                {
                    if (!GetProcessIoCounters(h, out var c)) continue;
                    var w = _writers.GetOrAdd(p.Id, id => new Writer { Pid = id, Name = p.ProcessName, Last = c.WriteBytes });
                    if (c.WriteBytes > w.Last) { w.Deltas.Enqueue((now, c.WriteBytes - w.Last)); }
                    w.Last = c.WriteBytes;
                    while (w.Deltas.Count > 0 && now - w.Deltas.Peek().t > TimeSpan.FromSeconds(20)) w.Deltas.Dequeue();
                }
                finally { CloseHandle(h); }
            }
        }
        foreach (var id in _writers.Keys) if (!live.Contains(id)) _writers.TryRemove(id, out _);
    }

    (string proc, Writer who) Suspect(string target)
    {
        try
        {
            Writer w;
            lock (_writers)
            {
                SampleWritersCore();
                w = _writers.Values.Select(x => (x, b: x.Recent(TimeSpan.FromSeconds(15)))).Where(x => x.b > 0).OrderByDescending(x => x.b).Select(x => x.x).FirstOrDefault();
            }
            if (w == null) return ("", null);
            try { using var p = Process.GetProcessById(w.Pid); w.Path = p.MainModule?.FileName ?? ""; } catch { }
            w.Cmd = CommandLine(w.Pid) ?? "";
            w.Parent = ParentPid(w.Pid);
            if (w.Parent > 0) try { using var pp = Process.GetProcessById(w.Parent); w.ParentName = pp.ProcessName; } catch { }
            return ($"{w.Name} (PID {w.Pid})", w);
        }
        catch { return ("", null); }
    }

    static int ParentPid(int pid)
    {
        IntPtr h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return 0;
        try
        {
            int size = IntPtr.Size * 6;
            IntPtr buf = Marshal.AllocHGlobal(size);
            try { return NtQueryInformationProcess(h, 0, buf, size, out _) == 0 ? (int)Marshal.ReadIntPtr(buf, IntPtr.Size * 5) : 0; }
            finally { Marshal.FreeHGlobal(buf); }
        }
        catch { return 0; }
        finally { CloseHandle(h); }
    }

    // ------------------------------------------------------------ recovery sabotage commands
    void CheckProcesses()
    {
        if (!Enabled) return;
        var live = new HashSet<int>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                live.Add(p.Id);
                if (_seenPids.ContainsKey(p.Id)) continue;
                _seenPids[p.Id] = true;
                if (!SabotageNames.Contains(p.ProcessName)) continue;
                string cmd = CommandLine(p.Id);
                if (cmd == null || !Sabotage.IsMatch(cmd)) continue;
                bool stop = Contain;
                if (stop) { try { p.Kill(true); } catch { stop = false; } }
                _guard.ReportExternal("ransomware", "Critical", cmd.Length > 300 ? cmd[..300] : cmd,
                    stop ? "Ransomware behaviour stopped: command that deletes backups / shadow copies" : "Ransomware behaviour: command that deletes backups / shadow copies",
                    $"{p.ProcessName} (PID {p.Id})", "Ransomware deletes Volume Shadow Copies and recovery options before encrypting. Isolate the endpoint and find the parent process.", stop);
            }
        }
        foreach (var id in _seenPids.Keys) if (!live.Contains(id)) _seenPids.TryRemove(id, out _);
    }

    // Command line of another process (Windows 8.1+: ProcessCommandLineInformation).
    [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(IntPtr h, int cls, IntPtr buf, int len, out int ret);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    static string CommandLine(int pid)
    {
        IntPtr h = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            NtQueryInformationProcess(h, 60, IntPtr.Zero, 0, out int len);
            if (len <= 0 || len > 65536) return null;
            IntPtr buf = Marshal.AllocHGlobal(len);
            try
            {
                if (NtQueryInformationProcess(h, 60, buf, len, out _) != 0) return null;
                int n = Marshal.ReadInt16(buf);                  // UNICODE_STRING.Length (bytes)
                IntPtr s = Marshal.ReadIntPtr(buf, IntPtr.Size);  // UNICODE_STRING.Buffer
                return n > 0 ? Marshal.PtrToStringUni(s, n / 2) : "";
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        catch { return null; }
        finally { CloseHandle(h); }
    }

    // ------------------------------------------------------------ YARA
    static string Yara()
    {
        string tools = Path.Combine(Runner.ScriptsDir(), "Tools");
        foreach (var n in new[] { "yara64.exe", "yara.exe" }) { var f = Path.Combine(tools, n); if (File.Exists(f)) return f; }
        return null;
    }

    static List<string> RuleFiles()
    {
        string scripts = Runner.ScriptsDir();
        var dirs = new[] { Path.Combine(scripts, "rules"), EFD.Shared.SignaturePack.RulesDir(scripts) };
        return dirs.Where(Directory.Exists).SelectMany(d => Directory.EnumerateFiles(d, "*.*", SearchOption.AllDirectories))
            .Where(f => f.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".yara", StringComparison.OrdinalIgnoreCase)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    readonly ConcurrentDictionary<string, string> _scanned = new(StringComparer.OrdinalIgnoreCase);

    void ScanPending()
    {
        foreach (var (path, t) in _pendingYara.ToArray())
        {
            if (DateTime.UtcNow - t < TimeSpan.FromSeconds(1)) continue;      // still being written
            _pendingYara.TryRemove(path, out _);
            _ = Task.Run(() => { try { ScanFile(path, "new file"); } catch { } });
        }
    }

    /// <summary>YARA scan of one file; also used for new programs started from user folders.</summary>
    public void ScanFile(string path, string why)
    {
        if (!Enabled || !File.Exists(path) || path.Contains(@"\EFD_Quarantine\", StringComparison.OrdinalIgnoreCase)) return;
        var fi = new FileInfo(path);
        if (fi.Length == 0 || fi.Length > 100L * 1024 * 1024) return;
        string stamp = fi.Length + "|" + fi.LastWriteTimeUtc.Ticks;
        if (_scanned.TryGetValue(path, out var s) && s == stamp) return;
        _scanned[path] = stamp;
        if (_scanned.Count > 20000) _scanned.Clear();
        string yara = Yara();
        var rules = RuleFiles();
        if (yara == null || rules.Count == 0) return;
        var psi = new ProcessStartInfo(yara) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        psi.ArgumentList.Add("-w");
        foreach (var r in rules) psi.ArgumentList.Add(r);
        psi.ArgumentList.Add(path);
        using var p = Process.Start(psi);
        if (p == null) return;
        var read = p.StandardOutput.ReadToEndAsync();
        string output = read.Wait(20000) ? read.Result : "";
        try { if (!p.WaitForExit(20000)) p.Kill(true); } catch { }
        var hits = output.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).Select(l => l.Split(' ', 2)[0]).Distinct().ToList();
        if (hits.Count == 0) return;
        bool low = hits.All(h => Regex.IsMatch(h, "(?i)test|info"));
        bool ransom = hits.Any(h => Regex.IsMatch(h, "(?i)ransom"));
        string sev = low ? "Low" : ransom ? "Critical" : "High";
        bool contain = !low && Contain;
        if (contain) _ = Response.QuarantineFileAsync(path, "Real-time YARA match: " + string.Join(", ", hits));
        var (proc, who) = Suspect(path);
        _guard.ReportExternal(ransom ? "ransomware" : "yara", sev, path,
            (contain ? "YARA match - file moved to EFD quarantine: " : "YARA match: ") + string.Join(", ", hits),
            proc, $"Scanned in real time ({why}); {rules.Count} rule file(s)" + (who != null ? " | Most active writer when the file appeared: " + who.Describe() : ""), contain);
    }
}

using System.Data;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace EFD.Dashboard;

/// <summary>
/// Opt-in containment actions. Every action is confirmed in the UI first and written to
/// _Quarantine\actions.csv. Files are moved (not deleted) and can be restored; firewall
/// rules are named "EFD Block ..." and can be removed.
/// </summary>
public class Quarantine
{
    readonly string _root;
    public Quarantine(string root) { _root = root; }

    string FilesDir => Path.Combine(_root, "files");
    public string LogPath => Path.Combine(_root, "actions.csv");

    void EnsureRoot()
    {
        if (Directory.Exists(FilesDir)) return;
        Directory.CreateDirectory(FilesDir);
        // Only Administrators and SYSTEM may open the quarantine folder.
        Run("icacls.exe", _root, "/inheritance:r", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F");
    }

    // Bulk actions (quarantine or delete hundreds of detections) collect their log lines and write actions.csv once.
    // The EFD Agent reads actions.csv the moment it changes, so the file is always opened shared and retried briefly.
    List<string> _batch;
    sealed class BatchScope : IDisposable { readonly Quarantine q; public BatchScope(Quarantine q) { this.q = q; } public void Dispose() => q.FlushBatch(); }
    public IDisposable Batch() { _batch ??= new List<string>(); return new BatchScope(this); }
    void FlushBatch() { var b = _batch; _batch = null; if (b is { Count: > 0 }) AppendLog(b); }

    void Log(string action, string target, string detail, string result)
    {
        string Q(string s) => "\"" + (s ?? "").Replace("\"", "\"\"") + "\"";
        string line = string.Join(",", Q(DateTime.UtcNow.ToString("o")), Q(Environment.UserDomainName + "\\" + Environment.UserName), Q(action), Q(target), Q(detail), Q(result));
        if (_batch != null) { _batch.Add(line); return; }
        AppendLog(new[] { line });
    }

    void AppendLog(IReadOnlyCollection<string> lines)
    {
        EnsureRoot();
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                using var fs = new FileStream(LogPath, FileMode.OpenOrCreate, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
                var sb = new StringBuilder();
                if (fs.Length == 0) sb.Append('\uFEFF').Append("\"TimeUtc\",\"User\",\"Action\",\"Target\",\"Detail\",\"Result\"\r\n");
                foreach (var l in lines) sb.Append(l).Append("\r\n");
                fs.Seek(0, SeekOrigin.End);
                var bytes = new UTF8Encoding(false).GetBytes(sb.ToString());
                fs.Write(bytes, 0, bytes.Length);
                return;
            }
            catch (IOException) when (attempt < 60) { Thread.Sleep(50); }
        }
    }

    static (int code, string output) Run(string exe, params string[] args)
    {
        var psi = new ProcessStartInfo(exe) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        string o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode, o.Trim());
    }

    // ------------------------------------------------------------ processes

    public string StopProcess(int pid, string reason)
    {
        string name = "?";
        try
        {
            using var p = Process.GetProcessById(pid);
            name = p.ProcessName;
            if (pid <= 4 || name.Equals("csrss", StringComparison.OrdinalIgnoreCase) || name.Equals("lsass", StringComparison.OrdinalIgnoreCase)
                || name.Equals("wininit", StringComparison.OrdinalIgnoreCase) || name.Equals("smss", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Refusing to stop a critical system process.");
            p.Kill(false);
            p.WaitForExit(5000);
            Log("StopProcess", pid.ToString(), name + " | " + reason, "OK");
            return $"Stopped {name} (PID {pid}).";
        }
        catch (Exception ex)
        {
            Log("StopProcess", pid.ToString(), name + " | " + reason, "FAILED: " + ex.Message);
            throw;
        }
    }

    // ------------------------------------------------------------ files

    public class QuarantinedFile
    {
        public string Id { get; set; }
        public string OriginalPath { get; set; }
        public string Sha256 { get; set; }
        public string Reason { get; set; }
        public string QuarantinedUtc { get; set; }
        public string StoredAs { get; set; }
        public string Severity { get; set; }       // severity of the detection that quarantined it ("" for a plain file quarantine)
        public string DetectionId { get; set; }
    }

    /// <summary>High and Critical detections (and files quarantined because of them) can only be deleted, never repaired or restored.</summary>
    public static bool IsSevere(string severity) =>
        string.Equals(severity?.Trim(), "Critical", StringComparison.OrdinalIgnoreCase) || string.Equals(severity?.Trim(), "High", StringComparison.OrdinalIgnoreCase);

    public string QuarantineFile(string path, string reason, bool closeBrowser = true) => QuarantineFileCore(path, reason, "", "", closeBrowser).message;

    // ------------------------------------------------------------ files held open by a browser
    // Browser profile databases (History, Cookies, Web Data, places.sqlite ...) stay open while the browser runs,
    // so Windows refuses to move them ("being used by another process"). EFD then either closes that browser
    // first (the user is asked in the Dashboard) or keeps a hashed evidence copy and leaves the file in place.
    static readonly (string marker, string name, string[] procs)[] Browsers =
    {
        (@"\Microsoft\Edge\", "Microsoft Edge", new[] { "msedge" }),
        (@"\Google\Chrome\", "Google Chrome", new[] { "chrome" }),
        (@"\BraveSoftware\", "Brave", new[] { "brave" }),
        (@"\Opera Software\", "Opera", new[] { "opera", "opera_gx" }),
        (@"\Vivaldi\", "Vivaldi", new[] { "vivaldi" }),
        (@"\Mozilla\Firefox\", "Mozilla Firefox", new[] { "firefox" }),
        (@"\Tor Browser\", "Tor Browser", new[] { "firefox", "tor" }),
    };

    public static (string name, string[] procs)? BrowserOf(string path)
    {
        if (string.IsNullOrEmpty(path)) return null;
        foreach (var b in Browsers) if (path.Contains(b.marker, StringComparison.OrdinalIgnoreCase)) return (b.name, b.procs);
        return null;
    }

    public static bool IsLocked(string path)
    {
        try { using var f = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None); return false; }
        catch (IOException) { return true; }
        catch { return false; }
    }

    /// <summary>Name of the browser that holds this file open right now, or null.</summary>
    public static string LockingBrowser(string path)
    {
        var b = BrowserOf(path);
        if (b == null || !File.Exists(path) || !IsLocked(path)) return null;
        return b.Value.procs.Any(n => Process.GetProcessesByName(n).Length > 0) ? b.Value.name : null;
    }

    /// <summary>Closes the browser that owns this profile file: politely first (its windows), then forcefully.</summary>
    public static string CloseBrowserFor(string path)
    {
        var b = BrowserOf(path);
        if (b == null) return null;
        var procs = b.Value.procs.SelectMany(Process.GetProcessesByName).ToList();
        if (procs.Count == 0) return null;
        foreach (var p in procs) { try { if (p.MainWindowHandle != IntPtr.Zero) p.CloseMainWindow(); } catch { } }
        var until = DateTime.UtcNow.AddSeconds(6);
        while (DateTime.UtcNow < until && b.Value.procs.Any(n => Process.GetProcessesByName(n).Length > 0)) Thread.Sleep(300);
        foreach (var n in b.Value.procs)
            foreach (var p in Process.GetProcessesByName(n)) { try { p.Kill(true); p.WaitForExit(3000); } catch { } }
        return b.Value.name;
    }

    static string HashOf(string path)
    {
        // FileShare.ReadWrite|Delete: works while the browser (or another program) still has the file open.
        using var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return Convert.ToHexString(SHA256.HashData(s));
    }

    static void MoveWithRetry(string from, string to)
    {
        for (int i = 0; ; i++)
        {
            try { File.Move(from, to); return; }
            catch (IOException) when (i < 8) { Thread.Sleep(400); }
        }
    }

    /// <param name="closeBrowser">true: close the browser that holds the file, then move it. false: when a browser
    /// holds it, keep a hashed evidence copy in quarantine and leave the original in place.</param>
    (string message, string id, string note, bool copyOnly) QuarantineFileCore(string path, string reason, string severity, string detectionId, bool closeBrowser = true, bool copyOnly = false)
    {
        try
        {
            if (!File.Exists(path)) throw new FileNotFoundException("File not found", path);
            EnsureRoot();
            string hash = HashOf(path);
            string id = DateTime.UtcNow.ToString("yyyyMMddHHmmss") + "_" + hash.Substring(0, 12);
            string dir = Path.Combine(FilesDir, id);
            Directory.CreateDirectory(dir);
            // The .quarantine extension stops it from being run by a double-click.
            string stored = Path.Combine(dir, Path.GetFileName(path) + ".quarantine");
            string note = "";
            string browser = LockingBrowser(path);
            if (copyOnly || (browser != null && !closeBrowser))
            {
                using (var src = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var dst = File.Create(stored)) src.CopyTo(dst);
                note = copyOnly ? " Evidence copy only: a browser history database stays in place; Delete permanently removes the matching entries from it."
                    : $" Evidence copy only: {browser} has the file open, so the original was left in place.";
            }
            else
            {
                if (browser != null) { CloseBrowserFor(path); note = $" {browser} was closed first because it had the file open."; }
                try { MoveWithRetry(path, stored); }
                catch (IOException) when (BrowserOf(path) != null)
                {
                    // Still held (browser restarted itself or a background helper): close it once more and retry.
                    string b2 = CloseBrowserFor(path);
                    MoveWithRetry(path, stored);
                    if (b2 != null && note.Length == 0) note = $" {b2} was closed first because it had the file open.";
                }
            }
            var meta = new QuarantinedFile { Id = id, OriginalPath = path, Sha256 = hash, Reason = reason + note, QuarantinedUtc = DateTime.UtcNow.ToString("o"), StoredAs = stored, Severity = severity ?? "", DetectionId = detectionId ?? "" };
            File.WriteAllText(Path.Combine(dir, "metadata.json"), JsonSerializer.Serialize(meta, new JsonSerializerOptions { WriteIndented = true }));
            Log("QuarantineFile", path, $"SHA256={hash} | {reason}{note}", "OK -> " + stored);
            return ($"Quarantined {Path.GetFileName(path)} (SHA256 {hash}).{note}", id, note.Trim(), copyOnly || (browser != null && !closeBrowser));
        }
        catch (Exception ex)
        {
            Log("QuarantineFile", path, reason, "FAILED: " + ex.Message);
            throw;
        }
    }

    public List<QuarantinedFile> ListFiles()
    {
        var list = new List<QuarantinedFile>();
        if (!Directory.Exists(FilesDir)) return list;
        foreach (var meta in Directory.GetFiles(FilesDir, "metadata.json", SearchOption.AllDirectories))
        {
            try { list.Add(JsonSerializer.Deserialize<QuarantinedFile>(File.ReadAllText(meta))); } catch { }
        }
        return list.OrderByDescending(q => q.QuarantinedUtc).ToList();
    }

    public string RestoreFile(string id)
    {
        var q = ListFiles().FirstOrDefault(x => x.Id == id) ?? throw new InvalidOperationException("Unknown quarantine id " + id);
        if (IsSevere(q.Severity))
            throw new InvalidOperationException($"This file was quarantined for a {q.Severity} detection. High and Critical items cannot be restored; they can only be deleted.");
        return RestoreFileCore(q);
    }

    string RestoreFileCore(QuarantinedFile q)
    {
        try
        {
            if (File.Exists(q.OriginalPath)) throw new IOException("A file already exists at " + q.OriginalPath);
            Directory.CreateDirectory(Path.GetDirectoryName(q.OriginalPath)!);
            File.Move(q.StoredAs, q.OriginalPath);
            Directory.Delete(Path.GetDirectoryName(q.StoredAs)!, true);
            Log("RestoreFile", q.OriginalPath, "SHA256=" + q.Sha256, "OK");
            return "Restored " + q.OriginalPath;
        }
        catch (Exception ex)
        {
            Log("RestoreFile", q.OriginalPath, "SHA256=" + q.Sha256, "FAILED: " + ex.Message);
            throw;
        }
    }

    /// <summary>Deletes a quarantined file for good. Its hash and metadata are kept in deleted\deleted_files.csv.</summary>
    public string DeleteQuarantinedFile(string id) =>
        DeleteQuarantinedFile(ListFiles().FirstOrDefault(x => x.Id == id) ?? throw new InvalidOperationException("Unknown quarantine id " + id));

    string DeleteQuarantinedFile(QuarantinedFile q)
    {
        try
        {
            string dir = Path.GetDirectoryName(q.StoredAs)!;
            if (File.Exists(q.StoredAs)) File.Delete(q.StoredAs);
            string del = Path.Combine(_root, "deleted");
            Directory.CreateDirectory(del);
            string log = Path.Combine(del, "deleted_files.csv");
            bool header = !File.Exists(log);
            using (var w = new StreamWriter(new FileStream(log, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete), new UTF8Encoding(header)))
            {
                string Q(string s) => "\"" + (s ?? "").Replace("\"", "\"\"") + "\"";
                if (header) w.WriteLine("\"DeletedUtc\",\"DeletedBy\",\"OriginalPath\",\"Sha256\",\"Severity\",\"Reason\"");
                w.WriteLine(string.Join(",", Q(DateTime.UtcNow.ToString("o")), Q(Environment.UserDomainName + "\\" + Environment.UserName), Q(q.OriginalPath), Q(q.Sha256), Q(q.Severity), Q(q.Reason)));
            }
            Directory.Delete(dir, true);
            Log("DeleteFile", q.OriginalPath, "SHA256=" + q.Sha256 + " | deleted from quarantine", "OK");
            return $"Deleted {Path.GetFileName(q.OriginalPath)} permanently (SHA256 {q.Sha256} kept in the deleted log).";
        }
        catch (Exception ex)
        {
            Log("DeleteFile", q.OriginalPath, "SHA256=" + q.Sha256 + " | deleted from quarantine", "FAILED: " + ex.Message);
            throw;
        }
    }

    // ------------------------------------------------------------ detections
    // "Quarantine this detection" takes a finding out of the active results and holds it here until it is
    // repaired (Low/Medium/Info only) or deleted. When the finding points at a file that may be moved, the
    // file itself goes into the file quarantine too. Each step is written to actions.csv, which the EFD
    // Agent sends to the Admin Console.

    public class QuarantinedDetection
    {
        public string Id { get; set; }
        public string Status { get; set; } = "Quarantined";   // Quarantined / Repaired / Deleted
        public string Severity { get; set; }
        public string Category { get; set; }
        public string Indicator { get; set; }
        public string Path { get; set; }
        public string Evidence { get; set; }
        public string SourceFile { get; set; }
        public string Collection { get; set; }
        public string QuarantinedUtc { get; set; }
        public string QuarantinedBy { get; set; }
        public string Reason { get; set; }
        public string FileId { get; set; } = "";       // id in the file quarantine, when the file was moved
        public string FileNote { get; set; } = "";
        public string ResolvedUtc { get; set; } = "";
        public string ResolvedBy { get; set; } = "";
        public string Resolution { get; set; } = "";
        public bool CanRepair => !IsSevere(Severity);
    }

    string DetectionsDir => Path.Combine(_root, "detections");
    static string Me => Environment.UserDomainName + "\\" + Environment.UserName;

    void Save(QuarantinedDetection d)
    {
        Directory.CreateDirectory(DetectionsDir);
        File.WriteAllText(Path.Combine(DetectionsDir, d.Id + ".json"), JsonSerializer.Serialize(d, new JsonSerializerOptions { WriteIndented = true }));
    }

    public List<QuarantinedDetection> ListDetections(bool includeResolved = false)
    {
        var list = new List<QuarantinedDetection>();
        if (!Directory.Exists(DetectionsDir)) return list;
        foreach (var f in Directory.GetFiles(DetectionsDir, "*.json"))
            try { var d = JsonSerializer.Deserialize<QuarantinedDetection>(File.ReadAllText(f)); if (d != null && (includeResolved || d.Status == "Quarantined")) list.Add(d); } catch { }
        return list.OrderByDescending(d => d.QuarantinedUtc).ToList();
    }

    public QuarantinedDetection GetDetection(string id) => ListDetections(true).FirstOrDefault(d => d.Id == id) ?? throw new InvalidOperationException("Unknown quarantined detection " + id);

    static bool ProtectedPath(string p)
    {
        try
        {
            string full = System.IO.Path.GetFullPath(p);
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            foreach (var d in new[] { System.IO.Path.Combine(win, "System32"), System.IO.Path.Combine(win, "SysWOW64"), System.IO.Path.Combine(win, "WinSxS"),
                System.IO.Path.Combine(win, "explorer.exe"), System.IO.Path.Combine(pf, "EFD"), System.IO.Path.Combine(pf, "EFD Server"), System.IO.Path.Combine(pd, "EFD Agent") })
                if (full.StartsWith(d, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }
        catch { return true; }
    }

    public string QuarantineDetection(string severity, string category, string indicator, string path, string evidence, string sourceFile, string collection, string reason, bool closeBrowser = true)
    {
        var d = new QuarantinedDetection
        {
            Id = DateTime.UtcNow.ToString("yyyyMMddHHmmssfff") + "_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(3)),
            Severity = string.IsNullOrWhiteSpace(severity) ? "Info" : severity.Trim(), Category = category ?? "", Indicator = indicator ?? "", Path = path ?? "",
            Evidence = evidence ?? "", SourceFile = sourceFile ?? "", Collection = collection ?? "", Reason = reason ?? "",
            QuarantinedUtc = DateTime.UtcNow.ToString("o"), QuarantinedBy = Me,
        };
        EnsureRoot();
        if (d.Path.Length > 0 && File.Exists(d.Path))
        {
            if (ProtectedPath(d.Path)) d.FileNote = "File left in place: it is in a protected Windows or EFD folder.";
            else
                try { var r = QuarantineFileCore(d.Path, $"Detection {d.Id}: {d.Indicator}", d.Severity, d.Id, closeBrowser, copyOnly: EFD.Shared.DriveRemoval.IsBrowserDb(d.Path)); d.FileId = r.id; d.FileNote = (r.copyOnly ? "Hashed evidence copy kept in the EFD file quarantine (" + r.id + "). " : "File moved into the EFD file quarantine (" + r.id + "). ") + r.note; }
                catch (Exception ex) { d.FileNote = "File could not be moved: " + ex.Message; }
        }
        else d.FileNote = d.Path.Length > 0 ? "No file at this path (folder, setting or already removed): the detection is held for remediation." : "No file attached to this detection.";
        Save(d);
        Log("QuarantineDetection", d.Indicator, $"[{d.Severity} {d.Category}] {d.Reason} | {d.FileNote}", "OK");
        return $"Quarantined detection [{d.Severity}] {d.Indicator}. {d.FileNote}";
    }

    static readonly System.Text.RegularExpressions.Regex ExclusionRe =
        new(@"Defender exclusion \((ExclusionPath|ExclusionProcess|ExclusionExtension|ExclusionIpAddress)\):\s*(.+)$", System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    /// <summary>Describes what Repair will do for this detection (shown before asking).</summary>
    public static string RepairPlan(QuarantinedDetection d)
    {
        if (!d.CanRepair) return "Not allowed: High and Critical detections can only be deleted.";
        var steps = new List<string>();
        var m = ExclusionRe.Match(d.Indicator ?? "");
        if (m.Success) steps.Add($"Remove the Microsoft Defender {m.Groups[1].Value} '{m.Groups[2].Value.Trim()}' (Remove-MpPreference).");
        if (d.FileId.Length > 0) steps.Add("Restore the file to " + d.Path + " (it was reviewed and judged safe).");
        steps.Add("Mark the detection Repaired and record who did it and when (sent to the Admin Console).");
        return string.Join("\n", steps.Select((s, i) => $"{i + 1}. {s}"));
    }

    public string RepairDetection(string id, string note)
    {
        var d = GetDetection(id);
        if (d.Status != "Quarantined") throw new InvalidOperationException("This detection is already " + d.Status.ToLowerInvariant() + ".");
        if (!d.CanRepair) throw new InvalidOperationException($"{d.Severity} detections cannot be repaired or restored. Delete it instead.");
        var done = new List<string>();
        try
        {
            var m = ExclusionRe.Match(d.Indicator ?? "");
            if (m.Success)
            {
                string val = m.Groups[2].Value.Trim().Replace("'", "''");
                var r = Run(System.IO.Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command",
                    $"Remove-MpPreference -{m.Groups[1].Value} '{val}' -ErrorAction Stop");
                if (r.code != 0) throw new InvalidOperationException("Could not remove the Defender exclusion: " + r.output);
                done.Add("Defender exclusion removed");
            }
            if (d.FileId.Length > 0 && ListFiles().FirstOrDefault(x => x.Id == d.FileId) is { } f) { RestoreFileCore(f); done.Add("file restored"); }
            d.Status = "Repaired"; d.ResolvedUtc = DateTime.UtcNow.ToString("o"); d.ResolvedBy = Me;
            d.Resolution = (done.Count > 0 ? string.Join(", ", done) : "Reviewed and closed") + (string.IsNullOrWhiteSpace(note) ? "" : " | " + note.Trim());
            Save(d);
            Log("RepairDetection", d.Indicator, $"[{d.Severity} {d.Category}] {d.Resolution}", "OK");
            return $"Repaired [{d.Severity}] {d.Indicator}: {d.Resolution}.";
        }
        catch (Exception ex)
        {
            Log("RepairDetection", d.Indicator, $"[{d.Severity} {d.Category}]", "FAILED: " + ex.Message);
            throw;
        }
    }

    public static EFD.Shared.DriveRemoval.Item DriveItem(QuarantinedDetection d) => new()
    { Key = d.Id, Severity = d.Severity, Category = d.Category, Indicator = d.Indicator, Path = d.Path, Evidence = d.Evidence };

    /// <summary>What "Delete permanently" will remove from the drive for this detection.</summary>
    public static string DeletePlan(QuarantinedDetection d) => EFD.Shared.DriveRemoval.Plan(DriveItem(d));

    public string DeleteDetection(string id, string note, bool closeBrowser = true)
    {
        var r = DeleteDetections(new[] { id }, note, closeBrowser);
        if (r.failed.Count > 0) throw new InvalidOperationException(r.failed[0]);
        return r.messages.FirstOrDefault() ?? "Deleted.";
    }

    /// <summary>
    /// Delete permanently: removes each detection's artifact from the local drive (browser-history entries, hosts
    /// lines, DNS cache, the file itself), destroys the quarantined evidence copy, and closes the detection.
    /// Every removal is written to actions.csv ("RemoveFromDrive") with what was removed, for the IR report and the
    /// EFD Admin Console. A detection whose artifact could not be removed stays in quarantine.
    /// </summary>
    public (int deleted, List<string> messages, List<string> failed) DeleteDetections(IEnumerable<string> ids, string note, bool closeBrowser = true)
    {
        var all = ListDetections(false).ToDictionary(d => d.Id);
        var dets = ids.Distinct().Select(i => all.TryGetValue(i, out var d) ? d : null).Where(d => d != null).ToList();
        var byId = dets.ToDictionary(d => d.Id);
        var files = ListFiles().GroupBy(f => f.Id).ToDictionary(g => g.Key, g => g.First());
        var results = EFD.Shared.DriveRemoval.Remove(dets.Select(DriveItem), closeBrowser, ProtectedPath);
        var msgs = new List<string>(); var failed = new List<string>(); int n = 0;
        using var batch = Batch();
        foreach (var res in results)
        {
            var d = byId[res.Item.Key];
            string removed = res.Removed.Count > 0 ? " | removed: " + string.Join(" || ", res.Removed.Take(50)) : "";
            Log("RemoveFromDrive", d.Indicator, $"[{d.Severity} {d.Category}] {res.Kind}: {res.Message}{removed}", res.Ok ? "OK" : "FAILED: " + res.Message);
            if (!res.Ok) { failed.Add($"[{d.Severity}] {d.Indicator}: {res.Message}"); continue; }
            string fileMsg = "";
            try { if (d.FileId.Length > 0 && files.TryGetValue(d.FileId, out var qf)) fileMsg = " " + DeleteQuarantinedFile(qf); }
            catch (Exception ex) { fileMsg = " The quarantined copy could not be deleted: " + ex.Message; }
            d.Status = "Deleted"; d.ResolvedUtc = DateTime.UtcNow.ToString("o"); d.ResolvedBy = Me;
            d.Resolution = "Deleted permanently from the drive: " + res.Message + (d.FileId.Length > 0 ? " Quarantined copy destroyed." : "") + (string.IsNullOrWhiteSpace(note) ? "" : " | " + note.Trim());
            Save(d);
            Log("DeleteQuarantined", d.Indicator, $"[{d.Severity} {d.Category}] {d.Resolution}", "OK");
            msgs.Add($"Deleted [{d.Severity}] {d.Indicator}. {res.Message}{fileMsg}");
            n++;
        }
        return (n, msgs, failed);
    }

    // ------------------------------------------------------------ network

    public static string RuleName(IPAddress ip) => "EFD Block " + ip;

    public string BlockIp(string value, string reason)
    {
        if (!IPAddress.TryParse(value, out var ip)) throw new ArgumentException("Not an IP address: " + value);
        if (IPAddress.IsLoopback(ip)) throw new ArgumentException("Refusing to block a loopback address.");
        string name = RuleName(ip);
        var outRule = Run("netsh.exe", "advfirewall", "firewall", "add", "rule", "name=" + name, "dir=out", "action=block", "remoteip=" + ip);
        var inRule = Run("netsh.exe", "advfirewall", "firewall", "add", "rule", "name=" + name, "dir=in", "action=block", "remoteip=" + ip);
        bool ok = outRule.code == 0 && inRule.code == 0;
        Log("BlockIP", ip.ToString(), reason, ok ? "OK" : "FAILED: " + outRule.output + " " + inRule.output);
        if (!ok) throw new InvalidOperationException(outRule.output + " " + inRule.output);
        return $"Blocked {ip} inbound and outbound (firewall rule \"{name}\").";
    }

    public string UnblockIp(string value)
    {
        if (!IPAddress.TryParse(value, out var ip)) throw new ArgumentException("Not an IP address: " + value);
        var r = Run("netsh.exe", "advfirewall", "firewall", "delete", "rule", "name=" + RuleName(ip));
        Log("UnblockIP", ip.ToString(), "", r.code == 0 ? "OK" : "FAILED: " + r.output);
        if (r.code != 0) throw new InvalidOperationException(r.output);
        return $"Removed firewall rule for {ip}.";
    }

    public List<string> BlockedIps()
    {
        var r = Run("netsh.exe", "advfirewall", "firewall", "show", "rule", "name=all", "dir=out");
        return r.output.Split('\n')
            .Select(l => l.Trim())
            .Where(l => l.Contains("EFD Block ", StringComparison.Ordinal))
            .Select(l => l.Substring(l.IndexOf("EFD Block ", StringComparison.Ordinal) + "EFD Block ".Length).Trim())
            .Distinct().ToList();
    }

    public DataTable ActionLog() => File.Exists(LogPath) ? Csv.Load(LogPath) : new DataTable();
}

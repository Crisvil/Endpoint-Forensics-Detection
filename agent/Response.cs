using System.Text.Json.Nodes;

namespace EFD.Agent;

// Response actions requested by an Admin in the EFD Admin Console (isolation, file quarantine/delete/restore,
// process kill, registry search/delete, timeline, threat-intel feeds, schedule and USB policy).
// Each runs one EFD script; the script's "EFD_RESULT:{json}" line becomes the job result in the console.
public static class Response
{
    public static readonly string[] Kinds = { "isolate", "release", "isolation-status", "quarantine-file", "delete-file", "restore-file", "list-quarantine", "kill-process", "reg-search", "reg-delete", "timeline", "feeds-update", "policy", "dashboard-lock", "webguard", "remove-artifact" };

    // "Delete permanently" from the EFD Admin Console: removes each finding's artifact from this computer's drive
    // (browser-history entries, hosts lines, DNS cache, files). The matching detections held in the EFD Dashboard's
    // quarantine are closed too, so both sides show the same state.
    static (bool ok, string message, JsonNode result) RemoveArtifacts(JsonArray arr, AgentConfig cfg, Action<string> log)
    {
        var items = (arr ?? new JsonArray()).OfType<JsonObject>().Take(5000).Select(o => new EFD.Shared.DriveRemoval.Item
        {
            Key = o["key"]?.ToString() ?? "", Severity = o["severity"]?.ToString() ?? "", Category = o["category"]?.ToString() ?? "",
            Indicator = o["indicator"]?.ToString() ?? "", Path = o["path"]?.ToString() ?? "", Evidence = o["evidence"]?.ToString() ?? "",
        }).ToList();
        if (items.Count == 0) return (false, "Nothing to remove.", null);
        // Items sent from the console's Quarantine page only name the detection: take its path and evidence from the
        // EFD Dashboard's quarantine store so the right artifact is removed from the drive.
        try { FillFromDashboard(items, cfg); } catch { }
        var results = EFD.Shared.DriveRemoval.Remove(items, closeBrowser: true);
        var list = new JsonArray();
        foreach (var r in results)
        {
            log($"remove-artifact [{r.Item.Severity}] {r.Item.Indicator}: {(r.Ok ? "OK" : "FAILED")} {r.Message}");
            list.Add(new JsonObject { ["key"] = r.Item.Key, ["ok"] = r.Ok, ["kind"] = r.Kind, ["indicator"] = r.Item.Indicator, ["message"] = r.Message,
                ["removed"] = new JsonArray(r.Removed.Take(50).Select(x => (JsonNode)x).ToArray()) });
        }
        int closed = 0;
        try { closed = CloseDashboardDetections(results.Where(r => r.Ok).ToList(), cfg); } catch { }
        int ok = results.Count(r => r.Ok), bad = results.Count - ok;
        string m = $"Removed from the drive: {ok} of {results.Count}" + (bad > 0 ? $", {bad} failed" : "") + (closed > 0 ? $"; {closed} matching Dashboard quarantine detection(s) closed" : "") + ".";
        return (bad == 0, m, new JsonObject { ["ok"] = bad == 0, ["message"] = m, ["results"] = list });
    }

    static void FillFromDashboard(List<EFD.Shared.DriveRemoval.Item> items, AgentConfig cfg)
    {
        var need = items.Where(i => string.IsNullOrEmpty(i.Path) && string.IsNullOrEmpty(i.Evidence)).GroupBy(i => i.Indicator ?? "").ToDictionary(g => g.Key, g => g.ToList());
        if (need.Count == 0) return;
        var opt = new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true };
        foreach (var root in cfg.WatchFolders.Where(Directory.Exists))
            foreach (var dir in Directory.EnumerateDirectories(root, "detections", opt).Where(d => d.Contains("_Quarantine", StringComparison.OrdinalIgnoreCase)).ToList())
                foreach (var f in Directory.GetFiles(dir, "*.json"))
                    try
                    {
                        var j = JsonNode.Parse(File.ReadAllText(f)) as JsonObject;
                        if (j == null || j["Status"]?.ToString() != "Quarantined" || !need.TryGetValue(j["Indicator"]?.ToString() ?? "", out var list)) continue;
                        foreach (var it in list)
                        {
                            it.Path = j["Path"]?.ToString() ?? "";
                            it.Evidence = j["Evidence"]?.ToString() ?? "";
                            if (string.IsNullOrEmpty(it.Category)) it.Category = j["Category"]?.ToString() ?? "";
                            if (string.IsNullOrEmpty(it.Severity)) it.Severity = j["Severity"]?.ToString() ?? "";
                        }
                    }
                    catch { }
    }

    static int CloseDashboardDetections(List<EFD.Shared.DriveRemoval.Result> done, AgentConfig cfg)
    {
        int n = 0;
        var byInd = done.GroupBy(r => r.Item.Indicator ?? "").ToDictionary(g => g.Key, g => g.First());
        var opt = new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true };
        foreach (var root in cfg.WatchFolders.Where(Directory.Exists))
        {
            IEnumerable<string> dirs;
            try { dirs = Directory.EnumerateDirectories(root, "detections", opt).Where(d => d.Contains("_Quarantine", StringComparison.OrdinalIgnoreCase)).ToList(); } catch { continue; }
            foreach (var dir in dirs)
                foreach (var f in Directory.GetFiles(dir, "*.json"))
                    try
                    {
                        var j = JsonNode.Parse(File.ReadAllText(f)) as JsonObject;
                        if (j == null || j["Status"]?.ToString() != "Quarantined" || !byInd.TryGetValue(j["Indicator"]?.ToString() ?? "", out var r)) continue;
                        j["Status"] = "Deleted"; j["ResolvedUtc"] = DateTime.UtcNow.ToString("o"); j["ResolvedBy"] = "EFD Admin Console";
                        j["Resolution"] = "Deleted permanently from the EFD Admin Console: " + r.Message;
                        string fid = j["FileId"]?.ToString() ?? "";
                        if (fid.Length > 0)
                        {
                            string fd = Path.Combine(Path.GetDirectoryName(dir)!, "files", fid);
                            try { if (Directory.Exists(fd)) { Directory.Delete(fd, true); j["Resolution"] += " Quarantined copy destroyed."; } } catch { }
                        }
                        File.WriteAllText(f, j.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
                        n++;
                    }
                    catch { }
        }
        return n;
    }

    public static string StateDir => OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EFD")
        : "/var/lib/efd";

    // Forensic Timeline on Linux (round 16): linux/efd_modules.sh timeline writes the same Timeline.csv columns.
    static async Task<(bool ok, string message, JsonNode result)> LinuxTimeline(JsonObject p, AgentConfig cfg, Action<string> log, CancellationToken ct)
    {
        string scripts = Runner.ScriptsDir(), mods = Path.Combine(scripts, "linux", "efd_modules.sh");
        if (!File.Exists(mods)) return (false, "EFD for Linux is missing efd_modules.sh: update EFD for Linux (install.sh).", null);
        string days = p?["days"]?.ToString() ?? "";
        if (!System.Text.RegularExpressions.Regex.IsMatch(days, "^[0-9]{1,3}$")) days = "30";
        string root = Path.Combine(cfg.RemoteOutputRoot, "Timeline");
        string folder = Path.Combine(root, $"Timeline_{HostInfo.Hostname}_{DateTime.Now:yyyyMMdd_HHmmss}");
        Directory.CreateDirectory(folder);
        int code = await Runner.Exec("bash", new[] { mods, "timeline", "-o", root, "--output-path", folder, "--days", days }, log, ct);
        return TimelineResult(folder, code, "efd_modules.sh timeline");
    }

    static (bool ok, string message, JsonNode result) TimelineResult(string folder, int code, string tool)
    {
        string csv = Path.Combine(folder, "Timeline.csv");
        if (!File.Exists(csv)) return (false, $"{tool} wrote no Timeline.csv (exit code {code}).", null);
        var rows = new JsonArray();
        int total = 0;
        foreach (var r in Csv.Read(csv))
        {
            total++;
            if (rows.Count >= 5000) continue;
            var o = new JsonObject();
            foreach (var kv in r) o[kv.Key] = kv.Value;
            rows.Add(o);
        }
        string summary = File.Exists(Path.Combine(folder, "Timeline_Summary.txt")) ? File.ReadAllText(Path.Combine(folder, "Timeline_Summary.txt")) : "";
        return (true, $"Timeline: {total} events" + (total > rows.Count ? $" (newest {rows.Count} sent; all in {csv})" : ""),
            new JsonObject { ["ok"] = true, ["total"] = total, ["folder"] = folder, ["summary"] = summary, ["rows"] = rows });
    }

    public static async Task<(bool ok, string message, JsonNode result)> RunAsync(string kind, JsonObject p, AgentConfig cfg, Action<string> log, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows() && kind == "timeline") return await LinuxTimeline(p, cfg, log, ct);
        if (!OperatingSystem.IsWindows()) return (false, "Response actions are available on Windows endpoints only.", null);
        string scripts = Runner.ScriptsDir();
        string respond = Path.Combine(scripts, "EFD_Respond.ps1");
        string S(string k) => p?[k]?.ToString() ?? "";
        var by = new[] { "-RequestedBy", "EFD Admin Console" };
        switch (kind)
        {
            case "isolate":
            {
                var u = new Uri(cfg.Server);
                return await Script(respond, new[] { "-Action", "Isolate", "-ConsoleHost", u.Host, "-ConsolePort", u.Port.ToString() }.Concat(by), log, ct);
            }
            case "release": return await Script(respond, new[] { "-Action", "Release" }.Concat(by), log, ct);
            case "isolation-status": return await Script(respond, new[] { "-Action", "IsolationStatus" }, log, ct);
            case "quarantine-file": return await Script(respond, new[] { "-Action", "Quarantine", "-Path", S("path"), "-Reason", S("reason") }.Concat(by), log, ct);
            case "delete-file": return await Script(respond, new[] { "-Action", "Delete", "-Path", S("path"), "-Reason", S("reason") }.Concat(by), log, ct);
            case "restore-file": return await Script(respond, new[] { "-Action", "Restore", "-Id", S("id") }.Concat(by), log, ct);
            case "list-quarantine": return await Script(respond, new[] { "-Action", "ListQuarantine" }, log, ct);
            case "kill-process": return await Script(respond, new[] { "-Action", "Kill", "-ProcessId", S("pid") }.Concat(by), log, ct);
            case "reg-search":
            {
                var a = new List<string> { "-Action", "RegSearch", "-Query", S("query"), "-MaxResults", "1000" };
                if (S("key").Length > 0) { a.Add("-Key"); a.Add(S("key")); }
                return await Script(respond, a, log, ct);
            }
            case "reg-delete":
            {
                var a = new List<string> { "-Action", "RegDelete", "-Key", S("key") };
                if (S("valueName").Length > 0) { a.Add("-ValueName"); a.Add(S("valueName")); }
                return await Script(respond, a.Concat(by), log, ct);
            }
            case "timeline":
            {
                string root = Path.Combine(cfg.RemoteOutputRoot, "Timeline");
                string folder = Path.Combine(root, $"Timeline_{HostInfo.Hostname}_{DateTime.Now:yyyyMMdd_HHmmss}");
                Directory.CreateDirectory(folder);
                var a = new List<string> { "-OutputRoot", root, "-OutputPath", folder, "-Days", S("days").Length > 0 ? S("days") : "30" };
                // Add the findings of the newest EFD run on this endpoint (file times, browser-history hits).
                var newest = cfg.WatchFolders.Where(Directory.Exists).SelectMany(w =>
                    { try { return Directory.EnumerateFiles(w, "*_Indicators.csv", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true }); } catch { return Enumerable.Empty<string>(); } })
                    .Select(Path.GetDirectoryName).Distinct().OrderByDescending(Directory.GetLastWriteTimeUtc).FirstOrDefault();
                if (newest != null) { a.Add("-RunFolder"); a.Add(newest); }
                int code = await Runner.Ps(Path.Combine(scripts, "EFD_Timeline.ps1"), a, log, ct);
                string csv = Path.Combine(folder, "Timeline.csv");
                if (!File.Exists(csv)) return (false, $"EFD_Timeline.ps1 wrote no Timeline.csv (exit code {code}).", null);
                var rows = new JsonArray();
                int total = 0;
                foreach (var r in Csv.Read(csv))
                {
                    total++;
                    if (rows.Count >= 5000) continue;
                    var o = new JsonObject();
                    foreach (var kv in r) o[kv.Key] = kv.Value;
                    rows.Add(o);
                }
                string summary = File.Exists(Path.Combine(folder, "Timeline_Summary.txt")) ? File.ReadAllText(Path.Combine(folder, "Timeline_Summary.txt")) : "";
                return (true, $"Timeline: {total} events" + (total > rows.Count ? $" (newest {rows.Count} sent; all in {csv})" : ""),
                    new JsonObject { ["ok"] = true, ["total"] = total, ["folder"] = folder, ["summary"] = summary, ["rows"] = rows });
            }
            case "feeds-update":
            {
                var env = new Dictionary<string, string>();
                if (S("authKey").Length > 0) env["EFD_ABUSECH_KEY"] = S("authKey");
                return await Script(Path.Combine(scripts, "EFD_Feeds.ps1"), Array.Empty<string>(), log, ct, env);
            }
            case "policy":
            {
                string sched = Path.Combine(scripts, "EFD_Schedule.ps1");
                var msgs = new List<string>(); bool ok = true;
                var res = new JsonObject();
                bool usb = p?["usbScan"]?.GetValue<bool>() ?? false;
                var r1 = await Script(sched, new[] { "-Action", "SetPolicy", "-UsbScan", usb ? "On" : "Off" }, log, ct);
                ok &= r1.ok; msgs.Add(r1.message);
                foreach (var (key, name) in new[] { ("malware", "Malware"), ("updates", "Updates"), ("feeds", "Feeds") })
                {
                    if (p?[key] is not JsonObject s) continue;
                    var a = new List<string> { "-Action", "Register", "-Name", name, "-Frequency", s["frequency"]?.ToString() ?? "Off", "-Time", s["time"]?.ToString() ?? "02:00", "-Day", s["day"]?.ToString() ?? "SUN" };
                    if (name == "Malware") { a.Add("-ScanType"); a.Add(s["scanType"]?.ToString() ?? "Quick"); if ((s["scanPath"]?.ToString() ?? "").Length > 0) { a.Add("-ScanPath"); a.Add(s["scanPath"].ToString()); } }
                    var r = await Script(sched, a, log, ct);
                    ok &= r.ok; msgs.Add(r.message);
                }
                res["ok"] = ok; res["message"] = string.Join("; ", msgs); res["policy"] = PolicyState();
                return (ok, string.Join("; ", msgs), res);
            }
            case "dashboard-lock":
            {
                // Console-managed Dashboard password: only the PBKDF2 hash arrives here.
                if (p?["remove"]?.GetValue<bool>() == true)
                {
                    try { if (File.Exists(ManagedLockCopy)) File.Delete(ManagedLockCopy); if (File.Exists(DashboardLockFile)) File.Delete(DashboardLockFile); }
                    catch (Exception e) { return (false, "Could not remove the Dashboard password: " + e.Message, null); }
                    return (true, "Dashboard password removed.", new JsonObject { ["ok"] = true, ["message"] = "Dashboard password removed." });
                }
                string hash = S("hash");
                if (!hash.StartsWith("pbkdf2-sha256$")) return (false, "No valid password hash received.", null);
                int idle = int.TryParse(S("idleMinutes"), out int im) ? Math.Clamp(im, 0, 1440) : 15;
                var j = new JsonObject { ["hash"] = hash, ["managed"] = true, ["idleMinutes"] = idle, ["setBy"] = "EFD Admin Console", ["setUtc"] = DateTime.UtcNow.ToString("o") };
                Directory.CreateDirectory(AgentConfig.DataDir);
                File.WriteAllText(ManagedLockCopy, j.ToJsonString());
                EnforceDashboardLock(true);
                string m = $"Dashboard password set (locks after {idle} idle minutes; managed by the console).";
                return (true, m, new JsonObject { ["ok"] = true, ["message"] = m });
            }
            case "remove-artifact": return RemoveArtifacts(p?["items"] as JsonArray, cfg, log);
            case "webguard":
            {
                var cur = WebGuard.Policy.Load();
                bool B(string k, bool d) { try { return p?[k] is JsonNode n ? n.GetValue<bool>() : d; } catch { return d; } }
                cur.Enabled = B("enabled", cur.Enabled);
                cur.BlockMalicious = B("blockMalicious", cur.BlockMalicious); cur.BlockAdult = B("blockAdult", cur.BlockAdult);
                cur.BlockAnonymizers = B("blockAnonymizers", cur.BlockAnonymizers); cur.KillMalware = B("killMalware", cur.KillMalware);
                if (S("downloads") is "off" or "malicious" or "risky") cur.Downloads = S("downloads");
                if (p?["blockVpn"] is JsonNode) cur.BlockVpn = B("blockVpn", cur.BlockVpn);
                if (p?["vpnVendors"] is JsonArray vv) cur.VpnVendors = EFD.Shared.VpnVendor.FromJson(vv);
                if (S("blockMessage").Trim().Length > 0) cur.BlockMessage = S("blockMessage").Trim();
                cur.SetBy = "EFD Admin Console"; cur.SetUtc = DateTime.UtcNow.ToString("o");
                Directory.CreateDirectory(StateDir);
                File.WriteAllText(WebGuard.PolicyFile, cur.ToJson().ToJsonString());
                string m = cur.Enabled
                    ? "Web & app protection is ON" + (cur.Blocking ? " with blocking (" + string.Join(", ", new[] { cur.BlockMalicious ? "malicious websites and addresses" : null, cur.BlockAdult ? "adult websites" : null, cur.Downloads != "off" ? (cur.Downloads == "risky" ? "malicious and risky downloads" : "malicious downloads") : null, cur.KillMalware ? "known malware" : null, cur.BlockAnonymizers ? "Tor/I2P" : null, cur.BlockVpn ? "VPN clients" : null }.Where(x => x != null)) + ")" : " (detect only)") + ". Applied within 2 seconds."
                    : "Web & app protection is OFF. Blocking rules are removed within 2 seconds.";
                var res = new JsonObject { ["ok"] = true, ["message"] = m, ["policy"] = cur.ToJson() };
                return (true, m, res);
            }
        }
        return (false, "Unknown action " + kind, null);
    }

    /// <summary>Moves a file into the EFD quarantine (C:\EFD_Quarantine, restorable from the console).</summary>
    public static async Task<bool> QuarantineFileAsync(string path, string reason)
    {
        try
        {
            var r = await Script(Path.Combine(Runner.ScriptsDir(), "EFD_Respond.ps1"), new[] { "-Action", "Quarantine", "-Path", path, "-Reason", reason, "-RequestedBy", "EFD Web & App Protection" }, _ => { }, CancellationToken.None);
            return r.ok;
        }
        catch { return false; }
    }

    static async Task<(bool ok, string message, JsonNode result)> Script(string script, IEnumerable<string> args, Action<string> log, CancellationToken ct, Dictionary<string, string> env = null)
    {
        string resultLine = null;
        var tail = new Queue<string>();
        int code = await Runner.Ps(script, args, line =>
        {
            if (line.StartsWith("EFD_RESULT:")) resultLine = line["EFD_RESULT:".Length..];
            else { lock (tail) { tail.Enqueue(line); if (tail.Count > 6) tail.Dequeue(); } log(line); }
        }, ct, env);
        JsonNode result = null;
        try { if (resultLine != null) result = JsonNode.Parse(resultLine); } catch { }
        bool ok = code == 0 && (result?["ok"]?.GetValue<bool>() ?? true);
        string msg = result?["message"]?.ToString();
        if (string.IsNullOrEmpty(msg)) { lock (tail) msg = $"{Path.GetFileName(script)} exit code {code}: " + string.Join(" | ", tail); }
        return (ok, msg, result);
    }

    // ------------------------------------------------------------ Dashboard administrator password set from the console
    public static string DashboardLockFile => Path.Combine(StateDir, "dashboard_lock.json");
    static string ManagedLockCopy => Path.Combine(AgentConfig.DataDir, "dashboard_lock.managed.json");

    /// <summary>Puts the console-managed Dashboard password back if the lock file was removed or replaced.</summary>
    public static void EnforceDashboardLock(bool force = false)
    {
        if (!OperatingSystem.IsWindows() || !File.Exists(ManagedLockCopy)) return;
        try
        {
            string want = File.ReadAllText(ManagedLockCopy);
            if (!force && File.Exists(DashboardLockFile) && File.ReadAllText(DashboardLockFile) == want) return;
            Directory.CreateDirectory(StateDir);
            File.WriteAllText(DashboardLockFile, want);
            var psi = new System.Diagnostics.ProcessStartInfo("icacls.exe") { UseShellExecute = false, CreateNoWindow = true };
            foreach (var a in new[] { DashboardLockFile, "/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F" }) psi.ArgumentList.Add(a);
            using var pr = System.Diagnostics.Process.Start(psi); pr?.WaitForExit(10000);
        }
        catch { }
    }

    // ------------------------------------------------------------ state shown in the console

    public static bool Isolated() => File.Exists(Path.Combine(StateDir, "isolation.json"));

    public static bool UsbScanOn()
    {
        try
        {
            var f = Path.Combine(StateDir, "policy.json");
            return File.Exists(f) && JsonNode.Parse(File.ReadAllText(f))?["usbScan"]?.GetValue<bool>() == true;
        }
        catch { return false; }
    }

    public static JsonObject PolicyState()
    {
        var o = new JsonObject { ["usbScan"] = UsbScanOn() };
        try
        {
            var f = Path.Combine(StateDir, "schedule.json");
            if (File.Exists(f) && JsonNode.Parse(File.ReadAllText(f)) is JsonObject s) o["schedules"] = s.DeepClone();
        }
        catch { }
        return o;
    }

    // Tray notifications: EFD_Tray.exe shows the newest file in StateDir\notify as a balloon.
    public static void Notify(string title, string message)
    {
        try
        {
            string dir = Path.Combine(StateDir, "notify");
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, $"{DateTime.UtcNow:yyyyMMddHHmmssfff}.txt"), title + "\n" + message);
            foreach (var old in new DirectoryInfo(dir).GetFiles("*.txt").OrderByDescending(f => f.Name).Skip(20)) old.Delete();
        }
        catch { }
    }

    /// <summary>EFD block notice for the signed-in user: the EFD tray icon shows it as a window with the EFD logo,
    /// the administrator's message, what was blocked, the time and an incident ID.</summary>
    public static void NotifyBlock(string kind, string target, string verdict, string message, string incident)
    {
        try
        {
            string dir = Path.Combine(StateDir, "notify");
            Directory.CreateDirectory(dir);
            string title = kind switch
            {
                "vpn" => "VPN client blocked", "download" => "Download blocked", "app" => "Program blocked",
                "connection" => "Connection blocked", "ransomware" => "Ransomware activity stopped", "yara" => "Malicious file blocked", _ => "Access blocked",
            };
            var j = new JsonObject
            {
                ["title"] = title, ["message"] = string.IsNullOrWhiteSpace(message) ? EFD.Shared.VpnVendor.DefaultBlockMessage : message,
                ["target"] = target ?? "", ["verdict"] = (verdict ?? "").Replace("Blocked: ", ""), ["kind"] = kind ?? "",
                ["time"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " (" + TimeZoneInfo.Local.StandardName + ")",
                ["incident"] = incident ?? "", ["computer"] = Environment.MachineName,
            };
            File.WriteAllText(Path.Combine(dir, $"{DateTime.UtcNow:yyyyMMddHHmmssfff}.block"), j.ToJsonString());
            foreach (var old in new DirectoryInfo(dir).GetFiles("*.block").OrderByDescending(f => f.Name).Skip(20)) old.Delete();
        }
        catch { }
    }

    // ProgramData\EFD: SYSTEM and Administrators write, Users read (policy, schedules, notifications).
    public static void SecureStateDir()
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            Directory.CreateDirectory(StateDir);
            var psi = new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "icacls.exe")) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var a in new[] { StateDir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX" }) psi.ArgumentList.Add(a);
            using var pr = System.Diagnostics.Process.Start(psi);
            pr?.WaitForExit(15000);
        }
        catch { }
    }
}

// USB / portable drive auto-scan: when the policy turns it on, every newly attached removable drive
// (or USB-bus fixed disk) is scanned (EFD_Scan.ps1 on that drive only, with a Defender custom scan of it),
// the user is told through the EFD tray icon, and the report goes to the console.
public sealed class UsbWatcher
{
    readonly Func<string, string, Task> _upload;
    readonly ILogger _log;
    readonly HashSet<string> _known = new(StringComparer.OrdinalIgnoreCase);
    readonly HashSet<string> _scanning = new(StringComparer.OrdinalIgnoreCase);

    public UsbWatcher(ILogger log, Func<string, string, Task> upload) { _log = log; _upload = upload; }

    public async Task RunAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) return;
        foreach (var d in Current()) _known.Add(d.Name);   // drives present at start are not scanned
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(TimeSpan.FromSeconds(5), ct); } catch { break; }
            List<DriveInfo> now;
            try { now = Current(); } catch { continue; }
            var names = now.Select(d => d.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
            _known.RemoveWhere(n => !names.Contains(n));
            foreach (var d in now.Where(d => !_known.Contains(d.Name)).ToList())
            {
                _known.Add(d.Name);
                if (!Response.UsbScanOn()) continue;
                bool removable = d.DriveType == DriveType.Removable;
                if (!removable && d.DriveType == DriveType.Fixed && !IsSystemDrive(d.Name)) removable = await IsUsbBus(d.Name[..1], ct);
                if (!removable || !_scanning.Add(d.Name)) continue;
                _ = Task.Run(() => Scan(d.Name, SafeLabel(d), ct), ct);
            }
        }
    }

    static List<DriveInfo> Current() => DriveInfo.GetDrives().Where(d => { try { return d.IsReady && (d.DriveType is DriveType.Removable or DriveType.Fixed); } catch { return false; } }).ToList();
    static bool IsSystemDrive(string root) => string.Equals(Path.GetPathRoot(Environment.SystemDirectory), root, StringComparison.OrdinalIgnoreCase);
    static string SafeLabel(DriveInfo d) { try { return d.VolumeLabel; } catch { return ""; } }

    static async Task<bool> IsUsbBus(string letter, CancellationToken ct)
    {
        string bus = "";
        try
        {
            await Runner.Ps(null, new[] { "-Command", $"(Get-Partition -DriveLetter {letter} -ErrorAction Stop | Get-Disk).BusType" }, l => { if (l.Trim().Length > 0) bus = l.Trim(); }, ct);
        }
        catch { }
        return bus.Equals("USB", StringComparison.OrdinalIgnoreCase);
    }

    async Task Scan(string root, string label, CancellationToken ct)
    {
        try
        {
            string name = $"{root.TrimEnd('\\')} {label}".Trim();
            _log.LogInformation("USB drive {d} attached: auto-scan started", name);
            Response.Notify("EFD: scanning USB drive " + name, "EFD is checking the drive for malware. You can keep working; you will be told the result.");
            string scripts = Runner.ScriptsDir();
            string outRoot = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\", "EFD_Cases", "USB");
            string folder = Path.Combine(outRoot, $"EFD_USB_{root[..1]}_{HostInfo.Hostname}_{DateTime.Now:yyyyMMdd_HHmmss}");
            Directory.CreateDirectory(folder);
            var a = new List<string> { "-OutputRoot", outRoot, "-OutputPath", folder, "-ScanPath", root, "-ScanType", "Custom", "-SkipSignatureUpdate", "-MaxFiles", "200000" };
            if (EFD.Shared.SignaturePack.HashFile(scripts) is string h) { a.Add("-HashListFile"); a.Add(h); }
            int code = await Runner.Ps(Path.Combine(scripts, "EFD_Scan.ps1"), a, _ => { }, ct);
            string verdict = "";
            var sum = Path.Combine(folder, "Malware_Summary.txt");
            if (File.Exists(sum)) verdict = File.ReadLines(sum).FirstOrDefault(l => l.StartsWith("Verdict"))?.Split(':', 2).ElementAtOrDefault(1)?.Trim() ?? "";
            bool bad = verdict.StartsWith("CRITICAL") || verdict.StartsWith("HIGH");
            Response.Notify(bad ? "EFD: threats found on USB drive " + name : "EFD: USB drive " + name + " scanned",
                (verdict.Length > 0 ? verdict : $"Scan finished (exit code {code}).") + (bad ? " Do not open files from this drive; your administrator was told." : ""));
            if (Runner.LooksComplete(folder)) await _upload(folder, "usb");
        }
        catch (Exception e) { _log.LogWarning("USB scan of {d} failed: {m}", root, e.Message); }
        finally { _scanning.Remove(root); }
    }
}

using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;

namespace EFD.Shared;

/// <summary>
/// "Delete permanently" for a detection: removes what the detection points at from the local drive, not only the
/// EFD record. Used by the EFD Dashboard (on this computer) and by the EFD Agent (when an Admin deletes findings in
/// the EFD Admin Console).
///
///  - Onion / tor2web addresses in browser history: the matching rows are deleted from the browser's History
///    (Chromium) or places.sqlite (Firefox) and from the sibling databases that keep the same URL (Favicons,
///    Top Sites, Shortcuts, Network Action Predictor, favicons.sqlite, formhistory.sqlite). The database is edited
///    as a private copy, checked with PRAGMA integrity_check, VACUUMed (so the old bytes do not stay in free pages)
///    and only then put back. The browser must be closed while this happens.
///  - Onion / tor2web lines in the hosts file: the line is removed (EFD's own blocking section is never touched),
///    then the DNS cache is flushed.
///  - Darkweb names in the DNS cache: the DNS cache is flushed.
///  - Files (double extension, malware, droppers ...): the file is deleted.
///
/// No copy of the removed data is kept. What was removed (URL, title, visit count, line, file hash) is returned
/// so it can be written to the EFD action log for the incident-response report.
/// </summary>
public static class DriveRemoval
{
    public class Item
    {
        public string Key { get; set; } = "";         // caller's id (detection id or console finding id)
        public string Severity { get; set; } = "";
        public string Category { get; set; } = "";
        public string Indicator { get; set; } = "";
        public string Path { get; set; } = "";
        public string Evidence { get; set; } = "";
    }

    public class Result
    {
        public Item Item { get; set; }
        public bool Ok { get; set; }                  // removed, or nothing left on the drive
        public string Kind { get; set; } = "";        // BrowserHistory / Hosts / DnsCache / File / RecordOnly
        public string Message { get; set; } = "";
        public List<string> Removed { get; } = new(); // evidence lines for the IR report
    }

    static readonly string[] ChromiumSiblings = { "Favicons", "Top Sites", "Shortcuts", "Network Action Predictor" };
    static readonly string[] FirefoxSiblings = { "favicons.sqlite", "formhistory.sqlite" };
    static readonly Regex DomainRe = new(@"^[a-z0-9][a-z0-9.-]*\.[a-z0-9-]{2,}$", RegexOptions.IgnoreCase);

    /// <summary>The onion or tor2web host a browser/DNS detection is about, or null.</summary>
    public static string HostOf(Item it)
    {
        string ind = it.Indicator ?? "";
        int colon = ind.LastIndexOf(": ", StringComparison.Ordinal);
        if (colon < 0) return null;
        string h = ind[(colon + 2)..].Trim().Trim('.').ToLowerInvariant();
        return h.Length >= 6 && DomainRe.IsMatch(h) && (h.Contains(".onion") || h.Contains("tor2web")) ? h : null;
    }

    public static bool IsBrowserDb(string path)
    {
        string n = System.IO.Path.GetFileName(path ?? "");
        return n.Equals("History", StringComparison.OrdinalIgnoreCase) || n.Equals("places.sqlite", StringComparison.OrdinalIgnoreCase);
    }

    static bool IsHosts(string path) => (path ?? "").Replace('/', '\\').EndsWith(@"\drivers\etc\hosts", StringComparison.OrdinalIgnoreCase);

    public static string KindOf(Item it)
    {
        string cat = it.Category ?? "", ind = it.Indicator ?? "";
        if (IsHosts(it.Path) || ind.Contains("hosts file", StringComparison.OrdinalIgnoreCase)) return "Hosts";
        if (ind.StartsWith("Darkweb name resolved", StringComparison.OrdinalIgnoreCase)) return "DnsCache";
        if (HostOf(it) != null && (IsBrowserDb(it.Path) || cat.StartsWith("Browser", StringComparison.OrdinalIgnoreCase) || cat == "IOC")) return "BrowserHistory";
        if ((it.Path ?? "").Length > 3 && !IsBrowserDb(it.Path)) return "File";
        return "RecordOnly";
    }

    /// <summary>A short line describing what Delete permanently will do on the drive, for the confirmation prompt.</summary>
    public static string Plan(Item it) => KindOf(it) switch
    {
        "BrowserHistory" => $"Remove every URL with {HostOf(it)} from {BrowserName(it.Path)} history (and its Favicons/Top Sites/Shortcuts databases).",
        "Hosts" => "Remove the line from the hosts file and flush the DNS cache" + (it.Evidence.Length > 0 ? ": " + it.Evidence : "."),
        "DnsCache" => "Flush the Windows DNS cache.",
        "File" => "Delete the file " + it.Path,
        _ => "Nothing on the drive to remove; only the detection record is deleted.",
    };

    public static string BrowserName(string path)
    {
        string p = path ?? "";
        if (p.Contains(@"\Microsoft\Edge\", StringComparison.OrdinalIgnoreCase)) return "Microsoft Edge";
        if (p.Contains(@"\Google\Chrome\", StringComparison.OrdinalIgnoreCase)) return "Google Chrome";
        if (p.Contains(@"\BraveSoftware\", StringComparison.OrdinalIgnoreCase)) return "Brave";
        if (p.Contains(@"\Opera Software\", StringComparison.OrdinalIgnoreCase)) return "Opera";
        if (p.Contains(@"\Vivaldi\", StringComparison.OrdinalIgnoreCase)) return "Vivaldi";
        if (p.Contains(@"\Tor Browser\", StringComparison.OrdinalIgnoreCase)) return "Tor Browser";
        if (p.Contains(@"\Mozilla\Firefox\", StringComparison.OrdinalIgnoreCase)) return "Mozilla Firefox";
        return "the browser";
    }

    static string[] BrowserProcs(string path) => BrowserName(path) switch
    {
        "Microsoft Edge" => new[] { "msedge" }, "Google Chrome" => new[] { "chrome" }, "Brave" => new[] { "brave" },
        "Opera" => new[] { "opera", "opera_gx" }, "Vivaldi" => new[] { "vivaldi" }, "Mozilla Firefox" => new[] { "firefox" },
        "Tor Browser" => new[] { "firefox", "tor" }, _ => Array.Empty<string>(),
    };

    /// <summary>Browsers that must be closed before these items can be removed (they are running now).</summary>
    public static List<string> RunningBrowsers(IEnumerable<Item> items) => items.Where(i => KindOf(i) == "BrowserHistory")
        .Select(i => (name: BrowserName(i.Path), procs: BrowserProcs(i.Path)))
        .Where(b => b.procs.Any(n => Process.GetProcessesByName(n).Length > 0)).Select(b => b.name).Distinct().ToList();

    static void CloseBrowser(string path)
    {
        var procs = BrowserProcs(path);
        if (procs.Length == 0) return;
        foreach (var p in procs.SelectMany(Process.GetProcessesByName)) { try { if (p.MainWindowHandle != IntPtr.Zero) p.CloseMainWindow(); } catch { } }
        var until = DateTime.UtcNow.AddSeconds(6);
        while (DateTime.UtcNow < until && procs.Any(n => Process.GetProcessesByName(n).Length > 0)) Thread.Sleep(300);
        foreach (var p in procs.SelectMany(Process.GetProcessesByName)) { try { p.Kill(true); p.WaitForExit(3000); } catch { } }
        Thread.Sleep(500);
    }

    static string Sha(string path)
    {
        try { using var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); return Convert.ToHexString(SHA256.HashData(s)); }
        catch { return "?"; }
    }

    // ------------------------------------------------------------------------------------------------ entry point

    /// <param name="closeBrowser">Close a running browser that holds the history database (true), or fail those items (false).</param>
    /// <param name="protectedPath">Paths that must never be deleted (Windows, EFD); null = built-in list.</param>
    public static List<Result> Remove(IEnumerable<Item> items, bool closeBrowser, Func<string, bool> protectedPath = null)
    {
        protectedPath ??= DefaultProtected;
        var list = items.ToList();
        var results = new List<Result>();

        // Browser history: one pass per database, all hosts at once (one copy, one VACUUM).
        foreach (var g in list.Where(i => KindOf(i) == "BrowserHistory").GroupBy(i => i.Path ?? "", StringComparer.OrdinalIgnoreCase))
        {
            var hosts = g.Select(HostOf).Distinct().ToList();
            Dictionary<string, List<string>> removed;
            string error = null;
            try { removed = ScrubHistory(g.Key, hosts, closeBrowser); }
            catch (Exception e) { removed = null; error = e.Message; }
            foreach (var it in g)
            {
                var r = new Result { Item = it, Kind = "BrowserHistory" };
                string h = HostOf(it);
                if (error != null) { r.Ok = false; r.Message = $"Could not remove {h} from {BrowserName(it.Path)} history: {error}"; }
                else
                {
                    var rows = removed.TryGetValue(h, out var l) ? l : new List<string>();
                    r.Ok = true; r.Removed.AddRange(rows);
                    r.Message = rows.Count > 0 ? $"Removed {rows.Count} record(s) with {h} from {BrowserName(it.Path)} history ({it.Path})."
                        : $"{h} is no longer in {BrowserName(it.Path)} history ({it.Path}).";
                }
                results.Add(r);
            }
        }

        bool flush = false;
        foreach (var g in list.Where(i => KindOf(i) == "Hosts").GroupBy(i => i.Path?.Length > 0 ? i.Path : HostsPath, StringComparer.OrdinalIgnoreCase))
        {
            foreach (var r in ScrubHosts(g.Key, g.ToList())) results.Add(r);
            flush = true;
        }
        foreach (var it in list.Where(i => KindOf(i) == "DnsCache"))
        {
            flush = true;
            string name = (it.Indicator ?? "").Split(": ").Last().Trim();
            bool blocked = HostsEfdSection().Contains(name.ToLowerInvariant());
            results.Add(new Result { Item = it, Kind = "DnsCache", Ok = true, Message = blocked
                ? $"{name} is in EFD's own block list in the hosts file (0.0.0.0), so Windows lists it in the DNS cache; it is a block, not a visit. The DNS cache was flushed."
                : $"DNS cache flushed: {name} is no longer cached." });
        }
        if (flush) FlushDns();

        foreach (var it in list.Where(i => KindOf(i) == "File"))
        {
            var r = new Result { Item = it, Kind = "File" };
            try
            {
                if (!File.Exists(it.Path)) { r.Ok = true; r.Message = "The file is no longer on the drive: " + it.Path; }
                else if (protectedPath(it.Path)) { r.Ok = false; r.Message = "Not deleted: the file is in a protected Windows or EFD folder: " + it.Path; }
                else
                {
                    string sha = Sha(it.Path); long len = new FileInfo(it.Path).Length;
                    File.SetAttributes(it.Path, FileAttributes.Normal);
                    File.Delete(it.Path);
                    r.Ok = !File.Exists(it.Path);
                    r.Removed.Add($"{it.Path} | {len} bytes | SHA256 {sha}");
                    r.Message = r.Ok ? $"Deleted {it.Path} (SHA256 {sha})." : "The file could not be deleted: " + it.Path;
                }
            }
            catch (Exception e) { r.Ok = false; r.Message = $"Could not delete {it.Path}: {e.Message}"; }
            results.Add(r);
        }

        foreach (var it in list.Where(i => KindOf(i) == "RecordOnly"))
            results.Add(new Result { Item = it, Kind = "RecordOnly", Ok = true, Message = "Nothing on the drive for this detection; the record was deleted." });
        return results;
    }

    public static bool DefaultProtected(string p)
    {
        try
        {
            string full = System.IO.Path.GetFullPath(p);
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (win.Length == 0) return false;
            foreach (var d in new[] { System.IO.Path.Combine(win, "System32"), System.IO.Path.Combine(win, "SysWOW64"), System.IO.Path.Combine(win, "WinSxS"),
                System.IO.Path.Combine(win, "explorer.exe"), System.IO.Path.Combine(pf, "EFD"), System.IO.Path.Combine(pf, "EFD Server"), System.IO.Path.Combine(pd, "EFD Agent") })
                if (full.StartsWith(d, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }
        catch { return true; }
    }

    // ------------------------------------------------------------------------------------------------ browser history

    static Dictionary<string, List<string>> ScrubHistory(string dbPath, List<string> hosts, bool closeBrowser)
    {
        var removed = hosts.ToDictionary(h => h, _ => new List<string>());
        if (!File.Exists(dbPath)) return removed;
        string dir = System.IO.Path.GetDirectoryName(dbPath);
        bool firefox = System.IO.Path.GetFileName(dbPath).Equals("places.sqlite", StringComparison.OrdinalIgnoreCase);
        var files = new List<string> { dbPath };
        foreach (var s in firefox ? FirefoxSiblings : ChromiumSiblings) { var f = System.IO.Path.Combine(dir, s); if (File.Exists(f)) files.Add(f); }

        if (files.Any(Locked))
        {
            if (!closeBrowser) throw new IOException(BrowserName(dbPath) + " is running and has its history open. Close it and try again.");
            CloseBrowser(dbPath);
            for (int i = 0; i < 10 && files.Any(Locked); i++) Thread.Sleep(500);
            if (files.Any(Locked)) throw new IOException(BrowserName(dbPath) + " still has its history open after it was closed.");
        }
        foreach (var f in files)
        {
            bool main = f == dbPath;
            try { ScrubSqlite(f, hosts, main ? removed : null, firefox); }
            catch when (!main) { /* a sibling database that cannot be cleaned does not stop the main one */ }
        }
        return removed;
    }

    static bool Locked(string path)
    {
        try { using var f = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None); return false; }
        catch (IOException) { return true; }
        catch { return false; }
    }

    static List<string> TextColumns(SqliteConnection c, string table)
    {
        var cols = new List<string>();
        using var cmd = c.CreateCommand();
        cmd.CommandText = $"PRAGMA table_info(\"{table.Replace("\"", "\"\"")}\")";
        using var r = cmd.ExecuteReader();
        while (r.Read())
        {
            string type = (r.IsDBNull(2) ? "" : r.GetString(2)).ToUpperInvariant();
            if (type.Length == 0 || type.Contains("CHAR") || type.Contains("TEXT") || type.Contains("CLOB")) cols.Add(r.GetString(1));
        }
        return cols;
    }

    static int Exec(SqliteConnection c, string sql, params (string, object)[] args)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (k, v) in args) cmd.Parameters.AddWithValue(k, v);
        try { return cmd.ExecuteNonQuery(); } catch (SqliteException) { return 0; }
    }

    static bool HasTable(SqliteConnection c, string t)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT 1 FROM sqlite_master WHERE type='table' AND name=$t"; cmd.Parameters.AddWithValue("$t", t);
        return cmd.ExecuteScalar() != null;
    }

    /// <summary>Edits a private copy of the database, verifies it, then puts it back in place of the original.</summary>
    static void ScrubSqlite(string path, List<string> hosts, Dictionary<string, List<string>> evidence, bool firefox)
    {
        string work = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "EFD_scrub_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);
        string copy = System.IO.Path.Combine(work, System.IO.Path.GetFileName(path));
        try
        {
            bool rawHit = Contains(path, hosts);
            File.Copy(path, copy);
            foreach (var side in new[] { "-wal", "-journal" }) if (File.Exists(path + side)) File.Copy(path + side, copy + side);
            int total = 0;
            var cs = new SqliteConnectionStringBuilder { DataSource = copy, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString();
            using (var c = new SqliteConnection(cs))
            {
                c.Open();
                Exec(c, "PRAGMA wal_checkpoint(TRUNCATE)");
                Exec(c, "PRAGMA journal_mode=DELETE");
                Exec(c, "PRAGMA secure_delete=ON");
                if (evidence != null)
                    foreach (var h in hosts)
                    {
                        string q = firefox
                            ? "SELECT url, COALESCE(title,''), visit_count, COALESCE(last_visit_date,0) FROM moz_places WHERE instr(lower(url), $h) > 0"
                            : "SELECT url, COALESCE(title,''), visit_count, COALESCE(last_visit_time,0) FROM urls WHERE instr(lower(url), $h) > 0";
                        try
                        {
                            using var cmd = c.CreateCommand(); cmd.CommandText = q; cmd.Parameters.AddWithValue("$h", h);
                            using var r = cmd.ExecuteReader();
                            while (r.Read())
                            {
                                long t = r.IsDBNull(3) ? 0 : r.GetInt64(3);
                                string when = t <= 0 ? "" : firefox ? DateTimeOffset.FromUnixTimeMilliseconds(t / 1000).UtcDateTime.ToString("u")
                                    : new DateTime(1601, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddTicks(t * 10).ToString("u");
                                evidence[h].Add($"{r.GetString(0)} | title: {r.GetString(1)} | visits: {r.GetValue(2)} | last visit (UTC): {when}");
                            }
                        }
                        catch (SqliteException) { }
                    }
                var tables = new List<string>();
                using (var cmd = c.CreateCommand())
                {
                    cmd.CommandText = "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND sql NOT LIKE 'CREATE VIRTUAL%'";
                    using var r = cmd.ExecuteReader(); while (r.Read()) tables.Add(r.GetString(0));
                }
                using (var tx = c.BeginTransaction())
                {
                    foreach (var t in tables)
                        foreach (var col in TextColumns(c, t))
                            foreach (var h in hosts)
                                total += Exec(c, $"DELETE FROM \"{t.Replace("\"", "\"\"")}\" WHERE instr(lower(CAST(\"{col.Replace("\"", "\"\"")}\" AS TEXT)), $h) > 0", ("$h", h));
                    // Rows that pointed at the deleted URLs.
                    if (HasTable(c, "urls") && HasTable(c, "visits"))
                    {
                        Exec(c, "DELETE FROM visits WHERE url NOT IN (SELECT id FROM urls)");
                        foreach (var (t, col) in new[] { ("visit_source", "id"), ("content_annotations", "visit_id"), ("context_annotations", "visit_id"), ("visited_links", "link_url_id") })
                            if (HasTable(c, t)) Exec(c, $"DELETE FROM {t} WHERE {col} NOT IN (SELECT {(t == "visited_links" ? "id FROM urls" : "id FROM visits")})");
                        foreach (var t in new[] { "keyword_search_terms", "segments" })
                            if (HasTable(c, t)) Exec(c, $"DELETE FROM {t} WHERE url_id NOT IN (SELECT id FROM urls)");
                        if (HasTable(c, "segment_usage") && HasTable(c, "segments")) Exec(c, "DELETE FROM segment_usage WHERE segment_id NOT IN (SELECT id FROM segments)");
                    }
                    if (HasTable(c, "moz_places"))
                    {
                        foreach (var t in new[] { "moz_historyvisits", "moz_inputhistory", "moz_annos" })
                            if (HasTable(c, t)) Exec(c, $"DELETE FROM {t} WHERE place_id NOT IN (SELECT id FROM moz_places)");
                        if (HasTable(c, "moz_bookmarks")) Exec(c, "DELETE FROM moz_bookmarks WHERE type = 1 AND fk IS NOT NULL AND fk NOT IN (SELECT id FROM moz_places)");
                    }
                    tx.Commit();
                }
                using (var cmd = c.CreateCommand())
                {
                    cmd.CommandText = "PRAGMA integrity_check";
                    string ok = cmd.ExecuteScalar()?.ToString();
                    if (!string.Equals(ok, "ok", StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("integrity check failed after editing (" + ok + "); the original was not changed.");
                }
                if (total > 0 || rawHit) Exec(c, "VACUUM");
            }
            SqliteConnection.ClearAllPools();
            if (total == 0 && !rawHit) return;      // nothing to change: leave the original untouched
            bool still = Contains(copy, hosts);
            // Put the cleaned copy back. The old -wal/-journal hold the same rows, so they go too.
            foreach (var side in new[] { "-wal", "-shm", "-journal" }) if (File.Exists(path + side)) File.Delete(path + side);
            File.Copy(copy, path, true);
            if (still && evidence != null)
                foreach (var h in hosts.Where(h => Encoding.Latin1.GetString(File.ReadAllBytes(path)).ToLowerInvariant().Contains(h)))
                    evidence[h].Add("WARNING: some bytes with this address are still in the file (not in any table row). Re-scan to check.");
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { Directory.Delete(work, true); } catch { }
        }
    }

    /// <summary>Raw-byte check, the same way the EFD darkweb scan reads the history file.</summary>
    static bool Contains(string path, List<string> hosts)
    {
        try
        {
            string text = Encoding.Latin1.GetString(File.ReadAllBytes(path)).ToLowerInvariant();
            foreach (var side in new[] { "-wal", "-journal" })
                if (File.Exists(path + side)) text += Encoding.Latin1.GetString(File.ReadAllBytes(path + side)).ToLowerInvariant();
            return hosts.Any(text.Contains);
        }
        catch { return false; }
    }

    // ------------------------------------------------------------------------------------------------ hosts / DNS

    public const string EfdBegin = "# >>> EFD Web & App Protection";
    public const string EfdEnd = "# <<< EFD Web & App Protection";
    static string HostsPath => System.IO.Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts");

    /// <summary>Host names inside EFD's own blocking section of the hosts file.</summary>
    public static HashSet<string> HostsEfdSection(string path = null)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            bool inside = false;
            foreach (var raw in File.ReadAllLines(path ?? HostsPath))
            {
                string l = raw.Trim();
                if (l.StartsWith(EfdBegin, StringComparison.Ordinal)) { inside = true; continue; }
                if (l.StartsWith(EfdEnd, StringComparison.Ordinal)) { inside = false; continue; }
                if (!inside || l.StartsWith('#')) continue;
                var parts = l.Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
                foreach (var p in parts.Skip(1)) set.Add(p.ToLowerInvariant());
            }
        }
        catch { }
        return set;
    }

    static List<Result> ScrubHosts(string path, List<Item> items)
    {
        var results = new List<Result>();
        try
        {
            var lines = File.ReadAllLines(path).ToList();
            var keep = new List<string>();
            var removedLines = new List<string>();
            bool inside = false;
            var targets = items.Select(i => (i.Evidence ?? "").Trim()).Where(e => e.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
            bool anyTarget = targets.Count > 0;
            foreach (var raw in lines)
            {
                string l = raw.Trim();
                if (l.StartsWith(EfdBegin, StringComparison.Ordinal)) inside = true;
                bool match = !inside && !l.StartsWith('#') && (anyTarget ? targets.Contains(l) : Regex.IsMatch(l, @"\.onion\b|tor2web", RegexOptions.IgnoreCase));
                if (match) removedLines.Add(l); else keep.Add(raw);
                if (l.StartsWith(EfdEnd, StringComparison.Ordinal)) inside = false;
            }
            if (removedLines.Count > 0)
            {
                string tmp = path + ".efd-tmp";
                File.WriteAllText(tmp, string.Join("\r\n", keep) + "\r\n", new UTF8Encoding(false));
                File.Copy(tmp, path, true);
                File.Delete(tmp);
            }
            var efd = HostsEfdSection(path);
            foreach (var it in items)
            {
                string ev = (it.Evidence ?? "").Trim();
                var r = new Result { Item = it, Kind = "Hosts", Ok = true };
                var hit = removedLines.Where(x => ev.Length == 0 || x.Equals(ev, StringComparison.OrdinalIgnoreCase)).ToList();
                if (hit.Count > 0) { r.Removed.AddRange(hit); r.Message = "Removed from the hosts file: " + string.Join("; ", hit); }
                else if (ev.Length > 0 && ev.Split((char[])null, StringSplitOptions.RemoveEmptyEntries).Skip(1).Any(efd.Contains))
                    r.Message = $"'{ev}' is EFD's own block entry (Web & App Protection sends this site to 0.0.0.0). It is not darkweb activity and stays in place; the detection was closed as a false alarm.";
                else r.Message = "The line is no longer in the hosts file" + (ev.Length > 0 ? ": " + ev : ".");
                results.Add(r);
            }
        }
        catch (Exception e)
        {
            foreach (var it in items) results.Add(new Result { Item = it, Kind = "Hosts", Ok = false, Message = "Could not edit the hosts file: " + e.Message });
        }
        return results;
    }

    static void FlushDns()
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            var psi = new ProcessStartInfo(System.IO.Path.Combine(Environment.SystemDirectory, "ipconfig.exe"), "/flushdns") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
            using var p = Process.Start(psi); p.StandardOutput.ReadToEnd(); p.WaitForExit(15000);
        }
        catch { }
    }
}

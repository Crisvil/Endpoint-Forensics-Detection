using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;

namespace EFD.Agent;

// Runs the EFD scripts that ship with the toolkit and turns their CSV output into a report.
public static class Runner
{
    public static string ScriptsDir()
    {
        var env = Environment.GetEnvironmentVariable("EFD_SCRIPTS");
        if (!string.IsNullOrEmpty(env)) return env;
        string b = AppContext.BaseDirectory;
        foreach (var c in new[] { Path.Combine(b, "..", "scripts"), Path.Combine(b, "scripts"), Path.Combine(b, ".."), b, "/opt/efd" })
        {
            var full = Path.GetFullPath(c);
            if (File.Exists(Path.Combine(full, "EFD.ps1")) || File.Exists(Path.Combine(full, "linux", "efd.sh"))) return full;
        }
        return Path.GetFullPath(Path.Combine(b, "..", "scripts"));
    }

    internal static bool UseLinuxEngine(string scripts) =>
        !OperatingSystem.IsWindows() && Environment.GetEnvironmentVariable("EFD_ENGINE") != "powershell" &&
        File.Exists(Path.Combine(scripts, "linux", "efd.sh"));

    public static TimeSpan Timeout(string kind) => kind == "full" ? TimeSpan.FromHours(6) : TimeSpan.FromHours(2);

    // Returns the evidence folder that holds the results.
    public static async Task<string> RunAsync(string kind, string outRoot, Action<string> log, CancellationToken ct)
    {
        string scripts = ScriptsDir();
        Directory.CreateDirectory(outRoot);
        string stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
        string folder = Path.Combine(outRoot, $"EFD_Remote_{kind}_{HostInfo.Hostname}_{stamp}");
        var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(Timeout(kind));

        // Detection content from the signature pack the console pushed (if any).
        string ioc = EFD.Shared.SignaturePack.IocFile(scripts), hashes = EFD.Shared.SignaturePack.HashFile(scripts), relays = EFD.Shared.SignaturePack.RelayFile(scripts);
        string[] Opt(string flag, string value) => value == null ? Array.Empty<string>() : new[] { flag, value };

        if (UseLinuxEngine(scripts))
        {
            string sh = Path.Combine(scripts, "linux", "efd.sh");
            // Threat Hunt and Vulnerability Assessment on Linux (round 16): same output files as the Windows scripts.
            string mods = Path.Combine(scripts, "linux", "efd_modules.sh");
            if ((kind == "threats" || kind == "assess") && File.Exists(mods))
            {
                Directory.CreateDirectory(folder);
                var margs = new List<string> { mods, kind, "-o", outRoot, "--output-path", folder };
                if (kind == "threats") margs.AddRange(new[] { "--sample", "60" });
                int mcode = await Exec("bash", margs, log, deadline.Token);
                if (!LooksComplete(folder)) throw new Exception($"efd_modules.sh {kind} stopped (exit code {mcode}) without writing results to {folder}.");
                return folder;
            }
            var a = kind switch
            {
                "darkweb" => new[] { "--darkweb-only" },
                "malware" => new[] { "--scan-only", "-s", "quick" },
                "full" => new[] { "-s", "full" },
                _ => new[] { "-s", "none" },
            };
            var before = Snapshot(outRoot);
            await Exec("bash", new[] { sh, "-o", outRoot, "--no-archive" }.Concat(a).Concat(Opt("-i", ioc)).Concat(Opt("-H", hashes)).Concat(Opt("-r", relays)), log, deadline.Token);
            return NewFolder(outRoot, before) ?? throw new Exception("efd.sh produced no output folder.");
        }

        string efd = Path.Combine(scripts, "EFD.ps1"), scan = Path.Combine(scripts, "EFD_Scan.ps1"), weir = Path.Combine(scripts, "WE_IR.ps1");
        string threats = Path.Combine(scripts, "EFD_Threats.ps1"), assess = Path.Combine(scripts, "EFD_Assess.ps1");
        // Every script gets an explicit output folder, created here first, so nothing depends on the script's own folder.
        var tail = new Queue<string>();
        void Log(string line) { lock (tail) { tail.Enqueue(line); if (tail.Count > 8) tail.Dequeue(); } log(line); }
        string Tail() { lock (tail) return string.Join(" | ", tail); }
        async Task<string> Single(string script, IEnumerable<string> args)
        {
            Directory.CreateDirectory(folder);
            int code = await Ps(script, new[] { "-OutputRoot", outRoot, "-OutputPath", folder }.Concat(args), Log, deadline.Token);
            if (!LooksComplete(folder))
                throw new Exception($"{Path.GetFileName(script)} stopped (exit code {code}) without writing results to {folder}. Last output: {Tail()}");
            return folder;
        }
        var dw = Opt("-IocFile", ioc).Concat(Opt("-TorRelayList", relays)).ToArray();
        var hl = Opt("-HashListFile", hashes);
        switch (kind)
        {
            case "darkweb":
                return await Single(efd, dw);
            case "malware":
                return await Single(scan, new[] { "-ScanType", "Quick" }.Concat(hl));
            case "threats":
                return await Single(threats, new[] { "-SampleSeconds", "60" });
            case "assess":
                // The LLM summary is made by the console, so the endpoint never holds an API key.
                return await Single(assess, new[] { "-LlmProvider", "none" });
            case "full":
                var before = Snapshot(outRoot);
                int code = await Ps(weir, new[] { "-OutputRoot", outRoot, "-MalwareScan", "-ScanType", "Quick" }.Concat(Opt("-IocFile", ioc)).Concat(hl).Concat(Opt("-TorRelayList", relays)), Log, deadline.Token);
                return NewFolder(outRoot, before) ?? throw new Exception($"WE_IR.ps1 stopped (exit code {code}) without an output folder in {outRoot}. Last output: {Tail()}");
            default: // quick
                await Single(efd, dw);
                if (File.Exists(threats)) { try { await Single(threats, new[] { "-SampleSeconds", "20" }); } catch (Exception e) { Log("Threat hunt skipped: " + e.Message); } }
                return await Single(scan, new[] { "-ScanType", "None" }.Concat(hl));
        }
    }

    static HashSet<string> Snapshot(string root) => Directory.Exists(root) ? Directory.GetDirectories(root).ToHashSet() : new();
    static string NewFolder(string root, HashSet<string> before) =>
        Directory.GetDirectories(root).Where(d => !before.Contains(d)).OrderByDescending(Directory.GetLastWriteTimeUtc).FirstOrDefault();

    // script == null: args are passed straight to PowerShell (e.g. -Command ...).
    public static Task<int> Ps(string script, IEnumerable<string> args, Action<string> log, CancellationToken ct, Dictionary<string, string> env = null)
    {
        if (script != null && !File.Exists(script)) throw new FileNotFoundException("EFD script not found: " + script);
        string exe = OperatingSystem.IsWindows()
            ? Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe")
            : "pwsh";
        var pre = new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass" };
        var all = script == null ? pre.Concat(args) : pre.Concat(new[] { "-File", script }).Concat(args);
        return Exec(exe, all, log, ct, script == null ? null : Path.GetDirectoryName(script), env);
    }

    internal static async Task<int> Exec(string exe, IEnumerable<string> args, Action<string> log, CancellationToken ct, string workDir = null, Dictionary<string, string> env = null)
    {
        var psi = new ProcessStartInfo(exe) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        if (!string.IsNullOrEmpty(workDir) && Directory.Exists(workDir)) psi.WorkingDirectory = workDir;
        if (env != null) foreach (var kv in env) psi.Environment[kv.Key] = kv.Value;
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new Exception("Could not start " + exe);
        p.OutputDataReceived += (_, e) => { if (e.Data != null) log(e.Data); };
        p.ErrorDataReceived += (_, e) => { if (e.Data != null) log("ERR " + e.Data); };
        p.BeginOutputReadLine(); p.BeginErrorReadLine();
        try { await p.WaitForExitAsync(ct); }
        catch (OperationCanceledException) { try { p.Kill(true); } catch { } throw new TimeoutException("The scan ran too long and was stopped."); }
        return p.ExitCode;
    }

    // ------------------------------------------------------------ report building

    static readonly string[] Ranks = { "Critical", "High", "Medium", "Low", "Info" };

    public static bool LooksComplete(string folder)
    {
        // An assessment runs EFD_Software.ps1 into its own folder first, so Software_Summary.txt appears minutes before
        // the assessment ends. Its folder (and a threat hunt's) only counts as finished when its own summary is written.
        string name = Path.GetFileName(folder.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        if (name.StartsWith("Assessment_", StringComparison.OrdinalIgnoreCase) || File.Exists(Path.Combine(folder, "Assessment_Score.json")))
            return File.Exists(Path.Combine(folder, "Assessment_Summary.txt"));
        if (name.StartsWith("Threats_", StringComparison.OrdinalIgnoreCase)) return File.Exists(Path.Combine(folder, "Threats_Summary.txt"));
        return LooksCompleteAny(folder);
    }

    static bool LooksCompleteAny(string folder) =>
        File.Exists(Path.Combine(folder, "Darkweb_Summary.txt")) || File.Exists(Path.Combine(folder, "Malware_Summary.txt")) ||
        File.Exists(Path.Combine(folder, "EFD_Verdict.txt")) || File.Exists(Path.Combine(folder, "UrlCheck_Summary.txt")) ||
        File.Exists(Path.Combine(folder, "Software_Summary.txt")) || File.Exists(Path.Combine(folder, "Threats_Summary.txt")) ||
        File.Exists(Path.Combine(folder, "Assessment_Summary.txt"));

    public static JsonObject BuildReport(string folder, string kind, string source, long? jobId)
    {
        if (!Directory.Exists(folder)) throw new DirectoryNotFoundException("The scan wrote no results folder: " + folder);
        var findings = new List<JsonObject>();
        void Add(string file, string module)
        {
            var path = Path.Combine(folder, file);
            if (!File.Exists(path)) return;
            foreach (var r in Csv.Read(path))
            {
                string Get(string k) => r.TryGetValue(k, out var v) ? v : "";
                findings.Add(new JsonObject
                {
                    ["module"] = module, ["severity"] = Get("Severity"), ["category"] = Get("Category"),
                    ["indicator"] = Get("Indicator"), ["evidence"] = Get("Evidence"), ["path"] = Get("Path"), ["action"] = Get("Action"), ["owasp"] = Get("Owasp"), ["confidence"] = Get("Confidence"), ["signals"] = Get("Signals"),
                    ["risk"] = Get("RiskScore"), ["check"] = Get("Check"),
                });
            }
        }
        Add("Darkweb_Indicators.csv", "darkweb");
        Add("Malware_Indicators.csv", "malware");
        // File/URL checks, app update checks and any future *_Indicators.csv: module = file prefix.
        foreach (var f in Directory.GetFiles(folder, "*_Indicators.csv").Select(Path.GetFileName)
                     .Where(f => !f.Equals("Darkweb_Indicators.csv", StringComparison.OrdinalIgnoreCase) && !f.Equals("Malware_Indicators.csv", StringComparison.OrdinalIgnoreCase)))
            Add(f, f[..^"_Indicators.csv".Length].ToLowerInvariant());
        var ordered = findings.OrderBy(f => Array.IndexOf(Ranks, (string)f["severity"]) is int i && i >= 0 ? i : 9).Take(5000).ToList();

        var summary = new StringBuilder();
        // Assessment first: its "Score : n/100 (grade X)" line is what the console reads.
        if (kind == "assess" && File.Exists(Path.Combine(folder, "Assessment_Summary.txt")))
            summary.AppendLine(File.ReadAllText(Path.Combine(folder, "Assessment_Summary.txt")).Trim()).AppendLine();
        foreach (var s in new[] { "EFD_Verdict.txt", "Darkweb_Summary.txt", "Malware_Summary.txt", "UrlCheck_Summary.txt", "Software_Summary.txt", "Threats_Summary.txt", "Assessment_Summary.txt" })
        {
            var p = Path.Combine(folder, s);
            if (kind == "assess" && s == "Assessment_Summary.txt") continue;
            if (File.Exists(p)) summary.AppendLine(File.ReadAllText(p).Trim()).AppendLine();
            if (s == "EFD_Verdict.txt" && summary.Length > 0) break; // the verdict already folds in both summaries
        }

        var arr = new JsonArray();
        foreach (var f in ordered) arr.Add(f);
        // Assessment details for the console's deep report: score file, AI summary and every check with its result.
        JsonObject extra = null;
        if (File.Exists(Path.Combine(folder, "Assessment_Summary.txt")))
        {
            extra = new JsonObject();
            try { if (File.Exists(Path.Combine(folder, "Assessment_Score.json"))) extra["score"] = JsonNode.Parse(File.ReadAllText(Path.Combine(folder, "Assessment_Score.json")).TrimStart('\uFEFF')); } catch { }
            try { if (File.Exists(Path.Combine(folder, "Assessment_AI_Summary.txt"))) extra["aiSummary"] = File.ReadAllText(Path.Combine(folder, "Assessment_AI_Summary.txt")); } catch { }
            var cov = new JsonArray();
            if (File.Exists(Path.Combine(folder, "Assessment_Coverage.csv")))
                foreach (var r in Csv.Read(Path.Combine(folder, "Assessment_Coverage.csv")).Take(2000))
                {
                    string G(string k) => r.TryGetValue(k, out var v) ? v : "";
                    cov.Add(new JsonObject { ["area"] = G("Area"), ["check"] = G("Check"), ["result"] = G("Result"), ["detail"] = G("Detail") });
                }
            extra["coverage"] = cov;
        }
        return new JsonObject
        {
            ["extra"] = extra,
            ["kind"] = kind, ["source"] = source, ["verdict"] = "",
            ["collected"] = Directory.GetCreationTimeUtc(folder).ToString("o"),
            ["folder"] = folder, ["summary"] = summary.ToString(), ["jobId"] = jobId, ["findings"] = arr,
        };
    }

    public static string KindOf(string folder)
    {
        bool dw = File.Exists(Path.Combine(folder, "Darkweb_Indicators.csv")), mw = File.Exists(Path.Combine(folder, "Malware_Indicators.csv"));
        if (File.Exists(Path.Combine(folder, "EFD_Verdict.txt")) && File.Exists(Path.Combine(folder, "SHA256_Manifest.csv")) && dw && mw) return "full";
        if (dw || mw) return dw && mw ? "quick" : dw ? "darkweb" : "malware";
        if (File.Exists(Path.Combine(folder, "Assessment_Indicators.csv"))) return "assess";
        if (File.Exists(Path.Combine(folder, "Threats_Indicators.csv"))) return "threats";
        if (File.Exists(Path.Combine(folder, "UrlCheck_Indicators.csv"))) return "urlcheck";
        if (File.Exists(Path.Combine(folder, "Software_Indicators.csv"))) return "software";
        if (Path.GetFileName(folder).StartsWith("EFD_USB_", StringComparison.OrdinalIgnoreCase)) return "usb";
        return "malware";
    }
}

public static class Csv
{
    // RFC 4180 reader: quoted fields, doubled quotes, newlines inside quotes.
    public static IEnumerable<Dictionary<string, string>> Read(string path)
    {
        string text;
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        using (var sr = new StreamReader(fs, Encoding.UTF8)) text = sr.ReadToEnd();   // never blocks the Dashboard writing the same file
        var rows = new List<List<string>>();
        var row = new List<string>(); var field = new StringBuilder(); bool q = false;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (q)
            {
                if (c == '"') { if (i + 1 < text.Length && text[i + 1] == '"') { field.Append('"'); i++; } else q = false; }
                else field.Append(c);
            }
            else if (c == '"') q = true;
            else if (c == ',') { row.Add(field.ToString()); field.Clear(); }
            else if (c == '\n' || c == '\r')
            {
                if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n') i++;
                row.Add(field.ToString()); field.Clear();
                if (row.Count > 1 || row[0].Length > 0) rows.Add(row);
                row = new List<string>();
            }
            else if (c != '﻿') field.Append(c);
        }
        if (field.Length > 0 || row.Count > 0) { row.Add(field.ToString()); rows.Add(row); }
        if (rows.Count == 0) yield break;
        var head = rows[0];
        foreach (var r in rows.Skip(1))
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < head.Count && i < r.Count; i++) d[head[i]] = r[i];
            yield return d;
        }
    }
}

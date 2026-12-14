using System.Text.RegularExpressions;

namespace EFD.Shared;

/// <summary>A containment or clean-up action taken on an endpoint (from the EFD Dashboard action log).</summary>
public sealed class RemediationAction
{
    public string Time { get; set; } = "";
    public string User { get; set; } = "";
    public string Action { get; set; } = "";   // StopProcess, QuarantineFile, RestoreFile, BlockIP, UnblockIP, DeleteDetection
    public string Target { get; set; } = "";
    public string Detail { get; set; } = "";
    public string Result { get; set; } = "";
    public bool Ok => Result.StartsWith("OK", StringComparison.OrdinalIgnoreCase);
}

public sealed class RemediationFinding
{
    public string Severity { get; set; } = "";
    public string Category { get; set; } = "";
    public string Indicator { get; set; } = "";
    public string Path { get; set; } = "";
    public string Evidence { get; set; } = "";
    public string Action { get; set; } = "";     // the scanner's suggested action
    public string Source { get; set; } = "";     // module or endpoint
}

public sealed class Recommendation
{
    public string Priority { get; set; } = "";   // Critical / High / Medium / Low
    public string Category { get; set; } = "";
    public string Finding { get; set; } = "";
    public string Recommended { get; set; } = "";
    public string Status { get; set; } = "Open"; // Open / Contained / Done
    public string Evidence { get; set; } = "";   // the action that contained it, if any
    public string Source { get; set; } = "";
}

/// <summary>
/// Builds a remediation plan: one recommendation per finding (deduplicated), matched against
/// the actions already taken on the endpoint, plus general hardening advice for the whole picture.
/// </summary>
public static class Remediation
{
    static readonly string[] Order = { "Critical", "High", "Medium", "Low", "Info" };
    static readonly Regex Ip = new(@"\b(?:\d{1,3}\.){3}\d{1,3}\b", RegexOptions.Compiled);
    static readonly Regex Pid = new(@"\b(?:pid|processid|process id)\s*[=:]?\s*(\d+)", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public static string ActionLabel(string a) => (a ?? "") switch
    {
        "StopProcess" => "Process stopped",
        "QuarantineFile" => "File quarantined",
        "RestoreFile" => "File restored from quarantine",
        "BlockIP" => "IP address blocked",
        "UnblockIP" => "IP address unblocked",
        "DeleteDetection" => "Detection dismissed",
        "DeleteFile" => "File deleted",
        "Isolate" => "Endpoint isolated (network)",
        "Release" => "Network isolation released",
        "RegDelete" => "Registry entry deleted (.reg backup kept)",
        "QuarantineDetection" => "Detection quarantined for remediation",
        "RepairDetection" => "Quarantined detection repaired",
        "DeleteQuarantined" => "Quarantined detection deleted",
        "RemoveFromDrive" => "Deleted permanently from the drive",
        _ => a ?? "",
    };

    public static List<Recommendation> Build(IEnumerable<RemediationFinding> findings, IEnumerable<RemediationAction> actions)
    {
        var acts = actions.Where(a => a.Ok).ToList();
        // Undo actions cancel the containment they reverse.
        var quarantined = Latest(acts, "QuarantineFile", "RestoreFile");
        var blocked = Latest(acts, "BlockIP", "UnblockIP");
        var stopped = acts.Where(a => a.Action == "StopProcess").ToList();
        var dismissed = acts.Where(a => a.Action == "DeleteDetection").ToList();
        // Quarantined detections: held = Contained; repaired or deleted = Done.
        var heldDet = acts.Where(a => a.Action is "QuarantineDetection" or "RepairDetection" or "DeleteQuarantined")
            .GroupBy(a => a.Target, StringComparer.OrdinalIgnoreCase).Select(g => g.OrderBy(a => a.Time, StringComparer.Ordinal).Last()).ToList();
        var removed = acts.Where(a => a.Action is "DeleteFile" or "RegDelete" || (a.Action == "RemoveFromDrive" && a.Result == "OK")).ToList();

        var list = new List<Recommendation>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in findings.OrderBy(f => Rank(f.Severity)))
        {
            if (Rank(f.Severity) >= 4) continue; // Info: context only
            string key = f.Category + "|" + (f.Path.Length > 0 ? f.Path : f.Indicator);
            if (!seen.Add(key)) continue;
            var r = new Recommendation
            {
                Priority = Norm(f.Severity), Category = f.Category, Finding = f.Indicator, Source = f.Source,
                Recommended = Advice(f),
            };
            // Match against containment already done.
            string text = f.Indicator + " " + f.Path + " " + f.Evidence;
            var q = quarantined.FirstOrDefault(a => f.Path.Length > 0 && string.Equals(a.Target, f.Path, StringComparison.OrdinalIgnoreCase));
            var b = blocked.FirstOrDefault(a => Ip.Matches(text).Select(m => m.Value).Contains(a.Target));
            var pid = Pid.Match(text);
            var s = stopped.FirstOrDefault(a => (pid.Success && a.Target == pid.Groups[1].Value) ||
                (Path.GetFileName(f.Path) is { Length: > 0 } fn && a.Detail.StartsWith(fn, StringComparison.OrdinalIgnoreCase)));
            var dd = dismissed.FirstOrDefault(a => a.Target.Equals(f.Indicator, StringComparison.OrdinalIgnoreCase));
            var rm = removed.FirstOrDefault(a => (a.Action == "RemoveFromDrive" && a.Target.Equals(f.Indicator, StringComparison.OrdinalIgnoreCase)) ||
                (a.Action != "RemoveFromDrive" && f.Path.Length > 0 && string.Equals(a.Target, f.Path, StringComparison.OrdinalIgnoreCase)) ||
                (a.Action == "RegDelete" && a.Target.Length > 3 && text.Contains(a.Target, StringComparison.OrdinalIgnoreCase)));
            var hd = heldDet.FirstOrDefault(a => a.Target.Equals(f.Indicator, StringComparison.OrdinalIgnoreCase));
            if (hd != null && hd.Action != "QuarantineDetection") { r.Status = "Done"; r.Evidence = $"{ActionLabel(hd.Action)} {Short(hd.Time)} by {hd.User}" + (hd.Detail.Length > 0 ? " (" + hd.Detail + ")" : ""); }
            else if (rm != null) { r.Status = "Done"; r.Evidence = $"{ActionLabel(rm.Action)} {Short(rm.Time)} by {rm.User}"; }
            else if (hd != null) { r.Status = "Contained"; r.Evidence = $"{ActionLabel(hd.Action)} {Short(hd.Time)} by {hd.User}"; }
            else if (q != null) { r.Status = "Contained"; r.Evidence = $"{ActionLabel(q.Action)} {Short(q.Time)} by {q.User}"; }
            else if (b != null) { r.Status = "Contained"; r.Evidence = $"{ActionLabel(b.Action)} {Short(b.Time)} by {b.User}"; }
            else if (s != null) { r.Status = "Contained"; r.Evidence = $"{ActionLabel(s.Action)} {Short(s.Time)} by {s.User}"; }
            else if (dd != null) { r.Status = "Done"; r.Evidence = $"{ActionLabel(dd.Action)} {Short(dd.Time)} by {dd.User}" + (dd.Detail.Length > 0 ? " (" + dd.Detail + ")" : ""); }
            list.Add(r);
        }
        return list;
    }

    /// <summary>General recommendations for the endpoint as a whole, worst first.</summary>
    public static List<string> General(IEnumerable<RemediationFinding> findings, IEnumerable<Recommendation> plan)
    {
        var f = findings.ToList();
        var p = plan.ToList();
        var g = new List<string>();
        bool Any(Func<RemediationFinding, bool> pred) => f.Any(pred);
        bool Cat(params string[] words) => Any(x => words.Any(w => (x.Category + " " + x.Indicator).Contains(w, StringComparison.OrdinalIgnoreCase)));
        int crit = f.Count(x => Norm(x.Severity) == "Critical"), high = f.Count(x => Norm(x.Severity) == "High");
        int open = p.Count(x => x.Status == "Open");

        if (crit > 0)
            g.Add($"Treat this endpoint as compromised: {crit} critical finding(s). Preserve evidence (memory dump, network capture), isolate it from the network, and escalate to incident response before cleaning.");
        if (Cat("Defender", "malware", "YARA", "hash"))
            g.Add("Run a Microsoft Defender full scan with fresh signatures, then re-run the EFD Malware scan to confirm the endpoint is clean.");
        if (Cat("Tor", "I2P", "onion", "anonymiz", "darkweb", "Browser"))
            g.Add("Interview the user about darkweb and anonymizer use and check it against the acceptable-use policy. Remove Tor/I2P software that is not approved, and block Tor at the perimeter (EFD can fetch the live Tor relay list).");
        if (Cat("Persistence", "Run key", "Scheduled", "Service", "WMI", "IFEO", "Startup"))
            g.Add("Review every persistence entry found. Remove the ones that are not approved (registry Run keys, scheduled tasks, services, WMI subscriptions) and record what was removed.");
        if (Cat("credential", "password", "lsass", "mimikatz"))
            g.Add("Reset the passwords of every account used on this endpoint, starting with administrators, and review recent sign-ins.");
        if (Cat("Defender disabled", "tamper", "exclusion"))
            g.Add("Turn Microsoft Defender real-time protection and tamper protection back on, and remove exclusions that were not approved.");
        if (Cat("Ransomware"))
            g.Add("Ransomware signs: isolate the endpoint, preserve memory, and check backups are offline and intact before any clean-up.");
        if (Cat("C2Beacon", "beaconing"))
            g.Add("Botnet / C2 beaconing: block the destinations at the firewall and search the SIEM view for other endpoints talking to them.");
        if (Cat("CryptoMiner"))
            g.Add("Remove crypto miners and block mining pools (EFD blocks known pools when Block malicious websites is on).");
        if (Cat("AIUse", "SecretExposure"))
            g.Add("Publish the list of approved AI tools (Settings > sanctioned AI tools), rotate any exposed AI API keys, and remind users not to put company data into unapproved AI services.");
        if (high > 0 && crit == 0)
            g.Add($"Investigate the {high} high finding(s) today and decide for each one: contain, accept with a reason, or dismiss as a false positive.");
        if (open > 0)
            g.Add($"{open} recommendation(s) are still open. Contain them in the EFD Dashboard on the endpoint (stop process, quarantine file, block IP); each action is logged and sent to the Admin Console.");
        if (f.Count > 0)
            g.Add("After remediation, run a new scan from the Admin Console and check that the verdict drops. Keep the evidence folder and this report with the case notes.");
        if (g.Count == 0)
            g.Add("No action needed: the latest reports show no findings that need remediation. Keep signatures up to date and scan regularly.");
        return g;
    }

    /// <summary>Recommended action for one finding (the scanner's own suggestion plus EFD's standard advice).</summary>
    public static string Advice(string category, string indicator, string action) =>
        Advice(new RemediationFinding { Category = category ?? "", Indicator = indicator ?? "", Action = action ?? "" });

    static string Advice(RemediationFinding f)
    {
        string c = (f.Category + " " + f.Indicator).ToLowerInvariant();
        string sug = (f.Action ?? "").Trim();
        string baseAdvice =
            c.StartsWith("ransomware") && (c.Contains("note") || c.Contains("extension") || c.Contains("sabotage")) ?
                "Isolate the computer at once (EFD Isolate), keep it powered on for a memory capture, and start incident response. Identify the family, restore from offline backups, and reset credentials used on it." :
            c.StartsWith("ransomware") ?
                "Remove the vulnerable driver if no installed tool needs it, and turn on the Microsoft vulnerable driver blocklist (Windows Security > Device security > Core isolation)." :
            c.StartsWith("c2beacon") || c.Contains("beaconing") ?
                "Identify the program and the destination (threat intel), capture its memory, then stop it and block the address in the EFD Dashboard. Check other endpoints for the same destination in the SIEM view." :
            c.StartsWith("cryptominer") ?
                "Stop the miner, quarantine its program, and remove how it starts (scheduled task, service, Run key). Miners often arrive with other malware: run a full malware scan." :
            c.StartsWith("cryptowallet") ?
                "Context only. Confirm personal wallets are allowed on company devices; wallets are a top target of info-stealers." :
            c.StartsWith("secretexposure") ?
                "Rotate the key at the provider, remove it from the file or variable, and keep it in a secrets manager." :
            c.StartsWith("aiuse") ?
                "Check the tool against the AI acceptable-use policy. If approved, add it to the sanctioned AI list (EFD Admin Console > Settings); if not, remove it and remind the user not to paste company data into unapproved AI tools." :
            c.StartsWith("assessment") ?
                "Apply the fix shown in the assessment (Fix column), then run the assessment again to confirm the score improves." :
            c.StartsWith("outdatedapp") || c.Contains("end of support") ?
                "Update the application to the latest vendor release (Update button in the EFD Dashboard: winget upgrade, or the vendor download page), then re-run the App updates check. Remove it if it is no longer needed." :
            c.StartsWith("urlcheck") || c.StartsWith("url ") || c.Contains("punycode") || c.Contains("ip-literal") || c.Contains("suspicious tld") ?
                "Do not open the address. Check it in threat intelligence (VirusTotal), block the domain or IP at the proxy/DNS filter if malicious, and find who received or visited it." :
            c.Contains("defender") || c.Contains("yara") || c.Contains("hash") || c.Contains("malware") ?
                "Quarantine the file in the EFD Dashboard, stop any process running from it, then run a Defender full scan." :
            c.Contains("tor") && (c.Contains("listen") || c.Contains("socks") || c.Contains("relay") || c.Contains("connection")) ?
                "Stop the process that owns the Tor connection, block the remote relay IP, and remove the Tor client if it is not approved." :
            c.Contains("onion") || c.Contains("browser") || c.Contains("history") ?
                "Record the onion services visited (time and count from the browser history), check them in threat intelligence, and interview the user." :
            c.Contains("tor") || c.Contains("i2p") || c.Contains("anonymiz") || c.Contains("vpn") || c.Contains("proxy") ?
                "Confirm whether the anonymizer is approved. If not, uninstall it, remove its leftovers, and block it by policy." :
            c.Contains("persist") || c.Contains("run key") || c.Contains("scheduled") || c.Contains("service") || c.Contains("wmi") || c.Contains("startup") ?
                "Check who created the persistence entry and what it starts. Remove it if it is not approved and quarantine the program it launches." :
            c.Contains("network") || c.Contains("connection") || c.Contains("ip") || c.Contains("domain") ?
                "Block the remote address in the EFD Dashboard (Windows Firewall rule) and look for other endpoints talking to it." :
            c.Contains("process") ?
                "Dump the process memory for analysis, then stop the process and quarantine its executable." :
                "Review the evidence and decide: contain, accept with a reason, or dismiss as a false positive.";
        return sug.Length > 0 && !baseAdvice.Contains(sug, StringComparison.OrdinalIgnoreCase) ? sug.TrimEnd('.') + ". " + baseAdvice : baseAdvice;
    }

    // ------------------------------------------------------------------ MITRE ATT&CK mapping

    /// <summary>
    /// Best-fit MITRE ATT&amp;CK technique for a finding, from its Category and Indicator text.
    /// Rules are checked in order; the first match wins. Returns ("", "") when nothing fits (for example Coverage notes).
    /// </summary>
    public static (string Id, string Name) Technique(string category, string indicator)
    {
        string cat = (category ?? "").Trim().ToLowerInvariant();
        string c = (cat + " " + (indicator ?? "")).ToLowerInvariant();
        if (cat is "coverage" or "info" || c.Length == 0) return ("", "");
        foreach (var (words, id, name) in TechniqueMap)
            if (words.Any(w => c.Contains(w))) return (id, name);
        return ("", "");
    }

    /// <summary>"T1090.003 Proxy: Multi-hop Proxy", or "" when unmapped.</summary>
    public static string TechniqueLabel(string category, string indicator)
    {
        var (id, name) = Technique(category, indicator);
        return id.Length == 0 ? "" : id + " " + name;
    }

    public static string TechniqueUrl(string id) =>
        string.IsNullOrEmpty(id) ? "" : "https://attack.mitre.org/techniques/" + id.Replace('.', '/') + "/";

    static readonly (string[] words, string id, string name)[] TechniqueMap =
    {
        // round 12 threat-hunt indicators
        (new[] { "mass rename", "ransom notes created" }, "T1486", "Data Encrypted for Impact"),
        (new[] { "imitates a windows process", "running outside system32", "normally services.exe", "normally wininit.exe" }, "T1036.005", "Masquerading: Match Legitimate Name or Location"),
        (new[] { "office/pdf app started" }, "T1204.002", "User Execution: Malicious File"),
        (new[] { "encoded powershell", "download cradle", "hidden, no-profile powershell" }, "T1059.001", "Command and Scripting Interpreter: PowerShell"),
        (new[] { "certutil used", "bitsadmin download" }, "T1105", "Ingress Tool Transfer"),
        (new[] { "mshta running", "rundll32 running", "regsvr32 loading", "script host running" }, "T1218", "System Binary Proxy Execution"),
        (new[] { "credential dumping", "lsass.exe processes" }, "T1003.001", "OS Credential Dumping: LSASS Memory"),
        (new[] { "remote-execution tools", "psexec" }, "T1021.002", "Remote Services: SMB/Windows Admin Shares"),
        (new[] { "named pipe used by attack frameworks", "default c2 pipe" }, "T1071", "Application Layer Protocol"),
        (new[] { "threat feed" }, "T1071", "Application Layer Protocol"),
        (new[] { "sustained high cpu" }, "T1496", "Resource Hijacking"),
        (new[] { "ai model server open" }, "T1133", "External Remote Services"),
        // round 11 categories first (their words would otherwise hit the generic rules below)
        (new[] { "ransom note", "ransomware extension", "files with ransomware", "encrypted file" }, "T1486", "Data Encrypted for Impact"),
        (new[] { "recovery sabotage", "shadow cop", "backups deleted" }, "T1490", "Inhibit System Recovery"),
        (new[] { "byovd", "vulnerable driver", "abused to disable security" }, "T1068", "Exploitation for Privilege Escalation"),
        (new[] { "dga", "random-looking domain" }, "T1568.002", "Dynamic Resolution: Domain Generation Algorithms"),
        (new[] { "beaconing", "c2beacon", "remote-access trojan", "command-and-control" }, "T1071", "Application Layer Protocol"),
        (new[] { "cryptominer", "miner", "mining pool", "stratum" }, "T1496", "Resource Hijacking"),
        (new[] { "secretexposure", "api key" }, "T1552.001", "Unsecured Credentials: Credentials In Files"),
        (new[] { "aiuse", "ai / llm", "ai service", "llm model" }, "T1567", "Exfiltration Over Web Service"),
        (new[] { "outdatedapp", "end of support", "outdated" }, "T1203", "Exploitation for Client Execution"),
        (new[] { "lsass", "mimikatz", "credential dump", "procdump" }, "T1003.001", "OS Credential Dumping: LSASS Memory"),
        (new[] { "defender disabled", "real-time protection off", "tamper", "exclusion", "realtime" }, "T1562.001", "Impair Defenses: Disable or Modify Tools"),
        (new[] { "run key", "runonce", "startup folder", "registry autostart" }, "T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder"),
        (new[] { "scheduled task", "schtask" }, "T1053.005", "Scheduled Task/Job: Scheduled Task"),
        (new[] { "wmi subscription", "wmi consumer", "wmi" }, "T1546.003", "Event Triggered Execution: WMI Event Subscription"),
        (new[] { "punycode", "xn--", "suspicious tld", "url shortener", "userinfo" }, "T1566.002", "Phishing: Spearphishing Link"),
        (new[] { "ip-literal", "ip literal" }, "T1071.001", "Application Layer Protocol: Web Protocols"),
        (new[] { "tor2web" }, "T1090.002", "Proxy: External Proxy"),
        (new[] { "onion", "tor ", "tor:", "tor.exe", "torbrowser", "tor browser", "tor relay", "tor process", "obfs4", "snowflake", "meek", "i2p", ".i2p", "anonymiz", "darkweb" }, "T1090.003", "Proxy: Multi-hop Proxy"),
        (new[] { "vpn", "proxy" }, "T1090", "Proxy"),
        (new[] { "dns" }, "T1071.004", "Application Layer Protocol: DNS"),
        (new[] { "new service", "persistence service", "autostart service" }, "T1543.003", "Create or Modify System Process: Windows Service"),
        (new[] { "powershell", "encodedcommand", "-enc " }, "T1059.001", "Command and Scripting Interpreter: PowerShell"),
        (new[] { "double extension", "rtlo", "right-to-left" }, "T1036.007", "Masquerading: Double File Extension"),
        (new[] { "unsigned", "masquerad" }, "T1036", "Masquerading"),
        (new[] { "virustotal", "yara", "defender", "hash", "malware", "ioc sha256", "known-bad" }, "T1204.002", "User Execution: Malicious File"),
        (new[] { "process", "execution", "heuristic" }, "T1059", "Command and Scripting Interpreter"),
        (new[] { "ioc ip", "ioc domain", "network", "connection", "remote", "c2" }, "T1071", "Application Layer Protocol"),
        (new[] { "urlcheck", "url" }, "T1566.002", "Phishing: Spearphishing Link"),
    };

    static List<RemediationAction> Latest(List<RemediationAction> acts, string doAction, string undoAction)
    {
        // For each target keep the newest of do/undo; return those whose newest is the "do" action.
        return acts.Where(a => a.Action == doAction || a.Action == undoAction)
            .GroupBy(a => a.Target, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.OrderBy(a => a.Time, StringComparer.Ordinal).Last())
            .Where(a => a.Action == doAction).ToList();
    }

    static int Rank(string s) { int i = Array.IndexOf(Order, Norm(s)); return i < 0 ? 5 : i; }
    static string Norm(string s) => Order.FirstOrDefault(o => o.Equals((s ?? "").Trim(), StringComparison.OrdinalIgnoreCase)) ?? (s ?? "");
    static string Short(string t) => DateTime.TryParse(t, null, System.Globalization.DateTimeStyles.RoundtripKind, out var d) ? d.ToLocalTime().ToString("yyyy-MM-dd HH:mm") : t;
}

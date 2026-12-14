using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace EFD.Server;

/// <summary>
/// SIEM view for the EFD Admin Console: one searchable event stream (findings, live web &amp; app protection events,
/// audit log, scan jobs), a small query language, correlation rules and an alert queue.
///
/// Query language (all terms are ANDed):
///   host:LAPT0P   sev:high  sev>=medium   cat:ransomware   kind:c2   source:web|finding|audit|job
///   owasp:A08     actor:admin   last:15m|24h|7d   "quoted phrase"   free words   -word (exclude)
/// </summary>
public static class Siem
{
    public static readonly string[] Sev = { "Critical", "High", "Medium", "Low", "Info" };

    public sealed class Parsed
    {
        public string Where = "1=1";
        public Dictionary<string, object> Args = new();
        public TimeSpan? Last;
        public string Owasp;          // filtered after the query (computed for events without a stored id)
        public List<string> Errors = new();
    }

    static readonly Regex Tok = new(@"(-?)(?:(\w+)(:|>=|<=|=)(""[^""]*""|\S+)|""([^""]*)""|(\S+))", RegexOptions.Compiled);

    public static TimeSpan? Span(string v)
    {
        var m = Regex.Match(v ?? "", @"^(\d{1,5})(m|h|d)$", RegexOptions.IgnoreCase);
        if (!m.Success) return null;
        int n = int.Parse(m.Groups[1].Value);
        return m.Groups[2].Value.ToLowerInvariant() switch { "m" => TimeSpan.FromMinutes(n), "h" => TimeSpan.FromHours(n), _ => TimeSpan.FromDays(n) };
    }

    public static Parsed Parse(string q, TimeSpan? defaultLast = null)
    {
        var p = new Parsed { Last = defaultLast };
        int i = 0;
        string Arg(object v) { string k = "p" + i++; p.Args[k] = v; return "$" + k; }
        // "a b OR c d" = (a AND b) OR (c AND d). last: and owasp: apply to the whole query.
        var groups = new List<string>();
        foreach (var part in Regex.Split(q ?? "", @"\s+OR\s+"))
        {
            var w = new List<string>();
            foreach (Match m in Tok.Matches(part))
            {
                bool neg = m.Groups[1].Value == "-";
                string not = neg ? "NOT " : "";
                if (m.Groups[2].Success)
                {
                    string key = m.Groups[2].Value.ToLowerInvariant(), op = m.Groups[3].Value, val = m.Groups[4].Value.Trim('"');
                    switch (key)
                    {
                        case "host": case "hostname": w.Add($"{not}COALESCE(host,'') LIKE {Arg("%" + val + "%")}"); break;
                        case "cat": case "category": w.Add($"{not}COALESCE(category,'') LIKE {Arg("%" + val + "%")}"); break;
                        case "kind": case "module": w.Add($"{not}COALESCE(kind,'') LIKE {Arg(val)}"); break;
                        case "source": w.Add($"{not}source = {Arg(val.ToLowerInvariant())}"); break;
                        case "actor": case "user": w.Add($"{not}COALESCE(actor,'') LIKE {Arg("%" + val + "%")}"); break;
                        case "agent": w.Add($"{not}COALESCE(agent_id,'') = {Arg(val)}"); break;
                        case "owasp": p.Owasp = val.ToUpperInvariant()[..Math.Min(3, val.Length)]; break;
                        case "last": case "since":
                            if (Span(val) is TimeSpan s) p.Last = s; else p.Errors.Add($"last:{val} is not a time span (use 15m, 24h or 7d)."); break;
                        case "sev": case "severity":
                        {
                            int idx = Array.FindIndex(Sev, s => s.StartsWith(val, StringComparison.OrdinalIgnoreCase));
                            if (idx < 0 || val.Length == 0) { p.Errors.Add($"Unknown severity '{val}'."); break; }
                            var set = op switch { ">=" => Sev.Take(idx + 1), "<=" => Sev.Skip(idx), _ => new[] { Sev[idx] } };  // sev>=medium = Medium, High, Critical
                            w.Add($"{not}severity IN ({string.Join(",", set.Select(s => Arg(s)))})");
                            break;
                        }
                        default: Text(w, m.Value.TrimStart('-'), neg); break;
                    }
                }
                else Text(w, m.Groups[5].Success ? m.Groups[5].Value : m.Groups[6].Value, neg);
            }
            if (w.Count > 0) groups.Add("(" + string.Join(" AND ", w) + ")");
        }
        void Text(List<string> w, string t, bool neg)
        {
            if (string.IsNullOrWhiteSpace(t)) return;
            string a = Arg("%" + t + "%");
            string expr = $"(COALESCE(title,'') LIKE {a} OR COALESCE(detail,'') LIKE {a} OR COALESCE(category,'') LIKE {a} OR COALESCE(host,'') LIKE {a} OR COALESCE(kind,'') LIKE {a})";
            w.Add(neg ? "NOT " + expr : expr);
        }
        var all = new List<string>();
        if (groups.Count > 0) all.Add(groups.Count == 1 ? groups[0] : "(" + string.Join(" OR ", groups) + ")");
        if (p.Last is TimeSpan l) all.Add($"time >= {Arg(DateTime.UtcNow.Subtract(l).ToString("o"))}");
        if (all.Count > 0) p.Where = string.Join(" AND ", all);
        return p;
    }

    public static string OwaspOf(Dictionary<string, object> e)
    {
        if (e.GetValueOrDefault("owasp") is string s && s.Length > 0) return s;
        if ((e.GetValueOrDefault("source") as string) is "audit" or "job")
            return (e.GetValueOrDefault("kind") as string ?? "").Contains("failed") || (e.GetValueOrDefault("category") as string) == "failed" ? "A10" : "";
        // web events: kind (darkweb, c2, crypto, ai, ransomware, yara, vpn ...) plus the verdict text
        string kind = e.GetValueOrDefault("kind") as string ?? "";
        string cat = kind switch { "c2" => "C2Beacon", "crypto" => "CryptoMiner", "ai" => "AIUse", "ransomware" => "Ransomware", "yara" => "Ransomware", _ => e.GetValueOrDefault("category") as string ?? kind };
        return EFD.Shared.Owasp.Map(cat, (e.GetValueOrDefault("title") as string) + " " + (e.GetValueOrDefault("category") as string));
    }

    // ------------------------------------------------------------------ correlation rules

    public sealed class Rule
    {
        public string Id { get; set; } = "";
        public string Name { get; set; } = "";
        public bool Enabled { get; set; } = true;
        public string Severity { get; set; } = "High";
        /// <summary>match: any event; threshold: at least Count events per group; sequence: Query then Query2 in the window per group;
        /// spread: the same title on at least Count different endpoints.</summary>
        public string Type { get; set; } = "threshold";
        public string Query { get; set; } = "";
        public string Query2 { get; set; } = "";
        public int Count { get; set; } = 1;
        public int WindowMinutes { get; set; } = 60;
        public string GroupBy { get; set; } = "host";   // host | actor | title
        public string Description { get; set; } = "";
        public string Owasp { get; set; } = "";
        public string Technique { get; set; } = "";
    }

    static readonly JsonSerializerOptions J = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, WriteIndented = false };

    public static List<Rule> Defaults() => new()
    {
        new() { Id = "ransomware-live", Name = "Ransomware behaviour on an endpoint", Severity = "Critical", Type = "match", WindowMinutes = 30, Owasp = "A08", Technique = "T1486",
                Query = "source:web kind:ransomware", Description = "Canary file changed, rename burst, ransom note or shadow-copy deletion seen by the agent in real time." },
        new() { Id = "ransomware-scan", Name = "Ransomware artefacts found by a scan", Severity = "Critical", Type = "match", WindowMinutes = 60, Owasp = "A08", Technique = "T1486",
                Query = "source:finding cat:Ransomware sev>=high", Description = "Ransom notes, encrypted-file extensions or recovery sabotage commands." },
        new() { Id = "yara-live", Name = "YARA rule hit in real time", Severity = "High", Type = "match", WindowMinutes = 30, Owasp = "A08", Query = "source:web kind:yara" },
        new() { Id = "c2-beacon", Name = "Botnet / C2 beaconing", Severity = "High", Type = "threshold", Count = 1, WindowMinutes = 60, Owasp = "A08", Technique = "T1071",
                Query = "kind:c2 OR cat:C2Beacon", Description = "Regular-interval connections or DGA-looking domains from one program." },
        new() { Id = "c2-then-darkweb", Name = "C2 beaconing and Tor/darkweb on the same endpoint", Severity = "Critical", Type = "sequence", WindowMinutes = 240, Owasp = "A08",
                Query = "kind:c2 OR cat:C2Beacon", Query2 = "darkweb OR onion OR tor2web OR tor.exe", Description = "A beaconing program plus Tor or darkweb activity within 4 hours: likely a bot using Tor for command and control." },
        new() { Id = "miner", Name = "Crypto miner activity", Severity = "High", Type = "match", WindowMinutes = 60, Owasp = "A08", Technique = "T1496",
                Query = "cat:CryptoMiner sev>=medium", Description = "Miner program, stratum command line or mining-pool connection." },
        new() { Id = "miner-live", Name = "Mining pool or miner blocked in real time", Severity = "High", Type = "match", WindowMinutes = 60, Owasp = "A08", Technique = "T1496", Query = "source:web kind:crypto" },
        new() { Id = "ai-secret", Name = "Unsanctioned AI tool and exposed API key on the same endpoint", Severity = "High", Type = "sequence", WindowMinutes = 1440, Owasp = "A04",
                Query = "cat:AIUse", Query2 = "cat:SecretExposure", Description = "Data-leak risk: an unapproved AI tool is in use where API keys are stored in plain text." },
        new() { Id = "ai-burst", Name = "Heavy use of unsanctioned AI services", Severity = "Medium", Type = "threshold", Count = 20, WindowMinutes = 60, Owasp = "A06", Technique = "T1567", Query = "source:web kind:ai" },
        new() { Id = "web-burst", Name = "Burst of blocked unsafe sites", Severity = "Medium", Type = "threshold", Count = 15, WindowMinutes = 10, Owasp = "A06", Query = "source:web sev>=medium" },
        new() { Id = "spread", Name = "Same threat on several endpoints", Severity = "High", Type = "spread", Count = 3, WindowMinutes = 1440, GroupBy = "title", Owasp = "A08",
                Query = "source:finding sev>=high", Description = "One indicator found on 3 or more endpoints in 24 hours: possible outbreak or shared infection source." },
        new() { Id = "logging-off", Name = "Security logging weakened", Severity = "High", Type = "match", WindowMinutes = 1440, Owasp = "A09", Technique = "T1070.001",
                Query = "cat:Logging sev>=high", Description = "Security log cleared or auditing turned off." },
        new() { Id = "mass-delete", Name = "Many findings deleted by one console user", Severity = "Medium", Type = "threshold", Count = 100, WindowMinutes = 15, GroupBy = "actor", Owasp = "A09",
                Query = "source:audit kind:finding-deleted", Description = "Possible cover-up or mistake: review the audit log." },
        new() { Id = "scan-failures", Name = "Scans failing on an endpoint", Severity = "Low", Type = "threshold", Count = 3, WindowMinutes = 1440, Owasp = "A10", Query = "source:job cat:failed" },
    };

    public static List<Rule> Load(Db db)
    {
        try { if (db.Setting("siem_rules") is string s && s.Length > 0) return JsonSerializer.Deserialize<List<Rule>>(s, J) ?? Defaults(); } catch { }
        return Defaults();
    }
    public static string Save(List<Rule> rules) => JsonSerializer.Serialize(rules, J);
    public static JsonNode ToJson(List<Rule> rules) => JsonNode.Parse(Save(rules));

    public static string Validate(Rule r)
    {
        if (string.IsNullOrWhiteSpace(r.Id) || !Regex.IsMatch(r.Id, @"^[a-z0-9\-]{2,40}$")) return "Rule id: 2-40 lowercase letters, digits or dashes.";
        if (string.IsNullOrWhiteSpace(r.Name) || r.Name.Length > 120) return $"Rule {r.Id}: name is required (up to 120 characters).";
        if (r.Type is not ("match" or "threshold" or "sequence" or "spread")) return $"Rule {r.Id}: type must be match, threshold, sequence or spread.";
        if (!Sev.Take(4).Contains(r.Severity)) return $"Rule {r.Id}: severity must be Critical, High, Medium or Low.";
        if (r.WindowMinutes < 1 || r.WindowMinutes > 43200) return $"Rule {r.Id}: window must be 1 minute to 30 days.";
        if (r.Count < 1 || r.Count > 100000) return $"Rule {r.Id}: count must be 1 or more.";
        if (r.GroupBy is not ("host" or "actor" or "title")) return $"Rule {r.Id}: group by host, actor or title.";
        if (Parse(r.Query).Errors.FirstOrDefault() is string e1) return $"Rule {r.Id}: {e1}";
        if (r.Type == "sequence" && string.IsNullOrWhiteSpace(r.Query2)) return $"Rule {r.Id}: a sequence needs a second query.";
        return null;
    }

    const string Cols = "source, src_id, time, agent_id, host, severity, kind, category, title, detail, actor, owasp";

    public static List<Dictionary<string, object>> Events(Db db, string query, TimeSpan window, int limit, string host = null)
    {
        var p = Parse(query, window);
        if (p.Last is null || p.Last > window) { p = Parse(query + " last:" + (int)window.TotalMinutes + "m"); }
        string extra = "";
        if (host != null) { p.Args["hostEq"] = host; extra = " AND COALESCE(host,'') = $hostEq COLLATE NOCASE"; }
        var rows = db.Query($"SELECT {Cols} FROM siem_events WHERE ({p.Where}){extra} ORDER BY time DESC LIMIT {limit}", ArgsObj(p.Args));
        if (p.Owasp != null) rows = rows.Where(r => OwaspOf(r) == p.Owasp).ToList();
        return rows;
    }

    /// <summary>Db binds a dictionary of $name parameters as well as an anonymous object.</summary>
    public static object ArgsObj(Dictionary<string, object> a) => a;

    /// <summary>One pass over all enabled rules; returns the number of new or updated alerts.</summary>
    public static int Evaluate(Db db)
    {
        int changed = 0;
        foreach (var r in Load(db).Where(r => r.Enabled))
        {
            try { changed += EvaluateRule(db, r); }
            catch (Exception e) { Console.WriteLine($"SIEM rule {r.Id} failed: {e.Message}"); }
        }
        return changed;
    }

    static string GroupOf(Rule r, Dictionary<string, object> e) => r.GroupBy switch
    {
        "actor" => e.GetValueOrDefault("actor") as string ?? "",
        "title" => e.GetValueOrDefault("title") as string ?? "",
        _ => (e.GetValueOrDefault("host") as string) ?? (e.GetValueOrDefault("agent_id") as string) ?? "",
    };

    static int EvaluateRule(Db db, Rule r)
    {
        var window = TimeSpan.FromMinutes(r.WindowMinutes);
        var ev = Events(db, r.Query, window, 5000);
        if (ev.Count == 0) return 0;
        int changed = 0;
        if (r.Type == "spread")
        {
            foreach (var g in ev.GroupBy(e => GroupOf(r, e)).Where(g => g.Key.Length > 0))
            {
                var hosts = g.Select(e => e.GetValueOrDefault("host") as string ?? "").Where(h => h.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                if (hosts.Count >= r.Count)
                    changed += Upsert(db, r, g.Key, null, string.Join(", ", hosts.Take(20)), $"{g.Key} on {hosts.Count} endpoints", $"Endpoints: {string.Join(", ", hosts.Take(20))}", g.ToList());
            }
            return changed;
        }
        foreach (var g in ev.GroupBy(e => GroupOf(r, e)).Where(g => g.Key.Length > 0))
        {
            var list = g.OrderBy(e => e.GetValueOrDefault("time") as string).ToList();
            var first = list[^1];
            string agent = first.GetValueOrDefault("agent_id") as string, host = first.GetValueOrDefault("host") as string ?? g.Key;
            if (r.Type == "sequence")
            {
                var second = Events(db, r.Query2, window, 200, r.GroupBy == "host" ? g.Key : null);
                if (second.Count == 0) continue;
                string t0 = list[0].GetValueOrDefault("time") as string ?? "";
                var after = second.Where(s => string.CompareOrdinal(s.GetValueOrDefault("time") as string ?? "", t0) >= 0).ToList();
                if (after.Count == 0) after = second; // order of arrival is not guaranteed (scan reports arrive later than live events)
                changed += Upsert(db, r, g.Key, agent, host, $"{first.GetValueOrDefault("title")} + {after[0].GetValueOrDefault("title")}",
                    $"{list.Count} x '{r.Query}' and {after.Count} x '{r.Query2}' within {r.WindowMinutes} min", list.Concat(after).ToList());
            }
            else if (list.Count >= Math.Max(1, r.Type == "match" ? 1 : r.Count))
            {
                string title = r.Type == "match" ? first.GetValueOrDefault("title") as string ?? r.Name : $"{list.Count} events: {first.GetValueOrDefault("title")}";
                changed += Upsert(db, r, g.Key, agent, host, title, $"{list.Count} matching events in {r.WindowMinutes} min (rule: {r.Query})", list);
            }
        }
        return changed;
    }

    static int Upsert(Db db, Rule r, string group, string agent, string host, string title, string detail, List<Dictionary<string, object>> evidence)
    {
        string last = evidence.Max(e => e.GetValueOrDefault("time") as string ?? "") ?? Db.Now();
        string firstSeen = evidence.Min(e => e.GetValueOrDefault("time") as string ?? "") ?? Db.Now();
        var sample = string.Join("\n", evidence.OrderByDescending(e => e.GetValueOrDefault("time") as string).Take(8)
            .Select(e => $"{e.GetValueOrDefault("time")} [{e.GetValueOrDefault("severity")}] {e.GetValueOrDefault("source")}/{e.GetValueOrDefault("kind")} {e.GetValueOrDefault("host")}: {e.GetValueOrDefault("title")}"));
        var open = db.One("SELECT id, last_seen, hits FROM siem_alerts WHERE rule_id=$r AND group_key=$g AND status <> 'Closed' ORDER BY id DESC LIMIT 1", new { r = r.Id, g = group });
        if (open != null)
        {
            if (string.CompareOrdinal(last, open["last_seen"] as string ?? "") <= 0) return 0;   // nothing new
            db.Exec("UPDATE siem_alerts SET last_seen=$l, hits=$h, title=$t, detail=$d, updated=$n WHERE id=$id",
                new { l = last, h = Convert.ToInt64(open["hits"]) + 1, t = Trim(title, 300), d = Trim(detail + "\n\n" + sample, 4000), n = Db.Now(), id = open["id"] });
            return 1;
        }
        // A closed alert for the same events is not raised again until something newer arrives.
        var closed = db.One("SELECT last_seen FROM siem_alerts WHERE rule_id=$r AND group_key=$g AND status = 'Closed' ORDER BY id DESC LIMIT 1", new { r = r.Id, g = group });
        if (closed != null && string.CompareOrdinal(last, closed["last_seen"] as string ?? "") <= 0) return 0;
        db.Exec(@"INSERT INTO siem_alerts(rule_id,rule_name,severity,group_key,agent_id,hostname,title,detail,owasp,technique,first_seen,last_seen,hits,status,created,updated)
                  VALUES($r,$rn,$s,$g,$a,$h,$t,$d,$o,$te,$f,$l,1,'New',$n,$n)",
            new { r = r.Id, rn = r.Name, s = r.Severity, g = group, a = agent, h = Trim(host, 300), t = Trim(title, 300), d = Trim(detail + "\n\n" + sample, 4000), o = r.Owasp, te = r.Technique, f = firstSeen, l = last, n = Db.Now() });
        return 1;
    }

    static string Trim(string s, int n) => s == null ? "" : s.Length > n ? s[..n] : s;

    /// <summary>Retention: web events and closed alerts older than N days are removed. The audit log is never trimmed here.</summary>
    public static void ApplyRetention(Db db, int days)
    {
        if (days < 7) days = 7;
        string cut = DateTime.UtcNow.AddDays(-days).ToString("o");
        db.Exec("DELETE FROM web_events WHERE received < $c", new { c = cut });
        db.Exec("DELETE FROM siem_alerts WHERE status = 'Closed' AND COALESCE(updated, created) < $c", new { c = cut });
    }

    /// <summary>Histogram buckets (hour or day) per severity for the search timeline.</summary>
    public static object Histogram(Db db, Parsed p, TimeSpan range)
    {
        bool byDay = range > TimeSpan.FromDays(3);
        int len = byDay ? 10 : 13;
        var rows = db.Query($"SELECT substr(time,1,{len}) AS b, severity, COUNT(*) AS n FROM siem_events WHERE {p.Where} GROUP BY b, severity ORDER BY b", ArgsObj(p.Args));
        return new { unit = byDay ? "day" : "hour", buckets = rows.GroupBy(r => r["b"] as string ?? "").Select(g => new { t = g.Key, counts = g.ToDictionary(x => x["severity"] as string ?? "Info", x => Convert.ToInt64(x["n"])) }) };
    }
}


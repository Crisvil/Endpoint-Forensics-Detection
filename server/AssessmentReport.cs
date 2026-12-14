using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace EFD.Server;

/// <summary>
/// Deep per-endpoint vulnerability assessment report (console 1.3.0, round 13): score and grade, what they mean,
/// percentages (severity share, OWASP Top 10:2025 share, assessment areas, check coverage, points lost),
/// every finding with its evidence and fix, prioritised recommendations with the score each step wins back,
/// trend, AI summary, conclusion, method and limits. Rendered as JSON (console view), HTML and PDF.
/// </summary>
public static class AssessmentReport
{
    public static readonly string[] Sevs = { "Critical", "High", "Medium", "Low", "Info" };
    // Same weights as EFD_Assess.ps1: a finding costs weight x max(0.5, confidence); outdated apps cost weight x 0.6.
    static readonly Dictionary<string, double> Weight = new() { ["Critical"] = 22, ["High"] = 10, ["Medium"] = 4, ["Low"] = 1, ["Info"] = 0 };
    static readonly Dictionary<string, string> AreaNames = new()
    {
        ["Patch"] = "Patching", ["Hardening"] = "Hardening", ["ExposedService"] = "Exposed services", ["AccessControl"] = "Access control",
        ["Authentication"] = "Authentication", ["Logging"] = "Logging and monitoring", ["OutdatedApp"] = "Outdated applications",
    };

    public sealed class Input
    {
        public Dictionary<string, object> Agent = new();
        public Dictionary<string, object> Report = new();
        public List<Dictionary<string, object>> Findings = new();
        public List<(string t, int s)> Trend = new();
        public string AiSummary = "", AiSummaryAt = "", GeneratedBy = "", Version = "";
    }

    public static (int score, string grade)? ScoreOf(string summary)
    {
        var m = Regex.Match(summary ?? "", @"Score\s*:\s*(\d{1,3})\s*/\s*100\s*\(grade\s*([A-F])\)", RegexOptions.IgnoreCase);
        return m.Success ? (int.Parse(m.Groups[1].Value), m.Groups[2].Value.ToUpperInvariant()) : null;
    }

    public static (int score, string grade)? ScoreOf(string summary, string extra)
    {
        if (ScoreOf(summary) is { } s) return s;
        try
        {
            if (!string.IsNullOrEmpty(extra) && JsonNode.Parse(extra)?["score"] is JsonObject o && o["score"] is JsonNode n && int.TryParse(n.ToString(), out int v))
                return (v, o["grade"]?.ToString() ?? Grade(v));
        }
        catch { }
        return null;
    }

    public static string Grade(int s) => s >= 90 ? "A" : s >= 75 ? "B" : s >= 60 ? "C" : s >= 40 ? "D" : "F";
    static string Rating(int s) => s >= 90 ? "Strong" : s >= 75 ? "Good" : s >= 60 ? "Fair" : s >= 40 ? "Weak" : "Critical";
    static double Pct(double part, double whole) => whole <= 0 ? 0 : Math.Round(part * 100.0 / whole, 1);
    static string S(Dictionary<string, object> d, string k) => d.TryGetValue(k, out var v) && v != null ? v.ToString() ?? "" : "";
    static string P(double v) => v.ToString("0.#", CultureInfo.InvariantCulture) + "%";

    static double PointsOf(Dictionary<string, object> f)
    {
        string sev = S(f, "severity");
        if (!Weight.TryGetValue(sev, out double w)) return 0;
        if (S(f, "module") == "software" || S(f, "category") == "OutdatedApp") return w * 0.6;
        double conf = int.TryParse(S(f, "confidence"), out int c) ? c / 100.0 : 0.95;
        return w * Math.Max(0.5, conf);
    }

    public static JsonObject Build(Input inp)
    {
        var r = inp.Report;
        string summary = S(r, "summary");
        JsonObject extra = null;
        try { if (S(r, "extra").Length > 0) extra = JsonNode.Parse(S(r, "extra")) as JsonObject; } catch { }
        var sc = ScoreOf(summary, S(r, "extra"));
        var findings = inp.Findings.OrderBy(f => Array.IndexOf(Sevs, S(f, "severity")) is int i && i >= 0 ? i : 9)
            .ThenByDescending(f => int.TryParse(S(f, "risk"), out int k) ? k : 0).ToList();
        var actionable = findings.Where(f => S(f, "severity") != "Info").ToList();
        double lostTotal = findings.Sum(PointsOf);
        int score = sc?.score ?? (int)Math.Max(0, Math.Round(100 - lostTotal));
        string grade = sc?.grade ?? Grade(score);

        // ---- percentages
        var sev = new JsonArray();
        foreach (var s in Sevs)
        {
            var fs = findings.Where(f => S(f, "severity") == s).ToList();
            double lost = fs.Sum(PointsOf);
            sev.Add(new JsonObject { ["name"] = s, ["count"] = fs.Count, ["pct"] = Pct(fs.Count, findings.Count), ["pointsLost"] = Math.Round(lost, 1), ["pctOfLoss"] = Pct(lost, lostTotal) });
        }
        var owasp = new JsonArray();
        foreach (var c in EFD.Shared.Owasp.All)
        {
            var fs = actionable.Where(f => S(f, "owasp") == c.Id).ToList();
            owasp.Add(new JsonObject
            {
                ["id"] = c.Id, ["code"] = c.Code, ["name"] = c.Name, ["summary"] = c.Summary, ["count"] = fs.Count, ["pct"] = Pct(fs.Count, actionable.Count),
                ["worst"] = Sevs.FirstOrDefault(s => fs.Any(f => S(f, "severity") == s)) ?? "", ["pointsLost"] = Math.Round(fs.Sum(PointsOf), 1),
            });
        }
        var areas = new JsonArray();
        foreach (var g in actionable.GroupBy(f => S(f, "module") == "software" ? "OutdatedApp" : S(f, "category")).OrderByDescending(g => g.Sum(PointsOf)))
            areas.Add(new JsonObject
            {
                ["area"] = AreaNames.TryGetValue(g.Key, out var an) ? an : g.Key, ["count"] = g.Count(), ["pct"] = Pct(g.Count(), actionable.Count),
                ["pointsLost"] = Math.Round(g.Sum(PointsOf), 1), ["pctOfLoss"] = Pct(g.Sum(PointsOf), lostTotal),
                ["worst"] = Sevs.FirstOrDefault(s => g.Any(f => S(f, "severity") == s)) ?? "",
            });

        // ---- check coverage (every check with Pass / Finding / Skipped / Error)
        var covItems = new List<(string area, string check, string result, string detail)>();
        if (extra?["coverage"] is JsonArray ca)
            foreach (var x in ca.OfType<JsonObject>())
                covItems.Add((x["area"]?.ToString() ?? "", x["check"]?.ToString() ?? "", x["result"]?.ToString() ?? "", x["detail"]?.ToString() ?? ""));
        int cPass, cFind, cSkip, cErr;
        if (covItems.Count > 0)
        {
            cPass = covItems.Count(c => c.result == "Pass"); cFind = covItems.Count(c => c.result == "Finding");
            cSkip = covItems.Count(c => c.result == "Skipped"); cErr = covItems.Count(c => c.result == "Error");
        }
        else
        {
            // Older agents: read the counts from the summary line and the passed checks from its list.
            var m = Regex.Match(summary, @"Checks\s*:\s*(\d+) passed, (\d+) found a weakness, (\d+) skipped, (\d+) could not run");
            cPass = m.Success ? int.Parse(m.Groups[1].Value) : 0; cFind = m.Success ? int.Parse(m.Groups[2].Value) : actionable.Count;
            cSkip = m.Success ? int.Parse(m.Groups[3].Value) : 0; cErr = m.Success ? int.Parse(m.Groups[4].Value) : 0;
            foreach (Match pm in Regex.Matches(summary, @"^\s*OK\s{2}(.+)$", RegexOptions.Multiline)) covItems.Add(("", pm.Groups[1].Value.Trim(), "Pass", ""));
            foreach (Match pm in Regex.Matches(summary, @"^\s*(SKIPPED|ERROR)\s+([^:]+):\s*(.*)$", RegexOptions.Multiline))
                covItems.Add(("", pm.Groups[2].Value.Trim(), pm.Groups[1].Value == "ERROR" ? "Error" : "Skipped", pm.Groups[3].Value.Trim()));
        }
        int cTotal = cPass + cFind + cSkip + cErr;
        var covAreas = new JsonArray();
        foreach (var g in covItems.Where(c => c.area.Length > 0).GroupBy(c => c.area))
            covAreas.Add(new JsonObject
            {
                ["area"] = g.Key, ["pass"] = g.Count(c => c.result == "Pass"), ["finding"] = g.Count(c => c.result == "Finding"),
                ["skipped"] = g.Count(c => c.result == "Skipped"), ["error"] = g.Count(c => c.result == "Error"),
            });
        var coverage = new JsonObject
        {
            ["total"] = cTotal, ["pass"] = cPass, ["finding"] = cFind, ["skipped"] = cSkip, ["error"] = cErr,
            ["pctPass"] = Pct(cPass, cTotal), ["pctFinding"] = Pct(cFind, cTotal), ["pctSkipped"] = Pct(cSkip, cTotal), ["pctError"] = Pct(cErr, cTotal),
            ["pctCompleted"] = Pct(cPass + cFind, cTotal), ["areas"] = covAreas,
            ["items"] = new JsonArray(covItems.Select(c => (JsonNode)new JsonObject { ["area"] = c.area, ["check"] = c.check, ["result"] = c.result, ["detail"] = c.detail }).ToArray()),
        };

        // ---- findings, ranked
        var fl = new JsonArray(); int rank = 0;
        foreach (var f in findings)
            fl.Add(new JsonObject
            {
                ["rank"] = ++rank, ["severity"] = S(f, "severity"), ["risk"] = int.TryParse(S(f, "risk"), out int rk) ? rk : null, ["confidence"] = int.TryParse(S(f, "confidence"), out int cf) ? cf : null,
                ["area"] = AreaNames.TryGetValue(S(f, "module") == "software" ? "OutdatedApp" : S(f, "category"), out var an2) ? an2 : S(f, "category"),
                ["category"] = S(f, "category"), ["check"] = S(f, "check_name"), ["module"] = S(f, "module"), ["indicator"] = S(f, "indicator"), ["evidence"] = S(f, "evidence"),
                ["path"] = S(f, "path"), ["fix"] = S(f, "action"), ["advice"] = S(f, "advice"), ["owasp"] = S(f, "owasp"), ["owaspLabel"] = S(f, "owaspLabel"),
                ["owaspUrl"] = S(f, "owaspUrl"), ["technique"] = S(f, "technique"), ["points"] = Math.Round(PointsOf(f), 1),
                ["why"] = Why(S(f, "severity"), S(f, "category"), S(f, "module")),
            });

        // ---- projections and recommendations
        double Gain(IEnumerable<Dictionary<string, object>> fs) => fs.Sum(PointsOf);
        var crit = actionable.Where(f => S(f, "severity") == "Critical").ToList();
        var high = actionable.Where(f => S(f, "severity") == "High").ToList();
        var med = actionable.Where(f => S(f, "severity") == "Medium").ToList();
        var low = actionable.Where(f => S(f, "severity") == "Low").ToList();
        int Proj(double g) => (int)Math.Min(100, Math.Round(score + g));
        int afterUrgent = Proj(Gain(crit) + Gain(high)), afterAll = Proj(Gain(actionable));
        var recs = new JsonArray();
        void Rec(string pri, string when, List<Dictionary<string, object>> fs, string title, string detail)
        {
            if (fs.Count == 0) return;
            var steps = fs.GroupBy(f => S(f, "action")).OrderByDescending(g => g.Sum(PointsOf)).Take(12)
                .Select(g => (JsonNode)new JsonObject { ["fix"] = g.Key.Length > 0 ? g.Key : "Review: " + S(g.First(), "indicator"), ["count"] = g.Count(), ["gain"] = Math.Round(g.Sum(PointsOf), 1), ["example"] = S(g.First(), "indicator") }).ToArray();
            recs.Add(new JsonObject { ["priority"] = pri, ["when"] = when, ["title"] = title, ["detail"] = detail, ["count"] = fs.Count, ["gain"] = Math.Round(Gain(fs), 1),
                ["pctOfLoss"] = Pct(Gain(fs), lostTotal), ["steps"] = new JsonArray(steps) });
        }
        Rec("P1", "Today", crit, "Fix the critical weaknesses", "Critical findings are the ones attackers use first to take over a computer. Apply each fix below today, then run the assessment again to confirm.");
        Rec("P2", "This week", high, "Fix the high-risk weaknesses", "High findings make an attack or its spread much easier. Plan them this week; most are a single setting or update.");
        Rec("P3", "This month", med, "Harden the medium findings", "Medium findings reduce the defence in depth. Group them into a hardening change (Group Policy or Intune) this month.");
        Rec("P4", "Next maintenance window", low, "Tidy up the low findings", "Low findings are good practice. Fix them in the next maintenance window.");
        var ongoing = new JsonArray(
            Ongoing("Keep Windows and applications updated", "Turn on automatic Windows Update and use EFD Dashboard > App Updates (winget) for third-party apps. Patching findings come back quickly when updates stop."),
            Ongoing("Re-run the assessment regularly", "Run it monthly, after every major change and after an incident (Admin Console > Vulnerability assessment > Run, or a schedule). Compare the trend."),
            Ongoing("Close the coverage gaps", cSkip + cErr > 0 ? $"{cSkip + cErr} check(s) were skipped or could not run ({P(Pct(cSkip + cErr, cTotal))}). Run the EFD Agent as SYSTEM (default) or the Dashboard as administrator so every check runs." : "Every check ran. Keep the agent running as SYSTEM so this stays true."),
            Ongoing("Watch the endpoint", "Keep EFD WebGuard and real-time protection on, review SIEM alerts daily and act on new Critical/High detections the same day."));

        // ---- text: explanation and conclusion
        int n = actionable.Count;
        string host = S(inp.Agent, "hostname");
        var topArea = areas.OfType<JsonObject>().FirstOrDefault();
        var topOwasp = owasp.OfType<JsonObject>().Where(o => (int)o["count"]! > 0).OrderByDescending(o => (double)o["pointsLost"]!).FirstOrDefault();
        var explanation = new List<string>
        {
            $"EFD ran its local, read-only vulnerability assessment on {host}. It checks patching, Windows hardening, exposed network services, access control, authentication and logging, plus outdated applications. Nothing was exploited, no setting was changed and no other computer was contacted.",
            $"The score starts at 100 and every weakness takes points off by severity (Critical 22, High 10, Medium 4, Low 1), scaled by how sure EFD is that it is real (confidence). Outdated applications count at 60%. {host} scored {score}/100, grade {grade} ({Rating(score)}). Grades: A 90-100, B 75-89, C 60-74, D 40-59, F below 40.",
            n == 0 ? "No weaknesses were found by the checks that ran." :
                $"{n} weakness(es) were found: " + string.Join(", ", Sevs.Take(4).Select(s => $"{findings.Count(f => S(f, "severity") == s)} {s.ToLowerInvariant()}")) +
                $". Together they cost {Math.Round(lostTotal, 1).ToString(CultureInfo.InvariantCulture)} points." +
                (topArea != null ? $" The weakest area is {topArea["area"]} ({P((double)topArea["pctOfLoss"]!)} of the points lost)." : "") +
                (topOwasp != null ? $" The most affected OWASP Top 10:2025 category is {topOwasp["code"]} {topOwasp["name"]} ({topOwasp["count"]} finding(s))." : ""),
            cTotal > 0 ? $"Coverage: {cTotal} checks, {cPass} passed ({P(Pct(cPass, cTotal))}), {cFind} found a weakness ({P(Pct(cFind, cTotal))}), {cSkip} skipped and {cErr} could not run ({P(Pct(cSkip + cErr, cTotal))}). {P(Pct(cPass + cFind, cTotal))} of the checks completed, so the score reflects that share of the assessment."
                : "Check coverage was not reported by this agent version; update the EFD Agent to see every check with its result.",
        };
        var conclusion = new List<string>();
        conclusion.Add(score >= 90 ? $"{host} is in a strong position. The remaining items are minor; keep patching and re-assess monthly."
            : score >= 75 ? $"{host} is in a good position but not yet hardened. Fixing the {crit.Count + high.Count} critical/high item(s) would raise the score to about {afterUrgent}/100."
            : score >= 60 ? $"{host} has a fair security posture with clear gaps. Prioritise the critical and high findings: fixing them raises the score to about {afterUrgent}/100 (grade {Grade(afterUrgent)})."
            : score >= 40 ? $"{host} is weak and could be compromised with common techniques. Treat the critical and high findings as an incident-prevention task this week; fixing them raises the score to about {afterUrgent}/100."
            : $"{host} is at critical risk. Act today: fix the critical findings first (isolate the computer if it is exposed to the internet), then the high ones. That alone raises the score to about {afterUrgent}/100.");
        if (n > 0) conclusion.Add($"Fixing every finding in this report would bring the score to about {afterAll}/100 (grade {Grade(afterAll)}).");
        if (inp.Trend.Count >= 2)
        {
            int d = inp.Trend[^1].s - inp.Trend[^2].s;
            conclusion.Add(d > 0 ? $"The score improved by {d} point(s) since the previous assessment." : d < 0 ? $"The score dropped by {-d} point(s) since the previous assessment: check what changed (new software, policy or exposed service)." : "The score is unchanged since the previous assessment.");
        }
        conclusion.Add("The assessment is a point-in-time, local configuration review. It is not a penetration test: it cannot see network devices, cloud accounts or weaknesses that only show up under attack. Combine it with EFD's threat hunt, malware and darkweb scans for the full picture.");

        var trend = new JsonArray(inp.Trend.Select(t => (JsonNode)new JsonObject { ["t"] = t.t, ["s"] = t.s }).ToArray());
        return new JsonObject
        {
            ["title"] = $"Vulnerability Assessment Report - {host}",
            ["hostname"] = host, ["label"] = S(inp.Agent, "label"), ["os"] = S(inp.Agent, "os"), ["ip"] = S(inp.Agent, "ip"), ["user"] = S(inp.Agent, "username"),
            ["efdVersion"] = S(inp.Agent, "efd_version"), ["agentId"] = S(inp.Agent, "id"),
            ["reportId"] = S(r, "id"), ["collected"] = S(r, "collected"), ["received"] = S(r, "received"), ["folder"] = S(r, "folder"),
            ["generated"] = DateTime.UtcNow.ToString("o"), ["generatedBy"] = inp.GeneratedBy, ["console"] = inp.Version,
            ["score"] = score, ["grade"] = grade, ["rating"] = Rating(score), ["scoreFromAgent"] = sc != null,
            ["pointsLost"] = Math.Round(lostTotal, 1), ["findingsTotal"] = findings.Count, ["actionable"] = n,
            ["projectedAfterUrgent"] = afterUrgent, ["projectedAfterAll"] = afterAll,
            ["severity"] = sev, ["owasp"] = owasp, ["areas"] = areas, ["coverage"] = coverage, ["findings"] = fl,
            ["recommendations"] = recs, ["ongoing"] = ongoing,
            ["explanation"] = new JsonArray(explanation.Select(x => (JsonNode)x).ToArray()),
            ["conclusion"] = new JsonArray(conclusion.Select(x => (JsonNode)x).ToArray()),
            ["trend"] = trend, ["aiSummary"] = inp.AiSummary, ["aiSummaryAt"] = inp.AiSummaryAt,
            ["endpointAi"] = extra?["aiSummary"]?.ToString() ?? "", ["rawSummary"] = summary,
        };
    }

    static JsonNode Ongoing(string title, string detail) => new JsonObject { ["title"] = title, ["detail"] = detail };

    static string Why(string sev, string cat, string module)
    {
        string area = module == "software" ? "OutdatedApp" : cat;
        string a = area switch
        {
            "Patch" => "Missing updates leave publicly known vulnerabilities open; exploit code for them is often freely available.",
            "Hardening" => "A weak default or disabled protection gives an attacker an easier way in or lets malware run unnoticed.",
            "ExposedService" => "A service that listens on the network can be reached by other computers and attacked remotely.",
            "AccessControl" => "Too-broad permissions let a user or program do more than intended, for example to escalate to administrator.",
            "Authentication" => "Weak sign-in settings make passwords and credentials easier to guess, steal or reuse.",
            "Logging" => "Without logs an attack cannot be detected or investigated afterwards.",
            "OutdatedApp" => "Old application versions carry known vulnerabilities that their vendors have already fixed.",
            _ => "This weakness lowers the security of the endpoint.",
        };
        string s = sev switch
        {
            "Critical" => " Critical: fix today.", "High" => " High: fix this week.", "Medium" => " Medium: fix this month.", "Low" => " Low: good practice.", _ => "",
        };
        return a + s;
    }

    // ------------------------------------------------------------------ HTML (self-contained, printable to PDF)

    static string E(object v) => WebUtility.HtmlEncode(v?.ToString() ?? "");
    static string SevClass(string s) => "sev-" + (s ?? "").ToLowerInvariant();

    public static string Html(JsonObject m, byte[] logoPng)
    {
        var b = new StringBuilder();
        string logo = logoPng == null ? "" : $"<img class=\"logo\" alt=\"EFD\" src=\"data:image/png;base64,{Convert.ToBase64String(logoPng)}\">";
        int score = (int)m["score"]!;
        string gcol = score >= 90 ? "#16a34a" : score >= 75 ? "#0891b2" : score >= 60 ? "#ca8a04" : score >= 40 ? "#ea580c" : "#dc2626";
        b.Append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
        b.Append($"<title>{E(m["title"])}</title><style>{Css}</style></head><body><main>");
        // cover
        b.Append($"<header class=\"cover\">{logo}<div><div class=\"kicker\">EFD - Endpoint Forensics &amp; Detection</div><h1>{E(m["title"])}</h1>");
        b.Append($"<div class=\"meta\">{E(m["os"])} &middot; collected {E(Ts(m["collected"]))} &middot; received {E(Ts(m["received"]))} &middot; report #{E(m["reportId"])}</div></div>");
        b.Append("<button class=\"noprint\" onclick=\"window.print()\">Print / Save as PDF</button></header>");
        // score + key figures
        b.Append("<section class=\"hero\">");
        b.Append($"<div class=\"gauge\" style=\"--p:{score};--c:{gcol}\"><div><b>{score}</b><span>/100</span><i>Grade {E(m["grade"])} &middot; {E(m["rating"])}</i></div></div>");
        b.Append("<div class=\"kpis\">");
        var cov = (JsonObject)m["coverage"]!;
        void Kpi(string n, string l) => b.Append($"<div class=\"kpi\"><b>{E(n)}</b><span>{E(l)}</span></div>");
        Kpi(m["actionable"]!.ToString(), "weaknesses found");
        Kpi(m["pointsLost"]!.ToString(), "points lost");
        Kpi(P((double)cov["pctPass"]!), "of checks passed");
        Kpi(P((double)cov["pctCompleted"]!), "assessment coverage");
        Kpi(m["projectedAfterUrgent"] + "/100", "after fixing Critical + High");
        Kpi(m["projectedAfterAll"] + "/100", "after fixing everything");
        b.Append("</div></section>");
        // TOC
        b.Append("<nav class=\"toc\"><b>Contents</b> <a href=\"#s1\">1. Executive summary</a><a href=\"#s2\">2. Score breakdown</a><a href=\"#s3\">3. OWASP Top 10:2025</a><a href=\"#s4\">4. Coverage</a><a href=\"#s5\">5. Recommendations</a><a href=\"#s6\">6. Findings in detail</a><a href=\"#s7\">7. Passed and skipped checks</a><a href=\"#s8\">8. AI analyst</a><a href=\"#s9\">9. Conclusion</a><a href=\"#s10\">10. Method and limits</a></nav>");
        // 1
        b.Append("<section id=\"s1\"><h2>1. Executive summary and explanation</h2>");
        foreach (var p in (JsonArray)m["explanation"]!) b.Append($"<p>{E(p)}</p>");
        b.Append("<table class=\"facts\">");
        foreach (var (k, v) in new[] { ("Endpoint", m["hostname"]), ("Label", m["label"]), ("Operating system", m["os"]), ("IP addresses", m["ip"]), ("Signed-in user", m["user"]), ("EFD version", m["efdVersion"]), ("Evidence folder", m["folder"]), ("Generated", m["generated"] + " by " + m["generatedBy"]) })
            if ((v?.ToString() ?? "").Trim().Length > 0) b.Append($"<tr><th>{E(k)}</th><td>{E(v)}</td></tr>");
        b.Append("</table></section>");
        // 2
        b.Append("<section id=\"s2\"><h2>2. Score breakdown (percentages)</h2><h3>By severity</h3><table><tr><th>Severity</th><th>Findings</th><th>Share of findings</th><th>Points lost</th><th>Share of points lost</th></tr>");
        foreach (var s in ((JsonArray)m["severity"]!).OfType<JsonObject>())
            b.Append($"<tr><td><span class=\"badge {SevClass(s["name"]!.ToString())}\">{E(s["name"])}</span></td><td>{s["count"]}</td><td>{Bar((double)s["pct"]!)}</td><td>{s["pointsLost"]}</td><td>{Bar((double)s["pctOfLoss"]!)}</td></tr>");
        b.Append("</table><h3>By assessment area</h3><table><tr><th>Area</th><th>Findings</th><th>Share of findings</th><th>Points lost</th><th>Share of points lost</th><th>Worst</th></tr>");
        foreach (var a in ((JsonArray)m["areas"]!).OfType<JsonObject>())
            b.Append($"<tr><td>{E(a["area"])}</td><td>{a["count"]}</td><td>{Bar((double)a["pct"]!)}</td><td>{a["pointsLost"]}</td><td>{Bar((double)a["pctOfLoss"]!)}</td><td><span class=\"badge {SevClass(a["worst"]!.ToString())}\">{E(a["worst"])}</span></td></tr>");
        if (((JsonArray)m["areas"]!).Count == 0) b.Append("<tr><td colspan=\"6\" class=\"muted\">No weaknesses.</td></tr>");
        b.Append("</table>");
        if (((JsonArray)m["trend"]!).Count > 0)
        {
            b.Append("<h3>Score trend</h3><table><tr><th>Assessment</th><th>Score</th></tr>");
            foreach (var t in ((JsonArray)m["trend"]!).OfType<JsonObject>()) b.Append($"<tr><td>{E(t["t"])}</td><td>{Bar((int)t["s"]!, t["s"] + "/100")}</td></tr>");
            b.Append("</table>");
        }
        b.Append("</section>");
        // 3
        b.Append("<section id=\"s3\"><h2>3. OWASP Top 10:2025 mapping</h2><table><tr><th>Category</th><th>Findings</th><th>Share</th><th>Worst</th><th>What it means on an endpoint</th></tr>");
        foreach (var o in ((JsonArray)m["owasp"]!).OfType<JsonObject>())
            b.Append($"<tr class=\"{((int)o["count"]! == 0 ? "dim" : "")}\"><td><b>{E(o["code"])}</b> {E(o["name"])}</td><td>{o["count"]}</td><td>{Bar((double)o["pct"]!)}</td><td>{((int)o["count"]! > 0 ? $"<span class=\"badge {SevClass(o["worst"]!.ToString())}\">{E(o["worst"])}</span>" : "")}</td><td class=\"small\">{E(o["summary"])}</td></tr>");
        b.Append("</table></section>");
        // 4
        b.Append($"<section id=\"s4\"><h2>4. Check coverage</h2><p>{cov["total"]} checks: <b>{cov["pass"]}</b> passed ({P((double)cov["pctPass"]!)}), <b>{cov["finding"]}</b> found a weakness ({P((double)cov["pctFinding"]!)}), <b>{cov["skipped"]}</b> skipped ({P((double)cov["pctSkipped"]!)}), <b>{cov["error"]}</b> could not run ({P((double)cov["pctError"]!)}).</p>");
        b.Append($"<div class=\"stack\"><i class=\"ok\" style=\"width:{Inv(cov["pctPass"])}%\"></i><i class=\"bad\" style=\"width:{Inv(cov["pctFinding"])}%\"></i><i class=\"skip\" style=\"width:{Inv(cov["pctSkipped"])}%\"></i><i class=\"err\" style=\"width:{Inv(cov["pctError"])}%\"></i></div>");
        b.Append("<div class=\"legend\"><span class=\"ok\">passed</span><span class=\"bad\">weakness</span><span class=\"skip\">skipped</span><span class=\"err\">error</span></div>");
        if (((JsonArray)cov["areas"]!).Count > 0)
        {
            b.Append("<table><tr><th>Area</th><th>Passed</th><th>Weakness</th><th>Skipped</th><th>Error</th></tr>");
            foreach (var a in ((JsonArray)cov["areas"]!).OfType<JsonObject>()) b.Append($"<tr><td>{E(a["area"])}</td><td>{a["pass"]}</td><td>{a["finding"]}</td><td>{a["skipped"]}</td><td>{a["error"]}</td></tr>");
            b.Append("</table>");
        }
        b.Append("</section>");
        // 5
        b.Append("<section id=\"s5\"><h2>5. Recommendations (priority order)</h2>");
        var recs = (JsonArray)m["recommendations"]!;
        if (recs.Count == 0) b.Append("<p>No fixes needed from this assessment.</p>");
        foreach (var r in recs.OfType<JsonObject>())
        {
            b.Append($"<div class=\"rec\"><div class=\"rh\"><span class=\"pri\">{E(r["priority"])}</span><b>{E(r["title"])}</b><span class=\"muted\">{E(r["when"])} &middot; {r["count"]} finding(s) &middot; +{r["gain"]} points ({P((double)r["pctOfLoss"]!)} of the loss)</span></div><p>{E(r["detail"])}</p><ol>");
            foreach (var st in ((JsonArray)r["steps"]!).OfType<JsonObject>()) b.Append($"<li>{E(st["fix"])} <span class=\"muted\">({st["count"]} item(s), +{st["gain"]} points; e.g. {E(st["example"])})</span></li>");
            b.Append("</ol></div>");
        }
        b.Append("<h3>Ongoing</h3><ul>");
        foreach (var o in ((JsonArray)m["ongoing"]!).OfType<JsonObject>()) b.Append($"<li><b>{E(o["title"])}.</b> {E(o["detail"])}</li>");
        b.Append("</ul></section>");
        // 6
        var fl = (JsonArray)m["findings"]!;
        b.Append($"<section id=\"s6\"><h2>6. Findings in detail ({fl.Count})</h2>");
        if (fl.Count == 0) b.Append("<p>No findings.</p>");
        foreach (var f in fl.OfType<JsonObject>())
        {
            b.Append($"<article class=\"finding {SevClass(f["severity"]!.ToString())}\"><div class=\"fh\"><span class=\"num\">#{f["rank"]}</span><span class=\"badge {SevClass(f["severity"]!.ToString())}\">{E(f["severity"])}</span><b>{E(f["indicator"])}</b></div><dl>");
            void Row(string k, object v, bool mono = false) { if ((v?.ToString() ?? "").Trim().Length > 0) b.Append($"<dt>{E(k)}</dt><dd{(mono ? " class=\"mono\"" : "")}>{E(v)}</dd>"); }
            Row("Area", f["area"]); Row("Check", f["check"]);
            Row("Risk / confidence", (f["risk"] == null ? "" : "risk " + f["risk"] + "/100") + (f["confidence"] == null ? "" : (f["risk"] == null ? "" : ", ") + "confidence " + f["confidence"] + "%"));
            Row("Score impact", "-" + f["points"] + " points"); Row("OWASP Top 10:2025", f["owaspLabel"]); Row("MITRE ATT&CK", f["technique"]);
            Row("Why it matters", f["why"]); Row("Evidence", f["evidence"], true); Row("Location", f["path"], true);
            Row("Fix", f["fix"]); if (f["advice"]?.ToString() != f["fix"]?.ToString()) Row("Recommended action", f["advice"]);
            b.Append("</dl></article>");
        }
        b.Append("</section>");
        // 7
        var items = ((JsonArray)cov["items"]!).OfType<JsonObject>().ToList();
        b.Append("<section id=\"s7\"><h2>7. Passed, skipped and failed checks</h2>");
        var passed = items.Where(i => i["result"]!.ToString() == "Pass").ToList();
        var other = items.Where(i => i["result"]!.ToString() is "Skipped" or "Error").ToList();
        b.Append($"<h3>Passed ({passed.Count})</h3>");
        b.Append(passed.Count == 0 ? "<p class=\"muted\">No passed checks were reported.</p>" : "<ul class=\"cols\">" + string.Concat(passed.Select(i => $"<li>&#10003; {E(i["check"])}</li>")) + "</ul>");
        b.Append($"<h3>Skipped or could not run ({other.Count})</h3>");
        b.Append(other.Count == 0 ? "<p class=\"muted\">None: every check ran.</p>" : "<table><tr><th>Result</th><th>Check</th><th>Reason</th></tr>" + string.Concat(other.Select(i => $"<tr><td>{E(i["result"])}</td><td>{E(i["check"])}</td><td>{E(i["detail"])}</td></tr>")) + "</table>");
        b.Append("</section>");
        // 8
        b.Append("<section id=\"s8\"><h2>8. AI analyst</h2>");
        string ai = m["aiSummary"]?.ToString() ?? "", eai = m["endpointAi"]?.ToString() ?? "";
        if (ai.Length > 0) b.Append($"<p class=\"muted\">Console AI summary, {E(m["aiSummaryAt"])}. It covers all current findings of the endpoint (assessment and threat findings).</p><pre>{E(ai)}</pre>");
        if (eai.Length > 0) b.Append($"<p class=\"muted\">Summary written on the endpoint during the assessment.</p><pre>{E(eai)}</pre>");
        if (ai.Length == 0 && eai.Length == 0) b.Append("<p class=\"muted\">No AI summary yet. Click Summarize on the Vulnerability assessment page; the built-in analyst works without any AI provider.</p>");
        b.Append("</section>");
        // 9
        b.Append("<section id=\"s9\"><h2>9. Conclusion</h2>");
        foreach (var p in (JsonArray)m["conclusion"]!) b.Append($"<p>{E(p)}</p>");
        b.Append("</section>");
        // 10
        b.Append("<section id=\"s10\"><h2>10. Method and limits</h2><ul>" +
            "<li>Local and read-only: EFD_Assess.ps1 reads settings, update history, services, listening ports, shares, accounts and logs on this computer only. It does not exploit, scan other hosts or change anything.</li>" +
            "<li>Score: 100 minus points per finding (Critical 22, High 10, Medium 4, Low 1) x max(50%, confidence); outdated applications x 60%. Grades A 90+, B 75+, C 60+, D 40+, F below 40.</li>" +
            "<li>Confidence: 95% for settings read directly from Windows; lower when a finding depends on interpretation (exposure through the firewall, account state).</li>" +
            "<li>Percentages are of the findings in this report (severity, area, OWASP) or of the checks that were planned (coverage).</li>" +
            "<li>Point in time: re-run after changes. Not a penetration test; network devices, cloud services and identity providers are out of scope.</li></ul>" +
            $"<p class=\"muted small\">Generated by EFD Admin Console {E(m["console"])} on {E(m["generated"])}. CONFIDENTIAL: security assessment of {E(m["hostname"])}.</p></section>");
        b.Append("</main></body></html>");
        return b.ToString();
    }

    static string Ts(JsonNode n) => DateTime.TryParse(n?.ToString(), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var t)
        ? t.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC" : n?.ToString() ?? "";
    static string Inv(JsonNode n) => ((double)n!).ToString("0.##", CultureInfo.InvariantCulture);
    static string Bar(double pct, string label = null) =>
        $"<span class=\"bar\"><i style=\"width:{Math.Clamp(pct, 0, 100).ToString("0.##", CultureInfo.InvariantCulture)}%\"></i></span> {E(label ?? P(pct))}";

    const string Css = @"
:root{--ink:#111827;--muted:#6b7280;--line:#e5e7eb;--purple:#7c3aed;--cyan:#0891b2}
*{box-sizing:border-box}body{margin:0;background:#f3f4f6;color:var(--ink);font:14px/1.5 'Segoe UI',system-ui,sans-serif}
main{max-width:1060px;margin:0 auto;background:#fff;padding:28px 40px 40px;box-shadow:0 0 0 1px var(--line)}
.cover{display:flex;gap:20px;align-items:center;border-bottom:4px solid var(--purple);padding-bottom:16px}.cover>div{flex:1}
.logo{height:64px}.kicker{color:var(--purple);font-weight:600;letter-spacing:.04em;text-transform:uppercase;font-size:12px}
h1{margin:2px 0 4px;font-size:26px}.meta{color:var(--muted);font-size:12.5px}
h2{font-size:19px;border-bottom:2px solid var(--purple);padding-bottom:4px;margin-top:30px}h3{font-size:15px;margin:18px 0 6px}
button{background:var(--purple);color:#fff;border:0;border-radius:6px;padding:8px 14px;font-weight:600;cursor:pointer}
.hero{display:flex;gap:28px;align-items:center;margin:22px 0}
.gauge{width:170px;height:170px;border-radius:50%;background:conic-gradient(var(--c) calc(var(--p)*1%),#e5e7eb 0);display:grid;place-items:center;flex:none}
.gauge>div{width:132px;height:132px;border-radius:50%;background:#fff;display:flex;flex-direction:column;align-items:center;justify-content:center}
.gauge b{font-size:44px;line-height:1;color:var(--c)}.gauge span{color:var(--muted)}.gauge i{font-style:normal;font-size:12px;font-weight:600;margin-top:4px}
.kpis{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;flex:1}.kpi{border:1px solid var(--line);border-left:4px solid var(--purple);border-radius:8px;padding:10px 12px}
.kpi b{display:block;font-size:22px}.kpi span{color:var(--muted);font-size:12px}
.toc{background:#faf5ff;border:1px solid #e9d5ff;border-radius:8px;padding:10px 14px;display:flex;flex-wrap:wrap;gap:6px 14px;font-size:13px}.toc a{color:var(--purple);text-decoration:none}
table{border-collapse:collapse;width:100%;margin:6px 0 10px;font-size:13px}th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}th{background:#f9fafb;color:#374151}
table.facts th{width:200px}tr.dim td{color:#9ca3af}
.bar{display:inline-block;width:90px;height:8px;background:#ede9fe;border-radius:4px;vertical-align:middle;overflow:hidden}.bar i{display:block;height:100%;background:var(--purple)}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-size:11.5px;font-weight:700}
.sev-critical.badge{background:#dc2626}.sev-high.badge{background:#ea580c}.sev-medium.badge{background:#ca8a04}.sev-low.badge{background:#2563eb}.sev-info.badge{background:#6b7280}
.stack{display:flex;height:16px;border-radius:8px;overflow:hidden;background:#e5e7eb;margin:8px 0 4px}.stack i{display:block}
.ok{background:#16a34a}.bad{background:#ea580c}.skip{background:#9ca3af}.err{background:#dc2626}
.legend{display:flex;gap:14px;font-size:12px;color:var(--muted)}.legend span::before{content:'';display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;background:inherit}
.legend span{background:none}.legend .ok::before{background:#16a34a}.legend .bad::before{background:#ea580c}.legend .skip::before{background:#9ca3af}.legend .err::before{background:#dc2626}
.rec{border:1px solid var(--line);border-left:5px solid var(--purple);border-radius:8px;padding:10px 14px;margin:10px 0}.rh{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
.pri{background:var(--purple);color:#fff;border-radius:4px;padding:0 7px;font-weight:700;font-size:12px}
.finding{border:1px solid var(--line);border-left:5px solid #9ca3af;border-radius:8px;padding:10px 14px;margin:10px 0;break-inside:avoid}
.finding.sev-critical{border-left-color:#dc2626}.finding.sev-high{border-left-color:#ea580c}.finding.sev-medium{border-left-color:#ca8a04}.finding.sev-low{border-left-color:#2563eb}
.fh{display:flex;gap:8px;align-items:center}.num{color:var(--muted);font-size:12px}
dl{display:grid;grid-template-columns:170px 1fr;gap:3px 12px;margin:8px 0 0}dt{color:var(--muted);font-size:12.5px}dd{margin:0;word-break:break-word}.mono{font-family:Consolas,monospace;font-size:12px}
pre{white-space:pre-wrap;background:#f9fafb;border:1px solid var(--line);border-radius:6px;padding:10px;font-size:12px}
ul.cols{columns:2;font-size:13px}.muted{color:var(--muted)}.small{font-size:12px}
@media print{body{background:#fff}main{box-shadow:none;max-width:none;padding:0}.noprint{display:none}h2{break-after:avoid}section{break-inside:auto}}
";
}

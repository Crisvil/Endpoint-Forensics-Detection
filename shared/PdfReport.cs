using System.Globalization;
using System.IO.Compression;
using System.Text;

namespace EFD.Shared;

// ============================================================================
//  Dependency-free PDF report writer shared by the EFD Dashboard and the EFD
//  Admin Console: a forensic case report (cover, contents, case summary,
//  evidence, findings by severity, bookmarks, hashes, sign-off) with the
//  standard PDF fonts (Helvetica, Courier, WinAnsi text) and the EFD logo.
// ============================================================================

public sealed class PdfFinding
{
    public string Severity { get; set; } = "";
    public string Source { get; set; } = "";     // module (darkweb / malware) or endpoint name
    public string Category { get; set; } = "";
    public string Indicator { get; set; } = "";
    public string Path { get; set; } = "";
    public string Evidence { get; set; } = "";
    public string Action { get; set; } = "";
    /// <summary>MITRE ATT&amp;CK technique, e.g. "T1090.003 Proxy: Multi-hop Proxy" (optional).</summary>
    public string Technique { get; set; } = "";
    /// <summary>OWASP Top 10:2025 category, e.g. "A08:2025 Software or Data Integrity Failures" (optional).</summary>
    public string Owasp { get; set; } = "";
    /// <summary>Remediation status or what was done about the finding (optional).</summary>
    public string Remediation { get; set; } = "";
}

/// <summary>Case details printed on the cover page, in the page header and in the sign-off block.</summary>
public sealed class PdfCaseInfo
{
    public string CaseNumber { get; set; } = "";
    public string CaseName { get; set; } = "";
    public string Examiner { get; set; } = "";
    public string Organization { get; set; } = "";
    public string ReportDate { get; set; } = "";
    public string ToolVersion { get; set; } = "";
    public string Notes { get; set; } = "";
}

public sealed class PdfReportData
{
    public string Title { get; set; } = "EFD Report";
    public string Subtitle { get; set; } = "";
    public string Verdict { get; set; } = "";
    public List<KeyValuePair<string, string>> Facts { get; } = new();
    public string Summary { get; set; } = "";
    public List<PdfFinding> Findings { get; } = new();
    /// <summary>Logo for light backgrounds (page headers).</summary>
    public byte[] LogoPng { get; set; }
    /// <summary>Logo for dark backgrounds (cover page). Falls back to the light logo.</summary>
    public byte[] LogoDarkPng { get; set; }
    public string Footer { get; set; } = "CONFIDENTIAL: incident response evidence";
    public string SourceHeader { get; set; } = "Source";
    public string FindingsTitle { get; set; } = "Findings";
    public string SummaryTitle { get; set; } = "Summary";
    public bool ShowFindings { get; set; } = true;
    /// <summary>Draw the severity donut. Off for lists that are not findings.</summary>
    public bool ShowBreakdown { get; set; } = true;
    /// <summary>
    /// Severity counts for the donut when the findings table shows only part of the collection (a filter or a selection).
    /// Null: the donut counts the findings table itself.
    /// </summary>
    public Dictionary<string, int> BreakdownCounts { get; set; }
    /// <summary>Text after the findings count, e.g. "filtered to High".</summary>
    public string FindingsNote { get; set; } = "";
    /// <summary>Extra tables (recommendations, actions taken, or a plain list that is not findings).</summary>
    public List<PdfTable> Tables { get; } = new();
    /// <summary>Title of the section that holds Tables (default: "Remediation and response" / "Listed data").</summary>
    public string TablesTitle { get; set; } = "";
    /// <summary>Big title on the cover page (default "FORENSIC CASE REPORT").</summary>
    public string CoverTitle { get; set; } = "";
    /// <summary>Plain-text sub-sections printed in the case summary (title, paragraphs separated by blank lines).</summary>
    public List<KeyValuePair<string, string>> TextSections { get; } = new();

    // ---- forensic case report
    public PdfCaseInfo Case { get; set; } = new();
    /// <summary>Host name for the page header ("Case 123 | HOST").</summary>
    public string Host { get; set; } = "";
    /// <summary>Rows the examiner bookmarked (selected) before exporting.</summary>
    public List<PdfFinding> Bookmarks { get; } = new();
    /// <summary>Evidence files: name, size, SHA-256.</summary>
    public List<string[]> EvidenceFiles { get; } = new();
    /// <summary>SHA-256 of the collection's SHA256_Manifest.csv, when there is one.</summary>
    public string ManifestSha256 { get; set; } = "";
}

/// <summary>A generic table: relative column widths; one column can be drawn as a severity/priority badge.</summary>
public sealed class PdfTable
{
    public string Title { get; set; } = "";
    public string Note { get; set; } = "";
    public string[] Headers { get; set; } = Array.Empty<string>();
    public float[] Widths { get; set; } = Array.Empty<float>();
    public int BadgeColumn { get; set; } = -1;
    /// <summary>Columns printed in a monospaced font (hashes, paths).</summary>
    public int[] MonoColumns { get; set; } = Array.Empty<int>();
    public List<string[]> Rows { get; } = new();
}

public static class PdfReport
{
    const float W = 595.28f, H = 841.89f, M = 40f;
    static readonly string[] Order = { "Critical", "High", "Medium", "Low", "Info" };

    static readonly (float r, float g, float b) Ink = (0.11f, 0.13f, 0.18f), Muted = (0.42f, 0.46f, 0.53f), Rule = (0.85f, 0.87f, 0.91f),
        Accent = (0.03f, 0.57f, 0.70f), Purple = (0.49f, 0.23f, 0.93f), Night = (0.043f, 0.063f, 0.125f), Shade = (0.95f, 0.96f, 0.98f),
        White = (1f, 1f, 1f);

    public static (float r, float g, float b) SevColor(string s) => (s ?? "").ToLowerInvariant() switch
    {
        "critical" => (0.86f, 0.15f, 0.15f),
        "high" => (0.92f, 0.45f, 0.10f),
        "medium" => (0.85f, 0.65f, 0.05f),
        "low" => (0.23f, 0.51f, 0.96f),
        "info" => (0.55f, 0.58f, 0.64f),
        _ => (0.06f, 0.65f, 0.47f),
    };

    static string Or(string v, string fallback) => string.IsNullOrWhiteSpace(v) ? fallback : v.Trim();

    static (float, float, float) VerdictColor(string verdict)
    {
        string w = (verdict ?? "").Split(' ')[0];
        return SevColor(w.Equals("NONE", StringComparison.OrdinalIgnoreCase) || w.Equals("CLEAN", StringComparison.OrdinalIgnoreCase) ? "clean" : w);
    }

    /// <summary>
    /// Forensic case report: cover page, contents, case summary, evidence and host details, findings by severity,
    /// detailed findings, remediation and response, bookmarks, evidence files with hashes, examiner notes and sign-off.
    /// </summary>
    public static byte[] Build(PdfReportData d)
    {
        var doc = new Doc();
        var cs = d.Case ?? new PdfCaseInfo();
        string tool = Or(cs.ToolVersion, "EFD 3.6.0");
        string reportDate = Or(cs.ReportDate, DateTime.Now.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture));
        string caseNo = Or(cs.CaseNumber, "not set");
        string host = Or(d.Host, d.Facts.FirstOrDefault(f => f.Key is "Host" or "Endpoint").Value ?? "");
        var logo = d.LogoPng != null ? Downscale(TryImage(d.LogoPng), 700) : null;
        var logoDark = d.LogoDarkPng != null ? Downscale(TryImage(d.LogoDarkPng), 900) : null;
        int logoObj = logo != null ? doc.AddImage(logo) : 0;
        int logoDarkObj = logoDark != null ? doc.AddImage(logoDark) : logoObj;
        logoDark ??= logo;

        var counts = d.BreakdownCounts != null
            ? Order.ToDictionary(s => s, s => d.BreakdownCounts.TryGetValue(s, out var n) ? n : 0)
            : Order.ToDictionary(s => s, s => d.Findings.Count(f => NormSev(f.Severity) == s));
        int total = counts.Values.Sum();

        // ------------------------------------------------------------ body pages (cover and contents are added at the end)
        var body = new List<Page>();
        var toc = new List<(string title, int page, int level)>();
        Page pg = null;
        float y = 0;
        const float Bottom = M + 30;

        void Header(Page p)
        {
            if (logoObj != 0) { float lh = 24, lw = lh * logo.Width / logo.Height; p.Image(logoObj, M, H - M - lh + 4, lw, lh); }
            else p.Text(M, H - M - 14, "EFD", 16, Font.Bold, Accent);
            p.TextRight(W - M, H - M - 6, Trunc($"Case {caseNo}" + (host.Length > 0 ? "  |  " + host : ""), 70, 9, Font.Bold), 9, Font.Bold, Ink);
            p.TextRight(W - M, H - M - 18, Trunc(d.Title, 80, 8, Font.Regular), 8, Font.Regular, Muted);
            p.Rect(M, H - M - 28, (W - 2 * M) * 0.6f, 1.6f, Accent);
            p.Rect(M + (W - 2 * M) * 0.6f, H - M - 28, (W - 2 * M) * 0.4f, 1.6f, Purple);
        }
        void NewPage()
        {
            pg = new Page();
            body.Add(pg);
            Header(pg);
            y = H - M - 52;
        }
        void Need(float h) { if (y - h < Bottom) NewPage(); }
        void Section(string title, bool newPage = false)
        {
            if (newPage || y - 90 < Bottom) NewPage();
            toc.Add((title, body.Count - 1, 1));
            pg.Rect(M, y - 4, 4, 18, Accent);
            pg.Text(M + 12, y, title, 14, Font.Bold, Ink);
            y -= 26;
        }
        void Sub(string title, (float, float, float) color)
        {
            Need(60);
            toc.Add((title, body.Count - 1, 2));
            pg.Text(M, y, title, 11.5f, Font.Bold, color);
            y -= 6;
            pg.Rect(M, y, W - 2 * M, 0.8f, color);
            y -= 16;
        }
        void Para(string text, float size = 9.5f, Font f = Font.Regular, (float, float, float)? color = null)
        {
            foreach (var l in Wrap(text, W - 2 * M, size, f)) { Need(size + 4); pg.Text(M, y, l, size, f, color ?? Ink); y -= size + 3.5f; }
        }
        void Badge(Page p, float x, float yy, string text, (float, float, float) c, float size = 7.5f)
        {
            p.Rect(x, yy - 3, TextWidth(text, size, Font.Bold) + 8, size + 3.5f, c);
            p.Text(x + 4, yy, text, size, Font.Bold, White);
        }
        void KeyValues(IEnumerable<KeyValuePair<string, string>> kv, float labelW = 130)
        {
            foreach (var f in kv.Where(k => !string.IsNullOrWhiteSpace(k.Value)))
            {
                bool mono = f.Key.Contains("SHA-256") || f.Key.Contains("folder", StringComparison.OrdinalIgnoreCase) || f.Key == "Collection";
                var font = mono ? Font.Mono : Font.Regular;
                float size = mono ? 8f : 9.5f;
                var lines = Wrap(f.Value, W - 2 * M - labelW - 8, size, font).Take(8).ToList();
                float h = lines.Count * 12 + 6;
                Need(h + 2);
                pg.Rect(M, y - h + 9, W - 2 * M, h, Shade);
                pg.Text(M + 6, y, f.Key, 9, Font.Bold, Muted);
                float yy = y;
                foreach (var l in lines) { pg.Text(M + labelW, yy, l, size, font, Ink); yy -= 12; }
                y -= h + 2;
            }
        }
        void Table(PdfTable tb)
        {
            int n = tb.Headers.Length;
            if (n == 0) return;
            float sum = tb.Widths.Length == n ? tb.Widths.Sum() : n;
            float[] tw = Enumerable.Range(0, n).Select(i => (W - 2 * M) * (tb.Widths.Length == n ? tb.Widths[i] : 1) / sum).ToArray();
            void THead()
            {
                pg.Rect(M, y - 5, W - 2 * M, 16, Night);
                float x = M + 4;
                for (int i = 0; i < n; i++) { pg.Text(x, y, Trunc(tb.Headers[i], Math.Max(4, (int)((tw[i] - 6) / 5f)), 8.5f, Font.Bold), 8.5f, Font.Bold, White); x += tw[i]; }
                y -= 18;
            }
            Need(60);
            if (!string.IsNullOrWhiteSpace(tb.Title)) { pg.Text(M, y, $"{tb.Title} ({tb.Rows.Count})", 11, Font.Bold, Ink); y -= 15; }
            if (!string.IsNullOrWhiteSpace(tb.Note))
            {
                foreach (var l in Wrap(tb.Note, W - 2 * M, 8.5f, Font.Regular).Take(6)) { Need(11); pg.Text(M, y, l, 8.5f, Font.Regular, Muted); y -= 11; }
                y -= 4;
            }
            if (tb.Rows.Count == 0) { pg.Text(M, y, "None.", 9.5f, Font.Regular, Muted); y -= 20; return; }
            THead();
            int k = 0;
            foreach (var row in tb.Rows)
            {
                var cells = Enumerable.Range(0, n).Select(i => i == tb.BadgeColumn ? new List<string> { i < row.Length ? row[i] ?? "" : "" }
                    : Wrap(i < row.Length ? row[i] ?? "" : "", tw[i] - 8, tb.MonoColumns.Contains(i) ? 7f : 8f, tb.MonoColumns.Contains(i) ? Font.Mono : Font.Regular).Take(10).ToList()).ToList();
                float rowH = cells.Max(c => Math.Max(1, c.Count)) * 10f + 7;
                if (y - rowH < Bottom) { NewPage(); THead(); }
                if (k++ % 2 == 1) pg.Rect(M, y - rowH + 9, W - 2 * M, rowH, Shade);
                float x = M + 4, top = y;
                for (int i = 0; i < n; i++)
                {
                    if (i == tb.BadgeColumn) { if (cells[i][0].Length > 0) Badge(pg, x, top, cells[i][0], SevColor(cells[i][0])); }
                    else
                    {
                        bool mono = tb.MonoColumns.Contains(i);
                        float yy = top; foreach (var l in cells[i]) { pg.Text(x, yy, l, mono ? 7f : 8f, mono ? Font.Mono : Font.Regular, Ink); yy -= 10f; }
                    }
                    x += tw[i];
                }
                y -= rowH;
                pg.Rect(M, y + 4, W - 2 * M, 0.5f, Rule);
            }
            y -= 14;
        }

        NewPage();

        // ---- 1. Case summary
        Section("1. Case summary");
        if (!string.IsNullOrWhiteSpace(d.Verdict))
        {
            pg.Text(M, y, "Verdict", 9.5f, Font.Bold, Muted);
            Badge(pg, M + 60, y, d.Verdict, VerdictColor(d.Verdict), 9.5f);
            y -= 22;
        }
        string sevText = string.Join(", ", Order.Where(s => counts[s] > 0).Select(s => $"{counts[s]} {s}"));
        string caseName = string.IsNullOrWhiteSpace(cs.CaseName) ? "" : " (" + cs.CaseName.Trim() + ")";
        Para(d.ShowBreakdown
            ? $"This report documents the EFD examination of {Or(host, "the endpoint")} for case {caseNo}{caseName}. " +
              (total == 0 ? "No findings were recorded." : $"{total} finding(s) were recorded: {sevText}.") +
              " Each detailed finding lists its evidence, location, MITRE ATT&CK technique, remediation status and the recommended action."
            : $"This report lists data collected by EFD from {Or(host, "the endpoint")} for case {caseNo}{caseName}. The list is not a set of findings, so it has no severity breakdown.");
        y -= 4;
        if (!string.IsNullOrWhiteSpace(d.Subtitle)) { Para(d.Subtitle, 8.5f, Font.Regular, Muted); y -= 4; }
        if (!string.IsNullOrWhiteSpace(d.Summary))
        {
            Need(40);
            pg.Text(M, y, d.SummaryTitle, 10.5f, Font.Bold, Ink); y -= 14;
            var lines = d.Summary.Replace("\r", "").Split('\n')
                .SelectMany(l => l.Length == 0 ? new List<string> { "" } : Wrap(l, W - 2 * M - 16, 7.5f, Font.Mono)).Take(120).ToList();
            foreach (var l in lines) { Need(10); pg.Rect(M, y - 3, W - 2 * M, 10, Shade); pg.Text(M + 8, y, l, 7.5f, Font.Mono, Ink); y -= 10; }
            y -= 10;
        }
        foreach (var ts in d.TextSections)
        {
            Need(40);
            pg.Text(M, y, ts.Key, 10.5f, Font.Bold, Ink); y -= 14;
            foreach (var para in (ts.Value ?? "").Replace("\r", "").Split("\n\n"))
                if (para.Trim().Length > 0) { foreach (var line in para.Trim().Split('\n')) Para(line); y -= 4; }
            y -= 6;
        }

        // ---- 2. Evidence and host information
        Section("2. Evidence and host information");
        var facts = d.Facts.ToList();
        if (!string.IsNullOrWhiteSpace(d.ManifestSha256)) facts.Add(new("Manifest SHA-256", d.ManifestSha256));
        KeyValues(facts);
        y -= 8;

        int sec = 3;
        // ---- 3. Findings summary by severity
        if (d.ShowBreakdown)
        {
            Section($"{sec++}. Findings summary by severity");
            Need(150);
            float cx = M + 62, cy = y - 62, ro = 56, ri = 34;
            if (total == 0) pg.Donut(cx, cy, ro, ri, 0, 360, (0.80f, 0.93f, 0.88f));
            else
            {
                float a = 90;
                foreach (var s in Order)
                {
                    if (counts[s] == 0) continue;
                    float sweep = 360f * counts[s] / total;
                    pg.Donut(cx, cy, ro, ri, a - sweep, a, SevColor(s));
                    a -= sweep;
                }
            }
            pg.TextCenter(cx, cy - 2, total.ToString(CultureInfo.InvariantCulture), 16, Font.Bold, Ink);
            pg.TextCenter(cx, cy - 13, "findings", 7.5f, Font.Regular, Muted);
            float lx = M + 160, ly = y - 6;
            pg.Rect(lx, ly - 5, 240, 16, Night);
            pg.Text(lx + 6, ly, "Severity", 8.5f, Font.Bold, White);
            pg.TextRight(lx + 170, ly, "Count", 8.5f, Font.Bold, White);
            pg.TextRight(lx + 232, ly, "Share", 8.5f, Font.Bold, White);
            ly -= 18;
            foreach (var s in Order)
            {
                pg.Rect(lx + 6, ly - 1, 9, 9, SevColor(s));
                pg.Text(lx + 21, ly, s, 9.5f, Font.Regular, Ink);
                pg.TextRight(lx + 170, ly, counts[s].ToString(CultureInfo.InvariantCulture), 9.5f, Font.Bold, Ink);
                string pct = total == 0 ? "0%" : Math.Round(100.0 * counts[s] / total).ToString(CultureInfo.InvariantCulture) + "%";
                pg.TextRight(lx + 232, ly, pct, 9, Font.Regular, Muted);
                pg.Rect(lx, ly - 5, 240, 0.5f, Rule);
                ly -= 17;
            }
            pg.Text(lx + 21, ly, "Total", 9.5f, Font.Bold, Ink);
            pg.TextRight(lx + 170, ly, total.ToString(CultureInfo.InvariantCulture), 9.5f, Font.Bold, Ink);
            y -= 150;
            if (d.BreakdownCounts != null && d.Findings.Count != total)
            { Para($"The counts cover every finding in the collection. The detailed findings show {d.Findings.Count} of them{(string.IsNullOrWhiteSpace(d.FindingsNote) ? "" : " (" + d.FindingsNote + ")")}.", 8.5f, Font.Regular, Muted); y -= 6; }
            var cats = d.Findings.GroupBy(f => Or(f.Category, "Other"))
                .Select(g => (name: g.Key, count: g.Count(), worst: g.Min(f => Array.IndexOf(Order, NormSev(f.Severity)))))
                .OrderBy(g => g.worst).ThenByDescending(g => g.count).Take(12).ToList();
            if (cats.Count > 0)
            {
                var ct = new PdfTable { Title = "Findings by category", Headers = new[] { "Highest", "Category", "Count" }, Widths = new[] { 1.3f, 6f, 1f }, BadgeColumn = 0 };
                foreach (var c in cats) ct.Rows.Add(new[] { Order[Math.Max(0, c.worst)], c.name, c.count.ToString(CultureInfo.InvariantCulture) });
                Table(ct);
            }
        }

        // ---- detailed findings, grouped by severity
        if (d.ShowFindings)
        {
            int me = sec++;
            Section($"{me}. Detailed findings", newPage: true);
            if (d.Findings.Count == 0) Para("No findings.", 9.5f, Font.Regular, Muted);
            int no = 0, group = 0;
            const int MaxDetailed = 1500;
            foreach (var s in Order)
            {
                var list = d.Findings.Where(f => NormSev(f.Severity) == s).ToList();
                if (list.Count == 0 || no >= MaxDetailed) continue;
                Sub($"{me}.{++group} {s} ({list.Count})", SevColor(s));
                foreach (var f in list)
                {
                    if (++no > MaxDetailed) break;
                    float vw = W - 2 * M - 130;
                    var rows = new List<(string label, List<string> lines, Font font)>();
                    void R(string label, string v, Font font = Font.Regular, int max = 6) { if (!string.IsNullOrWhiteSpace(v)) rows.Add((label, Wrap(v, vw, font == Font.Mono ? 7.5f : 8.5f, font).Take(max).ToList(), font)); }
                    R(d.SourceHeader, f.Source); R("Category", f.Category); R("MITRE ATT&CK", f.Technique); R("OWASP Top 10", f.Owasp); R("Evidence", f.Evidence, Font.Regular, 8);
                    R("Path", f.Path, Font.Mono, 4); R("Remediation", f.Remediation); R("Recommended action", f.Action, Font.Regular, 8);
                    var title = Wrap(f.Indicator, W - 2 * M - 100, 9.5f, Font.Bold).Take(4).ToList();
                    float h = title.Count * 12 + 4 + rows.Sum(r => r.lines.Count * 10.5f + 2) + 6;
                    Need(Math.Min(h + 6, H - 2 * M - 120));
                    pg.Rect(M, y - Math.Min(h, y - Bottom) + 10, 3, Math.Min(h, y - Bottom), SevColor(s));
                    pg.Text(M + 10, y, "#" + no, 8, Font.Bold, Muted);
                    Badge(pg, M + 42, y, s, SevColor(s));
                    float yy = y;
                    foreach (var l in title) { pg.Text(M + 100, yy, l, 9.5f, Font.Bold, Ink); yy -= 12; }
                    yy -= 4;
                    foreach (var r in rows)
                    {
                        if (yy - 10 < Bottom) { NewPage(); yy = y; }
                        pg.Text(M + 10, yy, r.label, 8, Font.Bold, Muted);
                        foreach (var l in r.lines) { pg.Text(M + 130, yy, l, r.font == Font.Mono ? 7.5f : 8.5f, r.font, Ink); yy -= 10.5f; }
                        yy -= 2;
                    }
                    y = yy - 4;
                    pg.Rect(M, y + 4, W - 2 * M, 0.5f, Rule);
                    y -= 8;
                }
            }
            if (no > MaxDetailed) Para($"Only the first {MaxDetailed} findings are detailed. Export Excel or CSV for the full list.", 8.5f, Font.Regular, Muted);
        }

        // ---- remediation and response / listed data
        if (d.Tables.Count > 0)
        {
            Section($"{sec++}. " + (!string.IsNullOrWhiteSpace(d.TablesTitle) ? d.TablesTitle : d.ShowFindings ? "Remediation and response" : "Listed data"));
            foreach (var tb in d.Tables) Table(tb);
        }

        // ---- bookmarks
        Section($"{sec++}. Bookmarks");
        if (d.Bookmarks.Count == 0) Para("No rows were bookmarked. Select rows in the list before exporting to bookmark them in the report.", 9, Font.Regular, Muted);
        else
        {
            Para($"{d.Bookmarks.Count} row(s) selected by the examiner.", 8.5f, Font.Regular, Muted);
            y -= 4;
            var bt = new PdfTable { Headers = new[] { "Severity", "Category", "Indicator / path", "MITRE ATT&CK" }, Widths = new[] { 1f, 1.6f, 5f, 2f }, BadgeColumn = 0 };
            foreach (var b in d.Bookmarks.Take(1000))
                bt.Rows.Add(new[] { string.IsNullOrWhiteSpace(b.Severity) ? "" : NormSev(b.Severity), b.Category, b.Indicator + (string.IsNullOrWhiteSpace(b.Path) ? "" : "  |  " + b.Path), b.Technique });
            Table(bt);
        }
        y -= 6;

        // ---- evidence files
        Section($"{sec++}. Evidence files and hashes");
        if (d.EvidenceFiles.Count == 0) Para("No evidence file list was supplied with this report.", 9, Font.Regular, Muted);
        else
        {
            Para("The SHA-256 values let anyone check that the collected files have not changed since collection.", 8.5f, Font.Regular, Muted);
            y -= 4;
            var et = new PdfTable { Headers = new[] { "File", "Size", "SHA-256" }, Widths = new[] { 3.2f, 1f, 5.4f }, MonoColumns = new[] { 2 } };
            foreach (var f in d.EvidenceFiles.Take(2000)) et.Rows.Add(f);
            Table(et);
        }

        // ---- examiner notes and sign-off
        Section($"{sec++}. Examiner notes and sign-off");
        Para(Or(cs.Notes, "No examiner notes."), 9.5f, Font.Regular, string.IsNullOrWhiteSpace(cs.Notes) ? Muted : Ink);
        y -= 30;
        Need(150);
        void SignRow(string role, string name)
        {
            float colW = (W - 2 * M - 20) / 3;
            string[] labels = { role, "Signature", "Date" };
            for (int i = 0; i < 3; i++)
            {
                float x = M + i * (colW + 10);
                if (i == 0 && !string.IsNullOrWhiteSpace(name)) pg.Text(x, y + 5, Trunc(name, 40, 9.5f, Font.Regular), 9.5f, Font.Regular, Ink);
                pg.Rect(x, y, colW, 0.8f, Ink);
                pg.Text(x, y - 11, labels[i], 8, Font.Regular, Muted);
            }
            y -= 52;
        }
        SignRow("Examiner", cs.Examiner);
        SignRow("Reviewed by", "");
        Para($"Prepared with {tool}" + (string.IsNullOrWhiteSpace(cs.Organization) ? "" : " for " + cs.Organization.Trim()) + $" on {reportDate}.", 8, Font.Regular, Muted);

        // ------------------------------------------------------------ cover
        var cover = new Page();
        const float panelH = 360;
        cover.Rect(0, H - panelH, W, panelH, Night);
        cover.Rect(0, H - panelH, W * 0.6f, 3, Accent);
        cover.Rect(W * 0.6f, H - panelH, W * 0.4f, 3, Purple);
        if (logoDarkObj != 0)
        {
            float lw = 380, lh = lw * logoDark.Height / logoDark.Width;
            cover.Image(logoDarkObj, (W - lw) / 2, H - 64 - lh, lw, lh);
        }
        else cover.TextCenter(W / 2, H - 150, "EFD", 48, Font.Bold, White);
        cover.TextCenter(W / 2, H - 252, string.IsNullOrWhiteSpace(d.CoverTitle) ? "FORENSIC CASE REPORT" : d.CoverTitle, 24, Font.Bold, White);
        int ti = 0;
        foreach (var l in Wrap(d.Title, W - 140, 11, Font.Regular).Take(2))
            cover.TextCenter(W / 2, H - 276 - 14 * ti++, l, 11, Font.Regular, (0.79f, 0.77f, 0.84f));
        if (!string.IsNullOrWhiteSpace(d.Verdict))
        {
            string vt = "Verdict: " + d.Verdict;
            float vw = TextWidth(vt, 10, Font.Bold) + 16;
            cover.Rect((W - vw) / 2, H - 326, vw, 17, VerdictColor(d.Verdict));
            cover.TextCenter(W / 2, H - 321, vt, 10, Font.Bold, White);
        }
        var caseRows = new List<(string, string)>
        {
            ("Case number", caseNo), ("Case name", Or(cs.CaseName, "-")), ("Examiner", Or(cs.Examiner, "-")), ("Organization", Or(cs.Organization, "-")),
            ("Host", Or(host, "-")), ("Report date", reportDate), ("Tool version", tool),
        };
        float cyy = H - panelH - 46;
        cover.Text(M + 20, cyy, "CASE DETAILS", 10, Font.Bold, Accent);
        cyy -= 22;
        foreach (var (k, v) in caseRows)
        {
            cover.Rect(M + 20, cyy - 7, W - 2 * M - 40, 22, Shade);
            cover.Text(M + 32, cyy, k, 9.5f, Font.Bold, Muted);
            cover.Text(M + 170, cyy, Trunc(v, 64, 10.5f, Font.Regular), 10.5f, Font.Regular, Ink);
            cyy -= 25;
        }
        cover.Rect(M + 20, M + 20, W - 2 * M - 40, 50, (0.99f, 0.95f, 0.95f));
        cover.Rect(M + 20, M + 20, 3, 50, SevColor("critical"));
        cover.Text(M + 34, M + 54, "CONFIDENTIAL", 10, Font.Bold, SevColor("critical"));
        int ci = 0;
        foreach (var l in Wrap("This report contains incident response evidence. Keep it with the case file and share it only with people involved in the investigation.", W - 2 * M - 70, 8.5f, Font.Regular).Take(2))
            cover.Text(M + 34, M + 40 - 11 * ci++, l, 8.5f, Font.Regular, Ink);

        // ------------------------------------------------------------ contents
        var contents = new Page();
        Header(contents);
        float ty = H - M - 60;
        contents.Rect(M, ty - 4, 4, 18, Accent);
        contents.Text(M + 12, ty, "Contents", 14, Font.Bold, Ink);
        ty -= 32;
        foreach (var (title, page, level) in toc)
        {
            if (ty < Bottom + 10) break;
            float x = M + (level == 2 ? 18 : 0);
            float size = level == 1 ? 10.5f : 9.5f;
            var font = level == 1 ? Font.Bold : Font.Regular;
            string num = (page + 3).ToString(CultureInfo.InvariantCulture);
            contents.Text(x, ty, title, size, font, level == 1 ? Ink : Muted);
            float from = x + TextWidth(title, size, font) + 6, to = W - M - TextWidth(num, size, font) - 6;
            if (to > from) contents.Text(from, ty, new string('.', (int)((to - from) / TextWidth(".", size, Font.Regular))), size, Font.Regular, Rule);
            contents.TextRight(W - M, ty, num, size, font, Ink);
            ty -= level == 1 ? 20 : 15;
        }

        // ------------------------------------------------------------ assemble, footers, outline
        var pages = new List<Page> { cover, contents };
        pages.AddRange(body);
        string foot = $"{tool}  |  {Or(d.Footer, "CONFIDENTIAL")}";
        for (int i = 0; i < pages.Count; i++)
        {
            if (i == 0) { pages[i].TextRight(W - M, M - 4, $"Page 1 of {pages.Count}", 7.5f, Font.Regular, Muted); continue; }
            pages[i].Rect(M, M + 8, W - 2 * M, 0.5f, Rule);
            pages[i].Text(M, M - 4, Trunc(foot, 110, 7.5f, Font.Regular), 7.5f, Font.Regular, Muted);
            pages[i].TextRight(W - M, M - 4, $"Page {i + 1} of {pages.Count}", 7.5f, Font.Regular, Muted);
        }
        var outline = new List<(string, int)> { ("Cover", 0), ("Contents", 1) };
        outline.AddRange(toc.Where(t => t.level == 1).Select(t => (t.title, t.page + 2)));
        return doc.Write(pages, d.Title, outline);
    }

    // Box-filter downscale so a 1600 px logo does not bloat every PDF.
    static Img Downscale(Img src, int maxW)
    {
        if (src == null || src.Width <= maxW) return src;
        int w = maxW, h = Math.Max(1, (int)Math.Round((double)src.Height * maxW / src.Width));
        var o = new Img { Width = w, Height = h, Rgb = new byte[w * h * 3], Alpha = src.Alpha != null ? new byte[w * h] : null };
        double sx = (double)src.Width / w, sy = (double)src.Height / h;
        for (int y = 0; y < h; y++)
        {
            int y0 = (int)(y * sy), y1 = Math.Max(y0 + 1, (int)((y + 1) * sy));
            for (int x = 0; x < w; x++)
            {
                int x0 = (int)(x * sx), x1 = Math.Max(x0 + 1, (int)((x + 1) * sx));
                double r = 0, g = 0, b = 0, a = 0, n = 0;
                for (int yy = y0; yy < y1 && yy < src.Height; yy++)
                    for (int xx = x0; xx < x1 && xx < src.Width; xx++)
                    {
                        int i = yy * src.Width + xx;
                        double al = src.Alpha != null ? src.Alpha[i] / 255.0 : 1;
                        r += src.Rgb[i * 3] * al; g += src.Rgb[i * 3 + 1] * al; b += src.Rgb[i * 3 + 2] * al; a += al; n++;
                    }
                int j = y * w + x;
                double div = a > 0 ? a : 1;
                o.Rgb[j * 3] = (byte)Math.Clamp(r / div, 0, 255); o.Rgb[j * 3 + 1] = (byte)Math.Clamp(g / div, 0, 255); o.Rgb[j * 3 + 2] = (byte)Math.Clamp(b / div, 0, 255);
                if (o.Alpha != null) o.Alpha[j] = (byte)Math.Clamp(a / Math.Max(1, n) * 255, 0, 255);
            }
        }
        return o;
    }

    // ------------------------------------------------------------------ text metrics

    public enum Font { Regular, Bold, Mono }

    static readonly short[] Helv = {
        278,278,355,556,556,889,667,191,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,278,278,584,584,584,556,
        1015,667,667,722,722,667,611,778,722,278,500,667,556,833,722,778,667,778,722,667,611,722,667,944,667,667,611,278,278,278,469,556,
        333,556,556,500,556,556,278,556,556,222,222,500,222,833,556,556,556,556,333,500,278,556,500,722,500,500,500,334,260,334,584 };
    static readonly short[] HelvB = {
        278,333,474,556,556,889,722,238,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,333,333,584,584,584,611,
        975,722,722,722,722,667,611,778,722,278,556,722,611,833,722,778,667,778,722,667,611,722,667,944,667,667,611,333,278,333,584,556,
        333,556,611,556,611,556,333,611,611,278,278,556,278,889,611,611,611,611,389,556,333,611,556,778,556,556,500,389,280,389,584 };

    static float CharW(char c, Font f)
    {
        if (f == Font.Mono) return 600;
        var t = f == Font.Bold ? HelvB : Helv;
        return c >= 32 && c <= 126 ? t[c - 32] : 556;
    }

    static string NormSev(string s) => Order.FirstOrDefault(o => o.Equals((s ?? "").Trim(), StringComparison.OrdinalIgnoreCase)) ?? "Info";

    public static float TextWidth(string s, float size, Font f) => (s ?? "").Sum(c => CharW(c, f)) * size / 1000f;

    static string Trunc(string s, int max, float size, Font f) => s == null ? "" : s.Length <= max ? s : s[..(max - 3)] + "...";

    public static List<string> Wrap(string text, float width, float size, Font f)
    {
        var lines = new List<string>();
        text = (text ?? "").Replace("\r", " ").Replace("\n", " ").Replace("\t", " ");
        var line = new StringBuilder();
        float lw = 0, space = CharW(' ', f) * size / 1000f;
        foreach (var word in text.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            float ww = TextWidth(word, size, f);
            if (line.Length > 0 && lw + space + ww <= width) { line.Append(' ').Append(word); lw += space + ww; continue; }
            if (line.Length > 0) { lines.Add(line.ToString()); line.Clear(); lw = 0; }
            if (ww <= width) { line.Append(word); lw = ww; continue; }
            // A token longer than the column (paths, hashes): break it by characters.
            foreach (char c in word)
            {
                float cwid = CharW(c, f) * size / 1000f;
                if (lw + cwid > width && line.Length > 0) { lines.Add(line.ToString()); line.Clear(); lw = 0; }
                line.Append(c); lw += cwid;
            }
        }
        if (line.Length > 0 || lines.Count == 0) lines.Add(line.ToString());
        return lines;
    }

    // ------------------------------------------------------------------ page content

    sealed class Page
    {
        public readonly StringBuilder S = new();
        public readonly HashSet<int> Images = new();
        static string N(float v) => v.ToString("0.###", CultureInfo.InvariantCulture);
        static string Col((float r, float g, float b) c) => $"{N(c.r)} {N(c.g)} {N(c.b)}";

        public void Text(float x, float y, string s, float size, Font f, (float r, float g, float b) c)
        {
            string fn = f == Font.Bold ? "F2" : f == Font.Mono ? "F3" : "F1";
            S.Append("BT ").Append(Col(c)).Append(" rg /").Append(fn).Append(' ').Append(N(size)).Append(" Tf ")
             .Append(N(x)).Append(' ').Append(N(y)).Append(" Td ").Append(Lit(s)).Append(" Tj ET\n");
        }
        public void TextRight(float x, float y, string s, float size, Font f, (float, float, float) c) => Text(x - TextWidth(s, size, f), y, s, size, f, c);
        public void TextCenter(float x, float y, string s, float size, Font f, (float, float, float) c) => Text(x - TextWidth(s, size, f) / 2, y, s, size, f, c);

        public void Rect(float x, float y, float w, float h, (float r, float g, float b) c) =>
            S.Append(Col(c)).Append(" rg ").Append(N(x)).Append(' ').Append(N(y)).Append(' ').Append(N(w)).Append(' ').Append(N(h)).Append(" re f\n");

        public void Image(int obj, float x, float y, float w, float h)
        {
            Images.Add(obj);
            S.Append("q ").Append(N(w)).Append(" 0 0 ").Append(N(h)).Append(' ').Append(N(x)).Append(' ').Append(N(y)).Append(" cm /Im").Append(obj).Append(" Do Q\n");
        }

        // Ring segment from angle a0 to a1 (degrees, counter-clockwise from +x).
        public void Donut(float cx, float cy, float ro, float ri, float a0, float a1, (float r, float g, float b) c)
        {
            if (a1 - a0 >= 359.9f) { Donut(cx, cy, ro, ri, a0, a0 + 180, c); Donut(cx, cy, ro, ri, a0 + 180, a1, c); return; }
            S.Append(Col(c)).Append(" rg ");
            Point(cx + ro * Cos(a0), cy + ro * Sin(a0), "m");
            Arc(cx, cy, ro, a0, a1);
            Point(cx + ri * Cos(a1), cy + ri * Sin(a1), "l");
            Arc(cx, cy, ri, a1, a0);
            S.Append("h f\n");
        }

        void Point(float x, float y, string op) => S.Append(N(x)).Append(' ').Append(N(y)).Append(' ').Append(op).Append(' ');

        void Arc(float cx, float cy, float r, float from, float to)
        {
            int segs = Math.Max(1, (int)Math.Ceiling(Math.Abs(to - from) / 90f));
            float step = (to - from) / segs;
            for (int i = 0; i < segs; i++)
            {
                float a = from + i * step, b = a + step;
                float k = 4f / 3f * (float)Math.Tan(step * Math.PI / 720.0);
                float x0 = Cos(a), y0 = Sin(a), x3 = Cos(b), y3 = Sin(b);
                S.Append(N(cx + r * (x0 - k * y0))).Append(' ').Append(N(cy + r * (y0 + k * x0))).Append(' ')
                 .Append(N(cx + r * (x3 + k * y3))).Append(' ').Append(N(cy + r * (y3 - k * x3))).Append(' ')
                 .Append(N(cx + r * x3)).Append(' ').Append(N(cy + r * y3)).Append(" c ");
            }
        }

        static float Cos(float deg) => (float)Math.Cos(deg * Math.PI / 180);
        static float Sin(float deg) => (float)Math.Sin(deg * Math.PI / 180);

        static string Lit(string s)
        {
            var b = new StringBuilder("(");
            foreach (char ch in s ?? "")
            {
                char c = ch;
                if (c == '–' || c == '—') c = '-';
                else if (c == '‘' || c == '’') c = '\'';
                else if (c == '“' || c == '”') c = '"';
                if (c == '(' || c == ')' || c == '\\') b.Append('\\').Append(c);
                else if (c >= 32 && c <= 126) b.Append(c);
                else if (c >= 160 && c <= 255) b.Append('\\').Append(Convert.ToString(c, 8).PadLeft(3, '0'));
                else b.Append(c == '•' ? "\\225" : "?");
            }
            return b.Append(')').ToString();
        }
    }

    // ------------------------------------------------------------------ PNG decoding (8-bit RGB / RGBA / gray, non-interlaced)

    sealed class Img { public int Width, Height; public byte[] Rgb, Alpha; }

    static Img TryImage(byte[] png)
    {
        try { return DecodePng(png); } catch { return null; }
    }

    static Img DecodePng(byte[] png)
    {
        int pos = 8, w = 0, h = 0, bitDepth = 0, colorType = 0, interlace = 0;
        var idat = new MemoryStream();
        while (pos + 8 <= png.Length)
        {
            int len = (png[pos] << 24) | (png[pos + 1] << 16) | (png[pos + 2] << 8) | png[pos + 3];
            string type = Encoding.ASCII.GetString(png, pos + 4, 4);
            int data = pos + 8;
            if (type == "IHDR")
            {
                w = (png[data] << 24) | (png[data + 1] << 16) | (png[data + 2] << 8) | png[data + 3];
                h = (png[data + 4] << 24) | (png[data + 5] << 16) | (png[data + 6] << 8) | png[data + 7];
                bitDepth = png[data + 8]; colorType = png[data + 9]; interlace = png[data + 12];
            }
            else if (type == "IDAT") idat.Write(png, data, len);
            else if (type == "IEND") break;
            pos = data + len + 4;
        }
        if (bitDepth != 8 || interlace != 0) throw new NotSupportedException("PNG format");
        int ch = colorType switch { 6 => 4, 2 => 3, 0 => 1, 4 => 2, _ => throw new NotSupportedException("PNG color type") };
        idat.Position = 0;
        byte[] raw;
        using (var z = new ZLibStream(idat, CompressionMode.Decompress)) { var ms = new MemoryStream(); z.CopyTo(ms); raw = ms.ToArray(); }
        int stride = w * ch;
        var pix = new byte[h * stride];
        var prev = new byte[stride];
        for (int yy = 0, src = 0; yy < h; yy++)
        {
            int filter = raw[src++];
            var cur = new byte[stride];
            for (int i = 0; i < stride; i++)
            {
                int a = i >= ch ? cur[i - ch] : 0, b = prev[i], c = i >= ch ? prev[i - ch] : 0, x = raw[src + i];
                cur[i] = (byte)(filter switch
                {
                    1 => x + a,
                    2 => x + b,
                    3 => x + ((a + b) >> 1),
                    4 => x + Paeth(a, b, c),
                    _ => x
                });
            }
            src += stride;
            Buffer.BlockCopy(cur, 0, pix, yy * stride, stride);
            prev = cur;
        }
        var img = new Img { Width = w, Height = h, Rgb = new byte[w * h * 3] };
        if (ch == 4 || ch == 2) img.Alpha = new byte[w * h];
        for (int i = 0; i < w * h; i++)
        {
            if (ch >= 3) { img.Rgb[i * 3] = pix[i * ch]; img.Rgb[i * 3 + 1] = pix[i * ch + 1]; img.Rgb[i * 3 + 2] = pix[i * ch + 2]; }
            else { img.Rgb[i * 3] = img.Rgb[i * 3 + 1] = img.Rgb[i * 3 + 2] = pix[i * ch]; }
            if (img.Alpha != null) img.Alpha[i] = pix[i * ch + ch - 1];
        }
        return img;
    }

    static int Paeth(int a, int b, int c)
    {
        int p = a + b - c, pa = Math.Abs(p - a), pb = Math.Abs(p - b), pc = Math.Abs(p - c);
        return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
    }

    // ------------------------------------------------------------------ file structure

    sealed class Doc
    {
        readonly List<byte[]> _objs = new();   // index + 1 = object number

        int Add(byte[] body) { _objs.Add(body); return _objs.Count; }
        int Add(string body) => Add(Encoding.ASCII.GetBytes(body));

        static byte[] Deflate(byte[] data)
        {
            var ms = new MemoryStream();
            using (var z = new ZLibStream(ms, CompressionLevel.Optimal, true)) z.Write(data, 0, data.Length);
            return ms.ToArray();
        }

        int Stream(string dict, byte[] data)
        {
            var z = Deflate(data);
            var head = Encoding.ASCII.GetBytes($"<< {dict} /Filter /FlateDecode /Length {z.Length} >>\nstream\n");
            var tail = Encoding.ASCII.GetBytes("\nendstream");
            return Add(head.Concat(z).Concat(tail).ToArray());
        }

        public int AddImage(Img img)
        {
            string smask = "";
            if (img.Alpha != null)
            {
                int m = Stream($"/Type /XObject /Subtype /Image /Width {img.Width} /Height {img.Height} /ColorSpace /DeviceGray /BitsPerComponent 8", img.Alpha);
                smask = $" /SMask {m} 0 R";
            }
            return Stream($"/Type /XObject /Subtype /Image /Width {img.Width} /Height {img.Height} /ColorSpace /DeviceRGB /BitsPerComponent 8{smask}", img.Rgb);
        }

        public byte[] Write(List<Page> pages, string title, List<(string title, int page)> outline = null)
        {
            int f1 = Add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>");
            int f2 = Add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>");
            int f3 = Add("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>");
            int pagesObj = _objs.Count + 1 + pages.Count * 2; // reserved number for the /Pages node
            var kids = new List<int>();
            foreach (var p in pages)
            {
                int content = Stream("", Encoding.Latin1.GetBytes(p.S.ToString()));
                string xo = p.Images.Count == 0 ? "" : " /XObject << " + string.Join(" ", p.Images.Select(i => $"/Im{i} {i} 0 R")) + " >>";
                kids.Add(Add($"<< /Type /Page /Parent {pagesObj} 0 R /MediaBox [0 0 {W.ToString(CultureInfo.InvariantCulture)} {H.ToString(CultureInfo.InvariantCulture)}] " +
                             $"/Resources << /Font << /F1 {f1} 0 R /F2 {f2} 0 R /F3 {f3} 0 R >>{xo} >> /Contents {content} 0 R >>"));
            }
            int pagesNode = Add($"<< /Type /Pages /Kids [{string.Join(" ", kids.Select(k => k + " 0 R"))}] /Count {kids.Count} >>");
            if (pagesNode != pagesObj) throw new InvalidOperationException("PDF object numbering");
            // PDF bookmarks (outline) so the reader's sidebar jumps to each section.
            string outlines = "";
            if (outline != null && outline.Count > 0)
            {
                int first = _objs.Count + 1, root = first + outline.Count;
                for (int i = 0; i < outline.Count; i++)
                {
                    var (t, pi) = outline[i];
                    var sb = new StringBuilder("<< /Title (");
                    foreach (char c in t ?? "") sb.Append(c is >= ' ' and <= '~' && c != '(' && c != ')' && c != '\\' ? c : ' ');
                    sb.Append($") /Parent {root} 0 R /Dest [{kids[Math.Clamp(pi, 0, kids.Count - 1)]} 0 R /Fit]");
                    if (i > 0) sb.Append($" /Prev {first + i - 1} 0 R");
                    if (i < outline.Count - 1) sb.Append($" /Next {first + i + 1} 0 R");
                    Add(sb.Append(" >>").ToString());
                }
                Add($"<< /Type /Outlines /First {first} 0 R /Last {root - 1} 0 R /Count {outline.Count} >>");
                outlines = $" /Outlines {root} 0 R /PageMode /UseOutlines";
            }
            int catalog = Add($"<< /Type /Catalog /Pages {pagesNode} 0 R{outlines} >>");
            var info = new StringBuilder("<< /Title (");
            foreach (char c in title ?? "") info.Append(c is >= ' ' and <= '~' && c != '(' && c != ')' && c != '\\' ? c : ' ');
            info.Append(") /Producer (EFD - Endpoint Forensics & Detection) /CreationDate (D:").Append(DateTime.UtcNow.ToString("yyyyMMddHHmmss")).Append("Z) >>");
            int infoObj = Add(info.ToString());

            var outp = new MemoryStream();
            void Put(string s) { var b = Encoding.ASCII.GetBytes(s); outp.Write(b, 0, b.Length); }
            Put("%PDF-1.4\n");
            outp.Write(new byte[] { (byte)'%', 0xE2, 0xE3, 0xCF, 0xD3, (byte)'\n' });
            var offsets = new List<long>();
            for (int i = 0; i < _objs.Count; i++)
            {
                offsets.Add(outp.Position);
                Put($"{i + 1} 0 obj\n");
                outp.Write(_objs[i], 0, _objs[i].Length);
                Put("\nendobj\n");
            }
            long xref = outp.Position;
            Put($"xref\n0 {_objs.Count + 1}\n0000000000 65535 f \n");
            foreach (var o in offsets) Put(o.ToString("D10") + " 00000 n \n");
            Put($"trailer\n<< /Size {_objs.Count + 1} /Root {catalog} 0 R /Info {infoObj} 0 R >>\nstartxref\n{xref}\n%%EOF\n");
            return outp.ToArray();
        }
    }
}

using System.IO.Compression;
using System.Security;
using System.Text;

namespace EFD.Shared;

/// <summary>
/// Minimal Excel (.xlsx, Office Open XML) writer with no dependencies.
/// Each sheet has a bold, frozen header row with an auto-filter, sized columns,
/// and severity cells coloured like the EFD dashboards. All values are written as
/// text (inline strings), so nothing in a finding can be evaluated as a formula.
/// </summary>
public static class XlsxWriter
{
    public class Sheet
    {
        public string Name = "Sheet1";
        public List<string> Headers = new();
        public List<List<string>> Rows = new();
        public Sheet() { }
        public Sheet(string name, params string[] headers) { Name = name; Headers = headers.ToList(); }
        public void Add(params object[] values) => Rows.Add(values.Select(v => v?.ToString() ?? "").ToList());
    }

    // Style ids in styles.xml: 0 normal, 1 header, 2 wrap, 3..7 severity Critical/High/Medium/Low/Info
    static readonly string[] SevNames = { "critical", "high", "medium", "low", "info" };

    public static byte[] Build(IEnumerable<Sheet> sheets)
    {
        var list = sheets.ToList();
        if (list.Count == 0) list.Add(new Sheet("Empty", "No data"));
        // Excel sheet names: unique, <= 31 chars, none of : \ / ? * [ ]
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in list)
        {
            string n = new string((s.Name ?? "Sheet").Where(ch => ":\\/?*[]".IndexOf(ch) < 0).ToArray()).Trim();
            if (n.Length == 0) n = "Sheet";
            if (n.Length > 31) n = n[..31];
            string b = n; int i = 2;
            while (!used.Add(n)) { string suf = " (" + i++ + ")"; n = (b.Length + suf.Length > 31 ? b[..(31 - suf.Length)] : b) + suf; }
            s.Name = n;
        }

        var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, true))
        {
            void Put(string path, string xml)
            {
                var e = zip.CreateEntry(path, CompressionLevel.Optimal);
                using var w = new StreamWriter(e.Open(), new UTF8Encoding(false));
                w.Write(xml);
            }
            var ct = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">" +
                "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/>" +
                "<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>" +
                "<Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"/>" +
                "<Override PartName=\"/docProps/core.xml\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\"/>");
            for (int i = 1; i <= list.Count; i++)
                ct.Append($"<Override PartName=\"/xl/worksheets/sheet{i}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>");
            ct.Append("</Types>");
            Put("[Content_Types].xml", ct.ToString());
            Put("_rels/.rels", "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">" +
                "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/>" +
                "<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties\" Target=\"docProps/core.xml\"/></Relationships>");
            Put("docProps/core.xml", "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" " +
                "xmlns:dc=\"http://purl.org/dc/elements/1.1/\" xmlns:dcterms=\"http://purl.org/dc/terms/\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">" +
                "<dc:title>EFD report</dc:title><dc:creator>EFD - Endpoint Forensics &amp; Detection</dc:creator>" +
                $"<dcterms:created xsi:type=\"dcterms:W3CDTF\">{DateTime.UtcNow:yyyy-MM-ddTHH:mm:ssZ}</dcterms:created></cp:coreProperties>");

            var wb = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" " +
                "xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheets>");
            var rels = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">");
            var defined = new StringBuilder();
            for (int i = 1; i <= list.Count; i++)
            {
                wb.Append($"<sheet name=\"{Esc(list[i - 1].Name)}\" sheetId=\"{i}\" r:id=\"rId{i}\"/>");
                rels.Append($"<Relationship Id=\"rId{i}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{i}.xml\"/>");
                var s = list[i - 1];
                if (s.Headers.Count > 0)
                    defined.Append($"<definedName name=\"_xlnm._FilterDatabase\" localSheetId=\"{i - 1}\" hidden=\"1\">'{Esc(s.Name.Replace("'", "''"))}'!$A$1:${Col(s.Headers.Count - 1)}${Math.Max(1, s.Rows.Count + 1)}</definedName>");
            }
            wb.Append("</sheets>");
            if (defined.Length > 0) wb.Append("<definedNames>").Append(defined).Append("</definedNames>");
            wb.Append("</workbook>");
            rels.Append($"<Relationship Id=\"rId{list.Count + 1}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/></Relationships>");
            Put("xl/workbook.xml", wb.ToString());
            Put("xl/_rels/workbook.xml.rels", rels.ToString());
            Put("xl/styles.xml", Styles);
            for (int i = 1; i <= list.Count; i++) Put($"xl/worksheets/sheet{i}.xml", SheetXml(list[i - 1]));
        }
        return ms.ToArray();
    }

    static string SheetXml(Sheet s)
    {
        int cols = Math.Max(s.Headers.Count, s.Rows.Count == 0 ? 0 : s.Rows.Max(r => r.Count));
        int sevCol = s.Headers.FindIndex(h => h.Equals("Severity", StringComparison.OrdinalIgnoreCase) || h.Equals("Verdict", StringComparison.OrdinalIgnoreCase) || h.Equals("Priority", StringComparison.OrdinalIgnoreCase));
        var sb = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">");
        if (s.Headers.Count > 0)
            sb.Append("<sheetViews><sheetView workbookViewId=\"0\"><pane ySplit=\"1\" topLeftCell=\"A2\" activePane=\"bottomLeft\" state=\"frozen\"/></sheetView></sheetViews>");
        if (cols > 0)
        {
            sb.Append("<cols>");
            for (int c = 0; c < cols; c++)
            {
                int len = Math.Max(c < s.Headers.Count ? s.Headers[c].Length : 0, s.Rows.Take(500).Select(r => c < r.Count ? Math.Min(r[c].Length, 80) : 0).DefaultIfEmpty(0).Max());
                double w = Math.Clamp(len * 1.1 + 2, 8, 70);
                sb.Append($"<col min=\"{c + 1}\" max=\"{c + 1}\" width=\"{w:0.#}\" customWidth=\"1\"/>");
            }
            sb.Append("</cols>");
        }
        sb.Append("<sheetData>");
        int rowNo = 1;
        if (s.Headers.Count > 0) { sb.Append(RowXml(rowNo++, s.Headers, _ => 1)); }
        foreach (var r in s.Rows)
            sb.Append(RowXml(rowNo++, r, c =>
            {
                if (c == sevCol)
                {
                    int k = Array.IndexOf(SevNames, (r[c] ?? "").Trim().ToLowerInvariant());
                    if (k >= 0) return 3 + k;
                }
                return r[c].Length > 60 ? 2 : 0;
            }));
        sb.Append("</sheetData>");
        if (s.Headers.Count > 0) sb.Append($"<autoFilter ref=\"A1:{Col(s.Headers.Count - 1)}{Math.Max(1, s.Rows.Count + 1)}\"/>");
        sb.Append("<pageMargins left=\"0.5\" right=\"0.5\" top=\"0.6\" bottom=\"0.6\" header=\"0.3\" footer=\"0.3\"/></worksheet>");
        return sb.ToString();
    }

    static string RowXml(int rowNo, List<string> values, Func<int, int> style)
    {
        var sb = new StringBuilder($"<row r=\"{rowNo}\">");
        for (int c = 0; c < values.Count; c++)
        {
            string v = values[c] ?? "";
            if (v.Length > 32000) v = v[..32000];
            sb.Append($"<c r=\"{Col(c)}{rowNo}\" t=\"inlineStr\" s=\"{style(c)}\"><is><t xml:space=\"preserve\">{Esc(Clean(v))}</t></is></c>");
        }
        return sb.Append("</row>").ToString();
    }

    static string Col(int i) { string s = ""; i++; while (i > 0) { int m = (i - 1) % 26; s = (char)('A' + m) + s; i = (i - 1) / 26; } return s; }
    static string Esc(string s) => SecurityElement.Escape(s) ?? "";
    // Characters that are not allowed in XML 1.0.
    static string Clean(string s) => new string(s.Where(ch => ch == '\t' || ch == '\n' || ch == '\r' || (ch >= 0x20 && ch != 0xFFFE && ch != 0xFFFF)).ToArray());

    const string Styles = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">" +
        "<fonts count=\"3\"><font><sz val=\"10\"/><name val=\"Segoe UI\"/></font><font><b/><sz val=\"10\"/><color rgb=\"FFFFFFFF\"/><name val=\"Segoe UI\"/></font>" +
        "<font><b/><sz val=\"10\"/><color rgb=\"FFFFFFFF\"/><name val=\"Segoe UI\"/></font></fonts>" +
        "<fills count=\"8\"><fill><patternFill patternType=\"none\"/></fill><fill><patternFill patternType=\"gray125\"/></fill>" +
        "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FF4C3F78\"/></patternFill></fill>" +   // header: purple gray
        "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FFDC2626\"/></patternFill></fill>" +   // critical
        "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FFEA580C\"/></patternFill></fill>" +   // high
        "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FFCA8A04\"/></patternFill></fill>" +   // medium
        "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FF2563EB\"/></patternFill></fill>" +   // low
        "<fill><patternFill patternType=\"solid\"><fgColor rgb=\"FF64748B\"/></patternFill></fill></fills>" + // info
        "<borders count=\"2\"><border><left/><right/><top/><bottom/><diagonal/></border>" +
        "<border><left/><right/><top/><bottom style=\"thin\"><color rgb=\"FFD6DCE8\"/></bottom><diagonal/></border></borders>" +
        "<cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs>" +
        "<cellXfs count=\"8\">" +
        "<xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"1\" xfId=\"0\" applyBorder=\"1\"><alignment vertical=\"top\"/></xf>" +
        "<xf numFmtId=\"0\" fontId=\"1\" fillId=\"2\" borderId=\"0\" xfId=\"0\" applyFont=\"1\" applyFill=\"1\"><alignment vertical=\"center\"/></xf>" +
        "<xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"1\" xfId=\"0\" applyBorder=\"1\" applyAlignment=\"1\"><alignment vertical=\"top\" wrapText=\"1\"/></xf>" +
        "<xf numFmtId=\"0\" fontId=\"2\" fillId=\"3\" borderId=\"1\" xfId=\"0\" applyFont=\"1\" applyFill=\"1\"><alignment horizontal=\"center\" vertical=\"top\"/></xf>" +
        "<xf numFmtId=\"0\" fontId=\"2\" fillId=\"4\" borderId=\"1\" xfId=\"0\" applyFont=\"1\" applyFill=\"1\"><alignment horizontal=\"center\" vertical=\"top\"/></xf>" +
        "<xf numFmtId=\"0\" fontId=\"2\" fillId=\"5\" borderId=\"1\" xfId=\"0\" applyFont=\"1\" applyFill=\"1\"><alignment horizontal=\"center\" vertical=\"top\"/></xf>" +
        "<xf numFmtId=\"0\" fontId=\"2\" fillId=\"6\" borderId=\"1\" xfId=\"0\" applyFont=\"1\" applyFill=\"1\"><alignment horizontal=\"center\" vertical=\"top\"/></xf>" +
        "<xf numFmtId=\"0\" fontId=\"2\" fillId=\"7\" borderId=\"1\" xfId=\"0\" applyFont=\"1\" applyFill=\"1\"><alignment horizontal=\"center\" vertical=\"top\"/></xf>" +
        "</cellXfs><cellStyles count=\"1\"><cellStyle name=\"Normal\" xfId=\"0\" builtinId=\"0\"/></cellStyles></styleSheet>";
}

using System.Data;
using System.IO;
using System.Text;

namespace EFD.Dashboard;

/// <summary>Quote-aware CSV reader for the files the EFD scripts write.</summary>
public static class Csv
{
    // Shared read: the EFD Agent and the Dashboard may have the same CSV open at the same moment.
    static string ReadShared(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var sr = new StreamReader(fs, Encoding.UTF8);
        return sr.ReadToEnd();
    }

    public static DataTable Load(string path)
    {
        var table = new DataTable();
        var rows = Parse(ReadShared(path));
        if (rows.Count == 0) return table;
        foreach (var h in rows[0])
        {
            var name = string.IsNullOrWhiteSpace(h) ? "Column" + table.Columns.Count : h.Trim().TrimStart('\uFEFF');
            while (table.Columns.Contains(name)) name += "_";
            table.Columns.Add(name);
        }
        for (int i = 1; i < rows.Count; i++)
        {
            var r = rows[i];
            if (r.Count == 1 && string.IsNullOrEmpty(r[0])) continue;
            var dr = table.NewRow();
            for (int c = 0; c < table.Columns.Count && c < r.Count; c++) dr[c] = r[c];
            table.Rows.Add(dr);
        }
        return table;
    }

    public static List<List<string>> Parse(string text)
    {
        var rows = new List<List<string>>();
        var row = new List<string>();
        var field = new StringBuilder();
        bool inQuotes = false;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < text.Length && text[i + 1] == '"') { field.Append('"'); i++; }
                    else inQuotes = false;
                }
                else field.Append(c);
            }
            else if (c == '"') inQuotes = true;
            else if (c == ',') { row.Add(field.ToString()); field.Clear(); }
            else if (c == '\r') { }
            else if (c == '\n') { row.Add(field.ToString()); field.Clear(); rows.Add(row); row = new List<string>(); }
            else field.Append(c);
        }
        if (field.Length > 0 || row.Count > 0) { row.Add(field.ToString()); rows.Add(row); }
        return rows;
    }

    public static void Save(DataView view, string path)
    {
        var sb = new StringBuilder();
        var cols = view.Table.Columns.Cast<DataColumn>().ToList();
        sb.AppendLine(string.Join(",", cols.Select(c => Quote(c.ColumnName))));
        foreach (DataRowView r in view)
            sb.AppendLine(string.Join(",", cols.Select(c => Quote(r[c.ColumnName]?.ToString() ?? ""))));
        for (int i = 0; ; i++)
        {
            try { File.WriteAllText(path, sb.ToString(), new UTF8Encoding(true)); return; }
            catch (IOException) when (i < 40) { Thread.Sleep(50); }   // the EFD Agent may be reading it right now
        }
    }

    static string Quote(string s) => "\"" + s.Replace("\"", "\"\"") + "\"";
}

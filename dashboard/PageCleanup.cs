using System.Data;
using System.IO;
using System.Windows;
using System.Windows.Controls;

namespace EFD.Dashboard;

// Delete / Delete all on the Forensic Timeline, Network Capture, Vulnerability Assessment and App Updates pages.
// Delete removes the selected rows from the CSV shown (or, in Network Capture's file view, the selected capture
// files). Delete all removes every result folder of the page from the evidence folder, so the page is empty again,
// exactly as after a fresh installation. Both ask Yes or No first; nothing outside the evidence folder is touched.
public partial class MainWindow
{
    Button DeleteAllBtn;

    static readonly HashSet<string> CleanPages = new(StringComparer.OrdinalIgnoreCase) { "timeline", "netcap", "assess", "updates" };

    // Run folders that belong to a page as a whole (deleted with everything in them by Delete all).
    static readonly Dictionary<string, string[]> PageFolderPrefixes = new(StringComparer.OrdinalIgnoreCase)
    {
        ["timeline"] = new[] { "Timeline_", "EFD_Remote_timeline_" },
        ["netcap"] = new[] { "NetCap_", "NetDiscover_" },
        ["assess"] = new[] { "Assessment_", "EFD_Remote_assess_" },
        ["updates"] = new[] { "Software_" },
    };

    static bool HasPrefix(string key, string dir) =>
        PageFolderPrefixes.TryGetValue(key, out var pre) && pre.Any(x => Path.GetFileName(dir).StartsWith(x, StringComparison.OrdinalIgnoreCase));

    /// <summary>False for folders that hold the page's anchor file but belong to another feature
    /// (a Vulnerability Assessment folder also holds Installed_Software.csv, which is not an App Updates run).</summary>
    static bool PageFolderOk(string key, string dir)
    {
        if (!key.Equals("updates", StringComparison.OrdinalIgnoreCase)) return true;
        string name = Path.GetFileName(dir);
        if (name.StartsWith("Assessment_", StringComparison.OrdinalIgnoreCase) || name.Contains("_assess_", StringComparison.OrdinalIgnoreCase)) return false;
        try { return !Directory.EnumerateFiles(dir, "Assessment_*").Any(); } catch { return true; }
    }

    bool PageRowsDeletable => _page != null && CleanPages.Contains(_page.Key) && _currentRun != null && _view != null
        && FileCombo.SelectedItem is string f && f != FilesView && f.EndsWith(".csv", StringComparison.OrdinalIgnoreCase) && !CanDelete();

    bool PageFilesDeletable => _page?.Key == "netcap" && _currentRun != null && _view != null
        && FileCombo.SelectedItem as string == FilesView && _view.Table.Columns.Contains("Path");

    bool PageDeletable => PageRowsDeletable || PageFilesDeletable;

    bool PageHasDeleteAll => _page != null && CleanPages.Contains(_page.Key);

    void InitPageCleanup(FrameworkElement root)
    {
        DeleteAllBtn = (Button)root.FindName("DeleteAllBtn");
        if (DeleteAllBtn != null) DeleteAllBtn.Click += (_, _) => DeleteAllPageResults();
        UpdateDeleteAllButton();
    }

    void UpdateDeleteAllButton()
    {
        if (DeleteAllBtn == null) return;
        DeleteAllBtn.Visibility = PageHasDeleteAll ? Visibility.Visible : Visibility.Collapsed;
        DeleteAllBtn.IsEnabled = PageHasDeleteAll && _currentRun != null;
        DeleteAllBtn.ToolTip = _page?.Key == "netcap"
            ? "Delete every Network Capture result (device lists and .etl packet captures) from the evidence folder (asks first)"
            : $"Delete every {_page?.Title} result from the evidence folder so the page starts empty again (asks first)";
    }

    /// <summary>The Delete all / Delete selected buttons in the DETAILS pane of the cleanup pages.</summary>
    void AddPageCleanupActions(int selected)
    {
        if (!PageHasDeleteAll) return;
        if (selected > 0 && PageDeletable)
            AddAction(PageFilesDeletable ? $"Delete {selected} file(s)" : $"Delete {selected} row(s)", () => DeletePageSelection(SelectedRows()), danger: true,
                tip: PageFilesDeletable ? "Delete the selected capture files permanently (asks first)" : "Remove the selected rows from this result list (asks first)");
        if (_currentRun != null)
            AddAction("Delete all results", DeleteAllPageResults, danger: true,
                tip: $"Delete every {_page.Title} result so the page is empty again (asks first)");
    }

    // ------------------------------------------------------------------ Delete (selected rows or files)

    void DeletePageSelection(List<DataRowView> rows)
    {
        if (rows.Count == 0 || !PageDeletable) return;
        bool files = PageFilesDeletable;
        string what = files ? (rows.Count == 1 ? "this file" : $"these {rows.Count} files") : (rows.Count == 1 ? "this row" : $"these {rows.Count} rows");
        string names = string.Join("\n", rows.Take(6).Select(r => "  " + RowLabel(r))) + (rows.Count > 6 ? $"\n  ...and {rows.Count - 6} more" : "");
        string q = $"Delete {what} from {_page.Title}?\n\n{names}\n\n" + (files
            ? "The files are deleted permanently from the evidence folder. This cannot be undone."
            : $"The rows are removed from {FileCombo.SelectedItem} in {Path.GetFileName(_currentRun)}. This cannot be undone.");
        if (MessageBox.Show(q, "EFD - delete", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        try
        {
            int n;
            if (files)
            {
                string runFull = Path.GetFullPath(_currentRun).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
                n = 0;
                foreach (var r in rows)
                {
                    string p = Path.GetFullPath(Val(r, "Path"));
                    if (!p.StartsWith(runFull, StringComparison.OrdinalIgnoreCase) || !File.Exists(p)) continue;
                    File.SetAttributes(p, FileAttributes.Normal);
                    File.Delete(p);
                    n++;
                }
                Log($"[delete] {n} file(s) deleted from {_currentRun}.", false);
                string run = _currentRun;
                LoadPageResults(_page, run);
            }
            else
            {
                n = RemoveRowsFromCsv(rows, Path.Combine(_currentRun, (string)FileCombo.SelectedItem));
                Log($"[delete] {n} row(s) removed from {FileCombo.SelectedItem} in {_currentRun}.", false);
                FileCombo_SelectionChanged(null, null);
            }
            StatusText.Text = $"Deleted {n} {(files ? "file(s)" : "row(s)")}.";
        }
        catch (Exception ex)
        {
            Log("[delete failed] " + ex.Message, true);
            MessageBox.Show(ex.Message, "EFD - delete failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        UpdateDeleteAllButton();
    }

    static string RowLabel(DataRowView r)
    {
        foreach (var c in new[] { "File", "Indicator", "Name", "Event", "Description", "IPAddress", "Address", "Hostname", "Value", "Message" })
            if (Val(r, c).Length > 0) return Trunc(Val(r, c), 110);
        return Trunc(string.Join(" | ", r.Row.ItemArray.Select(x => x?.ToString()).Where(x => !string.IsNullOrWhiteSpace(x)).Take(3)), 110);
    }

    static string Trunc(string s, int n) => s.Length <= n ? s : s[..(n - 3)] + "...";

    /// <summary>Removes the rows from the CSV (matched on every column the grid shows); returns how many were removed.</summary>
    static int RemoveRowsFromCsv(List<DataRowView> rows, string path)
    {
        if (!File.Exists(path)) return 0;
        var table = Csv.Load(path);
        var cols = table.Columns.Cast<DataColumn>().Where(c => rows[0].Row.Table.Columns.Contains(c.ColumnName)).Select(c => c.ColumnName).ToList();
        string Key(Func<string, string> get) => string.Join("\u001F", cols.Select(get));
        var index = new Dictionary<string, Queue<DataRow>>();
        foreach (DataRow dr in table.Rows)
        {
            var k = Key(c => dr[c]?.ToString() ?? "");
            if (!index.TryGetValue(k, out var q)) index[k] = q = new Queue<DataRow>();
            q.Enqueue(dr);
        }
        int removed = 0;
        foreach (var r in rows)
            if (index.TryGetValue(Key(c => Val(r, c)), out var q) && q.Count > 0) { q.Dequeue().Delete(); removed++; }
        if (removed == 0) return 0;
        table.AcceptChanges();
        Csv.Save(table.DefaultView, path);
        return removed;
    }

    // ------------------------------------------------------------------ Delete all

    /// <summary>Every result folder of the page under the evidence folder (and the current case folder).</summary>
    List<string> PageResultFolders(Page p)
    {
        var list = new List<string>();
        if (p == null || !PageOutputs.TryGetValue(p.Key, out var o)) return list;
        var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, MaxRecursionDepth = 4 };
        foreach (var root in new[] { CaseDir(), _settings.EvidenceRoot }.Where(r => r != null && Directory.Exists(r)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                list.AddRange(o.anchors.SelectMany(a => Directory.EnumerateFiles(root, a, opts))
                    .Where(f => !f.Contains(Path.DirectorySeparatorChar + "_Quarantine"))
                    .Select(Path.GetDirectoryName).Where(d => d != null && PageFolderOk(p.Key, d))!);
            }
            catch { }
        }
        return list.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    void DeleteAllPageResults()
    {
        var p = _page;
        if (p == null || !PageHasDeleteAll || !PageOutputs.TryGetValue(p.Key, out var o)) return;
        var folders = PageResultFolders(p);
        if (folders.Count == 0)
        {
            StatusText.Text = $"No {p.Title} results to delete.";
            LoadPageResults(p);
            return;
        }
        string list = string.Join("\n", folders.Take(8).Select(f => "  " + Path.GetFileName(f))) + (folders.Count > 8 ? $"\n  ...and {folders.Count - 8} more" : "");
        string q = $"Delete ALL {p.Title} results?\n\n{folders.Count} result folder(s) in {_settings.EvidenceRoot}:\n{list}\n\n" +
                   (p.Key == "netcap" ? "Device lists and packet captures (.etl) are deleted permanently. " : "The results are deleted permanently. ") +
                   "The page starts empty again, as after a fresh installation. This cannot be undone.";
        if (MessageBox.Show(q, "EFD - delete all " + p.Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;

        // Show the empty page at once; the files are removed in the background.
        _currentRun = null;
        ShowEmpty(p, $"No {p.Title} results yet", $"All {p.Title} results were deleted. Click \"Run {p.Title}\" above to start again.");
        if (DeleteAllBtn != null) DeleteAllBtn.IsEnabled = false;
        StatusText.Text = $"Deleting {folders.Count} {p.Title} result folder(s)...";
        string key = p.Key;
        _ = Task.Run(() =>
        {
            int done = 0; var errs = new List<string>();
            foreach (var d in folders)
            {
                try { DeleteResultFolder(key, d, o.anchors.Concat(o.outputs).ToArray()); done++; }
                catch (Exception ex) { errs.Add(Path.GetFileName(d) + ": " + ex.Message); }
            }
            Dispatcher.BeginInvoke(new Action(() =>
            {
                Log($"[delete all] {p.Title}: {done} result folder(s) deleted from {_settings.EvidenceRoot}.", false);
                foreach (var e in errs) Log("[delete all failed] " + e, true);
                StatusText.Text = errs.Count == 0 ? $"All {p.Title} results deleted." : $"{done} deleted, {errs.Count} could not be deleted (see the console).";
                if (_page == p) { LoadPageResults(p); UpdateDeleteAllButton(); }
            }));
        });
    }

    static void DeleteResultFolder(string key, string dir, string[] globs)
    {
        if (!Directory.Exists(dir)) return;
        if (HasPrefix(key, dir))
        {
            foreach (var f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories)) File.SetAttributes(f, FileAttributes.Normal);
            Directory.Delete(dir, true);
            string zip = dir.TrimEnd(Path.DirectorySeparatorChar) + ".zip";
            if (File.Exists(zip)) File.Delete(zip);
            return;
        }
        // A folder shared with other checks (e.g. a full collection): delete only this page's own files.
        foreach (var f in Directory.GetFiles(dir).Where(f => globs.Any(g => Glob(Path.GetFileName(f), g))))
        {
            File.SetAttributes(f, FileAttributes.Normal);
            File.Delete(f);
        }
        if (!Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir);
    }
}

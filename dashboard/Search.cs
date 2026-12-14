using System.Data;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Effects;

namespace EFD.Dashboard;

/// <summary>
/// EFD Search (click the logo or press Ctrl+K): one box that finds features and actions, detections in the
/// evidence folder, quarantined detections and files, collections (reports) and IOC entries, and jumps there.
/// </summary>
public partial class MainWindow
{
    sealed class Hit
    {
        public string Kind, Title, Detail, Severity, Page, Run, Filter, QuarantineMode;
        public int Rank;
    }

    // Features and actions, with the words people use for them.
    static readonly (string title, string page, string words, string detail)[] FeatureIndex =
    {
        ("Overview", "overview", "dashboard verdict summary tiles donut mitre att&ck findings all detections", "Latest verdict and every finding of the loaded collection; click tiles to filter."),
        ("Darkweb Investigation", "darkweb", "tor i2p onion tor2web anonymizer darkweb dark web browser history dns", "Tor/I2P software, onion traces, anonymizer processes and connections, IOC matches."),
        ("Check a file or URL", "darkweb", "url check file check virustotal hash static check link", "Check one file or URL without opening it (Darkweb Investigation page)."),
        ("Malware Scan", "malware", "malware virus scan yara defender heuristics hashes drive folder usb", "Heuristics, known-bad hashes, VirusTotal, YARA and a Defender scan of drives or a folder."),
        ("Quarantine this detection", "malware", "quarantine detection remediation isolate hold contain", "Select a finding, then Quarantine this detection in the DETAILS pane."),
        ("Delete detection", "overview", "delete remove dismiss false positive", "Select findings and press Delete; logged in Deleted_Detections.csv."),
        ("Schedule a scan", "malware", "schedule scheduled task daily weekly automatic usb auto-scan", "Run Malware Scan, App Updates or Feeds on a schedule."),
        ("Triage Collection", "triage", "triage collection volatile event logs services tasks chain of custody zip", "Full volatile collection, hashed and zipped."),
        ("Quick Triage", "quick", "quick triage processes connections users sessions", "Seconds-long first look."),
        ("Persistence", "persistence", "persistence autoruns run keys scheduled tasks services wmi startup", "Every common autostart location."),
        ("App Updates", "updates", "app updates outdated software winget vulnerable versions patch", "Installed apps compared with minimum safe versions; update with winget."),
        ("Network Capture", "netcap", "network capture discover devices ping arp subnet pcap etl netsh", "Discover devices on your subnet or capture packets."),
        ("Memory Dump", "memdump", "memory dump procdump lsass process", "Process memory dump with ProcDump."),
        ("Forensic Timeline", "timeline", "timeline prefetch 4688 4624 logons usb events", "One sorted timeline of system and collection events."),
        ("Registry Search", "registry", "registry regedit key value search delete reg backup", "Search and remove registry entries with a .reg backup."),
        ("Threat Intel Feeds", "intel", "threat intel feeds urlhaus threatfox malwarebazaar feodo abuse.ch tor exit", "Download threat feeds into the local IOC store."),
        ("Quarantine", "quarantine", "quarantine repair restore delete contain isolate block ip stop process", "Quarantined detections and files, candidates, blocked IPs, action log."),
        ("Repair or delete a quarantined detection", "quarantine", "repair restore delete remediation high critical", "Low/Medium: Repair or Delete. High/Critical: Delete only."),
        ("Isolate this computer", "quarantine", "isolate isolation network cut off firewall release", "Block all traffic except the EFD Admin Console."),
        ("Blocked IPs", "quarantine", "block ip firewall unblock", "Firewall rules created by EFD."),
        ("IOCs & YARA Rules", "iocs", "ioc indicators yara rules hashes tor relay list signature pack", "Threat intel used by the scans."),
        ("Reports", "reports", "reports collections cases evidence history", "Every collection under the evidence folder."),
        ("Export PDF case report", "overview", "pdf report case export print encase bookmarks", "Forensic case report from the current list."),
        ("Export Excel", "overview", "excel xlsx workbook export spreadsheet", "Excel workbook of detections, recommendations and actions."),
        ("Export CSV", "overview", "csv export", "CSV of the selected rows or the whole view."),
        ("Web & app protection", "settings", "web app protection block blocking adult porn malicious website download browser on off firewall hosts", "Turn protection ON or OFF and choose what is blocked (Settings)."),
        ("Settings", "settings", "settings options evidence folder virustotal api key abuse.ch auth key tools path scan defaults", "Evidence folder, scan defaults, VirusTotal and abuse.ch keys."),
    };

    // The search index is built in the background (at start-up, after every run and when the search opens),
    // so clicking the logo opens the search at once with the last index while a fresh one is prepared.
    List<Hit> _searchIndex;
    Task<List<Hit>> _indexTask;
    DateTime _indexBuilt;

    Task<List<Hit>> RefreshSearchIndex()
    {
        if (_indexTask != null && !_indexTask.IsCompleted) return _indexTask;
        _indexTask = Task.Run(() => { var x = BuildSearchIndex(); _searchIndex = x; _indexBuilt = DateTime.UtcNow; return x; });
        return _indexTask;
    }

    void OpenSearch()
    {
        var w = new Window
        {
            Title = "EFD Search", Owner = this, Width = 760, Height = 560, WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = (Brush)FindResource("Bg"), Foreground = (Brush)FindResource("Text"), ShowInTaskbar = false, ResizeMode = ResizeMode.CanResizeWithGrip,
        };
        var root = new DockPanel { Margin = new Thickness(16) };
        var head = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
        DockPanel.SetDock(head, Dock.Top);
        head.Children.Add(new TextBlock { Text = "Search EFD", FontSize = 18, FontWeight = FontWeights.SemiBold });
        head.Children.Add(new TextBlock { Text = "Features, detections (all collections), quarantine, reports and IOCs. Enter or double-click opens the result; Esc closes.", Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 2, 0, 8), TextWrapping = TextWrapping.Wrap });
        var box = new TextBox { FontSize = 15, Padding = new Thickness(10, 7, 10, 7) };
        box.Effect = new DropShadowEffect { Color = Color.FromRgb(0x22, 0xD3, 0xEE), BlurRadius = 12, ShadowDepth = 0, Opacity = 0.6 };
        head.Children.Add(box);
        var count = new TextBlock { Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 6, 0, 0) };
        head.Children.Add(count);
        root.Children.Add(head);
        var list = new ListBox { Background = (Brush)FindResource("Panel"), BorderBrush = (Brush)FindResource("Line"), Foreground = (Brush)FindResource("Text"), HorizontalContentAlignment = HorizontalAlignment.Stretch };
        ScrollViewer.SetHorizontalScrollBarVisibility(list, ScrollBarVisibility.Disabled);
        root.Children.Add(list);
        w.Content = root;

        var index = _searchIndex ?? FeatureIndex.Select(f => new Hit { Kind = "Feature", Title = f.title, Detail = f.detail, Page = f.page, Filter = f.words, Rank = 0 }).ToList();
        bool loading = _searchIndex == null;
        if (_searchIndex == null || DateTime.UtcNow - _indexBuilt > TimeSpan.FromSeconds(20))
        {
            var t = RefreshSearchIndex();
            t.ContinueWith(r => { if (r.Status == TaskStatus.RanToCompletion) w.Dispatcher.BeginInvoke(() => { index = r.Result; loading = false; if (w.IsVisible) Refresh(); }); });
        }
        void Refresh()
        {
            var words = box.Text.Trim().ToLowerInvariant().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            list.Items.Clear();
            IEnumerable<Hit> hits = index;
            if (words.Length > 0)
                hits = index.Where(h => { string hay = (h.Kind + " " + h.Title + " " + h.Detail + " " + h.Severity + " " + h.Filter).ToLowerInvariant(); return words.All(hay.Contains); });
            else hits = index.Where(h => h.Kind == "Feature");
            hits = hits.ToList();
            var shown = hits.OrderBy(h => h.Rank).ThenBy(h => SevRank(h.Severity)).Take(300).ToList();
            foreach (var h in shown) list.Items.Add(new ListBoxItem { Content = HitRow(h), Tag = h, Padding = new Thickness(8, 5, 8, 5) });
            count.Text = (loading ? "Loading detections... " : "") + (words.Length == 0 ? $"{index.Count(h => h.Kind == "Feature")} features. Type to search {index.Count(h => h.Kind != "Feature")} detections, quarantine items, reports and IOCs."
                : $"{hits.Count()} result(s)" + (hits.Count() > shown.Count ? $", first {shown.Count} shown" : ""));
            if (list.Items.Count > 0) list.SelectedIndex = 0;
        }
        void Open()
        {
            if (list.SelectedItem is not ListBoxItem li || li.Tag is not Hit h) return;
            w.Close();
            OpenHit(h);
        }
        box.TextChanged += (_, _) => Refresh();
        box.PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Down && list.Items.Count > 0) { list.SelectedIndex = Math.Min(list.Items.Count - 1, list.SelectedIndex + 1); list.ScrollIntoView(list.SelectedItem); e.Handled = true; }
            else if (e.Key == Key.Up && list.Items.Count > 0) { list.SelectedIndex = Math.Max(0, list.SelectedIndex - 1); list.ScrollIntoView(list.SelectedItem); e.Handled = true; }
            else if (e.Key == Key.Enter) { Open(); e.Handled = true; }
        };
        list.MouseDoubleClick += (_, _) => Open();
        list.KeyDown += (_, e) => { if (e.Key == Key.Enter) Open(); };
        w.PreviewKeyDown += (_, e) => { if (e.Key == Key.Escape) w.Close(); };
        // Start with what is typed in the results search box, if anything.
        box.Text = "";
        Refresh();
        w.Loaded += (_, _) => { box.Focus(); Keyboard.Focus(box); };
        w.ShowDialog();
    }

    static int SevRank(string s) => Array.IndexOf(new[] { "Critical", "High", "Medium", "Low", "Info" }, s ?? "") is int i && i >= 0 ? i : 9;

    FrameworkElement HitRow(Hit h)
    {
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(96) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        string kindColor = h.Kind switch { "Feature" => "#22D3EE", "Detection" => "#FB923C", "Quarantine" => "#F59E0B", "Report" => "#A855F7", _ => "#9CA3AF" };
        var tag = new Border { CornerRadius = new CornerRadius(8), Padding = new Thickness(6, 1, 6, 1), Margin = new Thickness(0, 1, 10, 0), VerticalAlignment = VerticalAlignment.Top, HorizontalAlignment = HorizontalAlignment.Left,
            BorderThickness = new Thickness(1), BorderBrush = (Brush)new BrushConverter().ConvertFromString(kindColor),
            Child = new TextBlock { Text = h.Kind, FontSize = 10.5, Foreground = (Brush)new BrushConverter().ConvertFromString(kindColor) } };
        g.Children.Add(tag);
        var sp = new StackPanel();
        var title = new TextBlock { TextWrapping = TextWrapping.Wrap, FontWeight = FontWeights.SemiBold };
        if (!string.IsNullOrEmpty(h.Severity))
        {
            string c = Slices.FirstOrDefault(x => x.key == h.Severity).color ?? "#9CA3AF";
            title.Inlines.Add(new System.Windows.Documents.Run("[" + h.Severity + "] ") { Foreground = (Brush)new BrushConverter().ConvertFromString(c) });
        }
        title.Inlines.Add(new System.Windows.Documents.Run(h.Title));
        sp.Children.Add(title);
        if (!string.IsNullOrEmpty(h.Detail)) sp.Children.Add(new TextBlock { Text = h.Detail, TextWrapping = TextWrapping.Wrap, Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, MaxHeight = 34, TextTrimming = TextTrimming.CharacterEllipsis });
        System.Windows.Controls.Grid.SetColumn(sp, 1);
        g.Children.Add(sp);
        return g;
    }

    List<Hit> BuildSearchIndex()
    {
        var hits = new List<Hit>();
        foreach (var f in FeatureIndex)
            hits.Add(new Hit { Kind = "Feature", Title = f.title, Detail = f.detail, Page = f.page, Filter = f.words, Rank = 0 });

        // Detections: every *_Indicators.csv of the newest 40 collections (newest first, at most 20,000 rows).
        try
        {
            if (Directory.Exists(_settings.EvidenceRoot))
            {
                var csvs = Directory.EnumerateFiles(_settings.EvidenceRoot, "*_Indicators.csv", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true })
                    .Where(f => !f.Contains(Path.DirectorySeparatorChar + "_Quarantine"))
                    .Select(f => new FileInfo(f)).GroupBy(f => f.DirectoryName).OrderByDescending(g => g.Max(f => f.LastWriteTimeUtc)).Take(40);
                int rows = 0;
                foreach (var run in csvs)
                {
                    string runName = Path.GetFileName(run.Key);
                    foreach (var csv in run)
                    {
                        DataTable t;
                        try { t = Csv.Load(csv.FullName); } catch { continue; }
                        string G(DataRow r, string c) => t.Columns.Contains(c) ? r[c]?.ToString() ?? "" : "";
                        foreach (DataRow r in t.Rows)
                        {
                            if (++rows > 20000) break;
                            string ind = FirstNonEmpty(G(r, "Indicator"), G(r, "Value"), G(r, "Name"));
                            if (ind.Length == 0) continue;
                            hits.Add(new Hit
                            {
                                Kind = "Detection", Severity = NormSev(G(r, "Severity")), Title = ind,
                                Detail = $"{G(r, "Category")}  |  {csv.Name.Replace("_Indicators.csv", "")}  |  {runName}" + (G(r, "Path").Length > 0 ? "  |  " + G(r, "Path") : ""),
                                Filter = G(r, "Evidence") + " " + G(r, "Path") + " " + G(r, "Category"),
                                Run = run.Key, Page = "overview", Rank = 1,
                            });
                        }
                    }
                }
            }
        }
        catch { }

        // Quarantine: held detections and quarantined files.
        try
        {
            var q = new Quarantine(_settings.QuarantineRoot);
            foreach (var d in q.ListDetections(true))
                hits.Add(new Hit { Kind = "Quarantine", Severity = d.Severity, Title = d.Indicator, Detail = $"{d.Status}  |  {d.Category}  |  {d.Path}  |  {d.FileNote}",
                    Filter = d.Reason + " " + d.Resolution + " quarantined detection", Page = "quarantine", QuarantineMode = d.Status == "Quarantined" ? "Quarantined detections" : "Detection history", Rank = 2 });
            foreach (var f in q.ListFiles())
                hits.Add(new Hit { Kind = "Quarantine", Severity = f.Severity, Title = Path.GetFileName(f.OriginalPath), Detail = $"Quarantined file  |  {f.OriginalPath}  |  SHA256 {f.Sha256}",
                    Filter = f.Reason + " " + f.Sha256, Page = "quarantine", QuarantineMode = "Quarantined files", Rank = 2 });
        }
        catch { }

        // Reports: every collection folder.
        try
        {
            if (Directory.Exists(_settings.EvidenceRoot))
                foreach (var c in new DirectoryInfo(_settings.EvidenceRoot).GetDirectories().Where(d => !d.Name.StartsWith("_")))
                    foreach (var r in c.GetDirectories())
                        hits.Add(new Hit { Kind = "Report", Title = r.Name, Detail = $"Case {c.Name}  |  {r.LastWriteTime:yyyy-MM-dd HH:mm}  |  verdict {ReadVerdict(r.FullName) ?? "-"}", Run = r.FullName, Page = "reports", Filter = c.Name + " report collection case", Rank = 3 });
        }
        catch { }

        // IOC entries from the active IOC list (first 20,000 lines, read as a stream: the merged feed list can be large).
        try
        {
            string ioc = EffIoc();
            if (File.Exists(ioc))
            {
                using var rd = new StreamReader(ioc);
                string header = rd.ReadLine();
                for (int n = 0; n < 20000 && rd.ReadLine() is string line; n++)
                {
                    var parts = line.Split(',', 3).Select(x => x.Trim().Trim('"')).ToArray();
                    if (parts.Length < 2 || parts[1].Length == 0) continue;
                    hits.Add(new Hit { Kind = "IOC", Title = parts[1], Detail = parts[0] + (parts.Length > 2 ? "  |  " + parts[2] : ""), Page = "iocs", Rank = 4 });
                }
            }
        }
        catch { }
        return hits;
    }

    void OpenHit(Hit h)
    {
        switch (h.Kind)
        {
            case "Detection":
                if (h.Run != null && Directory.Exists(h.Run)) { _currentRun = _collectionRun = h.Run; UpdateVerdict(h.Run); }
                GoTo("overview");
                SearchBox.Text = h.Title;
                StatusText.Text = "Search: showing the detection in the Overview of " + Path.GetFileName(h.Run ?? "");
                if (Grid.Items.Count > 0) { Grid.SelectedIndex = 0; Grid.ScrollIntoView(Grid.SelectedItem); }
                break;
            case "Quarantine":
                _quarantineMode = h.QuarantineMode ?? "Quarantined detections";
                GoTo("quarantine");
                SearchBox.Text = h.Title;
                break;
            case "Report":
                GoTo("reports");
                SearchBox.Text = Path.GetFileName(h.Run ?? h.Title);
                if (Grid.Items.Count > 0) Grid.SelectedIndex = 0;
                break;
            case "IOC":
                GoTo("iocs");
                break;
            default:
                SearchBox.Text = "";
                GoTo(h.Page);
                StatusText.Text = h.Title + ": " + h.Detail;
                break;
        }
    }
}

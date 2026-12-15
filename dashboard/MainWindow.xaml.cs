using System.Data;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Effects;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using Microsoft.Win32;

namespace EFD.Dashboard;

public enum OptKind { Text, File, Folder, Choice, Switch, Number, Drives, Adapter }

public class Opt
{
    public string Label, Arg, Default, Tip;
    public OptKind Kind;
    public string[] Choices;
    public Func<Settings, string> FromSettings;
    public FrameworkElement Editor;   // created when the page is shown

    public string Value
    {
        get => Editor switch
        {
            CheckBox c => c.IsChecked == true ? "true" : "",
            // Drive picker: the checked drives, separated by '|' (EFD_Scan.ps1 splits them again).
            WrapPanel w => string.Join("|", w.Children.OfType<CheckBox>().Where(x => x.IsChecked == true).Select(x => x.Tag as string)),
            ComboBox cb => cb.SelectedItem is ComboBoxItem ci ? ci.Tag as string ?? "" : cb.SelectedItem as string ?? "",
            DockPanel d => ((TextBox)d.Children[1]).Text.Trim(),
            TextBox t => t.Text.Trim(),
            _ => ""
        };
    }
}

public class Page
{
    public string Key, Title, Glyph, Description, Script, Prefer;
    public List<Opt> Options = new();
    public bool IsCustom => Script == null;
}

public partial class MainWindow : Window
{
    // Controls from Shell.xaml (loaded at runtime with XamlReader, so the app builds without the WPF markup compiler).
    Image LogoImage; Button LogoBtn; TextBox CaseBox; TextBlock EvidenceText; Border AdminBadge; TextBlock AdminText; Border VerdictBadge; TextBlock VerdictText;
    Button QuickBtn, FullBtn, ExportBtn, PdfBtn, XlsxBtn, DeleteBtn, OpenFolderBtn, ClearBtn, CancelBtn; TextBlock VersionText; ListBox Nav; TextBlock PageTitle, PageDesc;
    ContentControl PageHost; WrapPanel ActionBar; ComboBox FileCombo, SevCombo; TextBox SearchBox; TextBlock CountText; DataGrid Grid;
    TextBox TextView; WrapPanel DetailActions; StackPanel DetailPanel; TextBlock StatusText; ProgressBar Busy; TextBox Console;
    Border EmptyState; TextBlock EmptyTitle, EmptyText; ContentControl EmptyIcon;

    public static Stream Asset(string name) => typeof(MainWindow).Assembly.GetManifestResourceStream("EFD.Dashboard." + name)
        ?? throw new FileNotFoundException("Embedded resource missing: " + name);

    void InitializeComponent()
    {
        Title = "EFD - Endpoint Forensics & Detection";
        Width = 1400; Height = 820; MinWidth = 1100; MinHeight = 600;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        Background = (Brush)FindResource("Bg");
        Foreground = (Brush)FindResource("Text");
        var root = (FrameworkElement)System.Windows.Markup.XamlReader.Load(Asset("Shell.xaml"));
        Content = root;
        T F<T>(string n) where T : class => (T)root.FindName(n) ?? throw new InvalidOperationException("Shell.xaml is missing " + n);
        LogoBtn = F<Button>("LogoBtn"); CaseBox = F<TextBox>("CaseBox"); EvidenceText = F<TextBlock>("EvidenceText");
        AdminBadge = F<Border>("AdminBadge"); AdminText = F<TextBlock>("AdminText"); VerdictBadge = F<Border>("VerdictBadge"); VerdictText = F<TextBlock>("VerdictText");
        QuickBtn = F<Button>("QuickBtn"); FullBtn = F<Button>("FullBtn"); ExportBtn = F<Button>("ExportBtn"); OpenFolderBtn = F<Button>("OpenFolderBtn");
        PdfBtn = F<Button>("PdfBtn"); XlsxBtn = F<Button>("XlsxBtn"); DeleteBtn = F<Button>("DeleteBtn");
        ClearBtn = F<Button>("ClearBtn"); CancelBtn = F<Button>("CancelBtn"); VersionText = F<TextBlock>("VersionText"); Nav = F<ListBox>("Nav");
        PageTitle = F<TextBlock>("PageTitle"); PageDesc = F<TextBlock>("PageDesc"); PageHost = F<ContentControl>("PageHost"); ActionBar = F<WrapPanel>("ActionBar");
        FileCombo = F<ComboBox>("FileCombo"); SevCombo = F<ComboBox>("SevCombo"); SearchBox = F<TextBox>("SearchBox"); CountText = F<TextBlock>("CountText");
        Grid = F<DataGrid>("Grid"); TextView = F<TextBox>("TextView"); DetailActions = F<WrapPanel>("DetailActions"); DetailPanel = F<StackPanel>("DetailPanel");
        StatusText = F<TextBlock>("StatusText"); Busy = F<ProgressBar>("Busy"); Console = F<TextBox>("Console");
        EmptyState = F<Border>("EmptyState"); EmptyTitle = F<TextBlock>("EmptyTitle"); EmptyText = F<TextBlock>("EmptyText"); EmptyIcon = F<ContentControl>("EmptyIcon");
        InitGlow(root);
        InitPageCleanup(root);

        var logo = new System.Windows.Media.Imaging.BitmapImage();
        logo.BeginInit(); logo.StreamSource = Asset("efd-icon-256.png"); logo.CacheOption = System.Windows.Media.Imaging.BitmapCacheOption.OnLoad; logo.EndInit();
        Icon = logo;
        // The owner's transparent EFD logo (1600 px), decoded at twice the sidebar width so it stays sharp on high-DPI screens.
        var brand = new System.Windows.Media.Imaging.BitmapImage();
        brand.BeginInit(); brand.StreamSource = Asset("efd-logo-owner-dark.png"); brand.DecodePixelWidth = 440;
        brand.CacheOption = System.Windows.Media.Imaging.BitmapCacheOption.OnLoad; brand.EndInit();
        LogoBtn.ApplyTemplate();
        LogoImage = (Image)LogoBtn.Template.FindName("LogoImage", LogoBtn);
        LogoImage.Source = brand;
        LogoBtn.Click += (_, _) => OpenSearch();

        QuickBtn.Click += QuickCheck_Click;
        FullBtn.Click += FullRun_Click;
        ExportBtn.Click += Export_Click;
        PdfBtn.Click += ExportPdf_Click;
        XlsxBtn.Click += ExportXlsx_Click;
        DeleteBtn.Click += (_, _) => DeleteSelected();
        PreviewKeyDown += Window_PreviewKeyDown;
        OpenFolderBtn.Click += OpenRunFolder_Click;
        ClearBtn.Click += ClearConsole_Click;
        CancelBtn.Click += Cancel_Click;
        Nav.SelectionChanged += Nav_SelectionChanged;
        FileCombo.SelectionChanged += FileCombo_SelectionChanged;
        SevCombo.SelectionChanged += (s, e) => ApplyFilter();
        SearchBox.TextChanged += (s, e) => ApplyFilter();
        Grid.SelectionChanged += Grid_SelectionChanged;
        Grid.AutoGeneratingColumn += Grid_AutoGeneratingColumn;
    }

    readonly Settings _settings = Settings.Load();
    readonly ScriptRunner _runner = new();
    readonly string _scriptsDir = ScriptRunner.FindScriptsDir();
    readonly List<Page> _pages;
    Page _page;
    string _currentRun;            // folder of the run shown in the grid
    string _collectionRun;         // latest collection with findings (Overview, Quarantine candidates, timeline input)
    DataView _view;
    string _quarantineMode = "Quarantined detections";

    static readonly Regex Sha256Re = new(@"\b[A-Fa-f0-9]{64}\b", RegexOptions.Compiled);

    public MainWindow()
    {
        InitializeComponent();
        _pages = BuildPages();
        CaseBox.Text = "Case_" + DateTime.Now.ToString("yyyyMMdd");
        VersionText.Text = "EFD Dashboard v" + typeof(MainWindow).Assembly.GetName().Version?.ToString(3) + "\n" + Environment.MachineName + "\n" + EFD.Shared.OsName.Friendly();
        VersionText.TextWrapping = TextWrapping.Wrap;
        bool admin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        AdminText.Text = admin ? "Administrator" : "Not elevated";
        AdminBadge.Background = new SolidColorBrush(admin ? Color.FromRgb(0x0F, 0x3D, 0x2E) : Color.FromRgb(0x4A, 0x2A, 0x0A));
        RefreshEvidenceText();

        foreach (var p in _pages)
        {
            var row = new StackPanel { Orientation = Orientation.Horizontal };
            if (NavIcon(p.Key) is FrameworkElement icon) row.Children.Add(new Border { Width = 30, Child = icon, HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Center });
            else row.Children.Add(new TextBlock { Text = p.Glyph, FontFamily = new FontFamily("Segoe MDL2 Assets"), FontSize = 15, Width = 30, VerticalAlignment = VerticalAlignment.Center, Foreground = (Brush)FindResource("Accent") });
            row.Children.Add(new TextBlock { Text = p.Title, FontSize = 13.5, VerticalAlignment = VerticalAlignment.Center });
            Nav.Items.Add(new ListBoxItem { Content = row, Tag = p });
        }
        if (!File.Exists(Path.Combine(_scriptsDir, "EFD.ps1")))
            Log($"[!] EFD scripts not found (looked in {_scriptsDir}). Reinstall EFD.", true);
        _currentRun = _collectionRun = FindLatestRun();
        Nav.SelectedIndex = 0;
        // Prepare the search index in the background so the logo search opens instantly.
        Loaded += (_, _) => RefreshSearchIndex();
        // Reports list prepared in the background too, so the Reports page opens with no delay.
        Loaded += (_, _) => { string root = _settings.EvidenceRoot; _ = Task.Run(() => { try { var t = BuildReportsTable(root); Dispatcher.BeginInvoke(() => _reportsTable ??= t); } catch { } }); };
        // Administrator password: asked when EFD opens (and after the idle time); the badge sets it.
        if (AdminLock.Load() != null) ((UIElement)Content).Visibility = Visibility.Hidden;   // nothing shows before the password
        ContentRendered += (_, _) => InitAdminLock();
        AdminBadge.Cursor = Cursors.Hand;
        AdminBadge.MouseLeftButtonUp += (_, _) => AdminPasswordDialog();
    }

    // ================================================================ pages

    List<Page> BuildPages() => new()
    {
        new Page { Key = "overview", Title = "Overview", Glyph = "",
            Description = "Latest verdict and findings from every check in the collection (darkweb, malware, file/URL check, app updates). Click a tile or a donut slice to filter the list; select a finding for its MITRE ATT&CK technique and recommended action. Ctrl+A selects all rows to delete or export (CSV / PDF / Excel)." },
        new Page { Key = "darkweb", Title = "Darkweb Investigation", Glyph = "", Script = "EFD.ps1", Prefer = "Darkweb_Indicators.csv",
            Description = "Tor and I2P software, onion services, anonymizer processes and connections, .onion and tor2web traces in DNS and browser history, and IOC matches. Read-only. Below: check a single file or URL without opening it.",
            Options = {
                new Opt { Label = "IOC file", Arg = "-IocFile", Kind = OptKind.File, FromSettings = s => EffIoc() },
                new Opt { Label = "Tor relay list", Arg = "-TorRelayList", Kind = OptKind.File, FromSettings = s => EffRelay() },
                new Opt { Label = "Fetch live Tor relay list", Arg = "-FetchTorRelays", Kind = OptKind.Switch },
            } },
        new Page { Key = "malware", Title = "Malware Scan", Glyph = "", Script = "EFD_Scan.ps1", Prefer = "Malware_Indicators.csv",
            Description = "Heuristics, known-bad hashes, VirusTotal (hashes only), YARA rules, then a Microsoft Defender scan. Tick drives or choose a folder to scan ONLY those (default folders and running processes are then skipped; Defender runs a custom scan on them unless Full is chosen). Choose None to keep the host untouched. Hash list, YARA rules and Tools come from IOCs & YARA Rules / Settings.",
            Options = {
                new Opt { Label = "Defender scan", Arg = "-ScanType", Kind = OptKind.Choice, Choices = new[] { "Quick", "Full", "Custom", "None" }, FromSettings = s => s.DefaultScanType },
                new Opt { Label = "Whole drives (fixed and removable)", Arg = "-ScanPath", Kind = OptKind.Drives, Tip = "Every file on the ticked drives is examined (up to 500,000 files) and Defender scans each drive" },
                new Opt { Label = "Scan folder", Arg = "-ScanPath", Kind = OptKind.Folder, Tip = "Scan only this folder: default folders and running processes are skipped, Defender runs a custom scan on it" },
                new Opt { Label = "Skip signature update", Arg = "-SkipSignatureUpdate", Kind = OptKind.Switch },
            } },
        new Page { Key = "triage", Title = "Triage Collection", Glyph = "", Script = "WE_IR.ps1", Prefer = "EFD_Verdict.txt",
            Description = "Full volatile collection: processes, network, users, services, tasks, Run keys, Defender, event logs, plus darkweb checks. Hashed and zipped for chain of custody.",
            Options = {
                new Opt { Label = "Max events per log", Arg = "-MaxEvents", Kind = OptKind.Number, Default = "5000" },
                new Opt { Label = "Include malware scan", Arg = "-MalwareScan", Kind = OptKind.Switch },
                new Opt { Label = "Defender scan", Arg = "-ScanType", Kind = OptKind.Choice, Choices = new[] { "Quick", "Full", "None" }, FromSettings = s => s.DefaultScanType == "Custom" ? "Quick" : s.DefaultScanType },
                new Opt { Label = "IOC file", Arg = "-IocFile", Kind = OptKind.File, FromSettings = s => EffIoc() },
                new Opt { Label = "Hash list", Arg = "-HashListFile", Kind = OptKind.File, FromSettings = s => EffHash() },
                new Opt { Label = "Skip darkweb checks", Arg = "-SkipDarkweb", Kind = OptKind.Switch },
                new Opt { Label = "No zip", Arg = "-NoZip", Kind = OptKind.Switch },
            } },
        new Page { Key = "quick", Title = "Quick Triage", Glyph = "", Script = "quick_triage.ps1", Prefer = "Processes.csv",
            Description = "Seconds-long first look: processes, connections, local users and sessions." },
        new Page { Key = "persistence", Title = "Persistence", Glyph = "", Script = "persistence_checks.ps1", Prefer = "Registry_Autostarts.csv",
            Description = "Scheduled tasks, services, WMI subscriptions, registry autostarts, startup folders, and Autoruns when autorunsc is in the Tools folder.",
            Options = { new Opt { Label = "Tools folder", Arg = "-ToolsPath", Kind = OptKind.Folder, FromSettings = s => s.ToolsPath } } },
        new Page { Key = "updates", Title = "App Updates", Glyph = "\uE896", Script = "EFD_Software.ps1", Prefer = "Software_Updates.csv",
            Description = "Installed applications (all users) compared with minimum safe versions and winget. Outdated apps become findings (High when the family has known exploited vulnerabilities). Select a row and click Update.",
            Options = {
                new Opt { Label = "Skip winget check", Arg = "-SkipWinget", Kind = OptKind.Switch, Tip = "Only compare with the bundled minimum safe versions" },
            } },
        new Page { Key = "threats", Title = "Threat Hunt", Glyph = "\uE7BA", Script = "EFD_Threats.ps1", Prefer = "Threats_Indicators.csv",
            Description = "Botnet / C2 beaconing (regular-interval connections, DGA-looking domains, C2 ports), the latest ransomware families (notes, extensions, shadow-copy and recovery sabotage, vulnerable drivers), crypto miners, pools and wallets, and AI / LLM tools, local models and exposed AI API keys. Read-only.",
            Options = {
                new Opt { Label = "Connection sampling (s)", Arg = "-SampleSeconds", Kind = OptKind.Number, Default = "60", Tip = "How long to watch connections for beaconing (10-600 s)" },
            } },
        new Page { Key = "assess", Title = "Vulnerability Assessment", Glyph = "\uE9D9", Script = "EFD_Assess.ps1", Prefer = "Assessment_Indicators.csv",
            Description = "EFD's own AI-assisted assessment of this computer: missing patches, unsupported Windows, outdated apps, Defender, firewall, SMB/RDP/LLMNR, BitLocker, TLS, LSA protection, accounts, shares, listening services and logging. Scored 0-100 and mapped to OWASP Top 10:2025. Read-only, local only, nothing is exploited. The AI summary uses the analyst chosen in Settings.",
            Options = {
                new Opt { Label = "Skip Windows Update search", Arg = "-SkipWindowsUpdate", Kind = OptKind.Switch, Tip = "Faster: do not ask Windows Update for pending updates" },
                new Opt { Label = "Skip installed-app check", Arg = "-SkipApps", Kind = OptKind.Switch },
                new Opt { Label = "AI analyst", Arg = "-LlmProvider", Kind = OptKind.Choice, Choices = new[] { "none", "ollama", "openai-compatible", "claude" }, FromSettings = s => s.LlmProvider, Tip = "Set the server address, model and key in Settings" },
            } },
        new Page { Key = "bench", Title = "Detection Test Bench", Glyph = "\uE9F9", Script = "EFD_TestBench.ps1", Prefer = "TestBench_Results.csv",
            Description = "Measures how well Threat Hunt detects threats on THIS computer. It runs a baseline hunt, plants harmless test artifacts (ransom-note and encrypted-file look-alikes, a fake API key, a C2-style named pipe, a miner-style and an encoded-PowerShell command line, a look-alike process name, random DNS lookups, a regular check-in), hunts again, scores what was caught, and removes everything it planted. Run as administrator.",
            Options = {
                new Opt { Label = "Connection sampling (s)", Arg = "-SampleSeconds", Kind = OptKind.Number, Default = "60", Tip = "Sampling for each of the two hunts (30-300 s)" },
                new Opt { Label = "No network tests", Arg = "-NoNetwork", Kind = OptKind.Switch, Tip = "Skip the DNS-lookup and check-in tests (no traffic leaves the computer)" },
                new Opt { Label = "Include EICAR test file", Arg = "-IncludeEicar", Kind = OptKind.Switch, Tip = "Writes the harmless EICAR antivirus test file so Defender raises a real (test) alert" },
            } },
        new Page { Key = "owasp", Title = "OWASP Top 10", Glyph = "\uEA18",
            Description = "Findings of the latest collection mapped to the OWASP Top 10:2025, next to MITRE ATT&CK. Click a category to show only its findings; click it again (or Show all) to clear the filter." },
        new Page { Key = "netcap", Title = "Network Capture", Glyph = "", Script = "netcap.ps1", Prefer = "Network_Devices.csv",
            Description = "Discover devices: ping sweep and ARP on the chosen adapter's subnet (max /24), names, OS and device-type guesses, plus OS and browsers reported by enrolled EFD Agents. Packet capture: netsh trace (convert the .etl with etl2pcapng). Only scan networks you own or administer.",
            Options = {
                new Opt { Label = "Mode", Arg = "-Mode", Kind = OptKind.Choice, Choices = new[] { "Discover", "Capture" } },
                new Opt { Label = "Adapter (up)", Arg = "-Adapter", Kind = OptKind.Adapter, Tip = "Wi-Fi or Ethernet adapter whose subnet is scanned" },
                new Opt { Label = "Quick port probe (135, 139, 445, 22, 62078)", Arg = "-PortProbe", Kind = OptKind.Switch },
                new Opt { Label = "Capture duration (s)", Arg = "-Duration", Kind = OptKind.Number, Default = "60" },
                new Opt { Label = "Capture max size (MB)", Arg = "-MaxSizeMB", Kind = OptKind.Number, Default = "512" },
            } },
        new Page { Key = "memdump", Title = "Memory Dump", Glyph = "", Script = "memdump.ps1",
            Description = "Process memory dump with ProcDump (place procdump64.exe in the Tools folder). Leave PID empty to dump LSASS. Dumps are highly sensitive evidence.",
            Options = {
                new Opt { Label = "Process ID", Arg = "-ProcessId", Kind = OptKind.Number, Default = "" },
                new Opt { Label = "Tools folder", Arg = "-ToolsPath", Kind = OptKind.Folder, FromSettings = s => s.ToolsPath },
            } },
        new Page { Key = "timeline", Title = "Forensic Timeline", Glyph = "\uE81C", Script = "EFD_Timeline.ps1", Prefer = "Timeline.csv",
            Description = "One sorted timeline: Prefetch, process creation (4688), logons (4624), service installs (7045), Defender detections, USB devices, scheduled tasks, plus file times and browser-history hits of the loaded collection. Use Search and the severity filter to narrow it. Read-only.",
            Options = { new Opt { Label = "Days back", Arg = "-Days", Kind = OptKind.Number, Default = "30" } } },
        new Page { Key = "registry", Title = "Registry Search", Glyph = "\uE721", Script = "EFD_Respond.ps1", Prefer = "Registry_Search.csv",
            Description = "Search registry key names, value names and data (autostart keys, services, software and user hives by default). Select a hit to delete it: a .reg backup is exported to C:\\EFD_Quarantine\\registry first.",
            Options = {
                new Opt { Label = "Search for", Arg = "-Query", Kind = OptKind.Text, Tip = "e.g. onion, tor.exe, a file or task name (2+ characters)" },
                new Opt { Label = "Under key (optional)", Arg = "-Key", Kind = OptKind.Text, Tip = "e.g. HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" },
            } },
        new Page { Key = "intel", Title = "Threat Intel Feeds", Glyph = "\uE774", Script = "EFD_Feeds.ps1", Prefer = "Feeds_Status.csv",
            Description = "Download URLhaus, ThreatFox, MalwareBazaar (recent SHA-256), Feodo Tracker C2 IPs and the Tor exit list into the local IOC store used by every scan and the file/URL check (also offline, from the cache). abuse.ch feeds need a free Auth-Key (Settings). Use Schedule for a daily update.",
            Options = { new Opt { Label = "Use the cache only (offline)", Arg = "-Offline", Kind = OptKind.Switch } } },
        new Page { Key = "quarantine", Title = "Quarantine", Glyph = "",
            Description = "Contain what the scans found: stop processes, move files into the locked EFD quarantine (restorable) and block IPs in Windows Firewall. Every action asks first and is logged." },
        new Page { Key = "iocs", Title = "IOCs & YARA Rules", Glyph = "",
            Description = "Threat intel used by the scans: IOC list, known-bad hashes, Tor relay list and YARA rules." },
        new Page { Key = "reports", Title = "Reports", Glyph = "",
            Description = "Every collection under the evidence folder, newest first. Select one to see its summary, open it or load its findings." },
        new Page { Key = "settings", Title = "Settings", Glyph = "",
            Description = "Where evidence goes and the defaults the scans use." },
    };

    void Nav_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (Nav.SelectedItem is ListBoxItem item && item.Tag is Page p) ShowPage(p);
    }

    void ShowPage(Page p)
    {
        _page = p;
        PulseCenter();
        _tileFilter = null;
        _owaspFilter = null;
        PageTitle.Text = p.Title;
        PageDesc.Text = p.Description;
        PageHost.Content = null;
        ActionBar.Children.Clear();
        FileCombo.Visibility = Visibility.Visible;
        ClearDetails();

        _breakdownOn = false;
        if (!p.IsCustom)
        {
            var opts = BuildOptions(p);
            if (p.Key == "darkweb") PageHost.Content = new StackPanel { Children = { opts, BuildUrlCheck() } };
            else if (p.Key == "netcap") PageHost.Content = new StackPanel { Children = { Notice("Only scan networks you own or administer. Discovery sends ping, ARP, NetBIOS and (optional) TCP probes to every address in the subnet."), opts } };
            else PageHost.Content = opts;
            var run = new Button { Content = "Run " + p.Title, Style = (Style)FindResource("Primary") };
            run.Click += async (_, _) => await RunPage(p);
            ActionBar.Children.Add(run);
            if (p.Key == "updates")
            {
                var upd = new Button { Content = "Update selected apps", ToolTip = "Select outdated apps in the list (Ctrl+A, Shift+click or drag), then update them one by one with winget" };
                upd.Click += async (_, _) => await UpdateApps(SelectedRows());
                ActionBar.Children.Add(upd);
            }
            if (p.Key == "malware" || p.Key == "updates" || p.Key == "intel")
            {
                var sch = new Button { Content = "Schedule...", ToolTip = "Run this scan automatically (Windows Scheduled Task as SYSTEM)" };
                sch.Click += (_, _) => ShowSchedule(p);
                ActionBar.Children.Add(sch);
            }
            LoadPageResults(p);
            UpdateDeleteAllButton();
            return;
        }
        UpdateDeleteAllButton();
        // Custom pages work on the latest collection, not on the folder a feature page showed last.
        _currentRun = _collectionRun ?? _currentRun;
        EmptyState.Visibility = Visibility.Collapsed;
        switch (p.Key)
        {
            case "overview": ShowOverview(); break;
            case "quarantine": ShowQuarantine(); break;
            case "iocs": ShowIocs(); break;
            case "reports": ShowReports(); break;
            case "settings": ShowSettings(); break;
            case "owasp": ShowOwasp(); break;
        }
    }

    FrameworkElement BuildOptions(Page p)
    {
        var wrap = new WrapPanel();
        foreach (var o in p.Options)
        {
            string initial = o.FromSettings?.Invoke(_settings) ?? o.Default ?? "";
            var box = new StackPanel { Margin = new Thickness(0, 0, 16, 8) };
            if (o.Kind == OptKind.Switch)
            {
                o.Editor = new CheckBox { Content = o.Label, ToolTip = o.Tip, Margin = new Thickness(0, 18, 0, 0) };
                box.Children.Add(o.Editor);
            }
            else
            {
                box.Children.Add(new TextBlock { Text = o.Label, Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 0, 0, 3) });
                if (o.Kind == OptKind.Drives)
                {
                    var dw = new WrapPanel { ToolTip = o.Tip, MaxWidth = 640 };
                    foreach (var d in ReadyDrives())
                        dw.Children.Add(new CheckBox { Content = d.label, Tag = d.root, Margin = new Thickness(0, 2, 14, 2) });
                    if (dw.Children.Count == 0) dw.Children.Add(new TextBlock { Text = "No ready fixed or removable drives", Foreground = (Brush)FindResource("Muted") });
                    o.Editor = dw;
                }
                else if (o.Kind == OptKind.Adapter)
                {
                    var cb = new ComboBox { ToolTip = o.Tip, MinWidth = 260 };
                    foreach (var a in UpAdapters()) cb.Items.Add(new ComboBoxItem { Content = a.label, Tag = a.name });
                    if (cb.Items.Count == 0) cb.Items.Add(new ComboBoxItem { Content = "(no Wi-Fi or Ethernet adapter is up)", Tag = "" });
                    cb.SelectedIndex = 0;
                    o.Editor = cb;
                }
                else if (o.Kind == OptKind.Choice)
                {
                    var cb = new ComboBox { ItemsSource = o.Choices, SelectedItem = o.Choices.Contains(initial) ? initial : o.Choices[0], ToolTip = o.Tip };
                    o.Editor = cb;
                }
                else if (o.Kind == OptKind.File || o.Kind == OptKind.Folder)
                {
                    var tb = new TextBox { Text = initial, Width = 250, ToolTip = o.Tip };
                    var browse = new Button { Content = "...", Padding = new Thickness(8, 3, 8, 3), Margin = new Thickness(4, 0, 0, 0) };
                    var kind = o.Kind;
                    browse.Click += (_, _) => { var v = kind == OptKind.File ? PickFile() : PickFolder(); if (v != null) tb.Text = v; };
                    var dp = new DockPanel();
                    DockPanel.SetDock(browse, Dock.Right);
                    dp.Children.Add(browse);
                    dp.Children.Add(tb);
                    o.Editor = dp;
                }
                else o.Editor = new TextBox { Text = initial, Width = o.Kind == OptKind.Number ? 90 : 200, ToolTip = o.Tip };
                box.Children.Add(o.Editor);
            }
            wrap.Children.Add(box);
        }
        return wrap;
    }

    // ================================================================ running scripts

    string CaseRoot()
    {
        string name = string.Join("_", CaseBox.Text.Trim().Split(Path.GetInvalidFileNameChars(), StringSplitOptions.RemoveEmptyEntries));
        if (string.IsNullOrWhiteSpace(name)) name = "Case_" + DateTime.Now.ToString("yyyyMMdd");
        string root = Path.Combine(_settings.EvidenceRoot, name);
        Directory.CreateDirectory(root);
        return root;
    }

    Dictionary<string, string> Env()
    {
        var env = new Dictionary<string, string>();
        if (!string.IsNullOrWhiteSpace(_settings.VirusTotalKey)) env["EFD_VT_API_KEY"] = _settings.VirusTotalKey;
        if (!string.IsNullOrWhiteSpace(_settings.AbuseChKey)) env["EFD_ABUSECH_KEY"] = _settings.AbuseChKey;
        if (!string.IsNullOrWhiteSpace(_settings.LlmKey)) env["EFD_LLM_KEY"] = _settings.LlmKey;
        return env;
    }

    async Task RunPage(Page p)
    {
        var args = new List<string>();
        foreach (var o in p.Options)
        {
            string v = o.Value;
            if (string.IsNullOrEmpty(v)) continue;
            if (o.Kind == OptKind.Switch) args.Add(o.Arg);
            else { args.Add(o.Arg); args.Add(v); }
        }
        if (p.Key == "memdump" && !args.Contains("-ProcessId")) { args.Add("-ProcessName"); args.Add("lsass"); }
        if (p.Key == "malware" && !PrepareMalwareArgs(args)) return;
        if (p.Key == "netcap" && !PrepareNetcapArgs(args)) return;
        if (p.Key == "registry")
        {
            if ((ArgValue(args, "-Query") ?? "").Length < 2) { MessageBox.Show("Type at least 2 characters to search for.", "EFD"); return; }
            args.InsertRange(0, new[] { "-Action", "RegSearch", "-MaxResults", "2000" });
        }
        if (p.Key == "assess" && (ArgValue(args, "-LlmProvider") ?? "none") != "none")
        {
            if (_settings.LlmEndpoint.Length > 0) { args.Add("-LlmEndpoint"); args.Add(_settings.LlmEndpoint); }
            if (_settings.LlmModel.Length > 0) { args.Add("-LlmModel"); args.Add(_settings.LlmModel); }
        }
        if (p.Key == "timeline" && _collectionRun != null && Directory.Exists(_collectionRun)) { args.Add("-RunFolder"); args.Add(_collectionRun); }
        string root = CaseRoot();
        args.Add("-OutputRoot"); args.Add(root);
        await RunScripts(p.Title, new[] { (p.Script, args) }, root, p.Prefer);
    }

    static string ArgValue(List<string> args, string name)
    {
        int i = args.IndexOf(name);
        return i >= 0 && i + 1 < args.Count ? args[i + 1] : null;
    }

    static void SetArg(List<string> args, string name, string value)
    {
        for (int i = args.IndexOf(name); i >= 0; i = args.IndexOf(name)) args.RemoveRange(i, i + 1 < args.Count && !args[i + 1].StartsWith("-") ? 2 : 1);
        if (value != null) { args.Add(name); args.Add(value); }
    }

    // Malware page: whole drives + folder become one -ScanPath; hash list, YARA rules and Tools come from settings / the signature pack.
    bool PrepareMalwareArgs(List<string> args)
    {
        var paths = new List<string>();
        for (int i = 0; i < args.Count - 1; i++)
            if (args[i] == "-ScanPath") paths.AddRange(args[i + 1].Split('|', StringSplitOptions.RemoveEmptyEntries));
        var drives = paths.Where(x => Regex.IsMatch(x, @"^[A-Za-z]:\\$")).ToList();
        SetArg(args, "-ScanPath", paths.Count > 0 ? string.Join("|", paths.Distinct(StringComparer.OrdinalIgnoreCase)) : null);
        if (drives.Count > 0)
        {
            SetArg(args, "-MaxFiles", "500000");
            string st = ArgValue(args, "-ScanType") ?? "Quick";
            if (st != "None")
            {
                if (MessageBox.Show($"Scan the whole of {string.Join(", ", drives)}?\n\nEvery executable file on the drive(s) is hashed and checked (up to 500,000 files), then Microsoft Defender runs a custom scan of each drive. This can take a long time and Defender may quarantine files it detects.",
                    "EFD - whole-drive scan", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return false;
                if (st != "Custom") Log($"[i] Drives selected: Defender runs a custom scan per drive instead of a {st.ToLower()} scan.", false);
                SetArg(args, "-ScanType", "Custom");
            }
        }
        else if (ArgValue(args, "-ScanType") == "Custom" && paths.Count == 0)
        {
            MessageBox.Show("Custom needs a drive or a folder to scan.", "EFD"); return false;
        }
        if (paths.Count > 0)
        {
            if ((ArgValue(args, "-ScanType") ?? "Quick") == "Quick") SetArg(args, "-ScanType", "Custom");
            string dt = ArgValue(args, "-ScanType") ?? "Custom";
            Log($"[i] Scope: ONLY {string.Join(", ", paths.Distinct(StringComparer.OrdinalIgnoreCase))}. Default system folders (ProgramData, Startup, PerfLogs, user AppData) and running process images are not included.", false);
            Log(dt == "Custom" ? "[i] Defender: custom scan of the chosen folder(s)/drive(s)." : dt == "Full" ? "[i] Defender: full scan (whole computer) as chosen." : "[i] Defender: no scan (None).", false);
        }
        else Log("[i] Scope: default system and user folders plus running process images.", false);
        if (File.Exists(EffHash())) SetArg(args, "-HashListFile", EffHash());
        if (!string.IsNullOrWhiteSpace(_settings.YaraRules) && Directory.Exists(_settings.YaraRules)) SetArg(args, "-YaraRules", _settings.YaraRules);
        if (!string.IsNullOrWhiteSpace(_settings.ToolsPath) && Directory.Exists(_settings.ToolsPath)) SetArg(args, "-ToolsPath", _settings.ToolsPath);
        return true;
    }

    bool PrepareNetcapArgs(List<string> args)
    {
        if ((ArgValue(args, "-Mode") ?? "Discover") == "Discover")
        {
            if (string.IsNullOrEmpty(ArgValue(args, "-Adapter"))) { MessageBox.Show("Choose a Wi-Fi or Ethernet adapter that is up.", "EFD"); return false; }
            if (MessageBox.Show("Only scan networks you own or administer.\n\nDiscover devices on the subnet of " + ArgValue(args, "-Adapter") + " (at most 254 addresses)?",
                "EFD - discover devices", MessageBoxButton.OKCancel, MessageBoxImage.Warning) != MessageBoxResult.OK) return false;
            SetArg(args, "-Duration", null); SetArg(args, "-MaxSizeMB", null);
        }
        else { SetArg(args, "-Adapter", null); SetArg(args, "-PortProbe", null); }
        return true;
    }

    static List<(string root, string label)> ReadyDrives()
    {
        var list = new List<(string, string)>();
        try
        {
            foreach (var d in DriveInfo.GetDrives())
            {
                try
                {
                    if (!d.IsReady || (d.DriveType != DriveType.Fixed && d.DriveType != DriveType.Removable)) continue;
                    string name = d.VolumeLabel;
                    list.Add((d.RootDirectory.FullName, $"{d.Name.TrimEnd('\\')} {(name.Length > 0 ? name + " " : "")}({d.DriveType}, {d.TotalSize / 1e9:0} GB)"));
                }
                catch { }
            }
        }
        catch { }
        return list;
    }

    static List<(string name, string label)> UpAdapters()
    {
        var list = new List<(string, string)>();
        try
        {
            foreach (var n in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (n.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                var t = n.NetworkInterfaceType;
                bool wifi = t == System.Net.NetworkInformation.NetworkInterfaceType.Wireless80211;
                bool eth = t is System.Net.NetworkInformation.NetworkInterfaceType.Ethernet or System.Net.NetworkInformation.NetworkInterfaceType.GigabitEthernet or System.Net.NetworkInformation.NetworkInterfaceType.FastEthernetT;
                if (!wifi && !eth) continue;
                var v4 = n.GetIPProperties().UnicastAddresses.FirstOrDefault(a => a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && !a.Address.ToString().StartsWith("169.254."));
                if (v4 == null) continue;
                list.Add((n.Name, $"{n.Name} ({(wifi ? "Wi-Fi" : "Ethernet")}) {v4.Address}/{v4.PrefixLength}"));
            }
        }
        catch { }
        return list.OrderBy(x => x.Item1.Contains("vEthernet") ? 1 : 0).ToList();
    }

    Border Notice(string text) => new()
    {
        Child = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, Foreground = new SolidColorBrush(Color.FromRgb(0xFD, 0xE6, 0x8A)), FontWeight = FontWeights.SemiBold },
        Background = new SolidColorBrush(Color.FromRgb(0x42, 0x2C, 0x06)), BorderBrush = new SolidColorBrush(Color.FromRgb(0xB4, 0x53, 0x09)), BorderThickness = new Thickness(1),
        CornerRadius = new CornerRadius(6), Padding = new Thickness(10, 6, 10, 6), Margin = new Thickness(0, 0, 0, 10), HorizontalAlignment = HorizontalAlignment.Left,
    };

    // ---------------- Darkweb: check one file or URL (static analysis; nothing is opened or fetched)

    FrameworkElement BuildUrlCheck()
    {
        var sp = new StackPanel();
        sp.Children.Add(new TextBlock { Text = "CHECK A FILE OR URL", Foreground = (Brush)FindResource("Accent"), FontWeight = FontWeights.Bold, FontSize = 12 });
        sp.Children.Add(new TextBlock { Text = "Static check only: the address is never opened or fetched and Tor is never started. Detects onion v2/v3, tor2web gateways, IOC matches, IP-literal, punycode and suspicious-TLD links. Files: txt, csv, html, json, browser history exports, Tor Browser / Firefox places.sqlite or Chrome History (URLs are read from the raw file).",
            TextWrapping = TextWrapping.Wrap, Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 2, 0, 6), MaxWidth = 900, HorizontalAlignment = HorizontalAlignment.Left });
        var row = new StackPanel { Orientation = Orientation.Horizontal };
        var input = new TextBox { Width = 460, ToolTip = "Paste a URL (or a domain), or choose a file" };
        var pick = new Button { Content = "File...", Margin = new Thickness(4, 0, 0, 0) };
        pick.Click += (_, _) =>
        {
            var d = new OpenFileDialog { Filter = "URL lists and history|*.txt;*.csv;*.html;*.htm;*.json;*.sqlite;History|All files|*.*" };
            if (d.ShowDialog(this) == true) input.Text = d.FileName;
        };
        var go = new Button { Content = "Check file or URL", Style = (Style)FindResource("Primary"), Margin = new Thickness(8, 0, 0, 0) };
        go.Click += async (_, _) => await RunUrlCheck(input.Text.Trim());
        row.Children.Add(input); row.Children.Add(pick); row.Children.Add(go);
        sp.Children.Add(row);
        bool vt = !string.IsNullOrWhiteSpace(_settings.VirusTotalKey);
        sp.Children.Add(new TextBlock { Text = vt ? "VirusTotal lookup: on (URL id / file SHA-256 only; key from Settings)" : "VirusTotal lookup: off (add an API key in Settings to enable)",
            Foreground = (Brush)FindResource("Muted"), FontSize = 11, Margin = new Thickness(0, 4, 0, 0) });
        return new Border { Child = sp, BorderBrush = (Brush)FindResource("Line"), BorderThickness = new Thickness(0, 1, 0, 0), Padding = new Thickness(0, 10, 0, 0), Margin = new Thickness(0, 4, 0, 0) };
    }

    async Task RunUrlCheck(string input)
    {
        if (input.Length == 0) { MessageBox.Show("Paste a URL or choose a file first.", "EFD"); return; }
        var args = new List<string>();
        if (File.Exists(input)) { args.Add("-InputFile"); args.Add(input); }
        else if (input.Length > 4096 || input.Contains('\n')) { MessageBox.Show("Paste one URL, or save a list to a file and choose the file.", "EFD"); return; }
        else { args.Add("-Url"); args.Add(input); }
        if (File.Exists(EffIoc())) { args.Add("-IocFile"); args.Add(EffIoc()); }
        string root = CaseRoot();
        args.Add("-OutputRoot"); args.Add(root);
        await RunScripts("File/URL check", new[] { ("EFD_Check.ps1", args) }, root, "UrlCheck_Indicators.csv");
    }

    async Task RunScripts(string title, IEnumerable<(string script, List<string> args)> steps, string root, string prefer, List<int> codes = null)
    {
        if (_runner.IsRunning) { MessageBox.Show("A run is already in progress.", "EFD"); return; }
        SetBusy(true, title + " running...");
        _runner.ResetCancel();
        var started = DateTime.Now.AddSeconds(-2);
        int code = 0;
        try
        {
            foreach (var (script, args) in steps)
            {
                if (_runner.Cancelled) break; // Stop run ends the whole run, not only the current script
                string path = Path.Combine(_scriptsDir, script);
                if (!File.Exists(path)) { Log("[!] Missing script: " + path, true); code = -1; break; }
                Log($"> {script} {string.Join(" ", args.Select(a => a.Contains(' ') ? "\"" + a + "\"" : a))}", false);
                code = await _runner.RunAsync(path, args, Env(), (line, err) => Dispatcher.BeginInvoke(() => Log(line, err)));
                if (_runner.Cancelled) { Log($"[{script} stopped by user]", true); break; }
                Log($"[{script} exited with code {code}]", code != 0);
                codes?.Add(code);
            }
        }
        catch (Exception ex) { Log("[!] " + ex.Message, true); code = -1; }
        SetBusy(false, _runner.Cancelled ? $"{title} stopped by user at {DateTime.Now:HH:mm:ss}" : $"{title} finished at {DateTime.Now:HH:mm:ss}");
        RefreshSearchIndex();

        var newest = new DirectoryInfo(root).Exists
            ? new DirectoryInfo(root).GetDirectories().Where(d => d.LastWriteTime >= started).OrderByDescending(d => d.LastWriteTime).FirstOrDefault()
            : null;
        if (newest != null)
        {
            _currentRun = newest.FullName;
            if (Directory.EnumerateFiles(newest.FullName, "*_Indicators.csv").Any()) _collectionRun = newest.FullName;
            if (_page != null && !_page.IsCustom) LoadPageResults(_page, newest.FullName);
            else if (_page?.Key == "overview") ShowOverview();
            UpdateVerdict(_currentRun);
        }
    }

    async void QuickCheck_Click(object sender, RoutedEventArgs e)
    {
        string root = CaseRoot();
        string run = Path.Combine(root, "Quick_" + Environment.MachineName + "_" + DateTime.Now.ToString("yyyyMMdd_HHmmss"));
        Directory.CreateDirectory(run);
        var dark = new List<string> { "-OutputPath", run };
        if (File.Exists(EffIoc())) { dark.Add("-IocFile"); dark.Add(EffIoc()); }
        var scan = new List<string> { "-OutputPath", run, "-ScanType", "None" };
        if (File.Exists(EffHash())) { scan.Add("-HashListFile"); scan.Add(EffHash()); }
        var hunt = new List<string> { "-OutputPath", run, "-SampleSeconds", "20" };
        await RunScripts("Quick check", new[] { ("EFD.ps1", dark), ("EFD_Threats.ps1", hunt), ("EFD_Scan.ps1", scan) }, root, null);
        GoTo("overview");
    }

    async void FullRun_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show("Run a full investigation?\n\nTriage collection, darkweb checks and a malware scan with a Microsoft Defender "
            + _settings.DefaultScanType.ToLower() + " scan. Defender may quarantine files it detects.\nThis can take several minutes.",
            "EFD", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return;
        string root = CaseRoot();
        var args = new List<string> { "-OutputRoot", root, "-MalwareScan", "-ScanType", _settings.DefaultScanType == "Custom" ? "Quick" : _settings.DefaultScanType };
        if (File.Exists(EffIoc())) { args.Add("-IocFile"); args.Add(EffIoc()); }
        if (File.Exists(EffHash())) { args.Add("-HashListFile"); args.Add(EffHash()); }
        if (File.Exists(EffRelay())) { args.Add("-TorRelayList"); args.Add(EffRelay()); }
        await RunScripts("Full investigation", new[] { ("WE_IR.ps1", args) }, root, null);
        GoTo("overview");
    }

    // Stop run: ask Yes/No first, then stop everything at once (current script, its child processes, the remaining
    // steps of a multi-script run and a Defender scan it started).
    void Cancel_Click(object sender, RoutedEventArgs e)
    {
        if (!_runner.IsRunning && !CancelBtn.IsEnabled) return;
        if (MessageBox.Show(this, "Stop the running scan now?\n\nThe current script and any remaining steps are stopped immediately. Results collected so far stay in the case folder.",
                "EFD - Stop run", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        _runner.Cancel();
        CancelBtn.IsEnabled = false;
        StatusText.Text = "Stopping...";
        Log("[!] Run stopped by user.", true);
    }

    void SetBusy(bool busy, string status)
    {
        Busy.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        CancelBtn.IsEnabled = busy;
        QuickBtn.IsEnabled = FullBtn.IsEnabled = !busy;
        foreach (var b in ActionBar.Children.OfType<Button>()) b.IsEnabled = !busy;
        StatusText.Text = status;
    }

    void Log(string line, bool error)
    {
        Console.AppendText((error ? "! " : "") + line + Environment.NewLine);
        Console.ScrollToEnd();
    }

    void ClearConsole_Click(object sender, RoutedEventArgs e) => Console.Clear();

    void GoTo(string key)
    {
        for (int i = 0; i < Nav.Items.Count; i++)
            if (((Page)((ListBoxItem)Nav.Items[i]).Tag).Key == key)
            {
                if (Nav.SelectedIndex == i) ShowPage(_pages[i]); else Nav.SelectedIndex = i;
                return;
            }
    }

    // ================================================================ per-page results
    // Each feature page lists only its own output: the newest run folder (current case first, then the whole
    // evidence folder) that holds the page's anchor file, and only the page's own files from it.

    const string FilesView = "Evidence files (size and SHA-256)";

    static readonly Dictionary<string, (string[] anchors, string[] outputs, bool files)> PageOutputs = new()
    {
        ["darkweb"] = (new[] { "Darkweb_Indicators.csv", "UrlCheck_Indicators.csv" }, new[] { "Darkweb_*", "UrlCheck_*" }, false),
        ["malware"] = (new[] { "Malware_Indicators.csv" }, new[] { "Malware_*" }, false),
        ["triage"] = (new[] { "SystemInfo.txt" }, new[] { "*" }, true),
        ["quick"] = (new[] { "Processes.csv" }, new[] { "Processes.csv", "LocalUsers.csv", "LoggedOnSessions.txt", "TCP_Connections.csv" }, false),
        ["persistence"] = (new[] { "Registry_Autostarts.csv" }, new[] { "Autoruns.csv", "Registry_Autostarts.csv", "ScheduledTasks.csv", "Services.csv", "StartupItems.csv", "WMI_*.csv" }, false),
        ["updates"] = (new[] { "Software_Updates.csv", "Installed_Software.csv" }, new[] { "Software_*", "Installed_Software.csv" }, false),
        ["netcap"] = (new[] { "Network_Devices.csv", "netcap.etl" }, new[] { "Network_*" }, true),
        ["memdump"] = (new[] { "*.dmp" }, new[] { "SHA256.txt" }, true),
        ["timeline"] = (new[] { "Timeline.csv" }, new[] { "Timeline*" }, false),
        ["registry"] = (new[] { "Registry_Search.csv" }, new[] { "Registry_*" }, false),
        ["intel"] = (new[] { "Feeds_Status.csv" }, new[] { "Feeds_*" }, false),
        ["bench"] = (new[] { "TestBench_Results.csv" }, new[] { "TestBench_*" }, false),
        ["threats"] = (new[] { "Threats_Indicators.csv" }, new[] { "Threats_*" }, false),
        ["assess"] = (new[] { "Assessment_Indicators.csv" }, new[] { "Assessment_*", "Software_Indicators.csv", "Installed_Software.csv" }, false),
    };

    static bool Glob(string name, string pattern) =>
        Regex.IsMatch(name, "^" + Regex.Escape(pattern).Replace("\\*", ".*").Replace("\\?", ".") + "$", RegexOptions.IgnoreCase);

    string CaseDir()
    {
        string name = string.Join("_", CaseBox.Text.Trim().Split(Path.GetInvalidFileNameChars(), StringSplitOptions.RemoveEmptyEntries));
        return string.IsNullOrWhiteSpace(name) ? null : Path.Combine(_settings.EvidenceRoot, name);
    }

    string FindPageRun(Page p)
    {
        if (!PageOutputs.TryGetValue(p.Key, out var o)) return null;
        var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, MaxRecursionDepth = 4 };
        foreach (var root in new[] { CaseDir(), _settings.EvidenceRoot }.Where(r => r != null && Directory.Exists(r)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                var best = o.anchors.SelectMany(a => Directory.EnumerateFiles(root, a, opts))
                    .Where(f => !f.Contains(Path.DirectorySeparatorChar + "_Quarantine") && PageFolderOk(p.Key, Path.GetDirectoryName(f)))
                    .Select(f => new FileInfo(f)).OrderByDescending(f => f.LastWriteTimeUtc).FirstOrDefault();
                if (best != null) return best.DirectoryName;
            }
            catch { }
        }
        return null;
    }

    void LoadPageResults(Page p, string hint = null)
    {
        FileCombo.Items.Clear();
        if (!PageOutputs.TryGetValue(p.Key, out var o))
        {
            if (_currentRun != null) LoadRun(_currentRun, p.Prefer); else ShowTable(null);
            return;
        }
        string folder = null;
        try { if (hint != null && Directory.Exists(hint) && o.anchors.Any(a => Directory.EnumerateFiles(hint, a).Any())) folder = hint; } catch { }
        folder ??= FindPageRun(p);
        if (folder == null)
        {
            _currentRun = null;
            ShowEmpty(p, $"No {p.Title} results yet",
                $"Click \"Run {p.Title}\" above. This page lists only the results of {p.Title}; other checks keep their results on their own pages.");
            return;
        }
        _currentRun = folder;
        var files = Directory.GetFiles(folder).Select(Path.GetFileName)
            .Where(f => (f.EndsWith(".csv", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".txt", StringComparison.OrdinalIgnoreCase)) && o.outputs.Any(g => Glob(f, g)))
            .OrderBy(f => f).ToList();
        if (o.files) files.Insert(0, FilesView);
        foreach (var f in files) FileCombo.Items.Add(f);
        string pick = files.FirstOrDefault(f => p.Prefer != null && f.Equals(p.Prefer, StringComparison.OrdinalIgnoreCase))
                      ?? files.FirstOrDefault(f => f.EndsWith("_Indicators.csv"))
                      ?? (o.files && p.Key != "triage" ? FilesView : null)
                      ?? files.FirstOrDefault(f => f.EndsWith(".csv"))
                      ?? files.FirstOrDefault();
        if (pick == null) { ShowEmpty(p, $"No {p.Title} results yet", $"The latest {p.Title} folder has no result files: {folder}"); return; }
        FileCombo.SelectedItem = pick;
        if (files.Any(f => f.EndsWith("_Indicators.csv")) || File.Exists(Path.Combine(folder, "EFD_Verdict.txt"))) UpdateVerdict(folder);
        StatusText.Text = $"{p.Title}: {new DirectoryInfo(folder).Name}";
        UpdateDeleteAllButton();
    }

    void ShowEmpty(Page p, string title, string text)
    {
        Grid.ItemsSource = null;
        _view = null;
        Grid.Visibility = Visibility.Collapsed;
        TextView.Visibility = Visibility.Collapsed;
        EmptyState.Visibility = Visibility.Visible;
        EmptyTitle.Text = title;
        EmptyText.Text = text;
        EmptyIcon.Content = NavIcon(p?.Key, 46, "#7C6CF0");
        CountText.Text = "";
        StatusText.Text = title;
        ClearDetails();
        AddDetailText(text);
    }

    // Every file of a run folder with size and SHA-256 (from the run's manifest when it has one).
    DataTable FilesTable(string folder)
    {
        var t = new DataTable();
        foreach (var c in new[] { "File", "Size", "Modified", "SHA256", "Path" }) t.Columns.Add(c);
        var known = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            string man = Path.Combine(folder, "SHA256_Manifest.csv");
            if (File.Exists(man))
            {
                var mt = Csv.Load(man);
                if (mt.Columns.Contains("File") && mt.Columns.Contains("Hash"))
                    foreach (DataRow r in mt.Rows) known[r["File"]?.ToString() ?? ""] = r["Hash"]?.ToString() ?? "";
            }
            string s2 = Path.Combine(folder, "SHA256.txt");
            if (File.Exists(s2))
                foreach (var line in File.ReadAllLines(s2))
                {
                    var m = Regex.Match(line, @"^\s*([A-Fa-f0-9]{64})\s+\*?(.+?)\s*$");
                    if (m.Success) known[m.Groups[2].Value] = m.Groups[1].Value;
                }
        }
        catch { }
        foreach (var f in new DirectoryInfo(folder).GetFiles().OrderBy(f => f.Name))
        {
            string h = known.TryGetValue(f.Name, out var k) && k.Length == 64 ? k.ToUpperInvariant()
                : f.Length <= 64L * 1024 * 1024 ? Sha256File(f.FullName) : "(not hashed: over 64 MB and not in the manifest)";
            t.Rows.Add(f.Name, HumanSize(f.Length), f.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss"), h, f.FullName);
        }
        return t;
    }

    static string Sha256File(string path)
    {
        try { using var st = File.OpenRead(path); return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(st)); }
        catch (Exception ex) { return "(" + ex.Message + ")"; }
    }

    static string HumanSize(long b) => b >= 1L << 30 ? $"{b / (double)(1L << 30):0.0} GB" : b >= 1 << 20 ? $"{b / (double)(1 << 20):0.0} MB" : b >= 1024 ? $"{b / 1024.0:0.0} KB" : $"{b} B";

    // ================================================================ navigation icons
    // Original EFD line icons (24x24, stroked), drawn for this project; no third-party icon set is used.

    static string Circ(double cx, double cy, double r) => string.Format(System.Globalization.CultureInfo.InvariantCulture,
        "M{0},{1} A{2},{2} 0 1,1 {3},{1} A{2},{2} 0 1,1 {0},{1} Z ", cx + r, cy, r, cx - r);

    static readonly Dictionary<string, string> IconPaths = new()
    {
        ["overview"] = "M4,4 H10 V10 H4 Z M14,4 H20 V10 H14 Z M4,14 H10 V20 H4 Z M14,14 H20 V20 H14 Z",
        // Layered onion (darkweb) with a magnifier: an original EFD drawing, not the Tor Project logo.
        ["darkweb"] = "M7.75,2 C7.75,4.6 2.5,6.6 2.5,11.2 C2.5,14.6 4.8,17 7.75,17 C10.7,17 13,14.6 13,11.2 C13,6.6 7.75,4.6 7.75,2 Z " +
                      "M7.75,6 C7.75,7.8 5.2,9.2 5.2,11.8 C5.2,13.8 6.3,15 7.75,15 C9.2,15 10.3,13.8 10.3,11.8 C10.3,9.2 7.75,7.8 7.75,6 Z " +
                      "M7.75,9.6 C7.75,10.6 7,11.2 7,12.2 C7,12.8 7.3,13.2 7.75,13.2 C8.2,13.2 8.5,12.8 8.5,12.2 C8.5,11.2 7.75,10.6 7.75,9.6 Z " +
                      "M7.75,2 C8.6,1.1 9.7,0.9 10.8,1.2 " + Circ(16.6, 16.6, 3.4) + "M19.1,19.1 L22.2,22.2",
        ["malware"] = "M12,7 C9,7 8,9.5 8,12 L8,15 C8,18 10,20 12,20 C14,20 16,18 16,15 L16,12 C16,9.5 15,7 12,7 Z M12,9 V20 M9.5,4.5 L10.8,7.1 M14.5,4.5 L13.2,7.1 " +
                      "M8,12 H4 M16,12 H20 M8,16 L4.5,18 M16,16 L19.5,18 M8.4,9.5 L5,8 M15.6,9.5 L19,8",
        ["triage"] = "M9,4 H7 C5.9,4 5,4.9 5,6 V20 C5,21.1 5.9,22 7,22 H17 C18.1,22 19,21.1 19,20 V6 C19,4.9 18.1,4 17,4 H15 M9,2.5 H15 V5.5 H9 Z M8.5,13.5 L11,16 L15.5,11",
        ["quick"] = "M13,2.5 L5,13.5 H11 L10,21.5 L19,10 H13 Z",
        ["persistence"] = "M20,12 A8,8 0 1,1 17.66,6.34 M20,3.5 V7.5 H16 " + Circ(12, 12, 2.2),
        ["updates"] = "M12,3 V14 M7.5,9.5 L12,14 L16.5,9.5 M4,16 V20 H20 V16",
        ["netcap"] = Circ(12, 4.8, 2.2) + Circ(5, 19, 2.2) + Circ(19, 19, 2.2) + "M12,7 V12 M12,12 L6.6,17.4 M12,12 L17.4,17.4",
        ["memdump"] = "M7,7 H17 V17 H7 Z M10,10 H14 V14 H10 Z M9.5,3 V7 M14.5,3 V7 M9.5,17 V21 M14.5,17 V21 M3,9.5 H7 M3,14.5 H7 M17,9.5 H21 M17,14.5 H21",
        ["timeline"] = Circ(12, 12, 9) + "M12,7 V12 L15.5,14",
        ["registry"] = "M3.5,3.5 H10 V9 H3.5 Z M14,3.5 H20.5 V9 H14 Z M14,15 H20.5 V20.5 H14 Z M6.75,9 V17.75 H14 M10,6.25 H14",
        ["intel"] = "M4.9,19.1 A10,10 0 0,1 4.9,4.9 M19.1,4.9 A10,10 0 0,1 19.1,19.1 M7.8,16.2 A6,6 0 0,1 7.8,7.8 M16.2,7.8 A6,6 0 0,1 16.2,16.2 " + Circ(12, 12, 2),
        // Quarantine: a locked vault box with a padlock (contained, restorable files).
        ["quarantine"] = "M3.5,10 H20.5 V21 H3.5 Z M8,10 V6.5 C8,4.3 9.8,2.5 12,2.5 C14.2,2.5 16,4.3 16,6.5 V10 " + Circ(12, 14.6, 1.6) + "M12,16.2 V18.4",
        ["iocs"] = Circ(12, 12, 7.5) + Circ(12, 12, 2.5) + "M12,2 V5.5 M12,18.5 V22 M2,12 H5.5 M18.5,12 H22",
        ["reports"] = "M6,2.5 H14 L19,7.5 V21.5 H6 Z M14,2.5 V7.5 H19 M9,12.5 H16 M9,16.5 H14",
        ["settings"] = "M4,6 H20 M4,12 H20 M4,18 H20 " + Circ(9, 6, 2) + Circ(15, 12, 2) + Circ(8, 18, 2),
        ["threats"] = Circ(12, 12, 7.5) + Circ(12, 12, 3) + "M12,1.5 V6 M12,18 V22.5 M1.5,12 H6 M18,12 H22.5",
        // Vulnerability Assessment: a risk gauge (score meter) with its needle, like the assessment score gauge.
        ["assess"] = "M3,17 A9,9 0 0,1 21,17 M12,17 L16.2,10.8 " + Circ(12, 17, 1.4) + "M5.6,11.2 L7,12.2 M12,8 V9.7 M18.4,11.2 L17,12.2 M3,20.5 H21",
        ["bench"] = "M9,2.5 H15 M10,2.5 V9 L4.5,19 C4,20.2 4.7,21.5 6,21.5 H18 C19.3,21.5 20,20.2 19.5,19 L14,9 V2.5 M7,15 H17",
    };

    FrameworkElement NavIcon(string key, double size = 20, string color = null)
    {
        if (key == null || !IconPaths.TryGetValue(key, out var data)) return null;
        var brush = color != null ? (Brush)new BrushConverter().ConvertFromString(color) : (Brush)FindResource("Accent");
        var path = new System.Windows.Shapes.Path
        {
            Data = Geometry.Parse(data), Stroke = brush, StrokeThickness = 1.7,
            StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round, StrokeLineJoin = PenLineJoin.Round,
        };
        var canvas = new Canvas { Width = 24, Height = 24 };
        canvas.Children.Add(path);
        return new Viewbox { Width = size, Height = size, Child = canvas, IsHitTestVisible = false };
    }

    // ================================================================ PDF case details

    static string SafeName(string s) => string.Join("_", (s ?? "").Split(Path.GetInvalidFileNameChars(), StringSplitOptions.RemoveEmptyEntries)).Replace(' ', '_');

    EFD.Shared.PdfCaseInfo AskCaseDetails(int selected, out bool onlySelected)
    {
        onlySelected = false;
        var w = new Window { Title = "EFD - Case details for the PDF report", Owner = this, Width = 520, SizeToContent = SizeToContent.Height, WindowStartupLocation = WindowStartupLocation.CenterOwner,
            ResizeMode = ResizeMode.NoResize, Background = (Brush)FindResource("Panel"), Foreground = (Brush)FindResource("Text") };
        var sp = new StackPanel { Margin = new Thickness(18) };
        TextBox Field(string label, string value, bool multi = false)
        {
            sp.Children.Add(new TextBlock { Text = label, Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 8, 0, 3) });
            var tb = new TextBox { Text = value ?? "", AcceptsReturn = multi, TextWrapping = multi ? TextWrapping.Wrap : TextWrapping.NoWrap, Height = multi ? 84 : double.NaN,
                VerticalScrollBarVisibility = multi ? ScrollBarVisibility.Auto : ScrollBarVisibility.Disabled, MaxLength = multi ? 4000 : 120 };
            sp.Children.Add(tb);
            return tb;
        }
        sp.Children.Add(new TextBlock { Text = "Forensic case report", FontSize = 16, FontWeight = FontWeights.SemiBold });
        sp.Children.Add(new TextBlock { Text = "These details go on the cover page, in the page header and in the sign-off block. EFD remembers them for the next report.", Foreground = (Brush)FindResource("Muted"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 0) });
        var no = Field("Case number", string.IsNullOrWhiteSpace(_settings.ReportCaseNumber) ? CaseBox.Text.Trim() : _settings.ReportCaseNumber);
        var name = Field("Case name", _settings.ReportCaseName);
        var exam = Field("Examiner", string.IsNullOrWhiteSpace(_settings.ReportExaminer) ? Environment.UserName : _settings.ReportExaminer);
        var org = Field("Organization", _settings.ReportOrganization);
        var notes = Field("Examiner notes (printed before the sign-off)", _settings.ReportNotes, multi: true);
        CheckBox only = null;
        if (selected > 0)
        {
            sp.Children.Add(new TextBlock { Text = $"{selected} selected row(s) will be listed as bookmarks.", Foreground = (Brush)FindResource("Accent"), Margin = new Thickness(0, 10, 0, 0) });
            only = new CheckBox { Content = "Detailed findings: only the selected rows (otherwise the whole list)", Margin = new Thickness(0, 6, 0, 0) };
            sp.Children.Add(only);
        }
        var row = new WrapPanel { Margin = new Thickness(0, 16, 0, 0), HorizontalAlignment = HorizontalAlignment.Right };
        var ok = new Button { Content = "Create PDF", Style = (Style)FindResource("Primary"), IsDefault = true };
        var cancel = new Button { Content = "Cancel", IsCancel = true };
        row.Children.Add(ok); row.Children.Add(cancel);
        sp.Children.Add(row);
        w.Content = sp;
        bool go = false;
        ok.Click += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(no.Text)) { MessageBox.Show("Enter a case number.", "EFD"); return; }
            go = true; w.Close();
        };
        w.ShowDialog();
        if (!go) return null;
        onlySelected = only?.IsChecked == true;
        _settings.ReportCaseNumber = no.Text.Trim(); _settings.ReportCaseName = name.Text.Trim(); _settings.ReportExaminer = exam.Text.Trim();
        _settings.ReportOrganization = org.Text.Trim(); _settings.ReportNotes = notes.Text.Trim();
        try { _settings.Save(); } catch { }
        return new EFD.Shared.PdfCaseInfo
        {
            CaseNumber = _settings.ReportCaseNumber, CaseName = _settings.ReportCaseName, Examiner = _settings.ReportExaminer,
            Organization = _settings.ReportOrganization, Notes = _settings.ReportNotes,
            ReportDate = DateTime.Now.ToString("yyyy-MM-dd HH:mm") + " (UTC " + DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm") + ")",
            ToolVersion = "EFD " + typeof(MainWindow).Assembly.GetName().Version?.ToString(3),
        };
    }

    EFD.Shared.PdfFinding ToPdfFinding(DataRowView r)
    {
        string cat = FirstNonEmpty(Val(r, "Category"), Val(r, "Type")), ind = FirstNonEmpty(Val(r, "Indicator"), Val(r, "Value"), Val(r, "Name"), Val(r, "File"));
        if (ind.Length == 0) ind = string.Join(" | ", r.Row.ItemArray.Select(v => v?.ToString()).Where(v => !string.IsNullOrWhiteSpace(v)).Take(4));
        return new EFD.Shared.PdfFinding
        {
            Severity = r.Row.Table.Columns.Contains("Severity") ? NormSev(Val(r, "Severity")) : "",
            Source = FirstNonEmpty(Val(r, "Source"), Val(r, "Module")), Category = cat, Indicator = ind,
            Path = Val(r, "Path"), Evidence = Val(r, "Evidence"), Action = Val(r, "Action"),
            Technique = cat.Length > 0 ? EFD.Shared.Remediation.TechniqueLabel(cat, ind) : "",
            Owasp = OwaspOf(r),
        };
    }

    // ================================================================ results

    void LoadRun(string folder, string prefer)
    {
        FileCombo.Items.Clear();
        if (!Directory.Exists(folder)) { ShowTable(null); return; }
        var files = Directory.GetFiles(folder).Where(f => f.EndsWith(".csv", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".txt", StringComparison.OrdinalIgnoreCase))
                             .Select(Path.GetFileName).OrderBy(f => f).ToList();
        foreach (var f in files) FileCombo.Items.Add(f);
        string pick = files.FirstOrDefault(f => prefer != null && f.Equals(prefer, StringComparison.OrdinalIgnoreCase))
                      ?? files.FirstOrDefault(f => f.EndsWith("_Indicators.csv"))
                      ?? files.FirstOrDefault(f => f.EndsWith(".csv"))
                      ?? files.FirstOrDefault();
        FileCombo.SelectedItem = pick;
        if (pick == null) ShowTable(null);
        UpdateVerdict(folder);
    }

    void FileCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (FileCombo.SelectedItem is not string name || _currentRun == null) return;
        if (name == FilesView)
        {
            try { ShowTable(FilesTable(_currentRun)); } catch (Exception ex) { ShowText("Could not list the files: " + ex.Message); }
            return;
        }
        string path = Path.Combine(_currentRun, name);
        if (!File.Exists(path)) return;
        try
        {
            if (name.EndsWith(".csv", StringComparison.OrdinalIgnoreCase)) ShowTable(Csv.Load(path));
            else ShowText(File.ReadAllText(path));
        }
        catch (Exception ex) { ShowText("Could not open " + name + ": " + ex.Message); }
    }

    void ShowTable(DataTable t)
    {
        EmptyState.Visibility = Visibility.Collapsed;
        TextView.Visibility = Visibility.Collapsed;
        Grid.Visibility = Visibility.Visible;
        _view = t?.DefaultView;
        Grid.ItemsSource = _view;
        ApplyFilter();
        ShowRunSummary();
    }

    void ShowText(string text)
    {
        EmptyState.Visibility = Visibility.Collapsed;
        Grid.Visibility = Visibility.Collapsed;
        TextView.Visibility = Visibility.Visible;
        TextView.Text = text;
        _view = null;
        CountText.Text = "";
    }

    void Grid_AutoGeneratingColumn(object sender, DataGridAutoGeneratingColumnEventArgs e)
    {
        string name = e.PropertyName;
        if (e.Column is DataGridTextColumn col)
        {
            // Index by name so headers with dots, slashes or spaces still bind.
            col.Binding = new Binding("[" + name + "]");
            // Sort by the column name: the DataView sorts by property name, and "[name]" (the binding path) is not one.
            col.SortMemberPath = name;
            col.CanUserSort = true;
            col.Header = name;
            if (name is "Indicator" or "Evidence" or "Action" or "CommandLine" or "Message" or "Detail" or "Reason" or "Path" or "Value")
                col.MaxWidth = 460;
            var style = new Style(typeof(TextBlock));
            style.Setters.Add(new Setter(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis));
            col.ElementStyle = style;
        }
    }

    void ApplyFilter()
    {
        if (_view == null) { CountText.Text = ""; return; }
        var parts = new List<string>();
        var cols = _view.Table.Columns;
        if (cols.Contains("Severity") && SevCombo != null)
        {
            switch (SevCombo.SelectedIndex)
            {
                case 1: parts.Add("Severity IN ('Critical','High')"); break;
                case 2: parts.Add("Severity IN ('Critical','High','Medium')"); break;
                case 3: parts.Add("Severity = 'Critical'"); break;
            }
            // Set by clicking an Overview tile or a donut slice.
            if (_tileFilter != null)
                parts.Add($"Severity = '{_tileFilter}'");
        }
        if (_owaspFilter != null && cols.Contains("OWASP")) parts.Add($"OWASP LIKE '{_owaspFilter}:%'");
        string q = SearchBox?.Text?.Trim() ?? "";
        if (q.Length > 0)
        {
            string esc = Regex.Replace(q.Replace("'", "''"), @"[\[\]\*%]", m => "[" + m.Value + "]");
            var ors = cols.Cast<DataColumn>().Select(c => $"[{c.ColumnName.Replace("]", "\\]")}] LIKE '%{esc}%'");
            parts.Add("(" + string.Join(" OR ", ors) + ")");
        }
        try { _view.RowFilter = string.Join(" AND ", parts); } catch { _view.RowFilter = ""; }
        CountText.Text = $"{_view.Count} of {_view.Table.Rows.Count} rows" + (_tileFilter != null ? $"  (filter: {_tileFilter})" : "") + (_owaspFilter != null ? $"  (OWASP {_owaspFilter}:2025)" : "");
    }

    List<DataRowView> SelectedRows() => Grid.SelectedItems.OfType<DataRowView>().ToList();

    // Selected rows when two or more are selected, otherwise everything visible in the view.
    DataView RowsForExport(out bool selection)
    {
        var sel = SelectedRows();
        selection = sel.Count > 1;
        if (!selection) return _view;
        var t = _view.Table.Clone();
        foreach (var r in sel) t.ImportRow(r.Row);
        return t.DefaultView;
    }

    async void Export_Click(object sender, RoutedEventArgs e)
    {
        if (_view == null) return;
        var rows = RowsForExport(out bool selection);
        var dlg = new SaveFileDialog { Filter = "CSV|*.csv", FileName = "EFD_export_" + DateTime.Now.ToString("yyyyMMdd_HHmmss") + ".csv" };
        if (dlg.ShowDialog(this) != true) return;
        var snap = rows.ToTable().DefaultView;      // written in the background; the window stays responsive
        string file = dlg.FileName;
        StatusText.Text = $"Exporting {snap.Count} row(s)...";
        try { await Task.Run(() => Csv.Save(snap, file)); StatusText.Text = $"Exported {snap.Count} {(selection ? "selected " : "")}row(s) to {file}"; }
        catch (Exception ex) { MessageBox.Show(ex.Message, "EFD - CSV export failed", MessageBoxButton.OK, MessageBoxImage.Error); }
    }

    void OpenRunFolder_Click(object sender, RoutedEventArgs e)
    {
        string f = _currentRun ?? _settings.EvidenceRoot;
        Directory.CreateDirectory(f);
        Process.Start(new ProcessStartInfo("explorer.exe", "\"" + f + "\"") { UseShellExecute = true });
    }

    void UpdateVerdict(string folder)
    {
        string verdict = ReadVerdict(folder);
        if (verdict == null) return;
        VerdictText.Text = "Verdict: " + verdict;
        string v = verdict.ToUpperInvariant();
        VerdictBadge.Background = new SolidColorBrush(
            v.StartsWith("CRITICAL") ? Color.FromRgb(0x7F, 0x1D, 0x1D) :
            v.StartsWith("HIGH") ? Color.FromRgb(0x7C, 0x2D, 0x12) :
            v.StartsWith("MEDIUM") ? Color.FromRgb(0x71, 0x3F, 0x12) :
            v.StartsWith("LOW") ? Color.FromRgb(0x1E, 0x3A, 0x8A) : Color.FromRgb(0x06, 0x4E, 0x3B));
    }

    static string ReadVerdict(string folder)
    {
        if (folder == null || !Directory.Exists(folder)) return null;
        int Rank(string s) => s.StartsWith("CRITICAL") ? 0 : s.StartsWith("HIGH") ? 1 : s.StartsWith("MEDIUM") ? 2 : s.StartsWith("LOW") ? 3 : 4;
        string best = null;
        foreach (var name in new[] { "EFD_Verdict.txt", "Darkweb_Summary.txt", "Malware_Summary.txt" })
        {
            string p = Path.Combine(folder, name);
            if (!File.Exists(p)) continue;
            var line = File.ReadLines(p).FirstOrDefault(l => l.TrimStart().StartsWith("Verdict"));
            if (line == null) continue;
            string v = line.Substring(line.IndexOf(':') + 1).Trim();
            string head = v.Split(' ', '-')[0].ToUpperInvariant();
            if (best == null || Rank(head) < Rank(best.ToUpperInvariant())) best = head == "NONE" ? "NONE" : head;
        }
        // The verdict follows the indicator lists themselves (same counts as the Overview and the PDF), so deleted
        // detections and stale scan-time summaries cannot disagree with what is shown.
        try
        {
            if (Directory.GetFiles(folder, "*_Indicators.csv").Length > 0)
            {
                var c = SevCounts(LoadFindings(folder));
                best = c["Critical"] > 0 ? "CRITICAL" : c["High"] > 0 ? "HIGH" : c["Medium"] > 0 ? "MEDIUM" : c["Low"] > 0 ? "LOW" : "NONE";
            }
        }
        catch { }
        return best;
    }

    static readonly string[] Sevs = { "Critical", "High", "Medium", "Low", "Info" };

    static string NormSev(string s) => Sevs.FirstOrDefault(x => x.Equals((s ?? "").Trim(), StringComparison.OrdinalIgnoreCase)) ?? "Info";

    /// <summary>
    /// Every *_Indicators.csv in a collection merged into one findings table, with a Source column (the file prefix:
    /// Darkweb, Malware, UrlCheck, Software...). Severities are normalized; unknown ones count as Info.
    /// </summary>
    static DataTable LoadFindings(string folder)
    {
        var table = new DataTable();
        if (folder == null || !Directory.Exists(folder)) return table;
        foreach (var p in Directory.GetFiles(folder, "*_Indicators.csv").OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
        {
            DataTable t;
            try { t = Csv.Load(p); } catch { continue; }
            if (!t.Columns.Contains("Severity")) continue;
            string src = Path.GetFileName(p)[..^"_Indicators.csv".Length];
            if (!t.Columns.Contains("Source")) t.Columns.Add("Source").SetOrdinal(0);
            foreach (DataRow r in t.Rows) { r["Source"] = src; r["Severity"] = NormSev(r["Severity"]?.ToString()); }
            AddOwaspColumn(t);
            table.Merge(t, false, MissingSchemaAction.Add);
        }
        return table;
    }

    // OWASP Top 10:2025 label per finding: the id a scan wrote (assessment) or EFD's shared map (shared/Owasp.cs).
    static void AddOwaspColumn(DataTable t)
    {
        if (!t.Columns.Contains("Severity")) return;
        if (t.Columns.Contains("OWASP")) t.Columns["OWASP"].ColumnName = "OWASP";
        else t.Columns.Add("OWASP");
        foreach (DataRow r in t.Rows)
        {
            string cur = r["OWASP"]?.ToString() ?? "";
            string cat = t.Columns.Contains("Category") ? r["Category"]?.ToString() ?? "" : "", ind = t.Columns.Contains("Indicator") ? r["Indicator"]?.ToString() ?? "" : "";
            var c = EFD.Shared.Owasp.Get(cur.Split(':')[0].Trim());
            r["OWASP"] = c != null ? c.Code + " " + c.Name : NormSev(r["Severity"]?.ToString()) == "Info" ? "" : EFD.Shared.Owasp.Label(cat, ind);
        }
    }

    static string OwaspOf(DataRowView r)
    {
        string v = r.Row.Table.Columns.Contains("OWASP") ? r["OWASP"]?.ToString() ?? "" : "";
        if (EFD.Shared.Owasp.Get(v.Split(':')[0].Trim()) is { } c) return c.Code + " " + c.Name;
        if (!r.Row.Table.Columns.Contains("Severity") || NormSev(r["Severity"]?.ToString()) == "Info") return "";
        string cat = r.Row.Table.Columns.Contains("Category") ? r["Category"]?.ToString() ?? "" : "", ind = r.Row.Table.Columns.Contains("Indicator") ? r["Indicator"]?.ToString() ?? "" : "";
        return EFD.Shared.Owasp.Label(cat, ind);
    }

    static Dictionary<string, int> SevCounts(DataTable t) =>
        Sevs.ToDictionary(s => s, s => t.Columns.Contains("Severity") ? t.Rows.Cast<DataRow>().Count(r => (r["Severity"]?.ToString() ?? "") == s) : 0);

    static Dictionary<string, Dictionary<string, int>> SevCountsBySource(DataTable t)
    {
        var d = new Dictionary<string, Dictionary<string, int>>();
        if (!t.Columns.Contains("Source")) return d;
        foreach (var g in t.Rows.Cast<DataRow>().GroupBy(r => r["Source"]?.ToString() ?? ""))
            d[g.Key] = Sevs.ToDictionary(s => s, s => g.Count(r => (r["Severity"]?.ToString() ?? "") == s));
        return d;
    }

    /// <summary>Summary text rebuilt from the indicator CSVs (never copied from the scan-time summary files).</summary>
    static string FindingsSummary(string folder)
    {
        if (folder == null || !Directory.Exists(folder)) return "";
        var t = LoadFindings(folder);
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"Counted from the indicator lists in the collection at {DateTime.Now:yyyy-MM-dd HH:mm}.");
        sb.AppendLine();
        sb.AppendLine($"{"Source",-12}{"Critical",9}{"High",7}{"Medium",8}{"Low",6}{"Info",6}{"Total",7}");
        foreach (var (src, c) in SevCountsBySource(t).OrderBy(k => k.Key))
            sb.AppendLine($"{src,-12}{c["Critical"],9}{c["High"],7}{c["Medium"],8}{c["Low"],6}{c["Info"],6}{c.Values.Sum(),7}");
        var all = SevCounts(t);
        sb.AppendLine($"{"Total",-12}{all["Critical"],9}{all["High"],7}{all["Medium"],8}{all["Low"],6}{all["Info"],6}{all.Values.Sum(),7}");
        sb.AppendLine();
        sb.AppendLine("Verdict: " + (ReadVerdict(folder) ?? "NONE") + " (highest severity present; Info is context only)");
        string del = Path.Combine(folder, "Deleted_Detections.csv");
        if (File.Exists(del)) { try { sb.AppendLine($"Deleted by the examiner: {Csv.Load(del).Rows.Count} detection(s), see Deleted_Detections.csv"); } catch { } }
        var extra = new[] { "Suspicious_Processes.csv", "Network_Devices.csv", "Installed_Software.csv" }.Where(f => File.Exists(Path.Combine(folder, f))).ToList();
        if (extra.Count > 0) sb.AppendLine("Lists in the collection that are not findings: " + string.Join(", ", extra));
        return sb.ToString();
    }

    // ================================================================ details pane

    void ClearDetails()
    {
        DetailPanel.Children.Clear();
        DetailActions.Children.Clear();
    }

    void ShowRunSummary()
    {
        ClearDetails();
        if (_currentRun == null) { AddDetailText("No collection loaded yet. Run a check from the top bar or a page on the left."); return; }
        AddDetail("Collection", _currentRun);
        AddDetail("Findings", FindingsSummary(_currentRun), mono: true);
        foreach (var name in new[] { "EFD_Verdict.txt", "Darkweb_Summary.txt", "Malware_Summary.txt", "UrlCheck_Summary.txt", "Software_Summary.txt", "Network_Discovery_Summary.txt" })
        {
            string p = Path.Combine(_currentRun, name);
            if (File.Exists(p)) AddDetail(name, File.ReadAllText(p), mono: true);
        }
        AddAction("Open folder", () => OpenRunFolder_Click(null, null));
        AddPageCleanupActions(0);
    }

    int _selTick;
    void Grid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        // The row highlight is drawn by WPF at once; the details pane is rebuilt right after (only for the latest
        // selection), so Shift/Ctrl+A over hundreds of rows never waits on it.
        UpdateDeleteButton(Grid.SelectedItems.Count);
        int tick = ++_selTick;
        Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Background, new Action(() => { if (tick == _selTick) SelectionDetails(); }));
    }

    void SelectionDetails()
    {
        var selected = SelectedRows();
        UpdateDeleteButton(selected.Count);
        if (selected.Count > 1) { ShowMultiSelection(selected); return; }
        if (Grid.SelectedItem is not DataRowView row) return;
        ClearDetails();
        string Get(string c) => row.Row.Table.Columns.Contains(c) ? row[c]?.ToString() ?? "" : "";
        foreach (DataColumn c in row.Row.Table.Columns)
        {
            string v = row[c.ColumnName]?.ToString();
            if (!string.IsNullOrWhiteSpace(v)) AddDetail(c.ColumnName, v);
        }

        string sevV = Get("Severity");
        if (sevV.Length > 0 && (Get("Category").Length > 0 || Get("Indicator").Length > 0))
        {
            var (tid, tname) = EFD.Shared.Remediation.Technique(Get("Category"), Get("Indicator"));
            if (tid.Length > 0)
            {
                AddDetail("MITRE ATT&CK technique", $"{tid}  {tname}");
                AddAction("ATT&CK " + tid, () => Process.Start(new ProcessStartInfo(EFD.Shared.Remediation.TechniqueUrl(tid)) { UseShellExecute = true }));
            }
            string ow = OwaspOf(row);
            if (ow.Length > 0)
            {
                string oid = ow.Split(':')[0];
                if (!row.Row.Table.Columns.Contains("OWASP")) AddDetail("OWASP Top 10:2025", ow);
                AddAction("OWASP " + oid, () => Process.Start(new ProcessStartInfo(EFD.Shared.Owasp.Url(oid)) { UseShellExecute = true }));
            }
            AddDetail(sevV == "Info" ? "Note" : "Recommended action",
                sevV == "Info" ? "Context only: no remediation needed." : EFD.Shared.Remediation.Advice(Get("Category"), Get("Indicator"), Get("Action")));
        }
        string wingetId = Get("WingetId"), vendorUrl = Get("VendorUrl");
        if (wingetId.Length > 0)
        {
            string appName = FirstNonEmpty(Get("Name"), Get("Indicator"), wingetId);
            AddAction("Update (winget)", async () =>
            {
                if (MessageBox.Show($"Update {appName} with winget?\n\nwinget upgrade --id {wingetId} --exact --source winget\n\nThis accepts the package's license agreement on your behalf. The application may close while it updates.",
                    "EFD - update application", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return;
                await RunScripts("App update", new[] { ("EFD_Software.ps1", new List<string> { "-UpdateId", wingetId }) }, CaseRoot(), null);
            });
        }
        if (vendorUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            AddAction("Vendor download page", () => Process.Start(new ProcessStartInfo(vendorUrl) { UseShellExecute = true }));

        string type = Get("Type"), value = Get("Value");
        string path = FirstNonEmpty(Get("Path"), Get("ExecutablePath"), Get("FullName"), Get("OriginalPath"), type == "File" ? value : "");
        path = path.Split(" | ")[0].Trim();
        string pid = FirstNonEmpty(Get("ProcessId"), Get("RunningPid"), Get("OwningProcess"), type == "Process" ? value : "");
        string ip = FirstNonEmpty(Get("RemoteAddress"), type == "RemoteIP" ? value : "");
        var hashMatch = Sha256Re.Match(string.Join(" ", row.Row.ItemArray.Select(x => x?.ToString())));
        string reason = FirstNonEmpty(Get("Indicator"), Get("Reason"), "Selected in EFD Dashboard");

        if (_page?.Key == "quarantine" && _quarantineMode == "Quarantined detections")
        {
            ShowQuarantinedDetection(Get("Id"));
            return;
        }
        if (_page?.Key == "quarantine" && _quarantineMode == "Detection history") return;
        if (_page?.Key == "quarantine" && _quarantineMode == "Quarantined files")
        {
            string id = Get("Id");
            if (Quarantine.IsSevere(Get("Severity")))
                AddDetail("Restore", $"Not available: this file was quarantined for a {Get("Severity")} detection. High and Critical items can only be deleted.");
            else
                AddAction("Restore file", () => Contain(() => new Quarantine(_settings.QuarantineRoot).RestoreFile(id), $"Restore {Get("OriginalPath")} to its original location?"), danger: true);
            AddAction("Delete permanently", () => Contain(() => new Quarantine(_settings.QuarantineRoot).DeleteQuarantinedFile(id),
                $"Delete this quarantined file PERMANENTLY?\n\n{Get("OriginalPath")}\n\nIts SHA-256 is kept in the deleted log. This cannot be undone."), danger: true);
            return;
        }
        if (_page?.Key == "quarantine" && _quarantineMode == "Blocked IPs")
        {
            string blocked = Get("IP");
            AddAction("Unblock IP", () => Contain(() => new Quarantine(_settings.QuarantineRoot).UnblockIp(blocked), $"Remove the EFD firewall block for {blocked}?"), danger: true);
            return;
        }
        if (_page?.Key == "reports")
        {
            string runPath = Get("Path");
            if (Directory.Exists(runPath))
            {
                AddAction("Open findings", () => { _currentRun = _collectionRun = runPath; UpdateVerdict(runPath); GoTo("overview"); });
                AddAction("Open folder", () => Process.Start(new ProcessStartInfo("explorer.exe", "\"" + runPath + "\"") { UseShellExecute = true }));
                foreach (var name in new[] { "EFD_Verdict.txt", "Darkweb_Summary.txt", "Malware_Summary.txt" })
                    if (File.Exists(Path.Combine(runPath, name))) AddDetail(name, File.ReadAllText(Path.Combine(runPath, name)), mono: true);
            }
            return;
        }
        if (_page?.Key == "iocs" && File.Exists(path) && path.EndsWith(".yar", StringComparison.OrdinalIgnoreCase))
        {
            AddDetail("Rule file", File.ReadAllText(path), mono: true);
        }

        if (!string.IsNullOrEmpty(path) && (File.Exists(path) || Directory.Exists(path)))
        {
            AddAction("Open location", () => Process.Start(new ProcessStartInfo("explorer.exe", "/select,\"" + path + "\"") { UseShellExecute = true }));
            if (File.Exists(path) && _page?.Key != "iocs")
            {
                AddAction("Quarantine file", () => { if (AskCloseBrowser(new[] { path }, out bool cb)) Contain(() => new Quarantine(_settings.QuarantineRoot).QuarantineFile(path, reason, cb),
                    $"Move this file into the EFD quarantine?\n\n{path}\n\nIt can be restored later from the Quarantine page."); }, danger: true);
                AddAction("Delete file", () => Contain(() => Respond("-Action", "Delete", "-Path", path, "-Reason", reason),
                    $"Delete this file PERMANENTLY?\n\n{path}\n\nIts SHA-256 and metadata are kept in C:\\EFD_Quarantine\\deleted. This cannot be undone; Quarantine is the safer choice."), danger: true);
            }
        }
        if (hashMatch.Success)
        {
            string h = hashMatch.Value.ToUpperInvariant();
            AddAction("Copy SHA-256", () => { Clipboard.SetText(h); StatusText.Text = "Copied " + h; });
            AddAction("VirusTotal", () => Process.Start(new ProcessStartInfo("https://www.virustotal.com/gui/file/" + h) { UseShellExecute = true }));
        }
        if (_page?.Key == "registry" && Get("Key").Length > 0)
        {
            string rk = Get("Key"), rv = Get("ValueName");
            AddAction(rv.Length > 0 ? "Delete value (.reg backup)" : "Delete key (.reg backup)", () => Contain(() => Respond(rv.Length > 0 ? new[] { "-Action", "RegDelete", "-Key", rk, "-ValueName", rv } : new[] { "-Action", "RegDelete", "-Key", rk }),
                $"Delete {(rv.Length > 0 ? "the value '" + rv + "' in" : "the whole key")}\n{rk}?\n\nA .reg backup is exported to C:\\EFD_Quarantine\\registry first (double-click it to restore)."), danger: true);
        }
        if (int.TryParse(pid, out int p) && p > 4)
        {
            AddAction("Dump memory", async () =>
            {
                var args = new List<string> { "-ProcessId", p.ToString(), "-OutputRoot", CaseRoot() };
                if (Directory.Exists(_settings.ToolsPath)) { args.Add("-ToolsPath"); args.Add(_settings.ToolsPath); }
                await RunScripts("Memory dump", new[] { ("memdump.ps1", args) }, CaseRoot(), null);
            });
            AddAction("Stop process", () => Contain(() => new Quarantine(_settings.QuarantineRoot).StopProcess(p, reason),
                $"Stop process {p}?\n\nCapture its memory first (Dump memory) if you need it as evidence."), danger: true);
        }
        if (System.Net.IPAddress.TryParse(ip, out _))
            AddAction("Block IP", () => Contain(() => new Quarantine(_settings.QuarantineRoot).BlockIp(ip, reason),
                $"Block {ip} inbound and outbound in Windows Firewall?"), danger: true);
        if (CanDelete())
        {
            AddAction("Quarantine this detection", QuarantineSelected, quarantine: true,
                tip: "Move this detection (and its file, when it has one) into the EFD quarantine for remediation. Low/Medium can be repaired later; High/Critical can only be deleted.");
            AddAction("Delete detection", DeleteSelected, danger: true);
        }
        AddPageCleanupActions(1);
    }

    static string FirstNonEmpty(params string[] v) => v.FirstOrDefault(s => !string.IsNullOrWhiteSpace(s)) ?? "";

    void Contain(Func<string> action, string question)
    {
        if (MessageBox.Show(question, "EFD - confirm action", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        try
        {
            string result = action();
            Log("[containment] " + result, false);
            StatusText.Text = result;
            if (_page?.Key == "quarantine") ShowQuarantine();
        }
        catch (Exception ex)
        {
            Log("[containment failed] " + ex.Message, true);
            MessageBox.Show(ex.Message, "EFD - action failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    void AddDetail(string label, string value, bool mono = false)
    {
        DetailPanel.Children.Add(new TextBlock { Text = label, Foreground = (Brush)FindResource("Muted"), FontSize = 11, Margin = new Thickness(0, 8, 0, 2) });
        DetailPanel.Children.Add(new TextBox
        {
            Text = value, IsReadOnly = true, TextWrapping = TextWrapping.Wrap, BorderThickness = new Thickness(0),
            Background = Brushes.Transparent, Padding = new Thickness(0),
            FontFamily = mono ? new FontFamily("Consolas") : SystemFonts.MessageFontFamily, FontSize = mono ? 11.5 : 12.5
        });
    }

    void AddDetailText(string text) =>
        DetailPanel.Children.Add(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, Foreground = (Brush)FindResource("Muted"), Margin = new Thickness(0, 8, 0, 0) });

    void AddAction(string label, Action onClick, bool danger = false, bool quarantine = false, bool primary = false, string tip = null)
    {
        var b = new Button { Content = label, ToolTip = tip };
        if (danger) b.Style = (Style)FindResource("Danger");
        if (quarantine) b.Style = (Style)FindResource("QuarantineBtn");
        if (primary) b.Style = (Style)FindResource("Primary");
        b.Click += (_, _) => onClick();
        DetailActions.Children.Add(b);
    }

    // ================================================================ overview

    string FindLatestRun()
    {
        if (!Directory.Exists(_settings.EvidenceRoot)) return null;
        try
        {
            return Directory.EnumerateFiles(_settings.EvidenceRoot, "*_Indicators.csv", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true })
                .Where(f => !f.Contains("_Quarantine"))
                .Select(f => new FileInfo(f)).OrderByDescending(f => f.LastWriteTime).FirstOrDefault()?.DirectoryName;
        }
        catch { return null; }
    }

    void ShowOverview()
    {
        _currentRun = _collectionRun ??= FindLatestRun();
        EmptyState.Visibility = Visibility.Collapsed;
        FileCombo.Visibility = Visibility.Visible;
        var cards = new WrapPanel();
        // Every *_Indicators.csv of the collection (darkweb, malware, file/URL check, app updates...), same set as the PDF counts.
        var table = LoadFindings(_currentRun);
        _counts = SevCounts(table);
        int Count(string sev) => _counts[sev];
        string verdict = ReadVerdict(_currentRun) ?? "No run yet";
        _cards.Clear();
        // Every tile opens the severity donut in the details pane; a severity tile also filters the list to that severity.
        cards.Children.Add(Card("Verdict", verdict, verdict.StartsWith("CRITICAL") ? "#F87171" : verdict.StartsWith("HIGH") ? "#FB923C" : verdict.StartsWith("MEDIUM") ? "#FACC15" : verdict.StartsWith("LOW") ? "#60A5FA" : "#34D399", null));
        foreach (var (key, label, color) in Slices)
            cards.Children.Add(Card(label, Count(key).ToString(), color, key));
        cards.Children.Add(Card("Last collection", _currentRun == null ? "-" : new DirectoryInfo(_currentRun).LastWriteTime.ToString("yyyy-MM-dd HH:mm"), "#22D3EE", "", clickable: false));
        PageHost.Content = cards;

        ActionBar.Children.Clear();
        var open = new Button { Content = "Open evidence folder" };
        open.Click += (_, _) => { Directory.CreateDirectory(_settings.EvidenceRoot); Process.Start(new ProcessStartInfo("explorer.exe", "\"" + _settings.EvidenceRoot + "\"") { UseShellExecute = true }); };
        ActionBar.Children.Add(open);
        var q = new Button { Content = "Go to quarantine" };
        q.Click += (_, _) => GoTo("quarantine");
        ActionBar.Children.Add(q);
        var live = new Button { Content = $"Live detections ({_liveEvents.Count})", ToolTip = "Real-time detections from the EFD Agent: ransomware behaviour, YARA matches, blocked websites, VPN clients, downloads and programs" };
        live.Click += (_, _) => ShowLiveEvents();
        ActionBar.Children.Add(live);

        FileCombo.Items.Clear();
        if (_currentRun != null)
        {
            foreach (var f in Directory.GetFiles(_currentRun).Select(Path.GetFileName).Where(f => f.EndsWith(".csv") || f.EndsWith(".txt")).OrderBy(f => f))
                FileCombo.Items.Add(f);
            UpdateVerdict(_currentRun);
        }
        if (table.Columns.Contains("Severity"))
        {
            var sorted = table.Clone();
            foreach (var sev in Sevs)
                foreach (var r in table.Select($"Severity = '{sev}'")) sorted.ImportRow(r);
            ShowTable(sorted);
        }
        else ShowTable(table.Columns.Count > 0 ? table : null);
    }

    // ================================================================ OWASP Top 10:2025 page

    string _owaspFilter;   // "A01".."A10" or null
    readonly List<Border> _owaspTiles = new();

    void ShowOwasp()
    {
        _currentRun = _collectionRun ??= FindLatestRun();
        EmptyState.Visibility = Visibility.Collapsed;
        var table = LoadFindings(_currentRun);
        _owaspTiles.Clear();
        var grid = new System.Windows.Controls.Primitives.UniformGrid { Columns = 5 };
        var accent = (Color)ColorConverter.ConvertFromString("#9B85D6");
        foreach (var c in EFD.Shared.Owasp.All)
        {
            var rows = table.Columns.Contains("OWASP") ? table.Rows.Cast<DataRow>().Where(r => (r["OWASP"]?.ToString() ?? "").StartsWith(c.Id + ":")).ToList() : new List<DataRow>();
            int crit = rows.Count(r => r["Severity"]?.ToString() == "Critical"), high = rows.Count(r => r["Severity"]?.ToString() == "High");
            string color = crit > 0 ? "#F87171" : high > 0 ? "#FB923C" : rows.Count > 0 ? "#FACC15" : "#6B7280";
            var sp = new StackPanel();
            sp.Children.Add(new TextBlock { Text = c.Code, Foreground = (Brush)FindResource("Accent"), FontSize = 11, FontWeight = FontWeights.Bold });
            sp.Children.Add(new TextBlock { Text = c.Name, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, Height = 34 });
            sp.Children.Add(new TextBlock { Text = rows.Count.ToString(), FontSize = 22, FontWeight = FontWeights.SemiBold, Foreground = (Brush)new BrushConverter().ConvertFromString(color) });
            sp.Children.Add(new TextBlock { Text = (crit + high) > 0 ? $"{crit} critical, {high} high" : rows.Count > 0 ? "medium / low" : "none", Foreground = (Brush)FindResource("Muted"), FontSize = 11 });
            var b = new Border { Child = sp, Background = (Brush)FindResource("Panel"), BorderBrush = (Brush)FindResource("Line"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10),
                Padding = new Thickness(12, 10, 12, 10), Margin = new Thickness(0, 0, 10, 10), Cursor = Cursors.Hand, Tag = c.Id, ToolTip = c.Summary + "\nOn endpoints: " + c.Endpoint };
            // Instant glow on hover and for the selected category (no fade), like the Overview tiles.
            b.MouseEnter += (_, _) => { b.BorderBrush = new SolidColorBrush(accent); b.Effect = new DropShadowEffect { Color = accent, BlurRadius = 18, ShadowDepth = 0, Opacity = 0.8 }; };
            b.MouseLeave += (_, _) => HighlightOwasp();
            b.MouseLeftButtonUp += (_, _) => PickOwasp(c.Id);
            _owaspTiles.Add(b);
            grid.Children.Add(b);
        }
        PageHost.Content = grid;
        ActionBar.Children.Clear();
        var all = new Button { Content = "Show all" };
        all.Click += (_, _) => PickOwasp(null);
        ActionBar.Children.Add(all);
        var web = new Button { Content = "OWASP Top 10:2025 website" };
        web.Click += (_, _) => Process.Start(new ProcessStartInfo("https://owasp.org/Top10/2025/") { UseShellExecute = true });
        ActionBar.Children.Add(web);
        FileCombo.Items.Clear();
        if (_currentRun != null) UpdateVerdict(_currentRun);
        if (table.Columns.Contains("Severity"))
        {
            var sorted = table.Clone();
            foreach (var sev in Sevs) foreach (var r in table.Select($"Severity = '{sev}'")) sorted.ImportRow(r);
            ShowTable(sorted);
        }
        else ShowTable(null);
        PickOwasp(_owaspFilter, false);
    }

    void HighlightOwasp()
    {
        var accent = (Color)ColorConverter.ConvertFromString("#9B85D6");
        foreach (var t in _owaspTiles)
        {
            bool on = Equals(t.Tag, _owaspFilter);
            t.BorderBrush = on ? new SolidColorBrush(accent) : (Brush)FindResource("Line");
            t.Effect = on ? new DropShadowEffect { Color = accent, BlurRadius = 22, ShadowDepth = 0, Opacity = 0.9 } : null;
        }
    }

    void PickOwasp(string id, bool toggle = true)
    {
        _owaspFilter = toggle && id != null && id == _owaspFilter ? null : id;   // clicking the selected tile again clears the filter
        HighlightOwasp();   // the tile lights up in this frame; the list follows right after it is drawn
        Dispatcher.BeginInvoke(DispatcherPriority.Input, () =>
        {
            ApplyFilter();
            ClearDetails();
            if (_owaspFilter != null && EFD.Shared.Owasp.Get(_owaspFilter) is { } c)
            {
                AddDetail("OWASP Top 10:2025", c.Code + " " + c.Name);
                AddDetailText(c.Summary);
                AddDetail("What it means on an endpoint", c.Endpoint);
                AddDetail("Findings", (_view?.Count ?? 0).ToString());
                AddAction("Open " + c.Id + " on owasp.org", () => Process.Start(new ProcessStartInfo(EFD.Shared.Owasp.Url(c.Id)) { UseShellExecute = true }));
                AddAction("Show all", () => PickOwasp(null));
            }
            else AddDetailText("OWASP Top 10:2025 maps every finding to the category it belongs to on an endpoint (OWASP is written for applications; EFD uses the closest category). Click a tile to filter the list.");
        });
    }

    Border Card(string title, string value, string color, string filter, bool clickable = true)
    {
        var sp = new StackPanel();
        sp.Children.Add(new TextBlock { Text = title.ToUpperInvariant(), Foreground = (Brush)FindResource("Muted"), FontSize = 11 });
        sp.Children.Add(new TextBlock { Text = value, FontSize = 22, FontWeight = FontWeights.SemiBold, Foreground = (Brush)new BrushConverter().ConvertFromString(color), Margin = new Thickness(0, 4, 0, 0) });
        var b = new Border { Child = sp, Background = (Brush)FindResource("Panel"), BorderBrush = (Brush)FindResource("Line"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(10), Padding = new Thickness(16, 12, 16, 12), Margin = new Thickness(0, 0, 12, 10), MinWidth = 140 };
        if (!clickable) return b;
        b.Cursor = Cursors.Hand;
        b.Tag = filter;
        _cardColor[b] = (Color)ColorConverter.ConvertFromString(color);
        b.ToolTip = filter == null ? "Show the severity breakdown and all findings" : $"Show the severity breakdown and only {title} findings";
        // Every tile glows in its own color while the mouse is over it; the selected tile keeps its stronger glow.
        b.MouseEnter += (_, _) =>
        {
            if (_breakdownOn && Equals(b.Tag, _tileFilter)) return;
            var col = _cardColor[b];
            b.BorderBrush = new SolidColorBrush(col);
            b.Effect = new DropShadowEffect { Color = col, BlurRadius = 22, ShadowDepth = 0, Opacity = 0.85 };   // instant, no fade
        };
        b.MouseLeave += (_, _) => HighlightCards();
        b.MouseLeftButtonUp += (_, _) => PickSeverity(filter);
        _cards.Add(b);
        return b;
    }

    // ================================================================ severity breakdown (donut)

    readonly List<Border> _cards = new();
    readonly Dictionary<Border, Color> _cardColor = new();
    Dictionary<string, int> _counts = new();
    string _tileFilter;   // null = all severities
    bool _breakdownOn;    // a tile or slice was clicked: the donut is in the details pane

    static readonly (string key, string label, string color)[] Slices =
    {
        ("Critical", "Critical", "#F87171"), ("High", "High", "#FB923C"), ("Medium", "Medium", "#FACC15"), ("Low", "Low", "#60A5FA"), ("Info", "Info", "#9CA3AF"),
    };

    // Tile click: the tile lights up in the same frame, the list filter and the donut follow right after that frame
    // is drawn, so the click never feels delayed even with hundreds of findings.
    void PickSeverity(string filter)
    {
        if (_page?.Key != "overview") GoTo("overview");
        _tileFilter = filter;
        _breakdownOn = true;
        HighlightCards();
        FlashCard(_cards.FirstOrDefault(c => Equals(c.Tag, filter)));
        int gen = ++_pickGen;
        Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(() =>
        {
            if (gen != _pickGen) return;          // a newer click wins
            ApplyFilter();
            ShowBreakdown();
        }));
    }
    int _pickGen;

    // Short bright pulse on the clicked tile.
    void FlashCard(Border b)
    {
        if (b == null || b.Effect is not DropShadowEffect fx) return;
        var a = new DoubleAnimationUsingKeyFrames();
        a.KeyFrames.Add(new EasingDoubleKeyFrame(60, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(120))));
        a.KeyFrames.Add(new EasingDoubleKeyFrame(34, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(520))));
        fx.BeginAnimation(DropShadowEffect.BlurRadiusProperty, a);
    }

    // The selected tile glows in its own severity color (the Verdict tile glows when "all severities" is selected).
    void HighlightCards()
    {
        foreach (var c in _cards)
        {
            bool on = _breakdownOn && Equals(c.Tag, _tileFilter);
            var col = _cardColor.TryGetValue(c, out var cc) ? cc : Colors.DeepSkyBlue;
            c.BorderBrush = on ? new SolidColorBrush(col) : (Brush)FindResource("Line");
            c.BorderThickness = new Thickness(on ? 2.5 : 1);
            c.Background = on ? new SolidColorBrush(Color.FromArgb(0x30, col.R, col.G, col.B)) : (Brush)FindResource("Panel");
            c.Effect = on ? new DropShadowEffect { Color = col, BlurRadius = 34, ShadowDepth = 0, Opacity = 1 } : null;
        }
    }

    void ShowBreakdown()
    {
        ClearDetails();
        int total = _counts.Values.Sum();
        DetailPanel.Children.Add(new TextBlock { Text = "SEVERITY BREAKDOWN", Foreground = (Brush)FindResource("Muted"), FontSize = 11, Margin = new Thickness(0, 8, 0, 6) });
        var canvas = new Canvas { Width = 200, Height = 200, HorizontalAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 4, 0, 8) };
        double cx = 100, cy = 100, ro = 92, ri = 58, angle = -90;
        if (total == 0)
            canvas.Children.Add(Slice(cx, cy, ro, ri, 0, 359.99, (Brush)FindResource("Line"), null));
        foreach (var (key, label, color) in Slices)
        {
            if (!_counts.TryGetValue(key, out int n) || n == 0) continue;
            double sweep = 360.0 * n / total;
            var brush = (Brush)new BrushConverter().ConvertFromString(color);
            bool active = _tileFilter == key;
            var path = Slice(cx, cy, active ? ro + 6 : ro, ri, angle, sweep, brush, $"{label}: {n} ({Math.Round(100.0 * n / total)}%)");
            if (_tileFilter != null && !active) path.Opacity = 0.45;
            if (active) path.Effect = new DropShadowEffect { Color = ((SolidColorBrush)brush).Color, BlurRadius = 20, ShadowDepth = 0, Opacity = 1 };
            path.Cursor = Cursors.Hand;
            path.MouseLeftButtonUp += (_, _) => PickSeverity(key);
            canvas.Children.Add(path);
            angle += sweep;
        }
        var center = new StackPanel { Width = 200, Margin = new Thickness(0, 76, 0, 0), IsHitTestVisible = false };
        center.Children.Add(new TextBlock { Text = total.ToString(), FontSize = 28, FontWeight = FontWeights.Bold, HorizontalAlignment = HorizontalAlignment.Center });
        center.Children.Add(new TextBlock { Text = _tileFilter == null ? "findings" : "showing " + _tileFilter, FontSize = 11, Foreground = (Brush)FindResource("Muted"), HorizontalAlignment = HorizontalAlignment.Center });
        canvas.Children.Add(center);
        DetailPanel.Children.Add(canvas);

        foreach (var (key, label, color) in Slices)
        {
            int n = _counts.TryGetValue(key, out var v) ? v : 0;
            var row = new DockPanel { Margin = new Thickness(0, 2, 0, 2), Cursor = Cursors.Hand, Background = Brushes.Transparent };
            bool active = _tileFilter == key;
            if (active) row.Background = new SolidColorBrush(Color.FromRgb(0x16, 0x32, 0x4A));
            var sw = new Border { Width = 12, Height = 12, CornerRadius = new CornerRadius(3), Background = (Brush)new BrushConverter().ConvertFromString(color), Margin = new Thickness(4, 0, 8, 0) };
            var pct = new TextBlock { Text = total == 0 ? "0%" : Math.Round(100.0 * n / total) + "%", Width = 44, TextAlignment = TextAlignment.Right, Foreground = (Brush)FindResource("Muted") };
            var cnt = new TextBlock { Text = n.ToString(), Width = 44, TextAlignment = TextAlignment.Right, FontWeight = FontWeights.SemiBold };
            DockPanel.SetDock(sw, Dock.Left); DockPanel.SetDock(pct, Dock.Right); DockPanel.SetDock(cnt, Dock.Right);
            row.Children.Add(sw); row.Children.Add(pct); row.Children.Add(cnt);
            row.Children.Add(new TextBlock { Text = label, VerticalAlignment = VerticalAlignment.Center });
            string k = key;
            row.MouseLeftButtonUp += (_, _) => PickSeverity(k);
            DetailPanel.Children.Add(row);
        }
        AddDetailText(_tileFilter == null
            ? "Click a tile, a slice or a legend row to show only that severity. Ctrl+A selects every row in the list for bulk delete or export."
            : $"The list shows {_tileFilter} findings only.");
        // Details of the findings now in the list: technique and recommended action, worst first.
        if (_view != null && _view.Table.Columns.Contains("Severity") && _view.Count > 0)
        {
            DetailPanel.Children.Add(new TextBlock { Text = (_tileFilter == null ? "FINDINGS" : _tileFilter.ToUpperInvariant() + " FINDINGS") + $" ({_view.Count})", Foreground = (Brush)FindResource("Muted"), FontSize = 11, Margin = new Thickness(0, 12, 0, 4) });
            foreach (DataRowView r in _view.Cast<DataRowView>().Take(12))
            {
                string sev = Val(r, "Severity"), cat = Val(r, "Category"), ind = FirstNonEmpty(Val(r, "Indicator"), Val(r, "Value"));
                var tb = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 3, 0, 5), Cursor = Cursors.Hand, ToolTip = "Select this finding in the list" };
                tb.Inlines.Add(new System.Windows.Documents.Run("[" + sev + "] ") { FontWeight = FontWeights.Bold, Foreground = (Brush)new BrushConverter().ConvertFromString(Slices.FirstOrDefault(x => x.key == sev).color ?? "#9CA3AF") });
                tb.Inlines.Add(new System.Windows.Documents.Run(ind) { FontWeight = FontWeights.SemiBold });
                string tech = EFD.Shared.Remediation.TechniqueLabel(cat, ind);
                if (tech.Length > 0) tb.Inlines.Add(new System.Windows.Documents.Run("\nATT&CK " + tech) { Foreground = (Brush)FindResource("Accent"), FontSize = 11 });
                if (sev != "Info") tb.Inlines.Add(new System.Windows.Documents.Run("\n" + EFD.Shared.Remediation.Advice(cat, ind, Val(r, "Action"))) { Foreground = (Brush)FindResource("Muted"), FontSize = 11 });
                var row = r;
                tb.MouseLeftButtonUp += (_, _) => { Grid.SelectedItem = row; Grid.ScrollIntoView(row); };
                DetailPanel.Children.Add(tb);
            }
            if (_view.Count > 12) AddDetailText($"...and {_view.Count - 12} more in the list.");
        }
        if (_tileFilter != null) AddAction("Show all severities", () => PickSeverity(null));
        AddAction("Export PDF", () => ExportPdf_Click(null, null));
    }

    static System.Windows.Shapes.Path Slice(double cx, double cy, double ro, double ri, double startDeg, double sweepDeg, Brush fill, string tip)
    {
        Point P(double r, double deg) => new(cx + r * Math.Cos(deg * Math.PI / 180), cy + r * Math.Sin(deg * Math.PI / 180));
        var geo = new PathGeometry();
        void Ring(double a0, double sw)
        {
            double a1 = a0 + sw;
            var fig = new PathFigure { StartPoint = P(ro, a0), IsClosed = true, IsFilled = true };
            fig.Segments.Add(new ArcSegment(P(ro, a1), new Size(ro, ro), 0, sw > 180, SweepDirection.Clockwise, true));
            fig.Segments.Add(new LineSegment(P(ri, a1), true));
            fig.Segments.Add(new ArcSegment(P(ri, a0), new Size(ri, ri), 0, sw > 180, SweepDirection.Counterclockwise, true));
            geo.Figures.Add(fig);
        }
        if (sweepDeg >= 359.9) { Ring(startDeg, 180); Ring(startDeg + 180, 179.99); }
        else Ring(startDeg, sweepDeg);
        return new System.Windows.Shapes.Path { Data = geo, Fill = fill, Stroke = (Brush)Application.Current.FindResource("Panel"), StrokeThickness = 1.5, ToolTip = tip };
    }

    // ================================================================ selection, delete, PDF

    void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.K && Keyboard.Modifiers == ModifierKeys.Control) { OpenSearch(); e.Handled = true; return; }
        bool typing = Keyboard.FocusedElement is TextBox or PasswordBox or ComboBox;
        if (typing || Grid.Visibility != Visibility.Visible || _view == null) return;
        if (e.Key == Key.A && Keyboard.Modifiers.HasFlag(ModifierKeys.Control))
        {
            Grid.Focus();
            Grid.SelectAll();
            StatusText.Text = $"{Grid.SelectedItems.Count} row(s) selected. Delete removes them, Export CSV / Export PDF exports them.";
            UpdateDeleteButton(Grid.SelectedItems.Count);
            e.Handled = true;
        }
        else if (e.Key == Key.Delete && SelectedRows().Count > 0 && (CanDelete() || QuarantineDeletable || PageDeletable))
        {
            DeleteSelected();
            e.Handled = true;
        }
        else if (e.Key == Key.Escape && SelectedRows().Count > 0) { Grid.UnselectAll(); e.Handled = true; }
    }

    // App Updates: update every selected app with winget, one by one, then re-run the check.
    // Apps without a winget id (or whose winget update fails) get their vendor download page opened instead.
    async Task UpdateApps(List<DataRowView> rows)
    {
        var apps = rows.Select(r => (id: Val(r, "WingetId"), name: FirstNonEmpty(Val(r, "Name"), Val(r, "Indicator"), Val(r, "WingetId")), url: Val(r, "VendorUrl")))
            .Where(a => a.id.Length > 0 || a.url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            .GroupBy(a => a.id.Length > 0 ? a.id : a.url, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).ToList();
        if (apps.Count == 0) { MessageBox.Show("Select one or more outdated apps first (rows with a winget id or vendor page). Ctrl+A selects all rows; Shift+click or drag selects a range.", "EFD - update apps"); return; }
        var wg = apps.Where(a => a.id.Length > 0).ToList();
        var manual = apps.Where(a => a.id.Length == 0).ToList();
        if (MessageBox.Show($"Update {apps.Count} application(s)?\n\n" + string.Join("\n", apps.Take(15).Select(a => " - " + a.name + (a.id.Length > 0 ? $"  (winget {a.id})" : "  (vendor page)"))) + (apps.Count > 15 ? $"\n ... and {apps.Count - 15} more" : "")
            + "\n\nEach one runs: winget upgrade --id <id> --silent --accept-package-agreements --accept-source-agreements\nThis accepts the package license agreements on your behalf. Applications may close while they update. Afterwards the App Updates check runs again.",
            "EFD - update selected apps", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return;
        string root = CaseRoot();
        var codes = new List<int>();
        var steps = wg.Select(a => ("EFD_Software.ps1", new List<string> { "-UpdateId", a.id })).ToList();
        for (int i = 0; i < wg.Count; i++) Log($"[{i + 1}/{wg.Count}] {wg[i].name} ({wg[i].id})", false);
        if (steps.Count > 0) await RunScripts($"Updating {wg.Count} app(s)", steps, root, null, codes);
        var failed = wg.Where((a, i) => i < codes.Count && codes[i] != 0).ToList();
        Log($"[i] App updates: {wg.Count - failed.Count} of {wg.Count} updated with winget" + (failed.Count > 0 ? ", failed: " + string.Join(", ", failed.Select(f => f.name)) : ""), failed.Count > 0);
        foreach (var a in manual.Concat(failed).Where(a => a.url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)).Take(10))
        {
            Log($"[i] Opening the vendor download page for {a.name}: {a.url}", false);
            try { Process.Start(new ProcessStartInfo(a.url) { UseShellExecute = true }); } catch { }
        }
        var p = _pages.FirstOrDefault(x => x.Key == "updates");
        if (p != null) { Log("[i] Re-running the App Updates check...", false); await RunScripts(p.Title, new[] { (p.Script, new List<string> { "-OutputRoot", root }) }, root, p.Prefer); }
    }

    void ShowMultiSelection(List<DataRowView> rows)
    {
        ClearDetails();
        AddDetail("Selection", $"{rows.Count} rows selected");
        if (rows[0].Row.Table.Columns.Contains("Severity"))
        {
            var bySev = rows.GroupBy(r => r["Severity"]?.ToString() ?? "").OrderBy(g => Array.IndexOf(new[] { "Critical", "High", "Medium", "Low", "Info" }, g.Key));
            AddDetail("By severity", string.Join("\n", bySev.Select(g => $"{(g.Key == "" ? "(none)" : g.Key)}: {g.Count()}")));
        }
        if (_page?.Key == "quarantine" && _quarantineMode == "Quarantined detections" && rows[0].Row.Table.Columns.Contains("Id"))
        {
            var ids = rows.Select(r => Val(r, "Id")).Where(x => x.Length > 0).ToList();
            AddDetail("Delete permanently will", DrivePlanSummary(LoadDetections(ids)));
            AddAction($"Delete {ids.Count} permanently", () => DeleteDetectionsPermanently(LoadDetections(ids), all: false), danger: true);
            AddAction("Clear selection", () => Grid.UnselectAll());
            return;
        }
        if (_page?.Key == "quarantine" && _quarantineMode == "Quarantined files" && rows[0].Row.Table.Columns.Contains("Id"))
        {
            AddAction($"Delete {rows.Count} files permanently", () => DeleteQuarantineSelection(rows), danger: true);
            AddAction("Clear selection", () => Grid.UnselectAll());
            return;
        }
        if (CanDelete())
        {
            AddAction($"Quarantine {rows.Count} detections", QuarantineSelected, quarantine: true);
            AddAction($"Delete {rows.Count} detections", DeleteSelected, danger: true);
        }
        int apps = rows.Count(r => Val(r, "WingetId").Length > 0 || Val(r, "VendorUrl").Length > 0);
        if (apps > 0) AddAction($"Update {apps} selected apps", async () => await UpdateApps(rows));
        AddPageCleanupActions(rows.Count);
        AddAction("Export CSV", () => Export_Click(null, null));
        AddAction("Export PDF", () => ExportPdf_Click(null, null));
        AddAction("Clear selection", () => Grid.UnselectAll());
    }

    // Quarantine page views whose rows can be deleted with the toolbar Delete button / Delete key.
    bool QuarantineDeletable => _page?.Key == "quarantine" && _quarantineMode is "Quarantined detections" or "Quarantined files"
        && _view != null && _view.Table.Columns.Contains("Id");

    void UpdateDeleteButton(int n)
    {
        bool can = n > 0 && (CanDelete() || QuarantineDeletable || PageDeletable);
        DeleteBtn.IsEnabled = can;
        DeleteBtn.Content = can ? $"Delete ({n})" : "Delete";
        DeleteBtn.ToolTip = QuarantineDeletable
            ? "Delete the selected rows permanently (asks Yes or No first). Ctrl+A selects all, Esc clears."
            : PageFilesDeletable ? "Delete the selected capture files permanently (asks first). Ctrl+A selects all."
            : PageRowsDeletable ? "Remove the selected rows from this result list (asks first). Ctrl+A selects all."
            : "Delete the selected detections from the local results (asks first). Ctrl+A selects all.";
        if (_page?.Key == "quarantine") StatusText.Text = n > 0 ? $"{n} row(s) selected (highlighted). Delete removes them permanently, Esc clears." : "";
    }

    // Findings tables: the merged Overview list, or a *_Indicators.csv opened from a scan page.
    bool CanDelete()
    {
        if (_view == null || _currentRun == null || !_view.Table.Columns.Contains("Severity")) return false;
        if (_page?.Key == "overview") return _view.Table.Columns.Contains("Source");
        return _page != null && !_page.IsCustom && FileCombo.SelectedItem is string f && f.EndsWith("_Indicators.csv", StringComparison.OrdinalIgnoreCase);
    }

    string FileOf(DataRowView r)
    {
        if (_page?.Key == "overview" && r.Row.Table.Columns.Contains("Source") && Val(r, "Source").Length > 0)
            return Val(r, "Source") + "_Indicators.csv";
        return FileCombo.SelectedItem as string;
    }

    static string Val(DataRowView r, string col) => r.Row.Table.Columns.Contains(col) ? r[col]?.ToString() ?? "" : "";

    /// <summary>Removes the selected rows from their *_Indicators.csv in the loaded collection; calls onRemoved for each one removed.</summary>
    int RemoveFromIndicatorCsvs(List<DataRowView> rows, Action<DataRowView, string> onRemoved)
    {
        int removed = 0;
        foreach (var group in rows.GroupBy(FileOf))
        {
            string path = Path.Combine(_currentRun, group.Key ?? "");
            if (group.Key == null || !File.Exists(path)) continue;
            var table = Csv.Load(path);
            // Index the CSV rows by the values shared with the grid, so hundreds of rows match in one pass.
            var cols = table.Columns.Cast<DataColumn>().Where(c => group.First().Row.Table.Columns.Contains(c.ColumnName)).ToList();
            string KeyCsv(DataRow dr) => string.Join("\u001F", cols.Select(c => c.ColumnName == "Severity" ? NormSev(dr[c]?.ToString()) : dr[c]?.ToString() ?? ""));
            string KeyGrid(DataRowView r) => string.Join("\u001F", cols.Select(c => Val(r, c.ColumnName)));
            var index = new Dictionary<string, Queue<DataRow>>();
            foreach (DataRow dr in table.Rows) { var k = KeyCsv(dr); if (!index.TryGetValue(k, out var qd)) index[k] = qd = new Queue<DataRow>(); qd.Enqueue(dr); }
            int before = removed;
            foreach (var r in group)
            {
                if (!index.TryGetValue(KeyGrid(r), out var qd) || qd.Count == 0) continue;
                qd.Dequeue().Delete();
                removed++;
                onRemoved(r, group.Key);
            }
            if (removed == before) continue;
            table.AcceptChanges();
            Csv.Save(table.DefaultView, path);
        }
        return removed;
    }

    void RefreshAfterRemoval()
    {
        string keep = _tileFilter;
        if (_page?.Key == "overview") { ShowOverview(); _tileFilter = keep; ApplyFilter(); HighlightCards(); ShowBreakdown(); }
        else FileCombo_SelectionChanged(null, null);
        UpdateVerdict(_currentRun);
    }

    void DeleteSelected()
    {
        var rows = SelectedRows();
        if (rows.Count > 0 && QuarantineDeletable) { DeleteQuarantineSelection(rows); return; }
        if (rows.Count > 0 && PageDeletable) { DeletePageSelection(rows); return; }
        if (rows.Count == 0 || !CanDelete()) return;
        var (ok, reason) = ConfirmDelete(rows);
        if (!ok) return;
        string log = Path.Combine(_currentRun, "Deleted_Detections.csv");
        try
        {
            var deletedLog = File.Exists(log) ? Csv.Load(log) : NewDeletedLog();
            int removed = RemoveFromIndicatorCsvs(rows, (r, file) =>
                deletedLog.Rows.Add(DateTime.UtcNow.ToString("o"), Environment.UserDomainName + "\\" + Environment.UserName, file,
                    Val(r, "Severity"), Val(r, "Category"), Val(r, "Indicator"), Val(r, "Path"), Val(r, "Evidence"), reason));
            Csv.Save(deletedLog.DefaultView, log);
            Log($"[delete] {removed} detection(s) removed from {_currentRun}" + (reason.Length > 0 ? " (reason: " + reason + ")" : "") + ". Logged in Deleted_Detections.csv.", false);
            StatusText.Text = $"Deleted {removed} detection(s).";
        }
        catch (Exception ex)
        {
            Log("[delete failed] " + ex.Message, true);
            MessageBox.Show(ex.Message, "EFD - delete failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        RefreshAfterRemoval();
    }

    // "Quarantine this detection": the finding leaves the active results and is held on the Quarantine page,
    // where it is repaired (Low/Medium/Info) or deleted (any severity; the only choice for High/Critical).
    void QuarantineSelected()
    {
        var rows = SelectedRows();
        if (rows.Count == 0 || !CanDelete()) return;
        bool severe = rows.Any(r => Quarantine.IsSevere(Val(r, "Severity")));
        string names = string.Join("\n", rows.Take(6).Select(r => $"[{FirstNonEmpty(Val(r, "Severity"), "-")}] {FirstNonEmpty(Val(r, "Indicator"), Val(r, "Value"), "(no indicator)")}")) + (rows.Count > 6 ? $"\n...and {rows.Count - 6} more" : "");
        string q = (rows.Count == 1 ? "Quarantine this detection?" : $"Quarantine these {rows.Count} detections?") + "\n\n" + names +
            "\n\nThe detection moves from the results to Quarantine > Quarantined detections, where it waits for remediation." +
            "\nIf it points to a file outside protected Windows/EFD folders, the file is moved into the locked EFD quarantine too." +
            (severe ? "\n\nHigh/Critical detections can NOT be repaired or restored later: they can only be deleted." : "\n\nLow/Medium detections can later be repaired (restored) or deleted.");
        if (MessageBox.Show(q, "EFD - quarantine detection", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        if (!AskCloseBrowser(rows.Select(r => Val(r, "Path").Split(" | ")[0].Trim()), out bool closeBrowser)) return;
        var qr = new Quarantine(_settings.QuarantineRoot);
        string run = _currentRun, title = "Quarantined from " + (_page?.Title ?? "EFD");
        var work = new List<(string sev, string cat, string ind, string path, string ev, string file)>();
        int n;
        try
        {
            // Take the rows out of the result lists at once (one write per CSV), then quarantine in the background.
            n = RemoveFromIndicatorCsvs(rows, (r, file) => work.Add((Val(r, "Severity"), Val(r, "Category"), FirstNonEmpty(Val(r, "Indicator"), Val(r, "Value")),
                Val(r, "Path").Split(" | ")[0].Trim(), Val(r, "Evidence"), file)));
        }
        catch (Exception ex)
        {
            Log("[quarantine failed] " + ex.Message, true);
            MessageBox.Show(ex.Message, "EFD - quarantine failed", MessageBoxButton.OK, MessageBoxImage.Error);
            return;
        }
        RefreshAfterRemoval();
        StatusText.Text = $"Quarantining {n} detection(s)...";
        _ = Task.Run(() =>
        {
            var msgs = new List<string>(); var errs = new List<string>();
            using (qr.Batch())
                foreach (var w in work)
                    try { msgs.Add(qr.QuarantineDetection(w.sev, w.cat, w.ind, w.path, w.ev, w.file, run, title, closeBrowser)); }
                    catch (Exception ex) { errs.Add(w.ind + ": " + ex.Message); }
            return (msgs, errs);
        }).ContinueWith(t =>
        {
            var (msgs, errs) = t.Exception == null ? t.Result : (new List<string>(), new List<string> { t.Exception.GetBaseException().Message });
            foreach (var m in msgs.Take(300)) Log("[quarantine] " + m, false);
            if (msgs.Count > 300) Log($"[quarantine] ... and {msgs.Count - 300} more", false);
            foreach (var e2 in errs) Log("[quarantine failed] " + e2, true);
            StatusText.Text = $"Quarantined {msgs.Count} detection(s). See Quarantine > Quarantined detections." + (errs.Count > 0 ? $" {errs.Count} failed (see the log)." : "");
            if (errs.Count > 0) MessageBox.Show(string.Join("\n", errs.Take(8)), "EFD - quarantine failed", MessageBoxButton.OK, MessageBoxImage.Error);
            if (_page?.Key == "quarantine") ShowQuarantine();
        }, TaskScheduler.FromCurrentSynchronizationContext());
    }

    /// <summary>When a browser has one of these files open (e.g. Edge's History database), asks whether to close it
    /// so the file can be moved, or to keep a hashed evidence copy and leave the file in place. False = cancel.</summary>
    bool AskCloseBrowser(IEnumerable<string> paths, out bool closeBrowser)
    {
        closeBrowser = true;
        var held = paths.Where(p => p.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(p => (p, b: Quarantine.LockingBrowser(p))).Where(x => x.b != null).ToList();
        if (held.Count == 0) return true;
        string names = string.Join(", ", held.Select(x => x.b).Distinct());
        var a = MessageBox.Show($"{names} is running and has this file open:\n\n{string.Join("\n", held.Select(x => x.p).Take(4))}\n\n" +
            $"Yes: close {names} now (unsaved form data in open tabs is lost), then move the file into quarantine. The browser starts a fresh file next time.\n" +
            "No: keep a hashed evidence copy in quarantine and leave the file in place.\nCancel: do nothing.",
            "EFD - file in use by " + names, MessageBoxButton.YesNoCancel, MessageBoxImage.Question);
        if (a == MessageBoxResult.Cancel || a == MessageBoxResult.None) return false;
        closeBrowser = a == MessageBoxResult.Yes;
        return true;
    }

    static DataTable NewDeletedLog()
    {
        var t = new DataTable();
        foreach (var c in new[] { "DeletedUtc", "DeletedBy", "File", "Severity", "Category", "Indicator", "Path", "Evidence", "Reason" }) t.Columns.Add(c);
        return t;
    }

    // Confirmation that names the indicator(s) being deleted, with an optional reason for the log.
    (bool ok, string reason) ConfirmDelete(List<DataRowView> rows)
    {
        var w = new Window
        {
            Title = "EFD - delete detection" + (rows.Count > 1 ? "s" : ""), Owner = this, Width = 560, SizeToContent = SizeToContent.Height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, ResizeMode = ResizeMode.NoResize,
            Background = (Brush)FindResource("Bg"), Foreground = (Brush)FindResource("Text"), ShowInTaskbar = false,
        };
        var sp = new StackPanel { Margin = new Thickness(18) };
        sp.Children.Add(new TextBlock
        {
            Text = rows.Count == 1 ? "Delete this detection from the local results?" : $"Delete these {rows.Count} detections from the local results?",
            FontSize = 15, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 10), TextWrapping = TextWrapping.Wrap,
        });
        var list = new StackPanel();
        foreach (var r in rows.Take(8))
        {
            var line = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 2, 0, 4) };
            string sev = Val(r, "Severity");
            line.Inlines.Add(new System.Windows.Documents.Run("[" + (sev == "" ? "-" : sev) + "] ") { FontWeight = FontWeights.Bold, Foreground = (Brush)new BrushConverter().ConvertFromString(Slices.FirstOrDefault(s => s.key == sev).color ?? "#9CA3AF") });
            line.Inlines.Add(new System.Windows.Documents.Run("Indicator: " + FirstNonEmpty(Val(r, "Indicator"), Val(r, "Value"), "(no indicator)")) { FontWeight = FontWeights.SemiBold });
            string p = Val(r, "Path");
            if (p.Length > 0) line.Inlines.Add(new System.Windows.Documents.Run("\n" + p) { Foreground = (Brush)FindResource("Muted"), FontSize = 11.5 });
            list.Children.Add(line);
        }
        if (rows.Count > 8) list.Children.Add(new TextBlock { Text = $"...and {rows.Count - 8} more", Foreground = (Brush)FindResource("Muted") });
        sp.Children.Add(new Border { Child = new ScrollViewer { Content = list, MaxHeight = 260, VerticalScrollBarVisibility = ScrollBarVisibility.Auto }, Background = (Brush)FindResource("Panel"), BorderBrush = (Brush)FindResource("Line"), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(6), Padding = new Thickness(10) });
        sp.Children.Add(new TextBlock
        {
            Text = "The row is removed from the indicator CSV in the collection folder and recorded in Deleted_Detections.csv (who, when, what, why). No file, process or setting on this computer is changed. SHA256_Manifest.csv still describes the original collection.",
            TextWrapping = TextWrapping.Wrap, Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 10, 0, 8),
        });
        sp.Children.Add(new TextBlock { Text = "Reason (optional, e.g. false positive)", Foreground = (Brush)FindResource("Muted"), FontSize = 11.5 });
        var reason = new TextBox { Margin = new Thickness(0, 3, 0, 12), MaxLength = 300 };
        sp.Children.Add(reason);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        var cancel = new Button { Content = "Cancel", IsCancel = true, IsDefault = true };
        var del = new Button { Content = rows.Count == 1 ? "Delete detection" : $"Delete {rows.Count} detections", Style = (Style)FindResource("Danger"), Margin = new Thickness(0, 0, 0, 6) };
        bool ok = false;
        del.Click += (_, _) => { ok = true; w.Close(); };
        buttons.Children.Add(cancel); buttons.Children.Add(del);
        sp.Children.Add(buttons);
        w.Content = sp;
        w.ShowDialog();
        return (ok, reason.Text.Trim());
    }

    /// <summary>Plain-words description of what the list shows: filter, search and selection.</summary>
    string FilterDescription(bool selection, int selected)
    {
        var parts = new List<string>();
        if (selection) parts.Add($"{selected} selected row(s)");
        if (_tileFilter != null) parts.Add("severity " + _tileFilter);
        if (SevCombo?.SelectedIndex > 0 && _view?.Table.Columns.Contains("Severity") == true) parts.Add("severity " + ((ComboBoxItem)SevCombo.SelectedItem).Content);
        string q = SearchBox?.Text?.Trim() ?? "";
        if (q.Length > 0) parts.Add($"search \"{q}\"");
        return string.Join(", ", parts);
    }

    async void ExportPdf_Click(object sender, RoutedEventArgs e)
    {
        if (_view == null) { MessageBox.Show("Open a list of findings first (Overview or a scan page).", "EFD"); return; }
        var marked = SelectedRows();
        var caseInfo = AskCaseDetails(marked.Count, out bool onlySelected);
        if (caseInfo == null) return;
        DataView rows; bool selection = onlySelected && marked.Count > 0;
        if (selection) { var t0 = _view.Table.Clone(); foreach (var r0 in marked) t0.ImportRow(r0.Row); rows = t0.DefaultView; }
        else rows = _view;
        string host = Environment.MachineName;
        var dlg = new SaveFileDialog { Filter = "PDF|*.pdf", FileName = $"EFD_Case_Report_{SafeName(caseInfo.CaseNumber)}_{host}_{DateTime.Now:yyyyMMdd_HHmm}.pdf" };
        if (dlg.ShowDialog(this) != true) return;
        // Everything the report needs from the window is read now; the report is built in the background.
        string from = _page?.Key == "overview" ? "the Overview" : (_page?.Title ?? "EFD") + (FileCombo.SelectedItem is string fn && FileCombo.Visibility == Visibility.Visible ? $" ({fn})" : "");
        string filter = FilterDescription(selection, rows.Count);
        string caseFolder = CaseBox.Text.Trim(), listTitle = FileCombo.SelectedItem as string ?? "List", pdfFile = dlg.FileName;
        var bookmarks = marked.Select(ToPdfFinding).ToList();
        rows = rows.ToTable().DefaultView;
        StatusText.Text = $"Building the PDF report ({rows.Count} row(s))...";
        try
        {
          await Task.Run(() =>
          {
            bool findings = rows.Table.Columns.Contains("Severity");
            // The severity breakdown always counts the full merged findings set of the collection (same as the Overview).
            var full = findings && _currentRun != null ? LoadFindings(_currentRun) : null;
            var fullCounts = full != null && full.Rows.Count > 0 ? SevCounts(full) : null;
            int fullTotal = fullCounts?.Values.Sum() ?? rows.Count;
            string subtitle = findings
                ? $"Findings table: {rows.Count} of {fullTotal} finding(s) from {from}" + (filter.Length > 0 ? $"; filter: {filter}" : "; no filter") +
                  ". Severity breakdown: all findings in the collection."
                : $"List: {rows.Count} row(s) from {from}" + (filter.Length > 0 ? $"; filter: {filter}" : "") + ". This list is not findings, so it has no severity breakdown.";
            var d = new EFD.Shared.PdfReportData
            {
                Title = $"EFD Endpoint Report - {host}",
                Case = caseInfo, Host = host, LogoDarkPng = ReadAsset("efd-logo-owner-dark.png"),
                Subtitle = subtitle,
                Verdict = ReadVerdict(_currentRun) ?? "",
                LogoPng = ReadAsset("efd-logo-light.png"),
                SourceHeader = "Source",
                ShowBreakdown = findings,
                ShowFindings = findings,
                BreakdownCounts = fullCounts,
                FindingsNote = filter,
                SummaryTitle = "Summary (rebuilt from the indicator lists)",
            };
            d.Facts.Add(new("Host", host));
            d.Facts.Add(new("Operating system", EFD.Shared.OsName.Friendly()));
            d.Facts.Add(new("User", Environment.UserDomainName + "\\" + Environment.UserName));
            d.Facts.Add(new("Case folder", caseFolder));
            d.Facts.Add(new("Collection time (UTC)", _currentRun == null ? "" : new DirectoryInfo(_currentRun).LastWriteTimeUtc.ToString("yyyy-MM-dd HH:mm:ss") + " UTC"));
            d.Facts.Add(new("Evidence folder", _currentRun ?? ""));
            d.Facts.Add(new("Report source", from));
            d.Facts.Add(new("EFD version", typeof(MainWindow).Assembly.GetName().Version?.ToString(3)));
            var sig = EFD.Shared.SignaturePack.Installed(_scriptsDir);
            if (sig != null) d.Facts.Add(new("Signatures", sig.Version));
            if (_currentRun != null && File.Exists(Path.Combine(_currentRun, "Deleted_Detections.csv")))
                d.Facts.Add(new("Note", "Some detections were deleted by the examiner; see Deleted_Detections.csv in the collection."));
            if (_currentRun != null && findings) d.Summary = FindingsSummary(_currentRun);
            if (findings)
            {
                foreach (DataRowView r in rows)
                {
                    string cat = FirstNonEmpty(Val(r, "Category"), Val(r, "Type")), ind = FirstNonEmpty(Val(r, "Indicator"), Val(r, "Value"));
                    d.Findings.Add(new EFD.Shared.PdfFinding
                    {
                        Severity = NormSev(Val(r, "Severity")),
                        Source = FirstNonEmpty(Val(r, "Source"), Val(r, "Module")),
                        Category = cat, Indicator = ind,
                        Path = Val(r, "Path"), Evidence = Val(r, "Evidence"), Action = Val(r, "Action"),
                        Technique = EFD.Shared.Remediation.TechniqueLabel(cat, ind),
                        Owasp = OwaspOf(r),
                    });
                }
                var (plan, general, acts) = RemediationPlan(rows);
                var status = plan.GroupBy(x => x.Finding ?? "").ToDictionary(g => g.Key, g => g.First());
                foreach (var pf in d.Findings)
                    if (status.TryGetValue(pf.Indicator ?? "", out var rec)) pf.Remediation = rec.Status + (string.IsNullOrEmpty(rec.Evidence) ? "" : ": " + rec.Evidence);
                if (plan.Count > 0 || acts.Count > 0)
                {
                    var t1 = new EFD.Shared.PdfTable { Title = "Remediation recommendations", Note = string.Join("  ", general.Take(3)),
                        Headers = new[] { "Priority", "Status", "Finding", "ATT&CK", "Recommended action" }, Widths = new[] { 0.9f, 1.5f, 2.8f, 1.6f, 3.9f }, BadgeColumn = 0 };
                    foreach (var r in plan) t1.Rows.Add(new[] { r.Priority, r.Status + (r.Evidence.Length > 0 ? ": " + r.Evidence : ""), (r.Category.Length > 0 ? r.Category + ": " : "") + r.Finding,
                        EFD.Shared.Remediation.TechniqueLabel(r.Category, r.Finding), r.Recommended });
                    d.Tables.Add(t1);
                    if (acts.Count > 0)
                    {
                        var t2 = new EFD.Shared.PdfTable { Title = "Actions taken on this endpoint", Headers = new[] { "Time (UTC)", "User", "Action", "Target and detail", "Result" }, Widths = new[] { 1.6f, 1.6f, 1.6f, 4f, 1.2f } };
                        foreach (var a in acts.OrderByDescending(a => a.Time).Take(200)) t2.Rows.Add(new[] { a.Time.Replace("T", " ").Split('.')[0], a.User, EFD.Shared.Remediation.ActionLabel(a.Action), a.Target + (a.Detail.Length > 0 ? " | " + a.Detail : ""), a.Result });
                        d.Tables.Add(t2);
                    }
                }
            }
            else
            {
                // A plain list (processes, devices, installed software...): print its columns, no severities.
                var cols = rows.Table.Columns.Cast<DataColumn>().Select(c => c.ColumnName).Take(6).ToArray();
                var t = new EFD.Shared.PdfTable { Title = listTitle, Headers = cols };
                foreach (DataRowView r in rows.Cast<DataRowView>().Take(2000)) t.Rows.Add(cols.Select(c => r[c]?.ToString() ?? "").ToArray());
                if (rows.Table.Columns.Count > 6) t.Note = $"First 6 of {rows.Table.Columns.Count} columns. Export CSV or Excel for every column.";
                d.Tables.Add(t);
            }
            d.Bookmarks.AddRange(bookmarks);
            if (_currentRun != null && Directory.Exists(_currentRun))
            {
                foreach (DataRow fr in FilesTable(_currentRun).Rows) d.EvidenceFiles.Add(new[] { fr["File"].ToString(), fr["Size"].ToString(), fr["SHA256"].ToString() });
                string man = Path.Combine(_currentRun, "SHA256_Manifest.csv");
                if (File.Exists(man)) d.ManifestSha256 = Sha256File(man);
            }
            File.WriteAllBytes(pdfFile, EFD.Shared.PdfReport.Build(d));
          });
            StatusText.Text = "PDF saved: " + dlg.FileName;
            Log("[pdf] " + dlg.FileName, false);
            Process.Start(new ProcessStartInfo(dlg.FileName) { UseShellExecute = true });
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, "EFD - PDF export failed", MessageBoxButton.OK, MessageBoxImage.Error); }
    }

    // ------------------------------------------------------------ remediation plan and Excel export

    // Containment actions from the quarantine log plus detections dismissed in the current collection.
    List<EFD.Shared.RemediationAction> ActionsTaken()
    {
        var list = new List<EFD.Shared.RemediationAction>();
        try
        {
            var log = new Quarantine(_settings.QuarantineRoot).ActionLog();
            foreach (DataRow r in log.Rows)
            {
                string G(string c) => log.Columns.Contains(c) ? r[c]?.ToString() ?? "" : "";
                list.Add(new() { Time = G("TimeUtc"), User = G("User"), Action = G("Action"), Target = G("Target"), Detail = G("Detail"), Result = G("Result") });
            }
        }
        catch { }
        try
        {
            if (_currentRun != null && File.Exists(Path.Combine(_currentRun, "Deleted_Detections.csv")))
            {
                var del = Csv.Load(Path.Combine(_currentRun, "Deleted_Detections.csv"));
                foreach (DataRow r in del.Rows)
                {
                    string G(string c) => del.Columns.Contains(c) ? r[c]?.ToString() ?? "" : "";
                    list.Add(new() { Time = G("DeletedUtc"), User = G("DeletedBy"), Action = "DeleteDetection", Target = G("Indicator"), Detail = G("Reason"), Result = "OK" });
                }
            }
        }
        catch { }
        return list;
    }

    (List<EFD.Shared.Recommendation> plan, List<string> general, List<EFD.Shared.RemediationAction> acts) RemediationPlan(DataView rows)
    {
        var acts = ActionsTaken();
        var findings = new List<EFD.Shared.RemediationFinding>();
        if (rows != null && rows.Table.Columns.Contains("Severity"))
            foreach (DataRowView r in rows)
                findings.Add(new()
                {
                    Severity = Val(r, "Severity"), Category = FirstNonEmpty(Val(r, "Category"), Val(r, "Type")), Indicator = FirstNonEmpty(Val(r, "Indicator"), Val(r, "Value")),
                    Path = Val(r, "Path"), Evidence = Val(r, "Evidence"), Action = Val(r, "Action"), Source = FirstNonEmpty(Val(r, "Source"), Val(r, "Module")),
                });
        var plan = EFD.Shared.Remediation.Build(findings, acts);
        return (plan, EFD.Shared.Remediation.General(findings, plan), acts);
    }

    async void ExportXlsx_Click(object sender, RoutedEventArgs e)
    {
        if (_view == null) { MessageBox.Show("Open a list of findings first (Overview or a scan page).", "EFD"); return; }
        var rows = RowsForExport(out bool selection);
        string host = Environment.MachineName;
        var dlg = new SaveFileDialog { Filter = "Excel workbook|*.xlsx", FileName = $"EFD_Report_{host}_{DateTime.Now:yyyyMMdd_HHmm}.xlsx" };
        if (dlg.ShowDialog(this) != true) return;
        string caseFolder = CaseBox.Text.Trim(), xf = FilterDescription(selection, rows.Count), xlsxFile = dlg.FileName;
        rows = rows.ToTable().DefaultView;
        StatusText.Text = $"Building the Excel workbook ({rows.Count} row(s))...";
        try
        {
          await Task.Run(() =>
          {
            var info = new EFD.Shared.XlsxWriter.Sheet("Report", "Field", "Value");
            info.Add("Report", $"EFD Endpoint Report - {host}");
            info.Add("Verdict", ReadVerdict(_currentRun) ?? "");
            info.Add("Host", host); info.Add("Operating system", EFD.Shared.OsName.Friendly()); info.Add("Case", caseFolder); info.Add("Collection", _currentRun ?? "");
            info.Add("Rows", $"{rows.Count}" + (xf.Length > 0 ? $" (filter: {xf})" : " (no filter)"));
            if (rows.Table.Columns.Contains("Severity") && _currentRun != null)
            {
                var fc = SevCounts(LoadFindings(_currentRun));
                info.Add("Collection findings", string.Join(", ", Sevs.Select(x => $"{x} {fc[x]}")) + $", total {fc.Values.Sum()}");
            }
            info.Add("Examiner", Environment.UserDomainName + "\\" + Environment.UserName);
            info.Add("EFD version", typeof(MainWindow).Assembly.GetName().Version?.ToString(3));
            info.Add("Exported", DateTime.Now.ToString("yyyy-MM-dd HH:mm"));
            var cols = rows.Table.Columns.Cast<DataColumn>().Select(c => c.ColumnName).ToArray();
            bool isFindings = rows.Table.Columns.Contains("Severity");
            bool addOwasp = isFindings && !rows.Table.Columns.Contains("OWASP");
            var data = new EFD.Shared.XlsxWriter.Sheet(isFindings ? "Detections" : "Data", isFindings ? cols.Concat(addOwasp ? new[] { "ATT&CK technique", "OWASP Top 10:2025", "Recommended action" } : new[] { "ATT&CK technique", "Recommended action" }).ToArray() : cols);
            foreach (DataRowView r in rows)
            {
                var vals = cols.Select(c => (object)(r[c]?.ToString() ?? "")).ToList();
                if (isFindings)
                {
                    string cat = FirstNonEmpty(Val(r, "Category"), Val(r, "Type")), ind = FirstNonEmpty(Val(r, "Indicator"), Val(r, "Value"));
                    vals.Add(EFD.Shared.Remediation.TechniqueLabel(cat, ind));
                    if (addOwasp) vals.Add(OwaspOf(r));
                    vals.Add(NormSev(Val(r, "Severity")) == "Info" ? "" : EFD.Shared.Remediation.Advice(cat, ind, Val(r, "Action")));
                }
                data.Add(vals.ToArray());
            }
            var sheets = new List<EFD.Shared.XlsxWriter.Sheet> { info, data };
            var (plan, general, acts) = RemediationPlan(rows);
            if (plan.Count > 0)
            {
                var g = new EFD.Shared.XlsxWriter.Sheet("General advice", "#", "Recommendation");
                for (int i = 0; i < general.Count; i++) g.Add(i + 1, general[i]);
                var p = new EFD.Shared.XlsxWriter.Sheet("Recommendations", "Priority", "Status", "Category", "Finding", "ATT&CK technique", "Recommended action", "Containment evidence");
                foreach (var r in plan) p.Add(r.Priority, r.Status, r.Category, r.Finding, EFD.Shared.Remediation.TechniqueLabel(r.Category, r.Finding), r.Recommended, r.Evidence);
                sheets.Add(g); sheets.Add(p);
            }
            if (acts.Count > 0)
            {
                var x = new EFD.Shared.XlsxWriter.Sheet("Actions taken", "Time (UTC)", "User", "Action", "Target", "Detail", "Result");
                foreach (var a in acts.OrderByDescending(a => a.Time)) x.Add(a.Time, a.User, EFD.Shared.Remediation.ActionLabel(a.Action), a.Target, a.Detail, a.Result);
                sheets.Add(x);
            }
            File.WriteAllBytes(xlsxFile, EFD.Shared.XlsxWriter.Build(sheets));
          });
            StatusText.Text = "Excel workbook saved: " + dlg.FileName;
            Log("[xlsx] " + dlg.FileName, false);
            Process.Start(new ProcessStartInfo(dlg.FileName) { UseShellExecute = true });
        }
        catch (Exception ex) { MessageBox.Show(ex.Message, "EFD - Excel export failed", MessageBoxButton.OK, MessageBoxImage.Error); }
    }

    static byte[] ReadAsset(string name)
    {
        using var s = typeof(MainWindow).Assembly.GetManifestResourceStream("EFD.Dashboard." + name);
        if (s == null) return null;
        var ms = new MemoryStream(); s.CopyTo(ms); return ms.ToArray();
    }

    // ================================================================ signatures and updates

    static string Eff(string configured, string fromPack) => !string.IsNullOrWhiteSpace(configured) ? configured : fromPack ?? "";
    string EffIoc() => Eff(_settings.IocFile, EFD.Shared.SignaturePack.IocFile(_scriptsDir));
    string EffHash() => Eff(_settings.HashListFile, EFD.Shared.SignaturePack.HashFile(_scriptsDir));
    string EffRelay() => Eff(_settings.TorRelayList, EFD.Shared.SignaturePack.RelayFile(_scriptsDir));

    static bool AgentManaged => File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EFD Agent", "agent.json"));

    void ImportSignatures()
    {
        var d = new OpenFileDialog { Filter = "EFD signature pack|*.zip" };
        if (d.ShowDialog(this) != true) return;
        try
        {
            var info = EFD.Shared.SignaturePack.Install(File.ReadAllBytes(d.FileName), _scriptsDir);
            Log("[signatures] installed " + info, false);
            MessageBox.Show("Signature pack installed:\n\n" + info + (info.Notes.Length > 0 ? "\n\n" + info.Notes : ""), "EFD", MessageBoxButton.OK, MessageBoxImage.Information);
            ShowSettings();
        }
        catch (Exception ex) { MessageBox.Show("The signature pack was not installed:\n\n" + ex.Message, "EFD", MessageBoxButton.OK, MessageBoxImage.Warning); }
    }

    static async Task<System.Text.Json.Nodes.JsonObject> ReadFeed(string feed)
    {
        using var http = new System.Net.Http.HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("EFD-Dashboard/" + typeof(MainWindow).Assembly.GetName().Version?.ToString(3));
        var root = System.Text.Json.Nodes.JsonNode.Parse(await http.GetStringAsync(feed)) as System.Text.Json.Nodes.JsonObject ?? throw new Exception("The feed did not return JSON.");
        var manifest = root.ContainsKey("agent") || root.ContainsKey("signatures") ? root : null;
        if (root["assets"] is System.Text.Json.Nodes.JsonArray assets)
        {
            string Asset(Func<string, bool> m) => assets.FirstOrDefault(a => m(a?["name"]?.ToString() ?? ""))?["browser_download_url"]?.ToString();
            var mf = Asset(n => n.Equals("efd-update.json", StringComparison.OrdinalIgnoreCase));
            if (mf != null) manifest = System.Text.Json.Nodes.JsonNode.Parse(await http.GetStringAsync(mf)) as System.Text.Json.Nodes.JsonObject;
            manifest ??= new System.Text.Json.Nodes.JsonObject();
            manifest["release"] = root["tag_name"]?.ToString();
            manifest["releaseUrl"] = root["html_url"]?.ToString();
            var sig = Asset(n => n.StartsWith("EFD_Signatures", StringComparison.OrdinalIgnoreCase) && n.EndsWith(".zip", StringComparison.OrdinalIgnoreCase));
            if (sig != null && manifest["signatures"] == null)
            {
                var sha = Asset(n => n.StartsWith("EFD_Signatures", StringComparison.OrdinalIgnoreCase) && n.EndsWith(".sha256", StringComparison.OrdinalIgnoreCase));
                manifest["signatures"] = new System.Text.Json.Nodes.JsonObject { ["url"] = sig, ["sha256"] = sha == null ? null : (await http.GetStringAsync(sha)).Trim().Split(' ', '\t', '\n')[0] };
            }
        }
        return manifest ?? throw new Exception("The feed has no EFD release information.");
    }

    async Task CheckForUpdates()
    {
        StatusText.Text = "Checking for updates...";
        try
        {
            var m = await ReadFeed(_settings.UpdateFeed);
            string cur = typeof(MainWindow).Assembly.GetName().Version?.ToString(3);
            string latest = m["agent"]?["version"]?.ToString() ?? m["release"]?.ToString();
            string url = m["agent"]?["url"]?.ToString() ?? m["releaseUrl"]?.ToString();
            bool newer = latest != null && EFD.Shared.SignaturePack.IsNewer(latest, cur);
            string sigUrl = m["signatures"]?["url"]?.ToString();
            var installed = EFD.Shared.SignaturePack.Installed(_scriptsDir);
            string msg = newer ? $"EFD {latest} is available (you have {cur})." : $"EFD {cur} is up to date" + (latest != null ? $" (latest release: {latest})." : ".");
            msg += sigUrl != null ? $"\n\nSignature pack in the feed: {m["signatures"]?["version"]?.ToString() ?? "yes"}. Installed: {installed?.Version ?? "none"}." : "\n\nThe feed has no signature pack.";
            StatusText.Text = msg.Split('\n')[0];
            Log("[update] " + msg.Replace("\n\n", " "), false);
            if (newer && url != null && MessageBox.Show(msg + "\n\nOpen the download page?", "EFD updates", MessageBoxButton.YesNo, MessageBoxImage.Information) == MessageBoxResult.Yes)
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            else if (!newer && sigUrl != null && MessageBox.Show(msg + "\n\nDownload and install the signature pack now?", "EFD updates", MessageBoxButton.YesNo, MessageBoxImage.Information) == MessageBoxResult.Yes)
                await DownloadSignatures(m);
            else if (!newer && sigUrl == null) MessageBox.Show(msg, "EFD updates", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            StatusText.Text = "Update check failed.";
            MessageBox.Show("Could not read the update feed:\n" + _settings.UpdateFeed + "\n\n" + ex.Message, "EFD updates", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    async Task DownloadSignatures(System.Text.Json.Nodes.JsonObject m)
    {
        string url = m["signatures"]?["url"]?.ToString(), sha = m["signatures"]?["sha256"]?.ToString();
        if (url == null || !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) { MessageBox.Show("The feed has no https signature pack.", "EFD"); return; }
        using var http = new System.Net.Http.HttpClient { Timeout = TimeSpan.FromMinutes(3) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("EFD-Dashboard");
        var data = await http.GetByteArrayAsync(url);
        if (!string.IsNullOrEmpty(sha) && !string.Equals(sha, EFD.Shared.SignaturePack.Sha256(data), StringComparison.OrdinalIgnoreCase))
        {
            MessageBox.Show("The downloaded signature pack does not match its published SHA-256. It was not installed.", "EFD", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        var info = EFD.Shared.SignaturePack.Install(data, _scriptsDir);
        Log("[signatures] installed " + info, false);
        StatusText.Text = "Signature pack installed: " + info.Version;
        if (_page?.Key == "settings") ShowSettings();
    }

    async Task UpdateDefender()
    {
        string ps = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        SetBusy(true, "Updating Microsoft Defender signatures...");
        try
        {
            var psi = new ProcessStartInfo(ps) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
            foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-Command",
                "Update-MpSignature -ErrorAction Stop; $s = Get-MpComputerStatus; 'Defender signatures ' + $s.AntivirusSignatureVersion + ', updated ' + $s.AntivirusSignatureLastUpdated" })
                psi.ArgumentList.Add(a);
            using var p = Process.Start(psi);
            string o = (await p.StandardOutput.ReadToEndAsync()).Trim(), err = (await p.StandardError.ReadToEndAsync()).Trim();
            await p.WaitForExitAsync();
            Log("[defender] " + (o.Length > 0 ? o : err), p.ExitCode != 0);
            SetBusy(false, p.ExitCode == 0 ? o : "Defender update failed: " + err.Split('\n')[0]);
        }
        catch (Exception ex) { SetBusy(false, "Defender update failed: " + ex.Message); }
    }

    // ================================================================ quarantine

    void ShowQuarantine()
    {
        FileCombo.Visibility = Visibility.Collapsed;
        var bar = new WrapPanel();
        var mode = new ComboBox { ItemsSource = new[] { "Quarantined detections", "Detection history", "Candidates", "Quarantined files", "Blocked IPs", "Action log" }, SelectedItem = _quarantineMode, Margin = new Thickness(0, 0, 12, 0) };
        mode.SelectionChanged += (_, _) => { _quarantineMode = (string)mode.SelectedItem; ShowQuarantine(); };
        bar.Children.Add(new TextBlock { Text = "Show", Foreground = (Brush)FindResource("Muted"), VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 6, 0) });
        bar.Children.Add(mode);
        bar.Children.Add(new TextBlock { Text = _quarantineMode == "Candidates" ? "From: " + (_currentRun ?? "no collection loaded") : "Quarantine folder: " + _settings.QuarantineRoot, Foreground = (Brush)FindResource("Muted"), VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis, MaxWidth = 600 });
        PageHost.Content = bar;
        ActionBar.Children.Clear();

        var q = new Quarantine(_settings.QuarantineRoot);
        DataTable t = new();
        try
        {
            switch (_quarantineMode)
            {
                case "Quarantined detections":
                case "Detection history":
                    bool hist = _quarantineMode == "Detection history";
                    foreach (var c in new[] { "Status", "Severity", "Category", "Indicator", "Path", "File", "QuarantinedUtc", "QuarantinedBy", "Resolution", "ResolvedUtc", "ResolvedBy", "Id" }) t.Columns.Add(c);
                    foreach (var d in q.ListDetections(hist).Where(d => !hist || d.Status != "Quarantined"))
                        t.Rows.Add(d.Status, d.Severity, d.Category, d.Indicator, d.Path, d.FileId.Length > 0 ? "In quarantine" : "-", d.QuarantinedUtc, d.QuarantinedBy, d.Resolution, d.ResolvedUtc, d.ResolvedBy, d.Id);
                    break;
                case "Candidates":
                    if (_currentRun != null)
                        foreach (var f in Directory.GetFiles(_currentRun, "*_Quarantine_Candidates.csv"))
                        {
                            var part = Csv.Load(f);
                            if (!part.Columns.Contains("Source")) part.Columns.Add("Source").SetOrdinal(0);
                            foreach (DataRow r in part.Rows) r["Source"] = Path.GetFileName(f).Split('_')[0];
                            t.Merge(part, false, MissingSchemaAction.Add);
                        }
                    break;
                case "Quarantined files":
                    t.Columns.Add("Id"); t.Columns.Add("Severity"); t.Columns.Add("OriginalPath"); t.Columns.Add("Sha256"); t.Columns.Add("QuarantinedUtc"); t.Columns.Add("Reason");
                    foreach (var f in q.ListFiles()) t.Rows.Add(f.Id, f.Severity ?? "", f.OriginalPath, f.Sha256, f.QuarantinedUtc, f.Reason);
                    break;
                case "Blocked IPs":
                    t.Columns.Add("IP");
                    foreach (var ip in q.BlockedIps()) t.Rows.Add(ip);
                    break;
                case "Action log":
                    t = q.ActionLog();
                    break;
            }
        }
        catch (Exception ex) { Log("[!] " + ex.Message, true); }
        ShowTable(t.Columns.Count > 0 ? t : null);
        ClearDetails();
        string hint = _quarantineMode switch
        {
            "Quarantined detections" => "Detections waiting for remediation. Select one:\n\n- Low, Medium and Info: Repair (EFD applies the fix it knows, such as removing a Defender exclusion, restores the file if one was moved, and closes the detection) or Delete.\n- High and Critical: Delete only. They can never be repaired or restored.\n\nEvery step is logged and sent to the EFD Admin Console.",
            "Detection history" => "Detections that were repaired or deleted, with who did it and when.",
            "Candidates" => "Select a candidate, then use the actions in this pane. Processes can be stopped, files moved into quarantine and IPs blocked.",
            "Quarantined files" => "Select a file to restore it to its original location or delete it permanently. Files quarantined for a High or Critical detection can only be deleted.",
            "Blocked IPs" => "Firewall rules named \"EFD Block <ip>\". Select one to remove it.",
            _ => "",
        };
        if (hint.Length > 0) AddDetailText(hint);
        // Network isolation of this computer: only the EFD Admin Console the agent reports to stays reachable.
        bool iso = File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EFD", "isolation.json"));
        var isoBtn = new Button { Content = iso ? "Release network isolation" : "Isolate this computer", Style = (Style)FindResource(iso ? "Primary" : "Danger"),
            ToolTip = "Windows Firewall blocks everything except the EFD Admin Console (and loopback/DHCP). Survives a reboot." };
        isoBtn.Click += (_, _) =>
        {
            if (iso) { Contain(() => Respond("-Action", "Release"), "Release network isolation and restore the saved firewall state?"); return; }
            var server = AgentServer();
            if (server == null) { MessageBox.Show("Isolation keeps only the EFD Admin Console reachable, so this computer needs the EFD Agent enrolled to a console. Install or enroll the agent first.", "EFD - isolation"); return; }
            Contain(() => Respond("-Action", "Isolate", "-ConsoleHost", server.Host, "-ConsolePort", server.Port.ToString()),
                $"ISOLATE this computer from the network?\n\nOnly the EFD Admin Console ({server.Host}:{server.Port}), loopback and DHCP stay allowed. Internet, file shares, email and remote desktop stop working until you release it here or from the console.");
        };
        ActionBar.Children.Add(isoBtn);
        if (_quarantineMode == "Quarantined detections")
        {
            int n = t.Rows.Count;
            var allBtn = new Button { Content = n > 0 ? $"Delete all ({n})" : "Delete all", Style = (Style)FindResource("Danger"), IsEnabled = n > 0, Margin = new Thickness(8, 0, 0, 0),
                ToolTip = "Delete every quarantined detection permanently: remove it from the drive (browser history, hosts file, DNS cache, files). Asks Yes or No first." };
            allBtn.Click += (_, _) => DeleteDetectionsPermanently(new Quarantine(_settings.QuarantineRoot).ListDetections(), all: true);
            ActionBar.Children.Add(allBtn);
        }
        if (_quarantineMode == "Quarantined files")
        {
            int n = t.Rows.Count;
            var allFiles = new Button { Content = n > 0 ? $"Delete all files ({n})" : "Delete all files", Style = (Style)FindResource("Danger"), IsEnabled = n > 0, Margin = new Thickness(8, 0, 0, 0),
                ToolTip = "Delete every file in the EFD quarantine permanently (SHA-256 kept in the deleted log). Asks Yes or No first." };
            allFiles.Click += (_, _) => { Grid.SelectAll(); DeleteQuarantineSelection(SelectedRows(), all: true); };
            ActionBar.Children.Add(allFiles);
        }
        if (_quarantineMode is "Quarantined detections" or "Quarantined files" && t.Rows.Count > 0)
        {
            var selAll = new Button { Content = "Select all", Margin = new Thickness(8, 0, 0, 0), ToolTip = "Select (highlight) every row. Same as Ctrl+A." };
            selAll.Click += (_, _) => { Grid.Focus(); Grid.SelectAll(); UpdateDeleteButton(Grid.SelectedItems.Count); };
            ActionBar.Children.Add(selAll);
        }
    }

    void ShowQuarantinedDetection(string id)
    {
        Quarantine.QuarantinedDetection d;
        try { d = new Quarantine(_settings.QuarantineRoot).GetDetection(id); } catch (Exception ex) { AddDetailText(ex.Message); return; }
        DetailPanel.Children.Insert(0, DetectionHighlight(d));
        AddDetail("File", d.FileNote);
        AddDetail("Delete permanently will", Quarantine.DeletePlan(d));
        if (d.Reason.Length > 0) AddDetail("Reason", d.Reason);
        if (d.Collection.Length > 0) AddDetail("From collection", d.Collection + (d.SourceFile.Length > 0 ? "\\" + d.SourceFile : ""));
        if (d.CanRepair)
        {
            AddDetail("Repair will", Quarantine.RepairPlan(d));
            AddAction("Repair detection", () => ResolveDetection(d, repair: true), quarantine: true, tip: "Apply the fix, restore the file if one was moved, and close the detection");
        }
        else
        {
            var warn = new Border { Background = new SolidColorBrush(Color.FromRgb(0x3F, 0x1D, 0x24)), BorderBrush = new SolidColorBrush(Color.FromRgb(0xB9, 0x1C, 0x1C)), BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(6), Padding = new Thickness(10, 8, 10, 8), Margin = new Thickness(0, 10, 0, 0),
                Child = new TextBlock { Text = $"{d.Severity} detection: it cannot be repaired or restored. Delete it to finish remediation (the file in quarantine, if any, is destroyed; its hash is kept).", TextWrapping = TextWrapping.Wrap, Foreground = new SolidColorBrush(Color.FromRgb(0xFC, 0xA5, 0xA5)) } };
            DetailPanel.Children.Add(warn);
        }
        AddAction("Delete permanently", () => ResolveDetection(d, repair: false), danger: true);
    }

    void ResolveDetection(Quarantine.QuarantinedDetection d, bool repair)
    {
        if (!repair) { DeleteDetectionsPermanently(new List<Quarantine.QuarantinedDetection> { d }, all: false); return; }
        Contain(() => new Quarantine(_settings.QuarantineRoot).RepairDetection(d.Id, ""), $"Repair this {d.Severity} detection?\n\n{d.Indicator}\n\n{Quarantine.RepairPlan(d)}");
    }

    List<Quarantine.QuarantinedDetection> LoadDetections(IEnumerable<string> ids)
    {
        var q = new Quarantine(_settings.QuarantineRoot);
        var set = ids.ToHashSet();
        return q.ListDetections().Where(d => set.Contains(d.Id)).ToList();
    }

    static string DrivePlanSummary(List<Quarantine.QuarantinedDetection> dets)
    {
        var items = dets.Select(Quarantine.DriveItem).ToList();
        var lines = new List<string>();
        foreach (var g in items.GroupBy(EFD.Shared.DriveRemoval.KindOf))
            lines.Add(g.Key switch
            {
                "BrowserHistory" => $"- Remove {g.Select(EFD.Shared.DriveRemoval.HostOf).Distinct().Count()} onion/tor2web address(es) from " +
                    string.Join(", ", g.Select(i => EFD.Shared.DriveRemoval.BrowserName(i.Path)).Distinct()) + " history",
                "Hosts" => $"- Remove {g.Count()} line(s) from the hosts file and flush the DNS cache (EFD's own block entries stay)",
                "DnsCache" => $"- Flush the DNS cache ({g.Count()} cached name(s))",
                "File" => $"- Delete {g.Count()} file(s) from the drive",
                _ => $"- Close {g.Count()} detection record(s) (nothing on the drive)",
            });
        if (dets.Any(d => d.FileId.Length > 0)) lines.Add("- Destroy the evidence copies held in the EFD quarantine");
        return string.Join("\n", lines);
    }

    // The selected detection, shown large in the details pane so it is clear what will be deleted.
    Border DetectionHighlight(Quarantine.QuarantinedDetection d)
    {
        var (bg, fg) = d.Severity switch
        {
            "Critical" => (Color.FromRgb(0x45, 0x0A, 0x0A), Color.FromRgb(0xF8, 0x71, 0x71)),
            "High" => (Color.FromRgb(0x43, 0x1F, 0x07), Color.FromRgb(0xFB, 0x92, 0x3C)),
            "Medium" => (Color.FromRgb(0x42, 0x37, 0x06), Color.FromRgb(0xFA, 0xCC, 0x15)),
            "Low" => (Color.FromRgb(0x0C, 0x2A, 0x4A), Color.FromRgb(0x60, 0xA5, 0xFA)),
            _ => (Color.FromRgb(0x23, 0x26, 0x2E), Color.FromRgb(0xD1, 0xD5, 0xDB)),
        };
        var sp = new StackPanel();
        sp.Children.Add(new TextBlock { Text = $"SELECTED DETECTION  -  {d.Severity.ToUpperInvariant()}  -  {d.Category}", FontSize = 11, FontWeight = FontWeights.Bold, Foreground = new SolidColorBrush(fg) });
        sp.Children.Add(new TextBlock { Text = d.Indicator, TextWrapping = TextWrapping.Wrap, FontSize = 13.5, FontWeight = FontWeights.SemiBold, Foreground = Brushes.White, Margin = new Thickness(0, 4, 0, 0) });
        if (d.Path.Length > 0) sp.Children.Add(new TextBlock { Text = d.Path, TextWrapping = TextWrapping.Wrap, FontSize = 11.5, Foreground = new SolidColorBrush(Color.FromRgb(0xC4, 0xB5, 0xFD)), Margin = new Thickness(0, 4, 0, 0) });
        return new Border
        {
            Background = new SolidColorBrush(bg), BorderBrush = new SolidColorBrush(fg), BorderThickness = new Thickness(4, 1, 1, 1), CornerRadius = new CornerRadius(6),
            Padding = new Thickness(10, 8, 10, 8), Margin = new Thickness(0, 0, 0, 8), Child = sp,
            Effect = new System.Windows.Media.Effects.DropShadowEffect { Color = fg, BlurRadius = 14, ShadowDepth = 0, Opacity = 0.55 },
        };
    }

    // Delete permanently (one, the selection, or all): removes each detection's artifact from the drive.
    async void DeleteDetectionsPermanently(List<Quarantine.QuarantinedDetection> dets, bool all)
    {
        if (dets.Count == 0) { MessageBox.Show("There are no quarantined detections to delete.", "EFD - delete", MessageBoxButton.OK, MessageBoxImage.Information); return; }
        var items = dets.Select(Quarantine.DriveItem).ToList();
        var browsers = EFD.Shared.DriveRemoval.RunningBrowsers(items);
        string head = all ? $"Delete ALL {dets.Count} quarantined detections permanently from this computer?"
            : dets.Count == 1 ? $"Delete this {dets[0].Severity} detection permanently from this computer?" : $"Delete these {dets.Count} detections permanently from this computer?";
        var shown = dets.Take(8).Select(d => $"  [{d.Severity}] {(d.Indicator.Length > 110 ? d.Indicator[..110] + "..." : d.Indicator)}");
        string q = head + "\n\n" + string.Join("\n", shown) + (dets.Count > 8 ? $"\n  ... and {dets.Count - 8} more" : "") +
            "\n\nThis will:\n" + DrivePlanSummary(dets) +
            (browsers.Count > 0 ? $"\n\n{string.Join(", ", browsers)} is open and will be closed first (unsaved form data in open tabs is lost)." : "") +
            "\n\nNo copy is kept. What was removed is written to the action log and sent to the EFD Admin Console for the incident report.\n\n" +
            (all ? "Do you want to delete all? This cannot be undone." : "Do you want to delete it? This cannot be undone.");
        if (MessageBox.Show(q, all ? "EFD - delete all detections" : "EFD - delete permanently", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        var ids = dets.Select(d => d.Id).ToList();
        HideRowsNow(ids);
        SetBusy(true, $"Deleting {dets.Count} detection(s) from the drive...");
        try
        {
            var r = await Task.Run(() => new Quarantine(_settings.QuarantineRoot).DeleteDetections(ids, "", closeBrowser: true));
            foreach (var m in r.messages) Log("[delete] " + m, false);
            foreach (var f in r.failed) Log("[delete failed] " + f, true);
            SetBusy(false, $"Deleted {r.deleted} of {dets.Count} detection(s) permanently." + (r.failed.Count > 0 ? $" {r.failed.Count} could not be removed (see the log)." : ""));
            if (r.failed.Count > 0)
                MessageBox.Show($"{r.deleted} deleted, {r.failed.Count} not removed. They stay in quarantine:\n\n" + string.Join("\n\n", r.failed.Take(6)),
                    "EFD - delete permanently", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch (Exception ex)
        {
            SetBusy(false, "Delete failed: " + ex.Message);
            MessageBox.Show(ex.Message, "EFD - delete failed", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        if (_page?.Key == "quarantine") ShowQuarantine();
    }

    // Zero delay: the rows leave the grid the moment Yes is clicked; the drive work then runs in the background
    // and the page is rebuilt from the quarantine store when it finishes (failed items come back).
    void HideRowsNow(IEnumerable<string> ids)
    {
        if (_view == null || !_view.Table.Columns.Contains("Id")) return;
        var set = ids.ToHashSet();
        foreach (var r in _view.Table.Rows.Cast<DataRow>().Where(r => r.RowState != DataRowState.Deleted && set.Contains(r["Id"]?.ToString() ?? "")).ToList()) r.Delete();
        Grid.UnselectAll();
        UpdateDeleteButton(0);
        CountText.Text = $"{_view.Count} rows";
    }

    // Toolbar Delete / Delete key / multi-select action on the Quarantine page.
    async void DeleteQuarantineSelection(List<DataRowView> rows, bool all = false)
    {
        var ids = rows.Select(r => Val(r, "Id")).Where(x => x.Length > 0).Distinct().ToList();
        if (ids.Count == 0) return;
        if (_quarantineMode == "Quarantined detections") { DeleteDetectionsPermanently(LoadDetections(ids), all); return; }
        if (_quarantineMode != "Quarantined files") return;
        var names = rows.Take(8).Select(r => "  " + Val(r, "OriginalPath"));
        string q = (all ? $"Delete ALL {ids.Count} quarantined files permanently?" : ids.Count == 1 ? "Delete this quarantined file permanently?" : $"Delete these {ids.Count} quarantined files permanently?") +
            "\n\n" + string.Join("\n", names) + (ids.Count > 8 ? $"\n  ... and {ids.Count - 8} more" : "") +
            "\n\nEach file's SHA-256 is kept in the deleted log. This cannot be undone.\n\nDo you want to delete " + (all ? "all?" : "them?");
        if (MessageBox.Show(q, all ? "EFD - delete all files" : "EFD - delete permanently", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
        { if (all) Grid.UnselectAll(); return; }
        HideRowsNow(ids);
        SetBusy(true, $"Deleting {ids.Count} quarantined file(s)...");
        var msgs = new List<string>(); var errs = new List<string>();
        await Task.Run(() =>
        {
            var qr = new Quarantine(_settings.QuarantineRoot);
            using var batch = qr.Batch();
            foreach (var id in ids)
                try { msgs.Add(qr.DeleteQuarantinedFile(id)); } catch (Exception ex) { errs.Add(ex.Message); }
        });
        foreach (var m in msgs.Take(300)) Log("[delete] " + m, false);
        foreach (var e in errs) Log("[delete failed] " + e, true);
        SetBusy(false, $"Deleted {msgs.Count} of {ids.Count} file(s) permanently." + (errs.Count > 0 ? $" {errs.Count} failed (see the log)." : ""));
        if (_page?.Key == "quarantine") ShowQuarantine();
    }

    static Uri AgentServer()
    {
        try
        {
            var f = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EFD Agent", "agent.json");
            if (!File.Exists(f)) return null;
            var j = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(f));
            return Uri.TryCreate(j?["Server"]?.ToString(), UriKind.Absolute, out var u) ? u : null;
        }
        catch { return null; }
    }

    // Runs an EFD script synchronously and returns its EFD_RESULT message; throws when it failed.
    string RunEfdScript(string script, params string[] args)
    {
        string path = Path.Combine(_scriptsDir, script);
        if (!File.Exists(path)) throw new FileNotFoundException("Missing script: " + path);
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"))
        { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true, WorkingDirectory = _scriptsDir };
        foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path }.Concat(args)) psi.ArgumentList.Add(a);
        foreach (var kv in Env()) psi.Environment[kv.Key] = kv.Value;
        using var pr = Process.Start(psi);
        var errTask = pr.StandardError.ReadToEndAsync();
        string output = pr.StandardOutput.ReadToEnd();
        pr.WaitForExit(600_000);
        string line = output.Split('\n').Select(l => l.Trim()).LastOrDefault(l => l.StartsWith("EFD_RESULT:"));
        System.Text.Json.Nodes.JsonNode res = null;
        try { if (line != null) res = System.Text.Json.Nodes.JsonNode.Parse(line[11..]); } catch { }
        string msg = res?["message"]?.ToString() ?? (output + errTask.Result).Trim();
        bool ok = pr.ExitCode == 0 && (res?["ok"]?.GetValue<bool>() ?? true);
        foreach (var l in output.Split('\n').Select(x => x.TrimEnd()).Where(x => x.Length > 0 && !x.StartsWith("EFD_RESULT:")).TakeLast(15)) Log(l, false);
        if (!ok) throw new Exception(msg);
        return msg;
    }

    string Respond(params string[] args) => RunEfdScript("EFD_Respond.ps1", args.Concat(new[] { "-RequestedBy", Environment.UserDomainName + "\\" + Environment.UserName + " (EFD Dashboard)" }).ToArray());

    // Schedule a scan page as a Windows Scheduled Task (SYSTEM, highest privileges).
    void ShowSchedule(Page p)
    {
        string name = p.Key switch { "malware" => "Malware", "updates" => "Updates", _ => "Feeds" };
        var w = new Window { Title = "EFD - schedule " + p.Title, Owner = this, Width = 470, SizeToContent = SizeToContent.Height, WindowStartupLocation = WindowStartupLocation.CenterOwner, ResizeMode = ResizeMode.NoResize,
            Background = (Brush)FindResource("Panel"), Foreground = (Brush)FindResource("Text") };
        var sp = new StackPanel { Margin = new Thickness(18) };
        TextBlock L(string t) => new TextBlock { Text = t, Foreground = (Brush)FindResource("Muted"), Margin = new Thickness(0, 10, 0, 3), TextWrapping = TextWrapping.Wrap };
        var freqs = new[] { ("Off", "Off"), ("Hourly", "Hourly"), ("Daily", "Daily"), ("Weekly", "Weekly"), ("TwiceMonthly", "Twice a month (1st and 15th)") };
        var freq = new ComboBox { ItemsSource = freqs.Select(f => new ComboBoxItem { Content = f.Item2, Tag = f.Item1 }).ToList(), SelectedIndex = 2 };
        var time = new TextBox { Text = name == "Feeds" ? "01:00" : "02:00", Width = 80, HorizontalAlignment = HorizontalAlignment.Left };
        var day = new ComboBox { ItemsSource = new[] { "MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN" }, SelectedItem = "SUN", Width = 90, HorizontalAlignment = HorizontalAlignment.Left };
        string scanType = p.Options.FirstOrDefault(o => o.Arg == "-ScanType")?.Value ?? "Quick";
        string scanPath = string.Join("|", p.Options.Where(o => o.Arg == "-ScanPath").Select(o => o.Value).Where(v => !string.IsNullOrWhiteSpace(v)));
        sp.Children.Add(new TextBlock { Text = p.Title, FontSize = 16, FontWeight = FontWeights.SemiBold });
        sp.Children.Add(L("Runs as a Windows Scheduled Task (\\EFD\\...) under SYSTEM with highest privileges. Results go to C:\\EFD_Cases\\Scheduled; the EFD Agent uploads them to the Admin Console."));
        sp.Children.Add(L("Frequency")); sp.Children.Add(freq);
        sp.Children.Add(L("Time (24 h, HH:mm; hourly runs start at this time)")); sp.Children.Add(time);
        sp.Children.Add(L("Day (weekly)")); sp.Children.Add(day);
        if (name == "Malware") sp.Children.Add(L($"Saved scan options: Defender {scanType}" + (scanPath.Length > 0 ? $", only {scanPath.Replace("|", ", ")}" : ", default folders") + ". Change them on the Malware Scan page before saving."));
        var row = new WrapPanel { Margin = new Thickness(0, 16, 0, 0), HorizontalAlignment = HorizontalAlignment.Right };
        var save = new Button { Content = "Save schedule", Style = (Style)FindResource("Primary") };
        var off = new Button { Content = "Turn off" };
        var cancel = new Button { Content = "Cancel", Margin = new Thickness(8, 0, 0, 0) };
        row.Children.Add(off); row.Children.Add(save); row.Children.Add(cancel);
        sp.Children.Add(row);
        w.Content = sp;
        cancel.Click += (_, _) => w.Close();
        void Apply(string f)
        {
            try
            {
                if (!Regex.IsMatch(time.Text.Trim(), @"^([01]?\d|2[0-3]):[0-5]\d$")) { MessageBox.Show("Time must be HH:mm, e.g. 02:00", "EFD"); return; }
                var a = new List<string> { "-Action", "Register", "-Name", name, "-Frequency", f, "-Time", time.Text.Trim(), "-Day", (string)day.SelectedItem ?? "SUN" };
                if (name == "Malware") { a.Add("-ScanType"); a.Add(scanType == "Custom" && scanPath.Length == 0 ? "Quick" : scanType); if (scanPath.Length > 0) { a.Add("-ScanPath"); a.Add(scanPath); } }
                string m = RunEfdScript("EFD_Schedule.ps1", a.ToArray());
                Log("[schedule] " + m, false); StatusText.Text = m; w.Close();
            }
            catch (Exception ex) { MessageBox.Show(ex.Message, "EFD - schedule failed", MessageBoxButton.OK, MessageBoxImage.Error); }
        }
        save.Click += (_, _) => Apply(((ComboBoxItem)freq.SelectedItem)?.Tag as string ?? "Off");
        off.Click += (_, _) => Apply("Off");
        w.ShowDialog();
    }

    void AddDetailHint(string text) => StatusText.Text = text;

    // ================================================================ IOCs & rules

    void ShowIocs()
    {
        FileCombo.Visibility = Visibility.Collapsed;
        var panel = new StackPanel();
        var fields = new List<(string label, Func<string> get, Action<string> set, bool folder)>
        {
            ("IOC file (CSV: Type,Value,Description)", () => _settings.IocFile, v => _settings.IocFile = v, false),
            ("Known-bad hash list", () => _settings.HashListFile, v => _settings.HashListFile = v, false),
            ("Tor relay list", () => _settings.TorRelayList, v => _settings.TorRelayList = v, false),
            ("YARA rules folder", () => string.IsNullOrEmpty(_settings.YaraRules) ? Path.Combine(_scriptsDir, "rules") : _settings.YaraRules, v => _settings.YaraRules = v, true),
            ("Tools folder (yara64.exe, autorunsc64.exe, procdump64.exe)", () => string.IsNullOrEmpty(_settings.ToolsPath) ? Path.Combine(_scriptsDir, "Tools") : _settings.ToolsPath, v => _settings.ToolsPath = v, true),
        };
        var wrap = new WrapPanel();
        foreach (var (label, get, set, folder) in fields)
        {
            var sp = new StackPanel { Margin = new Thickness(0, 0, 16, 8) };
            sp.Children.Add(new TextBlock { Text = label, Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 0, 0, 3) });
            var tb = new TextBox { Text = get(), Width = 300 };
            tb.LostFocus += (_, _) => { set(tb.Text.Trim()); _settings.Save(); };
            var browse = new Button { Content = "...", Padding = new Thickness(8, 3, 8, 3), Margin = new Thickness(4, 0, 0, 0) };
            browse.Click += (_, _) => { var v = folder ? PickFolder() : PickFile(); if (v != null) { tb.Text = v; set(v); _settings.Save(); } };
            var dp = new DockPanel();
            DockPanel.SetDock(browse, Dock.Right);
            dp.Children.Add(browse); dp.Children.Add(tb);
            sp.Children.Add(dp);
            wrap.Children.Add(sp);
        }
        panel.Children.Add(wrap);
        PageHost.Content = panel;

        ActionBar.Children.Clear();
        void Btn(string text, Action a) { var b = new Button { Content = text }; b.Click += (_, _) => a(); ActionBar.Children.Add(b); }
        Btn("Show YARA rules", ShowRuleFiles);
        Btn("View IOC file", () => { if (File.Exists(_settings.IocFile)) ShowTable(Csv.Load(_settings.IocFile)); else MessageBox.Show("Set an IOC file first.", "EFD"); });
        Btn("Open sample IOCs", () => OpenFolder(Path.Combine(_scriptsDir, "iocs")));
        Btn("Open rules folder", () => OpenFolder(string.IsNullOrEmpty(_settings.YaraRules) ? Path.Combine(_scriptsDir, "rules") : _settings.YaraRules));
        Btn("Open tools folder", () => OpenFolder(string.IsNullOrEmpty(_settings.ToolsPath) ? Path.Combine(_scriptsDir, "Tools") : _settings.ToolsPath));
        ShowRuleFiles();
    }

    void ShowRuleFiles()
    {
        string dir = string.IsNullOrEmpty(_settings.YaraRules) ? Path.Combine(_scriptsDir, "rules") : _settings.YaraRules;
        var t = new DataTable();
        t.Columns.Add("Name"); t.Columns.Add("Rules"); t.Columns.Add("Modified"); t.Columns.Add("Path");
        if (Directory.Exists(dir))
            foreach (var f in Directory.EnumerateFiles(dir, "*.*", SearchOption.AllDirectories).Where(f => f.EndsWith(".yar") || f.EndsWith(".yara")))
            {
                int n = Regex.Matches(File.ReadAllText(f), @"^\s*(private\s+|global\s+)*rule\s+\w+", RegexOptions.Multiline).Count;
                t.Rows.Add(Path.GetFileName(f), n, File.GetLastWriteTime(f).ToString("yyyy-MM-dd HH:mm"), f);
            }
        ShowTable(t);
    }

    void OpenFolder(string dir)
    {
        Directory.CreateDirectory(dir);
        Process.Start(new ProcessStartInfo("explorer.exe", "\"" + dir + "\"") { UseShellExecute = true });
    }

    // ================================================================ reports

    // Reports open instantly: the last list is shown at once from memory, and the folder walk (verdicts, file
    // counts) runs in the background. Verdicts are cached per collection folder and only re-read when it changed.
    static readonly Dictionary<string, (DateTime stamp, string verdict, int files)> _reportCache = new(StringComparer.OrdinalIgnoreCase);
    DataTable _reportsTable;
    int _reportsGen;

    void ShowReports()
    {
        FileCombo.Visibility = Visibility.Collapsed;
        ActionBar.Children.Clear();
        var refresh = new Button { Content = "Refresh" };
        refresh.Click += (_, _) => { lock (_reportCache) _reportCache.Clear(); ShowReports(); };
        ActionBar.Children.Add(refresh);
        if (_reportsTable != null) ShowReportsTable(_reportsTable);
        else ShowReportsTable(NewReportsTable());
        ClearDetails();
        AddDetailText("Select a collection to see its summary and open its findings.");
        int gen = ++_reportsGen;
        string root = _settings.EvidenceRoot;
        _ = Task.Run(() => BuildReportsTable(root)).ContinueWith(t =>
        {
            if (t.IsFaulted || gen != _reportsGen || _page?.Key != "reports") return;
            _reportsTable = t.Result;
            int sel = Grid.SelectedIndex;
            ShowReportsTable(_reportsTable);
            if (sel >= 0 && sel < Grid.Items.Count) Grid.SelectedIndex = sel;
        }, TaskScheduler.FromCurrentSynchronizationContext());
    }

    static DataTable NewReportsTable()
    {
        var t = new DataTable();
        t.Columns.Add("Case"); t.Columns.Add("Collection"); t.Columns.Add("Time"); t.Columns.Add("Verdict"); t.Columns.Add("Files"); t.Columns.Add("Path");
        return t;
    }

    static DataTable BuildReportsTable(string root)
    {
        var t = NewReportsTable();
        if (!Directory.Exists(root)) return t;
        foreach (var c in new DirectoryInfo(root).GetDirectories().Where(d => !d.Name.StartsWith("_")))
            foreach (var r in c.GetDirectories())
            {
                (DateTime stamp, string verdict, int files) e;
                bool hit;
                lock (_reportCache) hit = _reportCache.TryGetValue(r.FullName, out e) && e.stamp == r.LastWriteTimeUtc;
                if (!hit)
                {
                    e = (r.LastWriteTimeUtc, ReadVerdict(r.FullName) ?? "-", r.GetFiles().Length);
                    lock (_reportCache) _reportCache[r.FullName] = e;
                }
                t.Rows.Add(c.Name, r.Name, r.LastWriteTime.ToString("yyyy-MM-dd HH:mm"), e.verdict, e.files, r.FullName);
            }
        t.DefaultView.Sort = "Time DESC";
        return t.DefaultView.ToTable();
    }

    void ShowReportsTable(DataTable t)
    {
        EmptyState.Visibility = Visibility.Collapsed;
        TextView.Visibility = Visibility.Collapsed;
        Grid.Visibility = Visibility.Visible;
        _view = t.DefaultView;
        Grid.ItemsSource = _view;
        ApplyFilter();
    }

    // ================================================================ settings

    void ShowSettings()
    {
        FileCombo.Visibility = Visibility.Collapsed;
        var sp = new StackPanel { MaxWidth = 720, HorizontalAlignment = HorizontalAlignment.Left };
        TextBox Field(string label, string value, bool browse)
        {
            sp.Children.Add(new TextBlock { Text = label, Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 10, 0, 3) });
            var tb = new TextBox { Text = value, Width = 420, HorizontalAlignment = HorizontalAlignment.Left };
            if (!browse) { sp.Children.Add(tb); return tb; }
            var b = new Button { Content = "...", Padding = new Thickness(8, 3, 8, 3), Margin = new Thickness(4, 0, 0, 0) };
            b.Click += (_, _) => { var v = PickFolder(); if (v != null) tb.Text = v; };
            var row = new StackPanel { Orientation = Orientation.Horizontal };
            row.Children.Add(tb); row.Children.Add(b);
            sp.Children.Add(row);
            return tb;
        }
        var evidence = Field("Evidence folder (cases and quarantine are stored here)", _settings.EvidenceRoot, true);
        sp.Children.Add(new TextBlock { Text = "Default Defender scan for Full investigation", Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 10, 0, 3) });
        var scan = new ComboBox { ItemsSource = new[] { "Quick", "Full", "None" }, SelectedItem = _settings.DefaultScanType == "Custom" ? "Quick" : _settings.DefaultScanType, HorizontalAlignment = HorizontalAlignment.Left };
        sp.Children.Add(scan);
        sp.Children.Add(new TextBlock { Text = "VirusTotal API key (saved for your Windows account only, encrypted with DPAPI; only SHA-256 hashes and URL ids are looked up, files are never uploaded). Leave empty to turn VirusTotal off.", Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 10, 0, 3), TextWrapping = TextWrapping.Wrap });
        var vt = new PasswordBox { Password = _settings.VirusTotalKey, Width = 420, HorizontalAlignment = HorizontalAlignment.Left };
        sp.Children.Add(vt);
        AddWebProtectionSection(sp);
        // ---- AI analyst (vulnerability assessment summary)
        sp.Children.Add(new TextBlock { Text = "AI ANALYST", Foreground = (Brush)FindResource("Accent"), FontWeight = FontWeights.Bold, FontSize = 12, Margin = new Thickness(0, 18, 0, 2) });
        sp.Children.Add(new TextBlock { Text = "Writes the plain-English summary of the Vulnerability Assessment. Ollama or LM Studio keep everything on this computer or network (recommended). The Claude API is optional and only receives redacted findings (computer name, user names, IP and e-mail addresses replaced). The analyst never runs anything.", Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 6, 0, 3), TextWrapping = TextWrapping.Wrap });
        var llmProv = new ComboBox { ItemsSource = new[] { "none", "ollama", "openai-compatible", "claude" }, SelectedItem = _settings.LlmProvider is "ollama" or "openai-compatible" or "claude" ? _settings.LlmProvider : "none", HorizontalAlignment = HorizontalAlignment.Left, MinWidth = 200 };
        sp.Children.Add(llmProv);
        var llmEp = Field("Server address (Ollama: http://127.0.0.1:11434, LM Studio: http://127.0.0.1:1234; not used for Claude)", _settings.LlmEndpoint, false);
        var llmModel = Field("Model (e.g. llama3.1; Claude: claude-opus-5-5)", _settings.LlmModel, false);
        sp.Children.Add(new TextBlock { Text = "API key (Claude or a protected local server; saved for your Windows account only, DPAPI)", Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 10, 0, 3) });
        var llmKey = new PasswordBox { Password = _settings.LlmKey, Width = 420, HorizontalAlignment = HorizontalAlignment.Left };
        sp.Children.Add(llmKey);
        // ---- threat intel, schedules, USB auto-scan
        sp.Children.Add(new TextBlock { Text = "THREAT INTEL, SCHEDULES AND USB", Foreground = (Brush)FindResource("Accent"), FontWeight = FontWeights.Bold, FontSize = 12, Margin = new Thickness(0, 18, 0, 2) });
        sp.Children.Add(new TextBlock { Text = "abuse.ch Auth-Key for URLhaus, ThreatFox and MalwareBazaar (free at auth.abuse.ch; saved for your Windows account only, DPAPI). Without it only Feodo and the Tor exit list are downloaded.", Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 6, 0, 3), TextWrapping = TextWrapping.Wrap });
        var abuse = new PasswordBox { Password = _settings.AbuseChKey, Width = 420, HorizontalAlignment = HorizontalAlignment.Left };
        sp.Children.Add(abuse);
        string policyFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EFD", "policy.json");
        bool usbOn = false;
        try { usbOn = File.Exists(policyFile) && System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(policyFile))?["usbScan"]?.GetValue<bool>() == true; } catch { }
        var usb = new CheckBox { Content = "USB / portable drive auto-scan (the EFD Agent scans each newly attached drive, shows the result in the EFD tray icon and reports it to the console)", IsChecked = usbOn, Margin = new Thickness(0, 10, 0, 0) };
        if (!File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EFD Agent", "agent.json"))) usb.ToolTip = "Needs the EFD Agent installed and enrolled (it runs the scans as SYSTEM).";
        sp.Children.Add(usb);
        string schedText = "Scheduled tasks: none";
        try
        {
            var sf = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EFD", "schedule.json");
            if (File.Exists(sf) && System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(sf)) is System.Text.Json.Nodes.JsonObject so && so.Count > 0)
                schedText = "Scheduled: " + string.Join("; ", so.Select(kv => $"{kv.Key} {kv.Value?["frequency"]} at {kv.Value?["time"]}"));
        }
        catch { }
        sp.Children.Add(new TextBlock { Text = schedText + "  (set them with Schedule... on the Malware Scan, App Updates and Threat Intel Feeds pages)", Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 6, 0, 0), TextWrapping = TextWrapping.Wrap });
        sp.Children.Add(new TextBlock { Text = $"Scripts: {_scriptsDir}", Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 14, 0, 0), TextWrapping = TextWrapping.Wrap });

        // ---- updates
        sp.Children.Add(new TextBlock { Text = "UPDATES", Foreground = (Brush)FindResource("Accent"), FontWeight = FontWeights.Bold, FontSize = 12, Margin = new Thickness(0, 18, 0, 2) });
        var sig = EFD.Shared.SignaturePack.Installed(_scriptsDir);
        sp.Children.Add(new TextBlock
        {
            TextWrapping = TextWrapping.Wrap, FontSize = 12.5, Margin = new Thickness(0, 2, 0, 0),
            Text = $"EFD {typeof(MainWindow).Assembly.GetName().Version?.ToString(3)}.  Signature pack: {(sig == null ? "none installed (built-in rules only)" : sig.ToString() + ", installed " + sig.InstalledUtc.Split('T')[0])}." +
                   (AgentManaged ? "\nThis computer runs the EFD Agent: signature packs and agent updates published in the EFD Admin Console arrive automatically." : ""),
        });
        var feed = Field("Update feed (GitHub latest-release API or an efd-update.json URL)", _settings.UpdateFeed, false);
        var upd = new WrapPanel { Margin = new Thickness(0, 8, 0, 0) };
        void UBtn(string text, Func<Task> a, string tip) { var b = new Button { Content = text, ToolTip = tip }; b.Click += async (_, _) => { b.IsEnabled = false; try { await a(); } finally { b.IsEnabled = true; } }; upd.Children.Add(b); }
        UBtn("Check for updates", async () => { _settings.UpdateFeed = feed.Text.Trim(); _settings.Save(); await CheckForUpdates(); }, "Compare this version with the latest release and offer the signature pack");
        UBtn("Import signature pack...", () => { ImportSignatures(); return Task.CompletedTask; }, "Install an EFD_Signatures_*.zip (YARA rules, IOCs, known-bad hashes) from a file");
        UBtn("Update Defender signatures", UpdateDefender, "Run Update-MpSignature now");
        sp.Children.Add(upd);
        PageHost.Content = new ScrollViewer { Content = sp, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, MaxHeight = 520 };

        ActionBar.Children.Clear();
        var save = new Button { Content = "Save settings", Style = (Style)FindResource("Primary") };
        save.Click += (_, _) =>
        {
            _settings.EvidenceRoot = evidence.Text.Trim();
            _settings.DefaultScanType = (string)scan.SelectedItem ?? "Quick";
            _settings.VirusTotalKey = vt.Password.Trim();
            _settings.AbuseChKey = abuse.Password.Trim();
            _settings.LlmProvider = (string)llmProv.SelectedItem ?? "none";
            string lep = llmEp.Text.Trim();
            if (lep.Length > 0 && !(Uri.TryCreate(lep, UriKind.Absolute, out var lu) && (lu.Scheme == "http" || lu.Scheme == "https"))) { MessageBox.Show("The AI server address must be an http(s) URL.", "EFD"); return; }
            _settings.LlmEndpoint = lep;
            _settings.LlmModel = llmModel.Text.Trim();
            _settings.LlmKey = llmKey.Password.Trim();
            if ((usb.IsChecked == true) != usbOn)
            {
                try { var m = RunEfdScript("EFD_Schedule.ps1", "-Action", "SetPolicy", "-UsbScan", usb.IsChecked == true ? "On" : "Off"); Log("[policy] " + m, false); usbOn = usb.IsChecked == true; }
                catch (Exception ex) { MessageBox.Show("USB auto-scan setting not saved: " + ex.Message, "EFD"); }
            }
            var f = feed.Text.Trim();
            if (f.Length > 0 && !f.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) { MessageBox.Show("The update feed must start with https://", "EFD"); return; }
            _settings.UpdateFeed = f.Length > 0 ? f : new Settings().UpdateFeed;
            _settings.Save();
            RefreshEvidenceText();
            StatusText.Text = "Settings saved.";
        };
        ActionBar.Children.Add(save);
        ShowTable(null);
        ClearDetails();
        AddDetailText("EFD - Endpoint Forensics & Detection\nDarkweb forensics, malware scanning and incident response for Windows endpoints.\n\nAll checks are read-only except a Defender scan and the containment actions on the Quarantine page, which always ask first.");
    }

    void RefreshEvidenceText() => EvidenceText.Text = _settings.EvidenceRoot;

    // ================================================================ pickers

    string PickFile()
    {
        var d = new OpenFileDialog { Filter = "All files|*.*|CSV|*.csv|Text|*.txt" };
        return d.ShowDialog(this) == true ? d.FileName : null;
    }

    string PickFolder()
    {
        var d = new OpenFolderDialog();
        return d.ShowDialog(this) == true ? d.FolderName : null;
    }

    protected override void OnClosing(System.ComponentModel.CancelEventArgs e)
    {
        if (_runner.IsRunning && MessageBox.Show("A run is still in progress. Stop it and exit?", "EFD", MessageBoxButton.YesNo) != MessageBoxResult.Yes)
        {
            e.Cancel = true;
            return;
        }
        _runner.Cancel();
        base.OnClosing(e);
    }
}

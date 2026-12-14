using System.IO;
using System.Text.Json.Nodes;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using Rectangle = System.Windows.Shapes.Rectangle;
using Path = System.IO.Path;

namespace EFD.Dashboard;

/// <summary>
/// Look and feel: dark gray-purple glow around the center area, the DETAILS pane and the CONSOLE pane when the
/// mouse is over them (and a short pulse of the center when a feature is opened), and dark gray-purple lines with
/// a light that keeps flowing along them (header line and the pane splitters).
/// Also the live alert banner for real-time detections (ransomware, YARA, blocked items) from the EFD Agent.
/// </summary>
public partial class MainWindow
{
    Border _centerGlow, _detailsGlow, _consoleGlow, _liveAlert;
    TextBlock _liveAlertText;

    void InitGlow(FrameworkElement root)
    {
        T F<T>(string n) where T : class => root.FindName(n) as T;
        _centerGlow = F<Border>("CenterGlow"); _detailsGlow = F<Border>("DetailsGlow"); _consoleGlow = F<Border>("ConsoleGlow");
        _liveAlert = F<Border>("LiveAlert"); _liveAlertText = F<TextBlock>("LiveAlertText");
        Hover(F<FrameworkElement>("CenterArea"), _centerGlow);
        Hover(F<FrameworkElement>("DetailsArea"), _detailsGlow);
        Hover(F<FrameworkElement>("ConsoleArea"), _consoleGlow);

        // Flowing lines: one horizontal and one vertical brush, each moved by a single endless animation.
        if (F<Rectangle>("HeaderLine") is Rectangle hl) hl.Fill = FlowBrush(horizontal: true, seconds: 3.2);
        var h = FlowBrush(horizontal: true, seconds: 4.5);
        var v = FlowBrush(horizontal: false, seconds: 4.5);
        if (F<GridSplitter>("HSplit") is GridSplitter hs) hs.Background = h;
        if (F<GridSplitter>("VSplit") is GridSplitter vs) vs.Background = v;
        if (F<Border>("NavBorder") is Border nb) nb.BorderBrush = FlowBrush(horizontal: false, seconds: 4.5);   // left menu edge
        if (_liveAlert != null) _liveAlert.MouseLeftButtonUp += (_, _) => { _liveAlert.Visibility = Visibility.Collapsed; ShowLiveEvents(); };
        StartLiveAlerts();
    }

    static void Fade(UIElement e, double to, double ms)
    {
        if (e == null) return;
        e.BeginAnimation(OpacityProperty, new DoubleAnimation(to, TimeSpan.FromMilliseconds(ms)) { EasingFunction = new QuadraticEase() });
    }

    void Hover(FrameworkElement area, Border glow)
    {
        if (area == null || glow == null) return;
        area.MouseEnter += (_, _) => Fade(glow, 1, 180);
        area.MouseLeave += (_, _) => Fade(glow, 0, 450);
    }

    /// <summary>Short glow of the center area when a feature is opened from the left menu.</summary>
    void PulseCenter()
    {
        if (_centerGlow == null) return;
        bool over = _centerGlow.Parent is Panel && Mouse.DirectlyOver is DependencyObject d && IsInside(d, "CenterArea");
        var a = new DoubleAnimationUsingKeyFrames();
        a.KeyFrames.Add(new EasingDoubleKeyFrame(1, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(160))));
        a.KeyFrames.Add(new EasingDoubleKeyFrame(1, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(700))));
        a.KeyFrames.Add(new EasingDoubleKeyFrame(over ? 1 : 0, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(1400))));
        _centerGlow.BeginAnimation(OpacityProperty, a);
    }

    static bool IsInside(DependencyObject d, string name)
    {
        for (var x = d; x != null; x = x is Visual || x is System.Windows.Media.Media3D.Visual3D ? VisualTreeHelper.GetParent(x) : LogicalTreeHelper.GetParent(x))
            if (x is FrameworkElement fe && fe.Name == name) return true;
        return false;
    }

    /// <summary>Dark gray-purple line with a soft light that keeps running along it.</summary>
    static LinearGradientBrush FlowBrush(bool horizontal, double seconds)
    {
        var b = new LinearGradientBrush
        {
            StartPoint = new Point(0, 0), EndPoint = horizontal ? new Point(1, 0) : new Point(0, 1),
            SpreadMethod = GradientSpreadMethod.Repeat, MappingMode = BrushMappingMode.RelativeToBoundingBox,
        };
        b.GradientStops.Add(new GradientStop(Color.FromRgb(0x2A, 0x24, 0x38), 0));
        b.GradientStops.Add(new GradientStop(Color.FromRgb(0x3B, 0x34, 0x50), 0.30));
        b.GradientStops.Add(new GradientStop(Color.FromRgb(0x8B, 0x7B, 0xD8), 0.46));
        b.GradientStops.Add(new GradientStop(Color.FromRgb(0xC4, 0xB5, 0xFD), 0.50));
        b.GradientStops.Add(new GradientStop(Color.FromRgb(0x8B, 0x7B, 0xD8), 0.54));
        b.GradientStops.Add(new GradientStop(Color.FromRgb(0x3B, 0x34, 0x50), 0.70));
        b.GradientStops.Add(new GradientStop(Color.FromRgb(0x2A, 0x24, 0x38), 1));
        var t = new TranslateTransform();
        b.RelativeTransform = t;
        var anim = new DoubleAnimation(-1, 1, TimeSpan.FromSeconds(seconds)) { RepeatBehavior = RepeatBehavior.Forever };
        t.BeginAnimation(horizontal ? TranslateTransform.XProperty : TranslateTransform.YProperty, anim);
        return b;
    }

    // ------------------------------------------------------------ live alerts from the EFD Agent
    // The agent appends every real-time detection (ransomware behaviour, YARA match on a new file, blocked website,
    // VPN client, download or program) to C:\ProgramData\EFD\webguard\events.csv within a second. The Dashboard
    // watches that file and shows new Critical / High items at once: banner, CONSOLE line and the live list.

    FileSystemWatcher _liveWatch;
    long _liveOffset;
    readonly List<string[]> _liveEvents = new();
    static string LiveFile => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EFD", "webguard", "events.csv");

    void StartLiveAlerts()
    {
        try
        {
            string dir = Path.GetDirectoryName(LiveFile)!;
            if (File.Exists(LiveFile)) { _liveOffset = new FileInfo(LiveFile).Length; LoadRecentLive(); }
            if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
            _liveWatch = new FileSystemWatcher(dir, "events.csv") { NotifyFilter = NotifyFilters.Size | NotifyFilters.LastWrite | NotifyFilters.FileName };
            FileSystemEventHandler h = (_, _) => Dispatcher.BeginInvoke(ReadNewLive);
            _liveWatch.Changed += h; _liveWatch.Created += h;
            _liveWatch.EnableRaisingEvents = true;
        }
        catch { }
    }

    void LoadRecentLive()
    {
        try
        {
            foreach (var l in File.ReadLines(LiveFile).Skip(1).TakeLast(300))
                if (ParseCsvLine(l) is string[] f && f.Length >= 7) _liveEvents.Add(f);
        }
        catch { }
    }

    void ReadNewLive()
    {
        try
        {
            if (!File.Exists(LiveFile)) return;
            using var fs = new FileStream(LiveFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length < _liveOffset) _liveOffset = 0;
            fs.Seek(_liveOffset, SeekOrigin.Begin);
            using var r = new StreamReader(fs);
            string text = r.ReadToEnd();
            _liveOffset = fs.Length;
            foreach (var line in text.Split('\n').Select(x => x.TrimEnd('\r')).Where(x => x.Length > 0 && !x.StartsWith("TimeUtc")))
            {
                var f = ParseCsvLine(line);
                if (f == null || f.Length < 7) continue;
                _liveEvents.Add(f);
                if (_liveEvents.Count > 500) _liveEvents.RemoveAt(0);
                string sev = f[2], kind = f[1];
                bool urgent = sev is "Critical" or "High" || kind is "ransomware" or "yara";
                Log($"[LIVE {sev.ToUpperInvariant()}] {f[4]}: {f[3]}" + (f[5].Length > 0 ? $" ({f[5]})" : ""), urgent);
                if (urgent) ShowLiveAlert(f);
            }
        }
        catch { }
    }

    void ShowLiveAlert(string[] f)
    {
        if (_liveAlert == null) return;
        string what = f[1] switch { "ransomware" => "RANSOMWARE BEHAVIOUR", "yara" => "YARA MATCH", "vpn" => "VPN BLOCKED", "app" => "UNSAFE PROGRAM", "download" => "UNSAFE DOWNLOAD", "connection" => "UNSAFE CONNECTION", _ => "UNSAFE WEBSITE" };
        _liveAlertText.Text = $"\u26A0  LIVE {f[2].ToUpperInvariant()} - {what}:  {f[4]}\n{f[3]}   (click to see live detections; sent to the EFD Admin Console)";
        _liveAlert.Visibility = Visibility.Visible;
        _liveAlert.BeginAnimation(OpacityProperty, new DoubleAnimation(0.35, 1, TimeSpan.FromMilliseconds(420)) { AutoReverse = true, RepeatBehavior = new RepeatBehavior(3) });
        StatusText.Text = "Live detection: " + f[4];
    }

    /// <summary>Real-time detections from the EFD Agent, newest first, in the center list.</summary>
    void ShowLiveEvents()
    {
        var t = new System.Data.DataTable();
        foreach (var c in new[] { "TimeUtc", "Kind", "Severity", "Indicator", "Verdict", "Process", "Detail" }) t.Columns.Add(c);
        foreach (var f in Enumerable.Reverse(_liveEvents)) t.Rows.Add(f[0], f[1], f[2], f[3], f[4], f[5], f[6]);
        PageTitle.Text = "Live detections";
        PageDesc.Text = "Real-time detections from the EFD Agent on this computer: ransomware behaviour, YARA matches on new files, blocked websites, VPN clients, downloads and programs. Each one reached the EFD Admin Console within about a second.";
        PageHost.Content = null; ActionBar.Children.Clear();
        ShowTable(t);
    }

    static string[] ParseCsvLine(string line)
    {
        var res = new List<string>(); var sb = new System.Text.StringBuilder(); bool q = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (q) { if (c == '"') { if (i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; } else q = false; } else sb.Append(c); }
            else if (c == '"') q = true;
            else if (c == ',') { res.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(c);
        }
        res.Add(sb.ToString());
        return res.ToArray();
    }
}

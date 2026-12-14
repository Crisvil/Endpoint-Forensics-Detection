using System.IO;
using System.Text.Json.Nodes;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace EFD.Dashboard;

/// <summary>
/// Settings > Web &amp; app protection: a clear ON / OFF switch (asks before it changes) and the blocking options.
/// The EFD Agent (running as SYSTEM) reads C:\ProgramData\EFD\webguard.json within 2 seconds and applies it;
/// the same file is written when an Admin changes it from the EFD Admin Console.
/// </summary>
public partial class MainWindow
{
    static string WebGuardDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EFD");
    static string WebGuardFile => Path.Combine(WebGuardDir, "webguard.json");

    static JsonObject ReadWebGuard()
    {
        try { if (File.Exists(WebGuardFile) && JsonNode.Parse(File.ReadAllText(WebGuardFile)) is JsonObject o) return o; } catch { }
        return new JsonObject();
    }
    static bool WgBool(JsonObject o, string k, bool d) { try { return o[k] is JsonNode n ? n.GetValue<bool>() : d; } catch { return d; } }

    void AddWebProtectionSection(StackPanel sp)
    {
        var o = ReadWebGuard();
        bool on = WgBool(o, "enabled", true);
        bool agent = File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EFD Agent", "agent.json"));
        sp.Children.Add(new TextBlock { Text = "WEB & APP PROTECTION", Foreground = (Brush)FindResource("Accent"), FontWeight = FontWeights.Bold, FontSize = 12, Margin = new Thickness(0, 18, 0, 2) });
        sp.Children.Add(new TextBlock
        {
            TextWrapping = TextWrapping.Wrap, FontSize = 11.5, Foreground = (Brush)FindResource("Muted"), Margin = new Thickness(0, 2, 0, 6),
            Text = "Checks every website, connection, program and download on this computer and blocks unsafe ones: malicious websites and command-and-control addresses, adult websites, malicious (or risky) downloads and known malware. " +
                   "Blocks are reported to the EFD Admin Console within seconds." + (agent ? "" : "\nNeeds the EFD Agent installed and enrolled: it does the checking and blocking as SYSTEM."),
        });

        var toggle = new Button
        {
            Content = on ? "Web & app protection is ON   (click to turn OFF)" : "Web & app protection is OFF   (click to turn ON)",
            Style = (Style)FindResource(on ? "Primary" : "Danger"), HorizontalAlignment = HorizontalAlignment.Left, Padding = new Thickness(14, 6, 14, 6),
        };
        sp.Children.Add(toggle);

        var opts = new StackPanel { Margin = new Thickness(0, 8, 0, 0), IsEnabled = on };
        CheckBox Cb(string text, string key, bool def) { var c = new CheckBox { Content = text, IsChecked = WgBool(o, key, def), Margin = new Thickness(0, 3, 0, 0) }; opts.Children.Add(c); return c; }
        var mal = Cb("Block malicious websites and command-and-control addresses", "blockMalicious", true);
        var adult = Cb("Block adult (pornographic) websites", "blockAdult", true);
        var kill = Cb("Stop known malware when it starts and quarantine it", "killMalware", true);
        var anon = Cb("Stop Tor and I2P programs (anonymizers)", "blockAnonymizers", false);
        opts.Children.Add(new TextBlock { Text = "Downloads", Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 8, 0, 3) });
        var dlMap = new[] { ("off", "Do not block downloads (report only)"), ("malicious", "Block known-malicious downloads (recommended)"), ("risky", "Block known-malicious and risky downloads (unsigned programs and scripts)") };
        string cur = o["downloads"]?.ToString() ?? "malicious";
        var dl = new ComboBox { ItemsSource = dlMap.Select(x => x.Item2).ToList(), SelectedIndex = Math.Max(0, Array.FindIndex(dlMap, x => x.Item1 == cur)), HorizontalAlignment = HorizontalAlignment.Left };
        opts.Children.Add(dl);

        // ---- VPN clients (commercial and open source)
        bool vpnManaged = WgBool(o, "vpnManaged", false);
        var vendors = o["vpnVendors"] is JsonArray va ? EFD.Shared.VpnVendor.FromJson(va) : EFD.Shared.VpnVendor.Defaults.ToList();
        var vpn = Cb("Block VPN clients: commercial (NordVPN, ExpressVPN, Proton VPN ...) and open source (OpenVPN, WireGuard, SoftEther ...). " +
                     "Their programs are stopped, their services disabled, their installers quarantined even when downloaded again, and their websites blocked.", "blockVpn", false);
        vpn.Margin = new Thickness(0, 10, 0, 0);
        if (vpn.Content is string vt) vpn.Content = new TextBlock { Text = vt, TextWrapping = TextWrapping.Wrap, MaxWidth = 640 };
        var vpnRow = new WrapPanel { Margin = new Thickness(22, 4, 0, 0) };
        var vpnCount = new TextBlock { Text = $"{vendors.Count} VPN products on the list", Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 6) };
        var editVpn = new Button { Content = "Edit VPN list..." };
        editVpn.Click += (_, _) => { var r = EditVpnList(vendors); if (r != null) { vendors = r; vpnCount.Text = $"{vendors.Count} VPN products on the list"; } };
        vpnRow.Children.Add(vpnCount); vpnRow.Children.Add(editVpn);
        opts.Children.Add(vpnRow);
        if (vpnManaged)
        {
            vpn.IsEnabled = false; editVpn.IsEnabled = false;
            opts.Children.Add(new TextBlock { Text = "VPN blocking and the block notice are managed by your IT administrator in the EFD Admin Console (Settings).", Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(22, 2, 0, 0), TextWrapping = TextWrapping.Wrap });
        }

        // ---- block notice text (shown with the EFD logo when something is blocked)
        opts.Children.Add(new TextBlock { Text = "Block notice message (shown to the user with the EFD logo, what was blocked, the time and an incident ID)", Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 10, 0, 3), TextWrapping = TextWrapping.Wrap });
        var msg = new TextBox { Text = o["blockMessage"]?.ToString() is string bm && bm.Trim().Length > 0 ? bm : EFD.Shared.VpnVendor.DefaultBlockMessage, TextWrapping = TextWrapping.Wrap, AcceptsReturn = false, Width = 560, HorizontalAlignment = HorizontalAlignment.Left, IsEnabled = !vpnManaged };
        opts.Children.Add(msg);
        var apply = new Button { Content = "Apply protection settings", Margin = new Thickness(0, 8, 0, 0), HorizontalAlignment = HorizontalAlignment.Left };
        opts.Children.Add(apply);
        sp.Children.Add(opts);

        // status written by the agent
        string status = "";
        try
        {
            string st = Path.Combine(WebGuardDir, "webguard", "blocking_state.json");
            if (File.Exists(st) && JsonNode.Parse(File.ReadAllText(st)) is JsonObject s)
                status = $"Agent status: {s["websitesBlocked"]} websites and {s["ipsBlocked"]} addresses on the block list" + ((s["error"]?.ToString() ?? "").Length > 0 ? " - " + s["error"] : "") + ".";
        }
        catch { }
        if ((o["setBy"]?.ToString() ?? "").Length > 0) status += (status.Length > 0 ? "  " : "") + $"Last changed by {o["setBy"]} ({o["setUtc"]?.ToString()?.Split('T')[0]}).";
        if (status.Length > 0) sp.Children.Add(new TextBlock { Text = status, TextWrapping = TextWrapping.Wrap, FontSize = 11.5, Foreground = (Brush)FindResource("Muted"), Margin = new Thickness(0, 6, 0, 0) });

        // latest events
        try
        {
            string ev = Path.Combine(WebGuardDir, "webguard", "events.csv");
            if (File.Exists(ev))
            {
                var lines = File.ReadLines(ev).Skip(1).Reverse().Take(8).ToList();
                if (lines.Count > 0)
                {
                    sp.Children.Add(new TextBlock { Text = "Latest blocked or flagged items", FontSize = 11.5, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 8, 0, 2) });
                    foreach (var l in lines)
                    {
                        var f = l.Split("\",\"").Select(x => x.Trim('"')).ToArray();
                        if (f.Length < 5) continue;
                        sp.Children.Add(new TextBlock { Text = $"{f[0].Replace('T', ' ').Split('.')[0]}  {f[2]}  {f[4]}  {f[3]}", TextWrapping = TextWrapping.Wrap, FontSize = 11.5, Foreground = f[4].StartsWith("Blocked") ? (Brush)FindResource("Accent") : (Brush)FindResource("Muted") });
                    }
                }
            }
        }
        catch { }

        void Save(bool enabled)
        {
            var j = new JsonObject
            {
                ["enabled"] = enabled, ["blockMalicious"] = mal.IsChecked == true, ["blockAdult"] = adult.IsChecked == true, ["killMalware"] = kill.IsChecked == true,
                ["blockAnonymizers"] = anon.IsChecked == true, ["downloads"] = dlMap[Math.Max(0, dl.SelectedIndex)].Item1,
                ["setBy"] = Environment.UserDomainName + "\\" + Environment.UserName + " (EFD Dashboard)", ["setUtc"] = DateTime.UtcNow.ToString("o"),
                ["blockVpn"] = vpn.IsChecked == true, ["vpnManaged"] = vpnManaged, ["vpnVendors"] = EFD.Shared.VpnVendor.ToJson(vendors),
                ["blockMessage"] = msg.Text.Trim().Length > 0 ? msg.Text.Trim() : EFD.Shared.VpnVendor.DefaultBlockMessage,
            };
            Directory.CreateDirectory(WebGuardDir);
            File.WriteAllText(WebGuardFile, j.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
            Log($"[web protection] {(enabled ? "ON" : "OFF")} - blocking: malicious {j["blockMalicious"]}, adult {j["blockAdult"]}, downloads {j["downloads"]}, stop malware {j["killMalware"]}, anonymizers {j["blockAnonymizers"]}, VPN clients {j["blockVpn"]}", false);
        }
        toggle.Click += (_, _) =>
        {
            string q = on
                ? "Turn OFF Web & app protection?\n\nEFD stops checking websites, connections, programs and downloads on this computer, and removes its website and firewall blocks. The EFD Admin Console will show it as OFF."
                : "Turn ON Web & app protection?\n\nEFD checks websites, connections, programs and downloads and blocks what is selected below. Blocks are reported to the EFD Admin Console.";
            if (MessageBox.Show(q, "EFD - Web & app protection", MessageBoxButton.YesNo, on ? MessageBoxImage.Warning : MessageBoxImage.Question) != MessageBoxResult.Yes) return;
            try { Save(!on); StatusText.Text = "Web & app protection turned " + (on ? "OFF" : "ON") + ". The EFD Agent applies it within 2 seconds."; ShowSettings(); }
            catch (Exception ex) { MessageBox.Show("Could not save: " + ex.Message, "EFD"); }
        };
        apply.Click += (_, _) =>
        {
            if (MessageBox.Show("Apply these Web & app protection settings now?", "EFD - Web & app protection", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
            try { Save(true); StatusText.Text = "Web & app protection settings applied. The EFD Agent applies them within 2 seconds."; ShowSettings(); }
            catch (Exception ex) { MessageBox.Show("Could not save: " + ex.Message, "EFD"); }
        };
    }

    /// <summary>Editor for the VPN product list: one product per line, "Name | programs | websites".</summary>
    List<EFD.Shared.VpnVendor> EditVpnList(List<EFD.Shared.VpnVendor> current)
    {
        var w = new Window
        {
            Title = "EFD - VPN products to block", Owner = this, Width = 900, Height = 620, WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = (Brush)FindResource("Bg"), Foreground = (Brush)FindResource("Text"),
        };
        var dock = new DockPanel { Margin = new Thickness(16) };
        var head = new TextBlock
        {
            TextWrapping = TextWrapping.Wrap, Foreground = (Brush)FindResource("Muted"), Margin = new Thickness(0, 0, 0, 8),
            Text = "One VPN product per line:   Name | program names (* wildcards) | websites\n" +
                   "Example:   NordVPN | nordvpn*.exe, nordsec*.exe | nordvpn.com, nordcdn.com\n" +
                   "Lines starting with # are ignored. Leave your company's own VPN (Cisco Secure Client, GlobalProtect, FortiClient ...) off this list.",
        };
        DockPanel.SetDock(head, Dock.Top); dock.Children.Add(head);
        var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 10, 0, 0) };
        DockPanel.SetDock(row, Dock.Bottom); dock.Children.Add(row);
        var box = new TextBox { Text = EFD.Shared.VpnVendor.ToText(current), AcceptsReturn = true, FontFamily = new FontFamily("Consolas"), FontSize = 12.5, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, TextWrapping = TextWrapping.NoWrap };
        dock.Children.Add(box);
        List<EFD.Shared.VpnVendor> result = null;
        var reset = new Button { Content = "Reset to EFD defaults" };
        reset.Click += (_, _) => box.Text = EFD.Shared.VpnVendor.ToText(EFD.Shared.VpnVendor.Defaults);
        var cancel = new Button { Content = "Cancel", IsCancel = true };
        var ok = new Button { Content = "Use this list", Style = (Style)FindResource("Primary") };
        ok.Click += (_, _) =>
        {
            var l = EFD.Shared.VpnVendor.FromText(box.Text);
            if (l.Count == 0) { MessageBox.Show(w, "The list is empty. Add at least one product, or turn VPN blocking off.", "EFD"); return; }
            result = l; w.Close();
        };
        row.Children.Add(reset); row.Children.Add(cancel); row.Children.Add(ok);
        w.Content = dock;
        w.ShowDialog();
        return result;
    }
}

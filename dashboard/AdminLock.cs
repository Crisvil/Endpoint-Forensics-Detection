using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace EFD.Dashboard;

/// <summary>
/// Administrator password for the EFD Dashboard. When set, the Dashboard asks for it when it opens, when
/// "Lock now" is used, and after the idle time, so the person using the endpoint cannot open EFD.
/// The password is stored only as a PBKDF2-SHA256 hash in C:\ProgramData\EFD\dashboard_lock.json
/// (readable and writable by SYSTEM and Administrators only). It can be set here or by an Admin in the
/// EFD Admin Console ("managed": the EFD Agent puts it back if the file is removed, and it can only be changed from the console).
/// </summary>
public static class AdminLock
{
    public static string LockFile => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EFD", "dashboard_lock.json");
    const int Iter = 200_000;

    public sealed class State { public string Hash; public bool Managed; public int IdleMinutes = 15; public string SetBy = "", SetUtc = ""; }

    public static State Load()
    {
        try
        {
            if (!File.Exists(LockFile)) return null;
            var j = JsonNode.Parse(File.ReadAllText(LockFile));
            string h = j?["hash"]?.ToString();
            if (string.IsNullOrEmpty(h)) return null;
            return new State { Hash = h, Managed = j["managed"]?.GetValue<bool>() ?? false, IdleMinutes = j["idleMinutes"]?.GetValue<int>() ?? 15, SetBy = j["setBy"]?.ToString() ?? "", SetUtc = j["setUtc"]?.ToString() ?? "" };
        }
        catch { return null; }
    }

    public static string Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var h = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iter, HashAlgorithmName.SHA256, 32);
        return $"pbkdf2-sha256${Iter}${Convert.ToBase64String(salt)}${Convert.ToBase64String(h)}";
    }

    public static bool Verify(string password, string stored)
    {
        try
        {
            var p = stored.Split('$');
            var salt = Convert.FromBase64String(p[2]); var expected = Convert.FromBase64String(p[3]);
            var actual = Rfc2898DeriveBytes.Pbkdf2(password ?? "", salt, int.Parse(p[1]), HashAlgorithmName.SHA256, expected.Length);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch { return false; }
    }

    public static void Save(string hash, int idleMinutes)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(LockFile)!);
        var j = new JsonObject { ["hash"] = hash, ["managed"] = false, ["idleMinutes"] = idleMinutes, ["setBy"] = Environment.UserDomainName + "\\" + Environment.UserName + " (EFD Dashboard)", ["setUtc"] = DateTime.UtcNow.ToString("o") };
        File.WriteAllText(LockFile, j.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        Protect();
    }

    public static void Remove() { if (File.Exists(LockFile)) File.Delete(LockFile); }

    /// <summary>Password prompt without the Dashboard window (used for the tray icon's Exit). True when correct.</summary>
    public static bool PromptStandalone(string title, string text, string hash)
    {
        var res = Application.Current.Resources;
        var w = new Window
        {
            Title = "EFD - " + title, Width = 430, SizeToContent = SizeToContent.Height, ResizeMode = ResizeMode.NoResize, Topmost = true,
            WindowStartupLocation = WindowStartupLocation.CenterScreen, Background = (Brush)res["Bg"], Foreground = (Brush)res["Text"],
        };
        var sp = new StackPanel { Margin = new Thickness(20) };
        sp.Children.Add(new TextBlock { Text = "\U0001F512  " + title, FontSize = 16, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 8) });
        sp.Children.Add(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, Foreground = (Brush)res["Muted"], Margin = new Thickness(0, 0, 0, 10) });
        var pb = new PasswordBox { Padding = new Thickness(8, 6, 8, 6) };
        sp.Children.Add(pb);
        var err = new TextBlock { Foreground = new SolidColorBrush(Color.FromRgb(0xF8, 0x71, 0x71)), Margin = new Thickness(0, 6, 0, 0) };
        sp.Children.Add(err);
        var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0) };
        var cancel = new Button { Content = "Cancel", IsCancel = true };
        var ok = new Button { Content = "OK", IsDefault = true, Style = (Style)res["Primary"] };
        bool result = false; int tries = 0;
        ok.Click += async (_, _) =>
        {
            ok.IsEnabled = false;
            string pw = pb.Password;
            bool good = await Task.Run(() => Verify(pw, hash));
            ok.IsEnabled = true;
            if (good) { result = true; w.Close(); return; }
            pb.Clear();
            if (++tries >= 5) { err.Text = "Too many wrong passwords. Wait 30 seconds."; ok.IsEnabled = false; await Task.Delay(30000); tries = 0; ok.IsEnabled = true; err.Text = ""; }
            else err.Text = "Wrong password.";
        };
        row.Children.Add(cancel); row.Children.Add(ok);
        sp.Children.Add(row);
        w.Content = sp;
        w.Loaded += (_, _) => pb.Focus();
        w.ShowDialog();
        return result;
    }

    // SYSTEM and Administrators only: a standard user cannot read the hash or replace the file.
    static void Protect()
    {
        try
        {
            var psi = new ProcessStartInfo("icacls.exe") { UseShellExecute = false, CreateNoWindow = true };
            foreach (var a in new[] { LockFile, "/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F" }) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi); p?.WaitForExit(10000);
        }
        catch { }
    }
}

public partial class MainWindow
{
    DateTime _lastInput = DateTime.UtcNow;
    bool _locked;
    DispatcherTimer _idleTimer;

    /// <summary>Called once the window is shown: asks for the password when one is set, and starts the idle lock.</summary>
    void InitAdminLock()
    {
        InputManager.Current.PreProcessInput += (_, e) => { if (e.StagingItem.Input is MouseEventArgs or KeyboardEventArgs) _lastInput = DateTime.UtcNow; };
        _idleTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(20) };
        _idleTimer.Tick += (_, _) =>
        {
            var st = AdminLock.Load();
            if (st != null && !_locked && st.IdleMinutes > 0 && DateTime.UtcNow - _lastInput > TimeSpan.FromMinutes(st.IdleMinutes)) LockNow("Locked after " + st.IdleMinutes + " minutes without use.");
        };
        _idleTimer.Start();
        if (AdminLock.Load() != null) LockNow(null);
        UpdateAdminBadge();
    }

    void UpdateAdminBadge()
    {
        var st = AdminLock.Load();
        AdminText.Text = (AdminText.Text.StartsWith("Not") ? "Not elevated" : "Administrator") + (st != null ? "  \U0001F512" : "");
        AdminBadge.ToolTip = st == null
            ? "No administrator password. Click to set one, so only an administrator can open the EFD Dashboard."
            : "The EFD Dashboard is protected by an administrator password" + (st.Managed ? " set from the EFD Admin Console" : "") + ". Click to lock now, change or remove it.";
    }

    /// <summary>Hides everything and asks for the administrator password. Cancel closes the Dashboard.</summary>
    void LockNow(string reason)
    {
        var st = AdminLock.Load();
        if (st == null || _locked) return;
        _locked = true;
        var content = (UIElement)Content;
        content.Visibility = Visibility.Hidden;
        bool ok = AskPassword("EFD Dashboard is locked", (reason == null ? "" : reason + "\n") + "Enter the administrator password to open the EFD Dashboard.", st.Hash);
        if (!ok) { Application.Current.Shutdown(); return; }
        content.Visibility = Visibility.Visible;
        _locked = false;
        _lastInput = DateTime.UtcNow;
    }

    bool AskPassword(string title, string text, string hash)
    {
        int tries = 0;
        var w = new Window
        {
            Title = title, Owner = IsVisible ? this : null, Width = 430, SizeToContent = SizeToContent.Height, ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = IsVisible ? WindowStartupLocation.CenterOwner : WindowStartupLocation.CenterScreen,
            Background = (Brush)FindResource("Bg"), Foreground = (Brush)FindResource("Text"), Topmost = true,
        };
        var sp = new StackPanel { Margin = new Thickness(20) };
        sp.Children.Add(new TextBlock { Text = "\U0001F512  " + title, FontSize = 16, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 8) });
        sp.Children.Add(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, Foreground = (Brush)FindResource("Muted"), Margin = new Thickness(0, 0, 0, 10) });
        var pb = new PasswordBox { Padding = new Thickness(8, 6, 8, 6) };
        sp.Children.Add(pb);
        var err = new TextBlock { Foreground = new SolidColorBrush(Color.FromRgb(0xF8, 0x71, 0x71)), Margin = new Thickness(0, 6, 0, 0), TextWrapping = TextWrapping.Wrap };
        sp.Children.Add(err);
        var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0) };
        var cancel = new Button { Content = "Close EFD", IsCancel = true };
        var ok = new Button { Content = "Unlock", IsDefault = true, Style = (Style)FindResource("Primary") };
        bool result = false;
        ok.Click += async (_, _) =>
        {
            ok.IsEnabled = false;
            string pw = pb.Password;
            bool good = await Task.Run(() => AdminLock.Verify(pw, hash));
            ok.IsEnabled = true;
            if (good) { result = true; w.Close(); return; }
            tries++;
            pb.Clear();
            if (tries >= 5) { err.Text = "Too many wrong passwords. Wait 30 seconds."; ok.IsEnabled = false; await Task.Delay(30000); tries = 0; ok.IsEnabled = true; err.Text = ""; }
            else err.Text = "Wrong password.";
        };
        row.Children.Add(cancel); row.Children.Add(ok);
        sp.Children.Add(row);
        w.Content = sp;
        w.Loaded += (_, _) => pb.Focus();
        w.ShowDialog();
        return result;
    }

    /// <summary>The Administrator badge in the top bar: set, change or remove the password, lock now, idle time.</summary>
    void AdminPasswordDialog()
    {
        var st = AdminLock.Load();
        var w = new Window
        {
            Title = "EFD - administrator password", Owner = this, Width = 500, SizeToContent = SizeToContent.Height, ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, Background = (Brush)FindResource("Bg"), Foreground = (Brush)FindResource("Text"),
        };
        var sp = new StackPanel { Margin = new Thickness(20) };
        sp.Children.Add(new TextBlock { Text = "Administrator password", FontSize = 16, FontWeight = FontWeights.SemiBold });
        sp.Children.Add(new TextBlock
        {
            TextWrapping = TextWrapping.Wrap, Foreground = (Brush)FindResource("Muted"), Margin = new Thickness(0, 6, 0, 12),
            Text = st == null
                ? "Set a password so only an administrator can open the EFD Dashboard on this computer. The person who uses the computer (or who installed EFD and the agent) then cannot open it without the password. The EFD Agent keeps protecting and reporting in the background."
                : st.Managed
                    ? $"This password was set by your IT administrator in the EFD Admin Console ({FirstNonEmpty(st.SetUtc, "-")}). It can only be changed or removed from the console."
                    : $"The Dashboard is protected. Set by {st.SetBy} on {FirstNonEmpty(st.SetUtc, "-")}.",
        });
        PasswordBox Pw(string label) { sp.Children.Add(new TextBlock { Text = label, Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 6, 0, 2) }); var p = new PasswordBox { Padding = new Thickness(8, 5, 8, 5) }; sp.Children.Add(p); return p; }
        PasswordBox cur = null, n1 = null, n2 = null;
        TextBox idle = null;
        if (st == null || !st.Managed)
        {
            if (st != null) cur = Pw("Current password");
            n1 = Pw(st == null ? "New password (at least 8 characters)" : "New password (leave empty to keep it)");
            n2 = Pw("Confirm new password");
            sp.Children.Add(new TextBlock { Text = "Lock after this many idle minutes (0 = only when EFD opens or Lock now)", Foreground = (Brush)FindResource("Muted"), FontSize = 11.5, Margin = new Thickness(0, 8, 0, 2) });
            idle = new TextBox { Text = (st?.IdleMinutes ?? 15).ToString(), Width = 80, HorizontalAlignment = HorizontalAlignment.Left };
            sp.Children.Add(idle);
        }
        var err = new TextBlock { Foreground = new SolidColorBrush(Color.FromRgb(0xF8, 0x71, 0x71)), Margin = new Thickness(0, 8, 0, 0), TextWrapping = TextWrapping.Wrap };
        sp.Children.Add(err);
        var row = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0) };
        if (st != null) { var lk = new Button { Content = "Lock now" }; lk.Click += (_, _) => { w.Close(); LockNow(null); }; row.Children.Add(lk); }
        if (st != null && !st.Managed)
        {
            var rm = new Button { Content = "Remove password", Style = (Style)FindResource("Danger") };
            rm.Click += (_, _) =>
            {
                if (!AdminLock.Verify(cur.Password, st.Hash)) { err.Text = "Current password is wrong."; return; }
                try { AdminLock.Remove(); Log("[admin] Dashboard administrator password removed.", false); UpdateAdminBadge(); w.Close(); }
                catch (Exception ex) { err.Text = ex.Message; }
            };
            row.Children.Add(rm);
        }
        var close = new Button { Content = "Close", IsCancel = true };
        row.Children.Add(close);
        if (st == null || !st.Managed)
        {
            var save = new Button { Content = st == null ? "Set password" : "Save", Style = (Style)FindResource("Primary"), IsDefault = true };
            save.Click += (_, _) =>
            {
                err.Text = "";
                if (!int.TryParse(idle.Text.Trim(), out int mins) || mins < 0 || mins > 1440) { err.Text = "Idle minutes must be 0 to 1440."; return; }
                if (st != null && !AdminLock.Verify(cur.Password, st.Hash)) { err.Text = "Current password is wrong."; return; }
                string pw = n1.Password;
                if (st == null || pw.Length > 0)
                {
                    if (pw.Length < 8) { err.Text = "Use at least 8 characters."; return; }
                    if (pw != n2.Password) { err.Text = "The passwords do not match."; return; }
                }
                try
                {
                    AdminLock.Save(pw.Length > 0 ? AdminLock.Hash(pw) : st.Hash, mins);
                    Log("[admin] Dashboard administrator password " + (st == null ? "set" : "updated") + ". EFD asks for it when it opens" + (mins > 0 ? $" and after {mins} idle minutes." : "."), false);
                    UpdateAdminBadge(); w.Close();
                }
                catch (Exception ex) { err.Text = "Could not save: " + ex.Message; }
            };
            row.Children.Add(save);
        }
        sp.Children.Add(row);
        sp.Children.Add(new TextBlock { Text = "Forgot it? An IT administrator can reset it from the EFD Admin Console (endpoint page > Respond > Dashboard password).", TextWrapping = TextWrapping.Wrap, Foreground = (Brush)FindResource("Muted"), FontSize = 11, Margin = new Thickness(0, 12, 0, 0) });
        w.Content = sp;
        w.ShowDialog();
    }
}

using System.Windows;
using System.Windows.Markup;

namespace EFD.Dashboard;

public static class Program
{
    [STAThread]
    public static void Main()
    {
        var app = new Application { ShutdownMode = ShutdownMode.OnMainWindowClose };
        app.Resources.MergedDictionaries.Add((ResourceDictionary)XamlReader.Load(MainWindow.Asset("Resources.xaml")));
        app.DispatcherUnhandledException += (_, e) =>
        {
            MessageBox.Show(e.Exception.Message, "EFD Dashboard", MessageBoxButton.OK, MessageBoxImage.Error);
            e.Handled = true;
        };
        // Started elevated by the EFD tray icon ("Exit") when the EFD Agent is not there to check the password.
        if (Environment.GetCommandLineArgs().Any(a => a.Equals("--verify-exit", StringComparison.OrdinalIgnoreCase)))
        {
            app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
            var st = AdminLock.Load();
            bool ok = st == null || AdminLock.PromptStandalone("Exit EFD tray icon", "Closing the EFD tray icon needs the EFD administrator password.", st.Hash);
            Environment.Exit(ok ? 0 : 1);
            return;
        }
        Tray.EnsureRunning();
        app.Run(new MainWindow());
        // The window is closed: the EFD tray icon (EFD_Tray.exe) stays in the notification area.
        Tray.SignalClosed();
    }
}

// Keeps the EFD tray icon alive. The Dashboard runs elevated, so the tray icon is started through
// explorer.exe, which launches it as the signed-in user (not elevated), like the logon Run entry does.
static class Tray
{
    const string MutexName = @"Local\EFD_Tray";
    const string HintEventName = @"Local\EFD_Tray_Hint";

    static string Exe => System.IO.Path.Combine(AppContext.BaseDirectory, "EFD_Tray.exe");

    static bool IsRunning()
    {
        if (Mutex.TryOpenExisting(MutexName, out var m)) { m.Dispose(); return true; }
        return false;
    }

    public static void EnsureRunning()
    {
        try
        {
            if (IsRunning() || !System.IO.File.Exists(Exe)) return;
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
                System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), "\"" + Exe + "\"")
                { UseShellExecute = false });
        }
        catch { }
    }

    public static void SignalClosed()
    {
        try
        {
            if (EventWaitHandle.TryOpenExisting(HintEventName, out var ev)) { ev.Set(); ev.Dispose(); }
            else EnsureRunning();
        }
        catch { }
    }
}

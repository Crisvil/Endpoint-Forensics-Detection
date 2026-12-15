using System.Diagnostics;
using System.IO;

namespace EFD.Dashboard;

/// <summary>Runs one EFD PowerShell script at a time and streams its output.</summary>
public class ScriptRunner
{
    Process _proc;
    TaskCompletionSource<int> _tcs;
    public bool IsRunning => _proc != null && !_proc.HasExited;
    /// <summary>Set by Cancel(): the caller must not start the next step of a multi-script run.</summary>
    public bool Cancelled { get; private set; }
    public void ResetCancel() => Cancelled = false;

    public static string FindScriptsDir()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 6 && dir != null; i++, dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "scripts", "EFD.ps1"))) return Path.Combine(dir.FullName, "scripts");
            if (File.Exists(Path.Combine(dir.FullName, "EFD.ps1"))) return dir.FullName;
        }
        return Path.Combine(AppContext.BaseDirectory, "scripts");
    }

    static string PowerShellPath()
    {
        string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        return Path.Combine(windir, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    }

    public Task<int> RunAsync(string script, IList<string> args, IDictionary<string, string> env, Action<string, bool> onLine)
    {
        var psi = new ProcessStartInfo(PowerShellPath())
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(script)!,
        };
        // ArgumentList quotes every value, so paths and user input cannot inject extra arguments.
        foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script }) psi.ArgumentList.Add(a);
        foreach (var a in args) psi.ArgumentList.Add(a);
        foreach (var kv in env) psi.Environment[kv.Key] = kv.Value;

        var tcs = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        _tcs = tcs;
        _proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        _proc.OutputDataReceived += (_, e) => { if (e.Data != null) onLine(e.Data, false); };
        _proc.ErrorDataReceived += (_, e) => { if (e.Data != null) onLine(e.Data, true); };
        _proc.Exited += (_, _) => { _proc.WaitForExit(); tcs.TrySetResult(_proc.ExitCode); };
        _proc.Start();
        _proc.BeginOutputReadLine();
        _proc.BeginErrorReadLine();
        return tcs.Task;
    }

    /// <summary>Stops the run immediately: kills the whole process tree (PowerShell and every child it started),
    /// cancels a Microsoft Defender scan the run started, and completes the run task at once (exit code -2)
    /// instead of waiting for output pipes to drain.</summary>
    public void Cancel()
    {
        Cancelled = true;
        var p = _proc;
        try { if (p != null && !p.HasExited) p.Kill(true); } catch { }
        _tcs?.TrySetResult(-2);
        // Start-MpScan / MpCmdRun scans run inside the Defender service, not as our child, so killing the tree
        // does not stop them. MpCmdRun -Scan -Cancel stops the scan that is in progress.
        Task.Run(() =>
        {
            try
            {
                string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                string mp = Path.Combine(pf, "Windows Defender", "MpCmdRun.exe");
                if (!File.Exists(mp)) return;
                var psi = new ProcessStartInfo(mp) { UseShellExecute = false, CreateNoWindow = true };
                psi.ArgumentList.Add("-Scan"); psi.ArgumentList.Add("-Cancel");
                using var c = Process.Start(psi); c?.WaitForExit(15000);
            }
            catch { }
        });
    }
}

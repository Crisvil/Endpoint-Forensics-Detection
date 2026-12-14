using System.Diagnostics;
using System.IO;

namespace EFD.Dashboard;

/// <summary>Runs one EFD PowerShell script at a time and streams its output.</summary>
public class ScriptRunner
{
    Process _proc;
    public bool IsRunning => _proc != null && !_proc.HasExited;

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

        var tcs = new TaskCompletionSource<int>();
        _proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        _proc.OutputDataReceived += (_, e) => { if (e.Data != null) onLine(e.Data, false); };
        _proc.ErrorDataReceived += (_, e) => { if (e.Data != null) onLine(e.Data, true); };
        _proc.Exited += (_, _) => { _proc.WaitForExit(); tcs.TrySetResult(_proc.ExitCode); };
        _proc.Start();
        _proc.BeginOutputReadLine();
        _proc.BeginErrorReadLine();
        return tcs.Task;
    }

    public void Cancel()
    {
        try { if (IsRunning) _proc.Kill(true); } catch { }
    }
}

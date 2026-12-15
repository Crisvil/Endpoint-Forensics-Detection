using System.Formats.Tar;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace EFD.Server;

/// <summary>
/// Personal install packages (round 16): an Admin builds one package per user, for Windows or Linux. Each package
/// carries its own one-use enrollment code, this console's URL and certificate fingerprint, so the user only runs
/// one file and the laptop or desktop enrolls by itself. The agent reports whether it is a laptop, desktop,
/// server or virtual machine (SMBIOS chassis type, battery as fallback).
/// </summary>
public static class AgentPackage
{
    public sealed record Info(string User, string ServerUrl, string Code, string Fingerprint, DateTime Expires, string CreatedBy, string ConsoleHost);

    /// <summary>A safe file-name part from the user's name (letters, digits, dot, dash, underscore).</summary>
    public static string Slug(string user)
    {
        var s = Regex.Replace(user ?? "", @"[^A-Za-z0-9._-]+", "_").Trim('_', '.');
        return s.Length == 0 ? "user" : s.Length > 40 ? s[..40] : s;
    }

    static string Header(Info i) =>
        $"EFD personal install package for: {i.User}\n" +
        $"Created {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC by {i.CreatedBy} on the EFD Admin Console {i.ConsoleHost}\n" +
        $"Console: {i.ServerUrl}\nCertificate fingerprint (SHA-256): {i.Fingerprint}\n" +
        $"The enrollment code inside works ONCE and expires {i.Expires:yyyy-MM-dd HH:mm} UTC. Do not share this package with anyone else.\n";

    // ------------------------------------------------------------------ Windows

    public static void BuildWindows(string setupExe, string setupSha, Info i, string zipPath)
    {
        string args = $"/AGENT /SERVER=\"{i.ServerUrl}\" /CODE=\"{i.Code}\" /FP=\"{i.Fingerprint}\"";
        string elevate = "net session >nul 2>&1 || (powershell -NoProfile -ExecutionPolicy Bypass -Command \"Start-Process -FilePath '%~f0' -Verb RunAs\" & exit /b)\r\n";
        string cmd = "@echo off\r\n" + Rem(Header(i)) +
            "rem Installs EFD (Dashboard, tray icon, scripts and the EFD Agent) and enrolls this laptop or desktop.\r\n" + elevate +
            "cd /d \"%~dp0\"\r\n" +
            $"\"%~dp0EFD_Setup.exe\" {args}\r\n";
        string silent = "@echo off\r\n" + Rem(Header(i)) +
            "rem Silent install (no questions): EFD with the EFD Agent, enrolled in the console above.\r\n" + elevate +
            "cd /d \"%~dp0\"\r\n" +
            $"start /wait \"\" \"%~dp0EFD_Setup.exe\" /S {args}\r\n" +
            "echo EFD is installed. The EFD icon is in the system tray and this computer appears in the EFD Admin Console.\r\npause\r\n";
        string readme = Header(i).Replace("\n", "\r\n") + "\r\n" +
            "HOW TO INSTALL (Windows 10/11, 64-bit)\r\n" +
            "1. Unzip this package to a folder.\r\n" +
            "2. Double-click \"Install EFD.cmd\" and allow the administrator prompt.\r\n" +
            "   The EFD setup opens with the EFD Agent ticked and the console values filled in. Click Next to the end.\r\n" +
            "   (\"Install EFD (silent).cmd\" installs with no questions.)\r\n" +
            "3. The EFD icon stays in the system tray and this computer shows up under Endpoints in the console,\r\n" +
            "   as a laptop or desktop (detected automatically).\r\n\r\n" +
            $"EFD_Setup.exe SHA-256: {setupSha}\r\n" +
            "Check it before running:  Get-FileHash .\\EFD_Setup.exe -Algorithm SHA256\r\n";

        using var fs = File.Create(zipPath);
        using var zip = new ZipArchive(fs, ZipArchiveMode.Create);
        // The installer is already compressed (NSIS LZMA): store it, so building the package takes seconds.
        zip.CreateEntryFromFile(setupExe, "EFD_Setup.exe", CompressionLevel.NoCompression);
        Text(zip, "Install EFD.cmd", cmd);
        Text(zip, "Install EFD (silent).cmd", silent);
        Text(zip, "README.txt", readme);
    }

    static string Rem(string text) => string.Concat(text.TrimEnd('\n').Split('\n').Select(l => "rem " + l.Replace("%", "%%") + "\r\n"));

    static void Text(ZipArchive zip, string name, string text)
    {
        var e = zip.CreateEntry(name, CompressionLevel.Optimal);
        using var w = new StreamWriter(e.Open(), new UTF8Encoding(false));
        w.Write(text);
    }

    // ------------------------------------------------------------------ Linux

    /// <summary>Where the Linux agent files are: installer/linux next to the console program (Windows console),
    /// or the folder above it (the Linux console package: server/, agent/, efd-linux/, install-agent.sh).</summary>
    public static string LinuxSource(string baseDir)
    {
        foreach (var d in new[] { Path.Combine(baseDir, "installer", "linux"), Path.GetFullPath(Path.Combine(baseDir, "..")) })
            if (File.Exists(Path.Combine(d, "agent", "EFD_Agent")) && File.Exists(Path.Combine(d, "install-agent.sh"))
                && File.Exists(Path.Combine(d, "efd-agent.service")) && Directory.Exists(Path.Combine(d, "efd-linux")))
                return d;
        return null;
    }

    static string Sh(string s) => "'" + s.Replace("'", "'\\''") + "'";

    public static void BuildLinux(string src, Info i, string tgzPath)
    {
        string root = "EFD_" + Slug(i.User) + "_Linux";
        string install = "#!/usr/bin/env bash\n" + string.Concat(Header(i).TrimEnd('\n').Split('\n').Select(l => "# " + l + "\n")) +
            "# Installs EFD for Linux (/opt/efd, YARA, ClamAV) and the EFD Agent, enrolled in the console above.\n" +
            "#   sudo ./install.sh            (add --no-deps to skip YARA/ClamAV)\n" +
            "set -euo pipefail\n" +
            "HERE=\"$(cd \"$(dirname \"${BASH_SOURCE[0]}\")\" && pwd)\"\n" +
            "[[ $EUID -eq 0 ]] || exec sudo bash \"$0\" \"$@\"\n" +
            "bash \"$HERE/efd-linux/linux/install.sh\" \"$@\"\n" +
            $"bash \"$HERE/install-agent.sh\" --server {Sh(i.ServerUrl)} --code {Sh(i.Code)} --fingerprint {Sh(i.Fingerprint)}\n" +
            "echo \"[+] Done. This computer now appears in the EFD Admin Console (laptop or desktop is detected automatically).\"\n";
        string readme = Header(i) + "\n" +
            "HOW TO INSTALL (Ubuntu, Debian, CSI Linux, Fedora, Arch; 64-bit)\n" +
            $"  tar -xzf {root}.tar.gz && cd {root}\n" +
            "  sudo ./install.sh\n\n" +
            "This installs EFD for Linux to /opt/efd (command: efd), YARA and ClamAV, and the EFD Agent service\n" +
            "(efd-agent), which enrolls this laptop or desktop in the console with the one-use code.\n" +
            "Remove later: sudo ./install-agent.sh --uninstall ; sudo /opt/efd/linux/install.sh --uninstall\n";

        using var fs = File.Create(tgzPath);
        using var gz = new GZipStream(fs, CompressionLevel.Optimal);
        using var tar = new TarWriter(gz, TarEntryFormat.Pax, leaveOpen: false);
        const UnixFileMode Exec = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
        const UnixFileMode Plain = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
        void Dir(string name) => tar.WriteEntry(new PaxTarEntry(TarEntryType.Directory, root + "/" + name.TrimEnd('/') + "/") { Mode = Exec });
        void Bytes(string name, byte[] data, bool exec)
        {
            var e = new PaxTarEntry(TarEntryType.RegularFile, root + "/" + name) { Mode = exec ? Exec : Plain, DataStream = new MemoryStream(data) };
            tar.WriteEntry(e);
        }
        void FileE(string name, string path, bool exec)
        {
            using var s = File.OpenRead(path);
            var e = new PaxTarEntry(TarEntryType.RegularFile, root + "/" + name) { Mode = exec ? Exec : Plain, DataStream = s };
            tar.WriteEntry(e);
        }
        tar.WriteEntry(new PaxTarEntry(TarEntryType.Directory, root + "/") { Mode = Exec });
        Bytes("install.sh", Encoding.UTF8.GetBytes(install), true);
        Bytes("README.txt", Encoding.UTF8.GetBytes(readme), false);
        FileE("install-agent.sh", Path.Combine(src, "install-agent.sh"), true);
        FileE("efd-agent.service", Path.Combine(src, "efd-agent.service"), false);
        Dir("agent");
        FileE("agent/EFD_Agent", Path.Combine(src, "agent", "EFD_Agent"), true);
        string lin = Path.Combine(src, "efd-linux");
        Dir("efd-linux");
        foreach (var d in Directory.GetDirectories(lin, "*", SearchOption.AllDirectories).OrderBy(x => x, StringComparer.Ordinal))
            Dir("efd-linux/" + Path.GetRelativePath(lin, d).Replace('\\', '/'));
        foreach (var f in Directory.GetFiles(lin, "*", SearchOption.AllDirectories).OrderBy(x => x, StringComparer.Ordinal))
            FileE("efd-linux/" + Path.GetRelativePath(lin, f).Replace('\\', '/'), f, f.EndsWith(".sh", StringComparison.OrdinalIgnoreCase));
    }
}

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace EFD.Agent;

// Agent settings. The agent key is encrypted with DPAPI (machine scope) on Windows;
// on Linux the file is readable by root only.
public sealed class AgentConfig
{
    public string Server { get; set; }
    public string Fingerprint { get; set; }
    public string AgentId { get; set; }
    public string ProtectedKey { get; set; }
    public DateTime Enrolled { get; set; }
    public List<string> WatchFolders { get; set; } = new();
    public string RemoteOutputRoot { get; set; }

    static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public static string DataDir =>
        Environment.GetEnvironmentVariable("EFD_AGENT_DATA") ??
        (OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EFD Agent")
            : "/var/lib/efd-agent");

    public static string ConfigPath => Path.Combine(DataDir, "agent.json");

    public static AgentConfig Load() =>
        File.Exists(ConfigPath) ? JsonSerializer.Deserialize<AgentConfig>(File.ReadAllText(ConfigPath)) : null;

    public void Save()
    {
        Directory.CreateDirectory(DataDir);
        File.WriteAllText(ConfigPath, JsonSerializer.Serialize(this, Json));
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(ConfigPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    [System.Text.Json.Serialization.JsonIgnore]
    public string AgentKey
    {
        get
        {
            var raw = Convert.FromBase64String(ProtectedKey);
            if (OperatingSystem.IsWindows()) raw = ProtectedData.Unprotect(raw, Entropy, DataProtectionScope.LocalMachine);
            return Encoding.UTF8.GetString(raw);
        }
        set
        {
            var raw = Encoding.UTF8.GetBytes(value);
            if (OperatingSystem.IsWindows()) raw = ProtectedData.Protect(raw, Entropy, DataProtectionScope.LocalMachine);
            ProtectedKey = Convert.ToBase64String(raw);
        }
    }

    static readonly byte[] Entropy = Encoding.UTF8.GetBytes("EFD-Agent-v1");

    public static List<string> DefaultWatchFolders()
    {
        if (OperatingSystem.IsWindows()) return new() { @"C:\EFD_Cases", @"C:\EFD_Collection" };
        return new() { "/opt/efd/linux/IR_Collection" };
    }

    public static string DefaultRemoteRoot() =>
        OperatingSystem.IsWindows() ? @"C:\EFD_Cases\Remote" : Path.Combine(DataDir, "remote");

    public static string NormalizeFingerprint(string fp) =>
        new string((fp ?? "").Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
}

public static class Pinning
{
    // The agent trusts exactly one certificate: the one whose SHA-256 the admin gave at enrollment.
    public static HttpClient Client(string server, string fingerprint)
    {
        string pinned = AgentConfig.NormalizeFingerprint(fingerprint);
        if (pinned.Length != 64) throw new ArgumentException("The fingerprint must be the 64-hex-digit SHA-256 shown in the EFD Admin Console.");
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
                cert != null && CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(Convert.ToHexString(SHA256.HashData(cert.RawData))),
                    Encoding.ASCII.GetBytes(pinned))
        };
        var uri = new Uri(server.TrimEnd('/') + "/");
        if (uri.Scheme != Uri.UriSchemeHttps) throw new ArgumentException("The server URL must start with https://");
        // Talk to the console directly, not through a system proxy.
        handler.UseProxy = false;
        return new HttpClient(handler) { BaseAddress = uri, Timeout = TimeSpan.FromMinutes(2) };
    }
}

public static class HostInfo
{
    public static string Hostname => Environment.MachineName;
    public static string Os => EFD.Shared.OsName.Friendly();
    public static string Version => typeof(HostInfo).Assembly.GetName().Version?.ToString(3);

    public static string Ips()
    {
        try
        {
            return string.Join(", ", System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up &&
                            n.NetworkInterfaceType != System.Net.NetworkInformation.NetworkInterfaceType.Loopback)
                .SelectMany(n => n.GetIPProperties().UnicastAddresses)
                .Where(a => a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                .Select(a => a.Address.ToString()).Distinct().Take(6));
        }
        catch { return ""; }
    }

    public static string User()
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                uint session = WTSGetActiveConsoleSessionId();
                string u = Query(session, 5), d = Query(session, 7); // WTSUserName, WTSDomainName
                if (!string.IsNullOrEmpty(u)) return string.IsNullOrEmpty(d) ? u : d + "\\" + u;
                return "(nobody signed in)";
            }
            catch { return Environment.UserName; }
        }
        try
        {
            var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("who") { RedirectStandardOutput = true, UseShellExecute = false });
            string first = p.StandardOutput.ReadLine();
            p.WaitForExit(3000);
            if (!string.IsNullOrWhiteSpace(first)) return first.Split(' ', StringSplitOptions.RemoveEmptyEntries)[0];
        }
        catch { }
        return Environment.UserName;
    }

    [DllImport("kernel32.dll")] static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool WTSQuerySessionInformation(IntPtr server, uint session, int infoClass, out IntPtr buffer, out uint bytes);
    [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr memory);

    static string Query(uint session, int infoClass)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, session, infoClass, out var buf, out _)) return null;
        try { return Marshal.PtrToStringUni(buf); } finally { WTSFreeMemory(buf); }
    }
}

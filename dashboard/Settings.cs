using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace EFD.Dashboard;

public class Settings
{
    public string EvidenceRoot { get; set; } = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\", "EFD_Cases");
    public string IocFile { get; set; } = "";
    public string HashListFile { get; set; } = "";
    public string TorRelayList { get; set; } = "";
    public string YaraRules { get; set; } = "";
    public string ToolsPath { get; set; } = "";
    public string DefaultScanType { get; set; } = "Quick";
    // GitHub "latest release" API or an efd-update.json URL.
    public string UpdateFeed { get; set; } = "https://api.github.com/repos/Crisvil/Endpoint-Forensics-Detection/releases/latest";

    // The VirusTotal key is stored per Windows user, encrypted with DPAPI (CurrentUser scope): only this user on
    // this computer can decrypt it. The plain key is never written to disk.
    public string VirusTotalKeyProtected { get; set; } = "";

    [System.Text.Json.Serialization.JsonIgnore]
    public string VirusTotalKey
    {
        get => Dpapi.Unprotect(VirusTotalKeyProtected);
        set => VirusTotalKeyProtected = string.IsNullOrWhiteSpace(value) ? "" : Dpapi.Protect(value.Trim());
    }

    // Optional abuse.ch Auth-Key for the threat-intel feeds, DPAPI-protected like the VirusTotal key.
    public string AbuseChKeyProtected { get; set; } = "";

    [System.Text.Json.Serialization.JsonIgnore]
    public string AbuseChKey
    {
        get => Dpapi.Unprotect(AbuseChKeyProtected);
        set => AbuseChKeyProtected = string.IsNullOrWhiteSpace(value) ? "" : Dpapi.Protect(value.Trim());
    }

    // AI analyst for the vulnerability assessment summary: none, ollama, openai-compatible (LM Studio) or claude.
    // A local model keeps everything on this computer or network; the Claude API only gets redacted findings.
    public string LlmProvider { get; set; } = "none";
    public string LlmEndpoint { get; set; } = "";
    public string LlmModel { get; set; } = "";
    public string LlmKeyProtected { get; set; } = "";

    [System.Text.Json.Serialization.JsonIgnore]
    public string LlmKey
    {
        get => Dpapi.Unprotect(LlmKeyProtected);
        set => LlmKeyProtected = string.IsNullOrWhiteSpace(value) ? "" : Dpapi.Protect(value.Trim());
    }

    // Last values of the PDF "Case details" dialog.
    public string ReportCaseNumber { get; set; } = "";
    public string ReportCaseName { get; set; } = "";
    public string ReportExaminer { get; set; } = "";
    public string ReportOrganization { get; set; } = "";
    public string ReportNotes { get; set; } = "";

    static string FilePath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "EFD", "settings.json");

    public static Settings Load()
    {
        try
        {
            if (File.Exists(FilePath))
            {
                var s = JsonSerializer.Deserialize<Settings>(File.ReadAllText(FilePath)) ?? new Settings();
                // A feed saved for an earlier repository name moves to the current repository (Endpoint-Forensics-Detection).
                if (s.UpdateFeed != null && System.Text.RegularExpressions.Regex.IsMatch(s.UpdateFeed,
                        @"github\.com/repos/Crisvil/(EFD---Endpoint-Forensics-Detection|EFD-Endpoint-Forensics-Detection|Windows-Endpoint-Incident-Response)/",
                        System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                    s.UpdateFeed = new Settings().UpdateFeed;
                return s;
            }
        }
        catch { }
        return new Settings();
    }

    public void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        File.WriteAllText(FilePath, JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true }));
    }

    public string QuarantineRoot => Path.Combine(EvidenceRoot, "_Quarantine");
}

/// <summary>Windows DPAPI (CryptProtectData, current-user scope) without extra packages.</summary>
static class Dpapi
{
    static readonly byte[] Entropy = System.Text.Encoding.UTF8.GetBytes("EFD.Dashboard.VirusTotal.v1");

    [StructLayout(LayoutKind.Sequential)]
    struct Blob { public int Size; public IntPtr Data; }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CryptProtectData(ref Blob input, string description, ref Blob entropy, IntPtr reserved, IntPtr prompt, int flags, out Blob output);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CryptUnprotectData(ref Blob input, IntPtr description, ref Blob entropy, IntPtr reserved, IntPtr prompt, int flags, out Blob output);

    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr mem);

    const int UiForbidden = 0x1;

    static byte[] Run(byte[] data, bool protect)
    {
        var hIn = GCHandle.Alloc(data, GCHandleType.Pinned);
        var hEnt = GCHandle.Alloc(Entropy, GCHandleType.Pinned);
        try
        {
            var input = new Blob { Size = data.Length, Data = hIn.AddrOfPinnedObject() };
            var ent = new Blob { Size = Entropy.Length, Data = hEnt.AddrOfPinnedObject() };
            bool ok = protect
                ? CryptProtectData(ref input, "EFD VirusTotal key", ref ent, IntPtr.Zero, IntPtr.Zero, UiForbidden, out var output)
                : CryptUnprotectData(ref input, IntPtr.Zero, ref ent, IntPtr.Zero, IntPtr.Zero, UiForbidden, out output);
            if (!ok) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                var result = new byte[output.Size];
                Marshal.Copy(output.Data, result, 0, output.Size);
                return result;
            }
            finally { LocalFree(output.Data); }
        }
        finally { hIn.Free(); hEnt.Free(); }
    }

    public static string Protect(string plain) =>
        Convert.ToBase64String(Run(System.Text.Encoding.UTF8.GetBytes(plain), true));

    public static string Unprotect(string protectedB64)
    {
        if (string.IsNullOrWhiteSpace(protectedB64)) return "";
        try { return System.Text.Encoding.UTF8.GetString(Run(Convert.FromBase64String(protectedB64), false)); }
        catch { return ""; }   // another user, another computer or a damaged value: treat as not set
    }
}

// Friendly operating system name, e.g. "Windows 11 Pro 64-bit (25H2, build 26300)".
// ProductName in the registry still says "Windows 10" on Windows 11, so the build number decides (>= 22000 is Windows 11).
using System;
using System.Runtime.InteropServices;

namespace EFD.Shared;

public static class OsName
{
    static string _cached;

    public static string Friendly()
    {
        if (_cached != null) return _cached;
        try
        {
            if (!OperatingSystem.IsWindows())
            {
                string pretty = null;
                if (System.IO.File.Exists("/etc/os-release"))
                    foreach (var l in System.IO.File.ReadAllLines("/etc/os-release"))
                        if (l.StartsWith("PRETTY_NAME=")) pretty = l.Substring(12).Trim('"');
                return _cached = (pretty ?? RuntimeInformation.OSDescription) + " " + (Environment.Is64BitOperatingSystem ? "64-bit" : "32-bit");
            }
            using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            string build = k?.GetValue("CurrentBuild") as string ?? k?.GetValue("CurrentBuildNumber") as string ?? Environment.OSVersion.Version.Build.ToString();
            int.TryParse(build, out int b);
            string product = k?.GetValue("ProductName") as string ?? "Windows";
            string edition = k?.GetValue("EditionID") as string ?? "";
            string display = k?.GetValue("DisplayVersion") as string ?? k?.GetValue("ReleaseId") as string ?? "";
            bool server = (k?.GetValue("InstallationType") as string ?? "").Equals("Server", StringComparison.OrdinalIgnoreCase) || product.Contains("Server");
            string family;
            if (server) family = product.Split(' ').Length >= 3 ? string.Join(" ", product.Split(' ')[..3]) : product; // "Windows Server 2022"
            else if (b >= 22000) family = "Windows 11";
            else if (b >= 10240) family = "Windows 10";
            else family = product;
            string ed = EditionText(edition, product, family);
            string bits = Environment.Is64BitOperatingSystem ? "64-bit" : "32-bit";
            string inner = (display.Length > 0 ? display + ", " : "") + "build " + build;
            return _cached = $"{family}{(ed.Length > 0 ? " " + ed : "")} {bits} ({inner})";
        }
        catch { return _cached = RuntimeInformation.OSDescription; }
    }

    static string EditionText(string editionId, string product, string family)
    {
        switch (editionId)
        {
            case "Professional": return "Pro";
            case "ProfessionalN": return "Pro N";
            case "ProfessionalWorkstation": return "Pro for Workstations";
            case "ProfessionalEducation": return "Pro Education";
            case "Core": return "Home";
            case "CoreN": return "Home N";
            case "CoreSingleLanguage": return "Home Single Language";
            case "Enterprise": return "Enterprise";
            case "EnterpriseS": return "Enterprise LTSC";
            case "Education": return "Education";
            case "IoTEnterprise": return "IoT Enterprise";
            case "ServerStandard": return "Standard";
            case "ServerDatacenter": return "Datacenter";
            case "": 
                // Fall back to whatever follows the family in ProductName ("Windows 10 Pro" -> "Pro").
                var rest = product.Replace("Windows 10", "").Replace("Windows 11", "").Trim();
                return rest;
            default: return editionId;
        }
    }
}

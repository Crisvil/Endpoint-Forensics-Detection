using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;
using Microsoft.Win32;

namespace EFD.Agent;

/// <summary>
/// Host inventory reported to the EFD Admin Console with the heartbeat (every few hours): exact Windows version,
/// device type, installed browsers with versions and the installed applications (Uninstall registry keys).
/// Read from this computer only: no network traffic is inspected.
/// </summary>
public static class Inventory
{
    static JsonObject _cached;
    static DateTime _at = DateTime.MinValue;
    public static readonly TimeSpan Interval = TimeSpan.FromHours(6);

    /// <summary>The inventory when it is due (first heartbeat, then every <see cref="Interval"/>), otherwise null.</summary>
    public static JsonObject Due()
    {
        if (DateTime.UtcNow - _at < Interval) return null;
        try { _cached = Collect(); } catch (Exception ex) { _cached = new JsonObject { ["error"] = ex.Message }; }
        _at = DateTime.UtcNow;
        return _cached.DeepClone().AsObject();
    }

    /// <summary>The heartbeat that carried the inventory failed: send it again with the next heartbeat.</summary>
    public static void Retry() => _at = DateTime.MinValue;

    public static JsonObject Collect()
    {
        var o = new JsonObject { ["collectedUtc"] = DateTime.UtcNow.ToString("o"), ["os"] = OsDetail(), ["deviceType"] = DeviceType() };
        if (!OperatingSystem.IsWindows())
        {
            o["browsers"] = new JsonArray();
            o["software"] = new JsonArray();
            return o;
        }
        var apps = Software();
        o["browsers"] = Browsers(apps);
        var sw = new JsonArray();
        foreach (var a in apps.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).Take(1500))
            sw.Add(new JsonObject { ["name"] = a.Name, ["version"] = a.Version, ["publisher"] = a.Publisher, ["installDate"] = a.InstallDate, ["location"] = a.Location, ["scope"] = a.Scope });
        o["software"] = sw;
        o["softwareCount"] = apps.Count;
        return o;
    }

    // ------------------------------------------------------------------ OS

    static JsonObject OsDetail()
    {
        var o = new JsonObject { ["description"] = RuntimeInformation.OSDescription, ["arch"] = RuntimeInformation.OSArchitecture.ToString() };
        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
                string product = k?.GetValue("ProductName") as string ?? "Windows";
                string build = k?.GetValue("CurrentBuild") as string ?? "";
                string ubr = k?.GetValue("UBR")?.ToString() ?? "";
                // ProductName still says "Windows 10" on Windows 11; the build number tells them apart.
                if (int.TryParse(build, out int b) && b >= 22000) product = product.Replace("Windows 10", "Windows 11");
                o["name"] = product;
                o["edition"] = k?.GetValue("EditionID") as string ?? "";
                o["displayVersion"] = k?.GetValue("DisplayVersion") as string ?? k?.GetValue("ReleaseId") as string ?? "";
                o["build"] = ubr.Length > 0 ? build + "." + ubr : build;
                o["full"] = EFD.Shared.OsName.Friendly();
            }
            catch (Exception ex) { o["error"] = ex.Message; }
        }
        else
        {
            try
            {
                if (File.Exists("/etc/os-release"))
                {
                    var kv = File.ReadAllLines("/etc/os-release").Select(l => l.Split('=', 2)).Where(p => p.Length == 2).ToDictionary(p => p[0], p => p[1].Trim('"'));
                    o["name"] = kv.GetValueOrDefault("NAME", "Linux");
                    o["displayVersion"] = kv.GetValueOrDefault("VERSION_ID", "");
                    o["full"] = kv.GetValueOrDefault("PRETTY_NAME", RuntimeInformation.OSDescription);
                }
                o["build"] = Environment.OSVersion.Version.ToString();
            }
            catch (Exception ex) { o["error"] = ex.Message; }
        }
        return o;
    }

    // ------------------------------------------------------------------ device type (battery = laptop)

    [StructLayout(LayoutKind.Sequential)]
    struct SystemPowerStatus { public byte ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag; public int BatteryLifeTime, BatteryFullLifeTime; }

    [DllImport("kernel32.dll")]
    static extern bool GetSystemPowerStatus(out SystemPowerStatus s);

    static string DeviceType()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                string model = "";
                try { using var bios = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS"); model = (bios?.GetValue("SystemManufacturer") + " " + bios?.GetValue("SystemProductName")).Trim(); } catch { }
                if (model.Contains("VMware", StringComparison.OrdinalIgnoreCase) || model.Contains("Virtual", StringComparison.OrdinalIgnoreCase) || model.Contains("KVM") || model.Contains("QEMU"))
                    return "virtual machine" + (model.Length > 0 ? " (" + model + ")" : "");
                string m = model.Length > 0 ? " (" + model + ")" : "";
                // SMBIOS enclosure (chassis) type first: it tells laptops, desktops and servers apart even when a
                // desktop has a UPS battery or a laptop's battery is removed.
                string kind = ChassisKind(WindowsChassisType());
                if (kind != null) return kind + m;
                // BatteryFlag 128 = no system battery.
                if (GetSystemPowerStatus(out var s)) return (s.BatteryFlag == 128 || s.BatteryFlag == 255 ? "desktop" : "laptop") + m;
                return "laptop/desktop" + m;
            }
            string lmodel = "";
            try { lmodel = (File.ReadAllText("/sys/class/dmi/id/sys_vendor").Trim() + " " + File.ReadAllText("/sys/class/dmi/id/product_name").Trim()).Trim(); } catch { }
            string lm = lmodel.Length > 0 ? " (" + lmodel + ")" : "";
            if (lmodel.Contains("VMware", StringComparison.OrdinalIgnoreCase) || lmodel.Contains("VirtualBox", StringComparison.OrdinalIgnoreCase) || lmodel.Contains("KVM") || lmodel.Contains("QEMU") || lmodel.Contains("Virtual Machine"))
                return "virtual machine" + lm;
            try { var k = ChassisKind(int.Parse(File.ReadAllText("/sys/class/dmi/id/chassis_type").Trim())); if (k != null) return k + lm; } catch { }
            return (Directory.Exists("/sys/class/power_supply") && Directory.GetDirectories("/sys/class/power_supply").Any(d => Path.GetFileName(d).StartsWith("BAT")) ? "laptop" : "desktop/server") + lm;
        }
        catch { return "unknown"; }
    }

    /// <summary>SMBIOS 3.x enclosure types: laptop, desktop or server; null when unknown ("Other", "Unknown").</summary>
    internal static string ChassisKind(int t) => t switch
    {
        8 or 9 or 10 or 11 or 14 or 30 or 31 or 32 => "laptop",          // portable, laptop, notebook, hand held, sub notebook, tablet, convertible, detachable
        3 or 4 or 5 or 6 or 7 or 13 or 15 or 16 or 24 or 34 or 35 or 36 => "desktop", // desktop, low profile, pizza box, mini/tower, all in one, space-saving, lunch box, sealed-case PC, embedded, mini PC, stick PC
        17 or 23 or 25 or 28 or 29 => "server",                         // main server chassis, rack mount, multi-system, blade, blade enclosure
        _ => null,
    };

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint GetSystemFirmwareTable(uint provider, uint id, byte[] buffer, uint size);

    /// <summary>Chassis type from the raw SMBIOS table (structure type 3, byte 5), or 0.</summary>
    static int WindowsChassisType()
    {
        try
        {
            const uint RSMB = 0x52534D42;
            uint size = GetSystemFirmwareTable(RSMB, 0, null, 0);
            if (size == 0) return 0;
            var buf = new byte[size];
            if (GetSystemFirmwareTable(RSMB, 0, buf, size) != size) return 0;
            int len = BitConverter.ToInt32(buf, 4), i = 8, end = Math.Min(buf.Length, 8 + len);
            while (i + 4 < end)
            {
                int type = buf[i], flen = buf[i + 1];
                if (flen < 4) break;
                if (type == 3 && flen > 5) return buf[i + 5] & 0x7F;
                if (type == 127) break;
                int j = i + flen;                       // skip the string set (ends with two zero bytes)
                while (j + 1 < end && !(buf[j] == 0 && buf[j + 1] == 0)) j++;
                i = j + 2;
            }
        }
        catch { }
        return 0;
    }

    // ------------------------------------------------------------------ installed applications

    public sealed record App(string Name, string Version, string Publisher, string InstallDate, string Location, string Scope);

    static List<App> Software()
    {
        var list = new List<App>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Read(RegistryKey root, string path, string scope)
        {
            try
            {
                using var k = root.OpenSubKey(path);
                if (k == null) return;
                foreach (var sub in k.GetSubKeyNames())
                {
                    try
                    {
                        using var s = k.OpenSubKey(sub);
                        if (s?.GetValue("DisplayName") is not string name || string.IsNullOrWhiteSpace(name)) continue;
                        if (s.GetValue("SystemComponent") is int sc && sc == 1) continue;
                        if (s.GetValue("ParentKeyName") != null) continue;
                        string ver = (s.GetValue("DisplayVersion") as string ?? "").Trim();
                        if (!seen.Add(name + "|" + ver + "|" + scope)) continue;
                        string date = s.GetValue("InstallDate") as string ?? "";
                        if (date.Length == 8 && date.All(char.IsDigit)) date = $"{date[..4]}-{date[4..6]}-{date[6..]}";
                        list.Add(new App(name.Trim(), ver, (s.GetValue("Publisher") as string ?? "").Trim(), date, (s.GetValue("InstallLocation") as string ?? "").Trim('"', ' '), scope));
                    }
                    catch { }
                }
            }
            catch { }
        }
        if (!OperatingSystem.IsWindows()) return list;
        Read(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "machine");
        Read(Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "machine (32-bit)");
        // The agent runs as LocalSystem: HKEY_USERS holds the hives of the users who are signed in.
        try
        {
            foreach (var sid in Registry.Users.GetSubKeyNames().Where(n => n.StartsWith("S-1-5-21-") && !n.EndsWith("_Classes")))
            {
                Read(Registry.Users, sid + @"\Software\Microsoft\Windows\CurrentVersion\Uninstall", "user " + sid);
                Read(Registry.Users, sid + @"\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "user " + sid + " (32-bit)");
            }
        }
        catch { }
        return list;
    }

    // ------------------------------------------------------------------ browsers

    static readonly (string name, string exe)[] KnownBrowsers =
    {
        ("Google Chrome", "chrome.exe"), ("Microsoft Edge", "msedge.exe"), ("Mozilla Firefox", "firefox.exe"),
        ("Brave", "brave.exe"), ("Opera", "opera.exe"), ("Vivaldi", "vivaldi.exe"),
    };

    static JsonArray Browsers(List<App> apps)
    {
        var arr = new JsonArray();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Add(string name, string version, string path, string how)
        {
            if (!seen.Add(name + "|" + version)) return;
            arr.Add(new JsonObject { ["name"] = name, ["version"] = version, ["path"] = path, ["source"] = how });
        }
        if (!OperatingSystem.IsWindows()) return arr;
        foreach (var (name, exe) in KnownBrowsers)
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\" + exe);
                var p = (k?.GetValue("") as string ?? "").Trim('"');
                if (p.Length > 0 && File.Exists(p)) Add(name, FileVersionInfo.GetVersionInfo(p).ProductVersion ?? "", p, "App Paths");
            }
            catch { }
        }
        // Per-user installs (Chrome / Brave / Opera can install for one user) and portable Tor Browser folders.
        try
        {
            string users = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\", "Users");
            foreach (var u in Directory.GetDirectories(users))
            {
                foreach (var (name, rel) in new[] {
                    ("Google Chrome (user)", @"AppData\Local\Google\Chrome\Application\chrome.exe"),
                    ("Brave (user)", @"AppData\Local\BraveSoftware\Brave-Browser\Application\brave.exe"),
                    ("Opera (user)", @"AppData\Local\Programs\Opera\opera.exe"),
                    ("Tor Browser", @"Desktop\Tor Browser\Browser\firefox.exe"),
                    ("Tor Browser", @"AppData\Local\Tor Browser\Browser\firefox.exe"),
                    ("Tor Browser", @"OneDrive\Desktop\Tor Browser\Browser\firefox.exe") })
                {
                    var p = Path.Combine(u, rel);
                    try { if (File.Exists(p)) Add(name + " - " + Path.GetFileName(u), FileVersionInfo.GetVersionInfo(p).ProductVersion ?? "", p, "profile folder"); } catch { }
                }
            }
        }
        catch { }
        foreach (var a in apps.Where(a => System.Text.RegularExpressions.Regex.IsMatch(a.Name, @"^(Google Chrome|Microsoft Edge|Mozilla Firefox|Brave|Opera|Vivaldi|Tor Browser|Waterfox|LibreWolf|Chromium)\b", System.Text.RegularExpressions.RegexOptions.IgnoreCase)))
            if (!arr.Any(b => ((string)b["name"]).StartsWith(a.Name.Split(' ')[0], StringComparison.OrdinalIgnoreCase) && (string)b["version"] == a.Version))
                Add(a.Name, a.Version, a.Location, "installed programs");
        return arr;
    }
}

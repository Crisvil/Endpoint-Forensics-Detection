using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;

namespace EFD.Agent;

/// <summary>
/// Blocking for Web &amp; app protection, using only Windows' own mechanisms so it is transparent and easy to undo:
///  - websites: a marked section in the hosts file (0.0.0.0 entries) for threat-intel domains and, when chosen,
///    the adult-site list (StevenBlack porn-only list, downloaded and cached weekly). Browser DNS-over-HTTPS is
///    turned off by policy while website blocking is on, so browsers use the hosts file.
///  - addresses: Windows Firewall outbound rules "EFD Web Protection" for command-and-control IPs.
/// Turning protection off removes the section, the rules and the browser policies EFD set.
/// </summary>
public sealed class WebBlock
{
    const string Begin = "# >>> EFD Web & App Protection (managed by the EFD Agent; do not edit this section)";
    const string End = "# <<< EFD Web & App Protection";
    const string RuleName = "EFD Web Protection";
    const string AdultUrl = "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts";
    static string Dir => Path.Combine(Response.StateDir, "webguard");
    static string AdultCache => Path.Combine(Dir, "adult_sites.txt");
    static string StateFile => Path.Combine(Dir, "blocking_state.json");
    static string HostsPath => Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts");

    // Shared hosting / big platforms: one bad URL there must never block the whole site.
    static readonly string[] Shared = {
        "github.com", "githubusercontent.com", "github.io", "gitlab.com", "bitbucket.org", "google.com", "googleapis.com", "googleusercontent.com", "gstatic.com",
        "microsoft.com", "windows.com", "windowsupdate.com", "live.com", "office.com", "office365.com", "sharepoint.com", "onedrive.com", "1drv.ms", "msn.com", "bing.com",
        "azureedge.net", "azurewebsites.net", "windows.net", "cloudfront.net", "amazonaws.com", "amazon.com", "akamaihd.net", "akamaized.net", "cloudflare.com", "workers.dev", "pages.dev",
        "dropbox.com", "dropboxusercontent.com", "discord.com", "discordapp.com", "discordapp.net", "telegram.org", "t.me", "mediafire.com", "mega.nz", "pastebin.com",
        "apple.com", "icloud.com", "facebook.com", "fbcdn.net", "whatsapp.net", "youtube.com", "twitter.com", "x.com", "linkedin.com", "yahoo.com", "zoom.us", "slack.com",
        "digitaloceanspaces.com", "firebasestorage.googleapis.com", "web.app", "firebaseapp.com", "blogspot.com", "wordpress.com", "weebly.com", "wixsite.com", "ngrok.io", "ngrok-free.app",
        "anthropic.com", "claude.ai", "localhost" };
    public static bool IsShared(string host)
    {
        string h = (host ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        return h.Length == 0 || Shared.Any(s => h == s || h.EndsWith("." + s));
    }

    HashSet<string> _blocked = new(StringComparer.OrdinalIgnoreCase), _adult = new(StringComparer.OrdinalIgnoreCase);
    HashSet<string> _ips = new();
    string _lastHostsHash = "", _lastIpsKey = "", _error = "";
    DateTime _adultDate;

    public bool IsBlocked(string d) { for (string x = d; x.Contains('.'); x = x[(x.IndexOf('.') + 1)..]) if (_blocked.Contains(x)) return true; return false; }
    public bool IsAdult(string d) { for (string x = d; x.Contains('.'); x = x[(x.IndexOf('.') + 1)..]) if (_adult.Contains(x)) return true; return false; }
    public bool IpBlocked(string ip) => _ips.Contains(ip);

    public JsonObject State() => new()
    {
        ["websitesBlocked"] = _blocked.Count, ["adultSites"] = _adult.Count, ["ipsBlocked"] = _ips.Count,
        ["adultListDate"] = _adultDate == default ? "" : _adultDate.ToString("o"), ["error"] = _error,
    };

    public string Apply(WebGuard.Policy p, IEnumerable<string> maliciousDomains, IEnumerable<string> c2Ips, bool force, IEnumerable<string> vpnDomains = null)
    {
        if (!OperatingSystem.IsWindows()) return "not Windows";
        Directory.CreateDirectory(Dir);
        _error = "";
        // ---- websites
        var dom = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (p.Enabled && p.BlockMalicious)
            foreach (var d in maliciousDomains) { var x = d.Trim().TrimEnd('.').ToLowerInvariant(); if (x.Contains('.') && !IsShared(x) && !IPAddress.TryParse(x, out _)) dom.Add(x); }
        if (p.Enabled && p.BlockAdult) { LoadAdult(); dom.UnionWith(_adult.Where(a => !IsShared(a))); }
        else _adult = new(StringComparer.OrdinalIgnoreCase);
        if (p.Enabled && p.BlockMalicious) foreach (var g in new[] { "onion.to", "onion.ws", "onion.ly", "onion.pet", "onion.link", "onion.city", "onion.cab", "onion.direct", "onion.sh", "onion.dog", "tor2web.org", "tor2web.io", "onion.re" }) dom.Add(g);
        // VPN websites (policy "Block VPN clients"): their own sites, so the clients cannot be downloaded or sign in.
        foreach (var v in vpnDomains ?? Enumerable.Empty<string>()) { var x = v.Trim().TrimEnd('.').ToLowerInvariant(); if (x.Contains('.') && !IsShared(x)) { dom.Add(x); dom.Add("www." + x); } }
        if (dom.Count > 250_000) dom = dom.Take(250_000).ToHashSet(StringComparer.OrdinalIgnoreCase);
        string key = dom.Count + ":" + string.Join(",", dom.OrderBy(x => x).Take(20));
        bool tampered = false;
        try { tampered = dom.Count > 0 && !File.ReadAllText(HostsPath).Contains(Begin); } catch { }
        if (force || tampered || key != _lastHostsHash)
        {
            try { WriteHosts(dom); _lastHostsHash = key; _blocked = dom; }
            catch (Exception e) { _error = "hosts file: " + e.Message; }
            SetBrowserDoh(dom.Count > 0);
        }
        // ---- addresses
        var ips = new HashSet<string>();
        if (p.Enabled && p.BlockMalicious)
            foreach (var ip in c2Ips) if (IPAddress.TryParse(ip, out var a) && a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && !IsPrivate(a)) ips.Add(a.ToString());
        string ikey = string.Join(",", ips.OrderBy(x => x));
        if (force || ikey != _lastIpsKey)
        {
            try { SetFirewall(ips); _lastIpsKey = ikey; _ips = ips; }
            catch (Exception e) { _error += (_error.Length > 0 ? "; " : "") + "firewall: " + e.Message; }
        }
        File.WriteAllText(StateFile, State().ToJsonString());
        return $"{(p.Enabled ? "on" : "off")}, {_blocked.Count} websites and {_ips.Count} addresses blocked" + (_error.Length > 0 ? " (" + _error + ")" : "");
    }

    static bool IsPrivate(IPAddress a) { var b = a.GetAddressBytes(); return b[0] == 10 || b[0] == 127 || b[0] == 0 || (b[0] == 192 && b[1] == 168) || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 169 && b[1] == 254); }

    void LoadAdult()
    {
        bool stale = !File.Exists(AdultCache) || DateTime.UtcNow - File.GetLastWriteTimeUtc(AdultCache) > TimeSpan.FromDays(7);
        if (stale)
        {
            try
            {
                using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
                http.DefaultRequestHeaders.UserAgent.ParseAdd("EFD-Agent");
                string text = http.GetStringAsync(AdultUrl).GetAwaiter().GetResult();
                var list = text.Split('\n').Select(l => l.Trim()).Where(l => l.StartsWith("0.0.0.0 ")).Select(l => l[8..].Split('#')[0].Trim().ToLowerInvariant())
                    .Where(d => d.Contains('.') && d != "0.0.0.0").Distinct().ToList();
                if (list.Count > 1000) File.WriteAllLines(AdultCache, list);
            }
            catch (Exception e) { _error = "adult list download failed (" + e.Message + "); using the cached list"; }
        }
        if (File.Exists(AdultCache) && (_adult.Count == 0 || File.GetLastWriteTimeUtc(AdultCache) != _adultDate))
        {
            _adult = new HashSet<string>(File.ReadLines(AdultCache).Select(l => l.Trim()).Where(l => l.Length > 3), StringComparer.OrdinalIgnoreCase);
            _adultDate = File.GetLastWriteTimeUtc(AdultCache);
        }
    }

    static void WriteHosts(HashSet<string> dom)
    {
        string path = HostsPath;
        string text = File.Exists(path) ? File.ReadAllText(path) : "";
        int b = text.IndexOf(Begin, StringComparison.Ordinal), e = text.IndexOf(End, StringComparison.Ordinal);
        if (b >= 0 && e > b) text = text[..b].TrimEnd('\r', '\n') + "\r\n" + text[(e + End.Length)..].TrimStart('\r', '\n');
        else if (!File.Exists(path + ".efd-backup") && File.Exists(path)) File.Copy(path, path + ".efd-backup");
        var sb = new StringBuilder(text.TrimEnd('\r', '\n'));
        if (dom.Count > 0)
        {
            sb.Append("\r\n\r\n").Append(Begin).Append("\r\n# ").Append(dom.Count).Append(" websites blocked by company policy (malicious and/or adult). Updated ").Append(DateTime.UtcNow.ToString("u")).Append("\r\n");
            foreach (var d in dom.OrderBy(x => x, StringComparer.Ordinal)) sb.Append("0.0.0.0 ").Append(d).Append("\r\n");
            sb.Append(End).Append("\r\n");
        }
        else sb.Append("\r\n");
        string tmp = path + ".efd-tmp";
        File.WriteAllText(tmp, sb.ToString(), new UTF8Encoding(false));
        if (File.Exists(path) && File.GetAttributes(path).HasFlag(FileAttributes.ReadOnly)) File.SetAttributes(path, File.GetAttributes(path) & ~FileAttributes.ReadOnly);
        File.Copy(tmp, path, true); File.Delete(tmp);
        Run("ipconfig.exe", "/flushdns");
    }

    // While website blocking is on, browsers must resolve through Windows (and so the hosts file), not their own DoH.
    static void SetBrowserDoh(bool block)
    {
        if (!OperatingSystem.IsWindows()) return;
        string marker = Path.Combine(Dir, "doh_policy_set");
        try
        {
            if (block)
            {
                foreach (var k in new[] { @"SOFTWARE\Policies\Google\Chrome", @"SOFTWARE\Policies\Microsoft\Edge", @"SOFTWARE\Policies\BraveSoftware\Brave" })
                    using (var r = Microsoft.Win32.Registry.LocalMachine.CreateSubKey(k)) r.SetValue("DnsOverHttpsMode", "off");
                using (var f = Microsoft.Win32.Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS")) { f.SetValue("Enabled", 0, Microsoft.Win32.RegistryValueKind.DWord); f.SetValue("Locked", 1, Microsoft.Win32.RegistryValueKind.DWord); }
                File.WriteAllText(marker, DateTime.UtcNow.ToString("o"));
            }
            else if (File.Exists(marker))
            {
                foreach (var k in new[] { @"SOFTWARE\Policies\Google\Chrome", @"SOFTWARE\Policies\Microsoft\Edge", @"SOFTWARE\Policies\BraveSoftware\Brave" })
                    using (var r = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(k, true)) r?.DeleteValue("DnsOverHttpsMode", false);
                Microsoft.Win32.Registry.LocalMachine.DeleteSubKeyTree(@"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", false);
                File.Delete(marker);
            }
        }
        catch { }
    }

    static void SetFirewall(HashSet<string> ips)
    {
        Run("netsh.exe", "advfirewall", "firewall", "delete", "rule", "name=" + RuleName);
        foreach (var chunk in ips.OrderBy(x => x).Chunk(400))
        {
            int code = Run("netsh.exe", "advfirewall", "firewall", "add", "rule", "name=" + RuleName, "dir=out", "action=block", "enable=yes", "profile=any",
                "description=Command-and-control addresses blocked by EFD Web & App Protection", "remoteip=" + string.Join(",", chunk));
            if (code != 0) throw new InvalidOperationException("netsh exit code " + code);
        }
    }

    static int Run(string exe, params string[] args)
    {
        var psi = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi);
        if (p == null) return -1;
        p.StandardOutput.ReadToEnd(); p.WaitForExit(30000);
        return p.HasExited ? p.ExitCode : -1;
    }
}

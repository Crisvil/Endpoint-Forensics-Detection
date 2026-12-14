using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace EFD.Shared;

/// <summary>
/// VPN blocking policy: the commercial and open-source VPN clients EFD blocks on endpoints when
/// "Block VPN clients" is on. The list is edited by the administrator (EFD Admin Console > Settings, or the
/// EFD Dashboard Settings on a stand-alone PC). One line per product in the editor:
///     Name | program names (wildcards allowed) | websites
/// e.g. "NordVPN | nordvpn*.exe, nordsec*.exe | nordvpn.com, nordcdn.com".
/// The EFD Agent then stops the programs when they start, stops and disables their Windows services,
/// moves their installers out of Downloads into the EFD quarantine (also when the user downloads them again)
/// and blocks the websites, so the client can be neither installed nor used. Company VPNs (for example
/// Cisco Secure Client, GlobalProtect, FortiClient) are deliberately NOT on the default list.
/// </summary>
public sealed class VpnVendor
{
    public string Name = "";
    public string[] Programs = Array.Empty<string>();
    public string[] Domains = Array.Empty<string>();
    public bool OpenSource;

    public static readonly VpnVendor[] Defaults =
    {
        // ---- commercial
        V("NordVPN", "nordvpn*.exe, nordsec*.exe, nordupdateservice.exe", "nordvpn.com, nordcdn.com, nordvpn.net"),
        V("ExpressVPN", "expressvpn*.exe, xvclient.exe", "expressvpn.com, expressvpn.net, expressapisv2.net"),
        V("Surfshark", "surfshark*.exe", "surfshark.com, surfshark.net"),
        V("Proton VPN", "protonvpn*.exe, proton.vpn*.exe", "protonvpn.com, protonvpn.net"),
        V("CyberGhost", "cyberghost*.exe", "cyberghostvpn.com, cyberghost.com"),
        V("Private Internet Access", "pia-*.exe, pia_*.exe, privateinternetaccess*.exe", "privateinternetaccess.com, piaservers.net"),
        V("IPVanish", "ipvanish*.exe", "ipvanish.com"),
        V("Windscribe", "windscribe*.exe", "windscribe.com, windscribe.net"),
        V("TunnelBear", "tunnelbear*.exe", "tunnelbear.com"),
        V("Hotspot Shield", "hotspotshield*.exe, hsscp*.exe, hssvc*.exe, hydra*.exe", "hotspotshield.com, hsselite.com"),
        V("hide.me", "hide.me*.exe, hideme*.exe", "hide.me"),
        V("PureVPN", "purevpn*.exe", "purevpn.com"),
        V("VyprVPN", "vyprvpn*.exe", "vyprvpn.com, goldenfrog.com"),
        V("Atlas VPN", "atlasvpn*.exe", "atlasvpn.com"),
        V("Mullvad VPN", "mullvad*.exe", "mullvad.net"),
        V("PrivadoVPN", "privado*.exe", "privadovpn.com"),
        V("Avast SecureLine / AVG Secure VPN", "vpnsvc.exe, secureline*.exe, avgvpn*.exe", "avast.com/secureline-vpn"),
        V("Norton / Avira / Bitdefender / Kaspersky VPN", "nortonvpn*.exe, avira.vpn*.exe, bdvpn*.exe, ksde*.exe", ""),
        V("Hola VPN", "hola*.exe", "hola.org"),
        V("Urban VPN", "urbanvpn*.exe, urban-vpn*.exe", "urban-vpn.com"),
        V("Betternet / Touch VPN", "betternet*.exe, touchvpn*.exe", "betternet.co, touchvpn.net"),
        V("Psiphon", "psiphon*.exe", "psiphon.ca, psiphon3.com"),
        V("Ultrasurf", "ultrasurf*.exe", "ultrasurf.us"),
        V("Cloudflare WARP", "warp-svc.exe, cloudflare warp.exe, warp-cli.exe", "cloudflarewarp.com"),
        // ---- open source
        O("OpenVPN", "openvpn*.exe, openvpnserv*.exe, openvpn-gui.exe, openvpnconnect*.exe", "openvpn.net, swupdate.openvpn.org"),
        O("WireGuard", "wireguard*.exe, wg.exe", "wireguard.com, download.wireguard.com"),
        O("SoftEther VPN", "vpnclient*.exe, vpncmgr*.exe, vpnsmgr*.exe, softether*.exe", "softether.org, softether-download.com"),
        O("OpenConnect", "openconnect*.exe", "openconnect-gui.org"),
        O("Outline", "outline*.exe", "getoutline.org"),
        O("Shadowsocks", "shadowsocks*.exe, sslocal*.exe, ss-local*.exe", "shadowsocks.org"),
        O("V2Ray / Xray / v2rayN", "v2ray*.exe, xray*.exe, v2rayn*.exe, nekoray*.exe, hiddify*.exe, clash*.exe", "v2ray.com, v2fly.org, xtls.github.io"),
        O("Lantern", "lantern*.exe", "getlantern.org, lantern.io"),
        O("Tinc / ZeroTier / SoftEther-like overlays", "tincd*.exe, zerotier*.exe", "zerotier.com, tinc-vpn.org"),
    };

    static VpnVendor V(string n, string p, string d) => new() { Name = n, Programs = Split(p), Domains = Split(d).Where(x => !x.Contains('/')).ToArray() };
    static VpnVendor O(string n, string p, string d) { var v = V(n, p, d); v.OpenSource = true; return v; }
    static string[] Split(string s) => (s ?? "").Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(x => x.ToLowerInvariant()).Distinct().ToArray();

    // ------------------------------------------------------------------ text form (one line per product)
    public static string ToText(IEnumerable<VpnVendor> list) =>
        string.Join("\n", list.Select(v => $"{v.Name} | {string.Join(", ", v.Programs)} | {string.Join(", ", v.Domains)}"));

    public static List<VpnVendor> FromText(string text)
    {
        var res = new List<VpnVendor>();
        foreach (var raw in (text ?? "").Split('\n'))
        {
            var l = raw.Trim();
            if (l.Length == 0 || l.StartsWith("#")) continue;
            var p = l.Split('|');
            var v = V(p[0].Trim(), p.Length > 1 ? p[1] : "", p.Length > 2 ? p[2] : "");
            if (v.Name.Length > 0 && (v.Programs.Length > 0 || v.Domains.Length > 0)) res.Add(v);
        }
        return res;
    }

    public static JsonArray ToJson(IEnumerable<VpnVendor> list)
    {
        var a = new JsonArray();
        foreach (var v in list)
            a.Add(new JsonObject { ["name"] = v.Name, ["programs"] = new JsonArray(v.Programs.Select(x => (JsonNode)x).ToArray()), ["domains"] = new JsonArray(v.Domains.Select(x => (JsonNode)x).ToArray()) });
        return a;
    }

    public static List<VpnVendor> FromJson(JsonNode n)
    {
        if (n is not JsonArray a) return Defaults.ToList();
        var res = new List<VpnVendor>();
        foreach (var x in a)
        {
            if (x is not JsonObject o) continue;
            string[] Arr(string k) => o[k] is JsonArray ja ? ja.Select(y => y?.ToString() ?? "").Where(y => y.Length > 0).Select(y => y.ToLowerInvariant()).ToArray() : Array.Empty<string>();
            var v = new VpnVendor { Name = o["name"]?.ToString() ?? "", Programs = Arr("programs"), Domains = Arr("domains") };
            if (v.Name.Length > 0) res.Add(v);
        }
        return res;
    }

    // ------------------------------------------------------------------ matching
    Regex[] _re;
    Regex[] Patterns => _re ??= Programs.Select(p => new Regex("^" + Regex.Escape(p).Replace("\\*", ".*").Replace("\\?", ".") + "$", RegexOptions.IgnoreCase)).ToArray();

    /// <summary>True when a program (file name such as "nordvpn.exe") belongs to this product.</summary>
    public bool MatchesProgram(string fileName) => !string.IsNullOrEmpty(fileName) && Patterns.Any(r => r.IsMatch(fileName));

    string Key => Regex.Replace(Name.Split('/')[0], "[^A-Za-z0-9]", "").ToLowerInvariant();

    /// <summary>True when a downloaded file looks like this product's installer: its name matches a program
    /// pattern, contains the product name (e.g. "NordVPNSetup.exe", "ProtonVPN_v3.2.exe", "openvpn-connect-3.msi"),
    /// or its version information names the product.</summary>
    public bool MatchesInstaller(string fileName, string productInfo)
    {
        if (MatchesProgram(fileName)) return true;
        string f = Regex.Replace(fileName ?? "", "[^A-Za-z0-9]", "").ToLowerInvariant();
        if (Key.Length >= 5 && f.Contains(Key)) return true;
        foreach (var p in Programs)
        {
            string stem = Regex.Replace(p.Split('*')[0].Replace(".exe", ""), "[^a-z0-9]", "");
            if (stem.Length >= 6 && f.Contains(stem)) return true;
        }
        string info = Regex.Replace(productInfo ?? "", "[^A-Za-z0-9]", "").ToLowerInvariant();
        return info.Length > 0 && Key.Length >= 5 && info.Contains(Key);
    }

    public bool MatchesDomain(string host)
    {
        string h = (host ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        return Domains.Any(d => h == d || h.EndsWith("." + d));
    }

    public const string DefaultBlockMessage =
        "Be aware: you can't access or view this site or app. It is blocked by your organization's security policy. Contact your IT Administrator for any concern.";
}

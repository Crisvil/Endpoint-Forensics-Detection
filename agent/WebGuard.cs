using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;

namespace EFD.Agent;

/// <summary>
/// Web and app protection (Windows). While the user browses and starts programs, every domain looked up,
/// every remote address connected to, every newly started program and every new download is checked locally
/// against the EFD threat-intel store (IOC list, known-bad SHA-256 hashes, Tor relays, darkweb patterns) and,
/// when blocking is on, the adult-site list. Blocking (see WebBlock.cs) uses Windows' own mechanisms: the hosts
/// file for websites, Windows Firewall for addresses, EFD quarantine for downloads, and stopping known malware.
/// Traffic and page content are never read or recorded; only the unsafe results go to the EFD Admin Console.
///   Sources: the Windows DNS Client event log (turned on by the agent), the TCP connection table, and
///   the process list (new processes every 2 s).
/// </summary>
public sealed class WebGuard
{
    readonly ILogger _log;
    readonly Action<JsonObject> _emit;
    public WebGuard(ILogger log, Action<JsonObject> emit) { _log = log; _emit = emit; }

    // ------------------------------------------------------------ settings and statistics
    public static string PolicyFile => Path.Combine(Response.StateDir, "webguard.json");

    /// <summary>Settings from webguard.json (written by the EFD Admin Console through the agent, or by the EFD Dashboard).</summary>
    public sealed class Policy
    {
        public bool Enabled = true, BlockMalicious = true, BlockAdult = true, BlockAnonymizers = false, KillMalware = true;
        public string Downloads = "malicious";   // off | malicious | risky
        public string SetBy = "", SetUtc = "";
        // VPN clients (commercial and open source): list edited by the administrator, see shared/VpnVendors.cs.
        public bool BlockVpn;
        public bool VpnManaged;                  // set by the EFD Admin Console's global policy (Settings)
        public List<EFD.Shared.VpnVendor> VpnVendors = EFD.Shared.VpnVendor.Defaults.ToList();
        // Text of the EFD block notice shown to the user.
        public string BlockMessage = EFD.Shared.VpnVendor.DefaultBlockMessage;
        // AI / LLM tools (round 11): "flag" reports tools not on the sanctioned list, "block" also stops their programs and
        // blocks their websites, "off" ignores them. The sanctioned list comes from EFD Admin Console > Settings.
        public string AiMode = "flag";
        public List<string> SanctionedAi = new();
        public bool Blocking => Enabled && (BlockMalicious || BlockAdult || BlockAnonymizers || KillMalware || BlockVpn || Downloads != "off");
        public static Policy Load()
        {
            var p = new Policy();
            try
            {
                if (!File.Exists(PolicyFile)) return p;
                var j = JsonNode.Parse(File.ReadAllText(PolicyFile));
                bool B(string k, bool d) { try { return j?[k] is JsonNode n ? n.GetValue<bool>() : d; } catch { return d; } }
                p.Enabled = B("enabled", true); p.BlockMalicious = B("blockMalicious", true); p.BlockAdult = B("blockAdult", true);
                p.BlockAnonymizers = B("blockAnonymizers", false); p.KillMalware = B("killMalware", true);
                string dl = j?["downloads"]?.ToString() ?? "malicious"; p.Downloads = dl is "off" or "malicious" or "risky" ? dl : "malicious";
                p.SetBy = j?["setBy"]?.ToString() ?? ""; p.SetUtc = j?["setUtc"]?.ToString() ?? "";
                p.BlockVpn = B("blockVpn", false); p.VpnManaged = B("vpnManaged", false);
                if (j?["vpnVendors"] is JsonArray va) p.VpnVendors = EFD.Shared.VpnVendor.FromJson(va);
                string bm = j?["blockMessage"]?.ToString() ?? ""; if (bm.Trim().Length > 0) p.BlockMessage = bm.Trim();
                string am = j?["aiMode"]?.ToString() ?? "flag"; p.AiMode = am is "off" or "flag" or "block" ? am : "flag";
                if (j?["sanctionedAi"] is JsonArray sa) p.SanctionedAi = sa.Select(x => x?.ToString() ?? "").Where(x => x.Trim().Length > 1).Select(x => x.Trim()).Take(400).ToList();
            }
            catch { }
            return p;
        }
        public JsonObject ToJson() => new()
        {
            ["enabled"] = Enabled, ["blockMalicious"] = BlockMalicious, ["blockAdult"] = BlockAdult, ["blockAnonymizers"] = BlockAnonymizers,
            ["killMalware"] = KillMalware, ["downloads"] = Downloads, ["setBy"] = SetBy, ["setUtc"] = SetUtc,
            ["blockVpn"] = BlockVpn, ["vpnManaged"] = VpnManaged, ["vpnVendors"] = EFD.Shared.VpnVendor.ToJson(VpnVendors), ["blockMessage"] = BlockMessage,
            ["aiMode"] = AiMode, ["sanctionedAi"] = new JsonArray(SanctionedAi.Select(x => (JsonNode)x).ToArray()),
        };
        /// <summary>Short form for the heartbeat (the vendor list itself is not repeated every 10 seconds).</summary>
        public JsonObject Summary()
        {
            var o = ToJson(); o.Remove("vpnVendors"); o["vpnVendorCount"] = VpnVendors.Count; o.Remove("sanctionedAi"); o["sanctionedAiCount"] = SanctionedAi.Count; return o;
        }
    }
    Policy _policy = Policy.Load();
    DateTime _policyStamp;
    public static bool Enabled() => Policy.Load().Enabled;

    long _domains, _apps, _conns, _downloads, _unsafe, _blocked;
    readonly DateTime _since = DateTime.UtcNow;
    public JsonObject Stats()
    {
        var o = _policy.Summary();
        o["since"] = _since.ToString("o"); o["domainsChecked"] = _domains; o["appsChecked"] = _apps; o["connectionsChecked"] = _conns;
        o["downloadsChecked"] = _downloads; o["unsafe"] = _unsafe; o["blocked"] = _blocked;
        o["iocs"] = _domainIoc.Count + _ipIoc.Count + _hashIoc.Count + _relays.Count;
        o["blocking"] = _block.State();
        return o;
    }

    // ------------------------------------------------------------ threat intel (reloaded when the files change)
    Dictionary<string, string> _domainIoc = new(StringComparer.OrdinalIgnoreCase), _ipIoc = new(), _hashIoc = new(StringComparer.OrdinalIgnoreCase), _nameIoc = new(StringComparer.OrdinalIgnoreCase);
    HashSet<string> _relays = new();
    DateTime _loadedStamp;

    static readonly string[] Tor2Web = { "onion.to", "onion.ws", "onion.ly", "onion.pet", "onion.link", "onion.city", "onion.cab", "onion.direct", "onion.sh", "onion.dog", "tor2web.org", "tor2web.io", "onion.re" };

    void LoadIntel()
    {
        try
        {
            string scripts = Runner.ScriptsDir();
            string ioc = EFD.Shared.SignaturePack.IocFile(scripts), hashes = EFD.Shared.SignaturePack.HashFile(scripts), relays = EFD.Shared.SignaturePack.RelayFile(scripts);
            var stamp = new[] { ioc, hashes, relays }.Where(f => f != null && File.Exists(f)).Select(File.GetLastWriteTimeUtc).DefaultIfEmpty(DateTime.MinValue).Max();
            if (stamp == _loadedStamp && _loadedStamp != default) return;
            var dom = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); var ips = new Dictionary<string, string>();
            var hs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var rel = new HashSet<string>();
            if (ioc != null && File.Exists(ioc))
                foreach (var r in Csv.Read(ioc))
                {
                    string t = (r.GetValueOrDefault("Type") ?? "").Trim().ToLowerInvariant(), v = (r.GetValueOrDefault("Value") ?? "").Trim(), d = r.GetValueOrDefault("Description") ?? "threat intel";
                    if (v.Length == 0 || t.StartsWith("#")) continue;
                    switch (t)
                    {
                        case "domain": if (!WebBlock.IsShared(v)) dom[v.TrimEnd('.').ToLowerInvariant()] = d; break;
                        case "ip": ips[v] = d; break;
                        case "url":
                            if (Uri.TryCreate(v, UriKind.Absolute, out var u) && u.Host.Length > 0)
                            {
                                if (IPAddress.TryParse(u.Host, out _)) ips.TryAdd(u.Host, "Malware URL host: " + d);
                                else if (!WebBlock.IsShared(u.Host)) dom.TryAdd(u.Host.ToLowerInvariant(), "Malware URL host: " + d);
                            }
                            break;
                        case "sha256": hs[v] = d; break;
                        case "filename": names[v] = d; break;
                    }
                }
            if (hashes != null && File.Exists(hashes))
                foreach (var l in File.ReadLines(hashes)) { var x = l.Trim().Split(new[] { ' ', ',', '\t' }, 2)[0]; if (x.Length == 64) hs.TryAdd(x, "Known-bad hash list"); }
            if (relays != null && File.Exists(relays))
                foreach (var l in File.ReadLines(relays)) { var x = l.Trim(); if (x.Length > 6 && !x.StartsWith("#")) rel.Add(x); }
            _domainIoc = dom; _ipIoc = ips; _hashIoc = hs; _nameIoc = names; _relays = rel; _loadedStamp = stamp;
            _log.LogInformation("Web & app protection: {d} domains, {i} IPs, {h} hashes, {r} Tor relays loaded", dom.Count, ips.Count, hs.Count, rel.Count);
        }
        catch (Exception e) { _log.LogWarning("Web & app protection could not load threat intel: {m}", e.Message); }
    }

    // ------------------------------------------------------------ verdicts
    readonly ConcurrentDictionary<string, DateTime> _seen = new();
    bool Fresh(string key) { var now = DateTime.UtcNow; if (_seen.TryGetValue(key, out var t) && now - t < TimeSpan.FromHours(1)) return false; _seen[key] = now; if (_seen.Count > 20000) _seen.Clear(); return true; }

    readonly ConcurrentDictionary<string, DateTime> _noticeSeen = new();

    void Report(string kind, string severity, string target, string verdict, string process, string detail, bool blocked = false)
    {
        string key = kind + "|" + target + "|" + process;
        if (!Fresh(key))
        {
            // Already reported this hour: the console is not told again, but a new attempt still gets the block notice.
            if (blocked && FreshNotice(kind + "|" + target)) Response.NotifyBlock(kind, target, verdict, _policy.BlockMessage, NewIncident());
            return;
        }
        Interlocked.Increment(ref _unsafe);
        string incident = blocked ? NewIncident() : "";
        if (blocked) { Interlocked.Increment(ref _blocked); verdict = "Blocked: " + verdict; }
        var ev = new JsonObject
        {
            ["time"] = DateTime.UtcNow.ToString("o"), ["kind"] = kind, ["severity"] = severity, ["target"] = target, ["verdict"] = verdict,
            ["process"] = process ?? "", ["detail"] = (detail ?? "") + (incident.Length > 0 ? " | Incident " + incident : ""), ["user"] = ConsoleUser(), ["blocked"] = blocked,
            ["incident"] = incident,
        };
        Emit(ev);
        string what = kind switch { "app" => "program", "connection" => "connection", "download" => "download", "vpn" => "VPN client", "ransomware" => "ransomware activity", "yara" => "file", _ => "website" };
        if (blocked)
        {
            FreshNotice(kind + "|" + target);
            Response.NotifyBlock(kind, target, verdict, _policy.BlockMessage, incident);
            Response.Notify("EFD blocked " + (kind == "vpn" ? "a VPN client" : "an unsafe " + what), $"{verdict}\n{target}\nIncident {incident}. Your IT administrator has been notified.");
        }
        else if (severity is "Critical" or "High")
            Response.Notify("EFD: unsafe " + what + " detected",
                $"{verdict}\n{target}" + (string.IsNullOrEmpty(process) ? "" : $" ({process})") + "\nYour IT administrator has been notified.");
    }

    bool FreshNotice(string key) { var now = DateTime.UtcNow; if (_noticeSeen.TryGetValue(key, out var t) && now - t < TimeSpan.FromSeconds(60)) return false; _noticeSeen[key] = now; if (_noticeSeen.Count > 5000) _noticeSeen.Clear(); return true; }

    public static string NewIncident() => "EFD-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + "-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(2));

    /// <summary>Sends one event to the EFD Admin Console (right away for Critical/High) and adds it to the local
    /// events.csv, which the EFD Dashboard watches for its live alerts.</summary>
    public void Emit(JsonObject ev)
    {
        _emit(ev);
        try
        {
            string dir = Path.Combine(Response.StateDir, "webguard"); Directory.CreateDirectory(dir);
            string f = Path.Combine(dir, "events.csv"); bool head = !File.Exists(f);
            string Q(string s) => "\"" + (s ?? "").Replace("\"", "\"\"").Replace("\r", " ").Replace("\n", " ") + "\"";
            lock (_csvLock)
                File.AppendAllText(f, (head ? "TimeUtc,Kind,Severity,Target,Verdict,Process,Detail\r\n" : "") +
                    string.Join(",", Q(ev["time"]?.ToString()), Q(ev["kind"]?.ToString()), Q(ev["severity"]?.ToString()), Q(ev["target"]?.ToString()), Q(ev["verdict"]?.ToString()), Q(ev["process"]?.ToString()), Q(ev["detail"]?.ToString())) + "\r\n");
        }
        catch { }
    }
    static readonly object _csvLock = new();

    /// <summary>Used by the real-time ransomware / YARA guard: reports through the same path (console + Dashboard + tray).</summary>
    public void ReportExternal(string kind, string severity, string target, string verdict, string process, string detail, bool blocked) =>
        Report(kind, severity, target, verdict, process, detail, blocked);

    public void CheckDomain(string name, string process)
    {
        if (string.IsNullOrWhiteSpace(name)) return;
        string d = name.Trim().TrimEnd('.').ToLowerInvariant();
        if (d.Length < 3 || d.EndsWith(".local") || d.EndsWith(".arpa") || !d.Contains('.')) return;
        Interlocked.Increment(ref _domains);
        if (d.EndsWith(".onion")) { Report("dns", "High", d, "Darkweb: an onion (Tor hidden service) address was looked up", process, "Onion addresses only open through Tor; check whether Tor use is approved."); return; }
        if (Tor2Web.Any(g => d == g || d.EndsWith("." + g)) || d.Contains("tor2web")) { Report("dns", "High", d, "Darkweb: tor2web gateway (opens onion sites from a normal browser)", process, "", _block.IsBlocked(d)); return; }
        bool blockMal = _policy.Enabled && _policy.BlockMalicious;
        // exact domain or any parent domain on the IOC list
        for (string x = d; x.Contains('.'); x = x[(x.IndexOf('.') + 1)..])
            if (_domainIoc.TryGetValue(x, out var why)) { Report("dns", "High", d, "Unsafe website: on the threat-intel list", process, why, blockMal && _block.IsBlocked(d)); return; }
        if (_policy.Enabled && _policy.BlockVpn && _policy.VpnVendors.FirstOrDefault(v => v.MatchesDomain(d)) is EFD.Shared.VpnVendor vv)
        { Report("vpn", "Medium", d, $"VPN website ({vv.Name}) - VPN clients are not allowed by company policy", process, "VPN blocking policy", _block.IsBlocked(d)); return; }
        if (EFD.Shared.ThreatCatalog.PoolOf(d) is string pool)
        { Report("crypto", "High", d, "Cryptocurrency mining pool looked up (crypto miner on this computer?)", process, "Mining pool " + pool, blockMal && _block.IsBlocked(d)); return; }
        if (EFD.Shared.ThreatCatalog.AiByDomain(d) is EFD.Shared.ThreatCatalog.AiTool ai)
        {
            if (_policy.AiMode != "off" && !EFD.Shared.ThreatCatalog.Sanctioned(ai, _policy.SanctionedAi))
                Report("ai", "Low", d, $"AI / LLM service not on the sanctioned list: {ai.Name} ({ai.Kind})", process,
                    "Unsanctioned AI use (company data may be pasted into it). Add it to the sanctioned AI list in EFD Admin Console > Settings if it is approved.",
                    _policy.AiMode == "block" && _block.IsBlocked(d));
            return;
        }
        if (_policy.Enabled && _policy.BlockAdult && _block.IsAdult(d))
        { Report("dns", "Medium", d, "Adult website (company policy)", process, "Adult-site list", _block.IsBlocked(d)); return; }
        double dga = EFD.Shared.ThreatCatalog.DgaScore(d);
        if (dga >= 0.7)
            Report("c2", "Medium", d, $"Random-looking domain name (possible botnet DGA, score {dga:0.00})", process, "Botnets generate random domain names to find their command-and-control server.");
        // Regular lookups of the same name by the same program (DNS beaconing).
        string pn = process?.Split(' ')[0] ?? "";
        if (pn.Length > 0 && !EFD.Shared.ThreatCatalog.QuietProcess(pn))
        {
            var (beacon, n, mean, jit) = _beacons.Observe("dns|" + pn + "|" + d, DateTime.UtcNow);
            if (beacon) Report("c2", dga >= 0.5 ? "High" : "Medium", d, $"Beaconing: {pn} looks up {d} every {mean:0} s (jitter {jit:0.00}, {n} times)", process,
                "Malware checks in with its command-and-control server at a fixed interval. Confirm what the program is and whether the destination is expected.");
        }
    }

    readonly EFD.Shared.ThreatCatalog.BeaconTracker _beacons = new();

    public void CheckIp(string ip, string process) => CheckIp(ip, 0, process, null);

    public void CheckIp(string ip, int port, string process, string exePath)
    {
        Interlocked.Increment(ref _conns);
        string pn = process?.Split(' ')[0] ?? "";
        if (port > 0 && Array.IndexOf(EFD.Shared.ThreatCatalog.MiningPorts, port) >= 0 && !EFD.Shared.ThreatCatalog.QuietProcess(pn))
            Report("crypto", "Medium", ip + ":" + port, "Connection on a common crypto-mining pool port", process, "Port " + port + " is used by stratum mining pools; check the program.");
        if (port > 0 && pn.Length > 0 && !EFD.Shared.ThreatCatalog.QuietProcess(pn))
        {
            var (beacon, n, mean, jit) = _beacons.Observe("ip|" + pn + "|" + ip + ":" + port, DateTime.UtcNow);
            if (beacon)
            {
                bool risky = _ipIoc.ContainsKey(ip) || Array.IndexOf(EFD.Shared.ThreatCatalog.C2Ports, port) >= 0 ||
                             (exePath != null && UserFolders.Any(f => exePath.Contains(f, StringComparison.OrdinalIgnoreCase)));
                Report("c2", risky ? "High" : "Medium", ip + ":" + port, $"Beaconing: {pn} connects to {ip}:{port} every {mean:0} s (jitter {jit:0.00}, {n} connections)", process,
                    (exePath ?? "") + (risky ? " | program in a user folder, a known C2 port or a threat-intel address" : "") + " | Regular check-ins are typical of botnets and remote-access trojans.");
            }
        }
        if (_ipIoc.TryGetValue(ip, out var why))
        {
            bool c2 = Regex.IsMatch(why, "c2|c&c|botnet|feodo|command", RegexOptions.IgnoreCase);
            Report("connection", c2 ? "Critical" : "High", ip, c2 ? "Connection to a known command-and-control server" : "Connection to an address on the threat-intel list", process,
                why + (_block.IpBlocked(ip) ? " | Windows Firewall rule 'EFD Web Protection' blocks further traffic to it" : ""), _block.IpBlocked(ip));
        }
        else if (_relays.Contains(ip))
            Report("connection", "Medium", ip, "Connection to a Tor relay (anonymizer / darkweb traffic)", process, "Tor relay list");
    }

    static readonly string[] UserFolders = { @"\Downloads\", @"\AppData\Local\Temp\", @"\Temp\", @"\Users\Public\", @"\Desktop\", @"\AppData\Roaming\" };
    readonly ConcurrentDictionary<string, string> _hashCache = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Set by the real-time guard: YARA scan of programs started from user folders.</summary>
    public Action<string> OnUserProgram;

    public void CheckApp(int pid, string name, string path)
    {
        Interlocked.Increment(ref _apps);
        if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;
        string proc = $"{name} (PID {pid})";
        string fn = Path.GetFileName(path);
        if (_policy.Enabled && _policy.BlockVpn && VpnOf(fn) is EFD.Shared.VpnVendor vpn && !IsEfdOrSystem(path))
        {
            bool stop = StopProcess(pid);
            bool portable = UserFolders.Any(f => path.Contains(f, StringComparison.OrdinalIgnoreCase));
            if (stop && portable) _ = Response.QuarantineFileAsync(path, $"VPN blocking policy: {vpn.Name} program in a user folder");
            Report("vpn", "Medium", path, stop ? $"VPN client stopped ({vpn.Name}) - VPN clients are not allowed by company policy" + (portable ? "; the program was moved to EFD quarantine" : "")
                : $"VPN client started ({vpn.Name}) and could not be stopped", proc, "VPN blocking policy", stop);
            return;
        }
        if (_nameIoc.TryGetValue(fn, out var nwhy)) Report("app", "High", path, "Program name on the threat-intel list", proc, nwhy);
        if (EFD.Shared.ThreatCatalog.IsMinerProgram(fn))
        {
            bool stop = _policy.Enabled && _policy.KillMalware && StopProcess(pid);
            if (stop && UserFolders.Any(f => path.Contains(f, StringComparison.OrdinalIgnoreCase))) _ = Response.QuarantineFileAsync(path, "Web & app protection: crypto miner");
            Report("crypto", "High", path, stop ? "Cryptocurrency miner stopped" : "Cryptocurrency miner started", proc, "Unapproved mining uses this computer's CPU/GPU and power, and often arrives with malware.", stop);
            return;
        }
        if (EFD.Shared.ThreatCatalog.AiByProgram(fn) is EFD.Shared.ThreatCatalog.AiTool ai && _policy.AiMode != "off" && !EFD.Shared.ThreatCatalog.Sanctioned(ai, _policy.SanctionedAi))
        {
            bool stop = _policy.Enabled && _policy.AiMode == "block" && StopProcess(pid);
            Report("ai", ai.Kind == "local model runner" ? "Medium" : "Low", path, (stop ? "AI tool stopped (not sanctioned): " : "AI / LLM tool not on the sanctioned list: ") + ai.Name + " (" + ai.Kind + ")", proc,
                "Add it to the sanctioned AI list in EFD Admin Console > Settings if it is approved.", stop);
            return;
        }
        string hash = _hashCache.GetOrAdd(path + "|" + File.GetLastWriteTimeUtc(path).Ticks, _ =>
        {
            try { if (new FileInfo(path).Length > 300L * 1024 * 1024) return ""; using var s = File.OpenRead(path); return Convert.ToHexString(SHA256.HashData(s)); } catch { return ""; }
        });
        if (hash.Length == 64 && _hashIoc.TryGetValue(hash, out var hwhy))
        {
            bool stop = _policy.Enabled && _policy.KillMalware && StopProcess(pid);
            if (stop) _ = Response.QuarantineFileAsync(path, "Web & app protection: known malware started");
            Report("app", "Critical", path, stop ? "Known malware stopped and quarantined" : "Known malware started (SHA-256 on the threat-intel list)", proc, $"SHA256 {hash} | {hwhy}", stop);
            return;
        }
        if (Regex.IsMatch(fn, @"^(tor|tor-browser|torbrowser|i2p|i2pd|obfs4proxy|snowflake-client|lyrebird)\.exe$", RegexOptions.IgnoreCase))
        {
            bool stop = _policy.Enabled && _policy.BlockAnonymizers && StopProcess(pid);
            Report("app", "Medium", path, stop ? "Anonymizer (Tor / I2P) stopped by company policy" : "Anonymizer started (Tor / I2P)", proc, "SHA256 " + hash, stop);
            return;
        }
        if (UserFolders.Any(f => path.Contains(f, StringComparison.OrdinalIgnoreCase))) OnUserProgram?.Invoke(path);
        if (UserFolders.Any(f => path.Contains(f, StringComparison.OrdinalIgnoreCase)) && path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !Signed(path))
            Report("app", "Low", path, "Unsigned program started from a user folder (not known to be bad; review it)", proc, "SHA256 " + hash);
    }

    EFD.Shared.VpnVendor VpnOf(string fileName) => _policy.VpnVendors.FirstOrDefault(v => v.MatchesProgram(fileName));

    EFD.Shared.VpnVendor VpnInstaller(string path)
    {
        string ext = Path.GetExtension(path).ToLowerInvariant();
        if (!(ext is ".exe" or ".msi" or ".msix" or ".appx" or ".appxbundle" or ".msixbundle" or ".zip" or ".7z")) return null;
        string info = "";
        try { var vi = FileVersionInfo.GetVersionInfo(path); info = (vi.ProductName ?? "") + " " + (vi.CompanyName ?? "") + " " + (vi.FileDescription ?? ""); } catch { }
        if (!info.Contains("vpn", StringComparison.OrdinalIgnoreCase) && !info.Contains("tunnel", StringComparison.OrdinalIgnoreCase)) info = "";
        return _policy.VpnVendors.FirstOrDefault(v => v.MatchesInstaller(Path.GetFileName(path), info));
    }

    static bool IsEfdOrSystem(string path) =>
        path.Contains(@"\EFD\", StringComparison.OrdinalIgnoreCase) || path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase);

    /// <summary>Applies the VPN policy to what is already on the computer: stops running VPN programs and stops and
    /// disables VPN services (their original start type is kept so they are restored when the policy is turned off).</summary>
    void EnforceVpnNow()
    {
        if (!OperatingSystem.IsWindows()) return;
        string stateFile = Path.Combine(Response.StateDir, "webguard", "vpn_services.json");
        JsonObject saved = null;
        try { saved = File.Exists(stateFile) ? JsonNode.Parse(File.ReadAllText(stateFile)) as JsonObject : null; } catch { }
        saved ??= new JsonObject();
        bool on = _policy.Enabled && _policy.BlockVpn;
        try
        {
            using var services = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (on && services != null)
            {
                foreach (var name in services.GetSubKeyNames())
                {
                    using var k = services.OpenSubKey(name);
                    string img = k?.GetValue("ImagePath")?.ToString() ?? "";
                    if (img.Length == 0 || saved.ContainsKey(name)) continue;
                    string exe = Path.GetFileName(img.Trim().Trim('"').Split(new[] { ".exe" }, StringSplitOptions.None)[0].Trim('"') + ".exe");
                    var v = VpnOf(exe);
                    if (v == null || IsEfdOrSystem(img.Trim('"'))) continue;
                    int start = k.GetValue("Start") is int st ? st : 3;
                    RunQuiet("sc.exe", "stop", name);
                    RunQuiet("sc.exe", "config", name, "start=", "disabled");
                    saved[name] = new JsonObject { ["start"] = start, ["vendor"] = v.Name };
                    Report("vpn", "Medium", name + " (" + exe + ")", $"VPN service stopped and disabled ({v.Name}) - VPN clients are not allowed by company policy", "", "VPN blocking policy", true);
                }
            }
            else if (!on && saved.Count > 0)
            {
                foreach (var kv in saved)
                {
                    int start = kv.Value?["start"]?.GetValue<int>() ?? 3;
                    RunQuiet("sc.exe", "config", kv.Key, "start=", start == 2 ? "auto" : start == 4 ? "disabled" : "demand");
                }
                saved = new JsonObject();
            }
            Directory.CreateDirectory(Path.GetDirectoryName(stateFile)!);
            File.WriteAllText(stateFile, saved.ToJsonString());
        }
        catch (Exception e) { _log.LogDebug("VPN services: {m}", e.Message); }
        if (!on) return;
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                string path = null; try { path = p.MainModule?.FileName; } catch { }
                if (path == null || VpnOf(Path.GetFileName(path)) == null) continue;
                int id = p.Id; string n = p.ProcessName;
                _ = Task.Run(() => { try { CheckApp(id, n, path); } catch { } });
            }
        }
    }

    static void RunQuiet(string exe, params string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi); p?.WaitForExit(15000);
        }
        catch { }
    }

    static bool StopProcess(int pid)
    {
        try { using var p = Process.GetProcessById(pid); if (p.SessionId == 0 && p.ProcessName.Equals("svchost", StringComparison.OrdinalIgnoreCase)) return false; p.Kill(true); return true; }
        catch { return false; }
    }

    // ------------------------------------------------------------ downloads (Downloads folders of every user)
    static readonly string[] Partial = { ".crdownload", ".part", ".partial", ".tmp", ".download", ".opdownload" };
    static readonly string[] RiskyExt = { ".exe", ".msi", ".scr", ".com", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".jar", ".lnk", ".cpl", ".msix", ".appx", ".dll", ".iso", ".img", ".vhd", ".vhdx" };
    readonly ConcurrentDictionary<string, DateTime> _pendingDl = new(StringComparer.OrdinalIgnoreCase);
    readonly List<FileSystemWatcher> _dlWatchers = new();

    void WatchDownloads()
    {
        try
        {
            string users = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\", "Users");
            foreach (var u in Directory.EnumerateDirectories(users))
            {
                string dl = Path.Combine(u, "Downloads");
                if (!Directory.Exists(dl) || _dlWatchers.Any(w => w.Path.Equals(dl, StringComparison.OrdinalIgnoreCase))) continue;
                var w = new FileSystemWatcher(dl) { IncludeSubdirectories = false, NotifyFilter = NotifyFilters.FileName | NotifyFilters.Size | NotifyFilters.LastWrite };
                w.Created += (_, e) => _pendingDl[e.FullPath] = DateTime.UtcNow;
                w.Renamed += (_, e) => _pendingDl[e.FullPath] = DateTime.UtcNow;
                w.Changed += (_, e) => { if (_pendingDl.ContainsKey(e.FullPath)) _pendingDl[e.FullPath] = DateTime.UtcNow; };
                w.EnableRaisingEvents = true;
                _dlWatchers.Add(w);
            }
        }
        catch (Exception e) { _log.LogDebug("Download watch: {m}", e.Message); }
    }

    void CheckPendingDownloads()
    {
        foreach (var (path, t) in _pendingDl.ToArray())
        {
            if (DateTime.UtcNow - t < TimeSpan.FromSeconds(1.5)) continue;   // still being written
            _pendingDl.TryRemove(path, out _);
            if (Partial.Any(x => path.EndsWith(x, StringComparison.OrdinalIgnoreCase)) || !File.Exists(path)) continue;
            try { using var probe = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None); } catch { _pendingDl[path] = DateTime.UtcNow; continue; }  // browser still holds it
            _ = Task.Run(() => { try { CheckDownload(path); } catch { } });
        }
    }

    void CheckDownload(string path)
    {
        Interlocked.Increment(ref _downloads);
        string fn = Path.GetFileName(path), ext = Path.GetExtension(path).ToLowerInvariant(), mode = _policy.Enabled ? _policy.Downloads : "off";
        string hash = "";
        try { if (new FileInfo(path).Length <= 300L * 1024 * 1024) { using var s = File.OpenRead(path); hash = Convert.ToHexString(SHA256.HashData(s)); } } catch { }
        string from = ZoneHost(path);
        if (_policy.Enabled && _policy.BlockVpn && VpnInstaller(path) is EFD.Shared.VpnVendor vi)
        {
            _ = Response.QuarantineFileAsync(path, $"VPN blocking policy: {vi.Name} installer downloaded");
            Report("vpn", "Medium", path, $"VPN client download blocked ({vi.Name}) - moved to EFD quarantine", from.Length > 0 ? "from " + from : "", "SHA256 " + hash + " | VPN blocking policy", true);
            return;
        }
        string reason = null, sev = "High";
        if (hash.Length == 64 && _hashIoc.TryGetValue(hash, out var hw)) { reason = "Known malware downloaded (SHA-256 on the threat-intel list: " + hw + ")"; sev = "Critical"; }
        else if (_nameIoc.TryGetValue(fn, out var nw)) reason = "File name on the threat-intel list (" + nw + ")";
        else if (from.Length > 0 && (_domainIoc.ContainsKey(from) || _block.IsBlocked(from))) reason = "Downloaded from an unsafe website (" + from + ")";
        else if (mode == "risky" && RiskyExt.Contains(ext) && !(ext is ".exe" or ".msi" or ".dll" or ".scr" or ".cpl" or ".msix" or ".appx" && Signed(path)))
        { reason = "Risky download: unsigned program or script (company policy)"; sev = "Medium"; }
        if (reason == null) return;
        bool block = mode != "off";
        if (block) _ = Response.QuarantineFileAsync(path, "Web & app protection: " + reason);
        Report("download", sev, path, block ? reason + " - moved to EFD quarantine" : reason, from.Length > 0 ? "from " + from : "", "SHA256 " + hash, block);
    }

    // Mark-of-the-Web: the website a file was downloaded from (Zone.Identifier stream written by browsers).
    static string ZoneHost(string path)
    {
        try
        {
            foreach (var l in File.ReadLines(path + ":Zone.Identifier"))
                if (l.StartsWith("HostUrl=", StringComparison.OrdinalIgnoreCase) && Uri.TryCreate(l[8..].Trim(), UriKind.Absolute, out var u)) return u.Host.ToLowerInvariant();
        }
        catch { }
        return "";
    }

    static bool Signed(string path)
    {
#pragma warning disable SYSLIB0057
        try { using var c = System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(path); return true; } catch { return false; }
#pragma warning restore SYSLIB0057
    }

    static string ConsoleUser()
    {
        try { return Process.GetProcessesByName("explorer").Select(p => p.SessionId).FirstOrDefault() is int sid && sid > 0 ? Environment.MachineName + " session " + sid : ""; } catch { return ""; }
    }

    static string ProcPath(int pid) { try { using var p = Process.GetProcessById(pid); return p.MainModule?.FileName; } catch { return null; } }

    static string ProcName(int pid) { try { using var p = Process.GetProcessById(pid); return $"{p.ProcessName} (PID {pid})"; } catch { return pid > 0 ? "PID " + pid : ""; } }

    // ------------------------------------------------------------ run
    public async Task RunAsync(CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) return;
        LoadIntel();
        System.Diagnostics.Eventing.Reader.EventLogWatcher dnsWatch = null;
        try
        {
            // Turn on the DNS Client operational log (off by default) so every lookup is visible.
            var psi = new ProcessStartInfo("wevtutil.exe") { UseShellExecute = false, CreateNoWindow = true };
            foreach (var a in new[] { "sl", "Microsoft-Windows-DNS-Client/Operational", "/e:true" }) psi.ArgumentList.Add(a);
            using (var p = Process.Start(psi)) p?.WaitForExit(10000);
            var q = new System.Diagnostics.Eventing.Reader.EventLogQuery("Microsoft-Windows-DNS-Client/Operational", System.Diagnostics.Eventing.Reader.PathType.LogName, "*[System[(EventID=3006 or EventID=3008)]]");
            dnsWatch = new System.Diagnostics.Eventing.Reader.EventLogWatcher(q);
            // The Windows platform guard above does not flow into this asynchronous event callback.
#pragma warning disable CA1416
            dnsWatch.EventRecordWritten += (_, e) =>
            {
                try
                {
                    if (e.EventRecord == null || !_policy.Enabled) return;
                    string qn = e.EventRecord.Properties.Count > 0 ? e.EventRecord.Properties[0].Value?.ToString() : null;
                    CheckDomain(qn, ProcName(e.EventRecord.ProcessId ?? 0));
                }
                catch { }
                finally { e.EventRecord?.Dispose(); }
            };
#pragma warning restore CA1416
            dnsWatch.Enabled = true;
            _log.LogInformation("Web & app protection: watching DNS lookups");
        }
        catch (Exception e) { _log.LogWarning("Web & app protection: DNS watch unavailable ({m}); connections and programs are still checked", e.Message); }

        WatchDownloads();
        ApplyPolicy(true);
        var known = new HashSet<int>(Process.GetProcesses().Select(p => { using (p) return p.Id; }));
        var seenConn = new HashSet<string>();
        int tick = 0;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                tick++;
                ApplyPolicy(tick % 150 == 0);              // policy changes apply within 2 s; intel and lists every ~5 minutes
                if (tick % 900 == 0) WatchDownloads();      // new user profiles
                if (_policy.Enabled)
                {
                    CheckPendingDownloads();
                    // New programs since the last pass.
                    var now = new HashSet<int>();
                    foreach (var p in Process.GetProcesses())
                    {
                        using (p)
                        {
                            now.Add(p.Id);
                            if (known.Contains(p.Id) || p.Id <= 4) continue;
                            string path = null; try { path = p.MainModule?.FileName; } catch { }
                            int id = p.Id; string n = p.ProcessName;
                            _ = Task.Run(() => { try { CheckApp(id, n, path); } catch { } });
                        }
                    }
                    known = now;
                    // Established TCP connections with their owning process.
                    var cur = new HashSet<string>();
                    foreach (var (ip, port, lport, pid) in TcpConnections())
                    {
                        string key = ip + "|" + port + "|" + lport + "|" + pid; cur.Add(key);
                        if (seenConn.Contains(key)) continue;
                        CheckIp(ip, port, ProcName(pid), ProcPath(pid));
                    }
                    seenConn = cur;
                }
            }
            catch (Exception e) { _log.LogDebug("Web & app protection pass failed: {m}", e.Message); }
            try { await Task.Delay(TimeSpan.FromSeconds(2), ct); } catch { break; }
        }
        dnsWatch?.Dispose();
        foreach (var w in _dlWatchers) w.Dispose();
    }

    readonly WebBlock _block = new();
    void ApplyPolicy(bool refresh)
    {
        DateTime stamp = File.Exists(PolicyFile) ? File.GetLastWriteTimeUtc(PolicyFile) : DateTime.MinValue;
        bool changed = stamp != _policyStamp;
        if (!changed && !refresh) return;
        _policyStamp = stamp; _policy = Policy.Load();
        if (refresh) LoadIntel();
        try
        {
            var vpnDomains = _policy.Enabled && _policy.BlockVpn ? _policy.VpnVendors.SelectMany(v => v.Domains) : Enumerable.Empty<string>();
            // Mining pools with "Block malicious"; unsanctioned AI services when the AI policy is "block" (Google/Microsoft-hosted ones stay reachable).
            if (_policy.Enabled && _policy.BlockMalicious) vpnDomains = vpnDomains.Concat(EFD.Shared.ThreatCatalog.PoolDomains);
            if (_policy.Enabled && _policy.AiMode == "block")
                vpnDomains = vpnDomains.Concat(EFD.Shared.ThreatCatalog.AiTools.Where(t => !EFD.Shared.ThreatCatalog.Sanctioned(t, _policy.SanctionedAi)).SelectMany(t => t.Domains));
            var r = _block.Apply(_policy, _domainIoc.Keys, _ipIoc.Where(kv => Regex.IsMatch(kv.Value, "c2|c&c|botnet|feodo|command|malware", RegexOptions.IgnoreCase)).Select(kv => kv.Key), changed, vpnDomains);
            if (changed) { _log.LogInformation("Web & app protection policy applied: {r}", r); _ = Task.Run(EnforceVpnNow); }
        }
        catch (Exception e) { _log.LogWarning("Web & app protection blocking failed: {m}", e.Message); }
    }

    // ------------------------------------------------------------ TCP table (IPv4, established) via iphlpapi
    [DllImport("iphlpapi.dll", SetLastError = true)]
    static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    static IEnumerable<(string ip, int port, int lport, int pid)> TcpConnections()
    {
        int size = 0; const int AF_INET = 2, TCP_TABLE_OWNER_PID_CONNECTIONS = 4;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
        var buf = Marshal.AllocHGlobal(size);
        var list = new List<(string, int, int, int)>();
        try
        {
            if (GetExtendedTcpTable(buf, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) != 0) return list;
            int n = Marshal.ReadInt32(buf);
            for (int i = 0; i < n; i++)
            {
                IntPtr row = buf + 4 + i * 24;   // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid
                int state = Marshal.ReadInt32(row);
                if (state != 5) continue;          // ESTABLISHED
                var remote = new IPAddress((uint)Marshal.ReadInt32(row + 12));
                if (IPAddress.IsLoopback(remote)) continue;
                byte[] b = remote.GetAddressBytes();
                if (b[0] == 10 || (b[0] == 192 && b[1] == 168) || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 169 && b[1] == 254)) continue;
                int lport = (Marshal.ReadByte(row + 8) << 8) | Marshal.ReadByte(row + 9), rport = (Marshal.ReadByte(row + 16) << 8) | Marshal.ReadByte(row + 17);
                list.Add((remote.ToString(), rport, lport, Marshal.ReadInt32(row + 20)));
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return list;
    }
}

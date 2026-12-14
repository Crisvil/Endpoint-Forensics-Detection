using System.Net.Http.Json;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using EFD.Agent;

// ============================================================================
//  EFD Agent: reports this laptop or desktop to the EFD Admin Console.
//    EFD_Agent enroll --server https://console:8443 --code XXXXX-... --fingerprint AA:BB:...
//    EFD_Agent status
//    EFD_Agent run            (what the Windows service / systemd unit runs)
//    EFD_Agent unenroll
//  The agent runs the EFD scans and uploads their findings. Changes on the endpoint (isolation, quarantine,
//  delete, process kill, registry delete, schedules) happen only when an Admin requests them in the console,
//  over this authenticated channel; each one is audited there and its result is reported back.
// ============================================================================

string Arg(string name) { int i = Array.IndexOf(args, name); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }
string cmd = args.Length > 0 && !args[0].StartsWith("-") ? args[0].ToLowerInvariant() : "run";

switch (cmd)
{
    case "enroll":
        return await Enroll(Arg("--server"), Arg("--code"), Arg("--fingerprint"));
    case "status":
    {
        var c = AgentConfig.Load();
        if (c == null) { Console.WriteLine("Not enrolled."); return 1; }
        Console.WriteLine($"Server      : {c.Server}\nAgent ID    : {c.AgentId}\nEnrolled    : {c.Enrolled:u}\nFingerprint : {c.Fingerprint}\nScripts     : {Runner.ScriptsDir()}\nWatching    : {string.Join(", ", c.WatchFolders)}");
        try
        {
            using var http = Agent.Http(c);
            var r = await http.PostAsJsonAsync("api/agent/heartbeat", Agent.Heartbeat(false));
            Console.WriteLine("Connection  : " + (r.IsSuccessStatusCode ? "OK" : $"server answered {(int)r.StatusCode}"));
        }
        catch (Exception e) { Console.WriteLine("Connection  : failed: " + e.Message); }
        return 0;
    }
    case "unenroll":
        if (File.Exists(AgentConfig.ConfigPath)) File.Delete(AgentConfig.ConfigPath);
        Console.WriteLine("Agent settings removed. Remove the endpoint in the console too, so its key is revoked.");
        return 0;
    case "run":
        break;
    default:
        Console.WriteLine("Usage: EFD_Agent enroll --server <https://host:8443> --code <code> --fingerprint <sha256> | status | run | unenroll");
        return 2;
}

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "EFDAgent");
builder.Services.AddSystemd();
builder.Services.AddHostedService<Agent>();
builder.Logging.AddSimpleConsole(o => { o.SingleLine = true; o.TimestampFormat = "HH:mm:ss "; });
await builder.Build().RunAsync();
return 0;

static async Task<int> Enroll(string server, string code, string fingerprint)
{
    int rc = await EnrollCore(server, code, fingerprint);
    return rc;
}

static void EnrollLog(string line)
{
    Console.WriteLine(line);
    try
    {
        Directory.CreateDirectory(AgentConfig.DataDir);
        File.AppendAllText(Path.Combine(AgentConfig.DataDir, "enroll.log"), $"{DateTime.Now:u}  {line}{Environment.NewLine}");
    }
    catch { }
}

static async Task<int> EnrollCore(string server, string code, string fingerprint)
{
    if (server == null || code == null || fingerprint == null)
    {
        EnrollLog("ERROR: enroll needs --server, --code and --fingerprint (all shown in the EFD Admin Console under Add endpoints).");
        return 2;
    }
    try
    {
        using var http = Pinning.Client(server, fingerprint);
        var body = new JsonObject { ["code"] = code.Trim(), ["hostname"] = HostInfo.Hostname, ["os"] = HostInfo.Os, ["user"] = HostInfo.User(), ["version"] = HostInfo.Version };
        var r = await http.PostAsJsonAsync("api/agent/enroll", body);
        var j = await r.Content.ReadFromJsonAsync<JsonObject>();
        if (!r.IsSuccessStatusCode) { EnrollLog("ERROR: the console refused enrollment: " + (j?["error"]?.ToString() ?? r.StatusCode.ToString())); return 1; }
        var old = AgentConfig.Load();
        var cfg = new AgentConfig
        {
            Server = server.TrimEnd('/'), Fingerprint = AgentConfig.NormalizeFingerprint(fingerprint), AgentId = j["agentId"].ToString(),
            Enrolled = DateTime.UtcNow, WatchFolders = old?.WatchFolders is { Count: > 0 } w ? w : AgentConfig.DefaultWatchFolders(),
            RemoteOutputRoot = old?.RemoteOutputRoot ?? AgentConfig.DefaultRemoteRoot(),
        };
        cfg.AgentKey = j["agentKey"].ToString();
        cfg.Save();
        EnrollLog($"OK: enrolled {HostInfo.Hostname} with {cfg.Server}.");
        return 0;
    }
    catch (HttpRequestException e) when (e.InnerException is System.Security.Authentication.AuthenticationException)
    {
        EnrollLog($"ERROR: the certificate at {server} does not match the fingerprint. Copy the fingerprint again from Add endpoints; do not continue if it really differs.");
        return 1;
    }
    catch (HttpRequestException e)
    {
        EnrollLog($"ERROR: cannot reach the console at {server}: {e.Message}. Check the URL (use the console PC's name or IP, not localhost, from another computer), that the EFD Admin Console service is running, and that port is allowed in its firewall.");
        return 1;
    }
    catch (TaskCanceledException) { EnrollLog($"ERROR: the console at {server} did not answer in time (firewall or wrong address?)."); return 1; }
    catch (Exception e) { EnrollLog("ERROR: enrollment failed: " + e.Message); return 1; }
}

public sealed class Agent : BackgroundService
{
    readonly ILogger<Agent> _log;
    readonly Channel<(long id, string kind, JsonObject prm)> _jobs = Channel.CreateUnbounded<(long, string, JsonObject)>();
    readonly Channel<(long id, string kind, JsonObject prm)> _responses = Channel.CreateUnbounded<(long, string, JsonObject)>();
    // Web & app protection results waiting to be sent (sent within about a second).
    readonly Channel<JsonObject> _events = Channel.CreateUnbounded<JsonObject>();
    static WebGuard _guard;
    AgentConfig _cfg;
    HttpClient _http;
    static string _defender = ""; static DateTime _defenderAt = DateTime.MinValue;

    public Agent(ILogger<Agent> log) => _log = log;

    public static HttpClient Http(AgentConfig c)
    {
        var h = Pinning.Client(c.Server, c.Fingerprint);
        h.DefaultRequestHeaders.Add("X-EFD-Agent", c.AgentId);
        h.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", c.AgentKey);
        return h;
    }

    public static JsonObject Heartbeat(bool refreshDefender)
    {
        var sig = EFD.Shared.SignaturePack.Installed(Runner.ScriptsDir());
        var hb = new JsonObject
        {
            ["hostname"] = HostInfo.Hostname, ["os"] = HostInfo.Os, ["ip"] = HostInfo.Ips(), ["user"] = HostInfo.User(),
            ["version"] = HostInfo.Version, ["defender"] = refreshDefender ? Defender() : _defender,
            ["sigVersion"] = sig?.Version ?? "", ["sigSha256"] = sig?.Sha256 ?? "",
        };
        if (OperatingSystem.IsWindows()) { hb["isolated"] = Response.Isolated(); hb["policy"] = Response.PolicyState(); }
        if (_guard != null) hb["webGuard"] = _guard.Stats();
        hb["protectionSha"] = ProtectionSha();
        // Exact OS version, device type, browsers and installed applications: on the first heartbeat, then every 6 hours.
        if (refreshDefender && Inventory.Due() is { } inv) hb["inventory"] = inv;
        return hb;
    }

    // ------------------------------------------------------------ global protection policy (console Settings)
    // VPN blocking and the block-notice text are set once for all endpoints in EFD Admin Console > Settings.
    // The console sends the policy only when this endpoint's copy differs (SHA-256), and the agent merges it
    // into webguard.json, which Web & app protection applies within 2 seconds.
    static string ProtectionShaFile => Path.Combine(AgentConfig.DataDir, "protection.sha256");
    static string ProtectionSha() { try { return File.Exists(ProtectionShaFile) ? File.ReadAllText(ProtectionShaFile).Trim() : ""; } catch { return ""; } }

    void ApplyProtection(JsonNode node)
    {
        if (node is not JsonObject o || o["policy"] is not JsonObject pol || !OperatingSystem.IsWindows()) return;
        try
        {
            var cur = WebGuard.Policy.Load();
            cur.BlockVpn = pol["blockVpn"]?.GetValue<bool>() ?? false;
            cur.VpnManaged = true;
            if (pol["vpnVendors"] is JsonArray va) cur.VpnVendors = EFD.Shared.VpnVendor.FromJson(va);
            string msg = pol["blockMessage"]?.ToString() ?? "";
            cur.BlockMessage = msg.Trim().Length > 0 ? msg.Trim() : EFD.Shared.VpnVendor.DefaultBlockMessage;
            string am = pol["aiMode"]?.ToString() ?? "flag"; cur.AiMode = am is "off" or "flag" or "block" ? am : "flag";
            if (pol["sanctionedAi"] is JsonArray sa) cur.SanctionedAi = sa.Select(x => x?.ToString() ?? "").Where(x => x.Trim().Length > 1).Select(x => x.Trim()).Take(400).ToList();
            cur.SetBy = "EFD Admin Console (Settings)"; cur.SetUtc = DateTime.UtcNow.ToString("o");
            Directory.CreateDirectory(Response.StateDir);
            File.WriteAllText(WebGuard.PolicyFile, cur.ToJson().ToJsonString());
            Directory.CreateDirectory(AgentConfig.DataDir);
            File.WriteAllText(ProtectionShaFile, o["sha"]?.ToString() ?? "");
            _log.LogInformation("Protection policy from the console applied: VPN blocking {v}, {n} VPN products, AI tools {ai} ({s} sanctioned)", cur.BlockVpn ? "ON" : "OFF", cur.VpnVendors.Count, cur.AiMode, cur.SanctionedAi.Count);
        }
        catch (Exception e) { _log.LogWarning("Could not apply the console protection policy: {m}", e.Message); }
    }

    // ------------------------------------------------------------ updates pushed by the console

    static string UpdateState => Path.Combine(AgentConfig.DataDir, "update-attempts.txt");

    async Task<byte[]> Download(string kind, string sha256, CancellationToken ct)
    {
        var data = await _http.GetByteArrayAsync($"api/agent/package/{kind}", ct);
        string got = EFD.Shared.SignaturePack.Sha256(data);
        if (!string.Equals(got, sha256, StringComparison.OrdinalIgnoreCase))
            throw new Exception($"SHA-256 mismatch for {kind} (expected {sha256}, got {got}); not installed.");
        return data;
    }

    async Task ApplySignatures(JsonNode sig, CancellationToken ct)
    {
        if (sig == null || _busy) return;
        string sha = sig["sha256"]?.ToString(), ver = sig["version"]?.ToString();
        try
        {
            var data = await Download("signatures", sha, ct);
            var info = EFD.Shared.SignaturePack.Install(data, Runner.ScriptsDir());
            _log.LogInformation("Signature pack {v} installed: {i}", ver, info.ToString());
        }
        catch (Exception e) { _log.LogWarning("Signature update failed: {m}", e.Message); }
    }

    async Task ApplyUpdate(JsonNode upd, CancellationToken ct)
    {
        if (upd == null || _busy) return;
        string kind = upd["kind"]?.ToString(), sha = upd["sha256"]?.ToString(), ver = upd["version"]?.ToString();
        // Try each package only once, so a broken package cannot cause an update loop.
        var tried = File.Exists(UpdateState) ? File.ReadAllLines(UpdateState) : Array.Empty<string>();
        if (tried.Contains(sha, StringComparer.OrdinalIgnoreCase)) return;
        File.AppendAllLines(UpdateState, new[] { sha });
        try
        {
            var data = await Download(kind, sha, ct);
            string dir = Path.Combine(AgentConfig.DataDir, "update");
            Directory.CreateDirectory(dir);
            if (OperatingSystem.IsWindows() && kind == "agent-win")
            {
                string exe = Path.Combine(dir, "EFD_Setup_" + ver + ".exe");
                await File.WriteAllBytesAsync(exe, data, ct);
                _log.LogInformation("Installing EFD {v} (EFD_Setup.exe /S /AGENT); the agent restarts when setup finishes.", ver);
                // Setup stops this service, replaces the files (agent, dashboard, scripts) and starts the service again.
                var psi = new System.Diagnostics.ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true };
                foreach (var a in new[] { "/S", "/AGENT", "/NOSYSINTERNALS", "/NODESKTOP" }) psi.ArgumentList.Add(a);
                System.Diagnostics.Process.Start(psi);
            }
            else if (!OperatingSystem.IsWindows() && kind == "agent-linux")
            {
                string self = Environment.ProcessPath ?? "/opt/efd-agent/EFD_Agent";
                string tmp = self + ".new";
                await File.WriteAllBytesAsync(tmp, data, ct);
                File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                    UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
                File.Move(tmp, self, true);
                _log.LogInformation("EFD Agent {v} installed; restarting.", ver);
                Environment.Exit(75); // systemd restarts the unit (Restart=on-failure) with the new binary
            }
        }
        catch (Exception e) { _log.LogWarning("Agent update failed: {m}", e.Message); }
    }

    volatile bool _busy; // a scan is running: postpone updates

    static string Defender()
    {
        if (DateTime.UtcNow - _defenderAt < TimeSpan.FromMinutes(30)) return _defender;
        _defenderAt = DateTime.UtcNow;
        try
        {
            if (OperatingSystem.IsWindows())
            {
                var psi = new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"))
                { UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true };
                foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-Command",
                    "$s = Get-MpComputerStatus -ErrorAction Stop; 'Real-time ' + $(if ($s.RealTimeProtectionEnabled) {'on'} else {'OFF'}) + ', signatures ' + $s.AntivirusSignatureAge + ' day(s) old'" })
                    psi.ArgumentList.Add(a);
                using var p = System.Diagnostics.Process.Start(psi);
                string o = p.StandardOutput.ReadToEnd().Trim();
                p.WaitForExit(20000);
                _defender = string.IsNullOrEmpty(o) ? "Not available" : o;
            }
            else
            {
                bool clam = File.Exists("/usr/bin/clamscan") || File.Exists("/usr/local/bin/clamscan");
                _defender = clam ? "ClamAV installed" : "No ClamAV";
            }
        }
        catch { _defender = "Not available"; }
        return _defender;
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while ((_cfg = AgentConfig.Load()) == null && !ct.IsCancellationRequested)
        {
            _log.LogWarning("Not enrolled. Run: EFD_Agent enroll --server ... --code ... --fingerprint ...  (checking again in 60 s)");
            await Task.Delay(TimeSpan.FromSeconds(60), ct);
        }
        _http = Http(_cfg);
        _log.LogInformation("EFD Agent {v} reporting to {s}", HostInfo.Version, _cfg.Server);
        _ = Task.Run(() => JobLoop(ct), ct);
        _ = Task.Run(() => ResponseLoop(ct), ct);
        Response.SecureStateDir();
        // Web & app protection: checks browsing (DNS lookups, connections) and new programs against the local threat intel.
        if (OperatingSystem.IsWindows())
        {
            _guard = new WebGuard(_log, ev => _events.Writer.TryWrite(ev));
            _ = Task.Run(() => _guard.RunAsync(ct), ct);
            // Real-time ransomware behaviour and YARA checks of new files: reported within about a second.
            _ = Task.Run(() => new RealtimeGuard(_log, _guard).RunAsync(ct), ct);
            // Lets the EFD tray icon check the administrator password before it exits.
            _ = Task.Run(() => TrayPipe.RunAsync(_log, ct), ct);
            _ = Task.Run(() => EventLoop(ct), ct);
        }
        _ = Task.Run(() => new UsbWatcher(_log, async (folder, kind) =>
        {
            long id = await Upload(folder, kind, "usb", null, ct);
            MarkUploaded(folder);
            _log.LogInformation("USB scan {f} uploaded as report {r}", folder, id);
        }).RunAsync(ct), ct);

        // Faster sync to the Admin Console: check in every 15 s, and right away (after a 3 s settle) when the
        // EFD Dashboard writes new results, quarantines or deletes a detection, or takes a containment action.
        int delay = 10, failures = 0;
        var wake = new SemaphoreSlim(0);
        var watchers = StartWatchers(() => { if (wake.CurrentCount == 0) wake.Release(); });
        // Long poll: the console answers as soon as an Admin queues an action for this endpoint, so actions such as
        // "Delete permanently" start within a fraction of a second instead of at the next 10 s check-in.
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    cts.CancelAfter(TimeSpan.FromSeconds(40));
                    var r = await _http.GetAsync("api/agent/wait", cts.Token);
                    if (!r.IsSuccessStatusCode) { await Task.Delay(30000, ct); continue; }   // console without long poll
                    var j = await r.Content.ReadFromJsonAsync<JsonObject>(cancellationToken: cts.Token);
                    if (j?["jobs"]?.GetValue<bool>() == true) { if (wake.CurrentCount == 0) wake.Release(); await Task.Delay(1500, ct); }
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested) { }
                catch (OperationCanceledException) { break; }
                catch { try { await Task.Delay(10000, ct); } catch { break; } }
            }
        }, ct);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var r = await _http.PostAsJsonAsync("api/agent/heartbeat", Heartbeat(true), ct);
                if (r.StatusCode == System.Net.HttpStatusCode.Unauthorized)
                    _log.LogError("The console rejected this agent's key (removed from the console?). Enroll again with a new code.");
                else if (r.IsSuccessStatusCode)
                {
                    failures = 0;
                    var j = await r.Content.ReadFromJsonAsync<JsonObject>(cancellationToken: ct);
                    foreach (var job in j?["jobs"]?.AsArray() ?? new JsonArray())
                    {
                        string kind = job["kind"].ToString();
                        var item = ((long)job["id"], kind, job["params"] as JsonObject);
                        // Response actions do not wait behind a long scan.
                        if (Response.Kinds.Contains(kind)) await _responses.Writer.WriteAsync(item, ct);
                        else await _jobs.Writer.WriteAsync(item, ct);
                    }
                    Response.EnforceDashboardLock();
                    await UploadLocalRuns(ct);
                    await SyncActions(ct);
                    await ApplySignatures(j?["signatures"], ct);
                    await ApplyUpdate(j?["update"], ct);
                    ApplyProtection(j?["protection"]);
                }
                else _log.LogWarning("Heartbeat answered {c}", (int)r.StatusCode);
                if (!r.IsSuccessStatusCode) Inventory.Retry();
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception e) { failures++; Inventory.Retry(); _log.LogWarning("Cannot reach the console: {m}", e.Message); }
            // Back off up to 10 minutes while the console is unreachable.
            try
            {
                if (await wake.WaitAsync(TimeSpan.FromSeconds(Math.Min(600, delay * Math.Max(1, failures))), ct))
                {
                    await Task.Delay(250, ct);                           // let the writer finish
                    while (wake.CurrentCount > 0) wake.Wait(0);          // coalesce a burst of changes into one sync
                }
            }
            catch (OperationCanceledException) { break; }
        }
        foreach (var w in watchers) w.Dispose();
    }

    List<FileSystemWatcher> StartWatchers(Action changed)
    {
        var list = new List<FileSystemWatcher>();
        foreach (var root in _cfg.WatchFolders.Where(Directory.Exists))
        {
            try
            {
                var w = new FileSystemWatcher(root) { IncludeSubdirectories = true, NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size, InternalBufferSize = 65536 };
                foreach (var f in new[] { "*_Indicators.csv", "*_Summary.txt", "EFD_Verdict.txt", "actions.csv", "Deleted_Detections.csv", "*.json" }) w.Filters.Add(f);
                FileSystemEventHandler h = (_, e) => { if (!e.FullPath.Contains(Path.Combine(AgentConfig.DataDir), StringComparison.OrdinalIgnoreCase)) changed(); };
                w.Created += h; w.Changed += h; w.Renamed += (_, _) => changed();
                w.Error += (_, e) => _log.LogWarning("Folder watch error on {r}: {m}", root, e.GetException()?.Message);
                w.EnableRaisingEvents = true;
                list.Add(w);
            }
            catch (Exception e) { _log.LogWarning("Cannot watch {r} for changes ({m}); syncing every {s} s instead", root, e.Message, 15); }
        }
        return list;
    }

    // Sends web & app protection results in small batches, about one second after they happen.
    async Task EventLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var first = await _events.Reader.ReadAsync(ct);
                // Critical / High (ransomware, YARA, malware, C2) go out at once; the rest is batched for 300 ms.
                string sev = first["severity"]?.ToString() ?? "";
                if (!(sev is "Critical" or "High")) await Task.Delay(300, ct);
                var arr = new JsonArray { first };
                while (arr.Count < 200 && _events.Reader.TryRead(out var more)) arr.Add(more);
                for (int attempt = 0; attempt < 30; attempt++)
                {
                    try
                    {
                        var r = await _http.PostAsJsonAsync("api/agent/events", new JsonObject { ["events"] = arr }, ct);
                        if (r.IsSuccessStatusCode) break;
                    }
                    catch (OperationCanceledException) { throw; }
                    catch { }
                    await Task.Delay(TimeSpan.FromSeconds(Math.Min(60, 2 * (attempt + 1))), ct);
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception e) { _log.LogWarning("Could not send web & app protection events: {m}", e.Message); }
        }
    }

    async Task JobLoop(CancellationToken ct)
    {
        await foreach (var (id, kind, _) in _jobs.Reader.ReadAllAsync(ct))
        {
            _log.LogInformation("Scan {id} ({kind}) requested by the console", id, kind);
            var tail = new Queue<string>();
            _busy = true;
            try
            {
                await Status(id, "running", "Scan started on the endpoint.", null, ct);
                string folder = await Runner.RunAsync(kind, _cfg.RemoteOutputRoot, line => { lock (tail) { tail.Enqueue(line); if (tail.Count > 15) tail.Dequeue(); } }, ct);
                long reportId = await Upload(folder, kind, "remote", id, ct);
                MarkUploaded(folder);
                await Status(id, "done", "Report uploaded.", reportId, ct);
                _log.LogInformation("Scan {id} done, report {r}", id, reportId);
            }
            catch (Exception e)
            {
                string last; lock (tail) last = string.Join("\n", tail);
                _log.LogError("Scan {id} failed: {m}", id, e.Message);
                try { await Status(id, "failed", e.Message + (last.Length > 0 ? "\n" + last : ""), null, ct); } catch { }
            }
            finally { _busy = false; }
        }
    }

    Task Status(long id, string status, string message, long? reportId, CancellationToken ct, JsonNode result = null) =>
        _http.PostAsJsonAsync($"api/agent/jobs/{id}", new JsonObject { ["status"] = status, ["message"] = message, ["reportId"] = reportId, ["result"] = result?.DeepClone() }, ct)
             .ContinueWith(t => t.Result.EnsureSuccessStatusCode(), ct);

    async Task ResponseLoop(CancellationToken ct)
    {
        await foreach (var (id, kind, prm) in _responses.Reader.ReadAllAsync(ct))
        {
            _log.LogWarning("Response action {id} ({kind}) requested by the console: {p}", id, kind, kind == "feeds-update" ? "" : prm?.ToJsonString());
            try
            {
                await Status(id, "running", "Action started on the endpoint.", null, ct);
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                limit.CancelAfter(kind is "timeline" or "feeds-update" ? TimeSpan.FromMinutes(30) : TimeSpan.FromMinutes(10));
                var (ok, message, result) = await Response.RunAsync(kind, prm, _cfg, line => { }, limit.Token);
                await Status(id, ok ? "done" : "failed", message, null, ct, result);
                _log.LogInformation("Response action {id} ({kind}): {m}", id, kind, message);
                if (ok && kind is "isolate" or "release") Response.Notify(kind == "isolate" ? "EFD: this computer is isolated" : "EFD: network isolation released",
                    kind == "isolate" ? "Your administrator isolated this computer from the network while a security issue is handled. Only the EFD console can reach it." : "Network access is restored.");
            }
            catch (Exception e)
            {
                _log.LogError("Response action {id} failed: {m}", id, e.Message);
                try { await Status(id, "failed", e.Message, null, ct); } catch { }
            }
        }
    }

    async Task<long> Upload(string folder, string kind, string source, long? jobId, CancellationToken ct)
    {
        var report = Runner.BuildReport(folder, kind, source, jobId);
        var r = await _http.PostAsJsonAsync("api/agent/report", report, ct);
        var j = await r.Content.ReadFromJsonAsync<JsonObject>(cancellationToken: ct);
        if (!r.IsSuccessStatusCode) throw new Exception("Upload refused: " + j?["error"]);
        return (long)j["reportId"];
    }

    // ------------------------------------------------------------ runs started on the endpoint itself

    static string UploadedList => Path.Combine(AgentConfig.DataDir, "uploaded.txt");
    static HashSet<string> Uploaded() => File.Exists(UploadedList)
        ? File.ReadAllLines(UploadedList).ToHashSet(StringComparer.OrdinalIgnoreCase) : new(StringComparer.OrdinalIgnoreCase);
    static void MarkUploaded(string folder) { lock (typeof(Agent)) File.AppendAllLines(UploadedList, new[] { Path.GetFullPath(folder) }); }

    async Task UploadLocalRuns(CancellationToken ct)
    {
        var done = Uploaded();
        string remote = Path.GetFullPath(_cfg.RemoteOutputRoot);
        foreach (var root in _cfg.WatchFolders.Where(Directory.Exists))
        {
            IEnumerable<string> csvs;
            try
            {
                csvs = Directory.EnumerateFiles(root, "*_Indicators.csv", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true });
            }
            catch { continue; }
            foreach (var folder in csvs.Select(Path.GetDirectoryName).Distinct().Select(Path.GetFullPath).ToList())
            {
                // Assessment folders use their own key: builds before 3.6.0 r13 could upload one before it finished,
                // so a finished assessment is sent once more under the new key.
                string key = Path.GetFileName(folder).StartsWith("Assessment_", StringComparison.OrdinalIgnoreCase) ? folder + "#complete" : folder;
                if (done.Contains(key) || folder.StartsWith(remote, StringComparison.OrdinalIgnoreCase) ||
                    folder.Contains(Path.DirectorySeparatorChar + "_Quarantine", StringComparison.OrdinalIgnoreCase)) continue;
                var info = new DirectoryInfo(folder);
                // Only runs made after enrollment, finished (summary written), and left alone for 2 seconds.
                if (info.CreationTimeUtc < _cfg.Enrolled || !Runner.LooksComplete(folder) ||
                    DateTime.UtcNow - info.GetFiles().Max(f => f.LastWriteTimeUtc) < TimeSpan.FromSeconds(2)) continue;
                try
                {
                    string src = folder.Contains(Path.DirectorySeparatorChar + "Scheduled" + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ? "scheduled"
                        : folder.Contains(Path.DirectorySeparatorChar + "USB" + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ? "usb" : "local";
                    long id = await Upload(folder, Runner.KindOf(folder), src, null, ct);
                    MarkUploaded(key);
                    done.Add(key);
                    _log.LogInformation("Uploaded local run {f} as report {r}", folder, id);
                }
                catch (Exception e) { _log.LogWarning("Could not upload {f}: {m}", folder, e.Message); }
            }
        }
    }

    // ------------------------------------------------------------ remediation actions taken in the EFD Dashboard
    // _Quarantine\actions.csv (stop process, quarantine, restore, block/unblock IP) and each run's
    // Deleted_Detections.csv are sent to the console, which builds the remediation report from them.
    // actions-sent.txt remembers how many rows of each file were already sent.

    static string ActionsState => Path.Combine(AgentConfig.DataDir, "actions-sent.txt");

    async Task SyncActions(CancellationToken ct)
    {
        var sent = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        try
        {
            if (File.Exists(ActionsState))
                foreach (var line in File.ReadAllLines(ActionsState))
                {
                    int bar = line.LastIndexOf('|');
                    if (bar > 0 && int.TryParse(line[(bar + 1)..], out int n)) sent[line[..bar]] = n;
                }
        }
        catch { }
        bool changed = false;
        foreach (var root in _cfg.WatchFolders.Where(Directory.Exists))
        {
            List<string> files;
            try
            {
                var opt = new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true };
                files = Directory.EnumerateFiles(root, "actions.csv", opt).Where(p => p.Contains("_Quarantine", StringComparison.OrdinalIgnoreCase))
                    .Concat(Directory.EnumerateFiles(root, "Deleted_Detections.csv", opt)).Select(Path.GetFullPath).ToList();
            }
            catch { continue; }
            foreach (var file in files)
            {
                try
                {
                    var rows = Csv.Read(file).ToList();
                    int done = sent.TryGetValue(file, out var n) ? n : 0;
                    if (rows.Count < done) done = 0; // file was replaced: send again, the console ignores duplicates
                    if (rows.Count == done) continue;
                    bool deleted = Path.GetFileName(file).Equals("Deleted_Detections.csv", StringComparison.OrdinalIgnoreCase);
                    var arr = new JsonArray();
                    foreach (var r in rows.Skip(done))
                    {
                        string G(string k) => r.TryGetValue(k, out var v) ? v : "";
                        arr.Add(deleted
                            ? new JsonObject { ["time"] = G("DeletedUtc"), ["user"] = G("DeletedBy"), ["action"] = "DeleteDetection", ["target"] = G("Indicator"),
                                ["detail"] = (G("Reason") + (G("Severity").Length > 0 ? " [" + G("Severity") + " " + G("Category") + "]" : "")).Trim(), ["result"] = "OK", ["source"] = "dashboard" }
                            : new JsonObject { ["time"] = G("TimeUtc"), ["user"] = G("User"), ["action"] = G("Action"), ["target"] = G("Target"),
                                ["detail"] = G("Detail"), ["result"] = G("Result"), ["source"] = "dashboard" });
                    }
                    var resp = await _http.PostAsJsonAsync("api/agent/actions", new JsonObject { ["actions"] = arr }, ct);
                    if (!resp.IsSuccessStatusCode) { _log.LogWarning("Console refused remediation actions: {c}", (int)resp.StatusCode); return; }
                    sent[file] = rows.Count; changed = true;
                    _log.LogInformation("Sent {n} remediation action(s) from {f}", arr.Count, file);
                }
                catch (OperationCanceledException) { throw; }
                catch (Exception e) { _log.LogWarning("Could not send actions from {f}: {m}", file, e.Message); }
            }
        }
        if (changed)
            try { File.WriteAllLines(ActionsState, sent.Select(kv => kv.Key + "|" + kv.Value)); } catch { }
    }
}
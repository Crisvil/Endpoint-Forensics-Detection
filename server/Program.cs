using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using EFD.Server;
using Microsoft.AspNetCore.Server.Kestrel.Core;

// ============================================================================
//  EFD Admin Console: central server for EFD agents on laptops and desktops.
//  HTTPS only. Agents authenticate with a per-agent key; admins with a password
//  session plus a CSRF token. Every admin action is written to the audit log.
// ============================================================================

string dataDir = Environment.GetEnvironmentVariable("EFD_DATA")
    ?? (OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EFD Server")
        : "/var/lib/efd-server");
int port = int.TryParse(Environment.GetEnvironmentVariable("EFD_PORT"), out var p) ? p : 8443;
for (int i = 0; i < args.Length - 1; i++)
{
    if (args[i] == "--data") dataDir = args[i + 1];
    if (args[i] == "--port") port = int.Parse(args[i + 1]);
}
Directory.CreateDirectory(dataDir);

var cert = Security.LoadOrCreateCertificate(dataDir);
string fingerprint = Security.Fingerprint(cert);
var db = new Db(Path.Combine(dataDir, "efd.db"));
const int OnlineSeconds = 180;
string[] JobKinds = { "quick", "darkweb", "malware", "full", "threats", "assess" };
// Remote response actions (Admin only). They run on the endpoint through EFD_Respond.ps1, EFD_Timeline.ps1, EFD_Feeds.ps1, EFD_Schedule.ps1.
string[] ActionKinds = { "isolate", "release", "isolation-status", "quarantine-file", "delete-file", "restore-file", "list-quarantine", "kill-process", "reg-search", "reg-delete", "timeline", "feeds-update", "policy", "dashboard-lock", "webguard" };
string[] ConfirmKinds = { "isolate", "release", "quarantine-file", "delete-file", "restore-file", "kill-process", "reg-delete", "dashboard-lock" };

var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = args, ContentRootPath = AppContext.BaseDirectory });
builder.Host.UseWindowsService(o => o.ServiceName = "EFDServer");
builder.Host.UseSystemd();
builder.Logging.AddSimpleConsole(o => o.SingleLine = true);
builder.WebHost.ConfigureKestrel(k =>
{
    k.AddServerHeader = false;
    k.Limits.MaxRequestBodySize = 16 * 1024 * 1024;
    k.ListenAnyIP(port, l => { l.Protocols = HttpProtocols.Http1AndHttp2; l.UseHttps(cert); });
});
builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase);
var app = builder.Build();

Console.WriteLine($"EFD Admin Console listening on https://0.0.0.0:{port}");
Console.WriteLine($"Data folder: {dataDir}");
Console.WriteLine($"Certificate SHA-256 fingerprint: {fingerprint}");

// ---------------------------------------------------------------- middleware

app.Use(async (ctx, next) =>
{
    var h = ctx.Response.Headers;
    h["X-Content-Type-Options"] = "nosniff";
    h["X-Frame-Options"] = "DENY";
    h["Referrer-Policy"] = "no-referrer";
    h["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'self'";
    h["Strict-Transport-Security"] = "max-age=31536000";
    h["Cache-Control"] = "no-store";
    await next();
});
app.UseDefaultFiles();
app.UseStaticFiles();

// Build id: the program's build time plus the page files on disk. Open console pages compare it every 10 s and reload
// themselves when it changes, so an update (installer run from Updates, or revised page files) needs no reinstall
// on the admin's side and no manual refresh.
DateTime BuildTime = typeof(Db).Assembly.GetCustomAttributes(typeof(System.Reflection.AssemblyMetadataAttribute), false)
    .OfType<System.Reflection.AssemblyMetadataAttribute>().Where(a => a.Key == "BuildTimeUtc")
    .Select(a => DateTime.TryParse(a.Value, null, System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var t) ? t : (DateTime?)null)
    .FirstOrDefault() ?? File.GetLastWriteTimeUtc(Environment.ProcessPath ?? typeof(Db).Assembly.Location);
string webRootDir = app.Environment.WebRootPath ?? Path.Combine(AppContext.BaseDirectory, "wwwroot");
object buildGate = new();
(DateTime at, string id) buildCache = (DateTime.MinValue, null);
string BuildId()
{
    lock (buildGate)
    {
        if (buildCache.id != null && DateTime.UtcNow - buildCache.at < TimeSpan.FromSeconds(3)) return buildCache.id;
        var sb = new System.Text.StringBuilder(BuildTime.Ticks.ToString());
        try
        {
            foreach (var f in Directory.EnumerateFiles(webRootDir, "*", SearchOption.AllDirectories).OrderBy(x => x, StringComparer.Ordinal))
            {
                var fi = new FileInfo(f);
                sb.Append('|').Append(Path.GetRelativePath(webRootDir, f)).Append(':').Append(fi.Length).Append(':').Append(fi.LastWriteTimeUtc.Ticks);
            }
        }
        catch { }
        var id = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(sb.ToString())))[..16].ToLowerInvariant();
        buildCache = (DateTime.UtcNow, id);
        return id;
    }
}

// Change counter: bumped whenever endpoint data changes (reports, actions, web events, scans, deletions), so open
// console pages can poll /api/changes every second and redraw only when something new arrived.
long changeVersion = DateTime.UtcNow.Ticks / 10_000;
// The SIEM correlation engine wakes on every change, so alerts appear within a second of the data.
var siemKick = new SemaphoreSlim(0);
void Bump() { Interlocked.Increment(ref changeVersion); if (siemKick.CurrentCount == 0) siemKick.Release(); }
app.Use(async (ctx, next) =>
{
    await next();
    if (!HttpMethods.IsGet(ctx.Request.Method) && ctx.Response.StatusCode < 400 && (ctx.Request.Path.Value ?? "") is var p0 &&
        p0.StartsWith("/api/") && p0 != "/api/agent/heartbeat" && !p0.StartsWith("/api/auth/")) Bump();
});

string ClientIp(HttpContext c) => c.Connection.RemoteIpAddress?.ToString() ?? "";

void Audit(string actor, string action, string target, string detail, HttpContext c) =>
    db.Exec("INSERT INTO audit(time,actor,action,target,detail,ip) VALUES($t,$a,$ac,$tg,$d,$ip)",
        new { t = Db.Now(), a = actor, ac = action, tg = target, d = detail, ip = c == null ? "" : ClientIp(c) });

// Admin session check for /api/* (agent and auth endpoints excluded).
app.Use(async (ctx, next) =>
{
    var path = ctx.Request.Path.Value ?? "";
    bool open = !path.StartsWith("/api/") || path.StartsWith("/api/agent/") ||
                path is "/api/auth/login" or "/api/auth/setup" or "/api/auth/state";
    if (!open)
    {
        var token = ctx.Request.Cookies["efd_session"];
        var s = token == null ? null : db.One(
            "SELECT s.admin_id, s.csrf, s.expires, a.username, a.role, a.disabled FROM sessions s JOIN admins a ON a.id = s.admin_id WHERE s.token_hash = $h",
            new { h = Security.Sha256(token) });
        if (s == null || DateTime.Parse((string)s["expires"]).ToUniversalTime() < DateTime.UtcNow || Convert.ToInt64(s["disabled"]) != 0)
        {
            ctx.Response.StatusCode = 401; await ctx.Response.WriteAsJsonAsync(new { error = "Sign in required" }); return;
        }
        if (!HttpMethods.IsGet(ctx.Request.Method) && !Security.FixedEquals(ctx.Request.Headers["X-EFD-CSRF"], (string)s["csrf"]))
        {
            ctx.Response.StatusCode = 403; await ctx.Response.WriteAsJsonAsync(new { error = "Missing or invalid CSRF token" }); return;
        }
        ctx.Items["admin"] = (string)s["username"];
        ctx.Items["csrf"] = (string)s["csrf"];
        ctx.Items["admin_id"] = (long)s["admin_id"];
        ctx.Items["role"] = (s["role"] as string) == "Viewer" ? "Viewer" : "Admin";
        // Viewer accounts are read-only: every change is refused here, on the server, whatever the browser sends.
        // Exports (PDF/Excel are POST because they carry the selected ids), sign-out and changing one's own password stay allowed.
        if ((string)ctx.Items["role"] == "Viewer" && !HttpMethods.IsGet(ctx.Request.Method) &&
            path is not ("/api/auth/logout" or "/api/auth/password" or "/api/findings/pdf" or "/api/findings/xlsx"))
        {
            ctx.Response.StatusCode = 403; await ctx.Response.WriteAsJsonAsync(new { error = "Read-only account (Viewer): this needs an Admin." }); return;
        }
    }
    await next();
});

string Admin(HttpContext c) => (string)c.Items["admin"];
bool IsAdmin(HttpContext c) => (c.Items["role"] as string) == "Admin";
IResult Bad(string msg, int code = 400) => Results.Json(new { error = msg }, statusCode: code);

// ---------------------------------------------------------------- auth

var failures = new ConcurrentDictionary<string, (int count, DateTime until)>();
bool Throttled(string ip) => failures.TryGetValue(ip, out var f) && f.until > DateTime.UtcNow && f.count >= 5;
void Fail(string ip) => failures.AddOrUpdate(ip, _ => (1, DateTime.UtcNow.AddMinutes(15)),
    (_, f) => (f.until < DateTime.UtcNow ? 1 : f.count + 1, DateTime.UtcNow.AddMinutes(15)));

IResult StartSession(HttpContext c, long adminId, string username)
{
    string token = Security.NewToken(), csrf = Security.NewToken(24);
    db.Exec("DELETE FROM sessions WHERE expires < $now", new { now = Db.Now() });
    db.Exec("INSERT INTO sessions(token_hash,admin_id,csrf,created,expires,ip) VALUES($h,$a,$c,$n,$e,$ip)",
        new { h = Security.Sha256(token), a = adminId, c = csrf, n = Db.Now(), e = DateTime.UtcNow.AddHours(8).ToString("o"), ip = ClientIp(c) });
    db.Exec("UPDATE admins SET last_login = $n WHERE id = $id", new { n = Db.Now(), id = adminId });
    c.Response.Cookies.Append("efd_session", token, new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Strict, Path = "/", MaxAge = TimeSpan.FromHours(8) });
    return Results.Json(new { username, csrf });
}

app.MapGet("/api/auth/state", () => Results.Json(new
{
    setupRequired = Convert.ToInt64(db.Scalar("SELECT COUNT(*) FROM admins")) == 0,
    port,
    fingerprint,
    version = typeof(Db).Assembly.GetName().Version?.ToString(3),
    build = BuildId()
}));

app.MapPost("/api/auth/setup", (HttpContext c, JsonObject body) =>
{
    if (Convert.ToInt64(db.Scalar("SELECT COUNT(*) FROM admins")) > 0) return Bad("Setup is already done.", 409);
    // First admin can only be created from the server itself, so nobody on the network can claim the console.
    var ip = c.Connection.RemoteIpAddress;
    if (ip == null || !IPAddress.IsLoopback(ip)) return Bad("Create the first admin from a browser on the server itself (https://localhost:" + port + ").", 403);
    string u = body["username"]?.ToString()?.Trim(), pw = body["password"]?.ToString();
    if (string.IsNullOrWhiteSpace(u) || u.Length > 64) return Bad("Enter a username.");
    if (Security.PasswordProblem(pw) is string prob) return Bad(prob);
    db.Exec("INSERT INTO admins(username,pw_hash,created) VALUES($u,$h,$n)", new { u, h = Security.HashPassword(pw), n = Db.Now() });
    Audit(u, "setup", u, "First administrator created", c);
    return StartSession(c, Convert.ToInt64(db.Scalar("SELECT id FROM admins WHERE username=$u", new { u })), u);
});

app.MapPost("/api/auth/login", (HttpContext c, JsonObject body) =>
{
    string ip = ClientIp(c);
    if (Throttled(ip)) return Bad("Too many failed sign-ins. Try again in 15 minutes.", 429);
    string u = body["username"]?.ToString()?.Trim(), pw = body["password"]?.ToString();
    var a = db.One("SELECT id, username, pw_hash, disabled FROM admins WHERE username = $u", new { u });
    if (a == null || !Security.VerifyPassword(pw ?? "", (string)a["pw_hash"]))
    {
        Fail(ip);
        Audit(u, "login-failed", u, "", c);
        return Bad("Wrong username or password.", 401);
    }
    if (Convert.ToInt64(a["disabled"]) != 0)
    {
        Fail(ip);
        Audit(u, "login-failed", u, "Account disabled", c);
        return Bad("This account is disabled. Ask an Admin.", 403);
    }
    failures.TryRemove(ip, out _);
    Audit((string)a["username"], "login", (string)a["username"], "", c);
    return StartSession(c, (long)a["id"], (string)a["username"]);
});

app.MapPost("/api/auth/logout", (HttpContext c) =>
{
    var t = c.Request.Cookies["efd_session"];
    if (t != null) db.Exec("DELETE FROM sessions WHERE token_hash=$h", new { h = Security.Sha256(t) });
    c.Response.Cookies.Delete("efd_session");
    return Results.Ok();
});

app.MapGet("/api/auth/me", (HttpContext c) => Results.Json(new { username = Admin(c), csrf = (string)c.Items["csrf"], role = (string)c.Items["role"] }));

app.MapPost("/api/auth/password", (HttpContext c, JsonObject body) =>
{
    var a = db.One("SELECT pw_hash FROM admins WHERE id=$id", new { id = c.Items["admin_id"] });
    if (!Security.VerifyPassword(body["current"]?.ToString() ?? "", (string)a["pw_hash"])) return Bad("Current password is wrong.", 403);
    string pw = body["password"]?.ToString();
    if (Security.PasswordProblem(pw) is string prob) return Bad(prob);
    db.Exec("UPDATE admins SET pw_hash=$h WHERE id=$id", new { h = Security.HashPassword(pw), id = c.Items["admin_id"] });
    db.Exec("DELETE FROM sessions WHERE admin_id=$id", new { id = c.Items["admin_id"] });
    Audit(Admin(c), "password-changed", Admin(c), "", c);
    return Results.Ok();
});

// ---------------------------------------------------------------- users (Admin or read-only Viewer)

app.MapGet("/api/admins", () => Results.Json(db.Query("SELECT id, username, role, disabled, created, last_login FROM admins ORDER BY username")));

long EnabledAdmins(long exceptId) => Convert.ToInt64(db.Scalar("SELECT COUNT(*) FROM admins WHERE role='Admin' AND disabled=0 AND id<>$id", new { id = exceptId }));
bool MyPasswordOk(HttpContext c, JsonObject body)
{
    var me = db.One("SELECT pw_hash FROM admins WHERE id=$id", new { id = c.Items["admin_id"] });
    return me != null && Security.VerifyPassword(body["myPassword"]?.ToString() ?? "", (string)me["pw_hash"]);
}
// Only the two roles exist; anything else is refused rather than guessed.
string RoleOf(JsonNode n) => (n?.ToString() ?? "Admin") switch { "Viewer" => "Viewer", "Admin" => "Admin", _ => null };

app.MapPost("/api/admins", (HttpContext c, JsonObject body) =>
{
    if (!IsAdmin(c)) return Bad("Admins only.", 403);
    if (!MyPasswordOk(c, body)) return Bad("Your password is wrong.", 403);
    string u = body["username"]?.ToString()?.Trim(), pw = body["password"]?.ToString(), role = RoleOf(body["role"]);
    if (role == null) return Bad("Role must be Admin or Viewer.");
    if (string.IsNullOrWhiteSpace(u) || u.Length > 64) return Bad("Enter a username.");
    if (Security.PasswordProblem(pw) is string prob) return Bad(prob);
    if (db.Scalar("SELECT 1 FROM admins WHERE username=$u", new { u }) != null) return Bad("That username exists.");
    db.Exec("INSERT INTO admins(username,pw_hash,created,role,disabled) VALUES($u,$h,$n,$r,0)", new { u, h = Security.HashPassword(pw), n = Db.Now(), r = role });
    Audit(Admin(c), "user-added", u, "role " + role, c);
    return Results.Ok();
});

// Edit a user: role, enabled/disabled, new password. The last enabled Admin cannot be demoted or disabled.
app.MapPost("/api/admins/{id:long}", (HttpContext c, long id, JsonObject body) =>
{
    if (!IsAdmin(c)) return Bad("Admins only.", 403);
    if (!MyPasswordOk(c, body)) return Bad("Your password is wrong.", 403);
    var u = db.One("SELECT id, username, role, disabled FROM admins WHERE id=$id", new { id });
    if (u == null) return Bad("Unknown user", 404);
    string role = body["role"] != null ? RoleOf(body["role"]) : (string)u["role"];
    if (role == null) return Bad("Role must be Admin or Viewer.");
    bool disabled = body["disabled"] != null ? (bool)body["disabled"] : Convert.ToInt64(u["disabled"]) != 0;
    string pw = body["password"]?.ToString();
    if (!string.IsNullOrEmpty(pw) && Security.PasswordProblem(pw) is string prob) return Bad(prob);
    if (id == (long)c.Items["admin_id"] && role != (string)u["role"]) return Bad("You cannot change your own role. Ask another Admin.", 409);
    if ((role != "Admin" || disabled) && (string)u["role"] == "Admin" && Convert.ToInt64(u["disabled"]) == 0 && EnabledAdmins(id) == 0)
        return Bad("This is the last enabled Admin. Make another user Admin first.", 409);
    if (id == (long)c.Items["admin_id"] && disabled) return Bad("You cannot disable your own account.", 409);
    var changes = new List<string>();
    if (role != (string)u["role"]) changes.Add("role " + u["role"] + " -> " + role);
    if (disabled != (Convert.ToInt64(u["disabled"]) != 0)) changes.Add(disabled ? "disabled" : "enabled");
    db.Exec("UPDATE admins SET role=$r, disabled=$d WHERE id=$id", new { id, r = role, d = disabled ? 1 : 0 });
    if (!string.IsNullOrEmpty(pw))
    {
        db.Exec("UPDATE admins SET pw_hash=$h WHERE id=$id", new { id, h = Security.HashPassword(pw) });
        changes.Add("password reset");
    }
    // Changed users sign in again so the new role or state applies at once.
    if (changes.Count > 0 && id != (long)c.Items["admin_id"]) db.Exec("DELETE FROM sessions WHERE admin_id=$id", new { id });
    Audit(Admin(c), "user-changed", (string)u["username"], changes.Count > 0 ? string.Join(", ", changes) : "no change", c);
    return Results.Ok();
});

app.MapPost("/api/admins/{id:long}/delete", (HttpContext c, long id, JsonObject body) =>
{
    if (!IsAdmin(c)) return Bad("Admins only.", 403);
    if (!MyPasswordOk(c, body)) return Bad("Your password is wrong.", 403);
    var u = db.One("SELECT id, username, role, disabled FROM admins WHERE id=$id", new { id });
    if (u == null) return Bad("Unknown user", 404);
    if (id == (long)c.Items["admin_id"]) return Bad("You cannot delete your own account.", 409);
    if ((string)u["role"] == "Admin" && Convert.ToInt64(u["disabled"]) == 0 && EnabledAdmins(id) == 0) return Bad("You cannot delete the last Admin.", 409);
    db.Exec("DELETE FROM sessions WHERE admin_id=$id", new { id });
    db.Exec("DELETE FROM admins WHERE id=$id", new { id });
    Audit(Admin(c), "user-deleted", (string)u["username"], "role " + u["role"], c);
    return Results.Ok();
});

// ---------------------------------------------------------------- enrollment tokens

// Addresses other computers can use to reach this console (shown when the admin browses via localhost).
string[] LanAddresses()
{
    try
    {
        return System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up &&
                        n.NetworkInterfaceType != System.Net.NetworkInformation.NetworkInterfaceType.Loopback)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Where(a => a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            .Select(a => a.Address.ToString()).Distinct().ToArray();
    }
    catch { return Array.Empty<string>(); }
}

app.MapGet("/api/enroll", () => Results.Json(new
{
    fingerprint,
    port,
    hostname = Environment.MachineName,
    addresses = LanAddresses(),
    tokens = db.Query("SELECT id, label, created_by, created, expires, uses_left FROM enroll_tokens WHERE expires > $n AND uses_left > 0 ORDER BY created DESC", new { n = Db.Now() })
}));

app.MapPost("/api/enroll", (HttpContext c, JsonObject body) =>
{
    string label = (body["label"]?.ToString() ?? "").Trim();
    int uses = Math.Clamp((int?)body["uses"] ?? 1, 1, 500);
    int hours = Math.Clamp((int?)body["hours"] ?? 24, 1, 24 * 30);
    string code = Security.NewEnrollCode();
    db.Exec("INSERT INTO enroll_tokens(token_hash,label,created_by,created,expires,uses_left) VALUES($h,$l,$by,$n,$e,$u)",
        new { h = Security.Sha256(code), l = label, by = Admin(c), n = Db.Now(), e = DateTime.UtcNow.AddHours(hours).ToString("o"), u = uses });
    Audit(Admin(c), "enroll-code-created", label, $"uses={uses}, valid {hours}h", c);
    // The code is shown once; only its hash is stored.
    return Results.Json(new { code, fingerprint, port, uses, hours, hostname = Environment.MachineName, addresses = LanAddresses() });
});

app.MapDelete("/api/enroll/{id:long}", (HttpContext c, long id) =>
{
    db.Exec("DELETE FROM enroll_tokens WHERE id=$id", new { id });
    Audit(Admin(c), "enroll-code-revoked", id.ToString(), "", c);
    return Results.Ok();
});

// ---------------------------------------------------------------- fleet

object AgentView(Dictionary<string, object> a)
{
    var last = a["last_seen"] as string;
    bool online = last != null && (DateTime.UtcNow - DateTime.Parse(last).ToUniversalTime()).TotalSeconds < OnlineSeconds;
    a["online"] = online;
    a.Remove("key_hash");
    // Laptop / desktop / server / virtual machine, as the agent detected it (SMBIOS chassis type, battery fallback).
    var dt = a.GetValueOrDefault("inventory") is string inv ? System.Text.RegularExpressions.Regex.Match(inv, "\"deviceType\"\\s*:\\s*\"([^\"]{0,160})\"") : null;
    a["device_type"] = dt != null && dt.Success ? System.Text.RegularExpressions.Regex.Unescape(dt.Groups[1].Value) : null;
    a.Remove("inventory");   // large; served by /api/agents/{id} and /api/agents/{id}/inventory
    return a;
}

// MITRE ATT&CK technique and the recommended action for a finding row (shared map in shared/Remediation.cs).
Dictionary<string, object> Enrich(Dictionary<string, object> f)
{
    string cat = f.GetValueOrDefault("category") as string ?? "", ind = f.GetValueOrDefault("indicator") as string ?? "";
    var (tid, tname) = EFD.Shared.Remediation.Technique(cat, ind);
    f["technique"] = tid.Length > 0 ? tid + " " + tname : "";
    f["techniqueUrl"] = EFD.Shared.Remediation.TechniqueUrl(tid);
    f["advice"] = (f.GetValueOrDefault("severity") as string) == "Info" ? "" : EFD.Shared.Remediation.Advice(cat, ind, f.GetValueOrDefault("action") as string ?? "");
    // OWASP Top 10:2025: the id the scan wrote (assessment) or EFD's shared map.
    string ow = f.GetValueOrDefault("owasp") as string;
    if (string.IsNullOrEmpty(ow) || EFD.Shared.Owasp.Get(ow) == null) ow = (f.GetValueOrDefault("severity") as string) == "Info" ? "" : EFD.Shared.Owasp.Map(cat, ind);
    var oc = EFD.Shared.Owasp.Get(ow);
    f["owasp"] = oc == null ? "" : oc.Id;
    f["owaspLabel"] = oc == null ? "" : oc.Code + " " + oc.Name;
    f["owaspUrl"] = oc == null ? "" : EFD.Shared.Owasp.Url(oc.Id);
    return f;
}

JsonNode InventoryOf(Dictionary<string, object> a)
{
    try { return a.GetValueOrDefault("inventory") is string s && s.Length > 0 ? JsonNode.Parse(s) : null; } catch { return null; }
}

app.MapGet("/api/overview", () =>
{
    var agents = db.Query("SELECT * FROM agents WHERE revoked = 0").Select(AgentView).Cast<Dictionary<string, object>>().ToList();
    int Verdict(string v) => agents.Count(a => string.Equals(a["last_verdict"] as string, v, StringComparison.OrdinalIgnoreCase));
    return Results.Json(new
    {
        total = agents.Count,
        online = agents.Count(a => (bool)a["online"]),
        critical = Verdict("CRITICAL"), high = Verdict("HIGH"), medium = Verdict("MEDIUM"), low = Verdict("LOW"), clean = Verdict("NONE"),
        openJobs = Convert.ToInt64(db.Scalar("SELECT COUNT(*) FROM jobs WHERE status IN ('queued','dispatched','running')")),
        recentFindings = db.Query(@"SELECT f.id, f.severity, f.module, f.category, f.indicator, f.path, a.hostname, f.agent_id, r.received
            FROM findings f JOIN reports r ON r.id = f.report_id JOIN agents a ON a.id = f.agent_id
            WHERE f.severity IN ('Critical','High') AND a.revoked = 0 ORDER BY r.received DESC LIMIT 50"),
        // Findings by severity across the latest report of each endpoint and kind (for the overview donut).
        findingCounts = db.Query(@"SELECT f.severity, COUNT(*) AS n FROM findings f JOIN agents a ON a.id = f.agent_id
            WHERE a.revoked = 0 AND f.report_id IN (SELECT MAX(id) FROM reports GROUP BY agent_id, kind) GROUP BY f.severity")
            .ToDictionary(r => (string)r["severity"] ?? "", r => Convert.ToInt64(r["n"])),
    });
});

app.MapGet("/api/agents", () => Results.Json(db.Query("SELECT * FROM agents WHERE revoked = 0 ORDER BY hostname").Select(AgentView)));

app.MapGet("/api/agents/{id}", (string id) =>
{
    var a = db.One("SELECT * FROM agents WHERE id=$id", new { id });
    if (a == null) return Bad("Unknown endpoint", 404);
    var inventory = InventoryOf(a);
    return Results.Json(new
    {
        inventory, inventoryAt = a.GetValueOrDefault("inventory_at"),
        agent = AgentView(a),
        reports = db.Query("SELECT id, kind, source, verdict, critical, high, medium, low, received, collected, folder, job_id FROM reports WHERE agent_id=$id ORDER BY received DESC LIMIT 100", new { id }),
        jobs = db.Query("SELECT * FROM jobs WHERE agent_id=$id ORDER BY created DESC LIMIT 50", new { id }),
        actions = db.Query("SELECT time, user, action, target, detail, result FROM actions WHERE agent_id=$id ORDER BY time DESC LIMIT 100", new { id })
            .Select(x => { x["label"] = EFD.Shared.Remediation.ActionLabel(x["action"] as string); return x; }).ToList(),
        webEvents = db.Query("SELECT id, time, kind, severity, target, verdict, process, detail FROM web_events WHERE agent_id=$id ORDER BY time DESC LIMIT 200", new { id }),
    });
});

// Browser + OS + installed-software inventory reported by the EFD Agent (read on the endpoint, no traffic inspection).
app.MapGet("/api/agents/{id}/inventory", (string id) =>
{
    var a = db.One("SELECT id, hostname, inventory, inventory_at FROM agents WHERE id=$id", new { id });
    if (a == null) return Bad("Unknown endpoint", 404);
    return Results.Json(new { id = a["id"], hostname = a["hostname"], inventoryAt = a["inventory_at"], inventory = InventoryOf(a) });
});

app.MapGet("/api/reports/{id:long}", (long id) =>
{
    var r = db.One("SELECT r.*, a.hostname FROM reports r JOIN agents a ON a.id = r.agent_id WHERE r.id=$id", new { id });
    if (r == null) return Bad("Unknown report", 404);
    return Results.Json(new
    {
        report = r,
        findings = db.Query(@"SELECT id, module, severity, category, indicator, evidence, path, action, owasp, confidence, signals FROM findings WHERE report_id=$id
            ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END", new { id }).Select(Enrich).ToList()
    });
});

const string LatestFindingsSql = @"SELECT f.id, f.severity, f.module, f.category, f.indicator, f.evidence, f.path, f.action, f.owasp, f.confidence, f.signals, a.hostname, f.agent_id, r.received, r.id AS report_id
        FROM findings f JOIN reports r ON r.id = f.report_id JOIN agents a ON a.id = f.agent_id";

string SevSet(string severity) => (severity ?? "high").ToLowerInvariant() switch
{
    "critical" or "only-critical" => "('Critical')",
    "medium" => "('Critical','High','Medium')",
    "all" => "('Critical','High','Medium','Low','Info')",
    "only-high" => "('High')",
    "only-medium" => "('Medium')",
    "only-low" => "('Low')",
    "only-info" => "('Info')",
    _ => "('Critical','High')"
};

app.MapGet("/api/findings", (string severity, string q, string agent) =>
{
    // Only the latest report per endpoint and kind, so fixed issues drop off.
    return Results.Json(db.Query($@"{LatestFindingsSql}
        WHERE a.revoked = 0 AND f.severity IN {SevSet(severity)}
          AND r.id IN (SELECT MAX(id) FROM reports GROUP BY agent_id, kind)
          AND ($agent IS NULL OR f.agent_id = $agent)
          AND ($q IS NULL OR f.indicator LIKE '%' || $q || '%' OR f.path LIKE '%' || $q || '%' OR a.hostname LIKE '%' || $q || '%')
        ORDER BY CASE f.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, r.received DESC LIMIT 2000",
        new { q = string.IsNullOrWhiteSpace(q) ? null : q.Trim(), agent = string.IsNullOrWhiteSpace(agent) ? null : agent }).Select(Enrich).ToList());
});

// ---------------------------------------------------------------- delete findings

List<long> Ids(JsonNode n) => (n as JsonArray)?.Select(x => { try { return (long?)x; } catch { return null; } })
    .Where(x => x != null).Select(x => x.Value).Distinct().Take(5000).ToList() ?? new List<long>();

const string VerdictCase = "CASE WHEN critical > 0 THEN 'CRITICAL' WHEN high > 0 THEN 'HIGH' WHEN medium > 0 THEN 'MEDIUM' WHEN low > 0 THEN 'LOW' ELSE 'NONE' END";

// Deleting a finding removes it from the console database (false positive, accepted risk, already fixed).
// It never touches the endpoint. Report counts and endpoint verdicts are recalculated, and each deletion is audited.
int DeleteFindingRows(List<long> ids, string actor, string reason, HttpContext c, string auditKind = "finding-deleted")
{
    using var conn = db.Open();
    using var tx = conn.BeginTransaction();
    var rows = new List<Dictionary<string, object>>();
    foreach (var chunk in ids.Chunk(400))
        rows.AddRange(db.Query($@"SELECT f.id, f.report_id, f.agent_id, f.severity, f.indicator, a.hostname FROM findings f JOIN agents a ON a.id = f.agent_id
            WHERE f.id IN ({string.Join(",", chunk)})", null, conn, tx));
    if (rows.Count == 0) { tx.Rollback(); return 0; }
    foreach (var chunk in rows.Select(r => (long)r["id"]).Chunk(400))
        db.Exec($"DELETE FROM findings WHERE id IN ({string.Join(",", chunk)})", null, conn, tx);
    foreach (var rid in rows.Select(r => (long)r["report_id"]).Distinct())
    {
        db.Exec(@"UPDATE reports SET
            critical = (SELECT COUNT(*) FROM findings WHERE report_id = $id AND severity = 'Critical'),
            high = (SELECT COUNT(*) FROM findings WHERE report_id = $id AND severity = 'High'),
            medium = (SELECT COUNT(*) FROM findings WHERE report_id = $id AND severity = 'Medium'),
            low = (SELECT COUNT(*) FROM findings WHERE report_id = $id AND severity = 'Low') WHERE id = $id", new { id = rid }, conn, tx);
        db.Exec($"UPDATE reports SET verdict = {VerdictCase} WHERE id = $id", new { id = rid }, conn, tx);
    }
    foreach (var aid in rows.Select(r => (string)r["agent_id"]).Distinct())
    {
        var worst = db.Scalar(@"SELECT verdict FROM reports WHERE id IN (SELECT MAX(id) FROM reports WHERE agent_id=$id GROUP BY kind)
            ORDER BY CASE verdict WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END LIMIT 1", new { id = aid }, conn, tx);
        db.Exec("UPDATE agents SET last_verdict=$v WHERE id=$id", new { v = worst?.ToString(), id = aid }, conn, tx);
    }
    tx.Commit();
    foreach (var r in rows.Take(500))
        Audit(actor, auditKind, (string)r["hostname"], $"[{r["severity"]}] {r["indicator"]}" + (reason.Length > 0 ? " | " + reason : ""), c);
    if (rows.Count > 500) Audit(actor, auditKind, "(bulk)", $"{rows.Count - 500} more findings", c);
    Bump();
    return rows.Count;
}

app.MapPost("/api/findings/delete", (HttpContext c, JsonObject body) =>
{
    var ids = Ids(body["ids"]);
    if (ids.Count == 0) return Bad("Select one or more findings to delete.");
    string reason = Str(body["reason"], 300).Trim();
    int n = DeleteFindingRows(ids, Admin(c), reason.Length > 0 ? "reason: " + reason : "", c);
    if (n == 0) return Bad("Those findings no longer exist.", 404);
    return Results.Json(new { deleted = n });
});

// "Delete permanently" from the drive: one remove-artifact job per endpoint. The agent removes each finding's artifact
// (browser-history entries, hosts lines, DNS cache, files) and reports back; the findings it removed are then deleted here.
app.MapPost("/api/findings/remove-from-drive", (HttpContext c, JsonObject body) =>
{
    if (!IsAdmin(c)) return Bad("Admins only.", 403);
    var ids = Ids(body["ids"]);
    if (ids.Count == 0) return Bad("Select one or more findings.");
    string reason = Str(body["reason"], 300).Trim();
    var rows = new List<Dictionary<string, object>>();
    foreach (var chunk in ids.Chunk(400))
        rows.AddRange(db.Query($@"SELECT f.id, f.agent_id, f.severity, f.category, f.indicator, f.path, f.evidence, a.hostname, a.revoked FROM findings f JOIN agents a ON a.id = f.agent_id
            WHERE f.id IN ({string.Join(",", chunk)})"));
    if (rows.Count == 0) return Bad("Those findings no longer exist.", 404);
    var jobs = new JsonArray(); int skipped = 0;
    foreach (var g in rows.GroupBy(r => (string)r["agent_id"]))
    {
        if ((long)g.First()["revoked"] == 1) { skipped += g.Count(); continue; }
        var items = new JsonArray();
        foreach (var r in g)
            items.Add(new JsonObject { ["key"] = r["id"].ToString(), ["severity"] = r["severity"] as string ?? "", ["category"] = r["category"] as string ?? "",
                ["indicator"] = r["indicator"] as string ?? "", ["path"] = r["path"] as string ?? "", ["evidence"] = r["evidence"] as string ?? "" });
        var prm = new JsonObject { ["items"] = items, ["reason"] = reason };
        db.Exec("INSERT INTO jobs(agent_id,kind,status,created_by,created,params) VALUES($id,'remove-artifact','queued',$by,$n,$p)", new { id = g.Key, by = Admin(c), n = Db.Now(), p = prm.ToJsonString() });
        long jobId = Convert.ToInt64(db.Scalar("SELECT MAX(id) FROM jobs WHERE agent_id=$id AND kind='remove-artifact'", new { id = g.Key }));
        string host = (string)g.First()["hostname"];
        Audit(Admin(c), "response-remove-artifact", host, $"{g.Count()} finding(s) to delete permanently from the drive; reason: {reason}; job {jobId}", c);
        jobs.Add(new JsonObject { ["jobId"] = jobId, ["hostname"] = host, ["count"] = g.Count() });
    }
    Interlocked.Increment(ref changeVersion);
    return Results.Json(new { jobs, skipped });
});

// ---------------------------------------------------------------- Quarantine (round 13)
// Detections held in the EFD Dashboard's quarantine on each endpoint, rebuilt from the synced action log:
// a detection is still quarantined while its latest action is QuarantineDetection (not deleted, repaired or removed).
var quarantinePending = new System.Collections.Concurrent.ConcurrentDictionary<string, long>();   // agent|indicator -> remove-artifact job

List<Dictionary<string, object>> QuarantinedNow()
{
    var rows = db.Query(@"SELECT x.id, x.agent_id, x.time, x.user, x.action, x.target, x.detail, x.result, a.hostname FROM actions x JOIN agents a ON a.id = x.agent_id
        WHERE a.revoked = 0 AND x.action IN ('QuarantineDetection','DeleteQuarantined','RemoveFromDrive','RepairDetection') ORDER BY x.id");
    // A pending delete whose job ended without results (failed, cancelled, endpoint removed) shows the row again.
    foreach (var jid in quarantinePending.Values.Distinct().ToList())
        if (db.Scalar("SELECT status FROM jobs WHERE id=$id", new { id = jid }) is not string st || st is "failed" or "cancelled" or "done")
            foreach (var k in quarantinePending.Where(kv => kv.Value == jid).Select(kv => kv.Key).ToList()) quarantinePending.TryRemove(k, out _);
    var latest = new Dictionary<string, Dictionary<string, object>>();
    foreach (var r in rows)
    {
        string act = r["action"] as string ?? "", res = r["result"] as string ?? "";
        if (act == "RemoveFromDrive" && !res.StartsWith("OK", StringComparison.OrdinalIgnoreCase)) continue;   // a failed removal leaves it quarantined
        latest[r["agent_id"] + "|" + r["target"]] = r;
    }
    var list = new List<Dictionary<string, object>>();
    foreach (var (key, r) in latest)
    {
        if ((r["action"] as string) != "QuarantineDetection" || quarantinePending.ContainsKey(key)) continue;
        var m = System.Text.RegularExpressions.Regex.Match(r["detail"] as string ?? "", @"^\[(\w+) ([^\]]*)\]\s*(.*)$");
        string rest = m.Success ? m.Groups[3].Value : r["detail"] as string ?? "";
        int bar = rest.LastIndexOf(" | ", StringComparison.Ordinal);
        list.Add(new Dictionary<string, object>
        {
            ["id"] = r["id"], ["agentId"] = r["agent_id"], ["hostname"] = r["hostname"], ["indicator"] = r["target"],
            ["severity"] = m.Success ? m.Groups[1].Value : "", ["category"] = m.Success ? m.Groups[2].Value : "",
            ["reason"] = bar >= 0 ? rest[..bar] : rest, ["file"] = bar >= 0 ? rest[(bar + 3)..] : "", ["time"] = r["time"], ["user"] = r["user"],
        });
    }
    string[] order = { "Critical", "High", "Medium", "Low", "Info" };
    return list.OrderBy(x => Array.IndexOf(order, x["severity"] as string) is int i && i >= 0 ? i : 9).ThenBy(x => x["hostname"] as string).ThenByDescending(x => x["time"] as string).ToList();
}

app.MapGet("/api/quarantine", () => Results.Json(new { items = QuarantinedNow(), pending = quarantinePending.Count }));

// Delete permanently (selected or all): one remove-artifact job per endpoint. The rows leave the list at once
// (pending) and come back only if the endpoint reports that the removal failed.
app.MapPost("/api/quarantine/delete", (HttpContext c, JsonObject body) =>
{
    if (!IsAdmin(c)) return Bad("Admins only.", 403);
    bool all = body["all"]?.GetValue<bool>() == true;
    var ids = Ids(body["ids"]).ToHashSet();
    string reason = Str(body["reason"], 300).Trim();
    var items = QuarantinedNow().Where(x => all || ids.Contains(Convert.ToInt64(x["id"]))).ToList();
    if (items.Count == 0) return Bad("Nothing to delete: those detections are no longer in quarantine.", 404);
    var jobs = new JsonArray();
    foreach (var g in items.GroupBy(x => (string)x["agentId"]))
    {
        var arr = new JsonArray();
        foreach (var x in g)
            arr.Add(new JsonObject { ["key"] = "q:" + x["id"], ["severity"] = x["severity"] as string ?? "", ["category"] = x["category"] as string ?? "",
                ["indicator"] = x["indicator"] as string ?? "", ["path"] = "", ["evidence"] = "" });
        var prm = new JsonObject { ["items"] = arr, ["reason"] = reason, ["source"] = "quarantine" };
        db.Exec("INSERT INTO jobs(agent_id,kind,status,created_by,created,params) VALUES($id,'remove-artifact','queued',$by,$n,$p)", new { id = g.Key, by = Admin(c), n = Db.Now(), p = prm.ToJsonString() });
        long jobId = Convert.ToInt64(db.Scalar("SELECT MAX(id) FROM jobs WHERE agent_id=$id AND kind='remove-artifact'", new { id = g.Key }));
        foreach (var x in g) quarantinePending[g.Key + "|" + x["indicator"]] = jobId;
        string host = (string)g.First()["hostname"];
        Audit(Admin(c), "quarantine-delete", host, $"{(all ? "Delete all: " : "")}{g.Count()} quarantined detection(s) to delete permanently; reason: {reason}; job {jobId}", c);
        jobs.Add(new JsonObject { ["jobId"] = jobId, ["hostname"] = host, ["count"] = g.Count() });
    }
    Bump();
    return Results.Json(new { jobs, count = items.Count });
});

// Delete web & app protection events (for example decoy false alarms). Admin only (Viewers cannot POST); audited.
app.MapPost("/api/web-events/delete", (HttpContext c, JsonObject body) =>
{
    var ids = (body["ids"] as JsonArray ?? new JsonArray()).Select(x => { try { return x?.GetValue<long>() ?? 0; } catch { return 0L; } }).Where(x => x > 0).Distinct().Take(5000).ToList();
    if (ids.Count == 0) return Bad("Nothing selected.");
    string reason = Str(body["reason"], 300).Trim();
    var rows = new List<Dictionary<string, object>>();
    foreach (var chunk in ids.Chunk(400))
        rows.AddRange(db.Query($"SELECT e.id, a.hostname, e.kind, e.severity, e.target, e.verdict FROM web_events e JOIN agents a ON a.id = e.agent_id WHERE e.id IN ({string.Join(",", chunk)})"));
    foreach (var chunk in ids.Chunk(400)) db.Exec($"DELETE FROM web_events WHERE id IN ({string.Join(",", chunk)})");
    foreach (var r in rows.Take(200))
        Audit(Admin(c), "web-event-deleted", (string)r["hostname"], $"[{r["severity"]}] {r["kind"]}: {r["target"]} - {r["verdict"]}" + (reason.Length > 0 ? " | reason: " + reason : ""), c);
    if (rows.Count > 200) Audit(Admin(c), "web-event-deleted", "(bulk)", $"{rows.Count - 200} more events deleted", c);
    Bump();
    return Results.Json(new { deleted = rows.Count });
});

// ---------------------------------------------------------------- PDF reports

byte[] Logo(string name = "EFD.logo-light.png")
{
    using var s = typeof(Db).Assembly.GetManifestResourceStream(name);
    if (s == null) return null;
    var ms = new MemoryStream(); s.CopyTo(ms); return ms.ToArray();
}

// Case details for the forensic case-report PDF: from the console's "Case details" dialog (query string or JSON body).
EFD.Shared.PdfCaseInfo CaseInfo(HttpContext c, JsonObject body, string defaultCase)
{
    string V(string key, int max)
    {
        string v = body?[key]?.ToString() ?? c.Request.Query[key].ToString();
        v = (v ?? "").Trim();
        return v.Length > max ? v[..max] : v;
    }
    return new EFD.Shared.PdfCaseInfo
    {
        CaseNumber = V("caseNumber", 120) is { Length: > 0 } n ? n : defaultCase,
        CaseName = V("caseName", 120),
        Examiner = V("examiner", 120) is { Length: > 0 } e ? e : Admin(c),
        Organization = V("organization", 120),
        Notes = V("notes", 4000),
        ReportDate = DateTime.Now.ToString("yyyy-MM-dd HH:mm") + " (UTC " + DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm") + ")",
        ToolVersion = "EFD Admin Console " + typeof(Db).Assembly.GetName().Version?.ToString(3),
    };
}

EFD.Shared.PdfFinding ToPdf(Dictionary<string, object> f, bool withHost) => new()
{
    Severity = f["severity"] as string ?? "", Category = f["category"] as string ?? "", Indicator = f["indicator"] as string ?? "",
    Path = f["path"] as string ?? "", Evidence = f["evidence"] as string ?? "", Action = f["action"] as string ?? "",
    Source = withHost ? (f.TryGetValue("hostname", out var h) ? h as string : "") + (f["module"] is string m && m.Length > 0 ? " / " + m : "") : f["module"] as string ?? "",
    Technique = EFD.Shared.Remediation.TechniqueLabel(f["category"] as string, f["indicator"] as string),
    Owasp = (f.GetValueOrDefault("severity") as string) == "Info" ? "" : EFD.Shared.Owasp.Get(f.GetValueOrDefault("owasp") as string ?? "") is { } oc ? oc.Code + " " + oc.Name : EFD.Shared.Owasp.Label(f["category"] as string, f["indicator"] as string),
};

IResult Pdf(byte[] data, string name) => Results.File(data, "application/pdf", name);

app.MapGet("/api/reports/{id:long}/pdf", (HttpContext c, long id) =>
{
    var r = db.One("SELECT r.*, a.hostname, a.os, a.ip, a.username, a.efd_version FROM reports r JOIN agents a ON a.id = r.agent_id WHERE r.id=$id", new { id });
    if (r == null) return Bad("Unknown report", 404);
    var d = new EFD.Shared.PdfReportData
    {
        Title = $"EFD Report - {r["hostname"]}", Subtitle = $"{r["kind"]} scan, {(r["source"] as string == "remote" ? "requested from the EFD Admin Console" : "run on the endpoint")}",
        Verdict = r["verdict"] as string ?? "", Summary = r["summary"] as string ?? "", LogoPng = Logo(), SourceHeader = "Module",
        LogoDarkPng = Logo("EFD.logo-dark.png"), Host = r["hostname"] as string ?? "", Case = CaseInfo(c, null, $"EFD-{r["hostname"]}-{id}"),
    };
    d.Facts.Add(new("Endpoint", r["hostname"] as string));
    d.Facts.Add(new("Operating system", r["os"] as string));
    d.Facts.Add(new("IP addresses", r["ip"] as string));
    d.Facts.Add(new("Signed-in user", r["username"] as string));
    d.Facts.Add(new("EFD version", r["efd_version"] as string));
    d.Facts.Add(new("Collection time (UTC)", r["collected"] as string));
    d.Facts.Add(new("Received", r["received"] as string));
    d.Facts.Add(new("Evidence folder", r["folder"] as string));
    d.Facts.Add(new("Exported by", Admin(c) + " from the EFD Admin Console"));
    foreach (var f in db.Query(@"SELECT module, severity, category, indicator, evidence, path, action FROM findings WHERE report_id=$id
        ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END", new { id }))
        d.Findings.Add(ToPdf(f, false));
    if (r["folder"] is string folderName && folderName.Length > 0) d.EvidenceFiles.Add(new[] { folderName + " (on the endpoint)", "", "Hashes are in SHA256_Manifest.csv in that folder" });
    Audit(Admin(c), "pdf-exported", r["hostname"] as string, $"report {id}", c);
    return Pdf(EFD.Shared.PdfReport.Build(d), $"EFD_Report_{r["hostname"]}_{id}.pdf");
});

app.MapPost("/api/findings/pdf", (HttpContext c, JsonObject body) =>
{
    var ids = Ids(body["ids"]);
    if (ids.Count == 0) return Bad("Select one or more findings.");
    var rows = new List<Dictionary<string, object>>();
    foreach (var chunk in ids.Chunk(400))
        rows.AddRange(db.Query($"{LatestFindingsSql} WHERE f.id IN ({string.Join(",", chunk)})"));
    rows = rows.OrderBy(f => Array.IndexOf(new[] { "Critical", "High", "Medium", "Low", "Info" }, f["severity"] as string) is int i && i >= 0 ? i : 9).ToList();
    var hosts = rows.Select(r => r["hostname"] as string).Distinct().ToList();
    var d = new EFD.Shared.PdfReportData
    {
        Title = Str(body["title"], 80).Trim() is { Length: > 0 } t ? t : "EFD Findings Report",
        Subtitle = $"{rows.Count} finding(s) from {hosts.Count} endpoint(s), exported from the EFD Admin Console",
        LogoPng = Logo(), SourceHeader = "Endpoint / module", LogoDarkPng = Logo("EFD.logo-dark.png"),
    };
    d.Host = hosts.Count == 1 ? hosts[0] : $"{hosts.Count} endpoints";
    d.Case = CaseInfo(c, body, $"EFD-{DateTime.Now:yyyyMMdd-HHmm}");
    foreach (var bid in Ids(body["bookmarks"]).ToHashSet())
        if (rows.FirstOrDefault(r => Convert.ToInt64(r["id"]) == bid) is { } br) d.Bookmarks.Add(ToPdf(br, true));
    d.Facts.Add(new("Endpoints", string.Join(", ", hosts.Take(30)) + (hosts.Count > 30 ? $" and {hosts.Count - 30} more" : "")));
    d.Facts.Add(new("Filter", Str(body["filter"], 200)));
    d.Facts.Add(new("Exported by", Admin(c)));
    foreach (var f in rows) d.Findings.Add(ToPdf(f, true));
    Audit(Admin(c), "pdf-exported", "(findings)", $"{rows.Count} findings", c);
    return Pdf(EFD.Shared.PdfReport.Build(d), $"EFD_Findings_{DateTime.Now:yyyyMMdd_HHmm}.pdf");
});

// ---------------------------------------------------------------- Excel exports

IResult Xlsx(byte[] data, string name) => Results.File(data, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", name);

EFD.Shared.XlsxWriter.Sheet FindingsSheet(IEnumerable<Dictionary<string, object>> rows, bool withHost)
{
    var s = withHost ? new EFD.Shared.XlsxWriter.Sheet("Findings", "Severity", "Endpoint", "Module", "Category", "Indicator", "Path", "Evidence", "Suggested action", "ATT&CK technique", "OWASP Top 10:2025", "Recommended action", "Received")
                     : new EFD.Shared.XlsxWriter.Sheet("Findings", "Severity", "Module", "Category", "Indicator", "Path", "Evidence", "Suggested action", "ATT&CK technique", "OWASP Top 10:2025", "Recommended action");
    foreach (var f0 in rows)
    {
        var f = Enrich(new Dictionary<string, object>(f0));
        if (withHost) s.Add(f["severity"], f.GetValueOrDefault("hostname"), f["module"], f["category"], f["indicator"], f["path"], f["evidence"], f["action"], f["technique"], f["owaspLabel"], f["advice"], f.GetValueOrDefault("received"));
        else s.Add(f["severity"], f["module"], f["category"], f["indicator"], f["path"], f["evidence"], f["action"], f["technique"], f["owaspLabel"], f["advice"]);
    }
    return s;
}

app.MapGet("/api/reports/{id:long}/xlsx", (HttpContext c, long id) =>
{
    var r = db.One("SELECT r.*, a.hostname, a.os, a.ip, a.username, a.efd_version FROM reports r JOIN agents a ON a.id = r.agent_id WHERE r.id=$id", new { id });
    if (r == null) return Bad("Unknown report", 404);
    var info = new EFD.Shared.XlsxWriter.Sheet("Report", "Field", "Value");
    info.Add("Report", $"EFD Report - {r["hostname"]} ({r["kind"]} scan)");
    foreach (var k in new[] { "verdict", "hostname", "os", "ip", "username", "efd_version", "kind", "source", "collected", "received", "folder" }) info.Add(k switch
    {
        "hostname" => "Endpoint", "os" => "Operating system", "ip" => "IP addresses", "username" => "Signed-in user", "efd_version" => "EFD version",
        "folder" => "Evidence folder", _ => char.ToUpper(k[0]) + k[1..]
    }, r[k]);
    info.Add("Counts", $"{r["critical"]} critical, {r["high"]} high, {r["medium"]} medium, {r["low"]} low");
    info.Add("Exported by", Admin(c) + " from the EFD Admin Console, " + DateTime.Now.ToString("yyyy-MM-dd HH:mm"));
    var rows = db.Query(@"SELECT module, severity, category, indicator, evidence, path, action FROM findings WHERE report_id=$id
        ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END", new { id });
    var sheets = new List<EFD.Shared.XlsxWriter.Sheet> { info, FindingsSheet(rows, false) };
    if ((r["summary"] as string ?? "").Length > 0)
    {
        var sum = new EFD.Shared.XlsxWriter.Sheet("Summary", "Summary");
        foreach (var line in ((string)r["summary"]).Replace("\r", "").Split('\n')) sum.Add(line);
        sheets.Add(sum);
    }
    Audit(Admin(c), "excel-exported", r["hostname"] as string, $"report {id}", c);
    return Xlsx(EFD.Shared.XlsxWriter.Build(sheets), $"EFD_Report_{r["hostname"]}_{id}.xlsx");
});

app.MapPost("/api/findings/xlsx", (HttpContext c, JsonObject body) =>
{
    var ids = Ids(body["ids"]);
    if (ids.Count == 0) return Bad("Select one or more findings.");
    var rows = new List<Dictionary<string, object>>();
    foreach (var chunk in ids.Chunk(400))
        rows.AddRange(db.Query($"{LatestFindingsSql} WHERE f.id IN ({string.Join(",", chunk)})"));
    rows = rows.OrderBy(f => Array.IndexOf(new[] { "Critical", "High", "Medium", "Low", "Info" }, f["severity"] as string) is int i && i >= 0 ? i : 9).ToList();
    var info = new EFD.Shared.XlsxWriter.Sheet("Report", "Field", "Value");
    info.Add("Report", Str(body["title"], 80).Trim() is { Length: > 0 } t ? t : "EFD Findings Report");
    info.Add("Filter", Str(body["filter"], 200));
    info.Add("Findings", rows.Count);
    info.Add("Endpoints", string.Join(", ", rows.Select(r => r["hostname"] as string).Distinct()));
    info.Add("Exported by", Admin(c) + ", " + DateTime.Now.ToString("yyyy-MM-dd HH:mm"));
    Audit(Admin(c), "excel-exported", "(findings)", $"{rows.Count} findings", c);
    return Xlsx(EFD.Shared.XlsxWriter.Build(new[] { info, FindingsSheet(rows, true) }), $"EFD_Findings_{DateTime.Now:yyyyMMdd_HHmm}.xlsx");
});

// ---------------------------------------------------------------- remediation and recommendations
// Actions come from the EFD Dashboard on the endpoint (stop process, quarantine, block IP, dismissed detections),
// sent by the agent. Recommendations are built from the latest findings and matched against those actions.

object RemediationFor(string agentId)
{
    var a = db.One("SELECT * FROM agents WHERE id=$id", new { id = agentId });
    if (a == null) return null;
    var latest = db.Query($@"{LatestFindingsSql} WHERE f.agent_id = $id AND r.id IN (SELECT MAX(id) FROM reports WHERE agent_id = $id GROUP BY kind)", new { id = agentId });
    var acts = db.Query("SELECT time, user, action, target, detail, result, source, received FROM actions WHERE agent_id=$id ORDER BY time DESC LIMIT 2000", new { id = agentId });
    var rf = latest.Select(f => new EFD.Shared.RemediationFinding
    {
        Severity = f["severity"] as string ?? "", Category = f["category"] as string ?? "", Indicator = f["indicator"] as string ?? "",
        Path = f["path"] as string ?? "", Evidence = f["evidence"] as string ?? "", Action = f["action"] as string ?? "", Source = f["module"] as string ?? "",
    }).ToList();
    var ra = acts.Select(x => new EFD.Shared.RemediationAction
    {
        Time = x["time"] as string ?? "", User = x["user"] as string ?? "", Action = x["action"] as string ?? "",
        Target = x["target"] as string ?? "", Detail = x["detail"] as string ?? "", Result = x["result"] as string ?? "",
    }).ToList();
    var plan = EFD.Shared.Remediation.Build(rf, ra);
    return new
    {
        agent = AgentView(a), plan, general = EFD.Shared.Remediation.General(rf, plan),
        actions = acts.Select(x => { x["label"] = EFD.Shared.Remediation.ActionLabel(x["action"] as string); return x; }).ToList(),
        open = plan.Count(p => p.Status == "Open"), contained = plan.Count(p => p.Status == "Contained"), done = plan.Count(p => p.Status == "Done"),
    };
}

app.MapGet("/api/remediation", () =>
{
    var agents = db.Query("SELECT id FROM agents WHERE revoked = 0 ORDER BY hostname").Select(r => (string)r["id"]).ToList();
    var rows = agents.Select(id => RemediationFor(id)).Where(x => x != null).Select(x =>
    {
        dynamic d = x;
        return new { agent = d.agent, open = (int)d.open, contained = (int)d.contained, done = (int)d.done, actions = ((System.Collections.IList)d.actions).Count };
    }).ToList();
    var recent = db.Query(@"SELECT x.time, x.user, x.action, x.target, x.detail, x.result, a.hostname, x.agent_id FROM actions x JOIN agents a ON a.id = x.agent_id
        WHERE a.revoked = 0 ORDER BY x.time DESC LIMIT 200");
    foreach (var r in recent) r["label"] = EFD.Shared.Remediation.ActionLabel(r["action"] as string);
    return Results.Json(new { endpoints = rows, recent });
});

app.MapGet("/api/agents/{id}/remediation", (string id) => RemediationFor(id) is { } r ? Results.Json(r) : Bad("Unknown endpoint", 404));

app.MapGet("/api/agents/{id}/remediation/{fmt}", (HttpContext c, string id, string fmt) =>
{
    if (fmt is not ("pdf" or "xlsx")) return Bad("Unknown format", 404);
    if (RemediationFor(id) is not { } obj) return Bad("Unknown endpoint", 404);
    dynamic d = obj;
    var a = (Dictionary<string, object>)d.agent;
    var plan = (List<EFD.Shared.Recommendation>)d.plan;
    var general = (List<string>)d.general;
    var acts = (List<Dictionary<string, object>>)d.actions;
    string host = a["hostname"] as string ?? "endpoint";
    Audit(Admin(c), fmt == "pdf" ? "pdf-exported" : "excel-exported", host, "remediation report", c);
    if (fmt == "xlsx")
    {
        var info = new EFD.Shared.XlsxWriter.Sheet("Summary", "Field", "Value");
        info.Add("Report", "EFD Remediation and Recommendation Report - " + host);
        info.Add("Verdict", a["last_verdict"]); info.Add("Endpoint", host); info.Add("IP addresses", a["ip"]); info.Add("Operating system", a["os"]);
        info.Add("Signed-in user", a["username"]); info.Add("Last report", a["last_report"]);
        info.Add("Recommendations", $"{plan.Count} total: {(int)d.open} open, {(int)d.contained} contained, {(int)d.done} done");
        info.Add("Exported by", Admin(c) + ", " + DateTime.Now.ToString("yyyy-MM-dd HH:mm"));
        var g = new EFD.Shared.XlsxWriter.Sheet("General advice", "#", "Recommendation");
        for (int i = 0; i < general.Count; i++) g.Add(i + 1, general[i]);
        var p = new EFD.Shared.XlsxWriter.Sheet("Recommendations", "Priority", "Status", "Category", "Finding", "Recommended action", "Containment evidence", "Module");
        foreach (var r in plan) p.Add(r.Priority, r.Status, r.Category, r.Finding, r.Recommended, r.Evidence, r.Source);
        var x = new EFD.Shared.XlsxWriter.Sheet("Actions taken", "Time (UTC)", "User", "Action", "Target", "Detail", "Result");
        foreach (var r in acts) x.Add(r["time"], r["user"], r["label"], r["target"], r["detail"], r["result"]);
        return Xlsx(EFD.Shared.XlsxWriter.Build(new[] { info, g, p, x }), $"EFD_Remediation_{host}.xlsx");
    }
    var pdf = new EFD.Shared.PdfReportData
    {
        Title = "EFD Remediation Report - " + host,
        Subtitle = "Recommendations built from the latest findings, matched against the containment actions taken on the endpoint.",
        Verdict = a["last_verdict"] as string ?? "", LogoPng = Logo(), SourceHeader = "Module", FindingsTitle = "Findings in the latest reports", SummaryTitle = "Recommendations for this endpoint",
        LogoDarkPng = Logo("EFD.logo-dark.png"), Host = host, Case = CaseInfo(c, null, $"EFD-{host}-REM"),
        Summary = string.Join("\n", general.Select((s, i) => $"{i + 1}. {s}")),
    };
    pdf.Facts.Add(new("Endpoint", host)); pdf.Facts.Add(new("IP addresses", a["ip"] as string)); pdf.Facts.Add(new("Operating system", a["os"] as string));
    pdf.Facts.Add(new("Signed-in user", a["username"] as string));
    pdf.Facts.Add(new("Recommendations", $"{plan.Count}: {(int)d.open} open, {(int)d.contained} contained, {(int)d.done} done"));
    pdf.Facts.Add(new("Exported by", Admin(c) + " from the EFD Admin Console"));
    var t1 = new EFD.Shared.PdfTable { Title = "Recommendations", Headers = new[] { "Priority", "Status", "Finding", "Recommended action" }, Widths = new[] { 0.9f, 1.6f, 3.2f, 4.3f }, BadgeColumn = 0 };
    foreach (var r in plan) t1.Rows.Add(new[] { r.Priority, r.Status + (r.Evidence.Length > 0 ? ": " + r.Evidence : ""), (r.Category.Length > 0 ? r.Category + ": " : "") + r.Finding, r.Recommended });
    var t2 = new EFD.Shared.PdfTable { Title = "Actions taken on the endpoint", Note = "From the EFD Dashboard action log, sent by the EFD Agent.", Headers = new[] { "Time (UTC)", "User", "Action", "Target and detail", "Result" }, Widths = new[] { 1.6f, 1.6f, 1.6f, 4f, 1.2f } };
    foreach (var r in acts.Take(300)) t2.Rows.Add(new[] { (r["time"] as string ?? "").Replace("T", " ").Split('.')[0], r["user"] as string, r["label"] as string, (r["target"] as string) + ((r["detail"] as string) is { Length: > 0 } dt ? " | " + dt : ""), r["result"] as string });
    pdf.Tables.Add(t1); pdf.Tables.Add(t2);
    var latest = db.Query($@"{LatestFindingsSql} WHERE f.agent_id = $id AND r.id IN (SELECT MAX(id) FROM reports WHERE agent_id = $id GROUP BY kind)
        ORDER BY CASE f.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END", new { id });
    foreach (var f in latest) pdf.Findings.Add(ToPdf(f, false));
    return Pdf(EFD.Shared.PdfReport.Build(pdf), $"EFD_Remediation_{host}.pdf");
});

// ---------------------------------------------------------------- delete an endpoint
// Permanent: removes the endpoint, its reports, findings, scans and actions. The hostname must be typed.

app.MapGet("/api/agents/removed", () => Results.Json(db.Query("SELECT * FROM agents WHERE revoked = 1 ORDER BY hostname").Select(AgentView)));

app.MapPost("/api/agents/{id}/delete", (HttpContext c, string id, JsonObject body) =>
{
    var a = db.One("SELECT hostname FROM agents WHERE id=$id", new { id });
    if (a == null) return Bad("Unknown endpoint", 404);
    if (!string.Equals(body["confirm"]?.ToString()?.Trim(), (string)a["hostname"], StringComparison.OrdinalIgnoreCase))
        return Bad("Type the endpoint's hostname to confirm.", 422);
    string reason = Str(body["reason"], 300).Trim();
    using var conn = db.Open();
    using var tx = conn.BeginTransaction();
    long reports = Convert.ToInt64(db.Scalar("SELECT COUNT(*) FROM reports WHERE agent_id=$id", new { id }, conn, tx));
    long findings = Convert.ToInt64(db.Scalar("SELECT COUNT(*) FROM findings WHERE agent_id=$id", new { id }, conn, tx));
    foreach (var table in new[] { "findings", "reports", "jobs", "actions" })
        db.Exec($"DELETE FROM {table} WHERE agent_id=$id", new { id }, conn, tx);
    db.Exec("DELETE FROM agents WHERE id=$id", new { id }, conn, tx);
    tx.Commit();
    Audit(Admin(c), "endpoint-deleted", (string)a["hostname"], $"Endpoint and its data deleted ({reports} reports, {findings} findings)" + (reason.Length > 0 ? " | reason: " + reason : ""), c);
    return Results.Json(new { deleted = true, reports, findings });
});
// ---------------------------------------------------------------- updates and signature packs

string Current = typeof(Db).Assembly.GetName().Version?.ToString(3);
const string DefaultFeed = "https://api.github.com/repos/Crisvil/Endpoint-Forensics-Detection/releases/latest";
// GitHub Releases page of EFD; a version's page is ReleasesPage + "/tag/" + version (for example .../releases/tag/3.6.0).
const string ReleasesPage = "https://github.com/Crisvil/Endpoint-Forensics-Detection/releases";
const string EfdRelease = "3.6.0"; // EFD package release this console ships with (EFD_Setup.exe, agents)
// Consoles that saved a feed of an earlier repository name move to the current repository automatically.
{
    var savedFeed = db.Setting("update_feed");
    if (!string.IsNullOrEmpty(savedFeed) && System.Text.RegularExpressions.Regex.IsMatch(savedFeed,
            @"github\.com/repos/Crisvil/(EFD---Endpoint-Forensics-Detection|EFD-Endpoint-Forensics-Detection|Windows-Endpoint-Incident-Response)/", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
        db.SetSetting("update_feed", DefaultFeed);
}
string TagUrl(string v) => string.IsNullOrWhiteSpace(v) || v == "?" ? ReleasesPage : ReleasesPage + "/tag/" + Uri.EscapeDataString(v.Trim());
string PkgDir = Path.Combine(dataDir, "packages");
Directory.CreateDirectory(PkgDir);
string PkgPath(string kind) => Path.Combine(PkgDir, kind + ".bin");
string[] PkgKinds = { "signatures", "agent-win", "agent-linux" };

object UpdatesView() => new
{
    consoleVersion = Current,
    efdRelease = EfdRelease,
    releasesUrl = ReleasesPage,
    releaseTagUrl = TagUrl(EfdRelease),
    feed = db.Setting("update_feed", DefaultFeed),
    autoUpdate = db.Setting("auto_update", "0") == "1",
    lastCheck = db.Setting("last_check"),
    lastCheckResult = db.Setting("last_check_result"),
    packages = db.Query("SELECT kind, version, sha256, size, notes, uploaded, uploaded_by FROM packages ORDER BY kind"),
    agentVersions = db.Query("SELECT COALESCE(efd_version,'?') AS version, COUNT(*) AS n FROM agents WHERE revoked=0 GROUP BY efd_version ORDER BY efd_version DESC"),
    signatureVersions = db.Query("SELECT COALESCE(sig_version,'none') AS version, COUNT(*) AS n FROM agents WHERE revoked=0 GROUP BY sig_version ORDER BY sig_version DESC"),
};

app.MapGet("/api/updates", () => Results.Json(UpdatesView()));

app.MapPost("/api/updates/settings", (HttpContext c, JsonObject body) =>
{
    string feed = Str(body["feed"], 400).Trim();
    if (feed.Length > 0 && (!Uri.TryCreate(feed, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps)) return Bad("The update feed must be an https:// URL.");
    bool auto = body["autoUpdate"]?.GetValue<bool>() ?? false;
    db.SetSetting("update_feed", feed.Length > 0 ? feed : DefaultFeed);
    db.SetSetting("auto_update", auto ? "1" : "0");
    Audit(Admin(c), "update-settings", "console", $"feed={feed}; push agent updates={(auto ? "on" : "off")}", c);
    return Results.Json(UpdatesView());
});

// Reads the update feed: either an EFD manifest (efd-update.json) or a GitHub "latest release" API answer
// whose assets may include efd-update.json and EFD_Signatures*.zip.
async Task<JsonObject> ReadFeed()
{
    using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
    http.DefaultRequestHeaders.UserAgent.ParseAdd("EFD-Admin-Console/" + Current);
    http.DefaultRequestHeaders.Accept.ParseAdd("application/json");
    var feed = db.Setting("update_feed", DefaultFeed);
    var root = JsonNode.Parse(await http.GetStringAsync(feed)) as JsonObject ?? throw new Exception("The feed did not return JSON.");
    var result = new JsonObject { ["feed"] = feed };
    JsonObject manifest = root.ContainsKey("console") || root.ContainsKey("agent") || root.ContainsKey("signatures") ? root : null;
    if (root["assets"] is JsonArray assets)
    {
        result["release"] = root["tag_name"]?.ToString();
        result["releaseUrl"] = root["html_url"]?.ToString();
        result["releaseNotes"] = Str(root["body"], 4000);
        string Asset(Func<string, bool> match) => assets.FirstOrDefault(a => match(a?["name"]?.ToString() ?? ""))?["browser_download_url"]?.ToString();
        var m = Asset(n => n.Equals("efd-update.json", StringComparison.OrdinalIgnoreCase));
        if (m != null) manifest = JsonNode.Parse(await http.GetStringAsync(m)) as JsonObject;
        var sig = Asset(n => n.StartsWith("EFD_Signatures", StringComparison.OrdinalIgnoreCase) && n.EndsWith(".zip", StringComparison.OrdinalIgnoreCase));
        if (sig != null && manifest?["signatures"] == null)
        {
            var sha = Asset(n => n.StartsWith("EFD_Signatures", StringComparison.OrdinalIgnoreCase) && n.EndsWith(".sha256", StringComparison.OrdinalIgnoreCase));
            string shaText = sha == null ? null : (await http.GetStringAsync(sha)).Trim().Split(' ', '\t', '\n')[0];
            manifest ??= new JsonObject();
            manifest["signatures"] = new JsonObject { ["url"] = sig, ["sha256"] = shaText };
        }
    }
    if (manifest != null) result["manifest"] = manifest.DeepClone();
    string cv = manifest?["console"]?["version"]?.ToString();
    result["consoleLatest"] = cv;
    result["consoleUpdate"] = cv != null && EFD.Shared.SignaturePack.IsNewer(cv, Current);
    result["consoleUrl"] = manifest?["console"]?["url"]?.ToString() ?? root["html_url"]?.ToString();
    result["agentLatest"] = manifest?["agent"]?["version"]?.ToString();
    result["agentUrl"] = manifest?["agent"]?["url"]?.ToString();
    result["signaturesLatest"] = manifest?["signatures"]?["version"]?.ToString();
    result["signaturesUrl"] = manifest?["signatures"]?["url"]?.ToString();
    result["signaturesSha256"] = manifest?["signatures"]?["sha256"]?.ToString();
    // A plain GitHub release (no efd-update.json): its tag is the EFD package version for the Windows and Linux agents.
    string tag = root["tag_name"]?.ToString();
    if (result["agentLatest"] == null && !string.IsNullOrEmpty(tag)) result["agentLatest"] = tag.TrimStart('v', 'V');
    result["releaseTagUrl"] = TagUrl(result["agentLatest"]?.ToString() ?? tag);
    result["releasesUrl"] = ReleasesPage;
    if (root["assets"] is JsonArray all)
    {
        string A(Func<string, bool> m) => all.FirstOrDefault(a => m(a?["name"]?.ToString() ?? ""))?["browser_download_url"]?.ToString();
        result["agentWinUrl"] = A(n => n.StartsWith("EFD_Setup.", StringComparison.OrdinalIgnoreCase) && (n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || n.EndsWith(".zip", StringComparison.OrdinalIgnoreCase)));
        result["agentLinuxUrl"] = A(n => n.StartsWith("EFD_Server_linux", StringComparison.OrdinalIgnoreCase) && n.EndsWith(".tar.gz", StringComparison.OrdinalIgnoreCase));
    }
    result["agentNewer"] = result["agentLatest"] != null && EFD.Shared.SignaturePack.IsNewer(result["agentLatest"].ToString(), EfdRelease);
    return result;
}

app.MapPost("/api/updates/check", async (HttpContext c) =>
{
    try
    {
        var r = await ReadFeed();
        db.SetSetting("last_check", Db.Now());
        db.SetSetting("last_check_result", r["consoleUpdate"]?.GetValue<bool>() == true ? "Console " + r["consoleLatest"] + " is available" : "Up to date (" + (r["release"] ?? r["consoleLatest"] ?? "no version in feed") + ")");
        Audit(Admin(c), "update-check", "console", db.Setting("last_check_result"), c);
        return Results.Json(r);
    }
    catch (Exception e)
    {
        db.SetSetting("last_check", Db.Now());
        db.SetSetting("last_check_result", "Check failed: " + e.Message);
        string hint = e.Message.Contains("404") && db.Setting("update_feed", DefaultFeed) == DefaultFeed
            ? " GitHub answers 404 while the repository is private or has no published release: make it public (or publish a release) and check again. Releases: " + ReleasesPage
            : "";
        return Bad("Could not read the update feed: " + e.Message + hint, 502);
    }
});

IResult StorePackage(HttpContext c, string kind, byte[] data, string version, string notes)
{
    if (!PkgKinds.Contains(kind)) return Bad("Unknown package type.");
    if (data.Length == 0) return Bad("The file is empty.");
    string sha = EFD.Shared.SignaturePack.Sha256(data);
    if (kind == "signatures")
    {
        try { var info = EFD.Shared.SignaturePack.Validate(data); version = info.Version; notes = notes.Length > 0 ? notes : info.ToString(); }
        catch (InvalidDataException e) { return Bad(e.Message); }
    }
    else
    {
        bool win = kind == "agent-win";
        bool magic = win ? data.Length > 2 && data[0] == 'M' && data[1] == 'Z' : data.Length > 4 && data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F';
        if (!magic) return Bad(win ? "Upload EFD_Setup.exe (a Windows program)." : "Upload the Linux EFD_Agent program (from EFD_Server_linux.tar.gz).");
        if (string.IsNullOrWhiteSpace(version) || !Version.TryParse(version.TrimStart('v'), out _)) return Bad("Enter the version of this package, for example 3.6.0.");
        version = version.TrimStart('v');
    }
    string tmp = PkgPath(kind) + ".tmp";
    File.WriteAllBytes(tmp, data);
    File.Move(tmp, PkgPath(kind), true);
    db.Exec(@"INSERT INTO packages(kind,version,sha256,size,notes,uploaded,uploaded_by) VALUES($k,$v,$s,$z,$n,$t,$b)
        ON CONFLICT(kind) DO UPDATE SET version=excluded.version, sha256=excluded.sha256, size=excluded.size, notes=excluded.notes, uploaded=excluded.uploaded, uploaded_by=excluded.uploaded_by",
        new { k = kind, v = version, s = sha, z = (long)data.Length, n = notes, t = Db.Now(), b = Admin(c) });
    Audit(Admin(c), "package-published", kind, $"version {version}, sha256 {sha}", c);
    return Results.Json(UpdatesView());
}

// Raw upload: the body is the file. Up to 300 MB (EFD_Setup.exe is about 120 MB).
app.MapPost("/api/packages/{kind}", async (HttpContext c, string kind, string version, string notes) =>
{
    var f = c.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>();
    if (f != null && !f.IsReadOnly) f.MaxRequestBodySize = 300L * 1024 * 1024;
    var ms = new MemoryStream();
    await c.Request.Body.CopyToAsync(ms);
    return StorePackage(c, kind, ms.ToArray(), version ?? "", (notes ?? "").Trim());
});

app.MapPost("/api/updates/signatures/fetch", async (HttpContext c) =>
{
    try
    {
        var r = await ReadFeed();
        string url = r["signaturesUrl"]?.ToString(), sha = r["signaturesSha256"]?.ToString();
        if (string.IsNullOrEmpty(url)) return Bad("The update feed has no signature pack.", 404);
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps) return Bad("The signature pack URL must be https.");
        using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(3) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("EFD-Admin-Console/" + Current);
        var data = await http.GetByteArrayAsync(u);
        if (!string.IsNullOrEmpty(sha) && !string.Equals(sha, EFD.Shared.SignaturePack.Sha256(data), StringComparison.OrdinalIgnoreCase))
            return Bad("The downloaded signature pack does not match its published SHA-256. It was not installed.", 422);
        return StorePackage(c, "signatures", data, "", "Downloaded from the update feed");
    }
    catch (Exception e) { return Bad("Download failed: " + e.Message, 502); }
});

// ---------------------------------------------------------------- endpoint installer download
// The console package bundles the EFD_Setup.exe it was released with (installer/EFD_Setup.exe next to
// the console program). Signed-in admins download it from the "Endpoint installer" page.
string InstallerPath = Path.Combine(AppContext.BaseDirectory, "installer", "EFD_Setup.exe");
(long size, DateTime mtime, string sha) installerHash = (0, DateTime.MinValue, null);
object gate = new();
(DateTime mtime, string ver) installerVersion = (DateTime.MinValue, null);

object InstallerView()
{
    var fi = new FileInfo(InstallerPath);
    if (!fi.Exists) return new { available = false, fingerprint, port, hostname = Environment.MachineName, addresses = LanAddresses() };
    string sha;
    lock (gate)
    {
        if (installerHash.sha == null || installerHash.size != fi.Length || installerHash.mtime != fi.LastWriteTimeUtc)
        {
            using var fs = fi.OpenRead();
            installerHash = (fi.Length, fi.LastWriteTimeUtc, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(fs)).ToLowerInvariant());
        }
        sha = installerHash.sha;
    }
    string ver;
    lock (gate)
    {
        if (installerVersion.mtime != fi.LastWriteTimeUtc) installerVersion = (fi.LastWriteTimeUtc, System.Diagnostics.FileVersionInfo.GetVersionInfo(fi.FullName).ProductVersion);
        ver = installerVersion.ver;
    }
    return new { available = true, name = fi.Name, size = fi.Length, sha256 = sha, version = string.IsNullOrWhiteSpace(ver) ? null : ver, built = fi.LastWriteTimeUtc.ToString("o"),
                 fingerprint, port, hostname = Environment.MachineName, addresses = LanAddresses() };
}

app.MapGet("/api/installer", () => Results.Json(InstallerView()));
// Zero delay on the Endpoint installer page: hash the bundled EFD_Setup.exe (about 110 MB) once in the background
// at startup, so the first click does not wait for it.
_ = Task.Run(() => { try { InstallerView(); } catch { } });

app.MapGet("/api/installer/download", (HttpContext c) =>
{
    if (!File.Exists(InstallerPath)) return Bad("This console package does not include EFD_Setup.exe.", 404);
    Audit(Admin(c), "installer-download", "EFD_Setup.exe", "Endpoint installer downloaded", c);
    return Results.File(InstallerPath, "application/vnd.microsoft.portable-executable", "EFD_Setup.exe", enableRangeProcessing: true);
});

// ---------------------------------------------------------------- personal install packages (round 16)
// An Admin confirms with their own password and gets one package per user: Windows (zip with EFD_Setup.exe and a
// one-click installer) or Linux (tar.gz with the agent, EFD for Linux and install.sh). Each package holds a new
// one-use enrollment code labelled with the user, so the laptop or desktop enrolls by itself and shows that name.
string AgentPkgDir = Path.Combine(PkgDir, "personal");

app.MapGet("/api/installer/package", () => Results.Json(new
{
    windows = File.Exists(InstallerPath),
    linux = AgentPackage.LinuxSource(AppContext.BaseDirectory) != null,
    fingerprint, port, hostname = Environment.MachineName, addresses = LanAddresses(),
}));

app.MapPost("/api/installer/package", (HttpContext c, JsonObject body) =>
{
    if (!IsAdmin(c)) return Bad("Only an Admin can build install packages.", 403);
    string ip = ClientIp(c);
    if (Throttled(ip)) return Bad("Too many attempts. Wait a few minutes.", 429);
    if (!MyPasswordOk(c, body)) { Fail(ip); Audit(Admin(c), "package-denied", Str(body["user"], 64), "Wrong admin password", c); return Bad("Your password is wrong.", 403); }
    string user = Str(body["user"], 64).Trim();
    if (user.Length < 2) return Bad("Enter the name of the user who gets this package (2 characters or more).");
    string os = (body["os"]?.ToString() ?? "").ToLowerInvariant();
    if (os is not ("windows" or "linux")) return Bad("Choose Windows or Linux.");
    string url = Str(body["serverUrl"], 200).Trim().TrimEnd('/');
    if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme != "https" || url.IndexOfAny(new[] { '"', '\'', '`', '$', '%', ' ' }) >= 0)
        return Bad("Server URL must look like https://console-name:" + port + ".");
    int hours = Math.Clamp((int?)body["hours"] ?? 72, 1, 24 * 30);
    string linuxSrc = AgentPackage.LinuxSource(AppContext.BaseDirectory);
    if (os == "windows" && !File.Exists(InstallerPath)) return Bad("This console package does not include EFD_Setup.exe.", 404);
    if (os == "linux" && linuxSrc == null) return Bad("This console package does not include the Linux agent (installer/linux).", 404);

    // Old packages are removed after an hour: each one holds a working enrollment code.
    Directory.CreateDirectory(AgentPkgDir);
    foreach (var f in Directory.GetFiles(AgentPkgDir)) try { if (File.GetLastWriteTimeUtc(f) < DateTime.UtcNow.AddHours(-1)) File.Delete(f); } catch { }

    string code = Security.NewEnrollCode();
    var expires = DateTime.UtcNow.AddHours(hours);
    string label = "Package for " + user;
    db.Exec("INSERT INTO enroll_tokens(token_hash,label,created_by,created,expires,uses_left) VALUES($h,$l,$by,$n,$e,1)",
        new { h = Security.Sha256(code), l = label, by = Admin(c), n = Db.Now(), e = expires.ToString("o") });
    var info = new AgentPackage.Info(user, url, code, fingerprint, expires, Admin(c), Environment.MachineName);
    string slug = AgentPackage.Slug(user);
    string name = os == "windows" ? $"EFD_{slug}_Windows.zip" : $"EFD_{slug}_Linux.tar.gz";
    string id = Security.NewToken(16);
    string path = Path.Combine(AgentPkgDir, id + (os == "windows" ? ".zip" : ".tar.gz"));
    try
    {
        if (os == "windows")
        {
            var view = InstallerView();
            string sha = (string)view.GetType().GetProperty("sha256")!.GetValue(view)!;
            AgentPackage.BuildWindows(InstallerPath, sha, info, path);
        }
        else AgentPackage.BuildLinux(linuxSrc, info, path);
    }
    catch (Exception e)
    {
        try { File.Delete(path); } catch { }
        db.Exec("DELETE FROM enroll_tokens WHERE token_hash=$h", new { h = Security.Sha256(code) });
        return Bad("Could not build the package: " + e.Message, 500);
    }
    string pkgSha;
    using (var fs = File.OpenRead(path)) pkgSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(fs)).ToLowerInvariant();
    Audit(Admin(c), "package-built", user, $"{os}, {name}, code valid {hours}h, sha256 {pkgSha}", c);
    return Results.Json(new { id, name, os, user, size = new FileInfo(path).Length, sha256 = pkgSha, expires = expires.ToString("o"), download = $"/api/installer/package/{id}?name={Uri.EscapeDataString(name)}" });
});

app.MapGet("/api/installer/package/{id}", (HttpContext c, string id, string name) =>
{
    if (!IsAdmin(c)) return Bad("Only an Admin can download install packages.", 403);
    if (!System.Text.RegularExpressions.Regex.IsMatch(id ?? "", "^[A-Za-z0-9_-]{8,64}$")) return Bad("Unknown package.", 404);
    var f = Directory.Exists(AgentPkgDir) ? Directory.GetFiles(AgentPkgDir, id + ".*").FirstOrDefault() : null;
    if (f == null) return Bad("This package has expired. Build a new one.", 404);
    bool zip = f.EndsWith(".zip");
    string safe = System.Text.RegularExpressions.Regex.IsMatch(name ?? "", @"^[A-Za-z0-9._-]{1,90}$") ? name : (zip ? "EFD_Windows.zip" : "EFD_Linux.tar.gz");
    Audit(Admin(c), "package-downloaded", safe, "", c);
    return Results.File(f, zip ? "application/zip" : "application/gzip", safe);
});

app.MapDelete("/api/packages/{kind}", (HttpContext c, string kind) =>
{
    if (!PkgKinds.Contains(kind)) return Bad("Unknown package type.");
    db.Exec("DELETE FROM packages WHERE kind=$k", new { k = kind });
    if (File.Exists(PkgPath(kind))) File.Delete(PkgPath(kind));
    Audit(Admin(c), "package-removed", kind, "", c);
    return Results.Json(UpdatesView());
});

// ---------------------------------------------------------------- Admin Console updates without reinstalling
// Windows: the console downloads (or receives) a newer EFD_Server_Setup.exe and runs it silently as SYSTEM through a
// one-time scheduled task. The installer stops the service, replaces the program, keeps ProgramData\EFD Server
// (database, certificate, settings) and starts the service again; open console pages reload by themselves.
// Linux: the service runs as the unprivileged user "efd", so it shows the one command to run instead.
string ConsolePkgDir = Path.Combine(PkgDir, "console");
Directory.CreateDirectory(ConsolePkgDir);
string ConsoleSetupPath = Path.Combine(ConsolePkgDir, "EFD_Server_Setup.exe");
bool updateDryRun = Environment.GetEnvironmentVariable("EFD_UPDATE_DRYRUN") == "1";
bool CanSelfUpdate() => OperatingSystem.IsWindows() || updateDryRun;
const string ConsoleTask = "EFD Console Update";
var consoleUpdateLock = new SemaphoreSlim(1, 1);

if (OperatingSystem.IsWindows())
{
    // The one-time task from the previous update is no longer needed once the new console runs.
    try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("schtasks.exe") { ArgumentList = { "/Delete", "/F", "/TN", ConsoleTask }, UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true })?.WaitForExit(10000); } catch { }
    var pendingSha = db.Setting("console_pending_sha");
    if (!string.IsNullOrEmpty(pendingSha))
    {
        db.SetSetting("console_installed_sha", pendingSha);
        db.SetSetting("console_pending_sha", "");
        db.SetSetting("console_last_install_result", $"Installed {Current} (build {BuildTime:yyyy-MM-dd HH:mm} UTC) at {Db.Now()}");
    }
}

JsonNode ParseOrNull(string s) { try { return string.IsNullOrEmpty(s) ? null : JsonNode.Parse(s); } catch { return null; } }

object ConsoleUpdateView() => new
{
    version = Current,
    build = BuildId(),
    buildTime = BuildTime.ToString("o"),
    platform = OperatingSystem.IsWindows() ? "windows" : "linux",
    canSelfUpdate = CanSelfUpdate(),
    autoInstall = db.Setting("console_auto_install", "0") == "1",
    installedSha = db.Setting("console_installed_sha"),
    lastCheck = db.Setting("console_last_check"),
    lastCheckResult = db.Setting("console_last_check_result"),
    lastInstall = db.Setting("console_last_install"),
    lastInstallResult = db.Setting("console_last_install_result"),
    available = ParseOrNull(db.Setting("console_available")),
    linuxCommand = "tar xzf EFD_Server_linux.tar.gz && cd EFD_Server_linux && sudo ./install-server.sh",
};

// Finds the console installer in the feed: an efd-update.json "console" entry (url + sha256 + version) or a GitHub
// release asset EFD_Server_Setup.exe / .zip. The SHA-256 comes from the manifest, GitHub's asset digest,
// EFD_Server_Setup.exe.sha256 or SHA256SUMS.txt. Without a published SHA-256 nothing is installed automatically.
async Task<JsonObject> ConsoleFeedInfo()
{
    using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
    http.DefaultRequestHeaders.UserAgent.ParseAdd("EFD-Admin-Console/" + Current);
    http.DefaultRequestHeaders.Accept.ParseAdd("application/json");
    var feed = db.Setting("update_feed", DefaultFeed);
    var root = JsonNode.Parse(await http.GetStringAsync(feed)) as JsonObject ?? throw new Exception("The feed did not return JSON.");
    var r = new JsonObject { ["feed"] = feed, ["checked"] = Db.Now() };
    JsonObject manifest = root.ContainsKey("console") ? root : null;
    string url = null, sha = null, name = null, updated = null;
    if (root["assets"] is JsonArray assets)
    {
        r["release"] = root["tag_name"]?.ToString();
        r["releaseUrl"] = root["html_url"]?.ToString();
        JsonNode Find(Func<string, bool> m) => assets.FirstOrDefault(a => m(a?["name"]?.ToString() ?? ""));
        var man = Find(n => n.Equals("efd-update.json", StringComparison.OrdinalIgnoreCase));
        if (man != null && manifest == null) manifest = JsonNode.Parse(await http.GetStringAsync(man["browser_download_url"].ToString())) as JsonObject;
        var a = Find(n => n.Equals("EFD_Server_Setup.exe", StringComparison.OrdinalIgnoreCase)) ?? Find(n => n.Equals("EFD_Server_Setup.zip", StringComparison.OrdinalIgnoreCase));
        if (a != null)
        {
            name = a["name"].ToString(); url = a["browser_download_url"]?.ToString(); updated = a["updated_at"]?.ToString();
            var dg = a["digest"]?.ToString();
            if (dg != null && dg.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase)) sha = dg[7..];
            if (sha == null)
            {
                var sf = Find(n => n.Equals(name + ".sha256", StringComparison.OrdinalIgnoreCase)) ?? Find(n => n.Equals("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase));
                if (sf != null)
                {
                    var text = await http.GetStringAsync(sf["browser_download_url"].ToString());
                    foreach (var line in text.Split('\n'))
                    {
                        var parts = line.Trim().Split(new[] { ' ', '\t', '*' }, StringSplitOptions.RemoveEmptyEntries);
                        if (parts.Length == 1 && sf["name"].ToString().EndsWith(".sha256")) { sha = parts[0]; break; }
                        if (parts.Length >= 2 && parts[^1].Equals(name, StringComparison.OrdinalIgnoreCase)) { sha = parts[0]; break; }
                    }
                }
            }
        }
    }
    if (manifest?["console"] is JsonObject mc && mc["url"] != null && mc["url"].ToString().EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
    {
        url = mc["url"].ToString(); sha = mc["sha256"]?.ToString() ?? sha; name = "EFD_Server_Setup.exe"; updated = mc["published"]?.ToString() ?? updated;
    }
    string ver = manifest?["console"]?["version"]?.ToString();
    r["version"] = ver; r["name"] = name; r["url"] = url; r["sha256"] = sha?.ToLowerInvariant(); r["updated"] = updated;
    string installed = db.Setting("console_installed_sha");
    bool newer; string why;
    if (url == null) { newer = false; why = "The update feed has no EFD_Server_Setup.exe."; }
    else if (sha != null && installed != null && sha.Equals(installed, StringComparison.OrdinalIgnoreCase)) { newer = false; why = "This console already runs the published installer."; }
    else if (ver != null && EFD.Shared.SignaturePack.IsNewer(ver, Current)) { newer = true; why = $"Admin Console {ver} is available (this console is {Current})."; }
    else if (ver != null && EFD.Shared.SignaturePack.IsNewer(Current, ver)) { newer = false; why = $"The feed has an older console ({ver})."; }
    else if (DateTime.TryParse(updated, null, System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var up) && up > BuildTime.AddMinutes(30))
    { newer = true; why = $"A revised {Current} build was published {up:yyyy-MM-dd HH:mm} UTC (this console was built {BuildTime:yyyy-MM-dd HH:mm} UTC)."; }
    else { newer = false; why = "Up to date."; }
    r["newer"] = newer; r["reason"] = why;
    r["installable"] = newer && sha != null && CanSelfUpdate();
    return r;
}

static byte[] ExtractSetupFromZip(byte[] data)
{
    using var zip = new System.IO.Compression.ZipArchive(new MemoryStream(data), System.IO.Compression.ZipArchiveMode.Read);
    var e = zip.Entries.FirstOrDefault(x => x.Name.Equals("EFD_Server_Setup.exe", StringComparison.OrdinalIgnoreCase)) ?? throw new InvalidDataException("The zip has no EFD_Server_Setup.exe.");
    if (e.Length > 400L * 1024 * 1024) throw new InvalidDataException("EFD_Server_Setup.exe in the zip is too large.");
    using var s = e.Open(); var ms = new MemoryStream(); s.CopyTo(ms); return ms.ToArray();
}

// It must be the EFD Admin Console setup program: a Windows program carrying the console installer's version info.
static bool LooksLikeConsoleSetup(byte[] d)
{
    if (d.Length < 1024 * 1024 || d[0] != 'M' || d[1] != 'Z') return false;
    var marker = System.Text.Encoding.Unicode.GetBytes("EFD Admin Console Setup");
    return d.AsSpan().IndexOf(marker) >= 0;
}

async Task<IResult> InstallConsole(HttpContext c, byte[] data, string source)
{
    if (!CanSelfUpdate()) return Bad("This console runs on Linux as the unprivileged user efd, so it cannot replace itself. Run: tar xzf EFD_Server_linux.tar.gz && cd EFD_Server_linux && sudo ./install-server.sh (your data is kept).", 409);
    if (data.Length > 4 && data[0] == 'P' && data[1] == 'K')
    {
        try { data = ExtractSetupFromZip(data); } catch (Exception e) { return Bad(e.Message); }
    }
    if (!LooksLikeConsoleSetup(data)) return Bad("This is not EFD_Server_Setup.exe (the EFD Admin Console installer). Nothing was installed.");
    if (!await consoleUpdateLock.WaitAsync(0)) return Bad("An Admin Console update is already starting.", 409);
    try
    {
        string sha = EFD.Shared.SignaturePack.Sha256(data);
        string tmp = ConsoleSetupPath + ".tmp";
        await File.WriteAllBytesAsync(tmp, data);
        File.Move(tmp, ConsoleSetupPath, true);
        db.SetSetting("console_pending_sha", sha);
        db.SetSetting("console_last_install", Db.Now());
        db.SetSetting("console_last_install_result", $"Installing ({source}, sha256 {sha[..16]}...). The console restarts in about a minute and open pages reload by themselves.");
        Audit(c == null ? "auto-update" : Admin(c), "console-update", "EFD Admin Console", $"{source}; sha256 {sha}", c);
        if (updateDryRun) { db.SetSetting("console_installed_sha", sha); db.SetSetting("console_pending_sha", ""); return Results.Json(new { started = true, dryRun = true, sha256 = sha }); }
        _ = Task.Run(async () =>
        {
            await Task.Delay(2000);   // let the answer reach the browser first
            try
            {
                string Run(params string[] a)
                {
                    var psi = new System.Diagnostics.ProcessStartInfo("schtasks.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
                    foreach (var x in a) psi.ArgumentList.Add(x);
                    using var p = System.Diagnostics.Process.Start(psi);
                    string o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd(); p.WaitForExit(30000);
                    if (p.ExitCode != 0) throw new Exception(o.Trim());
                    return o;
                }
                Run("/Create", "/F", "/RU", "SYSTEM", "/RL", "HIGHEST", "/SC", "ONCE", "/ST", "00:00", "/TN", ConsoleTask, "/TR", $"\"{ConsoleSetupPath}\" /S /PORT={port}");
                Run("/Run", "/TN", ConsoleTask);
            }
            catch (Exception e)
            {
                // Fallback: start the installer directly; it keeps running when the service stops.
                try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(ConsoleSetupPath) { ArgumentList = { "/S", "/PORT=" + port }, UseShellExecute = false }); }
                catch (Exception e2) { db.SetSetting("console_pending_sha", ""); db.SetSetting("console_last_install_result", "Could not start the installer: " + e.Message + " / " + e2.Message); }
            }
        });
        return Results.Json(new { started = true, sha256 = sha });
    }
    finally { consoleUpdateLock.Release(); }
}

app.MapGet("/api/console-update", () => Results.Json(ConsoleUpdateView()));

app.MapPost("/api/console-update/settings", (HttpContext c, JsonObject body) =>
{
    bool auto = body["autoInstall"]?.GetValue<bool>() ?? false;
    db.SetSetting("console_auto_install", auto ? "1" : "0");
    Audit(Admin(c), "console-update-settings", "EFD Admin Console", "install console updates automatically: " + (auto ? "on" : "off"), c);
    return Results.Json(ConsoleUpdateView());
});

app.MapPost("/api/console-update/check", async (HttpContext c) =>
{
    try
    {
        var r = await ConsoleFeedInfo();
        db.SetSetting("console_last_check", Db.Now());
        db.SetSetting("console_last_check_result", r["reason"]?.ToString());
        db.SetSetting("console_available", r.ToJsonString());
        return Results.Json(ConsoleUpdateView());
    }
    catch (Exception e)
    {
        db.SetSetting("console_last_check", Db.Now());
        db.SetSetting("console_last_check_result", "Check failed: " + e.Message);
        string hint = e.Message.Contains("404") && db.Setting("update_feed", DefaultFeed) == DefaultFeed
            ? " GitHub answers 404 while the repository is private or has no published release: make it public (or publish a release) and check again. Releases: " + ReleasesPage
            : "";
        return Bad("Could not read the update feed: " + e.Message + hint, 502);
    }
});

async Task<(byte[] data, string error)> DownloadConsoleSetup(JsonObject info)
{
    string url = info["url"]?.ToString(), sha = info["sha256"]?.ToString();
    if (url == null) return (null, "The update feed has no EFD_Server_Setup.exe.");
    if (string.IsNullOrEmpty(sha)) return (null, "The release has no published SHA-256 for the installer (add SHA256SUMS.txt or EFD_Server_Setup.exe.sha256 to the release), so it is not installed automatically. Download it and use Upload instead.");
    if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps) return (null, "The installer URL must be https.");
    using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
    http.DefaultRequestHeaders.UserAgent.ParseAdd("EFD-Admin-Console/" + Current);
    var data = await http.GetByteArrayAsync(u);
    var got = EFD.Shared.SignaturePack.Sha256(data);
    if (!got.Equals(sha, StringComparison.OrdinalIgnoreCase)) return (null, $"The download does not match its published SHA-256 ({got[..12]}... vs {sha[..Math.Min(12, sha.Length)]}...). Nothing was installed.");
    return (data, null);
}

app.MapPost("/api/console-update/install-feed", async (HttpContext c) =>
{
    try
    {
        var info = await ConsoleFeedInfo();
        db.SetSetting("console_available", info.ToJsonString());
        var (data, err) = await DownloadConsoleSetup(info);
        if (err != null) return Bad(err, 422);
        return await InstallConsole(c, data, "from the update feed " + (info["release"] ?? info["version"] ?? ""));
    }
    catch (Exception e) { return Bad("Download failed: " + e.Message, 502); }
});

// Raw upload of EFD_Server_Setup.exe or EFD_Server_Setup.zip (the body is the file).
app.MapPost("/api/console-update/upload", async (HttpContext c) =>
{
    var f = c.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>();
    if (f != null && !f.IsReadOnly) f.MaxRequestBodySize = 400L * 1024 * 1024;
    var ms = new MemoryStream();
    await c.Request.Body.CopyToAsync(ms);
    if (ms.Length == 0) return Bad("The file is empty.");
    return await InstallConsole(c, ms.ToArray(), "uploaded by " + Admin(c));
});

// Background: check the feed every 6 hours; when "Install console updates automatically" is on (Windows), install it.
_ = Task.Run(async () =>
{
    await Task.Delay(TimeSpan.FromMinutes(2));
    while (true)
    {
        try
        {
            var r = await ConsoleFeedInfo();
            db.SetSetting("console_last_check", Db.Now());
            db.SetSetting("console_last_check_result", r["reason"]?.ToString());
            db.SetSetting("console_available", r.ToJsonString());
            if (r["installable"]?.GetValue<bool>() == true && db.Setting("console_auto_install", "0") == "1")
            {
                var (data, err) = await DownloadConsoleSetup(r);
                if (err != null) db.SetSetting("console_last_install_result", "Automatic update skipped: " + err);
                else await InstallConsole(null, data, "automatic, from the update feed " + (r["release"] ?? r["version"] ?? ""));
            }
        }
        catch (Exception e) { db.SetSetting("console_last_check_result", "Check failed: " + e.Message); }
        await Task.Delay(TimeSpan.FromHours(6));
    }
});

app.MapGet("/api/jobs", () => Results.Json(db.Query(
    "SELECT j.id, j.agent_id, j.kind, j.status, j.created_by, j.created, j.dispatched, j.finished, j.message, j.report_id, (j.result IS NOT NULL) AS has_result, a.hostname FROM jobs j JOIN agents a ON a.id = j.agent_id ORDER BY j.created DESC LIMIT 300")));

// One job with its parameters and result (registry search hits, timeline rows, action outcome).
app.MapGet("/api/jobs/{id:long}", (long id) =>
{
    var j = db.One("SELECT j.*, a.hostname FROM jobs j JOIN agents a ON a.id = j.agent_id WHERE j.id=$id", new { id });
    if (j == null) return Bad("Unknown job", 404);
    JsonNode Parse(object v) { try { return v is string t && t.Length > 0 ? JsonNode.Parse(t) : null; } catch { return null; } }
    var prm = Parse(j["params"]) as JsonObject;
    if (prm != null && prm.ContainsKey("authKey")) prm["authKey"] = "(set)";
    j["params"] = prm; j["result"] = Parse(j["result"]);
    return Results.Json(j);
});

// Remote response action on one endpoint. Admin only, typed hostname for anything that changes the endpoint, fully audited.
app.MapPost("/api/agents/{id}/actions/{kind}", (HttpContext c, string id, string kind, JsonObject body) =>
{
    if (!IsAdmin(c)) return Bad("Admins only.", 403);
    var a = db.One("SELECT hostname, revoked, efd_version FROM agents WHERE id=$id", new { id });
    if (a == null || (long)a["revoked"] == 1) return Bad("Unknown endpoint", 404);
    if (!ActionKinds.Contains(kind)) return Bad("Unknown action.");
    if (ConfirmKinds.Contains(kind) && !string.Equals(body["confirm"]?.ToString()?.Trim(), (string)a["hostname"], StringComparison.OrdinalIgnoreCase))
        return Bad("Type the endpoint's hostname to confirm.", 422);
    string P(string k, int max = 600) { var v = body[k]?.ToString()?.Trim() ?? ""; return v.Length > max ? v[..max] : v; }
    var prm = new JsonObject();
    string target = "";
    switch (kind)
    {
        case "quarantine-file": case "delete-file":
            if (!System.Text.RegularExpressions.Regex.IsMatch(P("path"), @"^[A-Za-z]:\\[^\x00-\x1f""<>|?*]+$")) return Bad("Give a full local file path, e.g. C:\\Users\\Public\\file.exe");
            prm["path"] = P("path"); prm["reason"] = P("reason", 200); target = P("path"); break;
        case "restore-file":
            if (!System.Text.RegularExpressions.Regex.IsMatch(P("id"), "^[0-9A-Fa-f_]{10,40}$")) return Bad("Give the quarantine id.");
            prm["id"] = P("id"); target = P("id"); break;
        case "kill-process":
            if (!int.TryParse(P("pid"), out int pid) || pid <= 4) return Bad("Give a process id.");
            prm["pid"] = pid; target = "PID " + pid; break;
        case "reg-search":
            if (P("query").Length < 2) return Bad("Search for at least 2 characters.");
            prm["query"] = P("query", 200);
            if (P("key").Length > 0) { if (!System.Text.RegularExpressions.Regex.IsMatch(P("key"), @"^(HKLM|HKU|HKCU|HKCR)(\\.*)?$")) return Bad("Key must start with HKLM, HKU, HKCU or HKCR."); prm["key"] = P("key"); }
            target = P("query", 200); break;
        case "reg-delete":
            if (!System.Text.RegularExpressions.Regex.IsMatch(P("key"), @"^(HKLM|HKU|HKCU)\\.+")) return Bad("Key must start with HKLM\\, HKU\\ or HKCU\\.");
            prm["key"] = P("key"); if (P("valueName", 260).Length > 0) prm["valueName"] = P("valueName", 260);
            target = P("key") + (P("valueName", 260).Length > 0 ? " -> " + P("valueName", 260) : ""); break;
        case "timeline":
            prm["days"] = int.TryParse(P("days"), out int days) ? Math.Clamp(days, 1, 365) : 30; target = prm["days"] + " days"; break;
        case "feeds-update":
            var key = db.Setting("abusech_key", ""); if (key.Length > 0) prm["authKey"] = key; break;
        case "policy":
            var pol = new JsonObject { ["usbScan"] = body["usbScan"]?.GetValue<bool>() ?? false };
            foreach (var name in new[] { "malware", "updates", "feeds" })
                if (body[name] is JsonObject s1)
                {
                    string freq = s1["frequency"]?.ToString() ?? "Off", time = s1["time"]?.ToString() ?? "02:00", day = s1["day"]?.ToString() ?? "SUN", st = s1["scanType"]?.ToString() ?? "Quick", sp = s1["scanPath"]?.ToString() ?? "";
                    if (freq is not ("Off" or "Hourly" or "Daily" or "Weekly" or "TwiceMonthly")) return Bad("Unknown frequency.");
                    if (!System.Text.RegularExpressions.Regex.IsMatch(time, "^([01]?[0-9]|2[0-3]):[0-5][0-9]$")) return Bad("Time must be HH:mm.");
                    if (day is not ("MON" or "TUE" or "WED" or "THU" or "FRI" or "SAT" or "SUN")) day = "SUN";
                    if (st is not ("Quick" or "Full" or "Custom" or "None")) st = "Quick";
                    if (sp.Length > 0 && !System.Text.RegularExpressions.Regex.IsMatch(sp, @"^[A-Za-z]:\\[^""`$;&<>]*(\|[A-Za-z]:\\[^""`$;&<>]*)*$")) return Bad("Scan folder must be a local path.");
                    pol[name] = new JsonObject { ["frequency"] = freq, ["time"] = time, ["day"] = day, ["scanType"] = st, ["scanPath"] = sp };
                }
            prm = pol; target = pol.ToJsonString(); break;
        case "dashboard-lock":
            // Only the PBKDF2 hash goes to the endpoint and into the job record; the password itself is never stored.
            if (body["remove"]?.GetValue<bool>() == true) { prm["remove"] = true; target = "remove password"; break; }
            string dpw = body["password"]?.ToString() ?? "";
            if (dpw.Length < 8) return Bad("Use at least 8 characters for the Dashboard password.");
            prm["hash"] = Security.HashPassword(dpw);
            prm["idleMinutes"] = int.TryParse(P("idleMinutes"), out int im) ? Math.Clamp(im, 0, 1440) : 15;
            target = "set password (idle lock " + prm["idleMinutes"] + " min)"; break;
        case "webguard":
        {
            bool Bo(string k, bool d) { try { return body[k] is JsonNode n ? n.GetValue<bool>() : d; } catch { return d; } }
            prm["enabled"] = Bo("enabled", true);
            foreach (var (k, d) in new[] { ("blockMalicious", true), ("blockAdult", true), ("blockAnonymizers", false), ("killMalware", true) }) prm[k] = Bo(k, d);
            string dl = P("downloads"); prm["downloads"] = dl is "off" or "malicious" or "risky" ? dl : "malicious";
            target = (bool)prm["enabled"] ? "on; block malicious " + prm["blockMalicious"] + ", adult " + prm["blockAdult"] + ", downloads " + prm["downloads"] + ", anonymizers " + prm["blockAnonymizers"] + ", stop malware " + prm["killMalware"] : "off";
            break;
        }
    }
    if (db.Scalar("SELECT 1 FROM jobs WHERE agent_id=$id AND kind=$k AND status IN ('queued','dispatched','running') AND COALESCE(params,'')=$p", new { id, k = kind, p = prm.ToJsonString() }) != null)
        return Bad("The same action is already queued for this endpoint.", 409);
    db.Exec("INSERT INTO jobs(agent_id,kind,status,created_by,created,params) VALUES($id,$k,'queued',$by,$n,$p)", new { id, k = kind, by = Admin(c), n = Db.Now(), p = prm.ToJsonString() });
    long jobId = Convert.ToInt64(db.Scalar("SELECT MAX(id) FROM jobs WHERE agent_id=$id AND kind=$k", new { id, k = kind }));
    var shown = (JsonObject)prm.DeepClone(); if (shown.ContainsKey("authKey")) shown["authKey"] = "(set)"; if (shown.ContainsKey("hash")) shown["hash"] = "(hash)";
    Audit(Admin(c), "response-" + kind, (string)a["hostname"], (target.Length > 0 ? target + "; " : "") + "reason: " + P("reason", 200) + "; job " + jobId, c);
    return Results.Json(new { jobId });
});

// Threat-intel: queue a feed update on every online endpoint (or the ones given) and keep the optional abuse.ch Auth-Key.
app.MapPost("/api/feeds/push", (HttpContext c, JsonObject body) =>
{
    if (!IsAdmin(c)) return Bad("Admins only.", 403);
    if (body["authKey"] is JsonNode k) { db.SetSetting("abusech_key", (k.ToString() ?? "").Trim()); Audit(Admin(c), "feeds-key-changed", "abuse.ch", k.ToString().Length > 0 ? "set" : "cleared", c); }
    if (body["onlySaveKey"]?.GetValue<bool>() == true) return Results.Ok();
    var ids = (body["agents"] as JsonArray)?.Select(x => x?.ToString()).Where(x => !string.IsNullOrEmpty(x)).ToHashSet() ?? new HashSet<string>();
    var prm = new JsonObject(); var key = db.Setting("abusech_key", ""); if (key.Length > 0) prm["authKey"] = key;
    int n = 0;
    foreach (var ag in db.Query("SELECT id, hostname FROM agents WHERE revoked=0"))
    {
        if (ids.Count > 0 && !ids.Contains((string)ag["id"])) continue;
        if (db.Scalar("SELECT 1 FROM jobs WHERE agent_id=$id AND kind='feeds-update' AND status IN ('queued','dispatched','running')", new { id = ag["id"] }) != null) continue;
        db.Exec("INSERT INTO jobs(agent_id,kind,status,created_by,created,params) VALUES($id,'feeds-update','queued',$by,$n,$p)", new { id = ag["id"], by = Admin(c), n = Db.Now(), p = prm.ToJsonString() });
        n++;
    }
    Audit(Admin(c), "feeds-pushed", ids.Count > 0 ? string.Join(",", ids) : "all endpoints", n + " endpoint(s)", c);
    return Results.Json(new { queued = n });
});

app.MapGet("/api/feeds", () => Results.Json(new { authKeySet = db.Setting("abusech_key", "").Length > 0,
    recent = db.Query("SELECT j.id, j.status, j.finished, j.message, a.hostname FROM jobs j JOIN agents a ON a.id=j.agent_id WHERE j.kind='feeds-update' ORDER BY j.id DESC LIMIT 50") }));

// Remote scan: the admin must type the endpoint's hostname to confirm.
app.MapPost("/api/agents/{id}/jobs", (HttpContext c, string id, JsonObject body) =>
{
    if (!IsAdmin(c)) return Bad("Admins only.", 403);
    var a = db.One("SELECT hostname, revoked FROM agents WHERE id=$id", new { id });
    if (a == null || (long)a["revoked"] == 1) return Bad("Unknown endpoint", 404);
    string kind = body["kind"]?.ToString();
    if (!JobKinds.Contains(kind)) return Bad("Unknown scan type.");
    if (!string.Equals(body["confirm"]?.ToString()?.Trim(), (string)a["hostname"], StringComparison.OrdinalIgnoreCase))
        return Bad("Type the endpoint's hostname to confirm.", 422);
    if (db.Scalar("SELECT 1 FROM jobs WHERE agent_id=$id AND kind IN ('quick','darkweb','malware','full','threats','assess') AND status IN ('queued','dispatched','running')", new { id }) != null)
        return Bad("This endpoint already has a scan queued or running.", 409);
    db.Exec("INSERT INTO jobs(agent_id,kind,status,created_by,created) VALUES($id,$k,'queued',$by,$n)", new { id, k = kind, by = Admin(c), n = Db.Now() });
    Audit(Admin(c), "scan-requested", (string)a["hostname"], kind, c);
    return Results.Ok();
});

app.MapPost("/api/jobs/{id:long}/cancel", (HttpContext c, long id) =>
{
    int n = db.Exec("UPDATE jobs SET status='cancelled', finished=$n WHERE id=$id AND status='queued'", new { id, n = Db.Now() });
    if (n == 0) return Bad("Only queued scans can be cancelled.", 409);
    Audit(Admin(c), "scan-cancelled", id.ToString(), "", c);
    return Results.Ok();
});

app.MapPost("/api/agents/{id}/revoke", (HttpContext c, string id, JsonObject body) =>
{
    var a = db.One("SELECT hostname FROM agents WHERE id=$id", new { id });
    if (a == null) return Bad("Unknown endpoint", 404);
    if (!string.Equals(body["confirm"]?.ToString()?.Trim(), (string)a["hostname"], StringComparison.OrdinalIgnoreCase))
        return Bad("Type the endpoint's hostname to confirm.", 422);
    db.Exec("UPDATE agents SET revoked=1 WHERE id=$id", new { id });
    db.Exec("UPDATE jobs SET status='cancelled' WHERE agent_id=$id AND status IN ('queued','dispatched')", new { id });
    Audit(Admin(c), "endpoint-removed", (string)a["hostname"], "Agent key revoked", c);
    return Results.Ok();
});

app.MapPost("/api/agents/{id}/label", (HttpContext c, string id, JsonObject body) =>
{
    string label = (body["label"]?.ToString() ?? "").Trim();
    if (label.Length > 80) return Bad("Label too long.");
    db.Exec("UPDATE agents SET label=$l WHERE id=$id", new { id, l = label });
    Audit(Admin(c), "endpoint-labelled", id, label, c);
    return Results.Ok();
});

app.MapGet("/api/audit", () => Results.Json(db.Query("SELECT * FROM audit ORDER BY id DESC LIMIT 1000")));

// Create a consistent SQLite backup while the service remains online.
app.MapPost("/api/maintenance/backup", (HttpContext c) =>
{
    if (!IsAdmin(c)) return Bad("Admins only.", 403);
    string file = Path.Combine(dataDir, "efd-backup-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..8] + ".sqlite");
    try
    {
        db.BackupTo(file);
        Audit(Admin(c), "database-backup", file, "Consistent SQLite backup created", c);
        c.Response.OnCompleted(() =>
        {
            try { File.Delete(file); } catch { }
            return Task.CompletedTask;
        });
        return Results.File(file, "application/vnd.sqlite3", Path.GetFileName(file));
    }
    catch (Exception e)
    {
        try { File.Delete(file); } catch { }
        app.Logger.LogError(e, "Database backup failed");
        return Bad("Could not create the backup.", 500);
    }
});

// ---------------------------------------------------------------- agent API

string Str(JsonNode n, int max = 400) { var s = n?.ToString() ?? ""; return s.Length > max ? s[..max] : s; }

Dictionary<string, object> AuthAgent(HttpContext c)
{
    string id = c.Request.Headers["X-EFD-Agent"];
    string auth = c.Request.Headers.Authorization;
    if (string.IsNullOrEmpty(id) || auth == null || !auth.StartsWith("Bearer ")) return null;
    var a = db.One("SELECT * FROM agents WHERE id=$id AND revoked=0", new { id });
    if (a == null || !Security.FixedEquals(Security.Sha256(auth[7..].Trim()), (string)a["key_hash"])) return null;
    return a;
}

// Long poll for agents: returns at once when a job is queued for the agent (or after 25 s), so console actions start immediately.
app.MapGet("/api/agent/wait", async (HttpContext c) =>
{
    var a = AuthAgent(c);
    if (a == null) return Bad("Unauthorized", 401);
    var until = DateTime.UtcNow.AddSeconds(25);
    while (DateTime.UtcNow < until && !c.RequestAborted.IsCancellationRequested)
    {
        if (db.Scalar("SELECT 1 FROM jobs WHERE agent_id=$a AND status='queued' LIMIT 1", new { a = a["id"] }) != null) return Results.Json(new { jobs = true });
        try { await Task.Delay(150, c.RequestAborted); } catch { break; }
    }
    return Results.Json(new { jobs = false });
});

app.MapPost("/api/agent/enroll", (HttpContext c, JsonObject body) =>
{
    string ip = ClientIp(c);
    if (Throttled(ip)) return Bad("Too many attempts.", 429);
    string code = Str(body["code"], 64).Trim().ToUpperInvariant();
    using var conn = db.Open();
    using var tx = conn.BeginTransaction();
    var tok = db.Scalar("SELECT id FROM enroll_tokens WHERE token_hash=$h AND expires > $n AND uses_left > 0", new { h = Security.Sha256(code), n = Db.Now() }, conn, tx);
    // A code from a personal install package names its user: the endpoint gets that name as its label.
    string pkgUser = tok == null ? null : (db.Scalar("SELECT label FROM enroll_tokens WHERE id=$id", new { id = tok }, conn, tx) as string) is string tl && tl.StartsWith("Package for ") ? tl["Package for ".Length..] : null;
    if (tok == null) { tx.Rollback(); Fail(ip); Audit("agent", "enroll-failed", Str(body["hostname"], 64), "Invalid or expired code", c); return Bad("Invalid or expired enrollment code.", 403); }
    db.Exec("UPDATE enroll_tokens SET uses_left = uses_left - 1 WHERE id=$id", new { id = tok }, conn, tx);
    string agentId = Guid.NewGuid().ToString("N"), key = Security.NewToken(32);
    db.Exec(@"INSERT INTO agents(id,hostname,key_hash,label,os,ip,username,efd_version,enrolled,last_seen) VALUES($id,$h,$k,$l,$os,$ip,$u,$v,$n,$n)",
        new { id = agentId, h = Str(body["hostname"], 64), k = Security.Sha256(key), l = pkgUser, os = Str(body["os"], 120), ip = ip, u = Str(body["user"], 80), v = Str(body["version"], 32), n = Db.Now() }, conn, tx);
    tx.Commit();
    Audit("agent", "endpoint-enrolled", Str(body["hostname"], 64), "from " + ip, c);
    return Results.Json(new { agentId, agentKey = key, heartbeatSeconds = 60 });
});

app.MapPost("/api/agent/heartbeat", (HttpContext c, JsonObject body) =>
{
    var a = AuthAgent(c);
    if (a == null) return Bad("Unauthorized", 401);
    string os = Str(body["os"], 120), ver = Str(body["version"], 32), sigVer = Str(body["sigVersion"], 40), sigSha = Str(body["sigSha256"], 64);
    db.Exec("UPDATE agents SET hostname=$h, os=$os, ip=$ip, username=$u, efd_version=$v, defender=$d, sig_version=$sv, last_seen=$n WHERE id=$id",
        new { id = a["id"], h = Str(body["hostname"], 64), os, ip = Str(body["ip"], 200), u = Str(body["user"], 80), v = ver, d = Str(body["defender"], 200), sv = sigVer.Length > 0 ? sigVer : null, n = Db.Now() });
    // Inventory (exact OS, device type, browsers, installed applications): sent on the first heartbeat and every 6 hours.
    if (body["inventory"] is JsonObject inv)
    {
        string json = inv.ToJsonString();
        if (json.Length <= 2_000_000)
            db.Exec("UPDATE agents SET inventory=$i, inventory_at=$n WHERE id=$id", new { id = a["id"], i = json, n = Db.Now() });
    }
    // Isolation and schedule / USB policy state as the endpoint reports it.
    if (body["isolated"] is JsonNode iso) db.Exec("UPDATE agents SET isolated=$i WHERE id=$id", new { id = a["id"], i = iso.GetValue<bool>() ? 1 : 0 });
    if (body["policy"] is JsonObject ps && ps.ToJsonString().Length < 20000) db.Exec("UPDATE agents SET policy_state=$p WHERE id=$id", new { id = a["id"], p = ps.ToJsonString() });
    if (body["webGuard"] is JsonObject wg && wg.ToJsonString().Length < 4000) db.Exec("UPDATE agents SET webguard=$w WHERE id=$id", new { id = a["id"], w = wg.ToJsonString() });
    string agentProt = Str(body["protectionSha"], 64);
    db.Exec("UPDATE agents SET protection_sha=$p WHERE id=$id", new { id = a["id"], p = agentProt });
    var jobs = db.Query("SELECT id, kind, params FROM jobs WHERE agent_id=$id AND status='queued' ORDER BY id", new { id = a["id"] })
        .Select(j => { j["params"] = j["params"] is string t && t.Length > 0 ? JsonNode.Parse(t) : null; return j; }).ToList();
    foreach (var j in jobs) db.Exec("UPDATE jobs SET status='dispatched', dispatched=$n WHERE id=$jid", new { jid = j["id"], n = Db.Now() });

    // Signature pack: offered whenever the agent's copy differs from the published one.
    object signatures = null, update = null;
    var sig = db.One("SELECT version, sha256, size FROM packages WHERE kind='signatures'");
    if (sig != null && !string.Equals(sigSha, (string)sig["sha256"], StringComparison.OrdinalIgnoreCase))
        signatures = new { version = sig["version"], sha256 = sig["sha256"], size = sig["size"] };
    // Agent update: only when the admin turned on "push agent updates" and the package is newer.
    if (db.Setting("auto_update", "0") == "1")
    {
        string kind = os.Contains("Windows", StringComparison.OrdinalIgnoreCase) ? "agent-win" : "agent-linux";
        var pkg = db.One("SELECT version, sha256, size FROM packages WHERE kind=$k", new { k = kind });
        if (pkg != null && EFD.Shared.SignaturePack.IsNewer((string)pkg["version"], ver))
            update = new { kind, version = pkg["version"], sha256 = pkg["sha256"], size = pkg["size"] };
    }
    // Protection policy from Settings (VPN blocking, block notice): only when this endpoint's copy differs.
    object protection = null;
    string psha = ProtectionSha();
    if (psha.Length > 0 && !string.Equals(psha, agentProt, StringComparison.OrdinalIgnoreCase) && (os.Contains("Windows", StringComparison.OrdinalIgnoreCase) || os.Length == 0))
        protection = new { sha = psha, policy = ProtectionPolicy() };
    return Results.Json(new { jobs, signatures, update, protection });
});

app.MapGet("/api/agent/package/{kind}", (HttpContext c, string kind) =>
{
    var a = AuthAgent(c);
    if (a == null) return Bad("Unauthorized", 401);
    if (!PkgKinds.Contains(kind) || !File.Exists(PkgPath(kind))) return Bad("No such package", 404);
    Audit("agent", "package-downloaded", (string)a["hostname"], kind, c);
    return Results.File(PkgPath(kind), "application/octet-stream", kind + ".bin");
});

app.MapPost("/api/agent/jobs/{jobId:long}", (HttpContext c, long jobId, JsonObject body) =>
{
    var a = AuthAgent(c);
    if (a == null) return Bad("Unauthorized", 401);
    string status = Str(body["status"], 20);
    if (status is not ("running" or "done" or "failed")) return Bad("Bad status");
    string result = body["result"] is JsonNode rn ? rn.ToJsonString() : null;
    if (result != null && result.Length > 2_000_000) result = new JsonObject { ["ok"] = false, ["message"] = "Result too large (" + result.Length + " bytes); see the evidence folder on the endpoint." }.ToJsonString();
    db.Exec("UPDATE jobs SET status=$s, message=$m, report_id=COALESCE($r, report_id), result=COALESCE($res, result), finished=CASE WHEN $s IN ('done','failed') THEN $n ELSE finished END WHERE id=$id AND agent_id=$a AND status NOT IN ('cancelled')",
        new { id = jobId, a = a["id"], s = status, m = Str(body["message"], 2000), r = (long?)body["reportId"], res = result, n = Db.Now() });
    // Containment done from the console goes into the endpoint's remediation history like actions taken in the Dashboard.
    if (status is "done" or "failed")
    {
        var j = db.One("SELECT kind, params, created_by FROM jobs WHERE id=$id AND agent_id=$a", new { id = jobId, a = a["id"] });
        if (j != null && (string)j["kind"] == "remove-artifact" && body["result"]?["results"] is JsonArray rr)
        {
            var okIds = new List<long>();
            foreach (var x in rr.OfType<JsonObject>())
            {
                bool ok = x["ok"]?.GetValue<bool>() == true;
                if (ok && long.TryParse(x["key"]?.ToString(), out long fid)) okIds.Add(fid);
                string removed = x["removed"] is JsonArray ra && ra.Count > 0 ? " | removed: " + string.Join(" || ", ra.Take(20).Select(v => v?.ToString())) : "";
                db.Exec(@"INSERT OR IGNORE INTO actions(agent_id,time,user,action,target,detail,result,source,received) VALUES($a,$t,$u,'RemoveFromDrive',$tg,$d,$r,'console',$n)",
                    new { a = a["id"], t = Db.Now(), u = j["created_by"], tg = Str(x["indicator"], 600), d = Str(x["message"]?.ToString() + removed, 1000) + " (job " + jobId + ")",
                          r = ok ? "OK" : "FAILED: " + Str(x["message"], 300), n = Db.Now() });
            }
            if (okIds.Count > 0) DeleteFindingRows(okIds, (string)j["created_by"], "deleted permanently from the drive (job " + jobId + ")", c, "finding-removed-from-drive");
        }
        if (j != null && (string)j["kind"] == "remove-artifact")
        {
            foreach (var k in quarantinePending.Where(kv => kv.Value == jobId).Select(kv => kv.Key).ToList()) quarantinePending.TryRemove(k, out _);
            Bump();
        }
        string act = j == null ? null : (string)j["kind"] switch
        {
            "isolate" => "Isolate", "release" => "Release", "quarantine-file" => "QuarantineFile", "delete-file" => "DeleteFile",
            "restore-file" => "RestoreFile", "kill-process" => "StopProcess", "reg-delete" => "RegDelete", _ => null
        };
        if (act != null)
        {
            JsonObject prm = null; try { prm = JsonNode.Parse((string)j["params"] ?? "{}") as JsonObject; } catch { }
            string tgt = act switch
            {
                "QuarantineFile" or "DeleteFile" => prm?["path"]?.ToString(), "RestoreFile" => prm?["id"]?.ToString(),
                "StopProcess" => prm?["pid"]?.ToString(), "RegDelete" => prm?["key"]?.ToString() + (prm?["valueName"] != null ? "\\" + prm["valueName"] : ""), _ => (string)a["hostname"]
            } ?? "";
            db.Exec(@"INSERT OR IGNORE INTO actions(agent_id,time,user,action,target,detail,result,source,received) VALUES($a,$t,$u,$ac,$tg,$d,$r,'console',$n)",
                new { a = a["id"], t = Db.Now(), u = j["created_by"], ac = act, tg = tgt, d = "Requested from the EFD Admin Console (job " + jobId + ")", r = status == "done" ? "OK" : "FAILED: " + Str(body["message"], 300), n = Db.Now() });
            if (status == "done" && act is "Isolate" or "Release") db.Exec("UPDATE agents SET isolated=$i WHERE id=$id", new { id = a["id"], i = act == "Isolate" ? 1 : 0 });
            Audit("agent", "response-" + (status == "done" ? "done" : "failed"), (string)a["hostname"], act + " " + tgt + ": " + Str(body["message"], 300), c);
        }
    }
    return Results.Ok();
});

app.MapPost("/api/agent/report", (HttpContext c, JsonObject body) =>
{
    var a = AuthAgent(c);
    if (a == null) return Bad("Unauthorized", 401);
    var findings = body["findings"] as JsonArray ?? new JsonArray();
    int Count(string s) => findings.Count(f => Str(f?["severity"], 10) == s);
    string verdict = Str(body["verdict"], 20).ToUpperInvariant();
    if (verdict is not ("CRITICAL" or "HIGH" or "MEDIUM" or "LOW" or "NONE")) verdict = Count("Critical") > 0 ? "CRITICAL" : Count("High") > 0 ? "HIGH" : Count("Medium") > 0 ? "MEDIUM" : Count("Low") > 0 ? "LOW" : "NONE";
    using var conn = db.Open();
    using var tx = conn.BeginTransaction();
    string rkind = Str(body["kind"], 20);
    // Assessment folders uploaded by an older agent before the assessment finished: still an assessment.
    if (rkind != "assess" && Str(body["summary"], 60000).Contains("vulnerability assessment", StringComparison.OrdinalIgnoreCase)
        && System.Text.RegularExpressions.Regex.IsMatch(Str(body["folder"], 400), @"[\\/]Assessment_[^\\/]+$")) rkind = "assess";
    string extra = body["extra"] is JsonObject ex ? ex.ToJsonString() : null;
    if (extra != null && extra.Length > 1_000_000) extra = null;
    db.Exec(@"INSERT INTO reports(agent_id,kind,source,verdict,critical,high,medium,low,received,collected,folder,summary,job_id,extra)
              VALUES($a,$k,$s,$v,$c,$h,$m,$l,$n,$col,$f,$sum,$j,$x)",
        new { a = a["id"], k = rkind, s = Str(body["source"], 20), v = verdict, c = Count("Critical"), h = Count("High"), m = Count("Medium"), l = Count("Low"),
              n = Db.Now(), col = Str(body["collected"], 40), f = Str(body["folder"], 400), sum = Str(body["summary"], 60000), j = (long?)body["jobId"], x = extra }, conn, tx);
    long reportId = Convert.ToInt64(db.Scalar("SELECT last_insert_rowid()", null, conn, tx));
    foreach (var f in findings.Take(5000))
    {
        string fc = Str(f?["category"], 40), fi = Str(f?["indicator"], 600), fs = Str(f?["severity"], 10), fo = Str(f?["owasp"], 8).ToUpperInvariant();
        if (EFD.Shared.Owasp.Get(fo) == null) fo = fs == "Info" ? "" : EFD.Shared.Owasp.Map(fc, fi);
        long? conf = int.TryParse(Str(f?["confidence"], 4), out var cv) && cv >= 0 && cv <= 100 ? cv : null;
        long? risk = int.TryParse(Str(f?["risk"], 4), out var rv) && rv >= 0 && rv <= 100 ? rv : null;
        db.Exec("INSERT INTO findings(report_id,agent_id,module,severity,category,indicator,evidence,path,action,owasp,confidence,signals,risk,check_name) VALUES($r,$a,$mo,$s,$c,$i,$e,$p,$ac,$ow,$cf,$sg,$rk,$ck)",
            new { r = reportId, a = a["id"], mo = Str(f?["module"], 20), s = fs, c = fc, i = fi,
                  e = Str(f?["evidence"], 2000), p = Str(f?["path"], 600), ac = Str(f?["action"], 400), ow = fo, cf = conf, sg = Str(f?["signals"], 1000),
                  rk = risk, ck = Str(f?["check"], 200) }, conn, tx);
    }
    // Endpoint verdict = worst verdict among the latest report of each kind, so a clean
    // darkweb-only run does not hide a malware finding from an earlier full scan.
    var worst = db.Scalar(@"SELECT verdict FROM reports WHERE id IN (SELECT MAX(id) FROM reports WHERE agent_id=$id GROUP BY kind)
        ORDER BY CASE verdict WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END LIMIT 1", new { id = a["id"] }, conn, tx);
    db.Exec("UPDATE agents SET last_verdict=$v, last_report=$n, last_seen=$n WHERE id=$id", new { v = worst?.ToString() ?? verdict, n = Db.Now(), id = a["id"] }, conn, tx);
    tx.Commit();
    return Results.Json(new { reportId });
});

// Remediation actions taken in the EFD Dashboard on the endpoint, sent by the agent. Duplicates are ignored.
app.MapPost("/api/agent/actions", (HttpContext c, JsonObject body) =>
{
    var a = AuthAgent(c);
    if (a == null) return Bad("Unauthorized", 401);
    var list = body["actions"] as JsonArray ?? new JsonArray();
    int added = 0;
    var removedInds = new HashSet<string>();
    using var conn = db.Open();
    using var tx = conn.BeginTransaction();
    foreach (var x in list.Take(2000))
    {
        string action = Str(x?["action"], 40);
        if (action.Length == 0) continue;
        added += db.Exec(@"INSERT OR IGNORE INTO actions(agent_id,time,user,action,target,detail,result,source,received) VALUES($a,$t,$u,$ac,$tg,$d,$r,$s,$n)",
            new { a = a["id"], t = Str(x?["time"], 40), u = Str(x?["user"], 120), ac = action, tg = Str(x?["target"], 600), d = Str(x?["detail"], 1000),
                  r = Str(x?["result"], 400), s = Str(x?["source"], 60), n = Db.Now() }, conn, tx);
        if (action == "RemoveFromDrive" && Str(x?["result"], 400) == "OK" && Str(x?["target"], 600).Length > 0) removedInds.Add(Str(x?["target"], 600));
    }
    tx.Commit();
    // Deleted permanently in the EFD Dashboard: the same findings leave the console too.
    if (removedInds.Count > 0)
    {
        var fids = new List<long>();
        foreach (var ind in removedInds)
            fids.AddRange(db.Query("SELECT id FROM findings WHERE agent_id=$a AND indicator=$i", new { a = a["id"], i = ind }).Select(r => (long)r["id"]));
        if (fids.Count > 0) DeleteFindingRows(fids, "agent", "deleted permanently in the EFD Dashboard", c, "finding-removed-from-drive");
    }
    return Results.Json(new { added });
});

// ---------------------------------------------------------------- live updates, web & app protection, threat graph

app.MapGet("/api/changes", () => Results.Json(new { v = Interlocked.Read(ref changeVersion) }));

// Push channel (Server-Sent Events): open console pages get "something changed" the moment it happens, plus the
// urgent real-time detections (ransomware, YARA, Critical/High) for the alert banner. /api/changes stays as fallback.
app.MapGet("/api/stream", async (HttpContext c) =>
{
    c.Response.Headers.ContentType = "text/event-stream";
    c.Response.Headers["X-Accel-Buffering"] = "no";
    c.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpResponseBodyFeature>()?.DisableBuffering();
    var ct = c.RequestAborted;
    long last = -1, lastEvent = Convert.ToInt64(db.Scalar("SELECT COALESCE(MAX(id),0) FROM web_events") ?? 0L);
    var started = DateTime.UtcNow; var ping = DateTime.UtcNow;
    try
    {
        await c.Response.WriteAsync("retry: 2000\n\n", ct);
        while (!ct.IsCancellationRequested && DateTime.UtcNow - started < TimeSpan.FromMinutes(30))
        {
            long v = Interlocked.Read(ref changeVersion);
            if (v != last)
            {
                last = v;
                var alerts = db.Query(@"SELECT e.id, a.hostname, e.agent_id, e.time, e.kind, e.severity, e.target, e.verdict FROM web_events e JOIN agents a ON a.id = e.agent_id
                    WHERE e.id > $id AND (e.severity IN ('Critical','High') OR e.kind IN ('ransomware','yara')) ORDER BY e.id LIMIT 20", new { id = lastEvent });
                lastEvent = Math.Max(lastEvent, Convert.ToInt64(db.Scalar("SELECT COALESCE(MAX(id),0) FROM web_events") ?? 0L));
                long siemNew = Convert.ToInt64(db.Scalar("SELECT COUNT(*) FROM siem_alerts WHERE status='New'") ?? 0L);
                await c.Response.WriteAsync("data: " + JsonSerializer.Serialize(new { v, alerts, siemNew }) + "\n\n", ct);
                await c.Response.Body.FlushAsync(ct);
                ping = DateTime.UtcNow;
            }
            else if (DateTime.UtcNow - ping > TimeSpan.FromSeconds(15))
            {
                await c.Response.WriteAsync(": ping\n\n", ct); await c.Response.Body.FlushAsync(ct); ping = DateTime.UtcNow;
            }
            await Task.Delay(200, ct);
        }
    }
    catch (OperationCanceledException) { }
    catch (IOException) { }
});

// ---------------------------------------------------------------- protection policy for all endpoints (Settings)
// VPN blocking (commercial and open-source VPN clients, editable list) and the text of the EFD block notice.
// Sent to every Windows agent on its next check-in (within ~10 s) and re-sent to endpoints enrolled later.
JsonObject ProtectionPolicy()
{
    try { if (db.Setting("protection_policy") is string raw && JsonNode.Parse(raw) is JsonObject o) return o; } catch { }
    return new JsonObject { ["blockVpn"] = false, ["vpnVendors"] = EFD.Shared.VpnVendor.ToJson(EFD.Shared.VpnVendor.Defaults), ["blockMessage"] = EFD.Shared.VpnVendor.DefaultBlockMessage };
}
string ProtectionSha() => db.Setting("protection_policy") is string raw && raw.Length > 0 ? Security.Sha256(raw) : "";

app.MapGet("/api/protection", () =>
{
    var pol = ProtectionPolicy();
    string sha = ProtectionSha();
    var vendors = EFD.Shared.VpnVendor.FromJson(pol["vpnVendors"]);
    long total = Convert.ToInt64(db.Scalar("SELECT COUNT(*) FROM agents WHERE revoked=0 AND COALESCE(os,'') NOT LIKE '%Linux%'") ?? 0L); // Linux agents do not enforce it
    long applied = sha.Length == 0 ? 0 : Convert.ToInt64(db.Scalar("SELECT COUNT(*) FROM agents WHERE revoked=0 AND protection_sha=$s", new { s = sha }) ?? 0L);
    return Results.Json(new
    {
        saved = sha.Length > 0, blockVpn = pol["blockVpn"]?.GetValue<bool>() ?? false, blockMessage = pol["blockMessage"]?.ToString() ?? EFD.Shared.VpnVendor.DefaultBlockMessage,
        vendorsText = EFD.Shared.VpnVendor.ToText(vendors), vendorCount = vendors.Count, defaultsText = EFD.Shared.VpnVendor.ToText(EFD.Shared.VpnVendor.Defaults),
        defaultMessage = EFD.Shared.VpnVendor.DefaultBlockMessage, updated = pol["updated"]?.ToString() ?? "", updatedBy = pol["updatedBy"]?.ToString() ?? "",
        aiMode = pol["aiMode"]?.ToString() ?? "flag",
        sanctionedAiText = string.Join("\n", (pol["sanctionedAi"] as JsonArray ?? new JsonArray()).Select(x => x?.ToString())),
        aiTools = EFD.Shared.ThreatCatalog.AiTools.Select(t => new { t.Name, t.Kind }),
        endpoints = total, applied,
    });
});

app.MapPost("/api/protection", (HttpContext c, JsonObject body) =>
{
    bool block = body["blockVpn"]?.GetValue<bool>() ?? false;
    var vendors = EFD.Shared.VpnVendor.FromText(body["vendorsText"]?.ToString() ?? "");
    if (vendors.Count == 0) vendors = EFD.Shared.VpnVendor.Defaults.ToList();
    if (vendors.Count > 400) return Bad("The VPN list is limited to 400 products.");
    string msg = Str(body["blockMessage"], 600).Trim();
    string aiMode = Str(body["aiMode"], 10);
    if (aiMode is not ("off" or "flag" or "block")) aiMode = "flag";
    var sanctioned = Str(body["sanctionedAiText"], 20000).Split('\n', ',').Select(x => x.Trim()).Where(x => x.Length > 1).Distinct(StringComparer.OrdinalIgnoreCase).Take(400).ToList();
    var pol = new JsonObject
    {
        ["blockVpn"] = block, ["vpnVendors"] = EFD.Shared.VpnVendor.ToJson(vendors),
        ["blockMessage"] = msg.Length > 0 ? msg : EFD.Shared.VpnVendor.DefaultBlockMessage,
        ["aiMode"] = aiMode, ["sanctionedAi"] = new JsonArray(sanctioned.Select(x => (JsonNode)x).ToArray()),
        ["updated"] = Db.Now(), ["updatedBy"] = Admin(c),
    };
    db.SetSetting("protection_policy", pol.ToJsonString());
    Audit(Admin(c), "protection-policy", "all endpoints", $"VPN blocking {(block ? "ON" : "OFF")}, {vendors.Count} VPN products; AI tools {aiMode}, {sanctioned.Count} sanctioned; block notice: {pol["blockMessage"]}", c);
    return Results.Json(new { ok = true, sha = ProtectionSha() });
});

// Web & app protection results from the agent: only unsafe or suspicious domains, connections and programs.
app.MapPost("/api/agent/events", (HttpContext c, JsonObject body) =>
{
    var a = AuthAgent(c);
    if (a == null) return Bad("Unauthorized", 401);
    int added = 0;
    using var conn = db.Open();
    using var tx = conn.BeginTransaction();
    foreach (var x in (body["events"] as JsonArray ?? new JsonArray()).Take(500))
    {
        string sv = Str(x?["severity"], 10);
        if (sv is not ("Critical" or "High" or "Medium" or "Low" or "Info")) sv = "Medium";
        added += db.Exec("INSERT INTO web_events(agent_id,time,kind,severity,target,verdict,process,detail,received) VALUES($a,$t,$k,$s,$tg,$v,$p,$d,$n)",
            new { a = a["id"], t = Str(x?["time"], 40), k = Str(x?["kind"], 20), s = sv, tg = Str(x?["target"], 600), v = Str(x?["verdict"], 300), p = Str(x?["process"], 200), d = Str(x?["detail"], 1000), n = Db.Now() }, conn, tx);
    }
    db.Exec("DELETE FROM web_events WHERE agent_id=$a AND id NOT IN (SELECT id FROM web_events WHERE agent_id=$a ORDER BY id DESC LIMIT 5000)", new { a = a["id"] }, conn, tx);
    tx.Commit();
    if (added > 0) Bump();
    return Results.Json(new { added });
});

app.MapGet("/api/events", (string agent, int? hours) =>
    Results.Json(db.Query(@"SELECT e.id, e.agent_id, a.hostname, e.time, e.kind, e.severity, e.target, e.verdict, e.process, e.detail FROM web_events e JOIN agents a ON a.id = e.agent_id
        WHERE a.revoked = 0 AND ($agent IS NULL OR e.agent_id = $agent) AND e.time >= $since ORDER BY e.time DESC LIMIT 1000",
        new { agent = string.IsNullOrWhiteSpace(agent) ? null : agent, since = DateTime.UtcNow.AddHours(-Math.Clamp(hours ?? 24, 1, 720)).ToString("o") })));

// Threat graph: each endpoint with the threats around it (latest findings + web & app protection events of the last 24 h).
string ThreatType(string cat, string ind, string kind)
{
    string t = (kind + " " + cat + " " + ind).ToLowerInvariant();
    bool Has(params string[] w) => w.Any(t.Contains);
    if (kind is "ransomware" or "yara" || Has("ransom", "shadow cop", "canary")) return "ransomware";
    if (kind == "c2" || Has("c2beacon", "beacon", "botnet", "dga")) return "c2";
    if (kind == "crypto" || Has("cryptominer", "cryptowallet", "miner", "mining pool", "stratum", "wallet")) return "crypto";
    if (kind == "ai" || Has("aiuse", "secretexposure", "llm", "ai tool", "ai service", "api key")) return "ai";
    if (Has("onion", "tor ", "tor2web", "i2p", "darkweb", "anonymiz", "tor relay", "tor.exe")) return "darkweb";
    if (kind == "download") return "file";
    if (kind == "dns" || Has("browser", "history", "url", "website", "domain", "dns", "chrome", "edge", "firefox")) return "browser";
    if (kind == "connection" || Has("connection", "network", " ip", "c2", "remote address", "firewall", "port")) return "network";
    if (Has("registry", "run key", "persistence", "service", "scheduled", "wmi", "startup", "ifeo")) return "registry";
    if (Has("outdated", "update", "vulnerab", "version")) return "update";
    if (kind == "app" || Has("process", "program", "app", ".exe", "unsigned", "signature")) return "app";
    return "file";
}

app.MapGet("/api/threatgraph", () =>
{
    var agents = db.Query("SELECT * FROM agents WHERE revoked = 0 ORDER BY hostname").Select(AgentView).Cast<Dictionary<string, object>>().ToList();
    var threats = new List<object>();
    foreach (var a in agents)
    {
        string id = (string)a["id"];
        var fs = db.Query($@"{LatestFindingsSql} WHERE f.agent_id=$id AND f.severity IN ('Critical','High','Medium')
            AND r.id IN (SELECT MAX(id) FROM reports WHERE agent_id=$id GROUP BY kind)
            ORDER BY CASE f.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 ELSE 2 END LIMIT 14", new { id }).Select(Enrich).ToList();
        foreach (var f in fs)
            threats.Add(new { key = "f" + f["id"], agentId = id, hostname = a["hostname"], source = "finding", type = ThreatType(f["category"] as string, f["indicator"] as string, ""),
                severity = f["severity"], title = f["indicator"], category = f["category"], path = f["path"], evidence = f["evidence"], time = f["received"], advice = f["advice"], technique = f["technique"], owasp = f["owaspLabel"], findingId = f["id"], reportId = f["report_id"] });
        var es = db.Query(@"SELECT * FROM web_events WHERE agent_id=$id AND time >= $since ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END, time DESC LIMIT 14",
            new { id, since = DateTime.UtcNow.AddHours(-24).ToString("o") });
        foreach (var e in es)
            threats.Add(new { key = "w" + e["id"], agentId = id, hostname = a["hostname"], source = "web", type = ThreatType("", (e["target"] as string) + " " + (e["verdict"] as string), e["kind"] as string),
                severity = e["severity"], title = e["target"], category = e["verdict"], path = e["process"], evidence = e["detail"], time = e["time"], advice = "", technique = "",
                owasp = EFD.Shared.Owasp.Get(EFD.Server.Siem.OwaspOf(new Dictionary<string, object> { ["source"] = "web", ["kind"] = e["kind"], ["title"] = e["target"], ["category"] = e["verdict"] })) is { } oc2 ? oc2.Code + " " + oc2.Name : "" });
    }
    return Results.Json(new { agents = agents.Select(a => new { id = a["id"], hostname = a["hostname"], label = a.GetValueOrDefault("label"), online = a["online"], verdict = a.GetValueOrDefault("last_verdict"), os = a.GetValueOrDefault("os") }), threats });
});

// ---------------------------------------------------------------- account invitations: removed in 3.6.0 r15
// Self-service sign-up with invitation codes is gone: Admins add users directly under Settings > Users. Any unused
// invitation codes left in an older database stop working.
db.Exec("DELETE FROM invites WHERE used IS NULL");

// ============================================================================ round 11 (console 1.3.0)
// OWASP Top 10:2025 view, AI vulnerability assessment scores, AI analyst and the SIEM (events, rules, alert queue).

// ---------------------------------------------------------------- OWASP Top 10:2025
app.MapGet("/api/owasp", () =>
{
    var rows = db.Query($@"{LatestFindingsSql} WHERE a.revoked = 0 AND f.severity IN ('Critical','High','Medium','Low')
        AND r.id IN (SELECT MAX(id) FROM reports GROUP BY agent_id, kind) LIMIT 20000").Select(Enrich).ToList();
    string[] sev = { "Critical", "High", "Medium", "Low" };
    var cats = EFD.Shared.Owasp.All.Select(c =>
    {
        var fs = rows.Where(f => (string)f["owasp"] == c.Id).ToList();
        return new
        {
            id = c.Id, code = c.Code, name = c.Name, summary = c.Summary, endpoint = c.Endpoint, url = EFD.Shared.Owasp.Url(c.Id),
            total = fs.Count, counts = sev.ToDictionary(s => s, s => fs.Count(f => (string)f["severity"] == s)),
            endpoints = fs.Select(f => f["agent_id"] as string).Distinct().Count(),
            top = fs.GroupBy(f => f["indicator"] as string).OrderByDescending(g => g.Count()).Take(5).Select(g => new { indicator = g.Key, n = g.Count(), severity = g.First()["severity"] }),
        };
    }).ToList();
    var matrix = rows.GroupBy(f => (f["agent_id"] as string, f["hostname"] as string)).OrderBy(g => g.Key.Item2)
        .Select(g => new { agentId = g.Key.Item1, hostname = g.Key.Item2, counts = EFD.Shared.Owasp.All.ToDictionary(c => c.Id, c => g.Count(f => (string)f["owasp"] == c.Id)) });
    return Results.Json(new { edition = EFD.Shared.Owasp.Edition, categories = cats, matrix, unmapped = rows.Count(f => ((string)f["owasp"]).Length == 0) });
});

// ---------------------------------------------------------------- AI vulnerability assessment
(int score, string grade)? ScoreOf(string summary, string extra = null) => EFD.Server.AssessmentReport.ScoreOf(summary, extra);

app.MapGet("/api/assessment", () =>
{
    var agents = db.Query("SELECT id, hostname, label, os, last_seen FROM agents WHERE revoked = 0 ORDER BY hostname");
    var list = new List<object>();
    foreach (var a in agents)
    {
        var reps = db.Query("SELECT id, received, summary, critical, high, medium, low, extra FROM reports WHERE agent_id=$id AND kind='assess' ORDER BY id DESC LIMIT 12", new { id = a["id"] });
        var latest = reps.FirstOrDefault();
        var sc = latest == null ? null : ScoreOf(latest["summary"] as string, latest["extra"] as string);
        // Why an endpoint shows "not assessed": a queued/running job, or the last assessment job failed.
        var job = db.One("SELECT id, status, message, created, finished FROM jobs WHERE agent_id=$id AND kind='assess' ORDER BY id DESC LIMIT 1", new { id = a["id"] });
        list.Add(new
        {
            agentId = a["id"], hostname = a["hostname"], label = a["label"], os = a["os"],
            reportId = latest?["id"], received = latest?["received"], score = sc?.score, grade = sc?.grade,
            critical = latest?["critical"], high = latest?["high"], medium = latest?["medium"], low = latest?["low"],
            trend = reps.AsEnumerable().Reverse().Select(r => new { t = r["received"], s = ScoreOf(r["summary"] as string, r["extra"] as string)?.score }).Where(x => x.s != null),
            jobStatus = job?["status"], jobMessage = job?["message"], jobCreated = job?["created"], jobFinished = job?["finished"],
            aiSummary = db.Setting("ai_summary_" + a["id"], ""), aiSummaryAt = db.Setting("ai_summary_at_" + a["id"], ""),
        });
    }
    var scored = list.Select(x => (int?)x.GetType().GetProperty("score")!.GetValue(x)).Where(x => x != null).Select(x => x.Value).ToList();
    return Results.Json(new { endpoints = list, fleetScore = scored.Count == 0 ? (int?)null : (int)Math.Round(scored.Average()), assessed = scored.Count });
});

// ---------------------------------------------------------------- deep assessment report (round 13)
// One endpoint's latest (or a chosen) assessment as a full report: explanation, percentages, every finding,
// recommendations with the score they win back, coverage, trend, AI summary and conclusion. JSON, HTML or PDF.
JsonObject AssessmentModel(HttpContext c, string agentId, long? reportId)
{
    var agent = db.One("SELECT id, hostname, label, os, ip, username, efd_version FROM agents WHERE id=$id", new { id = agentId });
    if (agent == null) return null;
    var rep = reportId is long rid
        ? db.One("SELECT id, received, collected, folder, summary, extra FROM reports WHERE id=$r AND agent_id=$id AND kind='assess'", new { r = rid, id = agentId })
        : db.One("SELECT id, received, collected, folder, summary, extra FROM reports WHERE agent_id=$id AND kind='assess' ORDER BY id DESC LIMIT 1", new { id = agentId });
    if (rep == null) return null;
    var inp = new EFD.Server.AssessmentReport.Input
    {
        Agent = agent, Report = rep,
        Findings = db.Query("SELECT id, module, severity, category, indicator, evidence, path, action, owasp, confidence, signals, risk, check_name FROM findings WHERE report_id=$r", new { r = rep["id"] })
            .Select(Enrich).ToList(),
        AiSummary = db.Setting("ai_summary_" + agentId, ""), AiSummaryAt = db.Setting("ai_summary_at_" + agentId, ""),
        GeneratedBy = Admin(c), Version = typeof(Db).Assembly.GetName().Version?.ToString(3) ?? "",
    };
    foreach (var r in db.Query("SELECT received, summary, extra FROM reports WHERE agent_id=$id AND kind='assess' AND id <= $r ORDER BY id DESC LIMIT 12", new { id = agentId, r = rep["id"] }).AsEnumerable().Reverse())
        if (ScoreOf(r["summary"] as string, r["extra"] as string) is { } s) inp.Trend.Add((r["received"] as string ?? "", s.score));
    return EFD.Server.AssessmentReport.Build(inp);
}

IResult NotAssessed(string agentId)
{
    var job = db.One("SELECT status, message FROM jobs WHERE agent_id=$id AND kind='assess' ORDER BY id DESC LIMIT 1", new { id = agentId });
    string why = job == null ? "This endpoint has no vulnerability assessment yet. Click Run on the Vulnerability assessment page."
        : (string)job["status"] is "queued" or "dispatched" or "running" ? "The assessment is still running (2 to 5 minutes). The report appears when it finishes."
        : (string)job["status"] == "failed" ? "The last assessment failed: " + job["message"] + ". Click Run to try again."
        : "No finished assessment report was received yet. Click Run to assess the endpoint again.";
    return Bad(why, 404);
}

app.MapGet("/api/assessment/{agentId}/report", (HttpContext c, string agentId, long? reportId) =>
    AssessmentModel(c, agentId, reportId) is { } m ? Results.Json(m) : NotAssessed(agentId));

app.MapGet("/api/assessment/{agentId}/report.html", (HttpContext c, string agentId, long? reportId) =>
{
    if (AssessmentModel(c, agentId, reportId) is not { } m) return NotAssessed(agentId);
    Audit(Admin(c), "assessment-report-exported", m["hostname"]?.ToString(), $"HTML, report {m["reportId"]}", c);
    var html = EFD.Server.AssessmentReport.Html(m, Logo());
    return Results.File(System.Text.Encoding.UTF8.GetBytes(html), "text/html; charset=utf-8", $"EFD_Assessment_{m["hostname"]}_{m["reportId"]}.html");
});

app.MapGet("/api/assessment/{agentId}/report.pdf", (HttpContext c, string agentId, long? reportId) =>
{
    if (AssessmentModel(c, agentId, reportId) is not { } m) return NotAssessed(agentId);
    string host = m["hostname"]?.ToString() ?? "";
    string P(JsonNode n) => ((double)n!).ToString("0.#", System.Globalization.CultureInfo.InvariantCulture) + "%";
    var d = new EFD.Shared.PdfReportData
    {
        Title = $"Vulnerability Assessment - {host}", Subtitle = $"Score {m["score"]}/100, grade {m["grade"]} ({m["rating"]}). Local, read-only assessment mapped to OWASP Top 10:2025.",
        Verdict = $"SCORE {m["score"]}/100 GRADE {m["grade"]}", LogoPng = Logo(), LogoDarkPng = Logo("EFD.logo-dark.png"), Host = host, SourceHeader = "Area",
        Case = CaseInfo(c, null, $"EFD-VA-{host}-{m["reportId"]}"), CoverTitle = "VULNERABILITY ASSESSMENT", FindingsTitle = "Findings in detail", TablesTitle = "Percentages, coverage and recommendations",
    };
    d.TextSections.Add(new("Explanation", string.Join("\n\n", ((JsonArray)m["explanation"]!).Select(x => x!.ToString()))));
    d.TextSections.Add(new("Conclusion", string.Join("\n\n", ((JsonArray)m["conclusion"]!).Select(x => x!.ToString()))));
    var recText = new System.Text.StringBuilder();
    foreach (var r in ((JsonArray)m["recommendations"]!).OfType<JsonObject>())
    {
        recText.Append($"{r["priority"]} ({r["when"]}): {r["title"]} - {r["count"]} finding(s), +{r["gain"]} points ({P(r["pctOfLoss"])} of the loss).\n");
        foreach (var st in ((JsonArray)r["steps"]!).OfType<JsonObject>()) recText.Append($"   - {st["fix"]} ({st["count"]} item(s), +{st["gain"]} points)\n");
        recText.Append('\n');
    }
    foreach (var o in ((JsonArray)m["ongoing"]!).OfType<JsonObject>()) recText.Append($"Ongoing: {o["title"]}. {o["detail"]}\n");
    d.TextSections.Add(new("Recommendations (priority order)", recText.ToString().Trim()));
    foreach (var (k, v) in new[] { ("Endpoint", m["hostname"]), ("Operating system", m["os"]), ("IP addresses", m["ip"]), ("Signed-in user", m["user"]), ("EFD version", m["efdVersion"]),
        ("Collection time (UTC)", m["collected"]), ("Received", m["received"]), ("Evidence folder", m["folder"]), ("Exported by", (JsonNode)(Admin(c) + " from the EFD Admin Console")) })
        d.Facts.Add(new(k, v?.ToString() ?? ""));
    var cov = (JsonObject)m["coverage"]!;
    var kt = new EFD.Shared.PdfTable { Title = "Key figures", Headers = new[] { "Measure", "Value" }, Widths = new[] { 4f, 3f } };
    kt.Rows.Add(new[] { "Security score", $"{m["score"]}/100 (grade {m["grade"]}, {m["rating"]})" });
    kt.Rows.Add(new[] { "Weaknesses found", $"{m["actionable"]} ({m["pointsLost"]} points lost)" });
    kt.Rows.Add(new[] { "Checks passed", $"{cov["pass"]} of {cov["total"]} ({P(cov["pctPass"])})" });
    kt.Rows.Add(new[] { "Assessment coverage (checks that completed)", P(cov["pctCompleted"]) });
    kt.Rows.Add(new[] { "Skipped / could not run", $"{cov["skipped"]} / {cov["error"]} ({P(cov["pctSkipped"])} / {P(cov["pctError"])})" });
    kt.Rows.Add(new[] { "Score after fixing Critical + High", $"{m["projectedAfterUrgent"]}/100" });
    kt.Rows.Add(new[] { "Score after fixing everything", $"{m["projectedAfterAll"]}/100" });
    d.Tables.Add(kt);
    var st2 = new EFD.Shared.PdfTable { Title = "By severity", Headers = new[] { "Severity", "Findings", "Share", "Points lost", "Share of loss" }, Widths = new[] { 1.4f, 1f, 1f, 1f, 1.2f }, BadgeColumn = 0 };
    foreach (var s in ((JsonArray)m["severity"]!).OfType<JsonObject>()) st2.Rows.Add(new[] { s["name"]!.ToString(), s["count"]!.ToString(), P(s["pct"]), s["pointsLost"]!.ToString(), P(s["pctOfLoss"]) });
    d.Tables.Add(st2);
    var at = new EFD.Shared.PdfTable { Title = "By assessment area", Headers = new[] { "Area", "Findings", "Share", "Points lost", "Share of loss" }, Widths = new[] { 2.4f, 1f, 1f, 1f, 1.2f } };
    foreach (var a in ((JsonArray)m["areas"]!).OfType<JsonObject>()) at.Rows.Add(new[] { a["area"]!.ToString(), a["count"]!.ToString(), P(a["pct"]), a["pointsLost"]!.ToString(), P(a["pctOfLoss"]) });
    d.Tables.Add(at);
    var ot = new EFD.Shared.PdfTable { Title = "OWASP Top 10:2025", Headers = new[] { "Category", "Findings", "Share", "Worst" }, Widths = new[] { 4f, 1f, 1f, 1.2f }, BadgeColumn = 3 };
    foreach (var o in ((JsonArray)m["owasp"]!).OfType<JsonObject>()) ot.Rows.Add(new[] { o["code"] + " " + o["name"], o["count"]!.ToString(), P(o["pct"]), o["worst"]!.ToString() });
    d.Tables.Add(ot);
    var ct = new EFD.Shared.PdfTable { Title = "Check coverage by area", Headers = new[] { "Area", "Passed", "Weakness", "Skipped", "Error" }, Widths = new[] { 3.4f, 1f, 1f, 1f, 1f } };
    foreach (var a in ((JsonArray)cov["areas"]!).OfType<JsonObject>()) ct.Rows.Add(new[] { a["area"]!.ToString(), a["pass"]!.ToString(), a["finding"]!.ToString(), a["skipped"]!.ToString(), a["error"]!.ToString() });
    if (ct.Rows.Count > 0) d.Tables.Add(ct);
    var pt = new EFD.Shared.PdfTable { Title = "Passed, skipped and failed checks", Headers = new[] { "Result", "Check", "Detail" }, Widths = new[] { 1f, 4f, 3f } };
    foreach (var i in ((JsonArray)cov["items"]!).OfType<JsonObject>().Where(i => i["result"]!.ToString() != "Finding")) pt.Rows.Add(new[] { i["result"]!.ToString(), i["check"]!.ToString(), i["detail"]!.ToString() });
    if (pt.Rows.Count > 0) d.Tables.Add(pt);
    foreach (var f in ((JsonArray)m["findings"]!).OfType<JsonObject>())
        d.Findings.Add(new EFD.Shared.PdfFinding
        {
            Severity = f["severity"]!.ToString(), Category = f["category"]!.ToString(), Indicator = f["indicator"]!.ToString(), Path = f["path"]!.ToString(),
            Evidence = f["evidence"]!.ToString(), Action = f["fix"]!.ToString(), Source = f["area"]!.ToString(), Technique = f["technique"]!.ToString(), Owasp = f["owaspLabel"]!.ToString(),
            Remediation = $"{f["why"]} Score impact -{f["points"]} points" + (f["risk"] != null ? $", risk {f["risk"]}/100" : "") + (f["confidence"] != null ? $", confidence {f["confidence"]}%" : "") + ".",
        });
    if (m["aiSummary"]?.ToString() is { Length: > 0 } ai) d.Summary = ai;
    d.SummaryTitle = "AI analyst summary";
    Audit(Admin(c), "assessment-report-exported", host, $"PDF, report {m["reportId"]}", c);
    return Pdf(EFD.Shared.PdfReport.Build(d), $"EFD_Assessment_{host}_{m["reportId"]}.pdf");
});

// ---------------------------------------------------------------- AI analyst settings and summary
JsonObject AiSettings()
{
    try { if (db.Setting("ai_settings") is string raw && JsonNode.Parse(raw) is JsonObject o) return o; } catch { }
    return new JsonObject { ["provider"] = "none", ["endpoint"] = "", ["model"] = "", ["redact"] = true };
}

app.MapGet("/api/ai/settings", () =>
{
    var s = AiSettings();
    return Results.Json(new { provider = s["provider"]?.ToString() ?? "none", endpoint = s["endpoint"]?.ToString() ?? "", model = s["model"]?.ToString() ?? "",
        redact = s["redact"]?.GetValue<bool>() ?? true, keySet = db.Setting("ai_key", "").Length > 0, claudeModel = EFD.Server.AiAnalyst.ClaudeModel,
        updated = s["updated"]?.ToString() ?? "", updatedBy = s["updatedBy"]?.ToString() ?? "" });
});

app.MapPost("/api/ai/settings", (HttpContext c, JsonObject body) =>
{
    if (!IsAdmin(c)) return Bad("Admins only.", 403);
    string provider = Str(body["provider"], 30);
    if (provider is not ("none" or "ollama" or "openai-compatible" or "claude")) return Bad("Choose None, Ollama, LM Studio / OpenAI-compatible, or Claude API.");
    string endpoint = Str(body["endpoint"], 300).Trim();
    if (endpoint.Length > 0 && !(Uri.TryCreate(endpoint, UriKind.Absolute, out var u) && (u.Scheme == "http" || u.Scheme == "https"))) return Bad("The endpoint must be an http(s) URL, for example http://127.0.0.1:11434.");
    bool redact = provider == "claude" ? true : body["redact"]?.GetValue<bool>() ?? true;   // the cloud provider always gets redacted text
    var s = new JsonObject { ["provider"] = provider, ["endpoint"] = endpoint, ["model"] = Str(body["model"], 80).Trim(), ["redact"] = redact, ["updated"] = Db.Now(), ["updatedBy"] = Admin(c) };
    db.SetSetting("ai_settings", s.ToJsonString());
    string key = Str(body["apiKey"], 400).Trim();
    if (body["clearKey"]?.GetValue<bool>() == true) db.SetSetting("ai_key", "");
    else if (key.Length > 0) db.SetSetting("ai_key", key);
    Audit(Admin(c), "ai-settings", "console", $"provider {provider}, model {s["model"]}, redact {redact}" + (key.Length > 0 ? ", API key replaced" : ""), c);
    return Results.Json(new { ok = true });
});

app.MapPost("/api/ai/summarize", async (HttpContext c, JsonObject body) =>
{
    string agentId = Str(body["agentId"], 64);
    var agent = agentId.Length == 0 ? null : db.One("SELECT id, hostname FROM agents WHERE id=$id AND revoked=0", new { id = agentId });
    if (agentId.Length > 0 && agent == null) return Bad("Unknown endpoint", 404);
    var findings = db.Query($@"{LatestFindingsSql} WHERE a.revoked = 0 AND f.severity IN ('Critical','High','Medium','Low')
        AND r.id IN (SELECT MAX(id) FROM reports GROUP BY agent_id, kind) AND ($agent IS NULL OR f.agent_id = $agent)
        ORDER BY CASE f.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END LIMIT 400",
        new { agent = agentId.Length == 0 ? null : agentId }).Select(Enrich).ToList();
    string scoreLine = "";
    if (agent != null && db.One("SELECT summary, extra FROM reports WHERE agent_id=$id AND kind='assess' ORDER BY id DESC LIMIT 1", new { id = agentId }) is { } ar && ScoreOf(ar["summary"] as string, ar["extra"] as string) is { } sc)
        scoreLine = $"Assessment score: {sc.score}/100 (grade {sc.grade})";
    string scope = agent == null ? "all endpoints" : (string)agent["hostname"];
    string builtIn = EFD.Server.AiAnalyst.BuiltIn(scope, findings, scoreLine);

    var s = AiSettings();
    string provider = s["provider"]?.ToString() ?? "none";
    var res = new EFD.Server.AiAnalyst.Result(false, "", "none", "", null);
    if (provider != "none")
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"Scope: {scope}. {scoreLine}");
        foreach (var f in findings.Take(150))
            sb.AppendLine($"[{f["severity"]}] {f["owaspLabel"]} | {f["technique"]} | {f["category"]}: {f["indicator"]} | evidence: {Str(JsonValue.Create(f["evidence"] as string ?? ""), 200)} | fix: {Str(JsonValue.Create(f["action"] as string ?? ""), 200)}");
        string input = sb.ToString();
        bool redact = provider == "claude" || (s["redact"]?.GetValue<bool>() ?? true);
        if (redact)
        {
            var hosts = db.Query("SELECT hostname, username FROM agents").SelectMany(x => new[] { x["hostname"] as string, x["username"] as string }).Where(x => !string.IsNullOrEmpty(x));
            input = EFD.Server.AiAnalyst.Redact(input, hosts);
        }
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(c.RequestAborted);
        cts.CancelAfter(TimeSpan.FromSeconds(170));
        res = await EFD.Server.AiAnalyst.SummarizeAsync(provider, s["endpoint"]?.ToString(), s["model"]?.ToString(), db.Setting("ai_key", ""), input, cts.Token);
    }
    string text = res.Ok && res.Text.Trim().Length > 0 ? res.Text.Trim() : builtIn;
    string key = agent == null ? "fleet" : agentId;
    db.SetSetting("ai_summary_" + key, text);
    db.SetSetting("ai_summary_at_" + key, Db.Now());
    Audit(Admin(c), "ai-summary", scope, res.Ok ? $"{res.Provider} {res.Model}" : $"built-in ({res.Error ?? "no provider"})", c);
    return Results.Json(new { text, provider = res.Ok ? res.Provider : "built-in", model = res.Ok ? res.Model : "", note = res.Ok ? "" : res.Error ?? "" });
});

// ---------------------------------------------------------------- SIEM: search, timeline, rules, alert queue
app.MapGet("/api/siem/events", (string q, int? limit) =>
{
    var p = EFD.Server.Siem.Parse(q, TimeSpan.FromHours(24));
    if (p.Errors.Count > 0) return Bad(string.Join(" ", p.Errors));
    int lim = Math.Clamp(limit ?? 500, 1, 5000);
    var sw = System.Diagnostics.Stopwatch.StartNew();
    var rows = db.Query($"SELECT source, src_id, time, agent_id, host, severity, kind, category, title, detail, actor, owasp FROM siem_events WHERE {p.Where} ORDER BY time DESC LIMIT {(p.Owasp == null ? lim : 20000)}", p.Args);
    foreach (var r in rows) { string o = EFD.Server.Siem.OwaspOf(r); r["owasp"] = o; }
    if (p.Owasp != null) rows = rows.Where(r => (string)r["owasp"] == p.Owasp).Take(lim).ToList();
    long total = p.Owasp != null ? rows.Count : Convert.ToInt64(db.Scalar($"SELECT COUNT(*) FROM siem_events WHERE {p.Where}", p.Args) ?? 0L);
    var hist = EFD.Server.Siem.Histogram(db, p, p.Last ?? TimeSpan.FromHours(24));
    return Results.Json(new { events = rows, total, histogram = hist, ms = sw.ElapsedMilliseconds, range = (p.Last ?? TimeSpan.FromHours(24)).TotalMinutes });
});

app.MapGet("/api/siem/saved", () => Results.Json(db.Query("SELECT * FROM siem_saved ORDER BY name")));
app.MapPost("/api/siem/saved", (HttpContext c, JsonObject body) =>
{
    string name = Str(body["name"], 80).Trim(), q = Str(body["query"], 1000).Trim();
    if (name.Length == 0 || q.Length == 0) return Bad("Give the search a name and a query.");
    if (EFD.Server.Siem.Parse(q).Errors.FirstOrDefault() is string err) return Bad(err);
    db.Exec("INSERT INTO siem_saved(name,query,created_by,created) VALUES($n,$q,$b,$t)", new { n = name, q, b = Admin(c), t = Db.Now() });
    Audit(Admin(c), "siem-search-saved", name, q, c);
    return Results.Json(new { ok = true });
});
app.MapPost("/api/siem/saved/{id:long}/delete", (HttpContext c, long id) =>
{
    db.Exec("DELETE FROM siem_saved WHERE id=$id", new { id });
    Audit(Admin(c), "siem-search-deleted", id.ToString(), "", c);
    return Results.Json(new { ok = true });
});

app.MapGet("/api/siem/rules", () => Results.Json(new { rules = EFD.Server.Siem.ToJson(EFD.Server.Siem.Load(db)), retentionDays = int.TryParse(db.Setting("siem_retention_days", "90"), out var d) ? d : 90 }));

app.MapPost("/api/siem/rules", (HttpContext c, JsonObject body) =>
{
    if (!IsAdmin(c)) return Bad("Admins only.", 403);
    List<EFD.Server.Siem.Rule> rules;
    if (body["reset"]?.GetValue<bool>() == true) rules = EFD.Server.Siem.Defaults();
    else
    {
        try { rules = JsonSerializer.Deserialize<List<EFD.Server.Siem.Rule>>(body["rules"]?.ToJsonString() ?? "[]", new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? new(); }
        catch (Exception e) { return Bad("The rules are not valid JSON: " + e.Message); }
        if (rules.Count > 200) return Bad("Up to 200 rules.");
        if (rules.GroupBy(r => r.Id).FirstOrDefault(g => g.Count() > 1) is { } dup) return Bad($"Rule id {dup.Key} is used twice.");
        foreach (var r in rules) if (EFD.Server.Siem.Validate(r) is string err) return Bad(err);
    }
    db.SetSetting("siem_rules", EFD.Server.Siem.Save(rules));
    if (body["retentionDays"] is JsonNode rd && int.TryParse(rd.ToString(), out int days)) db.SetSetting("siem_retention_days", Math.Clamp(days, 7, 3650).ToString());
    Audit(Admin(c), "siem-rules", "console", $"{rules.Count} rules, {rules.Count(r => r.Enabled)} enabled" + (body["reset"]?.GetValue<bool>() == true ? " (reset to defaults)" : ""), c);
    siemKick.Release();
    return Results.Json(new { ok = true });
});

app.MapGet("/api/siem/alerts", (string status) =>
{
    string st = status ?? "open";
    var rows = db.Query(@"SELECT * FROM siem_alerts WHERE ($s = 'all' OR ($s = 'open' AND status <> 'Closed') OR status = $s)
        ORDER BY CASE status WHEN 'New' THEN 0 WHEN 'Investigating' THEN 1 WHEN 'Acknowledged' THEN 2 ELSE 3 END,
                 CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END, last_seen DESC LIMIT 2000", new { s = st });
    foreach (var r in rows) { var oc = EFD.Shared.Owasp.Get(r["owasp"] as string ?? ""); r["owaspLabel"] = oc == null ? "" : oc.Code + " " + oc.Name; r["techniqueUrl"] = EFD.Shared.Remediation.TechniqueUrl(r["technique"] as string ?? ""); }
    var counts = db.Query("SELECT status, COUNT(*) AS n FROM siem_alerts GROUP BY status").ToDictionary(r => (string)r["status"], r => Convert.ToInt64(r["n"]));
    return Results.Json(new { alerts = rows, counts });
});

app.MapPost("/api/siem/alerts/update", (HttpContext c, JsonObject body) =>
{
    var ids = Ids(body["ids"]);
    if (ids.Count == 0) return Bad("Select one or more alerts.");
    string status = Str(body["status"], 20), assignee = body["assignee"] == null ? null : Str(body["assignee"], 64).Trim(), note = Str(body["note"], 2000).Trim();
    if (status.Length > 0 && status is not ("New" or "Acknowledged" or "Investigating" or "Closed")) return Bad("Status must be New, Acknowledged, Investigating or Closed.");
    int n = 0;
    foreach (var id in ids)
    {
        var a = db.One("SELECT id, title, hostname, notes FROM siem_alerts WHERE id=$id", new { id });
        if (a == null) continue;
        string notes = a["notes"] as string ?? "";
        if (note.Length > 0) notes = $"{DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC {Admin(c)}: {note}\n" + notes;
        n += db.Exec(@"UPDATE siem_alerts SET status = CASE WHEN $s = '' THEN status ELSE $s END, assignee = COALESCE($as, assignee), notes = $no, updated = $t WHERE id = $id",
            new { s = status, @as = assignee, no = notes.Length > 8000 ? notes[..8000] : notes, t = Db.Now(), id });
    }
    Audit(Admin(c), "siem-alert", $"{ids.Count} alert(s)", $"status {(status.Length > 0 ? status : "unchanged")}" + (assignee != null ? $", assignee {assignee}" : "") + (note.Length > 0 ? ", note added" : ""), c);
    return Results.Json(new { updated = n });
});

// Correlation engine: evaluates the rules every 15 seconds and right after new endpoint data arrives; retention once an hour.
_ = Task.Run(async () =>
{
    var lastRetention = DateTime.MinValue;
    long seen = -1;
    while (true)
    {
        try
        {
            await siemKick.WaitAsync(TimeSpan.FromSeconds(15));
            long v = Interlocked.Read(ref changeVersion);
            if (v != seen || DateTime.UtcNow.Second < 15)
            {
                seen = v;
                if (EFD.Server.Siem.Evaluate(db) > 0) Bump();
            }
            if (DateTime.UtcNow - lastRetention > TimeSpan.FromHours(1))
            {
                lastRetention = DateTime.UtcNow;
                EFD.Server.Siem.ApplyRetention(db, int.TryParse(db.Setting("siem_retention_days", "90"), out var d) ? d : 90);
            }
        }
        catch (Exception e) { Console.WriteLine("SIEM engine: " + e.Message); }
    }
});

app.Run();

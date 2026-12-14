using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;

namespace EFD.Agent;

/// <summary>
/// Local named pipe \\.\pipe\EFD_Agent_Verify. The EFD tray icon runs as the signed-in user and cannot read the
/// Dashboard password hash (SYSTEM and Administrators only), so before it exits it asks the agent:
///   "STATUS"          -> "SET" or "NONE"   (is an EFD administrator password set?)
///   "VERIFY &lt;base64&gt;" -> "OK", "NO" or "WAIT" (too many wrong tries: 30 s pause)
/// The password is never stored or logged; only the yes/no answer goes back. Local connections only.
/// </summary>
public static class TrayPipe
{
    const string Name = "EFD_Agent_Verify";
    static int _fails;
    static DateTime _lockedUntil;

    public static async Task RunAsync(ILogger log, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows()) return;
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream server = null;
            try
            {
                var sec = new PipeSecurity();
                sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
                sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
                sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
                sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
                server = NamedPipeServerStreamAcl.Create(Name, PipeDirection.InOut, 4, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 256, 256, sec);
                await server.WaitForConnectionAsync(ct);
                var conn = server; server = null;
                _ = Task.Run(() => Serve(conn, ct), ct);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception e) { log.LogDebug("Tray pipe: {m}", e.Message); try { await Task.Delay(2000, ct); } catch { break; } }
            finally { server?.Dispose(); }
        }
    }

    static async Task Serve(NamedPipeServerStream pipe, CancellationToken ct)
    {
        using (pipe)
        {
            try
            {
                var buf = new byte[512];
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(5000);
                int n = await pipe.ReadAsync(buf, cts.Token);
                string req = Encoding.UTF8.GetString(buf, 0, n).Trim();
                string answer = Handle(req);
                Array.Clear(buf);
                var o = Encoding.UTF8.GetBytes(answer);
                await pipe.WriteAsync(o, cts.Token);
                await pipe.FlushAsync(cts.Token);
            }
            catch { }
        }
    }

    static string Handle(string req)
    {
        string hash = LockHash();
        if (req == "STATUS") return hash == null ? "NONE" : "SET";
        if (!req.StartsWith("VERIFY ")) return "NO";
        if (DateTime.UtcNow < _lockedUntil) return "WAIT";
        if (hash == null) return "OK";
        string pw;
        try { pw = Encoding.UTF8.GetString(Convert.FromBase64String(req[7..].Trim())); } catch { return "NO"; }
        if (Verify(pw, hash)) { _fails = 0; return "OK"; }
        Thread.Sleep(800);
        if (++_fails >= 5) { _fails = 0; _lockedUntil = DateTime.UtcNow.AddSeconds(30); return "WAIT"; }
        return "NO";
    }

    static string LockHash()
    {
        try
        {
            if (!File.Exists(Response.DashboardLockFile)) return null;
            string h = JsonNode.Parse(File.ReadAllText(Response.DashboardLockFile))?["hash"]?.ToString();
            return string.IsNullOrEmpty(h) ? null : h;
        }
        catch { return null; }
    }

    // Same PBKDF2-SHA256 format as the EFD Dashboard ("pbkdf2-sha256$iterations$salt$hash").
    static bool Verify(string password, string stored)
    {
        try
        {
            var p = stored.Split('$');
            var salt = Convert.FromBase64String(p[2]); var expected = Convert.FromBase64String(p[3]);
            var actual = Rfc2898DeriveBytes.Pbkdf2(password ?? "", salt, int.Parse(p[1]), HashAlgorithmName.SHA256, expected.Length);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch { return false; }
    }
}

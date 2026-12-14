using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace EFD.Server;

public static class Security
{
    public static string NewToken(int bytes = 32) =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(bytes)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    // Short, human-typeable enrollment code: 4 groups of 5 from an unambiguous alphabet (~100 bits).
    public static string NewEnrollCode()
    {
        const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        var b = RandomNumberGenerator.GetBytes(20);
        var sb = new StringBuilder();
        for (int i = 0; i < 20; i++) { if (i > 0 && i % 5 == 0) sb.Append('-'); sb.Append(alphabet[b[i] % alphabet.Length]); }
        return sb.ToString();
    }

    public static string Sha256(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)));

    public static bool FixedEquals(string a, string b) =>
        a != null && b != null && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

    // PBKDF2-SHA256, 210,000 iterations (OWASP 2023 guidance).
    const int Iter = 210_000;
    public static string HashPassword(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iter, HashAlgorithmName.SHA256, 32);
        return $"pbkdf2-sha256${Iter}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public static bool VerifyPassword(string password, string stored)
    {
        try
        {
            var p = stored.Split('$');
            int iter = int.Parse(p[1]);
            var salt = Convert.FromBase64String(p[2]);
            var expected = Convert.FromBase64String(p[3]);
            var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, iter, HashAlgorithmName.SHA256, expected.Length);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch { return false; }
    }

    public static string PasswordProblem(string pw) =>
        string.IsNullOrEmpty(pw) || pw.Length < 12 ? "Use at least 12 characters." : null;

    /// <summary>Loads the server certificate, creating a self-signed one on first run.</summary>
    public static X509Certificate2 LoadOrCreateCertificate(string dataDir)
    {
        string pfx = Path.Combine(dataDir, "server.pfx");
        string custom = Path.Combine(dataDir, "custom.pfx");
        if (File.Exists(custom))   // an organization certificate dropped in by the admin (no password)
            return new X509Certificate2(custom, (string)null, X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.Exportable);
        if (File.Exists(pfx))
            return new X509Certificate2(pfx, (string)null, X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.Exportable);

        using var key = RSA.Create(3072);
        var req = new CertificateRequest($"CN=EFD Admin Console ({Environment.MachineName})", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(Environment.MachineName);
        san.AddDnsName("localhost");
        try { foreach (var ip in System.Net.Dns.GetHostAddresses(Environment.MachineName)) san.AddIpAddress(ip); } catch { }
        san.AddIpAddress(System.Net.IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));
        File.WriteAllBytes(pfx, cert.Export(X509ContentType.Pfx));
        RestrictFile(pfx);
        return new X509Certificate2(pfx, (string)null, X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.Exportable);
    }

    public static string Fingerprint(X509Certificate2 cert) =>
        string.Join(":", Convert.ToHexString(SHA256.HashData(cert.RawData)).Chunk(2).Select(c => new string(c)));

    public static void RestrictFile(string path)
    {
        if (!OperatingSystem.IsWindows()) { try { File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite); } catch { } }
        // On Windows the data folder itself is restricted to Administrators/SYSTEM by the installer.
    }
}

using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace EFD.Shared;

// ============================================================================
//  EFD signature packs: detection content that can be updated without a new
//  release. A pack is a .zip with
//     manifest.json            {"version":"2026.12.09","released":"...","notes":"..."}
//     rules/*.yar|*.yara       YARA rules (malware and darkweb tooling)
//     iocs/*.csv               IOC lists (Type,Value,Description), merged into one file
//     iocs/bad_hashes.txt      known-bad SHA-256 list (any text: every 64-hex string counts)
//     iocs/tor_relays.txt      optional Tor relay IP list
//  It installs into <scripts>/rules/updates and <scripts>/iocs/updates, which the
//  scans pick up automatically (YARA folders are searched recursively).
// ============================================================================

public sealed class SignatureInfo
{
    public string Version { get; set; } = "";
    public string Released { get; set; } = "";
    public string Notes { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public int RuleFiles { get; set; }
    public int Iocs { get; set; }
    public int Hashes { get; set; }
    public string InstalledUtc { get; set; } = "";
    public override string ToString() => $"{Version} ({RuleFiles} rule file(s), {Iocs} IOC(s), {Hashes} hash(es))";
}

public static class SignaturePack
{
    const long MaxEntry = 50L * 1024 * 1024, MaxTotal = 200L * 1024 * 1024;
    static readonly string[] Allowed = { ".yar", ".yara", ".csv", ".txt", ".json" };

    public static string RulesDir(string scripts) => Path.Combine(scripts, "rules", "updates");
    public static string IocsDir(string scripts) => Path.Combine(scripts, "iocs", "updates");
    static string StateFile(string scripts) => Path.Combine(IocsDir(scripts), "signatures.json");

    // Threat-intel feeds (EFD_Feeds.ps1) write merged lists to iocs\feeds; they already contain the signature-pack
    // entries, so they win while they are at least as new as the signature pack.
    public static string FeedsDir(string scripts) => Path.Combine(scripts, "iocs", "feeds");
    static string Pick(string scripts, string packName, string feedName)
    {
        var p = Path.Combine(IocsDir(scripts), packName);
        var f = Path.Combine(FeedsDir(scripts), feedName);
        bool hasP = File.Exists(p), hasF = File.Exists(f) && new FileInfo(f).Length > 0;
        if (hasF && (!hasP || File.GetLastWriteTimeUtc(f) >= File.GetLastWriteTimeUtc(p))) return f;
        return hasP ? p : null;
    }
    public static string IocFile(string scripts) => Pick(scripts, "darkweb_iocs.csv", "combined_iocs.csv");
    public static string HashFile(string scripts) => Pick(scripts, "bad_hashes.txt", "combined_hashes.txt");
    public static string RelayFile(string scripts) => Pick(scripts, "tor_relays.txt", "combined_relays.txt");

    public static string Sha256(byte[] data) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data));

    /// <summary>Checks a pack without installing it. Throws InvalidDataException with a readable reason.</summary>
    public static SignatureInfo Validate(byte[] zip)
    {
        var info = new SignatureInfo { Sha256 = Sha256(zip) };
        Read(zip, (name, data) =>
        {
            if (name == "manifest.json")
            {
                try
                {
                    var j = JsonNode.Parse(data);
                    info.Version = j?["version"]?.ToString() ?? "";
                    info.Released = j?["released"]?.ToString() ?? "";
                    info.Notes = j?["notes"]?.ToString() ?? "";
                }
                catch (JsonException) { throw new InvalidDataException("manifest.json is not valid JSON."); }
            }
            else if (name.StartsWith("rules/")) info.RuleFiles++;
            else if (name.EndsWith(".csv")) info.Iocs += CountIocs(Encoding.UTF8.GetString(data));
            else if (name.EndsWith("bad_hashes.txt")) info.Hashes += CountHashes(Encoding.UTF8.GetString(data));
        });
        if (info.RuleFiles + info.Iocs + info.Hashes == 0) throw new InvalidDataException("The pack holds no YARA rules, IOCs or hashes.");
        if (string.IsNullOrWhiteSpace(info.Version)) info.Version = DateTime.UtcNow.ToString("yyyy.MM.dd.HHmm");
        if (info.Version.Length > 40 || info.Version.Any(c => !(char.IsLetterOrDigit(c) || c is '.' or '-' or '_')))
            throw new InvalidDataException("The version in manifest.json may only use letters, digits, '.', '-' and '_'.");
        return info;
    }

    /// <summary>Validates and installs a pack, replacing the previous one.</summary>
    public static SignatureInfo Install(byte[] zip, string scripts)
    {
        var info = Validate(zip);
        string rules = RulesDir(scripts), iocs = IocsDir(scripts);
        string stage = Path.Combine(scripts, "iocs", ".updates-new");
        if (Directory.Exists(stage)) Directory.Delete(stage, true);
        Directory.CreateDirectory(Path.Combine(stage, "rules"));
        Directory.CreateDirectory(Path.Combine(stage, "iocs"));
        var csv = new StringBuilder();
        Read(zip, (name, data) =>
        {
            if (name.StartsWith("rules/"))
                File.WriteAllBytes(Path.Combine(stage, "rules", SafeName(name[6..])), data);
            else if (name.StartsWith("iocs/") && name.EndsWith(".csv"))
            {
                // Merge every IOC list into one file with a single header.
                foreach (var line in Encoding.UTF8.GetString(data).Replace("\r", "").Split('\n'))
                {
                    var t = line.Trim().TrimStart('﻿');
                    if (t.Length == 0) continue;
                    if (t.StartsWith("Type,", StringComparison.OrdinalIgnoreCase)) { if (csv.Length == 0) csv.AppendLine(t); continue; }
                    if (csv.Length == 0) csv.AppendLine("Type,Value,Description");
                    csv.AppendLine(t);
                }
            }
            else if (name.StartsWith("iocs/") && name.EndsWith(".txt"))
                File.WriteAllBytes(Path.Combine(stage, "iocs", SafeName(name[5..])), data);
        });
        if (csv.Length > 0) File.WriteAllText(Path.Combine(stage, "iocs", "darkweb_iocs.csv"), csv.ToString(), new UTF8Encoding(false));
        info.InstalledUtc = DateTime.UtcNow.ToString("o");
        File.WriteAllText(Path.Combine(stage, "iocs", "signatures.json"), JsonSerializer.Serialize(info, new JsonSerializerOptions { WriteIndented = true }));

        // Swap in the new content.
        if (Directory.Exists(rules)) Directory.Delete(rules, true);
        if (Directory.Exists(iocs)) Directory.Delete(iocs, true);
        Directory.CreateDirectory(Path.GetDirectoryName(rules)!);
        Directory.Move(Path.Combine(stage, "rules"), rules);
        Directory.Move(Path.Combine(stage, "iocs"), iocs);
        Directory.Delete(stage, true);
        return info;
    }

    public static SignatureInfo Installed(string scripts)
    {
        try { return File.Exists(StateFile(scripts)) ? JsonSerializer.Deserialize<SignatureInfo>(File.ReadAllText(StateFile(scripts))) : null; }
        catch { return null; }
    }

    static string SafeName(string name)
    {
        var n = Path.GetFileName(name);
        foreach (var c in Path.GetInvalidFileNameChars()) n = n.Replace(c, '_');
        return n;
    }

    static void Read(byte[] zip, Action<string, byte[]> onEntry)
    {
        ZipArchive arc;
        try { arc = new ZipArchive(new MemoryStream(zip), ZipArchiveMode.Read); }
        catch (InvalidDataException) { throw new InvalidDataException("Not a valid .zip signature pack."); }
        using (arc)
        {
            if (arc.Entries.Count > 2000) throw new InvalidDataException("Too many files in the pack.");
            long total = 0;
            foreach (var e in arc.Entries)
            {
                if (e.FullName.EndsWith("/")) continue; // folder entry
                string name = e.FullName.Replace('\\', '/').TrimStart('/');
                // Allow one wrapping folder (packs zipped from a parent folder).
                if (!name.StartsWith("rules/") && !name.StartsWith("iocs/") && name != "manifest.json")
                {
                    int slash = name.IndexOf('/');
                    if (slash > 0) name = name[(slash + 1)..];
                }
                name = name.ToLowerInvariant();
                if (name.Contains("..") || Path.IsPathRooted(name)) throw new InvalidDataException("Unsafe path in pack: " + e.FullName);
                string ext = Path.GetExtension(name).ToLowerInvariant();
                bool ok = name == "manifest.json" ||
                          (name.StartsWith("rules/") && (ext is ".yar" or ".yara") && name.Count(c => c == '/') == 1) ||
                          (name.StartsWith("iocs/") && (ext is ".csv" or ".txt") && name.Count(c => c == '/') == 1);
                if (!ok) { if (Allowed.Contains(ext) || ext == ".md") continue; throw new InvalidDataException("Unexpected file in pack: " + e.FullName); }
                if (e.Length > MaxEntry || (total += e.Length) > MaxTotal) throw new InvalidDataException("The pack is too large.");
                using var s = e.Open();
                var ms = new MemoryStream();
                s.CopyTo(ms);
                onEntry(name, ms.ToArray());
            }
        }
    }

    static int CountIocs(string csv) => csv.Replace("\r", "").Split('\n')
        .Count(l => l.Trim().Length > 0 && !l.TrimStart('﻿').StartsWith("Type,", StringComparison.OrdinalIgnoreCase) && !l.TrimStart().StartsWith("#"));

    static int CountHashes(string text) => System.Text.RegularExpressions.Regex.Matches(text, @"\b[A-Fa-f0-9]{64}\b").Count;

    /// <summary>Compares dotted versions ("3.5.0", "v3.5.0"); returns true when candidate is newer.</summary>
    public static bool IsNewer(string candidate, string current)
    {
        static Version P(string s)
        {
            s = new string((s ?? "").TrimStart('v', 'V').TakeWhile(c => char.IsDigit(c) || c == '.').ToArray()).Trim('.');
            if (!s.Contains('.')) s += ".0";
            return Version.TryParse(s, out var v) ? v : new Version(0, 0);
        }
        return P(candidate) > P(current);
    }
}

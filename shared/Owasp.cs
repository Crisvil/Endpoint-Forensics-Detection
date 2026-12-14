namespace EFD.Shared;

/// <summary>
/// OWASP Top 10:2025 (https://top10.owasp.org/2025/) mapping for EFD findings, next to the MITRE ATT&amp;CK mapping in
/// Remediation.cs. OWASP lists weakness categories, not attacks, so each finding is tagged with the weakness it shows
/// or the weakness that let it happen:
///   compromise signs (malware, ransomware, botnet/C2, miners, tampering) -> A08 Software or Data Integrity Failures,
///   policy and design gaps (anonymizers, unsanctioned AI tools, VPN, wallets) -> A06 Insecure Design,
///   hardening gaps -> A02, missing patches and untrusted software -> A03, and so on.
/// The same rules are used by the Dashboard, the Agent's reports, the Admin Console and the PDF/Excel exports.
/// </summary>
public static class Owasp
{
    public sealed record Category(string Id, string Code, string Name, string Summary, string Endpoint);

    public const string Edition = "OWASP Top 10:2025";

    public static readonly Category[] All =
    {
        new("A01", "A01:2025", "Broken Access Control",
            "Users or programs can act outside their intended permissions.",
            "Open or writable shares, weak service and folder permissions, unquoted service paths, UAC off, extra local admins."),
        new("A02", "A02:2025", "Security Misconfiguration",
            "Insecure defaults, missing hardening, unnecessary features or exposed services.",
            "Defender or firewall off, SMBv1, RDP without NLA, LLMNR/NetBIOS, PowerShell v2, exposed listening ports."),
        new("A03", "A03:2025", "Software Supply Chain Failures",
            "Vulnerable, outdated or untrusted software and components.",
            "Missing Windows updates, outdated or end-of-support apps, unsigned or masquerading programs."),
        new("A04", "A04:2025", "Cryptographic Failures",
            "Weak or missing encryption and exposed secrets.",
            "BitLocker off, TLS 1.0/1.1 enabled, SMB signing off, exposed API keys, unprotected crypto wallets."),
        new("A05", "A05:2025", "Injection",
            "Untrusted input executed as commands or code.",
            "Encoded PowerShell, living-off-the-land binaries (mshta, rundll32, regsvr32), script hosts and macros."),
        new("A06", "A06:2025", "Insecure Design",
            "Missing or ineffective controls by design (policy gaps).",
            "Tor/I2P and darkweb use, unapproved VPNs, unsanctioned AI/LLM tools, personal crypto wallets."),
        new("A07", "A07:2025", "Authentication Failures",
            "Weak authentication and credential theft.",
            "Credential dumping (LSASS), logon-failure bursts, guest or blank-password accounts, WDigest, no LSA protection."),
        new("A08", "A08:2025", "Software or Data Integrity Failures",
            "Code or data changed or run without integrity checks.",
            "Malware, ransomware, botnet/C2 beaconing, crypto miners, YARA and hash hits, persistence, hosts-file tampering."),
        new("A09", "A09:2025", "Security Logging & Alerting Failures",
            "Attacks are not logged, monitored or alerted on.",
            "Audit policy off, security log cleared, PowerShell logging off, small event logs."),
        new("A10", "A10:2025", "Mishandling of Exceptional Conditions",
            "Errors and abnormal conditions are not handled safely.",
            "Crash bursts, failed or skipped scans, locked evidence, an agent that stopped reporting."),
    };

    public static Category Get(string id) => All.FirstOrDefault(c => c.Id == id || c.Code == id);

    public static string Url(string id) => Get(id) is Category c
        ? $"https://top10.owasp.org/2025/{c.Id}_2025-{c.Name.Replace(" & ", "_and_").Replace(" ", "_")}/" : "";

    /// <summary>"A02:2025 Security Misconfiguration", or "" when the finding does not map (Info/coverage notes).</summary>
    public static string Label(string category, string indicator)
    {
        string id = Map(category, indicator);
        return id.Length == 0 ? "" : Get(id) is Category c ? c.Code + " " + c.Name : "";
    }

    /// <summary>Best-fit OWASP Top 10:2025 id ("A01".."A10") for a finding, or "".</summary>
    public static string Map(string category, string indicator)
    {
        string cat = (category ?? "").Trim().ToLowerInvariant();
        string c = (cat + " " + (indicator ?? "")).ToLowerInvariant();
        if (cat is "coverage" or "info" || c.Trim().Length == 0) return "";
        // Category names written by EFD's own scripts first (exact), then keywords in order; the first match wins.
        switch (cat)
        {
            case "outdatedapp": case "patch": case "missingpatch": return "A03";
            case "c2beacon": case "botnet": case "cryptominer": case "ransomware": case "yara": case "ioc": case "persistence": case "malware": return "A08";
            case "credentialtheft": return "A07";
            case "aiuse": case "cryptowallet": case "anonymizer": return "A06";
            case "secretexposure": return "A04";
            case "exposedservice": case "hardening": return Keyword(c) ?? "A02";
            case "logging": return "A09";
            case "accesscontrol": return "A01";
            case "authentication": return "A07";
        }
        return Keyword(c) ?? cat switch
        {
            "browser" or "browsermention" or "dns" or "process" when c.Contains("onion") || c.Contains("tor") => "A06",
            "network" or "dns" => "A08",
            "browser" or "browsermention" or "browserknown" => "A06",
            "process" or "execution" => "A05",
            _ => "",
        };
    }

    static string Keyword(string c)
    {
        foreach (var (words, id) in Rules)
            if (words.Any(c.Contains)) return id;
        return null;
    }

    // Order matters: specific phrases before broad words ("powershell v2" is a misconfiguration, "powershell -enc" an injection).
    static readonly (string[] words, string id)[] Rules =
    {
        (new[] { "audit policy", "log was cleared", "log cleared", "event log cleared", "logging is off", "logging off", "script block logging", "module logging", "log size", "sysmon not" }, "A09"),
        (new[] { "api key", "secret", "token exposed", "private key", "bitlocker", "tls 1.0", "tls 1.1", "ssl 3", "ssl 2", "smb signing", "wallet", "unencrypted" }, "A04"),
        (new[] { "lsass", "mimikatz", "credential", "password", "logon failure", "failed logon", "brute", "guest account", "wdigest", "lsa protection", "ntlmv1", "lm hash" }, "A07"),
        (new[] { "unsigned driver", "vulnerable driver", "byovd", "ransom", "canary", "decoy", "shadow cop", "recovery sabotage", "yara", "known-bad", "ioc sha256", "malware", "virustotal",
                 "miner", "stratum", "mining pool", "beacon", "botnet", "command-and-control", " c2", "dga", "tamper", "hosts file", "hosts entry", "run key", "runonce", "scheduled task",
                 "wmi subscription", "wmi consumer", "new service", "startup folder", "ifeo" }, "A08"),
        (new[] { "powershell v2", "powershell 2.0", "defender disabled", "real-time protection off", "realtime protection off", "firewall", "smbv1", "smb1", "rdp", "nla", "llmnr", "netbios",
                 "autorun", "autoplay", "exclusion", "listening on all", "exposed service", "open port", "secure boot", "remote registry", "winrm", "misconfig" }, "A02"),
        (new[] { "outdated", "end of support", "missing update", "missing patch", "pending update", "cumulative update", "cve-", "unsigned", "masquerad", "no longer supported" }, "A03"),
        (new[] { "encodedcommand", "-enc ", "mshta", "rundll32", "regsvr32", "wscript", "cscript", "lolbin", "macro", "command line" }, "A05"),
        (new[] { "share", "permission", "unquoted", "writable", "everyone", "local admin", "administrators group", "uac" }, "A01"),
        (new[] { "onion", "tor2web", "tor ", "tor:", "tor.exe", "i2p", "anonymiz", "darkweb", "vpn", "proxy", "ai tool", "ai app", "llm", "chatgpt", "copilot", "unsanctioned" }, "A06"),
        (new[] { "crash", "not scanned", "skipped", "locked", "timed out", "timeout", "failed", "error", "exception" }, "A10"),
    };
}

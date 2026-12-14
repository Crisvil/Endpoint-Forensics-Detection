using System.Text.RegularExpressions;

namespace EFD.Shared;

/// <summary>
/// Detection content for the round 11 categories, shared by the EFD Agent (real time) and documented for EFD_Threats.ps1
/// (which carries the same lists for scans):
///   C2Beacon      botnet / command-and-control beaconing (regular connections, DGA-looking names, known C2 ports)
///   CryptoMiner   cryptocurrency miners (programs, pool addresses, stratum command lines, mining ports)
///   CryptoWallet  cryptocurrency wallets (desktop wallets, wallet files, wallet browser extensions); informational
///   AIUse         AI / LLM tools that are not on the organization's sanctioned list (apps, local model runners, websites)
/// Everything here is matched locally against names, addresses and paths; nothing is sent anywhere.
/// </summary>
public static class ThreatCatalog
{
    // ------------------------------------------------------------------ AI / LLM tools
    public sealed record AiTool(string Name, string Kind, string[] Programs, string[] Domains);

    public static readonly AiTool[] AiTools =
    {
        new("ChatGPT (OpenAI)", "AI chat service", new[] { "chatgpt.exe" }, new[] { "chatgpt.com", "chat.openai.com", "api.openai.com", "openai.com", "oaiusercontent.com" }),
        new("Claude (Anthropic)", "AI chat service", new[] { "claude.exe" }, new[] { "claude.ai", "api.anthropic.com", "anthropic.com" }),
        new("Microsoft Copilot", "AI chat service", new[] { "copilot.exe", "m365copilot.exe" }, new[] { "copilot.microsoft.com", "copilot.cloud.microsoft", "sydney.bing.com" }),
        new("Google Gemini", "AI chat service", new[] { "gemini.exe" }, new[] { "gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com", "bard.google.com" }),
        new("Perplexity", "AI search service", new[] { "perplexity.exe", "comet.exe" }, new[] { "perplexity.ai", "api.perplexity.ai" }),
        new("DeepSeek", "AI chat service", new[] { "deepseek.exe" }, new[] { "deepseek.com", "chat.deepseek.com", "api.deepseek.com" }),
        new("Mistral Le Chat", "AI chat service", Array.Empty<string>(), new[] { "chat.mistral.ai", "api.mistral.ai", "console.mistral.ai" }),
        new("Grok (xAI)", "AI chat service", new[] { "grok.exe" }, new[] { "grok.com", "api.x.ai", "x.ai" }),
        new("Meta AI", "AI chat service", Array.Empty<string>(), new[] { "meta.ai" }),
        new("Poe", "AI chat service", new[] { "poe.exe" }, new[] { "poe.com" }),
        new("Character.AI", "AI chat service", Array.Empty<string>(), new[] { "character.ai", "beta.character.ai" }),
        new("Hugging Face", "AI model hub", Array.Empty<string>(), new[] { "huggingface.co", "hf.co", "cdn-lfs.huggingface.co" }),
        new("Ollama", "local model runner", new[] { "ollama.exe", "ollama app.exe", "ollama_llama_server.exe" }, new[] { "ollama.com", "registry.ollama.ai" }),
        new("LM Studio", "local model runner", new[] { "lm studio.exe", "lmstudio.exe", "lms.exe" }, new[] { "lmstudio.ai" }),
        new("GPT4All", "local model runner", new[] { "gpt4all.exe" }, new[] { "gpt4all.io" }),
        new("Jan", "local model runner", new[] { "jan.exe" }, new[] { "jan.ai" }),
        new("llama.cpp / KoboldCpp", "local model runner", new[] { "llama-server.exe", "llama-cli.exe", "koboldcpp.exe", "llamafile.exe" }, Array.Empty<string>()),
        new("AnythingLLM", "local model runner", new[] { "anythingllm.exe" }, new[] { "anythingllm.com" }),
        new("Msty", "local model runner", new[] { "msty.exe" }, new[] { "msty.app" }),
        new("Cursor", "AI code editor", new[] { "cursor.exe" }, new[] { "cursor.com", "cursor.sh", "api2.cursor.sh" }),
        new("Windsurf / Codeium", "AI code editor", new[] { "windsurf.exe" }, new[] { "windsurf.com", "codeium.com", "server.codeium.com" }),
        new("GitHub Copilot", "AI code assistant", Array.Empty<string>(), new[] { "api.githubcopilot.com", "copilot-proxy.githubusercontent.com" }),
    };

    /// <summary>File extensions of downloaded AI model weights (large files on an endpoint = a local LLM).</summary>
    public static readonly string[] ModelFileExt = { ".gguf", ".ggml", ".safetensors", ".llamafile" };

    public static AiTool AiByProgram(string fileName) =>
        string.IsNullOrEmpty(fileName) ? null : AiTools.FirstOrDefault(t => t.Programs.Any(p => p.Equals(fileName, StringComparison.OrdinalIgnoreCase)));

    public static AiTool AiByDomain(string domain)
    {
        if (string.IsNullOrEmpty(domain)) return null;
        string d = domain.Trim().TrimEnd('.').ToLowerInvariant();
        return AiTools.FirstOrDefault(t => t.Domains.Any(x => d == x || d.EndsWith("." + x)));
    }

    /// <summary>True when the tool is on the sanctioned list (names or domains, one per line, case-insensitive, partial names allowed).</summary>
    public static bool Sanctioned(AiTool t, IEnumerable<string> sanctioned) =>
        t != null && sanctioned != null && sanctioned.Select(s => s.Trim()).Where(s => s.Length > 1).Any(s =>
            t.Name.Contains(s, StringComparison.OrdinalIgnoreCase) || t.Domains.Any(d => d.Equals(s, StringComparison.OrdinalIgnoreCase)) ||
            t.Programs.Any(p => p.Equals(s, StringComparison.OrdinalIgnoreCase)));

    // ------------------------------------------------------------------ crypto miners and wallets
    public static readonly string[] MinerPrograms =
    {
        "xmrig.exe", "xmrig-notls.exe", "xmr-stak.exe", "xmr-stak-rx.exe", "nbminer.exe", "t-rex.exe", "trex.exe", "phoenixminer.exe", "lolminer.exe", "gminer.exe",
        "teamredminer.exe", "nanominer.exe", "srbminer-multi.exe", "cpuminer.exe", "cpuminer-opt.exe", "cgminer.exe", "bfgminer.exe", "ethminer.exe", "ethdcrminer64.exe",
        "nicehashquickminer.exe", "excavator.exe", "minergate.exe", "rigel.exe", "bzminer.exe", "onezerominer.exe", "wildrig.exe", "kawpowminer.exe",
    };
    public static readonly string[] PoolDomains =
    {
        "supportxmr.com", "nanopool.org", "2miners.com", "f2pool.com", "ethermine.org", "hashvault.pro", "moneroocean.stream", "c3pool.com", "herominers.com",
        "nicehash.com", "unmineable.com", "viabtc.com", "antpool.com", "poolin.com", "braiins.com", "slushpool.com", "kryptex.network", "woolypooly.com",
        "minergate.com", "xmrpool.eu", "monerohash.com", "minexmr.com", "zpool.ca", "zergpool.com", "miningpoolhub.com", "p2pool.io", "gulf.moneroocean.stream",
    };
    public static readonly int[] MiningPorts = { 3333, 4444, 5555, 7777, 9999, 13333, 14433, 14444, 3357, 45560, 45700, 10128, 10343, 20535 };
    public static readonly Regex MinerCmd = new(@"stratum\+(tcp|ssl|tls)://|--donate-level|--coin[ =]|--algo[ =](rx|randomx|cn|cryptonight|kawpow|ethash|etchash|autolykos)|cryptonight|randomx|\bxmrig\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static bool IsMinerProgram(string fileName) => !string.IsNullOrEmpty(fileName) && MinerPrograms.Contains(fileName, StringComparer.OrdinalIgnoreCase);
    public static string PoolOf(string domain)
    {
        if (string.IsNullOrEmpty(domain)) return null;
        string d = domain.Trim().TrimEnd('.').ToLowerInvariant();
        return PoolDomains.FirstOrDefault(p => d == p || d.EndsWith("." + p));
    }

    public sealed record Wallet(string Name, string Where);
    /// <summary>Desktop wallet data folders (relative to %APPDATA% / %LOCALAPPDATA% / Documents), used by EFD_Threats.ps1 and the docs.</summary>
    public static readonly Wallet[] Wallets =
    {
        new("Exodus", @"%APPDATA%\Exodus\exodus.wallet"), new("Electrum", @"%APPDATA%\Electrum\wallets"), new("Atomic Wallet", @"%APPDATA%\atomic"),
        new("Bitcoin Core", @"%APPDATA%\Bitcoin\wallets"), new("Ethereum keystore", @"%APPDATA%\Ethereum\keystore"), new("Monero GUI", @"%USERPROFILE%\Documents\Monero\wallets"),
        new("Ledger Live", @"%APPDATA%\Ledger Live"), new("Trezor Suite", @"%APPDATA%\@trezor\suite-desktop"), new("Wasabi Wallet", @"%APPDATA%\WalletWasabi"),
        new("Guarda", @"%APPDATA%\Guarda"), new("Coinomi", @"%LOCALAPPDATA%\Coinomi"), new("Jaxx Liberty", @"%APPDATA%\com.liberty.jaxx"), new("Armory", @"%APPDATA%\Armory"),
    };
    /// <summary>Chromium browser extension ids of popular wallets.</summary>
    public static readonly Dictionary<string, string> WalletExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ["nkbihfbeogaeaoehlefnkodbefgpgknn"] = "MetaMask", ["ejbalbakoplchlghecdalmeeeajnimhm"] = "MetaMask (Edge)", ["bfnaelmomeimhlpmgjnjophhpkkoljpa"] = "Phantom",
        ["hnfanknocfeofbddgcijnmhnfnkdnaad"] = "Coinbase Wallet", ["fhbohimaelbohpjbbldcngcnapndodjp"] = "Binance Wallet", ["ibnejdfjmmkpcnlpebklmnkoeoihofec"] = "TronLink",
        ["egjidjbpglichdcondbcbdnbeeppgdph"] = "Trust Wallet", ["acmacodkjbdgmoleebolmdjonilkdbch"] = "Rabby", ["mcohilncbfahbmgdjkbpemcciiolgcge"] = "OKX Wallet",
    };

    // ------------------------------------------------------------------ botnet / C2
    /// <summary>Ports commonly used by remote-access trojans and C2 frameworks (a hint, never a verdict on its own).</summary>
    public static readonly int[] C2Ports = { 1604, 2222, 4443, 4782, 5552, 6666, 6667, 6697, 7443, 8081, 8443, 9001, 9030, 31337, 50050, 1177, 1337, 3460, 5050, 7000 };

    // Busy, well-known programs whose regular check-ins are normal (updates, sync, chat). Their beacons are not reported.
    static readonly HashSet<string> BeaconQuiet = new(StringComparer.OrdinalIgnoreCase)
    {
        "msedge", "chrome", "firefox", "brave", "opera", "iexplore", "msedgewebview2", "teams", "ms-teams", "onedrive", "outlook", "olk", "slack", "zoom", "discord", "spotify",
        "dropbox", "googledrivefs", "steam", "steamwebhelper", "msmpeng", "mpdefendercoreservice", "nissrv", "svchost", "system", "searchapp", "searchhost", "explorer",
        "backgroundtaskhost", "wmiprvse", "officeclicktorun", "microsoft.sharepoint", "efd_agent", "efd dashboard", "efd_tray", "smartscreen", "msedgeupdate", "googleupdate",
        "lsass", "wudfhost", "runtimebroker", "phoneexperiencehost", "widgets", "whatsapp", "telegram", "signal", "code", "devenv", "git-remote-https", "ssh",
    };
    public static bool QuietProcess(string processName) => !string.IsNullOrEmpty(processName) && BeaconQuiet.Contains(processName.Replace(".exe", "", StringComparison.OrdinalIgnoreCase));

    static readonly string[] CdnSuffix =
    {
        "amazonaws.com", "cloudfront.net", "akamai.net", "akamaiedge.net", "akamaihd.net", "azureedge.net", "azurefd.net", "windows.net", "msedge.net", "trafficmanager.net",
        "googleusercontent.com", "gvt1.com", "gvt2.com", "1e100.net", "office.net", "office.com", "microsoft.com", "live.com", "fastly.net", "cloudflare.net", "edgekey.net",
        "edgesuite.net", "llnwd.net", "apple.com", "icloud.com", "googlevideo.com", "doubleclick.net", "msftncsi.com", "digicert.com", "sentry.io",
    };

    /// <summary>
    /// 0..1 score that a domain was made by a domain generation algorithm (random-looking second-level label).
    /// Uses the label's character entropy, length, digit mix and vowel/consonant runs. 0.7 and above is reported.
    /// </summary>
    public static double DgaScore(string domain)
    {
        if (string.IsNullOrWhiteSpace(domain)) return 0;
        string d = domain.Trim().TrimEnd('.').ToLowerInvariant();
        if (CdnSuffix.Any(s => d == s || d.EndsWith("." + s)) || d.EndsWith(".onion") || d.EndsWith(".local") || d.EndsWith(".arpa")) return 0;
        var parts = d.Split('.');
        if (parts.Length < 2) return 0;
        // second-level label (handles co.uk-style suffixes roughly)
        string label = parts.Length >= 3 && parts[^2].Length <= 3 && parts[^1].Length == 2 ? parts[^3] : parts[^2];
        if (label.Length < 10 || label.StartsWith("xn--")) return 0;
        var counts = label.GroupBy(c => c).Select(g => (double)g.Count() / label.Length);
        double entropy = -counts.Sum(p => p * Math.Log2(p));
        double digits = label.Count(char.IsDigit) / (double)label.Length;
        int maxCons = Regex.Matches(label, "[bcdfghjklmnpqrstvwxz]+").Select(m => m.Length).DefaultIfEmpty(0).Max();
        double vowels = label.Count(c => "aeiou".Contains(c)) / (double)label.Length;
        double s = 0;
        s += Math.Clamp((entropy - 3.0) / 1.2, 0, 1) * 0.45;           // random letters: entropy ~3.8-4.3 for 12+ chars
        s += Math.Clamp((label.Length - 10) / 14.0, 0, 1) * 0.15;
        s += (digits is > 0.15 and < 0.7 ? 0.15 : 0);
        s += Math.Clamp((maxCons - 3) / 4.0, 0, 1) * 0.15;
        s += vowels < 0.22 ? 0.1 : 0;
        return Math.Round(Math.Clamp(s, 0, 1), 2);
    }

    /// <summary>
    /// Beaconing: the same program opening new connections to the same address at a regular interval. Keeps the
    /// last 12 connection start times per (program, address) and reports when at least 6 starts are 10 s to 1 h apart
    /// with a coefficient of variation of 0.2 or less (malware check-ins are regular; people are not).
    /// </summary>
    public sealed class BeaconTracker
    {
        readonly Dictionary<string, List<DateTime>> _starts = new();
        readonly object _lock = new();

        public (bool beacon, int count, double meanSeconds, double jitter) Observe(string key, DateTime when)
        {
            lock (_lock)
            {
                if (!_starts.TryGetValue(key, out var list)) { if (_starts.Count > 20000) _starts.Clear(); _starts[key] = list = new List<DateTime>(); }
                list.Add(when);
                if (list.Count > 12) list.RemoveAt(0);
                return Evaluate(list);
            }
        }

        public static (bool beacon, int count, double meanSeconds, double jitter) Evaluate(IReadOnlyList<DateTime> starts)
        {
            if (starts.Count < 6) return (false, starts.Count, 0, 1);
            var gaps = new List<double>();
            for (int i = 1; i < starts.Count; i++) gaps.Add((starts[i] - starts[i - 1]).TotalSeconds);
            double mean = gaps.Average();
            if (mean < 10 || mean > 3600) return (false, starts.Count, mean, 1);
            double sd = Math.Sqrt(gaps.Sum(g => (g - mean) * (g - mean)) / gaps.Count);
            double cv = sd / mean;
            return (cv <= 0.2, starts.Count, Math.Round(mean, 1), Math.Round(cv, 2));
        }
    }
}

using System.Net.Http.Json;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Anthropic;
using Anthropic.Models.Beta.Messages;

namespace EFD.Server;

/// <summary>
/// AI analyst for the EFD Admin Console: turns an endpoint's assessment and findings into a short plain-English
/// summary. Default is a local model (Ollama or LM Studio) so nothing leaves the network; the Claude API is opt-in
/// and only ever receives redacted text (host names, user names, IPs, e-mails and user paths replaced).
/// It only summarizes and prioritizes fixes: it never runs anything on the endpoint and never attempts exploitation.
/// </summary>
public static class AiAnalyst
{
    public const string ClaudeModel = "claude-opus-5-5";
    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(180) };

    public const string Instructions =
        "You are a defensive security analyst for EFD (Endpoint Forensics & Detection). You receive the results of a " +
        "local, read-only vulnerability assessment and threat scan of Windows endpoints, mapped to OWASP Top 10:2025 and " +
        "MITRE ATT&CK. Write a short report for an IT administrator: 1) overall risk in one or two sentences, 2) the top 5 " +
        "fixes in priority order with the exact Windows setting or command, 3) anything that looks like an active compromise " +
        "(ransomware, C2 beaconing, miners) that needs incident response now. Be concise, factual and defensive only: never " +
        "suggest exploiting, attacking or testing other systems. Placeholders such as HOST-1, USER-1 and IP-1 are redactions.";

    /// <summary>Replace identifying details with stable placeholders (HOST-1, USER-1, IP-1, EMAIL-1).</summary>
    public static string Redact(string text, IEnumerable<string> hostNames)
    {
        if (string.IsNullOrEmpty(text)) return text ?? "";
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string Token(string kind, string value)
        {
            if (!map.TryGetValue(value, out var t)) { t = $"{kind}-{map.Count(kv => kv.Value.StartsWith(kind + "-")) + 1}"; map[value] = t; }
            return t;
        }
        foreach (var h in hostNames.Where(h => !string.IsNullOrWhiteSpace(h) && h.Length > 1).Distinct(StringComparer.OrdinalIgnoreCase).OrderByDescending(h => h.Length))
            text = Regex.Replace(text, Regex.Escape(h), m => Token("HOST", m.Value), RegexOptions.IgnoreCase);
        text = Regex.Replace(text, @"(?i)([a-z]:\\users\\|/home/|/Users/)([^\\/\s""',;|]+)", m => m.Groups[1].Value + Token("USER", m.Groups[2].Value));
        text = Regex.Replace(text, @"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", m => Token("EMAIL", m.Value));
        text = Regex.Replace(text, @"\b(?:\d{1,3}\.){3}\d{1,3}\b", m => m.Value is "0.0.0.0" or "127.0.0.1" ? m.Value : Token("IP", m.Value));
        text = Regex.Replace(text, @"\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b", m => Token("IP", m.Value));
        return text;
    }

    public record Result(bool Ok, string Text, string Provider, string Model, string Error);

    /// <summary>provider: "none" | "ollama" | "openai-compatible" (LM Studio, llama.cpp server) | "claude".</summary>
    public static async Task<Result> SummarizeAsync(string provider, string endpoint, string model, string apiKey, string input, CancellationToken ct)
    {
        try
        {
            switch ((provider ?? "none").ToLowerInvariant())
            {
                case "ollama":
                {
                    string url = (string.IsNullOrWhiteSpace(endpoint) ? "http://127.0.0.1:11434" : endpoint.TrimEnd('/')) + "/api/chat";
                    string m = string.IsNullOrWhiteSpace(model) ? "llama3.1" : model;
                    var body = new JsonObject
                    {
                        ["model"] = m, ["stream"] = false,
                        ["messages"] = new JsonArray(new JsonObject { ["role"] = "system", ["content"] = Instructions }, new JsonObject { ["role"] = "user", ["content"] = input }),
                    };
                    using var r = await Http.PostAsJsonAsync(url, body, ct);
                    var j = JsonNode.Parse(await r.Content.ReadAsStringAsync(ct));
                    if (!r.IsSuccessStatusCode) return new(false, "", "ollama", m, $"Ollama returned {(int)r.StatusCode}: {j?["error"]}");
                    return new(true, j?["message"]?["content"]?.ToString() ?? "", "ollama", m, null);
                }
                case "openai-compatible":
                {
                    string url = (string.IsNullOrWhiteSpace(endpoint) ? "http://127.0.0.1:1234" : endpoint.TrimEnd('/'));
                    if (!url.EndsWith("/chat/completions")) url += url.EndsWith("/v1") ? "/chat/completions" : "/v1/chat/completions";
                    string m = string.IsNullOrWhiteSpace(model) ? "local-model" : model;
                    var body = new JsonObject
                    {
                        ["model"] = m, ["temperature"] = 0.2,
                        ["messages"] = new JsonArray(new JsonObject { ["role"] = "system", ["content"] = Instructions }, new JsonObject { ["role"] = "user", ["content"] = input }),
                    };
                    using var req = new HttpRequestMessage(HttpMethod.Post, url) { Content = JsonContent.Create(body) };
                    if (!string.IsNullOrWhiteSpace(apiKey)) req.Headers.TryAddWithoutValidation("Authorization", "Bearer " + apiKey);
                    using var r = await Http.SendAsync(req, ct);
                    var j = JsonNode.Parse(await r.Content.ReadAsStringAsync(ct));
                    if (!r.IsSuccessStatusCode) return new(false, "", "openai-compatible", m, $"The local model server returned {(int)r.StatusCode}.");
                    return new(true, j?["choices"]?[0]?["message"]?["content"]?.ToString() ?? "", "openai-compatible", m, null);
                }
                case "claude":
                {
                    if (string.IsNullOrWhiteSpace(apiKey)) return new(false, "", "claude", ClaudeModel, "No Claude API key is saved. Add one in Settings > AI analyst.");
                    string m = string.IsNullOrWhiteSpace(model) ? ClaudeModel : model;
                    AnthropicClient client = new() { ApiKey = apiKey };
                    // Refusal fallbacks (server side): a declined request is re-served by the recommended model in the same call.
                    var response = await client.Beta.Messages.Create(new MessageCreateParams
                    {
                        Model = m,
                        MaxTokens = 4000,
                        Betas = ["server-side-fallback-2026-07-01"],
                        Fallbacks = new Default(),
                        System = Instructions,
                        Messages = [new BetaUserMessageParam { Content = input }],
                    }, ct);
                    if (response.StopReason == "refusal")
                        return new(false, "", "claude", m, "Claude declined to summarize this input. The built-in summary is shown instead.");
                    string text = string.Join("\n", response.Content.Select(b => b.Value).OfType<BetaTextBlock>().Select(t => t.Text));
                    return new(true, text, "claude", m, null);
                }
                default:
                    return new(false, "", "none", "", "No AI provider is configured. The built-in summary is shown.");
            }
        }
        catch (OperationCanceledException) { return new(false, "", provider, model, "The AI provider did not answer in time."); }
        catch (Exception e) { return new(false, "", provider, model, "The AI provider could not be reached: " + e.Message); }
    }

    /// <summary>Offline summary that needs no model: score, top risks by severity and OWASP category, and the fixes.</summary>
    public static string BuiltIn(string scope, IList<Dictionary<string, object>> findings, string scoreLine)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"EFD built-in analyst - {scope}");
        if (!string.IsNullOrEmpty(scoreLine)) sb.AppendLine(scoreLine);
        string[] ranks = { "Critical", "High", "Medium", "Low" };
        var counts = ranks.Select(r => $"{r} {findings.Count(f => (f.GetValueOrDefault("severity") as string) == r)}");
        sb.AppendLine("Findings: " + string.Join(", ", counts));
        var active = findings.Where(f => (f.GetValueOrDefault("category") as string ?? "").ToLowerInvariant() is "ransomware" or "c2beacon" or "cryptominer" or "yara").ToList();
        if (active.Count > 0)
        {
            sb.AppendLine().AppendLine("Possible active compromise - start incident response:");
            foreach (var f in active.Take(5)) sb.AppendLine($"  ! [{f["severity"]}] {f["indicator"]}");
        }
        var byOwasp = findings.Where(f => (f.GetValueOrDefault("owasp") as string ?? "").Length > 0)
            .GroupBy(f => (string)f["owasp"]).OrderByDescending(g => g.Count(f => (f["severity"] as string) is "Critical" or "High")).ThenByDescending(g => g.Count()).Take(4);
        sb.AppendLine().AppendLine("Most affected OWASP Top 10:2025 categories:");
        foreach (var g in byOwasp) sb.AppendLine($"  {EFD.Shared.Owasp.Get(g.Key)?.Code} {EFD.Shared.Owasp.Get(g.Key)?.Name}: {g.Count()}");
        sb.AppendLine().AppendLine("Top fixes:");
        int n = 0;
        foreach (var f in findings.OrderBy(f => Array.IndexOf(ranks, f.GetValueOrDefault("severity") as string) is int i && i >= 0 ? i : 9))
        {
            string fix = (f.GetValueOrDefault("advice") as string) is { Length: > 0 } a ? a : f.GetValueOrDefault("action") as string ?? "";
            if (fix.Length == 0) continue;
            sb.AppendLine($"  {++n}. [{f["severity"]}] {f["indicator"]} -> {fix.Split('\n')[0]}");
            if (n >= 5) break;
        }
        if (n == 0) sb.AppendLine("  Nothing urgent.");
        return sb.ToString();
    }
}

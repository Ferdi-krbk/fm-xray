using System.Text.Json;
namespace FmXRay.Core;
public static class Reputation
{
    static readonly HttpClient Http = new(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(12) };
    public static async Task<bool> Bazaar(string sha, string key, CancellationToken token)
    {
        if (sha.Length != 64 || !sha.All(Uri.IsHexDigit)) throw new ArgumentException();
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://mb-api.abuse.ch/api/v1/");
        request.Headers.Add("Auth-Key", key);
        request.Content = new FormUrlEncodedContent(new Dictionary<string, string> { { "query", "get_info" }, { "hash", sha } });
        using var response = await Http.SendAsync(request, token);
        response.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(token));
        var root = doc.RootElement;
        if (root.GetProperty("query_status").GetString() == "hash_not_found") return false;
        return root.GetProperty("data").EnumerateArray().Any(row => String.Equals(row.GetProperty("sha256_hash").GetString(), sha, StringComparison.OrdinalIgnoreCase));
    }
    public static async Task<int?> Lookup(string sha, string key, CancellationToken token)
    {
        if (sha.Length != 64 || !sha.All(Uri.IsHexDigit)) throw new ArgumentException();
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://www.virustotal.com/api/v3/files/" + sha);
        request.Headers.Add("x-apikey", key);
        using var response = await Http.SendAsync(request, token);
        if (response.StatusCode == System.Net.HttpStatusCode.NotFound) return null;
        response.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(token));
        return doc.RootElement.GetProperty("data").GetProperty("attributes").GetProperty("last_analysis_stats").GetProperty("malicious").GetInt32();
    }
}

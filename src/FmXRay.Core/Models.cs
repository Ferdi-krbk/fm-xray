namespace FmXRay.Core;
public record Signature(bool Verified = false, string? Subject = null, string? Issuer = null, DateTime? From = null, DateTime? Until = null, DateTime? Timestamp = null, string? Status = null);
public record Section(string Name, int Size, double Entropy);
public record Portable(string Format, DateTimeOffset Compiled, List<Section> Sections, List<string> Imports, long Overlay);
public record Scan(string Name, long Bytes, string Sha256, Signature Signature, Portable? Pe, string[] Indicators, string[] Notes);
public record Event(string Kind, int Pid, string Detail);
public record Observation(List<Event> Events, List<string> Gaps);
public record Finding(string Code, int Points, string Evidence);
public record Verdict(int Score, string Level, List<Finding> Findings);
public static class Risk
{
    public static Verdict Evaluate(Scan scan, Observation? live = null, bool knownBad = false)
    {
        var list = new List<Finding>();
        void Match(string key, int points, string choices, int minimum = 1, bool api = false)
        {
            var src = api ? scan.Pe?.Imports.Select(x => x.Split('!').Last()) ?? [] : scan.Indicators;
            var matches = src.Where(s => choices.Split('|').Any(t => s.Contains(t, StringComparison.OrdinalIgnoreCase))).Distinct().ToArray();
            if (matches.Length >= minimum) list.Add(new(key, points, string.Join(", ", matches.Take(12))));
        }
        Match("endpoint", 30, "webhooks|telegram.org");
        Match("drop", 10, "pastebin|gofile|transfer.sh|IP URL");
        Match("secrets", 20, "Login Data|Local State|Web Data|Cookies|leveldb|ssfn|Exodus|MetaMask|Electrum|tdata");
        Match("command", 30, "powershell|-encodedcommand|vssadmin|schtasks|certutil|MpPreference");
        Match("management", 5, "wmic");
        Match("decrypt", 12, "CryptUnprotectData|BCryptDecrypt|CredEnumerate", 1, true);
        Match("inject", 30, "VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|SetThreadContext", 2, true);
        Match("spy", 20, "SetWindowsHookEx|GetAsyncKeyState|BitBlt", 2, true);
        Match("startup", 6, "RegSetValueEx|CreateService", 1, true);
        if (list.Any(f => f.Code == "secrets") && list.Any(f => f.Code == "endpoint")) list.Add(new("combination", 25, "secrets + endpoint"));
        if (knownBad) list.Add(new("reputation", 85, scan.Sha256));
        foreach (var group in (live?.Events ?? []).GroupBy(e => e.Kind))
        {
            int weight = group.Key switch { "Canary" => 100, "Persistence" => 30, "Exclusion" => 55, "Network" => 4, "Hosts" => 25, _ => 0 };
            if (weight > 0) list.Add(new(group.Key, weight, group.First().Detail));
        }
        int score = Math.Min(100, list.Sum(f => f.Points));
        return new(score, score >= 70 ? "Malicious" : score >= 25 ? "Suspicious" : "Safe", list);
    }
}

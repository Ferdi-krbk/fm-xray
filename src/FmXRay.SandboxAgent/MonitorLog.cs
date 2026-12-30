using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Win32;
using System.Collections.Concurrent;
using FmXRay.Core;
using System.Security.Cryptography;

internal sealed class MonitorLog(string? profile) : IDisposable
{
    readonly HashSet<string> gaps = [];
    readonly List<Event> events = [];
    readonly ConcurrentDictionary<int, string> tracked = new();
    readonly List<FileSystemWatcher> watchers = [];
    readonly List<string> traps = [];
    readonly string home = profile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    readonly Dictionary<string, DateTime> baseline = new(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string, DecoyOpen> opens = new(StringComparer.OrdinalIgnoreCase);
    readonly HashSet<string> hits = new(StringComparer.OrdinalIgnoreCase);
    TraceEventSession? session;
    readonly object gate = new();
    readonly CancellationTokenSource stop = new();
    public void Gap(string value) { lock (gate) gaps.Add(value); }
    void Add(string kind, int pid, string detail)
    {
        lock (gate)
        {
            if (events.Count >= 3000 && kind is not ("Canary" or "Exclusion" or "Persistence" or "Hosts")) { gaps.Add("limit"); return; }
            if (events.Count >= 3200 && kind != "Canary") return;
            if (kind == "Canary" && events.Any(e => e.Kind == kind && e.Pid == pid && e.Detail == detail)) return;
            if (events.Count < 3300) events.Add(new(kind, pid, detail[..Math.Min(350, detail.Length)]));
        }
    }
    public void Track(int pid, string command)
    {
        tracked[pid] = Path.GetFileName(command.Split(' ')[0]);
        Add("Process", pid, command);
    }
    public void Exit(int pid, int code) => Add("Exit", pid, code.ToString());
    public void Diagnostic(int pid, string error) => Add("Diagnostic", pid, error);
    public void SampleChildren()
    {
        try
        {
            foreach (var (pid, parent, name) in ProcessSample.Read())
                if (tracked.ContainsKey(parent) && !tracked.ContainsKey(pid))
                    Track(pid, name + " ← " + parent);
        }
        catch { Gap("processSample"); }
    }
    public void Plant()
    {
        string[] paths = [
            @"AppData\Local\Google\Chrome\User Data\Default\Login Data",
            @"AppData\Local\Google\Chrome\User Data\Default\Cookies",
            @"AppData\Local\Google\Chrome\User Data\Default\Web Data",
            @"AppData\Local\Google\Chrome\User Data\Local State",
            @"AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Login Data",
            @"AppData\Local\Microsoft\Edge\User Data\Default\Login Data",
            @"AppData\Roaming\discord\Local Storage\leveldb\000005.ldb",
            @"AppData\Roaming\Exodus\exodus.wallet\seed.seco",
            @"Desktop\passwords.txt"];
        foreach (var rel in paths)
        {
            try
            {
                var file = Path.Combine(home, rel);
                Directory.CreateDirectory(Path.GetDirectoryName(file)!);
                string Fake(int n) => Convert.ToHexString(RandomNumberGenerator.GetBytes(n))[..n];
                using (var w = new StreamWriter(new FileStream(file, FileMode.CreateNew, FileAccess.Write)))
                    w.Write(rel.EndsWith(".ldb") ? $"M{Fake(23)}.{Fake(6)}.{Fake(27)}" : "FMXR_DECOY_" + Fake(32));
                if (profile != null) File.SetLastAccessTimeUtc(file, DateTime.UtcNow.AddDays(-3));
                traps.Add(rel);
                Add("Trap", 0, rel);
            }
            catch { Gap("trap: " + rel); }
        }
    }
    public void WatchDecoys()
    {
        Gap("ETW");
        foreach (var rel in traps)
        {
            var path = Path.Combine(home, rel);
            baseline[rel] = File.GetLastAccessTimeUtc(path);
            if (DecoyOpen.Arm(path) is { } pending) opens[rel] = pending;
            else Gap("timestampOnly");
        }
        try
        {
            var watcher = new FileSystemWatcher(home)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.LastAccess | NotifyFilters.LastWrite | NotifyFilters.FileName
            };
            watchers.Add(watcher);
            watcher.Changed += (_, e) => CheckMetadata(e.Name);
            watcher.Deleted += (_, e) => Hit(e.Name, "removed");
            watcher.Renamed += (_, e) => Hit(e.OldName, "renamed");
            watcher.Error += (_, _) => Gap("watcher");
            watcher.EnableRaisingEvents = true;
        }
        catch { Gap("watcher"); }
    }
    void Hit(string? rel, string signal)
    {
        if (rel == null || !baseline.ContainsKey(rel)) return;
        lock (gate) if (hits.Add(rel)) Add("Canary", 0, rel + " · " + signal);
    }
    void CheckMetadata(string? rel)
    {
        if (rel == null || !baseline.TryGetValue(rel, out var original)) return;
        try
        {
            var time = File.GetLastAccessTimeUtc(Path.Combine(home, rel));
            if (time != original) Hit(rel, "access time");
        }
        catch { Gap("watcher"); }
    }
    public void CheckDecoys()
    {
        foreach (var rel in traps)
        {
            if (opens.TryGetValue(rel, out var pending) && pending.Broken)
            {
                opens.Remove(rel);
                pending.Dispose();
                Hit(rel, "open");
            }
            CheckMetadata(rel);
        }
    }
    void Access(int pid, string? path)
    {
        if (!tracked.ContainsKey(pid) || string.IsNullOrEmpty(path)) return;
        foreach (var rel in traps) if (path.EndsWith("\\" + rel, StringComparison.OrdinalIgnoreCase)) Add("Canary", pid, path);
    }
    void Remote(int pid, string protocol, object ip, int port)
    {
        if (tracked.TryGetValue(pid, out var name)) Add("Network", pid, $"{name} {protocol} {ip}:{port}");
    }
    public void Watch()
    {
        if (traps.Count > 0)
        {
            var files = traps.Select(rel => Path.Combine(home, rel)).ToArray();
            var token = stop.Token;
            _ = Task.Run(async () =>
            {
                try
                {
                    await DecoyLocks.Poll(files, pid =>
                    {
                        if (tracked.ContainsKey(pid)) Add("Canary", pid, "Restart Manager · decoy file lock");
                    }, token);
                }
                catch (OperationCanceledException) { }
                catch { Gap("Restart Manager"); }
            });
        }
        foreach (var path in new[] { home, Path.GetTempPath() }.Distinct())
        {
            if (path != home && path.StartsWith(home + "\\", StringComparison.OrdinalIgnoreCase)) continue;
            try
            {
                var w = new FileSystemWatcher(path) { IncludeSubdirectories = true, InternalBufferSize = 65536 };
                watchers.Add(w);
                FileSystemEventHandler onChange = (_, e) => Add("File", 0, e.ChangeType + " " + e.FullPath);
                w.Created += onChange; w.Changed += onChange; w.Deleted += onChange;
                w.Renamed += (_, e) => Add("File", 0, e.OldFullPath + " → " + e.FullPath);
                w.Error += (_, _) => Gap("watcher");
                w.EnableRaisingEvents = true;
            }
            catch { Gap("watcher"); }
        }
        try
        {
            session = new("FMXR-" + Guid.NewGuid().ToString("N"));
            var source = session.Source;
            var k = source.Kernel;
            k.ProcessStart += e =>
            {
                if (tracked.ContainsKey(e.ParentID)) Track(e.ProcessID, e.ImageFileName + " ← " + e.ParentID + " " + e.CommandLine);
            };
            k.ProcessStop += e => tracked.TryRemove(e.ProcessID, out _);
            k.FileIOCreate += e => Access(e.ProcessID, e.FileName);
            k.FileIORead += e => Access(e.ProcessID, e.FileName);
            k.TcpIpConnect += e => Remote(e.ProcessID, "TCP", e.daddr, e.dport);
            k.UdpIpSend += e => Remote(e.ProcessID, "UDP", e.daddr, e.dport);
            k.TcpIpConnectIPV6 += e => Remote(e.ProcessID, "TCP6", e.daddr, e.dport);
            k.UdpIpSendIPV6 += e => Remote(e.ProcessID, "UDP6", e.daddr, e.dport);
            source.Dynamic.All += e =>
            {
                if (e.ProviderName == "Microsoft-Windows-DNS-Client" && tracked.ContainsKey(e.ProcessID))
                    Add("DNS", e.ProcessID, e.EventName + " " + e.PayloadByName("QueryName"));
            };
            session.EnableKernelProvider(KernelTraceEventParser.Keywords.Process | KernelTraceEventParser.Keywords.NetworkTCPIP |
                KernelTraceEventParser.Keywords.FileIO | KernelTraceEventParser.Keywords.FileIOInit | KernelTraceEventParser.Keywords.DiskFileIO);
            try { session.EnableProvider("Microsoft-Windows-DNS-Client"); } catch { Gap("DNS"); }
            Task.Run(() => { try { source.Process(); } catch { Gap("ETW"); } });
        }
        catch { Gap("ETW"); }
    }
    public Dictionary<string, string> Snapshot()
    {
        Dictionary<string, string> result = new(StringComparer.OrdinalIgnoreCase);
        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
        {
            foreach (var sub in new[]{@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",@"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                @"SOFTWARE\Microsoft\Windows Defender\Exclusions",@"SYSTEM\CurrentControlSet\Services"})
            {
                if (hive == Registry.CurrentUser && !sub.Contains("CurrentVersion")) continue;
                try
                {
                    using var key = hive.OpenSubKey(sub);
                    if (key == null) continue;
                    void Values(RegistryKey k)
                    {
                        foreach (var name in k.GetValueNames())
                        {
                            // Only persistent configuration matters. Sandboxie mirrors transient
                            // service status (PID, checkpoint, exit code) in SBIE_* values.
                            if (sub.EndsWith(@"\Services", StringComparison.OrdinalIgnoreCase) &&
                                name.ToUpperInvariant() is not ("IMAGEPATH" or "START" or "TYPE" or "OBJECTNAME" or "FAILURECOMMAND")) continue;
                            result[k.Name + "\\" + name] = k.GetValue(name)?.ToString() ?? "";
                        }
                    }
                    Values(key);
                    foreach (var child in key.GetSubKeyNames())
                    {
                        using var k = key.OpenSubKey(child);
                        if (k != null) Values(k);
                    }
                }
                catch { Gap("registry: " + sub); }
            }
        }
        foreach (var folder in new[]{Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),Path.Combine(Environment.SystemDirectory,"Tasks")})
        {
            try
            {
                if (Directory.Exists(folder)) foreach (var file in Directory.EnumerateFiles(folder, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint }).Take(5000))
                        result[file] = File.GetLastWriteTimeUtc(file).Ticks.ToString();
            }
            catch { Gap("startup"); }
        }
        var hosts = Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts");
        try { if (File.Exists(hosts)) { using var f = File.OpenRead(hosts); result[hosts] = Convert.ToHexString(SHA256.HashData(f)); } } catch { Gap("hosts"); }
        return result;
    }
    public void Diff(Dictionary<string, string> before)
    {
        var after = Snapshot();
        foreach (var path in before.Keys.Union(after.Keys))
        {
            var a = before.GetValueOrDefault(path);
            var b = after.GetValueOrDefault(path);
            if (a != b) Add(path.Contains(@"\Exclusions\") ? "Exclusion" : path.EndsWith(@"\etc\hosts") ? "Hosts" : "Persistence", 0, path + " → " + (b ?? "[removed]"));
        }
    }
    public Observation Finish()
    {
        if (session?.EventsLost > 0) Gap("ETW loss");
        lock (gate) return new([.. events], [.. gaps]);
    }
    public void Dispose()
    {
        stop.Cancel();
        foreach (var item in opens.Values) item.Dispose();
        stop.Dispose();
        foreach (var w in watchers) w.Dispose();
        session?.Dispose();
    }
}

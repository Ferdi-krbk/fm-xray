using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Xml.Linq;
namespace FmXRay.Core;

public record Job(string Extension, string Hash, int Seconds, bool Interactive, string Box);
public interface IIsolationBackend
{
    string Name { get; }
    bool Available { get; }
    Task Run(string input, string output, Job job, CancellationToken token);
}
public static class Isolation
{
    public static IIsolationBackend? Select(params IIsolationBackend[] options) => options.FirstOrDefault(x => x.Available);
    public static IIsolationBackend? Detect() => Select(new WindowsSandboxBackend(), new SandboxiePlusBackend());
    const int MaxSidecarFiles = 500;
    const long MaxSidecarTotalBytes = 512L * 1024 * 1024;
    const long MaxSidecarFileBytes = 200L * 1024 * 1024;
    const int MaxSidecarDepth = 4;

    internal static void StageSidecars(string sourcePath, string inputDir, CancellationToken token)
    {
        var sourceFull = Path.GetFullPath(sourcePath);
        var sourceDir = Path.GetDirectoryName(sourceFull);
        if (string.IsNullOrEmpty(sourceDir) || !Directory.Exists(sourceDir)) return;
        int copied = 0;
        long totalBytes = 0;
        var reserved = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "FmXRay.SandboxAgent.exe",
            "job.json",
            "sample" + Path.GetExtension(sourceFull).ToLowerInvariant()
        };
        var queue = new Queue<(string Dir, int Depth)>();
        queue.Enqueue((sourceDir, 0));
        while (queue.Count > 0 && copied < MaxSidecarFiles && totalBytes < MaxSidecarTotalBytes)
        {
            token.ThrowIfCancellationRequested();
            var (dir, depth) = queue.Dequeue();
            IEnumerable<string> entries;
            try { entries = Directory.EnumerateFileSystemEntries(dir); }
            catch (IOException) { continue; }
            catch (UnauthorizedAccessException) { continue; }
            foreach (var entry in entries)
            {
                token.ThrowIfCancellationRequested();
                if (copied >= MaxSidecarFiles || totalBytes >= MaxSidecarTotalBytes) break;
                FileAttributes attrs;
                try { attrs = File.GetAttributes(entry); }
                catch (IOException) { continue; }
                catch (UnauthorizedAccessException) { continue; }
                if (attrs.HasFlag(FileAttributes.ReparsePoint)) continue;
                if (attrs.HasFlag(FileAttributes.Directory))
                {
                    if (depth < MaxSidecarDepth) queue.Enqueue((entry, depth + 1));
                    continue;
                }
                if (string.Equals(Path.GetFullPath(entry), sourceFull, StringComparison.OrdinalIgnoreCase)) continue;
                var rel = Path.GetRelativePath(sourceDir, entry);
                if (depth == 0 && reserved.Contains(rel)) continue;
                FileInfo info;
                try { info = new FileInfo(entry); }
                catch (IOException) { continue; }
                catch (UnauthorizedAccessException) { continue; }
                if (info.Length > MaxSidecarFileBytes || totalBytes + info.Length > MaxSidecarTotalBytes) continue;
                var dest = Path.Combine(inputDir, rel);
                try
                {
                    var destDir = Path.GetDirectoryName(dest);
                    if (!string.IsNullOrEmpty(destDir)) Directory.CreateDirectory(destDir);
                    File.Copy(entry, dest, overwrite: false);
                    copied++;
                    totalBytes += info.Length;
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    public static async Task<Observation> Observe(IIsolationBackend backend, string path, Scan scan, int seconds, bool interactive, CancellationToken token, Action<string>? stage = null, bool includeSidecars = false)
    {
        var ext = Path.GetExtension(path).ToLowerInvariant();
        if (!backend.Available || ext is not (".exe" or ".msi" or ".bat" or ".ps1")) throw new InvalidOperationException("Unsupported");
        var root = Directory.CreateTempSubdirectory("FmXRay-").FullName;
        string input = Path.Combine(root, "input"), output = Path.Combine(root, "out");
        try
        {
            Directory.CreateDirectory(input);
            Directory.CreateDirectory(output);
            var job = new Job(ext, scan.Sha256, Math.Clamp(seconds, 5, 300), interactive,
                backend is WindowsSandboxBackend ? "WSB" : "FMXR_" + Guid.NewGuid().ToString("N")[..16]);
            var target = Path.Combine(input, "sample" + ext);
            File.Copy(path, target);
            using (var f = File.OpenRead(target))
                if (Convert.ToHexString(await SHA256.HashDataAsync(f, token)) != scan.Sha256) throw new IOException("File changed");
            if (includeSidecars) StageSidecars(path, input, token);
            File.Copy(Path.Combine(AppContext.BaseDirectory, "agent", "FmXRay.SandboxAgent.exe"), Path.Combine(input, "FmXRay.SandboxAgent.exe"));
            File.WriteAllText(Path.Combine(input, "job.json"), JsonSerializer.Serialize(job));
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
            limit.CancelAfter(TimeSpan.FromSeconds(job.Seconds + 150));
            var task = backend.Run(input, output, job, limit.Token);
            string last = "";
            while (!task.IsCompleted)
            {
                var state = File.Exists(Path.Combine(output, "observing")) ? "observing" :
                    File.Exists(Path.Combine(output, "planting")) ? "planting" : "preparing";
                if (last != state) stage?.Invoke(state);
                last = state;
                await Task.WhenAny(task, Task.Delay(250));
            }
            await task;
            var file = new FileInfo(Path.Combine(output, "report.json"));
            if (file.Attributes.HasFlag(FileAttributes.ReparsePoint) || file.Length > 8_000_000) throw new InvalidDataException();
            using var stream = file.OpenRead();
            var data = JsonSerializer.Deserialize<Observation>(stream) ?? throw new InvalidDataException();
            if (data.Events is null || data.Gaps is null || data.Events.Count > 12000 || data.Events.Any(e => e?.Kind == null || e.Detail == null)) throw new InvalidDataException();
            if (backend is SandboxiePlusBackend sb) sb.AppendFiles(data);
            return data;
        }
        finally { try { Directory.Delete(root, true); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
    }
    internal static Process Start(string exe, params string[] args)
    {
        var info = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Path.GetDirectoryName(exe)! };
        foreach (var a in args) info.ArgumentList.Add(a);
        return Process.Start(info) ?? throw new IOException();
    }
    internal static async Task WaitReport(string output, CancellationToken token)
    {
        while (!File.Exists(Path.Combine(output, "report.json"))) await Task.Delay(500, token);
    }
}

public sealed class WindowsSandboxBackend : IIsolationBackend
{
    static string Exe => Path.Combine(Environment.SystemDirectory, "WindowsSandbox.exe");
    public string Name => "Windows Sandbox";
    public bool Available => File.Exists(Exe);
    public static string Manifest(string input, string output)
    {
        XElement Mount(string host, string guest, bool readOnly) => new("MappedFolder",
            new XElement("HostFolder", host), new XElement("SandboxFolder", guest), new XElement("ReadOnly", readOnly));
        return new XElement("Configuration", new XElement("Networking", "Disable"), new XElement("VGpu", "Disable"),
            new XElement("ClipboardRedirection", "Disable"), new XElement("AudioInput", "Disable"),
            new XElement("MappedFolders", Mount(input, @"C:\FMInput", true), Mount(output, @"C:\FMOutput", false)),
            new XElement("LogonCommand", new XElement("Command", @"C:\FMInput\FmXRay.SandboxAgent.exe WSB C:\FMOutput"))).ToString();
    }
    public async Task Run(string input, string output, Job job, CancellationToken token)
    {
        string config = Path.Combine(Path.GetDirectoryName(input)!, "scan.wsb");
        File.WriteAllText(config, Manifest(input, output));
        using var process = Isolation.Start(Exe, config);
        try { await Isolation.WaitReport(output, token); await Task.Delay(1200, token); }
        finally { if (!process.HasExited) process.Kill(true); }
    }
}

public sealed class SandboxiePlusBackend : IIsolationBackend
{
    readonly System.Collections.Concurrent.ConcurrentQueue<Event> files = new();
    bool lost;
    internal void AppendFiles(Observation report)
    {
        report.Events.AddRange(files.Distinct().Take(1500));
        if (lost) report.Gaps.Add("watcher");
    }
    readonly string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Sandboxie-Plus");
    string Start => Path.Combine(folder, "Start.exe");
    string Ini => Path.Combine(folder, "SbieIni.exe");
    public string Name => "Sandboxie-Plus";
    public static string DecoyRoot(string box) => Path.Combine(Path.GetTempPath(), "FmXRay-Decoy-" + box, "Profile");
    public bool Available => File.Exists(Start) && File.Exists(Ini);
    public static (string Key, string Value)[] Rules(string input, string output)
    {
        foreach (var dir in new[] { input, output })
            if (dir.IndexOfAny(['\r', '\n', '%', '*', '?', ',', '"', '[', ']']) >= 0 || !Path.IsPathFullyQualified(dir)) throw new ArgumentException();
        return [
            ("Enabled","y"),("DropAdminRights","y"),("BlockNetworkFiles","y"),("AllowNetworkAccess","n"),
            ("ClosedFilePath",@"\Device\Afd*"),("ClosedFilePath",@"\Device\Tcp*"),("ClosedFilePath",@"\Device\Udp*"),
            ("ClosedFilePath",@"%UserProfile%\Documents"),("ClosedFilePath",@"%UserProfile%\Desktop"),
            ("ClosedFilePath",@"%AppData%\Mozilla"),("ClosedFilePath",@"%Local AppData%\Google\Chrome\User Data"),
            ("ClosedFilePath",@"%Local AppData%\Microsoft\Edge\User Data"),("ClosedFilePath",@"%Local AppData%\BraveSoftware"),
            ("ClosedFilePath",@"%AppData%\discord"),("ClosedFilePath",@"%AppData%\Exodus"),
            ("ClosedFilePath",@"%UserProfile%\Downloads"),("ClosedFilePath",@"%UserProfile%\.ssh"),
            ("ClosedFilePath",@"%AppData%\Microsoft\Credentials"),("ClosedFilePath",@"%Local AppData%\Microsoft\Credentials"),
            ("ClosedFilePath",@"%AppData%\Microsoft\Protect"),("ClosedFilePath",@"%AppData%\Telegram Desktop"),
            ("ReadFilePath",input),("OpenFilePath","FmXRay.SandboxAgent.exe,"+output)];
    }
    static async Task Command(string program, params string[] args)
    {
        using var p = Isolation.Start(program, args);
        using var timeout = new CancellationTokenSource(15000);
        try { await p.WaitForExitAsync(timeout.Token); } catch { if (!p.HasExited) p.Kill(); throw; }
        if (p.ExitCode != 0) throw new IOException("Sandboxie operation failed");
    }
    // A successful write alone does not establish that Sandboxie loaded a rule.
    async Task VerifyRules(string box, (string Key, string Value)[] rules, CancellationToken token)
    {
        foreach (var group in rules.GroupBy(x => x.Key))
        {
            var info = new ProcessStartInfo(Ini) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, WorkingDirectory = folder };
            foreach (var a in new[] { "query", box, group.Key }) info.ArgumentList.Add(a);
            using var p = Process.Start(info) ?? throw new IOException();
            try
            {
                string output = await p.StandardOutput.ReadToEndAsync(token);
                await p.WaitForExitAsync(token);
                var lines = output.Replace("\0", "").Split(['\n', '\r'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
                if (p.ExitCode != 0 || group.Any(rule => !lines.Contains(rule.Value, StringComparer.OrdinalIgnoreCase)))
                    throw new InvalidDataException("Unconfirmed Sandboxie rule: " + group.Key);
            }
            finally { if (!p.HasExited) p.Kill(); }
        }
    }
    public async Task Run(string input, string output, Job job, CancellationToken token)
    {
        if (!System.Text.RegularExpressions.Regex.IsMatch(job.Box, @"\AFMXR_[a-f0-9]{16}\z")) throw new ArgumentException();
        string box = "/box:" + job.Box;
        var storage = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FmXRay", "Boxes", job.Box);
        if (storage.IndexOfAny(['%', ',', '\r', '\n', '[', ']']) >= 0 || Directory.Exists(storage)) throw new IOException();
        var profile = DecoyRoot(job.Box);
        if (Directory.Exists(profile)) throw new IOException();
        var rules = Rules(input, output).Append((Key: "FileRootPath", Value: storage))
            .Append((Key: "WriteFilePath", Value: profile)).ToArray();
        files.Clear();
        lost = false;
        Directory.CreateDirectory(storage);
        try
        {
            foreach (var pair in rules)
            {
                token.ThrowIfCancellationRequested();
                await Command(Ini, "append", job.Box, pair.Key, pair.Value);
            }
            await VerifyRules(job.Box, rules, token);
            token.ThrowIfCancellationRequested();
            // Observe the physical copy-on-write tree. Watching the virtual user profile
            // would collect unrelated activity from the host.
            using var watch = new FileSystemWatcher(storage)
            {
                IncludeSubdirectories = true,
                InternalBufferSize = 65536,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size
            };
            void Record(object sender, FileSystemEventArgs e)
            {
                if (e.Name == null || !e.Name.Contains('\\') || e.Name.Contains("FmXRay-Decoy-" + job.Box, StringComparison.OrdinalIgnoreCase)
                     || e.Name.Contains(@"\.net\FmXRay.SandboxAgent", StringComparison.OrdinalIgnoreCase)
                     || e.Name.Contains(@"\WINDOWS\system32\CatRoot2", StringComparison.OrdinalIgnoreCase)
                     || e.ChangeType == WatcherChangeTypes.Changed && Directory.Exists(e.FullPath)) return;
                if (files.Count < 3000) files.Enqueue(new("File", 0, e.ChangeType + " " + e.Name));
                else lost = true;
            }
            watch.Created += Record;
            watch.Deleted += Record;
            watch.Renamed += Record;
            watch.Changed += Record;
            watch.Error += (_, _) => lost = true;
            watch.EnableRaisingEvents = true;
            await Command(Start, box, "/silent", Path.Combine(input, "FmXRay.SandboxAgent.exe"), job.Box, output);
            await Isolation.WaitReport(output, token);
        }
        finally
        {
            await Command(Start, box, "/terminate");
            await Command(Start, box, "delete_sandbox_silent");
            await Command(Ini, "set", job.Box, "*", "");
            if (Directory.Exists(storage) && !Directory.EnumerateFileSystemEntries(storage).Any()) Directory.Delete(storage);
        }
    }
}

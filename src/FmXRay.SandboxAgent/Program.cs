using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using FmXRay.Core;

internal static class Program
{
    static async Task<string> ReadDiagnostic(StreamReader stream)
    {
        var first = new StringBuilder();
        var buffer = new char[1024];
        int size;
        while ((size = await stream.ReadAsync(buffer)) > 0)
            if (first.Length < 340) first.Append(buffer, 0, Math.Min(size, 340 - first.Length));
        return first.ToString().Trim();
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern nint GetModuleHandle(string module);
    [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
    delegate int Query(nint pid, StringBuilder box, nint image, nint sid, nint session);

    static bool InBox(string box, string output)
    {
        if (box == "WSB")
        {
            var model = Registry.GetValue(@"HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\BIOS", "SystemProductName", null) as string;
            return model == "Virtual Machine" && Environment.UserName.Equals("WDAGUtilityAccount", StringComparison.OrdinalIgnoreCase)
                && AppContext.BaseDirectory.Equals(@"C:\FMInput\", StringComparison.OrdinalIgnoreCase) && output == @"C:\FMOutput"
                && Directory.Exists(output);
        }
        var dll = GetModuleHandle("SbieDll.dll");
        if (!box.StartsWith("FMXR_", StringComparison.Ordinal) || dll == 0 || !NativeLibrary.TryGetExport(dll, "SbieApi_QueryProcess", out var proc)) return false;
        var actual = new StringBuilder(256);
        return Marshal.GetDelegateForFunctionPointer<Query>(proc)(Environment.ProcessId, actual, 0, 0, 0) == 0 && actual.ToString() == box;
    }

    static int Main(string[] args)
    {
        if (args.Length != 2 || !InBox(args[0], args[1])) return 10;
        var root = AppContext.BaseDirectory;
        var job = JsonSerializer.Deserialize<Job>(File.ReadAllText(Path.Combine(root, "job.json")))!;
        if (job.Box != args[0] || job.Extension is not (".exe" or ".msi" or ".bat" or ".ps1")) return 11;
        var target = Path.Combine(root, "sample" + job.Extension);
        using var locked = File.OpenRead(target);
        if (Convert.ToHexString(SHA256.HashData(locked)) != job.Hash) return 12;
        var profile = job.Box == "WSB" ? null : SandboxiePlusBackend.DecoyRoot(job.Box);
        using var log = new MonitorLog(profile);
        File.WriteAllText(Path.Combine(args[1], "planting"), "");
        log.Plant();
        var before = log.Snapshot();
        if (profile == null) log.Watch();
        else log.WatchDecoys();
        var psi = new ProcessStartInfo { WorkingDirectory = root, UseShellExecute = false, CreateNoWindow = !job.Interactive };
        string SystemTool(string file) => Path.Combine(Environment.SystemDirectory, file);
        psi.FileName = job.Extension switch
        {
            ".bat" => SystemTool("cmd.exe"),
            ".msi" => SystemTool("msiexec.exe"),
            ".ps1" => SystemTool(@"WindowsPowerShell\v1.0\powershell.exe"),
            _ => target
        };
        string[] options = job.Extension switch
        {
            ".bat" => ["/d", "/c", "sample.bat"],
            ".msi" => ["/i", target],
            ".ps1" => ["-NoProfile", "-File", target],
            _ => []
        };
        foreach (var a in options) psi.ArgumentList.Add(a);
        // User module roots are deliberately inaccessible in the disposable box.
        // Use only the built-in Windows PowerShell modules for scripts and child shells.
        if (profile != null)
        {
            psi.Environment["PSModulePath"] = SystemTool(@"WindowsPowerShell\v1.0\Modules");
            psi.Environment["USERPROFILE"] = profile;
            psi.Environment["LOCALAPPDATA"] = Path.Combine(profile, @"AppData\Local");
            psi.Environment["APPDATA"] = Path.Combine(profile, @"AppData\Roaming");
            psi.Environment["HOMEDRIVE"] = profile[..2];
            psi.Environment["HOMEPATH"] = profile[2..];
        }
        psi.RedirectStandardError = !job.Interactive && job.Extension is ".ps1" or ".bat";
        try
        {
            using var child = Process.Start(psi) ?? throw new IOException();
            var diagnostic = psi.RedirectStandardError ? ReadDiagnostic(child.StandardError) : null;
            log.Track(child.Id, psi.FileName + " " + string.Join(" ", options));
            File.WriteAllText(Path.Combine(args[1], "observing"), "");
            var timer = Stopwatch.StartNew();
            while (timer.Elapsed.TotalSeconds < Math.Clamp(job.Seconds, 5, 300))
            {
                if (profile != null) { log.CheckDecoys(); log.SampleChildren(); }
                Thread.Sleep(120);
            }
            if (child.HasExited)
            {
                log.Exit(child.Id, child.ExitCode);
                if (child.ExitCode != 0) log.Gap("exit " + child.ExitCode);
                if (diagnostic?.IsCompletedSuccessfully == true && diagnostic.Result.Length > 0)
                    log.Diagnostic(child.Id, diagnostic.Result);
            }
            if (!child.HasExited) child.Kill(true);
        }
        catch (Exception ex) { log.Gap("launch: " + ex.GetType().Name); }
        if (profile != null) log.CheckDecoys();
        log.Diff(before);
        var report = Path.Combine(args[1], "report.json");
        File.WriteAllBytes(report + ".tmp", JsonSerializer.SerializeToUtf8Bytes(log.Finish()));
        File.Move(report + ".tmp", report);
        if (job.Box == "WSB") Process.Start(new ProcessStartInfo(SystemTool("shutdown.exe"), "/s /t 0") { UseShellExecute = false });
        return 0;
    }
}

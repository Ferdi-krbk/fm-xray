using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;
using Microsoft.Win32;
using FmXRay.Core;

namespace FmXRay.Desktop;
internal sealed class WebHostWindow : Window
{
    const string Page = "https://app.fmxray.invalid/index.html";
    const string Menu = @"Software\Classes\*\shell\FmXRay";
    const string ThemeKey = @"HKEY_CURRENT_USER\Software\FmXRay";
    readonly WebView2 web = new() { AllowExternalDrop = true };
    readonly JsonSerializerOptions json = new(JsonSerializerDefaults.Web);
    string? pending, current;
    Scan? scan;
    Observation? live;
    int? hits;
    bool? bazaar;
    CancellationTokenSource? running;
    [DllImport("dwmapi.dll")]
    static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);
    [STAThread]
    public static void Main(string[] args)
    {
        var app = new Application();
        app.Run(new WebHostWindow(args.Length == 1 ? args[0] : null));
    }
    bool closeAfterScan;
    WebHostWindow(string? file)
    {
        pending = file;
        WindowStyle = WindowStyle.None;
        System.Windows.Shell.WindowChrome.SetWindowChrome(this, new System.Windows.Shell.WindowChrome
        {
            CaptionHeight = 0,
            ResizeBorderThickness = new Thickness(6),
            GlassFrameThickness = new Thickness(0),
            CornerRadius = new CornerRadius(0),
            UseAeroCaptionButtons = false
        });
        StateChanged += (_, _) =>
        {
            if (web.CoreWebView2 != null) Send(new { type = "window", maximized = WindowState == WindowState.Maximized });
        };
        Width = 1090; Height = 760; MinWidth = 780; MinHeight = 580;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        Title = "FM X-Ray";
        try { Icon = System.Windows.Media.Imaging.BitmapFrame.Create(new Uri("pack://application:,,,/app-icon.ico")); } catch { }
        var savedTheme = Registry.GetValue(ThemeKey, "Dark", null);
        bool dark = savedTheme is 1;
        // An upgrade may have a theme only in WebView2 local storage.
        if (savedTheme == null) Opacity = 0;
        CanvasColor(dark);
        Environment.SetEnvironmentVariable("WEBVIEW2_DEFAULT_BACKGROUND_COLOR", "00000000");
        web.DefaultBackgroundColor = System.Drawing.Color.Transparent;
        Content = web;
        Loaded += async (_, _) =>
        {
            try
            {
                Theme(dark);
                var data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FmXRay", "WebView");
                await web.EnsureCoreWebView2Async(await CoreWebView2Environment.CreateAsync(null, data));
                var core = web.CoreWebView2;
                core.Settings.IsNonClientRegionSupportEnabled = true;
                core.SetVirtualHostNameToFolderMapping("app.fmxray.invalid", Path.Combine(AppContext.BaseDirectory, "ui"), CoreWebView2HostResourceAccessKind.Deny);
                core.Settings.AreDevToolsEnabled = false;
                core.Settings.AreDefaultContextMenusEnabled = false;
                core.Settings.AreHostObjectsAllowed = false;
                core.NavigationStarting += (_, e) => e.Cancel = e.Uri != Page;
                core.NewWindowRequested += (_, e) => e.Handled = true;
                core.PermissionRequested += (_, e) => e.State = CoreWebView2PermissionState.Deny;
                core.WebMessageReceived += Receive;
                core.NavigationCompleted += async (_, e) =>
                {
                    if (Opacity != 0 || !IsLoaded) return;
                    if (e.IsSuccess && core.Source == Page)
                    {
                        var theme = await web.ExecuteScriptAsync("document.documentElement.dataset.theme === 'dark'");
                        if (!IsLoaded) return;
                        Theme(theme == "true");
                    }
                    Opacity = 1;
                };
                core.Navigate(Page);
            }
            catch (Exception e) { MessageBox.Show(e.Message, "FM X-Ray · WebView2"); Close(); }
        };
        Closing += (_, e) => { if (running != null) { e.Cancel = true; closeAfterScan = true; running.Cancel(); } };
        Closed += (_, _) => web.Dispose();
    }
    void CanvasColor(bool dark)
    {
        Background = new System.Windows.Media.SolidColorBrush(
            dark ? System.Windows.Media.Color.FromRgb(0x0E, 0x10, 0x18)
                 : System.Windows.Media.Color.FromRgb(0xF7, 0xF9, 0xFE));
    }
    void Theme(bool dark)
    {
        CanvasColor(dark);
        var handle = new System.Windows.Interop.WindowInteropHelper(this).Handle;
        int value = dark ? 1 : 0, backdrop = 2;
        DwmSetWindowAttribute(handle, 20, ref value, 4);
        DwmSetWindowAttribute(handle, 38, ref backdrop, 4);
        int corner = 2;
        DwmSetWindowAttribute(handle, 33, ref corner, 4);
    }
    void Send(object data) => web.CoreWebView2.PostWebMessageAsJson(JsonSerializer.Serialize(data, json));
    IIsolationBackend? Backend() => File.Exists(Path.Combine(AppContext.BaseDirectory, "agent", "FmXRay.SandboxAgent.exe")) ? Isolation.Detect() : null;
    void Status()
    {
        using var menu = Registry.CurrentUser.OpenSubKey(Menu);
        Send(new { type = "status", backend = Backend()?.Name, menu = menu != null });
    }
    object Report() => new { type = "result", scan, live, hits, bazaar, verdict = Risk.Evaluate(scan!, live, hits >= 3 || bazaar == true) };
    async Task Observe(JsonElement msg, CancellationTokenSource source)
    {
        var backend = Backend() ?? throw new InvalidOperationException();
        var seconds = msg.GetProperty("seconds").GetInt32();
        var interactive = msg.GetProperty("interactive").GetBoolean();
        var includeSidecars = msg.TryGetProperty("sidecars", out var sc) && sc.GetBoolean();
        Send(new { type = "busy", mode = "live", name = scan!.Name });
        IProgress<string> progress = new Progress<string>(stage =>
        {
            if (running == source) Send(new { type = "stage", stage, seconds });
        });
        live = await Task.Run(() => Isolation.Observe(backend, current!, scan, seconds, interactive, source.Token, progress.Report, includeSidecars));
    }
    async void Receive(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        if (e.Source != Page) return;
        try
        {
            using var doc = JsonDocument.Parse(e.WebMessageAsJson);
            var msg = doc.RootElement;
            string? method = msg.GetProperty("method").GetString();
            if (method == "minimize") { SystemCommands.MinimizeWindow(this); return; }
            if (method == "maximize") { WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized; return; }
            if (method == "close") { Close(); return; }
            if (method == "cancel") { running?.Cancel(); return; }
            if (method == "theme")
            {
                bool dark = msg.GetProperty("dark").GetBoolean();
                Theme(dark);
                Opacity = 1;
                Registry.SetValue(ThemeKey, "Dark", dark ? 1 : 0, RegistryValueKind.DWord);
                return;
            }
            if (running != null) return;
            string? path = null;
            switch (method)
            {
                case "ready": Status(); path = pending; pending = null; break;
                case "status": Status(); return;
                case "pick":
                    var dialog = new OpenFileDialog { CheckFileExists = true, DereferenceLinks = false };
                    if (dialog.ShowDialog(this) == true) path = dialog.FileName;
                    break;
                case "drop":
                    if (e.AdditionalObjects.FirstOrDefault() is CoreWebView2File file) path = file.Path;
                    break;
                case "menu":
                    if (msg.GetProperty("enable").GetBoolean())
                    {
                        using var key = Registry.CurrentUser.CreateSubKey(Menu);
                        key.SetValue("", "X-Ray ile Tara");
                        key.SetValue("Icon", Environment.ProcessPath!);
                        using var command = key.CreateSubKey("command");
                        command.SetValue("", $"\"{Environment.ProcessPath}\" \"%1\"");
                    }
                    else Registry.CurrentUser.DeleteSubKeyTree(Menu, false);
                    Status(); return;
                case "install":
                    Process.Start(new ProcessStartInfo("https://sandboxie-plus.com/downloads/") { UseShellExecute = true }); return;
                case "save" when scan != null:
                    var save = new SaveFileDialog { FileName = "FM-XRay-" + scan.Sha256[..12] + ".json", Filter = "JSON|*.json" };
                    if (save.ShowDialog(this) == true && Path.GetExtension(save.FileName).Equals(".json", StringComparison.OrdinalIgnoreCase))
                        File.WriteAllText(save.FileName, JsonSerializer.Serialize(Report(), json));
                    return;
            }
            if (path == null && method is not ("live" or "lookup")) return;
            using var source = new CancellationTokenSource();
            running = source;
            try
            {
                if (path != null)
                {
                    if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\") || path.AsSpan(2).Contains(':') || new DriveInfo(path[..1]).DriveType == DriveType.Network) throw new IOException();
                    Send(new { type = "busy", mode = "static", name = Path.GetFileName(path) });
                    int last = -1;
                    var progress = new Progress<int>(n => { if (running == source) Send(new { type = "progress", n }); });
                    var result = await Task.Run(() => Analyzer.Analyze(path, source.Token, n =>
                    {
                        if (n != last) { last = n; ((IProgress<int>)progress).Report(n); }
                    }));
                    current = path; scan = result; live = null; hits = null; bazaar = null;
                    if (method is "pick" or "drop" && msg.TryGetProperty("isolated", out var iso) && iso.GetBoolean())
                    {
                        Send(new { type = "partial", scan, live, hits, bazaar, verdict = Risk.Evaluate(scan) });
                        await Observe(msg, source);
                    }
                }
                else if (scan != null && current != null)
                {
                    if (method == "live")
                    {
                        await Observe(msg, source);
                    }
                    else
                    {
                        Send(new { type = "busy", mode = method, name = scan.Name });
                        if (msg.GetProperty("mb").GetBoolean())
                            bazaar = await Reputation.Bazaar(scan.Sha256, msg.GetProperty("key").GetString()!, source.Token);
                        else hits = await Reputation.Lookup(scan.Sha256, msg.GetProperty("key").GetString()!, source.Token) ?? -1;
                    }
                }
                else return;
                Send(Report());
            }
            finally { running = null; if (closeAfterScan) _ = Dispatcher.InvokeAsync(Close); }
        }
        catch (Exception ex) { Send(new { type = "error", error = ex.GetType().Name }); }
    }
}


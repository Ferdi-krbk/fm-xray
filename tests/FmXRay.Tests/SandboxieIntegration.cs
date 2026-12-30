#if LIVE_TEST
using FmXRay.Core;
using Xunit;

namespace FmXRay.Tests;
public class SandboxieIntegration
{
    [Fact]
    public async Task RedirectedProfileReadsTriggerCriticalVerdict()
    {
        var fixture = Path.Combine(Path.GetTempPath(),Guid.NewGuid()+".bat");
        try
        {
            // Fail closed before any read unless the worker supplied the synthetic profile.
            File.WriteAllText(fixture, """
                @echo off
                echo %USERPROFILE% | findstr /i "FmXRay-Decoy-FMXR_" >nul || exit /b 20
                if not "%APPDATA%"=="%USERPROFILE%\AppData\Roaming" exit /b 21
                if not "%LOCALAPPDATA%"=="%USERPROFILE%\AppData\Local" exit /b 22
                type "%USERPROFILE%\Desktop\passwords.txt" >nul || exit /b 23
                type "%APPDATA%\discord\Local Storage\leveldb\000005.ldb" >nul || exit /b 24
                type "%LOCALAPPDATA%\Google\Chrome\User Data\Default\Login Data" >nul || exit /b 25
                exit /b 0
                """);
            var scan=Analyzer.Analyze(fixture);
            using var stop=new CancellationTokenSource(TimeSpan.FromSeconds(100));
            var report=await Isolation.Observe(new SandboxiePlusBackend(),fixture,scan,5,false,stop.Token);
            Assert.Contains(report.Events,e=>e.Kind=="Exit" && e.Detail=="0");
            Assert.Equal(9,report.Events.Count(e=>e.Kind=="Trap"));
            var hits=report.Events.Where(e=>e.Kind=="Canary").Select(e=>e.Detail).ToArray();
            Assert.Equal(3,hits.Length);
            foreach (var file in new[]{"passwords.txt","000005.ldb","Login Data"})
                Assert.Contains(hits,h=>h.Contains(file));
            Assert.Equal(100,Risk.Evaluate(scan,report).Score);
        }
        finally { File.Delete(fixture); }
    }
    [Theory]
    [InlineData(".bat")]
    [InlineData(".ps1")]
    [InlineData(".exe")]
    [InlineData("cancel")]
    public async Task IsolatedFixture(string kind)
    {
        var backend = new SandboxiePlusBackend();
        Assert.True(backend.Available);
        var id = "FMXR_Test_" + Guid.NewGuid().ToString("N");
        string marker = id + ".txt";
        string target = Path.Combine(Path.GetTempPath(), id + (kind=="cancel"?".bat":kind));
        try
        {
            if(kind==".exe") File.Copy(Path.Combine(Environment.SystemDirectory,"whoami.exe"),target);
            else File.WriteAllText(target,kind==".ps1"
                ? $@"Set-Content -LiteralPath (Join-Path $env:TEMP '{marker}') -Value 'harmless'"
                : $"@echo off\r\necho harmless>\"%TEMP%\\{marker}\"\r\npowershell.exe -NoProfile -Command \"Start-Sleep 2\"\r\n");
            var scan=Analyzer.Analyze(target);
            using var source=new CancellationTokenSource(TimeSpan.FromSeconds(120));
            var phases=new List<string>();
            Task<Observation> Run()=>Isolation.Observe(backend,target,scan,5,false,source.Token,phase=>{
                phases.Add(phase);
                if(kind=="cancel" && phase=="observing")source.Cancel();
            });
            if(kind=="cancel") await Assert.ThrowsAnyAsync<OperationCanceledException>(Run);
            else
            {
                var report=await Run();
                Assert.Equal(9,report.Events.Count(e=>e.Kind=="Trap"));
                Assert.DoesNotContain(report.Events,e=>e.Kind=="Canary");
                Assert.Contains(report.Events,e=>e.Kind=="Process");
                Assert.Contains(report.Events,e=>e.Kind=="Exit" && e.Detail=="0");
                Assert.DoesNotContain(report.Events,e=>e.Kind=="Persistence");
                if(kind!=".exe") Assert.Contains(report.Events,e=>e.Kind=="File" && e.Detail.Contains(marker));
                if(kind==".bat") Assert.Contains(report.Events,e=>e.Kind=="Process" && e.Detail.Contains("powershell.exe",StringComparison.OrdinalIgnoreCase));
                Assert.DoesNotContain(report.Events,e=>e.Kind=="File" && e.Detail.Contains(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)));
            }
            Assert.Contains("observing",phases);
            Assert.False(File.Exists(Path.Combine(Path.GetTempPath(),marker)));
        }
        finally {File.Delete(target);}
    }
}
#endif

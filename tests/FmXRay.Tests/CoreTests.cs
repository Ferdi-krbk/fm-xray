using Xunit;
using System.Text;
using System.Xml.Linq;
using FmXRay.Core;
namespace FmXRay.Tests;
public class CoreTests
{
    [Fact]
    public void ImportClusters()
    {
        var pe = new Portable("PE32", default, [], ["A!VirtualAllocEx", "B!WriteProcessMemory", "C!BitBlt"], 0);
        var verdict = Risk.Evaluate(new("sample", 1, "", new(), pe, [], []));
        Assert.Equal(30, verdict.Score);
        Assert.Equal("inject", Assert.Single(verdict.Findings).Code);
    }
    [Fact]
    public void MalformedFileStillGetsFullHash()
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".exe");
        try
        {
            byte[] bytes = [77, 90, 0, 0];
            File.WriteAllBytes(path, bytes);
            var scan = Analyzer.Analyze(path);
            Assert.Null(scan.Pe);
            Assert.Contains("invalidPE", scan.Notes);
            Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)), scan.Sha256);
        }
        finally { File.Delete(path); }
    }
    [Fact]
    public async Task MissingIsolationNeverInvokesBackend()
    {
        await Assert.ThrowsAsync<InvalidOperationException>(() => Isolation.Observe(new Fake(false), "never.exe", new("never", 1, "", new(), null, [], []), 25, false, default));
    }
    [Fact]
    public void CanarySurvivesDuplicateEvents()
    {
        var hit = new Event("Canary", 44, "Login Data");
        var verdict = Risk.Evaluate(new("file", 1, "", new(true), null, [], []), new([hit, hit], []));
        Assert.Equal("Malicious", verdict.Level);
        Assert.Equal(100, Assert.Single(verdict.Findings).Points);
    }
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void PeFixture(bool wide)
    {
        byte[] b = new byte[1024];
        void U(int off, int v) => BitConverter.GetBytes(v).CopyTo(b, off);
        void S(int off, string v) => Encoding.ASCII.GetBytes(v).CopyTo(b, off);
        S(0, "MZ"); U(60, 128); S(128, "PE"); U(132, wide ? 0x18664 : 0x1014c);
        int size = wide ? 240 : 224;
        U(148, size); U(152, wide ? 0x20b : 0x10b);
        int dir = 152 + (wide ? 112 : 96);
        U(dir - 4, 16); U(dir + 8, 4096); U(dir + 12, 40);
        int sec = 152 + size;
        S(sec, ".idata"); U(sec + 8, 512); U(sec + 12, 4096); U(sec + 16, 512); U(sec + 20, 512);
        U(512, 4160); U(524, 4200); U(528, 4160); U(576, 4224); S(616, "test.dll"); S(642, "CryptUnprotectData");
        var pe = Analyzer.Parse(new MemoryStream(b))!;
        Assert.Equal(wide ? "PE32Plus" : "PE32", pe.Format);
        Assert.Equal(".idata", Assert.Single(pe.Sections).Name);
        Assert.Equal("test.dll!CryptUnprotectData", Assert.Single(pe.Imports));
        Assert.Equal(1, Analyzer.Entropy([0, 1, 1, 0]));
    }
    [Fact]
    public void StringsAndHash()
    {
        var f = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(f, [.. new byte[1048573], .. Encoding.ASCII.GetBytes("discord.com/api/webhooks/ api.telegram.org/bot powershell -enc "), .. Encoding.Unicode.GetBytes(@"Chrome\Login Data")]);
            var result = Analyzer.Analyze(f);
            Assert.Equal(4, result.Indicators.Length);
            Assert.Equal(64, result.Sha256.Length);
            Assert.Equal("Malicious", Risk.Evaluate(result).Level);
        }
        finally { File.Delete(f); }
    }
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Evidence(bool signed)
    {
        Scan s = new("test", 0, "", new(signed), null, [], ["packed"]);
        Assert.Equal(0, Risk.Evaluate(s).Score);
        s = s with { Indicators = ["discord.com/api/webhooks/"] };
        Assert.Equal("Suspicious", Risk.Evaluate(s).Level);
        Assert.Equal(100, Risk.Evaluate(s, new([new("Canary", 1, "Login Data")], [])).Score);
    }
    sealed class Fake(bool ready) : IIsolationBackend
    {
        public string Name => "test";
        public bool Available => ready;
        public Task Run(string input, string output, Job job, CancellationToken token) => throw new NotSupportedException();
    }
    [Fact]
    public void IsolationRules()
    {
        var primary = new Fake(true);
        Assert.Same(primary, Isolation.Select(new Fake(false), primary, new Fake(true)));
        Assert.Null(Isolation.Select(new Fake(false)));
        var x = XElement.Parse(WindowsSandboxBackend.Manifest(@"C:\a&b", @"C:\out"));
        Assert.Equal(["true", "false"], x.Descendants("ReadOnly").Select(e => e.Value).ToArray());
        Assert.Equal(@"C:\a&b", x.Descendants("HostFolder").First().Value);
        Assert.Equal("Disable", x.Element("Networking")!.Value);
        Assert.Throws<ArgumentException>(() => SandboxiePlusBackend.Rules("C:\\x\nEnabled=n", @"C:\out"));
        var rules = SandboxiePlusBackend.Rules(@"C:\in", @"C:\out");
        Assert.Contains(("DropAdminRights", "y"), rules);
        Assert.Contains(rules, x => x.Key == "ClosedFilePath" && x.Value.Contains("Chrome"));
    }
}

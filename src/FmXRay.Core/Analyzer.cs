using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
namespace FmXRay.Core;

public static class Analyzer
{
    const int Block = 1024 * 1024;
    const string Markers = @"discord.com/api/webhooks/|discordapp.com/api/webhooks/|api.telegram.org/bot|pastebin.com|gofile.io|transfer.sh|Login Data|Local State|Web Data|Cookies|discord\Local Storage\leveldb|Steam\ssfn|Exodus|MetaMask|Electrum|tdata|powershell -enc|-EncodedCommand|vssadmin delete shadows|schtasks /create|wmic|certutil -urlcache|Add-MpPreference|Set-MpPreference|_MEI|UPX!|VMProtect|Themida";
    static readonly Regex Pattern = new(string.Join("|", Markers.Split('|').Select(Regex.Escape)) + @"|https?://(?:[0-9]{1,3}\.){3}[0-9]{1,3}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
    public static Scan Analyze(string path, CancellationToken token = default, Action<int>? progress = null)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var notes = new List<string>();
        Portable? pe = null;
        try { pe = Parse(stream, token); }
        catch (Exception ex) when (ex is BadImageFormatException or IOException or ArgumentException or OverflowException)
        { if (Path.GetExtension(path).ToLowerInvariant() is ".exe" or ".dll" or ".sys") notes.Add("invalidPE"); }
        stream.Position = 0;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        byte[] b = new byte[Block + 128];
        int carry = 0, n;
        while ((n = stream.ReadAtLeast(b.AsSpan(carry, Block), Block, false)) > 0)
        {
            token.ThrowIfCancellationRequested();
            hash.AppendData(b, carry, n);
            if (stream.Position <= 16L * Block || stream.Length - stream.Position < 8L * Block || stream.Position % (64L * Block) == 0)
            {
                int len = carry + n;
                void Search(string s)
                {
                    foreach (var m in Pattern.EnumerateMatches(s))
                    {
                        var value = s.Substring(m.Index, m.Length);
                        if (value.StartsWith("http", StringComparison.OrdinalIgnoreCase)) value = "IP URL " + value;
                        if (found.Count < 256) found.Add(value);
                    }
                }
                Search(Encoding.Latin1.GetString(b, 0, len));
                for (int offset = 0; offset <= 1 && len > offset; offset++) Search(Encoding.Unicode.GetString(b, offset, len - offset));
                carry = Math.Min(128, len);
                Buffer.BlockCopy(b, len - carry, b, 0, carry);
            }
            else carry = 0;
            progress?.Invoke((int)(100.0 * stream.Position / stream.Length));
        }
        if (stream.Length > 24L * Block) notes.Add("sampled");
        if (pe?.Sections.Any(s => s.Entropy >= 7.4 || Regex.IsMatch(s.Name, @"UPX|\.vmp|themida", RegexOptions.IgnoreCase)) == true ||
           found.Any(s => new[] { "_MEI", "UPX!", "VMProtect", "Themida" }.Contains(s, StringComparer.OrdinalIgnoreCase))) notes.Add("packed");
        return new(Path.GetFileName(path), stream.Length, Convert.ToHexString(hash.GetHashAndReset()), Trust.Check(path), pe, found.Order().ToArray(), notes.ToArray());
    }
    public static double Entropy(ReadOnlySpan<byte> data)
    {
        Span<int> counts = stackalloc int[256];
        counts.Clear();
        foreach (var x in data) counts[x]++;
        double h = 0;
        foreach (var c in counts) if (c > 0) { double p = (double)c / data.Length; h -= p * Math.Log2(p); }
        return Math.Round(h, 3);
    }
    public static Portable? Parse(Stream s, CancellationToken token = default)
    {
        using var reader = new PEReader(s, PEStreamOptions.LeaveOpen);
        var h = reader.PEHeaders;
        if (h.PEHeader is not { } p) return null;
        if (h.SectionHeaders.Length > 96) throw new BadImageFormatException();
        List<Section> sections = [];
        long end = 0;
        var buffer = new byte[256 * 1024];
        foreach (var a in h.SectionHeaders)
        {
            token.ThrowIfCancellationRequested();
            if (a.SizeOfRawData < 0 || a.PointerToRawData < 0 || (long)a.PointerToRawData + a.SizeOfRawData > s.Length) throw new BadImageFormatException();
            s.Position = a.PointerToRawData;
            end = Math.Max(end, s.Position + a.SizeOfRawData);
            var sample = buffer.AsSpan(0, Math.Min(buffer.Length, a.SizeOfRawData));
            s.ReadExactly(sample);
            sections.Add(new(a.Name, a.SizeOfRawData, Entropy(sample)));
        }
        long Map(long rva)
        {
            foreach (var a in h.SectionHeaders)
            {
                long off = rva - a.VirtualAddress;
                if (off >= 0 && off < a.SizeOfRawData) return a.PointerToRawData + off;
            }
            throw new BadImageFormatException();
        }
        using var br = new BinaryReader(s, Encoding.ASCII, true);
        string Name(long rva)
        {
            s.Position = Map(rva);
            StringBuilder name = new();
            for (int i = 0; i < 256; i++)
            {
                byte c = br.ReadByte();
                if (c == 0) break;
                name.Append((char)c);
            }
            return name.ToString();
        }
        List<string> imports = [];
        var dir = p.ImportTableDirectory;
        int width = p.Magic == PEMagic.PE32 ? 4 : 8;
        for (int i = 0; i < Math.Min(256, dir.Size / 20) && imports.Count < 8192; i++)
        {
            token.ThrowIfCancellationRequested();
            s.Position = Map((long)dir.RelativeVirtualAddress + i * 20);
            uint lookup = br.ReadUInt32();
            s.Position += 8;
            uint dll = br.ReadUInt32(), iat = br.ReadUInt32();
            if (dll == 0) break;
            var lib = Name(dll);
            for (int j = 0; j < 4096 && imports.Count < 8192; j++)
            {
                s.Position = Map((long)(lookup == 0 ? iat : lookup) + j * width);
                ulong value = width == 4 ? br.ReadUInt32() : br.ReadUInt64();
                if (value == 0) break;
                imports.Add(lib + "!" + ((value >> (width * 8 - 1)) != 0 ? "#" + (value & 65535) : Name(checked((long)value + 2))));
            }
        }
        return new(p.Magic.ToString(), DateTimeOffset.FromUnixTimeSeconds((uint)h.CoffHeader.TimeDateStamp), sections, imports, s.Length - end);
    }
}

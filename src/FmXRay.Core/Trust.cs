using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FmXRay.Core;
internal static class Trust
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct FileInfo { public int Size; public string Path; public IntPtr Handle, Subject; }
    [StructLayout(LayoutKind.Sequential)]
    struct Data
    {
        public int Size;
        public IntPtr Policy, Client;
        public int Ui, Revocation, Choice;
        public IntPtr File;
        public int Action;
        public IntPtr State, Url;
        public int Flags, Context;
        public IntPtr Settings;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct ProviderSigner
    {
        public int Size, Low, High, Count;
        public IntPtr Certificates;
        public int Type;
        public IntPtr Signer;
        public int Error, CounterSigners;
    }
    [DllImport("wintrust.dll", ExactSpelling = true)]
    static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref Data data);
    [DllImport("wintrust.dll")]
    static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
    [DllImport("wintrust.dll")]
    static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider, int index, bool counter, int counterIndex);
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct CatalogInfo
    {
        public int Size;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Path;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Catalog
    {
        public int Size, Version;
        public string Path, Tag, Member;
        public nint Handle, Hash;
        public int Length;
        public nint Context, Admin;
    }
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern bool CryptCATAdminAcquireContext2(out nint admin, nint subsystem, string algorithm, nint policy, int flags);
    [DllImport("wintrust.dll")]
    static extern bool CryptCATAdminCalcHashFromFileHandle2(nint admin, Microsoft.Win32.SafeHandles.SafeFileHandle file, ref int size, [Out] byte[] hash, int flags);
    [DllImport("wintrust.dll")]
    static extern nint CryptCATAdminEnumCatalogFromHash(nint admin, byte[] hash, int size, int flags, nint previous);
    [DllImport("wintrust.dll")]
    static extern bool CryptCATCatalogInfoFromContext(nint catalog, ref CatalogInfo info, int flags);
    [DllImport("wintrust.dll")]
    static extern bool CryptCATAdminReleaseCatalogContext(nint admin, nint catalog, int flags);
    [DllImport("wintrust.dll")]
    static extern bool CryptCATAdminReleaseContext(nint admin, int flags);

    internal static Signature Check(string path)
    {
        var embedded = Verify(new FileInfo { Size = Marshal.SizeOf<FileInfo>(), Path = path }, 1);
        if (embedded.Status != "0x800B0100" || new System.IO.FileInfo(path).Length > 128L * 1024 * 1024) return embedded;
        if (!CryptCATAdminAcquireContext2(out var admin, 0, "SHA256", 0, 0)) return embedded;
        nint context = 0;
        try
        {
            using var file = File.OpenHandle(path);
            byte[] hash = new byte[32];
            int size = hash.Length;
            if (!CryptCATAdminCalcHashFromFileHandle2(admin, file, ref size, hash, 0)) return embedded;
            context = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, 0);
            CatalogInfo info = new() { Size = Marshal.SizeOf<CatalogInfo>() };
            if (context == 0 || !CryptCATCatalogInfoFromContext(context, ref info, 0)) return embedded;
            return Verify(new Catalog
            {
                Size = Marshal.SizeOf<Catalog>(),
                Path = info.Path,
                Member = path,
                Tag = Convert.ToHexString(hash),
                Admin = admin,
                Handle = file.DangerousGetHandle()
            }, 2);
        }
        finally
        {
            if (context != 0) CryptCATAdminReleaseCatalogContext(admin, context, 0);
            CryptCATAdminReleaseContext(admin, 0);
        }
    }
    static Signature Verify<T>(T file, int choice) where T : struct
    {
        Guid id = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
        Data d = new() { Size = Marshal.SizeOf<Data>(), Ui = 2, Choice = choice, Action = 1, Flags = 0x1000, File = Marshal.AllocHGlobal(Marshal.SizeOf<T>()) };
        Marshal.StructureToPtr(file, d.File, false);
        try
        {
            var status = WinVerifyTrust(new(-1), ref id, ref d);
            var code = $"0x{status:X8}";
            if (status == unchecked((int)0x800B0100)) return new(Status: code);
            DateTime? time = null;
            if (d.State != 0)
            {
                var provider = WTHelperProvDataFromStateData(d.State);
                var ptr = provider == 0 ? 0 : WTHelperGetProvSignerFromChain(provider, 0, false, 0);
                if (ptr != 0)
                {
                    var info = Marshal.PtrToStructure<ProviderSigner>(ptr);
                    long ticks = ((long)info.High << 32) | (uint)info.Low;
                    if (info.CounterSigners > 0 && ticks > 0 && ticks <= DateTime.MaxValue.ToFileTimeUtc()) time = DateTime.FromFileTimeUtc(ticks);
                    if (info.Count > 0 && info.Certificates != 0)
                    {
                        var ptrCert = Marshal.ReadIntPtr(info.Certificates, IntPtr.Size);
                        if (ptrCert != 0)
                        {
                            using var cert = new X509Certificate2(ptrCert);
                            return new(status == 0, cert.Subject, cert.Issuer, cert.NotBefore, cert.NotAfter, time, code + (choice == 2 ? " (catalog)" : ""));
                        }
                    }
                }
            }
            return new(status == 0, Status: code);
        }
        catch (CryptographicException) { return new(Status: "unavailable"); }
        finally
        {
            d.Action = 2;
            WinVerifyTrust(new(-1), ref id, ref d);
            Marshal.DestroyStructure<T>(d.File);
            Marshal.FreeHGlobal(d.File);
        }
    }
}

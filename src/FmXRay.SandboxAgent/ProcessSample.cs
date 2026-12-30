using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

// Low-rights fallback for Sandboxie. Never export unrelated process names.
internal static class ProcessSample
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Entry
    {
        public int Size, Usage, Pid;
        public nint Heap;
        public int Module, Threads, Parent, Priority, Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
    }
    [DllImport("kernel32.dll")]
    static extern SafeFileHandle CreateToolhelp32Snapshot(uint flags, uint pid);
    [DllImport("kernel32.dll")]
    static extern bool Process32FirstW(SafeFileHandle snapshot, ref Entry entry);
    [DllImport("kernel32.dll")]
    static extern bool Process32NextW(SafeFileHandle snapshot, ref Entry entry);

    public static IEnumerable<(int Pid, int Parent, string Name)> Read()
    {
        using var snapshot = CreateToolhelp32Snapshot(2, 0);
        Entry row = new() { Size = Marshal.SizeOf<Entry>() };
        if (snapshot.IsInvalid || !Process32FirstW(snapshot, ref row)) throw new IOException();
        do { yield return (row.Pid, row.Parent, row.Name); } while (Process32NextW(snapshot, ref row));
    }
}

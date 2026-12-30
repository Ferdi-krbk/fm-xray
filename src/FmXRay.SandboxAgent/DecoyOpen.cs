using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;

// A level-one oplock breaks on a competing open even when NTFS defers access
// timestamps. Closing the handle releases the waiting opener. No PID is implied.
internal sealed class DecoyOpen : IDisposable
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share,
        nint security, FileMode mode, uint flags, nint template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle file, uint control, nint input,
        int inputLength, nint output, int outputLength, nint returned, nint overlapped);
    [DllImport("kernel32.dll")]
    static extern bool CancelIoEx(SafeFileHandle file, nint overlapped);
    [DllImport("kernel32.dll")]
    static extern bool GetOverlappedResult(SafeFileHandle file, nint overlapped, out uint count, bool wait);

    readonly SafeFileHandle file;
    readonly ManualResetEvent complete = new(false);
    readonly nint state;
    bool armed;
    DecoyOpen(SafeFileHandle handle)
    {
        file = handle;
        var data = new NativeOverlapped { EventHandle = complete.SafeWaitHandle.DangerousGetHandle() };
        state = Marshal.AllocHGlobal(Marshal.SizeOf<NativeOverlapped>());
        Marshal.StructureToPtr(data, state, false);
    }
    public static DecoyOpen? Arm(string path)
    {
        var handle = CreateFileW(path, 0x80000000, FileShare.ReadWrite | FileShare.Delete, 0, FileMode.Open, 0x40000000, 0);
        if (handle.IsInvalid) { handle.Dispose(); return null; }
        var monitor = new DecoyOpen(handle);
        const uint requestLevel1 = 0x00090000;
        if (!DeviceIoControl(handle, requestLevel1, 0, 0, 0, 0, 0, monitor.state) && Marshal.GetLastWin32Error() == 997)
        {
            monitor.armed = true;
            return monitor;
        }
        monitor.Dispose();
        return null;
    }
    public bool Broken => complete.WaitOne(0) && GetOverlappedResult(file, state, out _, false);
    public void Dispose()
    {
        if (armed)
        {
            CancelIoEx(file, state);
            GetOverlappedResult(file, state, out _, true);
        }
        file.Dispose();
        complete.Dispose();
        Marshal.FreeHGlobal(state);
    }
}

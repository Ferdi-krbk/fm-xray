using System.Runtime.InteropServices;
using System.Text;

// Restart Manager is a supplementary signal for persistent opens. It cannot see
// a short read between polls and does not distinguish reading from writing.
internal static class DecoyLocks
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Owner
    {
        public int Pid;
        public System.Runtime.InteropServices.ComTypes.FILETIME Started;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Name;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string Service;
        public uint Type, Status, Session, Restartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern uint RmStartSession(out uint session, uint flags, StringBuilder key);
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern uint RmRegisterResources(uint session, uint count, [In] string[] files,
        uint processCount, nint processes, uint serviceCount, nint services);
    [DllImport("rstrtmgr.dll")]
    static extern uint RmGetList(uint session, out uint needed, ref uint count, [Out] Owner[] owners, out uint reason);
    [DllImport("rstrtmgr.dll")]
    static extern uint RmEndSession(uint session);

    public static async Task Poll(string[] files, Action<int> onLock, CancellationToken token)
    {
        if (RmStartSession(out uint session, 0, new StringBuilder(33)) != 0)
            throw new IOException();
        try
        {
            if (RmRegisterResources(session, (uint)files.Length, files, 0, 0, 0, 0) != 0)
                throw new IOException();
            var owners = new Owner[64];
            while (!token.IsCancellationRequested)
            {
                uint count = (uint)owners.Length;
                if (RmGetList(session, out _, ref count, owners, out _) != 0)
                    throw new IOException();
                for (int i = 0; i < count; i++) onLock(owners[i].Pid);
                await Task.Delay(750, token);
            }
        }
        finally { RmEndSession(session); }
    }
}

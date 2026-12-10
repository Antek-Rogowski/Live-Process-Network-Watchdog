// WatchdogNative.cs
// Cienka warstwa P/Invoke dla demona Watchdog. Kompilowana przez Add-Type.
// UWAGA: Windows PowerShell 5.1 uzywa kompilatora C# 5 - bez nowszej skladni
//        (brak "?.", "$\"...\"", "nameof"). Plik tylko ASCII.

using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace Watchdog.Native
{
    /// <summary>Polaczenie TCP wraz z PID wlasciciela.</summary>
    public class TcpEntry
    {
        public int ProcessId;
        public string RemoteAddress;
        public int RemotePort;
        public int State;
    }

    /// <summary>Wpis z migawki procesow (Toolhelp32).</summary>
    public class ProcessEntry
    {
        public int ProcessId;
        public int ParentProcessId;
        public string Name;
    }

    /// <summary>Liczniki zapisu procesu (jedna probka).</summary>
    public class IoEntry
    {
        public int ProcessId;
        public string Name;
        public ulong WriteOps;
        public ulong WriteBytes;
    }

    /// <summary>Wynik operacji na procesie (suspend / resume / kill).</summary>
    public class ActionResult
    {
        public bool Ok;
        public string Code;   // Done, AccessDenied, NotFound, PidReused, OpenFailed, NtError
        public int Status;    // NTSTATUS albo kod bledu Win32
    }

    public static class NativeMethods
    {
        private const uint PROCESS_TERMINATE = 0x0001;
        private const uint PROCESS_SUSPEND_RESUME = 0x0800;
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const int ERROR_ACCESS_DENIED = 5;
        private const int ERROR_INVALID_PARAMETER = 87;
        private const int ERROR_INSUFFICIENT_BUFFER = 122;
        private const int AF_INET = 2;
        private const int AF_INET6 = 23;
        private const int TCP_TABLE_OWNER_PID_ALL = 5;
        private const int STATE_SYN_SENT = 3;
        private const int STATE_ESTABLISHED = 5;
        private const uint TH32CS_SNAPPROCESS = 0x00000002;

        // ---------- importy ----------

        [DllImport("ntdll.dll")]
        private static extern int NtSuspendProcess(IntPtr processHandle);

        [DllImport("ntdll.dll")]
        private static extern int NtResumeProcess(IntPtr processHandle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inheritHandle, int processId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(IntPtr processHandle, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(IntPtr processHandle, out long creation, out long exit, out long kernel, out long user);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessIoCounters(IntPtr processHandle, out IoCounters counters);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageName(IntPtr processHandle, int flags, StringBuilder exeName, ref int size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

        [DllImport("kernel32.dll", EntryPoint = "Process32FirstW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool Process32First(IntPtr snapshot, ref ProcessEntry32 entry);

        [DllImport("kernel32.dll", EntryPoint = "Process32NextW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool Process32Next(IntPtr snapshot, ref ProcessEntry32 entry);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int family, int tableClass, uint reserved);

        [StructLayout(LayoutKind.Sequential)]
        private struct IoCounters
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ProcessEntry32
        {
            public uint Size;
            public uint Usage;
            public uint ProcessId;
            public IntPtr DefaultHeapId;
            public uint ModuleId;
            public uint Threads;
            public uint ParentProcessId;
            public int PriorityClassBase;
            public uint Flags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string ExeFile;
        }

        // ---------- operacje na procesie ----------

        /// <summary>Wstrzymuje wszystkie watki procesu (NtSuspendProcess).</summary>
        public static ActionResult Suspend(int processId, long expectedStartTime)
        {
            return Execute(processId, expectedStartTime, 0);
        }

        /// <summary>Wznawia proces (NtResumeProcess).</summary>
        public static ActionResult Resume(int processId, long expectedStartTime)
        {
            return Execute(processId, expectedStartTime, 1);
        }

        /// <summary>Konczy proces (TerminateProcess).</summary>
        public static ActionResult Kill(int processId, long expectedStartTime)
        {
            return Execute(processId, expectedStartTime, 2);
        }

        // operation: 0 = suspend, 1 = resume, 2 = kill
        // expectedStartTime = 0 oznacza "nie sprawdzaj" (ochrona przed ponownym uzyciem PID).
        private static ActionResult Execute(int processId, long expectedStartTime, int operation)
        {
            uint access = PROCESS_QUERY_LIMITED_INFORMATION;
            if (operation == 2) { access |= PROCESS_TERMINATE; } else { access |= PROCESS_SUSPEND_RESUME; }

            IntPtr handle = OpenProcess(access, false, processId);
            if (handle == IntPtr.Zero)
            {
                int error = Marshal.GetLastWin32Error();
                string code = "OpenFailed";
                if (error == ERROR_ACCESS_DENIED) { code = "AccessDenied"; }
                if (error == ERROR_INVALID_PARAMETER) { code = "NotFound"; }
                return Result(false, code, error);
            }

            try
            {
                if (expectedStartTime != 0 && QueryStartTime(handle) != expectedStartTime)
                {
                    return Result(false, "PidReused", 0);
                }

                int status = 0;
                if (operation == 0) { status = NtSuspendProcess(handle); }
                else if (operation == 1) { status = NtResumeProcess(handle); }
                else if (!TerminateProcess(handle, 1)) { status = Marshal.GetLastWin32Error(); }

                if (status == 0) { return Result(true, "Done", 0); }
                return Result(false, "NtError", status);
            }
            finally
            {
                CloseHandle(handle);
            }
        }

        private static ActionResult Result(bool ok, string code, int status)
        {
            ActionResult r = new ActionResult();
            r.Ok = ok;
            r.Code = code;
            r.Status = status;
            return r;
        }

        private static long QueryStartTime(IntPtr handle)
        {
            long creation, exit, kernel, user;
            if (!GetProcessTimes(handle, out creation, out exit, out kernel, out user)) { return 0; }
            return creation;
        }

        // ---------- informacje o procesie ----------

        /// <summary>Czas utworzenia procesu (FILETIME) albo 0, gdy proces nie istnieje / brak dostepu.</summary>
        public static long GetStartTime(int processId)
        {
            IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, processId);
            if (handle == IntPtr.Zero) { return 0; }
            try { return QueryStartTime(handle); }
            finally { CloseHandle(handle); }
        }

        /// <summary>Pelna sciezka pliku exe albo pusty tekst.</summary>
        public static string GetImagePath(int processId)
        {
            IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, processId);
            if (handle == IntPtr.Zero) { return string.Empty; }
            try
            {
                StringBuilder buffer = new StringBuilder(1024);
                int size = buffer.Capacity;
                if (QueryFullProcessImageName(handle, 0, buffer, ref size)) { return buffer.ToString(); }
                return string.Empty;
            }
            finally { CloseHandle(handle); }
        }

        // ---------- migawka procesow ----------

        public static ProcessEntry[] GetProcessSnapshot()
        {
            List<ProcessEntry> list = new List<ProcessEntry>();
            IntPtr snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snapshot == new IntPtr(-1)) { return list.ToArray(); }
            try
            {
                ProcessEntry32 entry = new ProcessEntry32();
                entry.Size = (uint)Marshal.SizeOf(typeof(ProcessEntry32));
                bool more = Process32First(snapshot, ref entry);
                while (more)
                {
                    ProcessEntry item = new ProcessEntry();
                    item.ProcessId = (int)entry.ProcessId;
                    item.ParentProcessId = (int)entry.ParentProcessId;
                    item.Name = entry.ExeFile;
                    list.Add(item);
                    more = Process32Next(snapshot, ref entry);
                }
            }
            finally { CloseHandle(snapshot); }
            return list.ToArray();
        }

        // ---------- liczniki I/O ----------

        /// <summary>Jedna probka licznikow zapisu wszystkich dostepnych procesow.</summary>
        public static IoEntry[] SampleWriteCounters()
        {
            List<IoEntry> list = new List<IoEntry>();
            foreach (ProcessEntry process in GetProcessSnapshot())
            {
                if (process.ProcessId <= 4) { continue; }
                IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, process.ProcessId);
                if (handle == IntPtr.Zero) { continue; }
                try
                {
                    IoCounters counters;
                    if (!GetProcessIoCounters(handle, out counters)) { continue; }
                    IoEntry item = new IoEntry();
                    item.ProcessId = process.ProcessId;
                    item.Name = process.Name;
                    item.WriteOps = counters.WriteOperationCount;
                    item.WriteBytes = counters.WriteTransferCount;
                    list.Add(item);
                }
                finally { CloseHandle(handle); }
            }
            return list.ToArray();
        }

        // ---------- tablica polaczen TCP ----------

        /// <summary>Polaczenia IPv4 i IPv6 w stanach SYN_SENT i ESTABLISHED.</summary>
        public static TcpEntry[] GetTcpConnections()
        {
            List<TcpEntry> list = new List<TcpEntry>();
            ReadTcpTable(AF_INET, list);
            ReadTcpTable(AF_INET6, list);
            return list.ToArray();
        }

        private static void ReadTcpTable(int family, List<TcpEntry> list)
        {
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, TCP_TABLE_OWNER_PID_ALL, 0);

            // Tablica moze urosnac miedzy wywolaniami - kilka prob.
            for (int attempt = 0; attempt < 3; attempt++)
            {
                size += 512;
                IntPtr buffer = Marshal.AllocHGlobal(size);
                try
                {
                    uint result = GetExtendedTcpTable(buffer, ref size, false, family, TCP_TABLE_OWNER_PID_ALL, 0);
                    if (result == 0)
                    {
                        ParseTcpTable(buffer, family, list);
                        return;
                    }
                    if (result != ERROR_INSUFFICIENT_BUFFER) { return; }
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
        }

        private static void ParseTcpTable(IntPtr buffer, int family, List<TcpEntry> list)
        {
            int count = Marshal.ReadInt32(buffer);
            int rowSize = (family == AF_INET) ? 24 : 56;

            for (int i = 0; i < count; i++)
            {
                IntPtr row = IntPtr.Add(buffer, 4 + i * rowSize);
                TcpEntry entry = new TcpEntry();

                if (family == AF_INET)
                {
                    entry.State = Marshal.ReadInt32(row, 0);
                    long address = (uint)Marshal.ReadInt32(row, 12);
                    entry.RemoteAddress = new IPAddress(address).ToString();
                    entry.RemotePort = DecodePort(Marshal.ReadInt32(row, 16));
                    entry.ProcessId = Marshal.ReadInt32(row, 20);
                }
                else
                {
                    byte[] address = new byte[16];
                    Marshal.Copy(IntPtr.Add(row, 24), address, 0, 16);
                    entry.RemoteAddress = new IPAddress(address).ToString();
                    entry.RemotePort = DecodePort(Marshal.ReadInt32(row, 44));
                    entry.State = Marshal.ReadInt32(row, 48);
                    entry.ProcessId = Marshal.ReadInt32(row, 52);
                }

                if (entry.State == STATE_SYN_SENT || entry.State == STATE_ESTABLISHED) { list.Add(entry); }
            }
        }

        // Port w tablicy jest w kolejnosci sieciowej (big-endian) w mlodszych 16 bitach.
        private static int DecodePort(int raw)
        {
            int value = raw & 0xFFFF;
            return ((value & 0xFF) << 8) | ((value >> 8) & 0xFF);
        }
    }
}

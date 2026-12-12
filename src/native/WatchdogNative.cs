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

    /// <summary>Wpis z migawki procesow (StartTime = FILETIME utworzenia, 0 gdy nieznany).</summary>
    public class ProcessEntry
    {
        public int ProcessId;
        public int ParentProcessId;
        public string Name;
        public long StartTime;
    }

    /// <summary>Proces o duzym tempie zapisow w ostatnim okresie probkowania.</summary>
    public class IoRate
    {
        public int ProcessId;
        public string Name;
        public double WriteOpsPerSec;
        public double WriteBytesPerSec;
    }

    /// <summary>Wynik jednej probki systemu: nowe procesy, zakonczone procesy i procesy z duzym I/O.</summary>
    public class SampleResult
    {
        public ProcessEntry[] Started;
        public int[] Exited;
        public IoRate[] Busy;
    }

    /// <summary>Wynik operacji na procesie (suspend / resume / kill).</summary>
    public class ActionResult
    {
        public bool Ok;
        public string Code;   // Done, AccessDenied, NotFound, PidReused, OpenFailed, NtError
        public int Status;    // NTSTATUS albo kod bledu Win32
    }

    /// <summary>
    /// Probkuje caly system jednym wywolaniem NtQuerySystemInformation (ok. 3-5 ms) i sam liczy roznice
    /// miedzy probkami, wiec PowerShell dostaje tylko garstke wynikow, a nie liste ~350 procesow.
    /// </summary>
    public class SystemSampler : IDisposable
    {
        private class Tracked
        {
            public long CreateTime;
            public string Name;
            public ulong WriteOps;
            public ulong WriteBytes;
            public int Generation;
        }

        private readonly Dictionary<int, Tracked> known = new Dictionary<int, Tracked>();
        private readonly System.Diagnostics.Stopwatch clock = System.Diagnostics.Stopwatch.StartNew();
        private IntPtr buffer = IntPtr.Zero;
        private int bufferSize = 0;
        private long lastMs = -1;
        private int generation = 0;
        private bool seeded = false;

        public SystemSampler()
        {
            if (IntPtr.Size != 8) { throw new NotSupportedException("SystemSampler wymaga 64-bitowego procesu (uzyj 64-bitowego PowerShella)."); }
        }

        /// <param name="floorOpsPerSec">Procesy ponizej tego tempa zapisow nie trafiaja do wyniku.</param>
        public SampleResult Sample(double floorOpsPerSec)
        {
            NativeMethods.FillProcessInformation(ref buffer, ref bufferSize);

            long nowMs = clock.ElapsedMilliseconds;
            double seconds = (lastMs < 0) ? 0.0 : (nowMs - lastMs) / 1000.0;
            lastMs = nowMs;
            generation++;

            List<ProcessEntry> started = new List<ProcessEntry>();
            List<IoRate> busy = new List<IoRate>();
            long offset = 0;
            while (true)
            {
                IntPtr entry = new IntPtr(buffer.ToInt64() + offset);
                int next = Marshal.ReadInt32(entry, 0);
                int processId = (int)Marshal.ReadInt64(entry, 80);
                if (processId > 4) { Track(entry, processId, seconds, floorOpsPerSec, started, busy); }
                if (next == 0) { break; }
                offset += next;
            }

            List<int> exited = new List<int>();
            foreach (KeyValuePair<int, Tracked> pair in known)
            {
                if (pair.Value.Generation != generation) { exited.Add(pair.Key); }
            }
            foreach (int processId in exited) { known.Remove(processId); }

            seeded = true;
            SampleResult result = new SampleResult();
            result.Started = started.ToArray();
            result.Exited = exited.ToArray();
            result.Busy = busy.ToArray();
            return result;
        }

        private void Track(IntPtr entry, int processId, double seconds, double floorOpsPerSec, List<ProcessEntry> started, List<IoRate> busy)
        {
            long createTime = Marshal.ReadInt64(entry, 32);
            ulong writeOps = (ulong)Marshal.ReadInt64(entry, 216);
            ulong writeBytes = (ulong)Marshal.ReadInt64(entry, 240);

            Tracked state;
            bool isNew = !known.TryGetValue(processId, out state) || state.CreateTime != createTime;   // inny czas startu = PID uzyty ponownie
            if (isNew)
            {
                state = new Tracked();
                state.CreateTime = createTime;
                state.Name = NativeMethods.ReadImageName(entry);
                known[processId] = state;
                if (seeded)
                {
                    ProcessEntry item = new ProcessEntry();
                    item.ProcessId = processId;
                    item.ParentProcessId = (int)Marshal.ReadInt64(entry, 88);
                    item.Name = state.Name;
                    item.StartTime = createTime;
                    started.Add(item);
                }
            }
            else if (seconds > 0)
            {
                double deltaOps = (writeOps >= state.WriteOps) ? (double)(writeOps - state.WriteOps) : 0.0;
                double rate = deltaOps / seconds;
                if (rate >= floorOpsPerSec)
                {
                    IoRate io = new IoRate();
                    io.ProcessId = processId;
                    io.Name = state.Name;
                    io.WriteOpsPerSec = rate;
                    io.WriteBytesPerSec = (writeBytes >= state.WriteBytes) ? (double)(writeBytes - state.WriteBytes) / seconds : 0.0;
                    busy.Add(io);
                }
            }

            state.WriteOps = writeOps;
            state.WriteBytes = writeBytes;
            state.Generation = generation;
        }

        public void Dispose()
        {
            if (buffer != IntPtr.Zero) { Marshal.FreeHGlobal(buffer); buffer = IntPtr.Zero; }
            GC.SuppressFinalize(this);
        }

        ~SystemSampler() { Dispose(); }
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
        private const int SystemProcessInformation = 5;
        private const int STATUS_INFO_LENGTH_MISMATCH = unchecked((int)0xC0000004);

        // ---------- importy ----------

        [DllImport("ntdll.dll")]
        private static extern int NtSuspendProcess(IntPtr processHandle);

        [DllImport("ntdll.dll")]
        private static extern int NtResumeProcess(IntPtr processHandle);

        [DllImport("ntdll.dll")]
        private static extern int NtQuerySystemInformation(int infoClass, IntPtr buffer, int length, out int returnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inheritHandle, int processId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(IntPtr processHandle, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetProcessTimes(IntPtr processHandle, out long creation, out long exit, out long kernel, out long user);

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

        /// <summary>
        /// Lista procesow (PID, PID rodzica, nazwa, czas startu). Na x64 jednym wywolaniem
        /// NtQuerySystemInformation, inaczej przez Toolhelp32 (wolniej, bez czasu startu).
        /// </summary>
        public static ProcessEntry[] GetProcessSnapshot()
        {
            if (IntPtr.Size == 8)
            {
                IntPtr buffer = IntPtr.Zero;
                int size = 0;
                try
                {
                    FillProcessInformation(ref buffer, ref size);
                    return ParseSnapshot(buffer);
                }
                catch (InvalidOperationException) { }
                finally { if (buffer != IntPtr.Zero) { Marshal.FreeHGlobal(buffer); } }
            }
            return SnapshotViaToolhelp();
        }

        // Uklad SYSTEM_PROCESS_INFORMATION na x64: NextEntryOffset @0, CreateTime @32, ImageName(UNICODE_STRING) @56,
        // UniqueProcessId @80, InheritedFromUniqueProcessId @88, WriteOperationCount @216, WriteTransferCount @240.
        internal static void FillProcessInformation(ref IntPtr buffer, ref int size)
        {
            if (buffer == IntPtr.Zero)
            {
                size = 1024 * 1024;
                buffer = Marshal.AllocHGlobal(size);
            }
            for (int attempt = 0; attempt < 6; attempt++)
            {
                int needed;
                int status = NtQuerySystemInformation(SystemProcessInformation, buffer, size, out needed);
                if (status == 0) { return; }
                if (status != STATUS_INFO_LENGTH_MISMATCH)
                {
                    throw new InvalidOperationException("NtQuerySystemInformation: 0x" + status.ToString("X"));
                }
                Marshal.FreeHGlobal(buffer);
                size = Math.Max(size * 2, needed + 65536);
                buffer = Marshal.AllocHGlobal(size);
            }
            throw new InvalidOperationException("NtQuerySystemInformation: bufor ciagle za maly");
        }

        internal static string ReadImageName(IntPtr entry)
        {
            int bytes = (ushort)Marshal.ReadInt16(entry, 56);
            IntPtr text = Marshal.ReadIntPtr(entry, 64);
            if (bytes == 0 || text == IntPtr.Zero) { return string.Empty; }
            return Marshal.PtrToStringUni(text, bytes / 2);
        }

        private static ProcessEntry[] ParseSnapshot(IntPtr buffer)
        {
            List<ProcessEntry> list = new List<ProcessEntry>();
            long offset = 0;
            while (true)
            {
                IntPtr entry = new IntPtr(buffer.ToInt64() + offset);
                int next = Marshal.ReadInt32(entry, 0);
                int processId = (int)Marshal.ReadInt64(entry, 80);
                if (processId > 4)
                {
                    ProcessEntry item = new ProcessEntry();
                    item.ProcessId = processId;
                    item.ParentProcessId = (int)Marshal.ReadInt64(entry, 88);
                    item.Name = ReadImageName(entry);
                    item.StartTime = Marshal.ReadInt64(entry, 32);
                    list.Add(item);
                }
                if (next == 0) { break; }
                offset += next;
            }
            return list.ToArray();
        }

        private static ProcessEntry[] SnapshotViaToolhelp()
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

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace DnsSecurityCore
{
    public static class ProcessResolver
    {
        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedUdpTable(IntPtr pUdpTable, ref int dwOutBufLen, bool sort, int ipVersion, int tblClass, uint reserved);

        private const int AF_INET = 2;
        private const int UDP_TABLE_OWNER_PID = 1;

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_UDPROW_OWNER_PID
        {
            public uint localAddr;
            public uint localPort;
            public uint owningPid;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MIB_UDPTABLE_OWNER_PID
        {
            public uint dwNumEntries;
            public MIB_UDPROW_OWNER_PID table;
        }

        public static (int pid, string processName) GetProcessByLocalPort(int localPort)
        {
            int bufferSize = 0;
            GetExtendedUdpTable(IntPtr.Zero, ref bufferSize, true, AF_INET, UDP_TABLE_OWNER_PID, 0);
            IntPtr udpTablePtr = IntPtr.Zero;
            try
            {
                IntPtr ptr = Marshal.AllocHGlobal(bufferSize);
                try
                {
                    uint result = GetExtendedUdpTable(ptr, ref bufferSize, true, AF_INET, UDP_TABLE_OWNER_PID, 0);
                    if (result != 0) return (0, "Unknown");

                    var table = Marshal.PtrToStructure<MIB_UDPTABLE_OWNER_PID>(ptr);
                    long rowPtr = ptr.ToInt64() + 4; // Skip dwNumEntries (4 bytes)

                    for (int i = 0; i < table.dwNumEntries; i++)
                    {
                        var row = Marshal.PtrToStructure<MIB_UDPROW_OWNER_PID>(new IntPtr(rowPtr));
                        ushort port = htons((ushort)row.localPort);

                        if (port == localPort)
                        {
                            int pid = (int)row.owningPid;
                            try
                            {
                                var proc = Process.GetProcessById(pid);
                                return (pid, proc.ProcessName);
                            }
                            catch
                            {
                                return (pid, "Unknown");
                            }
                        }

                        rowPtr += Marshal.SizeOf<MIB_UDPROW_OWNER_PID>();
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(ptr);
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error resolving UDP process: {ex.Message}");
            }

            return (0, "System");
        }

        private static ushort htons(ushort val)
        {
            return (ushort)((val << 8) & 0xFF00 | (val >> 8) & 0x00FF);
        }
    }
}

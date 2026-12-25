using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Buffers.Binary;

namespace Eclusa.Windows.NetStat
{
    public static class NetStat
    {
        public static ushort NetworkToHostByteOrder(ushort val)
        {
            return BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(val) : val;
        }

        public static List<TcpRow> GetTcpRows()
        {
            var rows = new List<TcpRow>();
            AddRows<NativeMethods.Tcp4Row, TcpRow>(rows, GetTcpTable, NativeMethods.AfInet, row => new TcpRow(row));
            AddRows<NativeMethods.Tcp6Row, TcpRow>(rows, GetTcpTable, NativeMethods.AfInet6, row => new TcpRow(row));
            return rows;
        }

        public static List<UdpRow> GetUdpRows()
        {
            var rows = new List<UdpRow>();
            AddRows<NativeMethods.Udp4Row, UdpRow>(rows, GetUdpTable, NativeMethods.AfInet, row => new UdpRow(row));
            AddRows<NativeMethods.Udp6Row, UdpRow>(rows, GetUdpTable, NativeMethods.AfInet6, row => new UdpRow(row));
            return rows;
        }

        private delegate uint GetTable(IntPtr table, ref int length, int ipVersion);

        private static uint GetTcpTable(IntPtr table, ref int length, int ipVersion)
        {
            return NativeMethods.GetExtendedTcpTable(table, ref length, false, ipVersion, NativeMethods.TcpTableType.OwnerPidAll, 0);
        }

        private static uint GetUdpTable(IntPtr table, ref int length, int ipVersion)
        {
            return NativeMethods.GetExtendedUdpTable(table, ref length, false, ipVersion, NativeMethods.UdpTableType.OwnerPid, 0);
        }

        // A table is the number of rows, as 32 bits, and then the rows.
        private static void AddRows<TNative, TRow>(List<TRow> rows, GetTable getTable, int ipVersion, Func<TNative, TRow> convert) where TNative : struct
        {
            int length = 0;
            if (getTable(IntPtr.Zero, ref length, ipVersion) == 0)
                return;

            length *= 2;    // account for possible new entries between calls to get the table
            using var table = new AllocHLocalSafeHandle(length);
            IntPtr tablePtr = table.DangerousGetHandle();
            if (getTable(tablePtr, ref length, ipVersion) != 0)
                return;

            int count = Marshal.ReadInt32(tablePtr);
            IntPtr rowPtr = tablePtr + sizeof(uint);
            int rowSize = Marshal.SizeOf<TNative>();
            for (int i = 0; i < count; ++i)
            {
                rows.Add(convert(Marshal.PtrToStructure<TNative>(rowPtr)));
                rowPtr += rowSize;
            }
        }
    }
}

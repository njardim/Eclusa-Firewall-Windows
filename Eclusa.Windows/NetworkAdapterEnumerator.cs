using Eclusa.Utilities;
using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;
using System.Security;

namespace Eclusa.Windows
{
    /// <summary>
    /// Direct P/Invoke wrapper for GetAdaptersAddresses.
    /// Replaces NetworkInterface.GetAllNetworkInterfaces() which leaks ~15KB of
    /// native memory per call through iphlpapi!GetPerAdapterInfo -> DNSAPI!Dns_AllocZero.
    /// See: Unity issue UUM-52888, dotnet/runtime#50323.
    /// </summary>
    public static class NetworkAdapterEnumerator
    {
        [SuppressUnmanagedCodeSecurity]
        private static class SafeNativeMethods
        {
            [DllImport("iphlpapi.dll")]
            internal static extern uint GetAdaptersAddresses(
            uint Family, uint Flags, IntPtr Reserved,
            IntPtr AdapterAddresses, ref uint SizePointer);

            [DllImport("iphlpapi.dll")]
            internal static extern uint GetInterfaceInfo(IntPtr pIfTable, ref uint dwOutBufLen);

            [DllImport("iphlpapi.dll", CharSet = CharSet.Unicode)]
            internal static extern uint IpRenewAddress(ref IP_ADAPTER_INDEX_MAP AdapterInfo);
        }

        private const uint AF_UNSPEC = 0;
        private const uint GAA_FLAG_INCLUDE_GATEWAYS = 0x0080;
        private const uint IP_ADAPTER_DHCP_ENABLED = 0x0004;
        private const uint ERROR_BUFFER_OVERFLOW = 111;
        private const uint ERROR_INSUFFICIENT_BUFFER = 122;
        private const uint ERROR_NO_DATA = 232;
        private const uint ERROR_ADDRESS_NOT_ASSOCIATED = 1228;
        private const uint ERROR_SUCCESS = 0;
        private const int IF_OPER_STATUS_UP = 1;
        private const short FAMILY_INET = 2;
        private const short FAMILY_INET6 = 23;

        #region Native structs - layout computed by CLR, no manual offsets

        [StructLayout(LayoutKind.Sequential)]
        private struct SOCKET_ADDRESS
        {
            public IntPtr lpSockaddr;
            public int iSockaddrLength;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IP_ADAPTER_ADDRESSES
        {
            public ulong Alignment;     // Length, then IfIndex in the upper half
            public IntPtr Next;
            public IntPtr AdapterName;
            public IntPtr FirstUnicastAddress;
            public IntPtr FirstAnycastAddress;
            public IntPtr FirstMulticastAddress;
            public IntPtr FirstDnsServerAddress;
            public IntPtr DnsSuffix;
            public IntPtr Description;
            public IntPtr FriendlyName;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
            public byte[] PhysicalAddress;
            public uint PhysicalAddressLength;
            public uint Flags;
            public uint Mtu;
            public uint IfType;
            public int OperStatus;
            public uint Ipv6IfIndex;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public uint[] ZoneIndices;
            public IntPtr FirstPrefix;
            public ulong TransmitLinkSpeed;
            public ulong ReceiveLinkSpeed;
            public IntPtr FirstWinsServerAddress;
            public IntPtr FirstGatewayAddress;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct IP_ADAPTER_INDEX_MAP
        {
            public uint Index;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
            public string Name;
        }

        /// <summary>
        /// Common prefix of IP_ADAPTER_GATEWAY_ADDRESS_LH and IP_ADAPTER_DNS_SERVER_ADDRESS_XP
        /// (32 bytes on 64-bit, 24 bytes on 32-bit). These nodes are half the size of
        /// IP_ADAPTER_UNICAST_ADDRESS_LH, so they must never be marshalled as the unicast struct.
        /// </summary>
        [StructLayout(LayoutKind.Sequential)]
        private struct IP_ADAPTER_ADDRESS_HEADER
        {
            public ulong Alignment;
            public IntPtr Next;
            public SOCKET_ADDRESS Address;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IP_ADAPTER_UNICAST_ADDRESS
        {
            public ulong Alignment;
            public IntPtr Next;
            public SOCKET_ADDRESS Address;
            public int PrefixOrigin;
            public int SuffixOrigin;
            public int DadState;
            public uint ValidLifetime;
            public uint PreferredLifetime;
            public uint LeaseLifetime;
            public byte OnLinkPrefixLength;
        }

        #endregion

        public static bool EnumerateActiveAdapters(
            out HashSet<IpAddrMask> unicastAddresses,
            out HashSet<IpAddrMask> gatewayAddresses,
            out HashSet<IpAddrMask> dnsAddresses)
        {
            var unicast = unicastAddresses = new HashSet<IpAddrMask>();
            var gateway = gatewayAddresses = new HashSet<IpAddrMask>();
            var dns = dnsAddresses = new HashSet<IpAddrMask>();

            return ForEachActiveAdapter(adapter =>
            {
                ReadUnicastAddresses(adapter.FirstUnicastAddress, unicast);
                ReadHostAddresses(adapter.FirstGatewayAddress, gateway);
                ReadHostAddresses(adapter.FirstDnsServerAddress, dns);
            });
        }

        /// <summary>
        /// Whether an adapter with these addresses is still without the IPv4 address that DHCP should have given it: Windows
        /// gives itself one in 169.254.0.0/16 when nobody answers.
        /// </summary>
        public static bool LacksAddress(IEnumerable<IpAddrMask> addresses)
        {
            foreach (IpAddrMask entry in addresses)
            {
                if ((entry.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) && !entry.IsLinkLocal)
                    return false;
            }
            return true;
        }

        /// <summary>
        /// Asks for an address for every connected adapter that should get one from DHCP and has none. If Windows is still
        /// waiting for an answer to an earlier request, it asks when that wait ends, which can take half a minute. Returns when
        /// each adapter was answered or gave up.
        /// </summary>
        public static void RenewMissingAddresses()
        {
            var missing = new HashSet<uint>();
            ForEachActiveAdapter(adapter =>
            {
                var addresses = new HashSet<IpAddrMask>();
                ReadUnicastAddresses(adapter.FirstUnicastAddress, addresses);
                if (((adapter.Flags & IP_ADAPTER_DHCP_ENABLED) != 0) && LacksAddress(addresses))
                    missing.Add((uint)(adapter.Alignment >> 32));
            });
            if (missing.Count == 0)
                return;

            uint size = 0;
            if (SafeNativeMethods.GetInterfaceInfo(IntPtr.Zero, ref size) != ERROR_INSUFFICIENT_BUFFER)
                return;     // no adapters

            using var buffer = SafeHGlobalHandle.Alloc(size);
            IntPtr table = buffer.DangerousGetHandle();
            if (SafeNativeMethods.GetInterfaceInfo(table, ref size) != ERROR_SUCCESS)
                return;

            // IP_INTERFACE_INFO: the number of adapters, then one IP_ADAPTER_INDEX_MAP for each.
            int count = Marshal.ReadInt32(table);
            for (int i = 0; i < count; ++i)
            {
                var adapter = Marshal.PtrToStructure<IP_ADAPTER_INDEX_MAP>(IntPtr.Add(table, sizeof(int) + i * Marshal.SizeOf<IP_ADAPTER_INDEX_MAP>()));
                if (missing.Contains(adapter.Index))
                    SafeNativeMethods.IpRenewAddress(ref adapter);     // no answer: Windows goes on asking, as before
            }
        }

        private static bool ForEachActiveAdapter(Action<IP_ADAPTER_ADDRESSES> read)
        {
            uint size = 15 * 1024;    // starting size of 15 KiB recommended by Microsoft to reduce chances of retries
            const int MAX_ALLOCATION_RETRIES = 3;
            using var buffer = SafeHGlobalHandle.Alloc(size);
            for (int i = 0; i < MAX_ALLOCATION_RETRIES; ++i)
            {
                uint result = SafeNativeMethods.GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS, IntPtr.Zero, buffer.DangerousGetHandle(), ref size);
                switch (result)
                {
                    case ERROR_SUCCESS:
                        {
                            IntPtr adapterPtr = buffer.DangerousGetHandle();
                            while (adapterPtr != IntPtr.Zero)
                            {
                                var adapter = Marshal.PtrToStructure<IP_ADAPTER_ADDRESSES>(adapterPtr);

                                if (adapter.OperStatus == IF_OPER_STATUS_UP)
                                    read(adapter);

                                adapterPtr = adapter.Next;
                            }

                            return true;
                        }
                    case ERROR_BUFFER_OVERFLOW:
                        // Need larger buffer
                        buffer.ForgetAndResize(size);
                        break;
                    case ERROR_NO_DATA:
                    case ERROR_ADDRESS_NOT_ASSOCIATED:
                        // No IP addresses associated
                        return true;
                    default:
                        // Error condition
                        return false;
                }
            }

            // Ran out of MAX_ALLOCATION_RETRIES
            return false;
        }

        private static void ReadUnicastAddresses(IntPtr ptr, HashSet<IpAddrMask> result)
        {
            while (ptr != IntPtr.Zero)
            {
                var uni = Marshal.PtrToStructure<IP_ADAPTER_UNICAST_ADDRESS>(ptr);
                var ip = ReadIPAddress(uni.Address.lpSockaddr);
                if (ip != null)
                {
                    // Windows reports 255 (or another out-of-range value) when the on-link prefix is unknown;
                    // FromOsPrefix maps such values to a host mask instead of throwing.
                    result.Add(IpAddrMask.FromOsPrefix(ip, uni.OnLinkPrefixLength));
                }
                ptr = uni.Next;
            }
        }

        // Gateway and DNS server lists use the smaller IP_ADAPTER_GATEWAY_ADDRESS_LH /
        // IP_ADAPTER_DNS_SERVER_ADDRESS_XP nodes; only their common header is read to stay inside each node.
        private static void ReadHostAddresses(IntPtr ptr, HashSet<IpAddrMask> result)
        {
            while (ptr != IntPtr.Zero)
            {
                var node = Marshal.PtrToStructure<IP_ADAPTER_ADDRESS_HEADER>(ptr);
                var ip = ReadIPAddress(node.Address.lpSockaddr);
                if (ip != null)
                    result.Add(new IpAddrMask(ip));
                ptr = node.Next;
            }
        }

        private static IPAddress? ReadIPAddress(IntPtr sockAddrPtr)
        {
            if (sockAddrPtr == IntPtr.Zero)
                return null;

            short family = Marshal.ReadInt16(sockAddrPtr, 0);

            if (family == FAMILY_INET)
            {
                // sockaddr_in: family(2) + port(2) + addr(4)
                var addr = new byte[4];
                Marshal.Copy(IntPtr.Add(sockAddrPtr, 4), addr, 0, 4);
                return new IPAddress(addr);
            }

            if (family == FAMILY_INET6)
            {
                // sockaddr_in6: family(2) + port(2) + flowinfo(4) + addr(16) + scope_id(4)
                var addr = new byte[16];
                Marshal.Copy(IntPtr.Add(sockAddrPtr, 8), addr, 0, 16);
                long scopeId = (uint)Marshal.ReadInt32(sockAddrPtr, 24);
                return new IPAddress(addr, scopeId);
            }

            return null;
        }
    }
}

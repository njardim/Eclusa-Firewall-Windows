using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Eclusa.Windows.NetStat;

namespace Eclusa.Tests
{
    [TestClass]
    public class NetStatTests
    {
        [TestMethod]
        public void OpenPorts_AreListedOnceWithTheirProcess()
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                Assert.Inconclusive("Needs Windows.");

            uint ownPid = (uint)Process.GetCurrentProcess().Id;
            foreach (IPAddress address in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
            {
                var listener = new TcpListener(address, 0);
                using var udp = new UdpClient(new IPEndPoint(address, 0));
                try
                {
                    listener.Start();

                    List<TcpRow> tcp = NetStat.GetTcpRows().Where(row => row.LocalEndPoint.Equals(listener.LocalEndpoint)).ToList();
                    Assert.AreEqual(1, tcp.Count, $"TCP {listener.LocalEndpoint}");
                    Assert.AreEqual(ownPid, tcp[0].ProcessId);
                    Assert.AreEqual(TcpState.Listen, tcp[0].State);

                    List<UdpRow> open = NetStat.GetUdpRows().Where(row => row.LocalEndPoint.Equals(udp.Client.LocalEndPoint)).ToList();
                    Assert.AreEqual(1, open.Count, $"UDP {udp.Client.LocalEndPoint}");
                    Assert.AreEqual(ownPid, open[0].ProcessId);
                }
                finally
                {
                    listener.Stop();
                }
            }
        }
    }
}

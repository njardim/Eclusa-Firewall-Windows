using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Eclusa.DatabaseClasses;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Eclusa.Tests
{
    // N-7: a rule's strings are read once, before any filter exists. A permit that cannot be read as written is not
    // installed; a block drops the restriction it cannot read, so that it covers more, never less; every problem is logged.
    [TestClass]
    public class RuleConstructionTests
    {
        private static RuleDef Rule(RuleAction action, Protocol protocol, string? remotePorts = null, string? icmp = null, string? remote = null, string? local = null, string? localPorts = null)
        {
            return new RuleDef
            {
                Name = "test",
                Action = action,
                Protocol = protocol,
                Direction = RuleDirection.InOut,
                RemotePorts = remotePorts,
                LocalPorts = localPorts,
                IcmpTypesAndCodes = icmp,
                RemoteAddresses = remote,
                LocalAddresses = local,
            };
        }

        [TestMethod]
        public void Ports_ReadListsAndRanges()
        {
            void Is(string field, params (ushort, ushort)[] expected)
            {
                Assert.IsTrue(RuleBuild.TryParsePorts(field, out var ports, out string? bad), $"'{field}': {bad}");
                CollectionAssert.AreEqual(expected, ports, field);
            }
            Is("80", (80, 80));
            Is(" 80 , 443 ", (80, 80), (443, 443));
            Is("1000-2000", (1000, 2000));
            Is("1000 - 2000, 3000 -3001", (1000, 2000), (3000, 3001));   // as the parser before RuleBuild read them
            Is("443-80", (80, 443));
            Is("0", (0, 0));
            Is("65535", (65535, 65535));
            Is("1-65535", (1, 65535));
            Is("80,,443", (80, 80), (443, 443));
        }

        [TestMethod]
        public void Ports_RefuseMalformed()
        {
            foreach (string field in new[] { "80-", "-80", "1-2-3", "70000", "http", "80,abc", ",", "8 0", "*,80", "+80", "0x50" })
            {
                Assert.IsFalse(RuleBuild.TryParsePorts(field, out _, out string? bad), field);
                Assert.IsFalse(string.IsNullOrEmpty(bad), $"'{field}' names the entry");
            }
            RuleBuild.TryParsePorts("80,abc", out _, out string? named);
            Assert.AreEqual("abc", named);
        }

        [TestMethod]
        public void Icmp_ReadEntries()
        {
            void Is(string field, params (byte, byte?)[] expected)
            {
                Assert.IsTrue(RuleBuild.TryParseIcmp(field, out var entries, out string? bad), $"'{field}': {bad}");
                CollectionAssert.AreEqual(expected, entries, field);
            }
            Is("8", (8, null));
            Is("3:*", (3, null));
            Is("3:4", (3, 4));
            Is(" 3 : 4 ", (3, 4));
            Is("135,136", (135, null), (136, null));
        }

        [TestMethod]
        public void Icmp_RefuseMalformed()
        {
            foreach (string field in new[] { "x", "8:x", "3:", ":4", "8:1:2", "300", "3:256", ",", "*,8", "*" })
                Assert.IsFalse(RuleBuild.TryParseIcmp(field, out _, out _), field);
        }

        // The pairs a group list allows, a null code list standing for every code.
        private static HashSet<(byte, int)> Expand(IEnumerable<IcmpGroup> groups)
        {
            var pairs = new HashSet<(byte, int)>();
            foreach (IcmpGroup g in groups)
            {
                foreach (byte t in g.Types)
                {
                    if (g.Codes is null)
                        pairs.Add((t, -1));
                    else
                        foreach (byte c in g.Codes)
                            pairs.Add((t, c));
                }
            }
            return pairs;
        }

        private static HashSet<(byte, int)> Declared(IEnumerable<(byte Type, byte? Code)> entries)
        {
            var every = new HashSet<byte>(entries.Where(e => e.Code is null).Select(e => e.Type));
            var pairs = new HashSet<(byte, int)>();
            foreach ((byte t, byte? c) in entries)
                pairs.Add(every.Contains(t) ? (t, -1) : (t, c!.Value));
            return pairs;
        }

        private static List<IcmpGroup> Groups(string field)
        {
            Assert.IsTrue(RuleBuild.TryParseIcmp(field, out var entries, out _), field);
            return RuleBuild.GroupIcmp(entries);
        }

        [TestMethod]
        public void Icmp_GroupsKeepPairsTogether()
        {
            List<IcmpGroup> g = Groups("3:4,11:0");
            Assert.AreEqual(2, g.Count, "a type is never matched with another type's code");
            CollectionAssert.AreEquivalent(new[] { ((byte)3, 4), ((byte)11, 0) }, Expand(g).ToArray());

            g = Groups("3:*,11:0");
            Assert.AreEqual(2, g.Count);
            CollectionAssert.AreEqual(new byte[] { 3 }, g[0].Types);
            Assert.IsNull(g[0].Codes);
            CollectionAssert.AreEqual(new byte[] { 0 }, g[1].Codes);

            g = Groups("3:4,3:1,11:4,11:1");
            Assert.AreEqual(1, g.Count, "types with the same codes share a filter");
            CollectionAssert.AreEqual(new byte[] { 3, 11 }, g[0].Types);
            CollectionAssert.AreEqual(new byte[] { 1, 4 }, g[0].Codes);

            g = Groups("3:4,3:*");
            Assert.AreEqual(1, g.Count);
            Assert.IsNull(g[0].Codes, "every code wins");

            g = Groups("135,136");
            Assert.AreEqual(1, g.Count, "the bundled lists keep one filter, as before");
            CollectionAssert.AreEqual(new byte[] { 135, 136 }, g[0].Types);
            Assert.IsNull(g[0].Codes);
        }

        [TestMethod]
        public void Icmp_GroupsAllowExactlyTheDeclaredPairs()
        {
            var random = new Random(20261229);
            for (int n = 0; n < 500; ++n)
            {
                var entries = new List<(byte Type, byte? Code)>();
                int count = random.Next(1, 9);
                for (int i = 0; i < count; ++i)
                {
                    byte type = (byte)random.Next(0, 6);
                    byte? code = (random.Next(4) == 0) ? null : (byte)random.Next(0, 4);
                    entries.Add((type, code));
                }
                List<IcmpGroup> groups = RuleBuild.GroupIcmp(entries);
                Assert.IsTrue(Expand(groups).SetEquals(Declared(entries)), string.Join(",", entries));
                var types = groups.SelectMany(x => x.Types).ToList();
                Assert.AreEqual(types.Count, types.Distinct().Count(), "no type in two groups");
            }
        }

        [TestMethod]
        public void IcmpErrorLayers_OneFilterPerGroupAndNoneWithPorts()
        {
            CollectionAssert.AreEqual(new IcmpGroup?[] { null }, RuleBuild.IcmpErrorLayerFilters(RuleBuild.Read(Rule(RuleAction.Block, Protocol.Any))).ToArray());
            Assert.AreEqual(2, RuleBuild.IcmpErrorLayerFilters(RuleBuild.Read(Rule(RuleAction.Allow, Protocol.ICMPv4, icmp: "3:4,11:0"))).Count);
            Assert.AreEqual(0, RuleBuild.IcmpErrorLayerFilters(RuleBuild.Read(Rule(RuleAction.Allow, Protocol.Any, localPorts: "80"))).Count, "ICMP has no ports");
        }

        [TestMethod]
        public void Read_PermitWithBadPortsIcmpOrProtocolIsNotInstalled()
        {
            foreach (RuleDef r in new[]
            {
                Rule(RuleAction.Allow, Protocol.TCP, remotePorts: "80,abc"),
                Rule(RuleAction.Allow, Protocol.TCP, remotePorts: ","),
                Rule(RuleAction.Allow, Protocol.ICMPv4, icmp: "8:x"),
                Rule(RuleAction.Allow, Protocol.ICMPv4, icmp: ","),
                Rule(RuleAction.Allow, Protocol.ICMPv4, icmp: "300"),
                Rule(RuleAction.Allow, Protocol.TCP, icmp: "8"),
                Rule(RuleAction.Allow, (Protocol)1030),
            })
            {
                RuleConditions c = RuleBuild.Read(r);
                Assert.IsFalse(c.Install, $"{r.Protocol} {r.RemotePorts} {r.IcmpTypesAndCodes}");
                Assert.AreEqual(1, c.Problems.Count, string.Join(" | ", c.Problems));
                StringAssert.Contains(c.Problems[0], "not installed");
            }

            RuleConditions both = RuleBuild.Read(new RuleDef { Action = RuleAction.Allow, Protocol = Protocol.TCP, ServiceName = "wuauserv", LocalUserSid = "S-1-5-18" });
            Assert.IsFalse(both.Install, "a permit for a service limited to a user cannot be copied to Windows Firewall as it is");
        }

        [TestMethod]
        public void Read_BlockFailsClosed()
        {
            RuleConditions c = RuleBuild.Read(Rule(RuleAction.Block, Protocol.TcpUdp, remotePorts: "4444,abc"));
            Assert.IsTrue(c.Install);
            Assert.IsNull(c.RemotePorts, "the block covers every remote port");
            Assert.AreEqual(1, c.Problems.Count);

            foreach (string bad in new[] { "1.2.3.400", "10.0.0.1,garbage", "," })
            {
                c = RuleBuild.Read(Rule(RuleAction.Block, Protocol.Any, remote: bad));
                Assert.IsTrue(c.Install, bad);
                Assert.IsNull(c.RemoteAddresses, $"remote '{bad}': every address");
                Assert.AreEqual(1, c.Problems.Count, string.Join(" | ", c.Problems));

                c = RuleBuild.Read(Rule(RuleAction.Block, Protocol.Any, local: bad));
                Assert.IsTrue(c.Install, bad);
                Assert.IsNull(c.LocalAddresses, $"local '{bad}': every address");
            }

            c = RuleBuild.Read(Rule(RuleAction.Block, Protocol.ICMPv4, icmp: "3:x"));
            Assert.IsTrue(c.Install);
            Assert.IsNull(c.IcmpGroups);
            Assert.IsNull(c.IcmpTypes);

            c = RuleBuild.Read(Rule(RuleAction.Block, (Protocol)1030));
            Assert.IsTrue(c.Install);
            Assert.IsTrue(c.AnyProtocol, "every protocol");

            c = RuleBuild.Read(Rule(RuleAction.Block, Protocol.TCP, icmp: "8"));
            Assert.IsTrue(c.Install);
            Assert.IsNull(c.IcmpTypes, "an ICMP list that cannot apply does not narrow a block");
        }

        [TestMethod]
        public void Read_PermitAddressesOnlyNarrow()
        {
            RuleConditions c = RuleBuild.Read(Rule(RuleAction.Allow, Protocol.TCP, remote: "10.0.0.1,garbage"));
            Assert.IsTrue(c.Install);
            Assert.AreEqual(1, c.RemoteAddresses!.Count);
            Assert.AreEqual("10.0.0.1", c.RemoteAddresses[0].Mask!.Address.ToString());
            Assert.AreEqual(1, c.Problems.Count);

            c = RuleBuild.Read(Rule(RuleAction.Allow, Protocol.TCP, remote: "garbage"));
            Assert.IsFalse(c.Install, "no address left: the permit would otherwise cover every address");
            c = RuleBuild.Read(Rule(RuleAction.Allow, Protocol.TCP, remote: ","));
            Assert.IsFalse(c.Install);
        }

        [TestMethod]
        public void Read_WellFormedRulesHaveNoProblems()
        {
            foreach (RuleDef r in new[]
            {
                Rule(RuleAction.Allow, Protocol.UDP, remote: "LocalSubnet,239.255.255.250"),
                Rule(RuleAction.Allow, Protocol.UDP, remote: "DNS", remotePorts: "53"),
                Rule(RuleAction.Allow, Protocol.TcpUdp, remotePorts: "80,443,1000-2000"),
                Rule(RuleAction.Allow, Protocol.ICMPv6, icmp: "135,136"),
                Rule(RuleAction.Allow, Protocol.ICMPv4, icmp: "3:*"),
                Rule(RuleAction.Allow, Protocol.TCP, remotePorts: "*", remote: " * "),
                Rule(RuleAction.Block, Protocol.TcpUdp, remotePorts: "2,31,41"),
                Rule(RuleAction.Allow, Protocol.TCP, local: "fe80::/64"),
            })
            {
                RuleConditions c = RuleBuild.Read(r);
                Assert.IsTrue(c.Install);
                Assert.AreEqual(0, c.Problems.Count, string.Join(" | ", c.Problems));
            }
            RuleConditions star = RuleBuild.Read(Rule(RuleAction.Allow, Protocol.TCP, remotePorts: "*", remote: "*"));
            Assert.IsNull(star.RemotePorts, "a whole '*' means no restriction");
            Assert.IsNull(star.RemoteAddresses);
        }

        private static AppDatabase BundledDatabase()
        {
            string profiles = Phase1HardeningTests.FindRepositoryFile(Path.Combine("Eclusa", "Database", "PortBlocklist.json"));
            string tempOut = Path.Combine(Path.GetTempPath(), "EclusaTests_N7_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempOut);
            try
            {
                DevelToolCli.CreateDatabase(Path.GetDirectoryName(profiles)!, tempOut);
                return SerializationHelper.DeserializeFromFile(Path.Combine(tempOut, "profiles.json"), new AppDatabase());
            }
            finally
            {
                try { Directory.Delete(tempOut, recursive: true); } catch { }
            }
        }

        [TestMethod]
        public void BundledDatabase_EveryRuleReadsCleanly()
        {
            AppDatabase db = BundledDatabase();
            Assert.IsNull(RuleBuild.FirstProblem(db));
            int rules = 0;
            foreach (Application app in db.KnownApplications)
            {
                foreach (SubjectIdentity id in app.Components)
                {
                    if (id.Policy is not RuleListPolicy list)
                        continue;
                    foreach (RuleDef r in list.Rules)
                    {
                        RuleConditions c = RuleBuild.Read(r);
                        Assert.IsTrue(c.Install && (c.Problems.Count == 0), $"{app.Name}, '{r.Name}': {string.Join(" | ", c.Problems)}");
                        ++rules;
                    }
                }
            }
            Assert.IsNotNull(db.GetApplicationByName("Malware Ports"));
            Assert.IsTrue(rules > 10, $"{rules} rules read");
        }

        [TestMethod]
        public void FirstProblem_FindsAMalformedBlocklist()
        {
            AppDatabase db = BundledDatabase();
            var blocklist = (RuleListPolicy)db.GetApplicationByName("Malware Ports")!.Components[0].Policy;
            blocklist.Rules[0].RemotePorts += ",abc";
            string? problem = RuleBuild.FirstProblem(db);
            Assert.IsNotNull(problem, "such a database update is not used: its block would cover every port");
            StringAssert.Contains(problem, "Malware Ports");
            StringAssert.Contains(problem, "\"abc\"");
        }

        [TestMethod]
        public void RuleProblemLog_LogsEachLineOnce()
        {
            var log = new RuleProblemLog();
            CollectionAssert.AreEqual(new[] { "a" }, log.ToLog("a").ToArray());
            Assert.AreEqual(0, log.ToLog("a").Count, "the same problem on the next rebuild");
            CollectionAssert.AreEqual(new[] { "b" }, log.ToLog("b").ToArray());
            for (int i = 2; i < RuleProblemLog.CAPACITY; ++i)
                log.ToLog("line " + i);
            CollectionAssert.AreEqual(new[] { RuleProblemLog.FULL }, log.ToLog("one too many").ToArray());
            Assert.AreEqual(0, log.ToLog("and another").Count);
        }

        [TestMethod]
        public void LongEntriesAreShortenedInProblems()
        {
            // Never the whole of a long list in the log: the entry, cut at 64 characters.
            RuleConditions c = RuleBuild.Read(Rule(RuleAction.Allow, Protocol.TCP, remotePorts: "80," + new string('9', 300)));
            Assert.IsTrue(c.Problems[0].Length < 160, c.Problems[0]);
            StringAssert.Contains(c.Problems[0], "...");
        }
    }
}

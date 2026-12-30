using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Eclusa.Tests
{
    // Tests for phase 1 of the hardening that followed the adversarial review of 2026-12-19.
    [TestClass]
    public class Phase1HardeningTests
    {
        // ---- P1.2: "Allow local subnet" had no effect in Block all. Superseded by P2.1, which retired the option (see
        // Phase2HardeningTests). ----

        // ---- P1.4: hosts list updates may only block names ----

        [TestMethod]
        public void Hosts_BlockingAddressesAreAccepted()
        {
            foreach (string address in new[] { "0.0.0.0", "127.0.0.1", "127.1.2.3", "::1", "::", "255.255.255.255", "fe00::0", "ff00::0", "ff02::1", "ff02::2", "ff02::3" })
                Assert.IsTrue(HostsFileManager.IsBlockingAddress(address), address);
        }

        [TestMethod]
        public void Hosts_AddressesOtherHostsAnswerOnAreRefused()
        {
            foreach (string ambiguous in new[] { "0177.0.0.1", "127.1", "0x7f000001", "000.0.0.0" })
                Assert.IsFalse(HostsFileManager.IsBlockingAddress(ambiguous), ambiguous + ": only plain dotted decimal is read the same everywhere.");

            foreach (string address in new[]
            {
                "1.2.3.4", "10.0.0.1", "192.168.1.1", "0x0a000001", "2001:db8::1", "fe80::1", "fe80::1%5",
                "::ffff:127.0.0.1", "::ffff:1.2.3.4", "not-an-address", ""
            })
            {
                Assert.IsFalse(HostsFileManager.IsBlockingAddress(address), address);
            }
        }

        [TestMethod]
        public void Hosts_ABlocklistPassesAndARedirectionIsRefusedWithItsLine()
        {
            string good = "# header\r\n127.0.0.1 localhost\r\n\r\n0.0.0.0 ads.example.com # comment\r\n::1 localhost\r\n";
            Assert.IsTrue(HostsFileManager.IsBlocklistOnly(new StringReader(good), out int none));
            Assert.AreEqual(0, none);

            string bad = "0.0.0.0 ads.example.com\n# comment\n203.0.113.7 bank.example.com\n0.0.0.0 tracker.example.org\n";
            Assert.IsFalse(HostsFileManager.IsBlocklistOnly(new StringReader(bad), out int badLine));
            Assert.AreEqual(3, badLine);
        }

        [TestMethod]
        public void Hosts_TheCompactCopyDropsEntriesThatWouldRedirect()
        {
            string raw = "0.0.0.0 ads.example.com\n203.0.113.7 bank.example.com\n127.0.0.1 localhost\n";
            using var reader = new StringReader(raw);
            using var writer = new StringWriter();
            HostsFileManager.CompactHostsStream(reader, writer);

            string[] lines = writer.ToString().Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
            CollectionAssert.AreEqual(new[] { "0.0.0.0 ads.example.com", "127.0.0.1 localhost" }, lines);
        }

        [TestMethod]
        public void Hosts_TheBundledListIsABlocklist()
        {
            string path = FindRepositoryFile(Path.Combine("Eclusa", "Resources", "hosts"));
            using var reader = new StreamReader(path);
            Assert.IsTrue(HostsFileManager.IsBlocklistOnly(reader, out int badLine), $"Line {badLine} of the bundled hosts list is not a blocking entry.");
        }

        // ---- P1.5: boot-time address configuration follows the special exceptions ----

        [TestMethod]
        public void BootTime_DhcpAndNdpFollowTheirSpecialExceptions()
        {
            foreach (FirewallMode mode in new[] { FirewallMode.Normal, FirewallMode.Learning })
            {
                Assert.AreEqual((true, true), EclusaServer.BootTimePermits(mode, true, true), mode.ToString());
                Assert.AreEqual((false, true), EclusaServer.BootTimePermits(mode, false, true), mode + ": DHCP exception off");
                Assert.AreEqual((true, false), EclusaServer.BootTimePermits(mode, true, false), mode + ": ICMP exception off");
                Assert.AreEqual((false, false), EclusaServer.BootTimePermits(mode, false, false), mode.ToString());
            }
        }

        [TestMethod]
        public void BootTime_NothingIsPermittedInBlockAll()
        {
            Assert.AreEqual((false, false), EclusaServer.BootTimePermits(FirewallMode.BlockAll, true, true));
        }

        [TestMethod]
        public void BootTime_TheExceptionNamesMatchTheDatabase()
        {
            foreach (string name in new[] { EclusaServer.DHCP_CLIENT_EXCEPTION, EclusaServer.FILTERED_ICMP_EXCEPTION })
            {
                string dir = Path.GetDirectoryName(FindRepositoryFile(Path.Combine("Eclusa", "Database", "SpecialApplications", "Special Windows DHCP Client.json")))!;
                bool found = false;
                foreach (string file in Directory.GetFiles(dir, "*.json"))
                    found |= File.ReadAllText(file).Contains("\"Name\": \"" + name + "\"");
                Assert.IsTrue(found, name);
            }
        }

        [TestMethod]
        public void BootTime_Dhcp6IsLimitedToTheLink()
        {
            Assert.AreEqual(System.Net.IPAddress.Parse("ff02::1:2"), EclusaServer.Dhcp6ServersMulticast);
            Assert.AreEqual(System.Net.IPAddress.Parse("fe80::"), EclusaServer.Ip6LinkLocalPrefix);
            Assert.AreEqual((byte)10, EclusaServer.Ip6LinkLocalPrefixLength);
        }

        // ---- P1.6: the Windows Firewall mirror keeps ICMP types, addresses and the process token ----

        [TestMethod]
        public void Mirror_IcmpTypesBecomeOneRulePerTypeWithEveryCode()
        {
            var id = Guid.NewGuid();
            // The types as Eclusa reads them (RuleBuild.Read), one rule per type; a list Eclusa cannot read is not
            // installed, so it is not copied either.
            List<string?> Mirrored(string? written) => WindowsFirewall.CollectInboundAllows(new[]
            {
                new RuleDef(id, FilterGroup.User, "ICMP", new ExecutableSubject(@"C:\Apps\Ping.exe"), RuleAction.Allow, RuleDirection.In, Protocol.ICMPv4, 1) { IcmpTypesAndCodes = written },
            }).Select(a => a.IcmpTypes).ToList();
            CollectionAssert.AreEqual(new[] { "3:*", "11:*" }, Mirrored("3:*,11:*"));
            CollectionAssert.AreEqual(new[] { "1:*" }, Mirrored("1"), "A type alone means every code.");
            CollectionAssert.AreEqual(new[] { "3:*" }, Mirrored("3:4, 3:1"), "Eclusa checks codes only on ICMP errors: never narrower.");
            CollectionAssert.AreEqual(new[] { "8:*" }, Mirrored("8 :0"), "Read as Eclusa reads it: type 8, not every type.");
            CollectionAssert.AreEqual(new[] { "0:*", "8:*" }, Mirrored("0, 8\t: 0"));
            CollectionAssert.AreEqual(new string?[] { null }, Mirrored(null));
            CollectionAssert.AreEqual(new string?[] { null }, Mirrored("*"));
            Assert.AreEqual(0, Mirrored("3:*,x").Count, "Not installed: not copied.");
            Assert.AreEqual(0, Mirrored("300").Count, "Not installed: not copied.");
            Assert.IsNull(WindowsFirewall.MirrorIcmpTypes(null));
            Assert.IsNull(WindowsFirewall.MirrorIcmpTypes(new List<byte>()));

            // For every program, as the service marks the rules of its special ICMP exceptions (N-2: no other user rule may lack a program).
            var icmp = new RuleDef(id, FilterGroup.User, "ICMP", GlobalSubject.Instance, RuleAction.Allow, RuleDirection.In, Protocol.ICMPv6, 1) { IcmpTypesAndCodes = "1,2,3,4", ForEveryProgram = true };
            var allows = WindowsFirewall.CollectInboundAllows(new[] { icmp });
            Assert.AreEqual(4, allows.Count);
            foreach (InboundAllow allow in allows)
            {
                Assert.AreEqual((int)Protocol.ICMPv6, allow.Protocol);
                Assert.IsNotNull(allow.IcmpTypes);
            }
            Assert.IsTrue(allows.Contains(new InboundAllow(null, null, null, (int)Protocol.ICMPv6, null, null, null, "2:*")));
        }

        [TestMethod]
        public void Mirror_RemoteAddressesAreKeptAndKeywordsStayBroad()
        {
            Assert.IsNull(WindowsFirewall.MirrorRemoteAddresses(null));
            Assert.IsNull(WindowsFirewall.MirrorRemoteAddresses("*"));
            Assert.AreEqual(WindowsFirewall.LOCAL_NETWORK_ADDRESSES, WindowsFirewall.MirrorRemoteAddresses("LocalSubnet"));
            Assert.AreEqual("203.0.113.7,198.51.100.0/24", WindowsFirewall.MirrorRemoteAddresses("203.0.113.7, 198.51.100.0/24"));
            Assert.AreEqual("10.0.0.0/8", WindowsFirewall.MirrorRemoteAddresses("10.1.2.3/8"), "Host bits are cleared.");
            Assert.AreEqual("2001:db8::/32", WindowsFirewall.MirrorRemoteAddresses("2001:db8:1::5/32"));
            Assert.AreEqual(WindowsFirewall.LOCAL_NETWORK_ADDRESSES + ",203.0.113.7", WindowsFirewall.MirrorRemoteAddresses("LocalSubnet,203.0.113.7"));
            Assert.IsNull(WindowsFirewall.MirrorRemoteAddresses("DNS"), "Windows Firewall's DNS keyword may not match Eclusa's DNS servers: every address.");
            Assert.IsNull(WindowsFirewall.MirrorRemoteAddresses("DefaultGateway"));
            Assert.IsNull(WindowsFirewall.MirrorRemoteAddresses("203.0.113.7,DNS"), "Never narrower: one keyword makes the whole list broad.");
            Assert.IsNull(WindowsFirewall.MirrorRemoteAddresses("0.0.0.0/0"));
            Assert.IsNull(WindowsFirewall.MirrorRemoteAddresses("not-an-address"));

            var id = Guid.NewGuid();
            var dot = new RuleDef(id, FilterGroup.User, "DoT", new ExecutableSubject(@"C:\Apps\Resolver.exe"), RuleAction.Allow, RuleDirection.Out, Protocol.TCP, 1) { RemotePorts = "853", RemoteAddresses = "9.9.9.9,149.112.112.112" };
            CollectionAssert.AreEqual(
                new[] { new OutboundAllow(@"C:\Apps\Resolver.exe", null, null, (int)Protocol.TCP, "853", "9.9.9.9,149.112.112.112") },
                new List<OutboundAllow>(WindowsFirewall.CollectOutboundAllows(new[] { dot })));
        }

        [TestMethod]
        public void Mirror_TheProcessTokenLimitIsKept()
        {
            const string admins = "S-1-5-32-544";
            var id = Guid.NewGuid();
            var update = new RuleDef(id, FilterGroup.User, "Update", new ExecutableSubject(@"C:\Program Files\Eclusa\Eclusa.exe"), RuleAction.Allow, RuleDirection.Out, Protocol.TCP, 1) { RemotePorts = "443", LocalUserSid = admins };
            CollectionAssert.AreEqual(
                new[] { new OutboundAllow(@"C:\Program Files\Eclusa\Eclusa.exe", null, null, (int)Protocol.TCP, "443", null, null, null, admins) },
                new List<OutboundAllow>(WindowsFirewall.CollectOutboundAllows(new[] { update })));

            Assert.AreEqual("D:(A;;CC;;;S-1-5-32-544)", WindowsFirewall.LocalUserSddl(admins));
            Assert.AreEqual(admins, WindowsFirewall.AllowedSidsOf(WindowsFirewall.LocalUserSddl(admins)));
            Assert.AreEqual(admins, WindowsFirewall.AllowedSidsOf("D:(A;;CC;;;BA)"), "An alias reads as the same SID.");
            Assert.IsNull(WindowsFirewall.AllowedSidsOf(null));
            Assert.IsNull(WindowsFirewall.AllowedSidsOf(string.Empty));
            Assert.AreEqual("\u0000", WindowsFirewall.AllowedSidsOf("D:(D;;CC;;;WD)"), "A deny entry is something Eclusa never sets.");
            Assert.AreEqual("\u0000", WindowsFirewall.AllowedSidsOf("garbage"));
            Assert.IsNull(WindowsFirewall.MirrorLocalUser("not a sid"), "A SID that does not parse: every process (broader).");

            // The service-only limit of the same rule, outside a manual check's window.
            const string system = "S-1-5-18";
            var serviceOnly = new RuleDef(id, FilterGroup.User, "Update", new ExecutableSubject(@"C:\Program Files\Eclusa\Eclusa.exe"), RuleAction.Allow, RuleDirection.Out, Protocol.TCP, 1) { RemotePorts = "443", LocalUserSid = system };
            CollectionAssert.AreEqual(
                new[] { new OutboundAllow(@"C:\Program Files\Eclusa\Eclusa.exe", null, null, (int)Protocol.TCP, "443", null, null, null, system) },
                new List<OutboundAllow>(WindowsFirewall.CollectOutboundAllows(new[] { serviceOnly })));
            Assert.AreEqual("D:(A;;CC;;;S-1-5-18)", WindowsFirewall.LocalUserSddl(system));
            Assert.AreEqual(system, WindowsFirewall.AllowedSidsOf("D:(A;;CC;;;SY)"), "Windows Firewall may give it back as SY: not a changed rule.");
            var admin = new OutboundAllow(@"C:\Program Files\Eclusa\Eclusa.exe", null, null, (int)Protocol.TCP, "443", null, null, null, admins);
            Assert.AreNotEqual(WindowsFirewall.OutboundRuleName(admin), WindowsFirewall.OutboundRuleName(admin with { LocalUserSid = system }),
                "Opening and closing the window replaces the mirror rule.");
        }

        [TestMethod]
        public void Mirror_NewLimitsChangeTheRuleNameOnlyWhenSet()
        {
            var plain = new OutboundAllow(@"C:\Apps\App.exe", null, null, (int)Protocol.ICMPv4, null, null);
            string name = WindowsFirewall.OutboundRuleName(plain);
            Assert.AreEqual(name, WindowsFirewall.OutboundRuleName(plain with { IcmpTypes = null, LocalUserSid = null }));
            Assert.AreNotEqual(name, WindowsFirewall.OutboundRuleName(plain with { IcmpTypes = "8:*" }));
            Assert.AreNotEqual(WindowsFirewall.OutboundRuleName(plain with { IcmpTypes = "8:*" }), WindowsFirewall.OutboundRuleName(plain with { IcmpTypes = "0:*" }));
            Assert.AreNotEqual(name, WindowsFirewall.OutboundRuleName(plain with { LocalUserSid = "S-1-5-32-544" }));

            var inbound = new InboundAllow(@"C:\Apps\App.exe", null, null, (int)Protocol.ICMPv4, null, null);
            Assert.AreNotEqual(WindowsFirewall.InboundRuleName(inbound, false), WindowsFirewall.InboundRuleName(inbound with { IcmpTypes = "8:*" }, false));
        }

        [TestMethod]
        public void Mirror_IcmpListsCompareWhateverTheSeparators()
        {
            Assert.AreEqual(WindowsFirewall.NormalizeIcmpList("8:*"), WindowsFirewall.NormalizeIcmpList("8, *"));
            Assert.AreEqual(WindowsFirewall.NormalizeIcmpList("8:*;3:*"), WindowsFirewall.NormalizeIcmpList("3:*;8:*"));
            Assert.IsNull(WindowsFirewall.NormalizeIcmpList("*"));
            Assert.IsNull(WindowsFirewall.NormalizeIcmpList(null));
            Assert.AreNotEqual(WindowsFirewall.NormalizeIcmpList("8:*"), WindowsFirewall.NormalizeIcmpList("0:*"));
        }

        // ---- P1.7: one test for Eclusa's rules; every copy of a name is removed ----

        [TestMethod]
        public void OwnRules_AreTheSameForSyncAndForRemoval()
        {
            Assert.IsTrue(WindowsFirewall.IsOwnRule("Eclusa Compat In [0123456789abcdef]", null));
            Assert.IsTrue(WindowsFirewall.IsOwnRule("Eclusa Compat Out [0123456789abcdef]", "Someone else"), "The name alone is enough.");
            Assert.IsTrue(WindowsFirewall.IsOwnRule("Renamed by someone", "Eclusa"), "The group alone is enough.");
            Assert.IsFalse(WindowsFirewall.IsOwnRule("Allow Eclusa updates", null), "A rule of someone else's that only mentions Eclusa is left alone.");
            Assert.IsFalse(WindowsFirewall.IsOwnRule("Core Networking - DHCP", "@FirewallAPI.dll,-25000"));
            Assert.IsFalse(WindowsFirewall.IsOwnRule(null, null));
        }

        [TestMethod]
        public void OwnRules_RemovalClearsEveryCopyWhicheverWayRemoveBehaves()
        {
            // Remove takes away one rule of the name per call.
            var oneAtATime = new List<string> { "X", "X", "X", "Y" };
            Assert.IsTrue(WindowsFirewall.RemoveAllNamed(n => oneAtATime.Contains(n), n => oneAtATime.Remove(n), "X", 3));
            CollectionAssert.AreEqual(new[] { "Y" }, oneAtATime);

            // Remove takes away every rule of the name at once, then fails for a name that is gone.
            var allAtOnce = new List<string> { "X", "X", "Y" };
            Assert.IsTrue(WindowsFirewall.RemoveAllNamed(n => allAtOnce.Contains(n), n =>
            {
                if (allAtOnce.RemoveAll(r => r == n) == 0)
                    throw new System.Runtime.InteropServices.COMException("not found");
            }, "X", 2));
            CollectionAssert.AreEqual(new[] { "Y" }, allAtOnce);

            // A copy the count missed (added meanwhile) is still removed, within the margin.
            var moreThanCounted = new List<string> { "X", "X", "X" };
            Assert.IsTrue(WindowsFirewall.RemoveAllNamed(n => moreThanCounted.Contains(n), n => moreThanCounted.Remove(n), "X", 1));

            // A rule that cannot be removed is reported, not looped on forever.
            int calls = 0;
            Assert.IsFalse(WindowsFirewall.RemoveAllNamed(_ => true, _ => { ++calls; throw new UnauthorizedAccessException(); }, "X", 2));
            Assert.AreEqual(4, calls);
        }

        // ---- P1.11: an upgrade keeps the filters in force ----

        [TestMethod]
        public void Upgrade_TheInstallerHasItsOwnRemovalCommand()
        {
            foreach (string arg in new[] { "/uninstall-upgrade", "uninstall-upgrade", "/UNINSTALL-UPGRADE" })
            {
                var cli = new CmdLineArgs();
                cli.ParseArgs(new[] { arg });
                Assert.AreEqual(StartupCommand.UninstallForUpgrade, cli.Command, arg);
            }
            var plain = new CmdLineArgs();
            plain.ParseArgs(new[] { "/uninstall" });
            Assert.AreEqual(StartupCommand.Uninstall, plain.Command);
        }

        [TestMethod]
        public void Upgrade_TheMsiRemovesForRealOnlyOutsideAnUpgrade()
        {
            string wxs = File.ReadAllText(FindRepositoryFile(Path.Combine("MsiSetup", "Product.wxs")));
            StringAssert.Contains(wxs, "ExeCommand='/uninstall-upgrade'");
            StringAssert.Contains(wxs, "<Custom Action='UninstallCustom' Before='UnpublishFeatures'><![CDATA[Installed AND (REMOVE~=\"ALL\") AND NOT UPGRADINGPRODUCTCODE]]></Custom>");
            StringAssert.Contains(wxs, "<Custom Action='UninstallForUpgradeCustom' After='UninstallCustom'><![CDATA[Installed AND (REMOVE~=\"ALL\") AND UPGRADINGPRODUCTCODE]]></Custom>");
        }

        // ---- P1.3: password length, backoff and a rate limit that survives a restart ----

        [TestMethod]
        public void Password_TheMinimumLengthIsEnforced()
        {
            Assert.AreEqual(10, PasswordLock.MIN_PASSWORD_LENGTH);
            Assert.IsFalse(PasswordLock.IsAcceptablePassword(null));
            Assert.IsFalse(PasswordLock.IsAcceptablePassword(string.Empty));
            Assert.IsFalse(PasswordLock.IsAcceptablePassword("a"));
            Assert.IsFalse(PasswordLock.IsAcceptablePassword("123456789"));
            Assert.IsFalse(PasswordLock.IsAcceptablePassword("          "), "Spaces alone are not a password.");
            Assert.IsFalse(PasswordLock.IsAcceptablePassword("   123456789   "), "Spaces at either end do not count.");
            Assert.IsTrue(PasswordLock.IsAcceptablePassword("1234567890"));
            Assert.IsTrue(PasswordLock.IsAcceptablePassword("correct horse"));
        }

        [TestMethod]
        public void Password_TheBackoffDoublesUpToFifteenMinutes()
        {
            for (int failed = 0; failed < 5; ++failed)
                Assert.AreEqual(0, PasswordLock.BackoffSecondsAfter(failed), $"{failed} failures");
            Assert.AreEqual(2, PasswordLock.BackoffSecondsAfter(5));
            Assert.AreEqual(4, PasswordLock.BackoffSecondsAfter(6));
            Assert.AreEqual(512, PasswordLock.BackoffSecondsAfter(13));
            Assert.AreEqual(900, PasswordLock.BackoffSecondsAfter(14));
            Assert.AreEqual(900, PasswordLock.BackoffSecondsAfter(1000));
            Assert.AreEqual(900, PasswordLock.BackoffSecondsAfter(int.MaxValue));
            Assert.AreEqual(900, PasswordLock.MAX_BACKOFF_SECONDS);
        }

        [TestMethod]
        public void Password_FailedAttemptsAndTheCooldownSurviveARestart()
        {
            WithTemporaryPasswordFile(pwdFile =>
            {
                PasswordLock.SetPass("S3cureP@ssphrase!");
                Assert.IsFalse(PasswordLock.Verify("wrong-1"));
                Assert.IsFalse(PasswordLock.Verify("wrong-2"));
                Assert.AreEqual(2, PasswordLock.FailedAttempts);
                Assert.IsTrue(File.Exists(pwdFile + ".attempts"), "The count is written next to the password.");

                ReloadRateLimit(pwdFile);
                Assert.AreEqual(2, PasswordLock.FailedAttempts, "A restart does not reset the count.");

                for (int i = 0; i < 3; ++i)
                    Assert.IsFalse(PasswordLock.Verify("wrong-again-" + i));
                Assert.IsTrue(PasswordLock.IsInCooldown);

                ReloadRateLimit(pwdFile);
                Assert.AreEqual(5, PasswordLock.FailedAttempts);
                Assert.IsTrue(PasswordLock.IsInCooldown, "A restart does not end the cooldown.");

                PasswordLock.ResetRateLimit();
                Assert.IsTrue(PasswordLock.Verify("S3cureP@ssphrase!"));
                Assert.AreEqual(0, PasswordLock.FailedAttempts);
                Assert.IsFalse(File.Exists(pwdFile + ".attempts"), "A correct password clears the count.");
            });
        }

        [TestMethod]
        public void Password_AStoredCooldownCannotExceedTheLongestStep()
        {
            WithTemporaryPasswordFile(pwdFile =>
            {
                File.WriteAllText(pwdFile + ".attempts", "1;7;" + DateTime.MaxValue.Ticks.ToString(System.Globalization.CultureInfo.InvariantCulture));
                ReloadRateLimit(pwdFile);
                Assert.AreEqual(7, PasswordLock.FailedAttempts);
                Assert.IsTrue(PasswordLock.IsInCooldown);
                Assert.IsTrue(PasswordLock.CooldownRemaining <= TimeSpan.FromSeconds(PasswordLock.MAX_BACKOFF_SECONDS));
            });
        }

        [TestMethod]
        public void Password_AnUnreadableCountIsTreatedAsNoFailures()
        {
            WithTemporaryPasswordFile(pwdFile =>
            {
                File.WriteAllText(pwdFile + ".attempts", "not a count");
                ReloadRateLimit(pwdFile);
                Assert.AreEqual(0, PasswordLock.FailedAttempts);
                Assert.IsFalse(PasswordLock.IsInCooldown);
            });
        }

        private static void WithTemporaryPasswordFile(Action<string> test)
        {
            string originalPath = PasswordLock.PasswordFilePath;
            string tempDir = Path.Combine(Path.GetTempPath(), "EclusaTests_P13_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string pwdFile = Path.Combine(tempDir, "pwd");
            try
            {
                PasswordLock.PasswordFilePath = pwdFile;
                PasswordLock.ResetRateLimit();
                test(pwdFile);
            }
            finally
            {
                PasswordLock.ResetRateLimit();
                PasswordLock.PasswordFilePath = originalPath;
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        // The count is read once per password file; pointing at another file and back reads it again, as a restart does.
        private static void ReloadRateLimit(string pwdFile)
        {
            PasswordLock.PasswordFilePath = pwdFile + ".elsewhere";
            _ = PasswordLock.FailedAttempts;
            PasswordLock.PasswordFilePath = pwdFile;
        }

        internal static string FindRepositoryFile(string relativePath)
        {
            string? dir = AppDomain.CurrentDomain.BaseDirectory;
            while (dir is not null)
            {
                string candidate = Path.Combine(dir, relativePath);
                if (File.Exists(candidate))
                    return candidate;
                dir = Path.GetDirectoryName(dir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            }
            Assert.Inconclusive($"{relativePath} not found above the test directory.");
            return string.Empty;
        }
    }
}

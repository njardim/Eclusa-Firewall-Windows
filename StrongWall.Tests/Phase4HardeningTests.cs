using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using StrongWall.Utilities;

namespace StrongWall.Tests
{
    // Tests for the findings R-01 to R-06 of the 2026-12-22 adversarial review.
    [TestClass]
    public class Phase4HardeningTests
    {
        private static FirewallExceptionV3 Allow(string path) => new(new ExecutableSubject(path), new UnrestrictedPolicy());

        private static ServerConfiguration ConfigAllowing(params string[] paths)
        {
            var config = new ServerConfiguration { ActiveProfileName = "Default" };
            foreach (string path in paths)
                config.ActiveProfile.AppExceptions.Add(Allow(path));
            return config;
        }

        // ---- R-01: an exception is pinned wherever somebody else could take the program's place ----

        [TestMethod]
        public void Pins_AreNeededOutsideTheProgramAndWindowsFolders()
        {
            string sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
            if (!File.Exists(Path.Combine(sys32, "kernel32.dll")))
                Assert.Inconclusive("Needs Windows.");

            string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string drive = Path.GetPathRoot(programFiles);

            // The programs need not exist: that is when somebody can take their place.
            Assert.IsTrue(ExecutablePins.NeedsPin(Path.Combine(programData, "No such vendor", "tool.exe")));
            Assert.IsTrue(ExecutablePins.NeedsPin(Path.Combine(drive, "No such folder", "tool.exe")));
            Assert.IsTrue(ExecutablePins.NeedsPin(Path.Combine(programFiles, "..", "No such folder", "tool.exe")));
            Assert.IsTrue(ExecutablePins.NeedsPin(programFiles + @" copy\tool.exe"));
            Assert.IsFalse(ExecutablePins.NeedsPin(Path.Combine(programFiles, "No such vendor", "tool.exe")));
            Assert.IsFalse(ExecutablePins.NeedsPin(Path.Combine(sys32, "kernel32.dll")));
            Assert.IsFalse(ExecutablePins.NeedsPin("System"), "The kernel is not a file.");

            // On a drive that is not there now, a pin would be of a missing file and block the program once it is back.
            for (char letter = 'Z'; letter > 'C'; --letter)
            {
                if (Directory.Exists(letter + @":\"))
                    continue;
                Assert.IsFalse(ExecutablePins.NeedsPin(letter + @":\tool.exe"));
                break;
            }
        }

        [TestMethod]
        public void Pins_AFileThatAppearsAfterTheExceptionIsNeverTakenAsTheAllowedOne()
        {
            var exception = Allow(@"C:\ProgramData\Vendor\tool.exe");
            string? contents = null;
            ExecutablePin Compute(string path, bool exact) => new() { Path = path, Sha256 = contents };
            bool Matches(ExecutablePin pin, string path) => (contents is not null) && (pin.Sha256 == contents);

            ExecutablePins.EnsurePins(new[] { exception }, _ => true, Compute, Matches);
            contents = "planted";
            ExecutablePins.EnsurePins(new[] { exception }, _ => true, Compute, Matches);
            Assert.IsFalse(Matches(exception.Pin!, @"C:\ProgramData\Vendor\tool.exe"));
        }

        [TestMethod]
        public void Pins_AnExceptionGivesNoPermissionWhileItsFileIsMissing()
        {
            FirewallExceptionV3 same = Allow(@"C:\Tools\same.exe"), changed = Allow(@"C:\Tools\changed.exe"), missing = Allow(@"C:\Tools\missing.exe");
            foreach (var ex in new[] { same, changed, missing })
                ex.Pin = new ExecutablePin { Path = ((ExecutableSubject)ex.Subject).ExecutablePath, Sha256 = "x" };
            FirewallExceptionV3 unpinned = Allow(@"C:\Program Files\Vendor\tool.exe");

            var enforced = new List<FirewallExceptionV3>();
            var counted = new List<FirewallExceptionV3>();
            ExecutablePins.Enforce(new[] { same, changed, missing, unpinned }, (_, path) =>
                path.EndsWith("same.exe") ? PinnedFile.Same : path.EndsWith("changed.exe") ? PinnedFile.Changed : PinnedFile.Missing, enforced, counted);

            Assert.AreEqual(3, enforced.Count, "No rule at all for the missing program: whatever appears there would have it.");
            Assert.AreSame(same, enforced[0]);
            Assert.AreEqual(changed.Id, enforced[1].Id);
            Assert.IsInstanceOfType(enforced[1].Policy, typeof(HardBlockPolicy));
            Assert.AreSame(unpinned, enforced[2]);
            CollectionAssert.AreEqual(new[] { same, missing, unpinned }, counted, "The missing program's exception is kept, for when it is back.");
        }

        [TestMethod]
        public void Pins_TellAMissingFileFromAChangedOne()
        {
            string path = Path.GetTempFileName();
            try
            {
                var pin = new ExecutablePin { Path = path, Sha256 = "x" };
                Assert.AreEqual(PinnedFile.Same, ExecutablePins.Check(pin, path, (_, _) => true));
                Assert.AreEqual(PinnedFile.Changed, ExecutablePins.Check(pin, path, (_, _) => false));
                File.Delete(path);
                Assert.AreEqual(PinnedFile.Missing, ExecutablePins.Check(pin, path, (_, _) => true));
            }
            finally
            {
                File.Delete(path);
            }
        }

        // ---- R-02: a copy of the settings is only accepted while it is of the current ones ----

        [TestMethod]
        public void Revision_TravelsWithEveryCopyAndChangesWithEverySave()
        {
            using var folder = new ConfigFolder();
            ActiveConfig.Service = ConfigAllowing(@"C:\a.exe");
            StrongWallServer.SaveServerConfig();
            Guid first = ActiveConfig.Service.Revision;
            Assert.AreNotEqual(Guid.Empty, first);

            Assert.AreEqual(first, Utils.DeepClone(ActiveConfig.Service).Revision);
            Assert.AreEqual(first, ActiveConfig.Service.WithoutExceptions().Revision);
            Assert.AreEqual(first, StrongWallServer.LoadServerConfig(out _).Revision);
            var request = (TwMessagePutSettings)SerializationHelper.Deserialize<TwMessage>(
                SerializationHelper.Serialize<TwMessage>(TwMessagePutSettings.CreateRequest(ActiveConfig.Service, "pw")), TwMessageComError.Instance);
            Assert.AreEqual(first, request.Config.Revision);

            StrongWallServer.SaveServerConfig();
            Assert.AreNotEqual(first, ActiveConfig.Service.Revision);
        }

        [TestMethod]
        public void Revision_AnExpiryDoesNotMakeAnOpenCopyOutOfDateNorDoesTheCopyBringItBack()
        {
            using var folder = new ConfigFolder();
            ActiveConfig.Service = ConfigAllowing(@"C:\a.exe", @"C:\temporary.exe");
            FirewallExceptionV3 temporary = ActiveConfig.Service.ActiveProfile.AppExceptions[1];
            temporary.Timer = AppExceptionTimer.For_5_Minutes;
            StrongWallServer.SaveServerConfig();
            ServerConfiguration open = Utils.DeepClone(ActiveConfig.Service);
            Assert.IsFalse(StrongWallServer.PruneExpiredRules(ActiveConfig.Service, false));

            temporary.CreationDate = open.ActiveProfile.AppExceptions[1].CreationDate = DateTime.Now.AddMinutes(-6);
            Assert.IsTrue(StrongWallServer.PruneExpiredRules(ActiveConfig.Service, false));
            StrongWallServer.SaveServerConfig(sameRevision: true);
            Assert.AreEqual(open.Revision, ActiveConfig.Service.Revision);
            Assert.IsTrue(StrongWallServer.PruneExpiredRules(open, false));
            Assert.AreEqual(1, open.ActiveProfile.AppExceptions.Count);
        }

        [TestMethod]
        public void AutoLearnAllow_TellsTheControllerWhatChangedAndReturnsThePins()
        {
            FirewallExceptionV3 exception = Allow(@"C:\Users\x\tool.exe");
            var request = TwMessageAutoLearnAllow.CreateRequest(@"C:\Users\x\tool.exe", false, new List<FirewallExceptionV3> { exception }, "key");
            exception.Pin = new ExecutablePin { Path = @"C:\Users\x\tool.exe", Sha256 = "AB" };
            Guid before = Guid.NewGuid(), after = Guid.NewGuid();
            var response = (TwMessageAutoLearnAllow)SerializationHelper.Deserialize<TwMessage>(
                SerializationHelper.Serialize<TwMessage>(request.CreateResponse(before, after)), TwMessageComError.Instance);
            Assert.AreEqual(before, response.RevisionBefore);
            Assert.AreEqual(after, response.RevisionAfter);
            Assert.AreEqual("AB", response.Exceptions[0].Pin!.Sha256);
            Assert.IsNull(response.Authorization);
        }

        // ---- R-03: unreadable settings ----

        [TestMethod]
        public void Settings_AnUnreadableFileIsReplacedByItsCopyAndKept()
        {
            using var folder = new ConfigFolder();
            ActiveConfig.Service = ConfigAllowing(@"C:\a.exe", @"C:\b.exe");
            StrongWallServer.SaveServerConfig();
            var zeros = new byte[new FileInfo(folder.Settings).Length];     // what a power loss can leave
            File.WriteAllBytes(folder.Settings, zeros);

            ServerConfiguration loaded = StrongWallServer.LoadServerConfig(out ConfigRecovery recovery);
            Assert.AreEqual(ConfigRecovery.FromCopy, recovery);
            Assert.AreEqual(2, loaded.ActiveProfile.AppExceptions.Count);
            CollectionAssert.AreEqual(zeros, File.ReadAllBytes(folder.Settings + ".unreadable"));
        }

        [TestMethod]
        public void Settings_OnlyWhenTheCopyIsUnreadableTooAreTheInitialOnesUsed()
        {
            using var folder = new ConfigFolder();
            GlobalInstances.AppDatabase = new DatabaseClasses.AppDatabase();
            Assert.AreEqual(0, StrongWallServer.LoadServerConfig(out ConfigRecovery recovery).ActiveProfile.AppExceptions.Count);
            Assert.AreEqual(ConfigRecovery.None, recovery, "A new installation has nothing to recover.");

            ActiveConfig.Service = ConfigAllowing(@"C:\a.exe");
            StrongWallServer.SaveServerConfig();
            Assert.AreEqual(1, StrongWallServer.LoadServerConfig(out recovery).ActiveProfile.AppExceptions.Count);
            Assert.AreEqual(ConfigRecovery.None, recovery);

            File.WriteAllBytes(folder.Settings, new byte[100]);
            File.WriteAllBytes(folder.Settings + ".bak", new byte[100]);
            ServerConfiguration initial = StrongWallServer.LoadServerConfig(out recovery);
            Assert.AreEqual(ConfigRecovery.Reset, recovery);
            Assert.AreEqual(0, initial.ActiveProfile.AppExceptions.Count);
            Assert.IsTrue(initial.RequireAdminForChanges);

            var state = new ServerState { ConfigRecovery = recovery };
            Assert.AreEqual(recovery, SerializationHelper.Deserialize(SerializationHelper.Serialize(state), new ServerState()).ConfigRecovery);
        }

        // ---- R-04: a failed upgrade leaves the previous version in place ----

        [TestMethod]
        public void Upgrade_TheOldVersionIsRemovedInsideTheTransactionAndItsServiceCanComeBack()
        {
            string wxs = File.ReadAllText(Phase1HardeningTests.FindRepositoryFile(Path.Combine("MsiSetup", "Product.wxs")));
            StringAssert.Contains(wxs, "<RemoveExistingProducts After='InstallInitialize'>OLDER_UPGRADEABLE_FOUND</RemoveExistingProducts>");
            StringAssert.Contains(wxs, "<CustomAction Id='UninstallCustomRollback' FileKey='StrongWallEXE' ExeCommand='/install' Return='ignore' Execute='rollback'");
            StringAssert.Contains(wxs, "<Custom Action='UninstallCustomRollback' Before='UninstallCustom'><![CDATA[Installed AND (REMOVE~=\"ALL\")]]></Custom>");
            StringAssert.Contains(wxs, "<CustomAction Id='InstallCustomRollback' FileKey='StrongWallEXE' ExeCommand='/uninstall-upgrade'");
        }

        // ---- R-05: what cannot be saved is not reported as done ----

        [TestMethod]
        public void Settings_AChangeThatCannotBeSavedIsNotPutInForce()
        {
            using var folder = new ConfigFolder();
            ActiveConfig.Service = ConfigAllowing(@"C:\a.exe");
            StrongWallServer.SaveServerConfig();
            ServerConfiguration before = ActiveConfig.Service;
            Guid revision = before.Revision;

            Directory.Delete(folder.Path, true);    // nowhere to write
            bool failed = false;
            try { StrongWallServer.CommitServerConfig(ConfigAllowing(@"C:\a.exe", @"C:\b.exe")); }
            catch (Exception) { failed = true; }
            Assert.IsTrue(failed, "The caller must be told.");
            Assert.AreSame(before, ActiveConfig.Service);
            Assert.AreEqual(revision, ActiveConfig.Service.Revision);
        }

        [TestMethod]
        public void ModeSwitch_TheResponseSaysWhetherTheModeWasSaved()
        {
            var request = TwMessageModeSwitch.CreateRequest(FirewallMode.BlockAll);
            foreach (bool saved in new[] { true, false })
            {
                var response = (TwMessageModeSwitch)SerializationHelper.Deserialize<TwMessage>(
                    SerializationHelper.Serialize<TwMessage>(request.CreateResponse(FirewallMode.BlockAll, null, saved)), TwMessageComError.Instance);
                Assert.AreEqual(saved, response.Saved);
            }
        }

        // ---- R-06: with the display off, permissions shrink to the local network and never grow ----

        [TestMethod]
        public void DisplayOff_ALimitedRuleNeverReachesMoreThanBefore()
        {
            IpAddrMask[] Parse(params string[] addresses) => Array.ConvertAll(addresses, a => IpAddrMask.Parse(a));
            IpAddrMask[] local = Parse("192.168.1.0/24", "169.254.0.0/16", "fe80::/64");
            IpAddrMask[] gateways = Parse("192.168.1.1");
            IpAddrMask[] dns = Parse("192.168.1.1", "9.9.9.9");
            string? Limit(string? addresses) => StrongWallServer.LimitToLocalNetwork(addresses, local, gateways, dns);

            Assert.AreEqual(RuleDef.LOCALSUBNET_ID, Limit(null));
            Assert.AreEqual(RuleDef.LOCALSUBNET_ID, Limit("*"));
            Assert.AreEqual(RuleDef.LOCALSUBNET_ID, Limit("203.0.113.7,LocalSubnet"));
            Assert.IsNull(Limit("203.0.113.7"), "One internet server: nothing is left, not the whole local network.");
            Assert.AreEqual("192.168.1.20", Limit("192.168.1.20, 203.0.113.7"));
            Assert.AreEqual("192.168.1.0/24", Limit("192.168.0.0/16"));
            Assert.AreEqual("192.168.1.128/25", Limit("192.168.1.128/25"));
            Assert.AreEqual("192.168.1.1", Limit("DefaultGateway"));
            Assert.AreEqual("192.168.1.1", Limit("DNS"), "The DNS server on the internet is not reachable.");
            Assert.AreEqual("fe80::5", Limit("fe80::5,2001:db8::1"));
            Assert.AreEqual("192.168.1.0/24,169.254.0.0/16", Limit("0.0.0.0/0"));
            Assert.IsNull(Limit("not-an-address"));
        }

        private sealed class ConfigFolder : IDisposable
        {
            private readonly string _previousSettings = StrongWallServer.ConfigSavePath;
            private readonly ServerConfiguration _previousConfig = ActiveConfig.Service;

            public ConfigFolder()
            {
                Directory.CreateDirectory(Path);
                StrongWallServer.ConfigSavePath = Settings;
            }

            public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "sw-config-" + Guid.NewGuid().ToString("N"));
            public string Settings => System.IO.Path.Combine(Path, "config");

            public void Dispose()
            {
                StrongWallServer.ConfigSavePath = _previousSettings;
                ActiveConfig.Service = _previousConfig;
                if (Directory.Exists(Path))
                    Directory.Delete(Path, true);
            }
        }
    }
}

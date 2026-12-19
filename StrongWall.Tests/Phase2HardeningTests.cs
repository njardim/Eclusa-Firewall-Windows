using System;
using System.Collections.Generic;
using System.IO;
using System.Xml.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace StrongWall.Tests
{
    // Tests for the second remediation phase of the 2026-12-19 adversarial review
    // (Docs/plano-remediacao-revisao-adversarial-2026-12-19.md, section 5, phase 2).
    [TestClass]
    public class Phase2HardeningTests
    {
        private const string ToolPath = @"C:\Tools\builder.exe";
        private const string OtherPath = @"C:\Tools\viewer.exe";

        private static FirewallExceptionV3 Exception(string path, bool inherit) =>
            new(new ExecutableSubject(path), TcpUdpPolicy.OutboundOnly()) { ChildProcessesInherit = inherit };

        // ---- P2.5: child processes no longer inherit their parent's exception ----

        [TestMethod]
        public void Inheritance_UpgradeFromVersion2ClearsTheFlagAndNamesEachProgramOnce()
        {
            var old = new ServerConfiguration { ActiveProfileName = "Default", ConfigVersion = 2 };
            old.ActiveProfile.AppExceptions.Add(Exception(ToolPath, true));
            old.ActiveProfile.AppExceptions.Add(Exception(OtherPath, false));
            var second = new ServerProfileConfiguration("Other");
            second.AppExceptions.Add(Exception(ToolPath.ToUpperInvariant(), true));
            old.Profiles.Add(second);

            // As an earlier version saved it: the retired flag is in the file and must still load.
            ServerConfiguration loaded = SerializationHelper.Deserialize(SerializationHelper.Serialize(old), new ServerConfiguration());
            Assert.IsTrue(loaded.ActiveProfile.AppExceptions[0].ChildProcessesInherit, "An older configuration must still load with its flag.");

            ConfigUpgradeReport report = loaded.UpgradeToCurrentVersion();
            Assert.AreEqual(1, report.InheritanceRemoved.Count, "Each program is named once, whatever the case of its path and the number of profiles.");
            Assert.IsTrue(string.Equals(ToolPath, report.InheritanceRemoved[0], StringComparison.OrdinalIgnoreCase), report.InheritanceRemoved[0]);
            Assert.AreEqual(0, report.RetiredSpecialExceptions.Count);
            Assert.IsFalse(report.IsEmpty);
            Assert.AreEqual(ServerConfiguration.CurrentConfigVersion, loaded.ConfigVersion);
            foreach (ServerProfileConfiguration profile in loaded.Profiles)
            {
                foreach (FirewallExceptionV3 ex in profile.AppExceptions)
                    Assert.IsFalse(ex.ChildProcessesInherit, $"{ex.Subject} in {profile.ProfileName}");
            }

            // Saved and loaded again: nothing left to upgrade or to tell.
            ServerConfiguration again = SerializationHelper.Deserialize(SerializationHelper.Serialize(loaded), new ServerConfiguration());
            Assert.IsTrue(again.UpgradeToCurrentVersion().IsEmpty);
        }

        [TestMethod]
        public void Inheritance_ACurrentConfigurationThatStillCarriesTheFlagIsClearedWithoutAnUpgradeNotice()
        {
            // As an older controller or an imported file could send it.
            var current = new ServerConfiguration { ActiveProfileName = "Default" };
            current.ActiveProfile.AppExceptions.Add(Exception(ToolPath, true));

            Assert.IsTrue(current.UpgradeToCurrentVersion().IsEmpty, "A current configuration has nothing to upgrade.");
            CollectionAssert.AreEqual(new[] { ToolPath }, current.ClearRetiredExceptionFlags());
            Assert.IsFalse(current.ActiveProfile.AppExceptions[0].ChildProcessesInherit);
            Assert.AreEqual(0, current.ClearRetiredExceptionFlags().Count, "Clearing twice finds nothing.");
        }

        [TestMethod]
        public void Inheritance_ServiceOnlyMessagesKeepTheirNumbers()
        {
            Assert.AreEqual(4097, (int)MessageType.RELOAD_WFP_FILTERS);
            Assert.AreEqual(4098, (int)MessageType.DISPLAY_POWER_EVENT);
            Assert.AreEqual(4099, (int)MessageType.QUEUE_WILDCARD_SCAN);
            Assert.IsFalse(Enum.IsDefined(typeof(MessageType), 4096), "The temporary exception of a child process is retired.");
        }

        [TestMethod]
        public void Inheritance_TheServiceNoLongerWatchesProcessStartsNorReadsTheFlag()
        {
            // Tripwire against the feature coming back: the service code must not act on the retired flag.
            string source = File.ReadAllText(Phase1HardeningTests.FindRepositoryFile(Path.Combine("StrongWall", "StrongWallService.cs")));
            Assert.IsFalse(source.Contains(nameof(FirewallExceptionV3.ChildProcessesInherit)), "The service must not read ChildProcessesInherit.");
            Assert.IsFalse(source.Contains("Win32_ProcessStartTrace"), "Process starts are no longer watched.");
        }

        [TestMethod]
        public void Inheritance_TheNoticeIsInEveryLanguage()
        {
            AssertInEveryLanguage("Messages", "ChildInheritanceRetiredNotice", v => v.Contains("{0}"));
        }

        // ---- P2.2: stopping the service never opens Windows Firewall ----

        [TestMethod]
        public void Stop_DisposingTheWindowsFirewallMirrorLeavesItBlocking()
        {
            // Tripwire: only uninstalling puts the previous defaults back. The body of Dispose must not restore them.
            string source = File.ReadAllText(Phase1HardeningTests.FindRepositoryFile(Path.Combine("StrongWall", "WindowsFirewall.cs")));
            int start = source.IndexOf("protected override void Dispose(bool disposing)", StringComparison.Ordinal);
            Assert.IsTrue(start >= 0, "Dispose not found.");
            int end = source.IndexOf("internal static void RemoveAfterUninstall()", start, StringComparison.Ordinal);
            Assert.IsTrue(end > start, "RemoveAfterUninstall must follow Dispose.");
            string dispose = source.Substring(start, end - start);
            Assert.IsFalse(dispose.Contains("RestoreMpsSvc();"), "Dispose must not put back the previous Windows Firewall defaults.");
            string uninstall = source.Substring(end, Math.Min(400, source.Length - end));
            Assert.IsTrue(uninstall.Contains("RestoreMpsSvc();"), "Uninstalling must still put them back.");
        }

        // ---- P2.7: pinned files are recognised by identity, and unwatched folders are checked every minute ----

        private static readonly PinFileState SomeFile = new(true, 4096, new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc), new DateTime(2025, 1, 2, 3, 4, 5, DateTimeKind.Utc), 1234567, 0xABCD, 42);

        [TestMethod]
        public void PinCheck_AReplacedFileWithTheSameSizeAndTimesIsCheckedAgain()
        {
            DateTime checkedAt = new(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);
            DateTime soon = checkedAt.AddSeconds(5);
            Assert.IsTrue(StrongWallServer.PinCheckStillValid(SomeFile, SomeFile, checkedAt, soon, true));

            // Another file put in its place: same size and times, other file index.
            Assert.IsFalse(StrongWallServer.PinCheckStillValid(SomeFile, SomeFile with { FileIndex = 43 }, checkedAt, soon, true));
            // Written in place: the change time moved even if the write time was set back.
            Assert.IsFalse(StrongWallServer.PinCheckStillValid(SomeFile, SomeFile with { ChangeTime = 1234568 }, checkedAt, soon, true));
            Assert.IsFalse(StrongWallServer.PinCheckStillValid(SomeFile, SomeFile with { VolumeSerial = 1 }, checkedAt, soon, true));
            Assert.IsFalse(StrongWallServer.PinCheckStillValid(SomeFile, PinFileState.Missing, checkedAt, soon, true));
        }

        [TestMethod]
        public void PinCheck_AFileNoWatcherReportsOnIsCheckedAtEveryMinute()
        {
            DateTime checkedAt = new(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);
            DateTime nextMinute = checkedAt.AddMinutes(1);
            Assert.IsTrue(StrongWallServer.PinCheckStillValid(SomeFile, SomeFile, checkedAt, nextMinute, watched: true), "A watched file keeps its result.");
            Assert.IsFalse(StrongWallServer.PinCheckStillValid(SomeFile, SomeFile, checkedAt, nextMinute, watched: false), "An unwatched file is read again.");
            Assert.IsTrue(StrongWallServer.UnwatchedPinRecheckInterval < TimeSpan.FromMinutes(1), "Must expire before the next minute timer.");
            Assert.IsFalse(StrongWallServer.PinCheckStillValid(SomeFile, SomeFile, checkedAt, checkedAt.AddMinutes(31), watched: true), "Every file is read again at least every 30 minutes.");
            Assert.IsFalse(StrongWallServer.PinCheckStillValid(SomeFile, SomeFile, checkedAt, checkedAt.AddMinutes(-5), watched: true), "A clock set back does not extend a result.");
        }

        [TestMethod]
        public void PinCheck_TheStateOfARealFileIsReadAndAMissingOneIsMissing()
        {
            string path = Path.GetTempFileName();
            try
            {
                File.WriteAllBytes(path, new byte[] { 1, 2, 3 });
                PinFileState state = PinFileState.Read(path);
                Assert.IsTrue(state.Exists);
                Assert.AreEqual(3L, state.Length);
                Assert.AreNotEqual(0UL, state.FileIndex, "NTFS gives every file an index.");
                Assert.AreNotEqual(0L, state.ChangeTime);
                Assert.AreEqual(state, PinFileState.Read(path), "Reading twice gives the same state.");
            }
            finally
            {
                File.Delete(path);
            }
            Assert.AreEqual(PinFileState.Missing, PinFileState.Read(path));
        }

        // ---- P2.8: WSL 2 asks first and says that it is for every program ----

        [TestMethod]
        public void Wsl_TheExceptionNameMatchesTheDatabase()
        {
            string json = File.ReadAllText(Phase1HardeningTests.FindRepositoryFile(Path.Combine("StrongWall", "Database", "SpecialApplications", "Special WSL2.json")));
            Assert.IsTrue(json.Contains("\"Name\": \"" + StrongWallServer.WSL_EXCEPTION + "\""), "The confirmation is keyed on the database name.");
        }

        [TestMethod]
        public void Wsl_TheWarningAndTheExplicitNameAreInEveryLanguage()
        {
            // A title line, then the content (see SettingsForm.ConfirmSpecialException).
            AssertInEveryLanguage("Messages", "WslSpecialExceptionWarning", v => v.IndexOf('\n') > 0);
            // More than the bare name: it says that every program talks to WSL 2.
            AssertInEveryLanguage("Exceptions", "WSL_2", v => v.Contains("WSL 2") && (v.Length > "WSL 2".Length + 10));
        }

        // Checks a string resource in the neutral resx and in each translation, read from the repository.
        internal static void AssertInEveryLanguage(string resxBase, string name, Func<string, bool> check)
        {
            string neutral = Phase1HardeningTests.FindRepositoryFile(Path.Combine("StrongWall", "Resources", resxBase + ".resx"));
            string[] files = Directory.GetFiles(Path.GetDirectoryName(neutral)!, resxBase + "*.resx");
            Assert.IsTrue(files.Length >= 18, $"Expected the neutral {resxBase}.resx and its 17 translations, found {files.Length}.");
            foreach (string file in files)
            {
                string? value = null;
                foreach (XElement data in XDocument.Load(file).Root!.Elements("data"))
                {
                    if ((string?)data.Attribute("name") == name)
                        value = (string?)data.Element("value");
                }
                Assert.IsNotNull(value, $"{name} is missing from {Path.GetFileName(file)}.");
                Assert.IsTrue(check(value!.Replace("\r\n", "\n")), $"{name} in {Path.GetFileName(file)}: {value}");
            }
        }
    }
}

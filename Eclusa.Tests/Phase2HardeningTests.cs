using System;
using System.Collections.Generic;
using System.IO;
using System.Xml.Linq;
using Eclusa.Windows;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Eclusa.Tests
{
    // Tests for phase 2 of the hardening that followed the adversarial review of 2026-12-19.
    [TestClass]
    public class Phase2HardeningTests
    {
        private const string ToolPath = @"C:\Tools\builder.exe";
        private const string OtherPath = @"C:\Tools\viewer.exe";

        private static FirewallExceptionV3 Exception(string path, bool inherit) =>
            new(new ExecutableSubject(path), TcpUdpPolicy.OutboundOnly()) { ChildProcessesInherit = inherit };

        // ---- P2.1: no mode or global option allows traffic for every program ----

        [TestMethod]
        public void Modes_OnlyNormalBlockAllAndAutoLearnCanBeSelected()
        {
            Assert.IsTrue(FirewallModes.IsSelectable(FirewallMode.Normal));
            Assert.IsTrue(FirewallModes.IsSelectable(FirewallMode.BlockAll));
            Assert.IsTrue(FirewallModes.IsSelectable(FirewallMode.Learning));
#pragma warning disable CS0618 // the retired values, which only older configurations still carry
            Assert.IsFalse(FirewallModes.IsSelectable(FirewallMode.AllowOutgoing));
            Assert.IsFalse(FirewallModes.IsSelectable(FirewallMode.Disabled));
            // A client could ask for them; leaving AutoLearn for them would not be a restricting switch either.
            Assert.IsFalse(PasswordLock.IsRestrictingModeSwitch(FirewallMode.Learning, FirewallMode.AllowOutgoing));
            Assert.IsFalse(PasswordLock.IsRestrictingModeSwitch(FirewallMode.Learning, FirewallMode.Disabled));
#pragma warning restore CS0618
            Assert.IsFalse(FirewallModes.IsSelectable(FirewallMode.Unknown), "Unknown would install no default block.");
            Assert.IsFalse(FirewallModes.IsSelectable((FirewallMode)42));

            Assert.IsTrue(PasswordLock.IsRestrictingModeSwitch(FirewallMode.Learning, FirewallMode.Normal));
            Assert.IsFalse(PasswordLock.IsRestrictingModeSwitch(FirewallMode.BlockAll, FirewallMode.Normal), "Normal opens the exceptions again.");
        }

        [TestMethod]
        public void Modes_AnOlderConfigurationLoadsAndItsRetiredSettingsAreTurnedOff()
        {
            var old = new ServerConfiguration { ActiveProfileName = "Default", ConfigVersion = 3 };
#pragma warning disable CS0618 // as an older version saved it
            old.StartupMode = FirewallMode.AllowOutgoing;
            old.ActiveProfile.AllowLocalSubnet = true;
            var other = new ServerProfileConfiguration("Other") { AllowLocalSubnet = true };
            old.Profiles.Add(other);
            old.Profiles.Add(new ServerProfileConfiguration("Third"));

            ServerConfiguration loaded = SerializationHelper.Deserialize(SerializationHelper.Serialize(old), new ServerConfiguration());
            Assert.AreEqual(FirewallMode.AllowOutgoing, loaded.StartupMode, "An older configuration must still load.");
            Assert.IsTrue(loaded.ActiveProfile.AllowLocalSubnet);

            // Whatever the version: a configuration written by an older controller or imported from a file is current.
            List<string> cleared = loaded.ClearRetiredModes();
            CollectionAssert.AreEqual(new[] { "StartupMode=AllowOutgoing", "AllowLocalSubnet:Default", "AllowLocalSubnet:Other" }, cleared);
            Assert.AreEqual(FirewallMode.Normal, loaded.StartupMode);
            foreach (ServerProfileConfiguration profile in loaded.Profiles)
                Assert.IsFalse(profile.AllowLocalSubnet, profile.ProfileName);
#pragma warning restore CS0618
            Assert.AreEqual(0, loaded.ClearRetiredModes().Count, "Nothing left to turn off, so nothing more to tell.");
        }

        [TestMethod]
        public void Modes_TheModesThatStayAreKeptAndUnknownBecomesNormalSilently()
        {
            foreach (FirewallMode mode in new[] { FirewallMode.Normal, FirewallMode.BlockAll, FirewallMode.Learning })
            {
                var cfg = new ServerConfiguration { ActiveProfileName = "Default", StartupMode = mode };
                Assert.AreEqual(0, cfg.ClearRetiredModes().Count, mode.ToString());
                Assert.AreEqual(mode, cfg.StartupMode);
            }

#pragma warning disable CS0618
            var disabled = new ServerConfiguration { ActiveProfileName = "Default", StartupMode = FirewallMode.Disabled };
#pragma warning restore CS0618
            CollectionAssert.AreEqual(new[] { "StartupMode=Disabled" }, disabled.ClearRetiredModes());
            Assert.AreEqual(FirewallMode.Normal, disabled.StartupMode);

            var unknown = new ServerConfiguration { ActiveProfileName = "Default", StartupMode = FirewallMode.Unknown };
            Assert.AreEqual(0, unknown.ClearRetiredModes().Count, "Not a setting the user chose: nothing to tell.");
            Assert.AreEqual(FirewallMode.Normal, unknown.StartupMode);
        }

        [TestMethod]
        public void Modes_TheTrayNoLongerOffersThemAndTheNoticeIsInEveryLanguage()
        {
            var flags = System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic;
            foreach (string field in new[] { "mnuModeDisabled", "mnuModeAllowOutgoing", "mnuAllowLocalSubnet" })
                Assert.IsNull(typeof(EclusaController).GetField(field, flags), field);
            Assert.IsNotNull(typeof(EclusaController).GetField("mnuModeNormal", flags), "The check above looks at the right type.");

            AssertInEveryLanguage("Messages", "RetiredModesNotice", v => v.Length > 80);
        }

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
            string source = File.ReadAllText(Phase1HardeningTests.FindRepositoryFile(Path.Combine("Eclusa", "EclusaService.cs")));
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
            string source = File.ReadAllText(Phase1HardeningTests.FindRepositoryFile(Path.Combine("Eclusa", "WindowsFirewall.cs")));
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
            Assert.IsTrue(EclusaServer.PinCheckStillValid(SomeFile, SomeFile, checkedAt, soon, true));

            // Another file put in its place: same size and times, other file index.
            Assert.IsFalse(EclusaServer.PinCheckStillValid(SomeFile, SomeFile with { FileIndex = 43 }, checkedAt, soon, true));
            // Written in place: the change time moved even if the write time was set back.
            Assert.IsFalse(EclusaServer.PinCheckStillValid(SomeFile, SomeFile with { ChangeTime = 1234568 }, checkedAt, soon, true));
            Assert.IsFalse(EclusaServer.PinCheckStillValid(SomeFile, SomeFile with { VolumeSerial = 1 }, checkedAt, soon, true));
            Assert.IsFalse(EclusaServer.PinCheckStillValid(SomeFile, PinFileState.Missing, checkedAt, soon, true));
        }

        [TestMethod]
        public void PinCheck_AFileNoWatcherReportsOnIsCheckedAtEveryMinute()
        {
            DateTime checkedAt = new(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);
            DateTime nextMinute = checkedAt.AddMinutes(1);
            Assert.IsTrue(EclusaServer.PinCheckStillValid(SomeFile, SomeFile, checkedAt, nextMinute, watched: true), "A watched file keeps its result.");
            Assert.IsFalse(EclusaServer.PinCheckStillValid(SomeFile, SomeFile, checkedAt, nextMinute, watched: false), "An unwatched file is read again.");
            Assert.IsTrue(EclusaServer.UnwatchedPinRecheckInterval < TimeSpan.FromMinutes(1), "Must expire before the next minute timer.");
            Assert.IsFalse(EclusaServer.PinCheckStillValid(SomeFile, SomeFile, checkedAt, checkedAt.AddMinutes(31), watched: true), "Every file is read again at least every 30 minutes.");
            Assert.IsFalse(EclusaServer.PinCheckStillValid(SomeFile, SomeFile, checkedAt, checkedAt.AddMinutes(-5), watched: true), "A clock set back does not extend a result.");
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

        // ---- P2.3: a signer pin also needs the same issuer and program names, and never accepts a code runner ----

        private static ExecutablePin SignedPin() => new()
        {
            Path = @"C:\Users\alice\AppData\Local\Programs\Editor\Code.exe",
            Signer = "CN=Publisher",
            Issuer = "CN=Publisher CA 1",
            OriginalName = "Code.exe",
            InternalName = "Code",
        };

        [TestMethod]
        public void Pin_ASignedFileMustKeepIssuerAndNames()
        {
            ExecutablePin pin = SignedPin();
            Assert.IsTrue(ExecutablePins.SignerPinAccepts(pin, "CN=Publisher", "CN=Publisher CA 1", "code.exe", "Code"), "A signed update with the same names is the same program (names compare without case).");
            Assert.IsFalse(ExecutablePins.SignerPinAccepts(pin, "CN=Publisher", "CN=Publisher CA 1", "MSBuild.exe", "MSBuild"), "Another program of the same publisher.");
            Assert.IsFalse(ExecutablePins.SignerPinAccepts(pin, "CN=Publisher", "CN=Publisher CA 1", "Code.exe", "Other"));
            Assert.IsFalse(ExecutablePins.SignerPinAccepts(pin, "CN=Publisher", "CN=Other CA", "Code.exe", "Code"), "Issued by another CA.");
            Assert.IsFalse(ExecutablePins.SignerPinAccepts(pin, "CN=Someone else", "CN=Publisher CA 1", "Code.exe", "Code"));
            Assert.IsFalse(ExecutablePins.SignerPinAccepts(pin, null, null, "Code.exe", "Code"), "Unsigned.");

            // A file pinned without version names is matched only by files without them.
            ExecutablePin nameless = SignedPin();
            nameless.OriginalName = string.Empty;
            nameless.InternalName = string.Empty;
            Assert.IsTrue(ExecutablePins.SignerPinAccepts(nameless, "CN=Publisher", "CN=Publisher CA 1", string.Empty, string.Empty));
            Assert.IsFalse(ExecutablePins.SignerPinAccepts(nameless, "CN=Publisher", "CN=Publisher CA 1", "Code.exe", string.Empty));

            // A pin taken before issuers and names were pinned compares the signer only, until it is taken again.
            var legacy = new ExecutablePin { Path = pin.Path, Signer = "CN=Publisher" };
            Assert.IsTrue(ExecutablePins.SignerPinAccepts(legacy, "CN=Publisher", "CN=Any CA", "Any.exe", "Any"));
            Assert.IsTrue(ExecutablePins.NeedsRepin(legacy, exactWanted: false));
        }

        [TestMethod]
        public void Pin_IsTakenAgainOnlyWhenItsKindChangesOrItIsOldAndOnlyWhileTheFileStillMatches()
        {
            Assert.IsFalse(ExecutablePins.NeedsRepin(SignedPin(), exactWanted: false), "A current signer pin stays.");
            Assert.IsTrue(ExecutablePins.NeedsRepin(SignedPin(), exactWanted: true), "Asked for the exact file.");
            var exact = new ExecutablePin { Path = "x", Sha256 = "AA", Exact = true };
            Assert.IsTrue(ExecutablePins.NeedsRepin(exact, exactWanted: false), "No longer asked for the exact file.");
            Assert.IsFalse(ExecutablePins.NeedsRepin(exact, exactWanted: true));
            Assert.IsFalse(ExecutablePins.NeedsRepin(new ExecutablePin { Path = "x", Sha256 = "AA" }, exactWanted: false), "An unsigned file's hash pin stays.");
            Assert.IsFalse(ExecutablePins.NeedsRepin(new ExecutablePin { Path = "x" }, exactWanted: true), "A pin of a missing file is never taken again.");

            const string path = @"C:\Users\alice\AppData\Local\Tool\tool.exe";
            var ex = new FirewallExceptionV3(new ExecutableSubject(path), TcpUdpPolicy.OutboundOnly())
            {
                Pin = new ExecutablePin { Path = path, Signer = "CN=Publisher" },
            };
            var list = new List<FirewallExceptionV3> { ex };
            var computed = new List<(string, bool)>();
            ExecutablePin Compute(string p, bool exactFile) { computed.Add((p, exactFile)); return new ExecutablePin { Path = p, Sha256 = "NEW", Exact = exactFile }; }

            // The file was replaced since: the old pin no longer matches, so it is kept and the program stays blocked.
            Assert.IsFalse(ExecutablePins.EnsurePins(list, _ => true, Compute, (_, _) => false));
            Assert.AreEqual("CN=Publisher", ex.Pin!.Signer);
            Assert.AreEqual(0, computed.Count);

            // Still the pinned file: the pin is taken again, in full.
            Assert.IsTrue(ExecutablePins.EnsurePins(list, _ => true, Compute, (_, _) => true));
            Assert.AreEqual("NEW", ex.Pin!.Sha256);
            CollectionAssert.AreEqual(new[] { (path, false) }, computed);

            // Asked for the exact file: taken again as an exact pin, while the file still matches.
            computed.Clear();
            ex.PinExactFile = true;
            Assert.IsTrue(ExecutablePins.EnsurePins(list, _ => true, Compute, (_, _) => true));
            Assert.IsTrue(ex.Pin!.Exact);
            CollectionAssert.AreEqual(new[] { (path, true) }, computed);
        }

        // A path that cannot even be checked never stops the exceptions after it from being pinned, and is pinned to no
        // file itself, so it allows nothing.
        [TestMethod]
        public void Pin_AnUnreadablePathStopsNoOtherPin()
        {
            string unreadable = @"C:\Apps\" + new string('a', 300) + @"\Tool.exe";
            const string other = @"C:\Users\alice\AppData\Local\Tool\tool.exe";
            var first = new FirewallExceptionV3(new ExecutableSubject(unreadable), new UnrestrictedPolicy());
            var second = new FirewallExceptionV3(new ExecutableSubject(other), new UnrestrictedPolicy());
            bool NeedsPin(string p) => (p == unreadable) ? throw new PathTooLongException() : true;
            Assert.IsTrue(ExecutablePins.EnsurePins(new[] { first, second }, NeedsPin, (p, exact) => new ExecutablePin { Path = p, Sha256 = "AA", Exact = exact }));
            Assert.AreEqual(unreadable, first.Pin!.Path);
            Assert.IsNull(first.Pin.Sha256, "pinned to no file");
            Assert.IsNull(first.Pin.Signer);
            Assert.AreEqual("AA", second.Pin!.Sha256);

            // Never throws, whatever the path (Path.GetDirectoryName does for these).
            _ = ExecutablePins.DirectoryOf(unreadable);
            _ = ExecutablePins.DirectoryOf(@"C:\Apps\a|b\Tool.exe");
            Assert.AreEqual(@"C:\Apps", ExecutablePins.DirectoryOf(@"C:\Apps\Tool.exe"));
        }

        // Windows takes each of these forms to a file (PathMapper), and a user may be able to replace that file: none of
        // them escapes the pin, whatever folder it leads to.
        [TestMethod]
        public void Pin_APathInAnotherFormIsPinnedWhereverItLeads()
        {
            foreach (string path in new[]
            {
                @"\\?\C:\Users\Bob\AppData\Local\App\app.exe",
                @"\??\C:\Users\Bob\AppData\Local\App\app.exe",
                @"\\.\C:\Users\Bob\AppData\Local\App\app.exe",
                @"\\?\C:\Program Files\App\app.exe",
                @"\\?\UNC\server\share\app.exe",
                @"\SystemRoot\Temp\app.exe",
                @"\Device\HarddiskVolume3\Users\Bob\AppData\Local\App\app.exe",
                @"%LOCALAPPDATA%\App\app.exe",
                @"app.exe",
            })
            {
                Assert.IsTrue(ExecutablePins.NeedsPin(path), path);
            }
            Assert.IsFalse(ExecutablePins.NeedsPin("System"), "the kernel is not a file");
            Assert.IsFalse(ExecutablePins.NeedsPin("system"));
        }

        // A path that is not plain is pinned to the file its rule names, read through its NT name, and never to the file
        // .NET would find under the string: "\Device\..." is a folder of the current drive to .NET, which any user can
        // create, and "C:\Windows.\..." is C:\Windows.
        [TestMethod]
        public void Pin_IsTakenFromTheFileTheRuleNames()
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                Assert.Inconclusive("Needs Windows' NT names.");
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string notepad = Path.Combine(windows, "notepad.exe");
            Assert.IsTrue(File.Exists(notepad));
            Assert.IsTrue(ExecutablePins.IsPlain(notepad));
            Assert.AreEqual(notepad, ExecutablePins.FileAt(notepad), "a plain path is read as it is");
            string exact = ExecutablePins.Compute(notepad, exact: true).Sha256!;
            Assert.IsNotNull(exact);

            foreach (string other in new[] { @"\\?\" + notepad, @"\??\" + notepad, @"\\.\" + notepad, @"\SystemRoot\notepad.exe",
                PathMapper.Instance.ConvertPathIgnoreErrors(notepad, PathFormat.NativeNt) })
            {
                Assert.IsFalse(ExecutablePins.IsPlain(other), other);
                string? file = ExecutablePins.FileAt(other);
                Assert.IsNotNull(file, other);
                StringAssert.StartsWith(file, @"\\?\GLOBALROOT\Device\", other);
                ExecutablePin pin = ExecutablePins.Compute(other, exact: true);
                Assert.AreEqual(other, pin.Path);
                Assert.AreEqual(exact, pin.Sha256, other);
                Assert.IsTrue(ExecutablePins.Matches(pin, other), other);
                Assert.AreEqual(PinnedFile.Same, ExecutablePins.Check(pin, other, ExecutablePins.Matches), other);
            }

            // The rule keeps a dot at the end of a folder's name, so the pin does too: that is another folder.
            string dotted = windows + @".\notepad.exe";
            Assert.IsFalse(ExecutablePins.IsPlain(dotted));
            Assert.IsTrue(ExecutablePins.NeedsPin(dotted), "not exempt as a Windows folder");
            ExecutablePin none = ExecutablePins.Compute(dotted, exact: true);
            Assert.IsNull(none.Sha256, "pinned to no file: there is none under that name");
            Assert.AreEqual(PinnedFile.Missing, ExecutablePins.Check(none, dotted, ExecutablePins.Matches));

            // A decoy where .NET would look instead is never read.
            string drive = Path.GetPathRoot(windows)!;
            string deviceDir = Path.Combine(drive, "Device");
            bool madeDeviceDir = !Directory.Exists(deviceDir);
            string decoyDir = Path.Combine(deviceDir, "HarddiskVolume" + Guid.NewGuid().ToString("N"));
            string ntPath = decoyDir.Substring(2) + @"\app.exe";       // \Device\HarddiskVolume<guid>\app.exe
            try
            {
                Directory.CreateDirectory(decoyDir);
                File.WriteAllBytes(Path.Combine(decoyDir, "app.exe"), new byte[] { 1, 2, 3 });
            }
            catch (UnauthorizedAccessException)
            {
                Assert.Inconclusive("Cannot create a folder at the root of the drive.");
            }
            try
            {
                Assert.IsTrue(ExecutablePins.NeedsPin(ntPath));
                ExecutablePin decoy = ExecutablePins.Compute(ntPath, exact: true);
                Assert.IsNull(decoy.Sha256, "no volume has that name: pinned to no file, not to the decoy");
                Assert.AreEqual(PinnedFile.Missing, ExecutablePins.Check(decoy, ntPath, ExecutablePins.Matches));
            }
            finally
            {
                Directory.Delete(decoyDir, true);
                if (madeDeviceDir)
                    Directory.Delete(deviceDir);
            }
        }

        [TestMethod]
        public void Pin_ACodeRunnerNeverTakesThePlaceOfAProgramThatIsNotOne()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "eclusa-pin2-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                string runner = Path.Combine(tempDir, "cmd.exe");
                File.WriteAllBytes(runner, new byte[] { 1, 2, 3, 4 });
                ExecutablePin pinnedAsRunner = ExecutablePins.Compute(runner);
                Assert.IsTrue(pinnedAsRunner.CodeRunner, "cmd.exe is a code runner by its name.");
                Assert.IsTrue(ExecutablePins.Matches(pinnedAsRunner, runner), "Allowed deliberately as a code runner: still matches.");

                var pinnedAsOther = new ExecutablePin { Path = runner, Sha256 = pinnedAsRunner.Sha256, CodeRunner = false };
                Assert.IsFalse(ExecutablePins.Matches(pinnedAsOther, runner), "Same bytes, but a code runner where the pinned file was not one.");

                string tool = Path.Combine(tempDir, "tool.exe");
                File.WriteAllBytes(tool, new byte[] { 5, 6, 7 });
                ExecutablePin exact = ExecutablePins.Compute(tool, exact: true);
                Assert.IsTrue(exact.Exact);
                Assert.IsNotNull(exact.Sha256);
                Assert.IsNull(exact.Signer);
                Assert.IsFalse(exact.CodeRunner);
                Assert.IsTrue(ExecutablePins.Matches(exact, tool));
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [TestMethod]
        public void Pin_AnotherProgramOfTheSamePublisherNoLongerMatches()
        {
            // The review's case: a signed program in a user folder replaced by another binary signed by the same publisher.
            string dotnetDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet");
            string dotnet = Path.Combine(dotnetDir, "dotnet.exe");
            string? hostfxr = Directory.Exists(Path.Combine(dotnetDir, "host"))
                ? Array.Find(Directory.GetFiles(Path.Combine(dotnetDir, "host"), "hostfxr.dll", SearchOption.AllDirectories), _ => true)
                : null;
            var dotnetSigner = File.Exists(dotnet) ? ExecutablePins.GetValidSignerAndIssuer(dotnet) : null;
            if ((dotnetSigner is null) || (hostfxr is null) || (ExecutablePins.GetValidSigner(hostfxr) != dotnetSigner.Value.Subject))
                Assert.Inconclusive("Needs dotnet.exe and hostfxr.dll validly signed by the same publisher.");

            string tempDir = Path.Combine(Path.GetTempPath(), "eclusa-pin3-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                string app = Path.Combine(tempDir, "app.exe");
                File.Copy(dotnet, app);
                ExecutablePin pin = ExecutablePins.Compute(app);
                Assert.AreEqual(dotnetSigner.Value.Subject, pin.Signer);
                Assert.AreEqual(dotnetSigner.Value.Issuer, pin.Issuer);
                Assert.IsNotNull(pin.OriginalName);
                Assert.IsNotNull(pin.InternalName);
                Assert.IsTrue(ExecutablePins.Matches(pin, app));

                File.Copy(hostfxr!, app, overwrite: true);
                Assert.IsFalse(ExecutablePins.Matches(pin, app), "Same signer, other program: no longer the pinned file.");
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        // ---- P2.4: a wildcard clone needs the template's signer and is never a code runner ----

        [TestMethod]
        public void Wildcard_ACloneInAUserFolderNeedsTheTemplatesSignerPinNotJustAnySignature()
        {
            var template = new FirewallExceptionV3(new ExecutableSubject(SignedPin().Path), TcpUdpPolicy.OutboundOnly())
            {
                WildcardPattern = @"C:\Users\alice\AppData\Local\Programs\Editor\app-*\Code.exe",
                Pin = SignedPin(),
            };
            (string, string)? Publisher() => ("CN=Publisher", "CN=Publisher CA 1");
            (string, string)? OtherPublisher() => ("CN=Someone else", "CN=Some CA");
            (string, string) Names() => ("Code.exe", "Code");
            (string, string) OtherNames() => ("MSBuild.exe", "MSBuild");
            int signerReads = 0;
            (string, string)? Counting() { signerReads++; return Publisher(); }

            Assert.AreEqual(EclusaServer.WildcardCloneDecision.Allowed, EclusaServer.DecideWildcardClone(template, true, false, Publisher, Names), "A new version of the same program.");
            Assert.AreEqual(EclusaServer.WildcardCloneDecision.OtherSigner, EclusaServer.DecideWildcardClone(template, true, false, OtherPublisher, Names), "Any valid signature is not enough.");
            Assert.AreEqual(EclusaServer.WildcardCloneDecision.OtherSigner, EclusaServer.DecideWildcardClone(template, true, false, Publisher, OtherNames), "Another program of the same publisher.");
            Assert.AreEqual(EclusaServer.WildcardCloneDecision.OtherSigner, EclusaServer.DecideWildcardClone(template, true, false, () => null, Names), "Unsigned.");
            Assert.AreEqual(EclusaServer.WildcardCloneDecision.CodeRunner, EclusaServer.DecideWildcardClone(template, true, true, Publisher, Names), "A code runner is never cloned, even from the same publisher.");
            Assert.AreEqual(EclusaServer.WildcardCloneDecision.CodeRunner, EclusaServer.DecideWildcardClone(template, false, true, Publisher, Names), "Nor in a protected folder.");

            Assert.AreEqual(EclusaServer.WildcardCloneDecision.Allowed, EclusaServer.DecideWildcardClone(template, false, false, Counting, Names), "A folder only administrators can write to needs no signer check.");
            Assert.AreEqual(0, signerReads, "The file is not read when not needed.");

            var unpinned = Utils.DeepClone(template);
            unpinned.Pin = null;
            Assert.AreEqual(EclusaServer.WildcardCloneDecision.NoReferenceSigner, EclusaServer.DecideWildcardClone(unpinned, true, false, Publisher, Names));
            var hashPinned = Utils.DeepClone(template);
            hashPinned.Pin = new ExecutablePin { Path = template.Pin!.Path, Sha256 = "AA" };
            Assert.AreEqual(EclusaServer.WildcardCloneDecision.NoReferenceSigner, EclusaServer.DecideWildcardClone(hashPinned, true, false, Publisher, Names), "An unsigned template has no publisher to compare with.");
            var exact = Utils.DeepClone(template);
            exact.PinExactFile = true;
            Assert.AreEqual(EclusaServer.WildcardCloneDecision.ExactPin, EclusaServer.DecideWildcardClone(exact, false, false, Publisher, Names), "Asked to allow every update again.");
        }

        // ---- P2.6: database updates that change rules in use wait for the user; Eclusa's own HTTPS only when asked ----

        private static DatabaseClasses.Application DbEntry(string name, string port) => new()
        {
            Name = name,
            Components = { new DatabaseClasses.SubjectIdentity(GlobalSubject.Instance) { Policy = new TcpUdpPolicy { AllowedRemoteTcpConnectPorts = port } } }
        };

        [TestMethod]
        public void DatabaseUpdate_OnlyEntriesInUseWhoseDefinitionChangesWait()
        {
            var current = new DatabaseClasses.AppDatabase(new List<DatabaseClasses.Application>
            {
                DbEntry("Same", "53"), DbEntry("Changed", "80"), DbEntry("Removed", "1"), DbEntry("NotInUse", "9")
            });
            var candidate = new DatabaseClasses.AppDatabase(new List<DatabaseClasses.Application>
            {
                DbEntry("Added", "2"), DbEntry("NotInUse", "10"), DbEntry("Changed", "8080"), DbEntry("Same", "53")
            });

            List<string> changed = EclusaServer.ChangedDatabaseEntries(current, candidate, new[] { "Same", "changed", "Removed", "Added", "CHANGED", "Missing" });

            // A changed definition, one the update removes and one it adds all change what is allowed; each name once, in
            // the order given and as given. An entry not in use, or missing from both, changes nothing here.
            CollectionAssert.AreEqual(new[] { "changed", "Removed", "Added" }, changed);
        }

        [TestMethod]
        public void DatabaseUpdate_TheSameEntriesInAnotherOrderChangeNothing()
        {
            var current = new DatabaseClasses.AppDatabase(new List<DatabaseClasses.Application> { DbEntry("A", "53"), DbEntry("B", "80") });
            var candidate = new DatabaseClasses.AppDatabase(new List<DatabaseClasses.Application> { DbEntry("B", "80"), DbEntry("A", "53") });

            Assert.AreEqual(0, EclusaServer.ChangedDatabaseEntries(current, candidate, new[] { "A", "B" }).Count, "Compared entry by entry, not file by file.");
            Assert.AreEqual(0, EclusaServer.ChangedDatabaseEntries(current, candidate, Array.Empty<string>()).Count, "Nothing in use: nothing waits.");
        }

        [TestMethod]
        public void SelfUpdateRule_ServiceOnlyExceptDuringAManualCheck()
        {
            var now = new DateTime(2026, 12, 19, 12, 0, 0, DateTimeKind.Utc);
            Assert.AreEqual(TimeSpan.FromMinutes(10), EclusaServer.SelfUpdateWindow, "The tooltip in Manage says 10 minutes.");
            const string system = EclusaServer.LOCAL_SYSTEM_SID, admins = EclusaServer.ADMINISTRATORS_GROUP_SID;

            Assert.AreEqual(system, EclusaServer.SelfUpdateRuleSid(false, true, DateTime.MinValue, now), "Automatic checks on: the service alone, never an elevated tray.");
            Assert.IsNull(EclusaServer.SelfUpdateRuleSid(false, false, DateTime.MinValue, now), "Automatic checks off: Eclusa gets no network of its own.");
            foreach (bool auto in new[] { true, false })
            {
                Assert.AreEqual(admins, EclusaServer.SelfUpdateRuleSid(false, auto, now + EclusaServer.SelfUpdateWindow, now), "A manual check opens it to elevated Eclusa processes.");
                Assert.AreEqual(admins, EclusaServer.SelfUpdateRuleSid(false, auto, now.AddSeconds(1), now));
                Assert.AreEqual(auto ? system : null, EclusaServer.SelfUpdateRuleSid(false, auto, now, now), "And it closes when the window ends.");
                foreach (DateTime until in new[] { DateTime.MinValue, now, now.AddSeconds(1), now + EclusaServer.SelfUpdateWindow })
                    Assert.IsNull(EclusaServer.SelfUpdateRuleSid(true, auto, until, now), "Block all: no rule at all.");
            }
        }

        [TestMethod]
        public void SelfUpdateWindow_OnlyAnElevatedEclusaMayOpenIt()
        {
            Assert.AreEqual(2066, (int)MessageType.SELF_UPDATE_WINDOW, "Message numbers are part of the pipe protocol.");
            Assert.IsTrue((int)MessageType.SELF_UPDATE_WINDOW > 2047, "A privileged command.");

            // The window is opened for the updater, which already runs elevated after Manage asked the password, or from
            // the command line of an administrator; it opens nothing but Eclusa's own HTTPS, for administrators.
            Assert.IsTrue(PasswordLock.IsAllowedWithoutPassword(MessageType.SELF_UPDATE_WINDOW, FirewallMode.Normal, null, true));
            Assert.IsTrue(PasswordLock.IsAllowedWhileLocked(MessageType.SELF_UPDATE_WINDOW, FirewallMode.Normal, null, true));
            Assert.IsFalse(PasswordLock.IsAllowedWithoutPassword(MessageType.SELF_UPDATE_WINDOW, FirewallMode.Normal, null, false));
            Assert.IsFalse(PasswordLock.IsAllowedWhileLocked(MessageType.SELF_UPDATE_WINDOW, FirewallMode.Normal, null, false));
        }

        [TestMethod]
        public void ApplyDatabaseUpdate_NeedsThePasswordWhichTheAnswerDoesNotCarry()
        {
            Assert.AreEqual(2065, (int)MessageType.APPLY_DATABASE_UPDATE, "Message numbers are part of the pipe protocol.");
            Assert.IsTrue((int)MessageType.APPLY_DATABASE_UPDATE > 2047, "A privileged command.");
            Assert.IsFalse(PasswordLock.IsAllowedWithoutPassword(MessageType.APPLY_DATABASE_UPDATE, FirewallMode.Normal, null, true), "Even an administrator gives the password.");
            Assert.IsFalse(PasswordLock.IsAllowedWhileLocked(MessageType.APPLY_DATABASE_UPDATE, FirewallMode.Normal, null, true));

            PipeMessageApplyDatabaseUpdate request = PipeMessageApplyDatabaseUpdate.CreateRequest("password");
            Assert.AreEqual("password", PasswordLock.AuthorizationOf(request));
            var parsed = SerializationHelper.Deserialize<PipeMessage>(SerializationHelper.Serialize<PipeMessage>(request), PipeMessageComError.Instance) as PipeMessageApplyDatabaseUpdate;
            Assert.IsNotNull(parsed, "It crosses the pipe as itself.");
            Assert.AreEqual(MessageType.APPLY_DATABASE_UPDATE, parsed!.Type);
            Assert.AreEqual("password", parsed.Authorization);
            Assert.IsNull(parsed.CreateResponse().Authorization);

            var window = SerializationHelper.Deserialize<PipeMessage>(SerializationHelper.Serialize<PipeMessage>(PipeMessageSimple.CreateRequest(MessageType.SELF_UPDATE_WINDOW)), PipeMessageComError.Instance);
            Assert.AreEqual(MessageType.SELF_UPDATE_WINDOW, window.Type);
        }

        [TestMethod]
        public void DatabaseUpdate_TheNoticePromptAndTooltipAreInEveryLanguage()
        {
            AssertInEveryLanguage("Messages", "DatabaseUpdatePendingNotice", v => v.Contains("{0}"));
            // A title line, then the content (see EclusaController.OfferPendingDatabase).
            AssertInEveryLanguage("Messages", "DatabaseUpdateApplyPrompt", v => v.Contains("{0}") && (v.IndexOf('\n') > 0));
            AssertInEveryLanguage("Messages", "AutoUpdateCheckToolTip", v => v.Contains("github.com") && v.Contains("10"));
        }

        // ---- P2.8: WSL 2 asks first and says that it is for every program ----

        [TestMethod]
        public void Wsl_TheExceptionNameMatchesTheDatabase()
        {
            string json = File.ReadAllText(Phase1HardeningTests.FindRepositoryFile(Path.Combine("Eclusa", "Database", "SpecialApplications", "Special WSL2.json")));
            Assert.IsTrue(json.Contains("\"Name\": \"" + EclusaServer.WSL_EXCEPTION + "\""), "The confirmation is keyed on the database name.");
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
            string neutral = Phase1HardeningTests.FindRepositoryFile(Path.Combine("Eclusa", "Resources", resxBase + ".resx"));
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

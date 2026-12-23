using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace StrongWall.Tests
{
    // Tests for the findings R-07, R-08 and R-11 of the 2026-12-22 adversarial review.
    [TestClass]
    public class Phase5HardeningTests
    {
        // ---- Whitelist by window ----

        [TestMethod]
        public void WhitelistByWindow_TakesProgramsButNotPartsOfWindows()
        {
            foreach (string shell in new[] { "Shell_TrayWnd", "Windows.UI.Core.CoreWindow", "TopLevelWindowForOverflowXamlIsland", "Progman" })
                Assert.IsTrue(Utils.IsShellSurfaceClass(shell), shell);
            foreach (string program in new[] { "CabinetWClass", "ApplicationFrameWindow", "Chrome_WidgetWin_1", "Notepad", "" })
                Assert.IsFalse(Utils.IsShellSurfaceClass(program), program);
        }

        // ---- Connections: what Windows has not delivered yet ----

        private static FirewallLogEntry Blocked(string app, int second, int localPort, FilterGroup group = FilterGroup.DefaultAction) => new()
        {
            Timestamp = new DateTime(2026, 12, 23, 3, 0, second),
            Event = FirewallLogEvent.ClassifyDrop,
            Protocol = Protocol.TCP,
            Direction = RuleDirection.Out,
            AppPath = app,
            LocalPort = localPort,
            RemotePort = 443,
            FilterGroup = group
        };

        [TestMethod]
        public void FirewallLog_AddsWhatWindowsStillHoldsOnceAndInOrder()
        {
            FirewallLogEntry[] received = { Blocked("a.exe", 1, 50001), Blocked("b.exe", 3, 50003) };
            // b.exe again, read after the rules changed; and two that only Windows has, one of them older.
            var pending = new List<FirewallLogEntry> { Blocked("b.exe", 3, 50003, FilterGroup.ExternalApp), Blocked("new.exe", 9, 50009), Blocked("late.exe", 2, 50002) };

            FirewallLogEntry[] merged = StrongWallServer.MergeFirewallLog(received, pending, 500);
            CollectionAssert.AreEqual(new[] { "a.exe", "late.exe", "b.exe", "new.exe" }, merged.Select(e => e.AppPath).ToArray());
            Assert.AreEqual(FilterGroup.DefaultAction, merged[2].FilterGroup, "The reason found when the event arrived is kept.");

            CollectionAssert.AreEqual(new[] { "b.exe", "new.exe" }, StrongWallServer.MergeFirewallLog(received, pending, 2).Select(e => e.AppPath).ToArray(), "Over the limit, the newest stay.");
        }

        // ---- R-07: a slow or silent service does not make the tray repeat a change ----

        // Sends one request to a service that reads it and hangs up without answering, and counts how often it arrived.
        private static int DeliveriesWithoutAnswer(TwMessage request)
        {
            string name = "StrongWallTests-" + Guid.NewGuid().ToString("N");
            int deliveries = 0;
            using var stop = new CancellationTokenSource();
            using var ready = new ManualResetEventSlim();
            Task service = Task.Run(async () =>
            {
                while (!stop.IsCancellationRequested)
                {
                    using var pipe = new NamedPipeServerStream(name, PipeDirection.InOut, 2, PipeTransmissionMode.Message, PipeOptions.Asynchronous);
                    ready.Set();
                    try { await pipe.WaitForConnectionAsync(stop.Token); }
                    catch (OperationCanceledException) { return; }

                    if (await pipe.ReadAsync(new byte[64 * 1024], 0, 64 * 1024) > 0)
                        Interlocked.Increment(ref deliveries);
                }
            });
            Assert.IsTrue(ready.Wait(5000));

            TwMessage response = new PipeClientEndpoint(name).QueueMessage(request).Response;
            Assert.AreEqual(MessageType.COM_ERROR, response.Type);

            stop.Cancel();
            Assert.IsTrue(service.Wait(5000));
            return deliveries;
        }

        [TestMethod]
        public void Client_ARequestTheServiceReceivedIsRepeatedOnlyIfItJustReads()
        {
            Assert.AreEqual(1, DeliveriesWithoutAnswer(TwMessageModeSwitch.CreateRequest(FirewallMode.BlockAll)));
            Assert.AreEqual(1, DeliveriesWithoutAnswer(TwMessageSimple.CreateRequest(MessageType.LOCK)));
            Assert.AreEqual(2, DeliveriesWithoutAnswer(TwMessageIsLocked.CreateRequest()));
        }

        [TestMethod]
        public void Client_ResendRule()
        {
            // A password check counts wrong passwords, so it is not repeated either.
            foreach (MessageType type in new[] { MessageType.UNLOCK, MessageType.ADD_EXCEPTIONS, MessageType.AUTOLEARN_ALLOW, MessageType.PUT_SETTINGS, MessageType.SET_PASSPHRASE })
            {
                Assert.IsFalse(PipeClientEndpoint.MayResend(type, delivered: true), type.ToString());
                Assert.IsTrue(PipeClientEndpoint.MayResend(type, delivered: false), type.ToString());
            }
            Assert.IsTrue(PipeClientEndpoint.MayResend(MessageType.GET_SETTINGS, delivered: true));
        }

        [TestMethod]
        public void Client_NoAnswerIsNotTakenAsNoPasswordSet()
        {
            Assert.IsNull(new Controller("StrongWallTests-" + Guid.NewGuid().ToString("N")).IsServerLocked);
        }

        [TestMethod]
        public void UpdateFiles_CannotComeThroughThePipe()
        {
            TwMessage message = new TwMessageUpdateDownloaded(new UpdateDescriptor(), new byte[] { 1 }, null);
            Assert.IsTrue((int)message.Type > 4095, "The pipe refuses internal messages by number.");
            Assert.ThrowsExactly<JsonException>(() => SerializationHelper.Serialize(message));
        }

        // ---- R-08: the audit policy AutoLearn changes is put back even after a crash ----

        private sealed class SavedPolicyFile : IDisposable
        {
            private readonly string _previous = FirewallLogWatcher.SavedAuditPolicyPath;
            private readonly string _folder = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "sw-audit-" + Guid.NewGuid().ToString("N"));

            public SavedPolicyFile()
            {
                Directory.CreateDirectory(_folder);
                FirewallLogWatcher.SavedAuditPolicyPath = Path;
            }

            public string Path => System.IO.Path.Combine(_folder, "auditpolicy");

            public void Dispose()
            {
                FirewallLogWatcher.SavedAuditPolicyPath = _previous;
                Directory.Delete(_folder, true);
            }
        }

        [TestMethod]
        public void AuditPolicy_TheSavedValueSurvivesAndADamagedOneMeansNoAuditing()
        {
            using var file = new SavedPolicyFile();
            Assert.IsNull(FirewallLogWatcher.ReadSavedAuditPolicy());

            for (uint policy = 0; policy <= 4; ++policy)
            {
                FirewallLogWatcher.WriteSavedAuditPolicy(policy);
                Assert.AreEqual(policy, FirewallLogWatcher.ReadSavedAuditPolicy());
            }

            foreach (string damaged in new[] { "", "x", "-1", "8", "99999999999" })
            {
                File.WriteAllText(file.Path, damaged);
                Assert.AreEqual(4u, FirewallLogWatcher.ReadSavedAuditPolicy(), $"'{damaged}'");
            }
        }

        [TestMethod]
        public void AuditPolicy_IsPutBackAtTheNextStartAfterACrashDuringAutoLearn()
        {
            if ((Environment.OSVersion.Platform != PlatformID.Win32NT) || !Utils.RunningAsAdmin())
                Assert.Inconclusive("Needs Windows and an elevated administrator.");

            const uint SUCCESS_AND_FAILURE = 3;
            using var file = new SavedPolicyFile();
            uint? before = FirewallLogWatcher.QueryAuditPolicy() & SUCCESS_AND_FAILURE;
            Assert.IsNotNull(before);

            // The first watcher is only disposed at the end: until then it stands for a service that went down.
            using var crashed = new FirewallLogWatcher();
            crashed.Enabled = true;
            Assert.AreNotEqual(0u, FirewallLogWatcher.QueryAuditPolicy() & 2, "AutoLearn audits blocked connections.");
            Assert.IsTrue(File.Exists(file.Path));

            using var restarted = new FirewallLogWatcher();
            Assert.AreEqual(before, FirewallLogWatcher.QueryAuditPolicy() & SUCCESS_AND_FAILURE);
            Assert.IsFalse(File.Exists(file.Path));
        }

        // ---- R-11: one way to hash a file and one answer for the profiles folder ----

        [TestMethod]
        public void Hash_AProgramOpenForWritingCanBeHashedButOurOwnFilesMayNotBe()
        {
            string path = Path.GetTempFileName();
            try
            {
                File.WriteAllText(path, "abc");
                const string sha256 = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
                Assert.AreEqual(sha256, Hasher.HashFile(path), true);

                using (new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
                {
                    Assert.AreEqual(sha256, Hasher.HashFileInUse(path), true);
                    Assert.AreEqual(sha256, ExecutablePins.HashSha256(path), true);
                    Assert.ThrowsExactly<IOException>(() => Hasher.HashFile(path));
                }
            }
            finally
            {
                File.Delete(path);
            }
            Assert.IsNull(ExecutablePins.HashSha256(path), "A missing program has no hash, and so never matches its pin.");
        }

        [TestMethod]
        public void ProfilesFolder_IsAlwaysKnownAndNoWildcardMayStandForAUser()
        {
            string root = WildcardPathMatcher.UserProfilesRoot;
            Assert.IsTrue(Utils.IsPathFullyQualified(root), root);
            Assert.IsFalse(root.EndsWith("\\", StringComparison.Ordinal), root);

            Assert.AreNotEqual(WildcardValidation.Success, WildcardPathMatcher.IsPatternSyntaxValid(root + @"\*\AppData\Local\Tool\tool.exe"));
            Assert.AreEqual(WildcardValidation.Success, WildcardPathMatcher.IsPatternSyntaxValid(root + @"\alice\AppData\Local\Tool\app-*\tool.exe"));
        }

        [TestMethod]
        public void WindowsFirewall_GivesBackTheLimitsStrongWallSetsInAFormItRecognises()
        {
            // Otherwise the service would take its own rules for changed ones, and replace them at every check.
            string svchost = System.IO.Path.Combine(System.Environment.SystemDirectory, "svchost.exe");
            Assert.IsNull(WindowsFirewall.ReadBackDifference(new InboundAllow(svchost, "dhcp", null, (int)Protocol.UDP, "68", WindowsFirewall.LOCAL_NETWORK_ADDRESSES)));
            Assert.IsNull(WindowsFirewall.ReadBackDifference(new OutboundAllow(svchost, "dhcp", null, (int)Protocol.UDP, "67", WindowsFirewall.LOCAL_NETWORK_ADDRESSES)));
            Assert.IsNull(WindowsFirewall.ReadBackDifference(new OutboundAllow(svchost, null, null, (int)Protocol.TCP, "80,443,1000-2000", "10.0.0.0/8,192.168.1.7,2001:db8::/32")));
            Assert.IsNull(WindowsFirewall.ReadBackDifference(new InboundAllow(null, null, null, (int)Protocol.ICMPv6, null, null, null, "135:*")));
            Assert.IsNull(WindowsFirewall.ReadBackDifference(new OutboundAllow(svchost, null, null, (int)Protocol.TCP, "443", null, null, null, "S-1-5-32-544")));
        }
    }
}

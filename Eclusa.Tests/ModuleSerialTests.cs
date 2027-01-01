using System;
using System.Collections.Generic;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Eclusa.Tests
{
    // N-6: the database and hosts list modules of update.json carry a signed serial, and the service refuses one older than
    // the newest it accepted, however validly signed.
    [TestClass]
    public class ModuleSerialTests
    {
        private const string INSTALLED = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        private const string PENDING = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        private const string OFFERED = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

        private static DateTime Utc(string s)
        {
            Assert.IsTrue(ModuleSerials.TryParse(s, out DateTime utc), s);
            return utc;
        }

        private static UpdateModule Module(string? serial, string hash) => new()
        {
            Component = UpdateDescriptor.MODULE_NAME_DATABASE,
            ComponentVersion = serial,
            DownloadHash = hash,
            UpdateURL = "https://github.com/njardim/Eclusa-Firewall-Windows/releases/download/v1.0.0/database.def"
        };

        [TestMethod]
        public void TryParse_AcceptsOnlyUtcSerials()
        {
            Assert.AreEqual(new DateTime(2026, 12, 7, 0, 0, 0, DateTimeKind.Utc), Utc("2026-12-07T00:00:00Z"));
            DateTime withFraction = Utc("2026-12-29T21:05:41.1234567Z");
            Assert.AreEqual(new DateTime(2026, 12, 29, 21, 5, 41, DateTimeKind.Utc).AddTicks(1234567), withFraction);
            Assert.AreEqual(DateTimeKind.Utc, withFraction.Kind);

            foreach (string? bad in new[] { null, "", "1.0.0", "2026-12-07T00:00:00", "2026-12-07T00:00:00+01:00", "2026-12-07 00:00:00Z", "07/12/2026" })
                Assert.IsFalse(ModuleSerials.TryParse(bad, out _), bad ?? "null");

            Assert.AreEqual("2026-12-07T00:00:00Z", ModuleSerials.Format(Utc("2026-12-07T00:00:00Z")));
        }

        [TestMethod]
        public void Evaluate_OlderSignedModuleIsRefused()
        {
            DateTime floor = Utc("2026-12-29T00:00:00Z");
            Assert.AreEqual(ModuleSerials.Offer.Older, ModuleSerials.Evaluate(Module("2026-12-28T23:59:59Z", OFFERED), floor, INSTALLED, PENDING));
            Assert.AreEqual(ModuleSerials.Offer.Older, ModuleSerials.Evaluate(Module("2026-12-28T23:59:59Z", OFFERED), floor, INSTALLED, null));
        }

        [TestMethod]
        public void Evaluate_EqualNewerOrNoFloorIsNew()
        {
            DateTime floor = Utc("2026-12-29T00:00:00Z");
            // Equal: after an installer upgrade the latest descriptor's database must still be accepted.
            Assert.AreEqual(ModuleSerials.Offer.New, ModuleSerials.Evaluate(Module("2026-12-29T00:00:00Z", OFFERED), floor, INSTALLED, null));
            Assert.AreEqual(ModuleSerials.Offer.New, ModuleSerials.Evaluate(Module("2026-12-29T00:00:01Z", OFFERED), floor, INSTALLED, PENDING));
            Assert.AreEqual(ModuleSerials.Offer.New, ModuleSerials.Evaluate(Module("2020-01-01T00:00:00Z", OFFERED), null, INSTALLED, null), "First check: no floor yet.");
        }

        [TestMethod]
        public void Evaluate_UnreadableSerialIsRefusedEvenWithoutFloor()
        {
            foreach (string? serial in new[] { "1.0.0", null, "" })
                Assert.AreEqual(ModuleSerials.Offer.Older, ModuleSerials.Evaluate(Module(serial, OFFERED), null, INSTALLED, null), serial ?? "null");
        }

        [TestMethod]
        public void Evaluate_SameContentIsUpToDate()
        {
            DateTime floor = Utc("2026-12-29T00:00:00Z");
            Assert.AreEqual(ModuleSerials.Offer.UpToDate, ModuleSerials.Evaluate(Module("2026-01-01T00:00:00Z", INSTALLED.ToUpperInvariant()), floor, INSTALLED, null));
            Assert.AreEqual(ModuleSerials.Offer.UpToDate, ModuleSerials.Evaluate(Module("2026-01-01T00:00:00Z", PENDING), floor, INSTALLED, PENDING));
            Assert.AreEqual(ModuleSerials.Offer.New, ModuleSerials.Evaluate(Module("2026-12-30T00:00:00Z", ""), floor, INSTALLED, ""), "An empty hash names no file.");
            Assert.AreEqual(ModuleSerials.Offer.New, ModuleSerials.Evaluate(Module("2026-12-30T00:00:00Z", OFFERED), floor, null, null), "No database installed.");
        }

        [TestMethod]
        public void SupersedesPending_NewerPendingIsKept()
        {
            // The floor rose to the waiting database's serial when it was stored.
            DateTime pendingSerial = Utc("2026-12-29T00:00:00Z");
            Assert.IsFalse(ModuleSerials.SupersedesPending(Module("2026-12-28T00:00:00Z", INSTALLED), pendingSerial, INSTALLED, PENDING),
                "An older descriptor naming the installed database must not drop a newer waiting one.");
            Assert.IsTrue(ModuleSerials.SupersedesPending(Module("2026-12-29T00:00:00Z", INSTALLED), pendingSerial, INSTALLED, PENDING));
            Assert.IsTrue(ModuleSerials.SupersedesPending(Module("2026-12-30T00:00:00Z", INSTALLED), pendingSerial, INSTALLED, PENDING));
            Assert.IsFalse(ModuleSerials.SupersedesPending(Module("2026-12-30T00:00:00Z", INSTALLED), pendingSerial, INSTALLED, null), "Nothing waits.");
            Assert.IsFalse(ModuleSerials.SupersedesPending(Module("2026-12-30T00:00:00Z", PENDING), pendingSerial, INSTALLED, PENDING), "It names the waiting one.");
            Assert.IsFalse(ModuleSerials.SupersedesPending(Module("2026-12-30T00:00:00Z", OFFERED), pendingSerial, INSTALLED, PENDING), "It names neither.");
            Assert.IsFalse(ModuleSerials.SupersedesPending(Module("1.0.0", INSTALLED), null, INSTALLED, PENDING), "No readable serial.");
        }

        [TestMethod]
        public void SerialsFile_RoundTrip()
        {
            var floors = new Dictionary<string, DateTime>
            {
                [UpdateDescriptor.MODULE_NAME_HOSTS] = Utc("2026-12-07T00:00:00Z"),
                [UpdateDescriptor.MODULE_NAME_DATABASE] = Utc("2026-12-29T21:05:41Z"),
            };
            Dictionary<string, DateTime> read = ModuleSerials.ParseFile(ModuleSerials.FormatFile(floors));
            Assert.AreEqual(2, read.Count);
            Assert.AreEqual(floors[UpdateDescriptor.MODULE_NAME_DATABASE], read["database"], "Component names are not case-sensitive.");
            Assert.AreEqual(floors[UpdateDescriptor.MODULE_NAME_HOSTS], read[UpdateDescriptor.MODULE_NAME_HOSTS]);
            Assert.AreEqual(floors[UpdateDescriptor.MODULE_NAME_HOSTS], ModuleSerials.FloorOf(read, "HOSTSFILE", null));
            Assert.IsNull(ModuleSerials.FloorOf(read, "Eclusa_x64", null));
            Assert.IsNull(ModuleSerials.FloorOf(read, null, null));

            Dictionary<string, DateTime> partial = ModuleSerials.ParseFile("garbage\r\nDatabase\tnot-a-time\r\nHostsFile\t2026-12-07T00:00:00Z\r\n\tx\r\n");
            Assert.AreEqual(1, partial.Count);
            Assert.AreEqual(Utc("2026-12-07T00:00:00Z"), partial[UpdateDescriptor.MODULE_NAME_HOSTS]);
            Assert.AreEqual(0, ModuleSerials.ParseFile(string.Empty).Count);
        }

        // A fresh install starts with no accepted serials, and an upgrade keeps the old ones: the database and hosts list
        // the installer just put in place are as old as its commit, and nothing older may replace them.
        [TestMethod]
        public void FloorOf_IsNeverBelowWhatThisBuildShipped()
        {
            DateTime shipped = Utc("2026-12-29T21:05:41Z");
            var none = new Dictionary<string, DateTime>();
            Assert.AreEqual(shipped, ModuleSerials.FloorOf(none, UpdateDescriptor.MODULE_NAME_DATABASE, shipped), "Fresh install: the shipped serial.");
            Assert.AreEqual(shipped, ModuleSerials.FloorOf(none, "hostsfile", shipped));
            Assert.IsNull(ModuleSerials.FloorOf(none, "Eclusa_x64", shipped), "The installers have their own version check.");
            Assert.IsNull(ModuleSerials.FloorOf(none, null, shipped));
            Assert.IsNull(ModuleSerials.FloorOf(none, UpdateDescriptor.MODULE_NAME_DATABASE, null), "A build without it sets no floor.");

            var older = new Dictionary<string, DateTime> { [UpdateDescriptor.MODULE_NAME_DATABASE] = Utc("2026-12-07T00:00:00Z") };
            Assert.AreEqual(shipped, ModuleSerials.FloorOf(older, UpdateDescriptor.MODULE_NAME_DATABASE, shipped), "Upgrade: the newer of the two.");
            var newer = new Dictionary<string, DateTime> { [UpdateDescriptor.MODULE_NAME_DATABASE] = Utc("2027-01-15T00:00:00Z") };
            Assert.AreEqual(Utc("2027-01-15T00:00:00Z"), ModuleSerials.FloorOf(newer, UpdateDescriptor.MODULE_NAME_DATABASE, shipped));

            // What a fresh install of the newer release does with the older Latest: refused; its own: accepted.
            Assert.AreEqual(ModuleSerials.Offer.Older, ModuleSerials.Evaluate(Module("2026-12-07T00:00:00Z", OFFERED),
                ModuleSerials.FloorOf(none, UpdateDescriptor.MODULE_NAME_DATABASE, shipped), INSTALLED, null));
            Assert.AreEqual(ModuleSerials.Offer.New, ModuleSerials.Evaluate(Module("2026-12-29T21:05:41Z", OFFERED),
                ModuleSerials.FloorOf(none, UpdateDescriptor.MODULE_NAME_DATABASE, shipped), INSTALLED, null));
        }

        // A database left waiting across an installer upgrade: its serial is at most the newest accepted.
        [TestMethod]
        public void PendingPredatesShipped_OnlyWhenTheInstallerShippedNewer()
        {
            DateTime shipped = Utc("2026-12-29T21:05:41Z");
            Assert.IsTrue(ModuleSerials.PendingPredatesShipped(Utc("2026-12-07T00:00:00Z"), shipped), "waiting since before the upgrade");
            Assert.IsTrue(ModuleSerials.PendingPredatesShipped(null, shipped), "waiting since before serials were kept");
            Assert.IsFalse(ModuleSerials.PendingPredatesShipped(shipped, shipped), "accepted after the upgrade, from this release");
            Assert.IsFalse(ModuleSerials.PendingPredatesShipped(Utc("2027-01-15T00:00:00Z"), shipped), "accepted after the upgrade, newer");
            Assert.IsFalse(ModuleSerials.PendingPredatesShipped(Utc("2026-12-07T00:00:00Z"), null), "a build that shipped no serial says nothing");
        }

        [TestMethod]
        public void ParseEpoch_OnlyUnixSeconds()
        {
            Assert.AreEqual(new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc), ModuleSerials.ParseEpoch("1767225600"));
            Assert.AreEqual(new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc), ModuleSerials.ParseEpoch(" 1767225600\n"));
            foreach (string? bad in new[] { null, "", " ", "abc", "-1", "+1767225600", "1767225600.5", "99999999999999999999", "253402300800" })
                Assert.IsNull(ModuleSerials.ParseEpoch(bad), bad ?? "null");
        }

        [TestMethod]
        public void ModuleSerialTime_FromReleaseCommitTime()
        {
            var now = new DateTime(2026, 12, 29, 21, 5, 41, 987, DateTimeKind.Utc);
            Assert.AreEqual(new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc), DevelToolCli.ModuleSerialTime("1767225600", now));
            Assert.AreEqual(new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc), DevelToolCli.ModuleSerialTime(" 1767225600\n", now));
            Assert.AreEqual(new DateTime(2026, 12, 29, 21, 5, 41, DateTimeKind.Utc), DevelToolCli.ModuleSerialTime(null, now), "No commit time: now, to the second.");
            Assert.AreEqual(new DateTime(2026, 12, 29, 21, 5, 41, DateTimeKind.Utc), DevelToolCli.ModuleSerialTime("", now));

            foreach (string bad in new[] { "abc", "-1", "+1767225600", "1767225600.5", "99999999999999999999" })
                Assert.ThrowsExactly<ArgumentException>(() => DevelToolCli.ModuleSerialTime(bad, now), bad);

            long inTwoHours = new DateTimeOffset(now.AddHours(2)).ToUnixTimeSeconds();
            Assert.ThrowsExactly<ArgumentException>(() => DevelToolCli.ModuleSerialTime(inTwoHours.ToString(), now), "A future serial would hold every client's floor there.");
            long inHalfAnHour = new DateTimeOffset(now.AddMinutes(30)).ToUnixTimeSeconds();
            Assert.AreEqual(inHalfAnHour, new DateTimeOffset(DevelToolCli.ModuleSerialTime(inHalfAnHour.ToString(), now)).ToUnixTimeSeconds(), "Clock skew within an hour is accepted.");
        }
    }
}

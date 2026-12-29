using System;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Eclusa.Utilities;

namespace Eclusa.Tests
{
    /// <summary>What Eclusa keeps dates for: when an exception was made and expires, and when updates were last checked.</summary>
    [TestClass]
    public class DatesTests
    {
        [TestMethod]
        [DataRow("2026-10-25T01:50:00+01:00", "2026-10-25T00:50:00Z", DisplayName = "as earlier versions saved it, before summer time ended")]
        [DataRow("2026-10-25T01:10:00+00:00", "2026-10-25T01:10:00Z", DisplayName = "and 20 minutes later, after it")]
        [DataRow("2026-10-25T01:10:00Z", "2026-10-25T01:10:00Z", DisplayName = "as it is saved now")]
        public void CreationDate_IsTheSameMomentInUtc(string saved, string utc)
        {
            var exception = new FirewallExceptionV3(new ExecutableSubject(@"C:\a.exe"), TcpUdpPolicy.OutboundOnly()) { CreationDate = new DateTime(2020, 1, 2, 3, 4, 5, DateTimeKind.Utc) };
            string json = Encoding.UTF8.GetString(SerializationHelper.Serialize(exception));
            StringAssert.Contains(json, "2020-01-02T03:04:05Z");

            var loaded = SerializationHelper.Deserialize(Encoding.UTF8.GetBytes(json.Replace("2020-01-02T03:04:05Z", saved)), exception);
            Assert.AreEqual(DateTimeKind.Utc, loaded.CreationDate.Kind);
            Assert.AreEqual(DateTimeOffset.Parse(utc).UtcDateTime, loaded.CreationDate);
        }

        [TestMethod]
        public void CreationDate_LocalTimeIsConverted()
        {
            var local = new DateTime(2026, 7, 1, 12, 0, 0, DateTimeKind.Local);
            var exception = new FirewallExceptionV3(new ExecutableSubject(@"C:\a.exe"), TcpUdpPolicy.OutboundOnly());
            Assert.AreEqual(DateTimeKind.Utc, exception.CreationDate.Kind);
            exception.CreationDate = local;
            Assert.AreEqual(local.ToUniversalTime(), exception.CreationDate);
            Assert.AreEqual(DateTimeKind.Utc, exception.CreationDate.Kind);
        }

        [TestMethod]
        public void Settings_TheActiveProfileIsWrittenOnceAndOlderFilesWithTwoAreRead()
        {
            var config = new ServerConfiguration { ActiveProfileName = "Default" };
            config.ActiveProfile.AppExceptions.Add(new FirewallExceptionV3(new ExecutableSubject(@"C:\only-once.exe"), TcpUdpPolicy.OutboundOnly()));
            string json = Encoding.UTF8.GetString(SerializationHelper.Serialize(config));
            Assert.AreEqual(json.IndexOf("only-once.exe"), json.LastIndexOf("only-once.exe"));
            Assert.IsFalse(json.Contains("\"ActiveProfile\""));

            string older = "{\"ActiveProfile\": " + "{\"ProfileName\": \"Default\", \"AppExceptions\": []}," + json.TrimStart('\uFEFF', ' ', '{');
            ServerConfiguration loaded = SerializationHelper.Deserialize(Encoding.UTF8.GetBytes(older), config);
            Assert.AreEqual(1, loaded.Profiles.Count);
            Assert.AreEqual(1, loaded.ActiveProfile.AppExceptions.Count);
        }

        [TestMethod]
        public void UpdateCheck_EveryTwoDaysAndAnHourAfterAFailure()
        {
            var now = new DateTime(2026, 12, 25, 12, 0, 0, DateTimeKind.Utc);
            Assert.IsTrue(EclusaServer.IsUpdateCheckDue(now, DateTime.MinValue, null), "never checked");
            Assert.IsTrue(EclusaServer.IsUpdateCheckDue(now, now.AddDays(-2), null));
            Assert.IsFalse(EclusaServer.IsUpdateCheckDue(now, now.AddDays(-2).AddMinutes(1), null));
            Assert.IsFalse(EclusaServer.IsUpdateCheckDue(now, now.AddDays(-3), TimeSpan.FromMinutes(59)), "it failed less than an hour ago");
            Assert.IsTrue(EclusaServer.IsUpdateCheckDue(now, now.AddDays(-3), TimeSpan.FromHours(1)));
            Assert.IsFalse(EclusaServer.IsUpdateCheckDue(now, now.AddHours(-1), TimeSpan.FromHours(1)), "it did not fail");
        }

        // ---- N-5: the service dates the exceptions ----

        private static readonly DateTime Now = new(2026, 12, 29, 12, 0, 0, DateTimeKind.Utc);

        private static FirewallExceptionV3 Temporary(DateTime date, AppExceptionTimer timer = AppExceptionTimer.For_5_Minutes, string app = @"C:\a.exe") =>
            new(new ExecutableSubject(app), TcpUdpPolicy.OutboundOnly()) { Timer = timer, CreationDate = date };

        [TestMethod]
        public void DateFromController_KnownExceptionKeepsTheServicesDate()
        {
            FirewallExceptionV3 held = Temporary(Now.AddMinutes(-2));
            FirewallExceptionV3 sent = Temporary(Now.AddYears(100));
            sent.Id = held.Id;
            ServerProfileConfiguration.DateFromController(new[] { sent }, new[] { held }, Now);
            Assert.AreEqual(held.CreationDate, sent.CreationDate);
        }

        [TestMethod]
        public void DateFromController_NewOneIsNeverLaterThanNow()
        {
            FirewallExceptionV3 held = Temporary(Now.AddMinutes(-2));
            FirewallExceptionV3 future = Temporary(DateTime.MaxValue);
            FirewallExceptionV3 otherProgram = Temporary(Now.AddDays(1), app: @"C:\b.exe");
            otherProgram.Id = held.Id;
            FirewallExceptionV3 otherTimer = Temporary(Now.AddDays(1), AppExceptionTimer.For_1_Hour);
            otherTimer.Id = held.Id;
            FirewallExceptionV3 older = Temporary(Now.AddMinutes(-1));
            ServerProfileConfiguration.DateFromController(new[] { future, otherProgram, otherTimer, older }, new[] { held }, Now);
            Assert.AreEqual(Now, future.CreationDate);
            Assert.AreEqual(Now, otherProgram.CreationDate, "the same Id for another program is not the same exception");
            Assert.AreEqual(Now, otherTimer.CreationDate, "nor with another timer");
            Assert.AreEqual(Now.AddMinutes(-1), older.CreationDate, "older is kept: it only shortens");
        }

        [TestMethod]
        public void DateFromController_AnExpiredCopyStaysExpired()
        {
            FirewallExceptionV3 copy = Temporary(Now.AddMinutes(-6));
            ServerProfileConfiguration.DateFromController(new[] { copy }, Array.Empty<FirewallExceptionV3>(), Now);
            Assert.AreEqual(Now.AddMinutes(-6), copy.CreationDate);
            Assert.IsTrue(EclusaServer.HasExpired(copy, Now));
        }

        [TestMethod]
        public void DateAsNew_IsNowWhateverTheControllerSent()
        {
            FirewallExceptionV3 a = Temporary(DateTime.MaxValue);
            Guid id = a.Id;
            ServerProfileConfiguration.DateAsNew(new[] { a }, Now, newIds: false);
            Assert.AreEqual(Now, a.CreationDate);
            Assert.AreEqual(id, a.Id);
            ServerProfileConfiguration.DateAsNew(new[] { a }, Now, newIds: true);
            Assert.AreNotEqual(id, a.Id);
        }

        [TestMethod]
        public void HasExpired_NeverOverflowsAndFailsClosedInTheFuture()
        {
            Assert.IsTrue(EclusaServer.HasExpired(Temporary(DateTime.MaxValue, AppExceptionTimer.For_24_Hours), Now));
            Assert.IsFalse(EclusaServer.HasExpired(Temporary(Now.AddMinutes(-4)), Now));
            Assert.IsTrue(EclusaServer.HasExpired(Temporary(Now.AddMinutes(-5)), Now));
            Assert.IsFalse(EclusaServer.HasExpired(Temporary(Now.AddSeconds(30)), Now), "a clock a little ahead");
            Assert.IsTrue(EclusaServer.HasExpired(Temporary(Now.AddMinutes(2)), Now), "dated in the future: ended");
            foreach (AppExceptionTimer timer in new[] { AppExceptionTimer.Permanent, AppExceptionTimer.Until_Reboot })
            {
                Assert.IsFalse(EclusaServer.HasExpired(Temporary(DateTime.MinValue, timer), Now));
                Assert.IsFalse(EclusaServer.HasExpired(Temporary(DateTime.MaxValue, timer), Now));
            }
        }

        [TestMethod]
        public void PruneExpiredRules_AnUnrepresentableExpiryIsPrunedNotThrown()
        {
            var config = new ServerConfiguration { ActiveProfileName = "Default" };
            config.ActiveProfile.AppExceptions.Add(Temporary(DateTime.MaxValue, AppExceptionTimer.For_24_Hours));
            Assert.IsTrue(EclusaServer.PruneExpiredRules(config, false));
            Assert.AreEqual(0, config.ActiveProfile.AppExceptions.Count);
        }

        [TestMethod]
        public void ReservedIds_AreNeverAnException()
        {
            Assert.IsTrue(EclusaServer.IsReservedExceptionId(Guid.Empty));
            Assert.IsTrue(EclusaServer.IsReservedExceptionId(EclusaServer.SELF_UPDATE_RULE_ID));
            FirewallExceptionV3 a = Temporary(Now);
            a.Id = EclusaServer.SELF_UPDATE_RULE_ID;
            FirewallExceptionV3 b = Temporary(Now);
            Guid kept = b.Id;
            EclusaServer.RenameReservedIds(new[] { a, b });
            Assert.IsFalse(EclusaServer.IsReservedExceptionId(a.Id));
            Assert.AreEqual(kept, b.Id);
        }
    }
}

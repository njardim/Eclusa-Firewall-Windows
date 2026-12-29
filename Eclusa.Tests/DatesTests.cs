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
    }
}

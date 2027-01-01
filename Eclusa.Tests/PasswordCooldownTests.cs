using System;
using System.Globalization;
using System.IO;
using System.Text;
using Eclusa.Utilities;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Eclusa.Tests
{
    // N-1: wrong passwords are counted apart for callers without elevation and for elevated ones, so that a program without
    // elevation that keeps guessing never holds back the password given to an elevated Eclusa.
    [TestClass]
    public class PasswordCooldownTests
    {
        private const string RIGHT = "S3cureP@ssphrase!";
        private static readonly PasswordCaller Unelevated = new(false, 4242, 1);
        private static readonly PasswordCaller Elevated = new(true, 4343, 1);

        private static void WithPassword(int iterations, Action<string> test)
        {
            string originalPath = PasswordLock.PasswordFilePath;
            string tempDir = Path.Combine(Path.GetTempPath(), "EclusaTests_N1_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string pwdFile = Path.Combine(tempDir, "pwd");
            try
            {
                PasswordLock.PasswordFilePath = pwdFile;
                PasswordLock.ResetRateLimit();
                var hash = new Pbkdf2(Pbkdf2.HashFunction.SHA_256, iterations, Encoding.UTF8.GetBytes("16ByteTestSalt!!"), RIGHT);
                File.WriteAllText(pwdFile, hash.ToStorageString(), Encoding.UTF8);
                test(pwdFile);
            }
            finally
            {
                PasswordLock.ResetRateLimit();
                PasswordLock.PasswordFilePath = originalPath;
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        // The count without elevation as a restart finds it in its file: pointing at another file and back reads it again.
        private static void PreloadCountWithoutElevation(string pwdFile, int failed, TimeSpan cooldown)
        {
            File.WriteAllText(pwdFile + ".attempts", string.Join(";", "1",
                failed.ToString(CultureInfo.InvariantCulture),
                DateTime.UtcNow.Add(cooldown).Ticks.ToString(CultureInfo.InvariantCulture)), Encoding.UTF8);
            PasswordLock.PasswordFilePath = pwdFile + ".elsewhere";
            _ = PasswordLock.FailedAttempts;
            PasswordLock.PasswordFilePath = pwdFile;
        }

        private static PasswordCheck Check(string? password, PasswordCaller caller) => PasswordLock.Check(password, caller, out _);

        [TestMethod]
        public void Password_AFloodOfWrongUnlocksWithoutElevationDoesNotHoldBackTheRightPasswordElevated()
        {
            WithPassword(100_000, pwdFile =>
            {
                PreloadCountWithoutElevation(pwdFile, 14, TimeSpan.FromSeconds(900));
                for (int i = 0; i < 1000; ++i)
                    Assert.AreEqual(PasswordCheck.CoolingDown, Check((i % 2 == 0) ? null : "guess" + i, Unelevated));

                Assert.AreEqual(PasswordCheck.CoolingDown, PasswordLock.Check(RIGHT, Unelevated, out TimeSpan wait), "The right password without elevation waits, as before.");
                Assert.IsTrue((wait > TimeSpan.Zero) && (wait <= TimeSpan.FromSeconds(PasswordLock.MAX_BACKOFF_SECONDS)), wait.ToString());

                Assert.AreEqual(PasswordCheck.Right, Check(RIGHT, Elevated), "The elevated tray's password is checked.");

                Assert.AreEqual(PasswordCheck.CoolingDown, Check(RIGHT, Unelevated), "An elevated success does not end the other cooldown.");
                Assert.AreEqual(14, PasswordLock.FailedAttempts, "Refusals during a cooldown are not counted.");
                Assert.AreEqual(0, PasswordLock.ElevatedFailedAttempts);
            });
        }

        [TestMethod]
        public void Password_ElevatedFailuresAreCountedApartAndNeverWritten()
        {
            WithPassword(100_000, pwdFile =>
            {
                for (int i = 0; i < 5; ++i)
                    Assert.AreEqual(PasswordCheck.Wrong, Check("wrong" + i, Elevated));
                Assert.AreEqual(5, PasswordLock.ElevatedFailedAttempts);
                Assert.IsTrue(PasswordLock.ElevatedIsInCooldown);
                Assert.AreEqual(PasswordCheck.CoolingDown, Check(RIGHT, Elevated));

                Assert.AreEqual(0, PasswordLock.FailedAttempts);
                Assert.IsFalse(File.Exists(pwdFile + ".attempts"), "Only the count without elevation is kept in a file.");
                Assert.AreEqual(PasswordCheck.Right, Check(RIGHT, Unelevated));
                Assert.AreEqual(5, PasswordLock.ElevatedFailedAttempts, "A success without elevation leaves the elevated count.");
            });
        }

        [TestMethod]
        public void Password_TheCountWithoutElevationStillSurvivesARestart()
        {
            WithPassword(100_000, pwdFile =>
            {
                PreloadCountWithoutElevation(pwdFile, 14, TimeSpan.FromSeconds(900));
                Assert.AreEqual(14, PasswordLock.FailedAttempts);
                Assert.IsTrue(PasswordLock.IsInCooldown);
                Assert.AreEqual(PasswordCheck.CoolingDown, Check(RIGHT, Unelevated));
                Assert.IsFalse(PasswordLock.Verify(RIGHT), "Verify is the check of a caller without elevation.");
                Assert.AreEqual(PasswordCheck.Right, Check(RIGHT, Elevated), "An upgrade from the single count lets an administrator in at once.");
            });
        }

        [TestMethod]
        public void Password_ANewPasswordOrAResetClearsBothCounts()
        {
            WithPassword(100_000, pwdFile =>
            {
                PreloadCountWithoutElevation(pwdFile, 14, TimeSpan.FromSeconds(900));
                for (int i = 0; i < 5; ++i)
                    Check("wrong" + i, Elevated);
                Assert.AreEqual(5, PasswordLock.ElevatedFailedAttempts);

                PasswordLock.ResetRateLimit();
                Assert.AreEqual(0, PasswordLock.FailedAttempts);
                Assert.AreEqual(0, PasswordLock.ElevatedFailedAttempts);
                Assert.IsFalse(PasswordLock.IsInCooldown);
                Assert.IsFalse(PasswordLock.ElevatedIsInCooldown);

                if (!Utils.RunningAsAdmin())
                    Assert.Inconclusive("Setting a password writes a protected file: run elevated to check that it clears both counts.");
                PreloadCountWithoutElevation(pwdFile, 14, TimeSpan.FromSeconds(900));
                for (int i = 0; i < 5; ++i)
                    Check("wrong" + i, Elevated);
                PasswordLock.SetPass("AnotherP@ssphrase!");
                Assert.AreEqual(0, PasswordLock.FailedAttempts);
                Assert.AreEqual(0, PasswordLock.ElevatedFailedAttempts);
                Assert.AreEqual(PasswordCheck.Right, Check("AnotherP@ssphrase!", Unelevated));
            });
        }

        [TestMethod]
        public void Password_ReHashingAfterAnElevatedSuccessKeepsTheCountWithoutElevation()
        {
            if (!Utils.RunningAsAdmin())
                Assert.Inconclusive("Storing the hash again writes a protected file: run elevated.");
            WithPassword(200_000, pwdFile =>
            {
                PreloadCountWithoutElevation(pwdFile, 9, TimeSpan.FromSeconds(60));
                Assert.AreEqual(PasswordCheck.Right, Check(RIGHT, Elevated));
                Assert.AreEqual(PasswordLock.PBKDF2_ITERATIONS, Pbkdf2.Parse(File.ReadAllText(pwdFile, Encoding.UTF8).Trim()).Iterations, "Stored again with the current parameters.");
                Assert.AreEqual(9, PasswordLock.FailedAttempts, "The password did not change: the other count stays.");
                Assert.IsTrue(PasswordLock.IsInCooldown);
            });
        }

        [TestMethod]
        public void Password_RefusalsNameProcessPathSessionAndElevation()
        {
            string described = PasswordLock.DescribeCaller(new PasswordCaller(false, 4242, 1), @"C:\Users\a\guesser.exe");
            StringAssert.Contains(described, "process 4242");
            StringAssert.Contains(described, @"C:\Users\a\guesser.exe");
            StringAssert.Contains(described, "session 1");
            StringAssert.Contains(described, "without elevation");

            string unknown = PasswordLock.DescribeCaller(new PasswordCaller(true, null, null), null);
            StringAssert.Contains(unknown, "an unknown process");
            StringAssert.Contains(unknown, "an unknown session");
            StringAssert.Contains(unknown, "elevated");
            Assert.IsFalse(unknown.Contains("without"), unknown);

            Assert.AreEqual("process 7, session 0, elevated", PasswordLock.DescribeCaller(new PasswordCaller(true, 7, 0), string.Empty));
        }

        [TestMethod]
        public void Password_CooldownScheduleIsAPureFunction()
        {
            var now = new DateTime(2026, 12, 29, 12, 0, 0, DateTimeKind.Utc);
            Assert.IsTrue(PasswordLock.IsCoolingDown(now.AddDays(3), now));
            Assert.AreEqual(now.AddSeconds(PasswordLock.MAX_BACKOFF_SECONDS), PasswordLock.CappedCooldown(now.AddDays(3), now), "A clock set back does not stretch the wait.");
            Assert.IsFalse(PasswordLock.IsCoolingDown(now, now));
            Assert.IsFalse(PasswordLock.IsCoolingDown(DateTime.MinValue, now));

            Assert.AreEqual(now.AddSeconds(PasswordLock.MAX_BACKOFF_SECONDS), PasswordLock.CooldownAfterFailure(14, DateTime.MinValue, now));
            Assert.AreEqual(now.AddSeconds(2), PasswordLock.CooldownAfterFailure(5, DateTime.MinValue, now));
            DateTime previous = now.AddSeconds(-30);
            Assert.AreEqual(previous, PasswordLock.CooldownAfterFailure(3, previous, now), "The free attempts add no wait.");
        }

        [TestMethod]
        public void Pipe_ACooldownRefusalSaysHowLongAndAnOlderTrayIgnoresIt()
        {
            var unlock = (PipeMessageError)EclusaServer.RefusalFor(MessageType.UNLOCK, PasswordCheck.CoolingDown, TimeSpan.FromSeconds(899.2));
            Assert.AreEqual(900, unlock.RetryAfterSeconds);
            Assert.AreEqual(1, ((PipeMessageError)EclusaServer.RefusalFor(MessageType.UNLOCK, PasswordCheck.CoolingDown, TimeSpan.FromMilliseconds(10))).RetryAfterSeconds, "At least a second.");
            Assert.AreSame(PipeMessageError.Instance, EclusaServer.RefusalFor(MessageType.UNLOCK, PasswordCheck.Wrong, TimeSpan.Zero));

            var change = (PipeMessageLocked)EclusaServer.RefusalFor(MessageType.MODE_SWITCH, PasswordCheck.CoolingDown, TimeSpan.FromSeconds(64));
            Assert.AreEqual(64, change.RetryAfterSeconds);
            Assert.AreSame(PipeMessageLocked.Instance, EclusaServer.RefusalFor(MessageType.SET_PASSPHRASE, PasswordCheck.Wrong, TimeSpan.Zero));
            Assert.IsNull(PipeMessageLocked.Instance.RetryAfterSeconds);

            foreach (PipeMessage refusal in new PipeMessage[] { unlock, change })
            {
                byte[] json = SerializationHelper.Serialize<PipeMessage>(refusal);
                PipeMessage back = SerializationHelper.Deserialize<PipeMessage>(json, PipeMessageComError.Instance);
                Assert.AreEqual(refusal.Type, back.Type);
                Assert.AreEqual(PipeMessageLocked.RetryAfterOf(refusal), PipeMessageLocked.RetryAfterOf(back));
            }

            // From a service of the previous version, and to a tray of the previous version.
            string plain = Encoding.UTF8.GetString(SerializationHelper.Serialize<PipeMessage>(PipeMessageLocked.Instance));
            Assert.IsFalse(plain.Contains("RetryAfterSeconds"), plain);
            Assert.IsNull(PipeMessageLocked.RetryAfterOf(SerializationHelper.Deserialize<PipeMessage>(Encoding.UTF8.GetBytes(plain), PipeMessageComError.Instance)));
            string withUnknown = plain.TrimEnd('}') + ",\"Unknown\":1}";
            Assert.AreEqual(MessageType.RESPONSE_LOCKED, SerializationHelper.Deserialize<PipeMessage>(Encoding.UTF8.GetBytes(withUnknown), PipeMessageComError.Instance).Type);
        }

        [TestMethod]
        public void Tray_ACooldownIsNotCalledAWrongPassword()
        {
            Assert.AreEqual(EclusaController.PasswordRefusal.WrongPassword, EclusaController.RefusalNotice(null, false));
            Assert.AreEqual(EclusaController.PasswordRefusal.WrongPassword, EclusaController.RefusalNotice(null, true));
            Assert.AreEqual(EclusaController.PasswordRefusal.WaitOrElevate, EclusaController.RefusalNotice(900, false));
            Assert.AreEqual(EclusaController.PasswordRefusal.Wait, EclusaController.RefusalNotice(2, true));
        }

        [TestMethod]
        public void Tray_TheWaitIsShownInSecondsThenMinutes()
        {
            var previous = CultureInfo.CurrentCulture;
            try
            {
                CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
                Assert.AreEqual("1 s", EclusaController.WaitText(0));
                Assert.AreEqual("64 s", EclusaController.WaitText(64));
                Assert.AreEqual("90 s", EclusaController.WaitText(90));
                Assert.AreEqual("2 min", EclusaController.WaitText(91));
                Assert.AreEqual("15 min", EclusaController.WaitText(900));
            }
            finally
            {
                CultureInfo.CurrentCulture = previous;
            }
        }
    }
}

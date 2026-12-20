using System;
using System.Collections.Generic;
using System.IO;
using System.Xml.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace StrongWall.Tests
{
    // Tests for the third remediation phase of the 2026-12-19 adversarial review
    // (Docs/plano-remediacao-revisao-adversarial-2026-12-19.md, section 5, phase 3).
    [TestClass]
    public class Phase3HardeningTests
    {
        // ---- P3.1: changes need elevation by default; what only restricts stays open ----

        [TestMethod]
        public void Elevation_WithRequireAdminEveryChangeNeedsAnElevatedCaller()
        {
            foreach (MessageType change in new[] { MessageType.PUT_SETTINGS, MessageType.AUTOLEARN_ALLOW, MessageType.APPLY_DATABASE_UPDATE })
            {
                Assert.IsTrue(StrongWallServer.NeedsElevation(change, FirewallMode.Normal, null, requireAdminForChanges: true, callerIsAdmin: false), change.ToString());
                Assert.IsFalse(StrongWallServer.NeedsElevation(change, FirewallMode.Normal, null, requireAdminForChanges: true, callerIsAdmin: true), change.ToString());
                Assert.IsFalse(StrongWallServer.NeedsElevation(change, FirewallMode.Normal, null, requireAdminForChanges: false, callerIsAdmin: false), change.ToString());
            }

            // Reading needs no elevation, nor does confirming the password.
            Assert.IsFalse(StrongWallServer.NeedsElevation(MessageType.GET_SETTINGS, FirewallMode.Normal, null, true, false));
            Assert.IsFalse(StrongWallServer.NeedsElevation(MessageType.READ_AUTOLEARN_PROMPTS, FirewallMode.Learning, null, true, false));
            Assert.IsFalse(StrongWallServer.NeedsElevation(MessageType.UNLOCK, FirewallMode.Learning, null, true, false));
        }

        [TestMethod]
        public void Elevation_LockBlockAllAndLeavingAutoLearnStayOpenToEveryone()
        {
            Assert.IsFalse(StrongWallServer.NeedsElevation(MessageType.LOCK, FirewallMode.Learning, null, true, false));
            Assert.IsFalse(StrongWallServer.NeedsElevation(MessageType.MODE_SWITCH, FirewallMode.Normal, FirewallMode.BlockAll, true, false));
            Assert.IsFalse(StrongWallServer.NeedsElevation(MessageType.MODE_SWITCH, FirewallMode.Learning, FirewallMode.BlockAll, true, false));
            Assert.IsFalse(StrongWallServer.NeedsElevation(MessageType.MODE_SWITCH, FirewallMode.Learning, FirewallMode.Normal, true, false));

            // Anything that could open access does not.
            Assert.IsTrue(StrongWallServer.NeedsElevation(MessageType.MODE_SWITCH, FirewallMode.BlockAll, FirewallMode.Normal, true, false), "Normal opens the exceptions again.");
            Assert.IsTrue(StrongWallServer.NeedsElevation(MessageType.MODE_SWITCH, FirewallMode.Normal, FirewallMode.Learning, true, false), "Entering AutoLearn leads to Allow answers.");
            Assert.IsTrue(StrongWallServer.NeedsElevation(MessageType.MODE_SWITCH, FirewallMode.Normal, null, true, false), "A switch without a mode is not a restricting one.");
        }

        [TestMethod]
        public void Elevation_TheCheckUsesTheModeAtTheTimeItIsApplied()
        {
            // The pipe saw AutoLearn, so leaving for Normal was restricting; by the time the service thread applies it the
            // mode is Block all, and Normal would open the exceptions: the second check refuses it.
            Assert.IsFalse(StrongWallServer.NeedsElevation(MessageType.MODE_SWITCH, FirewallMode.Learning, FirewallMode.Normal, true, false));
            Assert.IsTrue(StrongWallServer.NeedsElevation(MessageType.MODE_SWITCH, FirewallMode.BlockAll, FirewallMode.Normal, true, false));
        }

        [TestMethod]
        public void Elevation_NewInstallationsRequireItAndKeepTheRecommendedSpecialExceptions()
        {
            var recommended = new DatabaseClasses.Application { Name = "Recommended_Special" };
            recommended.Flags!["TWUI:SPECIAL"] = null;
            recommended.Flags!["TWUI:RECOMMENDED"] = null;
            var optional = new DatabaseClasses.Application { Name = "Optional_Special" };
            optional.Flags!["TWUI:SPECIAL"] = null;

            ServerConfiguration config = StrongWallServer.CreateDefaultConfig(new DatabaseClasses.AppDatabase(new List<DatabaseClasses.Application> { recommended, optional }));

            Assert.IsTrue(config.RequireAdminForChanges, "A new installation takes changes only from an elevated administrator.");
            CollectionAssert.Contains(config.ActiveProfile.SpecialExceptions, "Recommended_Special");
            CollectionAssert.DoesNotContain(config.ActiveProfile.SpecialExceptions, "Optional_Special");
            Assert.IsFalse(config.AutoLearnPasswordEveryAllow);
        }

        [TestMethod]
        public void Elevation_AConfigurationReadFromDiskKeepsItsOwnValue()
        {
            // The property's default stays off: an existing installation is offered the option, not switched silently.
            Assert.IsFalse(new ServerConfiguration().RequireAdminForChanges);
            ServerConfiguration saved = SerializationHelper.Deserialize(SerializationHelper.Serialize(new ServerConfiguration { ActiveProfileName = "Default", RequireAdminForChanges = false }), new ServerConfiguration());
            Assert.IsFalse(saved.RequireAdminForChanges);
        }

        [TestMethod]
        public void Elevation_TheOfferIsRememberedPerUser()
        {
            Assert.IsFalse(new ControllerSettings().RequireAdminOffered);
            var settings = new ControllerSettings { RequireAdminOffered = true };
            ControllerSettings roundTripped = SerializationHelper.Deserialize(SerializationHelper.Serialize(settings), new ControllerSettings());
            Assert.IsTrue(roundTripped.RequireAdminOffered);
        }

        [TestMethod]
        public void Elevation_TheUserChangesTheirOwnPasswordWithTheCurrentOneAndNoAdministrator()
        {
            // A password that is set changes with the current one: no elevation, even with RequireAdminForChanges.
            Assert.IsFalse(StrongWallServer.NeedsElevation(MessageType.SET_PASSPHRASE, FirewallMode.Normal, null, requireAdminForChanges: true, callerIsAdmin: false));
            Assert.IsFalse(StrongWallServer.RequiresAdministrator(MessageType.SET_PASSPHRASE, passwordSet: true, requireAdminForChanges: false));
            Assert.IsFalse(PasswordLock.IsAllowedWhileLocked(MessageType.SET_PASSPHRASE, FirewallMode.Normal, null, false), "It still needs the current password.");

            // The first password: the user sets it while RequireAdminForChanges is on (a program that set it first could
            // change nothing); with the option off, an administrator sets it.
            Assert.IsFalse(StrongWallServer.RequiresAdministrator(MessageType.SET_PASSPHRASE, passwordSet: false, requireAdminForChanges: true));
            Assert.IsTrue(StrongWallServer.RequiresAdministrator(MessageType.SET_PASSPHRASE, passwordSet: false, requireAdminForChanges: false));
            Assert.IsTrue(PasswordLock.IsAllowedWithoutPassword(MessageType.SET_PASSPHRASE, FirewallMode.Normal, null, false));

            // A reset of a forgotten password: administrators only, without the current password, keeping the settings.
            foreach (bool requireAdmin in new[] { false, true })
                Assert.IsTrue(StrongWallServer.RequiresAdministrator(MessageType.RESET_PASSPHRASE, true, requireAdmin));
            Assert.IsTrue(PasswordLock.IsAllowedWhileLocked(MessageType.RESET_PASSPHRASE, FirewallMode.Normal, null, true));
            Assert.IsFalse(PasswordLock.IsAllowedWhileLocked(MessageType.RESET_PASSPHRASE, FirewallMode.Normal, null, false));
            var reset = (TwMessageResetPassword)SerializationHelper.Deserialize<TwMessage>(SerializationHelper.Serialize<TwMessage>(TwMessageResetPassword.CreateRequest("new password 123")), TwMessageComError.Instance);
            Assert.AreEqual("new password 123", reset.Password);
        }

        [TestMethod]
        public void Elevation_StoppingTheServiceAndTheManualUpdateWindowAlwaysNeedAnAdministrator()
        {
            foreach (bool passwordSet in new[] { false, true })
            {
                Assert.IsTrue(StrongWallServer.RequiresAdministrator(MessageType.STOP_SERVICE, passwordSet, true));
                Assert.IsTrue(StrongWallServer.RequiresAdministrator(MessageType.SELF_UPDATE_WINDOW, passwordSet, true));
                foreach (MessageType other in new[] { MessageType.PUT_SETTINGS, MessageType.MODE_SWITCH, MessageType.LOCK, MessageType.AUTOLEARN_ALLOW, MessageType.APPLY_DATABASE_UPDATE, MessageType.UNLOCK, MessageType.READ_FW_LOG })
                    Assert.IsFalse(StrongWallServer.RequiresAdministrator(other, passwordSet, true), other.ToString());
            }
        }

        [TestMethod]
        public void Elevation_TurningTheAdminOptionOnIsFreeAndTurningItOffNeedsAnAdministrator()
        {
            Assert.IsTrue(StrongWallServer.MayChangeRequireAdmin(current: false, requested: true, callerIsAdmin: false), "On only tightens.");
            Assert.IsFalse(StrongWallServer.MayChangeRequireAdmin(current: true, requested: false, callerIsAdmin: false), "Off loosens.");
            Assert.IsTrue(StrongWallServer.MayChangeRequireAdmin(current: true, requested: false, callerIsAdmin: true));
            Assert.IsTrue(StrongWallServer.MayChangeRequireAdmin(current: false, requested: false, callerIsAdmin: false), "Unchanged.");
            Assert.IsTrue(StrongWallServer.MayChangeRequireAdmin(current: true, requested: true, callerIsAdmin: false), "Unchanged (NeedsElevation refuses the rest).");
        }

        [TestMethod]
        public void Texts_TheElevationMessageSpeaksOnlyOfTheFirstPassword()
        {
            ForEveryLanguage("ChangingPasswordRequiresElevation", (culture, value) =>
            {
                string elevate = FormLabel("MainForm", culture, "mnuElevate.Text");
                Assert.IsTrue(value.Contains(elevate), $"{culture}: still points to '{elevate}'.");
            });
            Assert.IsTrue(ReadMessages("ChangingPasswordRequiresElevation")[""].StartsWith("Setting the first password", StringComparison.Ordinal));
        }

        // ---- P3.2: AutoLearn keys are bound to a process and a session, and expire ----

        private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);

        [TestMethod]
        public void AutoLearnKey_IsAcceptedOnlyFromTheProcessAndSessionItWasIssuedTo()
        {
            var keys = new AutoLearnKeys();
            string key = keys.Issue(processId: 100, sessionId: 1, T0);

            Assert.IsTrue(AutoLearnKeys.LooksLikeKey(key));
            Assert.IsTrue(keys.Validate(key, 100, 1, T0));
            Assert.IsFalse(keys.Validate(key, 101, 1, T0), "Another process, even another StrongWall.exe, cannot use it.");
            Assert.IsFalse(keys.Validate(key, 100, 2, T0), "Nor the same process id in another session.");
            Assert.IsFalse(keys.Validate(key, null, 1, T0), "An unknown caller holds no key.");
        }

        [TestMethod]
        public void AutoLearnKey_WrongMalformedAndReplacedKeysAreRefused()
        {
            var keys = new AutoLearnKeys();
            string first = keys.Issue(100, 1, T0);
            string other = keys.Issue(200, 1, T0);

            Assert.IsFalse(keys.Validate(other, 100, 1, T0), "A key of another process.");
            Assert.IsFalse(keys.Validate(AutoLearnKeys.Prefix + "not base64!", 100, 1, T0));
            Assert.IsFalse(keys.Validate(AutoLearnKeys.Prefix + Convert.ToBase64String(new byte[32]), 100, 1, T0));
            Assert.IsFalse(keys.Validate(first.Substring(AutoLearnKeys.Prefix.Length), 100, 1, T0), "Without the prefix it is not a key.");
            Assert.IsFalse(keys.Validate(null, 100, 1, T0));

            string second = keys.Issue(100, 1, T0);
            Assert.AreNotEqual(first, second);
            Assert.IsFalse(keys.Validate(first, 100, 1, T0), "A new key replaces the process's old one.");
            Assert.IsTrue(keys.Validate(second, 100, 1, T0));
        }

        [TestMethod]
        public void AutoLearnKey_ExpiresTenMinutesAfterThePasswordIsGiven()
        {
            Assert.AreEqual(TimeSpan.FromMinutes(10), AutoLearnKeys.Lifetime);
            var keys = new AutoLearnKeys();
            string key = keys.Issue(100, 1, T0);

            Assert.IsTrue(keys.Validate(key, 100, 1, T0 + TimeSpan.FromMinutes(10) - TimeSpan.FromSeconds(1)));
            Assert.IsFalse(keys.Validate(key, 100, 1, T0 + AutoLearnKeys.Lifetime));
            Assert.AreEqual(0, keys.Count, "An expired key is revoked.");
            Assert.IsFalse(keys.Validate(key, 100, 1, T0), "And stays revoked.");
        }

        [TestMethod]
        public void AutoLearnKey_UseDoesNotExtendIt()
        {
            var keys = new AutoLearnKeys();
            string key = keys.Issue(100, 1, T0);

            for (int minute = 0; minute < 10; ++minute)
                Assert.IsTrue(keys.Validate(key, 100, 1, T0 + TimeSpan.FromMinutes(minute)), $"Used at minute {minute}.");
            Assert.IsFalse(keys.Validate(key, 100, 1, T0 + TimeSpan.FromMinutes(10)), "Ten minutes after the password, however often it was used.");
        }

        [TestMethod]
        public void AutoLearnKey_GivingThePasswordAgainStartsANewWindow()
        {
            var keys = new AutoLearnKeys();
            string first = keys.Issue(100, 1, T0);
            string second = keys.Issue(100, 1, T0 + TimeSpan.FromMinutes(9));

            Assert.IsFalse(keys.Validate(first, 100, 1, T0 + TimeSpan.FromMinutes(9)), "The new key replaces the old one.");
            Assert.IsTrue(keys.Validate(second, 100, 1, T0 + TimeSpan.FromMinutes(18)));
            Assert.IsFalse(keys.Validate(second, 100, 1, T0 + TimeSpan.FromMinutes(19)));
        }

        [TestMethod]
        public void AutoLearnKey_AClockSetBackExpiresIt()
        {
            var keys = new AutoLearnKeys();
            string key = keys.Issue(100, 1, T0);
            Assert.IsFalse(keys.Validate(key, 100, 1, T0 - TimeSpan.FromMinutes(1)));
        }

        [TestMethod]
        public void AutoLearnKey_ASessionLockRevokesOnlyThatSessionsKeys()
        {
            var keys = new AutoLearnKeys();
            string inOne = keys.Issue(100, 1, T0);
            string inTwo = keys.Issue(200, 2, T0);

            Assert.IsTrue(keys.RevokeSession(1));
            Assert.IsFalse(keys.Validate(inOne, 100, 1, T0));
            Assert.IsTrue(keys.Validate(inTwo, 200, 2, T0));
            Assert.IsFalse(keys.RevokeSession(1), "Nothing left to revoke there.");

            keys.Clear();
            Assert.AreEqual(0, keys.Count);
        }

        [TestMethod]
        public void AutoLearnKey_KeepsAtMostAFewKeysDroppingTheOldest()
        {
            var keys = new AutoLearnKeys();
            var issued = new List<string>();
            for (uint pid = 1; pid <= AutoLearnKeys.MaxKeys; ++pid)
                issued.Add(keys.Issue(pid, 1, T0 + TimeSpan.FromSeconds(pid)));
            // Using process 1's key does not make it younger: it was still issued first.
            Assert.IsTrue(keys.Validate(issued[0], 1, 1, T0 + TimeSpan.FromMinutes(1)));

            keys.Issue(1000, 1, T0 + TimeSpan.FromMinutes(2));
            Assert.AreEqual(AutoLearnKeys.MaxKeys, keys.Count);
            Assert.IsFalse(keys.Validate(issued[0], 1, 1, T0 + TimeSpan.FromMinutes(2)));
            Assert.IsTrue(keys.Validate(issued[1], 2, 1, T0 + TimeSpan.FromMinutes(2)));
        }

        [TestMethod]
        public void AutoLearn_StartingItAlwaysNeedsThePasswordAndLeavingItRevokesEveryKey()
        {
            // Entering AutoLearn is not a restricting switch, so neither the service (IsAllowedWhileLocked) nor the
            // controller (SetMode) lets it through without the password, every time it starts. Leaving it is restricting
            // and needs none; the service then revokes every key (MODE_SWITCH), so the next start asks again.
            Assert.IsFalse(PasswordLock.IsRestrictingModeSwitch(FirewallMode.Normal, FirewallMode.Learning));
            Assert.IsFalse(PasswordLock.IsRestrictingModeSwitch(FirewallMode.Learning, FirewallMode.Learning), "Not even re-entering it.");
            Assert.IsTrue(PasswordLock.IsRestrictingModeSwitch(FirewallMode.Learning, FirewallMode.Normal));
            Assert.IsTrue(PasswordLock.IsRestrictingModeSwitch(FirewallMode.Learning, FirewallMode.BlockAll));
        }

        [TestMethod]
        public void AutoLearnKey_NoTypedPasswordIsTakenForAKey()
        {
            Assert.IsFalse(AutoLearnKeys.LooksLikeKey("correct horse battery staple"));
            Assert.IsFalse(AutoLearnKeys.LooksLikeKey("alk:abcdef"), "The prefix starts with a control character a password box cannot produce.");
            Assert.IsFalse(AutoLearnKeys.LooksLikeKey(null));
            Assert.IsTrue(AutoLearnKeys.Prefix[0] < ' ');
        }

        [TestMethod]
        public void AutoLearnKey_TheKeyTravelsInTheMessagesUnchanged()
        {
            var keys = new AutoLearnKeys();
            string key = keys.Issue(100, 1, T0);
            var allow = TwMessageAutoLearnAllow.CreateRequest(@"C:\Apps\tool.exe", false, new List<FirewallExceptionV3>(), key);
            var back = (TwMessageAutoLearnAllow)SerializationHelper.Deserialize<TwMessage>(SerializationHelper.Serialize<TwMessage>(allow), TwMessageComError.Instance);
            Assert.AreEqual(key, back.Authorization, "The control character in the prefix survives the pipe's JSON.");
            Assert.IsTrue(keys.Validate(back.Authorization, 100, 1, T0));
        }

        [TestMethod]
        public void AutoLearn_PasswordOnEveryAllowIsOffByDefaultAndRoundTrips()
        {
            Assert.IsFalse(new ServerConfiguration().AutoLearnPasswordEveryAllow);
            var config = new ServerConfiguration { ActiveProfileName = "Default", AutoLearnPasswordEveryAllow = true };
            Assert.IsTrue(SerializationHelper.Deserialize(SerializationHelper.Serialize(config), new ServerConfiguration()).AutoLearnPasswordEveryAllow);
        }

        // ---- Texts in every language ----

        [TestMethod]
        public void Texts_TheOfferQuotesTheRealMenuAndOptionLabels()
        {
            ForEveryLanguage("RequireAdminOfferPrompt", (culture, value) =>
            {
                Assert.IsTrue(value.IndexOf('\n') > 0, $"{culture}: a title line, then the content.");
                string elevate = FormLabel("MainForm", culture, "mnuElevate.Text");
                string option = FormLabel("SettingsForm", culture, "chkRequireAdminForChanges.Text");
                Assert.IsTrue(value.Contains(elevate), $"{culture}: quotes the Elevate menu item '{elevate}'.");
                Assert.IsTrue(value.Contains(option), $"{culture}: quotes the option '{option}'.");
            });
        }

        [TestMethod]
        public void Texts_TheEveryAllowOptionQuotesTheAllowButton()
        {
            Dictionary<string, string> allowButton = ReadMessages("AutoLearnAllowButton");
            ForEveryLanguage("AutoLearnPasswordEveryAllow", (culture, value) =>
                Assert.IsTrue(value.Contains(allowButton[culture]), $"{culture}: '{value}' quotes '{allowButton[culture]}'."));
            ForEveryLanguage("AutoLearnPasswordEveryAllowToolTip", (culture, value) =>
            {
                Assert.IsTrue(value.Contains(allowButton[culture]), $"{culture}: quotes '{allowButton[culture]}'.");
                Assert.IsTrue(value.Contains("10"), $"{culture}: says how long the key lasts.");
                Assert.IsFalse(value.Contains("15"), $"{culture}: no longer the old lifetime.");
            });
        }

        [TestMethod]
        public void Texts_ThePasswordNoteNoLongerSaysThePasswordCanBeRemoved()
        {
            ForEveryLanguage("PasswordPolicyNote", (culture, value) =>
            {
                Assert.IsTrue(value.Contains("{0}"), $"{culture}: shows the minimum length.");
                Assert.IsTrue(value.Length <= 110, $"{culture}: fits the note's small area ({value.Length} characters).");
                Assert.AreNotEqual(value, string.Format(System.Globalization.CultureInfo.InvariantCulture, value, PasswordLock.MIN_PASSWORD_LENGTH));
            });
        }

        // ---- helpers ----

        // The culture of each Messages*.resx file ("" for the neutral one) and its value for name.
        private static Dictionary<string, string> ReadMessages(string name)
        {
            string neutral = Phase1HardeningTests.FindRepositoryFile(Path.Combine("StrongWall", "Resources", "Messages.resx"));
            var values = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (string file in Directory.GetFiles(Path.GetDirectoryName(neutral)!, "Messages*.resx"))
            {
                string culture = CultureOf(file, "Messages");
                string? value = ReadResx(file, name);
                Assert.IsNotNull(value, $"{name} is missing from {Path.GetFileName(file)}.");
                values[culture] = value!.Replace("\r\n", "\n");
            }
            Assert.IsTrue(values.Count >= 18, $"Expected the neutral Messages.resx and its 17 translations, found {values.Count}.");
            return values;
        }

        private static void ForEveryLanguage(string name, Action<string, string> check)
        {
            foreach (KeyValuePair<string, string> v in ReadMessages(name))
                check(v.Key, v.Value);
        }

        // A form's label in culture, falling back to the neutral resx as the form itself would.
        private static string FormLabel(string form, string culture, string name)
        {
            string neutral = Phase1HardeningTests.FindRepositoryFile(Path.Combine("StrongWall", form + ".resx"));
            if (culture.Length != 0)
            {
                string localized = Path.Combine(Path.GetDirectoryName(neutral)!, $"{form}.{culture}.resx");
                string? value = File.Exists(localized) ? ReadResx(localized, name) : null;
                if (value is not null)
                    return value;
            }
            string? fallback = ReadResx(neutral, name);
            Assert.IsNotNull(fallback, $"{name} is missing from {form}.resx.");
            return fallback!;
        }

        private static string CultureOf(string file, string resxBase)
        {
            string name = Path.GetFileNameWithoutExtension(file);   // Messages or Messages.pt-PT
            return (name.Length > resxBase.Length) ? name.Substring(resxBase.Length + 1) : string.Empty;
        }

        private static string? ReadResx(string file, string name)
        {
            foreach (XElement data in XDocument.Load(file).Root!.Elements("data"))
            {
                if ((string?)data.Attribute("name") == name)
                    return (string?)data.Element("value");
            }
            return null;
        }
    }
}

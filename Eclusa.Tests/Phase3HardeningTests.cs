using System;
using System.Collections.Generic;
using System.IO;
using System.Xml.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Eclusa.Tests
{
    // Tests for phase 3 of the hardening that followed the adversarial review of 2026-12-19.
    [TestClass]
    public class Phase3HardeningTests
    {
        // ---- P3.1: changes need elevation by default; what only restricts stays open ----

        [TestMethod]
        public void Elevation_WithRequireAdminEveryChangeNeedsAnElevatedCaller()
        {
            foreach (MessageType change in new[] { MessageType.PUT_SETTINGS, MessageType.AUTOLEARN_ALLOW, MessageType.APPLY_DATABASE_UPDATE })
            {
                Assert.IsTrue(EclusaServer.NeedsElevation(change, FirewallMode.Normal, null, requireAdminForChanges: true, callerIsAdmin: false), change.ToString());
                Assert.IsFalse(EclusaServer.NeedsElevation(change, FirewallMode.Normal, null, requireAdminForChanges: true, callerIsAdmin: true), change.ToString());
                Assert.IsFalse(EclusaServer.NeedsElevation(change, FirewallMode.Normal, null, requireAdminForChanges: false, callerIsAdmin: false), change.ToString());
            }

            // Reading needs no elevation, nor does confirming the password.
            Assert.IsFalse(EclusaServer.NeedsElevation(MessageType.GET_SETTINGS, FirewallMode.Normal, null, true, false));
            Assert.IsFalse(EclusaServer.NeedsElevation(MessageType.READ_AUTOLEARN_PROMPTS, FirewallMode.Learning, null, true, false));
            Assert.IsFalse(EclusaServer.NeedsElevation(MessageType.UNLOCK, FirewallMode.Learning, null, true, false));
        }

        [TestMethod]
        public void Elevation_LockBlockAllAndLeavingAutoLearnStayOpenToEveryone()
        {
            Assert.IsFalse(EclusaServer.NeedsElevation(MessageType.LOCK, FirewallMode.Learning, null, true, false));
            Assert.IsFalse(EclusaServer.NeedsElevation(MessageType.MODE_SWITCH, FirewallMode.Normal, FirewallMode.BlockAll, true, false));
            Assert.IsFalse(EclusaServer.NeedsElevation(MessageType.MODE_SWITCH, FirewallMode.Learning, FirewallMode.BlockAll, true, false));
            Assert.IsFalse(EclusaServer.NeedsElevation(MessageType.MODE_SWITCH, FirewallMode.Learning, FirewallMode.Normal, true, false));

            // Anything that could open access does not.
            Assert.IsTrue(EclusaServer.NeedsElevation(MessageType.MODE_SWITCH, FirewallMode.BlockAll, FirewallMode.Normal, true, false), "Normal opens the exceptions again.");
            Assert.IsTrue(EclusaServer.NeedsElevation(MessageType.MODE_SWITCH, FirewallMode.Normal, FirewallMode.Learning, true, false), "Entering AutoLearn leads to Allow answers.");
            Assert.IsTrue(EclusaServer.NeedsElevation(MessageType.MODE_SWITCH, FirewallMode.Normal, null, true, false), "A switch without a mode is not a restricting one.");
        }

        [TestMethod]
        public void Elevation_TheCheckUsesTheModeAtTheTimeItIsApplied()
        {
            // The pipe saw AutoLearn, so leaving for Normal was restricting; by the time the service thread applies it the
            // mode is Block all, and Normal would open the exceptions: the second check refuses it.
            Assert.IsFalse(EclusaServer.NeedsElevation(MessageType.MODE_SWITCH, FirewallMode.Learning, FirewallMode.Normal, true, false));
            Assert.IsTrue(EclusaServer.NeedsElevation(MessageType.MODE_SWITCH, FirewallMode.BlockAll, FirewallMode.Normal, true, false));
        }

        [TestMethod]
        public void Elevation_NewInstallationsRequireItAndKeepTheRecommendedSpecialExceptions()
        {
            var recommended = new DatabaseClasses.Application { Name = "Recommended_Special" };
            recommended.Flags!["UI:SPECIAL"] = null;
            recommended.Flags!["UI:RECOMMENDED"] = null;
            var optional = new DatabaseClasses.Application { Name = "Optional_Special" };
            optional.Flags!["UI:SPECIAL"] = null;

            ServerConfiguration config = EclusaServer.CreateDefaultConfig(new DatabaseClasses.AppDatabase(new List<DatabaseClasses.Application> { recommended, optional }));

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
            Assert.IsFalse(EclusaServer.NeedsElevation(MessageType.SET_PASSPHRASE, FirewallMode.Normal, null, requireAdminForChanges: true, callerIsAdmin: false));
            Assert.IsFalse(EclusaServer.RequiresAdministrator(MessageType.SET_PASSPHRASE));
            Assert.IsFalse(PasswordLock.IsAllowedWhileLocked(MessageType.SET_PASSPHRASE, FirewallMode.Normal, null, false), "It still needs the current password.");

            // The first password: never an administrator, on a new installation or an upgrade, whatever the option.
            Assert.IsFalse(EclusaServer.RequiresAdministrator(MessageType.SET_PASSPHRASE));
            foreach (bool requireAdmin in new[] { false, true })
                Assert.IsFalse(EclusaServer.NeedsElevation(MessageType.SET_PASSPHRASE, FirewallMode.Normal, null, requireAdmin, callerIsAdmin: false));
            Assert.IsTrue(PasswordLock.IsAllowedWithoutPassword(MessageType.SET_PASSPHRASE, FirewallMode.Normal, null, false));

            // A reset of a forgotten password: administrators only, without the current password, keeping the settings.
            Assert.IsTrue(EclusaServer.RequiresAdministrator(MessageType.RESET_PASSPHRASE));
            Assert.IsTrue(PasswordLock.IsAllowedWhileLocked(MessageType.RESET_PASSPHRASE, FirewallMode.Normal, null, true));
            Assert.IsFalse(PasswordLock.IsAllowedWhileLocked(MessageType.RESET_PASSPHRASE, FirewallMode.Normal, null, false));
            var reset = (PipeMessageResetPassword)SerializationHelper.Deserialize<PipeMessage>(SerializationHelper.Serialize<PipeMessage>(PipeMessageResetPassword.CreateRequest("new password 123")), PipeMessageComError.Instance);
            Assert.AreEqual("new password 123", reset.Password);
        }

        [TestMethod]
        public void Elevation_StoppingTheServiceAndTheManualUpdateWindowAlwaysNeedAnAdministrator()
        {
            foreach (bool passwordSet in new[] { false, true })
            {
                Assert.IsTrue(EclusaServer.RequiresAdministrator(MessageType.STOP_SERVICE));
                Assert.IsTrue(EclusaServer.RequiresAdministrator(MessageType.SELF_UPDATE_WINDOW));
                foreach (MessageType other in new[] { MessageType.PUT_SETTINGS, MessageType.MODE_SWITCH, MessageType.LOCK, MessageType.AUTOLEARN_ALLOW, MessageType.APPLY_DATABASE_UPDATE, MessageType.UNLOCK, MessageType.READ_FW_LOG })
                    Assert.IsFalse(EclusaServer.RequiresAdministrator(other), other.ToString());
            }
        }

        [TestMethod]
        public void Elevation_TurningTheAdminOptionOnIsFreeAndTurningItOffNeedsAnAdministrator()
        {
            Assert.IsTrue(EclusaServer.MayChangeRequireAdmin(current: false, requested: true, callerIsAdmin: false), "On only tightens.");
            Assert.IsFalse(EclusaServer.MayChangeRequireAdmin(current: true, requested: false, callerIsAdmin: false), "Off loosens.");
            Assert.IsTrue(EclusaServer.MayChangeRequireAdmin(current: true, requested: false, callerIsAdmin: true));
            Assert.IsTrue(EclusaServer.MayChangeRequireAdmin(current: false, requested: false, callerIsAdmin: false), "Unchanged.");
            Assert.IsTrue(EclusaServer.MayChangeRequireAdmin(current: true, requested: true, callerIsAdmin: false), "Unchanged (NeedsElevation refuses the rest).");
        }

        // ---- Tray actions and reads are bound to the process that showed the password ----

        [TestMethod]
        public void TrayActionKey_AllowsOneChangeByTheProcessItWasGivenTo()
        {
            CallerKeys keys = CallerKeys.ForTrayActions();
            string key = keys.Issue(100, 1, T0);
            Assert.IsFalse(keys.Validate(key, 101, 1, T0), "Another process.");
            Assert.IsFalse(keys.Validate(key, 100, 2, T0), "Another session.");
            Assert.IsFalse(keys.Validate(key, null, 1, T0), "Unknown process.");
            Assert.IsTrue(keys.Validate(key, 100, 1, T0), "A refused attempt does not use the key up.");
            Assert.IsFalse(keys.Validate(key, 100, 1, T0), "Only one change.");

            string expired = keys.Issue(100, 1, T0);
            Assert.IsFalse(keys.Validate(expired, 100, 1, T0.AddMinutes(2)));

            // Cancelling gives the key back; giving back an old key leaves the current one alone.
            string first = keys.Issue(100, 1, T0);
            string second = keys.Issue(100, 1, T0);
            keys.Release(first, 100);
            keys.Release(second, 101);
            Assert.AreEqual(1, keys.Count);
            keys.Release(second, 100);
            Assert.IsFalse(keys.Validate(second, 100, 1, T0));
        }

        [TestMethod]
        public void Keys_OfOnePurposeAreWorthNothingForAnother()
        {
            CallerKeys views = CallerKeys.ForViews();
            CallerKeys actions = CallerKeys.ForTrayActions();
            var autoLearn = new CallerKeys();
            string view = views.Issue(100, 1, T0);
            string action = actions.Issue(100, 1, T0);
            string learn = autoLearn.Issue(100, 1, T0);
            Assert.IsFalse(actions.Validate(view, 100, 1, T0));
            Assert.IsFalse(actions.Validate(learn, 100, 1, T0));
            Assert.IsFalse(autoLearn.Validate(action, 100, 1, T0));
            Assert.IsFalse(views.Validate(action, 100, 1, T0));
            foreach (string key in new[] { view, action, learn })
                Assert.IsTrue(CallerKeys.LooksLikeKey(key), "Never checked, or counted, as a password.");

            // A view key is for reading repeatedly while a window is open, for as long as an AutoLearn key.
            Assert.IsTrue(views.Validate(view, 100, 1, T0));
            Assert.IsTrue(views.Validate(view, 100, 1, T0.AddMinutes(9)));
            Assert.IsFalse(views.Validate(view, 100, 1, T0 + CallerKeys.Lifetime));
        }

        [TestMethod]
        public void TrayAction_AddsOnlyExceptionsForParticularPrograms()
        {
            var app = new FirewallExceptionV3(new ExecutableSubject(@"C:\Apps\a.exe"), new UnrestrictedPolicy());
            Assert.IsTrue(EclusaServer.IsValidTrayAddition(new List<FirewallExceptionV3> { app }));
            Assert.IsTrue(EclusaServer.IsValidTrayAddition(new List<FirewallExceptionV3> { new(new ServiceSubject(@"C:\Windows\System32\svchost.exe", "Dnscache"), new UnrestrictedPolicy()) }));
            Assert.IsFalse(EclusaServer.IsValidTrayAddition(new List<FirewallExceptionV3>()));
            Assert.IsFalse(EclusaServer.IsValidTrayAddition(new List<FirewallExceptionV3> { app, new(GlobalSubject.Instance, new UnrestrictedPolicy()) }));

            // It is a change like any other: elevation with RequireAdminForChanges, refused while no password is set.
            Assert.IsTrue(EclusaServer.NeedsElevation(MessageType.ADD_EXCEPTIONS, FirewallMode.Normal, null, true, false));
            Assert.IsFalse(PasswordLock.IsAllowedWithoutPassword(MessageType.ADD_EXCEPTIONS, FirewallMode.Normal, null, true));
            Assert.IsFalse(PasswordLock.IsAllowedWhileLocked(MessageType.ADD_EXCEPTIONS, FirewallMode.Normal, null, true));

            var sent = (PipeMessageAddExceptions)SerializationHelper.Deserialize<PipeMessage>(SerializationHelper.Serialize<PipeMessage>(PipeMessageAddExceptions.CreateRequest(new List<FirewallExceptionV3> { app }, "k", setInForm: true)), PipeMessageComError.Instance);
            Assert.AreEqual("k", sent.Authorization);
            Assert.AreEqual(app.Subject, sent.Exceptions[0].Subject);
        }

        [TestMethod]
        public void PublicConfiguration_LeavesTheExceptionsOutAndCannotEraseThem()
        {
            var current = new ServerConfiguration { ActiveProfileName = "Default" };
            current.ActiveProfile.AppExceptions.Add(new FirewallExceptionV3(new ExecutableSubject(@"C:\Apps\a.exe"), new UnrestrictedPolicy()));
            current.ActiveProfile.SpecialExceptions.Add("Windows_DNS_Client");

            ServerConfiguration seen = current.WithoutExceptions();
            string json = System.Text.Encoding.UTF8.GetString(SerializationHelper.Serialize(seen));
            Assert.IsFalse(json.Contains("a.exe") || json.Contains("Windows_DNS_Client"));
            Assert.IsTrue(seen.ExceptionsOmitted);
            Assert.IsFalse(current.ExceptionsOmitted);
            Assert.AreEqual(1, current.ActiveProfile.AppExceptions.Count);

            // A tray toggle sent back: the exceptions come from the service's configuration, even if the copy has others.
            seen.RequireAdminForChanges = !current.RequireAdminForChanges;
            seen.ActiveProfile.AppExceptions.Add(new FirewallExceptionV3(new ExecutableSubject(@"C:\Apps\evil.exe"), new UnrestrictedPolicy()));
            seen.RestoreOmittedExceptions(current);
            Assert.IsFalse(seen.ExceptionsOmitted);
            Assert.AreNotEqual(current.RequireAdminForChanges, seen.RequireAdminForChanges);
            Assert.AreEqual(1, seen.ActiveProfile.AppExceptions.Count);
            Assert.AreEqual(current.ActiveProfile.AppExceptions[0].Subject, seen.ActiveProfile.AppExceptions[0].Subject);
            CollectionAssert.AreEqual(current.ActiveProfile.SpecialExceptions, seen.ActiveProfile.SpecialExceptions);
        }

        // ---- P3.2: AutoLearn keys are bound to a process and a session, and expire ----

        private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);

        [TestMethod]
        public void AutoLearnKey_IsAcceptedOnlyFromTheProcessAndSessionItWasIssuedTo()
        {
            var keys = new CallerKeys();
            string key = keys.Issue(processId: 100, sessionId: 1, T0);

            Assert.IsTrue(CallerKeys.LooksLikeKey(key));
            Assert.IsTrue(keys.Validate(key, 100, 1, T0));
            Assert.IsFalse(keys.Validate(key, 101, 1, T0), "Another process, even another Eclusa.exe, cannot use it.");
            Assert.IsFalse(keys.Validate(key, 100, 2, T0), "Nor the same process id in another session.");
            Assert.IsFalse(keys.Validate(key, null, 1, T0), "An unknown caller holds no key.");
        }

        [TestMethod]
        public void AutoLearnKey_WrongMalformedAndReplacedKeysAreRefused()
        {
            var keys = new CallerKeys();
            string first = keys.Issue(100, 1, T0);
            string other = keys.Issue(200, 1, T0);

            Assert.IsFalse(keys.Validate(other, 100, 1, T0), "A key of another process.");
            Assert.IsFalse(keys.Validate(CallerKeys.Prefix + "not base64!", 100, 1, T0));
            Assert.IsFalse(keys.Validate(CallerKeys.Prefix + Convert.ToBase64String(new byte[32]), 100, 1, T0));
            Assert.IsFalse(keys.Validate(first.Substring(CallerKeys.Prefix.Length), 100, 1, T0), "Without the prefix it is not a key.");
            Assert.IsFalse(keys.Validate(null, 100, 1, T0));

            string second = keys.Issue(100, 1, T0);
            Assert.AreNotEqual(first, second);
            Assert.IsFalse(keys.Validate(first, 100, 1, T0), "A new key replaces the process's old one.");
            Assert.IsTrue(keys.Validate(second, 100, 1, T0));
        }

        [TestMethod]
        public void AutoLearnKey_ExpiresTenMinutesAfterThePasswordIsGiven()
        {
            Assert.AreEqual(TimeSpan.FromMinutes(10), CallerKeys.Lifetime);
            var keys = new CallerKeys();
            string key = keys.Issue(100, 1, T0);

            Assert.IsTrue(keys.Validate(key, 100, 1, T0 + TimeSpan.FromMinutes(10) - TimeSpan.FromSeconds(1)));
            Assert.IsFalse(keys.Validate(key, 100, 1, T0 + CallerKeys.Lifetime));
            Assert.AreEqual(0, keys.Count, "An expired key is revoked.");
            Assert.IsFalse(keys.Validate(key, 100, 1, T0), "And stays revoked.");
        }

        [TestMethod]
        public void AutoLearnKey_UseDoesNotExtendIt()
        {
            var keys = new CallerKeys();
            string key = keys.Issue(100, 1, T0);

            for (int minute = 0; minute < 10; ++minute)
                Assert.IsTrue(keys.Validate(key, 100, 1, T0 + TimeSpan.FromMinutes(minute)), $"Used at minute {minute}.");
            Assert.IsFalse(keys.Validate(key, 100, 1, T0 + TimeSpan.FromMinutes(10)), "Ten minutes after the password, however often it was used.");
        }

        [TestMethod]
        public void AutoLearnKey_GivingThePasswordAgainStartsANewWindow()
        {
            var keys = new CallerKeys();
            string first = keys.Issue(100, 1, T0);
            string second = keys.Issue(100, 1, T0 + TimeSpan.FromMinutes(9));

            Assert.IsFalse(keys.Validate(first, 100, 1, T0 + TimeSpan.FromMinutes(9)), "The new key replaces the old one.");
            Assert.IsTrue(keys.Validate(second, 100, 1, T0 + TimeSpan.FromMinutes(18)));
            Assert.IsFalse(keys.Validate(second, 100, 1, T0 + TimeSpan.FromMinutes(19)));
        }

        [TestMethod]
        public void AutoLearnKey_AClockSetBackExpiresIt()
        {
            var keys = new CallerKeys();
            string key = keys.Issue(100, 1, T0);
            Assert.IsFalse(keys.Validate(key, 100, 1, T0 - TimeSpan.FromMinutes(1)));
        }

        [TestMethod]
        public void AutoLearnKey_ASessionLockRevokesOnlyThatSessionsKeys()
        {
            var keys = new CallerKeys();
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
            var keys = new CallerKeys();
            var issued = new List<string>();
            for (uint pid = 1; pid <= CallerKeys.MaxKeys; ++pid)
                issued.Add(keys.Issue(pid, 1, T0 + TimeSpan.FromSeconds(pid)));
            // Using process 1's key does not make it younger: it was still issued first.
            Assert.IsTrue(keys.Validate(issued[0], 1, 1, T0 + TimeSpan.FromMinutes(1)));

            keys.Issue(1000, 1, T0 + TimeSpan.FromMinutes(2));
            Assert.AreEqual(CallerKeys.MaxKeys, keys.Count);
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
            Assert.IsFalse(CallerKeys.LooksLikeKey("correct horse battery staple"));
            Assert.IsFalse(CallerKeys.LooksLikeKey("alk:abcdef"), "The prefix starts with a control character a password box cannot produce.");
            Assert.IsFalse(CallerKeys.LooksLikeKey(null));
            Assert.IsTrue(CallerKeys.Prefix[0] < ' ');
        }

        [TestMethod]
        public void AutoLearnKey_TheKeyTravelsInTheMessagesUnchanged()
        {
            var keys = new CallerKeys();
            string key = keys.Issue(100, 1, T0);
            var allow = PipeMessageAutoLearnAllow.CreateRequest(@"C:\Apps\tool.exe", false, new List<FirewallExceptionV3>(), key);
            var back = (PipeMessageAutoLearnAllow)SerializationHelper.Deserialize<PipeMessage>(SerializationHelper.Serialize<PipeMessage>(allow), PipeMessageComError.Instance);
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

        [TestMethod]
        public void Texts_TheCooldownNoticesSayHowLong()
        {
            // N-1: a password refused during a cooldown is not called wrong; without elevation, the notice names the way out.
            ForEveryLanguage("PasswordCooldown", (culture, value) =>
            {
                Assert.IsTrue(value.Contains("{0}"), $"{culture}: says how long.");
                Assert.AreNotEqual(value, string.Format(System.Globalization.CultureInfo.InvariantCulture, value, "15 min"));
            });
            ForEveryLanguage("PasswordCooldownUseAdministrator", (culture, value) =>
            {
                Assert.IsTrue(value.Contains("{0}"), $"{culture}: says how long.");
                Assert.AreNotEqual(value, string.Format(System.Globalization.CultureInfo.InvariantCulture, value, "15 min"));
                string elevate = FormLabel("MainForm", culture, "mnuElevate.Text");
                Assert.IsTrue(value.Contains(elevate), $"{culture}: quotes the Elevate menu item '{elevate}'.");
            });
        }

        // ---- helpers ----

        // The culture of each Messages*.resx file ("" for the neutral one) and its value for name.
        private static Dictionary<string, string> ReadMessages(string name)
        {
            string neutral = Phase1HardeningTests.FindRepositoryFile(Path.Combine("Eclusa", "Resources", "Messages.resx"));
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
            string neutral = Phase1HardeningTests.FindRepositoryFile(Path.Combine("Eclusa", form + ".resx"));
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

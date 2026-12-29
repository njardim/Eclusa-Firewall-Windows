using System;
using System.IO;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Eclusa.Tests
{
    /// <summary>
    /// The tray runs without elevation. A change that needs an administrator starts an elevated tray, after the Windows prompt,
    /// which gives way to one without elevation once it has nothing left to do, and opens links and documents through the
    /// service as the user without elevation.
    /// </summary>
    [TestClass]
    public class TrayElevationTests
    {
        private const string Install = @"C:\Program Files\Eclusa";

        // Earlier versions started an administrator's tray with the linked, elevated token, without a prompt, and then had to
        // keep out of it everything the user's programs can set (COR_PROFILER and the like), a list no one could close.
        [TestMethod]
        public void TheServiceStartsTheTrayWithTheUsersOwnToken()
        {
            string source = File.ReadAllText(Phase1HardeningTests.FindRepositoryFile(Path.Combine("Eclusa.Windows", "SessionProcess.cs")));
            Assert.IsTrue(source.Contains("WTSQueryUserToken(sessionId, out SafeAccessTokenHandle userToken)"));
            Assert.IsTrue(System.Text.RegularExpressions.Regex.IsMatch(source, @"CreateProcessAsUser\(userToken,"), "The process gets the token WTSQueryUserToken gave.");
            Assert.AreEqual(1, System.Text.RegularExpressions.Regex.Matches(source, @"CreateProcessAsUser\(").Count - 1, "One call (and its declaration).");
            foreach (string elevated in new[] { "TokenLinkedToken", "GetTokenInformation", "DuplicateTokenEx", "TokenElevationType", "SetTokenInformation" })
                Assert.IsFalse(source.Contains(elevated), elevated);
            string processes = File.ReadAllText(Phase1HardeningTests.FindRepositoryFile(Path.Combine("Eclusa.Windows", "ProcessManager.cs")));
            Assert.IsFalse(processes.Contains("TokenInformationClass.TokenLinkedToken"), "No elevated token is taken from a tray's own either.");
        }

        [TestMethod]
        public void Then_SaysWhatTheElevatedTrayBeginsWith()
        {
            foreach (ElevatedAction action in (ElevatedAction[])Enum.GetValues(typeof(ElevatedAction)))
            {
                var cli = new CmdLineArgs();
                cli.ParseArgs(ControllerCliArgs.ElevatedCommandLine(action, "pt-PT").Split(' '));
                Assert.AreEqual(StartupCommand.Controller, cli.Command, action.ToString());
                Assert.AreEqual(action, cli.Controller.ThenAction, action.ToString());
                Assert.AreEqual("pt-PT", cli.Controller.Language.Value, action.ToString());
                Assert.IsFalse(cli.Controller.HandBack.Value);
                Assert.AreEqual(Guid.Empty, cli.Controller.ToldChangeset);
                Assert.IsTrue(cli.Controller.TakesOver, action.ToString());
            }

            var upper = new CmdLineArgs();
            upper.ParseArgs(new[] { "/controller", "/STARTUP", "/Then", "MANAGE" });
            Assert.AreEqual(ElevatedAction.Manage, upper.Controller.ThenAction);
            Assert.IsTrue(upper.Controller.Startup.Value);

            Assert.AreEqual("controller /then none", ControllerCliArgs.ElevatedCommandLine(ElevatedAction.None));
            Assert.AreEqual("controller /then window", ControllerCliArgs.ElevatedCommandLine(ElevatedAction.Window));
            Assert.AreEqual("controller /then window /language zh-Hans", ControllerCliArgs.ElevatedCommandLine(ElevatedAction.Window, "zh-Hans"));

            var told = new Guid("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0");
            string line = ControllerCliArgs.ElevatedCommandLine(ElevatedAction.Normal, "de", told);
            Assert.AreEqual("controller /then normal /language de /told 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", line);
            var withTold = new CmdLineArgs();
            withTold.ParseArgs(line.Split(' '));
            Assert.AreEqual(told, withTold.Controller.ToldChangeset);
            Assert.AreEqual(ElevatedAction.Normal, withTold.Controller.ThenAction);
        }

        // The blocklists' way goes along: the elevated tray's password prompt names it, and it is not reversed if the
        // blocklists changed in between. The name of earlier versions begins with nothing.
        [TestMethod]
        public void Then_TheBlocklistsGoOneWay()
        {
            Assert.AreEqual(ElevatedAction.BlocklistsOn, ControllerCliArgs.ParseAction("blocklistson"));
            Assert.AreEqual(ElevatedAction.BlocklistsOff, ControllerCliArgs.ParseAction("blocklistsoff"));
            Assert.AreEqual(ElevatedAction.None, ControllerCliArgs.ParseAction("blocklists"));
            Assert.AreEqual("controller /then blocklistsoff", ControllerCliArgs.ElevatedCommandLine(ElevatedAction.BlocklistsOff));
            Assert.IsFalse(string.IsNullOrEmpty(Resources.Messages.DisableBlocklists), "The prompt for turning them off has its own name.");
        }

        // The changeset goes on the command line as a Guid only, written by the service for a hand-back.
        [TestMethod]
        [DataRow(null)]
        [DataRow("")]
        [DataRow("x")]
        [DataRow("{0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0}")]
        [DataRow("0f1e2d3c4b5a69788796a5b4c3d2e1f0")]
        [DataRow("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0 /then manage")]
        [DataRow("00000000-0000-0000-0000-000000000000")]
        public void Told_OnlyAChangesetIsTaken(string? value)
        {
            Assert.AreEqual(Guid.Empty, ControllerCliArgs.ParseChangeset(value));
            Assert.AreEqual(string.Empty, ControllerCliArgs.ToldArguments(Guid.Empty));
        }

        // A tray that takes over shows again none of the notices the other had shown, and every notice if anything changed
        // since: a notice told twice rather than one never told.
        [TestMethod]
        public void Told_NoticesAreTakenAsToldOnlyIfNothingChangedSince()
        {
            Guid told = Guid.NewGuid(), later = Guid.NewGuid();
            Assert.IsTrue(EclusaController.SeedsToldNotices(told, told));
            Assert.IsFalse(EclusaController.SeedsToldNotices(told, later), "something changed after the other tray's last read");
            Assert.IsFalse(EclusaController.SeedsToldNotices(Guid.Empty, later), "nothing told: a first tray, or balloons still waiting in the other");
            Assert.IsFalse(EclusaController.SeedsToldNotices(Guid.Empty, Guid.Empty));
        }

        // The service starts a tray in a session only if none runs there: an Eclusa.exe that updates, resets the passphrase or
        // opens a web page for an elevated tray is not one, or the session would be left without a tray once it ends.
        [TestMethod]
        public void HandBack_OnlyATrayHoldsTheSession()
        {
            string[] trays =
            {
                "",
                "controller",
                "/controller",
                "selfhosted",
                "/language pt",
                ControllerCliArgs.ElevatedCommandLine(ElevatedAction.Manage, "pt", Guid.NewGuid()),
                EclusaDoctor.HandBackArguments(Guid.NewGuid()),
            };
            foreach (string line in trays)
                Assert.IsTrue(CmdLineArgs.StartsTray(Split(line)), line);

            string[] others =
            {
                "update",
                PasswordSetup.ResetCommandName + " /language pt",
                PasswordSetup.CommandName,
                OpenForUserTarget.OpenWebPageCommandName + " /url https://example.org/",
                "service",
                "uninstall",
                "not-a-command",
            };
            foreach (string line in others)
                Assert.IsFalse(CmdLineArgs.StartsTray(Split(line)), line);

            static string[] Split(string line) => line.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
        }

        // A tray that takes over waits for the one it takes over from; any other leaves the session to the tray that runs. The
        // service starts the hand-back tray once the elevated one has exited, and again later if none runs: by then a person
        // may have started one, which it must not run beside.
        [TestMethod]
        public void TakeOver_OnlyAnElevatedTrayTakesOver()
        {
            foreach (string line in new[] { "", "controller", "controller /startup", "controller /language pt-PT", "selfhosted", EclusaDoctor.HandBackArguments(Guid.NewGuid()) })
            {
                var plain = new CmdLineArgs();
                plain.ParseArgs(line.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries));
                Assert.IsFalse(plain.Controller.TakesOver, line);
            }
            foreach (string line in new[] { "controller /then x", ControllerCliArgs.ElevatedCommandLine(ElevatedAction.None) })
            {
                var takingOver = new CmdLineArgs();
                takingOver.ParseArgs(line.Split(' '));
                Assert.IsTrue(takingOver.Controller.TakesOver, line);
            }
        }

        // The installer and the service may start a tray within a few milliseconds of each other: one of them runs.
        [TestMethod]
        public void TrayInstance_OneTrayPerSession()
        {
            string name = @"Local\EclusaTrayTest." + Guid.NewGuid().ToString("N");
            Assert.AreEqual(TrayInstance.Outcome.Claimed, TrayInstance.Claim(name, false, TimeSpan.Zero, () => true, out IDisposable? first));
            Assert.IsNotNull(first);
            try
            {
                Assert.AreEqual(TrayInstance.Outcome.AnotherTrayRuns, TrayInstance.Claim(name, false, TimeSpan.FromMilliseconds(300), () => true, out IDisposable? second), "a second tray closes");
                Assert.IsNull(second);
            }
            finally
            {
                first!.Dispose();
            }
            Assert.AreEqual(TrayInstance.Outcome.Claimed, TrayInstance.Claim(name, false, TimeSpan.Zero, () => true, out IDisposable? next), "once the tray has gone");
            next!.Dispose();
        }

        // The tray that held the name lets go of it only once it has started the elevated tray that takes over from it: a
        // tray that gets the name before that one does leaves it to it, for a while.
        [TestMethod]
        public void TrayInstance_ATrayThatGetsTheNameWhileOneTakesOverLeavesItForAWhile()
        {
            string name = @"Local\EclusaTrayTest." + Guid.NewGuid().ToString("N");
            IDisposable? taking = null;
            TrayInstance.Outcome? itsOutcome = null;
            var taker = new System.Threading.Thread(() =>
            {
                System.Threading.Thread.Sleep(300);
                itsOutcome = TrayInstance.Claim(name, true, TimeSpan.FromSeconds(5), () => true, out taking);
            });
            taker.Start();
            Assert.AreEqual(TrayInstance.Outcome.AnotherTrayRuns,
                TrayInstance.Claim(name, false, TimeSpan.FromMilliseconds(800), () => true, out IDisposable? started, () => true, TimeSpan.FromSeconds(10)),
                "the tray taking over took it meanwhile");
            taker.Join();
            Assert.IsNull(started);
            Assert.AreEqual(TrayInstance.Outcome.Claimed, itsOutcome, "the name was left free for it");
            taking!.Dispose();

            // What looks like one may never take it (another account's Eclusa, or one that is exiting).
            var clock = System.Diagnostics.Stopwatch.StartNew();
            Assert.AreEqual(TrayInstance.Outcome.Claimed, TrayInstance.Claim(name, false, TimeSpan.Zero, () => true, out IDisposable? after, () => true, TimeSpan.FromMilliseconds(400)), "not left free for ever");
            Assert.IsTrue(clock.Elapsed >= TimeSpan.FromMilliseconds(400), clock.Elapsed.ToString());
            after!.Dispose();

            clock.Restart();
            Assert.AreEqual(TrayInstance.Outcome.Claimed, TrayInstance.Claim(name, false, TimeSpan.Zero, () => true, out IDisposable? next, () => false), "none takes over");
            Assert.IsTrue(clock.Elapsed < TimeSpan.FromMilliseconds(400), clock.Elapsed.ToString());
            next!.Dispose();
            Assert.AreEqual(TrayInstance.Outcome.Claimed, TrayInstance.Claim(name, true, TimeSpan.Zero, () => true, out IDisposable? elevated, () => true), "a tray taking over leaves it to none");
            elevated!.Dispose();
        }

        // A tray taking over whose predecessor does not close runs anyway, and takes the session once that one has gone: a
        // tray started after that still finds the session claimed.
        [TestMethod]
        public void TrayInstance_ATrayTakingOverThatRunsWithoutTheClaimTakesItLater()
        {
            string name = @"Local\EclusaTrayTest." + Guid.NewGuid().ToString("N");
            Assert.AreEqual(TrayInstance.Outcome.Claimed, TrayInstance.Claim(name, false, TimeSpan.Zero, () => true, out IDisposable? stuck));
            IDisposable? taking = null;
            try
            {
                Assert.AreEqual(TrayInstance.Outcome.Late, TrayInstance.Claim(name, true, TimeSpan.FromMilliseconds(300), () => true, out taking), "one taking over runs anyway");
                Assert.IsInstanceOfType(taking, typeof(TrayInstance.LateClaim));
                Assert.IsFalse(((TrayInstance.LateClaim)taking!).Held, "not while the other tray holds it");
            }
            finally
            {
                stuck!.Dispose();
            }
            Assert.IsTrue(WaitFor(() => ((TrayInstance.LateClaim)taking!).Held, TimeSpan.FromSeconds(10)), "taken once the other tray has gone");
            Assert.AreEqual(TrayInstance.Outcome.AnotherTrayRuns, TrayInstance.Claim(name, false, TimeSpan.FromMilliseconds(200), () => true, out _), "a tray started then closes");
            taking!.Dispose();
            Assert.AreEqual(TrayInstance.Outcome.Claimed, TrayInstance.Claim(name, false, TimeSpan.Zero, () => true, out IDisposable? next), "given back when that tray exits");
            next!.Dispose();
        }

        // A program that takes the name, or keeps it open after the tray has gone, does not leave the session without a tray.
        [TestMethod]
        public void TrayInstance_ANameHeldByWhatIsNotATrayDoesNotStopTheTray()
        {
            string name = @"Local\EclusaTrayTest." + Guid.NewGuid().ToString("N");
            using (var squatter = new System.Threading.EventWaitHandle(false, System.Threading.EventResetMode.ManualReset, name))
            {
                // Windows keeps one namespace for every kind of object (Late); Mono, where these tests also run, does not.
                Assert.AreNotEqual(TrayInstance.Outcome.AnotherTrayRuns, TrayInstance.Claim(name, false, TimeSpan.FromMilliseconds(200), () => false, out IDisposable? held), "another kind of object");
                Assert.IsNotNull(held);
                held!.Dispose();
            }
            using (var squatter = new System.Threading.Mutex(false, name))
            {
                bool asked = false;
                Assert.AreEqual(TrayInstance.Outcome.Late, TrayInstance.Claim(name, false, TimeSpan.FromMilliseconds(200), () => { asked = true; return false; }, out IDisposable? held), "a mutex of the same name");
                Assert.IsTrue(asked, "whether a tray runs is looked at");
                held!.Dispose();
            }
        }

        // A tray runs without the claim while a program holds the name. When the program lets go, a tray being started then
        // does not run beside it: whichever gets the name, the one already running keeps the session.
        [TestMethod]
        public void TrayInstance_ATrayStartedAsTheNameComesFreeGivesWayToTheOneRunningWithoutIt()
        {
            string name = @"Local\EclusaTrayTest." + Guid.NewGuid().ToString("N");
            var squatter = new System.Threading.Mutex(false, name);
            Assert.AreEqual(TrayInstance.Outcome.Late, TrayInstance.Claim(name, false, TimeSpan.FromMilliseconds(200), () => false, out IDisposable? running));
            try
            {
                for (int i = 0; i < 5; i++)
                {
                    System.Threading.Tasks.Task<TrayInstance.Outcome> started = System.Threading.Tasks.Task.Run(
                        () => TrayInstance.Claim(name, false, TimeSpan.FromSeconds(3), () => true, out IDisposable? _));
                    System.Threading.Thread.Sleep(300);
                    if (i == 0)
                        squatter.Dispose();
                    Assert.AreEqual(TrayInstance.Outcome.AnotherTrayRuns, started.Result, $"start {i}");
                }
                Assert.IsTrue(WaitFor(() => ((TrayInstance.LateClaim)running!).Held, TimeSpan.FromSeconds(10)), "the running tray has the session");
            }
            finally
            {
                running!.Dispose();
                squatter.Dispose();
            }
            Assert.AreEqual(TrayInstance.Outcome.Claimed, TrayInstance.Claim(name, false, TimeSpan.Zero, () => true, out IDisposable? next), "given back when it exits");
            next!.Dispose();
        }

        // An elevated tray starts before the tray that started it has closed, and takes the session once it has.
        [TestMethod]
        public void TrayInstance_ATrayTakingOverWaitsForTheOneThatCloses()
        {
            string name = @"Local\EclusaTrayTest." + Guid.NewGuid().ToString("N");
            Assert.AreEqual(TrayInstance.Outcome.Claimed, TrayInstance.Claim(name, false, TimeSpan.Zero, () => true, out IDisposable? closing));
            var watch = System.Diagnostics.Stopwatch.StartNew();
            System.Threading.Tasks.Task closes = System.Threading.Tasks.Task.Run(() => { System.Threading.Thread.Sleep(400); closing!.Dispose(); });
            Assert.AreEqual(TrayInstance.Outcome.Claimed, TrayInstance.Claim(name, true, TimeSpan.FromSeconds(10), () => true, out IDisposable? taking));
            closes.Wait();
            Assert.IsNotNull(taking, "it holds the session");
            Assert.IsTrue(watch.ElapsedMilliseconds >= 300, $"it waited: {watch.ElapsedMilliseconds} ms");
            taking!.Dispose();
        }

        private static bool WaitFor(Func<bool> condition, TimeSpan timeout)
        {
            var watch = System.Diagnostics.Stopwatch.StartNew();
            while (!condition())
            {
                if (watch.Elapsed > timeout)
                    return false;
                System.Threading.Thread.Sleep(50);
            }
            return true;
        }

        // The language goes on the elevated tray's command line: nothing in it may take the line apart.
        [TestMethod]
        [DataRow("")]
        [DataRow(null)]
        [DataRow("pt PT")]
        [DataRow("en\"")]
        [DataRow("en /then manage")]
        [DataRow("aaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
        public void Then_OnlyALanguageNameGoesAlong(string? language)
        {
            Assert.AreEqual("controller /then manage", ControllerCliArgs.ElevatedCommandLine(ElevatedAction.Manage, language));
        }

        [TestMethod]
        public void HandBack_TheServiceSaysTheTrayItStartsTookOver()
        {
            Assert.AreEqual("controller /handback", EclusaDoctor.HandBackArguments(Guid.Empty));

            var told = Guid.NewGuid();
            var cli = new CmdLineArgs();
            cli.ParseArgs(EclusaDoctor.HandBackArguments(told).Split(' '));
            Assert.AreEqual(StartupCommand.Controller, cli.Command);
            Assert.IsTrue(cli.Controller.HandBack.Value);
            Assert.AreEqual(told, cli.Controller.ToldChangeset);
            Assert.AreEqual(ElevatedAction.None, cli.Controller.ThenAction);
        }

        [TestMethod]
        [DataRow(null)]
        [DataRow("")]
        [DataRow("install")]
        [DataRow("manage ")]
        [DataRow("1")]
        [DataRow("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
        public void Then_AnythingElseBeginsWithNothing(string? value)
        {
            Assert.AreEqual(ElevatedAction.None, ControllerCliArgs.ParseAction(value));
        }

        [TestMethod]
        public void Then_WithoutAValueIsRefused()
        {
            Assert.AreEqual("/then", Assert.ThrowsExactly<MissingCommandlineValueException>(
                () => new CmdLineArgs().ParseArgs(new[] { "controller", "/then" })).OptionName);
        }

        // Only an elevated tray hands over or opens something as the user, and neither needs elevation for changes or the
        // password: a tray without elevation never sends them, and the service stays locked.
        [TestMethod]
        public void HandOverAndOpening_AreForElevatedTraysOnly()
        {
            foreach (MessageType type in new[] { MessageType.START_TRAY_AFTER_EXIT, MessageType.OPEN_FOR_USER })
            {
                Assert.IsTrue(EclusaServer.RequiresAdministrator(type), type.ToString());
                Assert.IsTrue(((int)type > 1023) && ((int)type < 2048), type.ToString());
                foreach (bool requireAdmin in new[] { true, false })
                {
                    // Refused to a caller without elevation by RequiresAdministrator, not by NeedsElevation: they change nothing.
                    Assert.IsFalse(EclusaServer.NeedsElevation(type, FirewallMode.Normal, null, requireAdminForChanges: requireAdmin, callerIsAdmin: false), type.ToString());
                }
            }
            Assert.IsFalse(EclusaServer.RequiresAdministrator(MessageType.RELEASE_KEY));
            // The numbers of the older messages stay as they were.
            Assert.AreEqual(1025, (int)MessageType.RELEASE_KEY);
            Assert.AreEqual(2048, (int)MessageType.MODE_SWITCH);
        }

        [TestMethod]
        public void HandOverAndOpening_CrossThePipe()
        {
            var open = SerializationHelper.Deserialize<PipeMessage>(SerializationHelper.Serialize<PipeMessage>(new PipeMessageOpenForUser("https://example.org/a b")), PipeMessageComError.Instance) as PipeMessageOpenForUser;
            Assert.IsNotNull(open);
            Assert.AreEqual(MessageType.OPEN_FOR_USER, open!.Type);
            Assert.AreEqual("https://example.org/a b", open.Target);
            Assert.IsFalse(open.Select);

            var show = SerializationHelper.Deserialize<PipeMessage>(SerializationHelper.Serialize<PipeMessage>(new PipeMessageOpenForUser(@"C:\x\y.exe", true)), PipeMessageComError.Instance) as PipeMessageOpenForUser;
            Assert.IsNotNull(show);
            Assert.IsTrue(show!.Select);

            var told = Guid.NewGuid();
            var handOver = SerializationHelper.Deserialize<PipeMessage>(SerializationHelper.Serialize<PipeMessage>(new PipeMessageStartTrayAfterExit(told)), PipeMessageComError.Instance) as PipeMessageStartTrayAfterExit;
            Assert.IsNotNull(handOver);
            Assert.AreEqual(MessageType.START_TRAY_AFTER_EXIT, handOver!.Type);
            Assert.AreEqual(told, handOver.Told);
        }

        // The service starts the session user's tray only if theirs runs without elevation, or if the elevated tray is
        // another account's (an administrator's credentials typed for a standard user, the built-in Administrator included).
        [TestMethod]
        public void HandBack_OnlyWhenThereIsATrayWithoutElevationToGiveWayTo()
        {
            const string ana = "S-1-5-21-1-2-3-1001", admin = "S-1-5-21-1-2-3-500";
            Assert.IsTrue(EclusaDoctor.HasTrayToGiveWayTo(sessionUserElevated: false, ana, ana), "an administrator elevated with the prompt");
            Assert.IsTrue(EclusaDoctor.HasTrayToGiveWayTo(sessionUserElevated: false, ana, admin), "another account's credentials");
            Assert.IsTrue(EclusaDoctor.HasTrayToGiveWayTo(sessionUserElevated: false, ana, null), "unknown: the user's own tray is safe to start");
            Assert.IsTrue(EclusaDoctor.HasTrayToGiveWayTo(sessionUserElevated: true, admin, ana));
            Assert.IsFalse(EclusaDoctor.HasTrayToGiveWayTo(sessionUserElevated: true, admin, admin), "UAC off: every program of the user runs elevated");
            Assert.IsFalse(EclusaDoctor.HasTrayToGiveWayTo(sessionUserElevated: true, admin, admin.ToLowerInvariant()));
        }

        [TestMethod]
        public void HandBack_IdleOnlyWithNothingOfItsOwn()
        {
            bool Idle(bool shown = true, bool known = true, bool menu = false, int forms = 0, bool pick = false, bool key = false, bool prompt = false, bool balloon = false, bool window = false,
                bool clickable = false, bool notification = false)
                => EclusaController.IsIdleForHandBack(shown, known, menu, forms, pick, key, prompt, balloon, () => window, clickable, () => notification);

            Assert.IsTrue(Idle());
            Assert.IsFalse(Idle(shown: false));
            Assert.IsFalse(Idle(known: false));
            Assert.IsFalse(Idle(menu: true));
            Assert.IsFalse(Idle(forms: 1));
            Assert.IsFalse(Idle(pick: true));
            Assert.IsFalse(Idle(key: true));
            Assert.IsFalse(Idle(prompt: true));
            Assert.IsFalse(Idle(balloon: true));
            Assert.IsFalse(Idle(window: true));
            Assert.IsFalse(Idle(clickable: true, notification: true), "a balloon of its own, which a click acts on, may still be on screen");
            Assert.IsTrue(Idle(clickable: true), "it has gone");
            Assert.IsTrue(Idle(notification: true), "none of its own that a click acts on can be there");

            bool asked = false;
            Assert.IsFalse(EclusaController.IsIdleForHandBack(true, true, true, 0, false, false, false, false, () => asked = true, true, () => asked = true));
            Assert.IsFalse(asked, "The window and notification checks are made only when nothing else keeps the tray.");
            Assert.IsTrue(EclusaController.IsIdleForHandBack(true, true, false, 0, false, false, false, false, () => false, false, () => asked = true));
            Assert.IsFalse(asked, "Nor is the notification check made when no balloon of its own that a click acts on can be there.");
        }

        [TestMethod]
        public void TakeOver_OnlyATrayStartedWithThenIsOne()
        {
            Guid told = Guid.NewGuid();
            Assert.IsTrue(CmdLineArgs.TakesOverTray(ControllerCliArgs.ElevatedCommandLine(ElevatedAction.Manage, "pt-PT", told).Split(' ')), "an elevated tray started for a change");
            Assert.IsTrue(CmdLineArgs.TakesOverTray(ControllerCliArgs.ElevatedCommandLine(ElevatedAction.None).Split(' ')));
            Assert.IsTrue(CmdLineArgs.TakesOverTray(new[] { "/THEN", "manage" }), "options only start a tray too");
            Assert.IsFalse(CmdLineArgs.TakesOverTray(Array.Empty<string>()), "the Start menu's");
            Assert.IsFalse(CmdLineArgs.TakesOverTray(new[] { "controller" }));
            Assert.IsFalse(CmdLineArgs.TakesOverTray(new[] { "controller", "/startup" }), "the logon's");
            Assert.IsFalse(CmdLineArgs.TakesOverTray(new[] { "controller", "/handback", "/told", told.ToString("D") }), "the one the service starts after a hand-back");
            Assert.IsFalse(CmdLineArgs.TakesOverTray(new[] { "update", "/then", "manage" }), "not a tray");
            Assert.IsFalse(CmdLineArgs.TakesOverTray(new[] { "controller", "/then" }), "a tray does not start with that");
            Assert.IsFalse(CmdLineArgs.TakesOverTray(new[] { "controller", "/then", "manage", "extra" }), "nor with that");
            Assert.IsFalse(CmdLineArgs.TakesOverTray(new[] { "controller", "/then", "manage", "/bogus" }));
            Assert.IsFalse(CmdLineArgs.TakesOverTray(new[] { "nonsense" }));
        }

        private static OpenForUserTarget.Command? Command(string? target, bool select = false, string[]? files = null)
        {
            files ??= new[] { Install + @"\License.rtf", Install + @"\doc\faq.html", @"C:\Users\ana\Downloads\notes.txt", @"C:\Windows\notepad.exe", @"C:\a,b\tool.exe", @"C:\Program Files\EclusaX\License.rtf" };
            return OpenForUserTarget.ToCommand(target, select, Install, path => files.Contains(path, StringComparer.OrdinalIgnoreCase));
        }

        private static string? Arguments(string? target, bool select = false)
        {
            OpenForUserTarget.Command? c = Command(target, select);
            return c?.Arguments;
        }

        [TestMethod]
        public void OpenForUser_WebPagesOverHttps_ThroughEclusaAsTheUser()
        {
            OpenForUserTarget.Command? c = Command("https://github.com/njardim/Eclusa-Firewall-Windows");
            Assert.IsTrue(c.HasValue && c.Value.ByEclusa);
            Assert.AreEqual("open-web-page /url \"https://github.com/njardim/Eclusa-Firewall-Windows\"", c!.Value.Arguments);
            Assert.AreEqual("open-web-page /url \"https://www.google.com/search?q=a%20%22b%22\"", Arguments("https://www.google.com/search?q=a \"b\""));
            Assert.AreEqual("open-web-page /url \"https://www.virustotal.com/latest-scan/ABC\"", Arguments("HTTPS://www.virustotal.com/latest-scan/ABC"));
            Assert.AreEqual("open-web-page /url \"" + AppPaths.ProjectUrl + "\"", Arguments(AppPaths.ProjectUrl), "the project's own page");

            // What the service puts on the command line is what Eclusa.exe then reads.
            var cli = new CmdLineArgs();
            cli.ParseArgs(new[] { OpenForUserTarget.OpenWebPageCommandName, "/url", "https://example.org/x?q=1" });
            Assert.AreEqual(StartupCommand.OpenWebPage, cli.Command);
            Assert.AreEqual("https://example.org/x?q=1", OpenForUserTarget.WebPage(cli.OpenWebPage.Url.Value));
            Assert.AreEqual("/url", Assert.ThrowsExactly<MissingCommandlineOptionException>(() => new CmdLineArgs().ParseArgs(new[] { OpenForUserTarget.OpenWebPageCommandName })).OptionName);
        }

        [TestMethod]
        [DataRow("http://example.org/")]
        [DataRow("file:///C:/Windows/notepad.exe")]
        [DataRow("ms-settings:privacy")]
        [DataRow("javascript:alert(1)")]
        [DataRow("https://")]
        [DataRow("https:///path")]
        [DataRow("https://example.org/\nC:\\Windows")]
        [DataRow("search-ms:query=x")]
        public void OpenForUser_NoOtherKindOfLink(string target)
        {
            Assert.IsNull(Arguments(target));
            Assert.IsNull(OpenForUserTarget.WebPage(target));
        }

        [TestMethod]
        public void OpenForUser_EclusasOwnDocumentsThroughExplorer()
        {
            OpenForUserTarget.Command? c = Command(Install + @"\License.rtf");
            Assert.IsTrue(c.HasValue && !c.Value.ByEclusa);
            Assert.AreEqual("\"" + Install + "\\License.rtf\"", c!.Value.Arguments);
            Assert.AreEqual("\"" + Install + "\\doc\\faq.html\"", Arguments(Install + @"\doc\faq.html"));
        }

        // A file of anyone's is only shown, selected in its folder: never opened as a double click would, so nothing put in
        // its place runs. No folder is opened as such.
        [TestMethod]
        public void OpenForUser_OtherFilesAreOnlyShownInTheirFolder()
        {
            Assert.AreEqual("/select,\"C:\\Windows\\notepad.exe\"", Arguments(@"C:\Windows\notepad.exe", select: true));
            Assert.AreEqual("/select,\"C:\\a,b\\tool.exe\"", Arguments(@"C:\a,b\tool.exe", select: true));
            Assert.AreEqual("/select,\"" + Install + "\\License.rtf\"", Arguments(Install + @"\License.rtf", select: true));
            Assert.IsNull(Arguments(@"C:\Windows\notepad.exe"));
            Assert.IsNull(Arguments(@"C:\Users\ana\Downloads\notes.txt"));
            Assert.IsNull(Arguments(@"C:\Program Files\EclusaX\License.rtf"), "a folder next to Eclusa's is not Eclusa's");
            Assert.IsNull(Arguments("https://example.org/", select: true), "a web page is not a file");
            Assert.IsNull(Arguments(@"C:\Windows", select: true), "a folder is not shown, nor opened");
        }

        [TestMethod]
        [DataRow(@"C:\Program Files\Eclusa\..\Eclusa2\License.rtf")]
        [DataRow(@"C:\Program Files\Eclusa\doc\..\doc\faq.html")]
        [DataRow(@"C:\Program Files\Eclusa\.\License.rtf")]
        [DataRow(@"C:\Program Files\Eclusa\\License.rtf")]
        [DataRow(@"C:\Program Files\Eclusa.\License.rtf")]
        [DataRow(@"C:\Program Files\Eclusa \License.rtf")]
        [DataRow(@"C:\Program Files\Eclusa\doc/../License.rtf")]
        [DataRow(@"C:\Program Files\Eclusa/License.rtf")]
        [DataRow(@"C:\Program Files\Eclusa\doc/../../../Windows/notepad.exe")]
        [DataRow(@"C:\Program Files\Eclusa\License.rtf\")]
        [DataRow(@"C:\Program Files\Eclusa\missing.rtf")]
        [DataRow(@"C:\Program Files\Eclusa")]
        [DataRow(@"Downloads")]
        [DataRow(@"\Users\ana\Downloads")]
        [DataRow(@"C:Users\ana\Downloads")]
        [DataRow(@"\\server\share\x.rtf")]
        [DataRow(@"\\?\C:\Program Files\Eclusa\License.rtf")]
        [DataRow(@"\\.\pipe\x")]
        [DataRow("C:\\Program Files\\Eclusa\\License.rtf\" /e,\"C:\\")]
        [DataRow(@"C:\Program Files\Eclusa\License.rtf:stream")]
        [DataRow(@"C:\Program Files\Eclusa\Lic*")]
        [DataRow(@"C:\")]
        [DataRow(@"C:")]
        [DataRow("")]
        [DataRow("   ")]
        [DataRow(null)]
        public void OpenForUser_NothingElse(string? target)
        {
            Assert.IsNull(Arguments(target));
            Assert.IsNull(Arguments(target, select: true));
        }

        [TestMethod]
        public void OpenForUser_NothingTooLong()
        {
            Assert.IsNull(Arguments("https://example.org/" + new string('a', 5000)));
        }

        [TestMethod]
        public void IdleClock_DueOnlyAfterTheWholeDelayIdle()
        {
            var clock = new IdleClock(TimeSpan.FromSeconds(60));
            Assert.IsFalse(clock.IsDue(true, TimeSpan.FromSeconds(0)));
            Assert.IsFalse(clock.IsDue(true, TimeSpan.FromSeconds(59)));
            Assert.IsFalse(clock.IsDue(false, TimeSpan.FromSeconds(60)));       // busy once: it starts again
            Assert.IsFalse(clock.IsDue(true, TimeSpan.FromSeconds(65)));
            Assert.IsFalse(clock.IsDue(true, TimeSpan.FromSeconds(124)));
            Assert.IsTrue(clock.IsDue(true, TimeSpan.FromSeconds(125)));
            clock.Reset();
            Assert.IsFalse(clock.IsDue(true, TimeSpan.FromSeconds(126)));
            Assert.IsTrue(clock.IsDue(true, TimeSpan.FromSeconds(186)));
        }
    }
}

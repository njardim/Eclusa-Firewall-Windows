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
            Assert.IsTrue(source.Contains("WTSQueryUserToken"));
            foreach (string elevated in new[] { "TokenLinkedToken", "GetTokenInformation", "DuplicateTokenEx" })
                Assert.IsFalse(source.Contains(elevated), elevated);
        }

        [TestMethod]
        public void Then_SaysWhatTheElevatedTrayBeginsWith()
        {
            foreach (ElevatedAction action in (ElevatedAction[])Enum.GetValues(typeof(ElevatedAction)))
            {
                var cli = new CmdLineArgs();
                cli.ParseArgs(ControllerCliArgs.ElevatedCommandLine(action).Split(' '));
                Assert.AreEqual(StartupCommand.Controller, cli.Command, action.ToString());
                Assert.AreEqual(action, cli.Controller.ThenAction, action.ToString());
            }

            var upper = new CmdLineArgs();
            upper.ParseArgs(new[] { "/controller", "/STARTUP", "/Then", "MANAGE" });
            Assert.AreEqual(ElevatedAction.Manage, upper.Controller.ThenAction);
            Assert.IsTrue(upper.Controller.Startup.Value);

            Assert.AreEqual("controller", ControllerCliArgs.ElevatedCommandLine(ElevatedAction.None));
            Assert.AreEqual("controller /then window", ControllerCliArgs.ElevatedCommandLine(ElevatedAction.Window));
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
                Assert.IsFalse(EclusaServer.NeedsElevation(type, FirewallMode.Normal, null, requireAdminForChanges: true, callerIsAdmin: true), type.ToString());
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

            PipeMessage handOver = SerializationHelper.Deserialize<PipeMessage>(SerializationHelper.Serialize<PipeMessage>(PipeMessageSimple.CreateRequest(MessageType.START_TRAY_AFTER_EXIT)), PipeMessageComError.Instance);
            Assert.AreEqual(MessageType.START_TRAY_AFTER_EXIT, handOver.Type);
        }

        private static string? Arguments(string? target, string[]? folders = null, string[]? files = null)
        {
            folders ??= new[] { @"C:\Users\ana\Downloads", @"C:\Program Files\Some App", @"C:\", @"C:\a,b" };
            files ??= new[] { Install + @"\License.rtf", Install + @"\doc\faq.html", @"C:\Users\ana\Downloads\notes.txt", @"C:\Windows\notepad.exe" };
            return OpenForUserTarget.ToExplorerArguments(target, Install,
                path => folders.Contains(path, StringComparer.OrdinalIgnoreCase),
                path => files.Contains(path, StringComparer.OrdinalIgnoreCase));
        }

        [TestMethod]
        public void OpenForUser_WebPagesOverHttps()
        {
            Assert.AreEqual("\"https://github.com/njardim/Eclusa-Firewall-Windows\"", Arguments("https://github.com/njardim/Eclusa-Firewall-Windows"));
            Assert.AreEqual("\"https://www.google.com/search?q=a%20%22b%22\"", Arguments("https://www.google.com/search?q=a \"b\""));
            Assert.AreEqual("\"https://www.virustotal.com/latest-scan/ABC\"", Arguments("HTTPS://www.virustotal.com/latest-scan/ABC"));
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
        }

        [TestMethod]
        public void OpenForUser_FoldersAndEclusasOwnDocuments()
        {
            Assert.AreEqual("\"C:\\Users\\ana\\Downloads\"", Arguments(@"C:\Users\ana\Downloads"));
            Assert.AreEqual("\"c:\\users\\ana\\downloads\"", Arguments(@"c:\users\ana\downloads\"));
            Assert.AreEqual("\"C:\\Program Files\\Some App\"", Arguments(@"C:\Program Files\Some App"));
            Assert.AreEqual("\"C:\\a,b\"", Arguments(@"C:\a,b"));
            Assert.AreEqual(@"C:\", Arguments(@"C:\"));
            Assert.AreEqual("\"" + Install + "\\License.rtf\"", Arguments(Install + @"\License.rtf"));
            Assert.AreEqual("\"" + Install + "\\doc\\faq.html\"", Arguments(Install + @"\doc\faq.html"));
        }

        [TestMethod]
        [DataRow(@"C:\Users\ana\Downloads\notes.txt")]    // a document, but not one of Eclusa's
        [DataRow(@"C:\Windows\notepad.exe")]
        [DataRow(@"C:\Program Files\Eclusa\..\Eclusa2\License.rtf")]
        [DataRow(@"C:\Program Files\Eclusa\doc\..\doc\faq.html")]
        [DataRow(@"C:\Program Files\Eclusa\.\License.rtf")]
        [DataRow(@"C:\Program Files\Eclusa\\License.rtf")]
        [DataRow(@"C:\Program Files\Eclusa.\License.rtf")]
        [DataRow(@"C:\Program Files\Eclusa \License.rtf")]
        [DataRow(@"C:\Users\ana\ ..\Downloads")]
        [DataRow(@"C:\Program Files\Eclusa\missing.rtf")]
        [DataRow(@"C:\Users\ana\Nowhere")]
        [DataRow(@"Downloads")]
        [DataRow(@"\Users\ana\Downloads")]
        [DataRow(@"C:Users\ana\Downloads")]
        [DataRow(@"\\server\share")]
        [DataRow(@"\\?\C:\Users\ana\Downloads")]
        [DataRow(@"\\.\pipe\x")]
        [DataRow("C:\\Users\\ana\\Downloads\" /e,\"C:\\")]
        [DataRow(@"C:\Program Files\Eclusa\License.rtf:stream")]
        [DataRow(@"C:\Users\ana\Down*")]
        [DataRow(@"C:\\")]
        [DataRow(@"C:")]
        [DataRow("")]
        [DataRow("   ")]
        [DataRow(null)]
        public void OpenForUser_NothingElse(string? target)
        {
            Assert.IsNull(Arguments(target));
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

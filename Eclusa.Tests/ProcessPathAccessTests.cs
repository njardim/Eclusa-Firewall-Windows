using System;
using System.Diagnostics;
using System.Linq;
using System.Text;
using Eclusa.Windows;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Eclusa.Tests
{
    // N-4: the service tells where a process's program is only for the caller's own session and for services; for another
    // user's session only with the view key given against the password. A refusal looks like a process that is gone.
    [TestClass]
    public class ProcessPathAccessTests
    {
        private const string LOCAL_SERVICE = "S-1-5-19";
        private const string USER_A = "S-1-5-21-1004336348-1177238915-682003330-1001";
        private const string USER_B = "S-1-5-21-1004336348-1177238915-682003330-1002";

        // The caller's session and user, and a process's session, user and service logon.
        private static bool May(uint? callerSession, uint? session, string? user, bool serviceLogon = false, bool key = false, string? callerUser = USER_A)
            => EclusaServer.MayRevealProcessPath(callerSession, callerUser, session, user, serviceLogon, key);

        [TestMethod]
        public void MayRevealProcessPath_OwnSessionAndServices()
        {
            Assert.IsTrue(May(1, 1, USER_A));
            Assert.IsTrue(May(1, 1, null), "Own session: the user does not matter.");
            foreach (string service in new[] { "S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" })
            {
                Assert.IsTrue(May(1, 0, service), service);
                Assert.IsTrue(EclusaServer.IsServiceAccount(service), service);
            }
            Assert.IsTrue(May(0, 0, "S-1-5-18"));
            // A service under an account of its own (a domain or local account, an MSA): the SCM logged it on as a service.
            Assert.IsTrue(May(1, 0, USER_B, serviceLogon: true), "a service is a service whatever its account");
        }

        // A scheduled task, an SSH session or a remote PowerShell session runs another user's programs in session 0.
        [TestMethod]
        public void MayRevealProcessPath_AnotherUsersProgramInSessionZeroNeedsTheKey()
        {
            foreach (string? user in new[] { USER_B, null, "", "S-1-5-32-544", "S-1-5-82-1", "S-1-5-180", "s-1-5-18 " })
            {
                Assert.IsFalse(May(1, 0, user), $"'{user}'");
                Assert.IsFalse(May(0, 0, user), $"'{user}', asked from session 0");
                Assert.IsTrue(May(1, 0, user, key: true), $"'{user}' with the key");
            }
        }

        // The user's own scheduled task, SSH or remote PowerShell session: their own programs.
        [TestMethod]
        public void MayRevealProcessPath_OwnProgramsInSessionZero()
        {
            Assert.IsTrue(May(1, 0, USER_A, callerUser: USER_A));
            Assert.IsTrue(May(1, 0, USER_A, callerUser: USER_A.ToLowerInvariant()), "SIDs are not case-sensitive");
            Assert.IsFalse(May(1, 0, USER_A, callerUser: USER_B));
            Assert.IsFalse(May(1, 0, USER_A, callerUser: null), "the caller's user could not be read");
            Assert.IsFalse(May(1, 0, null, callerUser: null), "nor the process's");
        }

        [TestMethod]
        public void MayRevealProcessPath_AnotherSessionOnlyWithTheViewKey()
        {
            Assert.IsFalse(May(1, 2, USER_B));
            Assert.IsFalse(May(2, 1, USER_A));
            Assert.IsFalse(May(1, 2, USER_A, callerUser: USER_A), "another session of the same user is still another session");
            Assert.IsFalse(May(1, 2, "S-1-5-18"), "SYSTEM in another user's session is that session's.");
            Assert.IsFalse(May(1, 2, USER_B, serviceLogon: true));
            Assert.IsTrue(May(1, 2, USER_B, key: true));
        }

        [TestMethod]
        public void MayRevealProcessPath_UnknownSessionRevealsNothing()
        {
            Assert.IsFalse(May(null, 1, USER_A, key: true));
            Assert.IsFalse(May(1, null, USER_A, key: true));
            Assert.IsFalse(May(null, 0, "S-1-5-18"));
            Assert.IsFalse(May(null, null, null, key: true));
        }

        private static (string, uint?, string?, bool) LookUp(uint pid) => pid switch
        {
            7 => (@"C:\Users\a\mine.exe", 1u, USER_A, false),
            8 => (@"C:\Users\b\theirs.exe", 2u, USER_B, false),
            9 => (@"C:\Windows\System32\svchost.exe", 0u, LOCAL_SERVICE, true),
            10 => (@"C:\Somewhere\unknown.exe", null, null, false),
            11 => (@"C:\Users\b\task.exe", 0u, USER_B, false),
            12 => (@"C:\Users\a\task.exe", 0u, USER_A, false),
            13 => (@"C:\Program Files\SQL\sqlservr.exe", 0u, USER_B, true),
            _ => (string.Empty, null, null, false),
        };

        private static string? CallerA() => USER_A;

        private static PipeMessage Answer(uint pid, string? key, uint? callerSession, Func<string?, bool> isViewKey, Func<string?>? callerUser = null)
            => EclusaServer.AnswerGetProcessPath(PipeMessageGetProcessPath.CreateRequest(pid, key), callerSession, callerUser ?? CallerA, isViewKey, LookUp);

        [TestMethod]
        public void AnswerGetProcessPath_RefusesAPidInAnotherSession()
        {
            string? askedWith = "not asked";
            PipeMessage refused = Answer(8, null, 1, key => { askedWith = key; return key == "k"; });
            Assert.AreSame(PipeMessageError.Instance, refused, "The same answer as for a process that is gone.");
            Assert.IsNull(askedWith, "Without a key there is no key to accept.");

            var told = Answer(8, "k", 1, key => key == "k") as PipeMessageGetProcessPath;
            Assert.IsNotNull(told, "With the view key, Connections names other users' programs.");
            Assert.AreEqual(MessageType.GET_PROCESS_PATH, told!.Type);
            Assert.AreEqual(@"C:\Users\b\theirs.exe", told.Path);
            Assert.IsNull(told.Authorization, "The key never comes back in the answer.");

            Assert.AreSame(PipeMessageError.Instance, Answer(8, "stale", 1, key => key == "k"));
        }

        [TestMethod]
        public void AnswerGetProcessPath_OwnSessionAndServicesNeedNoKey()
        {
            int keyChecks = 0, userReads = 0;
            Func<string?, bool> isViewKey = _ => { keyChecks++; return false; };
            Func<string?> callerUser = () => { userReads++; return USER_A; };
            Assert.AreEqual(@"C:\Users\a\mine.exe", ((PipeMessageGetProcessPath)Answer(7, null, 1, isViewKey, callerUser)).Path);
            Assert.AreEqual(@"C:\Windows\System32\svchost.exe", ((PipeMessageGetProcessPath)Answer(9, null, 1, isViewKey, callerUser)).Path);
            Assert.AreEqual(@"C:\Program Files\SQL\sqlservr.exe", ((PipeMessageGetProcessPath)Answer(13, null, 1, isViewKey, callerUser)).Path, "a service under an account of its own");
            Assert.AreEqual(0, keyChecks, "The key is looked at only when it is needed.");
            Assert.AreEqual(0, userReads, "So is the caller's user.");
        }

        [TestMethod]
        public void AnswerGetProcessPath_GoneAndRefusedLookTheSame()
        {
            PipeMessage gone = Answer(12345, null, 1, _ => true);
            PipeMessage refused = Answer(8, null, 1, _ => false);
            Assert.AreSame(PipeMessageError.Instance, gone);
            Assert.AreSame(gone, refused);
            Assert.AreEqual(Encoding.UTF8.GetString(SerializationHelper.Serialize<PipeMessage>(gone)), Encoding.UTF8.GetString(SerializationHelper.Serialize<PipeMessage>(refused)));
        }

        [TestMethod]
        public void AnswerGetProcessPath_SessionZeroTasksByUser()
        {
            Assert.AreSame(PipeMessageError.Instance, Answer(11, null, 1, key => key == "k"), "another user's task");
            Assert.AreEqual(@"C:\Users\b\task.exe", ((PipeMessageGetProcessPath)Answer(11, "k", 1, key => key == "k")).Path);
            Assert.AreEqual(@"C:\Users\a\task.exe", ((PipeMessageGetProcessPath)Answer(12, null, 1, _ => false)).Path, "the caller's own task");
            Assert.AreSame(PipeMessageError.Instance, Answer(12, null, 1, _ => false, () => null), "the caller's user could not be read");
        }

        [TestMethod]
        public void AnswerGetProcessPath_UnknownSessionIsRefusedEvenWithKey()
        {
            Assert.AreSame(PipeMessageError.Instance, Answer(10, "k", 1, _ => true), "The process's session could not be read.");
            Assert.AreSame(PipeMessageError.Instance, Answer(7, "k", null, _ => true), "The caller's session is not known.");
        }

        [TestMethod]
        public void GetProcessPathMessage_KeyGoesOutAndNeverComesBack()
        {
            var request = PipeMessageGetProcessPath.CreateRequest(42, "view-key");
            var sent = (PipeMessageGetProcessPath)SerializationHelper.Deserialize<PipeMessage>(SerializationHelper.Serialize<PipeMessage>(request), PipeMessageComError.Instance);
            Assert.AreEqual(42u, sent.Pid);
            Assert.AreEqual("view-key", sent.Authorization);

            string answer = Encoding.UTF8.GetString(SerializationHelper.Serialize<PipeMessage>(sent.CreateResponse(@"C:\x.exe")));
            Assert.IsFalse(answer.Contains("Authorization"), answer);
            Assert.IsFalse(answer.Contains("view-key"), answer);

            // A tray of the previous version sends no key: it gets the paths it may have without one.
            string old = Encoding.UTF8.GetString(SerializationHelper.Serialize<PipeMessage>(PipeMessageGetProcessPath.CreateRequest(42)));
            Assert.IsFalse(old.Contains("Authorization"), old);
            var parsed = (PipeMessageGetProcessPath)SerializationHelper.Deserialize<PipeMessage>(Encoding.UTF8.GetBytes(old), PipeMessageComError.Instance);
            Assert.IsNull(parsed.Authorization);
        }

        [TestMethod]
        public void GetProcessPathAndSession_OfThisProcess()
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                Assert.Inconclusive("Windows only.");
            using Process me = Process.GetCurrentProcess();
            string path = ProcessManager.GetProcessPathAndSession((uint)me.Id, out uint? session);
            Assert.AreEqual(me.MainModule!.FileName, path, ignoreCase: true);
            Assert.AreEqual((uint)me.SessionId, session, "The session read through the limited handle.");
        }

        [TestMethod]
        public void GetProcessPathAndSession_OfAMissingProcess()
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                Assert.Inconclusive("Windows only.");
            Assert.AreEqual(string.Empty, ProcessManager.GetProcessPathAndSession(0xFFFFFFFC, out uint? session));
            Assert.IsNull(session);
        }

        [TestMethod]
        public void GetPathAndSessionOfProcess_SystemIsSessionZero()
        {
            Assert.AreEqual(("System", (uint?)0u), Utils.GetPathAndSessionOfProcess(0));
            Assert.AreEqual(("System", (uint?)0u), Utils.GetPathAndSessionOfProcess(4));
            Assert.AreEqual(("System", (uint?)0u, (string?)"S-1-5-18", false), Utils.GetPathSessionAndUserOfProcess(4));
        }

        [TestMethod]
        public void GetProcessPathAndSession_UserOfThisProcess()
        {
            if (Environment.OSVersion.Platform != PlatformID.Win32NT)
                Assert.Inconclusive("Windows only.");
            using Process me = Process.GetCurrentProcess();
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            string path = ProcessManager.GetProcessPathAndSession((uint)me.Id, out uint? session, out string? user, out bool serviceLogon);
            Assert.AreEqual(me.MainModule!.FileName, path, ignoreCase: true);
            Assert.AreEqual((uint)me.SessionId, session);
            Assert.AreEqual(identity.User!.Value, user, "The token's user, read through the same handle.");
            bool inServiceGroup = identity.Groups!.Any(g => g.Value == "S-1-5-6");
            Assert.AreEqual(inServiceGroup, serviceLogon, "The SERVICE group, as WindowsIdentity reads it.");
            Assert.AreEqual(string.Empty, ProcessManager.GetProcessPathAndSession(0xFFFFFFFC, out _, out string? none, out bool noService));
            Assert.IsNull(none);
            Assert.IsFalse(noService);
        }
    }
}

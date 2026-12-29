using System;
using System.Diagnostics;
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
        [TestMethod]
        public void MayRevealProcessPath_OwnSessionAndSessionZero()
        {
            Assert.IsTrue(EclusaServer.MayRevealProcessPath(1, 1, false));
            Assert.IsTrue(EclusaServer.MayRevealProcessPath(1, 0, false), "Services, in session 0.");
            Assert.IsTrue(EclusaServer.MayRevealProcessPath(0, 0, false));
        }

        [TestMethod]
        public void MayRevealProcessPath_AnotherSessionOnlyWithTheViewKey()
        {
            Assert.IsFalse(EclusaServer.MayRevealProcessPath(1, 2, false));
            Assert.IsFalse(EclusaServer.MayRevealProcessPath(2, 1, false));
            Assert.IsTrue(EclusaServer.MayRevealProcessPath(1, 2, true));
        }

        [TestMethod]
        public void MayRevealProcessPath_UnknownSessionRevealsNothing()
        {
            Assert.IsFalse(EclusaServer.MayRevealProcessPath(null, 1, true));
            Assert.IsFalse(EclusaServer.MayRevealProcessPath(1, null, true));
            Assert.IsFalse(EclusaServer.MayRevealProcessPath(null, 0, false));
            Assert.IsFalse(EclusaServer.MayRevealProcessPath(null, null, true));
        }

        private static (string, uint?) LookUp(uint pid) => pid switch
        {
            7 => (@"C:\Users\a\mine.exe", 1u),
            8 => (@"C:\Users\b\theirs.exe", 2u),
            9 => (@"C:\Windows\System32\svchost.exe", 0u),
            10 => (@"C:\Somewhere\unknown.exe", null),
            _ => (string.Empty, null),
        };

        [TestMethod]
        public void AnswerGetProcessPath_RefusesAPidInAnotherSession()
        {
            string? askedWith = "not asked";
            PipeMessage refused = EclusaServer.AnswerGetProcessPath(PipeMessageGetProcessPath.CreateRequest(8), 1, key => { askedWith = key; return key == "k"; }, LookUp);
            Assert.AreSame(PipeMessageError.Instance, refused, "The same answer as for a process that is gone.");
            Assert.IsNull(askedWith, "Without a key there is no key to accept.");

            var told = EclusaServer.AnswerGetProcessPath(PipeMessageGetProcessPath.CreateRequest(8, "k"), 1, key => key == "k", LookUp) as PipeMessageGetProcessPath;
            Assert.IsNotNull(told, "With the view key, Connections names other users' programs.");
            Assert.AreEqual(MessageType.GET_PROCESS_PATH, told!.Type);
            Assert.AreEqual(@"C:\Users\b\theirs.exe", told.Path);
            Assert.IsNull(told.Authorization, "The key never comes back in the answer.");

            Assert.AreSame(PipeMessageError.Instance, EclusaServer.AnswerGetProcessPath(PipeMessageGetProcessPath.CreateRequest(8, "stale"), 1, key => key == "k", LookUp));
        }

        [TestMethod]
        public void AnswerGetProcessPath_OwnSessionAndServicesNeedNoKey()
        {
            int keyChecks = 0;
            Func<string?, bool> isViewKey = _ => { keyChecks++; return false; };
            Assert.AreEqual(@"C:\Users\a\mine.exe", ((PipeMessageGetProcessPath)EclusaServer.AnswerGetProcessPath(PipeMessageGetProcessPath.CreateRequest(7), 1, isViewKey, LookUp)).Path);
            Assert.AreEqual(@"C:\Windows\System32\svchost.exe", ((PipeMessageGetProcessPath)EclusaServer.AnswerGetProcessPath(PipeMessageGetProcessPath.CreateRequest(9), 1, isViewKey, LookUp)).Path);
            Assert.AreEqual(0, keyChecks, "The key is looked at only for another session.");
        }

        [TestMethod]
        public void AnswerGetProcessPath_GoneAndRefusedLookTheSame()
        {
            PipeMessage gone = EclusaServer.AnswerGetProcessPath(PipeMessageGetProcessPath.CreateRequest(12345), 1, _ => true, LookUp);
            PipeMessage refused = EclusaServer.AnswerGetProcessPath(PipeMessageGetProcessPath.CreateRequest(8), 1, _ => false, LookUp);
            Assert.AreSame(PipeMessageError.Instance, gone);
            Assert.AreSame(gone, refused);
            Assert.AreEqual(Encoding.UTF8.GetString(SerializationHelper.Serialize<PipeMessage>(gone)), Encoding.UTF8.GetString(SerializationHelper.Serialize<PipeMessage>(refused)));
        }

        [TestMethod]
        public void AnswerGetProcessPath_UnknownSessionIsRefusedEvenWithKey()
        {
            Assert.AreSame(PipeMessageError.Instance, EclusaServer.AnswerGetProcessPath(PipeMessageGetProcessPath.CreateRequest(10, "k"), 1, _ => true, LookUp), "The process's session could not be read.");
            Assert.AreSame(PipeMessageError.Instance, EclusaServer.AnswerGetProcessPath(PipeMessageGetProcessPath.CreateRequest(7, "k"), null, _ => true, LookUp), "The caller's session is not known.");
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
        }
    }
}

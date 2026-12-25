using System;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Microsoft.Win32.SafeHandles;

namespace Eclusa.Tests
{
    /// <summary>
    /// The name of the service's pipe is one that only an administrator or the system can create. Otherwise any program
    /// could create it while the service is not running and be given the password, or keep the service from starting.
    /// </summary>
    [TestClass]
    public class ServicePipeTests
    {
        private const uint SAFER_SCOPEID_USER = 2;
        private const uint SAFER_LEVELID_NORMALUSER = 0x20000;
        private const uint SAFER_LEVEL_OPEN = 1;

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SaferCreateLevel(uint scopeId, uint levelId, uint openFlags, out IntPtr level, IntPtr reserved);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SaferComputeTokenFromLevel(IntPtr level, IntPtr inToken, out SafeAccessTokenHandle outToken, uint flags, IntPtr reserved);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SaferCloseLevel(IntPtr level);

        // Runs the action as the same user without administrator rights.
        private static void RunAsStandardUser(Action action)
        {
            Assert.IsTrue(SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_NORMALUSER, SAFER_LEVEL_OPEN, out IntPtr level, IntPtr.Zero));
            try
            {
                Assert.IsTrue(SaferComputeTokenFromLevel(level, IntPtr.Zero, out SafeAccessTokenHandle token, 0, IntPtr.Zero));
                using (token)
                    WindowsIdentity.RunImpersonated(token, action);
            }
            finally { SaferCloseLevel(level); }
        }

        private static string UniqueName(string prefix) => prefix + "-" + Guid.NewGuid().ToString("N");

        private static void RequireAdministrator()
        {
            if ((Environment.OSVersion.Platform != PlatformID.Win32NT) || !Utils.RunningAsAdmin())
                Assert.Inconclusive("Needs an administrator on Windows, who can create the service's pipe.");
        }

        [TestMethod]
        public void ServicePipe_AStandardUserCannotCreateItButCanConnect()
        {
            RequireAdministrator();

            RunAsStandardUser(() =>
            {
                Assert.IsFalse(Utils.RunningAsAdmin());
                using (new NamedPipeServerStream(UniqueName("EclusaController"), PipeDirection.InOut)) { }     // any other name
                Assert.ThrowsExactly<UnauthorizedAccessException>(() => new NamedPipeServerStream(UniqueName(Controller.ServicePipeName), PipeDirection.InOut));
            });

            var security = new PipeSecurity();
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
            string name = UniqueName(Controller.ServicePipeName);
            using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Message, PipeOptions.None, 0, 0, security);
            RunAsStandardUser(() =>
            {
                using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut);
                client.Connect(5000);
                Assert.IsTrue(client.IsConnected);
            });
        }

        [TestMethod]
        public void ServicePipe_CarriesARequestAndItsAnswer()
        {
            RequireAdministrator();

            string name = UniqueName(Controller.ServicePipeName);
            using var server = new PipeServerEndpoint((request, callerIsAdmin, callerSessionId, callerProcessId) =>
            {
                Assert.IsTrue(callerIsAdmin);
                return ((PipeMessageIsLocked)request).CreateResponse(true);
            }, name);
            Assert.IsTrue(((PipeMessageIsLocked)new PipeClientEndpoint(name).QueueMessage(PipeMessageIsLocked.CreateRequest()).Response).LockedStatus);
        }
    }
}

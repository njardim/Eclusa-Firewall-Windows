using System;
using System.IO.Pipes;
using System.Security.Principal;
using System.Threading;
using Eclusa.Utilities;

namespace Eclusa
{
    /// <param name="callerSessionId">
    /// Terminal-services session of the connected client as reported by the kernel for the pipe
    /// (never taken from the message itself); null if it could not be determined.
    /// </param>
    /// <param name="callerProcessId">
    /// Process id of the connected client as reported by the kernel for the pipe (never taken from the message itself);
    /// null if it could not be determined.
    /// </param>
    internal delegate PipeMessage PipeDataReceived(PipeMessage req, bool callerIsAdmin, uint? callerSessionId, uint? callerProcessId);

    internal class PipeServerEndpoint : Disposable
    {
        private const int MAX_SERVER_INSTANCES = 4;

        private readonly Thread m_PipeWorkerThread;
        private readonly PipeDataReceived m_RcvCallback;
        private readonly string m_PipeName;

        private volatile bool m_Run = true;

        protected override void Dispose(bool disposing)
        {
            if (IsDisposed)
                return;

            m_Run = false;

            // Create a dummy connection so that worker thread gets out of the infinite WaitForConnection()
            try
            {
                using var npcs = new NamedPipeClientStream(".", m_PipeName, PipeDirection.InOut);
                npcs.Connect(500);
            }
            catch
            {
                // Worker may have already exited WaitForConnection().
            }

            if (disposing)
            {
                // Release managed resources
                m_PipeWorkerThread.Join(TimeSpan.FromMilliseconds(1000));
            }

            base.Dispose(disposing);
        }

        internal PipeServerEndpoint(PipeDataReceived recvCallback, string serverPipeName)
        {
            m_RcvCallback = recvCallback;
            m_PipeName = serverPipeName;

            m_PipeWorkerThread = new Thread(new ThreadStart(PipeServerWorker))
            {
                Name = "ServerPipeWorker",
                IsBackground = true
            };
            m_PipeWorkerThread.Start();
        }

        private NamedPipeServerStream CreateServerInstance(PipeSecurity ps)
        {
            return new NamedPipeServerStream(
                m_PipeName,
                PipeDirection.InOut,
                MAX_SERVER_INSTANCES,
                PipeTransmissionMode.Message,
                PipeOptions.WriteThrough,
                2048 * 10,
                2048 * 10,
                ps);
        }

        private void PipeServerWorker()
        {
            // Explicitly grant FullControl (including CreateNewInstance) only to SYSTEM and Administrators,
            // while granting INTERACTIVE logons only ReadWrite (which excludes CreateNewInstance).
            // INTERACTIVE (S-1-5-4) is present in console and Remote Desktop logon tokens, which is where the
            // tray controller runs (its logon task uses TASK_LOGON_INTERACTIVE_TOKEN). It is deliberately NOT
            // AuthenticatedUsers: service accounts, batch/scheduled-task logons and network logons (e.g. SSH)
            // have no business talking to the firewall service.
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var interactiveSid = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);

            PipeSecurity ps = new();
            ps.AddAccessRule(new PipeAccessRule(systemSid, PipeAccessRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(adminsSid, PipeAccessRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
            ps.AddAccessRule(new PipeAccessRule(interactiveSid, PipeAccessRights.ReadWrite, System.Security.AccessControl.AccessControlType.Allow));

            // Keep a spare server instance alive across iterations, so that a client always finds the pipe. Who may create
            // the pipe at all is up to its name (see Controller.ServicePipeName).
            NamedPipeServerStream? nextServer = null;
            bool creationFailureLogged = false;
            try
            {
                while (m_Run)
                {
                    NamedPipeServerStream? pipeServer = null;
                    try
                    {
                        pipeServer = nextServer ?? CreateServerInstance(ps);
                        nextServer = null;

                        if (!pipeServer.IsConnected)
                        {
                            pipeServer.WaitForConnection();
                        }

                        // Pre-create the next instance BEFORE processing or closing the current connection
                        // so at least one SYSTEM-owned pipe instance always remains bound.
                        if (m_Run)
                        {
                            nextServer = CreateServerInstance(ps);
                        }
                        else
                        {
                            break;
                        }

                        pipeServer.ReadMode = PipeTransmissionMode.Message;

                        if (!AuthAsServer(pipeServer))
                            throw new InvalidOperationException("Client authentication failed.");

                        var req = SerializationHelper.DeserializeFromPipe<PipeMessage>(pipeServer, 3000, PipeMessageComError.Instance);
                        bool callerIsAdmin = IsPipeClientAdmin(pipeServer);
                        uint? callerSessionId = GetPipeClientSessionId(pipeServer);
                        uint? callerProcessId = GetPipeClientProcessId(pipeServer);
                        var resp = m_RcvCallback(req, callerIsAdmin, callerSessionId, callerProcessId);
                        SerializationHelper.SerializeToPipe(pipeServer, resp);
                    }
                    catch (Exception e)
                    {
                        // Without its pipe the service keeps filtering, but nobody can talk to it: it tries until it can.
                        bool creationFailed = pipeServer is null;
                        if (creationFailed && !creationFailureLogged)
                        {
                            creationFailureLogged = true;
                            Utils.LogException(e, Utils.LOG_ID_SERVICE);
                        }
                        Thread.Sleep(creationFailed ? 1000 : 50);
                    }
                    finally
                    {
                        if (m_Run && (nextServer is null))
                        {
                            try { nextServer = CreateServerInstance(ps); } catch { }
                        }
                        pipeServer?.Dispose();
                    }
                }
            }
            finally
            {
                nextServer?.Dispose();
            }
        }

        private static bool IsPipeClientAdmin(NamedPipeServerStream pipeServer)
        {
            bool isAdmin = false;
            bool checkedViaImpersonation = false;
            try
            {
                pipeServer.RunAsClient(() =>
                {
                    using var wi = WindowsIdentity.GetCurrent();
                    if (!wi.IsAnonymous)
                    {
                        var wp = new WindowsPrincipal(wi);
                        isAdmin = wi.IsSystem || wp.IsInRole(WindowsBuiltInRole.Administrator);
                        checkedViaImpersonation = true;
                    }
                });
            }
            catch
            {
                checkedViaImpersonation = false;
            }

            if (!checkedViaImpersonation)
            {
                try
                {
                    if (Utils.SafeNativeMethods.GetNamedPipeClientProcessId(pipeServer.SafePipeHandle, out uint clientPid))
                        isAdmin = Eclusa.Windows.ProcessManager.IsProcessElevatedAdmin(clientPid);
                }
                catch
                {
                    isAdmin = false;
                }
            }

            return isAdmin;
        }

        private static uint? GetPipeClientProcessId(NamedPipeServerStream pipeServer)
        {
            try
            {
                if (Utils.SafeNativeMethods.GetNamedPipeClientProcessId(pipeServer.SafePipeHandle, out uint clientPid))
                    return clientPid;
            }
            catch
            {
                // Fall through: an unknown process holds no AutoLearn key.
            }
            return null;
        }

        private static uint? GetPipeClientSessionId(NamedPipeServerStream pipeServer)
        {
            try
            {
                if (Utils.SafeNativeMethods.GetNamedPipeClientSessionId(pipeServer.SafePipeHandle, out uint sessionId))
                    return sessionId;
            }
            catch
            {
                // Fall through: callers treat an unknown session as "not restricted to a session".
            }
            return null;
        }

        // A sanity check, not a security boundary (code running as the same user can satisfy it): the password and,
        // with RequireAdminForChanges, the caller's elevation are what authorize a change. It applies to Debug builds
        // too, which used to accept any local process here.
        private static bool AuthAsServer(PipeStream stream)
        {
            if (!Utils.SafeNativeMethods.GetNamedPipeClientProcessId(stream.SafePipeHandle, out uint clientPid))
                return false;

            string clientFilePath = Utils.GetPathOfProcess(clientPid);

            return clientFilePath.Equals(Eclusa.Windows.ProcessManager.ExecutablePath, StringComparison.OrdinalIgnoreCase);
        }
    }
}

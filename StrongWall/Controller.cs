using System;
using System.Collections.Generic;
using StrongWall.Utilities;

namespace StrongWall
{
    public sealed class Controller
    {
        private readonly PipeClientEndpoint Endpoint;

        public Controller(string serverEndpoint)
        {
            Endpoint = new PipeClientEndpoint(serverEndpoint);
        }

        public MessageType GetServerConfig(out ServerConfiguration? serverConfig, out ServerState? serverState, ref Guid clientChangeset)
        {
            // Detect if server settings have changed in comparison to ours and download
            // settings only if we need them. Settings are "version numbered" using the "changeset"
            // property. We send our changeset number to the service and if it differs from his,
            // the service will send back the settings.

            serverConfig = null;
            serverState = null;

            var resp = Endpoint.QueueMessage(TwMessageGetSettings.CreateRequest(clientChangeset)).Response;
            if (resp.Type == MessageType.GET_SETTINGS)
            {
                var respArgs = (TwMessageGetSettings)resp;
                if (respArgs.Changeset != clientChangeset)
                {
                    clientChangeset = respArgs.Changeset;
                    serverConfig = respArgs.Config;
                    serverState = respArgs.State;
                }
            }

            return resp.Type;
        }

        // authorization: the password when the service is locked, otherwise null. See PasswordLock.AuthorizationOf.
        public TwMessage SetServerConfig(ServerConfiguration serverConfig, Guid clientChangeset, string? authorization = null)
        {
            return Endpoint.QueueMessage(TwMessagePutSettings.CreateRequest(clientChangeset, serverConfig, authorization)).Response;
        }

        public TwRequest BeginReadFwLog()
        {
            return Endpoint.QueueMessage(TwMessageReadFwLog.CreateRequest());
        }

        public static FirewallLogEntry[] EndReadFwLog(TwMessage twResp)
        {
            if (twResp is TwMessageReadFwLog fwLog)
                return fwLog.Entries;
            else
                // TODO: Do we want to show an error to the user?
                return Array.Empty<FirewallLogEntry>();
        }

        // autoLearnKey: see TwMessageModeSwitch.AutoLearnKey. Needed, when a password is set, to receive the prompts.
        public TwRequest BeginReadAutoLearnPrompts(string? autoLearnKey)
        {
            return Endpoint.QueueMessage(TwMessageReadAutoLearnPrompts.CreateRequest(autoLearnKey));
        }

        public static AutoLearnCandidate[] EndReadAutoLearnPrompts(TwMessage twResp, out int pendingCount)
        {
            if (twResp is TwMessageReadAutoLearnPrompts prompts)
            {
                pendingCount = prompts.PendingCount;
                return prompts.Candidates;
            }

            pendingCount = 0;
            return Array.Empty<AutoLearnCandidate>();
        }

        public MessageType SwitchFirewallMode(FirewallMode mode, string? authorization = null)
        {
            return SwitchFirewallMode(mode, authorization, out _);
        }

        // autoLearnKey: when entering AutoLearn, the key the service issued for this controller (see
        // TwMessageModeSwitch.AutoLearnKey); null otherwise.
        public MessageType SwitchFirewallMode(FirewallMode mode, string? authorization, out string? autoLearnKey)
        {
            TwMessage resp = Endpoint.QueueMessage(TwMessageModeSwitch.CreateRequest(mode, authorization)).Response;
            autoLearnKey = (resp as TwMessageModeSwitch)?.AutoLearnKey;
            return resp.Type;
        }

        // AutoLearn's Allow for one prompt (see TwMessageAutoLearnAllow). authorization: the AutoLearn key, or the password
        // when every Allow asks for it.
        public MessageType AllowAutoLearnCandidate(string appPath, bool isInboundRequest, List<FirewallExceptionV3> exceptions, string? authorization)
        {
            return Endpoint.QueueMessage(TwMessageAutoLearnAllow.CreateRequest(appPath, isInboundRequest, exceptions, authorization)).Response.Type;
        }

        // Applies the profile database update the service holds back because it changes rules in use (see
        // TwMessageApplyDatabaseUpdate). authorization: the password, or null when no password is set.
        public MessageType ApplyDatabaseUpdate(string? authorization)
        {
            return Endpoint.QueueMessage(TwMessageApplyDatabaseUpdate.CreateRequest(authorization)).Response.Type;
        }

        // Asks the service to allow StrongWall's own HTTPS to the update server for a few minutes, for an update check
        // the user started while automatic update checks are off. Only an elevated StrongWall is answered.
        public MessageType OpenSelfUpdateWindow()
        {
            return Endpoint.QueueMessage(TwMessageSimple.CreateRequest(MessageType.SELF_UPDATE_WINDOW)).Response.Type;
        }

        public MessageType RequestServerStop()
        {
            return Endpoint.QueueMessage(TwMessageSimple.CreateRequest(MessageType.STOP_SERVICE)).Response.Type;
        }

        public bool IsServerLocked
        {
            get
            {
                var resp = Endpoint.QueueMessage(TwMessageIsLocked.CreateRequest()).Response;
                if (resp is TwMessageIsLocked isLockedResp)
                    return isLockedResp.LockedStatus;
                else
                    return false;
            }
        }

        public MessageType SetPassphrase(string pwd, string? authorization = null)
        {
            return Endpoint.QueueMessage(TwMessageSetPassword.CreateRequest(pwd, authorization)).Response.Type;
        }

        // An elevated administrator's reset of a forgotten password (see PasswordReset).
        public MessageType ResetPassphrase(string pwd)
        {
            return Endpoint.QueueMessage(TwMessageResetPassword.CreateRequest(pwd)).Response.Type;
        }

        // Outside AutoLearn this only checks the password: the service stays locked. In AutoLearn it unlocks.
        public MessageType TryUnlockServer(string pwd)
        {
            return TryUnlockServer(pwd, out _);
        }

        // autoLearnKey: during AutoLearn, the AutoLearn key for this controller when the password is right.
        public MessageType TryUnlockServer(string pwd, out string? autoLearnKey)
        {
            TwMessage resp = Endpoint.QueueMessage(TwMessageUnlock.CreateRequest(pwd)).Response;
            autoLearnKey = (resp as TwMessageUnlock)?.AutoLearnKey;
            return resp.Type;
        }

        public MessageType LockServer()
        {
            return Endpoint.QueueMessage(TwMessageSimple.CreateRequest(MessageType.LOCK)).Response.Type;
        }

        public string TryGetProcessPath(uint pid)
        {
            var resp = Endpoint.QueueMessage(TwMessageGetProcessPath.CreateRequest(pid)).Response;
            if (resp.Type == MessageType.GET_PROCESS_PATH)
            {
                var respArgs = (TwMessageGetProcessPath)resp;
                return respArgs.Path;
            }
            else
                return string.Empty;
        }
    }
}

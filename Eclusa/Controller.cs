using System;
using System.Collections.Generic;
using Eclusa.Utilities;

namespace Eclusa
{
    public sealed class Controller
    {
        // Windows lets only administrators and the system create a pipe whose name starts with this prefix; anyone the pipe
        // itself allows can connect to it. So no other program can stand in for the service, which would give it the
        // password, nor take the name first and keep the service from starting.
        internal const string ServicePipeName = @"ProtectedPrefix\Administrators\EclusaController";

        private readonly PipeClientEndpoint Endpoint;

        public Controller() :
            this(ServicePipeName)
        { }

        internal Controller(string pipeName)
        {
            Endpoint = new PipeClientEndpoint(pipeName);
        }

        public MessageType GetServerConfig(out ServerConfiguration? serverConfig, out ServerState? serverState, ref Guid clientChangeset, string? autoLearnKey = null)
        {
            // Detect if server settings have changed in comparison to ours and download
            // settings only if we need them. Settings are "version numbered" using the "changeset"
            // property. We send our changeset number to the service and if it differs from his,
            // the service will send back the settings.

            serverConfig = null;
            serverState = null;

            var resp = Endpoint.QueueMessage(PipeMessageGetSettings.CreateRequest(clientChangeset, autoLearnKey)).Response;
            if (resp.Type == MessageType.GET_SETTINGS)
            {
                var respArgs = (PipeMessageGetSettings)resp;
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
        public PipeMessage SetServerConfig(ServerConfiguration serverConfig, string? authorization = null)
        {
            return Endpoint.QueueMessage(PipeMessagePutSettings.CreateRequest(serverConfig, authorization)).Response;
        }

        /// <summary>The whole configuration, exceptions included. Null if the service refuses the view key.</summary>
        public ServerConfiguration? GetFullServerConfig(string? viewKey)
        {
            var resp = Endpoint.QueueMessage(PipeMessageGetSettings.CreateRequest(Guid.Empty, viewKey)).Response as PipeMessageGetSettings;
            return ((resp?.Config is null) || resp.Config.ExceptionsOmitted) ? null : resp.Config;
        }

        public PipeMessage AddExceptions(List<FirewallExceptionV3> exceptions, string? actionKey, bool setInForm)
        {
            return Endpoint.QueueMessage(PipeMessageAddExceptions.CreateRequest(exceptions, actionKey, setInForm)).Response;
        }

        public void ReleaseKey(string key)
        {
            _ = Endpoint.QueueMessage(new PipeMessageReleaseKey(key)).Response;
        }

        public PipeRequest BeginReadFwLog(string? viewKey)
        {
            return Endpoint.QueueMessage(PipeMessageReadFwLog.CreateRequest(viewKey));
        }

        // refused: the view key is missing, expired or was revoked.
        public static FirewallLogEntry[] EndReadFwLog(PipeMessage response, out bool refused)
        {
            refused = (response.Type == MessageType.RESPONSE_LOCKED);
            if (response is PipeMessageReadFwLog fwLog)
                return fwLog.Entries;
            else
                // TODO: Do we want to show an error to the user?
                return Array.Empty<FirewallLogEntry>();
        }

        // autoLearnKey: see PipeMessageModeSwitch.AutoLearnKey. Needed, when a password is set, to receive the prompts.
        public PipeRequest BeginReadAutoLearnPrompts(string? autoLearnKey)
        {
            return Endpoint.QueueMessage(PipeMessageReadAutoLearnPrompts.CreateRequest(autoLearnKey));
        }

        public static AutoLearnCandidate[] EndReadAutoLearnPrompts(PipeMessage response, out int pendingCount)
        {
            if (response is PipeMessageReadAutoLearnPrompts prompts)
            {
                pendingCount = prompts.PendingCount;
                return prompts.Candidates;
            }

            pendingCount = 0;
            return Array.Empty<AutoLearnCandidate>();
        }

        // autoLearnKey: when entering AutoLearn, the key the service issued for this controller (see
        // PipeMessageModeSwitch.AutoLearnKey); null otherwise. saved: false if the mode is on but will not outlast a restart.
        public PipeMessage SwitchFirewallMode(FirewallMode mode, string? authorization, out string? autoLearnKey, out bool saved)
        {
            PipeMessage resp = Endpoint.QueueMessage(PipeMessageModeSwitch.CreateRequest(mode, authorization)).Response;
            autoLearnKey = (resp as PipeMessageModeSwitch)?.AutoLearnKey;
            saved = (resp as PipeMessageModeSwitch)?.Saved ?? true;
            return resp;
        }

        // AutoLearn's Allow for one prompt (see PipeMessageAutoLearnAllow). authorization: the AutoLearn key, or the password
        // when every Allow asks for it.
        public PipeMessage AllowAutoLearnCandidate(string appPath, bool isInboundRequest, List<FirewallExceptionV3> exceptions, string? authorization)
        {
            return Endpoint.QueueMessage(PipeMessageAutoLearnAllow.CreateRequest(appPath, isInboundRequest, exceptions, authorization)).Response;
        }

        // Applies the profile database update the service holds back because it changes rules in use (see
        // PipeMessageApplyDatabaseUpdate). authorization: the password, or null when no password is set.
        public PipeMessage ApplyDatabaseUpdate(string? authorization)
        {
            return Endpoint.QueueMessage(PipeMessageApplyDatabaseUpdate.CreateRequest(authorization)).Response;
        }

        // Asks the service to let elevated Eclusa processes reach HTTPS for a few minutes, for an update check the
        // user started: otherwise Eclusa's own update rule lets only the service through, and nothing while automatic
        // update checks are off. Only an elevated Eclusa is answered.
        public MessageType OpenSelfUpdateWindow()
        {
            return Endpoint.QueueMessage(PipeMessageSimple.CreateRequest(MessageType.SELF_UPDATE_WINDOW)).Response.Type;
        }

        // An elevated tray hands over to one without elevation, which the service starts in this session once this process
        // has exited, telling it the changeset whose notices this one had shown. Only an elevated Eclusa is answered.
        public MessageType StartTrayAfterExit(Guid told)
        {
            return Endpoint.QueueMessage(new PipeMessageStartTrayAfterExit(told)).Response.Type;
        }

        // Has the service open a web page or a document as the user of this session, without elevation, or show a file selected
        // in its folder. Only an elevated Eclusa is answered, and only for what OpenForUserTarget accepts.
        public MessageType OpenForUser(string target, bool select = false)
        {
            return Endpoint.QueueMessage(new PipeMessageOpenForUser(target, select)).Response.Type;
        }

        public MessageType RequestServerStop()
        {
            return Endpoint.QueueMessage(PipeMessageSimple.CreateRequest(MessageType.STOP_SERVICE)).Response.Type;
        }

        // Whether changes need the password. Null if the service did not answer: that is not "no password is set".
        public bool? IsServerLocked
        {
            get
            {
                var resp = Endpoint.QueueMessage(PipeMessageIsLocked.CreateRequest()).Response;
                return (resp as PipeMessageIsLocked)?.LockedStatus;
            }
        }

        public PipeMessage SetPassphrase(string pwd, string? authorization = null)
        {
            return Endpoint.QueueMessage(PipeMessageSetPassword.CreateRequest(pwd, authorization)).Response;
        }

        // An elevated administrator's reset of a forgotten password (see PasswordReset).
        public MessageType ResetPassphrase(string pwd)
        {
            return Endpoint.QueueMessage(PipeMessageResetPassword.CreateRequest(pwd)).Response.Type;
        }

        // Outside AutoLearn this only checks the password: the service stays locked. In AutoLearn it unlocks.
        public MessageType TryUnlockServer(string pwd)
        {
            return TryUnlockServer(pwd, KeyPurpose.None, out _, out _, out _);
        }

        // autoLearnKey: during AutoLearn, the AutoLearn key for this controller when the password is right.
        // key: the key for purpose, if the service gives this controller one.
        // retryAfterSeconds: when the service checked no password, because of a cooldown, the seconds until it checks one again.
        public MessageType TryUnlockServer(string pwd, KeyPurpose purpose, out string? autoLearnKey, out string? key, out int? retryAfterSeconds)
        {
            PipeMessage resp = Endpoint.QueueMessage(PipeMessageUnlock.CreateRequest(pwd, purpose)).Response;
            autoLearnKey = (resp as PipeMessageUnlock)?.AutoLearnKey;
            key = (resp as PipeMessageUnlock)?.Key;
            retryAfterSeconds = PipeMessageLocked.RetryAfterOf(resp);
            return resp.Type;
        }

        public MessageType LockServer()
        {
            return Endpoint.QueueMessage(PipeMessageSimple.CreateRequest(MessageType.LOCK)).Response.Type;
        }

        // The service answers for this session's processes and services; for another user's session only with a view key.
        public string TryGetProcessPath(uint pid, string? viewKey = null)
        {
            var resp = Endpoint.QueueMessage(PipeMessageGetProcessPath.CreateRequest(pid, viewKey)).Response;
            if (resp.Type == MessageType.GET_PROCESS_PATH)
            {
                var respArgs = (PipeMessageGetProcessPath)resp;
                return respArgs.Path;
            }
            else
                return string.Empty;
        }
    }
}

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace Eclusa
{
    public class PipeMessageConverter : PolymorphicJsonConverter<PipeMessage>
    {
        public override string DiscriminatorPropertyName => "Type";

        public override PipeMessage? DeserializeDerived(ref Utf8JsonReader reader, int discriminator)
        {
            var ret = (MessageType)discriminator switch
            {
                MessageType.GET_SETTINGS => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageGetSettings>(ref reader, SourceGenerationContext.Default.PipeMessageGetSettings),
                MessageType.PUT_SETTINGS => (PipeMessage?)JsonSerializer.Deserialize<PipeMessagePutSettings>(ref reader, SourceGenerationContext.Default.PipeMessagePutSettings),
                MessageType.COM_ERROR => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageComError>(ref reader, SourceGenerationContext.Default.PipeMessageComError),
                MessageType.RESPONSE_ERROR => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageError>(ref reader, SourceGenerationContext.Default.PipeMessageError),
                MessageType.RESPONSE_LOCKED => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageLocked>(ref reader, SourceGenerationContext.Default.PipeMessageLocked),
                MessageType.GET_PROCESS_PATH => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageGetProcessPath>(ref reader, SourceGenerationContext.Default.PipeMessageGetProcessPath),
                MessageType.READ_FW_LOG => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageReadFwLog>(ref reader, SourceGenerationContext.Default.PipeMessageReadFwLog),
                MessageType.READ_AUTOLEARN_PROMPTS => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageReadAutoLearnPrompts>(ref reader, SourceGenerationContext.Default.PipeMessageReadAutoLearnPrompts),
                MessageType.IS_LOCKED => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageIsLocked>(ref reader, SourceGenerationContext.Default.PipeMessageIsLocked),
                MessageType.UNLOCK => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageUnlock>(ref reader, SourceGenerationContext.Default.PipeMessageUnlock),
                MessageType.MODE_SWITCH => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageModeSwitch>(ref reader, SourceGenerationContext.Default.PipeMessageModeSwitch),
                MessageType.SET_PASSPHRASE => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageSetPassword>(ref reader, SourceGenerationContext.Default.PipeMessageSetPassword),
                MessageType.RELEASE_KEY => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageReleaseKey>(ref reader, SourceGenerationContext.Default.PipeMessageReleaseKey),
                MessageType.START_TRAY_AFTER_EXIT => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageStartTrayAfterExit>(ref reader, SourceGenerationContext.Default.PipeMessageStartTrayAfterExit),
                MessageType.OPEN_FOR_USER => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageOpenForUser>(ref reader, SourceGenerationContext.Default.PipeMessageOpenForUser),
                MessageType.ADD_EXCEPTIONS => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageAddExceptions>(ref reader, SourceGenerationContext.Default.PipeMessageAddExceptions),
                MessageType.RESET_PASSPHRASE => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageResetPassword>(ref reader, SourceGenerationContext.Default.PipeMessageResetPassword),
                MessageType.AUTOLEARN_ALLOW => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageAutoLearnAllow>(ref reader, SourceGenerationContext.Default.PipeMessageAutoLearnAllow),
                MessageType.REINIT => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageSimple>(ref reader, SourceGenerationContext.Default.PipeMessageSimple),
                MessageType.LOCK => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageSimple>(ref reader, SourceGenerationContext.Default.PipeMessageSimple),
                MessageType.STOP_SERVICE => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageSimple>(ref reader, SourceGenerationContext.Default.PipeMessageSimple),
                MessageType.SELF_UPDATE_WINDOW => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageSimple>(ref reader, SourceGenerationContext.Default.PipeMessageSimple),
                MessageType.APPLY_DATABASE_UPDATE => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageApplyDatabaseUpdate>(ref reader, SourceGenerationContext.Default.PipeMessageApplyDatabaseUpdate),
                MessageType.MINUTE_TIMER => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageSimple>(ref reader, SourceGenerationContext.Default.PipeMessageSimple),
                MessageType.QUEUE_WILDCARD_SCAN => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageQueueWildcardScan>(ref reader, SourceGenerationContext.Default.PipeMessageQueueWildcardScan),
                MessageType.DISPLAY_POWER_EVENT => (PipeMessage?)JsonSerializer.Deserialize<PipeMessageDisplayPowerEvent>(ref reader, SourceGenerationContext.Default.PipeMessageDisplayPowerEvent),
                _ => throw new JsonException($"Tried to deserialize unsupported type with discriminator {(MessageType)discriminator}."),
            };
            return ret;
        }

        public override void SerializeDerived(Utf8JsonWriter writer, PipeMessage value, JsonSerializerOptions options)
        {
            switch (value)
            {
                case PipeMessageGetSettings typedVal:
                    JsonSerializer.Serialize<PipeMessageGetSettings>(writer, typedVal, SourceGenerationContext.Default.PipeMessageGetSettings); break;
                case PipeMessagePutSettings typedVal:
                    JsonSerializer.Serialize<PipeMessagePutSettings>(writer, typedVal, SourceGenerationContext.Default.PipeMessagePutSettings); break;
                case PipeMessageComError typedVal:
                    JsonSerializer.Serialize<PipeMessageComError>(writer, typedVal, SourceGenerationContext.Default.PipeMessageComError); break;
                case PipeMessageError typedVal:
                    JsonSerializer.Serialize<PipeMessageError>(writer, typedVal, SourceGenerationContext.Default.PipeMessageError); break;
                case PipeMessageLocked typedVal:
                    JsonSerializer.Serialize<PipeMessageLocked>(writer, typedVal, SourceGenerationContext.Default.PipeMessageLocked); break;
                case PipeMessageGetProcessPath typedVal:
                    JsonSerializer.Serialize<PipeMessageGetProcessPath>(writer, typedVal, SourceGenerationContext.Default.PipeMessageGetProcessPath); break;
                case PipeMessageReadFwLog typedVal:
                    JsonSerializer.Serialize<PipeMessageReadFwLog>(writer, typedVal, SourceGenerationContext.Default.PipeMessageReadFwLog); break;
                case PipeMessageReadAutoLearnPrompts typedVal:
                    JsonSerializer.Serialize<PipeMessageReadAutoLearnPrompts>(writer, typedVal, SourceGenerationContext.Default.PipeMessageReadAutoLearnPrompts); break;
                case PipeMessageIsLocked typedVal:
                    JsonSerializer.Serialize<PipeMessageIsLocked>(writer, typedVal, SourceGenerationContext.Default.PipeMessageIsLocked); break;
                case PipeMessageUnlock typedVal:
                    JsonSerializer.Serialize<PipeMessageUnlock>(writer, typedVal, SourceGenerationContext.Default.PipeMessageUnlock); break;
                case PipeMessageModeSwitch typedVal:
                    JsonSerializer.Serialize<PipeMessageModeSwitch>(writer, typedVal, SourceGenerationContext.Default.PipeMessageModeSwitch); break;
                case PipeMessageSetPassword typedVal:
                    JsonSerializer.Serialize<PipeMessageSetPassword>(writer, typedVal, SourceGenerationContext.Default.PipeMessageSetPassword); break;
                case PipeMessageReleaseKey typedVal:
                    JsonSerializer.Serialize<PipeMessageReleaseKey>(writer, typedVal, SourceGenerationContext.Default.PipeMessageReleaseKey); break;
                case PipeMessageStartTrayAfterExit typedVal:
                    JsonSerializer.Serialize<PipeMessageStartTrayAfterExit>(writer, typedVal, SourceGenerationContext.Default.PipeMessageStartTrayAfterExit); break;
                case PipeMessageOpenForUser typedVal:
                    JsonSerializer.Serialize<PipeMessageOpenForUser>(writer, typedVal, SourceGenerationContext.Default.PipeMessageOpenForUser); break;
                case PipeMessageAddExceptions typedVal:
                    JsonSerializer.Serialize<PipeMessageAddExceptions>(writer, typedVal, SourceGenerationContext.Default.PipeMessageAddExceptions); break;
                case PipeMessageResetPassword typedVal:
                    JsonSerializer.Serialize<PipeMessageResetPassword>(writer, typedVal, SourceGenerationContext.Default.PipeMessageResetPassword); break;
                case PipeMessageAutoLearnAllow typedVal:
                    JsonSerializer.Serialize<PipeMessageAutoLearnAllow>(writer, typedVal, SourceGenerationContext.Default.PipeMessageAutoLearnAllow); break;
                case PipeMessageApplyDatabaseUpdate typedVal:
                    JsonSerializer.Serialize<PipeMessageApplyDatabaseUpdate>(writer, typedVal, SourceGenerationContext.Default.PipeMessageApplyDatabaseUpdate); break;
                case PipeMessageSimple typedVal:
                    JsonSerializer.Serialize<PipeMessageSimple>(writer, typedVal, SourceGenerationContext.Default.PipeMessageSimple); break;
                case PipeMessageQueueWildcardScan typedVal:
                    JsonSerializer.Serialize<PipeMessageQueueWildcardScan>(writer, typedVal, SourceGenerationContext.Default.PipeMessageQueueWildcardScan); break;
                case PipeMessageDisplayPowerEvent typedVal:
                    JsonSerializer.Serialize<PipeMessageDisplayPowerEvent>(writer, typedVal, SourceGenerationContext.Default.PipeMessageDisplayPowerEvent); break;
                default:
                    throw new JsonException($"Tried to serialize unsupported type {value.GetType()}.");
            }
        }
    }

    [JsonConverter(typeof(PipeMessageConverter))]
    public abstract record PipeMessage : ISerializable<PipeMessage>
    {
        [JsonPropertyOrder(-1)]
        public MessageType Type { get; }

        [JsonConstructor]
        public PipeMessage(MessageType type)
        {
            Type = type;
        }

        public JsonTypeInfo<PipeMessage> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.PipeMessage;
        }
    }

    public record PipeMessageComError : PipeMessage
    {
        public static PipeMessageComError Instance { get; } = new PipeMessageComError();

        [JsonConstructor]
        public PipeMessageComError() :
            base(MessageType.COM_ERROR)
        { }
    }

    public record PipeMessageError : PipeMessage
    {
        public static PipeMessageError Instance { get; } = new PipeMessageError();

        // For a password refused unchecked, during a cooldown after too many wrong ones: the seconds until the service
        // checks one again from this caller. Null for any other error.
        public int? RetryAfterSeconds { get; }

        [JsonConstructor]
        public PipeMessageError(int? retryAfterSeconds = null) :
            base(MessageType.RESPONSE_ERROR)
        {
            RetryAfterSeconds = retryAfterSeconds;
        }
    }

    public record PipeMessageLocked : PipeMessage
    {
        public static PipeMessageLocked Instance { get; } = new PipeMessageLocked();

        // As for PipeMessageError: set only when the password was not checked because of a cooldown.
        public int? RetryAfterSeconds { get; }

        [JsonConstructor]
        public PipeMessageLocked(int? retryAfterSeconds = null) :
            base(MessageType.RESPONSE_LOCKED)
        {
            RetryAfterSeconds = retryAfterSeconds;
        }

        // The seconds until a password is checked again, if the answer refused one during a cooldown.
        public static int? RetryAfterOf(PipeMessage answer) => answer switch
        {
            PipeMessageLocked locked => locked.RetryAfterSeconds,
            PipeMessageError error => error.RetryAfterSeconds,
            _ => null,
        };
    }

    public record PipeMessageGetSettings : PipeMessage
    {
        public Guid Changeset { get; }
        public ServerConfiguration? Config { get; }
        public ServerState? State { get; }

        // A view or AutoLearn key (see CallerKeys). Without a valid one, the answer leaves the exceptions out
        // (ServerConfiguration.WithoutExceptions). Never in responses.
        public string? Authorization { get; }

        [JsonConstructor]
        public PipeMessageGetSettings(Guid changeset, ServerConfiguration? config, ServerState? state, string? authorization = null) :
            base(MessageType.GET_SETTINGS)
        {
            Authorization = authorization;
            Changeset = changeset;
            Config = config;
            State = state;
        }

        public static PipeMessageGetSettings CreateRequest(Guid clientChangeset, string? authorization = null)
        {
            return new PipeMessageGetSettings(clientChangeset, null, null, authorization);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public PipeMessageGetSettings CreateResponse(Guid serverChangeset, ServerConfiguration config, ServerState? state)
        {
            return new PipeMessageGetSettings(serverChangeset, config, state);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public PipeMessageGetSettings CreateResponse(Guid serverChangeset)
        {
            return new PipeMessageGetSettings(serverChangeset, null, null);
        }
    }

    public record PipeMessagePutSettings : PipeMessage
    {
        public Guid Changeset { get; }
        public ServerConfiguration Config { get; }
        public ServerState? State { get; }
        public bool Warning { get; }

        // The password, when one is set and the service is locked (see PasswordLock.AuthorizationOf). Never in responses.
        public string? Authorization { get; }

        [JsonConstructor]
        public PipeMessagePutSettings(Guid changeset, ServerConfiguration config, ServerState? state, bool warning, string? authorization = null) :
            base(MessageType.PUT_SETTINGS)
        {
            Changeset = changeset;
            Config = config;
            State = state;
            Warning = warning;
            Authorization = authorization;
        }

        // config: made from a copy the service gave, whose Revision it keeps (see ServerConfiguration.Revision).
        public static PipeMessagePutSettings CreateRequest(ServerConfiguration config, string? authorization = null)
        {
            return new PipeMessagePutSettings(Guid.Empty, config, null, false, authorization);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public PipeMessagePutSettings CreateResponse(Guid serverChangeset, ServerConfiguration config, ServerState? state, bool warning)
        {
            return new PipeMessagePutSettings(serverChangeset, config, state, warning);
        }
    }

    public record PipeMessageGetProcessPath : PipeMessage
    {
        public uint Pid { get; }
        public string Path { get; }

        // A view key (see CallerKeys): needed only for a process in another user's session. Never in responses.
        public string? Authorization { get; }

        [JsonConstructor]
        public PipeMessageGetProcessPath(uint pid, string path, string? authorization = null) :
            base(MessageType.GET_PROCESS_PATH)
        {
            Pid = pid;
            Path = path;
            Authorization = authorization;
        }

        public static PipeMessageGetProcessPath CreateRequest(uint pid, string? authorization = null)
        {
            return new PipeMessageGetProcessPath(pid, string.Empty, authorization);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public PipeMessageGetProcessPath CreateResponse(string path)
        {
            return new PipeMessageGetProcessPath(Pid, path);
        }
    }

    public record PipeMessageReadFwLog : PipeMessage
    {
        public FirewallLogEntry[] Entries { get; }

        // A view key (see CallerKeys); without a valid one the log is refused. Never in responses.
        public string? Authorization { get; }

        [JsonConstructor]
        public PipeMessageReadFwLog(FirewallLogEntry[] entries, string? authorization = null) :
            base(MessageType.READ_FW_LOG)
        {
            Authorization = authorization;
            Entries = entries;
        }

        public static PipeMessageReadFwLog CreateRequest(string? authorization)
        {
            return new PipeMessageReadFwLog(Array.Empty<FirewallLogEntry>(), authorization);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public PipeMessageReadFwLog CreateResponse(FirewallLogEntry[] entries)
        {
            return new PipeMessageReadFwLog(entries);
        }
    }

    public record PipeMessageReadAutoLearnPrompts : PipeMessage
    {
        public AutoLearnCandidate[] Candidates { get; }

        // Prompts still waiting for the caller's session after this response. When the service is
        // password-locked no candidate details are released, but the count lets the controller tell the
        // user that approvals are waiting instead of staying silent.
        public int PendingCount { get; }

        // In requests: the AutoLearn key, when a password is set. Without a valid key the service releases only
        // the count, so no other program can read the prompts or take them away from the user. Never in responses.
        public string? Authorization { get; }

        [JsonConstructor]
        public PipeMessageReadAutoLearnPrompts(AutoLearnCandidate[] candidates, int pendingCount, string? authorization = null) :
            base(MessageType.READ_AUTOLEARN_PROMPTS)
        {
            Candidates = candidates ?? Array.Empty<AutoLearnCandidate>();
            PendingCount = Math.Max(0, pendingCount);
            Authorization = authorization;
        }

        public static PipeMessageReadAutoLearnPrompts CreateRequest(string? autoLearnKey = null)
        {
            return new PipeMessageReadAutoLearnPrompts(Array.Empty<AutoLearnCandidate>(), 0, autoLearnKey);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public PipeMessageReadAutoLearnPrompts CreateResponse(AutoLearnCandidate[] candidates, int pendingCount)
        {
            return new PipeMessageReadAutoLearnPrompts(candidates, pendingCount);
        }
    }

    public record PipeMessageIsLocked : PipeMessage
    {
        public bool LockedStatus { get; }

        [JsonConstructor]
        public PipeMessageIsLocked(bool lockedStatus) :
            base(MessageType.IS_LOCKED)
        {
            LockedStatus = lockedStatus;
        }

        public static PipeMessageIsLocked CreateRequest()
        {
            return new PipeMessageIsLocked(false);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public PipeMessageIsLocked CreateResponse(bool lockedStatus)
        {
            return new PipeMessageIsLocked(lockedStatus);
        }
    }

    public record PipeMessageUnlock : PipeMessage
    {
        public string Password { get; }

        // In the response, during AutoLearn: a new AutoLearn key for the process that gave the password (see
        // PipeMessageModeSwitch.AutoLearnKey), so that a controller whose key is missing, expired or was revoked can go on
        // answering prompts. Never in requests.
        public string? AutoLearnKey { get; }

        // What the caller is about to do, and in the response the key for it (null if it may not have one).
        public KeyPurpose Purpose { get; }
        public string? Key { get; }

        [JsonConstructor]
        public PipeMessageUnlock(string password, string? autoLearnKey = null, KeyPurpose purpose = KeyPurpose.None, string? key = null) :
            base(MessageType.UNLOCK)
        {
            Password = password;
            AutoLearnKey = autoLearnKey;
            Purpose = purpose;
            Key = key;
        }

        public static PipeMessageUnlock CreateRequest(string password, KeyPurpose purpose = KeyPurpose.None)
        {
            return new PipeMessageUnlock(password, null, purpose);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public PipeMessageUnlock CreateResponse(string? autoLearnKey = null, string? key = null)
        {
            return new PipeMessageUnlock(string.Empty, autoLearnKey, Purpose, key);
        }
    }

    // What a key given against the password is for (see CallerKeys).
    public enum KeyPurpose
    {
        None,
        // Reading the exceptions and the firewall log, for Manage and Connections.
        View,
        // One change from the tray or from Connections (ADD_EXCEPTIONS).
        TrayAction
    }

    public record PipeMessageReleaseKey : PipeMessage
    {
        public string? Key { get; }

        [JsonConstructor]
        public PipeMessageReleaseKey(string? key) :
            base(MessageType.RELEASE_KEY)
        {
            Key = key;
        }
    }

    // An elevated tray hands over to one without elevation (see EclusaController.HandBackIfIdle): the changeset whose notices
    // it had shown, passed on to the tray the service starts, or Guid.Empty. Empty in the response.
    public record PipeMessageStartTrayAfterExit : PipeMessage
    {
        public Guid Told { get; }

        [JsonConstructor]
        public PipeMessageStartTrayAfterExit(Guid told) :
            base(MessageType.START_TRAY_AFTER_EXIT)
        {
            Told = told;
        }
    }

    // A web page or a document for the service to open as the user without elevation, or a file to show selected in its
    // folder (see OpenForUserTarget).
    public record PipeMessageOpenForUser : PipeMessage
    {
        public string? Target { get; }
        public bool Select { get; }

        [JsonConstructor]
        public PipeMessageOpenForUser(string? target, bool select = false) :
            base(MessageType.OPEN_FOR_USER)
        {
            Target = target;
            Select = select;
        }
    }

    public record PipeMessageAddExceptions : PipeMessage
    {
        // Only what the user just chose: the controller never sends the whole configuration for a tray action.
        public List<FirewallExceptionV3> Exceptions { get; }

        // The one-use key of this action. Never in responses.
        public string? Authorization { get; }

        // The user set the exception in its form, so it takes the place of those the program has (ExceptionAddMode.Replace).
        public bool SetInForm { get; }

        [JsonConstructor]
        public PipeMessageAddExceptions(List<FirewallExceptionV3> exceptions, string? authorization = null, bool setInForm = false) :
            base(MessageType.ADD_EXCEPTIONS)
        {
            Exceptions = exceptions;
            Authorization = authorization;
            SetInForm = setInForm;
        }

        public static PipeMessageAddExceptions CreateRequest(List<FirewallExceptionV3> exceptions, string? key, bool setInForm) => new(exceptions, key, setInForm);
        public static PipeMessageAddExceptions CreateResponse() => new(new List<FirewallExceptionV3>());
    }

    public record PipeMessageModeSwitch : PipeMessage
    {
        public FirewallMode Mode { get; }

        // The password, when one is set and the service is locked (see PasswordLock.AuthorizationOf). Never in responses.
        public string? Authorization { get; }

        // In the response to entering AutoLearn: a random key that authorizes this controller's reading of the prompts
        // and, unless every Allow asks for the password, its Allow answers (AUTOLEARN_ALLOW), and nothing else. Accepted
        // only from the process it was issued to, in its session, for 10 minutes from when the password was given (use
        // does not extend it), and less if the session locks or AutoLearn ends first (see CallerKeys). The service stays locked during AutoLearn. Never in requests.
        public string? AutoLearnKey { get; }

        // In responses: false if the mode is in force but could not be saved, so that the next start uses the previous one.
        public bool Saved { get; }

        [JsonConstructor]
        public PipeMessageModeSwitch(FirewallMode mode, string? authorization = null, string? autoLearnKey = null, bool saved = true) :
            base(MessageType.MODE_SWITCH)
        {
            Mode = mode;
            Authorization = authorization;
            AutoLearnKey = autoLearnKey;
            Saved = saved;
        }

        public static PipeMessageModeSwitch CreateRequest(FirewallMode mode, string? authorization = null)
        {
            return new PipeMessageModeSwitch(mode, authorization);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public PipeMessageModeSwitch CreateResponse(FirewallMode mode, string? autoLearnKey = null, bool saved = true)
        {
            return new PipeMessageModeSwitch(mode, null, autoLearnKey, saved);
        }
    }

    // AutoLearn's Allow for one prompt: the exceptions it grants, all for the prompt's application. The service applies
    // them only during AutoLearn, only for an application it queued a prompt for in this AutoLearn session, and only
    // with the AutoLearn key (or the password) when a password is set.
    public record PipeMessageAutoLearnAllow : PipeMessage
    {
        public string AppPath { get; }
        public bool IsInboundRequest { get; }
        public List<FirewallExceptionV3> Exceptions { get; }

        // The AutoLearn key, or the password. Never in responses.
        public string? Authorization { get; }

        // In responses: the configuration's revision before and after this Allow, so that an open Manage window, which adds
        // the same exceptions to its own copy, can tell whether that copy is still the service's current one.
        public Guid RevisionBefore { get; }
        public Guid RevisionAfter { get; }

        [JsonConstructor]
        public PipeMessageAutoLearnAllow(string appPath, bool isInboundRequest, List<FirewallExceptionV3> exceptions, string? authorization = null,
            Guid revisionBefore = default, Guid revisionAfter = default) :
            base(MessageType.AUTOLEARN_ALLOW)
        {
            AppPath = appPath ?? string.Empty;
            IsInboundRequest = isInboundRequest;
            Exceptions = exceptions ?? new List<FirewallExceptionV3>();
            Authorization = authorization;
            RevisionBefore = revisionBefore;
            RevisionAfter = revisionAfter;
        }

        public static PipeMessageAutoLearnAllow CreateRequest(string appPath, bool isInboundRequest, List<FirewallExceptionV3> exceptions, string? authorization)
        {
            return new PipeMessageAutoLearnAllow(appPath, isInboundRequest, exceptions, authorization);
        }

        // The exceptions go back as the service stored them (its own grant, pinned to the file it checked), never as
        // the request had them.
        public PipeMessageAutoLearnAllow CreateResponse(List<FirewallExceptionV3> stored, Guid revisionBefore, Guid revisionAfter)
        {
            return new PipeMessageAutoLearnAllow(AppPath, IsInboundRequest, stored, null, revisionBefore, revisionAfter);
        }
    }

    // An administrator's reset of a forgotten password: the new password, without the current one. The service accepts it
    // only from an elevated administrator (EclusaServer.RequiresAdministrator).
    public record PipeMessageResetPassword : PipeMessage
    {
        public string Password { get; }

        [JsonConstructor]
        public PipeMessageResetPassword(string password) :
            base(MessageType.RESET_PASSPHRASE)
        {
            Password = password;
        }

        public static PipeMessageResetPassword CreateRequest(string pwd)
        {
            return new PipeMessageResetPassword(pwd);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public PipeMessageResetPassword CreateResponse()
        {
            return new PipeMessageResetPassword(string.Empty);
        }
    }

    public record PipeMessageSetPassword : PipeMessage
    {
        public string Password { get; }

        // The current password, when one is set and the service is locked (see PasswordLock.AuthorizationOf).
        public string? Authorization { get; }

        [JsonConstructor]
        public PipeMessageSetPassword(string password, string? authorization = null) :
            base(MessageType.SET_PASSPHRASE)
        {
            Password = password;
            Authorization = authorization;
        }

        public static PipeMessageSetPassword CreateRequest(string pwd, string? authorization = null)
        {
            return new PipeMessageSetPassword(pwd, authorization);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public PipeMessageSetPassword CreateResponse()
        {
            return new PipeMessageSetPassword(string.Empty);
        }
    }

    public record PipeMessageSimple : PipeMessage
    {
        [JsonConstructor]
        public PipeMessageSimple(MessageType type) :
            base(type)
        { }

        public static PipeMessageSimple CreateRequest(MessageType type)
        {
            return new PipeMessageSimple(type);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public PipeMessageSimple CreateResponse()
        {
            return new PipeMessageSimple(Type);
        }
    }

    // Applies the downloaded database that waits for the user's approval (see EclusaServer.PendingDatabasePath).
    public record PipeMessageApplyDatabaseUpdate : PipeMessage
    {
        // The password, when one is set and the service is locked (see PasswordLock.AuthorizationOf). Never in responses.
        public string? Authorization { get; }

        [JsonConstructor]
        public PipeMessageApplyDatabaseUpdate(string? authorization = null) :
            base(MessageType.APPLY_DATABASE_UPDATE)
        {
            Authorization = authorization;
        }

        public static PipeMessageApplyDatabaseUpdate CreateRequest(string? authorization)
        {
            return new PipeMessageApplyDatabaseUpdate(authorization);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public PipeMessageApplyDatabaseUpdate CreateResponse()
        {
            // Named: a bare null would also fit the record's copy constructor.
            return new PipeMessageApplyDatabaseUpdate(authorization: null);
        }
    }

    // A dropped-traffic notification carrying the Win32 file system path for wildcard evaluation.
    public record PipeMessageQueueWildcardScan : PipeMessage
    {
        public string AppPath { get; }

        [JsonConstructor]
        public PipeMessageQueueWildcardScan(string appPath) :
            base(MessageType.QUEUE_WILDCARD_SCAN)
        {
            AppPath = appPath;
        }

        public static PipeMessageQueueWildcardScan CreateRequest(string appPath)
        {
            return new PipeMessageQueueWildcardScan(appPath);
        }

        public PipeMessageQueueWildcardScan CreateResponse()
        {
            return new PipeMessageQueueWildcardScan(AppPath);
        }
    }

    // What an automatic update check downloaded in the background. Only ever passed inside the service: it has no serialized
    // form, so it can neither be sent nor received through the pipe.
    internal record PipeMessageUpdateDownloaded : PipeMessage
    {
        public UpdateDescriptor Descriptor { get; }
        public byte[]? HostsFile { get; }       // null: up to date, or not downloaded
        public byte[]? DatabaseFile { get; }    // null: up to date, or not downloaded
        public bool Complete { get; }           // false: something could not be downloaded

        public PipeMessageUpdateDownloaded(UpdateDescriptor descriptor, byte[]? hostsFile, byte[]? databaseFile, bool complete) :
            base(MessageType.UPDATE_DOWNLOADED)
        {
            Descriptor = descriptor;
            HostsFile = hostsFile;
            DatabaseFile = databaseFile;
            Complete = complete;
        }
    }

    public record PipeMessageDisplayPowerEvent : PipeMessage
    {
        public bool PowerOn { get; }

        [JsonConstructor]
        public PipeMessageDisplayPowerEvent(bool powerOn) :
            base(MessageType.DISPLAY_POWER_EVENT)
        {
            PowerOn = powerOn;
        }

        public static PipeMessageDisplayPowerEvent CreateRequest(bool powerOn)
        {
            return new PipeMessageDisplayPowerEvent(powerOn);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public PipeMessageDisplayPowerEvent CreateResponse(bool powerOn)
        {
            return new PipeMessageDisplayPowerEvent(powerOn);
        }
    }
}

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace StrongWall
{
    public class TwMessageConverter : PolymorphicJsonConverter<TwMessage>
    {
        public override string DiscriminatorPropertyName => "Type";

        public override TwMessage? DeserializeDerived(ref Utf8JsonReader reader, int discriminator)
        {
            var ret = (MessageType)discriminator switch
            {
                MessageType.GET_SETTINGS => (TwMessage?)JsonSerializer.Deserialize<TwMessageGetSettings>(ref reader, SourceGenerationContext.Default.TwMessageGetSettings),
                MessageType.PUT_SETTINGS => (TwMessage?)JsonSerializer.Deserialize<TwMessagePutSettings>(ref reader, SourceGenerationContext.Default.TwMessagePutSettings),
                MessageType.COM_ERROR => (TwMessage?)JsonSerializer.Deserialize<TwMessageComError>(ref reader, SourceGenerationContext.Default.TwMessageComError),
                MessageType.RESPONSE_ERROR => (TwMessage?)JsonSerializer.Deserialize<TwMessageError>(ref reader, SourceGenerationContext.Default.TwMessageError),
                MessageType.RESPONSE_LOCKED => (TwMessage?)JsonSerializer.Deserialize<TwMessageLocked>(ref reader, SourceGenerationContext.Default.TwMessageLocked),
                MessageType.GET_PROCESS_PATH => (TwMessage?)JsonSerializer.Deserialize<TwMessageGetProcessPath>(ref reader, SourceGenerationContext.Default.TwMessageGetProcessPath),
                MessageType.READ_FW_LOG => (TwMessage?)JsonSerializer.Deserialize<TwMessageReadFwLog>(ref reader, SourceGenerationContext.Default.TwMessageReadFwLog),
                MessageType.READ_AUTOLEARN_PROMPTS => (TwMessage?)JsonSerializer.Deserialize<TwMessageReadAutoLearnPrompts>(ref reader, SourceGenerationContext.Default.TwMessageReadAutoLearnPrompts),
                MessageType.IS_LOCKED => (TwMessage?)JsonSerializer.Deserialize<TwMessageIsLocked>(ref reader, SourceGenerationContext.Default.TwMessageIsLocked),
                MessageType.UNLOCK => (TwMessage?)JsonSerializer.Deserialize<TwMessageUnlock>(ref reader, SourceGenerationContext.Default.TwMessageUnlock),
                MessageType.MODE_SWITCH => (TwMessage?)JsonSerializer.Deserialize<TwMessageModeSwitch>(ref reader, SourceGenerationContext.Default.TwMessageModeSwitch),
                MessageType.SET_PASSPHRASE => (TwMessage?)JsonSerializer.Deserialize<TwMessageSetPassword>(ref reader, SourceGenerationContext.Default.TwMessageSetPassword),
                MessageType.RELEASE_KEY => (TwMessage?)JsonSerializer.Deserialize<TwMessageReleaseKey>(ref reader, SourceGenerationContext.Default.TwMessageReleaseKey),
                MessageType.ADD_EXCEPTIONS => (TwMessage?)JsonSerializer.Deserialize<TwMessageAddExceptions>(ref reader, SourceGenerationContext.Default.TwMessageAddExceptions),
                MessageType.RESET_PASSPHRASE => (TwMessage?)JsonSerializer.Deserialize<TwMessageResetPassword>(ref reader, SourceGenerationContext.Default.TwMessageResetPassword),
                MessageType.AUTOLEARN_ALLOW => (TwMessage?)JsonSerializer.Deserialize<TwMessageAutoLearnAllow>(ref reader, SourceGenerationContext.Default.TwMessageAutoLearnAllow),
                MessageType.REINIT => (TwMessage?)JsonSerializer.Deserialize<TwMessageSimple>(ref reader, SourceGenerationContext.Default.TwMessageSimple),
                MessageType.LOCK => (TwMessage?)JsonSerializer.Deserialize<TwMessageSimple>(ref reader, SourceGenerationContext.Default.TwMessageSimple),
                MessageType.STOP_SERVICE => (TwMessage?)JsonSerializer.Deserialize<TwMessageSimple>(ref reader, SourceGenerationContext.Default.TwMessageSimple),
                MessageType.SELF_UPDATE_WINDOW => (TwMessage?)JsonSerializer.Deserialize<TwMessageSimple>(ref reader, SourceGenerationContext.Default.TwMessageSimple),
                MessageType.APPLY_DATABASE_UPDATE => (TwMessage?)JsonSerializer.Deserialize<TwMessageApplyDatabaseUpdate>(ref reader, SourceGenerationContext.Default.TwMessageApplyDatabaseUpdate),
                MessageType.MINUTE_TIMER => (TwMessage?)JsonSerializer.Deserialize<TwMessageSimple>(ref reader, SourceGenerationContext.Default.TwMessageSimple),
                MessageType.QUEUE_WILDCARD_SCAN => (TwMessage?)JsonSerializer.Deserialize<TwMessageQueueWildcardScan>(ref reader, SourceGenerationContext.Default.TwMessageQueueWildcardScan),
                MessageType.DISPLAY_POWER_EVENT => (TwMessage?)JsonSerializer.Deserialize<TwMessageDisplayPowerEvent>(ref reader, SourceGenerationContext.Default.TwMessageDisplayPowerEvent),
                _ => throw new JsonException($"Tried to deserialize unsupported type with discriminator {(MessageType)discriminator}."),
            };
            return ret;
        }

        public override void SerializeDerived(Utf8JsonWriter writer, TwMessage value, JsonSerializerOptions options)
        {
            switch (value)
            {
                case TwMessageGetSettings typedVal:
                    JsonSerializer.Serialize<TwMessageGetSettings>(writer, typedVal, SourceGenerationContext.Default.TwMessageGetSettings); break;
                case TwMessagePutSettings typedVal:
                    JsonSerializer.Serialize<TwMessagePutSettings>(writer, typedVal, SourceGenerationContext.Default.TwMessagePutSettings); break;
                case TwMessageComError typedVal:
                    JsonSerializer.Serialize<TwMessageComError>(writer, typedVal, SourceGenerationContext.Default.TwMessageComError); break;
                case TwMessageError typedVal:
                    JsonSerializer.Serialize<TwMessageError>(writer, typedVal, SourceGenerationContext.Default.TwMessageError); break;
                case TwMessageLocked typedVal:
                    JsonSerializer.Serialize<TwMessageLocked>(writer, typedVal, SourceGenerationContext.Default.TwMessageLocked); break;
                case TwMessageGetProcessPath typedVal:
                    JsonSerializer.Serialize<TwMessageGetProcessPath>(writer, typedVal, SourceGenerationContext.Default.TwMessageGetProcessPath); break;
                case TwMessageReadFwLog typedVal:
                    JsonSerializer.Serialize<TwMessageReadFwLog>(writer, typedVal, SourceGenerationContext.Default.TwMessageReadFwLog); break;
                case TwMessageReadAutoLearnPrompts typedVal:
                    JsonSerializer.Serialize<TwMessageReadAutoLearnPrompts>(writer, typedVal, SourceGenerationContext.Default.TwMessageReadAutoLearnPrompts); break;
                case TwMessageIsLocked typedVal:
                    JsonSerializer.Serialize<TwMessageIsLocked>(writer, typedVal, SourceGenerationContext.Default.TwMessageIsLocked); break;
                case TwMessageUnlock typedVal:
                    JsonSerializer.Serialize<TwMessageUnlock>(writer, typedVal, SourceGenerationContext.Default.TwMessageUnlock); break;
                case TwMessageModeSwitch typedVal:
                    JsonSerializer.Serialize<TwMessageModeSwitch>(writer, typedVal, SourceGenerationContext.Default.TwMessageModeSwitch); break;
                case TwMessageSetPassword typedVal:
                    JsonSerializer.Serialize<TwMessageSetPassword>(writer, typedVal, SourceGenerationContext.Default.TwMessageSetPassword); break;
                case TwMessageReleaseKey typedVal:
                    JsonSerializer.Serialize<TwMessageReleaseKey>(writer, typedVal, SourceGenerationContext.Default.TwMessageReleaseKey); break;
                case TwMessageAddExceptions typedVal:
                    JsonSerializer.Serialize<TwMessageAddExceptions>(writer, typedVal, SourceGenerationContext.Default.TwMessageAddExceptions); break;
                case TwMessageResetPassword typedVal:
                    JsonSerializer.Serialize<TwMessageResetPassword>(writer, typedVal, SourceGenerationContext.Default.TwMessageResetPassword); break;
                case TwMessageAutoLearnAllow typedVal:
                    JsonSerializer.Serialize<TwMessageAutoLearnAllow>(writer, typedVal, SourceGenerationContext.Default.TwMessageAutoLearnAllow); break;
                case TwMessageApplyDatabaseUpdate typedVal:
                    JsonSerializer.Serialize<TwMessageApplyDatabaseUpdate>(writer, typedVal, SourceGenerationContext.Default.TwMessageApplyDatabaseUpdate); break;
                case TwMessageSimple typedVal:
                    JsonSerializer.Serialize<TwMessageSimple>(writer, typedVal, SourceGenerationContext.Default.TwMessageSimple); break;
                case TwMessageQueueWildcardScan typedVal:
                    JsonSerializer.Serialize<TwMessageQueueWildcardScan>(writer, typedVal, SourceGenerationContext.Default.TwMessageQueueWildcardScan); break;
                case TwMessageDisplayPowerEvent typedVal:
                    JsonSerializer.Serialize<TwMessageDisplayPowerEvent>(writer, typedVal, SourceGenerationContext.Default.TwMessageDisplayPowerEvent); break;
                default:
                    throw new JsonException($"Tried to serialize unsupported type {value.GetType()}.");
            }
        }
    }

    [JsonConverter(typeof(TwMessageConverter))]
    public abstract record TwMessage : ISerializable<TwMessage>
    {
        [JsonPropertyOrder(-1)]
        public MessageType Type { get; }

        [JsonConstructor]
        public TwMessage(MessageType type)
        {
            Type = type;
        }

        public JsonTypeInfo<TwMessage> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.TwMessage;
        }
    }

    public record TwMessageComError : TwMessage
    {
        public static TwMessageComError Instance { get; } = new TwMessageComError();

        [JsonConstructor]
        public TwMessageComError() :
            base(MessageType.COM_ERROR)
        { }
    }

    public record TwMessageError : TwMessage
    {
        public static TwMessageError Instance { get; } = new TwMessageError();

        [JsonConstructor]
        public TwMessageError() :
            base(MessageType.RESPONSE_ERROR)
        { }
    }

    public record TwMessageLocked : TwMessage
    {
        public static TwMessageLocked Instance { get; } = new TwMessageLocked();

        [JsonConstructor]
        public TwMessageLocked() :
            base(MessageType.RESPONSE_LOCKED)
        { }
    }

    public record TwMessageGetSettings : TwMessage
    {
        public Guid Changeset { get; }
        public ServerConfiguration? Config { get; }
        public ServerState? State { get; }

        // A view or AutoLearn key (see CallerKeys). Without a valid one, the answer leaves the exceptions out
        // (ServerConfiguration.WithoutExceptions). Never in responses.
        public string? Authorization { get; }

        [JsonConstructor]
        public TwMessageGetSettings(Guid changeset, ServerConfiguration? config, ServerState? state, string? authorization = null) :
            base(MessageType.GET_SETTINGS)
        {
            Authorization = authorization;
            Changeset = changeset;
            Config = config;
            State = state;
        }

        public static TwMessageGetSettings CreateRequest(Guid clientChangeset, string? authorization = null)
        {
            return new TwMessageGetSettings(clientChangeset, null, null, authorization);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public TwMessageGetSettings CreateResponse(Guid serverChangeset, ServerConfiguration config, ServerState? state)
        {
            return new TwMessageGetSettings(serverChangeset, config, state);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public TwMessageGetSettings CreateResponse(Guid serverChangeset)
        {
            return new TwMessageGetSettings(serverChangeset, null, null);
        }
    }

    public record TwMessagePutSettings : TwMessage
    {
        public Guid Changeset { get; }
        public ServerConfiguration Config { get; }
        public ServerState? State { get; }
        public bool Warning { get; }

        // The password, when one is set and the service is locked (see PasswordLock.AuthorizationOf). Never in responses.
        public string? Authorization { get; }

        [JsonConstructor]
        public TwMessagePutSettings(Guid changeset, ServerConfiguration config, ServerState? state, bool warning, string? authorization = null) :
            base(MessageType.PUT_SETTINGS)
        {
            Changeset = changeset;
            Config = config;
            State = state;
            Warning = warning;
            Authorization = authorization;
        }

        // config: made from a copy the service gave, whose Revision it keeps (see ServerConfiguration.Revision).
        public static TwMessagePutSettings CreateRequest(ServerConfiguration config, string? authorization = null)
        {
            return new TwMessagePutSettings(Guid.Empty, config, null, false, authorization);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public TwMessagePutSettings CreateResponse(Guid serverChangeset, ServerConfiguration config, ServerState? state, bool warning)
        {
            return new TwMessagePutSettings(serverChangeset, config, state, warning);
        }
    }

    public record TwMessageGetProcessPath : TwMessage
    {
        public uint Pid { get; }
        public string Path { get; }

        [JsonConstructor]
        public TwMessageGetProcessPath(uint pid, string path) :
            base(MessageType.GET_PROCESS_PATH)
        {
            Pid = pid;
            Path = path;
        }

        public static TwMessageGetProcessPath CreateRequest(uint pid)
        {
            return new TwMessageGetProcessPath(pid, string.Empty);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public TwMessageGetProcessPath CreateResponse(string path)
        {
            return new TwMessageGetProcessPath(Pid, path);
        }
    }

    public record TwMessageReadFwLog : TwMessage
    {
        public FirewallLogEntry[] Entries { get; }

        // A view key (see CallerKeys); without a valid one the log is refused. Never in responses.
        public string? Authorization { get; }

        [JsonConstructor]
        public TwMessageReadFwLog(FirewallLogEntry[] entries, string? authorization = null) :
            base(MessageType.READ_FW_LOG)
        {
            Authorization = authorization;
            Entries = entries;
        }

        public static TwMessageReadFwLog CreateRequest(string? authorization)
        {
            return new TwMessageReadFwLog(Array.Empty<FirewallLogEntry>(), authorization);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public TwMessageReadFwLog CreateResponse(FirewallLogEntry[] entries)
        {
            return new TwMessageReadFwLog(entries);
        }
    }

    public record TwMessageReadAutoLearnPrompts : TwMessage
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
        public TwMessageReadAutoLearnPrompts(AutoLearnCandidate[] candidates, int pendingCount, string? authorization = null) :
            base(MessageType.READ_AUTOLEARN_PROMPTS)
        {
            Candidates = candidates ?? Array.Empty<AutoLearnCandidate>();
            PendingCount = Math.Max(0, pendingCount);
            Authorization = authorization;
        }

        public static TwMessageReadAutoLearnPrompts CreateRequest(string? autoLearnKey = null)
        {
            return new TwMessageReadAutoLearnPrompts(Array.Empty<AutoLearnCandidate>(), 0, autoLearnKey);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public TwMessageReadAutoLearnPrompts CreateResponse(AutoLearnCandidate[] candidates, int pendingCount)
        {
            return new TwMessageReadAutoLearnPrompts(candidates, pendingCount);
        }
    }

    public record TwMessageIsLocked : TwMessage
    {
        public bool LockedStatus { get; }

        [JsonConstructor]
        public TwMessageIsLocked(bool lockedStatus) :
            base(MessageType.IS_LOCKED)
        {
            LockedStatus = lockedStatus;
        }

        public static TwMessageIsLocked CreateRequest()
        {
            return new TwMessageIsLocked(false);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public TwMessageIsLocked CreateResponse(bool lockedStatus)
        {
            return new TwMessageIsLocked(lockedStatus);
        }
    }

    public record TwMessageUnlock : TwMessage
    {
        public string Password { get; }

        // In the response, during AutoLearn: a new AutoLearn key for the process that gave the password (see
        // TwMessageModeSwitch.AutoLearnKey), so that a controller whose key is missing, expired or was revoked can go on
        // answering prompts. Never in requests.
        public string? AutoLearnKey { get; }

        // What the caller is about to do, and in the response the key for it (null if it may not have one).
        public KeyPurpose Purpose { get; }
        public string? Key { get; }

        [JsonConstructor]
        public TwMessageUnlock(string password, string? autoLearnKey = null, KeyPurpose purpose = KeyPurpose.None, string? key = null) :
            base(MessageType.UNLOCK)
        {
            Password = password;
            AutoLearnKey = autoLearnKey;
            Purpose = purpose;
            Key = key;
        }

        public static TwMessageUnlock CreateRequest(string password, KeyPurpose purpose = KeyPurpose.None)
        {
            return new TwMessageUnlock(password, null, purpose);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public TwMessageUnlock CreateResponse(string? autoLearnKey = null, string? key = null)
        {
            return new TwMessageUnlock(string.Empty, autoLearnKey, Purpose, key);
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

    public record TwMessageReleaseKey : TwMessage
    {
        public string? Key { get; }

        [JsonConstructor]
        public TwMessageReleaseKey(string? key) :
            base(MessageType.RELEASE_KEY)
        {
            Key = key;
        }
    }

    public record TwMessageAddExceptions : TwMessage
    {
        // Only what the user just chose: the controller never sends the whole configuration for a tray action.
        public List<FirewallExceptionV3> Exceptions { get; }

        // The one-use key of this action. Never in responses.
        public string? Authorization { get; }

        [JsonConstructor]
        public TwMessageAddExceptions(List<FirewallExceptionV3> exceptions, string? authorization = null) :
            base(MessageType.ADD_EXCEPTIONS)
        {
            Exceptions = exceptions;
            Authorization = authorization;
        }

        public static TwMessageAddExceptions CreateRequest(List<FirewallExceptionV3> exceptions, string? key) => new(exceptions, key);
        public static TwMessageAddExceptions CreateResponse() => new(new List<FirewallExceptionV3>());
    }

    public record TwMessageModeSwitch : TwMessage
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
        public TwMessageModeSwitch(FirewallMode mode, string? authorization = null, string? autoLearnKey = null, bool saved = true) :
            base(MessageType.MODE_SWITCH)
        {
            Mode = mode;
            Authorization = authorization;
            AutoLearnKey = autoLearnKey;
            Saved = saved;
        }

        public static TwMessageModeSwitch CreateRequest(FirewallMode mode, string? authorization = null)
        {
            return new TwMessageModeSwitch(mode, authorization);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public TwMessageModeSwitch CreateResponse(FirewallMode mode, string? autoLearnKey = null, bool saved = true)
        {
            return new TwMessageModeSwitch(mode, null, autoLearnKey, saved);
        }
    }

    // AutoLearn's Allow for one prompt: the exceptions it grants, all for the prompt's application. The service applies
    // them only during AutoLearn, only for an application it queued a prompt for in this AutoLearn session, and only
    // with the AutoLearn key (or the password) when a password is set.
    public record TwMessageAutoLearnAllow : TwMessage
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
        public TwMessageAutoLearnAllow(string appPath, bool isInboundRequest, List<FirewallExceptionV3> exceptions, string? authorization = null,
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

        public static TwMessageAutoLearnAllow CreateRequest(string appPath, bool isInboundRequest, List<FirewallExceptionV3> exceptions, string? authorization)
        {
            return new TwMessageAutoLearnAllow(appPath, isInboundRequest, exceptions, authorization);
        }

        // The exceptions go back as the service stored them, pinned to the file it checked.
        public TwMessageAutoLearnAllow CreateResponse(Guid revisionBefore, Guid revisionAfter)
        {
            return new TwMessageAutoLearnAllow(AppPath, IsInboundRequest, Exceptions, null, revisionBefore, revisionAfter);
        }
    }

    // An administrator's reset of a forgotten password: the new password, without the current one. The service accepts it
    // only from an elevated administrator (StrongWallServer.RequiresAdministrator).
    public record TwMessageResetPassword : TwMessage
    {
        public string Password { get; }

        [JsonConstructor]
        public TwMessageResetPassword(string password) :
            base(MessageType.RESET_PASSPHRASE)
        {
            Password = password;
        }

        public static TwMessageResetPassword CreateRequest(string pwd)
        {
            return new TwMessageResetPassword(pwd);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public TwMessageResetPassword CreateResponse()
        {
            return new TwMessageResetPassword(string.Empty);
        }
    }

    public record TwMessageSetPassword : TwMessage
    {
        public string Password { get; }

        // The current password, when one is set and the service is locked (see PasswordLock.AuthorizationOf).
        public string? Authorization { get; }

        [JsonConstructor]
        public TwMessageSetPassword(string password, string? authorization = null) :
            base(MessageType.SET_PASSPHRASE)
        {
            Password = password;
            Authorization = authorization;
        }

        public static TwMessageSetPassword CreateRequest(string pwd, string? authorization = null)
        {
            return new TwMessageSetPassword(pwd, authorization);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public TwMessageSetPassword CreateResponse()
        {
            return new TwMessageSetPassword(string.Empty);
        }
    }

    public record TwMessageSimple : TwMessage
    {
        [JsonConstructor]
        public TwMessageSimple(MessageType type) :
            base(type)
        { }

        public static TwMessageSimple CreateRequest(MessageType type)
        {
            return new TwMessageSimple(type);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public TwMessageSimple CreateResponse()
        {
            return new TwMessageSimple(Type);
        }
    }

    // Applies the downloaded database that waits for the user's approval (see StrongWallServer.PendingDatabasePath).
    public record TwMessageApplyDatabaseUpdate : TwMessage
    {
        // The password, when one is set and the service is locked (see PasswordLock.AuthorizationOf). Never in responses.
        public string? Authorization { get; }

        [JsonConstructor]
        public TwMessageApplyDatabaseUpdate(string? authorization = null) :
            base(MessageType.APPLY_DATABASE_UPDATE)
        {
            Authorization = authorization;
        }

        public static TwMessageApplyDatabaseUpdate CreateRequest(string? authorization)
        {
            return new TwMessageApplyDatabaseUpdate(authorization);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public TwMessageApplyDatabaseUpdate CreateResponse()
        {
            // Named: a bare null would also fit the record's copy constructor.
            return new TwMessageApplyDatabaseUpdate(authorization: null);
        }
    }

    // A dropped-traffic notification carrying the Win32 file system path for wildcard evaluation.
    public record TwMessageQueueWildcardScan : TwMessage
    {
        public string AppPath { get; }

        [JsonConstructor]
        public TwMessageQueueWildcardScan(string appPath) :
            base(MessageType.QUEUE_WILDCARD_SCAN)
        {
            AppPath = appPath;
        }

        public static TwMessageQueueWildcardScan CreateRequest(string appPath)
        {
            return new TwMessageQueueWildcardScan(appPath);
        }

        public TwMessageQueueWildcardScan CreateResponse()
        {
            return new TwMessageQueueWildcardScan(AppPath);
        }
    }

    // What an automatic update check downloaded in the background. Only ever passed inside the service: it has no serialized
    // form, so it can neither be sent nor received through the pipe.
    internal record TwMessageUpdateDownloaded : TwMessage
    {
        public UpdateDescriptor Descriptor { get; }
        public byte[]? HostsFile { get; }       // null: up to date, or not downloaded
        public byte[]? DatabaseFile { get; }    // null: up to date, or not downloaded

        public TwMessageUpdateDownloaded(UpdateDescriptor descriptor, byte[]? hostsFile, byte[]? databaseFile) :
            base(MessageType.UPDATE_DOWNLOADED)
        {
            Descriptor = descriptor;
            HostsFile = hostsFile;
            DatabaseFile = databaseFile;
        }
    }

    public record TwMessageDisplayPowerEvent : TwMessage
    {
        public bool PowerOn { get; }

        [JsonConstructor]
        public TwMessageDisplayPowerEvent(bool powerOn) :
            base(MessageType.DISPLAY_POWER_EVENT)
        {
            PowerOn = powerOn;
        }

        public static TwMessageDisplayPowerEvent CreateRequest(bool powerOn)
        {
            return new TwMessageDisplayPowerEvent(powerOn);
        }

#pragma warning disable IDE0079 // Remove unnecessary suppression
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1822:Mark members as static")]
#pragma warning restore IDE0079 // Remove unnecessary suppression
        public TwMessageDisplayPowerEvent CreateResponse(bool powerOn)
        {
            return new TwMessageDisplayPowerEvent(powerOn);
        }
    }
}

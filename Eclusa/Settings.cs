using Eclusa.Utilities;
using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Runtime.Serialization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace Eclusa
{
    [DataContract(Namespace = "http://schemas.datacontract.org/2004/07/PKSoft")]
    public sealed class ControllerSettings : ISerializable<ControllerSettings>, IJsonOnDeserialized
    {
        // UI Customization
        [DataMember(EmitDefaultValue = false)]
        public string Language = "auto";
        [DataMember(EmitDefaultValue = false)]
        public string UiTheme = "auto";

        // Connections window
        [DataMember(EmitDefaultValue = false)]
        public System.Windows.Forms.FormWindowState ConnFormWindowState = System.Windows.Forms.FormWindowState.Normal;
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Point ConnFormWindowLoc = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Size ConnFormWindowSize = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public Dictionary<string, int> ConnFormColumnWidths = new();
        [DataMember(EmitDefaultValue = false)]
        public bool ConnFormShowConnections = true;
        [DataMember(EmitDefaultValue = false)]
        public bool ConnFormShowOpenPorts = false;
        [DataMember(EmitDefaultValue = false)]
        public bool ConnFormShowBlocked = false;

        // Processes window
        [DataMember(EmitDefaultValue = false)]
        public System.Windows.Forms.FormWindowState ProcessesFormWindowState = System.Windows.Forms.FormWindowState.Normal;
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Point ProcessesFormWindowLoc = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Size ProcessesFormWindowSize = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public Dictionary<string, int> ProcessesFormColumnWidths = new();

        // Services window
        [DataMember(EmitDefaultValue = false)]
        public System.Windows.Forms.FormWindowState ServicesFormWindowState = System.Windows.Forms.FormWindowState.Normal;
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Point ServicesFormWindowLoc = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Size ServicesFormWindowSize = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public Dictionary<string, int> ServicesFormColumnWidths = new();

        // UwpPackages window
        [DataMember(EmitDefaultValue = false)]
        public System.Windows.Forms.FormWindowState UwpPackagesFormWindowState = System.Windows.Forms.FormWindowState.Normal;
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Point UwpPackagesFormWindowLoc = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Size UwpPackagesFormWindowSize = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public Dictionary<string, int> UwpPackagesFormColumnWidths = new();

        // Manage window
        [DataMember(EmitDefaultValue = false)]
        public bool AskForExceptionDetails = false;
        [DataMember(EmitDefaultValue = false)]
        public int SettingsTabIndex;
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Point SettingsFormWindowLoc = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public System.Drawing.Size SettingsFormWindowSize = new(0, 0);
        [DataMember(EmitDefaultValue = false)]
        public Dictionary<string, int> SettingsFormAppListColumnWidths = new();

        // Hotkeys
        [DataMember(EmitDefaultValue = false)]
        public bool EnableGlobalHotkeys = true;

        // Whether Manage already offered this user to turn on "Require admin rights for changes" (an installation from
        // before it was on by default). Asked once; not an option the user edits.
        [DataMember(EmitDefaultValue = false)]
        public bool RequireAdminOffered = false;

        // Position and size of the windows without dedicated fields above, keyed by window (see WindowPlacement).
        [DataMember(EmitDefaultValue = false)]
        public Dictionary<string, SavedWindowPlacement> WindowPlacements = new();

        // Dots per inch of the screen the sizes and column widths above belong to; 0 if unknown (saved by 1.0.0).
        [DataMember(EmitDefaultValue = false)]
        public int LayoutDpi;

        /// <summary>
        /// Adapts the saved window sizes to the scale of the screen, which may have changed since they were saved: the
        /// text grows with it, and a window of the old size would cut it off.
        /// </summary>
        internal void ScaleLayouts(int dpi)
        {
            if (dpi <= 0)
                return;

            int old = LayoutDpi;
            LayoutDpi = dpi;
            if ((old <= 0) || (old == dpi))
                return;

            int Scale(int length) => (int)Math.Round((double)length * dpi / old);
            System.Drawing.Size ScaleSize(System.Drawing.Size size) => new(Scale(size.Width), Scale(size.Height));

            ConnFormWindowSize = ScaleSize(ConnFormWindowSize);
            ProcessesFormWindowSize = ScaleSize(ProcessesFormWindowSize);
            ServicesFormWindowSize = ScaleSize(ServicesFormWindowSize);
            UwpPackagesFormWindowSize = ScaleSize(UwpPackagesFormWindowSize);
            SettingsFormWindowSize = ScaleSize(SettingsFormWindowSize);
            foreach (var widths in new[] { ConnFormColumnWidths, ProcessesFormColumnWidths, ServicesFormColumnWidths, UwpPackagesFormColumnWidths, SettingsFormAppListColumnWidths })
            {
                foreach (string column in new List<string>(widths.Keys))
                    widths[column] = Scale(widths[column]);
            }
            foreach (SavedWindowPlacement? placement in WindowPlacements.Values)
            {
                if (placement is null)
                    continue;
                placement.Width = Scale(placement.Width);
                placement.Height = Scale(placement.Height);
            }
        }

        /// <summary>
        /// Takes the options the Manage window lets the user edit from <paramref name="edited"/> (its working copy),
        /// keeping every window layout already stored here. The working copy was taken when Manage opened, so its
        /// layouts are stale: the windows opened from Manage (pickers, exception editor) saved theirs here meanwhile.
        /// </summary>
        internal void ApplyUserOptionsFrom(ControllerSettings edited)
        {
            Language = edited.Language;
            UiTheme = edited.UiTheme;
            AskForExceptionDetails = edited.AskForExceptionDetails;
            EnableGlobalHotkeys = edited.EnableGlobalHotkeys;
            SettingsTabIndex = edited.SettingsTabIndex;
            NormalizeLanguage();
        }

        internal void NormalizeLanguage()
        {
            if (string.Equals(Language, "pt-BR", StringComparison.OrdinalIgnoreCase))
                Language = "pt-PT";
        }

        private void OnDeserializedCore()
        {
            ConnFormColumnWidths ??= new Dictionary<string, int>();
            ProcessesFormColumnWidths ??= new Dictionary<string, int>();
            ServicesFormColumnWidths ??= new Dictionary<string, int>();
            UwpPackagesFormColumnWidths ??= new Dictionary<string, int>();
            SettingsFormAppListColumnWidths ??= new Dictionary<string, int>();
            WindowPlacements ??= new Dictionary<string, SavedWindowPlacement>();
            NormalizeLanguage();
        }

        void IJsonOnDeserialized.OnDeserialized() => OnDeserializedCore();

        [OnDeserialized]
        private void OnDeserialized(StreamingContext sc) => OnDeserializedCore();

        internal static string FilePath => Path.Combine(AppPaths.UserDataPath, "ControllerConfig");

        internal void Save()
        {
            try
            {
                NormalizeLanguage();
                SerializationHelper.SerializeToFile(this, FilePath);
            }
            catch { }
        }

        internal static ControllerSettings Load()
        {
            ControllerSettings loaded;
            try
            {
                loaded = SerializationHelper.DeserializeFromFile(FilePath, new ControllerSettings());
                loaded.NormalizeLanguage();
            }
            catch
            {
                loaded = new ControllerSettings();
            }

            try { loaded.ScaleLayouts(Utils.GetScreenDpi()); }
            catch { }   // the windows then open with the sizes as they were saved
            return loaded;
        }

        public JsonTypeInfo<ControllerSettings> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.ControllerSettings;
        }
    }

    public static class PasswordLock
    {
        private const Pbkdf2.HashFunction PBKDF2_ALGO = Pbkdf2.HashFunction.SHA_256;
        private const int PBKDF2_SALT_LEN = 16;
        // Every change carries the password and is checked on its own, so this cost is paid once per change. OWASP's
        // 2023 figure for PBKDF2-HMAC-SHA256 is 600 000; older stored hashes are re-derived with this value on the next
        // successful check.
        internal const int PBKDF2_ITERATIONS = 512_000;
        private const int MAX_FREE_FAILED_ATTEMPTS = 5;
        // After the free attempts, each failure doubles the wait (2 s, 4 s, ... ) up to 15 minutes, so that guessing
        // through the pipe settles at about 100 attempts a day instead of thousands.
        internal const int MAX_BACKOFF_SECONDS = 900;
        private const int MAX_BACKOFF_EXPONENT = 10;

        /// <summary>
        /// The shortest password the service accepts when one is set or changed. A password set before this rule keeps
        /// working; the rule applies to the next change.
        /// </summary>
        internal const int MIN_PASSWORD_LENGTH = 10;

        internal static string PasswordFilePath { get; set; } = Path.Combine(AppPaths.AppDataPath, "pwd");

        // The failed attempts and the cooldown are kept next to the password, in a file only SYSTEM and administrators
        // can write, so that restarting the service (or the computer) does not give a guesser a fresh set of attempts.
        private static string RateLimitFilePath => PasswordFilePath + ".attempts";
        private const string RATE_LIMIT_FORMAT = "1";

        private static readonly object _SyncRoot = new();
        private static int _FailedAttempts;
        private static DateTime _CooldownUntilUtc = DateTime.MinValue;
        private static string? _RateLimitLoadedFrom;

        internal static int FailedAttempts
        {
            get { lock (_SyncRoot) { EnsureRateLimitLoadedLocked(); return _FailedAttempts; } }
        }

        internal static bool IsInCooldown
        {
            get { lock (_SyncRoot) { EnsureRateLimitLoadedLocked(); return IsInCooldownLocked(); } }
        }

        /// <summary>How long the current cooldown still lasts; zero when there is none.</summary>
        internal static TimeSpan CooldownRemaining
        {
            get
            {
                lock (_SyncRoot)
                {
                    EnsureRateLimitLoadedLocked();
                    return IsInCooldownLocked() ? (_CooldownUntilUtc - DateTime.UtcNow) : TimeSpan.Zero;
                }
            }
        }

        internal static void ResetRateLimit()
        {
            lock (_SyncRoot)
            {
                SetRateLimitLocked(0, DateTime.MinValue);
            }
        }

        /// <summary>Whether a password is long enough to be set: at least <see cref="MIN_PASSWORD_LENGTH"/> characters, not counting spaces at either end.</summary>
        internal static bool IsAcceptablePassword(string? password)
        {
            return (password is not null) && (password.Trim().Length >= MIN_PASSWORD_LENGTH);
        }

        private static bool IsInCooldownLocked()
        {
            DateTime now = DateTime.UtcNow;
            // A clock set back must not stretch the wait beyond its longest step.
            if (_CooldownUntilUtc > now.AddSeconds(MAX_BACKOFF_SECONDS))
                _CooldownUntilUtc = now.AddSeconds(MAX_BACKOFF_SECONDS);
            return now < _CooldownUntilUtc;
        }

        private static void EnsureRateLimitLoadedLocked()
        {
            string path = RateLimitFilePath;
            if (string.Equals(_RateLimitLoadedFrom, path, StringComparison.OrdinalIgnoreCase))
                return;

            _RateLimitLoadedFrom = path;
            _FailedAttempts = 0;
            _CooldownUntilUtc = DateTime.MinValue;
            try
            {
                if (!File.Exists(path))
                    return;

                string[] parts = File.ReadAllText(path, Encoding.UTF8).Trim().Split(';');
                if ((parts.Length != 3) || !string.Equals(parts[0], RATE_LIMIT_FORMAT, StringComparison.Ordinal))
                    return;

                if (int.TryParse(parts[1], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int failed))
                    _FailedAttempts = Math.Min(failed, 1_000_000);
                if (long.TryParse(parts[2], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long ticks)
                    && (ticks >= DateTime.MinValue.Ticks) && (ticks <= DateTime.MaxValue.Ticks))
                {
                    _CooldownUntilUtc = new DateTime(ticks, DateTimeKind.Utc);
                }
                _ = IsInCooldownLocked();   // Caps a cooldown that lies too far ahead.
            }
            catch (Exception e)
            {
                // Unreadable state counts as no failures: the cooldown is a brake, and the password check still applies.
                Utils.LogException(e, Utils.LOG_ID_SERVICE);
            }
        }

        private static void SetRateLimitLocked(int failedAttempts, DateTime cooldownUntilUtc)
        {
            EnsureRateLimitLoadedLocked();
            if ((failedAttempts == _FailedAttempts) && (cooldownUntilUtc == _CooldownUntilUtc))
                return;

            _FailedAttempts = failedAttempts;
            _CooldownUntilUtc = cooldownUntilUtc;

            string path = RateLimitFilePath;
            try
            {
                if (failedAttempts == 0)
                {
                    if (File.Exists(path))
                        File.Delete(path);
                    return;
                }

                string contents = string.Join(";",
                    RATE_LIMIT_FORMAT,
                    failedAttempts.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    cooldownUntilUtc.Ticks.ToString(System.Globalization.CultureInfo.InvariantCulture));
                FilesystemProtection.EnsureFile(path, UserAccess.None);
                using var fileUpdater = new AtomicFileUpdater(path);
                using (var stream = FilesystemProtection.CreateProtectedFile(fileUpdater.TemporaryFilePath, FileShare.None, UserAccess.None, System.Security.AccessControl.FileSystemRights.WriteData))
                {
                    using var writer = new StreamWriter(stream, Encoding.UTF8);
                    writer.Write(contents);
                }
                fileUpdater.Commit();
            }
            catch (Exception e)
            {
                // The state in memory still applies until the service restarts.
                Utils.LogException(e, Utils.LOG_ID_SERVICE);
            }
        }

        /// <summary>
        /// Whether the service is locked: always, when a password is set, AutoLearn included. Every change carries the
        /// password and is checked on its own (<see cref="Verify"/>), so there is never an unlocked window another
        /// program could use. AutoLearn's Allow carries instead the AutoLearn key, which only the controller that gave
        /// the password holds and which authorizes nothing else (see EclusaService.IsAuthorized).
        /// </summary>
        internal static bool IsLocked => HasPassword;

        internal static void SetPass(string password)
        {
            lock (_SyncRoot)
            {
                SetRateLimitLocked(0, DateTime.MinValue);

                if (string.IsNullOrEmpty(password))
                {
                    // If we have no password, delete password explicitly
                    if (File.Exists(PasswordFilePath))
                        File.Delete(PasswordFilePath);
                }
                else
                {
                    using var rng = RandomNumberGenerator.Create();
                    byte[] salt = new byte[PBKDF2_SALT_LEN];
                    rng.GetBytes(salt);

                    var hasher = new Pbkdf2(PBKDF2_ALGO, PBKDF2_ITERATIONS, salt, password);
                    FilesystemProtection.EnsureFile(PasswordFilePath, UserAccess.None);
                    using var fileUpdater = new AtomicFileUpdater(PasswordFilePath);
                    using (var pwdStream = FilesystemProtection.CreateProtectedFile(fileUpdater.TemporaryFilePath, FileShare.None, UserAccess.None, System.Security.AccessControl.FileSystemRights.WriteData))
                    {
                        using var pwdTextStream = new StreamWriter(pwdStream, Encoding.UTF8);
                        pwdTextStream.Write(hasher.ToString(Pbkdf2.StorageFormat.Tw370));
                    }
                    fileUpdater.Commit();
                }
            }
        }

        /// <summary>The wait after the given number of consecutive failures: none for the free attempts, then doubling up to <see cref="MAX_BACKOFF_SECONDS"/>.</summary>
        internal static int BackoffSecondsAfter(int failedAttempts)
        {
            if (failedAttempts < MAX_FREE_FAILED_ATTEMPTS)
                return 0;
            int exponent = Math.Min(failedAttempts - MAX_FREE_FAILED_ATTEMPTS + 1, MAX_BACKOFF_EXPONENT);
            return Math.Min(1 << exponent, MAX_BACKOFF_SECONDS);
        }

        private static void RegisterFailedAttemptLocked()
        {
            EnsureRateLimitLoadedLocked();
            int failed = (_FailedAttempts < int.MaxValue) ? (_FailedAttempts + 1) : _FailedAttempts;
            int delaySeconds = BackoffSecondsAfter(failed);
            DateTime cooldown = (delaySeconds > 0) ? DateTime.UtcNow.AddSeconds(delaySeconds) : _CooldownUntilUtc;
            SetRateLimitLocked(failed, cooldown);
        }

        /// <summary>Checks the password. Failed attempts count towards the cooldown.</summary>
        internal static bool Verify(string? password)
        {
            lock (_SyncRoot)
            {
                return VerifyLocked(password);
            }
        }

        private static bool VerifyLocked(string? password)
        {
            if (!HasPassword)
            {
                SetRateLimitLocked(0, DateTime.MinValue);
                return true;
            }

            EnsureRateLimitLoadedLocked();
            if (IsInCooldownLocked())
            {
                return false;
            }

            if (password is null)
            {
                RegisterFailedAttemptLocked();
                return false;
            }

            try
            {
                var storedHash = File.ReadAllText(PasswordFilePath, Encoding.UTF8).Trim();
                bool hashNeedsUpgrade = false;
                bool isPreHashedFormat = false;
                Pbkdf2 hasher;

                if (storedHash.StartsWith("Rfc2898-TWv370;", StringComparison.Ordinal))
                {
                    hasher = Pbkdf2.Parse(storedHash, Pbkdf2.StorageFormat.Tw370);
                }
                else if (storedHash.StartsWith("Rfc2898-TWv352;", StringComparison.Ordinal))
                {
                    hasher = Pbkdf2.Parse(storedHash, Pbkdf2.StorageFormat.Tw352);
                    hashNeedsUpgrade = true;
                    isPreHashedFormat = true;
                }
                else
                {
                    hasher = Pbkdf2.Parse(storedHash, Pbkdf2.StorageFormat.Legacy);
                    hashNeedsUpgrade = true;
                    isPreHashedFormat = true;
                }

                bool matched;
                if (!isPreHashedFormat)
                {
                    matched = hasher.IsHashOf(password);
                }
                else
                {
                    // Pre-3.7.0 clients pre-hashed the user's passphrase with unsalted SHA-256 hex before PBKDF2.
                    string legacyClientSha256 = Hasher.HashString(password);
                    matched = hasher.IsHashOf(legacyClientSha256);
                }

                if (!matched)
                {
                    RegisterFailedAttemptLocked();
                    return false;
                }

                SetRateLimitLocked(0, DateTime.MinValue);

                // Upgrade stored hash to Tw370 (or newer parameters) automatically upon a successful check
                hashNeedsUpgrade = hashNeedsUpgrade ||
                    (PBKDF2_ITERATIONS != hasher.Iterations) ||
                    (PBKDF2_ALGO != hasher.Algorithm);

                if (hashNeedsUpgrade)
                {
                    try { SetPass(password); } catch { }
                }

                return true;
            }
            catch
            {
                RegisterFailedAttemptLocked();
                return false;
            }
        }

        internal static bool HasPassword
        {
            get
            {
                lock (_SyncRoot)
                {
                    if (!File.Exists(PasswordFilePath))
                        return false;

                    var fi = new FileInfo(PasswordFilePath);
                    return (fi.Length != 0);
                }
            }
        }

        /// <summary>
        /// The password a change request carries, for the service to check while it is locked; for AutoLearn's Allow,
        /// the AutoLearn key (or the password). Requests that do not change the configuration carry none.
        /// </summary>
        internal static string? AuthorizationOf(PipeMessage msg)
        {
            return msg switch
            {
                PipeMessagePutSettings putSettings => putSettings.Authorization,
                PipeMessageModeSwitch modeSwitch => modeSwitch.Authorization,
                PipeMessageSetPassword setPassword => setPassword.Authorization,
                PipeMessageAutoLearnAllow autoLearnAllow => autoLearnAllow.Authorization,
                PipeMessageApplyDatabaseUpdate applyDatabase => applyDatabase.Authorization,
                PipeMessageAddExceptions addExceptions => addExceptions.Authorization,
                _ => null,
            };
        }

        /// <summary>
        /// Whether a privileged change passes while no password is set. The password is what tells the user's changes from
        /// another program's, so without one nothing that could open access is accepted: only setting the first password
        /// (who may set it is EclusaServer.RequiresAdministrator's rule), stopping the service and the manual update
        /// window (administrators), locking, and mode switches that can only restrict.
        /// </summary>
        internal static bool IsAllowedWithoutPassword(MessageType type, FirewallMode currentMode, FirewallMode? requestedMode, bool callerIsAdmin)
        {
            switch (type)
            {
                case MessageType.LOCK:
                case MessageType.SET_PASSPHRASE:
                    return true;
                case MessageType.STOP_SERVICE:
                case MessageType.SELF_UPDATE_WINDOW:
                case MessageType.RESET_PASSPHRASE:
                    return callerIsAdmin;
                case MessageType.MODE_SWITCH:
                    return IsRestrictingModeSwitch(currentMode, requestedMode);
                default:
                    return false;
            }
        }

        // A switch that cannot give any program more access than it has: to Block all from anything, or to Normal from
        // AutoLearn or Normal (AutoLearn blocks exactly like Normal). From Block all, Normal opens the exceptions again.
        internal static bool IsRestrictingModeSwitch(FirewallMode currentMode, FirewallMode? requestedMode)
        {
            return (requestedMode == FirewallMode.BlockAll)
                || ((requestedMode == FirewallMode.Normal)
                    && ((currentMode == FirewallMode.Learning) || (currentMode == FirewallMode.Normal)));
        }

        /// <summary>
        /// Privileged requests the service accepts while locked, because they can only restrict access or are the
        /// administrator's way out: LOCK; a mode switch that opens nothing (<see cref="IsRestrictingModeSwitch"/>), so that
        /// blocking in a hurry never waits for the password; and stopping the service by an administrator, which uninstall
        /// needs so that a forgotten password can be recovered by uninstalling and reinstalling. Stopping does not open
        /// the network: the WFP filters are persistent and stay in force until uninstall removes them. Also an
        /// administrator's manual update check, which opens only Eclusa's own HTTPS rule, for a few minutes, and only
        /// for Eclusa processes holding the Administrators group. And an administrator's reset of a forgotten password,
        /// which keeps the settings (uninstalling deletes them) and opens nothing.
        /// </summary>
        internal static bool IsAllowedWhileLocked(MessageType type, FirewallMode currentMode, FirewallMode? requestedMode, bool callerIsAdmin)
        {
            switch (type)
            {
                case MessageType.LOCK:
                    return true;
                case MessageType.MODE_SWITCH:
                    return IsRestrictingModeSwitch(currentMode, requestedMode);
                case MessageType.STOP_SERVICE:
                case MessageType.SELF_UPDATE_WINDOW:
                case MessageType.RESET_PASSPHRASE:
                    return callerIsAdmin;
                default:
                    return false;
            }
        }
    }

    [DataContract(Namespace = "http://schemas.datacontract.org/2004/07/PKSoft")]
    public sealed class ConfigContainer : ISerializable<ConfigContainer>
    {
        [DataMember(EmitDefaultValue = false)]
        public ServerConfiguration Service;
        [DataMember(EmitDefaultValue = false)]
        public ControllerSettings Controller;

        public ConfigContainer()
        {
            Service = new ServerConfiguration();
            Controller = new ControllerSettings();
        }

        public ConfigContainer(ServerConfiguration server, ControllerSettings client)
        {
            Service = server;
            Controller = client;
        }

        public JsonTypeInfo<ConfigContainer> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.ConfigContainer;
        }

        // The settings in a file the user chose. Any JSON object can be read as this class, with what it lacks left empty,
        // so only one that has all that Manage and the service need counts as exported settings. Throws for anything else.
        internal static ConfigContainer Import(string filePath)
        {
            ConfigContainer imported = SerializationHelper.DeserializeFromFile(filePath, new ConfigContainer());

            static bool IsWhole(ServerProfileConfiguration? profile) =>
                !string.IsNullOrEmpty(profile?.ProfileName)
                && (profile!.SpecialExceptions is not null) && !profile.SpecialExceptions.Contains(null!)
                && (profile.AppExceptions is not null) && profile.AppExceptions.TrueForAll(ex => (ex?.Subject is not null) && (ex.Policy is not null));

            ServerConfiguration? service = imported.Service;
            if (string.IsNullOrEmpty(service?.ActiveProfileName) || (service!.Blocklists is null) || (service.Profiles is null) || !service.Profiles.TrueForAll(IsWhole))
                throw new InvalidDataException("Not a file with exported settings.");

            service.Normalize();
            imported.Controller ??= new ControllerSettings();
            imported.Controller.NormalizeLanguage();
            return imported;
        }
    }

    internal static class ActiveConfig
    {
        [AllowNull]
        internal static ServerConfiguration Service = null;
        [AllowNull]
        internal static ControllerSettings Controller = null;
    }
}

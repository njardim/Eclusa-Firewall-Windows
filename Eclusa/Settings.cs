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
    public sealed class ControllerSettings : ISerializable<ControllerSettings>, IJsonOnDeserialized
    {
        // UI Customization
        public string Language = "auto";
        public string UiTheme = "auto";

        // Connections window
        public System.Windows.Forms.FormWindowState ConnFormWindowState = System.Windows.Forms.FormWindowState.Normal;
        public System.Drawing.Point ConnFormWindowLoc = new(0, 0);
        public System.Drawing.Size ConnFormWindowSize = new(0, 0);
        public Dictionary<string, int> ConnFormColumnWidths = new();
        public bool ConnFormShowConnections = true;
        public bool ConnFormShowOpenPorts = false;
        public bool ConnFormShowBlocked = false;

        // Processes window
        public System.Windows.Forms.FormWindowState ProcessesFormWindowState = System.Windows.Forms.FormWindowState.Normal;
        public System.Drawing.Point ProcessesFormWindowLoc = new(0, 0);
        public System.Drawing.Size ProcessesFormWindowSize = new(0, 0);
        public Dictionary<string, int> ProcessesFormColumnWidths = new();

        // Services window
        public System.Windows.Forms.FormWindowState ServicesFormWindowState = System.Windows.Forms.FormWindowState.Normal;
        public System.Drawing.Point ServicesFormWindowLoc = new(0, 0);
        public System.Drawing.Size ServicesFormWindowSize = new(0, 0);
        public Dictionary<string, int> ServicesFormColumnWidths = new();

        // UwpPackages window
        public System.Windows.Forms.FormWindowState UwpPackagesFormWindowState = System.Windows.Forms.FormWindowState.Normal;
        public System.Drawing.Point UwpPackagesFormWindowLoc = new(0, 0);
        public System.Drawing.Size UwpPackagesFormWindowSize = new(0, 0);
        public Dictionary<string, int> UwpPackagesFormColumnWidths = new();

        // Manage window
        public bool AskForExceptionDetails = false;
        public int SettingsTabIndex;
        public System.Drawing.Point SettingsFormWindowLoc = new(0, 0);
        public System.Drawing.Size SettingsFormWindowSize = new(0, 0);
        public Dictionary<string, int> SettingsFormAppListColumnWidths = new();

        // Hotkeys
        public bool EnableGlobalHotkeys = true;

        // Whether Manage already offered this user to turn on "Require admin rights for changes" (an installation from
        // before it was on by default). Asked once; not an option the user edits.
        public bool RequireAdminOffered = false;

        // Whether that offer was made again since this user's tray runs without elevation (an administrator who said no
        // while it ran elevated, where the password was out of reach of the user's other programs). Not edited by the user.
        public bool RequireAdminOfferedWithoutElevation = false;

        // Position and size of the windows without dedicated fields above, keyed by window (see WindowPlacement).
        public Dictionary<string, SavedWindowPlacement> WindowPlacements = new();

        // Dots per inch of the screen the sizes and column widths above belong to; 0 if unknown (saved by 1.0.0).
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

    /// <summary>Who gave a password, as the kernel told the service on the pipe: whether elevated, and its process and session.</summary>
    internal readonly record struct PasswordCaller(bool Elevated, uint? ProcessId, uint? SessionId);

    internal enum PasswordCheck
    {
        Right,
        Wrong,
        /// <summary>Not checked: too many wrong passwords in a row came from callers like this one just before.</summary>
        CoolingDown,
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
        // Wrong passwords are counted apart for callers without elevation and for elevated ones, so that a program without
        // elevation that keeps guessing never holds back the password given to an elevated Eclusa: the way out through the
        // Windows prompt stays open. An elevated caller has no need to guess (it can reset the password or stop the
        // service), so its count is a brake on mistakes only, and is kept in memory; the count without elevation is kept
        // in a file, so that a restart gives no fresh attempts.
        private static int _FailedAttempts;
        private static DateTime _CooldownUntilUtc = DateTime.MinValue;
        private static int _ElevatedFailedAttempts;
        private static DateTime _ElevatedCooldownUntilUtc = DateTime.MinValue;
        // The cooldowns whose refusals were logged: once each, since a flood of them would push every other entry out of
        // the service's log.
        private static DateTime _CooldownLogged = DateTime.MinValue;
        private static DateTime _ElevatedCooldownLogged = DateTime.MinValue;
        private static string? _RateLimitLoadedFrom;

        /// <summary>Wrong passwords in a row from callers without elevation.</summary>
        internal static int FailedAttempts
        {
            get { lock (_SyncRoot) { EnsureRateLimitLoadedLocked(); return _FailedAttempts; } }
        }

        /// <summary>Whether callers without elevation are in a cooldown.</summary>
        internal static bool IsInCooldown
        {
            get { lock (_SyncRoot) { EnsureRateLimitLoadedLocked(); return CooldownLeftLocked(elevated: false, DateTime.UtcNow) > TimeSpan.Zero; } }
        }

        /// <summary>How long the cooldown of callers without elevation still lasts; zero when there is none.</summary>
        internal static TimeSpan CooldownRemaining
        {
            get { lock (_SyncRoot) { EnsureRateLimitLoadedLocked(); return CooldownLeftLocked(elevated: false, DateTime.UtcNow); } }
        }

        /// <summary>Wrong passwords in a row from elevated callers.</summary>
        internal static int ElevatedFailedAttempts
        {
            get { lock (_SyncRoot) { return _ElevatedFailedAttempts; } }
        }

        /// <summary>Whether elevated callers are in a cooldown.</summary>
        internal static bool ElevatedIsInCooldown
        {
            get { lock (_SyncRoot) { return CooldownLeftLocked(elevated: true, DateTime.UtcNow) > TimeSpan.Zero; } }
        }

        /// <summary>Clears both counts.</summary>
        internal static void ResetRateLimit()
        {
            lock (_SyncRoot)
            {
                ClearCountsLocked();
            }
        }

        /// <summary>Whether a password is long enough to be set: at least <see cref="MIN_PASSWORD_LENGTH"/> characters, not counting spaces at either end.</summary>
        internal static bool IsAcceptablePassword(string? password)
        {
            return (password is not null) && (password.Trim().Length >= MIN_PASSWORD_LENGTH);
        }

        /// <summary>The end of a cooldown, brought back to at most the longest step from now: a clock set back must not stretch the wait.</summary>
        internal static DateTime CappedCooldown(DateTime untilUtc, DateTime nowUtc)
        {
            DateTime longest = nowUtc.AddSeconds(MAX_BACKOFF_SECONDS);
            return (untilUtc > longest) ? longest : untilUtc;
        }

        /// <summary>Whether a cooldown ending at <paramref name="untilUtc"/> still lasts at <paramref name="nowUtc"/>, never more than the longest step.</summary>
        internal static bool IsCoolingDown(DateTime untilUtc, DateTime nowUtc)
        {
            return nowUtc < CappedCooldown(untilUtc, nowUtc);
        }

        /// <summary>The end of the cooldown after the <paramref name="failed"/>-th wrong password in a row: none added during the free attempts.</summary>
        internal static DateTime CooldownAfterFailure(int failed, DateTime previousUntilUtc, DateTime nowUtc)
        {
            int delaySeconds = BackoffSecondsAfter(failed);
            return (delaySeconds > 0) ? nowUtc.AddSeconds(delaySeconds) : previousUntilUtc;
        }

        private static TimeSpan CooldownLeftLocked(bool elevated, DateTime nowUtc)
        {
            DateTime until = CappedCooldown(elevated ? _ElevatedCooldownUntilUtc : _CooldownUntilUtc, nowUtc);
            if (elevated)
                _ElevatedCooldownUntilUtc = until;
            else
                _CooldownUntilUtc = until;
            return (nowUtc < until) ? (until - nowUtc) : TimeSpan.Zero;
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
                _ = CooldownLeftLocked(elevated: false, DateTime.UtcNow);   // Caps a cooldown that lies too far ahead.
            }
            catch (Exception e)
            {
                // Unreadable state counts as no failures: the cooldown is a brake, and the password check still applies.
                Utils.LogException(e, Utils.LOG_ID_SERVICE);
            }
        }

        private static void ClearCountsLocked()
        {
            SetRateLimitLocked(0, DateTime.MinValue);
            _ElevatedFailedAttempts = 0;
            _ElevatedCooldownUntilUtc = DateTime.MinValue;
        }

        private static void SetCountLocked(bool elevated, int failedAttempts, DateTime cooldownUntilUtc)
        {
            if (elevated)
            {
                _ElevatedFailedAttempts = failedAttempts;
                _ElevatedCooldownUntilUtc = cooldownUntilUtc;
            }
            else
            {
                SetRateLimitLocked(failedAttempts, cooldownUntilUtc);
            }
        }

        // The count of callers without elevation, written to its file.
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
        /// the password holds and which authorizes nothing else (see EclusaServer.Authorize).
        /// </summary>
        internal static bool IsLocked => HasPassword;

        /// <summary>Sets, changes or resets the password (an empty one deletes it), and clears both counts.</summary>
        internal static void SetPass(string password)
        {
            lock (_SyncRoot)
            {
                ClearCountsLocked();

                if (string.IsNullOrEmpty(password))
                {
                    // If we have no password, delete password explicitly
                    if (File.Exists(PasswordFilePath))
                        File.Delete(PasswordFilePath);
                }
                else
                {
                    WriteHashLocked(password);
                }
            }
        }

        private static void WriteHashLocked(string password)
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
                pwdTextStream.Write(hasher.ToStorageString());
            }
            fileUpdater.Commit();
        }

        /// <summary>The wait after the given number of consecutive failures: none for the free attempts, then doubling up to <see cref="MAX_BACKOFF_SECONDS"/>.</summary>
        internal static int BackoffSecondsAfter(int failedAttempts)
        {
            if (failedAttempts < MAX_FREE_FAILED_ATTEMPTS)
                return 0;
            int exponent = Math.Min(failedAttempts - MAX_FREE_FAILED_ATTEMPTS + 1, MAX_BACKOFF_EXPONENT);
            return Math.Min(1 << exponent, MAX_BACKOFF_SECONDS);
        }

        private static void RegisterFailedAttemptLocked(bool elevated)
        {
            EnsureRateLimitLoadedLocked();
            int previous = elevated ? _ElevatedFailedAttempts : _FailedAttempts;
            DateTime previousUntil = elevated ? _ElevatedCooldownUntilUtc : _CooldownUntilUtc;
            int failed = (previous < int.MaxValue) ? (previous + 1) : previous;
            SetCountLocked(elevated, failed, CooldownAfterFailure(failed, previousUntil, DateTime.UtcNow));
        }

        /// <summary>Checks the password, as given by a caller without elevation. Failed attempts count towards its cooldown.</summary>
        internal static bool Verify(string? password)
        {
            return Check(password, default, out _) == PasswordCheck.Right;
        }

        /// <summary>
        /// Checks the password given by <paramref name="caller"/>. A wrong password counts only towards the cooldown of the
        /// callers with the same elevation, and a right one clears only that count. During that cooldown nothing is
        /// checked: <paramref name="retryAfter"/> says for how long.
        /// </summary>
        internal static PasswordCheck Check(string? password, PasswordCaller caller, out TimeSpan retryAfter)
        {
            lock (_SyncRoot)
            {
                return CheckLocked(password, caller, out retryAfter);
            }
        }

        private static PasswordCheck CheckLocked(string? password, PasswordCaller caller, out TimeSpan retryAfter)
        {
            retryAfter = TimeSpan.Zero;
            if (!HasPassword)
            {
                ClearCountsLocked();
                return PasswordCheck.Right;
            }

            bool elevated = caller.Elevated;
            EnsureRateLimitLoadedLocked();
            TimeSpan left = CooldownLeftLocked(elevated, DateTime.UtcNow);
            if (left > TimeSpan.Zero)
            {
                retryAfter = left;
                DateTime until = elevated ? _ElevatedCooldownUntilUtc : _CooldownUntilUtc;
                if ((elevated ? _ElevatedCooldownLogged : _CooldownLogged) != until)
                {
                    if (elevated)
                        _ElevatedCooldownLogged = until;
                    else
                        _CooldownLogged = until;
                    LogRefusal("too many wrong passwords just before, so none is checked until the wait is over", caller);
                }
                return PasswordCheck.CoolingDown;
            }

            if (password is null)
            {
                RegisterFailedAttemptLocked(elevated);
                LogRefusal("none was given", caller);
                return PasswordCheck.Wrong;
            }

            try
            {
                var storedHash = File.ReadAllText(PasswordFilePath, Encoding.UTF8).Trim();
                Pbkdf2 hasher = Pbkdf2.Parse(storedHash);
                if (!hasher.IsHashOf(password))
                {
                    RegisterFailedAttemptLocked(elevated);
                    LogRefusal("it is not the password", caller);
                    return PasswordCheck.Wrong;
                }

                SetCountLocked(elevated, 0, DateTime.MinValue);

                // Stored with other parameters: stored again with the current ones, now that the password is known. The
                // other count stays: the password did not change.
                if ((PBKDF2_ITERATIONS != hasher.Iterations) || (PBKDF2_ALGO != hasher.Algorithm))
                {
                    try { WriteHashLocked(password); } catch { }
                }

                return PasswordCheck.Right;
            }
            catch (Exception e)
            {
                RegisterFailedAttemptLocked(elevated);
                LogRefusal($"it could not be checked ({e.GetType().Name}: {e.Message})", caller);
                return PasswordCheck.Wrong;
            }
        }

        // Each refusal is logged with its reason and who gave the password (never anything about the password itself): a
        // refused password the user typed correctly would otherwise leave no trace, and the log tells which program keeps
        // guessing.
        private static void LogRefusal(string why, PasswordCaller caller)
        {
            bool elevated = caller.Elevated;
            string? path = caller.ProcessId is uint pid ? Utils.GetPathAndSessionOfProcess(pid).Path : null;
            int failed = elevated ? _ElevatedFailedAttempts : _FailedAttempts;
            TimeSpan left = CooldownLeftLocked(elevated, DateTime.UtcNow);
            string wait = (left > TimeSpan.Zero)
                ? FormattableString.Invariant($" The next password from such a caller is checked in {Math.Ceiling(left.TotalSeconds):0} s.")
                : string.Empty;
            Utils.Log(FormattableString.Invariant($"A password was refused: {why}. Given by {DescribeCaller(caller, path)}. Failed tries in a row {(elevated ? "by elevated callers" : "without elevation")}: {failed}.{wait}"), Utils.LOG_ID_SERVICE);
        }

        /// <summary>The caller of a refused password, for the service's log: process and program, session, elevation.</summary>
        internal static string DescribeCaller(PasswordCaller caller, string? path)
        {
            string process = caller.ProcessId is uint pid
                ? (string.IsNullOrEmpty(path) ? FormattableString.Invariant($"process {pid}") : FormattableString.Invariant($"process {pid} ({path})"))
                : "an unknown process";
            string session = caller.SessionId is uint sid ? FormattableString.Invariant($"session {sid}") : "an unknown session";
            return $"{process}, {session}, {(caller.Elevated ? "elevated" : "without elevation")}";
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

    public sealed class ConfigContainer : ISerializable<ConfigContainer>
    {
        public ServerConfiguration Service;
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

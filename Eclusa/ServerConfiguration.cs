using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace Eclusa
{
    public enum FirewallMode
    {
        Normal,
        BlockAll,
        [Obsolete("Retired: it allowed every program's outbound traffic. Kept so that older configurations load; see FirewallModes.")]
        AllowOutgoing,
        [Obsolete("Retired: it allowed all traffic. Kept so that older configurations load; see FirewallModes.")]
        Disabled,
        Learning,
        Unknown = 100
    }

    // The modes Eclusa offers: Normal, Block all and AutoLearn, which all block what no exception allows. "Allow
    // outgoing" and "Disable firewall" were retired because they allowed traffic for every program, and so was the
    // "Allow local subnet" option (ServerProfileConfiguration.AllowLocalSubnet); a program that needs only the local
    // network gets an exception restricted to it. The retired values stay so that an older configuration still loads:
    // ServerConfiguration.ClearRetiredModes turns them off, and the service switches to no mode but these.
    internal static class FirewallModes
    {
        internal static bool IsSelectable(FirewallMode mode)
        {
            return (mode == FirewallMode.Normal) || (mode == FirewallMode.BlockAll) || (mode == FirewallMode.Learning);
        }
    }

    public sealed class BlockListSettings
    {
        public bool EnableBlocklists = false;

        public bool EnablePortBlocklist = false;

        public bool EnableHostsBlocklist = false;
    }

    /// <summary>What happens to the exceptions a program already has when another one is added for it.</summary>
    internal enum ExceptionAddMode
    {
        /// <summary>They stay, a block included, and the program gets what the new one adds. For what is added without the
        /// user seeing or choosing the program's exception as a whole: AutoLearn, detected programs, a wildcard's copies.</summary>
        Extend,

        /// <summary>The user picked the program to allow it: as Extend, but a block they set before gives way.</summary>
        Allow,

        /// <summary>The user set the exception in its form: it takes the place of the others, so that the program gets what
        /// the form says and nothing else.</summary>
        Replace
    }

    public sealed class ServerProfileConfiguration
    {
        public string ProfileName { get; set; } = string.Empty;

        public List<string> SpecialExceptions { get; set; } = new List<string>();

        // Retired (see FirewallModes): read from older configurations only to be turned off by ClearRetiredModes.
        [Obsolete("Retired: it allowed the local network for every program. See FirewallModes.")]
        public bool AllowLocalSubnet { get; set; } = false;

        public List<FirewallExceptionV3> AppExceptions { get; set; } = new List<FirewallExceptionV3>();

        public bool DisplayOffBlock { get; set; } = false;

        public ServerProfileConfiguration()
        { }

        public ServerProfileConfiguration(string name)
        {
            ProfileName = name;
        }

        public bool HasSpecialException(string name)
        {
            foreach (string appName in SpecialExceptions)
            {
                if (string.Equals(name, appName, StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return false;
        }

        public void AddExceptions(IList<FirewallExceptionV3> newList)
        {
            AddExceptions(newList, ExceptionAddMode.Extend);
        }

        internal void AddExceptions(IList<FirewallExceptionV3> newList, ExceptionAddMode mode)
        {
            // Dedup the list of new exceptions within itself, before adding them.
            var added = new List<FirewallExceptionV3>(newList);
            DedupExceptions(added);

            foreach (FirewallExceptionV3 newer in added)
            {
                // The user allows the program as it is now. An exception that still stands beside the new one (see Union)
                // goes on for that file too, rather than for the one it was given to, as when both become one.
                if ((newer.Pin is null) && (newer.Policy is not HardBlockPolicy))
                {
                    foreach (FirewallExceptionV3 older in AppExceptions)
                    {
                        if (IsPermanentPairForSameSubject(older, newer))
                            older.Pin = null;
                    }
                }

                AddException(AppExceptions, newer, mode);
            }
        }

        public void Normalize()
        {
            DedupExceptions(AppExceptions);
        }

        /// <summary>
        /// Dates exceptions a controller adds (a tray action) as made now, by the service's clock, whatever date they carry:
        /// a temporary exception lasts what the user chose from when the service got it. newIds: give them Ids of the
        /// service's own as well, so that nothing the controller named can be superseded by them.
        /// </summary>
        internal static void DateAsNew(IEnumerable<FirewallExceptionV3> added, DateTime utcNow, bool newIds)
        {
            foreach (FirewallExceptionV3 ex in added)
            {
                if (ex is null)
                    continue;
                ex.CreationDate = utcNow;
                if (newIds)
                    ex.RegenerateId();
            }
        }

        /// <summary>
        /// Dates the exceptions of a whole configuration a controller sends (Manage's OK, an import, a tray option). One the
        /// service already holds (the same Id, program and timer) keeps the service's date; any other keeps its own if it is
        /// not later than now, and is dated now otherwise. A controller can thus make an exception older, which only
        /// shortens a temporary one, but never extend one or date it in the future.
        /// </summary>
        internal static void DateFromController(IEnumerable<FirewallExceptionV3> incoming, IEnumerable<FirewallExceptionV3> current, DateTime utcNow)
        {
            ILookup<Guid, FirewallExceptionV3> held = current.Where(ex => ex?.Subject is not null).ToLookup(ex => ex.Id);
            foreach (FirewallExceptionV3 ex in incoming)
            {
                if (ex?.Subject is null)
                    continue;
                FirewallExceptionV3? same = held[ex.Id].FirstOrDefault(had => had.Subject.Equals(ex.Subject) && (had.Timer == ex.Timer));
                if (same is not null)
                    ex.CreationDate = same.CreationDate;
                else if (ex.CreationDate > utcNow)
                    ex.CreationDate = utcNow;
            }
        }

        private static void DedupExceptions(List<FirewallExceptionV3> exceptions)
        {
            // From the oldest to the newest, so that the newer of two versions of an exception stays.
            var oldestFirst = exceptions.OrderBy(ex => ex.CreationDate).ToList();
            exceptions.Clear();
            foreach (FirewallExceptionV3 ex in oldestFirst)
                AddException(exceptions, ex, ExceptionAddMode.Extend);
        }

        private static void AddException(List<FirewallExceptionV3> exceptions, FirewallExceptionV3 newer, ExceptionAddMode mode)
        {
            for (int i = exceptions.Count - 1; i >= 0; --i)
            {
                if (TakesPlaceOf(newer, exceptions[i], mode))
                    exceptions.RemoveAt(i);
            }
            exceptions.Add(newer);
        }

        private static bool IsPermanentPairForSameSubject(FirewallExceptionV3 a, FirewallExceptionV3 b)
        {
            return (a.Timer == AppExceptionTimer.Permanent) && (b.Timer == AppExceptionTimer.Permanent) && a.Subject.Equals(b.Subject);
        }

        // Whether the older exception goes now that the newer one is there. The newer one gets what it must keep of it.
        private static bool TakesPlaceOf(FirewallExceptionV3 newer, FirewallExceptionV3 older, ExceptionAddMode mode)
        {
            if (!older.Subject.Equals(newer.Subject))
                return false;
            // An edit keeps the Id of the exception it was made from (the notice after an Allow, Manage's form) and
            // completely supersedes it. Never across programs: the Id comes from the controller, so another program's
            // exception, a block included, is never removed by an Id.
            if (older.Id == newer.Id)
                return true;

            bool olderBlocks = older.Policy is HardBlockPolicy;
            bool newerBlocks = newer.Policy is HardBlockPolicy;

            // A temporary exception never ends a permanent one, which is in force again after it. While it lasts, it
            // counts more than a permanent block (see WithoutSuspendedBlocks).
            bool endsOlder = (newer.Timer == AppExceptionTimer.Permanent) || (older.Timer != AppExceptionTimer.Permanent);

            if (mode == ExceptionAddMode.Replace)
            {
                if (!endsOlder)
                    return false;

                // The form shows neither of these from the exception it replaces, so the user did not choose to lose them.
                if (!olderBlocks && !newerBlocks)
                {
                    newer.WildcardPattern ??= older.WildcardPattern;
                    newer.PinExactFile |= older.PinExactFile;
                }
                return true;
            }

            if ((mode == ExceptionAddMode.Allow) && olderBlocks && !newerBlocks)
                return endsOlder;

            return IsPermanentPairForSameSubject(older, newer) && TryUnify(older, newer);
        }

        // Makes the newer exception stand for both, if one can without allowing anything that they do not.
        private static bool TryUnify(FirewallExceptionV3 older, FirewallExceptionV3 newer)
        {
            // Given to different files: one of them may no longer hold (see ExecutablePins.Enforce).
            if ((older.Pin is not null) && (newer.Pin is not null) && !older.Pin.IsSameAs(newer.Pin))
                return false;

            // A wildcard gives the exception's policy to other files too, so only a policy that adds nothing to it can join.
            string? pattern = older.WildcardPattern;
            if (!string.Equals(older.WildcardPattern, newer.WildcardPattern, StringComparison.OrdinalIgnoreCase))
            {
                if ((older.WildcardPattern is not null) && (newer.WildcardPattern is not null))
                    return false;

                FirewallExceptionV3 template = (older.WildcardPattern is not null) ? older : newer;
                FirewallExceptionV3 plain = (older.WildcardPattern is not null) ? newer : older;
                if (!template.Policy.Absorbs(plain.Policy))
                    return false;
                pattern = template.WildcardPattern;
            }

            ExceptionPolicy? union = ExceptionPolicy.Union(older.Policy, newer.Policy);
            if (union is null)
                return false;

            newer.Policy = union;
            newer.WildcardPattern = pattern;
            newer.PinExactFile = (union is not HardBlockPolicy) && (older.PinExactFile || newer.PinExactFile);
            newer.RegenerateId();
            return true;
        }

        /// <summary>
        /// The exceptions without the blocks of programs that the user allowed for a while afterwards. The filters of a block
        /// weigh more than those of what is allowed, so the program would stay blocked. The block stays in the configuration,
        /// and is in force again when the temporary exception ends.
        /// </summary>
        internal static List<FirewallExceptionV3> WithoutSuspendedBlocks(IEnumerable<FirewallExceptionV3> exceptions)
        {
            var result = new List<FirewallExceptionV3>(exceptions);
            List<FirewallExceptionV3> temporary = result.FindAll(ex => (ex.Timer != AppExceptionTimer.Permanent) && (ex.Policy is not HardBlockPolicy));
            if (temporary.Count > 0)
            {
                result.RemoveAll(block => (block.Policy is HardBlockPolicy)
                    && temporary.Exists(allowed => (allowed.CreationDate > block.CreationDate) && allowed.Subject.Equals(block.Subject)));
            }
            return result;
        }
    }

    // What ServerConfiguration.UpgradeToCurrentVersion changed, so that the user can be told once.
    public sealed class ConfigUpgradeReport
    {
        // Special exceptions turned off because they stopped being on by default (version 2).
        public List<string> RetiredSpecialExceptions { get; } = new();

        // Programs whose exception also gave the network to their child processes (retired in version 3).
        public List<string> InheritanceRemoved { get; } = new();

        public bool IsEmpty => (RetiredSpecialExceptions.Count == 0) && (InheritanceRemoved.Count == 0);
    }

    public sealed class ServerConfiguration : ISerializable<ServerConfiguration>
    {
        // 2: the special exceptions that are not needed for Windows to work stopped being on by default.
        // 3: child processes stopped inheriting their parent's exception.
        // See UpgradeToCurrentVersion. Every saved configuration carries the number, so a missing one means a new configuration.
        public const int CurrentConfigVersion = 3;

        // Special exceptions that version 1 turned on by default although Windows works without them. A version 1
        // configuration has them because they were defaults, not because the user chose them.
        private static readonly string[] RetiredDefaultSpecialExceptions = { "Windows_Network_Discovery", "Windows_Store_Update" };

        public int ConfigVersion { get; set; } = CurrentConfigVersion;

        // Identifies the content. The service gives it a new value with every change it saves, and refuses a changed copy
        // (PUT_SETTINGS) that was not made from the content it has now, which would undo what changed since.
        public Guid Revision { get; set; }

        // True in the copy the service gives to a caller that has not shown the password (WithoutExceptions): the
        // exception lists were left out, which is not the same as being empty. Never true in the service's own
        // configuration or on disk.
        public bool ExceptionsOmitted { get; set; } = false;

        /// <summary>A copy that does not tell which programs and special exceptions are allowed.</summary>
        internal ServerConfiguration WithoutExceptions()
        {
            ServerConfiguration copy = Utils.DeepClone(this);
            foreach (ServerProfileConfiguration profile in copy.Profiles)
            {
                profile.AppExceptions = new List<FirewallExceptionV3>();
                profile.SpecialExceptions = new List<string>();
            }
            copy.ExceptionsOmitted = true;
            return copy;
        }

        /// <summary>
        /// A change made on a copy without exceptions (a tray toggle) must not erase them: they are put back from
        /// <paramref name="current"/>, whatever lists the copy carries.
        /// </summary>
        internal void RestoreOmittedExceptions(ServerConfiguration current)
        {
            if (!ExceptionsOmitted)
                return;

            ServerConfiguration source = Utils.DeepClone(current);
            foreach (ServerProfileConfiguration profile in Profiles)
            {
                profile.AppExceptions = new List<FirewallExceptionV3>();
                profile.SpecialExceptions = new List<string>();
                foreach (ServerProfileConfiguration original in source.Profiles)
                {
                    if (string.Equals(original.ProfileName, profile.ProfileName, StringComparison.Ordinal))
                    {
                        profile.AppExceptions = original.AppExceptions;
                        profile.SpecialExceptions = original.SpecialExceptions;
                        break;
                    }
                }
            }
            ExceptionsOmitted = false;
        }

        // Machine settings
        public BlockListSettings Blocklists { get; set; } = new BlockListSettings();

        public bool LockHostsFile { get; set; } = true;

        public bool AutoUpdateCheck { get; set; } = true;

        // Blocks non-loopback traffic from boot until the filtering engine (BFE) starts and Eclusa's own filters
        // apply. On by default for new configurations; a saved configuration keeps its value (booleans are always written).
        public bool EnableBootTimeFiltering { get; set; } = true;

        public FirewallMode StartupMode { get; set; } = FirewallMode.Normal;

        // When true, the service accepts configuration changes (mode switches, settings, exceptions) only from
        // an elevated administrator; Lock and the switches that can only restrict (to Block all, leaving AutoLearn) stay
        // open to everyone (EclusaServer.NeedsElevation). New installations start with it on
        // (EclusaServer.CreateDefaultConfig); the property's own default stays false so that a configuration read
        // from disk or imported keeps what it says, and the controller offers to turn it on where it is off. Turning it
        // on or off itself requires an administrator.
        public bool RequireAdminForChanges { get; set; } = false;

        // AutoLearn: every Allow asks for the password, instead of the AutoLearn key letting the controller that gave it
        // answer prompts for a while (CallerKeys). Off by default: with many prompts the password would be asked for
        // each one. The key then only lets that controller read its prompts.
        public bool AutoLearnPasswordEveryAllow { get; set; } = false;

        // AutoLearn: also ask when an application that already has an exception tries to accept incoming connections
        // (listen) on a port its exception does not open. Off by default: those attempts stay blocked without a prompt.
        // Either way nothing is opened until the user allows it.
        public bool AutoLearnAskInbound { get; set; } = false;

        public List<ServerProfileConfiguration> Profiles { get; set; } = new List<ServerProfileConfiguration>();

        private string _ActiveProfileName = string.Empty;

        public string ActiveProfileName
        {
            get => _ActiveProfileName;
            set
            {
                if (string.IsNullOrEmpty(value))
                    throw new ArgumentException($"Argument {nameof(value)} may not be null or empty.");

                _ActiveProfileName = value;
                _ActiveProfile = null;
            }
        }


        private ServerProfileConfiguration? _ActiveProfile;
        [JsonIgnore]    // one of Profiles, which would be written twice
        public ServerProfileConfiguration ActiveProfile
        {
            get
            {
                if (string.IsNullOrEmpty(ActiveProfileName))
                    throw new InvalidOperationException();

                if (_ActiveProfile is null)
                {
                    foreach (ServerProfileConfiguration profile in Profiles)
                    {
                        if (profile.ProfileName.Equals(ActiveProfileName, StringComparison.InvariantCultureIgnoreCase))
                        {
                            _ActiveProfile = profile;
                            break;
                        }
                    }

                    if (_ActiveProfile is null)
                    {
                        _ActiveProfile = new ServerProfileConfiguration(ActiveProfileName);
                        Profiles.Add(_ActiveProfile);
                    }
                }

                return _ActiveProfile;
            }
        }

        private static readonly byte[] DPAPI_ENTROPY = System.Text.Encoding.UTF8.GetBytes("Eclusa.ServerConfiguration.DPAPI.v1");

        public void Save(string filePath)
        {
            SerializationHelper.SerializeToDpapiFile(this, filePath, DPAPI_ENTROPY);
        }

        public static ServerConfiguration Load(string filePath)
        {
            return SerializationHelper.DeserializeFromDpapiFile(filePath, DPAPI_ENTROPY, new ServerConfiguration());
        }

        public void Normalize()
        {
            foreach (ServerProfileConfiguration profile in Profiles)
            {
                profile.Normalize();
            }
        }

        // Brings an older configuration up to CurrentConfigVersion. Returns what it changed that the user chose, so that
        // the user can be told; empty when nothing changed.
        public ConfigUpgradeReport UpgradeToCurrentVersion()
        {
            var report = new ConfigUpgradeReport();
            if (ConfigVersion < 2)
            {
                foreach (ServerProfileConfiguration profile in Profiles)
                {
                    foreach (string name in RetiredDefaultSpecialExceptions)
                    {
                        if ((profile.SpecialExceptions.RemoveAll(s => string.Equals(s, name, StringComparison.OrdinalIgnoreCase)) > 0) && !report.RetiredSpecialExceptions.Contains(name))
                            report.RetiredSpecialExceptions.Add(name);
                    }
                }
            }
            if (ConfigVersion < 3)
                report.InheritanceRemoved.AddRange(ClearRetiredExceptionFlags());
            ConfigVersion = CurrentConfigVersion;
            return report;
        }

        // Clears what an exception can still carry from features that were retired (child-process inheritance), in every
        // profile. Returns the programs whose exception had it, each once. A configuration of the current version can
        // still carry it when it comes from an older controller or an imported file; the service never acts on it.
        public List<string> ClearRetiredExceptionFlags()
        {
            var programs = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (ServerProfileConfiguration profile in Profiles)
            {
                foreach (FirewallExceptionV3 ex in profile.AppExceptions)
                {
                    if (!ex.ChildProcessesInherit)
                        continue;
                    ex.ChildProcessesInherit = false;
                    string name = (ex.Subject is ExecutableSubject exe) ? exe.ExecutablePath : ex.Subject.ToString();
                    if (seen.Add(name))
                        programs.Add(name);
                }
            }
            return programs;
        }

        /// <summary>Removes, from every profile, the exceptions that name no program (ExceptionSubject.NamesProgram). Returns them, for the log.</summary>
        public List<string> RemoveExceptionsWithoutProgram()
        {
            var removed = new List<string>();
            foreach (ServerProfileConfiguration profile in Profiles)
            {
                for (int i = profile.AppExceptions.Count - 1; i >= 0; --i)
                {
                    FirewallExceptionV3? ex = profile.AppExceptions[i];
                    if ((ex is not null) && ExceptionSubject.NamesProgram(ex.Subject))
                        continue;
                    removed.Add($"{profile.ProfileName}: {ex?.Subject?.SubjectType.ToString() ?? "none"} {ex?.Id}");
                    profile.AppExceptions.RemoveAt(i);
                }
            }
            return removed;
        }

        // Turns off the retired modes and the retired "Allow local subnet" option (see FirewallModes), whatever wrote this
        // configuration (an older version, an older controller, an imported file): a startup mode Eclusa does not
        // offer becomes Normal, and the option is turned off in every profile. Returns what was turned off, for the log
        // and the one notice; an Unknown startup mode becomes Normal without being reported.
        public List<string> ClearRetiredModes()
        {
            var cleared = new List<string>();
            if (!FirewallModes.IsSelectable(StartupMode))
            {
                if (StartupMode != FirewallMode.Unknown)
                    cleared.Add("StartupMode=" + StartupMode);
                StartupMode = FirewallMode.Normal;
            }
#pragma warning disable CS0618 // the retired option is read only to turn it off
            foreach (ServerProfileConfiguration profile in Profiles)
            {
                if (!profile.AllowLocalSubnet)
                    continue;
                profile.AllowLocalSubnet = false;
                cleared.Add("AllowLocalSubnet:" + profile.ProfileName);
            }
#pragma warning restore CS0618
            return cleared;
        }

        public JsonTypeInfo<ServerConfiguration> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.ServerConfiguration;
        }

        public ServerConfiguration() { }

    } // class
}

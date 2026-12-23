using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace StrongWall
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

    // The modes StrongWall offers: Normal, Block all and AutoLearn, which all block what no exception allows. "Allow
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

    [DataContract(Namespace = "StrongWall")]
    public sealed class BlockListSettings
    {
        [DataMember(EmitDefaultValue = false)]
        public bool EnableBlocklists = false;

        [DataMember(EmitDefaultValue = false)]
        public bool EnablePortBlocklist = false;

        [DataMember(EmitDefaultValue = false)]
        public bool EnableHostsBlocklist = false;
    }

    [DataContract(Namespace = "StrongWall")]
    public sealed class ServerProfileConfiguration
    {
        [DataMember(EmitDefaultValue = false)]
        public string ProfileName { get; set; } = string.Empty;

        [DataMember(EmitDefaultValue = false)]
        public List<string> SpecialExceptions { get; set; } = new List<string>();

        // Retired (see FirewallModes): read from older configurations only to be turned off by ClearRetiredModes.
        [Obsolete("Retired: it allowed the local network for every program. See FirewallModes.")]
        [DataMember(EmitDefaultValue = false)]
        public bool AllowLocalSubnet { get; set; } = false;

        [DataMember(EmitDefaultValue = false)]
        public List<FirewallExceptionV3> AppExceptions { get; set; } = new List<FirewallExceptionV3>();

        [DataMember(EmitDefaultValue = false)]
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

        private static void TryUnify(FirewallExceptionV3 olderEx, FirewallExceptionV3 newerEx, out bool removeOlder)
        {
            removeOlder = false;

            if (olderEx.Id == newerEx.Id)
            {
                // Two exceptions can have the same IDs if the user just edited
                // an exception, in which case the newer (edited) version
                // is added using the same ID as the unedited one.
                // The newer one then completely supersedes the older version.
                removeOlder = true;
            }
            else if (olderEx.Subject.Equals(newerEx.Subject)
                && (olderEx.Timer == AppExceptionTimer.Permanent)
                && (newerEx.Timer == AppExceptionTimer.Permanent)
            )
            {
                // Merge the older exception's rules into the newer one,
                // then keep only the newer.
                ExceptionPolicy targetPolicy = newerEx.Policy;
                if (olderEx.Policy.MergeRulesTo(ref targetPolicy))
                {
                    newerEx.Policy = targetPolicy;
                    newerEx.RegenerateId();
                    removeOlder = true;
                }
            }
        }

        public void AddExceptions(IList<FirewallExceptionV3> newList)
        {
            var dstList = AppExceptions;
            var srcList = new List<FirewallExceptionV3>(newList);

            // Dedup the list of new exceptions within itself,
            // before merging into the target list.
            DedupExceptions(srcList);

            var dstRemoved = new HashSet<int>();
            var srcRemoved = new HashSet<int>();

            for (int i = 0; i < dstList.Count; ++i)
            {
                if (dstRemoved.Contains(i))
                    continue;

                FirewallExceptionV3 app1 = dstList[i];

                for (int j = 0; j < srcList.Count; ++j)
                {
                    // app1 may have been removed by an earlier iteration of this
                    // inner loop. It must not take part in any further comparisons.
                    if (dstRemoved.Contains(i))
                        break;

                    if (srcRemoved.Contains(j))
                        continue;

                    FirewallExceptionV3 app2 = srcList[j];
                    var older = app1.CreationDate > app2.CreationDate ? app2 : app1;
                    bool olderIsApp1 = ReferenceEquals(older, app1);
                    var newer = olderIsApp1 ? app2 : app1;

                    TryUnify(older, newer, out bool doRemoveOlder);
                    if (doRemoveOlder)
                    {
                        if (olderIsApp1)
                            dstRemoved.Add(i);
                        else
                            srcRemoved.Add(j);
                    }
                } // for j
            } // for i

            // Remove entries that were marked for deletion
            for (int i = dstList.Count - 1; i >= 0; --i)
            {
                if (dstRemoved.Contains(i))
                    dstList.RemoveAt(i);
            }
            for (int j = srcList.Count - 1; j >= 0; --j)
            {
                if (srcRemoved.Contains(j))
                    srcList.RemoveAt(j);
            }
            dstList.AddRange(srcList);
        } // method

        public void Normalize()
        {
            SpecialExceptions.RemoveAll(s =>
                string.Equals(s, "StrongWall", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(s, "TinyWall", StringComparison.OrdinalIgnoreCase));
            DedupExceptions(AppExceptions);
        } // method

        private static void DedupExceptions(List<FirewallExceptionV3> exceptions)
        {
            // Set of indices we have removed thus we must not compare against
            var removed = new HashSet<int>();

            for (int i = 0; i < exceptions.Count; ++i)
            {
                if (removed.Contains(i))
                    continue;

                FirewallExceptionV3 app1 = exceptions[i];

                for (int j = i + 1; j < exceptions.Count; ++j)
                {
                    if (removed.Contains(i))
                        break;

                    if (removed.Contains(j))
                        continue;

                    FirewallExceptionV3 app2 = exceptions[j];
                    var older = app1.CreationDate > app2.CreationDate ? app2 : app1;
                    bool olderIsApp1 = ReferenceEquals(older, app1);
                    var newer = olderIsApp1 ? app2 : app1;

                    TryUnify(older, newer, out bool doRemoveOlder);
                    if (doRemoveOlder)
                    {
                        removed.Add(olderIsApp1 ? i : j);
                    }
                } // for j
            } // for i

            // Remove entries that were marked for deletion
            for (int i = exceptions.Count - 1; i >= 0; --i)
            {
                if (removed.Contains(i))
                    exceptions.RemoveAt(i);
            }
        } // method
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

    [DataContract(Namespace = "StrongWall")]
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
        [DataMember(EmitDefaultValue = false)]
        public Guid Revision { get; set; }

        // True in the copy the service gives to a caller that has not shown the password (WithoutExceptions): the
        // exception lists were left out, which is not the same as being empty. Never true in the service's own
        // configuration or on disk.
        [DataMember(EmitDefaultValue = false)]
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
        [DataMember(EmitDefaultValue = false)]
        public BlockListSettings Blocklists { get; set; } = new BlockListSettings();

        [DataMember(EmitDefaultValue = false)]
        public bool LockHostsFile { get; set; } = true;

        [DataMember(EmitDefaultValue = false)]
        public bool AutoUpdateCheck { get; set; } = true;

        // Blocks non-loopback traffic from boot until the filtering engine (BFE) starts and StrongWall's own filters
        // apply. On by default for new configurations; a saved configuration keeps its value (booleans are always written).
        [DataMember(EmitDefaultValue = false)]
        public bool EnableBootTimeFiltering { get; set; } = true;

        [DataMember(EmitDefaultValue = false)]
        public FirewallMode StartupMode { get; set; } = FirewallMode.Normal;

        // When true, the service accepts configuration changes (mode switches, settings, exceptions) only from
        // an elevated administrator; Lock and the switches that can only restrict (to Block all, leaving AutoLearn) stay
        // open to everyone (StrongWallServer.NeedsElevation). New installations start with it on
        // (StrongWallServer.CreateDefaultConfig); the property's own default stays false so that a configuration read
        // from disk or imported keeps what it says, and the controller offers to turn it on where it is off. Turning it
        // on or off itself requires an administrator.
        [DataMember(EmitDefaultValue = false)]
        public bool RequireAdminForChanges { get; set; } = false;

        // AutoLearn: every Allow asks for the password, instead of the AutoLearn key letting the controller that gave it
        // answer prompts for a while (CallerKeys). Off by default: with many prompts the password would be asked for
        // each one. The key then only lets that controller read its prompts.
        [DataMember(EmitDefaultValue = false)]
        public bool AutoLearnPasswordEveryAllow { get; set; } = false;

        // AutoLearn: also ask when an application that already has an exception tries to accept incoming connections
        // (listen) on a port its exception does not open. Off by default: those attempts stay blocked without a prompt.
        // Either way nothing is opened until the user allows it.
        [DataMember(EmitDefaultValue = false)]
        public bool AutoLearnAskInbound { get; set; } = false;

        [DataMember(EmitDefaultValue = false)]
        public List<ServerProfileConfiguration> Profiles { get; set; } = new List<ServerProfileConfiguration>();

        private string _ActiveProfileName = string.Empty;

        [DataMember(EmitDefaultValue = false)]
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

        // Legacy AES constants retained solely to migrate pre-3.7.0 config files transparently to Windows DPAPI.
        private const string LEGACY_ENC_SALT = @";n~3+i=wV;eg6Q@f";
        private const string LEGACY_ENC_IV = @"0!.&3x=GGu%>$G&5";   // must be 16/24/32 bytes
        private static readonly byte[] DPAPI_ENTROPY = System.Text.Encoding.UTF8.GetBytes("StrongWall.ServerConfiguration.DPAPI.v1");

        public void Save(string filePath)
        {
            SerializationHelper.SerializeToDpapiFile(this, filePath, DPAPI_ENTROPY);
        }

        public static ServerConfiguration Load(string filePath)
        {
            string legacyKey = Hasher.HashString(LEGACY_ENC_SALT).Substring(0, 16);
            return SerializationHelper.DeserializeFromDpapiFile(filePath, DPAPI_ENTROPY, legacyKey, LEGACY_ENC_IV, new ServerConfiguration());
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

        // Turns off the retired modes and the retired "Allow local subnet" option (see FirewallModes), whatever wrote this
        // configuration (an older version, an older controller, an imported file): a startup mode StrongWall does not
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

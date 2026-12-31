using Eclusa.Utilities;
using Eclusa.Windows;
using Eclusa.Windows.Services;
using Eclusa.Windows.WFP;
using Eclusa.Windows.WFP.Interop;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Eclusa
{
    public sealed class EclusaServer : IDisposable
    {
        private enum FilterWeights : ulong
        {
            Blocklist = 9000000,
            RawSocketPermit = 8000000,
            RawSocketBlock = 7000000,
            UserBlock = 6000000,
            UserPermit = 5000000,
            DefaultPermit = 4000000,
            DefaultBlock = 3000000,
        }

        private static readonly Guid ECLUSA_PROVIDER_KEY = new("{9C4F72E1-5B8A-4D3E-8F19-3A7C6E2D9B45}");
        private static readonly Guid DEFAULT_MODE_RULE_ID = new("{4F7D8C11-9D31-42B7-8F5D-0E2A3B4C5D6E}");
        private static readonly Guid MALWARE_PORTS_RULE_ID = new("{8C19A6D4-2B8F-49E3-B1C0-7A5E9D3F1C2B}");
        internal static readonly Guid SELF_UPDATE_RULE_ID = new("{5E2D7B14-9C3A-4F61-8D0E-B7A2C94F1E36}");

        // The Ids of the service's own rules, and Guid.Empty, which no exception has: an exception a controller sends with
        // one gets an Id of its own, or it would get what the service gives that rule (the self-update rule's token
        // limit), and an empty one threw in DEBUG builds.
        internal static bool IsReservedExceptionId(Guid id)
        {
            return (id == Guid.Empty) || (id == DEFAULT_MODE_RULE_ID) || (id == MALWARE_PORTS_RULE_ID) || (id == SELF_UPDATE_RULE_ID);
        }

        internal static void RenameReservedIds(IEnumerable<FirewallExceptionV3> exceptions)
        {
            foreach (FirewallExceptionV3 ex in exceptions)
            {
                if ((ex is not null) && IsReservedExceptionId(ex.Id))
                    ex.RegenerateId();
            }
        }
        // BUILTIN\Administrators: enabled in LocalSystem's token and in elevated administrator tokens, deny-only in the
        // filtered token UAC gives a non-elevated administrator, and absent for standard users.
        internal const string ADMINISTRATORS_GROUP_SID = "S-1-5-32-544";
        // NT AUTHORITY\SYSTEM, the user of LocalSystem's token: no process in a user's session has it, elevated or not.
        internal const string LOCAL_SYSTEM_SID = "S-1-5-18";

        private readonly struct InstalledWfpFilter
        {
            public readonly Guid FilterKey;
            public readonly ulong FilterId;
            public readonly FilterGroup Category;

            public InstalledWfpFilter(Guid filterKey, ulong filterId, FilterGroup category)
            {
                FilterKey = filterKey;
                FilterId = filterId;
                Category = category;
            }
        }

        private bool WfpInfrastructureReady = false;
        private Dictionary<string, InstalledWfpFilter> ActiveWfpFilters = new(StringComparer.Ordinal);
        private Dictionary<string, InstalledWfpFilter>? PendingWfpFilters = null;
        private Dictionary<string, int>? PendingFingerprintOccurrences = null;
        private List<KeyValuePair<string, InstalledWfpFilter>>? PendingDynamicFilters = null;

        private readonly BlockingCollection<PipeRequest> Q = new(50);
        private readonly PipeServerEndpoint ServerPipe;
        private readonly Timer MinuteTimer;

        private const int FirewallLogCapacity = 500;
        private readonly CircularBuffer<FirewallLogEntry> FirewallLogEntries = new(FirewallLogCapacity);
        private readonly FileLocker FileLocker = new();
        private readonly HostsFileManager HostsFileManager = new();
        private readonly TransactionalDictionary<ulong, FilterGroup> FilterGrouping = new();
        private DateTime LastRuleReloadTime = DateTime.UtcNow;

        // Context needed for learning mode
        private readonly FirewallLogWatcher LogWatcher = new();
        private readonly AutoLearnSessionQueue AutoLearnQueue = new();

        // Guards UserSubjectExes, which the service thread fills and the drop-event and AutoLearn threads read.
        private readonly object UserSubjectGuard = new();

        // Contains all executables with an active user-configurable exception.
        // Used to avoid auto-creating firewall rules for executables that already have a user-defined rule.
        private readonly HashSet<string> UserSubjectExes = new(StringComparer.OrdinalIgnoreCase);

        // Exception pins (see ExecutablePin). PinLock guards PinChecks, PinnedPaths, PinChangedPaths, PinMissingPaths and
        // UnwatchedPinFolders, which the folder watchers' threads also touch; the rest is used on the service thread only.
        private sealed class PinCheck
        {
            public ExecutablePin Pin = new();
            public PinFileState State;
            public bool Matches;
            public DateTime CheckedAt;
        }
        // Full re-check of pinned files and of folder permissions; in between, a file whose state (PinFileState) is
        // unchanged and that no watcher reported keeps its last result. A file in a folder without a watcher has no one
        // to report it, so it is checked in full at every minute timer.
        private static readonly TimeSpan PinRecheckInterval = TimeSpan.FromMinutes(30);
        internal static readonly TimeSpan UnwatchedPinRecheckInterval = TimeSpan.FromSeconds(55);
        // Folder watchers each hold a kernel buffer; past this many folders, the rest are checked every minute instead.
        internal const int MaxPinWatchers = 256;
        private readonly object PinLock = new();
        private readonly Dictionary<string, PinCheck> PinChecks = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> PinnedPaths = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> PinChangedPaths = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> PinMissingPaths = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> UnwatchedPinFolders = new(StringComparer.OrdinalIgnoreCase);
        private int LoggedUnwatchedPinFolders;
        private readonly Dictionary<string, FileSystemWatcher> PinWatchers = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, bool> NeedsPinCache = new(StringComparer.OrdinalIgnoreCase);
        private DateTime NeedsPinCacheTime = DateTime.MinValue;
        private int PinReloadPending;

        // Lock object to synchronize wildcard processing from multiple threads
        private readonly object WildcardGuard = new();

        // A list of all exceptions with an enabled wildcard pattern, indexed by the filename (without path).
        // Used for fast lookup of all active wildcards that might apply to a specific filename.
        private readonly Dictionary<string, List<FirewallExceptionV3>> WildcardTemplates = new(StringComparer.OrdinalIgnoreCase);

        // A list of executable paths that don't need reevaluation against active wildcard patterns.
        // Used to avoid expensive wildcard scanning on every drop event for paths we have already processed recently.
        private readonly Dictionary<string, long> WildcardScanCache = new(StringComparer.OrdinalIgnoreCase);

        private bool RunService = false;
        private bool DisplayCurrentlyOn = true;
        private readonly ServerState VisibleState = new();

        private readonly EventMerger RuleReloadEventMerger = new(1000);
        private readonly Engine WfpEngine = new("Eclusa Session", "", FWPM_SESSION_FLAGS.None, 5000);
        private NetEventSubscription? WfpNetEventSubscription = null;

        private HashSet<IpAddrMask> LocalSubnetAddreses = new();
        private HashSet<IpAddrMask> GatewayAddresses = new();
        private HashSet<IpAddrMask> DnsAddresses = new();
        private readonly FilterConditionList LocalSubnetFilterConditions = new();
        private readonly FilterConditionList GatewayFilterConditions = new();
        private readonly FilterConditionList DnsFilterConditions = new();

        private bool FirewallModeBlockAll => VisibleState.Mode == FirewallMode.BlockAll;

        internal const string DHCP_CLIENT_EXCEPTION = "Windows_DHCP_Client";
        internal const string FILTERED_ICMP_EXCEPTION = "Filtered_ICMP_Traffic";

        // The boot-time permits for address configuration follow the special exceptions that allow the same traffic once
        // the service runs, so that turning an exception off is not undone during boot: DHCP with "Windows DHCP client",
        // IPv6 neighbour and router discovery with "Filtered ICMP traffic". None in Block all.
        internal static (bool Dhcp, bool Ndp) BootTimePermits(FirewallMode mode, bool dhcpClientException, bool filteredIcmpException)
        {
            bool filtering = mode != FirewallMode.BlockAll;
            return (filtering && dhcpClientException, filtering && filteredIcmpException);
        }

        // DHCPv6 clients send to All_DHCP_Relay_Agents_and_Servers (RFC 8415, section 7.1) and get the answer from a
        // link-local address of the server or relay on the link.
        internal static readonly IPAddress Dhcp6ServersMulticast = IPAddress.Parse("ff02::1:2");
        internal static readonly IPAddress Ip6LinkLocalPrefix = IPAddress.Parse("fe80::");
        internal const byte Ip6LinkLocalPrefixLength = 10;

        private void CreateDefaultRules(List<RuleDef> rules)
        {
            using var timer = new HierarchicalStopwatch("CreateDefaultRules()");

            var ModeId = DEFAULT_MODE_RULE_ID;

            // Every mode blocks everything by default: Normal and AutoLearn let through only what exceptions allow (AutoLearn
            // filters exactly like Normal: nothing passes merely because it is on, only once the user allows it), Block
            // all lets nothing through. No mode, and no global option, allows traffic for every program: the modes that
            // did ("Allow outgoing", "Disable firewall") and "Allow local subnet" were retired (see FirewallModes). A mode
            // the service does not know, such as Unknown, blocks too.
            rules.Add(new RuleDef(ModeId, FilterGroup.DefaultAction, "Block everything", GlobalSubject.Instance, RuleAction.Block, RuleDirection.InOut, Protocol.Any, (ulong)FilterWeights.DefaultBlock));

            // Before the Block all branch, so that MINUTE_TIMER compares with what is installed in every mode.
            SelfUpdateRuleSidInstalled = SelfUpdateRuleSid(FirewallModeBlockAll, ActiveConfig.Service.AutoUpdateCheck, SelfUpdateWindowUntil, DateTime.UtcNow);

            if (!FirewallModeBlockAll)
            {
                // Do we want to block known malware ports?
                if (ActiveConfig.Service.Blocklists.EnableBlocklists && ActiveConfig.Service.Blocklists.EnablePortBlocklist)
                {
                    var exceptions = new List<FirewallExceptionV3>();
                    exceptions.AddRange(CollectExceptionsForAppByName("Malware Ports"));
                    foreach (var ex in exceptions)
                    {
                        if (ex.Id == Guid.Empty)
                            ex.RegenerateId();
                        int startIdx = rules.Count;
                        GetRulesForException(FilterGroup.Blocklist, ex, rules, (ulong)FilterWeights.DefaultPermit, (ulong)FilterWeights.Blocklist);
                        for (int idx = startIdx; idx < rules.Count; ++idx)
                            rules[idx].ExceptionId = MALWARE_PORTS_RULE_ID;
                    }
                }

                // Eclusa's own update connection (update descriptor, database, hosts list, installer), limited by the
                // process token (SelfUpdateRuleSid): to the service alone while automatic update checks are on, and for
                // 10 minutes after an administrator's manual check (SELF_UPDATE_WINDOW) to every Eclusa.exe whose token
                // holds the Administrators group enabled: the elevated "Eclusa.exe update", the service, and a tray the
                // user has elevated for a change at that moment. The tray the service starts runs without elevation
                // (see SessionProcess), so code injected into it (for example through the CLR's APPDOMAIN_MANAGER_* or
                // COR_PROFILER environment variables) never gets this exception. With automatic checks off and no
                // window open, Eclusa makes no connection of its own.
                var userExceptions = new List<FirewallExceptionV3>();
                if (SelfUpdateRuleSidInstalled is not null)
                {
                    userExceptions.Add(new(
                        new ExecutableSubject(ProcessManager.ExecutablePath),
                        new TcpUdpPolicy()
                        {
                            AllowedRemoteTcpConnectPorts = "443"
                        }
                    )
                    {
                        Id = SELF_UPDATE_RULE_ID
                    });
                }

                // Collect all special exceptions. Those of them for every program (ICMP) are the only user rules that may
                // name no program (RuleBuild.Read): their Ids, given here, mark their rules below.
                var forEveryProgram = new HashSet<Guid>();
                foreach (string appName in ActiveConfig.Service.ActiveProfile.SpecialExceptions)
                {
                    foreach (FirewallExceptionV3 special in CollectExceptionsForAppByName(appName))
                    {
                        if (special.Id == Guid.Empty)
                            special.RegenerateId();
                        if (special.Subject is GlobalSubject)
                            forEveryProgram.Add(special.Id);
                        userExceptions.Add(special);
                    }
                }

                // Collect all application exceptions
                userExceptions.AddRange(ActiveConfig.Service.ActiveProfile.AppExceptions);

                TranslateExceptionsToRules(userExceptions, rules);
                foreach (RuleDef r in rules)
                {
                    if (r.ExceptionId == SELF_UPDATE_RULE_ID)
                        r.LocalUserSid = SelfUpdateRuleSidInstalled;
                    else if (forEveryProgram.Contains(r.ExceptionId) && Utils.IsNullOrEmpty(r.Application) && Utils.IsNullOrEmpty(r.ServiceName) && Utils.IsNullOrEmpty(r.AppContainerSid))
                        r.ForEveryProgram = true;
                }
            }
        }

        // Rule problems (RuleBuild.Read, and filters that could not be built), each logged once while the service runs.
        private readonly RuleProblemLog RuleProblems = new();

        private void ReportRuleProblem(RuleDef r, string problem)
        {
            string subject = !Utils.IsNullOrEmpty(r.Application) ? r.Application
                : !Utils.IsNullOrEmpty(r.ServiceName) ? $"service {r.ServiceName}"
                : !Utils.IsNullOrEmpty(r.AppContainerSid) ? $"package {r.AppContainerSid}"
                : "every program";
            foreach (string line in RuleProblems.ToLog($"Rule '{r.Name}' of exception {r.ExceptionId} ({r.Category}, {r.Action}, {subject}): {problem}."))
                Utils.Log(line, Utils.LOG_ID_SERVICE);
        }

        private void InstallRules(List<RuleDef> rules, bool startNewWfpTransaction, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            using var timer = new HierarchicalStopwatch("InstallRules()");

            timer.NewSubTask("Mapping paths to NT format");
            foreach (RuleDef r in rules)
            {
                if (!Utils.IsNullOrEmpty(r.Application))
                    r.Application = PathMapper.Instance.ConvertPathIgnoreErrors(r.Application, PathFormat.NativeNt);
            }

            timer.NewSubTask("Creating WFP filters");
            var stagedDynamicFilters = startNewWfpTransaction
                ? new List<KeyValuePair<string, InstalledWfpFilter>>(rules.Count * 2)
                : null;
            PendingDynamicFilters = stagedDynamicFilters;
            try
            {
                using var trx = startNewWfpTransaction ? WfpEngine.BeginTransaction() : null;
                foreach (RuleDef r in rules)
                {
                    try
                    {
                        ConstructFilter(r, fltCatTrx);
                    }
                    catch (CriticalWfpFilterException)
                    {
                        throw;
                    }
                    catch (Exception e)
                    {
                        // One exception that cannot be built (for example one for an application that has since been
                        // uninstalled) must not stop the others from being applied. Logged once while the service runs
                        // (RuleProblems): it repeats on every rebuild. The default block still covers what it would have
                        // allowed; a block that failed leaves that program to the other rules.
                        ReportRuleProblem(r, $"could not be built ({e.GetType().Name}: {e.Message}); it is missing on some or all layers");
                    }
                }
                trx?.Commit();

                if (stagedDynamicFilters is not null)
                {
                    foreach (var item in stagedDynamicFilters)
                        ActiveWfpFilters[item.Key] = item.Value;
                }
            }
            finally
            {
                PendingDynamicFilters = null;
            }
        }

        private void ExecuteFullWfpRebuild(List<RuleDef> rules)
        {
            using var fltCatTrx = FilterGrouping.CreateTransaction(true);
            using var wfpTrx = WfpEngine.BeginTransaction();

            var nextFilters = new Dictionary<string, InstalledWfpFilter>(ActiveWfpFilters.Count + 64, StringComparer.Ordinal);
            var occurrences = new Dictionary<string, int>(ActiveWfpFilters.Count + 64, StringComparer.Ordinal);
            WfpInfrastructureReady = false;
            ActiveWfpFilters.Clear();
            PendingWfpFilters = nextFilters;
            PendingFingerprintOccurrences = occurrences;

            try
            {
                // Remove all existing WFP objects
                DeleteWfpObjects(WfpEngine, true);

                // Install provider
                var provider = new FWPM_PROVIDER0();
                provider.displayData.name = "Eclusa";
                provider.displayData.description = "Eclusa Provider";
                provider.serviceName = EclusaService.SERVICE_NAME;
                provider.flags = FWPM_PROVIDER_FLAGS.FWPM_PROVIDER_FLAG_PERSISTENT;
                provider.providerKey = ECLUSA_PROVIDER_KEY;
                var providerKey = WfpEngine.RegisterProvider(ref provider);
                Debug.Assert(ECLUSA_PROVIDER_KEY == providerKey);

                // Install sublayers
                var layerKeys = (LayerKeyEnum[])Enum.GetValues(typeof(LayerKeyEnum));
                foreach (var layer in layerKeys)
                {
                    var slKey = GetSublayerKey(layer);
                    using var wfpSublayer = new Sublayer($"Eclusa Sublayer for {layer}");
                    wfpSublayer.Weight = ushort.MaxValue >> 4;
                    wfpSublayer.SublayerKey = slKey;
                    wfpSublayer.ProviderKey = ECLUSA_PROVIDER_KEY;
                    wfpSublayer.Flags = FWPM_SUBLAYER_FLAGS.FWPM_SUBLAYER_FLAG_PERSISTENT;
                    WfpEngine.RegisterSublayer(wfpSublayer);
                }

                InstallDesiredWfpFilters(rules, fltCatTrx.Dictionary);

                wfpTrx.Commit();
                fltCatTrx.Commit();
                ActiveWfpFilters = nextFilters;
                WfpInfrastructureReady = true;
            }
            finally
            {
                PendingWfpFilters = null;
                PendingFingerprintOccurrences = null;
            }
        }

        private void ExecuteIncrementalWfpSync(List<RuleDef> rules)
        {
            using var fltCatTrx = FilterGrouping.CreateTransaction(true);
            using var wfpTrx = WfpEngine.BeginTransaction();

            var nextFilters = new Dictionary<string, InstalledWfpFilter>(ActiveWfpFilters.Count + 32, StringComparer.Ordinal);
            var occurrences = new Dictionary<string, int>(ActiveWfpFilters.Count + 32, StringComparer.Ordinal);
            PendingWfpFilters = nextFilters;
            PendingFingerprintOccurrences = occurrences;

            try
            {
                InstallDesiredWfpFilters(rules, fltCatTrx.Dictionary);

                // Unregister any previously active filters (including expired temporary/inherited filters)
                // that are no longer part of the desired ruleset.
                foreach (var kvp in ActiveWfpFilters)
                {
                    if (!nextFilters.ContainsKey(kvp.Key))
                    {
                        try
                        {
                            WfpEngine.UnregisterFilter(kvp.Value.FilterKey);
                        }
                        catch (WfpException wfpEx) when (wfpEx.ErrorCode == 0x80320003u) // FWP_E_FILTER_NOT_FOUND
                        {
                        }
                    }
                }

                wfpTrx.Commit();
                fltCatTrx.Commit();
                ActiveWfpFilters = nextFilters;
            }
            finally
            {
                PendingWfpFilters = null;
                PendingFingerprintOccurrences = null;
            }
        }

        private void InstallDesiredWfpFilters(List<RuleDef> rules, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            bool wslException = ActiveConfig.Service.ActiveProfile.HasSpecialException(WSL_EXCEPTION);
            HyperVFirewall.SetWslBlocked(HyperVFirewall.ShouldBlockWsl(VisibleState.Mode, wslException));

            bool enableWsl2 = (VisibleState.Mode != FirewallMode.BlockAll) && wslException;
            InstallWsl2Filters(enableWsl2, fltCatTrx);
            InstallForwardingFilters(GetForwardingPolicy(VisibleState.Mode, ActiveConfig.Service.ActiveProfile.HasSpecialException(IP_FORWARDING_EXCEPTION), wslException), fltCatTrx);
            InstallPortScanProtection(fltCatTrx);
            InstallRawSocketBlocks(fltCatTrx);

            if (ActiveConfig.Service.EnableBootTimeFiltering)
            {
                InstallBootTimeFilters(fltCatTrx);
            }

            InstallRules(rules, false, fltCatTrx);
        }

        // Whether allow rules are limited to the local subnet because the display is off.
        private bool DisplayBlockActive => ActiveConfig.Service.ActiveProfile.DisplayOffBlock && !DisplayCurrentlyOn;

        // Called on new rules before Windows Firewall's copy and the WFP filters are made from them, so that both get the
        // same limit.
        private void ApplyDisplayBlock(List<RuleDef> rules)
        {
            if (!DisplayBlockActive)
                return;

            for (int i = rules.Count - 1; i >= 0; --i)
            {
                if (rules[i].Action != RuleAction.Allow)
                    continue;
                string? left = LimitToLocalNetwork(rules[i].RemoteAddresses, LocalSubnetAddreses, GatewayAddresses, DnsAddresses);
                if (left is null)
                    rules.RemoveAt(i);
                else
                    rules[i].RemoteAddresses = left;
            }
        }

        // The part of a rule's remote addresses that is in the local network: all of the local network for a rule without
        // a limit, and never an address the rule did not already allow. Null when nothing is left.
        internal static string? LimitToLocalNetwork(string? remoteAddresses, IEnumerable<IpAddrMask> localNetwork, IEnumerable<IpAddrMask> gateways, IEnumerable<IpAddrMask> dnsServers)
        {
            if (Utils.IsNullOrEmpty(remoteAddresses) || (remoteAddresses.Trim() == "*"))
                return RuleDef.LOCALSUBNET_ID;

            var left = new List<string>();
            foreach (string item in remoteAddresses.Split(','))
            {
                string token = item.Trim();
                IEnumerable<IpAddrMask> allowed;
                if (token == RuleDef.LOCALSUBNET_ID)
                    return RuleDef.LOCALSUBNET_ID;
                else if (token == "DefaultGateway")
                    allowed = gateways;
                else if (token == "DNS")
                    allowed = dnsServers;
                else
                {
                    try { allowed = new[] { IpAddrMask.Parse(token) }; }
                    catch { continue; }     // ConstructFilter skips it as well
                }

                foreach (IpAddrMask address in allowed)
                {
                    foreach (IpAddrMask local in localNetwork)
                    {
                        string? common = address.Intersect(local)?.ToString();
                        if ((common is not null) && !left.Contains(common))
                            left.Add(common);
                    }
                }
            }
            return (left.Count == 0) ? null : string.Join(",", left);
        }

        private bool NeedsPinCached(string path)
        {
            // Permissions rarely change; re-read them every PinRecheckInterval.
            if (DateTime.UtcNow - NeedsPinCacheTime > PinRecheckInterval)
            {
                NeedsPinCache.Clear();
                NeedsPinCacheTime = DateTime.UtcNow;
            }
            if (!NeedsPinCache.TryGetValue(path, out bool needsPin))
            {
                needsPin = ExecutablePins.NeedsPin(path);
                NeedsPinCache[path] = needsPin;
            }
            return needsPin;
        }

        // Whether a remembered check of a pinned file still stands: the file's state is unchanged and the check is younger
        // than the recheck interval, which is short for a file in a folder no watcher reports on.
        internal static bool PinCheckStillValid(PinFileState checkedState, PinFileState currentState, DateTime checkedAtUtc, DateTime nowUtc, bool watched)
        {
            TimeSpan lifetime = watched ? PinRecheckInterval : UnwatchedPinRecheckInterval;
            return (checkedState == currentState) && (nowUtc - checkedAtUtc < lifetime) && (nowUtc >= checkedAtUtc);
        }

        // Whether the file at the path is still the pinned one. The result is reused while PinCheckStillValid holds and no
        // folder watcher reported a change.
        private bool PinMatches(ExecutablePin pin, string path)
        {
            // The file the rule names (ExecutablePins.FileAt). Only plain paths are watched: a watcher reports names in
            // its own form, which would not be the exception's.
            string? file = ExecutablePins.FileAt(path);
            PinFileState state = (file is null) ? PinFileState.Missing : PinFileState.Read(file);
            DateTime now = DateTime.UtcNow;

            lock (PinLock)
            {
                bool watched = ExecutablePins.IsPlain(path) && !UnwatchedPinFolders.Contains(ExecutablePins.DirectoryOf(path) ?? string.Empty);
                if (PinChecks.TryGetValue(path, out PinCheck? check)
                    && check.Pin.IsSameAs(pin)
                    && PinCheckStillValid(check.State, state, check.CheckedAt, now, watched))
                {
                    return check.Matches;
                }
            }

            bool matches = state.Exists && ExecutablePins.Matches(pin, path);
            lock (PinLock)
            {
                PinChecks[path] = new PinCheck
                {
                    Pin = pin,
                    State = state,
                    Matches = matches,
                    CheckedAt = now
                };
            }
            return matches;
        }

        // Watches the folders of pinned executables, so that a replaced file loses its exception within moments instead
        // of at the next periodic check. Without a kernel driver a short window remains between the replacement and the
        // rule reload; the watcher keeps it as short as user mode allows.
        private void SyncPinWatchers(HashSet<string> pinnedPaths)
        {
            var folders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string p in pinnedPaths)
            {
                string? dir = ExecutablePins.IsPlain(p) ? ExecutablePins.DirectoryOf(p) : null;
                if (!Utils.IsNullOrEmpty(dir) && Directory.Exists(dir))
                    folders.Add(dir);
            }

            lock (PinLock)
            {
                PinnedPaths.Clear();
                PinnedPaths.UnionWith(pinnedPaths);
            }

            foreach (string dir in new List<string>(PinWatchers.Keys))
            {
                if (!folders.Contains(dir))
                {
                    PinWatchers[dir].Dispose();
                    PinWatchers.Remove(dir);
                }
            }

            var unwatched = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string dir in folders)
            {
                if (PinWatchers.ContainsKey(dir))
                    continue;
                if (PinWatchers.Count >= MaxPinWatchers)
                {
                    unwatched.Add(dir);
                    continue;
                }
                try
                {
                    var w = new FileSystemWatcher(dir)
                    {
                        IncludeSubdirectories = false,
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size
                            | NotifyFilters.CreationTime | NotifyFilters.Security,
                        InternalBufferSize = 16 * 1024
                    };
                    w.Changed += PinnedFolderChanged;
                    w.Created += PinnedFolderChanged;
                    w.Deleted += PinnedFolderChanged;
                    w.Renamed += PinnedFolderChanged;
                    w.Error += PinnedFolderError;
                    w.EnableRaisingEvents = true;
                    PinWatchers.Add(dir, w);
                }
                catch (Exception e)
                {
                    unwatched.Add(dir);
                    Utils.LogException(e, Utils.LOG_ID_SERVICE);
                }
            }

            lock (PinLock)
            {
                UnwatchedPinFolders.Clear();
                UnwatchedPinFolders.UnionWith(unwatched);
            }
            if (unwatched.Count != LoggedUnwatchedPinFolders)
            {
                LoggedUnwatchedPinFolders = unwatched.Count;
                if (unwatched.Count > 0)
                    Utils.Log($"{unwatched.Count} folder(s) of pinned programs have no folder watcher (at most {MaxPinWatchers}, or one could not be created); their programs are checked every minute instead.", Utils.LOG_ID_SERVICE);
            }
        }

        private void PinnedFolderChanged(object sender, FileSystemEventArgs e)
        {
            bool relevant;
            lock (PinLock)
            {
                string? oldPath = (e as RenamedEventArgs)?.OldFullPath;
                relevant = PinnedPaths.Contains(e.FullPath) || ((oldPath is not null) && PinnedPaths.Contains(oldPath));
                if (relevant)
                {
                    PinChecks.Remove(e.FullPath);
                    if (oldPath is not null)
                        PinChecks.Remove(oldPath);
                }
            }
            if (relevant)
                RequestPinReload();
        }

        private void PinnedFolderError(object sender, ErrorEventArgs e)
        {
            // Events were lost: check every pinned file again.
            lock (PinLock)
                PinChecks.Clear();
            RequestPinReload();
        }

        private void RequestPinReload()
        {
            if (Interlocked.Exchange(ref PinReloadPending, 1) != 0)
                return;
            try
            {
                if (!Q.TryAdd(new PipeRequest(PipeMessageSimple.CreateRequest(MessageType.RELOAD_WFP_FILTERS))))
                    Interlocked.Exchange(ref PinReloadPending, 0);
            }
            catch (InvalidOperationException)
            {
                // The service is stopping.
            }
        }

        // A file is changed if one exists at the path and is not the pinned one. A missing one is not reported (the program
        // was uninstalled, or its drive is away), but its exception gives no permission until the file is back.
        private bool PinChanged(ExecutablePin pin, string path)
        {
            return ExecutablePins.Check(pin, path, PinMatches) == PinnedFile.Changed;
        }

        // Minute timer: true if a pinned file's state differs from what the installed rules assume.
        private bool PinnedFilesChanged()
        {
            foreach (var ex in ActiveConfig.Service.ActiveProfile.AppExceptions)
            {
                if ((ex.Pin is null) || (ex.Subject is not ExecutableSubject exe))
                    continue;
                bool changedBefore, missingBefore;
                lock (PinLock)
                {
                    changedBefore = PinChangedPaths.Contains(exe.ExecutablePath);
                    missingBefore = PinMissingPaths.Contains(exe.ExecutablePath);
                }
                PinnedFile file = ExecutablePins.Check(ex.Pin, exe.ExecutablePath, PinMatches);
                if (((file == PinnedFile.Changed) != changedBefore) || ((file == PinnedFile.Missing) != missingBefore))
                    return true;
            }
            return false;
        }

        // After the user allows a program again whose file changed (Manage or AutoLearn), the profile can hold both the
        // new exception, pinned to the file now there, and the old one, still pinned to the previous file, when their
        // policies could not be merged. The old one would keep the program blocked; it is superseded and removed. Also
        // checks every pinned file once, outside the rule-building locks.
        private bool RemoveSupersededPinnedExceptions()
        {
            var list = ActiveConfig.Service.ActiveProfile.AppExceptions;
            var current = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var ex in list)
            {
                if ((ex.Pin is not null) && (ex.Subject is ExecutableSubject exe) && PinMatches(ex.Pin, exe.ExecutablePath))
                    current.Add(exe.ExecutablePath);
            }
            if (current.Count == 0)
                return false;

            int removed = list.RemoveAll(ex => (ex.Pin is not null) && (ex.Subject is ExecutableSubject exe)
                && current.Contains(exe.ExecutablePath) && PinChanged(ex.Pin, exe.ExecutablePath));
            if (removed > 0)
                Utils.Log($"Removed {removed} exception(s) superseded after their program was allowed again.", Utils.LOG_ID_SERVICE);
            return removed > 0;
        }

        private void InstallFirewallRules()
        {
            using var timer = new HierarchicalStopwatch("InstallFirewallRules()");
            LastRuleReloadTime = DateTime.UtcNow;
            PathMapper.Instance.RebuildCache();

            // Pin allowing exceptions for executables a user may replace (ExecutablePins.NeedsPin) to the file there now
            // (new exceptions, and ones from before they needed a pin); an exception whose file changed since keeps its pin
            // and is blocked below.
            try
            {
                bool pinsChanged = ExecutablePins.EnsurePins(ActiveConfig.Service.ActiveProfile.AppExceptions, NeedsPinCached, ExecutablePins.Compute, ExecutablePins.Matches);
                pinsChanged |= RemoveSupersededPinnedExceptions();
                if (pinsChanged)
                    SaveServerConfig();
            }
            catch (Exception e)
            {
                Utils.LogException(e, Utils.LOG_ID_SERVICE);
            }
            lock (PinLock)
            {
                PinChangedPaths.Clear();
                PinMissingPaths.Clear();
            }

            var rules = new List<RuleDef>();
            lock (UserSubjectGuard)
            lock (WildcardGuard)
            {
                UserSubjectExes.Clear();
                WildcardTemplates.Clear();
                WildcardScanCache.Clear();
                CreateDefaultRules(rules);
            }
            ApplyDisplayBlock(rules);

            // Collected before the WFP sync, which rewrites program paths to the kernel's format in place.
            var inboundAllows = WindowsFirewall.CollectInboundAllows(rules);
            var outboundAllows = WindowsFirewall.CollectOutboundAllows(rules);
            AddWslInterfaceAllows(inboundAllows, outboundAllows);

            // Publish which pinned programs are blocked because their file changed, and watch the pinned folders.
            var pinnedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var ex in ActiveConfig.Service.ActiveProfile.AppExceptions)
            {
                if ((ex.Pin is not null) && (ex.Subject is ExecutableSubject pinnedExe))
                    pinnedPaths.Add(pinnedExe.ExecutablePath);
            }
            List<string> changedPaths;
            lock (PinLock)
                changedPaths = new List<string>(PinChangedPaths);
            changedPaths.Sort(StringComparer.OrdinalIgnoreCase);
            if (!changedPaths.SequenceEqual(VisibleState.ChangedExecutables, StringComparer.OrdinalIgnoreCase))
            {
                foreach (string p in changedPaths)
                {
                    if (!VisibleState.ChangedExecutables.Contains(p, StringComparer.OrdinalIgnoreCase))
                        Utils.Log($"Blocked {p}: the file changed since its exception was granted.", Utils.LOG_ID_SERVICE);
                }
                VisibleState.ChangedExecutables = changedPaths;
                GlobalInstances.ServerChangeset = Guid.NewGuid();
            }
            try
            {
                SyncPinWatchers(pinnedPaths);
            }
            catch (Exception e)
            {
                Utils.LogException(e, Utils.LOG_ID_SERVICE);
            }

            timer.NewSubTask("WFP transaction sync");
            if (!WfpInfrastructureReady)
            {
                ExecuteFullWfpRebuild(rules);
            }
            else
            {
                // Clone rules before incremental attempt because InstallRules normalizes paths/remote addresses in-place;
                // if incremental sync falls back to a full rebuild, we want clean unmutated rules.
                try
                {
                    ExecuteIncrementalWfpSync(rules.ConvertAll(r => r.ShallowCopy()));
                }
                catch (Exception ex)
                {
                    Utils.LogException(ex, Utils.LOG_ID_SERVICE);
                    WfpInfrastructureReady = false;
                    ExecuteFullWfpRebuild(rules);
                }
            }

            // Windows Firewall gets rules for exactly what Eclusa now lets programs receive and send, and keeps
            // blocking everything else in both directions.
            timer.NewSubTask("Windows Firewall rules");
            WindowsFirewall.SetAllows(inboundAllows, outboundAllows);

            // We only subscribe to events here to make sure events get generated only after
            // firewall rules have been installed at least once.
            // This avoids incorrect filter category association in netevents by making sure
            // FilterCategories is set up correctly according to the firewall settings.
            try
            {
                if (WfpNetEventSubscription is null)
                {
                    DateTime now = DateTime.Now;
                    WfpNetEventSubscription = WfpEngine.SubscribeNetEvent(WfpNetEventCallback);
                    NetEventsSince = now;
                }
            }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }
        }

        /// <summary>
        /// Whose token Eclusa's own HTTPS rule matches, or null for no rule: none in Block all; administrators (which
        /// includes the service, whose LocalSystem token holds the group enabled, so its own download is not cut off)
        /// until a manual check's window closes; otherwise the service alone, while automatic update checks are on.
        /// </summary>
        internal static string? SelfUpdateRuleSid(bool blockAll, bool autoUpdateCheck, DateTime windowUntilUtc, DateTime nowUtc)
        {
            if (blockAll)
                return null;
            if (nowUtc < windowUntilUtc)
                return ADMINISTRATORS_GROUP_SID;
            return autoUpdateCheck ? LOCAL_SYSTEM_SID : null;
        }

        internal static readonly TimeSpan SelfUpdateWindow = TimeSpan.FromMinutes(10);
        private DateTime SelfUpdateWindowUntil = DateTime.MinValue;
        private string? SelfUpdateRuleSidInstalled;

        private enum LayerKeyEnum
        {
            FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
            FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4,
            FWPM_LAYER_INBOUND_ICMP_ERROR_V6,
            FWPM_LAYER_INBOUND_ICMP_ERROR_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_LISTEN_V6,
            FWPM_LAYER_ALE_AUTH_LISTEN_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
            FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
            FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
            FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
            FWPM_LAYER_IPFORWARD_V6,
            FWPM_LAYER_IPFORWARD_V4,
        }

        private static Guid GetSublayerKey(LayerKeyEnum layer)
        {
            return layer switch
            {
                LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6 => WfpSublayerKeys.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
                LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4 => WfpSublayerKeys.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4,
                LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V6 => WfpSublayerKeys.FWPM_LAYER_INBOUND_ICMP_ERROR_V6,
                LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V4 => WfpSublayerKeys.FWPM_LAYER_INBOUND_ICMP_ERROR_V4,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6 => WfpSublayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V4 => WfpSublayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_LISTEN_V6 => WfpSublayerKeys.FWPM_LAYER_ALE_AUTH_LISTEN_V6,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_LISTEN_V4 => WfpSublayerKeys.FWPM_LAYER_ALE_AUTH_LISTEN_V4,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 => WfpSublayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 => WfpSublayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                LayerKeyEnum.FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD => WfpSublayerKeys.FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
                LayerKeyEnum.FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD => WfpSublayerKeys.FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
                LayerKeyEnum.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6 => WfpSublayerKeys.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
                LayerKeyEnum.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4 => WfpSublayerKeys.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
                LayerKeyEnum.FWPM_LAYER_IPFORWARD_V6 => WfpSublayerKeys.FWPM_LAYER_IPFORWARD_V6,
                LayerKeyEnum.FWPM_LAYER_IPFORWARD_V4 => WfpSublayerKeys.FWPM_LAYER_IPFORWARD_V4,
                _ => throw new ArgumentException("Invalid or not support layerEnum."),
            };
        }

        private static Guid GetLayerKey(LayerKeyEnum layer)
        {
            return layer switch
            {
                LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6 => LayerKeys.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
                LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4 => LayerKeys.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4,
                LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V6 => LayerKeys.FWPM_LAYER_INBOUND_ICMP_ERROR_V6,
                LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V4 => LayerKeys.FWPM_LAYER_INBOUND_ICMP_ERROR_V4,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6 => LayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V4 => LayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_LISTEN_V6 => LayerKeys.FWPM_LAYER_ALE_AUTH_LISTEN_V6,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_LISTEN_V4 => LayerKeys.FWPM_LAYER_ALE_AUTH_LISTEN_V4,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 => LayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 => LayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                LayerKeyEnum.FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD => LayerKeys.FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
                LayerKeyEnum.FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD => LayerKeys.FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
                LayerKeyEnum.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6 => LayerKeys.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
                LayerKeyEnum.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4 => LayerKeys.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
                LayerKeyEnum.FWPM_LAYER_IPFORWARD_V6 => LayerKeys.FWPM_LAYER_IPFORWARD_V6,
                LayerKeyEnum.FWPM_LAYER_IPFORWARD_V4 => LayerKeys.FWPM_LAYER_IPFORWARD_V4,
                _ => throw new ArgumentException("Invalid or not support layerEnum."),
            };
        }

        private static unsafe string ComputeFilterFingerprint(Filter f, FilterGroup category, FilterFlags flags)
        {
            using var ms = new MemoryStream(256);
            using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);

            bw.Write(f.LayerKey.ToByteArray());
            bw.Write(f.SublayerKey.ToByteArray());
            bw.Write((uint)flags);
            bw.Write((uint)f.Action);
            bw.Write(f.CalloutKey.ToByteArray());
            bw.Write(f.Weight);
            bw.Write((int)category);

            var conds = f.Conditions;
            bw.Write(conds.Count);
            for (int i = 0; i < conds.Count; ++i)
            {
                var c = conds[i];
                bw.Write(c.FieldKey.ToByteArray());
                bw.Write((int)c.MatchType);

                var cv = c.ConditionValue;
                bw.Write((uint)cv.type);
                switch (cv.type)
                {
                    case FWP_DATA_TYPE.FWP_EMPTY:
                        break;
                    case FWP_DATA_TYPE.FWP_UINT8:
                        bw.Write(cv.value.uint8);
                        break;
                    case FWP_DATA_TYPE.FWP_UINT16:
                        bw.Write(cv.value.uint16);
                        break;
                    case FWP_DATA_TYPE.FWP_UINT32:
                        bw.Write(cv.value.uint32);
                        break;
                    case FWP_DATA_TYPE.FWP_UINT64:
                        if (cv.value.uint64 != IntPtr.Zero)
                            bw.Write(System.Runtime.InteropServices.Marshal.ReadInt64(cv.value.uint64));
                        break;
                    case FWP_DATA_TYPE.FWP_BYTE_ARRAY16_TYPE:
                        if (cv.value.byteArray16 != IntPtr.Zero)
                        {
                            byte* p16 = (byte*)cv.value.byteArray16.ToPointer();
                            for (int b = 0; b < 16; ++b)
                                bw.Write(p16[b]);
                        }
                        break;
                    case FWP_DATA_TYPE.FWP_V4_ADDR_MASK:
                        if (cv.value.v4AddrMask != IntPtr.Zero)
                        {
                            var v4 = (FWP_V4_ADDR_AND_MASK*)cv.value.v4AddrMask.ToPointer();
                            bw.Write(v4->addr);
                            bw.Write(v4->mask);
                        }
                        break;
                    case FWP_DATA_TYPE.FWP_V6_ADDR_MASK:
                        if (cv.value.v6AddrMask != IntPtr.Zero)
                        {
                            var v6 = (FWP_V6_ADDR_AND_MASK*)cv.value.v6AddrMask.ToPointer();
                            for (int b = 0; b < 16; ++b)
                                bw.Write(v6->addr[b]);
                            bw.Write(v6->prefixLength);
                        }
                        break;
                    case FWP_DATA_TYPE.FWP_RANGE_TYPE:
                        if (cv.value.rangeValue != IntPtr.Zero)
                        {
                            var rng = (FWP_RANGE0*)cv.value.rangeValue.ToPointer();
                            bw.Write((uint)rng->valueLow.type);
                            bw.Write(rng->valueLow.value.uint32);
                            bw.Write((uint)rng->valueHigh.type);
                            bw.Write(rng->valueHigh.value.uint32);
                        }
                        break;
                    case FWP_DATA_TYPE.FWP_BYTE_BLOB_TYPE:
                    case FWP_DATA_TYPE.FWP_SECURITY_DESCRIPTOR_TYPE:
                        if (cv.value.byteBlob != IntPtr.Zero)
                        {
                            var blob = (FWP_BYTE_BLOB*)cv.value.byteBlob.ToPointer();
                            bw.Write(blob->size);
                            if ((blob->data != IntPtr.Zero) && (blob->size > 0))
                            {
                                byte* pb = (byte*)blob->data.ToPointer();
                                for (uint b = 0; b < blob->size; ++b)
                                    bw.Write(pb[b]);
                            }
                        }
                        break;
                    case FWP_DATA_TYPE.FWP_SID:
                        if (cv.value.sid != IntPtr.Zero)
                        {
                            byte subCount = System.Runtime.InteropServices.Marshal.ReadByte(cv.value.sid, 1);
                            int sidLen = 8 + (4 * subCount);
                            bw.Write(sidLen);
                            byte* ps = (byte*)cv.value.sid.ToPointer();
                            for (int b = 0; b < sidLen; ++b)
                                bw.Write(ps[b]);
                        }
                        break;
                    default:
                        bw.Write(cv.value.uint64.ToInt64());
                        break;
                }
            }

            bw.Flush();
            ms.Position = 0;
            return Hasher.HashStream(ms);
        }

        private void InstallWfpFilter(
            Filter f,
            FilterGroup category,
            Dictionary<ulong, FilterGroup> fltCatTrx,
            FilterFlags flags = FilterFlags.FWPM_FILTER_FLAG_PERSISTENT)
        {
            Debug.Assert(category != FilterGroup.Invalid);
            Debug.Assert(category != FilterGroup.ExternalApp);

            try
            {
                f.Flags = flags;

                if ((PendingWfpFilters is not null) && (PendingFingerprintOccurrences is not null))
                {
                    string baseFp = ComputeFilterFingerprint(f, category, flags);
                    int occ = PendingFingerprintOccurrences.TryGetValue(baseFp, out int count) ? count : 0;
                    PendingFingerprintOccurrences[baseFp] = occ + 1;
                    string key = string.Concat(baseFp, "#", occ.ToString(System.Globalization.CultureInfo.InvariantCulture));

                    if (ActiveWfpFilters.TryGetValue(key, out InstalledWfpFilter existing))
                    {
                        PendingWfpFilters[key] = existing;
                        fltCatTrx[existing.FilterId] = existing.Category;
                        return;
                    }

                    f.FilterKey = Guid.NewGuid();
                    WfpEngine.RegisterFilter(f);
                    var installed = new InstalledWfpFilter(f.FilterKey, f.FilterId, category);
                    PendingWfpFilters[key] = installed;
                    fltCatTrx[f.FilterId] = category;
                }
                else
                {
                    // Dynamic out-of-band filter insertion (e.g., temporary child-process or wildcard exception)
                    f.FilterKey = Guid.NewGuid();
                    WfpEngine.RegisterFilter(f);
                    fltCatTrx[f.FilterId] = category;
                    var installed = new InstalledWfpFilter(f.FilterKey, f.FilterId, category);
                    string dynKey = "dyn:" + f.FilterKey.ToString("N");
                    if (PendingDynamicFilters is not null)
                        PendingDynamicFilters.Add(new KeyValuePair<string, InstalledWfpFilter>(dynKey, installed));
                    else
                        ActiveWfpFilters[dynKey] = installed;
                }
            }
            catch (Exception e)
            {
                // A permit that fails to install only leaves something blocked, but a missing default block leaves
                // the machine open on that layer. Never commit such a ruleset: abort the WFP transaction so the
                // previous, complete ruleset stays in force. Boot-time filters only cover the window before BFE
                // starts, so a failure there is logged but does not hold back the main ruleset.
                string what = $"WFP filter '{f.DisplayName}' ({f.DisplayDescription}; {category}; {f.Action}; layer {f.LayerKey})";
                bool critical = (category == FilterGroup.DefaultAction)
                    && (f.Action == FilterActions.FWP_ACTION_BLOCK)
                    && ((flags & FilterFlags.FWPM_FILTER_FLAG_BOOTTIME) == 0);
                if (critical)
                    throw new CriticalWfpFilterException($"Could not install {what}. The previous ruleset stays in force.", e);
                Utils.Log($"Could not install {what}: {e.Message}", Utils.LOG_ID_SERVICE);
            }
        }

        // Whether a request from a controller needs the password: with a password set the service is always locked,
        // AutoLearn included, so every change needs it, other than the few PasswordLock.IsAllowedWhileLocked lets through.
        // No password set: the change cannot be authorized at all (see PasswordLock.IsAllowedWithoutPassword).
        private static bool IsRefusedWithoutPassword(PipeMessage msg, FirewallMode currentMode, bool callerIsAdmin)
        {
            return ((int)msg.Type > 2047)
                && !PasswordLock.HasPassword
                && !PasswordLock.IsAllowedWithoutPassword(msg.Type, currentMode, (msg as PipeMessageModeSwitch)?.Mode, callerIsAdmin);
        }

        private static bool NeedsPassword(PipeMessage msg, FirewallMode currentMode, bool callerIsAdmin)
        {
            return ((int)msg.Type > 2047)
                && PasswordLock.IsLocked
                && !PasswordLock.IsAllowedWhileLocked(msg.Type, currentMode, (msg as PipeMessageModeSwitch)?.Mode, callerIsAdmin);
        }

        // With RequireAdminForChanges (on by default since this version), whether a change needs an elevated caller. What
        // can only restrict access stays open to every controller, so that a user without administrator rights can still
        // react at once: Lock, and a mode switch that cannot open anything (to Block all; to Normal from AutoLearn or
        // Normal). From Block all, Normal opens the exceptions again, so it needs elevation like any other change.
        // Checked on the pipe thread for a quick refusal and again on the service thread against the mode at the moment
        // the change is applied, so that a switch that was restricting when it arrived is not applied once it no longer is.
        // Changing the password is left out too: it needs the current password, which the service checks with the change,
        // and opens nothing, so the user can change their own password without an administrator. The first password needs
        // none either.
        internal static bool NeedsElevation(MessageType type, FirewallMode currentMode, FirewallMode? requestedMode, bool requireAdminForChanges, bool callerIsAdmin)
        {
            if (!requireAdminForChanges || callerIsAdmin || ((int)type <= 2047))
                return false;
            if ((type == MessageType.LOCK) || (type == MessageType.SET_PASSPHRASE))
                return false;
            if ((type == MessageType.MODE_SWITCH) && PasswordLock.IsRestrictingModeSwitch(currentMode, requestedMode))
                return false;
            return true;
        }

        // Turning RequireAdminForChanges on only tightens who may change the firewall, so any caller with the password may
        // do it; turning it off loosens that, so only an elevated administrator may. (While it is on, NeedsElevation already
        // refuses every other change from a caller without elevation.) A user who turns it on without administrator
        // credentials can no longer make changes until an administrator turns it off: that is what the option is for.
        internal static bool MayChangeRequireAdmin(bool current, bool requested, bool callerIsAdmin)
        {
            return callerIsAdmin || requested || !current;
        }

        /// <summary>
        /// Whether the service may tell a caller where a process's program is: for a process in the caller's own session; in
        /// session 0, for a service (running as SYSTEM, LocalService, NetworkService or a service's own account, or started
        /// by the service control manager under any account) and for the caller's own user's programs; and otherwise only
        /// with a view key, the one given against the password to look at Connections. Session 0 also runs other users'
        /// programs (a scheduled task, an SSH or remote PowerShell session): those need the key. An unknown session or user
        /// tells nothing (unlike AutoLearn's rule, where an unknown session is no reason to refuse a prompt).
        /// </summary>
        internal static bool MayRevealProcessPath(uint? callerSessionId, string? callerUserSid, uint? processSessionId, string? processUserSid,
            bool processServiceLogon, bool hasViewKey)
        {
            if ((callerSessionId is not uint caller) || (processSessionId is not uint owner))
                return false;
            if (hasViewKey)
                return true;
            if (owner != 0)
                return owner == caller;
            return IsServiceAccount(processUserSid) || processServiceLogon
                || ((processUserSid is not null) && string.Equals(processUserSid, callerUserSid, StringComparison.OrdinalIgnoreCase));
        }

        internal static bool IsServiceAccount(string? sid)
        {
            return (sid is not null)
                && ((sid == "S-1-5-18") || (sid == "S-1-5-19") || (sid == "S-1-5-20")
                    || sid.StartsWith("S-1-5-80-", StringComparison.OrdinalIgnoreCase));
        }

        // A refusal gets the same answer as a process that is gone, so it does not tell whether another session runs that
        // process id. The caller's user and the key are looked at only when they are needed.
        internal static PipeMessage AnswerGetProcessPath(PipeMessageGetProcessPath args, uint? callerSessionId, Func<string?> callerUserSid,
            Func<string?, bool> isViewKey, Func<uint, (string Path, uint? SessionId, string? UserSid, bool ServiceLogon)> lookUp)
        {
            var (path, session, user, serviceLogon) = lookUp(args.Pid);
            if (string.IsNullOrEmpty(path))
                return PipeMessageError.Instance;
            string? caller = ((session == 0) && !IsServiceAccount(user) && !serviceLogon && (user is not null)) ? callerUserSid() : null;
            if (!MayRevealProcessPath(callerSessionId, caller, session, user, serviceLogon, false)
                && !MayRevealProcessPath(callerSessionId, caller, session, user, serviceLogon, isViewKey(args.Authorization)))
            {
                return PipeMessageError.Instance;
            }
            return args.CreateResponse(path);
        }

        // Stopping the service, the manual update window and a reset of a forgotten password need an elevated
        // administrator. The first password needs none, on a new installation as on an upgrade, so that the user enters
        // one password, not two: it is asked for on Eclusa's first start. A program that set it first could at worst
        // lock the user out of managing Eclusa, which the user sees at once and an administrator undoes with a reset;
        // with RequireAdminForChanges off (upgrades keep the setting they had) it could also authorize changes, until
        // that reset. Changing a password that is set needs the current one instead (checked with the change, counting
        // towards the cooldown) and no elevation. Checked on the pipe thread and again on the service thread.
        //
        // An elevated tray's hand-over to one without elevation, and the links it opens as the user, are for elevated trays
        // only: a program without elevation has neither to ask for.
        internal static bool RequiresAdministrator(MessageType type)
        {
            return (type == MessageType.STOP_SERVICE)
                || (type == MessageType.SELF_UPDATE_WINDOW)
                || (type == MessageType.RESET_PASSPHRASE)
                || (type == MessageType.START_TRAY_AFTER_EXIT)
                || (type == MessageType.OPEN_FOR_USER);
        }

        internal static PasswordCaller CallerOf(PipeRequest request) => new(request.CallerIsAdmin, request.CallerProcessId, request.CallerSessionId);

        // The answer to a refused password: for UNLOCK an error, for a change "locked", as before; during a cooldown both
        // say how many seconds remain until a password is checked again, which a tray of an earlier version ignores.
        internal static PipeMessage RefusalFor(MessageType type, PasswordCheck check, TimeSpan wait)
        {
            int? retryAfterSeconds = (check == PasswordCheck.CoolingDown) ? Math.Max(1, (int)Math.Ceiling(wait.TotalSeconds)) : null;
            if (type == MessageType.UNLOCK)
                return (retryAfterSeconds is null) ? PipeMessageError.Instance : new PipeMessageError(retryAfterSeconds);
            return (retryAfterSeconds is null) ? PipeMessageLocked.Instance : new PipeMessageLocked(retryAfterSeconds);
        }

        // Checks, on the service thread and against the current state, what a change carries. The service is never
        // unlocked by this, so there is no window in which another program could send a change of its own. AutoLearn's
        // Allow may carry the AutoLearn key instead of the password; nothing else accepts the key. Wrong passwords count
        // towards the cooldown of callers with the same elevation (PasswordLock.Check).
        private PasswordCheck Authorize(PipeRequest request, out TimeSpan wait)
        {
            wait = TimeSpan.Zero;
            PipeMessage msg = request.Request;
            if (IsRefusedWithoutPassword(msg, VisibleState.Mode, request.CallerIsAdmin))
                return PasswordCheck.Wrong;
            if (!NeedsPassword(msg, VisibleState.Mode, request.CallerIsAdmin))
                return PasswordCheck.Right;

            string? authorization = PasswordLock.AuthorizationOf(msg);
            if (authorization is null)
                return PasswordCheck.Wrong;

            // A key is never checked as a password, so a stale or revoked key does not count as a wrong password. It
            // authorizes only an AutoLearn Allow, from the process it was issued to, and not when every Allow asks for
            // the password. Using it does not extend it.
            if (msg.Type == MessageType.ADD_EXCEPTIONS)
                return TrayActionKeys.Validate(authorization, request.CallerProcessId, request.CallerSessionId, DateTime.UtcNow) ? PasswordCheck.Right : PasswordCheck.Wrong;
            if (CallerKeys.LooksLikeKey(authorization))
            {
                return ((msg.Type == MessageType.AUTOLEARN_ALLOW)
                    && !ActiveConfig.Service.AutoLearnPasswordEveryAllow
                    && IsValidAutoLearnKey(authorization, request)) ? PasswordCheck.Right : PasswordCheck.Wrong;
            }

            using var unlock = FileLocker.UnlockTemporarily(PasswordLock.PasswordFilePath);
            return PasswordLock.Check(authorization, CallerOf(request), out wait);
        }

        // AutoLearn may be entered only from Normal (or re-entered while already in it).
        internal static bool CanEnterLearning(FirewallMode currentMode, FirewallMode newMode)
        {
            return (newMode != FirewallMode.Learning)
                || (currentMode == FirewallMode.Normal)
                || (currentMode == FirewallMode.Learning);
        }

        // An AutoLearn Allow may only open the application its prompt was about: a prompt for it (of the same kind,
        // outbound or inbound) must have been queued in this AutoLearn session, every exception must be a permanent
        // one for that executable alone, with a policy, and the program must not be one that runs other programs' code.
        internal static bool IsValidAutoLearnAllow(PipeMessageAutoLearnAllow msg, AutoLearnSessionQueue queue)
        {
            if (Utils.IsNullOrEmpty(msg.AppPath) || (msg.Exceptions.Count == 0))
                return false;
            if (!queue.WasQueued(AutoLearnCandidate.MakePromptKey(msg.AppPath, msg.IsInboundRequest)))
                return false;
            // Programs that run other programs' code are never queued; refuse them by name as well, whatever the queue says.
            if (CodeRunnerPrograms.IsKnownFileName(msg.AppPath))
                return false;

            for (int i = 0; i < msg.Exceptions.Count; ++i)
            {
                FirewallExceptionV3? ex = msg.Exceptions[i];
                if ((ex is null) || (ex.Policy is null) || (ex.Timer != AppExceptionTimer.Permanent))
                    return false;
                if (!((ex.Subject is ExecutableSubject exe) && string.Equals(exe.ExecutablePath, msg.AppPath, StringComparison.OrdinalIgnoreCase)))
                    return false;
            }
            return true;
        }

        /// <summary>
        /// What an AutoLearn Allow that passed <see cref="IsValidAutoLearnAllow"/> stores: the service's own grant for the
        /// prompt it queued (AutoLearnSessionQueue.BuildGrant), never the exceptions the controller sent. Null, with the
        /// reason, when the prompt can no longer be granted (an inbound request for an application whose exceptions
        /// changed) or the request asks for more than the grant (AutoLearnSessionQueue.AsksForMore). differs: the request
        /// asks for no more but is not the grant, as with a controller that has not read a database update yet.
        /// </summary>
        internal static List<FirewallExceptionV3>? AutoLearnGrantFor(PipeMessageAutoLearnAllow msg, AutoLearnSessionQueue queue, IReadOnlyList<FirewallExceptionV3> appExceptions,
            Func<ExecutableSubject, List<FirewallExceptionV3>> fromDatabase, out string? refusal, out bool differs)
        {
            differs = false;
            AutoLearnCandidate? queued = queue.FindQueued(AutoLearnCandidate.MakePromptKey(msg.AppPath, msg.IsInboundRequest));
            if (queued is null)
            {
                refusal = "no such prompt was queued in this AutoLearn session";
                return null;
            }
            List<FirewallExceptionV3>? grant = AutoLearnSessionQueue.BuildGrant(queued, appExceptions, fromDatabase);
            if (grant is null)
            {
                refusal = "the application's exceptions no longer allow an inbound request";
                return null;
            }
            refusal = AutoLearnSessionQueue.AsksForMore(msg.Exceptions, grant);
            if (refusal is not null)
                return null;

            differs = (msg.Exceptions.Count != grant.Count);
            for (int i = 0; !differs && (i < grant.Count); ++i)
            {
                differs = !msg.Exceptions[i].Subject.Equals(grant[i].Subject)
                    || !SerializationHelper.Serialize(msg.Exceptions[i].Policy).SequenceEqual(SerializationHelper.Serialize(grant[i].Policy));
            }
            return grant;
        }

        // AutoLearn keys (see CallerKeys): issued to the controller process that gives the password when it enters
        // AutoLearn or confirms the password during it; revoked when AutoLearn ends, on Lock, when the password changes,
        // CallerKeys.Lifetime after they were issued (use does not extend it), and when the session they were issued
        // in locks, logs off or disconnects. A key lets that one process read its session's prompts and, unless every Allow asks for the
        // password (AutoLearnPasswordEveryAllow), answer them without the password, while the service stays locked for
        // everything else.
        private readonly CallerKeys AutoLearnGrants = new();

        // Keys for one tray change and for viewing the exceptions and the log. The kernel says which process and session
        // is calling (request.CallerProcessId), so a key is worth nothing to any other process.
        private readonly CallerKeys TrayActionKeys = CallerKeys.ForTrayActions();
        private readonly CallerKeys ViewKeys = CallerKeys.ForViews();

        private const int MaxTrayExceptions = 256;

        // After the password was verified. Null when the caller may not have the key: its process is unknown, no password
        // is set, or it would be refused the change anyway.
        private string? IssueKey(KeyPurpose purpose, PipeRequest request)
        {
            if ((request.CallerProcessId is not uint pid) || !PasswordLock.HasPassword)
                return null;

            switch (purpose)
            {
                case KeyPurpose.View:
                    return ViewKeys.Issue(pid, request.CallerSessionId, DateTime.UtcNow);
                case KeyPurpose.TrayAction:
                    if (ActiveConfig.Service.RequireAdminForChanges && !request.CallerIsAdmin)
                        return null;
                    return TrayActionKeys.Issue(pid, request.CallerSessionId, DateTime.UtcNow);
                default:
                    return null;
            }
        }

        // Every key in every session: a new password, or a Lock from an unknown session.
        private void RevokeAllKeys()
        {
            AutoLearnGrants.Clear();
            TrayActionKeys.Clear();
            ViewKeys.Clear();
        }

        // A tray action allows particular programs, services or packages. What would open the network for every program
        // is never one of them, whatever the controller sends.
        internal static bool IsValidTrayAddition(List<FirewallExceptionV3> exceptions)
        {
            if ((exceptions.Count == 0) || (exceptions.Count > MaxTrayExceptions))
                return false;
            foreach (FirewallExceptionV3 ex in exceptions)
            {
                if ((ex?.Policy is null) || !ExceptionSubject.NamesProgram(ex.Subject))
                    return false;
            }
            return true;
        }

        // Null when the caller cannot use a key: its process is unknown, or changes need elevation and it has none, so
        // that its answers would be refused anyway.
        private string? IssueAutoLearnKey(PipeRequest request)
        {
            if (request.CallerProcessId is null)
                return null;
            if (ActiveConfig.Service.RequireAdminForChanges && !request.CallerIsAdmin)
                return null;
            return AutoLearnGrants.Issue(request.CallerProcessId.Value, request.CallerSessionId, DateTime.UtcNow);
        }

        private bool IsValidAutoLearnKey(string? key, PipeRequest request)
        {
            return (VisibleState.Mode == FirewallMode.Learning)
                && AutoLearnGrants.Validate(key, request.CallerProcessId, request.CallerSessionId, DateTime.UtcNow);
        }

        // Called by the service when a session locks, logs off or disconnects (any thread).
        internal void RevokeAutoLearnKeysOfSession(uint sessionId, string why)
        {
            TrayActionKeys.RevokeSession(sessionId);
            ViewKeys.RevokeSession(sessionId);
            if (AutoLearnGrants.RevokeSession(sessionId))
                Utils.Log($"Revoked the AutoLearn key of session {sessionId} ({why}); the next prompt asks for the password.", Utils.LOG_ID_SERVICE);
        }

        // Raised when a filter that keeps the machine blocked cannot be installed. It is the only failure that may abort
        // a ruleset rebuild; per-rule error handling must let it through.
        private sealed class CriticalWfpFilterException : Exception
        {
            public CriticalWfpFilterException(string message, Exception inner)
                : base(message, inner)
            { }
        }

        private void InstallBootTimeFilters(Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            // Boot-time filters are active only before BFE starts. Every mode blocks: AutoLearn blocks like Normal mode,
            // so a reboot while in AutoLearn must not leave the boot window unprotected.

            // Kernel rule: FWPM_FILTER_FLAG_BOOTTIME must be placed in FWPM_SUBLAYER_UNIVERSAL (Guid.Empty)
            // and must never reference user-mode ALE_APP_ID / ALE_PACKAGE_ID / ALE_USER_ID conditions.
            void RegisterBootFilter(
                string name,
                LayerKeyEnum layer,
                FilterActions action,
                ulong weight,
                FilterConditionList conditions,
                FilterGroup group)
            {
                using var f = new Filter(name, "Eclusa Boot-Time Protection", ECLUSA_PROVIDER_KEY, action, weight, conditions);
                f.LayerKey = GetLayerKey(layer);
                f.SublayerKey = Guid.Empty;
                InstallWfpFilter(f, group, fltCatTrx, FilterFlags.FWPM_FILTER_FLAG_BOOTTIME);
            }

            // 1. Default Boot-Time blocks for non-loopback traffic
            LayerKeyEnum[] inboundLayers = new[]
            {
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6
            };
            foreach (var layer in inboundLayers)
            {
                var conds = new FilterConditionList();
                conds.Add(new FlagsFilterCondition(ConditionFlags.FWP_CONDITION_FLAG_IS_LOOPBACK, FieldMatchType.FWP_MATCH_FLAGS_NONE_SET));
                RegisterBootFilter("Boot-time inbound block", layer, FilterActions.FWP_ACTION_BLOCK, (ulong)FilterWeights.DefaultBlock, conds, FilterGroup.DefaultAction);
            }

            LayerKeyEnum[] outboundLayers = new[]
            {
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6
            };
            foreach (var layer in outboundLayers)
            {
                var conds = new FilterConditionList();
                conds.Add(new FlagsFilterCondition(ConditionFlags.FWP_CONDITION_FLAG_IS_LOOPBACK, FieldMatchType.FWP_MATCH_FLAGS_NONE_SET));
                RegisterBootFilter("Boot-time outbound block", layer, FilterActions.FWP_ACTION_BLOCK, (ulong)FilterWeights.DefaultBlock, conds, FilterGroup.DefaultAction);
            }

            // Forwarded traffic (hotspot, connection sharing, virtual machine NAT) is blocked during boot in every filtering
            // mode, even where a special exception allows it later: no exception applies before the service starts.
            foreach (var layer in new[] { LayerKeyEnum.FWPM_LAYER_IPFORWARD_V4, LayerKeyEnum.FWPM_LAYER_IPFORWARD_V6 })
                RegisterBootFilter("Boot-time forwarding block", layer, FilterActions.FWP_ACTION_BLOCK, (ulong)FilterWeights.DefaultBlock, new FilterConditionList(), FilterGroup.DefaultAction);

            // 2. Address configuration during boot (DHCPv4, DHCPv6, IPv6 NDP/SLAAC), only where the matching special
            // exception allows it once the service runs.
            (bool bootDhcp, bool bootNdp) = BootTimePermits(VisibleState.Mode,
                ActiveConfig.Service.ActiveProfile.HasSpecialException(DHCP_CLIENT_EXCEPTION),
                ActiveConfig.Service.ActiveProfile.HasSpecialException(FILTERED_ICMP_EXCEPTION));
            if (bootDhcp)
            {
                // DHCPv4 outbound (UDP 68 -> 67) & inbound (UDP 67 -> 68). The remote address stays open: before an
                // address is configured the local subnet is unknown, and renewing a lease uses the server's unicast address.
                {
                    var dhcp4Out = new FilterConditionList();
                    dhcp4Out.Add(new ProtocolFilterCondition((byte)Protocol.UDP));
                    dhcp4Out.Add(new PortFilterCondition(68, RemoteOrLocal.Local));
                    dhcp4Out.Add(new PortFilterCondition(67, RemoteOrLocal.Remote));
                    RegisterBootFilter("Boot-time DHCPv4 out", LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V4, FilterActions.FWP_ACTION_PERMIT, (ulong)FilterWeights.DefaultPermit, dhcp4Out, FilterGroup.DefaultAction);

                    var dhcp4In = new FilterConditionList();
                    dhcp4In.Add(new ProtocolFilterCondition((byte)Protocol.UDP));
                    dhcp4In.Add(new PortFilterCondition(68, RemoteOrLocal.Local));
                    dhcp4In.Add(new PortFilterCondition(67, RemoteOrLocal.Remote));
                    RegisterBootFilter("Boot-time DHCPv4 in", LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FilterActions.FWP_ACTION_PERMIT, (ulong)FilterWeights.DefaultPermit, dhcp4In, FilterGroup.DefaultAction);
                }

                // DHCPv6 outbound & inbound (UDP 546 <-> 547)
                {
                    var dhcp6Out = new FilterConditionList();
                    dhcp6Out.Add(new ProtocolFilterCondition((byte)Protocol.UDP));
                    dhcp6Out.Add(new PortFilterCondition(546, RemoteOrLocal.Local));
                    dhcp6Out.Add(new PortFilterCondition(547, RemoteOrLocal.Remote));
                    dhcp6Out.Add(new IpFilterCondition(Dhcp6ServersMulticast, 128, RemoteOrLocal.Remote));
                    RegisterBootFilter("Boot-time DHCPv6 out", LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6, FilterActions.FWP_ACTION_PERMIT, (ulong)FilterWeights.DefaultPermit, dhcp6Out, FilterGroup.DefaultAction);

                    var dhcp6In = new FilterConditionList();
                    dhcp6In.Add(new ProtocolFilterCondition((byte)Protocol.UDP));
                    dhcp6In.Add(new PortFilterCondition(546, RemoteOrLocal.Local));
                    dhcp6In.Add(new PortFilterCondition(547, RemoteOrLocal.Remote));
                    dhcp6In.Add(new IpFilterCondition(Ip6LinkLocalPrefix, Ip6LinkLocalPrefixLength, RemoteOrLocal.Remote));
                    RegisterBootFilter("Boot-time DHCPv6 in", LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FilterActions.FWP_ACTION_PERMIT, (ulong)FilterWeights.DefaultPermit, dhcp6In, FilterGroup.DefaultAction);
                }
            }

            if (bootNdp)
            {
                // IPv6 Neighbor Discovery / Router Discovery (ICMPv6 types 133..136)
                ushort[] ndpTypes = new ushort[] { 133, 134, 135, 136 };
                foreach (var layer in new[] { LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 })
                {
                    var ndpConds = new FilterConditionList();
                    ndpConds.Add(new ProtocolFilterCondition((byte)Protocol.ICMPv6));
                    foreach (ushort icmpType in ndpTypes)
                        ndpConds.Add(new IcmpTypeFilterCondition(icmpType));
                    RegisterBootFilter("Boot-time IPv6 NDP", layer, FilterActions.FWP_ACTION_PERMIT, (ulong)FilterWeights.DefaultPermit, ndpConds, FilterGroup.DefaultAction);
                }
            }
        }

        // One filter of a rule at one layer, from what RuleBuild.Read made of its strings. icmp: at an ICMP error layer, the
        // ICMP types and codes of this filter (null: no ICMP condition).
        private void ConstructFilter(RuleDef r, RuleConditions c, LayerKeyEnum layer, IcmpGroup? icmp, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            // Local helper methods

            bool addCommonIpFilterCondition(IpFilterCondition cond, FilterConditionList coll)
            {
                if (cond.IsIPv6 == LayerIsV6Stack(layer))
                {
                    coll.Add(cond);
                    return true;
                }
                return false;
            }
            bool addIpFilterCondition(IpAddrMask peerAddr, RemoteOrLocal peerType, FilterConditionList coll)
            {
                if (peerAddr.IsIPv6 == LayerIsV6Stack(layer))
                {
                    coll.Add(new IpFilterCondition(peerAddr.Address, (byte)peerAddr.PrefixLen, peerType));
                    return true;
                }
                return false;
            }
            // ---------------------------------------

            using var conditions = new FilterConditionList();

            // Application identity
            if (!Utils.IsNullOrEmpty(r.AppContainerSid))
            {
                System.Diagnostics.Debug.Assert(!r.AppContainerSid.Equals("*"));

                // Skip filter if OS is not supported
                if (!Eclusa.Windows.VersionInfo.Win81OrNewer)
                    return;

                if (!LayerIsIcmpError(layer))
                    conditions.Add(new PackageIdFilterCondition(r.AppContainerSid));
                else
                    return;
            }
            else
            {
                if (!Utils.IsNullOrEmpty(r.ServiceName))
                {
                    System.Diagnostics.Debug.Assert(!r.ServiceName.Equals("*"));
                    if (!LayerIsIcmpError(layer))
                        conditions.Add(new ServiceNameFilterCondition(r.ServiceName));
                    else
                        return;
                }

                if (!Utils.IsNullOrEmpty(r.Application))
                {
                    System.Diagnostics.Debug.Assert(!r.Application.Equals("*"));

                    if (!LayerIsIcmpError(layer))
                        conditions.Add(new AppIdFilterCondition(r.Application, false, true));
                    else
                        return;
                }
            }

            // Process token: the ICMP error layers carry no user, so a rule limited to a group installs nothing there.
            if (!Utils.IsNullOrEmpty(r.LocalUserSid))
            {
                if (LayerIsIcmpError(layer))
                    return;
                conditions.Add(new UserIdFilterCondition(r.LocalUserSid, RemoteOrLocal.Local));
            }

            // Remote IP address. An item that gives no address for this layer (another IP version, or a keyword that has
            // no address yet) adds nothing; a rule left with none for this layer has no filter here.
            if (c.RemoteAddresses is not null)
            {
                bool validAddressFound = false;
                foreach (AddressItem item in c.RemoteAddresses)
                {
                    if (item.Mask is IpAddrMask mask)
                        validAddressFound |= addIpFilterCondition(mask, RemoteOrLocal.Remote, conditions);
                    else if (item.Keyword == RuleDef.LOCALSUBNET_ID)
                    {
                        foreach (var filter in LocalSubnetFilterConditions)
                            validAddressFound |= addCommonIpFilterCondition((IpFilterCondition)filter, conditions);
                    }
                    else if (item.Keyword == "DefaultGateway")
                    {
                        foreach (var filter in GatewayFilterConditions)
                            validAddressFound |= addCommonIpFilterCondition((IpFilterCondition)filter, conditions);
                    }
                    else if (item.Keyword == "DNS")
                    {
                        foreach (var filter in DnsFilterConditions)
                            validAddressFound |= addCommonIpFilterCondition((IpFilterCondition)filter, conditions);
                    }
                }

                if (!validAddressFound)
                    return;
            }

            // Local IP address
            if (c.LocalAddresses is not null)
            {
                bool validLocalAddressFound = false;
                foreach (AddressItem item in c.LocalAddresses)
                {
                    if (item.Mask is IpAddrMask mask)
                        validLocalAddressFound |= addIpFilterCondition(mask, RemoteOrLocal.Local, conditions);
                    else if (item.Keyword == RuleDef.LOCALSUBNET_ID)
                    {
                        foreach (var addr in LocalSubnetAddreses)
                            validLocalAddressFound |= addIpFilterCondition(addr, RemoteOrLocal.Local, conditions);
                    }
                    else if (item.Keyword == "DefaultGateway")
                    {
                        foreach (var addr in GatewayAddresses)
                            validLocalAddressFound |= addIpFilterCondition(addr, RemoteOrLocal.Local, conditions);
                    }
                    else if (item.Keyword == "DNS")
                    {
                        foreach (var addr in DnsAddresses)
                            validLocalAddressFound |= addIpFilterCondition(addr, RemoteOrLocal.Local, conditions);
                    }
                }

                if (!validLocalAddressFound)
                    return;
            }

            // We never want to affect loopback traffic
            conditions.Add(new FlagsFilterCondition(ConditionFlags.FWP_CONDITION_FLAG_IS_LOOPBACK, FieldMatchType.FWP_MATCH_FLAGS_NONE_SET));

            // Protocol
            if ((r.Protocol != Protocol.Any) && !c.AnyProtocol)
            {
                if (LayerIsAleAuthConnect(layer) || LayerIsAleAuthRecvAccept(layer))
                {
                    if (r.Protocol == Protocol.TcpUdp)
                    {
                        conditions.Add(new ProtocolFilterCondition((byte)Protocol.TCP));
                        conditions.Add(new ProtocolFilterCondition((byte)Protocol.UDP));
                    }
                    else
                        conditions.Add(new ProtocolFilterCondition((byte)r.Protocol));
                }
            }

            // Ports
            if (c.LocalPorts is not null)
            {
                foreach ((ushort minPort, ushort maxPort) in c.LocalPorts)
                    conditions.Add(new PortFilterCondition(minPort, maxPort, RemoteOrLocal.Local));
            }
            if (c.RemotePorts is not null)
            {
                foreach ((ushort minPort, ushort maxPort) in c.RemotePorts)
                    conditions.Add(new PortFilterCondition(minPort, maxPort, RemoteOrLocal.Remote));
            }

            // ICMP. At the ICMP error layers a filter matches one group's types and codes (conditions on one key are ORed,
            // on different keys ANDed), so that a type is never matched with another type's code. The ALE layers cannot
            // match the code.
            if (LayerIsIcmpError(layer))
            {
                if (icmp is not null)
                {
                    foreach (byte type in icmp.Types)
                        conditions.Add(new IcmpErrorTypeFilterCondition(type));
                    if (icmp.Codes is not null)
                    {
                        foreach (byte code in icmp.Codes)
                            conditions.Add(new IcmpErrorCodeFilterCondition(code));
                    }
                }
            }
            else if (c.IcmpTypes is not null)
            {
                foreach (byte type in c.IcmpTypes)
                    conditions.Add(new IcmpTypeFilterCondition(type));
            }

            // Create and install filter
            using var f = new Filter(
                r.ExceptionId.ToString(),
                r.Name,
                ECLUSA_PROVIDER_KEY,
                (r.Action == RuleAction.Allow) ? FilterActions.FWP_ACTION_PERMIT : FilterActions.FWP_ACTION_BLOCK,
                r.Weight,
                conditions
            );
            f.LayerKey = GetLayerKey(layer);
            f.SublayerKey = GetSublayerKey(layer);

            InstallWfpFilter(f, r.Category, fltCatTrx);
        }

        private void InstallRawSocketBlocks(Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            InstallRawSocketBlocks(LayerKeyEnum.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4, fltCatTrx);
            InstallRawSocketBlocks(LayerKeyEnum.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6, fltCatTrx);
        }

        private void InstallRawSocketBlocks(LayerKeyEnum layer, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            using var f = new Filter(
                "Raw socket block",
                string.Empty,
                ECLUSA_PROVIDER_KEY,
                FilterActions.FWP_ACTION_BLOCK,
                (ulong)FilterWeights.RawSocketBlock
            );
            f.LayerKey = GetLayerKey(layer);
            f.SublayerKey = GetSublayerKey(layer);
            f.Conditions.Add(new FlagsFilterCondition(ConditionFlags.FWP_CONDITION_FLAG_IS_RAW_ENDPOINT, FieldMatchType.FWP_MATCH_FLAGS_ANY_SET));

            InstallWfpFilter(f, FilterGroup.RawSocket, fltCatTrx);
        }

        // WSL 2's virtual adapter: "vEthernet (WSL)" before the Hyper-V firewall, "vEthernet (WSL (Hyper-V firewall))" on
        // Windows 11 22H2 and later with WSL 2.0 or later. Looked up by exact alias, without enumerating adapters (see the
        // note in ReenumerateAdresses about GetAllNetworkInterfaces).
        private static readonly string[] WslInterfaceAliases = { "vEthernet (WSL)", "vEthernet (WSL (Hyper-V firewall))" };

        // With the WSL 2 special exception Eclusa lets every program talk to and from WSL 2's adapter (see
        // InstallWsl2Filters); Windows Firewall gets the same, limited to that adapter.
        private void AddWslInterfaceAllows(HashSet<InboundAllow> inbound, HashSet<OutboundAllow> outbound)
        {
            bool permit = (VisibleState.Mode != FirewallMode.BlockAll)
                && ActiveConfig.Service.ActiveProfile.HasSpecialException(WSL_EXCEPTION);
            if (!permit)
                return;
            foreach (string ifAlias in GetWslInterfaceAliases())
            {
                inbound.Add(new InboundAllow(null, null, null, WindowsFirewall.NET_FW_IP_PROTOCOL_ANY, null, null, ifAlias));
                outbound.Add(new OutboundAllow(null, null, null, WindowsFirewall.NET_FW_IP_PROTOCOL_ANY, null, null, ifAlias));
            }
        }

        private static List<string> GetWslInterfaceAliases()
        {
            var found = new List<string>();
            foreach (string ifAlias in WslInterfaceAliases)
            {
                try
                {
                    if (LocalInterfaceCondition.InterfaceAliasExists(ifAlias))
                        found.Add(ifAlias);
                }
                catch { }
            }
            return found;
        }

        internal const string IP_FORWARDING_EXCEPTION = "IP_forwarding";

        // Lets every program talk to and from WSL 2's adapter, and WSL 2 reach the network through this computer.
        internal const string WSL_EXCEPTION = "WSL_2";

        internal enum ForwardingPolicy
        {
            Blocked,
            WslOnly,        // only what goes to or comes from WSL 2's adapter
            Allowed,
        }

        // Forwarded traffic: packets the computer routes for others between two interfaces (Mobile hotspot, Internet
        // Connection Sharing, the NAT of Hyper-V virtual machines, WSL 2 and containers). It belongs to no local program, so
        // the ALE filters never see it. Blocked unless the "Forwarded traffic" special exception allows it, or, for WSL 2's
        // own adapter, the WSL 2 special exception; Block all blocks it in any case.
        internal static ForwardingPolicy GetForwardingPolicy(FirewallMode mode, bool forwardingException, bool wslException)
        {
            if (mode == FirewallMode.BlockAll)
                return ForwardingPolicy.Blocked;
            if (forwardingException)
                return ForwardingPolicy.Allowed;
            if (wslException)
                return ForwardingPolicy.WslOnly;
            return ForwardingPolicy.Blocked;
        }

        private void InstallForwardingFilters(ForwardingPolicy policy, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            List<string> wslAliases = (policy == ForwardingPolicy.WslOnly) ? GetWslInterfaceAliases() : new List<string>();
            foreach (var layer in new[] { LayerKeyEnum.FWPM_LAYER_IPFORWARD_V4, LayerKeyEnum.FWPM_LAYER_IPFORWARD_V6 })
            {
                InstallForwardingFilter(fltCatTrx, layer, "Block forwarded traffic", FilterActions.FWP_ACTION_BLOCK, FilterWeights.DefaultBlock, FilterGroup.DefaultAction, null, false);

                if (policy == ForwardingPolicy.Allowed)
                {
                    InstallForwardingFilter(fltCatTrx, layer, "Allow forwarded traffic", FilterActions.FWP_ACTION_PERMIT, FilterWeights.UserPermit, FilterGroup.User, null, false);
                }
                else if (policy == ForwardingPolicy.WslOnly)
                {
                    // Arriving on WSL 2's adapter (from the virtual machine) or leaving through it (the replies).
                    foreach (string ifAlias in wslAliases)
                    {
                        try
                        {
                            InstallForwardingFilter(fltCatTrx, layer, "Allow WSL2 forwarded traffic", FilterActions.FWP_ACTION_PERMIT, FilterWeights.UserPermit, FilterGroup.User, ifAlias, false);
                            InstallForwardingFilter(fltCatTrx, layer, "Allow WSL2 forwarded traffic", FilterActions.FWP_ACTION_PERMIT, FilterWeights.UserPermit, FilterGroup.User, ifAlias, true);
                        }
                        catch (System.ComponentModel.Win32Exception) { }  // the adapter went away meanwhile: nothing to allow
                    }
                }
            }
        }

        private void InstallForwardingFilter(Dictionary<ulong, FilterGroup> fltCatTrx, LayerKeyEnum layer, string name, FilterActions action, FilterWeights weight, FilterGroup group, string? ifAlias, bool forwardInterface)
        {
            using var f = new Filter(
                name,
                string.Empty,
                ECLUSA_PROVIDER_KEY,
                action,
                (ulong)weight
            );
            f.LayerKey = GetLayerKey(layer);
            f.SublayerKey = GetSublayerKey(layer);
            if (ifAlias is not null)
                f.Conditions.Add(new LocalInterfaceCondition(ifAlias, forwardInterface));

            InstallWfpFilter(f, group, fltCatTrx);
        }

        private void InstallWsl2Filters(bool permit, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            foreach (string ifAlias in GetWslInterfaceAliases())
            {
                try
                {
                    InstallWsl2Filters(fltCatTrx, permit, ifAlias, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V4);
                    InstallWsl2Filters(fltCatTrx, permit, ifAlias, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6);
                    InstallWsl2Filters(fltCatTrx, permit, ifAlias, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4);
                    InstallWsl2Filters(fltCatTrx, permit, ifAlias, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6);
                    InstallWsl2Filters(fltCatTrx, permit, ifAlias, LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4);
                    InstallWsl2Filters(fltCatTrx, permit, ifAlias, LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6);
                    InstallWsl2Filters(fltCatTrx, permit, ifAlias, LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V4);
                    InstallWsl2Filters(fltCatTrx, permit, ifAlias, LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V6);
                }
                catch { }
            }
        }

        private void InstallWsl2Filters(Dictionary<ulong, FilterGroup> fltCatTrx, bool permit, string ifAlias, LayerKeyEnum layer)
        {
            FilterActions action = permit ? FilterActions.FWP_ACTION_PERMIT : FilterActions.FWP_ACTION_BLOCK;
            ulong weight = (ulong)(permit ? FilterWeights.UserPermit : FilterWeights.UserBlock);

            using var f = new Filter(
                "Allow/Block WSL2",
                string.Empty,
                ECLUSA_PROVIDER_KEY,
                action,
                weight
            );
            f.LayerKey = GetLayerKey(layer);
            f.SublayerKey = GetSublayerKey(layer);
            f.Conditions.Add(new LocalInterfaceCondition(ifAlias));

            InstallWfpFilter(f, FilterGroup.User, fltCatTrx);
        }

        private void InstallRawSocketPermit(RuleDef rule, LayerKeyEnum layer, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            Debug.Assert(rule.RawSocketPermit);

            if (Utils.IsNullOrEmpty(rule.Application) && Utils.IsNullOrEmpty(rule.ServiceName))
                return;

            using var conditions = new FilterConditionList();
            if (!Utils.IsNullOrEmpty(rule.Application))
                conditions.Add(new AppIdFilterCondition(rule.Application, false, true));
            if (!Utils.IsNullOrEmpty(rule.ServiceName))
                conditions.Add(new ServiceNameFilterCondition(rule.ServiceName));

            using var f = new Filter(
                "Raw socket permit",
                string.Empty,
                ECLUSA_PROVIDER_KEY,
                FilterActions.FWP_ACTION_PERMIT,
                (ulong)FilterWeights.RawSocketPermit,
                conditions
            );
            f.LayerKey = GetLayerKey(layer);
            f.SublayerKey = GetSublayerKey(layer);

            InstallWfpFilter(f, FilterGroup.User, fltCatTrx);
        }

        private void InstallPortScanProtection(Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            InstallPortScanProtection(LayerKeyEnum.FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD, BuiltinCallouts.FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP, fltCatTrx);
            InstallPortScanProtection(LayerKeyEnum.FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD, BuiltinCallouts.FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP, fltCatTrx);
        }

        private void InstallPortScanProtection(LayerKeyEnum layer, Guid callout, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            using var f = new Filter(
                "Port Scanning Protection",
                string.Empty,
                ECLUSA_PROVIDER_KEY,
                FilterActions.FWP_ACTION_CALLOUT_TERMINATING,
                (ulong)FilterWeights.Blocklist
            );
            f.LayerKey = GetLayerKey(layer);
            f.SublayerKey = GetSublayerKey(layer);
            f.CalloutKey = callout;

            // Don't affect loopback traffic
            f.Conditions.Add(new FlagsFilterCondition(ConditionFlags.FWP_CONDITION_FLAG_IS_LOOPBACK | ConditionFlags.FWP_CONDITION_FLAG_IS_IPSEC_SECURED, FieldMatchType.FWP_MATCH_FLAGS_NONE_SET));

            InstallWfpFilter(f, FilterGroup.PortScan, fltCatTrx);
        }

        private static bool LayerIsAleAuthConnect(LayerKeyEnum layer)
        {
            return
                (layer == LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V4) ||
                (layer == LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6);
        }

        private static bool LayerIsAleAuthRecvAccept(LayerKeyEnum layer)
        {
            return
                (layer == LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6) ||
                (layer == LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4);
        }

        private static bool LayerIsIcmpError(LayerKeyEnum layer)
        {
            return
                (layer == LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6) ||
                (layer == LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4) ||
                (layer == LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V6) ||
                (layer == LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V4);
        }

        private static bool LayerIsV6Stack(LayerKeyEnum layer)
        {
            return
                (layer == LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6) ||
                (layer == LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6) ||
                (layer == LayerKeyEnum.FWPM_LAYER_ALE_AUTH_LISTEN_V6) ||
                (layer == LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6) ||
                (layer == LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V6);
        }

        private void ConstructFilter(RuleDef r, Dictionary<ulong, FilterGroup> fltCatTrx)
        {
            // Also, relevant info:
            // https://networkengineering.stackexchange.com/questions/58903/how-to-handle-icmp-in-ipv6-or-icmpv6-in-ipv4

            RuleConditions c = RuleBuild.Read(r);
            foreach (string problem in c.Problems)
                ReportRuleProblem(r, problem);
            if (!c.Install)
                return;

            Protocol protocol = c.AnyProtocol ? Protocol.Any : r.Protocol;
            IReadOnlyList<IcmpGroup?> icmpFilters = RuleBuild.IcmpErrorLayerFilters(c);
            void AtIcmpErrorLayer(LayerKeyEnum layer)
            {
                foreach (IcmpGroup? g in icmpFilters)
                    ConstructFilter(r, c, layer, g, fltCatTrx);
            }

            if ((r.Direction & RuleDirection.Out) != 0)
            {
                ConstructFilter(r, c, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V6, null, fltCatTrx);
                ConstructFilter(r, c, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_CONNECT_V4, null, fltCatTrx);

                if ((protocol == Protocol.Any) || (protocol == Protocol.ICMPv6))
                    AtIcmpErrorLayer(LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6);
                if ((protocol == Protocol.Any) || (protocol == Protocol.ICMPv4))
                    AtIcmpErrorLayer(LayerKeyEnum.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4);
            }
            if ((r.Direction & RuleDirection.In) != 0)
            {
                ConstructFilter(r, c, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, null, fltCatTrx);
                ConstructFilter(r, c, LayerKeyEnum.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, null, fltCatTrx);

                if ((protocol == Protocol.Any) || (protocol == Protocol.ICMPv6))
                    AtIcmpErrorLayer(LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V6);
                if ((protocol == Protocol.Any) || (protocol == Protocol.ICMPv4))
                    AtIcmpErrorLayer(LayerKeyEnum.FWPM_LAYER_INBOUND_ICMP_ERROR_V4);
            }

            if (r.RawSocketPermit)
            {
                InstallRawSocketPermit(r, LayerKeyEnum.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4, fltCatTrx);
                InstallRawSocketPermit(r, LayerKeyEnum.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6, fltCatTrx);
            }
        }

        private static List<FirewallExceptionV3> CollectExceptionsForAppByName(string name)
        {
            var exceptions = new List<FirewallExceptionV3>();

            try
            {
                // Retrieve database entry for appName
                DatabaseClasses.Application? app = GlobalInstances.AppDatabase.GetApplicationByName(name);
                if (app is null)
                    return exceptions;

                // Create rules
                foreach (DatabaseClasses.SubjectIdentity id in app.Components)
                {
                    try
                    {
                        List<ExceptionSubject> foundSubjects = id.SearchForFile();
                        foreach (var subject in foundSubjects)
                        {
                            exceptions.Add(id.InstantiateException(subject));
                        }
                    }
                    catch { }
                }
            }
            catch { }

            return exceptions;
        }

        internal static void GetRulesForException(FilterGroup category, FirewallExceptionV3 ex, List<RuleDef> results, ulong permitWeight, ulong blockWeight)
        {
            if (ex.Id == Guid.Empty)
            {
                // Do not let the service crash if a rule cannot be constructed 
#if DEBUG
                throw new InvalidOperationException("Firewall exception specification must have an ID.");
#else
                ex.RegenerateId();
                GlobalInstances.ServerChangeset = Guid.NewGuid();
#endif
            }

            switch (ex.Policy.PolicyType)
            {
                case PolicyType.HardBlock:
                    {
                        var def = new RuleDef(ex.Id, category, "Block", ex.Subject, RuleAction.Block, RuleDirection.InOut, Protocol.Any, blockWeight);
                        results.Add(def);
                        break;
                    }
                case PolicyType.Unrestricted:
                    {
                        var pol = (UnrestrictedPolicy)ex.Policy;

                        var def = new RuleDef(ex.Id, category, "Full access", ex.Subject, RuleAction.Allow, RuleDirection.InOut, Protocol.Any, permitWeight);
                        if (pol.LocalNetworkOnly)
                            def.RemoteAddresses = RuleDef.LOCALSUBNET_ID;
                        def.RawSocketPermit = true; // Also allows promiscuous socket mode
                        results.Add(def);
                        break;
                    }
                case PolicyType.TcpUdpOnly:
                    {
                        var pol = (TcpUdpPolicy)ex.Policy;

                        // Incoming
                        if (!string.IsNullOrEmpty(pol.AllowedLocalTcpListenerPorts) && (pol.AllowedLocalTcpListenerPorts == pol.AllowedLocalUdpListenerPorts))
                        {
                            var def = new RuleDef(ex.Id, category, "TCP/UDP Listen Ports", ex.Subject, RuleAction.Allow, RuleDirection.In, Protocol.TcpUdp, permitWeight);
                            if (!string.Equals(pol.AllowedLocalTcpListenerPorts, "*"))
                                def.LocalPorts = pol.AllowedLocalTcpListenerPorts;
                            if (pol.LocalNetworkOnly)
                                def.RemoteAddresses = RuleDef.LOCALSUBNET_ID;
                            results.Add(def);
                        }
                        else
                        {
                            if (!string.IsNullOrEmpty(pol.AllowedLocalTcpListenerPorts))
                            {
                                var def = new RuleDef(ex.Id, category, "TCP Listen Ports", ex.Subject, RuleAction.Allow, RuleDirection.In, Protocol.TCP, permitWeight);
                                if (!string.Equals(pol.AllowedLocalTcpListenerPorts, "*"))
                                    def.LocalPorts = pol.AllowedLocalTcpListenerPorts;
                                if (pol.LocalNetworkOnly)
                                    def.RemoteAddresses = RuleDef.LOCALSUBNET_ID;
                                results.Add(def);
                            }
                            if (!string.IsNullOrEmpty(pol.AllowedLocalUdpListenerPorts))
                            {
                                var def = new RuleDef(ex.Id, category, "UDP Listen Ports", ex.Subject, RuleAction.Allow, RuleDirection.In, Protocol.UDP, permitWeight);
                                if (!string.Equals(pol.AllowedLocalUdpListenerPorts, "*"))
                                    def.LocalPorts = pol.AllowedLocalUdpListenerPorts;
                                if (pol.LocalNetworkOnly)
                                    def.RemoteAddresses = RuleDef.LOCALSUBNET_ID;
                                results.Add(def);
                            }
                        }

                        // Outgoing
                        if (!string.IsNullOrEmpty(pol.AllowedRemoteTcpConnectPorts) && (pol.AllowedRemoteTcpConnectPorts == pol.AllowedRemoteUdpConnectPorts))
                        {
                            var def = new RuleDef(ex.Id, category, "TCP/UDP Outbound Ports", ex.Subject, RuleAction.Allow, RuleDirection.Out, Protocol.TcpUdp, permitWeight);
                            if (!string.Equals(pol.AllowedRemoteTcpConnectPorts, "*"))
                                def.RemotePorts = pol.AllowedRemoteTcpConnectPorts;
                            if (pol.LocalNetworkOnly)
                                def.RemoteAddresses = RuleDef.LOCALSUBNET_ID;
                            results.Add(def);
                        }
                        else
                        {
                            if (!string.IsNullOrEmpty(pol.AllowedRemoteTcpConnectPorts))
                            {
                                var def = new RuleDef(ex.Id, category, "TCP Outbound Ports", ex.Subject, RuleAction.Allow, RuleDirection.Out, Protocol.TCP, permitWeight);
                                if (!string.Equals(pol.AllowedRemoteTcpConnectPorts, "*"))
                                    def.RemotePorts = pol.AllowedRemoteTcpConnectPorts;
                                if (pol.LocalNetworkOnly)
                                    def.RemoteAddresses = RuleDef.LOCALSUBNET_ID;
                                results.Add(def);
                            }
                            if (!string.IsNullOrEmpty(pol.AllowedRemoteUdpConnectPorts))
                            {
                                var def = new RuleDef(ex.Id, category, "UDP Outbound Ports", ex.Subject, RuleAction.Allow, RuleDirection.Out, Protocol.UDP, permitWeight);
                                if (!string.Equals(pol.AllowedRemoteUdpConnectPorts, "*"))
                                    def.RemotePorts = pol.AllowedRemoteUdpConnectPorts;
                                if (pol.LocalNetworkOnly)
                                    def.RemoteAddresses = RuleDef.LOCALSUBNET_ID;
                                results.Add(def);
                            }
                        }
                        break;
                    }
                case PolicyType.RuleList:
                    {
                        // The RuleDefs returned can get modified by the caller.
                        // To avoid changing the original templates we return copies of rules.

                        var pol = (RuleListPolicy)ex.Policy;
                        foreach (var rule in pol.Rules)
                        {
                            if (rule is null)
                                continue;
                            var ruleCopy = rule.ShallowCopy();
                            ruleCopy.Category = category;
                            ruleCopy.SetSubject(ex.Subject);
                            ruleCopy.ExceptionId = ex.Id;
                            ruleCopy.Weight = (rule.Action == RuleAction.Allow) ? permitWeight : blockWeight;
                            results.Add(ruleCopy);
                        }
                        break;
                    }
            }
        }

        // Set only by tests.
        internal static string ConfigSavePath { get; set; } = Path.Combine(AppPaths.AppDataPath, "config");

        // Written after every save of the file above, and read only if that one cannot be.
        private static string ConfigCopyPath => ConfigSavePath + ".bak";

        // The last settings file that could not be read, kept for diagnosis.
        private static string ConfigUnreadablePath => ConfigSavePath + ".unreadable";

        // Saves the configuration in force after changing it in place. sameRevision: for changes the service makes again by
        // itself in any copy it is sent (removing what expired), which must not make the user's open copy out of date.
        internal static void SaveServerConfig(bool sameRevision = false)
        {
            if (!sameRevision || (ActiveConfig.Service.Revision == Guid.Empty))
                ActiveConfig.Service.Revision = Guid.NewGuid();
            GlobalInstances.ServerChangeset = Guid.NewGuid();
            WriteServerConfig(ActiveConfig.Service);
        }

        // Saves a changed configuration and only then makes it the one in force: if it cannot be saved, nothing changes,
        // neither now nor at the next start, and the exception tells the caller.
        internal static void CommitServerConfig(ServerConfiguration changed)
        {
            changed.Revision = Guid.NewGuid();
            WriteServerConfig(changed);
            ActiveConfig.Service = changed;
            GlobalInstances.ServerChangeset = Guid.NewGuid();
        }

        private static void WriteServerConfig(ServerConfiguration config)
        {
            config.Save(ConfigSavePath);
#if !DEBUG
            FilesystemProtection.EnsureFile(ConfigSavePath, UserAccess.None);
#endif
            try
            {
                config.Save(ConfigCopyPath);
#if !DEBUG
                FilesystemProtection.EnsureFile(ConfigCopyPath, UserAccess.None);
#endif
            }
            catch (Exception e)
            {
                // The settings are saved; only the spare copy is not.
                Utils.LogException(e, Utils.LOG_ID_SERVICE);
            }
        }

        internal static ServerConfiguration LoadServerConfig(out ConfigRecovery recovery)
        {
            recovery = ConfigRecovery.None;
            bool found = false;
            foreach (string path in new[] { ConfigSavePath, ConfigCopyPath })
            {
                if (!File.Exists(path))
                    continue;
                found = true;
                try
                {
                    ServerConfiguration config = ServerConfiguration.Load(path);
                    if (path == ConfigCopyPath)
                    {
                        recovery = ConfigRecovery.FromCopy;
                        Utils.Log("The settings file was missing or unreadable; its last copy is used instead.", Utils.LOG_ID_SERVICE);
                    }
                    return config;
                }
                catch (Exception e)
                {
                    Utils.Log($"The settings in {path} could not be read. For details see next log entry.", Utils.LOG_ID_SERVICE);
                    Utils.LogException(e, Utils.LOG_ID_SERVICE);
                    if (path == ConfigSavePath)
                        KeepUnreadableConfig();
                }
            }

            // Neither exists on a new installation.
            if (found)
            {
                recovery = ConfigRecovery.Reset;
                Utils.Log("Started with the initial settings: programs allowed before are blocked until they are allowed again.", Utils.LOG_ID_SERVICE);
            }
            return CreateDefaultConfig(GlobalInstances.AppDatabase);
        }

        private static void KeepUnreadableConfig()
        {
            try
            {
#if !DEBUG
                FilesystemProtection.EnsureFile(ConfigUnreadablePath, UserAccess.None);
#endif
                File.Copy(ConfigSavePath, ConfigUnreadablePath, true);
            }
            catch (Exception e)
            {
                Utils.LogException(e, Utils.LOG_ID_SERVICE);
            }
        }

        // The configuration of a new installation (or of one whose configuration cannot be read). Changes are accepted
        // only from an elevated administrator: a program running as the user, without elevation, cannot send changes
        // even if it learns the password or the AutoLearn key, because the service checks the caller's token, which
        // such a program cannot raise without the UAC prompt. The tray runs without elevation and asks for it, with that
        // prompt, when a change needs it (EclusaController.ElevateFor): administrators confirm, standard accounts give an
        // administrator's credentials. Switching to Block all, leaving AutoLearn and Lock stay open to everyone
        // (NeedsElevation). Existing installations keep their setting; the controller offers to turn it on.
        internal static ServerConfiguration CreateDefaultConfig(DatabaseClasses.AppDatabase db)
        {
            var ret = new ServerConfiguration
            {
                ActiveProfileName = Resources.Messages.Default,
                RequireAdminForChanges = true,
            };

            // Allow recommended exceptions
            foreach (DatabaseClasses.Application app in db.KnownApplications)
            {
                if (app.HasFlag("UI:Special") && app.HasFlag("UI:Recommended"))
                {
                    ret.ActiveProfile.SpecialExceptions.Add(app.Name);
                }
            }

            return ret;
        }

        // This method completely reinitializes the firewall.
        private void InitFirewall()
        {
            using var timer = new HierarchicalStopwatch("InitFirewall()");
            LoadDatabase();
            ActiveConfig.Service = LoadServerConfig(out ConfigRecovery recovery);
            if (recovery != ConfigRecovery.None)
                VisibleState.ConfigRecovery = recovery;
            bool upgraded = (ActiveConfig.Service.ConfigVersion < ServerConfiguration.CurrentConfigVersion);
            ConfigUpgradeReport upgrade = ActiveConfig.Service.UpgradeToCurrentVersion();
            if (upgrade.RetiredSpecialExceptions.Count > 0)
            {
                Utils.Log($"Turned off special exceptions that are no longer on by default: {string.Join(", ", upgrade.RetiredSpecialExceptions)}.", Utils.LOG_ID_SERVICE);
                VisibleState.RetiredSpecialExceptions = upgrade.RetiredSpecialExceptions;
            }
            if (upgrade.InheritanceRemoved.Count > 0)
            {
                Utils.Log($"Child processes no longer inherit the exceptions of: {string.Join(", ", upgrade.InheritanceRemoved)}.", Utils.LOG_ID_SERVICE);
                VisibleState.InheritanceRemoved = upgrade.InheritanceRemoved;
            }
            // Also clears what a configuration of the current version can still carry (written by an older controller).
            List<string> stillInheriting = ActiveConfig.Service.ClearRetiredExceptionFlags();
            // The retired modes and "Allow local subnet", in any configuration however it was written (see FirewallModes).
            List<string> retiredModes = ActiveConfig.Service.ClearRetiredModes();
            if (retiredModes.Count > 0)
            {
                Utils.Log($"Turned off retired settings that allowed traffic for every program: {string.Join(", ", retiredModes)}.", Utils.LOG_ID_SERVICE);
                VisibleState.RetiredModes = retiredModes;
            }
            if (upgraded || (stillInheriting.Count > 0) || (retiredModes.Count > 0) || !File.Exists(ConfigSavePath) || !File.Exists(ConfigCopyPath) || (recovery != ConfigRecovery.None))
            {
                try { SaveServerConfig(); }
                catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }
            }
            VisibleState.Mode = FirewallModes.IsSelectable(ActiveConfig.Service.StartupMode) ? ActiveConfig.Service.StartupMode : FirewallMode.Normal;
            AutoLearnQueue.SetActive(VisibleState.Mode == FirewallMode.Learning);
            SyncLogWatcherWithMode();
            GlobalInstances.ServerChangeset = Guid.NewGuid();

            if (PruneExpiredRules(ActiveConfig.Service, HasSystemRebooted()))
            {
                try { SaveServerConfig(); }
                catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }    // pruned again at the next start
            }

            ReapplySettings();
            InstallFirewallRules();

            // A database that was waiting for approval when the service stopped.
            try
            {
                ReviewPendingDatabase(apply: false);
            }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }
        }


        // The Security-log watcher (and the system audit policy it enables) must only run in Learning mode.
        // MODE_SWITCH manages it explicitly; every other path that sets the mode calls this to stay consistent.
        private void SyncLogWatcherWithMode()
        {
            bool learning = (VisibleState.Mode == FirewallMode.Learning);
            try
            {
                LogWatcher.Enabled = learning;
            }
            catch (Exception e)
            {
                Utils.LogException(e, Utils.LOG_ID_SERVICE);
                if (learning)
                    AutoLearnQueue.SetActive(false);
            }
        }

        // Reloads the application database and rebuilds the WFP rules from it, WITHOUT touching the current
        // firewall mode, the loaded configuration or the pending Learning-mode prompts. Used after a database
        // update; a full InitFirewall() would silently drop the user out of a temporary mode such as Learning.
        private void ReloadDatabaseAndRules()
        {
            using var timer = new HierarchicalStopwatch("ReloadDatabaseAndRules()");
            LoadDatabase();
            GlobalInstances.ServerChangeset = Guid.NewGuid();
            InstallFirewallRules();
        }

        // This method reapplies all firewall settings.
        private void ReapplySettings()
        {
            using var timer = new HierarchicalStopwatch("ReapplySettings()");
            HostsFileManager.LockSystemHostsFile = ActiveConfig.Service.LockHostsFile;
            WindowsFirewall.SetInboundEdgeTraversal(ActiveConfig.Service.ActiveProfile.HasSpecialException("Edge_traversal"));
            if (ActiveConfig.Service.Blocklists.EnableBlocklists
                && ActiveConfig.Service.Blocklists.EnableHostsBlocklist)
                HostsFileManager.EnableCustomHostsFile();
            else
                HostsFileManager.DisableCustomHostsFile();
        }

        private static void LoadDatabase()
        {
            using var timer = new HierarchicalStopwatch("LoadDatabase()");

            try
            {
                GlobalInstances.AppDatabase = DatabaseClasses.AppDatabase.Load();
            }
            catch
            {
                GlobalInstances.AppDatabase = new DatabaseClasses.AppDatabase();
            }
        }

        private DateTime? LastUpdateCheck_ = null;
        private const string LastUpdateCheck_FILENAME = "updatecheck";
        /// <summary>When a check last got everything it asked for (UTC).</summary>
        private DateTime LastUpdateCheck
        {
            get
            {
                if (!LastUpdateCheck_.HasValue)
                {
                    try
                    {
                        string filePath = Path.Combine(AppPaths.AppDataPath, LastUpdateCheck_FILENAME);
                        if (File.Exists(filePath))
                        {
                            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
                            using var sr = new StreamReader(fs, Encoding.UTF8);
                            LastUpdateCheck_ = DateTime.Parse(sr.ReadLine(), CultureInfo.InvariantCulture).ToUniversalTime();
                        }
                    }
                    catch { }
                }

                if (!LastUpdateCheck_.HasValue)
                    LastUpdateCheck_ = DateTime.MinValue;
                if (LastUpdateCheck_.Value > DateTime.UtcNow)
                    LastUpdateCheck_ = DateTime.MinValue;

                return LastUpdateCheck_.Value;
            }

            set
            {
                LastUpdateCheck_ = value;

                try
                {
                    string filePath = Path.Combine(AppPaths.AppDataPath, LastUpdateCheck_FILENAME);
                    using var afu = new AtomicFileUpdater(filePath);
                    using (var fs = new FileStream(afu.TemporaryFilePath, FileMode.Create, FileAccess.Write, FileShare.None))
                    {
                        using var sw = new StreamWriter(fs, Encoding.UTF8);
                        sw.WriteLine(value.ToString("O"));
                    }
                    afu.Commit();
                }
                catch { }
            }
        }

        private Stopwatch? SinceUpdateTry;

        // The newest signed serial accepted for each update module (database, hosts list): installed, waiting, or found
        // already in place. Only SYSTEM and administrators can open the file. Without it (first install, or a fresh
        // install, which empties ProgramData) the first successful check sets it; until then, and whenever it is older,
        // the serial this build shipped is the floor (ModuleSerials.FloorOf).
        internal static string ModuleSerialsPath { get; set; } = Path.Combine(AppPaths.AppDataPath, "module-serials");
        // Null while the file is there but cannot be read (a program holding it open, say). That is not remembered, so the
        // next use reads it again; until then no module is accepted, no waiting database is dropped or applied, and the
        // file is never written again from what is known.
        private Dictionary<string, DateTime>? ModuleFloors_;
        private Dictionary<string, DateTime>? ModuleFloors
        {
            get
            {
                if (ModuleFloors_ is null)
                {
                    try
                    {
                        ModuleFloors_ = File.Exists(ModuleSerialsPath)
                            ? ModuleSerials.ParseFile(File.ReadAllText(ModuleSerialsPath, Encoding.UTF8))
                            : new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
                    }
                    catch (Exception e)
                    {
                        Utils.LogException(e, Utils.LOG_ID_SERVICE);
                    }
                }
                return ModuleFloors_;
            }
        }

        // Service thread only.
        private void RaiseModuleFloor(UpdateModule module)
        {
            if ((module.Component is null) || !ModuleSerials.TryParse(module.ComponentVersion, out DateTime serial))
                return;
            serial = new DateTime(serial.Ticks - (serial.Ticks % TimeSpan.TicksPerSecond), DateTimeKind.Utc);   // as the file keeps it
            if ((ModuleFloors is not Dictionary<string, DateTime> floors) || (floors.TryGetValue(module.Component, out DateTime floor) && (floor >= serial)))
                return;

            var raised = new Dictionary<string, DateTime>(floors, StringComparer.OrdinalIgnoreCase) { [module.Component] = serial };
            ModuleFloors_ = raised;
            try
            {
                WriteServiceOnlyFile(ModuleSerialsPath, new UTF8Encoding(false).GetBytes(ModuleSerials.FormatFile(raised)));
            }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }
        }

        /// <summary>
        /// Writes a file only the service uses, through a temporary one that only SYSTEM and administrators can open from
        /// the start. A program of a user that could read it could also hold it open, without sharing, and the service then
        /// could neither read nor replace it: no module update would be accepted (<see cref="ModuleFloors"/>), or the
        /// database that waits would stay as it is.
        /// </summary>
        private static void WriteServiceOnlyFile(string path, byte[] bytes)
        {
            using (var afu = new AtomicFileUpdater(path))
            {
#if DEBUG
                File.WriteAllBytes(afu.TemporaryFilePath, bytes);
#else
                using (FileStream fs = FilesystemProtection.CreateProtectedFile(afu.TemporaryFilePath, FileShare.None, UserAccess.None))
                    fs.Write(bytes, 0, bytes.Length);
#endif
                afu.Commit();
            }
#if !DEBUG
            // A file it replaces keeps its own permissions: one of an earlier version let users read it.
            FilesystemProtection.EnsureFile(path, UserAccess.None);
#endif
        }

        private static string? HashIfPresent(string path)
        {
            return File.Exists(path) ? Hasher.HashFile(path) : null;
        }

        /// <summary>
        /// Every 2 days. A check that failed, because there was no network yet or the server was down, is tried again after an
        /// hour: it must not cost the next 2 days without updates.
        /// </summary>
        internal static bool IsUpdateCheckDue(DateTime utcNow, DateTime lastCheck, TimeSpan? sinceLastTry)
        {
            return (utcNow - lastCheck >= TimeSpan.FromDays(2)) && ((sinceLastTry is null) || (sinceLastTry >= TimeSpan.FromHours(1)));
        }

        // The automatic update check that is running, if any, and what stops it when the service stops.
        private Task UpdateDownload = Task.CompletedTask;
        private readonly CancellationTokenSource UpdateDownloadCancel = new();

        // Starts an automatic update check. A download can take minutes on a slow connection, so it runs outside the service
        // thread, which goes on answering (Block all, Allow); what arrives is installed on that thread
        // (InstallDownloadedUpdate), as only it may change the rules and the state.
        private void StartUpdateDownload()
        {
            if (!UpdateDownload.IsCompleted)
                return;

            CancellationToken cancel = UpdateDownloadCancel.Token;
            // Only what is worth downloading: what arrives is accepted or refused on the service thread (AcceptsModule).
            var floors = new Dictionary<string, DateTime>(ModuleFloors ?? new Dictionary<string, DateTime>(), StringComparer.OrdinalIgnoreCase);
            UpdateDownload = Task.Run(() =>
            {
                // If the check fails (for whatever reason, no internet, server down etc.), do it silently: it is tried again
                // (IsUpdateCheckDue).
                bool complete = true;
                UpdateDescriptor? update = null;
                try { update = UpdateChecker.GetDescriptor(cancel); }
                catch { return; }
                if (update is null)
                    return;

                byte[]? hosts = null;
                try
                {
                    // An older module is not downloaded; InstallDownloadedUpdate logs the refusal.
                    var hostsUpdate = update.GetModule(UpdateDescriptor.MODULE_NAME_HOSTS);
                    if ((hostsUpdate is not null)
                        && (ModuleSerials.Evaluate(hostsUpdate, ModuleSerials.FloorOf(floors, hostsUpdate.Component), HostsFileManager.GetCustomHostsHash(), null) == ModuleSerials.Offer.New))
                    {
                        hosts = DownloadCompressedUpdate(hostsUpdate, cancel);
                    }
                }
                catch (Exception e) { complete = false; LogUpdateFailure(e, cancel); }

                byte[]? database = null;
                try
                {
                    var databaseUpdate = update.GetModule(UpdateDescriptor.MODULE_NAME_DATABASE);
                    if ((databaseUpdate is not null)
                        && (ModuleSerials.Evaluate(databaseUpdate, ModuleSerials.FloorOf(floors, databaseUpdate.Component),
                            HashIfPresent(DatabaseClasses.AppDatabase.DBPath), HashIfPresent(PendingDatabasePath)) == ModuleSerials.Offer.New))
                    {
                        database = DownloadCompressedUpdate(databaseUpdate, cancel);
                    }
                }
                catch (Exception e) { complete = false; LogUpdateFailure(e, cancel); }

                try
                {
                    if (!cancel.IsCancellationRequested)
                        Q.Add(new PipeRequest(new PipeMessageUpdateDownloaded(update, hosts, database, complete)), cancel);
                }
                catch (Exception e) when (e is OperationCanceledException or InvalidOperationException)
                {
                    // The service is stopping (the queue may already be gone); the next check downloads again.
                }
            });
        }

        private static void LogUpdateFailure(Exception e, CancellationToken cancel)
        {
            if (!cancel.IsCancellationRequested)
                Utils.LogException(e, Utils.LOG_ID_SERVICE);
        }

        // Service thread: installs what an automatic update check downloaded.
        private void InstallDownloadedUpdate(PipeMessageUpdateDownloaded update)
        {
            if (update.Complete)
                LastUpdateCheck = DateTime.UtcNow;
            VisibleState.Update = update.Descriptor;
            GlobalInstances.ServerChangeset = Guid.NewGuid();

#if !DEBUG  // don't install anything during debug
            // Checked again here, against the floor as it is now: this is the check that counts. The floor rises only
            // when the module's file is in place (installed or waiting), so a module that was refused or failed to
            // install never raises it.
            UpdateModule? hostsModule = update.Descriptor.GetModule(UpdateDescriptor.MODULE_NAME_HOSTS);
            try
            {
                if ((hostsModule is not null) && AcceptsModule(hostsModule, HostsFileManager.GetCustomHostsHash(), null))
                {
                    if (update.HostsFile is not null)
                        HostsUpdateInstall(new MemoryStream(update.HostsFile, false));
                    if (ModuleSerials.Evaluate(hostsModule, null, HostsFileManager.GetCustomHostsHash(), null) == ModuleSerials.Offer.UpToDate)
                        RaiseModuleFloor(hostsModule);
                }
            }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }

            UpdateModule? databaseModule = update.Descriptor.GetModule(UpdateDescriptor.MODULE_NAME_DATABASE);
            try
            {
                if ((databaseModule is not null)
                    && AcceptsModule(databaseModule, HashIfPresent(DatabaseClasses.AppDatabase.DBPath), HashIfPresent(PendingDatabasePath)))
                {
                    if (update.DatabaseFile is not null)
                        DatabaseUpdateInstall(new MemoryStream(update.DatabaseFile, false));

                    string? installed = HashIfPresent(DatabaseClasses.AppDatabase.DBPath);
                    string? pending = HashIfPresent(PendingDatabasePath);
                    // The stored floor only: the waiting file's serial is at most that, and what this build shipped says
                    // nothing about it.
                    if ((ModuleFloors is Dictionary<string, DateTime> stored)
                        && ModuleSerials.SupersedesPending(databaseModule, ModuleSerials.FloorOf(stored, databaseModule.Component, null), installed, pending))
                    {
                        Utils.Log($"The waiting database update is older than the installed database ({databaseModule.ComponentVersion}); it is dropped.", Utils.LOG_ID_SERVICE);
                        DeletePendingDatabase();
                        pending = null;
                    }
                    if (ModuleSerials.Evaluate(databaseModule, null, installed, pending) == ModuleSerials.Offer.UpToDate)
                        RaiseModuleFloor(databaseModule);
                }
            }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }
#endif
        }

        // Service thread: false, logged, for a module older than the newest accepted (or with no readable serial).
        private bool AcceptsModule(UpdateModule module, string? installedHash, string? pendingHash)
        {
            if (ModuleFloors is not Dictionary<string, DateTime> floors)
            {
                Utils.Log($"Refused the {module.Component} update ({module.ComponentVersion ?? "no serial"}): the serials already accepted cannot be read now.", Utils.LOG_ID_SERVICE);
                return false;
            }
            DateTime? floor = ModuleSerials.FloorOf(floors, module.Component);
            if (ModuleSerials.Evaluate(module, floor, installedHash, pendingHash) != ModuleSerials.Offer.Older)
                return true;
            string newest = floor.HasValue ? ModuleSerials.Format(floor.Value) : "none";
            Utils.Log($"Refused the {module.Component} update ({module.ComponentVersion ?? "no serial"}): it is older than the newest already accepted or installed with Eclusa ({newest}).", Utils.LOG_ID_SERVICE);
            return false;
        }

        // The decompressed module, or null if it is not the file the signed descriptor names.
        private static byte[]? DownloadCompressedUpdate(UpdateModule module, CancellationToken cancel)
        {
            if (!Utils.TryParseHttpsUri(module.UpdateURL, out Uri? updateUri))
            {
                throw new InvalidDataException("Refusing update module download over non-HTTPS URI.");
            }

            var compressedData = UpdateChecker.DownloadBytesHttps(
                updateUri,
                UpdateChecker.MAX_COMPRESSED_MODULE_BYTES,
                TimeSpan.FromSeconds(60),
                null,
                cancel);

            using var compressedStream = new MemoryStream(compressedData, false);
            using var decompressedStream = new MemoryStream();
            Utils.DecompressDeflate(compressedStream, decompressedStream);
            decompressedStream.Position = 0;

            bool hashMatches = !Utils.IsNullOrEmpty(module.DownloadHash)
                && Hasher.HashStream(decompressedStream).Equals(module.DownloadHash, StringComparison.OrdinalIgnoreCase);
            return hashMatches ? decompressedStream.ToArray() : null;
        }

        private void HostsUpdateInstall(Stream sourceStream)
        {
            HostsFileManager.UpdateCustomHostsSelfCopy(sourceStream);
        }
        // A downloaded database that changes special exceptions in use waits here until the user applies it in Manage.
        internal static string PendingDatabasePath => DatabaseClasses.AppDatabase.DBPath + ".pending";

        // Special exceptions the service builds rules from with the current settings: the active ones, and the malware
        // ports list while the port blocklist is on.
        private List<string> DatabaseEntriesInUse()
        {
            var names = new List<string>(ActiveConfig.Service.ActiveProfile.SpecialExceptions);
            if (ActiveConfig.Service.Blocklists.EnableBlocklists && ActiveConfig.Service.Blocklists.EnablePortBlocklist)
                names.Add("Malware Ports");
            return names;
        }

        /// <summary>
        /// The entries in use (<paramref name="inUse"/>) whose definition differs between the current database and a
        /// candidate one, including an entry that one of them lacks. Definitions are compared as serialized, so any
        /// change counts, even one that would not change the rules: a change that is not certainly harmless waits for
        /// the user. Each name once, in the order given.
        /// </summary>
        internal static List<string> ChangedDatabaseEntries(DatabaseClasses.AppDatabase current, DatabaseClasses.AppDatabase candidate, IEnumerable<string> inUse)
        {
            static string Definition(DatabaseClasses.Application? app) => (app is null) ? string.Empty : Encoding.UTF8.GetString(SerializationHelper.Serialize(app));

            var changed = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string name in inUse)
            {
                if (!seen.Add(name))
                    continue;
                if (!string.Equals(Definition(current.GetApplicationByName(name)), Definition(candidate.GetApplicationByName(name)), StringComparison.Ordinal))
                    changed.Add(name);
            }
            return changed;
        }

        private void DatabaseUpdateInstall(Stream newDbStream)
        {
            using var buffer = new MemoryStream();
            newDbStream.CopyTo(buffer);
            byte[] bytes = buffer.ToArray();

            // Signed and hashed by the update descriptor; it must also load, or it is not used at all.
            DatabaseClasses.AppDatabase candidate = SerializationHelper.Deserialize(bytes, new DatabaseClasses.AppDatabase());
            // A refused database leaves alone any other one already waiting for the user: that one was accepted on its own.
            if (RefusesDatabase(candidate))
                return;
            List<string> changed = ChangedDatabaseEntries(GlobalInstances.AppDatabase, candidate, DatabaseEntriesInUse());
            if (changed.Count == 0)
            {
                InstallDatabase(bytes);
                DeletePendingDatabase();
                return;
            }

            // It would change what special exceptions in use allow or block: it waits for the user.
            WriteServiceOnlyFile(PendingDatabasePath, bytes);
            Utils.Log($"A database update changes special exceptions in use ({string.Join(", ", changed)}); it waits until it is applied in Manage.", Utils.LOG_ID_SERVICE);
            VisibleState.PendingDatabaseChanges = changed;
            GlobalInstances.ServerChangeset = Guid.NewGuid();
        }

        // A database with a rule that cannot be read as written is not used, even signed: one of its blocks would cover more
        // than it says (a blocklist every port), one of its permits would be missing.
        private static bool RefusesDatabase(DatabaseClasses.AppDatabase candidate)
        {
            string? problem = RuleBuild.FirstProblem(candidate);
            if (problem is null)
                return false;
            Utils.Log($"The database update is not used: {problem}.", Utils.LOG_ID_SERVICE);
            return true;
        }

        private void InstallDatabase(byte[] bytes)
        {
            using (var unlock = FileLocker.UnlockTemporarily(DatabaseClasses.AppDatabase.DBPath))
            {
                using (var afu = new AtomicFileUpdater(DatabaseClasses.AppDatabase.DBPath))
                {
                    File.WriteAllBytes(afu.TemporaryFilePath, bytes);
                    afu.Commit();
                }
#if !DEBUG
                FilesystemProtection.EnsureFile(DatabaseClasses.AppDatabase.DBPath, UserAccess.ReadOnly);
#endif
            }
            NotifyController(MessageType.DATABASE_UPDATED);
            ReloadDatabaseAndRules();
        }

        private void DeletePendingDatabase()
        {
            try
            {
                if (File.Exists(PendingDatabasePath))
                    File.Delete(PendingDatabasePath);
            }
            catch (Exception e)
            {
                Utils.LogException(e, Utils.LOG_ID_SERVICE);
            }
            if (VisibleState.PendingDatabaseChanges.Count > 0)
            {
                VisibleState.PendingDatabaseChanges = new List<string>();
                GlobalInstances.ServerChangeset = Guid.NewGuid();
            }
        }

        // Re-evaluates a waiting database against the current database and settings: dropped if it is the current one or
        // does not load, applied if it no longer changes anything in use (the user turned the entries off, say), and
        // otherwise kept waiting with the list of what it changes. apply: the user approved it (APPLY_DATABASE_UPDATE).
        // Returns false only when apply was asked and there is nothing to apply.
        private bool ReviewPendingDatabase(bool apply)
        {
            if (!File.Exists(PendingDatabasePath))
            {
                DeletePendingDatabase();
                return !apply;
            }

            // Neither applied nor dropped while the serials already accepted cannot be read: it waits.
            if (ModuleFloors is not Dictionary<string, DateTime> floors)
                return !apply;

            // One left from before an installer upgrade that shipped a newer database is never applied, by any caller,
            // even when it cannot be deleted (a program holding it open): it would take that database back.
            if (ModuleSerials.PendingPredatesShipped(ModuleSerials.FloorOf(floors, UpdateDescriptor.MODULE_NAME_DATABASE, null), ModuleSerials.Shipped))
            {
                Utils.Log("The waiting database update is older than the database installed with Eclusa; it is dropped.", Utils.LOG_ID_SERVICE);
                DeletePendingDatabase();
                return !apply;
            }

            byte[] bytes;
            DatabaseClasses.AppDatabase candidate;
            try
            {
                bytes = File.ReadAllBytes(PendingDatabasePath);
                if (File.Exists(DatabaseClasses.AppDatabase.DBPath)
                    && string.Equals(Hasher.HashFile(PendingDatabasePath), Hasher.HashFile(DatabaseClasses.AppDatabase.DBPath), StringComparison.OrdinalIgnoreCase))
                {
                    DeletePendingDatabase();
                    return !apply;
                }
                candidate = SerializationHelper.Deserialize(bytes, new DatabaseClasses.AppDatabase());
            }
            catch (Exception e)
            {
                Utils.LogException(e, Utils.LOG_ID_SERVICE);
                DeletePendingDatabase();
                return !apply;
            }
            if (RefusesDatabase(candidate))
            {
                DeletePendingDatabase();
                return !apply;
            }

            List<string> changed = ChangedDatabaseEntries(GlobalInstances.AppDatabase, candidate, DatabaseEntriesInUse());
            if (apply || (changed.Count == 0))
            {
                if (apply)
                    Utils.Log($"Applying the database update approved in Manage ({string.Join(", ", changed)}).", Utils.LOG_ID_SERVICE);
                InstallDatabase(bytes);
                DeletePendingDatabase();
                return true;
            }

            if (!new HashSet<string>(changed, StringComparer.OrdinalIgnoreCase).SetEquals(VisibleState.PendingDatabaseChanges))
            {
                VisibleState.PendingDatabaseChanges = changed;
                GlobalInstances.ServerChangeset = Guid.NewGuid();
            }
            return true;
        }

        private void NotifyController(MessageType msg)
        {
            VisibleState.ClientNotifs.Add(msg);
            GlobalInstances.ServerChangeset = Guid.NewGuid();
        }

        internal void TimerCallback(Object state)
        {
            Q.TryAdd(new PipeRequest(PipeMessageSimple.CreateRequest(MessageType.MINUTE_TIMER)));
        }

        private static bool HasSystemRebooted()
        {
            try
            {
                const string ATOM_NAME = "Eclusa-NoMachineReboot";
                bool rebooted = !GlobalAtomTable.Exists(ATOM_NAME);
                if (rebooted)
                    GlobalAtomTable.Add(ATOM_NAME);
                return rebooted;
            }
            catch
            {
                return true;
            }
        }

        internal static bool PruneExpiredRules(ServerConfiguration config, bool system_rebooted)
        {
            bool config_changed = false;
            DateTime now = DateTime.UtcNow;

            List<FirewallExceptionV3> exs = config.ActiveProfile.AppExceptions;
            for (int i = exs.Count - 1; i >= 0; --i)
            {
                if ((system_rebooted && (exs[i].Timer == AppExceptionTimer.Until_Reboot)) || HasExpired(exs[i], now))
                {
                    exs.RemoveAt(i);
                    config_changed = true;
                }
            }

            return config_changed;
        }

        // Whether a temporary exception (a timer above zero: the minutes it lasts) has ended. Subtracting two dates cannot
        // overflow, where adding minutes to DateTime.MaxValue threw, every minute, outside any handler. One dated more than a
        // minute after now (an older configuration, an edited file, a clock set back) has ended too: it fails closed.
        internal static bool HasExpired(FirewallExceptionV3 ex, DateTime utcNow)
        {
            if ((int)ex.Timer <= 0)
                return false;
            TimeSpan age = utcNow - ex.CreationDate;
            return (age < -TimeSpan.FromMinutes(1)) || (age >= TimeSpan.FromMinutes((int)ex.Timer));
        }

        private PipeMessage ProcessCmd(PipeRequest request)
        {
            PipeMessage req = request.Request;
            // Elevation first, against the current mode: the quick check on the pipe thread saw the mode of a moment ago.
            if (request.FromPipe && NeedsElevation(req.Type, VisibleState.Mode, (req as PipeMessageModeSwitch)?.Mode, ActiveConfig.Service.RequireAdminForChanges, request.CallerIsAdmin))
                return PipeMessageError.Instance;
            if (request.FromPipe)
            {
                PasswordCheck check = Authorize(request, out TimeSpan wait);
                if (check != PasswordCheck.Right)
                    return RefusalFor(req.Type, check, wait);
            }

            switch (req.Type)
            {
                case MessageType.READ_FW_LOG:
                    {
                        var args = (PipeMessageReadFwLog)req;
                        // What is blocked tells what runs on this computer: only for a window the password opened.
                        if (!ViewKeys.Validate(args.Authorization, request.CallerProcessId, request.CallerSessionId, DateTime.UtcNow))
                            return PipeMessageLocked.Instance;
                        FirewallLogEntry[] entries;
                        lock (FirewallLogEntries)
                        {
                            entries = FirewallLogEntries.ToArray();
                        }
                        return args.CreateResponse(MergeFirewallLog(entries, ReadPendingNetEvents(), FirewallLogCapacity));
                    }
                case MessageType.READ_AUTOLEARN_PROMPTS:
                    {
                        var args = (PipeMessageReadAutoLearnPrompts)req;
                        if (VisibleState.Mode != FirewallMode.Learning)
                            return args.CreateResponse(Array.Empty<AutoLearnCandidate>(), 0);

                        // Only prompts belonging to the caller's own session (or to no interactive session) are
                        // considered, so concurrent controllers in different sessions do not consume each other's prompts.
                        // Release candidate details only to a controller that holds the AutoLearn key (when a password is
                        // set), and not to one whose answer the service would refuse (RequireAdminForChanges without
                        // elevation): dequeuing them there would lose the prompts. Report how many are waiting so the
                        // controller can tell the user what to do instead.
                        bool keyAccepted = !PasswordLock.IsLocked || IsValidAutoLearnKey(args.Authorization, request);
                        if (!keyAccepted || (ActiveConfig.Service.RequireAdminForChanges && !request.CallerIsAdmin))
                        {
                            return args.CreateResponse(Array.Empty<AutoLearnCandidate>(), AutoLearnQueue.CountPending(request.CallerSessionId));
                        }

                        AutoLearnCandidate[] batch = AutoLearnQueue.DequeueBatch(32, request.CallerSessionId, out int remaining);
                        return args.CreateResponse(batch, remaining);
                    }
                case MessageType.IS_LOCKED:
                    {
                        var args = (PipeMessageIsLocked)req;
                        return args.CreateResponse(PasswordLock.IsLocked);
                    }
                case MessageType.MODE_SWITCH:
                    {
                        var args = (PipeMessageModeSwitch)req;
                        FirewallMode newMode = args.Mode;
                        bool enableLearning = (FirewallMode.Learning == newMode);

                        // Only Normal, Block all and AutoLearn exist. The retired modes that allowed traffic for every
                        // program ("Allow outgoing", "Disable firewall") and Unknown, which would install no default
                        // block, are refused whatever client asks.
                        if (!FirewallModes.IsSelectable(newMode))
                        {
                            Utils.Log($"Refused to switch to the {newMode} mode, which Eclusa does not offer.", Utils.LOG_ID_SERVICE);
                            return PipeMessageError.Instance;
                        }

                        // AutoLearn starts only from Normal, whose rules it keeps; from Block all it would open the
                        // existing exceptions. Entering it would then change access, which only an Allow may do. The
                        // controller explains this before asking; this refuses any other client.
                        if (!CanEnterLearning(VisibleState.Mode, newMode))
                        {
                            Utils.Log($"Refused to start AutoLearn from {VisibleState.Mode} mode.", Utils.LOG_ID_SERVICE);
                            return PipeMessageError.Instance;
                        }

                        if (!enableLearning)
                        {
                            // Immediately stop queueing and purge any pending AutoLearn prompts before switching modes.
                            AutoLearnQueue.SetActive(false);
                        }

                        try
                        {
                            LogWatcher.Enabled = enableLearning;
                        }
                        catch (Exception e)
                        {
                            AutoLearnQueue.SetActive(false);
                            Utils.Log("Cannot enter auto-learn mode. Is the 'eventlog' service running? For details see next log entry.", Utils.LOG_ID_SERVICE);
                            Utils.LogException(e, Utils.LOG_ID_SERVICE);
                            return PipeMessageError.Instance;
                        }

                        if (enableLearning && (VisibleState.Mode != FirewallMode.Learning))
                        {
                            ClearCodeRunnerCache();
                            AutoLearnQueue.SetActive(true);
                        }

                        // First in force, then saved, so that a full disk never keeps "Block all" from blocking.
                        FirewallMode previousMode = VisibleState.Mode;
                        VisibleState.Mode = newMode;
                        try
                        {
                            InstallFirewallRules();
                        }
                        catch (Exception e)
                        {
                            // The rules of the previous mode are still the ones in force; do not say otherwise.
                            Utils.LogException(e, Utils.LOG_ID_SERVICE);
                            VisibleState.Mode = previousMode;
                            AutoLearnQueue.SetActive(previousMode == FirewallMode.Learning);
                            SyncLogWatcherWithMode();
                            return PipeMessageError.Instance;
                        }

                        bool saved = true;
                        FirewallMode previousStartupMode = ActiveConfig.Service.StartupMode;
                        if ((newMode != FirewallMode.Learning) && (newMode != previousStartupMode))
                        {
                            // The revision stays: only the service writes the startup mode (see PUT_SETTINGS), so this makes
                            // no controller's copy out of date.
                            ActiveConfig.Service.StartupMode = newMode;
                            try
                            {
                                WriteServerConfig(ActiveConfig.Service);
                            }
                            catch (Exception e)
                            {
                                Utils.LogException(e, Utils.LOG_ID_SERVICE);
                                ActiveConfig.Service.StartupMode = previousStartupMode;
                                saved = false;
                            }
                        }

                        if ((previousMode == FirewallMode.BlockAll) && (newMode != FirewallMode.BlockAll))
                            RenewMissingAddresses();

                        // Entering AutoLearn (or switching to it again, with the password) issues this controller a new
                        // key, given only in this response; leaving revokes every key.
                        if (!enableLearning)
                        {
                            AutoLearnGrants.Clear();
                            return args.CreateResponse(VisibleState.Mode, null, saved);
                        }
                        return args.CreateResponse(VisibleState.Mode, IssueAutoLearnKey(request));
                    }
                case MessageType.PUT_SETTINGS:
                    {
                        var args = (PipeMessagePutSettings)req;

                        bool warning = (args.Config.Revision != ActiveConfig.Service.Revision);
                        if (!warning)
                        {
                            // Only an elevated administrator may turn the admin-only policy off; anyone with the password may
                            // turn it on (see MayChangeRequireAdmin). Checked only when the configuration would be applied: a
                            // stale one is answered with a warning and the current configuration, as for any other client,
                            // not with an error blaming missing rights.
                            if (!MayChangeRequireAdmin(ActiveConfig.Service.RequireAdminForChanges, args.Config.RequireAdminForChanges, request.CallerIsAdmin))
                                return PipeMessageError.Instance;

                            try
                            {
                                // Whether the controller sent the exception lists (Manage, an import) or left them to the
                                // service (a tray option), before they are put back.
                                bool sentLists = !args.Config.ExceptionsOmitted;
                                args.Config.RestoreOmittedExceptions(ActiveConfig.Service);
                                // An exception for no particular program would apply to every program: it is not kept, whatever
                                // wrote it (an imported or edited file).
                                List<string> withoutProgram = args.Config.RemoveExceptionsWithoutProgram();
                                if (withoutProgram.Count > 0)
                                    Utils.Log($"Ignored exceptions that name no program: {string.Join(", ", withoutProgram)}.", Utils.LOG_ID_SERVICE);
                                // Pins are the service's to take: keep only those the current configuration already has.
                                var currentExceptions = new List<FirewallExceptionV3>();
                                foreach (var profile in ActiveConfig.Service.Profiles)
                                    currentExceptions.AddRange(profile.AppExceptions);
                                // Ids and dates are the service's too: a controller cannot take an Id of the service's own
                                // rules, extend a temporary exception or date one in the future.
                                DateTime now = DateTime.UtcNow;
                                foreach (var profile in args.Config.Profiles)
                                {
                                    ExecutablePins.SanitizeIncoming(profile.AppExceptions, currentExceptions);
                                    RenameReservedIds(profile.AppExceptions);
                                    ServerProfileConfiguration.DateFromController(profile.AppExceptions, currentExceptions, now);
                                }

                                // The version is the service's: a controller of an older version must not make the next start
                                // upgrade (and so undo choices in) a configuration that is already current.
                                args.Config.ConfigVersion = ServerConfiguration.CurrentConfigVersion;
                                // Retired flags (child-process inheritance) are not kept, whatever wrote this configuration.
                                List<string> retiredFlags = args.Config.ClearRetiredExceptionFlags();
                                if (retiredFlags.Count > 0)
                                    Utils.Log($"Ignored the retired child-process inheritance of: {string.Join(", ", retiredFlags)}.", Utils.LOG_ID_SERVICE);
                                // Nor the retired modes and "Allow local subnet" (an imported or older configuration).
                                List<string> retiredModeSettings = args.Config.ClearRetiredModes();
                                if (retiredModeSettings.Count > 0)
                                    Utils.Log($"Ignored retired settings that allowed traffic for every program: {string.Join(", ", retiredModeSettings)}.", Utils.LOG_ID_SERVICE);
                                // The mode at start follows the last mode switch, never a copy taken before it.
                                args.Config.StartupMode = ActiveConfig.Service.StartupMode;
                                // The copy can hold temporary exceptions that expired while it was being edited.
                                PruneExpiredRules(args.Config, false);
                                // Lists the controller wrote are put in order by the service, as Manage does when it opens
                                // them: one exception per program and kind, the newer edit in place of the older.
                                if (sentLists)
                                    args.Config.Normalize();

                                CommitServerConfig(args.Config);
                                // The rules follow the saved settings even if the hosts file cannot be updated.
                                try { ReapplySettings(); }
                                finally { InstallFirewallRules(); }
                            }
                            catch (Exception e)
                            {
                                Utils.LogException(e, Utils.LOG_ID_SERVICE);
                                return PipeMessageError.Instance;
                            }

                            // The special exceptions in use may have changed what a waiting database would change.
                            try { ReviewPendingDatabase(apply: false); }
                            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }
                        }

                        VisibleState.HasPassword = PasswordLock.HasPassword;
                        VisibleState.Locked = PasswordLock.IsLocked;
                        return args.CreateResponse(GlobalInstances.ServerChangeset, ActiveConfig.Service.WithoutExceptions(), VisibleState, warning);
                    }
                case MessageType.ADD_EXCEPTIONS:
                    {
                        // The user chose a window, a process or an executable. The one-use key was checked and used up
                        // (Authorize); only these exceptions are added, to the configuration as it is now.
                        var args = (PipeMessageAddExceptions)req;
                        if (!IsValidTrayAddition(args.Exceptions))
                        {
                            var kinds = new List<string>();
                            foreach (FirewallExceptionV3? ex in args.Exceptions)
                                kinds.Add((ex?.Subject is null) ? "none" : ex.Subject.SubjectType + (ExceptionSubject.NamesProgram(ex.Subject) ? string.Empty : " naming no program"));
                            Utils.Log($"Refused exceptions from the tray that are not for particular programs ({args.Exceptions.Count}: {string.Join(", ", kinds)}).", Utils.LOG_ID_SERVICE);
                            return PipeMessageError.Instance;
                        }

                        try
                        {
                            var currentExceptions = new List<FirewallExceptionV3>();
                            foreach (var profile in ActiveConfig.Service.Profiles)
                                currentExceptions.AddRange(profile.AppExceptions);
                            ExecutablePins.SanitizeIncoming(args.Exceptions, currentExceptions);
                            // Made now, by the service's clock: a temporary exception lasts what the user chose. The Ids
                            // stay, so that an edit from the notice after an Allow takes the place of the exception it was
                            // made from; an Id never removes another program's exception (TakesPlaceOf).
                            RenameReservedIds(args.Exceptions);
                            ServerProfileConfiguration.DateAsNew(args.Exceptions, DateTime.UtcNow, newIds: false);

                            ServerConfiguration changed = Utils.DeepClone(ActiveConfig.Service);
                            changed.ActiveProfile.AddExceptions(args.Exceptions, args.SetInForm ? ExceptionAddMode.Replace : ExceptionAddMode.Allow);
                            changed.ClearRetiredExceptionFlags();
                            CommitServerConfig(changed);
                            InstallFirewallRules();
                        }
                        catch (Exception e)
                        {
                            Utils.LogException(e, Utils.LOG_ID_SERVICE);
                            return PipeMessageError.Instance;
                        }
                        return PipeMessageAddExceptions.CreateResponse();
                    }
                case MessageType.AUTOLEARN_ALLOW:
                    {
                        // The user pressed Allow in an AutoLearn prompt. Only what that prompt was about is opened: the
                        // service checks that it is in AutoLearn, that it queued a prompt for this application (and this
                        // kind of prompt) in this AutoLearn session, and that every exception is for that executable.
                        // Anything else is refused, whatever the key or password: AutoLearn never opens more than the
                        // single process the user consented to.
                        var args = (PipeMessageAutoLearnAllow)req;
                        if (VisibleState.Mode != FirewallMode.Learning)
                            return PipeMessageError.Instance;
                        if (!IsValidAutoLearnAllow(args, AutoLearnQueue))
                        {
                            Utils.Log($"Refused an AutoLearn Allow that does not match a queued prompt: {args.AppPath}", Utils.LOG_ID_SERVICE);
                            return PipeMessageError.Instance;
                        }
                        // Checked again on the file itself, uncached: a renamed copy of a program that runs other
                        // programs' code is refused even if the file was swapped after its prompt was queued.
                        if (ExecutablePins.IsCodeRunner(args.AppPath))
                        {
                            Utils.Log($"Refused an AutoLearn Allow for a program that runs other programs' code: {args.AppPath}", Utils.LOG_ID_SERVICE);
                            return PipeMessageError.Instance;
                        }

                        // What is stored is the service's own grant for the prompt it queued: the controller only asks.
                        List<FirewallExceptionV3>? grant = AutoLearnGrantFor(args, AutoLearnQueue, ActiveConfig.Service.ActiveProfile.AppExceptions,
                            subj => GlobalInstances.AppDatabase.GetExceptionsForApp(subj, false, out _), out string? refusal, out bool differs);
                        if (grant is null)
                        {
                            Utils.Log($"Refused an AutoLearn Allow for {args.AppPath}: {refusal}.", Utils.LOG_ID_SERVICE);
                            return PipeMessageError.Instance;
                        }
                        if (differs)
                            Utils.Log($"An AutoLearn Allow for {args.AppPath} asked for less than, or other than, what its prompt allows; the service stored what its prompt allows.", Utils.LOG_ID_SERVICE);

                        Guid revisionBefore = ActiveConfig.Service.Revision;
                        try
                        {
                            ServerConfiguration changed = Utils.DeepClone(ActiveConfig.Service);
                            changed.ActiveProfile.AddExceptions(grant);
                            CommitServerConfig(changed);
                            InstallFirewallRules();
                        }
                        catch (Exception e)
                        {
                            Utils.LogException(e, Utils.LOG_ID_SERVICE);
                            return PipeMessageError.Instance;
                        }

                        // The exceptions go back as the service stored them, so that an open Manage adds the same.
                        return args.CreateResponse(grant, revisionBefore, ActiveConfig.Service.Revision);
                    }
                case MessageType.QUEUE_WILDCARD_SCAN:
                    {
                        var args = (PipeMessageQueueWildcardScan)req;
                        var appPath = args.AppPath;

                        if (FirewallModeBlockAll || UserSubjectExes.Contains(appPath))
                            return args.CreateResponse();

                        var dynamicRules = new List<RuleDef>();

                        if (CreateWildcardException(appPath, out var wildcardExceptions))
                            TranslateExceptionsToRules(wildcardExceptions, dynamicRules);

                        if (dynamicRules.Count > 0)
                        {
                            using var fltCatTrx = FilterGrouping.CreateTransaction(false);
                            ApplyDisplayBlock(dynamicRules);
                            var inboundAllows = WindowsFirewall.CollectInboundAllows(dynamicRules);
                            var outboundAllows = WindowsFirewall.CollectOutboundAllows(dynamicRules);
                            InstallRules(dynamicRules, true, fltCatTrx.Dictionary);
                            fltCatTrx.Commit();
                            WindowsFirewall.AddAllows(inboundAllows, outboundAllows);
                        }

                        return args.CreateResponse();
                    }
                case MessageType.GET_SETTINGS:
                    {
                        var args = (PipeMessageGetSettings)req;

                        // Manage opening: the whole configuration, for editing. Without the state, whose notifications are
                        // for the tray's own reads.
                        if (ViewKeys.Validate(args.Authorization, request.CallerProcessId, request.CallerSessionId, DateTime.UtcNow))
                            return args.CreateResponse(GlobalInstances.ServerChangeset, ActiveConfig.Service, null);

                        // A change in what is wrong with Windows Firewall (the second barrier) is a change of state.
                        List<string> firewallProblems = WindowsFirewall.GetProblems();
                        if (!new HashSet<string>(firewallProblems).SetEquals(VisibleState.WindowsFirewallProblems))
                        {
                            VisibleState.WindowsFirewallProblems = firewallProblems;
                            GlobalInstances.ServerChangeset = Guid.NewGuid();
                        }

                        // If our changeset is different from the client's, send new settings
                        if (args.Changeset != GlobalInstances.ServerChangeset)
                        {
                            VisibleState.HasPassword = PasswordLock.HasPassword;
                            VisibleState.Locked = PasswordLock.IsLocked;

                            // Anyone may ask for the state the tray shows. Which programs are allowed goes only to a
                            // controller answering AutoLearn prompts, which compares each prompt with them.
                            ServerConfiguration config = IsValidAutoLearnKey(args.Authorization, request)
                                ? ActiveConfig.Service
                                : ActiveConfig.Service.WithoutExceptions();
                            var ret = args.CreateResponse(GlobalInstances.ServerChangeset, config, Utils.DeepClone(VisibleState));
                            VisibleState.ClientNotifs.Clear();
                            return ret;
                        }
                        else
                        {
                            // Our changeset is the same, so do not send settings again
                            return args.CreateResponse(GlobalInstances.ServerChangeset);
                        }
                    }
                case MessageType.REINIT:
                    {
                        var args = (PipeMessageSimple)req;
                        InitFirewall();
                        return args.CreateResponse();
                    }
                case MessageType.RELOAD_WFP_FILTERS:
                    {
                        var args = (PipeMessageSimple)req;
                        Interlocked.Exchange(ref PinReloadPending, 0);
                        InstallFirewallRules();
                        return args.CreateResponse();
                    }
                case MessageType.UNLOCK:
                    {
                        var args = (PipeMessageUnlock)req;
                        using var unlock = FileLocker.UnlockTemporarily(PasswordLock.PasswordFilePath);
                        // This only checks the password (Manage asks for it when it opens); the service stays locked and
                        // each change carries the password itself. During AutoLearn the answer also carries the AutoLearn
                        // key, for a controller that has none or whose key was revoked.
                        PasswordCheck check = PasswordLock.Check(args.Password, CallerOf(request), out TimeSpan wait);
                        if (check == PasswordCheck.Right)
                        {
                            string? key = IssueKey(args.Purpose, request);
                            if (VisibleState.Mode != FirewallMode.Learning)
                                return args.CreateResponse(null, key);

                            // A new key for this controller process, replacing the one it had (if any).
                            return args.CreateResponse(IssueAutoLearnKey(request), key);
                        }
                        else
                        {
                            return RefusalFor(MessageType.UNLOCK, check, wait);
                        }
                    }
                case MessageType.RELEASE_KEY:
                    {
                        var args = (PipeMessageReleaseKey)req;
                        TrayActionKeys.Release(args.Key, request.CallerProcessId);
                        ViewKeys.Release(args.Key, request.CallerProcessId);
                        return new PipeMessageReleaseKey(null);
                    }
                case MessageType.LOCK:
                    {
                        var args = (PipeMessageSimple)req;
                        // The service is locked anyway; LOCK revokes the AutoLearn keys of the caller's session (all of
                        // them when its session is unknown), so that answering prompts there needs the password again. A
                        // program in another session cannot revoke this user's key.
                        if (request.CallerSessionId is uint lockSession)
                        {
                            AutoLearnGrants.RevokeSession(lockSession);
                            TrayActionKeys.RevokeSession(lockSession);
                            ViewKeys.RevokeSession(lockSession);
                        }
                        else
                        {
                            RevokeAllKeys();
                        }
                        GlobalInstances.ServerChangeset = Guid.NewGuid();
                        return args.CreateResponse();
                    }
                case MessageType.GET_PROCESS_PATH:
                    {
                        // Not logged when refused: Connections asks once per unknown process on every refresh.
                        return AnswerGetProcessPath((PipeMessageGetProcessPath)req, request.CallerSessionId,
                            () => (request.CallerProcessId is uint callerPid) ? ProcessManager.GetProcessUserSid(callerPid) : null,
                            key => ViewKeys.Validate(key, request.CallerProcessId, request.CallerSessionId, DateTime.UtcNow),
                            Utils.GetPathSessionAndUserOfProcess);
                    }
                case MessageType.SET_PASSPHRASE:
                    {
                        // The first password needs no administrator (RequiresAdministrator); a change was authorized above with
                        // the current one.
                        if (!request.CallerIsAdmin && RequiresAdministrator(req.Type))
                            return PipeMessageError.Instance;

                        var args = (PipeMessageSetPassword)req;
                        // The password is mandatory: it can be changed, not removed (an empty one would leave no way to
                        // authorize any change). The service enforces the minimum length itself, whatever the client checked.
                        if (!PasswordLock.IsAcceptablePassword(args.Password))
                        {
                            Utils.Log("The password was not set: the new one is not acceptable.", Utils.LOG_ID_SERVICE);
                            return PipeMessageError.Instance;
                        }
                        using var unlock = FileLocker.UnlockTemporarily(PasswordLock.PasswordFilePath);
                        try
                        {
                            PasswordLock.SetPass(args.Password);

                            // A new password takes effect at once, and revokes every AutoLearn key given for the old one.
                            RevokeAllKeys();
                            GlobalInstances.ServerChangeset = Guid.NewGuid();
                            Utils.Log("The password was set.", Utils.LOG_ID_SERVICE);
                            return args.CreateResponse();
                        }
                        catch (Exception e)
                        {
                            Utils.Log($"The password was not set: {e.GetType().Name}: {e.Message}", Utils.LOG_ID_SERVICE);
                            return PipeMessageError.Instance;
                        }
                    }
                case MessageType.RESET_PASSPHRASE:
                    {
                        // An administrator's way back in after a forgotten password, keeping the settings. Needs no current
                        // password; the service checks the new one as for any password.
                        if (!request.CallerIsAdmin)
                            return PipeMessageError.Instance;

                        var args = (PipeMessageResetPassword)req;
                        if (!PasswordLock.IsAcceptablePassword(args.Password))
                            return PipeMessageError.Instance;
                        using var unlock = FileLocker.UnlockTemporarily(PasswordLock.PasswordFilePath);
                        try
                        {
                            // The cooldowns that a forgotten password usually built up end with the reset (SetPass clears
                            // both counts).
                            PasswordLock.SetPass(args.Password);
                            RevokeAllKeys();
                            GlobalInstances.ServerChangeset = Guid.NewGuid();
                            Utils.Log("The password was reset by an administrator.", Utils.LOG_ID_SERVICE);
                            return args.CreateResponse();
                        }
                        catch
                        {
                            return PipeMessageError.Instance;
                        }
                    }
                case MessageType.STOP_SERVICE:
                    {
                        if (!request.CallerIsAdmin)
                            return PipeMessageError.Instance;

                        var args = (PipeMessageSimple)req;
                        RunService = false;
                        return args.CreateResponse();
                    }
                case MessageType.APPLY_DATABASE_UPDATE:
                    {
                        // Authorized above: the password, when one is set.
                        var args = (PipeMessageApplyDatabaseUpdate)req;
                        try
                        {
                            if (!ReviewPendingDatabase(apply: true))
                                return PipeMessageError.Instance;
                        }
                        catch (Exception e)
                        {
                            Utils.LogException(e, Utils.LOG_ID_SERVICE);
                            return PipeMessageError.Instance;
                        }
                        return args.CreateResponse();
                    }
                case MessageType.START_TRAY_AFTER_EXIT:
                    {
                        if (!request.CallerIsAdmin || (request.CallerSessionId is not uint traySession) || (request.CallerProcessId is not uint trayProcess))
                            return PipeMessageError.Instance;

                        // The tray stays (and stops asking) when there is nothing to give way to.
                        if (!SessionProcess.TryDescribeUser(traySession, out string? sessionUser, out bool sessionUserElevated)
                            || !EclusaDoctor.HasTrayToGiveWayTo(sessionUserElevated, sessionUser, ProcessManager.GetProcessUserSid(trayProcess)))
                            return PipeMessageError.Instance;

                        var args = (PipeMessageStartTrayAfterExit)req;
                        EclusaDoctor.StartControllerAfterExit(trayProcess, traySession, args.Told, Utils.LOG_ID_SERVICE);
                        return new PipeMessageStartTrayAfterExit(Guid.Empty);
                    }
                case MessageType.OPEN_FOR_USER:
                    {
                        if (!request.CallerIsAdmin || (request.CallerSessionId is not uint userSession))
                            return PipeMessageError.Instance;

                        var args = (PipeMessageOpenForUser)req;
                        if (OpenForUserTarget.ToCommand(args.Target, args.Select, Path.GetDirectoryName(AppPaths.ExecutablePath)!, File.Exists) is not OpenForUserTarget.Command command)
                        {
                            Utils.Log("Refused to open something for an elevated tray: it is not a web page, a document of Eclusa's or a file to show in its folder.", Utils.LOG_ID_SERVICE);
                            return PipeMessageError.Instance;
                        }
                        try
                        {
                            string program = command.ByEclusa ? AppPaths.ExecutablePath : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
                            SessionProcess.Start(userSession, program, command.Arguments);
                        }
                        catch (Exception e)
                        {
                            Utils.LogException(e, Utils.LOG_ID_SERVICE);
                            return PipeMessageError.Instance;
                        }
                        return new PipeMessageOpenForUser(null);
                    }
                case MessageType.SELF_UPDATE_WINDOW:
                    {
                        if (!request.CallerIsAdmin)
                            return PipeMessageError.Instance;

                        var args = (PipeMessageSimple)req;
                        SelfUpdateWindowUntil = DateTime.UtcNow + SelfUpdateWindow;
                        // Logged every time: for these minutes any elevated Eclusa.exe, in any session, may reach HTTPS.
                        Utils.Log($"Eclusa's own update connection is open to elevated Eclusa processes for {SelfUpdateWindow.TotalMinutes} minutes, for a manual update check by process {request.CallerProcessId?.ToString(CultureInfo.InvariantCulture) ?? "?"} in session {request.CallerSessionId?.ToString(CultureInfo.InvariantCulture) ?? "?"}.", Utils.LOG_ID_SERVICE);
                        // Installed before the answer, in WFP and in Windows Firewall, so the updater can connect once answered.
                        if (SelfUpdateRuleSidInstalled != SelfUpdateRuleSid(FirewallModeBlockAll, ActiveConfig.Service.AutoUpdateCheck, SelfUpdateWindowUntil, DateTime.UtcNow))
                            InstallFirewallRules();
                        return args.CreateResponse();
                    }
                case MessageType.MINUTE_TIMER:
                    {
                        var args = (PipeMessageSimple)req;
                        bool save_needed = false;
                        bool rule_reload_needed = false;

                        // Event collection might have been disabled by external process or user after we started up,
                        // so re-enable it if that is the case.
                        if (!WfpEngine.CollectNetEvents)
                            WfpEngine.CollectNetEvents = true;

                        // There is no inactivity window: with a password the service is always locked and each change
                        // carries it. This only refreshes what controllers show if the state changed.
                        bool lockedNow = PasswordLock.IsLocked;
                        if (lockedNow != VisibleState.Locked)
                        {
                            VisibleState.Locked = lockedNow;
                            GlobalInstances.ServerChangeset = Guid.NewGuid();
                        }

                        if (PruneExpiredRules(ActiveConfig.Service, HasSystemRebooted()))
                        {
                            save_needed = true;
                            rule_reload_needed = true;
                        }

                        // Periodically reload all rules, which also maps paths again and re-reads folder permissions.
                        if (DateTime.UtcNow - LastRuleReloadTime > TimeSpan.FromMinutes(30))
                        {
                            rule_reload_needed = true;
                        }

                        // A manual update check's window for Eclusa's own connection has closed.
                        if (SelfUpdateRuleSidInstalled != SelfUpdateRuleSid(FirewallModeBlockAll, ActiveConfig.Service.AutoUpdateCheck, SelfUpdateWindowUntil, DateTime.UtcNow))
                            rule_reload_needed = true;

                        // A pinned file that changed (or changed back) without the folder watcher noticing.
                        try
                        {
                            if (!rule_reload_needed && PinnedFilesChanged())
                                rule_reload_needed = true;
                        }
                        catch (Exception e)
                        {
                            Utils.LogException(e, Utils.LOG_ID_SERVICE);
                        }

                        if (save_needed)
                        {
                            // What expired must stop now even if that cannot be saved.
                            try { SaveServerConfig(sameRevision: true); }
                            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }
                        }
                        if (rule_reload_needed)
                        {
                            InstallFirewallRules();
                        }

                        // Prune old wildcard cache entries
                        lock(WildcardGuard)
                        {
                            var now = Stopwatch.GetTimestamp();
                            var ticksInMinute = Stopwatch.Frequency * 60;
                            var keysToRemove = new List<string>(WildcardScanCache.Count);
                            foreach (var entry in WildcardScanCache)
                            {
                                if ((now - entry.Value) >= ticksInMinute)
                                    keysToRemove.Add(entry.Key);
                            }
                            foreach (var k in keysToRemove)
                                WildcardScanCache.Remove(k);
                        }

                        if (ActiveConfig.Service.AutoUpdateCheck && IsUpdateCheckDue(DateTime.UtcNow, LastUpdateCheck, SinceUpdateTry?.Elapsed))
                        {
                            SinceUpdateTry = Stopwatch.StartNew();
                            StartUpdateDownload();
                        }

                        return args.CreateResponse();
                    }
                case MessageType.UPDATE_DOWNLOADED:
                    {
                        InstallDownloadedUpdate((PipeMessageUpdateDownloaded)req);
                        return req;
                    }
                case MessageType.REENUMERATE_ADDRESSES:
                    {
                        var args = (PipeMessageSimple)req;
                        if (ReenumerateAdresses())  // returns true if anything changed
                            InstallFirewallRules();
                        return args.CreateResponse();
                    }
                case MessageType.DISPLAY_POWER_EVENT:
                    {
                        var args = (PipeMessageDisplayPowerEvent)req;
                        if (args.PowerOn != DisplayCurrentlyOn)
                        {
                            DisplayCurrentlyOn = args.PowerOn;
                            InstallFirewallRules();
                        }
                        return args.CreateResponse(args.PowerOn);
                    }
                default:
                    {
                        return PipeMessageError.Instance;
                    }
            }
        }

        // A computer that started in Block all got no answer when it asked for a network address. After about two minutes
        // Windows gives up and asks again only every few minutes: without this, leaving that mode would leave the computer
        // without network until then.
        private int AddressRenewalRunning;
        private void RenewMissingAddresses()
        {
            if (Interlocked.Exchange(ref AddressRenewalRunning, 1) != 0)
                return;

            new Thread(() =>
            {
                try { NetworkAdapterEnumerator.RenewMissingAddresses(); }
                catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }
                finally { Interlocked.Exchange(ref AddressRenewalRunning, 0); }
            })
            { IsBackground = true, Name = "Address renewal" }.Start();
        }

        private bool ReenumerateAdresses()
        {
            using var timer = new HierarchicalStopwatch("NIC enumeration");
            var newLocalSubnetAddreses = new HashSet<IpAddrMask>();
            // Use direct P/Invoke to GetAdaptersAddresses instead of
            // NetworkInterface.GetAllNetworkInterfaces() to avoid native memory leak
            // in iphlpapi!GetPerAdapterInfo -> DNSAPI!Dns_AllocZero (~15KB per call).
            if (!NetworkAdapterEnumerator.EnumerateActiveAdapters(
                out var unicastList, out var newGatewayAddresses, out var newDnsAddresses))
            {
                return false;
            }

            foreach (var entry in unicastList)
            {
                if (entry.IsLoopback || entry.IsLinkLocal)
                    continue;

                newLocalSubnetAddreses.Add(entry.Subnet);
            }

            newLocalSubnetAddreses.Add(new IpAddrMask(IPAddress.Parse("255.255.255.255")));
            newLocalSubnetAddreses.Add(IpAddrMask.LinkLocal);
            newLocalSubnetAddreses.Add(IpAddrMask.IPv6LinkLocal);
            newLocalSubnetAddreses.Add(IpAddrMask.LinkLocalMulticast);
            newLocalSubnetAddreses.Add(IpAddrMask.AdminScopedMulticast);
            newLocalSubnetAddreses.Add(IpAddrMask.IPv6LinkLocalMulticast);

            bool ipConfigurationChanged =
                !LocalSubnetAddreses.SetEquals(newLocalSubnetAddreses) ||
                !GatewayAddresses.SetEquals(newGatewayAddresses) ||
                !DnsAddresses.SetEquals(newDnsAddresses);

            if (ipConfigurationChanged)
            {
                LocalSubnetAddreses = newLocalSubnetAddreses;
                GatewayAddresses = newGatewayAddresses;
                DnsAddresses = newDnsAddresses;

                LocalSubnetFilterConditions.Clear();
                GatewayFilterConditions.Clear();
                DnsFilterConditions.Clear();

                foreach (var addr in LocalSubnetAddreses)
                    LocalSubnetFilterConditions.Add(new IpFilterCondition(addr.Address, (byte)addr.PrefixLen, RemoteOrLocal.Remote));
                foreach (var addr in GatewayAddresses)
                    GatewayFilterConditions.Add(new IpFilterCondition(addr.Address, (byte)addr.PrefixLen, RemoteOrLocal.Remote));
                foreach (var addr in DnsAddresses)
                    DnsFilterConditions.Add(new IpFilterCondition(addr.Address, (byte)addr.PrefixLen, RemoteOrLocal.Remote));
            }

            return ipConfigurationChanged;
        }

        internal static void DeleteWfpObjects(Engine wfp, bool removeLayersAndProvider)
        {
            // WARNING! This method is super-slow if not executed inside a WFP transaction!

            // We swallow exceptions from unregistering sublayers and provider, because they cause no harm
            // if left over and it is better for the applicaiton to be able to continue.
            // We do throw however if unregistering a filter fails, because leftover filters might
            // influence machine operation, so their removal must not fail silently.

            using var timer = new HierarchicalStopwatch("DeleteWfpObjects()");
            var layerKeys = (LayerKeyEnum[])Enum.GetValues(typeof(LayerKeyEnum));
            foreach (var layer in layerKeys)
            {
                Guid layerKey = GetLayerKey(layer);
                Guid subLayerKey = GetSublayerKey(layer);

                // Remove filters in the sublayer
                foreach (var filterKey in wfp.EnumerateFilterKeys(ECLUSA_PROVIDER_KEY, layerKey))
                    wfp.UnregisterFilter(filterKey);

                // Remove sublayer
                if (removeLayersAndProvider)
                    try { wfp.UnregisterSublayer(subLayerKey); } catch { }
            }

            // Remove provider
            if (removeLayersAndProvider)
                try { wfp.UnregisterProvider(ECLUSA_PROVIDER_KEY); } catch { }
        }

        public EclusaServer()
        {
            // Make sure the very-first command is a REINIT
            Q.Add(new PipeRequest(PipeMessageSimple.CreateRequest(MessageType.REINIT)));

            // Fire up file protections as soon as possible
#if !DEBUG
            FilesystemProtection.EnsureFolder(AppPaths.AppDataPath, UserAccess.ReadOnly);
            if (File.Exists(ConfigSavePath))
                FilesystemProtection.EnsureFile(ConfigSavePath, UserAccess.None);
            string customHostsPath = Path.Combine(AppPaths.AppDataPath, "hosts.custom");
            if (File.Exists(customHostsPath))
                FilesystemProtection.EnsureFile(customHostsPath, UserAccess.None);
            // Users could read these in earlier versions, and so hold them open (WriteServiceOnlyFile).
            foreach (string serviceOnly in new[] { ModuleSerialsPath, PendingDatabasePath })
            {
                if (File.Exists(serviceOnly))
                    FilesystemProtection.EnsureFile(serviceOnly, UserAccess.None);
            }
#endif
            FilesystemProtection.EnsureFolder(AppPaths.PrivateTemp, UserAccess.None);
            FilesystemProtection.EnsureFile(DatabaseClasses.AppDatabase.DBPath, UserAccess.ReadOnly);
            FilesystemProtection.EnsureFile(PasswordLock.PasswordFilePath, UserAccess.None);
            FileLocker.Lock(DatabaseClasses.AppDatabase.DBPath, FileAccess.Read, FileShare.Read);
            FileLocker.Lock(PasswordLock.PasswordFilePath, FileAccess.Read, FileShare.None);

            LogWatcher.NewLogEntry += (sender, entry) => AutoLearnLogEntry(entry);
            MinuteTimer = new Timer(new TimerCallback(TimerCallback), null, Timeout.Infinite, Timeout.Infinite);

            // Discover network configuration
            ReenumerateAdresses();

            // Fire up pipe
            ServerPipe = new PipeServerEndpoint(new PipeDataReceived(PipeServerDataReceived), Controller.ServicePipeName);
        }

        // Entry point for thread that actually issues commands to Windows Firewall.
        // Only one thread (this one) is allowed to issue them.
        public void Run(ServiceBase service)
        {
            AppPaths.EmptyFolder(AppPaths.PrivateTemp, false);

            using var timer = new HierarchicalStopwatch("Service Run()");
            using var WinDefFirewall = new WindowsFirewall();
            using var NetworkInterfaceWatcher = new IpInterfaceWatcher();
            using var DisplayOffSubscription = SafeHandlePowerSettingNotification.Create(service.ServiceHandle, PowerSetting.GUID_CONSOLE_DISPLAY_STATE, DeviceNotifFlags.DEVICE_NOTIFY_SERVICE_HANDLE);
            using var DeviceNotification = SafeHandleDeviceNotification.Create(service.ServiceHandle, DeviceInterfaceClass.GUID_DEVINTERFACE_VOLUME, DeviceNotifFlags.DEVICE_NOTIFY_SERVICE_HANDLE);
            using var MountPointsWatcher = new RegistryWatcher(@"HKEY_LOCAL_MACHINE\SYSTEM\MountedDevices", true);

            WfpEngine.CollectNetEvents = true;
            using var NetEventCollection = new CallbackOnDispose(() => { try { WfpEngine.CollectNetEvents = false; } catch { } });
            WfpEngine.EventMatchAnyKeywords = InboundEventMatchKeyword.FWPM_NET_EVENT_KEYWORD_INBOUND_BCAST | InboundEventMatchKeyword.FWPM_NET_EVENT_KEYWORD_INBOUND_MCAST;

            NetworkInterfaceWatcher.InterfaceChanged += (sender, args) =>
            {
                Q.Add(new PipeRequest(PipeMessageSimple.CreateRequest(MessageType.REENUMERATE_ADDRESSES)));
            };
            RuleReloadEventMerger.Event += (sender, args) =>
            {
                Q.Add(new PipeRequest(PipeMessageSimple.CreateRequest(MessageType.RELOAD_WFP_FILTERS)));
            };
            MountPointsWatcher.RegistryChanged += (sender, args) =>
            {
                RuleReloadEventMerger.Pulse();
            };
            MountPointsWatcher.Enabled = true;
            service.FinishStateChange();
#if !DEBUG
            // Basic software health checks
            EclusaDoctor.EnsureHealth(Utils.LOG_ID_SERVICE);
            EclusaDoctor.StartControllersAfterBoot(Utils.LOG_ID_SERVICE);
#endif

            MinuteTimer.Change(60000, 60000);
            RunService = true;
            while (RunService)
            {
                timer.NewSubTask("Message wait");
                var req = Q.Take();

                timer.NewSubTask($"Message {req.Request.Type}");
                try
                {
                    req.Response = ProcessCmd(req);
                }
                catch (Exception e)
                {
                    Utils.LogException(e, Utils.LOG_ID_SERVICE);
                    req.Response = PipeMessageError.Instance;
                }
            }

            WfpNetEventSubscription?.Dispose();
            WfpNetEventSubscription = null;
        }

        internal enum WildcardCloneDecision
        {
            Allowed,
            CodeRunner,         // the new file runs other programs' code
            ExactPin,           // the user asked to allow every update of the program again
            NoReferenceSigner,  // others may replace the file, and the template has no signer pin to compare with
            OtherSigner,        // others may replace the file, and it is not signed by the template's publisher, CA and names
        }

        // Whether a wildcard template may be cloned for a new file it matched. A clone is made without asking, so it may
        // only stand for the same program: never one that runs other programs' code, never against an exact pin, and where
        // others may replace the file (ExecutablePins.NeedsPin) only for one that matches the template's signer pin
        // (publisher, CA and program names), not merely any valid signature. The signer and names are read only when needed.
        internal static WildcardCloneDecision DecideWildcardClone(FirewallExceptionV3 template, bool targetNeedsPin, bool targetIsCodeRunner,
            Func<(string Subject, string Issuer)?> readSigner, Func<(string OriginalName, string InternalName)> readNames)
        {
            if (targetIsCodeRunner)
                return WildcardCloneDecision.CodeRunner;
            if (template.PinExactFile)
                return WildcardCloneDecision.ExactPin;
            if (!targetNeedsPin)
                return WildcardCloneDecision.Allowed;
            if (template.Pin?.Signer is null)
                return WildcardCloneDecision.NoReferenceSigner;
            var signer = readSigner();
            if (signer is null)
                return WildcardCloneDecision.OtherSigner;
            var (originalName, internalName) = readNames();
            return ExecutablePins.SignerPinAccepts(template.Pin, signer.Value.Subject, signer.Value.Issuer, originalName, internalName)
                ? WildcardCloneDecision.Allowed
                : WildcardCloneDecision.OtherSigner;
        }

        private bool CreateWildcardException(string executablePath, [NotNullWhen(true)] out List<FirewallExceptionV3>? createdExceptions)
        {
            createdExceptions = null;
            bool? sigVerifyCache = null;
            FirewallExceptionV3? bestMatch = null;

            // The pattern and the template's signer are checked on the file .NET finds under the path, the copy's pin and
            // rule on the file its NT name names (ExecutablePins.FileAt): for a path that is not plain ("app-6.6.6.\")
            // those are two files, and a signed decoy would vouch for another program. Updates never install there.
            if (!ExecutablePins.IsPlain(executablePath))
                return false;

            // Get list of all templates that might not match the executable, but at least apply to the same filename
            string exeFileName = Path.GetFileName(executablePath);
            if (!WildcardTemplates.TryGetValue(exeFileName, out var possibleTemplates))
                return false;

            // Find the templates that actually match the executable
            foreach (var template in possibleTemplates)
            {
                Debug.Assert(template.WildcardPattern != null);
                Debug.Assert(template.Subject is ExecutableSubject);

                if (WildcardValidation.Success != WildcardPathMatcher.CheckPatternWithFile(template.WildcardPattern, executablePath, ref sigVerifyCache))
                    continue;

                if (bestMatch == null)
                {
                    // First match
                    bestMatch = template;
                }
                else
                {
                    // We have multiple matches, reduce back to one

                    var patternComparison = WildcardPathMatcher.ComparePatterns(bestMatch.WildcardPattern!, template.WildcardPattern!);
                    if (patternComparison > 0)
                        bestMatch = template;
                    else if ((patternComparison == 0) && (template.CreationDate > bestMatch.CreationDate))
                        bestMatch = template;
                }
            }

            if (bestMatch == null)
                return false;

            bool needsPin = NeedsPinCached(executablePath);
            WildcardCloneDecision decision = DecideWildcardClone(bestMatch, needsPin, ExecutablePins.IsCodeRunner(executablePath),
                () => ExecutablePins.GetValidSignerAndIssuer(executablePath), () => ExecutablePins.GetVersionNames(executablePath));
            if (decision != WildcardCloneDecision.Allowed)
            {
                Utils.Log($"Wildcard pattern '{bestMatch.WildcardPattern}' matched '{executablePath}', but no exception was created for it ({decision}).", Utils.LOG_ID_SERVICE);
                return false;
            }

            // Clone exception with selected wildcard and point it to the new executable, pinned to the file just checked.
            FirewallExceptionV3 concreteException = Utils.DeepClone(bestMatch);
            concreteException.Subject = new ExecutableSubject(executablePath);
            concreteException.CreationDate = DateTime.UtcNow;
            concreteException.RegenerateId();
            concreteException.Pin = needsPin ? ExecutablePins.Compute(executablePath) : null;
            createdExceptions = new List<FirewallExceptionV3> { concreteException };
            ActiveConfig.Service.ActiveProfile.AddExceptions(createdExceptions);

            // Remove the old exception if its app cannot be found anymore.
            // The app likely received an update.
            string originalFilePath = (bestMatch.Subject as ExecutableSubject)!.ExecutablePath;
            if (!File.Exists(originalFilePath))
            {
                ActiveConfig.Service.ActiveProfile.AppExceptions.Remove(bestMatch);
                lock (WildcardGuard)
                {
                    possibleTemplates.Remove(bestMatch);
                    if (possibleTemplates.Count == 0)
                        WildcardTemplates.Remove(exeFileName);
                }
            }

            // Save modified config
            try { SaveServerConfig(); }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }    // in force; made again after a restart
            return true;
        }

        private void TranslateExceptionsToRules(IEnumerable<FirewallExceptionV3> inExceptions, List<RuleDef> outRules)
        {
            // A pinned exception holds only while its file is the one it was granted to (Windows Firewall, which mirrors
            // these rules, gets no other permission either). PinnedFilesChanged compares with what was found here.
            var enforced = new List<FirewallExceptionV3>();
            var counted = new List<FirewallExceptionV3>();
            ExecutablePins.Enforce(ServerProfileConfiguration.WithoutSuspendedBlocks(inExceptions), (pin, path) =>
            {
                PinnedFile file = ExecutablePins.Check(pin, path, PinMatches);
                lock (PinLock)
                {
                    if (file == PinnedFile.Changed)
                        PinChangedPaths.Add(path);
                    else if (file == PinnedFile.Missing)
                        PinMissingPaths.Add(path);
                }
                return file;
            }, enforced, counted);

            // Preprocessing
            lock (UserSubjectGuard)
            lock (WildcardGuard)
            {
                foreach (FirewallExceptionV3 ex in counted)
                {
                    if (ex.Subject is ExecutableSubject exeSubj)
                    {
                        string exePath = exeSubj.ExecutablePath;
                        UserSubjectExes.Add(exePath);

                        // A template is filed under its program's file name: an exception without a path (a service whose
                        // image path could not be read) has none, and is no template. Nothing here may throw, not even for a
                        // path no file can have ('|', '"'): every rule install would, and the filters would stay as they were.
                        string? exeName = (ex.WildcardPattern is null) ? null : TemplateFileName(exePath);
                        if (!Utils.IsNullOrEmpty(exeName)
                            && (WildcardValidation.Success == WildcardPathMatcher.IsPatternSyntaxValid(ex.WildcardPattern!)))
                        {
                            if (!WildcardTemplates.TryGetValue(exeName, out var exeWildcardTemplates))
                                WildcardTemplates.Add(exeName, new() { ex });
                            else
                                exeWildcardTemplates.Add(ex);
                        }
                    } // if ExecutableSubject
                } // foreach exception
            } // lock

            // Convert exceptions to rules,
            // pulled out from loop above to decrease time spent in lock
            foreach (var ex in enforced)
            {
                GetRulesForException(FilterGroup.User, ex, outRules, (ulong)FilterWeights.UserPermit, (ulong)FilterWeights.UserBlock);
            }
        }

        // The file name Path.GetFileName gives for a program's path (the part after the last '\\', '/' or ':'), without
        // its check for characters no path can hold, which throws: null when there is none.
        internal static string? TemplateFileName(string? path)
        {
            if (Utils.IsNullOrEmpty(path))
                return null;
            string name = path.Substring(path.LastIndexOfAny(new[] { '\\', '/', ':' }) + 1);
            return (name.Length == 0) ? null : name;
        }

        // Earlier events belong to filters this service did not install, so it cannot tell why they were blocked.
        private DateTime NetEventsSince = DateTime.MaxValue;

        // Windows hands its events to WfpNetEventCallback in batches of several dozen. On a quiet computer the last ones
        // wait for minutes, and those are what the user looks for: the program that has just been blocked.
        private List<FirewallLogEntry> ReadPendingNetEvents()
        {
            var entries = new List<FirewallLogEntry>();
            try
            {
                foreach (NetEventData data in WfpEngine.GetNetEvents())
                {
                    if ((data.timeStamp >= NetEventsSince) && (ToFirewallLogEntry(data) is FirewallLogEntry entry))
                        entries.Add(entry);
                }
            }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }
            return entries;
        }

        // The entries already received plus those of the second list that are not among them, oldest first, at most max of
        // the newest. The filter group is not compared: it is looked up when the event is read, and changes with the rules.
        internal static FirewallLogEntry[] MergeFirewallLog(FirewallLogEntry[] received, List<FirewallLogEntry> pending, int max)
        {
            static (DateTime, string?, Protocol, RuleDirection, int, int) Key(FirewallLogEntry e)
                => (e.Timestamp, e.AppPath, e.Protocol, e.Direction, e.LocalPort, e.RemotePort);

            var known = new HashSet<(DateTime, string?, Protocol, RuleDirection, int, int)>(received.Select(Key));
            FirewallLogEntry[] merged = received.Concat(pending.Where(e => !known.Contains(Key(e)))).OrderBy(e => e.Timestamp).ToArray();
            return (merged.Length <= max) ? merged : merged.Skip(merged.Length - max).ToArray();
        }

        // Null for the kinds of event the log does not keep.
        private FirewallLogEntry? ToFirewallLogEntry(NetEventData data)
        {
            var filterGrouping = FilterGrouping.Snapshot;

            FirewallLogEvent eventType;
            if (data.EventType == FWPM_NET_EVENT_TYPE.FWPM_NET_EVENT_TYPE_CLASSIFY_DROP)
                eventType = FirewallLogEvent.ClassifyDrop;
            else if (data.EventType == FWPM_NET_EVENT_TYPE.FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW)
                eventType = FirewallLogEvent.ClassifyAllow;
            else
                return null;

            var entry = new FirewallLogEntry
            {
                Timestamp = data.timeStamp,
                Event = eventType,
                PackageId = data.packageId,
                RemoteIp = data.remoteAddr,
                LocalIp = data.localAddr
            };

            string? appPath = Utils.IsNullOrEmpty(data.appId)
                ? null
                : PathMapper.Instance.ConvertPathIgnoreErrors(data.appId, PathFormat.Win32);
            appPath ??= "System";

            entry.AppPath = appPath;
            if (data.remotePort.HasValue)
                entry.RemotePort = data.remotePort.Value;
            if (data.direction.HasValue)
                entry.Direction = data.direction == FwpmDirection.FWP_DIRECTION_OUT ? RuleDirection.Out : RuleDirection.In;
            if (data.ipProtocol.HasValue)
                entry.Protocol = (Protocol)data.ipProtocol;
            if (data.localPort.HasValue)
                entry.LocalPort = data.localPort.Value;

            if (data.filterId.HasValue)
            {
                if (filterGrouping.TryGetValue(data.filterId.Value, out FilterGroup cat))
                    entry.FilterGroup = cat;
                else
                    entry.FilterGroup = FilterGroup.ExternalApp;
            }

            return entry;
        }

        private void WfpNetEventCallback(NetEventData data)
        {
            if (ToFirewallLogEntry(data) is not FirewallLogEntry entry)
                return;

            lock (FirewallLogEntries)
            {
                FirewallLogEntries.Enqueue(entry);
            }

            if (entry.Event == FirewallLogEvent.ClassifyDrop)
            {
                string appPath = entry.AppPath!;
                bool doDropScan = false;
                lock (UserSubjectGuard)
                lock (WildcardGuard)
                {
                    bool scanCandidate = Utils.IsPathFullyQualifiedLocal(appPath)
                        && !UserSubjectExes.Contains(appPath)
                        && WildcardTemplates.ContainsKey(Path.GetFileName(appPath));
                    if (scanCandidate)
                    {
                        doDropScan = !WildcardScanCache.ContainsKey(appPath);
                        WildcardScanCache[appPath] = Stopwatch.GetTimestamp();
                    }
                }
                if (doDropScan)
                {
                    Q.TryAdd(new PipeRequest(PipeMessageQueueWildcardScan.CreateRequest(appPath)), 0);
                }
            }
        }

        // Per-path result of CodeRunnerPrograms.Is for AutoLearn events, which arrive for every blocked attempt; reading
        // each file's version resource every time would cost too much. Cleared when AutoLearn starts and when it grows
        // large. The AutoLearn Allow re-checks the file itself without this cache.
        private readonly object CodeRunnerCacheLock = new();
        private readonly Dictionary<string, bool> CodeRunnerCache = new(StringComparer.OrdinalIgnoreCase);

        private bool IsCodeRunnerCached(string path)
        {
            lock (CodeRunnerCacheLock)
            {
                if (CodeRunnerCache.TryGetValue(path, out bool cached))
                    return cached;
            }

            bool result = ExecutablePins.IsCodeRunner(path);
            lock (CodeRunnerCacheLock)
            {
                if (CodeRunnerCache.Count >= 1024)
                    CodeRunnerCache.Clear();
                CodeRunnerCache[path] = result;
            }
            return result;
        }

        private void ClearCodeRunnerCache()
        {
            lock (CodeRunnerCacheLock)
                CodeRunnerCache.Clear();
        }

        private void AutoLearnLogEntry(FirewallLogWatcher.LogEntry entry)
        {
            if (!AutoLearnQueue.IsActive)
                return;

            if (!AutoLearnSessionQueue.TryCreateCandidate(entry, ProcessManager.ExecutablePath, out AutoLearnCandidate? candidate)
                || (candidate is null))
            {
                return;
            }

            // Programs that run other programs' code (script hosts, shells, DLL hosts, downloaders) are never offered:
            // allowing one would give the network to every script that uses it. They stay blocked; an exception for one
            // can only be added in Manage, after a warning.
            if (IsCodeRunnerCached(candidate.AppPath))
                return;

            bool hasException;
            lock (UserSubjectGuard)
            {
                hasException = UserSubjectExes.Contains(candidate.AppPath);
            }

            if (hasException)
            {
                // The application has an exception, and its exception did not allow this attempt. Ask only about
                // accepting connections from other computers, and only if the user turned that on; the controller then
                // checks that the exception is one this prompt can extend. Everything else stays blocked silently.
                if (!ActiveConfig.Service.AutoLearnAskInbound || !AutoLearnSessionQueue.IsInbound(candidate))
                    return;
                candidate.IsInboundRequest = true;
            }

            _ = AutoLearnQueue.TryEnqueue(candidate, TryGetProcessSessionId(candidate.ProcessId));
        }

        // Session of the process that generated a Learning-mode prompt, so that the prompt is delivered to the
        // controller of the user who ran the program. Null if the process already exited or cannot be queried;
        // such prompts are delivered to any session's controller.
        private static uint? TryGetProcessSessionId(uint pid)
        {
            if ((pid == 0) || (pid == 4))
                return null;

            try
            {
                if (Utils.SafeNativeMethods.ProcessIdToSessionId(pid, out uint sessionId))
                    return sessionId;
            }
            catch
            {
            }
            return null;
        }

        // Entry point for thread that listens to commands from the controller application.
        private PipeMessage PipeServerDataReceived(PipeMessage reqMsg, bool callerIsAdmin, uint? callerSessionId, uint? callerProcessId)
        {
            if (((int)reqMsg.Type > 4095)
                || (reqMsg.Type == MessageType.REINIT)
                || (reqMsg.Type == MessageType.MINUTE_TIMER)
                || (reqMsg.Type == MessageType.REENUMERATE_ADDRESSES)
                || (reqMsg.Type == MessageType.DATABASE_UPDATED))
            {
                // Internal-only messages cannot be accepted from external IPC clients
                return PipeMessageError.Instance;
            }
            if (!callerIsAdmin && RequiresAdministrator(reqMsg.Type))
            {
                // Stopping the service, the manual update window and a password reset need an administrator; see
                // RequiresAdministrator. Changing a password that is set
                // needs the current one, checked with the change.
                return PipeMessageError.Instance;
            }
            if (NeedsElevation(reqMsg.Type, VisibleState.Mode, (reqMsg as PipeMessageModeSwitch)?.Mode, ActiveConfig.Service.RequireAdminForChanges, callerIsAdmin))
            {
                // Settings > General, on by default: changes are accepted only from an elevated administrator. Checked
                // before the passphrase lock, since unlocking would not help this caller. What can only restrict access
                // (Lock, Block all, leaving AutoLearn) stays open to everyone; see NeedsElevation.
                return PipeMessageError.Instance;
            }
            // Quick refusal of a change that needs the password and carries none, or that no password can authorize because
            // none is set. The password itself is checked on the service thread (Authorize), against the state at the
            // moment the change is applied.
            if (IsRefusedWithoutPassword(reqMsg, VisibleState.Mode, callerIsAdmin)
                || (NeedsPassword(reqMsg, VisibleState.Mode, callerIsAdmin) && (PasswordLock.AuthorizationOf(reqMsg) is null)))
            {
                return PipeMessageLocked.Instance;
            }
            else
            {
                // Process and wait for response
                var req = new PipeRequest(reqMsg, callerIsAdmin) { CallerSessionId = callerSessionId, CallerProcessId = callerProcessId, FromPipe = true };
                Q.Add(req);

                // Send response back to pipe
                return req.Response;
            }
        }

        public void RequestStop()
        {
            var req = new PipeRequest(PipeMessageSimple.CreateRequest(MessageType.STOP_SERVICE), true);
            Q.Add(req);
            req.WaitResponse();
        }

        public void DisplayPowerEvent(bool turnOn)
        {
            Q.TryAdd(new PipeRequest(PipeMessageDisplayPowerEvent.CreateRequest(turnOn)), 250);
        }

        public void MountedVolumesChangedEvent()
        {
            RuleReloadEventMerger.Pulse();
        }

        public void Dispose()
        {
            using var timer = new HierarchicalStopwatch("EclusaService.Dispose()");
            ServerPipe?.Dispose();

            if (MinuteTimer != null)
            {
                using WaitHandle wh = new AutoResetEvent(false);
                MinuteTimer.Dispose(wh);
                wh.WaitOne();
            }

            // Stop a background update download; it adds to Q, which goes away below.
            UpdateDownloadCancel.Cancel();
            try { UpdateDownload.Wait(2000); } catch { }

            AutoLearnQueue.SetActive(false);

            foreach (var watcher in PinWatchers.Values)
                watcher.Dispose();
            PinWatchers.Clear();

            RuleReloadEventMerger.Dispose();
            LocalSubnetFilterConditions.Dispose();
            GatewayFilterConditions.Dispose();
            DnsFilterConditions.Dispose();
            LogWatcher.Dispose();
            HostsFileManager.Dispose();
            FileLocker.UnlockAll();

            Q.Dispose();
            WfpEngine.Dispose();

#if !DEBUG
            // Basic software health checks
            EclusaDoctor.EnsureHealth(Utils.LOG_ID_SERVICE);
#else
            // Developer builds clean up when they stop: the filters, and Windows Firewall's rules and defaults with them, so
            // that a development machine is not left with one barrier without the other.
            try
            {
                using var wfp = new Engine("Eclusa Cleanup Session", "", FWPM_SESSION_FLAGS.None, 5000);
                using var trx = wfp.BeginTransaction();
                DeleteWfpObjects(wfp, true);
                trx.Commit();
            }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }
            try { WindowsFirewall.RemoveAfterUninstall(); }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }
#endif
            PathMapper.Instance.Dispose();
        }
    }


    internal sealed class EclusaService : ServiceBase
    {
        internal readonly static string[] ServiceDependencies = new string[]
        {
            "Schedule",
            "Winmgmt",
            "BFE"
        };

        internal const string SERVICE_NAME = "Eclusa";
        internal const string SERVICE_DISPLAY_NAME = "Eclusa Firewall Service";

        private EclusaServer? Server;
        private Thread? FirewallWorkerThread;
#if !DEBUG
        private bool IsComputerShuttingDown;
#endif
        internal EclusaService()
            : base()
        {
            this.AcceptedControls = ServiceAcceptedControl.SERVICE_ACCEPT_SHUTDOWN;
            this.AcceptedControls |= ServiceAcceptedControl.SERVICE_ACCEPT_POWEREVENT;
            // To revoke a session's AutoLearn key when it locks, logs off or disconnects.
            this.AcceptedControls |= ServiceAcceptedControl.SERVICE_ACCEPT_SESSIONCHANGE;
#if DEBUG
            this.AcceptedControls |= ServiceAcceptedControl.SERVICE_ACCEPT_STOP;
#endif
        }

        public override string ServiceName
        {
            get { return SERVICE_NAME; }
        }

        private void FirewallWorkerMethod()
        {
            try
            {
                using (Server = new EclusaServer())
                {
                    Server.Run(this);
                }
            }
            finally
            {
#if !DEBUG
                Thread.MemoryBarrier();
                if (!IsComputerShuttingDown)    // cannot set service state if a shutdown is already in progress
                {
                    SetServiceStateReached(ServiceState.Stopped);
                }
                Process.GetCurrentProcess().Kill();
#endif
            }
        }

        // Entry point for Windows service.
        protected override void OnStart(string[] args)
        {
            // Initialization on a new thread prevents stalling the SCM
            FirewallWorkerThread = new Thread(new ThreadStart(FirewallWorkerMethod)) { Name = "ServiceMain" };
            FirewallWorkerThread.Start();
        }

        private void StopServer()
        {
            Thread.MemoryBarrier();
            Server?.RequestStop();
            FirewallWorkerThread?.Join(10000);
            FinishStateChange();
        }

        // Executed when service is stopped manually.
        protected override void OnStop()
        {
            StopServer();
        }

        // Executed on computer shutdown.
        protected override void OnShutdown()
        {
#if !DEBUG
            IsComputerShuttingDown = true;
#endif
            StartStateChange(ServiceState.StopPending);
        }

        protected override void OnDeviceEvent(DeviceEventData data)
        {
            if ((data.Event == DeviceEventType.DeviceArrival) || (data.Event == DeviceEventType.DeviceRemoveComplete))
            {
                bool pathMapperRebuildNeeded = false;

                if (data.DeviceType == DeviceBroadcastHdrDevType.DBT_DEVTYP_DEVICEINTERFACE)
                {
                    if (data.Class == DeviceInterfaceClass.GUID_DEVINTERFACE_VOLUME)
                    {
                        pathMapperRebuildNeeded = true;
                    }
                }
                else if (data.DeviceType == DeviceBroadcastHdrDevType.DBT_DEVTYP_VOLUME)
                {
                    pathMapperRebuildNeeded = true;
                }

                if (pathMapperRebuildNeeded)
                {
                    Server?.MountedVolumesChangedEvent();
                }
            }
        }

        protected override void OnSessionChange(SessionChangeData data)
        {
#if !DEBUG
            if (data.Reason == SessionChangeReason.SessionLogon)
                EclusaDoctor.StartControllerAfterLogon(data.SessionId, Utils.LOG_ID_SERVICE);
#endif

            string? why = data.Reason switch
            {
                SessionChangeReason.SessionLock => "the session locked",
                SessionChangeReason.SessionLogoff => "the user logged off",
                SessionChangeReason.ConsoleDisconnect => "the session was disconnected",
                SessionChangeReason.RemoteDisconnect => "the session was disconnected",
                _ => null,
            };
            if (why is not null)
                Server?.RevokeAutoLearnKeysOfSession(data.SessionId, why);
        }

        protected override void OnPowerEvent(PowerEventData data)
        {
            if (data.Event == PowerEventType.PowerSettingChange)
            {
                if (data.Setting == PowerSetting.GUID_CONSOLE_DISPLAY_STATE)
                {
                    if (data.PayloadInt == 0)
                        Server?.DisplayPowerEvent(false);
                    else if (data.PayloadInt == 1)
                        Server?.DisplayPowerEvent(true);
                    else
                    {
                        // Dimming event... ignore
                    }
                }
            }
        }
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Diagnostics.Eventing.Reader;
using NetFwTypeLib;
using Eclusa.Utilities;

namespace Eclusa
{
    /// <summary>
    /// One inbound permission Eclusa grants, as a Windows Firewall rule: which program (or service, or app package)
    /// may accept connections, on which protocol and local ports, from which remote addresses, for which ICMP type and
    /// for which process token. A rule may be broader than Eclusa's own filter where Windows Firewall cannot say the
    /// same thing (the DNS and gateway keywords, ICMP codes, a value Windows Firewall refuses), never narrower, so that
    /// Windows Firewall never blocks what Eclusa allows.
    /// <paramref name="InterfaceAlias"/>: the permission covers only that network interface (WSL 2's adapter).
    /// <paramref name="IcmpTypes"/>: one ICMP type, as "type:*" (ICMPv4 and ICMPv6 rules only); null for every type.
    /// <paramref name="LocalUserSid"/>: only processes whose token holds this SID enabled; null for every process.
    /// </summary>
    internal sealed record InboundAllow(string? Application, string? ServiceName, string? PackageSid, int Protocol, string? LocalPorts, string? RemoteAddresses, string? InterfaceAlias = null, string? IcmpTypes = null, string? LocalUserSid = null);

    /// <summary>
    /// One outbound permission Eclusa grants, as a Windows Firewall rule, built like <see cref="InboundAllow"/> with
    /// remote ports in place of local ports.
    /// </summary>
    internal sealed record OutboundAllow(string? Application, string? ServiceName, string? PackageSid, int Protocol, string? RemotePorts, string? RemoteAddresses, string? InterfaceAlias = null, string? IcmpTypes = null, string? LocalUserSid = null);

    class WindowsFirewall : Disposable
    {
        // Windows Firewall's protocol number for "any protocol".
        internal const int NET_FW_IP_PROTOCOL_ANY = 256;

        // Windows Firewall's form of Eclusa's local network (RuleDef.LOCALSUBNET_ID, see ReenumerateAdresses): the
        // subnets of the active interfaces, which Windows Firewall's LocalSubnet keyword follows as networks change, and
        // the fixed ranges Eclusa adds to them: limited broadcast, IPv4 and IPv6 link-local, link-local and
        // administratively scoped multicast. Without these, LocalSubnet alone would block the broadcasts and multicasts
        // that name resolution, file sharing and discovery send.
        internal const string LOCAL_NETWORK_ADDRESSES = "LocalSubnet,255.255.255.255,169.254.0.0/16,224.0.0.0/24,239.0.0.0/8,fe80::/10,ff02::/16";
        private readonly EventLogWatcher? WFEventWatcher;

        // Checks Eclusa's rules in Windows Firewall shortly after a change by someone else, and every few minutes in
        // case a change was not logged in a way the event watcher recognizes. A check that finds nothing wrong changes
        // nothing.
        private static readonly TimeSpan ResyncDelay = TimeSpan.FromSeconds(2);
        private static readonly TimeSpan ResyncPeriod = TimeSpan.FromMinutes(5);
        private static System.Threading.Timer? ResyncTimer;

        // Every change to Windows Firewall's rules and settings goes through this lock: the service thread and the event
        // watcher both make them, and two concurrent rebuilds could each delete the other's new rule.
        private static readonly object Sync = new();

        // Whether the service keeps the rules in line (from construction until Dispose). The rules and the blocking defaults
        // stay in place after Dispose: see Dispose.
        private static bool Active;

        // The permissions Eclusa grants, mirrored as Windows Firewall rules (see SetAllows), so that Windows Firewall
        // keeps blocking everything else, inbound and outbound, as a second barrier. Null until the service first installs
        // its rules: until then the rules of the previous run are left in place and the defaults are not changed.
        private static HashSet<InboundAllow>? DesiredInbound;
        private static HashSet<OutboundAllow>? DesiredOutbound;

        // Whether the inbound rules let Windows Firewall accept edge traversal: unsolicited inbound traffic that reaches a
        // program through a NAT device, such as Teredo. Off unless the user turns on the optional special exception
        // "Incoming connections through NAT (edge traversal)". Eclusa's own filters still decide the rest.
        private static bool AllowEdgeTraversal;

        // What is wrong with the second barrier at the last check (PROBLEM_*), for the controller to show. Logged only when
        // it changes.
        private static List<string> CurrentProblems = new();

        internal const string PROBLEM_UNAVAILABLE = "Unavailable";            // Windows Firewall's settings cannot be read
        internal const string PROBLEM_SERVICE_STOPPED = "ServiceStopped";     // the Windows Defender Firewall service
        internal const string PROBLEM_PROFILE_OFF = "ProfileOff";             // ProfileOff:Domain|Private|Public
        internal const string PROBLEM_NOT_BLOCKING = "NotBlocking";           // NotBlocking:Domain|Private|Public
        internal const string PROBLEM_POLICY_OVERRIDE = "PolicyOverride";     // Group Policy decides Windows Firewall's settings
        internal const string PROBLEM_RULES_REJECTED = "RulesRejected";       // RulesRejected:<count>

        // This is a list of apps that are allowed to change firewall rules
        private static readonly string[] WhitelistedApps = new string[]
        {
#if DEBUG
            Path.Combine(Path.GetDirectoryName(AppPaths.ExecutablePath), "Eclusa.vshost.exe"),
#endif
            AppPaths.ExecutablePath,
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "dllhost.exe")
        };

        public WindowsFirewall()
        {
            lock (Sync)
            {
                Active = true;
                DisableMpsSvc();
            }
            ResyncTimer = new System.Threading.Timer(_ => Resync(), null, ResyncPeriod, ResyncPeriod);

            try
            {
                WFEventWatcher = new EventLogWatcher("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall");
                WFEventWatcher.EventRecordWritten += new EventHandler<EventRecordWrittenEventArgs>(WFEventWatcher_EventRecordWritten);
                WFEventWatcher.Enabled = true;
            }
            catch (Exception e)
            {
                Utils.Log("Cannot monitor Windows Firewall. Is the 'eventlog' service running? For details see next log entry.", Utils.LOG_ID_SERVICE);
                Utils.LogException(e, Utils.LOG_ID_SERVICE);
            }
        }

        // Event IDs of Windows Firewall's log that mean its settings changed or it was reset, on versions that use them.
        // Newer versions of Windows log rule changes under other IDs, so an event that names one of Eclusa's rules
        // also counts, whatever its ID, and the periodic check catches anything the events miss.
        private static readonly int[] SettingsEventIds = { 2003, 2005, 2006, 2032 };

        private static void WFEventWatcher_EventRecordWritten(object? sender, EventRecordWrittenEventArgs e)
        {
            bool relevant = false;
            try
            {
                if (e.EventRecord is null)
                    return;

                bool mentionsUs = false;
                foreach (EventProperty prop in e.EventRecord.Properties)
                {
                    if (prop.Value is not string value)
                        continue;

                    // If the rules were changed by us, do nothing
                    for (int i = 0; i < WhitelistedApps.Length; ++i)
                    {
                        if (string.Equals(WhitelistedApps[i], value, StringComparison.OrdinalIgnoreCase))
                            return;
                    }
                    if (value.IndexOf("Eclusa", StringComparison.OrdinalIgnoreCase) >= 0)
                        mentionsUs = true;
                }
                relevant = mentionsUs || (Array.IndexOf(SettingsEventIds, e.EventRecord.Id) >= 0);
            }
            catch
            {
                relevant = true;
            }
            finally
            {
                e.EventRecord?.Dispose();
            }

            // A burst of changes (for example Windows turning on a group of rules) is checked once, shortly after.
            if (relevant)
            {
                try { ResyncTimer?.Change(ResyncDelay, ResyncPeriod); }
                catch (ObjectDisposedException) { }
            }
        }

        private static void Resync()
        {
            lock (Sync)
            {
                if (Active)
                    DisableMpsSvc();
            }
        }

        /// <summary>
        /// The inbound permissions in Eclusa's rules: allow rules with an inbound direction. TCP+UDP rules become
        /// one permission per protocol; local ports are kept for TCP and UDP only.
        /// </summary>
        internal static HashSet<InboundAllow> CollectInboundAllows(IEnumerable<RuleDef> rules)
        {
            var result = new HashSet<InboundAllow>();
            foreach (var p in CollectPermissions(rules, RuleDirection.In))
                result.Add(new InboundAllow(p.App, p.Service, p.Package, p.Protocol, p.Ports, p.Remote, null, p.Icmp, p.User));
            return result;
        }

        /// <summary>
        /// The outbound permissions in Eclusa's rules: allow rules with an outbound direction, built the same way as
        /// <see cref="CollectInboundAllows"/> with remote ports in place of local ports.
        /// </summary>
        internal static HashSet<OutboundAllow> CollectOutboundAllows(IEnumerable<RuleDef> rules)
        {
            var result = new HashSet<OutboundAllow>();
            foreach (var p in CollectPermissions(rules, RuleDirection.Out))
                result.Add(new OutboundAllow(p.App, p.Service, p.Package, p.Protocol, p.Ports, p.Remote, null, p.Icmp, p.User));
            return result;
        }

        private static IEnumerable<(string? App, string? Service, string? Package, int Protocol, string? Ports, string? Remote, string? Icmp, string? User)> CollectPermissions(IEnumerable<RuleDef> rules, RuleDirection direction)
        {
            foreach (RuleDef r in rules)
            {
                if ((r.Action != RuleAction.Allow) || ((r.Direction & direction) == 0))
                    continue;
                // A permit Eclusa does not install is not copied either: the two barriers allow the same (RuleBuild.Read).
                RuleConditions read = RuleBuild.Read(r);
                if (!read.Install)
                    continue;

                string? app = Utils.IsNullOrEmpty(r.Application) ? null : r.Application;
                string? service = Utils.IsNullOrEmpty(r.ServiceName) ? null : r.ServiceName;
                string? package = Utils.IsNullOrEmpty(r.AppContainerSid) ? null : r.AppContainerSid;
                string? remote = MirrorRemoteAddresses(r.RemoteAddresses);
                string? user = MirrorLocalUser(r.LocalUserSid);

                // The ports as Eclusa reads them, not as written: Windows Firewall reads "443-80", "80,,443" or a tab
                // beside a dash as no port limit at all.
                string? ports = MirrorPorts((direction == RuleDirection.In) ? read.LocalPorts : read.RemotePorts);

                switch (r.Protocol)
                {
                    case Protocol.TcpUdp:
                        yield return (app, service, package, (int)Protocol.TCP, ports, remote, null, user);
                        yield return (app, service, package, (int)Protocol.UDP, ports, remote, null, user);
                        break;
                    case Protocol.TCP:
                    case Protocol.UDP:
                        yield return (app, service, package, (int)r.Protocol, ports, remote, null, user);
                        break;
                    case Protocol.Any:
                        yield return (app, service, package, NET_FW_IP_PROTOCOL_ANY, null, remote, null, user);
                        break;
                    case Protocol.ICMPv4:
                    case Protocol.ICMPv6:
                        // One rule per ICMP type: Windows Firewall's documentation leaves the list separator unclear, and a
                        // single "type:*" entry is the form its rule grammar defines.
                        List<string>? types = MirrorIcmpTypes(r.IcmpTypesAndCodes);
                        if (types is null)
                        {
                            yield return (app, service, package, (int)r.Protocol, null, remote, null, user);
                        }
                        else
                        {
                            foreach (string type in types)
                                yield return (app, service, package, (int)r.Protocol, null, remote, type, user);
                        }
                        break;
                    default:
                        yield return (app, service, package, (int)r.Protocol, null, remote, null, user);
                        break;
                }
            }
        }

        /// <summary>
        /// A rule's remote addresses in Windows Firewall's form. The local network is <see cref="LOCAL_NETWORK_ADDRESSES"/>,
        /// addresses and subnets are kept as they are. Null (every address) when the list is empty, names the DNS servers or
        /// the default gateway (Windows Firewall's keywords for those may not cover the same addresses Eclusa finds, and
        /// the rule must never be narrower), or holds anything Eclusa would read differently.
        /// </summary>
        internal static string? MirrorRemoteAddresses(string? remoteAddresses)
        {
            if (Utils.IsNullOrEmpty(remoteAddresses) || (remoteAddresses.Trim() == "*"))
                return null;

            var items = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            void AddItem(string item)
            {
                if (seen.Add(item))
                    items.Add(item);
            }
            foreach (string raw in remoteAddresses.Split(','))
            {
                string token = raw.Trim();
                if (token.Length == 0)
                    continue;
                if (string.Equals(token, RuleDef.LOCALSUBNET_ID, StringComparison.OrdinalIgnoreCase))
                {
                    foreach (string item in LOCAL_NETWORK_ADDRESSES.Split(','))
                        AddItem(item);
                    continue;
                }

                IpAddrMask mask;
                try { mask = IpAddrMask.Parse(token); }
                catch (Exception e) when ((e is FormatException) || (e is ArgumentException) || (e is OverflowException))
                {
                    return null;    // DNS, DefaultGateway, or something unexpected: every address
                }
                if (mask.PrefixLen == 0)
                    return null;
                AddItem(FormatSubnet(mask));
            }
            return (items.Count == 0) ? null : string.Join(",", items.ToArray());
        }

        // An address with its host bits cleared, so that Windows Firewall has nothing to rewrite: "10.0.0.0/8", "fe80::/10",
        // or the address alone for a single host.
        private static string FormatSubnet(IpAddrMask mask)
        {
            byte[] bytes = mask.Address.GetAddressBytes();
            int bits = bytes.Length * 8;
            if (mask.PrefixLen >= bits)
                return new System.Net.IPAddress(bytes).ToString();
            for (int i = 0; i < bytes.Length; ++i)
            {
                int keep = Math.Max(0, Math.Min(8, mask.PrefixLen - (i * 8)));
                bytes[i] &= (byte)(0xFF << (8 - keep));
            }
            return new System.Net.IPAddress(bytes).ToString() + "/" + mask.PrefixLen.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        /// <summary>
        /// The ICMP types of a rule, each as "type:*", for one Windows Firewall rule per type. Eclusa's own filter checks
        /// the code only for ICMP errors, so every code is allowed here, which is never narrower. Null (every type) for no
        /// list or a list with an entry Eclusa would not read as a type.
        /// </summary>
        internal static List<string>? MirrorIcmpTypes(string? icmpTypesAndCodes)
        {
            if (Utils.IsNullOrEmpty(icmpTypesAndCodes) || (icmpTypesAndCodes.Trim() == "*"))
                return null;
            var types = new List<string>();
            foreach (string raw in icmpTypesAndCodes.Split(','))
            {
                string entry = raw.Trim();
                if (entry.Length == 0)
                    continue;
                int colon = entry.IndexOf(':');
                string typePart = (colon < 0) ? entry : entry.Substring(0, colon);
                if (!byte.TryParse(typePart, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out byte type))
                    return null;
                string item = type.ToString(System.Globalization.CultureInfo.InvariantCulture) + ":*";
                if (!types.Contains(item))
                    types.Add(item);
            }
            return (types.Count == 0) ? null : types;
        }

        // A process-token limit (a group or user SID), or null for every process when there is none or it does not parse.
        internal static string? MirrorLocalUser(string? sid)
        {
            if (Utils.IsNullOrEmpty(sid))
                return null;
            try { return new System.Security.Principal.SecurityIdentifier(sid).Value; }
            catch (ArgumentException) { return null; }
        }

        // Windows Firewall takes the processes a rule applies to as a security descriptor: allow the SID.
        internal static string LocalUserSddl(string sid) => "D:(A;;CC;;;" + sid + ")";

        /// <summary>The SIDs a security descriptor allows, sorted; null for none or an empty value, "\0" if it does not parse.</summary>
        internal static string? AllowedSidsOf(string? sddl)
        {
            if (string.IsNullOrEmpty(sddl))
                return null;
            try
            {
                var sd = new System.Security.AccessControl.RawSecurityDescriptor(sddl);
                var sids = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
                if (sd.DiscretionaryAcl is not null)
                {
                    foreach (System.Security.AccessControl.GenericAce ace in sd.DiscretionaryAcl)
                    {
                        if (ace is System.Security.AccessControl.CommonAce common && (common.AceQualifier == System.Security.AccessControl.AceQualifier.AccessAllowed))
                            sids.Add(common.SecurityIdentifier.Value);
                        else
                            return "\u0000";   // something Eclusa never sets: it does not match
                    }
                }
                return (sids.Count == 0) ? null : string.Join(",", sids);
            }
            catch (Exception)
            {
                return "\u0000";   // not a security descriptor Eclusa could have set
            }
        }

        /// <summary>An ICMP type list in one form, to compare what Eclusa set with what Windows Firewall returns.</summary>
        internal static string? NormalizeIcmpList(string? list)
        {
            if (string.IsNullOrEmpty(list) || (list!.Trim() == "*"))
                return null;
            var items = new SortedSet<string>(StringComparer.Ordinal);
            foreach (string raw in list.Split(';'))
            {
                string entry = raw.Replace(" ", string.Empty).Replace(',', ':').ToLowerInvariant();
                if (entry.Length != 0)
                    items.Add(entry);
            }
            return (items.Count == 0) ? null : string.Join(";", items);
        }

        /// <summary>
        /// Replaces the mirrored permissions with the full sets from Eclusa's current rules. Windows Firewall's rules
        /// are rebuilt only if a set changed.
        /// </summary>
        internal static void SetAllows(HashSet<InboundAllow> inbound, HashSet<OutboundAllow> outbound)
        {
            lock (Sync)
            {
                if ((DesiredInbound is not null) && DesiredInbound.SetEquals(inbound)
                    && (DesiredOutbound is not null) && DesiredOutbound.SetEquals(outbound))
                    return;
                DesiredInbound = new HashSet<InboundAllow>(inbound);
                DesiredOutbound = new HashSet<OutboundAllow>(outbound);
                if (Active)
                    DisableMpsSvc();
            }
        }

        /// <summary>
        /// Adds permissions granted on the fly (wildcard matches) until the next full rule installation replaces the sets.
        /// </summary>
        internal static void AddAllows(HashSet<InboundAllow> inbound, HashSet<OutboundAllow> outbound)
        {
            lock (Sync)
            {
                if ((DesiredInbound is null) || (DesiredOutbound is null)
                    || (DesiredInbound.IsSupersetOf(inbound) && DesiredOutbound.IsSupersetOf(outbound)))
                    return;
                DesiredInbound.UnionWith(inbound);
                DesiredOutbound.UnionWith(outbound);
                if (Active)
                    DisableMpsSvc();
            }
        }

        /// <summary>
        /// Turns edge traversal on or off in the inbound rules (see <see cref="AllowEdgeTraversal"/>), and rebuilds the
        /// rules if they are in place. Called whenever the settings are applied.
        /// </summary>
        internal static void SetInboundEdgeTraversal(bool allow)
        {
            lock (Sync)
            {
                if (AllowEdgeTraversal == allow)
                    return;
                AllowEdgeTraversal = allow;
                if (Active)
                    DisableMpsSvc();
            }
        }

        /// <summary>What is wrong with Windows Firewall as the second barrier at the last check (codes: PROBLEM_*).</summary>
        internal static List<string> GetProblems()
        {
            lock (Sync)
                return new List<string>(CurrentProblems);
        }

        protected override void Dispose(bool disposing)
        {
            if (IsDisposed)
                return;

            if (disposing)
            {
                WFEventWatcher?.Dispose();
                ResyncTimer?.Dispose();
                ResyncTimer = null;
            }

            // Stopping the service (or an upgrade, or a crash that still unwinds) leaves Windows Firewall as it is: blocking by
            // default in both directions, with only the permissions Eclusa granted. It keeps protecting as the second
            // barrier until the service starts again and keeps its rules in line. Putting back the previous defaults here
            // would open outbound traffic every time the service stops. Only uninstalling puts them back
            // (RemoveAfterUninstall).
            lock (Sync)
                Active = false;
            base.Dispose(disposing);
        }

        /// <summary>
        /// Uninstall: removes Eclusa's rules and puts back the default actions and notifications that were in place
        /// before Eclusa, which stopping the service leaves as they are (see Dispose). What is already undone stays
        /// undone.
        /// </summary>
        internal static void RemoveAfterUninstall()
        {
            lock (Sync)
            {
                if (!Active)
                    RestoreMpsSvc();
            }
        }

        private static INetFwPolicy2 GetFwPolicy2()
        {
            Type tNetFwPolicy2 = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            return (INetFwPolicy2)Activator.CreateInstance(tNetFwPolicy2);
        }

        private static readonly NET_FW_PROFILE_TYPE2_[] AllProfiles =
        {
            NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_DOMAIN,
            NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PRIVATE,
            NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PUBLIC
        };

        internal static string ProfileName(NET_FW_PROFILE_TYPE2_ profile)
        {
            return profile switch
            {
                NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_DOMAIN => "Domain",
                NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PRIVATE => "Private",
                _ => "Public",
            };
        }

        // The rule Eclusa wants in Windows Firewall, in either direction. Ports are local ports inbound and remote
        // ports outbound.
        private sealed record RuleSpec(NET_FW_RULE_DIRECTION_ Direction, string? Application, string? ServiceName, string? PackageSid, int Protocol, string? Ports, string? RemoteAddresses, string? InterfaceAlias, string? IcmpTypes, string? LocalUserSid);

        private static RuleSpec SpecOf(InboundAllow a) => new(NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN, a.Application, a.ServiceName, a.PackageSid, a.Protocol, a.LocalPorts, a.RemoteAddresses, a.InterfaceAlias, a.IcmpTypes, a.LocalUserSid);
        private static RuleSpec SpecOf(OutboundAllow a) => new(NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_OUT, a.Application, a.ServiceName, a.PackageSid, a.Protocol, a.RemotePorts, a.RemoteAddresses, a.InterfaceAlias, a.IcmpTypes, a.LocalUserSid);

        // Limits Windows Firewall refused on a rule (by name), which the rule then goes without: it is broader than
        // Eclusa's filter there, never narrower, and DifferenceFrom expects it that way.
        [Flags]
        private enum Relaxation
        {
            None = 0,
            RemoteAddresses = 1,
            IcmpTypes = 2,
            LocalUser = 4,
        }
        private static readonly Dictionary<string, Relaxation> Relaxed = new(StringComparer.Ordinal);

        private static RuleSpec Effective(string name, RuleSpec spec)
        {
            if (!Relaxed.TryGetValue(name, out Relaxation relaxed))
                return spec;
            return spec with
            {
                RemoteAddresses = relaxed.HasFlag(Relaxation.RemoteAddresses) ? null : spec.RemoteAddresses,
                IcmpTypes = relaxed.HasFlag(Relaxation.IcmpTypes) ? null : spec.IcmpTypes,
                LocalUserSid = relaxed.HasFlag(Relaxation.LocalUser) ? null : spec.LocalUserSid,
            };
        }

        private static INetFwRule CreateRule(string name, RuleSpec spec)
        {
            INetFwRule rule = CreateFwRule(name, NET_FW_ACTION_.NET_FW_ACTION_ALLOW, spec.Direction);
            rule.Protocol = spec.Protocol;
            Relaxation relaxed = Relaxation.None;
            if ((spec.IcmpTypes is not null) && ((spec.Protocol == (int)Protocol.ICMPv4) || (spec.Protocol == (int)Protocol.ICMPv6)))
            {
                try { rule.IcmpTypesAndCodes = spec.IcmpTypes; }
                catch (Exception e) when (e is ArgumentException || e is System.Runtime.InteropServices.COMException)
                {
                    relaxed |= Relaxation.IcmpTypes;
                }
            }
            if (spec.Ports is not null)
            {
                if (spec.Direction == NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN)
                    rule.LocalPorts = spec.Ports;
                else
                    rule.RemotePorts = spec.Ports;
            }
            if (spec.Application is not null)
                rule.ApplicationName = spec.Application;
            if (spec.ServiceName is not null)
                rule.serviceName = spec.ServiceName;
            if (spec.PackageSid is not null)
            {
                // Without the package condition the rule would apply to every program.
                if (rule is not INetFwRule3 rule3)
                    throw new NotSupportedException("Windows Firewall cannot limit a rule to an app package.");
                rule3.LocalAppPackageId = spec.PackageSid;
            }
            if (spec.RemoteAddresses is not null)
            {
                try { rule.RemoteAddresses = spec.RemoteAddresses; }
                catch (Exception e) when (e is ArgumentException || e is System.Runtime.InteropServices.COMException)
                {
                    relaxed |= Relaxation.RemoteAddresses;
                }
            }
            if (spec.LocalUserSid is not null)
            {
                try
                {
                    if (rule is not INetFwRule3 userRule)
                        throw new ArgumentException("Windows Firewall cannot limit a rule to a process token.");
                    userRule.LocalUserAuthorizedList = LocalUserSddl(spec.LocalUserSid);
                }
                catch (Exception e) when (e is ArgumentException || e is System.Runtime.InteropServices.COMException)
                {
                    relaxed |= Relaxation.LocalUser;
                }
            }
            if (spec.InterfaceAlias is not null)
                rule.Interfaces = new object[] { spec.InterfaceAlias };

            if (relaxed == Relaxation.None)
            {
                Relaxed.Remove(name);
            }
            else
            {
                if (!Relaxed.TryGetValue(name, out Relaxation before) || (before != relaxed))
                    Utils.Log($"Windows Firewall refused part of the rule '{name}' ({relaxed}); the rule goes without that limit, which Eclusa's own filter still applies.", Utils.LOG_ID_SERVICE);
                Relaxed[name] = relaxed;
            }
            return rule;
        }

        private static INetFwRule CreateFwRule(string name, NET_FW_ACTION_ action, NET_FW_RULE_DIRECTION_ dir)
        {
            Type tNetFwRule = Type.GetTypeFromProgID("HNetCfg.FwRule");
            INetFwRule rule = (INetFwRule)Activator.CreateInstance(tNetFwRule);

            rule.Name = name;
            rule.Action = action;
            rule.Direction = dir;
            rule.Grouping = RULE_GROUPING;
            rule.Profiles = (int)NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PRIVATE | (int)NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PUBLIC | (int)NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_DOMAIN;
            rule.Enabled = true;
            if ((NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN == dir) && (NET_FW_ACTION_.NET_FW_ACTION_ALLOW == action))
                rule.EdgeTraversal = AllowEdgeTraversal;

            return rule;
        }

        private static void MpsNotificationsDisable(INetFwPolicy2 pol, bool disable)
        {
            if (pol.NotificationsDisabled[NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PRIVATE] != disable)
                pol.NotificationsDisabled[NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PRIVATE] = disable;
            if (pol.NotificationsDisabled[NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PUBLIC] != disable)
                pol.NotificationsDisabled[NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PUBLIC] = disable;
            if (pol.NotificationsDisabled[NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_DOMAIN] != disable)
                pol.NotificationsDisabled[NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_DOMAIN] = disable;
        }

        // The name prefix of Eclusa's rules in Windows Firewall. Rules from earlier versions also start with it.
        private const string RULE_PREFIX = "Eclusa Compat";
        private const string RULE_GROUPING = "Eclusa";

        /// <summary>
        /// Whether a Windows Firewall rule is one of Eclusa's: its name starts with <see cref="RULE_PREFIX"/> or it is in
        /// Eclusa's group. The same test decides which rules the service keeps in line and which ones stopping or
        /// uninstalling removes, so that neither leaves behind a rule the other made; a rule of someone else's that merely
        /// mentions Eclusa in its name is left alone.
        /// </summary>
        internal static bool IsOwnRule(string? name, string? grouping)
        {
            return ((name is not null) && name.StartsWith(RULE_PREFIX, StringComparison.Ordinal))
                || string.Equals(grouping, RULE_GROUPING, StringComparison.Ordinal);
        }

        private static string? GroupingOf(INetFwRule rule)
        {
            try { return rule.Grouping; }
            catch { return null; }
        }

        private static bool RuleExists(INetFwRules rules, string name)
        {
            try
            {
                _ = rules.Item(name);
                return true;
            }
            catch (System.IO.FileNotFoundException)
            {
                return false;   // HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND): no rule of that name
            }
            catch (System.Runtime.InteropServices.COMException)
            {
                return false;
            }
        }

        /// <summary>
        /// Removes every rule with the given name. Windows Firewall's documentation does not say whether one call removes
        /// one rule or all the rules of that name, so the removal is repeated (at most <paramref name="occurrences"/> times,
        /// plus a margin) until no rule of that name is left. Returns false if one is still there.
        /// </summary>
        internal static bool RemoveAllNamed(Func<string, bool> exists, Action<string> remove, string name, int occurrences)
        {
            int attempts = Math.Max(occurrences, 1) + 2;
            for (int i = 0; (i < attempts) && exists(name); ++i)
            {
                try { remove(name); }
                catch (Exception e) when ((e is System.Runtime.InteropServices.COMException) || (e is System.IO.FileNotFoundException) || (e is UnauthorizedAccessException) || (e is ArgumentException))
                {
                    // Checked again by exists(): either it is gone, or the next attempt (or the next check) tries again.
                }
            }
            return !exists(name);
        }

        private sealed record WantedRule(string Name, RuleSpec Spec);

        // A rule's name identifies what it allows, so that a rule still wanted is kept as it is rather than recreated.
        internal static string InboundRuleName(InboundAllow allow, bool edgeTraversal)
        {
            var parts = new List<string>
            {
                allow.Application ?? string.Empty, allow.ServiceName ?? string.Empty, allow.PackageSid ?? string.Empty,
                allow.Protocol.ToString(System.Globalization.CultureInfo.InvariantCulture),
                allow.LocalPorts ?? string.Empty, allow.RemoteAddresses ?? string.Empty, edgeTraversal ? "edge" : "noedge"
            };
            // Only when set, so that the names of the rules without them stay what earlier versions gave them.
            if (allow.InterfaceAlias is not null)
                parts.Add("if:" + allow.InterfaceAlias);
            if (allow.IcmpTypes is not null)
                parts.Add("icmp:" + allow.IcmpTypes);
            if (allow.LocalUserSid is not null)
                parts.Add("user:" + allow.LocalUserSid);
            return HashedRuleName(RULE_PREFIX + " In [", parts);
        }

        internal static string OutboundRuleName(OutboundAllow allow)
        {
            var parts = new List<string>
            {
                allow.Application ?? string.Empty, allow.ServiceName ?? string.Empty, allow.PackageSid ?? string.Empty,
                allow.Protocol.ToString(System.Globalization.CultureInfo.InvariantCulture),
                allow.RemotePorts ?? string.Empty, allow.RemoteAddresses ?? string.Empty, allow.InterfaceAlias ?? string.Empty
            };
            // Only when set, so that the names of the rules without them stay what earlier versions gave them.
            if (allow.IcmpTypes is not null)
                parts.Add("icmp:" + allow.IcmpTypes);
            if (allow.LocalUserSid is not null)
                parts.Add("user:" + allow.LocalUserSid);
            return HashedRuleName(RULE_PREFIX + " Out [", parts);
        }

        private static string HashedRuleName(string prefix, List<string> parts)
        {
            // A string array: on .NET Framework, string.Join over objects returns "" when the first one is null.
            string key = string.Join("\u001f", parts.ToArray());
            using var sha = System.Security.Cryptography.SHA256.Create();
            byte[] hash = sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes(key));
            var sb = new System.Text.StringBuilder(prefix, prefix.Length + 17);
            for (int i = 0; i < 8; ++i)
                sb.Append(hash[i].ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
            sb.Append(']');
            return sb.ToString();
        }

        private static string? Norm(string? value, bool starIsEmpty)
        {
            if (string.IsNullOrEmpty(value) || (starIsEmpty && (value == "*")))
                return null;
            return value!.Replace(" ", string.Empty);
        }

        /// <summary>
        /// Checks a rule's values before they are offered to Windows Firewall, which rejects malformed ones. A port list
        /// Windows Firewall would not take is left out (the rule is then broader, never narrower, than Eclusa's
        /// filter). A program path that is not absolute, or a package SID that does not parse, cannot be represented at
        /// all: the rule is not added (null), so Windows Firewall keeps blocking that program, and the caller reports it.
        /// </summary>
        internal static (string? Application, string? PackageSid, string? Ports)? ValidateRuleValues(string? application, string? packageSid, int protocol, string? ports)
        {
            if (application is not null)
            {
                bool absolute;
                try { absolute = Path.IsPathRooted(application) && (application.IndexOfAny(Path.GetInvalidPathChars()) < 0); }
                catch (ArgumentException) { absolute = false; }
                // "System" is Windows Firewall's name for the kernel (SMB, NetBIOS).
                if (!absolute && !string.Equals(application, "System", StringComparison.OrdinalIgnoreCase))
                    return null;
            }
            if (packageSid is not null)
            {
                try { _ = new System.Security.Principal.SecurityIdentifier(packageSid); }
                catch (ArgumentException) { return null; }
            }
            if (ports is not null)
            {
                bool portsAllowed = (protocol == (int)Protocol.TCP) || (protocol == (int)Protocol.UDP);
                if (!portsAllowed || !IsValidPortList(ports))
                    ports = null;
            }
            return (application, packageSid, ports);
        }

        /// <summary>
        /// An address list in one canonical form, to compare what Eclusa gave Windows Firewall with what Windows Firewall
        /// returns, which may write it differently: items in any order, keywords in any case, a subnet as a prefix length
        /// or as a mask, a single address with or without "/32". Null for no limit ("*" or empty).
        /// </summary>
        internal static string? NormalizeAddressList(string? list)
        {
            if (string.IsNullOrEmpty(list) || (list!.Trim() == "*"))
                return null;
            var items = new SortedSet<string>(StringComparer.Ordinal);
            foreach (string raw in list.Split(','))
            {
                string token = raw.Trim();
                if (token.Length != 0)
                    items.Add(NormalizeAddressToken(token));
            }
            return (items.Count == 0) ? null : string.Join(",", items);
        }

        private static string NormalizeAddressToken(string token)
        {
            int slash = token.IndexOf('/');
            string addressPart = (slash < 0) ? token : token.Substring(0, slash);
            // Keywords (LocalSubnet, DNS...) and ranges are compared without case.
            if ((addressPart.IndexOf('.') < 0) && (addressPart.IndexOf(':') < 0))
                return token.ToLowerInvariant();
            // Windows Firewall gives a single address back as a range from it to itself.
            int dash = addressPart.IndexOf('-');
            if ((dash > 0) && string.Equals(addressPart.Substring(0, dash).Trim(), addressPart.Substring(dash + 1).Trim(), StringComparison.OrdinalIgnoreCase))
                addressPart = addressPart.Substring(0, dash).Trim();
            if (!System.Net.IPAddress.TryParse(addressPart, out System.Net.IPAddress? address))
                return token.ToLowerInvariant();

            int bits = (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) ? 32 : 128;
            int prefix = bits;
            if (slash >= 0)
            {
                string maskPart = token.Substring(slash + 1);
                if (int.TryParse(maskPart, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int length))
                    prefix = length;
                else if (!System.Net.IPAddress.TryParse(maskPart, out System.Net.IPAddress? mask) || !TryGetPrefixLength(mask, out prefix))
                    return token.ToLowerInvariant();
            }
            return address.ToString().ToLowerInvariant() + "/" + prefix.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        private static bool TryGetPrefixLength(System.Net.IPAddress mask, out int prefix)
        {
            prefix = 0;
            bool ended = false;
            foreach (byte b in mask.GetAddressBytes())
            {
                for (int bit = 7; bit >= 0; --bit)
                {
                    bool set = (b & (1 << bit)) != 0;
                    if (set && ended)
                        return false;   // not a contiguous mask
                    if (set)
                        ++prefix;
                    else
                        ended = true;
                }
            }
            return true;
        }

        // "80,1000-2000" from the ranges RuleBuild read; null for no restriction.
        internal static string? MirrorPorts(List<(ushort Min, ushort Max)>? ports)
        {
            if ((ports is null) || (ports.Count == 0))
                return null;
            return string.Join(",", ports.Select(p => (p.Min == p.Max)
                ? p.Min.ToString(System.Globalization.CultureInfo.InvariantCulture)
                : p.Min.ToString(System.Globalization.CultureInfo.InvariantCulture) + "-" + p.Max.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        }

        internal static bool IsValidPortList(string ports)
        {
            foreach (string item in ports.Split(','))
            {
                string[] range = item.Split('-');
                if (range.Length > 2)
                    return false;
                int low = -1;
                for (int i = 0; i < range.Length; ++i)
                {
                    if (!int.TryParse(range[i], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int port)
                        || (port > 65535) || (port < low))
                        return false;
                    low = port;
                }
            }
            return true;
        }

        private static string? InterfaceOf(INetFwRule rule)
        {
            try
            {
                object? interfaces = rule.Interfaces;
                if (interfaces is null)
                    return null;
                if (interfaces is object[] list && (list.Length == 1) && (list[0] is string alias))
                    return alias;
                return "\u0000";   // something Eclusa never sets: it does not match
            }
            catch
            {
                return "\u0000";
            }
        }

        // What a rule in Windows Firewall has that Eclusa did not give it, for the log; null when it still allows exactly
        // what Eclusa wants, and nothing more. A rule that differs is replaced.
        private static string? DifferenceFrom(INetFwRule rule, WantedRule wanted)
        {
            string? Differs(string what, string? found, string? expected, StringComparison comparison = StringComparison.OrdinalIgnoreCase)
                => string.Equals(found, expected, comparison) ? null : $"{what}: '{found}' instead of '{expected}'";
            try
            {
                const int ALL_PROFILES = (int)NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PRIVATE | (int)NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PUBLIC | (int)NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_DOMAIN;
                RuleSpec spec = Effective(wanted.Name, wanted.Spec);
                bool inbound = spec.Direction == NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN;
                if ((rule.Direction != spec.Direction) || (rule.Action != NET_FW_ACTION_.NET_FW_ACTION_ALLOW) || !rule.Enabled
                    || ((rule.Profiles & ALL_PROFILES) != ALL_PROFILES) || !string.Equals(rule.Grouping, RULE_GROUPING, StringComparison.Ordinal)
                    || (rule.Protocol != spec.Protocol))
                    return "direction, action, state, profiles, group or protocol";
                if (inbound && (rule.EdgeTraversal != AllowEdgeTraversal))
                    return "edge traversal";
                string? difference = Differs("program", Norm(rule.ApplicationName, false), Norm(spec.Application, false))
                    ?? Differs("service", Norm(rule.serviceName, false), Norm(spec.ServiceName, false))
                    ?? Differs("remote addresses", NormalizeAddressList(rule.RemoteAddresses), NormalizeAddressList(spec.RemoteAddresses), StringComparison.Ordinal);
                if ((difference is null) && ((spec.Protocol == (int)Protocol.TCP) || (spec.Protocol == (int)Protocol.UDP)))
                {
                    difference = Differs("local ports", Norm(rule.LocalPorts, true), inbound ? Norm(spec.Ports, true) : null)
                        ?? Differs("remote ports", Norm(rule.RemotePorts, true), inbound ? null : Norm(spec.Ports, true));
                }
                difference ??= Differs("interface", InterfaceOf(rule), spec.InterfaceAlias);
                if ((difference is null) && ((spec.Protocol == (int)Protocol.ICMPv4) || (spec.Protocol == (int)Protocol.ICMPv6)))
                    difference = Differs("ICMP types", NormalizeIcmpList(rule.IcmpTypesAndCodes), NormalizeIcmpList(spec.IcmpTypes), StringComparison.Ordinal);
                INetFwRule3? rule3 = rule as INetFwRule3;
                string? expectedUsers = (spec.LocalUserSid is null) ? null : AllowedSidsOf(LocalUserSddl(spec.LocalUserSid));
                return difference
                    ?? Differs("users", AllowedSidsOf(rule3?.LocalUserAuthorizedList), expectedUsers)
                    ?? Differs("app package", Norm(rule3?.LocalAppPackageId, false), Norm(spec.PackageSid, false));
            }
            catch (Exception e)
            {
                return e.Message;
            }
        }

        // For the tests: what Windows Firewall gives back that differs from what Eclusa would set, or null. Nothing is
        // added to the policy.
        internal static string? ReadBackDifference(InboundAllow allow) => ReadBackDifference(InboundRuleName(allow, AllowEdgeTraversal), SpecOf(allow));
        internal static string? ReadBackDifference(OutboundAllow allow) => ReadBackDifference(OutboundRuleName(allow), SpecOf(allow));
        private static string? ReadBackDifference(string name, RuleSpec spec) => DifferenceFrom(CreateRule(name, spec), new WantedRule(name, spec));

        // Where the default actions found before Eclusa set them to Block are kept ("Inbound.Domain=0" lines, the value
        // a NET_FW_ACTION_) until they are put back. Written once: after a crash the file still holds the values from
        // before Eclusa, and a missing file means Eclusa changed nothing.
        internal static string SavedDefaultsPath => Path.Combine(AppPaths.AppDataPath, "wdf-default-actions");

        internal static string FormatDefaults(IDictionary<string, int> actions)
        {
            var sb = new System.Text.StringBuilder();
            foreach (var kv in actions)
                sb.Append(kv.Key).Append('=').Append(kv.Value.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append('\n');
            return sb.ToString();
        }

        internal static Dictionary<string, int> ParseDefaults(string text)
        {
            var result = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (string line in text.Split('\n'))
            {
                int eq = line.IndexOf('=');
                if (eq <= 0)
                    continue;
                if (int.TryParse(line.Substring(eq + 1).Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out int action)
                    && ((action == (int)NET_FW_ACTION_.NET_FW_ACTION_BLOCK) || (action == (int)NET_FW_ACTION_.NET_FW_ACTION_ALLOW)))
                    result[line.Substring(0, eq).Trim()] = action;
            }
            return result;
        }

        // Windows Firewall blocks what no rule allows, in both directions, like Eclusa: the rules above allow what
        // Eclusa allows. The previous defaults are saved first, so that stopping or uninstalling Eclusa puts them
        // back (Windows' own default lets every program connect out).
        private static void EnsureBlockByDefault(INetFwPolicy2 pol)
        {
            if (!File.Exists(SavedDefaultsPath))
            {
                var saved = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                foreach (var profile in AllProfiles)
                {
                    saved["Inbound." + ProfileName(profile)] = (int)pol.DefaultInboundAction[profile];
                    saved["Outbound." + ProfileName(profile)] = (int)pol.DefaultOutboundAction[profile];
                }
                File.WriteAllText(SavedDefaultsPath, FormatDefaults(saved));
            }
            foreach (var profile in AllProfiles)
            {
                if (pol.DefaultInboundAction[profile] != NET_FW_ACTION_.NET_FW_ACTION_BLOCK)
                    pol.DefaultInboundAction[profile] = NET_FW_ACTION_.NET_FW_ACTION_BLOCK;
                if (pol.DefaultOutboundAction[profile] != NET_FW_ACTION_.NET_FW_ACTION_BLOCK)
                    pol.DefaultOutboundAction[profile] = NET_FW_ACTION_.NET_FW_ACTION_BLOCK;
            }
        }

        private static void RestoreDefaults(INetFwPolicy2 pol)
        {
            if (!File.Exists(SavedDefaultsPath))
                return;
            var saved = ParseDefaults(File.ReadAllText(SavedDefaultsPath));
            foreach (var profile in AllProfiles)
            {
                if (saved.TryGetValue("Outbound." + ProfileName(profile), out int outbound) && (pol.DefaultOutboundAction[profile] != (NET_FW_ACTION_)outbound))
                    pol.DefaultOutboundAction[profile] = (NET_FW_ACTION_)outbound;
                if (saved.TryGetValue("Inbound." + ProfileName(profile), out int inbound) && (pol.DefaultInboundAction[profile] != (NET_FW_ACTION_)inbound))
                    pol.DefaultInboundAction[profile] = (NET_FW_ACTION_)inbound;
            }
            File.Delete(SavedDefaultsPath);
        }

        private static bool IsMpsSvcRunning()
        {
            try
            {
                using var sc = new System.ServiceProcess.ServiceController("MpsSvc");
                return sc.Status == System.ServiceProcess.ServiceControllerStatus.Running;
            }
            catch
            {
                return true;    // cannot tell: the policy calls below report what fails
            }
        }

        private static bool HasProblem(string prefix) => CurrentProblems.Exists(p => p.StartsWith(prefix, StringComparison.Ordinal));

        private static void SetProblems(List<string> problems)
        {
            if (new HashSet<string>(problems).SetEquals(CurrentProblems))
                return;
            foreach (string p in problems)
            {
                if (!CurrentProblems.Contains(p))
                    Utils.Log($"Windows Firewall, Eclusa's second barrier: {p}.", Utils.LOG_ID_SERVICE);
            }
            if ((problems.Count == 0) && (CurrentProblems.Count > 0))
                Utils.Log("Windows Firewall, Eclusa's second barrier: no problems left.", Utils.LOG_ID_SERVICE);
            CurrentProblems = problems;
        }

        // Brings Eclusa's Windows Firewall rules in line with what it allows: one rule per permission Eclusa grants,
        // in each direction, and Block as the default for both, so that Windows Firewall keeps blocking everything else as
        // a second barrier. Rules that are still wanted and unchanged are kept; new rules are added before the rules they
        // replace are removed, so no permission is missing in between. A rule Windows Firewall rejects is not replaced by
        // anything broader: that program stays blocked by Windows Firewall, the rule is tried again at every check and the
        // problem is reported. Changing nothing when nothing differs also means our own changes cannot set off an endless
        // loop through the event watcher.
        private static void DisableMpsSvc()
        {
            var problems = new List<string>();
            try
            {
                if (!IsMpsSvcRunning())
                {
                    problems.Add(PROBLEM_SERVICE_STOPPED);
                    return;
                }

                INetFwPolicy2 fwPolicy2 = GetFwPolicy2();

                // Disable Windows Firewall notifications
                MpsNotificationsDisable(fwPolicy2, true);

                bool replace = (DesiredInbound is not null) && (DesiredOutbound is not null);
                var wanted = new Dictionary<string, WantedRule>(StringComparer.Ordinal);
                int rejected = 0;
                // Each rejected rule is logged when the problem appears, not again at every check while it lasts.
                bool logRejections = !HasProblem(PROBLEM_RULES_REJECTED);
                void Want(RuleSpec spec, string name)
                {
                    if (TryWant(spec, name, wanted))
                        return;
                    ++rejected;
                    if (logRejections)
                        Utils.Log($"The {DirectionName(spec)} rule for {SubjectName(spec)} cannot be given to Windows Firewall (not an absolute path or a valid app package SID); Windows Firewall keeps blocking it.", Utils.LOG_ID_SERVICE);
                }
                if (replace)
                {
                    foreach (InboundAllow allow in DesiredInbound!)
                        Want(SpecOf(allow), InboundRuleName(allow, AllowEdgeTraversal));
                    foreach (OutboundAllow allow in DesiredOutbound!)
                        Want(SpecOf(allow), OutboundRuleName(allow));
                }

                // Sort the existing rules into those to keep and those to remove. Until the service has told us its
                // permissions, the rules of the previous run stay, so that a restart of the service does not cut
                // connections they allow.
                INetFwRules rules = fwPolicy2.Rules;
                var present = new HashSet<string>(StringComparer.Ordinal);
                var occurrences = new Dictionary<string, int>(StringComparer.Ordinal);
                var keep = new HashSet<string>(StringComparer.Ordinal);
                var remove = new List<string>();
                foreach (INetFwRule rule in rules)
                {
                    string ruleName;
                    try { ruleName = rule.Name; } catch { continue; }
                    if (string.IsNullOrEmpty(ruleName) || !IsOwnRule(ruleName, GroupingOf(rule)))
                        continue;

                    occurrences[ruleName] = occurrences.TryGetValue(ruleName, out int seen) ? (seen + 1) : 1;
                    bool duplicate = !present.Add(ruleName);
                    if (!replace)
                    {
                        keep.Add(ruleName);
                        continue;
                    }
                    if (wanted.TryGetValue(ruleName, out WantedRule? w))
                    {
                        string? difference = duplicate ? "there is another rule of that name" : DifferenceFrom(rule, w);
                        if (difference is null)
                        {
                            keep.Add(ruleName);
                            continue;
                        }
                        Utils.Log($"The Windows Firewall rule '{ruleName}' is not as Eclusa set it ({difference}); restoring it.", Utils.LOG_ID_SERVICE);
                    }
                    if (!remove.Contains(ruleName))
                        remove.Add(ruleName);
                }
                // A name is removed with every rule that has it (see RemoveAllNamed): a kept rule whose name is removed
                // is added again, once, so that a copy changed by someone else cannot survive next to the good one.
                foreach (string name in remove)
                    keep.Remove(name);

                void Add(WantedRule w)
                {
                    try
                    {
                        rules.Add(CreateRule(w.Name, w.Spec));
                    }
                    catch (Exception e)
                    {
                        ++rejected;
                        if (logRejections)
                        {
                            Utils.Log($"Windows Firewall rejected the {DirectionName(w.Spec)} rule for {SubjectName(w.Spec)}; Windows Firewall keeps blocking it. For details see next log entry.", Utils.LOG_ID_SERVICE);
                            Utils.LogException(e, Utils.LOG_ID_SERVICE);
                        }
                    }
                }

                // Add the missing rules whose names are free first, then remove, then add the rules that replace a rule of
                // the same name.
                var addAfterRemoval = new List<WantedRule>();
                foreach (WantedRule w in wanted.Values)
                {
                    if (keep.Contains(w.Name))
                        continue;
                    if (present.Contains(w.Name))
                        addAfterRemoval.Add(w);
                    else
                        Add(w);
                }
                int stuck = 0;
                foreach (string name in remove)
                {
                    if (!RemoveAllNamed(n => RuleExists(rules, n), n => rules.Remove(n), name, occurrences.TryGetValue(name, out int count) ? count : 1))
                    {
                        ++stuck;
                        if (logRejections)
                            Utils.Log($"The Windows Firewall rule '{name}' could not be removed; it is tried again at the next check.", Utils.LOG_ID_SERVICE);
                    }
                }
                foreach (WantedRule w in addAfterRemoval)
                {
                    // A rule of that name that could not be removed is not doubled.
                    if (!RuleExists(rules, w.Name))
                        Add(w);
                }
                rejected += stuck;

                // Block by default only once Eclusa's own permissions are in place.
                if (replace)
                {
                    try
                    {
                        EnsureBlockByDefault(fwPolicy2);
                    }
                    catch (Exception e)
                    {
                        // Reported below as NotBlocking; logged once.
                        if (!HasProblem(PROBLEM_NOT_BLOCKING))
                            Utils.LogException(e, Utils.LOG_ID_SERVICE);
                    }
                }

                bool policyOverride = fwPolicy2.LocalPolicyModifyState == NET_FW_MODIFY_STATE_.NET_FW_MODIFY_STATE_GP_OVERRIDE;
                foreach (var profile in AllProfiles)
                {
                    // A profile someone turned off is turned back on: with it off, Windows Firewall applies none of its
                    // rules or defaults on networks of that kind. Group Policy's setting is left alone and reported.
                    if (replace && !policyOverride && !fwPolicy2.FirewallEnabled[profile])
                    {
                        try
                        {
                            fwPolicy2.FirewallEnabled[profile] = true;
                            Utils.Log($"Windows Firewall was off for {ProfileName(profile)} networks; Eclusa turned it back on.", Utils.LOG_ID_SERVICE);
                        }
                        catch (Exception e)
                        {
                            if (!HasProblem(PROBLEM_PROFILE_OFF))
                                Utils.LogException(e, Utils.LOG_ID_SERVICE);
                        }
                    }

                    if (!fwPolicy2.FirewallEnabled[profile])
                        problems.Add(PROBLEM_PROFILE_OFF + ":" + ProfileName(profile));
                    else if (replace && ((fwPolicy2.DefaultOutboundAction[profile] != NET_FW_ACTION_.NET_FW_ACTION_BLOCK)
                        || (fwPolicy2.DefaultInboundAction[profile] != NET_FW_ACTION_.NET_FW_ACTION_BLOCK)))
                        problems.Add(PROBLEM_NOT_BLOCKING + ":" + ProfileName(profile));
                }
                if (policyOverride)
                    problems.Add(PROBLEM_POLICY_OVERRIDE);
                if (rejected > 0)
                    problems.Add(PROBLEM_RULES_REJECTED + ":" + rejected.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
            catch (Exception e)
            {
                if (!HasProblem(PROBLEM_UNAVAILABLE))
                    Utils.LogException(e, Utils.LOG_ID_SERVICE);
                problems.Clear();
                problems.Add(PROBLEM_UNAVAILABLE);
            }
            finally
            {
                SetProblems(problems);
            }
        }

        private static string DirectionName(RuleSpec spec) => (spec.Direction == NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN) ? "inbound" : "outbound";

        private static string SubjectName(RuleSpec spec) => spec.Application ?? spec.ServiceName ?? spec.PackageSid ?? spec.InterfaceAlias ?? "every program";

        private static bool TryWant(RuleSpec spec, string name, Dictionary<string, WantedRule> wanted)
        {
            var valid = ValidateRuleValues(spec.Application, spec.PackageSid, spec.Protocol, spec.Ports);
            if (valid is null)
                return false;
            wanted[name] = new WantedRule(name, spec with { Application = valid.Value.Application, PackageSid = valid.Value.PackageSid, Ports = valid.Value.Ports });
            return true;
        }

        private static void RestoreMpsSvc()
        {
            try
            {
                INetFwPolicy2 fwPolicy2 = GetFwPolicy2();

                // Enable Windows Firewall notifications
                MpsNotificationsDisable(fwPolicy2, false);

                // The defaults first, so that no moment is left where Windows Firewall blocks by default without our rules.
                try { RestoreDefaults(fwPolicy2); }
                catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_SERVICE); }

                // Remove Eclusa's rules: the same ones the service keeps in line (IsOwnRule), every copy of each name.
                INetFwRules rules = fwPolicy2.Rules;
                var occurrences = new Dictionary<string, int>(StringComparer.Ordinal);
                foreach (INetFwRule rule in rules)
                {
                    string ruleName;
                    try { ruleName = rule.Name; } catch { continue; }
                    if (string.IsNullOrEmpty(ruleName) || !IsOwnRule(ruleName, GroupingOf(rule)))
                        continue;
                    occurrences[ruleName] = occurrences.TryGetValue(ruleName, out int seen) ? (seen + 1) : 1;
                }
                foreach (var kv in occurrences)
                {
                    if (!RemoveAllNamed(n => RuleExists(rules, n), n => rules.Remove(n), kv.Key, kv.Value))
                        Utils.Log($"The Windows Firewall rule '{kv.Key}' could not be removed.", Utils.LOG_ID_SERVICE);
                }
                lock (Sync)
                    Relaxed.Clear();
            }
            catch (Exception e)
            {
                Utils.Log("Windows Firewall: Eclusa's rules and settings could not all be put back. For details see next log entry.", Utils.LOG_ID_SERVICE);
                Utils.LogException(e, Utils.LOG_ID_SERVICE);
            }
        }
    }
}

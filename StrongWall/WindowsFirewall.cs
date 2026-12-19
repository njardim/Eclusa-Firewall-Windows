using System;
using System.Collections.Generic;
using System.IO;
using System.Diagnostics.Eventing.Reader;
using NetFwTypeLib;
using StrongWall.Utilities;

namespace StrongWall
{
    /// <summary>
    /// One inbound permission StrongWall grants, as a Windows Firewall rule: which program (or service, or app package)
    /// may accept connections, on which protocol and local ports. Remote addresses and ports are left to StrongWall's
    /// own filters, except that a permission for every program limited to the local subnet stays limited to it.
    /// <paramref name="InterfaceAlias"/>: the permission covers only that network interface (WSL 2's adapter).
    /// </summary>
    internal sealed record InboundAllow(string? Application, string? ServiceName, string? PackageSid, int Protocol, string? LocalPorts, string? RemoteAddresses, string? InterfaceAlias = null);

    /// <summary>
    /// One outbound permission StrongWall grants, as a Windows Firewall rule: which program (or service, or app package)
    /// may connect, on which protocol and remote ports. Like <see cref="InboundAllow"/>, a rule may be broader than
    /// StrongWall's own filter (remote addresses, ICMP types and the process token are left to StrongWall), never
    /// narrower, so that Windows Firewall never blocks what StrongWall allows.
    /// </summary>
    internal sealed record OutboundAllow(string? Application, string? ServiceName, string? PackageSid, int Protocol, string? RemotePorts, string? RemoteAddresses, string? InterfaceAlias = null);

    class WindowsFirewall : Disposable
    {
        // Windows Firewall's protocol number for "any protocol".
        internal const int NET_FW_IP_PROTOCOL_ANY = 256;

        // Windows Firewall's form of StrongWall's local network (RuleDef.LOCALSUBNET_ID, see ReenumerateAdresses): the
        // subnets of the active interfaces, which Windows Firewall's LocalSubnet keyword follows as networks change, and
        // the fixed ranges StrongWall adds to them: limited broadcast, IPv4 and IPv6 link-local, link-local and
        // administratively scoped multicast. Without these, LocalSubnet alone would block the broadcasts and multicasts
        // that name resolution, file sharing and discovery send.
        internal const string LOCAL_NETWORK_ADDRESSES = "LocalSubnet,255.255.255.255,169.254.0.0/16,224.0.0.0/24,239.0.0.0/8,fe80::/10,ff02::/16";
        private readonly EventLogWatcher? WFEventWatcher;

        // Checks StrongWall's rules in Windows Firewall shortly after a change by someone else, and every few minutes in
        // case a change was not logged in a way the event watcher recognizes. A check that finds nothing wrong changes
        // nothing.
        private static readonly TimeSpan ResyncDelay = TimeSpan.FromSeconds(2);
        private static readonly TimeSpan ResyncPeriod = TimeSpan.FromMinutes(5);
        private static System.Threading.Timer? ResyncTimer;

        // Every change to Windows Firewall's rules and settings goes through this lock: the service thread and the event
        // watcher both make them, and two concurrent rebuilds could each delete the other's new rule.
        private static readonly object Sync = new();

        // Whether the rules are in place (from construction until Dispose).
        private static bool Active;

        // The permissions StrongWall grants, mirrored as Windows Firewall rules (see SetAllows), so that Windows Firewall
        // keeps blocking everything else, inbound and outbound, as a second barrier. Null until the service first installs
        // its rules: until then the rules of the previous run are left in place and the defaults are not changed.
        private static HashSet<InboundAllow>? DesiredInbound;
        private static HashSet<OutboundAllow>? DesiredOutbound;

        // Whether the inbound rules let Windows Firewall accept edge traversal: unsolicited inbound traffic that reaches a
        // program through a NAT device, such as Teredo. Off unless the user turns on the optional special exception
        // "Incoming connections through NAT (edge traversal)". StrongWall's own filters still decide the rest.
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
            Path.Combine(Path.GetDirectoryName(AppPaths.ExecutablePath), "StrongWall.vshost.exe"),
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
        // Newer versions of Windows log rule changes under other IDs, so an event that names one of StrongWall's rules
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
                    if (value.IndexOf("StrongWall", StringComparison.OrdinalIgnoreCase) >= 0)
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
        /// The inbound permissions in StrongWall's rules: allow rules with an inbound direction. TCP+UDP rules become
        /// one permission per protocol; local ports are kept for TCP and UDP only. With <paramref name="localSubnetOnly"/>
        /// (blocking while the display is off), a permission for every program is limited to the local subnet, as
        /// StrongWall's own filters are.
        /// </summary>
        internal static HashSet<InboundAllow> CollectInboundAllows(IEnumerable<RuleDef> rules, bool localSubnetOnly = false)
        {
            var result = new HashSet<InboundAllow>();
            foreach (var p in CollectPermissions(rules, RuleDirection.In, localSubnetOnly))
                result.Add(new InboundAllow(p.App, p.Service, p.Package, p.Protocol, p.Ports, p.Remote));
            return result;
        }

        /// <summary>
        /// The outbound permissions in StrongWall's rules: allow rules with an outbound direction, built the same way as
        /// <see cref="CollectInboundAllows"/> with remote ports in place of local ports.
        /// </summary>
        internal static HashSet<OutboundAllow> CollectOutboundAllows(IEnumerable<RuleDef> rules, bool localSubnetOnly = false)
        {
            var result = new HashSet<OutboundAllow>();
            foreach (var p in CollectPermissions(rules, RuleDirection.Out, localSubnetOnly))
                result.Add(new OutboundAllow(p.App, p.Service, p.Package, p.Protocol, p.Ports, p.Remote));
            return result;
        }

        private static IEnumerable<(string? App, string? Service, string? Package, int Protocol, string? Ports, string? Remote)> CollectPermissions(IEnumerable<RuleDef> rules, RuleDirection direction, bool localSubnetOnly)
        {
            foreach (RuleDef r in rules)
            {
                if ((r.Action != RuleAction.Allow) || ((r.Direction & direction) == 0))
                    continue;

                string? app = Utils.IsNullOrEmpty(r.Application) ? null : r.Application;
                string? service = Utils.IsNullOrEmpty(r.ServiceName) ? null : r.ServiceName;
                string? package = Utils.IsNullOrEmpty(r.AppContainerSid) ? null : r.AppContainerSid;
                // A permission limited to the local network (an exception's "local network only", the local subnet
                // exception, or every rule while the display is off) is limited the same way in Windows Firewall. Other
                // address limits (gateway, DNS servers, single addresses) are not mirrored: the rule is broader there,
                // and StrongWall's own filter still applies them.
                string? remote = (localSubnetOnly || string.Equals(r.RemoteAddresses, RuleDef.LOCALSUBNET_ID, StringComparison.OrdinalIgnoreCase))
                    ? LOCAL_NETWORK_ADDRESSES
                    : null;

                string? ports = ((direction == RuleDirection.In) ? r.LocalPorts : r.RemotePorts)?.Replace(" ", string.Empty);
                if (Utils.IsNullOrEmpty(ports) || (ports == "*"))
                    ports = null;

                switch (r.Protocol)
                {
                    case Protocol.TcpUdp:
                        yield return (app, service, package, (int)Protocol.TCP, ports, remote);
                        yield return (app, service, package, (int)Protocol.UDP, ports, remote);
                        break;
                    case Protocol.TCP:
                    case Protocol.UDP:
                        yield return (app, service, package, (int)r.Protocol, ports, remote);
                        break;
                    case Protocol.Any:
                        yield return (app, service, package, NET_FW_IP_PROTOCOL_ANY, null, remote);
                        break;
                    default:
                        yield return (app, service, package, (int)r.Protocol, null, remote);
                        break;
                }
            }
        }

        /// <summary>
        /// Replaces the mirrored permissions with the full sets from StrongWall's current rules. Windows Firewall's rules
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
        /// Adds permissions granted on the fly (child processes inheriting an exception, wildcard matches, temporary
        /// exceptions) until the next full rule installation replaces the sets.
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

            lock (Sync)
            {
                Active = false;
                RestoreMpsSvc();
            }
            base.Dispose(disposing);
        }

        /// <summary>
        /// Uninstall: removes StrongWall's rules and puts back the default actions, in case the service was not running to
        /// do it when it stopped. What is already undone stays undone.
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

        // The rule StrongWall wants in Windows Firewall, in either direction. Ports are local ports inbound and remote
        // ports outbound.
        private sealed record RuleSpec(NET_FW_RULE_DIRECTION_ Direction, string? Application, string? ServiceName, string? PackageSid, int Protocol, string? Ports, string? RemoteAddresses, string? InterfaceAlias);

        private static RuleSpec SpecOf(InboundAllow a) => new(NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN, a.Application, a.ServiceName, a.PackageSid, a.Protocol, a.LocalPorts, a.RemoteAddresses, a.InterfaceAlias);
        private static RuleSpec SpecOf(OutboundAllow a) => new(NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_OUT, a.Application, a.ServiceName, a.PackageSid, a.Protocol, a.RemotePorts, a.RemoteAddresses, a.InterfaceAlias);

        private static INetFwRule CreateRule(string name, RuleSpec spec)
        {
            INetFwRule rule = CreateFwRule(name, NET_FW_ACTION_.NET_FW_ACTION_ALLOW, spec.Direction);
            rule.Protocol = spec.Protocol;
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
                rule.RemoteAddresses = spec.RemoteAddresses;
            if (spec.InterfaceAlias is not null)
                rule.Interfaces = new object[] { spec.InterfaceAlias };
            return rule;
        }

        private static INetFwRule CreateFwRule(string name, NET_FW_ACTION_ action, NET_FW_RULE_DIRECTION_ dir)
        {
            Type tNetFwRule = Type.GetTypeFromProgID("HNetCfg.FwRule");
            INetFwRule rule = (INetFwRule)Activator.CreateInstance(tNetFwRule);

            rule.Name = name;
            rule.Action = action;
            rule.Direction = dir;
            rule.Grouping = "StrongWall";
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

        // The name prefix of StrongWall's rules in Windows Firewall. Rules from earlier versions also start with it.
        private const string RULE_PREFIX = "StrongWall Compat";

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
            // Only when set, so that the names of the rules without it stay what earlier versions gave them.
            if (allow.InterfaceAlias is not null)
                parts.Add("if:" + allow.InterfaceAlias);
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
        /// Windows Firewall would not take is left out (the rule is then broader, never narrower, than StrongWall's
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
        /// An address list in one canonical form, to compare what StrongWall gave Windows Firewall with what Windows Firewall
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
                return "\u0000";   // something StrongWall never sets: it does not match
            }
            catch
            {
                return "\u0000";
            }
        }

        // Whether a rule in Windows Firewall still allows exactly what StrongWall wants, and nothing more: a rule changed
        // by someone else is replaced.
        private static bool RuleMatches(INetFwRule rule, WantedRule wanted)
        {
            try
            {
                const int ALL_PROFILES = (int)NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PRIVATE | (int)NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PUBLIC | (int)NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_DOMAIN;
                RuleSpec spec = wanted.Spec;
                bool inbound = spec.Direction == NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN;
                if ((rule.Direction != spec.Direction) || (rule.Action != NET_FW_ACTION_.NET_FW_ACTION_ALLOW) || !rule.Enabled
                    || ((rule.Profiles & ALL_PROFILES) != ALL_PROFILES) || !string.Equals(rule.Grouping, "StrongWall", StringComparison.Ordinal)
                    || (rule.Protocol != spec.Protocol))
                    return false;
                if (inbound && (rule.EdgeTraversal != AllowEdgeTraversal))
                    return false;
                if (!string.Equals(Norm(rule.ApplicationName, false), Norm(spec.Application, false), StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(Norm(rule.serviceName, false), Norm(spec.ServiceName, false), StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(NormalizeAddressList(rule.RemoteAddresses), NormalizeAddressList(spec.RemoteAddresses), StringComparison.Ordinal))
                    return false;
                if ((spec.Protocol == (int)Protocol.TCP) || (spec.Protocol == (int)Protocol.UDP))
                {
                    if (!string.Equals(Norm(rule.LocalPorts, true), inbound ? Norm(spec.Ports, true) : null, StringComparison.OrdinalIgnoreCase)
                        || !string.Equals(Norm(rule.RemotePorts, true), inbound ? null : Norm(spec.Ports, true), StringComparison.OrdinalIgnoreCase))
                        return false;
                }
                if (!string.Equals(InterfaceOf(rule), spec.InterfaceAlias, StringComparison.OrdinalIgnoreCase))
                    return false;
                string? package = (rule is INetFwRule3 rule3) ? rule3.LocalAppPackageId : null;
                return string.Equals(Norm(package, false), Norm(spec.PackageSid, false), StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        // Where the default actions found before StrongWall set them to Block are kept ("Inbound.Domain=0" lines, the value
        // a NET_FW_ACTION_) until they are put back. Written once: after a crash the file still holds the values from
        // before StrongWall, and a missing file means StrongWall changed nothing.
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

        // Windows Firewall blocks what no rule allows, in both directions, like StrongWall: the rules above allow what
        // StrongWall allows. The previous defaults are saved first, so that stopping or uninstalling StrongWall puts them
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
                    Utils.Log($"Windows Firewall, StrongWall's second barrier: {p}.", Utils.LOG_ID_SERVICE);
            }
            if ((problems.Count == 0) && (CurrentProblems.Count > 0))
                Utils.Log("Windows Firewall, StrongWall's second barrier: no problems left.", Utils.LOG_ID_SERVICE);
            CurrentProblems = problems;
        }

        // Brings StrongWall's Windows Firewall rules in line with what it allows: one rule per permission StrongWall grants,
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
                var keep = new HashSet<string>(StringComparer.Ordinal);
                var remove = new List<string>();
                foreach (INetFwRule rule in rules)
                {
                    string ruleName;
                    try { ruleName = rule.Name; } catch { continue; }
                    if (string.IsNullOrEmpty(ruleName) || (ruleName.IndexOf("StrongWall", StringComparison.Ordinal) < 0))
                        continue;

                    bool duplicate = !present.Add(ruleName);
                    if (!replace)
                    {
                        keep.Add(ruleName);
                        continue;
                    }
                    if (wanted.TryGetValue(ruleName, out WantedRule? w))
                    {
                        if (!duplicate && RuleMatches(rule, w))
                        {
                            keep.Add(ruleName);
                            continue;
                        }
                        Utils.Log($"The Windows Firewall rule '{ruleName}' was changed outside StrongWall; restoring it.", Utils.LOG_ID_SERVICE);
                    }
                    remove.Add(ruleName);
                }
                // Removing a name may remove every rule with that name; a kept rule whose name is removed is added again.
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
                foreach (string name in remove)
                {
                    try { rules.Remove(name); } catch { }
                }
                foreach (WantedRule w in addAfterRemoval)
                    Add(w);

                // Block by default only once StrongWall's own permissions are in place.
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

                foreach (var profile in AllProfiles)
                {
                    if (!fwPolicy2.FirewallEnabled[profile])
                        problems.Add(PROBLEM_PROFILE_OFF + ":" + ProfileName(profile));
                    else if (replace && ((fwPolicy2.DefaultOutboundAction[profile] != NET_FW_ACTION_.NET_FW_ACTION_BLOCK)
                        || (fwPolicy2.DefaultInboundAction[profile] != NET_FW_ACTION_.NET_FW_ACTION_BLOCK)))
                        problems.Add(PROBLEM_NOT_BLOCKING + ":" + ProfileName(profile));
                }
                if (fwPolicy2.LocalPolicyModifyState == NET_FW_MODIFY_STATE_.NET_FW_MODIFY_STATE_GP_OVERRIDE)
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

                // Remove earlier rules
                INetFwRules rules = fwPolicy2.Rules;
                var rulesToRemove = new System.Collections.Generic.List<string>();
                foreach (INetFwRule rule in rules)
                {
                    if ((rule.Grouping != null) && rule.Grouping.Equals("StrongWall"))
                        rulesToRemove.Add(rule.Name);
                }
                foreach (string ruleName in rulesToRemove)
                {
                    rules.Remove(ruleName);
                }
            }
            catch { }
        }
    }
}

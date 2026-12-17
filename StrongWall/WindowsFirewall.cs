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
    /// </summary>
    internal sealed record InboundAllow(string? Application, string? ServiceName, string? PackageSid, int Protocol, string? LocalPorts, string? RemoteAddresses);

    class WindowsFirewall : Disposable
    {
        // Windows Firewall's protocol number for "any protocol".
        internal const int NET_FW_IP_PROTOCOL_ANY = 256;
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

        // Whether the compatibility rules are in place (from construction until Dispose).
        private static bool Active;

        // The inbound permissions StrongWall grants, mirrored as Windows Firewall rules (see SetInboundAllows), so that
        // Windows Firewall keeps blocking every other unsolicited inbound connection as a second barrier. Null until the
        // service first installs its rules: until then the rules of the previous run are left in place.
        private static HashSet<InboundAllow>? DesiredInbound;

        // Whether the inbound compatibility rules let Windows Firewall accept edge traversal: unsolicited inbound traffic
        // that reaches a program through a NAT device, such as Teredo. Off unless the user turns on the optional special
        // exception "Incoming connections through NAT (edge traversal)". StrongWall's own filters still decide the rest.
        private static bool AllowEdgeTraversal;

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
            foreach (RuleDef r in rules)
            {
                if ((r.Action != RuleAction.Allow) || ((r.Direction & RuleDirection.In) == 0))
                    continue;

                string? app = Utils.IsNullOrEmpty(r.Application) ? null : r.Application;
                string? service = Utils.IsNullOrEmpty(r.ServiceName) ? null : r.ServiceName;
                string? package = Utils.IsNullOrEmpty(r.AppContainerSid) ? null : r.AppContainerSid;
                bool everyProgram = (app is null) && (service is null) && (package is null);
                string? remote = (everyProgram && (localSubnetOnly || string.Equals(r.RemoteAddresses, RuleDef.LOCALSUBNET_ID, StringComparison.OrdinalIgnoreCase)))
                    ? "LocalSubnet"
                    : null;

                string? ports = r.LocalPorts?.Replace(" ", string.Empty);
                if (Utils.IsNullOrEmpty(ports) || (ports == "*"))
                    ports = null;

                switch (r.Protocol)
                {
                    case Protocol.TcpUdp:
                        result.Add(new InboundAllow(app, service, package, (int)Protocol.TCP, ports, remote));
                        result.Add(new InboundAllow(app, service, package, (int)Protocol.UDP, ports, remote));
                        break;
                    case Protocol.TCP:
                    case Protocol.UDP:
                        result.Add(new InboundAllow(app, service, package, (int)r.Protocol, ports, remote));
                        break;
                    case Protocol.Any:
                        result.Add(new InboundAllow(app, service, package, NET_FW_IP_PROTOCOL_ANY, null, remote));
                        break;
                    default:
                        result.Add(new InboundAllow(app, service, package, (int)r.Protocol, null, remote));
                        break;
                }
            }
            return result;
        }

        /// <summary>
        /// Replaces the mirrored inbound permissions with the full set from StrongWall's current rules. Windows Firewall's
        /// rules are rebuilt only if the set changed.
        /// </summary>
        internal static void SetInboundAllows(HashSet<InboundAllow> allows)
        {
            lock (Sync)
            {
                if ((DesiredInbound is not null) && DesiredInbound.SetEquals(allows))
                    return;
                DesiredInbound = new HashSet<InboundAllow>(allows);
                RejectedInbound.Clear();
                if (Active)
                    DisableMpsSvc();
            }
        }

        /// <summary>
        /// Adds inbound permissions granted on the fly (child processes inheriting an exception, wildcard matches) until
        /// the next full rule installation replaces the set.
        /// </summary>
        internal static void AddInboundAllows(HashSet<InboundAllow> allows)
        {
            lock (Sync)
            {
                if ((DesiredInbound is null) || DesiredInbound.IsSupersetOf(allows))
                    return;
                DesiredInbound.UnionWith(allows);
                if (Active)
                    DisableMpsSvc();
            }
        }

        /// <summary>
        /// Turns edge traversal on or off in the inbound compatibility rules (see <see cref="AllowEdgeTraversal"/>), and
        /// rebuilds the rules if they are in place. Called whenever the settings are applied.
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

        private static INetFwPolicy2 GetFwPolicy2()
        {
            Type tNetFwPolicy2 = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            return (INetFwPolicy2)Activator.CreateInstance(tNetFwPolicy2);
        }

        private static INetFwRule CreateInboundRule(string name, InboundAllow allow)
        {
            INetFwRule rule = CreateFwRule(name, NET_FW_ACTION_.NET_FW_ACTION_ALLOW, NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN);
            rule.Protocol = allow.Protocol;
            if (allow.LocalPorts is not null)
                rule.LocalPorts = allow.LocalPorts;
            if (allow.Application is not null)
                rule.ApplicationName = allow.Application;
            if (allow.ServiceName is not null)
                rule.serviceName = allow.ServiceName;
            if (allow.PackageSid is not null)
            {
                // Without the package condition the rule would apply to every program.
                if (rule is not INetFwRule3 rule3)
                    throw new NotSupportedException("Windows Firewall cannot limit a rule to an app package.");
                rule3.LocalAppPackageId = allow.PackageSid;
            }
            if (allow.RemoteAddresses is not null)
                rule.RemoteAddresses = allow.RemoteAddresses;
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
        private const string OUTBOUND_RULE_NAME = RULE_PREFIX + " Out";

        // Allows everything: the outbound rule, what Disabled mode mirrors inbound, and the inbound fallback when Windows
        // Firewall rejects one of the inbound permissions.
        private static readonly InboundAllow AllowAll = new(null, null, null, NET_FW_IP_PROTOCOL_ANY, null, null);

        // Inbound permissions Windows Firewall rejected since the set last changed. They are not tried again on every
        // check (which would fill the log); the inbound fallback stands in for them.
        private static readonly HashSet<InboundAllow> RejectedInbound = new();

        private sealed record WantedRule(string Name, NET_FW_RULE_DIRECTION_ Direction, InboundAllow Spec);

        // A rule's name identifies what it allows, so that a rule still wanted is kept as it is rather than recreated.
        internal static string InboundRuleName(InboundAllow allow, bool edgeTraversal)
        {
            // A string array: on .NET Framework, string.Join over objects returns "" when the first one is null.
            string key = string.Join("\u001f", new[]
            {
                allow.Application ?? string.Empty, allow.ServiceName ?? string.Empty, allow.PackageSid ?? string.Empty,
                allow.Protocol.ToString(System.Globalization.CultureInfo.InvariantCulture),
                allow.LocalPorts ?? string.Empty, allow.RemoteAddresses ?? string.Empty, edgeTraversal ? "edge" : "noedge"
            });
            using var sha = System.Security.Cryptography.SHA256.Create();
            byte[] hash = sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes(key));
            var sb = new System.Text.StringBuilder(RULE_PREFIX + " In [", RULE_PREFIX.Length + 22);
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

        // Whether a rule in Windows Firewall still allows exactly what StrongWall wants, and nothing more: a rule changed
        // by someone else is replaced.
        private static bool RuleMatches(INetFwRule rule, WantedRule wanted)
        {
            try
            {
                const int ALL_PROFILES = (int)NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PRIVATE | (int)NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_PUBLIC | (int)NET_FW_PROFILE_TYPE2_.NET_FW_PROFILE2_DOMAIN;
                InboundAllow spec = wanted.Spec;
                if ((rule.Direction != wanted.Direction) || (rule.Action != NET_FW_ACTION_.NET_FW_ACTION_ALLOW) || !rule.Enabled
                    || ((rule.Profiles & ALL_PROFILES) != ALL_PROFILES) || !string.Equals(rule.Grouping, "StrongWall", StringComparison.Ordinal)
                    || (rule.Protocol != spec.Protocol))
                    return false;
                if ((wanted.Direction == NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN) && (rule.EdgeTraversal != AllowEdgeTraversal))
                    return false;
                if (!string.Equals(Norm(rule.ApplicationName, false), Norm(spec.Application, false), StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(Norm(rule.serviceName, false), Norm(spec.ServiceName, false), StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(Norm(rule.RemoteAddresses, true), Norm(spec.RemoteAddresses, true), StringComparison.OrdinalIgnoreCase))
                    return false;
                if (((spec.Protocol == (int)Protocol.TCP) || (spec.Protocol == (int)Protocol.UDP))
                    && !string.Equals(Norm(rule.LocalPorts, true), Norm(spec.LocalPorts, true), StringComparison.OrdinalIgnoreCase))
                    return false;
                string? package = (rule is INetFwRule3 rule3) ? rule3.LocalAppPackageId : null;
                return string.Equals(Norm(package, false), Norm(spec.PackageSid, false), StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        private static INetFwRule CreateRule(WantedRule wanted)
        {
            if (wanted.Direction == NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_OUT)
                return CreateFwRule(wanted.Name, NET_FW_ACTION_.NET_FW_ACTION_ALLOW, NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_OUT);
            return CreateInboundRule(wanted.Name, wanted.Spec);
        }

        // Brings StrongWall's Windows Firewall rules in line with what it allows: one outbound rule allowing everything
        // (StrongWall filters outbound traffic itself) and, inbound, one rule per permission StrongWall grants, so that
        // Windows Firewall keeps blocking every other unsolicited inbound connection. Rules that are still wanted and
        // unchanged are kept; new rules are added before the rules they replace are removed, so no permission is missing in
        // between. If Windows Firewall rejects a permission, an inbound rule allowing everything is added in its place, as
        // before mirroring, rather than break the program. Changing nothing when nothing differs also means our own changes
        // cannot set off an endless loop through the event watcher.
        private static void DisableMpsSvc()
        {
            try
            {
                INetFwPolicy2 fwPolicy2 = GetFwPolicy2();

                // Disable Windows Firewall notifications
                MpsNotificationsDisable(fwPolicy2, true);

                var wanted = new Dictionary<string, WantedRule>(StringComparer.Ordinal)
                {
                    [OUTBOUND_RULE_NAME] = new WantedRule(OUTBOUND_RULE_NAME, NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_OUT, AllowAll)
                };
                string fallbackName = InboundRuleName(AllowAll, AllowEdgeTraversal);
                bool replaceInbound = DesiredInbound is not null;
                if (replaceInbound)
                {
                    foreach (InboundAllow allow in DesiredInbound!)
                    {
                        InboundAllow spec = RejectedInbound.Contains(allow) ? AllowAll : allow;
                        string name = InboundRuleName(spec, AllowEdgeTraversal);
                        wanted[name] = new WantedRule(name, NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN, spec);
                    }
                }

                // Sort the existing rules into those to keep and those to remove. Until the service has told us its
                // inbound permissions, inbound rules of the previous run stay, so that a restart of the service does not
                // cut connections they allow.
                INetFwRules rules = fwPolicy2.Rules;
                var present = new HashSet<string>(StringComparer.Ordinal);
                var keep = new HashSet<string>(StringComparer.Ordinal);
                var keepInbound = new HashSet<string>(StringComparer.Ordinal);
                var remove = new List<string>();
                foreach (INetFwRule rule in rules)
                {
                    string ruleName;
                    try { ruleName = rule.Name; } catch { continue; }
                    if (string.IsNullOrEmpty(ruleName) || (ruleName.IndexOf("StrongWall", StringComparison.Ordinal) < 0))
                        continue;

                    bool duplicate = !present.Add(ruleName);
                    if (wanted.TryGetValue(ruleName, out WantedRule? w))
                    {
                        if (!duplicate && RuleMatches(rule, w))
                        {
                            keep.Add(ruleName);
                            continue;
                        }
                        Utils.Log($"The Windows Firewall rule '{ruleName}' was changed outside StrongWall; restoring it.", Utils.LOG_ID_SERVICE);
                    }
                    if (!replaceInbound && !wanted.ContainsKey(ruleName))
                    {
                        bool inbound;
                        try { inbound = rule.Direction == NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN; } catch { inbound = false; }
                        if (inbound)
                        {
                            keepInbound.Add(ruleName);
                            continue;
                        }
                    }
                    remove.Add(ruleName);
                }
                // Removing a name may remove every rule with that name (earlier versions gave their inbound and outbound
                // rules the same name). Names of inbound rules that must stay are not removed; a kept rule whose name is
                // removed is added again afterwards.
                remove.RemoveAll(keepInbound.Contains);
                foreach (string name in remove)
                    keep.Remove(name);

                bool allowAll = false;
                void Add(WantedRule w)
                {
                    try
                    {
                        rules.Add(CreateRule(w));
                    }
                    catch (Exception e)
                    {
                        if ((w.Direction != NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN) || (w.Spec == AllowAll))
                            throw;
                        RejectedInbound.Add(w.Spec);
                        Utils.Log($"Windows Firewall rejected the inbound rule for {w.Spec.Application ?? w.Spec.ServiceName ?? w.Spec.PackageSid ?? "*"}; allowing all inbound traffic in Windows Firewall instead. For details see next log entry.", Utils.LOG_ID_SERVICE);
                        Utils.LogException(e, Utils.LOG_ID_SERVICE);
                        allowAll = true;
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

                if (allowAll && !wanted.ContainsKey(fallbackName))
                    rules.Add(CreateRule(new WantedRule(fallbackName, NET_FW_RULE_DIRECTION_.NET_FW_RULE_DIR_IN, AllowAll)));
            }
            catch (Exception e)
            {
                Utils.LogException(e, Utils.LOG_ID_SERVICE);
            }
        }

        private static void RestoreMpsSvc()
        {
            try
            {
                INetFwPolicy2 fwPolicy2 = GetFwPolicy2();

                // Enable Windows Firewall notifications
                MpsNotificationsDisable(fwPolicy2, false);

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

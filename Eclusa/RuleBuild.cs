using System;
using System.Collections.Generic;
using System.Globalization;
using Eclusa.DatabaseClasses;
using Eclusa.Utilities;

namespace Eclusa
{
    /// <summary>One filter's ICMP condition at the ICMP error layers: the type is one of <see cref="Types"/> and the code one of <see cref="Codes"/> (every code when null).</summary>
    internal sealed record IcmpGroup(byte[] Types, byte[]? Codes);

    /// <summary>A remote or local address of a rule: a keyword (LocalSubnet, DefaultGateway, DNS) or an address with its prefix.</summary>
    internal readonly struct AddressItem
    {
        public AddressItem(string keyword) { Keyword = keyword; Mask = null; }
        public AddressItem(IpAddrMask mask) { Keyword = null; Mask = mask; }

        public string? Keyword { get; }
        public IpAddrMask? Mask { get; }
    }

    /// <summary>What a rule's strings allow, read once before any filter is built (<see cref="RuleBuild.Read"/>). Null means no restriction.</summary>
    internal sealed class RuleConditions
    {
        /// <summary>False when nothing of the rule may be installed: a permit whose restriction could not be read.</summary>
        public bool Install { get; set; } = true;
        public List<string> Problems { get; } = new();
        public List<AddressItem>? RemoteAddresses { get; set; }
        public List<AddressItem>? LocalAddresses { get; set; }
        public List<(ushort Min, ushort Max)>? LocalPorts { get; set; }
        public List<(ushort Min, ushort Max)>? RemotePorts { get; set; }
        /// <summary>A block whose protocol could not be read: it covers every protocol.</summary>
        public bool AnyProtocol { get; set; }
        /// <summary>The ICMP types, for the ALE layers, which cannot match the code.</summary>
        public List<byte>? IcmpTypes { get; set; }
        /// <summary>The ICMP types and codes, one filter per group, for the ICMP error layers.</summary>
        public List<IcmpGroup>? IcmpGroups { get; set; }
    }

    /// <summary>
    /// The one reading of a rule's strings (ports, addresses, ICMP types and codes, protocol) into filter conditions. Every
    /// entry that cannot be read is a problem, never skipped in silence: a permit that cannot be read as written is not
    /// installed (what it would allow is not what was meant), and a block drops the restriction it cannot read, so that it
    /// covers more, never less. Only a permit's addresses are read one by one: an address that cannot be read is dropped,
    /// which only narrows it.
    /// </summary>
    internal static class RuleBuild
    {
        private const int MAX_SHOWN = 64;

        private static string Shown(string entry) => (entry.Length <= MAX_SHOWN) ? entry : (entry.Substring(0, MAX_SHOWN) + "...");

        /// <summary>Whether a whole field means "no restriction": empty, or only "*".</summary>
        private static bool IsUnrestricted(string? field) => Utils.IsNullOrEmpty(field) || (field.Trim() == "*");

        /// <summary>Ports and port ranges separated by commas: "80", "1000-2000" (a reversed range is turned round). Empty entries are skipped, but at least one is needed.</summary>
        internal static bool TryParsePorts(string field, out List<(ushort Min, ushort Max)> ports, out string? bad)
        {
            ports = new List<(ushort, ushort)>();
            bad = null;
            foreach (string raw in field.Split(','))
            {
                string entry = raw.Trim();
                if (entry.Length == 0)
                    continue;
                string[] ends = entry.Split('-');
                if ((ends.Length > 2) || !TryPort(ends[0].Trim(), out ushort min))
                {
                    bad = entry;
                    return false;
                }
                ushort max = min;
                if ((ends.Length == 2) && !TryPort(ends[1].Trim(), out max))
                {
                    bad = entry;
                    return false;
                }
                ports.Add((min <= max) ? (min, max) : (max, min));
            }
            if (ports.Count == 0)
            {
                bad = field;
                return false;
            }
            return true;
        }

        private static bool TryPort(string s, out ushort port)
        {
            return ushort.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out port);
        }

        /// <summary>ICMP entries separated by commas: "T" or "T:*" (every code) or "T:C", with T and C from 0 to 255.</summary>
        internal static bool TryParseIcmp(string field, out List<(byte Type, byte? Code)> entries, out string? bad)
        {
            entries = new List<(byte, byte?)>();
            bad = null;
            foreach (string raw in field.Split(','))
            {
                string entry = raw.Trim();
                if (entry.Length == 0)
                    continue;
                string[] parts = entry.Split(':');
                if ((parts.Length > 2) || !TryByte(parts[0].Trim(), out byte type))
                {
                    bad = entry;
                    return false;
                }
                byte? code = null;
                if (parts.Length == 2)
                {
                    string c = parts[1].Trim();
                    if (c != "*")
                    {
                        if (!TryByte(c, out byte value))
                        {
                            bad = entry;
                            return false;
                        }
                        code = value;
                    }
                }
                entries.Add((type, code));
            }
            if (entries.Count == 0)
            {
                bad = field;
                return false;
            }
            return true;
        }

        private static bool TryByte(string s, out byte value)
        {
            return byte.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out value);
        }

        /// <summary>
        /// The ICMP entries as filters for the ICMP error layers, where all the types of a filter share its codes: the types
        /// with the same codes go together, in the order they first appear. The groups allow exactly the pairs listed.
        /// </summary>
        internal static List<IcmpGroup> GroupIcmp(IReadOnlyList<(byte Type, byte? Code)> entries)
        {
            var order = new List<byte>();
            var codesOf = new Dictionary<byte, SortedSet<byte>?>();
            foreach ((byte type, byte? code) in entries)
            {
                if (!codesOf.TryGetValue(type, out SortedSet<byte>? codes))
                {
                    order.Add(type);
                    codes = (code is null) ? null : new SortedSet<byte>();
                    codesOf[type] = codes;
                }
                if (codes is null)
                    continue;           // every code already
                if (code is byte c)
                    codes.Add(c);
                else
                    codesOf[type] = null;
            }

            var groups = new List<(List<byte> Types, SortedSet<byte>? Codes)>();
            foreach (byte type in order)
            {
                SortedSet<byte>? codes = codesOf[type];
                int i = groups.FindIndex(g => (g.Codes is null) ? (codes is null) : ((codes is not null) && g.Codes.SetEquals(codes)));
                if (i < 0)
                    groups.Add((new List<byte> { type }, codes));
                else
                    groups[i].Types.Add(type);
            }

            var result = new List<IcmpGroup>(groups.Count);
            foreach (var g in groups)
                result.Add(new IcmpGroup(g.Types.ToArray(), g.Codes is null ? null : new List<byte>(g.Codes).ToArray()));
            return result;
        }

        internal static bool IsAddressKeyword(string token)
        {
            return string.Equals(token, RuleDef.LOCALSUBNET_ID, StringComparison.Ordinal)
                || string.Equals(token, "DefaultGateway", StringComparison.Ordinal)
                || string.Equals(token, "DNS", StringComparison.Ordinal);
        }

        private static bool TryAddress(string token, out AddressItem item)
        {
            item = default;
            if (IsAddressKeyword(token))
            {
                item = new AddressItem(token);
                return true;
            }
            try
            {
                item = new AddressItem(IpAddrMask.Parse(token));
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static bool IsKnownProtocol(Protocol p)
        {
            return (p == Protocol.Any) || (p == Protocol.TcpUdp) || (((int)p >= 0) && ((int)p <= 255));
        }

        private static bool AllowsIcmp(Protocol p)
        {
            return (p == Protocol.ICMPv4) || (p == Protocol.ICMPv6) || (p == Protocol.Any);
        }

        /// <summary>Reads a rule. Problems name the field and the entry; the caller logs them.</summary>
        internal static RuleConditions Read(RuleDef r)
        {
            var c = new RuleConditions();
            bool permit = r.Action == RuleAction.Allow;

            void Refused(string problem)
            {
                c.Problems.Add(problem + (permit ? "; the permission is not installed" : string.Empty));
                if (permit)
                    c.Install = false;
            }

            // A user exception is for particular programs: one that names none would apply to every program. Only the
            // service's own special exceptions for every program (ICMP) are marked as such.
            if ((r.Category == FilterGroup.User) && !r.ForEveryProgram && !RuleDef.NamesProgram(r))
            {
                c.Problems.Add("it names no program, so it would apply to every program; it is not installed");
                c.Install = false;
            }

            // Windows Firewall cannot limit a service's rule to a user, and Eclusa makes none: such a permit could only
            // be copied there wider than it is here.
            if (permit && !Utils.IsNullOrEmpty(r.ServiceName) && !Utils.IsNullOrEmpty(r.LocalUserSid))
                Refused("it names both a service and a user");

            if (!IsKnownProtocol(r.Protocol))
            {
                if (permit)
                    Refused(FormattableString.Invariant($"protocol {(int)r.Protocol} is not a protocol"));
                else
                {
                    c.AnyProtocol = true;
                    c.Problems.Add(FormattableString.Invariant($"protocol {(int)r.Protocol} is not a protocol; the block now covers every protocol"));
                }
            }

            c.LocalPorts = ReadPorts(r.LocalPorts, "local", c, permit, Refused);
            c.RemotePorts = ReadPorts(r.RemotePorts, "remote", c, permit, Refused);

            if (!IsUnrestricted(r.IcmpTypesAndCodes))
            {
                string field = r.IcmpTypesAndCodes!;
                if (!AllowsIcmp(r.Protocol) && !c.AnyProtocol)
                {
                    if (permit)
                        Refused($"ICMP types \"{Shown(field.Trim())}\" are given for a protocol other than ICMP");
                    else
                        c.Problems.Add($"ICMP types \"{Shown(field.Trim())}\" are given for a protocol other than ICMP; the block now covers every ICMP type");
                }
                else if (!TryParseIcmp(field, out List<(byte Type, byte? Code)> entries, out string? bad))
                {
                    if (permit)
                        Refused($"ICMP entry \"{Shown(bad!)}\" cannot be read");
                    else
                        c.Problems.Add($"ICMP entry \"{Shown(bad!)}\" cannot be read; the block now covers every ICMP type");
                }
                else
                {
                    var types = new List<byte>();
                    foreach ((byte type, byte? _) in entries)
                    {
                        if (!types.Contains(type))
                            types.Add(type);
                    }
                    c.IcmpTypes = types;
                    c.IcmpGroups = GroupIcmp(entries);
                }
            }

            c.RemoteAddresses = ReadAddresses(r.RemoteAddresses, "remote", c, permit);
            c.LocalAddresses = ReadAddresses(r.LocalAddresses, "local", c, permit);
            return c;
        }

        private static List<(ushort, ushort)>? ReadPorts(string? field, string which, RuleConditions c, bool permit, Action<string> refused)
        {
            if (IsUnrestricted(field))
                return null;
            if (TryParsePorts(field!, out List<(ushort, ushort)> ports, out string? bad))
                return ports;
            if (permit)
                refused($"{which} port \"{Shown(bad!.Trim())}\" cannot be read");
            else
                c.Problems.Add($"{which} port \"{Shown(bad!.Trim())}\" cannot be read; the block now covers every {which} port");
            return null;
        }

        private static List<AddressItem>? ReadAddresses(string? field, string which, RuleConditions c, bool permit)
        {
            if (IsUnrestricted(field))
                return null;

            var items = new List<AddressItem>();
            foreach (string raw in field!.Split(','))
            {
                string token = raw.Trim();
                if (token.Length == 0)
                    continue;
                if (TryAddress(token, out AddressItem item))
                {
                    items.Add(item);
                    continue;
                }
                if (!permit)
                {
                    c.Problems.Add($"{which} address \"{Shown(token)}\" cannot be read; the block now covers every {which} address");
                    return null;
                }
                c.Problems.Add($"{which} address \"{Shown(token)}\" cannot be read and is left out");
            }
            if (items.Count == 0)
            {
                if (permit)
                {
                    c.Problems.Add($"no {which} address can be read; the permission is not installed");
                    c.Install = false;
                    return items;
                }
                c.Problems.Add($"no {which} address can be read; the block now covers every {which} address");
                return null;
            }
            return items;
        }

        /// <summary>
        /// The filters a rule gets at an ICMP error layer: one per ICMP group, one without an ICMP condition when it lists
        /// none, and none when it has ports, which share the ICMP type and code keys at those layers (ICMP has no ports).
        /// </summary>
        internal static IReadOnlyList<IcmpGroup?> IcmpErrorLayerFilters(RuleConditions c)
        {
            if ((c.LocalPorts is not null) || (c.RemotePorts is not null))
                return Array.Empty<IcmpGroup?>();
            if (c.IcmpGroups is null)
                return new IcmpGroup?[] { null };
            return c.IcmpGroups.ToArray();
        }

        /// <summary>The first rule of a database that cannot be read as written, or null: a database with one is not used.</summary>
        internal static string? FirstProblem(AppDatabase db)
        {
            foreach (Application app in db.KnownApplications)
            {
                foreach (SubjectIdentity id in app.Components)
                {
                    switch (id.Policy)
                    {
                        case RuleListPolicy list:
                            foreach (RuleDef rule in list.Rules)
                            {
                                RuleConditions c = Read(rule);
                                if (c.Problems.Count != 0)
                                    return $"{app.Name}, rule '{rule.Name}': {c.Problems[0]}";
                            }
                            break;
                        case TcpUdpPolicy ports:
                            foreach (string? field in new[] { ports.AllowedLocalTcpListenerPorts, ports.AllowedLocalUdpListenerPorts, ports.AllowedRemoteTcpConnectPorts, ports.AllowedRemoteUdpConnectPorts })
                            {
                                if (!IsUnrestricted(field) && !TryParsePorts(field!, out _, out string? bad))
                                    return $"{app.Name}: port \"{Shown(bad!.Trim())}\" cannot be read";
                            }
                            break;
                    }
                }
            }
            return null;
        }
    }

    /// <summary>Logs each rule problem once while the service runs: they repeat on every rebuild, and the log is capped in size.</summary>
    internal sealed class RuleProblemLog
    {
        internal const int CAPACITY = 256;
        internal const string FULL = "Further rule problems are not logged until the service restarts.";

        private readonly HashSet<string> _Logged = new(StringComparer.Ordinal);
        private bool _FullTold;

        /// <summary>The lines to log for <paramref name="line"/>: itself the first time, the notice once when full, else none.</summary>
        internal IReadOnlyList<string> ToLog(string line)
        {
            lock (_Logged)
            {
                if (_Logged.Contains(line))
                    return Array.Empty<string>();
                if (_Logged.Count >= CAPACITY)
                {
                    if (_FullTold)
                        return Array.Empty<string>();
                    _FullTold = true;
                    return new[] { FULL };
                }
                _Logged.Add(line);
                return new[] { line };
            }
        }
    }
}

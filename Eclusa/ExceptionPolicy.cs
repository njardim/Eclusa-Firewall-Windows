using System;
using System.Linq;
using System.Collections.Generic;
using System.Runtime.Serialization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace Eclusa
{
    public class ExceptionPolicyConverter : PolymorphicJsonConverter<ExceptionPolicy>
    {
        public override string DiscriminatorPropertyName => "PolicyType";

        public override ExceptionPolicy? DeserializeDerived(ref Utf8JsonReader reader, int discriminator)
        {
            var ret = (PolicyType)discriminator switch
            {
                PolicyType.HardBlock => (ExceptionPolicy?)JsonSerializer.Deserialize<HardBlockPolicy>(ref reader, SourceGenerationContext.Default.HardBlockPolicy),
                PolicyType.Unrestricted => (ExceptionPolicy?)JsonSerializer.Deserialize<UnrestrictedPolicy>(ref reader, SourceGenerationContext.Default.UnrestrictedPolicy),
                PolicyType.TcpUdpOnly => (ExceptionPolicy?)JsonSerializer.Deserialize<TcpUdpPolicy>(ref reader, SourceGenerationContext.Default.TcpUdpPolicy),
                PolicyType.RuleList => (ExceptionPolicy?)JsonSerializer.Deserialize<RuleListPolicy>(ref reader, SourceGenerationContext.Default.RuleListPolicy),
                _ => throw new JsonException($"Tried to deserialize unsupported type with discriminator {(PolicyType)discriminator}."),
            };
            return ret;
        }

        public override void SerializeDerived(Utf8JsonWriter writer, ExceptionPolicy value, JsonSerializerOptions options)
        {
            switch (value)
            {
                case HardBlockPolicy typedVal:
                    JsonSerializer.Serialize<HardBlockPolicy>(writer, typedVal, SourceGenerationContext.Default.HardBlockPolicy); break;
                case UnrestrictedPolicy typedVal:
                    JsonSerializer.Serialize<UnrestrictedPolicy>(writer, typedVal, SourceGenerationContext.Default.UnrestrictedPolicy); break;
                case TcpUdpPolicy typedVal:
                    JsonSerializer.Serialize<TcpUdpPolicy>(writer, typedVal, SourceGenerationContext.Default.TcpUdpPolicy); break;
                case RuleListPolicy typedVal:
                    JsonSerializer.Serialize<RuleListPolicy>(writer, typedVal, SourceGenerationContext.Default.RuleListPolicy); break;
                default:
                    throw new JsonException($"Tried to serialize unsupported type {value.GetType()}.");
            }
        }
    }

    // TODO: Get rid of PolicyType and use type patterns instead
    public enum PolicyType
    {
        Invalid,
        HardBlock,
        Unrestricted,
        TcpUdpOnly,
        RuleList
    }


    // -----------------------------------------------------------------------

    [JsonConverter(typeof(ExceptionPolicyConverter))]
    [DataContract(Namespace = "Eclusa")]
    public abstract class ExceptionPolicy : ISerializable<ExceptionPolicy>
    {
        [JsonPropertyOrder(-1)]
        public abstract PolicyType PolicyType { get; }

        /// <summary>
        /// Whether a program with this policy and <paramref name="other"/> is allowed exactly what it is with this one alone.
        /// </summary>
        internal abstract bool Absorbs(ExceptionPolicy other);

        /// <summary>
        /// One policy that allows exactly what the two do together, or null if there is none: the two then stay separate
        /// exceptions. It never allows more than they do; in particular, what one of them gives only on the local network
        /// does not reach the Internet because the other gives something else there.
        /// </summary>
        internal static ExceptionPolicy? Union(ExceptionPolicy a, ExceptionPolicy b)
        {
            if (a.Absorbs(b))
                return a;
            if (b.Absorbs(a))
                return b;
            if ((a is TcpUdpPolicy tcpUdpA) && (b is TcpUdpPolicy tcpUdpB) && (tcpUdpA.LocalNetworkOnly == tcpUdpB.LocalNetworkOnly))
                return TcpUdpPolicy.JoinPorts(tcpUdpA, tcpUdpB);
            if ((a is RuleListPolicy rulesA) && (b is RuleListPolicy rulesB))
                return new RuleListPolicy { Rules = rulesA.Rules.Concat(rulesB.Rules).ToList() };
            return null;
        }

        public JsonTypeInfo<ExceptionPolicy> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.ExceptionPolicy;
        }
    }

    // -----------------------------------------------------------------------

    [DataContract(Namespace = "Eclusa")]
    public class HardBlockPolicy : ExceptionPolicy
    {
        public static HardBlockPolicy Instance { get; } = new HardBlockPolicy();

        public override PolicyType PolicyType => PolicyType.HardBlock;

        // The filters of a block weigh more than those of what is allowed to the same program (GetRulesForException).
        internal override bool Absorbs(ExceptionPolicy other) => true;
    }

    // -----------------------------------------------------------------------

    [DataContract(Namespace = "Eclusa")]
    public class UnrestrictedPolicy : ExceptionPolicy
    {
        public override PolicyType PolicyType => PolicyType.Unrestricted;

        [DataMember(EmitDefaultValue = false)]
        public bool LocalNetworkOnly { get; set; }

        // A rule list can also block, so it stays as it is, beside this one.
        internal override bool Absorbs(ExceptionPolicy other) => other switch
        {
            UnrestrictedPolicy unrestricted => !LocalNetworkOnly || unrestricted.LocalNetworkOnly,
            TcpUdpPolicy tcpUdp => !LocalNetworkOnly || tcpUdp.LocalNetworkOnly,
            _ => false,
        };
    }

    // -----------------------------------------------------------------------

    [DataContract(Namespace = "Eclusa")]
    public class TcpUdpPolicy : ExceptionPolicy
    {
        public override PolicyType PolicyType => PolicyType.TcpUdpOnly;

        public TcpUdpPolicy() :
            this(unrestricted: false)
        { }

        // What an application the user allows gets by default: it connects out to any address and port, and receives
        // nothing it did not ask for (answers to its own connections always come back). Listening is a separate,
        // explicit choice.
        public static TcpUdpPolicy OutboundOnly()
        {
            return new TcpUdpPolicy() { AllowedRemoteTcpConnectPorts = "*", AllowedRemoteUdpConnectPorts = "*" };
        }

        public TcpUdpPolicy(bool unrestricted)
        {
            if (unrestricted)
            {
                AllowedRemoteTcpConnectPorts = "*";
                AllowedRemoteUdpConnectPorts = "*";
                AllowedLocalTcpListenerPorts = "*";
                AllowedLocalUdpListenerPorts = "*";
            }
        }

        [DataMember(EmitDefaultValue = false)]
        public bool LocalNetworkOnly { get; set; }

        [DataMember(EmitDefaultValue = false)]
        public string? AllowedRemoteTcpConnectPorts { get; set; }

        [DataMember(EmitDefaultValue = false)]
        public string? AllowedRemoteUdpConnectPorts { get; set; }

        [DataMember(EmitDefaultValue = false)]
        public string? AllowedLocalTcpListenerPorts { get; set; }

        [DataMember(EmitDefaultValue = false)]
        public string? AllowedLocalUdpListenerPorts { get; set; }

        internal override bool Absorbs(ExceptionPolicy other)
        {
            return (other is TcpUdpPolicy tcpUdp)
                && (!LocalNetworkOnly || tcpUdp.LocalNetworkOnly)
                && HasPorts(AllowedRemoteTcpConnectPorts, tcpUdp.AllowedRemoteTcpConnectPorts)
                && HasPorts(AllowedRemoteUdpConnectPorts, tcpUdp.AllowedRemoteUdpConnectPorts)
                && HasPorts(AllowedLocalTcpListenerPorts, tcpUdp.AllowedLocalTcpListenerPorts)
                && HasPorts(AllowedLocalUdpListenerPorts, tcpUdp.AllowedLocalUdpListenerPorts);
        }

        // Both must have the same LocalNetworkOnly.
        internal static TcpUdpPolicy JoinPorts(TcpUdpPolicy a, TcpUdpPolicy b)
        {
            return new TcpUdpPolicy
            {
                LocalNetworkOnly = a.LocalNetworkOnly,
                AllowedRemoteTcpConnectPorts = MergeStringList(a.AllowedRemoteTcpConnectPorts, b.AllowedRemoteTcpConnectPorts),
                AllowedRemoteUdpConnectPorts = MergeStringList(a.AllowedRemoteUdpConnectPorts, b.AllowedRemoteUdpConnectPorts),
                AllowedLocalTcpListenerPorts = MergeStringList(a.AllowedLocalTcpListenerPorts, b.AllowedLocalTcpListenerPorts),
                AllowedLocalUdpListenerPorts = MergeStringList(a.AllowedLocalUdpListenerPorts, b.AllowedLocalUdpListenerPorts),
            };
        }

        // Whether every port of the second list is in the first. A port inside a range of the first is not looked for:
        // the lists are then joined, which allows the same.
        private static bool HasPorts(string? list, string? ports)
        {
            string[] own = SplitPorts(list);
            return own.Contains("*") || SplitPorts(ports).All(port => own.Contains(port));
        }

        private static string[] SplitPorts(string? list)
        {
            return (list ?? string.Empty).Split(LIST_SEPARATORS, StringSplitOptions.RemoveEmptyEntries);
        }

        private static readonly char[] LIST_SEPARATORS = new[] { ',' };
        private static string? MergeStringList(string? str1, string? str2)
        {
            if (str1 == null)
                return str2;
            if (str2 == null)
                return str1;

            List<string> ports = SplitPorts(str1).Concat(SplitPorts(str2)).Distinct().ToList();
            if (ports.Contains("*"))
                return "*";

            ports.Sort(StringComparer.Ordinal);
            return string.Join(",", ports);
        }
    }


    // -----------------------------------------------------------------------

    [DataContract(Namespace = "Eclusa")]
    public class RuleListPolicy : ExceptionPolicy
    {
        public override PolicyType PolicyType => PolicyType.RuleList;

        [DataMember(EmitDefaultValue = false)]
        public List<RuleDef> Rules { get; set; } = new List<RuleDef>();

        // Only a list that has the same rules already, as when the same program is allowed again.
        internal override bool Absorbs(ExceptionPolicy other)
        {
            if (other is not RuleListPolicy list)
                return false;

            var own = new HashSet<string>(Rules.Select(Describe), StringComparer.Ordinal);
            return list.Rules.All(rule => own.Contains(Describe(rule)));
        }

        private static string Describe(RuleDef rule) => JsonSerializer.Serialize(rule, SourceGenerationContext.Default.RuleDef);
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Runtime.Serialization;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace StrongWall
{
    [DataContract(Namespace = "StrongWall")]
    public sealed class AutoLearnCandidate : ISerializable<AutoLearnCandidate>
    {
        [DataMember]
        public string AppPath { get; set; } = string.Empty;

        [DataMember]
        public uint ProcessId { get; set; }

        [DataMember]
        public Protocol Protocol { get; set; } = Protocol.Any;

        [DataMember]
        public RuleDirection Direction { get; set; } = RuleDirection.Out;

        [DataMember]
        public string RemoteIp { get; set; } = string.Empty;

        [DataMember]
        public int RemotePort { get; set; }

        [DataMember]
        public string LocalIp { get; set; } = string.Empty;

        [DataMember]
        public int LocalPort { get; set; }

        [DataMember]
        public bool IsListen { get; set; }

        [DataMember]
        public DateTime Timestamp { get; set; }

        // The application already has an exception, and this asks whether it may also accept connections from other
        // computers (Settings > General, "AutoLearn: also ask about incoming connections"). Otherwise this is the
        // first prompt for an application without an exception.
        [DataMember]
        public bool IsInboundRequest { get; set; }

        // AutoLearn asks once per application and session, and once more for an inbound request.
        internal string PromptKey => MakePromptKey(AppPath, IsInboundRequest);

        internal static string MakePromptKey(string appPath, bool isInboundRequest)
        {
            return isInboundRequest ? appPath + "\u0001in" : appPath;
        }

        [JsonConstructor]
        public AutoLearnCandidate()
        {
        }

        public JsonTypeInfo<AutoLearnCandidate> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.AutoLearnCandidate;
        }
    }

    internal sealed class AutoLearnSessionQueue
    {
        internal const int MaxPendingCandidates = 512;

        // A pending prompt together with the terminal-services session of the process that generated it.
        // A null or 0 (services) session means the prompt is not tied to an interactive session and may be
        // delivered to the controller of any session.
        private readonly struct PendingCandidate
        {
            internal readonly AutoLearnCandidate Candidate;
            internal readonly uint? OwnerSessionId;

            internal PendingCandidate(AutoLearnCandidate candidate, uint? ownerSessionId)
            {
                Candidate = candidate;
                OwnerSessionId = ownerSessionId;
            }

            internal bool IsDeliverableTo(uint? requesterSessionId)
            {
                return !requesterSessionId.HasValue
                    || !OwnerSessionId.HasValue
                    || (OwnerSessionId.Value == 0)
                    || (OwnerSessionId.Value == requesterSessionId.Value);
            }
        }

        private readonly object _sync = new();
        // FIFO order is preserved; a List (bounded by MaxPendingCandidates) allows per-session selective dequeue.
        private readonly List<PendingCandidate> _queue = new();
        private readonly HashSet<string> _seenAppPaths = new(StringComparer.OrdinalIgnoreCase);
        private bool _isActive;

        // Whether a prompt with this key (see AutoLearnCandidate.PromptKey) was queued since AutoLearn started. The
        // service accepts an Allow only for such a prompt.
        internal bool WasQueued(string promptKey)
        {
            lock (_sync)
            {
                return _isActive && _seenAppPaths.Contains(promptKey);
            }
        }

        internal bool IsActive
        {
            get
            {
                lock (_sync)
                {
                    return _isActive;
                }
            }
        }

        /// <summary>
        /// Number of pending prompts that a controller running in <paramref name="requesterSessionId"/> would receive
        /// (all pending prompts when the session is null).
        /// </summary>
        internal int CountPending(uint? requesterSessionId = null)
        {
            lock (_sync)
            {
                return CountPendingLocked(requesterSessionId);
            }
        }

        private int CountPendingLocked(uint? requesterSessionId)
        {
            int count = 0;
            for (int i = 0; i < _queue.Count; ++i)
            {
                if (_queue[i].IsDeliverableTo(requesterSessionId))
                    ++count;
            }
            return count;
        }

        internal void SetActive(bool active)
        {
            lock (_sync)
            {
                _isActive = active;
                _queue.Clear();
                _seenAppPaths.Clear();
            }
        }

        internal static bool IsIgnoredAddress(string? ipText, bool treatUnspecifiedAsIgnored)
        {
            if (string.IsNullOrWhiteSpace(ipText))
                return treatUnspecifiedAsIgnored;

            if (!IPAddress.TryParse(ipText, out IPAddress? addr))
                return false;

            if (IPAddress.IsLoopback(addr))
                return true;

            if (addr.IsIPv4MappedToIPv6 && IPAddress.IsLoopback(addr.MapToIPv4()))
                return true;

            if (treatUnspecifiedAsIgnored && (addr.Equals(IPAddress.Any) || addr.Equals(IPAddress.IPv6Any)))
                return true;

            return false;
        }

        // Whether a blocked attempt was about accepting connections from other computers: listening, or an inbound
        // connection to a listening socket.
        internal static bool IsInbound(AutoLearnCandidate candidate)
        {
            return candidate.IsListen || ((candidate.Direction & RuleDirection.In) != 0);
        }

        // What Allow adds to an application that already has TCP/UDP exceptions, for an inbound request: listening on
        // any port, and nothing else (connect ports stay as they are when merged). localNetworkOnly comes from the
        // existing exceptions, so that merging never widens a local-network-only exception to the internet.
        internal static TcpUdpPolicy CreateInboundPolicy(bool localNetworkOnly)
        {
            return new TcpUdpPolicy
            {
                LocalNetworkOnly = localNetworkOnly,
                AllowedLocalTcpListenerPorts = "*",
                AllowedLocalUdpListenerPorts = "*"
            };
        }

        // The exception that AutoLearn's Allow creates for an application the database does not know. It grants only
        // what the blocked attempt needed: outbound TCP/UDP for an outbound connection, and listening only when the
        // application tried to listen or an inbound connection to it was blocked. Before, Allow also opened every
        // listening port, exposing an application that only connects out to inbound connections from the network.
        internal static TcpUdpPolicy CreatePolicyForUnknownApp(AutoLearnCandidate candidate)
        {
            var policy = new TcpUdpPolicy
            {
                AllowedRemoteTcpConnectPorts = "*",
                AllowedRemoteUdpConnectPorts = "*"
            };

            if (IsInbound(candidate))
            {
                policy.AllowedLocalTcpListenerPorts = "*";
                policy.AllowedLocalUdpListenerPorts = "*";
            }

            return policy;
        }

        internal static bool TryCreateCandidate(
            FirewallLogWatcher.LogEntry? entry,
            string? selfExecutablePath,
            out AutoLearnCandidate? candidate)
        {
            candidate = null;
            if (entry is null)
                return false;

            // AutoLearn blocks like Normal mode, so a prompt is raised only for a connection (5157) or listen (5155)
            // attempt that was BLOCKED: the application is still waiting for the user's consent. Allowed events mean
            // an exception already lets the traffic through, so there is nothing to ask. Local bind notifications
            // (5158/5159) and raw packet drops (5152) carry no application decision and are ignored as well.
            bool isListen;
            switch (entry.Event)
            {
                case FirewallLogWatcher.EventLogEvent.BLOCKED_CONNECTION:
                    isListen = false;
                    break;
                case FirewallLogWatcher.EventLogEvent.BLOCKED_LISTEN:
                    isListen = true;
                    break;
                default:
                    return false;
            }

            string? appPath = entry.AppPath;
            if (Utils.IsNullOrEmpty(appPath))
                return false;

            if (string.Equals(appPath, "System", StringComparison.OrdinalIgnoreCase))
                return false;

            string fileName = Path.GetFileName(appPath);
            if (string.IsNullOrEmpty(fileName)
                || string.Equals(fileName, "svchost.exe", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (!string.IsNullOrEmpty(selfExecutablePath)
                && string.Equals(appPath, selfExecutablePath, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (isListen)
            {
                // Ignore listeners bound strictly to loopback (e.g. 127.0.0.1 / ::1 IPC sockets).
                if (IsIgnoredAddress(entry.LocalIp, treatUnspecifiedAsIgnored: false))
                    return false;
            }
            else
            {
                // Ignore loopback or unspecified remote addresses.
                if (IsIgnoredAddress(entry.RemoteIp, treatUnspecifiedAsIgnored: true))
                    return false;
            }

            candidate = new AutoLearnCandidate
            {
                AppPath = appPath,
                ProcessId = entry.ProcessId,
                Protocol = entry.Protocol,
                Direction = isListen ? RuleDirection.In : entry.Direction,
                RemoteIp = entry.RemoteIp ?? string.Empty,
                RemotePort = entry.RemotePort,
                LocalIp = entry.LocalIp ?? string.Empty,
                LocalPort = entry.LocalPort,
                IsListen = isListen,
                Timestamp = entry.Timestamp
            };
            return true;
        }

        internal bool TryEnqueue(AutoLearnCandidate candidate, uint? ownerSessionId = null)
        {
            if ((candidate is null) || Utils.IsNullOrEmpty(candidate.AppPath))
                return false;

            lock (_sync)
            {
                if (!_isActive)
                    return false;

                string key = candidate.PromptKey;
                if (_seenAppPaths.Contains(key))
                    return false;

                if (_queue.Count >= MaxPendingCandidates)
                    return false;

                _seenAppPaths.Add(key);
                _queue.Add(new PendingCandidate(candidate, ownerSessionId));
                return true;
            }
        }

        /// <summary>
        /// Removes and returns, in FIFO order, up to <paramref name="maxCount"/> prompts deliverable to a controller
        /// running in <paramref name="requesterSessionId"/>. Prompts owned by other interactive sessions stay queued
        /// for their own controller instead of being consumed by whichever controller polls first.
        /// </summary>
        internal AutoLearnCandidate[] DequeueBatch(int maxCount, uint? requesterSessionId, out int remainingForRequester)
        {
            remainingForRequester = 0;
            if (maxCount <= 0)
                return Array.Empty<AutoLearnCandidate>();

            lock (_sync)
            {
                if (!_isActive || (_queue.Count == 0))
                    return Array.Empty<AutoLearnCandidate>();

                var result = new List<AutoLearnCandidate>(Math.Min(maxCount, _queue.Count));
                int write = 0;
                for (int read = 0; read < _queue.Count; ++read)
                {
                    PendingCandidate item = _queue[read];
                    if ((result.Count < maxCount) && item.IsDeliverableTo(requesterSessionId))
                    {
                        result.Add(item.Candidate);
                        continue;
                    }

                    if (item.IsDeliverableTo(requesterSessionId))
                        ++remainingForRequester;

                    _queue[write++] = item;
                }
                _queue.RemoveRange(write, _queue.Count - write);
                return result.ToArray();
            }
        }
    }
}

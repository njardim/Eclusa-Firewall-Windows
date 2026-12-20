using System;
using System.Collections.Generic;
using StrongWall.Utilities;

namespace StrongWall
{
    /// <summary>
    /// The AutoLearn keys the service has issued. A key lets the one controller process that gave the password read the
    /// AutoLearn prompts of its session and, unless every Allow asks for the password, answer them with Allow without
    /// the password each time. It is accepted only from that process (by the client process id the kernel reports for
    /// the pipe, never one the message carries), in that session, and only until one of these happens:
    /// <see cref="Lifetime"/> passes from when the password was given, however much the key is used; the session
    /// locks, logs off or disconnects; the password changes; Lock; or AutoLearn ends. Then the next prompt asks for the
    /// password again, and giving it issues a new key with a new <see cref="Lifetime"/>. Starting AutoLearn always asks
    /// for the password, so every AutoLearn session begins with a new key. Kept in memory only. Thread-safe: the
    /// service thread checks keys while the SCM's thread revokes them when a session locks.
    /// </summary>
    internal sealed class AutoLearnKeys
    {
        // Starts every key, so that the service can tell a key from a password without checking the password: a stale or
        // revoked key the controller still sends must not count as a wrong password towards the cooldown. A password box
        // cannot produce the control character, so no password the user can type is taken for a key.
        internal const string Prefix = "\u0001alk:";

        // A key expires this long after it was issued, that is, after the password was given. Use does not extend it:
        // the user asked for the password again after a fixed window, which is enough to answer the prompts of a burst
        // of new programs.
        internal static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

        // One key per controller process; more than a few at once only happens with several sessions in AutoLearn.
        internal const int MaxKeys = 8;

        private const int KeyBytes = 32;

        private sealed class Grant
        {
            internal Grant(byte[] key, uint? sessionId, DateTime issuedUtc)
            {
                Key = key;
                SessionId = sessionId;
                IssuedUtc = issuedUtc;
            }

            internal readonly byte[] Key;
            internal readonly uint? SessionId;
            internal readonly DateTime IssuedUtc;
        }

        private readonly Dictionary<uint, Grant> Grants = new();

        internal static bool LooksLikeKey(string? value)
        {
            return (value is not null) && value.StartsWith(Prefix, StringComparison.Ordinal);
        }

        internal int Count
        {
            get
            {
                lock (Grants)
                    return Grants.Count;
            }
        }

        /// <summary>
        /// Issues a new key to <paramref name="processId"/> in <paramref name="sessionId"/>, replacing any key that process
        /// had. Beyond <see cref="MaxKeys"/>, the key issued first is revoked.
        /// </summary>
        internal string Issue(uint processId, uint? sessionId, DateTime nowUtc)
        {
            byte[] key = new byte[KeyBytes];
            using (var rng = System.Security.Cryptography.RandomNumberGenerator.Create())
                rng.GetBytes(key);

            lock (Grants)
            {
                RemoveExpired(nowUtc);
                Grants[processId] = new Grant(key, sessionId, nowUtc);
                while (Grants.Count > MaxKeys)
                {
                    uint oldest = 0;
                    DateTime oldestIssue = DateTime.MaxValue;
                    foreach (KeyValuePair<uint, Grant> g in Grants)
                    {
                        if (g.Value.IssuedUtc < oldestIssue)
                        {
                            oldest = g.Key;
                            oldestIssue = g.Value.IssuedUtc;
                        }
                    }
                    Grants.Remove(oldest);
                }
            }
            return Prefix + Convert.ToBase64String(key);
        }

        /// <summary>
        /// Whether <paramref name="key"/> is the live key of <paramref name="processId"/> in <paramref name="sessionId"/>.
        /// Checking a key never extends it. An expired key is revoked.
        /// </summary>
        internal bool Validate(string? key, uint? processId, uint? sessionId, DateTime nowUtc)
        {
            if (!LooksLikeKey(key) || (processId is null))
                return false;

            byte[] presented;
            try
            {
                presented = Convert.FromBase64String(key!.Substring(Prefix.Length));
            }
            catch (FormatException)
            {
                return false;
            }

            lock (Grants)
            {
                if (!Grants.TryGetValue(processId.Value, out Grant? grant))
                    return false;
                if (IsExpired(grant, nowUtc))
                {
                    Grants.Remove(processId.Value);
                    return false;
                }
                if (grant.SessionId != sessionId)
                    return false;
                return Pbkdf2.FixedTimeEquals(grant.Key, presented);
            }
        }

        /// <summary>Revokes the keys issued in <paramref name="sessionId"/>. True if there were any.</summary>
        internal bool RevokeSession(uint sessionId)
        {
            lock (Grants)
            {
                var revoked = new List<uint>();
                foreach (KeyValuePair<uint, Grant> g in Grants)
                {
                    if (g.Value.SessionId == sessionId)
                        revoked.Add(g.Key);
                }
                foreach (uint pid in revoked)
                    Grants.Remove(pid);
                return revoked.Count > 0;
            }
        }

        internal void Clear()
        {
            lock (Grants)
                Grants.Clear();
        }

        // A clock set back counts as expired too, rather than stretching the key's life.
        private static bool IsExpired(Grant grant, DateTime nowUtc)
        {
            TimeSpan age = nowUtc - grant.IssuedUtc;
            return (age < TimeSpan.Zero) || (age >= Lifetime);
        }

        private void RemoveExpired(DateTime nowUtc)
        {
            var expired = new List<uint>();
            foreach (KeyValuePair<uint, Grant> g in Grants)
            {
                if (IsExpired(g.Value, nowUtc))
                    expired.Add(g.Key);
            }
            foreach (uint pid in expired)
                Grants.Remove(pid);
        }
    }
}

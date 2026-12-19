using StrongWall.Utilities;
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;

namespace StrongWall
{
    internal class HostsFileManager : Disposable
    {
        [SuppressUnmanagedCodeSecurity]
        internal static class SafeNativeMethods
        {
            [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
            internal static extern uint DnsFlushResolverCache();
        }

        // Active system hosts file
        private readonly static string HOSTS_ACTIVE = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");
        // StrongWall's customized hosts file
        private readonly static string HOSTS_CUSTOM = Path.Combine(AppPaths.AppDataPath, "hosts.custom");
        // Backup copy of the system's original hosts file
        private readonly static string HOSTS_RESTORE = Path.Combine(AppPaths.AppDataPath, "hosts.restore");

        private readonly FileLocker FileLocker = new();

        internal HostsFileManager()
        {
            FileLocker.Lock(HOSTS_CUSTOM, FileAccess.Read, FileShare.Read);
            if (File.Exists(HOSTS_RESTORE))
                FileLocker.Lock(HOSTS_RESTORE, FileAccess.Read, FileShare.Read);
        }

        protected override void Dispose(bool disposing)
        {
            if (IsDisposed)
                return;

            if (disposing)
            {
                FileLocker.Dispose();
            }

            base.Dispose(disposing);
        }

        public bool LockSystemHostsFile
        {
            get => FileLocker.IsLocked(HOSTS_ACTIVE);
            set
            {
                if (value && File.Exists(HOSTS_ACTIVE))
                    FileLocker.Lock(HOSTS_ACTIVE, FileAccess.Read, FileShare.Read);
                else
                    FileLocker.Unlock(HOSTS_ACTIVE);
            }
        }

        public void UpdateCustomHostsSelfCopy(Stream newHostsStream)
        {
            // The blocklist may only block names. A downloaded list that sends any name to an address another host could
            // answer on would redirect that name for every program on the machine (DNS hijacking), however it was
            // signed, so the whole download is refused and the current list stays.
            Stream source = newHostsStream;
            if (!source.CanSeek)
            {
                var copy = new MemoryStream();
                source.CopyTo(copy);
                copy.Position = 0;
                source = copy;
            }
            long start = source.Position;
            using (var reader = new StreamReader(source, System.Text.Encoding.UTF8, true, 4096, leaveOpen: true))
            {
                if (!IsBlocklistOnly(reader, out int badLine))
                    throw new InvalidDataException($"Refusing the hosts list update: line {badLine} maps a name to an address that is not a blocking address.");
            }
            source.Position = start;

            // We keep a copy of the hosts file for ourself, so that
            // we can re-install it any time without a net connection.
            using var unlock = FileLocker.UnlockTemporarily(HOSTS_CUSTOM);
            using var afu = new AtomicFileUpdater(HOSTS_CUSTOM);
            using (var tempFileStream = new FileStream(afu.TemporaryFilePath, FileMode.Create, FileAccess.Write, FileShare.Read))
            {
                source.CopyTo(tempFileStream);
            }
            afu.Commit();
#if !DEBUG
            FilesystemProtection.EnsureFile(HOSTS_CUSTOM, UserAccess.None);
#endif

            if (IsCustomHostsAlreadyInstalled())
                InstallHostsFile(HOSTS_CUSTOM);
        }

        public static string GetCustomHostsHash()
        {
            if (File.Exists(HOSTS_CUSTOM))
                return Hasher.HashFile(HOSTS_CUSTOM);
            else
                return string.Empty;
        }

        private static bool IsCustomHostsPresent()
        {
            var file = new FileInfo(HOSTS_CUSTOM);
            return file.Exists && (file.Length != 0);
        }

        private static bool IsCustomHostsAlreadyInstalled()
        {
            return File.Exists(HOSTS_RESTORE);
        }

        public bool EnableCustomHostsFile()
        {
            try
            {
                if (!IsCustomHostsPresent())
                    return false;

                if (IsCustomHostsAlreadyInstalled())
                    return true;

                File.Copy(HOSTS_ACTIVE, HOSTS_RESTORE, true);
#if !DEBUG
                FilesystemProtection.EnsureFile(HOSTS_RESTORE, UserAccess.None);
#endif
                FileLocker.Lock(HOSTS_RESTORE, FileAccess.Read, FileShare.Read);

                InstallHostsFile(HOSTS_CUSTOM);
                return true;
            }
            catch
            {
                // We cannot leave HOSTS_RESTORE on disk as presence
                // is used as a persistent flag whether a custom hosts is installed or not.
                try
                {
                    FileLocker.Unlock(HOSTS_RESTORE);
                    File.Delete(HOSTS_RESTORE); // does not throw if the file already doesn't exist
                }
                catch { }

                return false;
            }
        }

        public bool DisableCustomHostsFile()
        {
            try
            {
                if (!IsCustomHostsAlreadyInstalled())
                    return true;

                InstallHostsFile(HOSTS_RESTORE);

                // We cannot leave HOSTS_RESTORE on disk as presence
                // is used as a persistent flag whether a custom hosts is installed or not.
                FileLocker.Unlock(HOSTS_RESTORE);
                File.Delete(HOSTS_RESTORE);

                return true;
            }
            catch
            {
                return false;
            }
        }

        private static void FlushDNSCache()
        {
            try { _ = SafeNativeMethods.DnsFlushResolverCache(); }
            catch {
                // Exceptions ignored on purpose
            }
        }

        private static readonly System.Net.IPAddress Ip6LocalNet = System.Net.IPAddress.Parse("fe00::");

        /// <summary>
        /// Whether a hosts entry's address can only block a name: the unspecified address (0.0.0.0, ::), loopback, the
        /// limited broadcast address, or the IPv6 multicast and fe00:: addresses of the standard header entries. Never an
        /// address another host can answer on.
        /// </summary>
        internal static bool IsBlockingAddress(string token)
        {
            if (!System.Net.IPAddress.TryParse(token, out System.Net.IPAddress? address))
                return false;
            // IPv4 only in plain dotted decimal: .NET also reads octal, hexadecimal and short forms ("0177.0.0.1",
            // "127.1"), which another parser of the hosts file could read as a different address.
            if ((address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                && !string.Equals(token, address.ToString(), StringComparison.Ordinal))
                return false;
            // Nor IPv4 written as IPv6 (::ffff:a.b.c.d): the standard entries never use it.
            if (address.IsIPv4MappedToIPv6)
                return false;
            if (address.Equals(System.Net.IPAddress.Any) || address.Equals(System.Net.IPAddress.IPv6Any)
                || System.Net.IPAddress.IsLoopback(address) || address.Equals(System.Net.IPAddress.Broadcast))
                return true;
            return (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
                && (address.IsIPv6Multicast || address.Equals(Ip6LocalNet));
        }

        // The address of a hosts line (its first token), or null for a blank or comment-only line.
        private static string? EntryAddress(string rawLine)
        {
            int commentIdx = rawLine.IndexOf('#');
            string content = ((commentIdx >= 0) ? rawLine.Substring(0, commentIdx) : rawLine).Trim();
            if (content.Length == 0)
                return null;
            int end = 0;
            while ((end < content.Length) && !char.IsWhiteSpace(content[end]))
                ++end;
            return content.Substring(0, end);
        }

        /// <summary>
        /// Whether every entry of a hosts list maps its names to a blocking address (<see cref="IsBlockingAddress"/>).
        /// <paramref name="badLine"/> is the 1-based number of the first entry that does not, or 0.
        /// </summary>
        internal static bool IsBlocklistOnly(TextReader reader, out int badLine)
        {
            badLine = 0;
            int lineNumber = 0;
            string? rawLine;
            while ((rawLine = reader.ReadLine()) is not null)
            {
                ++lineNumber;
                string? address = EntryAddress(rawLine);
                if ((address is not null) && !IsBlockingAddress(address))
                {
                    badLine = lineNumber;
                    return false;
                }
            }
            return true;
        }

        /// <summary>
        /// Writes the entries of a hosts list in compact form: comments and blank lines removed, whitespace normalized,
        /// duplicates dropped. Entries whose address is not a blocking address are dropped too, so that whatever is in
        /// StrongWall's copy, only blocking entries reach the system's hosts file.
        /// </summary>
        public static void CompactHostsStream(TextReader reader, TextWriter writer)
        {
            if (reader is null)
                throw new ArgumentNullException(nameof(reader));
            if (writer is null)
                throw new ArgumentNullException(nameof(writer));

            var seenEntries = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var sb = new System.Text.StringBuilder(128);

            string? rawLine;
            while ((rawLine = reader.ReadLine()) is not null)
            {
                int commentIdx = rawLine.IndexOf('#');
                ReadOnlySpan<char> span = (commentIdx >= 0)
                    ? rawLine.AsSpan(0, commentIdx).Trim()
                    : rawLine.AsSpan().Trim();

                if (span.IsEmpty)
                    continue;

                sb.Clear();
                bool prevWhitespace = false;
                for (int i = 0; i < span.Length; ++i)
                {
                    char c = span[i];
                    if (char.IsWhiteSpace(c))
                    {
                        if (!prevWhitespace)
                        {
                            sb.Append(' ');
                            prevWhitespace = true;
                        }
                    }
                    else
                    {
                        sb.Append(c);
                        prevWhitespace = false;
                    }
                }

                // Require at least an IP token and a hostname token separated by space, and a blocking address
                string normalized = sb.ToString();
                int firstSpace = normalized.IndexOf(' ');
                if (firstSpace <= 0)
                    continue;
                if (!IsBlockingAddress(normalized.Substring(0, firstSpace)))
                    continue;

                if (seenEntries.Add(normalized))
                {
                    writer.WriteLine(normalized);
                }
            }
        }

        private void InstallHostsFile(string sourcePath)
        {
            using var unlock = FileLocker.UnlockTemporarily(HOSTS_ACTIVE);
            using (var afu = new AtomicFileUpdater(HOSTS_ACTIVE))
            {
                if (string.Equals(sourcePath, HOSTS_CUSTOM, StringComparison.OrdinalIgnoreCase))
                {
                    var utf8NoBom = new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
                    using var srcStream = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read);
                    using var reader = new StreamReader(srcStream, System.Text.Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
                    using var dstStream = new FileStream(afu.TemporaryFilePath, FileMode.Create, FileAccess.Write, FileShare.None);
                    using var writer = new StreamWriter(dstStream, utf8NoBom);
                    CompactHostsStream(reader, writer);
                }
                else
                {
                    // Restore user's original hosts backup verbatim (preserving original comments and formatting)
                    File.Copy(sourcePath, afu.TemporaryFilePath, true);
                }
                afu.Commit();
            }

            // Important to only flush DNS cache after disposing afu above
            FlushDNSCache();
        }
    }
}

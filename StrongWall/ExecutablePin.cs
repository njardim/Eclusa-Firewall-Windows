using Microsoft.Win32;
using StrongWall.Windows;
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;

namespace StrongWall
{
    /// <summary>
    /// The program file an exception was granted to, for an executable in a folder that a standard user can write to.
    /// WFP filters match a program by its path only, so without a pin any program copied over that path (by malware
    /// running as the user, for example) would inherit the exception. With a pin, the service installs the exception's
    /// rules only while the file at that path is still the one the user allowed: signed by the same publisher (so that
    /// signed updates keep working) or, for an unsigned file, byte for byte the same.
    /// </summary>
    [DataContract(Namespace = "StrongWall")]
    public sealed class ExecutablePin
    {
        // The path the pin was taken for; a pin whose path differs from its exception's subject is taken again.
        [DataMember(EmitDefaultValue = false)]
        public string Path { get; set; } = string.Empty;

        // Subject of the certificate of a valid Authenticode signature, for a signed file.
        [DataMember(EmitDefaultValue = false)]
        public string? Signer { get; set; }

        // SHA-256 of the file, for an unsigned file.
        [DataMember(EmitDefaultValue = false)]
        public string? Sha256 { get; set; }

        // Neither Signer nor Sha256: the file did not exist when the exception was pinned, so no file matches.

        public bool IsSameAs(ExecutablePin? other)
        {
            return (other is not null)
                && string.Equals(Path, other.Path, StringComparison.OrdinalIgnoreCase)
                && string.Equals(Signer, other.Signer, StringComparison.Ordinal)
                && string.Equals(Sha256, other.Sha256, StringComparison.OrdinalIgnoreCase);
        }
    }

    internal static class ExecutablePins
    {
        private const int GENERIC_ALL = 0x10000000;
        private const int GENERIC_WRITE = 0x40000000;

        // On the file: changing its content, deleting or renaming it, or taking control of its permissions.
        private const FileSystemRights FileReplaceRights = FileSystemRights.WriteData | FileSystemRights.AppendData
            | FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

        // On a folder above it: deleting or renaming what it contains, or taking control of its permissions. Renaming
        // the folder itself (Delete) is checked on every folder but the root of the volume.
        private const FileSystemRights FolderReplaceRights = FileSystemRights.DeleteSubdirectoriesAndFiles
            | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

        private static readonly SecurityIdentifier[] TrustedSids =
        {
            new(WellKnownSidType.LocalSystemSid, null),
            new(WellKnownSidType.LocalServiceSid, null),
            new(WellKnownSidType.NetworkServiceSid, null),
            new(WellKnownSidType.BuiltinAdministratorsSid, null),
            new(WellKnownSidType.CreatorOwnerSid, null),
        };

        /// <summary>
        /// Accounts that only administrators, the system or a service control: SYSTEM, LocalService, NetworkService,
        /// Administrators, and per-service SIDs (NT SERVICE\..., including TrustedInstaller).
        /// </summary>
        internal static bool IsTrusted(SecurityIdentifier sid)
        {
            foreach (var trusted in TrustedSids)
            {
                if (sid.Equals(trusted))
                    return true;
            }
            return sid.Value.StartsWith("S-1-5-80-", StringComparison.Ordinal);
        }

        /// <summary>
        /// True if an account other than those of IsTrusted can replace the file at this path: it lies in a user
        /// profile, or the file or a folder above it is owned by such an account or grants it rights to modify, delete or
        /// rename it, or to change its permissions. When the permissions cannot be read, the answer is true: pinning a
        /// file that did not need it only costs a new consent after an unsigned update.
        /// </summary>
        internal static bool IsUserWritable(string path)
        {
            try
            {
                string full = System.IO.Path.GetFullPath(path);
                if (IsUnderUserProfiles(full))
                    return true;

                if (File.Exists(full) && GrantsUntrusted(File.GetAccessControl(full), FileReplaceRights))
                    return true;

                string? dir = System.IO.Path.GetDirectoryName(full);
                while (!string.IsNullOrEmpty(dir))
                {
                    string? parent = System.IO.Path.GetDirectoryName(dir);
                    bool isRoot = string.IsNullOrEmpty(parent);
                    if (Directory.Exists(dir))
                    {
                        FileSystemRights rights = isRoot ? FolderReplaceRights : (FolderReplaceRights | FileSystemRights.Delete);
                        if (GrantsUntrusted(Directory.GetAccessControl(dir), rights))
                            return true;
                    }
                    dir = parent;
                }
                return false;
            }
            catch
            {
                return true;
            }
        }

        internal static bool GrantsUntrusted(FileSystemSecurity security, FileSystemRights rights)
        {
            if ((security.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner) && !IsTrusted(owner))
                return true;

            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow)
                    continue;
                if ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0)
                    continue;
                if ((rule.IdentityReference is not SecurityIdentifier sid) || IsTrusted(sid))
                    continue;

                int granted = (int)rule.FileSystemRights;
                if ((granted & ((int)rights | GENERIC_WRITE | GENERIC_ALL)) != 0)
                    return true;
            }
            return false;
        }

        private static string? _profilesDirectory;

        private static bool IsUnderUserProfiles(string fullPath)
        {
            if (_profilesDirectory is null)
            {
                string dir = @"C:\Users";
                try
                {
                    if (Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", "ProfilesDirectory", null) is string value
                        && !string.IsNullOrWhiteSpace(value))
                    {
                        dir = Environment.ExpandEnvironmentVariables(value);
                    }
                }
                catch { }
                _profilesDirectory = dir.TrimEnd('\\') + "\\";
            }
            return fullPath.StartsWith(_profilesDirectory, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Subject of the signer of a valid embedded Authenticode signature, or null.</summary>
        internal static string? GetValidSigner(string path)
        {
            try
            {
                if (WinTrust.VerifyFileAuthenticode(path) != WinTrust.VerifyResult.SIGNATURE_VALID)
                    return null;
                using X509Certificate cert = X509Certificate.CreateFromSignedFile(path);
                return Utils.IsNullOrEmpty(cert.Subject) ? null : cert.Subject;
            }
            catch
            {
                return null;
            }
        }

        internal static string? HashSha256(string path)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var sha = SHA256.Create();
                return Utils.HexEncode(sha.ComputeHash(fs));
            }
            catch
            {
                return null;
            }
        }

        /// <summary>Pins the file now at <paramref name="path"/>: its signer if validly signed, otherwise its hash.</summary>
        internal static ExecutablePin Compute(string path)
        {
            var pin = new ExecutablePin { Path = path };
            if (!File.Exists(path))
                return pin;

            string? signer = GetValidSigner(path);
            if (signer is not null)
                pin.Signer = signer;
            else
                pin.Sha256 = HashSha256(path);
            return pin;
        }

        /// <summary>True if the file now at the pin's path is the one pinned. Reads the file.</summary>
        internal static bool Matches(ExecutablePin pin, string path)
        {
            if (!File.Exists(path))
                return false;
            if (pin.Signer is not null)
                return string.Equals(GetValidSigner(path), pin.Signer, StringComparison.Ordinal);
            if (pin.Sha256 is not null)
                return string.Equals(HashSha256(path), pin.Sha256, StringComparison.OrdinalIgnoreCase);
            return false;
        }

        /// <summary>
        /// Gives every allowing exception for an executable in a user-writable folder a pin of the file there now, and
        /// drops pins that no longer apply. An existing pin for the same path is kept, even if the file changed since:
        /// that is exactly the case it guards against. Blocks need no pin. Returns true if any exception changed.
        /// </summary>
        internal static bool EnsurePins(IEnumerable<FirewallExceptionV3> exceptions, Func<string, bool> isUserWritable, Func<string, ExecutablePin> compute)
        {
            bool changed = false;
            foreach (var ex in exceptions)
            {
                bool allows = (ex.Policy is not null) && (ex.Policy is not HardBlockPolicy);
                if (!allows || (ex.Subject is not ExecutableSubject exe) || (ex.Subject is ServiceSubject) || Utils.IsNullOrEmpty(exe.ExecutablePath))
                {
                    if (ex.Pin is not null)
                    {
                        ex.Pin = null;
                        changed = true;
                    }
                    continue;
                }

                string path = exe.ExecutablePath;
                if ((ex.Pin is not null) && string.Equals(ex.Pin.Path, path, StringComparison.OrdinalIgnoreCase))
                    continue;

                ExecutablePin? pin = isUserWritable(path) ? compute(path) : null;
                if ((pin is not null) || (ex.Pin is not null))
                {
                    ex.Pin = pin;
                    changed = true;
                }
            }
            return changed;
        }

        /// <summary>
        /// A pin arriving from a controller is kept only if the current configuration already has that same pin for the
        /// same path; any other is dropped, so that the service takes it itself from the file. A client thus cannot choose
        /// which file an exception is pinned to: an exception that comes without a pin, as one added again does, is pinned
        /// to the file at its path now; one that keeps its pin, as an edited one does, stays bound to the pinned file.
        /// </summary>
        internal static void SanitizeIncoming(IEnumerable<FirewallExceptionV3> incoming, IEnumerable<FirewallExceptionV3> current)
        {
            var known = new List<ExecutablePin>();
            foreach (var ex in current)
            {
                if (ex.Pin is not null)
                    known.Add(ex.Pin);
            }

            foreach (var ex in incoming)
            {
                if (ex.Pin is null)
                    continue;
                if (!known.Exists(k => k.IsSameAs(ex.Pin)))
                    ex.Pin = null;
            }
        }
    }
}

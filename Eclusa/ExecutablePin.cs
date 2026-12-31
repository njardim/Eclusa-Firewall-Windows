using Microsoft.Win32;
using Eclusa.Windows;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;

namespace Eclusa
{
    /// <summary>
    /// The program file an exception was granted to, for an executable others may replace (see ExecutablePins.NeedsPin).
    /// WFP filters match a program by its path only, so without a pin any program copied over that path (by malware
    /// running as the user, for example) would inherit the exception. With a pin, the service installs the exception's
    /// rules only while the file at that path is still the one the user allowed: for a signed file, signed by the same
    /// publisher through the same issuing CA and carrying the same program names in its version resource (so that signed
    /// updates keep working but another program of the same publisher does not), and for an unsigned file, or when the
    /// user asked for this exact file, byte for byte the same. A file that runs other programs' code (CodeRunnerPrograms)
    /// never takes the place of one that does not.
    /// </summary>
    public sealed class ExecutablePin
    {
        // The path the pin was taken for; a pin whose path differs from its exception's subject is taken again.
        public string Path { get; set; } = string.Empty;

        // Subject of the certificate of a valid Authenticode signature, for a signed file.
        public string? Signer { get; set; }

        // Issuer of that certificate (the CA that issued it). Null only in a pin taken before issuers were pinned.
        public string? Issuer { get; set; }

        // OriginalFilename and InternalName from the signed file's version resource, empty when it has none. A publisher
        // signs many programs: these tell its other programs (msbuild.exe for code.exe, say) from this one. Null only in a
        // pin taken before names were pinned.
        public string? OriginalName { get; set; }

        public string? InternalName { get; set; }

        // SHA-256 of the file, for an unsigned file or an exact pin.
        public string? Sha256 { get; set; }

        // The user asked for this exact file (FirewallExceptionV3.PinExactFile): pinned by its hash even if signed, so that
        // every update has to be allowed again.
        public bool Exact { get; set; }

        // The pinned file runs other programs' code (CodeRunnerPrograms): only then may a file that does match the pin.
        public bool CodeRunner { get; set; }

        // Neither Signer nor Sha256: the file did not exist when the exception was pinned, so no file matches.

        public bool IsSameAs(ExecutablePin? other)
        {
            return (other is not null)
                && string.Equals(Path, other.Path, StringComparison.OrdinalIgnoreCase)
                && string.Equals(Signer, other.Signer, StringComparison.Ordinal)
                && string.Equals(Issuer, other.Issuer, StringComparison.Ordinal)
                && string.Equals(OriginalName, other.OriginalName, StringComparison.OrdinalIgnoreCase)
                && string.Equals(InternalName, other.InternalName, StringComparison.OrdinalIgnoreCase)
                && string.Equals(Sha256, other.Sha256, StringComparison.OrdinalIgnoreCase)
                && (Exact == other.Exact)
                && (CodeRunner == other.CodeRunner);
        }
    }

    /// <summary>What is now at the path of a pinned exception.</summary>
    internal enum PinnedFile
    {
        Same,       // the file the exception was granted to
        Changed,    // another file
        Missing     // none
    }

    internal static class ExecutablePins
    {
        private const int GENERIC_ALL = 0x10000000;
        private const int GENERIC_WRITE = 0x40000000;

        // On the file: changing its content, deleting or renaming it, or taking control of its permissions.
        private const FileSystemRights FileReplaceRights = FileSystemRights.WriteData | FileSystemRights.AppendData
            | FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

        // On a folder above it: deleting or renaming what it contains, or taking control of its permissions. Renaming
        // the folder itself (Delete) is checked on every folder but the root of the volume, and so is putting something new
        // where the program was: creating files in its own folder, or folders in the ones above.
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
        /// True if an exception for this path must be pinned to the file there now. Only the folders where Windows keeps
        /// administrators' programs are exempt, and there only while nobody else can write to them. Anywhere else a standard
        /// user may be able to put another file at the path once the program is removed: by default, everyone can create
        /// folders in C:\ and C:\ProgramData. "System" (the kernel) is not a file, and a program on a drive or share that
        /// is not there now is pinned once it is: a pin of a missing file would block the program when it comes back.
        /// A path that is not plain (<see cref="IsPlain"/>) is always pinned, wherever it leads: the exemption reads a
        /// path as Windows rewrites it ("C:\Program Files.\x.exe" as "C:\Program Files\x.exe"), while the rule keeps it
        /// as written. The pin is then taken from the file the rule names (<see cref="FileAt"/>), or from none.
        /// </summary>
        internal static bool NeedsPin(string path)
        {
            if (string.Equals(path, "System", StringComparison.OrdinalIgnoreCase))
                return false;
            if (!IsPlain(path))
                return true;
            if (WildcardPathMatcher.IsInProgramOrWindowsFolder(path))
                return IsUserWritable(path);
            try
            {
                return Directory.Exists(System.IO.Path.GetPathRoot(path));
            }
            catch (Exception)
            {
                return true;
            }
        }

        /// <summary>
        /// A drive or share path that names the same file whether Windows rewrites it or not: Path.GetFullPath, which
        /// takes away "." and "..", a dot or space at the end of a name and doubled separators, leaves it as it is.
        /// </summary>
        internal static bool IsPlain(string path)
        {
            try
            {
                return Utils.IsPathFullyQualified(path) && string.Equals(System.IO.Path.GetFullPath(path), path, StringComparison.OrdinalIgnoreCase);
            }
            catch (Exception)
            {
                // A path that cannot even be read (a name too long, a character no file can have).
                return false;
            }
        }

        /// <summary>A program that runs other programs' code, by its name or by the file its rule names (<see cref="FileAt"/>).</summary>
        internal static bool IsCodeRunner(string path, string? file)
        {
            return CodeRunnerPrograms.IsKnownFileName(path) || ((file is not null) && CodeRunnerPrograms.Is(file));
        }

        internal static bool IsCodeRunner(string path) => IsCodeRunner(path, FileAt(path));

        /// <summary>
        /// The file a pin for an exception with this path is taken from and checked against: the one its rule names. The
        /// rule takes the path to its NT name (PathMapper, NativeNt) without rewriting it, so any path that is not plain
        /// is read through that name (\\?\GLOBALROOT\Device\…), never as .NET would read the string: "\Device\…" or
        /// "\SystemRoot\…" would be taken as a folder of the current drive, "C:\Program Files.\…" as Program Files.
        /// Null when the path has no NT name; the pin is then to no file, and the exception allows nothing.
        /// </summary>
        internal static string? FileAt(string path)
        {
            if (IsPlain(path))
                return path;
            try
            {
                string nt = PathMapper.Instance.ConvertPath(path.AsSpan(), PathFormat.NativeNt);
                return nt.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) ? @"\\?\GLOBALROOT" + nt : null;
            }
            catch (Exception)
            {
                return null;
            }
        }

        // The folder of a path, or null when the path cannot be read (Path.GetDirectoryName throws for a name too long or
        // a character no file can have).
        internal static string? DirectoryOf(string path)
        {
            try
            {
                return System.IO.Path.GetDirectoryName(path);
            }
            catch (Exception)
            {
                return null;
            }
        }

        /// <summary>
        /// True if an account other than those of IsTrusted can replace the file at this path: it lies in a user
        /// profile, or the file or a folder above it is owned by such an account or grants it rights to modify, delete or
        /// rename it, to change its permissions, or to create it again after it was removed. When the permissions cannot be
        /// read, the answer is true: pinning a file that did not need it only costs a new consent after an unsigned update.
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

                string? programFolder = System.IO.Path.GetDirectoryName(full);
                string? dir = programFolder;
                while (!string.IsNullOrEmpty(dir))
                {
                    string? parent = System.IO.Path.GetDirectoryName(dir);
                    bool isRoot = string.IsNullOrEmpty(parent);
                    if (Directory.Exists(dir))
                    {
                        FileSystemRights rights = FolderReplaceRights;
                        if (!isRoot)
                            rights |= FileSystemRights.Delete | ((dir == programFolder) ? FileSystemRights.CreateFiles : FileSystemRights.CreateDirectories);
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

        private static bool IsUnderUserProfiles(string fullPath)
        {
            return fullPath.StartsWith(WildcardPathMatcher.UserProfilesRoot + "\\", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Subject of the signer of a valid embedded Authenticode signature, or null.</summary>
        internal static string? GetValidSigner(string path)
        {
            return GetValidSignerAndIssuer(path)?.Subject;
        }

        /// <summary>Subject and issuer of the signer of a valid embedded Authenticode signature, or null.</summary>
        internal static (string Subject, string Issuer)? GetValidSignerAndIssuer(string path)
        {
            try
            {
                if (WinTrust.VerifyFileAuthenticode(path) != WinTrust.VerifyResult.SIGNATURE_VALID)
                    return null;
                using X509Certificate cert = X509Certificate.CreateFromSignedFile(path);
                return Utils.IsNullOrEmpty(cert.Subject) ? null : (cert.Subject, cert.Issuer ?? string.Empty);
            }
            catch
            {
                return null;
            }
        }

        /// <summary>OriginalFilename and InternalName from the version resource, trimmed; empty when missing.</summary>
        internal static (string OriginalName, string InternalName) GetVersionNames(string path)
        {
            try
            {
                FileVersionInfo info = FileVersionInfo.GetVersionInfo(path);
                return ((info.OriginalFilename ?? string.Empty).Trim(), (info.InternalName ?? string.Empty).Trim());
            }
            catch
            {
                return (string.Empty, string.Empty);
            }
        }

        /// <summary>
        /// Whether a signed file with these facts is the one a signer pin was taken for. Issuer and names are compared
        /// only when the pin has them (a pin taken before they were pinned has not, and is taken again while its file
        /// still matches: see EnsurePins).
        /// </summary>
        internal static bool SignerPinAccepts(ExecutablePin pin, string? subject, string? issuer, string originalName, string internalName)
        {
            return (pin.Signer is not null)
                && string.Equals(subject, pin.Signer, StringComparison.Ordinal)
                && ((pin.Issuer is null) || string.Equals(issuer, pin.Issuer, StringComparison.Ordinal))
                && ((pin.OriginalName is null) || string.Equals(originalName, pin.OriginalName, StringComparison.OrdinalIgnoreCase))
                && ((pin.InternalName is null) || string.Equals(internalName, pin.InternalName, StringComparison.OrdinalIgnoreCase));
        }

        internal static string? HashSha256(string path)
        {
            try
            {
                return Hasher.HashFileInUse(path);
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Pins the file now at <paramref name="path"/>: if validly signed and <paramref name="exact"/> is false, its signer,
        /// issuer and version names; otherwise its hash.
        /// </summary>
        internal static ExecutablePin Compute(string path, bool exact = false)
        {
            var pin = new ExecutablePin { Path = path, Exact = exact };
            if ((FileAt(path) is not string file) || !File.Exists(file))
                return pin;

            pin.CodeRunner = IsCodeRunner(path, file);
            var signer = exact ? null : GetValidSignerAndIssuer(file);
            if (signer is not null)
            {
                pin.Signer = signer.Value.Subject;
                pin.Issuer = signer.Value.Issuer;
                (pin.OriginalName, pin.InternalName) = GetVersionNames(file);
            }
            else
            {
                pin.Sha256 = HashSha256(file);
            }
            return pin;
        }

        /// <summary>What is now at the pin's path. <paramref name="matches"/>: <see cref="Matches"/>, or a remembered result.</summary>
        internal static PinnedFile Check(ExecutablePin pin, string path, Func<ExecutablePin, string, bool> matches)
        {
            if ((FileAt(path) is not string file) || !File.Exists(file))
                return PinnedFile.Missing;
            return matches(pin, path) ? PinnedFile.Same : PinnedFile.Changed;
        }

        /// <summary>
        /// The exceptions as the firewall enforces them while their files are as <paramref name="check"/> says. One whose
        /// file changed becomes a block of its path, so that no broader permission (a special exception, a wildcard) lets
        /// the replaced file through. One whose file is missing gives no permission: whatever appears at that path would
        /// have it until noticed, and a folder that was deleted has no watcher to notice.
        /// </summary>
        /// <param name="enforced">What rules are made of.</param>
        /// <param name="counted">What counts as an exception: AutoLearn does not ask about these programs, and those with a
        /// wildcard are templates, also while their own file is missing (an update may have removed that version's folder).</param>
        internal static void Enforce(IEnumerable<FirewallExceptionV3> exceptions, Func<ExecutablePin, string, PinnedFile> check, List<FirewallExceptionV3> enforced, List<FirewallExceptionV3> counted)
        {
            foreach (FirewallExceptionV3 ex in exceptions)
            {
                PinnedFile file = ((ex.Pin is not null) && (ex.Subject is ExecutableSubject exe)) ? check(ex.Pin, exe.ExecutablePath) : PinnedFile.Same;
                if (file == PinnedFile.Same)
                    enforced.Add(ex);
                else if (file == PinnedFile.Changed)
                {
                    enforced.Add(new FirewallExceptionV3(ex.Subject, HardBlockPolicy.Instance)
                    {
                        Id = ex.Id,
                        Timer = ex.Timer,
                        CreationDate = ex.CreationDate
                    });
                }
                if (file != PinnedFile.Changed)
                    counted.Add(ex);
            }
        }

        /// <summary>True if the file now at the pin's path is the one pinned. Reads the file.</summary>
        internal static bool Matches(ExecutablePin pin, string path)
        {
            if ((FileAt(path) is not string file) || !File.Exists(file))
                return false;
            // A program that runs other programs' code never stands in for one that does not, whoever signed it.
            if (!pin.CodeRunner && IsCodeRunner(path, file))
                return false;
            if (pin.Sha256 is not null)
                return string.Equals(HashSha256(file), pin.Sha256, StringComparison.OrdinalIgnoreCase);
            if (pin.Signer is not null)
            {
                var signer = GetValidSignerAndIssuer(file);
                if (signer is null)
                    return false;
                var (originalName, internalName) = GetVersionNames(file);
                return SignerPinAccepts(pin, signer.Value.Subject, signer.Value.Issuer, originalName, internalName);
            }
            return false;
        }

        /// <summary>
        /// Whether a pin should be taken again from its file, provided that file still matches it: a pin taken before
        /// issuers and names were pinned, or one whose kind (exact or not) no longer is what its exception asks for. A pin
        /// of a file that was missing is never taken again: the program has to be allowed again.
        /// </summary>
        internal static bool NeedsRepin(ExecutablePin pin, bool exactWanted)
        {
            if ((pin.Signer is null) && (pin.Sha256 is null))
                return false;
            if (pin.Exact != exactWanted)
                return true;
            return (pin.Signer is not null) && ((pin.Issuer is null) || (pin.OriginalName is null) || (pin.InternalName is null));
        }

        /// <summary>
        /// Gives every allowing exception for an executable others may replace a pin of the file there now, and
        /// drops pins that no longer apply. An existing pin for the same path is kept, even if the file changed since:
        /// that is exactly the case it guards against. With <paramref name="matches"/>, a pin that NeedsRepin is taken
        /// again, but only while its file still matches it. Blocks need no pin. Returns true if any exception changed.
        /// </summary>
        internal static bool EnsurePins(IEnumerable<FirewallExceptionV3> exceptions, Func<string, bool> needsPin, Func<string, bool, ExecutablePin> compute, Func<ExecutablePin, string, bool>? matches = null)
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

                // One exception that cannot be checked never stops the others from being pinned: its own pin is then to no
                // file, so it allows nothing.
                string path = exe.ExecutablePath;
                if ((ex.Pin is not null) && string.Equals(ex.Pin.Path, path, StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        if ((matches is not null) && NeedsRepin(ex.Pin, ex.PinExactFile) && matches(ex.Pin, path))
                        {
                            ex.Pin = compute(path, ex.PinExactFile);
                            changed = true;
                        }
                    }
                    catch (Exception e)
                    {
                        Utils.LogException(e, Utils.LOG_ID_SERVICE);
                    }
                    continue;
                }

                ExecutablePin? pin;
                try
                {
                    pin = needsPin(path) ? compute(path, ex.PinExactFile) : null;
                }
                catch (Exception e)
                {
                    Utils.LogException(e, Utils.LOG_ID_SERVICE);
                    pin = new ExecutablePin { Path = path, Exact = ex.PinExactFile };
                }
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

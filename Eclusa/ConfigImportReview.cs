using System;
using System.Collections.Generic;
using System.Linq;

namespace Eclusa
{
    // The protections an imported file turns off, compared with the settings the service enforces now.
    [Flags]
    internal enum ImportTurnsOff
    {
        None = 0,
        RequireAdminForChanges = 1 << 0,
        AutoLearnPasswordEveryAllow = 1 << 1,
        BootTimeFiltering = 1 << 2,
        LockHostsFile = 1 << 3,
        PortBlocklist = 1 << 4,
        HostsBlocklist = 1 << 5,
        DisplayOffBlock = 1 << 6,
        AutoUpdateCheck = 1 << 7,
    }

    /// <summary>
    /// What importing a settings file would change in the firewall, compared with the settings the service enforces
    /// now, for Manage to show before the file replaces them: Import used to replace every setting at once, with none of
    /// the confirmations Manage asks for when the same changes are made by hand (N-2).
    /// </summary>
    internal sealed class ConfigImportReview
    {
        // Special exceptions the file turns on, by their database name.
        internal List<string> SpecialsOn { get; } = new();

        // Allowing exceptions of the file's active profile that the current active profile does not already grant.
        internal List<FirewallExceptionV3> NewAllows { get; } = new();

        // The file names of programs that run other programs' code among NewAllows (CodeRunnerPrograms).
        internal List<string> CodeRunners { get; } = new();

        // Blocks of the current active profile, of any duration, that the file's active profile does not keep for good: the
        // program then gets whatever else allows it, an allow of its own, a special exception, or another exception's
        // wildcard pattern. Programs already among NewAllows are not repeated.
        internal List<FirewallExceptionV3> LiftedBlocks { get; } = new();

        // Exceptions, in any profile, that name no program: the service drops them (ServerConfiguration.RemoveExceptionsWithoutProgram).
        internal List<FirewallExceptionV3> WithoutProgram { get; } = new();

        internal ImportTurnsOff TurnedOff { get; private set; }

        internal bool IsEmpty => (SpecialsOn.Count == 0) && (NewAllows.Count == 0) && (LiftedBlocks.Count == 0) && (WithoutProgram.Count == 0)
            && (TurnedOff == ImportTurnsOff.None);

        internal static ConfigImportReview Of(ServerConfiguration current, ServerConfiguration imported)
        {
            var review = new ConfigImportReview();
            ServerProfileConfiguration now = current.ActiveProfile;
            ServerProfileConfiguration then = imported.ActiveProfile;

            foreach (string special in then.SpecialExceptions)
            {
                if (!Utils.IsNullOrEmpty(special) && !now.SpecialExceptions.Exists(s => string.Equals(s, special, StringComparison.OrdinalIgnoreCase))
                    && !review.SpecialsOn.Exists(s => string.Equals(s, special, StringComparison.OrdinalIgnoreCase)))
                {
                    review.SpecialsOn.Add(special);
                }
            }

            foreach (ServerProfileConfiguration profile in imported.Profiles)
            {
                foreach (FirewallExceptionV3 ex in profile.AppExceptions)
                {
                    if ((ex is null) || !ExceptionSubject.NamesProgram(ex.Subject))
                        review.WithoutProgram.Add(ex!);
                }
            }

            foreach (FirewallExceptionV3 ex in then.AppExceptions)
            {
                if ((ex?.Policy is null) || (ex.Policy is HardBlockPolicy) || !ExceptionSubject.NamesProgram(ex.Subject))
                    continue;
                if (!now.AppExceptions.Exists(had => Covers(had, ex)))
                    review.NewAllows.Add(ex);
            }
            review.CodeRunners.AddRange(CodeRunnerPrograms.FindAllowed(review.NewAllows));

            // What the file blocks for good, as the service will see it: a block that a newer temporary allow of the same
            // program suspends does not count (ServerProfileConfiguration.WithoutSuspendedBlocks).
            List<FirewallExceptionV3> keptBlocks = ServerProfileConfiguration.WithoutSuspendedBlocks(
                    then.AppExceptions.Where(ex => (ex?.Subject is not null) && (ex.Policy is not null)))
                .FindAll(ex => (ex.Policy is HardBlockPolicy) && (ex.Timer == AppExceptionTimer.Permanent));
            foreach (FirewallExceptionV3 block in now.AppExceptions)
            {
                if ((block?.Policy is not HardBlockPolicy) || (block.Subject is null) || keptBlocks.Exists(kept => BlocksAll(kept, block)))
                    continue;
                if (review.NewAllows.Exists(a => a.Subject.Equals(block.Subject)) || review.LiftedBlocks.Exists(l => l.Subject.Equals(block.Subject)))
                    continue;
                review.LiftedBlocks.Add(block);
            }

            ImportTurnsOff off = ImportTurnsOff.None;
            void Check(bool before, bool after, ImportTurnsOff flag)
            {
                if (before && !after)
                    off |= flag;
            }
            Check(current.RequireAdminForChanges, imported.RequireAdminForChanges, ImportTurnsOff.RequireAdminForChanges);
            Check(current.AutoLearnPasswordEveryAllow, imported.AutoLearnPasswordEveryAllow, ImportTurnsOff.AutoLearnPasswordEveryAllow);
            Check(current.EnableBootTimeFiltering, imported.EnableBootTimeFiltering, ImportTurnsOff.BootTimeFiltering);
            Check(current.LockHostsFile, imported.LockHostsFile, ImportTurnsOff.LockHostsFile);
            Check(current.Blocklists.EnableBlocklists && current.Blocklists.EnablePortBlocklist,
                imported.Blocklists.EnableBlocklists && imported.Blocklists.EnablePortBlocklist, ImportTurnsOff.PortBlocklist);
            Check(current.Blocklists.EnableBlocklists && current.Blocklists.EnableHostsBlocklist,
                imported.Blocklists.EnableBlocklists && imported.Blocklists.EnableHostsBlocklist, ImportTurnsOff.HostsBlocklist);
            Check(now.DisplayOffBlock, then.DisplayOffBlock, ImportTurnsOff.DisplayOffBlock);
            Check(current.AutoUpdateCheck, imported.AutoUpdateCheck, ImportTurnsOff.AutoUpdateCheck);
            review.TurnedOff = off;

            return review;
        }

        // Whether a block of the file blocks at least what a current block does: the same program, the file for one of its
        // services, or a service by its name for that service with a path; and the current block's wildcard pattern, if it
        // has one.
        private static bool BlocksAll(FirewallExceptionV3 kept, FirewallExceptionV3 block)
        {
            if (!string.IsNullOrEmpty(block.WildcardPattern)
                && !string.Equals(block.WildcardPattern, kept.WildcardPattern, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            if (kept.Subject.Equals(block.Subject))
                return true;
            return (kept.Subject, block.Subject) switch
            {
                (ServiceSubject wide, ServiceSubject narrow) => string.IsNullOrEmpty(wide.ExecutablePath)
                    && string.Equals(wide.ServiceName, narrow.ServiceName, StringComparison.OrdinalIgnoreCase),
                (ServiceSubject, _) => false,
                (ExecutableSubject file, ServiceSubject service) => !string.IsNullOrEmpty(file.ExecutablePath)
                    && string.Equals(file.ExecutablePath, service.ExecutablePath, StringComparison.OrdinalIgnoreCase),
                _ => false,
            };
        }

        // Whether an exception the user has now already grants what the imported one does: the same program, permanent,
        // allowing (a block is not kept by Import, and HardBlockPolicy absorbs everything), with the same wildcard
        // pattern, not giving up a pin to the exact file, bound to the same file (the service pins an exception that
        // arrives with another pin, or none, to the file at its path now, which may be the one the current pin keeps
        // out), and a policy that absorbs the imported one.
        private static bool Covers(FirewallExceptionV3 had, FirewallExceptionV3 imported)
        {
            return (had?.Policy is not null) && (had.Subject is not null)
                && (had.Timer == AppExceptionTimer.Permanent)
                && (had.Policy is not HardBlockPolicy)
                && had.Subject.Equals(imported.Subject)
                && string.Equals(had.WildcardPattern ?? string.Empty, imported.WildcardPattern ?? string.Empty, StringComparison.OrdinalIgnoreCase)
                && (!had.PinExactFile || imported.PinExactFile)
                && ((had.Pin is null) || had.Pin.IsSameAs(imported.Pin))
                && had.Policy.Absorbs(imported.Policy);
        }

        /// <summary>
        /// How the review names an exception's program: the full path (two programs may share a file name), a service by
        /// its name and path, a package by its name and SID, and the wildcard pattern an exception also covers.
        /// </summary>
        internal static string Describe(FirewallExceptionV3? ex)
        {
            string text = ex?.Subject switch
            {
                ServiceSubject service => string.IsNullOrWhiteSpace(service.ExecutablePath) ? service.ServiceName : $"{service.ServiceName} ({service.ExecutablePath})",
                ExecutableSubject exe when string.IsNullOrWhiteSpace(exe.ExecutablePath) => exe.SubjectType.ToString(),
                ExecutableSubject exe => exe.ExecutablePath,
                AppContainerSubject package => string.IsNullOrEmpty(package.Sid) ? (package.DisplayName ?? string.Empty) : $"{package.DisplayName} ({package.Sid})",
                null => "?",
                ExceptionSubject other => other.SubjectType.ToString(),
            };
            if (!string.IsNullOrEmpty(ex?.WildcardPattern))
                text += " \u2192 " + ex!.WildcardPattern;
            return text;
        }
    }
}

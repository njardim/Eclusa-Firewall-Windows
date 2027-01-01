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

        // Blocks of the current active profile, of any duration, that the file's active profile does not keep as long, from
        // as soon: the program then gets whatever else allows it, an allow of its own, a special exception, or another
        // exception's wildcard pattern. Programs already among NewAllows are not repeated.
        internal List<FirewallExceptionV3> LiftedBlocks { get; } = new();

        // Exceptions, in any profile, that name no program: the service drops them (ServerConfiguration.RemoveExceptionsWithoutProgram).
        internal List<FirewallExceptionV3> WithoutProgram { get; } = new();

        internal ImportTurnsOff TurnedOff { get; private set; }

        internal bool IsEmpty => (SpecialsOn.Count == 0) && (NewAllows.Count == 0) && (LiftedBlocks.Count == 0) && (WithoutProgram.Count == 0)
            && (TurnedOff == ImportTurnsOff.None);

        internal static ConfigImportReview Of(ServerConfiguration current, ServerConfiguration imported, DateTime? utcNow = null)
        {
            var review = new ConfigImportReview();
            ServerProfileConfiguration now = current.ActiveProfile;
            ServerProfileConfiguration then = imported.ActiveProfile;

            // The date the service will give each exception of the file (ServerProfileConfiguration.DateFromController): one
            // it already holds (the same Id, program and timer) keeps the service's date, so an export imported again ends
            // when it would have; any other keeps its own, at the latest now. What Manage holds may no longer be what the
            // service holds: one that has ended may be gone there (PruneExpiredRules, the only change that keeps the
            // revision Manage's OK needs), and the file's own date then counts. So an allow takes the later of the two,
            // which ends later. A block keeps the held date: while the held block is in force the service keeps it too,
            // and once it has ended that date says so, which is what the review must not miss.
            DateTime time = utcNow ?? DateTime.UtcNow;
            ILookup<Guid, FirewallExceptionV3> held = current.Profiles.SelectMany(p => p.AppExceptions)
                .Where(ex => ex?.Subject is not null).ToLookup(ex => ex.Id);
            DateTime DateInFile(FirewallExceptionV3 ex)
            {
                DateTime own = (ex.CreationDate > time) ? time : ex.CreationDate;
                if (held[ex.Id].FirstOrDefault(had => had.Subject.Equals(ex.Subject) && (had.Timer == ex.Timer)) is not FirewallExceptionV3 had)
                    return own;
                if (ex.Policy is HardBlockPolicy)
                    return had.CreationDate;
                return (had.CreationDate > own) ? had.CreationDate : own;
            }
            static DateTime DateNow(FirewallExceptionV3 ex) => ex.CreationDate;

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

            // An exception that has ended is not counted, on either side: the service drops the file's at once
            // (PruneExpiredRules), and the current one no longer applies.
            foreach (FirewallExceptionV3 ex in then.AppExceptions)
            {
                if ((ex?.Policy is null) || (ex.Policy is HardBlockPolicy) || !ExceptionSubject.NamesProgram(ex.Subject) || Ended(EndOf(ex, DateInFile(ex)), time))
                    continue;
                if (!now.AppExceptions.Exists(had => Covers(had, ex) && !Ended(EndOf(had, DateNow(had)), time)
                        && EndsNoEarlier(EndOf(had, DateNow(had)), EndOf(ex, DateInFile(ex)))))
                {
                    review.NewAllows.Add(ex);
                }
            }
            review.CodeRunners.AddRange(CodeRunnerPrograms.FindAllowed(review.NewAllows));

            // A block of the file keeps a current one when it blocks at least that program, ends no earlier, and starts
            // blocking no later: a newer temporary allow of the same program suspends a block until it ends
            // (ServerProfileConfiguration.WithoutSuspendedBlocks), in the file as now.
            List<FirewallExceptionV3> fileBlocks = then.AppExceptions.FindAll(ex => (ex?.Subject is not null) && (ex.Policy is HardBlockPolicy));
            foreach (FirewallExceptionV3 block in now.AppExceptions)
            {
                if ((block?.Policy is not HardBlockPolicy) || (block.Subject is null) || Ended(EndOf(block, DateNow(block)), time))
                    continue;
                List<Ending> suspendedNow = Suspensions(now, block, DateNow, time);
                if (fileBlocks.Exists(kept => BlocksAll(kept, block)
                        && EndsNoEarlier(EndOf(kept, DateInFile(kept)), EndOf(block, DateNow(block)))
                        && Suspensions(then, kept, DateInFile, time).TrueForAll(until => suspendedNow.Exists(other => EndsNoEarlier(other, until)))))
                {
                    continue;
                }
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

        // When an exception ends, from the date it has or will have. The next restart, when an Until_Reboot exception ends,
        // has no date: it compares only with another such end.
        private readonly struct Ending
        {
            internal readonly bool Never;
            internal readonly bool AtRestart;
            internal readonly DateTime At;
            internal Ending(bool never, bool atRestart, DateTime at) { Never = never; AtRestart = atRestart; At = at; }
        }

        // As the service ends it (EclusaServer.HasExpired, PruneExpiredRules): a timer of minutes ends then, Until_Reboot
        // at a restart, and no other ends at all.
        private static Ending EndOf(FirewallExceptionV3 ex, DateTime date)
        {
            if (ex.Timer == AppExceptionTimer.Until_Reboot)
                return new Ending(false, true, default);
            if ((int)ex.Timer <= 0)
                return new Ending(true, false, default);
            return new Ending(false, false, date.AddMinutes((int)ex.Timer));
        }

        // Whether it has ended by then (EclusaServer.HasExpired); an end at the next restart has not.
        private static bool Ended(Ending end, DateTime utcNow) => !end.Never && !end.AtRestart && (end.At <= utcNow);

        // Whether a ends no earlier than b, as far as the review can tell.
        private static bool EndsNoEarlier(Ending a, Ending b)
        {
            if (a.Never)
                return true;
            if (b.Never)
                return false;
            if (a.AtRestart || b.AtRestart)
                return a.AtRestart && b.AtRestart;
            return a.At >= b.At;
        }

        // The ends of the temporary allows of the same program, newer than the block, that suspend it in that profile and
        // have not ended.
        private static List<Ending> Suspensions(ServerProfileConfiguration profile, FirewallExceptionV3 block, Func<FirewallExceptionV3, DateTime> dateOf, DateTime utcNow)
        {
            DateTime blocked = dateOf(block);
            return profile.AppExceptions
                .Where(allowed => (allowed?.Subject is not null) && (allowed.Policy is not null) && (allowed.Policy is not HardBlockPolicy)
                    && (allowed.Timer != AppExceptionTimer.Permanent) && allowed.Subject.Equals(block.Subject) && (dateOf(allowed) > blocked))
                .Select(allowed => EndOf(allowed, dateOf(allowed)))
                .Where(end => !Ended(end, utcNow))
                .ToList();
        }

        /// <summary>
        /// Dates every exception of an imported file no later than <paramref name="utcNow"/>, as the service would when it
        /// gets them (ServerProfileConfiguration.DateFromController): Manage sends the file at OK, later, and the service
        /// then keeps these dates, so what it applies is what was reviewed at that same instant.
        /// </summary>
        internal static void DateNoLaterThan(ServerConfiguration config, DateTime utcNow)
        {
            foreach (FirewallExceptionV3 ex in config.Profiles.SelectMany(p => p.AppExceptions))
            {
                if ((ex is not null) && (ex.CreationDate > utcNow))
                    ex.CreationDate = utcNow;
            }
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

        // Whether an exception the user has now already grants what the imported one does (for as long: see Of): the same
        // program, allowing (a block is not kept by Import, and HardBlockPolicy absorbs everything), with the same wildcard
        // pattern, not giving up a pin to the exact file, bound to the same file (the service pins an exception that
        // arrives with another pin, or none, to the file at its path now, which may be the one the current pin keeps
        // out), and a policy that absorbs the imported one.
        private static bool Covers(FirewallExceptionV3 had, FirewallExceptionV3 imported)
        {
            return (had?.Policy is not null) && (had.Subject is not null)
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
            // Never a blank entry, whatever a file holds (a package with neither SID nor name, a blank service name).
            if (string.IsNullOrWhiteSpace(text))
                text = ex?.Subject?.SubjectType.ToString() ?? "?";
            if (!string.IsNullOrEmpty(ex?.WildcardPattern))
                text += " \u2192 " + ex!.WildcardPattern;
            return text;
        }
    }
}

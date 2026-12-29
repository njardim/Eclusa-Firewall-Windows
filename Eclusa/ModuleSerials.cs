using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;

namespace Eclusa
{
    /// <summary>
    /// The signed serial of the database and hosts list modules of update.json: their ComponentVersion, a UTC time
    /// (the release commit's time). The service keeps the newest serial it accepted for each module and refuses an
    /// older one, however validly signed: a release marked Latest again, or an old descriptor replayed by whoever can
    /// answer for GitHub, must not take the database or the hosts list back.
    /// </summary>
    internal static class ModuleSerials
    {
        private static readonly string[] Formats = { "yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'" };

        internal enum Offer
        {
            UpToDate,   // the file it names is already installed, or already waiting
            Older,      // its serial is older than the newest accepted, or unreadable: refused
            New,
        }

        internal static bool TryParse(string? value, out DateTime utc)
        {
            utc = default;
            if (value is null)
                return false;
            return DateTime.TryParseExact(value, Formats, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out utc);
        }

        internal static string Format(DateTime utc)
        {
            return utc.ToUniversalTime().ToString(Formats[0], CultureInfo.InvariantCulture);
        }

        internal static DateTime? FloorOf(IReadOnlyDictionary<string, DateTime> floors, string? component)
        {
            return ((component is not null) && floors.TryGetValue(component, out DateTime floor)) ? floor : null;
        }

        private static bool Names(UpdateModule m, string? fileHash)
        {
            return !string.IsNullOrEmpty(m.DownloadHash) && !string.IsNullOrEmpty(fileHash)
                && string.Equals(m.DownloadHash, fileHash, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// What to do with a signed module. A serial equal to the floor is accepted: after an installer upgrade the
        /// latest descriptor's database must still be.
        /// </summary>
        internal static Offer Evaluate(UpdateModule m, DateTime? floor, string? installedHash, string? pendingHash)
        {
            if (Names(m, installedHash) || Names(m, pendingHash))
                return Offer.UpToDate;
            if (!TryParse(m.ComponentVersion, out DateTime serial) || (floor.HasValue && (serial < floor.Value)))
                return Offer.Older;
            return Offer.New;
        }

        /// <summary>
        /// True when the descriptor names the installed database and a different one waits: the waiting one is then
        /// older than what is installed (a newer one would have raised the floor above this descriptor when it was
        /// stored), as when an installer upgrade replaced the database under it.
        /// </summary>
        internal static bool SupersedesPending(UpdateModule m, DateTime? floor, string? installedHash, string? pendingHash)
        {
            if (!TryParse(m.ComponentVersion, out DateTime serial) || (floor.HasValue && (serial < floor.Value)))
                return false;
            return Names(m, installedHash) && !string.IsNullOrEmpty(pendingHash) && !Names(m, pendingHash);
        }

        // One "Component<TAB>serial" line per module.
        internal static Dictionary<string, DateTime> ParseFile(string text)
        {
            var floors = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
            foreach (string line in text.Split('\n'))
            {
                string[] parts = line.Trim().Split('\t');
                if ((parts.Length == 2) && (parts[0].Length > 0) && TryParse(parts[1], out DateTime serial))
                    floors[parts[0]] = serial;
            }
            return floors;
        }

        internal static string FormatFile(IEnumerable<KeyValuePair<string, DateTime>> floors)
        {
            var sb = new StringBuilder();
            foreach (KeyValuePair<string, DateTime> floor in floors.OrderBy(f => f.Key, StringComparer.OrdinalIgnoreCase))
                sb.Append(floor.Key).Append('\t').Append(Format(floor.Value)).Append('\n');
            return sb.ToString();
        }
    }
}

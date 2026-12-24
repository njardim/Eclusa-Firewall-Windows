using System;

namespace Eclusa
{
    /// <summary>
    /// When to tell the user that AutoLearn has programs waiting which it cannot ask about yet: at once when there are
    /// more of them than the user was told, and again from time to time while they wait, because a notice is easily missed.
    /// </summary>
    internal sealed class PendingNotice
    {
        internal static readonly TimeSpan RepeatAfter = TimeSpan.FromMinutes(10);

        private int Announced;
        private TimeSpan AnnouncedAt;

        /// <param name="now">Any clock that only goes forward.</param>
        /// <param name="userIsActive">Nobody would see a repetition while the computer is not in use.</param>
        internal bool IsDue(int pending, TimeSpan now, bool userIsActive)
        {
            if (pending <= 0)
                return false;
            return (pending > Announced) || (userIsActive && (now - AnnouncedAt >= RepeatAfter));
        }

        internal void Shown(int pending, TimeSpan now)
        {
            Announced = pending;
            AnnouncedAt = now;
        }

        /// <summary>What waits is new to the user: the next prompt is announced at once.</summary>
        internal void Reset()
        {
            Announced = 0;
        }
    }
}

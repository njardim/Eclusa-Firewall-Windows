using System;

namespace Eclusa
{
    /// <summary>Tells when something has been idle at every look for a given time (see EclusaController.HandBackIfIdle).</summary>
    internal sealed class IdleClock
    {
        private readonly TimeSpan Delay;
        private TimeSpan? _idleSince;

        internal IdleClock(TimeSpan delay)
        {
            Delay = delay;
        }

        /// <summary>
        /// Whether it was idle at this look and at every look for <see cref="Delay"/> before it. <paramref name="now"/> comes
        /// from a clock that only moves forward.
        /// </summary>
        internal bool IsDue(bool idle, TimeSpan now)
        {
            if (!idle)
            {
                _idleSince = null;
                return false;
            }
            _idleSince ??= now;
            return (now - _idleSince.Value) >= Delay;
        }

        internal void Reset()
        {
            _idleSince = null;
        }
    }
}

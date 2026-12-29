using System;
using System.Diagnostics;
using System.IO;
using System.Threading;

namespace Eclusa
{
    /// <summary>
    /// One tray per session. The installer starts one, the service starts one when a user logs on and, for a few minutes
    /// after Windows starts, for users already logged on, and a person can start Eclusa again from the Start menu. Two trays
    /// would each ask for the first password, fight over the hotkeys and show every notice twice.
    /// </summary>
    internal static class TrayInstance
    {
        /// <summary>A name in the session's own namespace: trays of other sessions do not count.</summary>
        internal const string SessionName = @"Local\EclusaTray";

        /// <summary>How long a tray taking over waits for the one it takes over from to close.</summary>
        internal static readonly TimeSpan TakeOverWait = TimeSpan.FromSeconds(30);

        /// <summary>How long any other tray waits for one that is closing.</summary>
        internal static readonly TimeSpan StartWait = TimeSpan.FromSeconds(3);

        /// <summary>How often a tray that runs without the claim tries to take it: as often as a starting tray does.</summary>
        internal static readonly TimeSpan LateClaimEvery = TimeSpan.FromMilliseconds(100);

        /// <summary>Held by a tray that runs without the claim, until it has it (see <see cref="LateClaim"/>).</summary>
        internal static string LateName(string name) => name + ".Late";

        internal enum Outcome
        {
            /// <summary>This tray holds the session.</summary>
            Claimed,
            /// <summary>This tray runs, and takes the session as soon as the name is free.</summary>
            Late,
            /// <summary>Another tray runs in this session: this one closes.</summary>
            AnotherTrayRuns,
        }

        /// <summary>
        /// Claims the session for this tray, waiting up to <paramref name="wait"/> for a tray that is closing.
        /// <paramref name="takingOver"/>: started to take over from a tray that closes as it does (an elevated tray started
        /// for a change); it runs in any case, two trays rather than a change the user confirmed lost. Any other tray closes
        /// only when <paramref name="anotherTrayRuns"/> says that the name is held by a tray: a program that took the name,
        /// or that holds it open after the tray has gone, leaves the session without a tray otherwise. Such a tray then runs
        /// without the claim and takes it later (<see cref="LateClaim"/>); a tray that gets the name while one does gives way
        /// to it. One that gets it while <paramref name="trayTakingOverRuns"/> leaves it free for up to
        /// <paramref name="leaveFor"/> (<see cref="TakeOverWait"/> if not given): the tray that held it lets go only after it
        /// has started the one that takes over from it, which takes it within that time. Not for longer: what cannot be told
        /// from such a tray (an Eclusa process of another account), or one that is exiting, never takes it.
        /// <paramref name="held"/> is the claim, kept until the tray exits; null only with <see cref="Outcome.AnotherTrayRuns"/>.
        /// </summary>
        /// <remarks>
        /// The wait is measured on a clock the system time does not move: trays start just after Windows does, when its
        /// time is often set.
        /// <para>
        /// A tray still waiting here counts as a tray to the others. So while a program holds the name, two trays that start
        /// within <see cref="StartWait"/> of each other both close: the installer's and the service's in the first minutes
        /// after Windows starts (the service starts one a minute after the logon), or two starts from the Start menu (the
        /// next one runs).
        /// </para>
        /// </remarks>
        internal static Outcome Claim(string name, bool takingOver, TimeSpan wait, Func<bool> anotherTrayRuns, out IDisposable? held,
            Func<bool>? trayTakingOverRuns = null, TimeSpan? leaveFor = null)
        {
            var clock = Stopwatch.StartNew();
            TimeSpan? leftSince = null;
            while (true)
            {
                held = TryCreate(name);
                if (held is not null)
                {
                    // What held the name has let go, and a tray that runs without the claim is about to take it: that tray
                    // runs already, and this one gives way to it. A mark without a tray (a program holding that name too)
                    // does not count.
                    if (!takingOver && LateTrayRuns(name) && anotherTrayRuns())
                    {
                        held.Dispose();
                        held = null;
                        return Outcome.AnotherTrayRuns;
                    }
                    if (takingOver || (trayTakingOverRuns?.Invoke() != true))
                        return Outcome.Claimed;
                    leftSince ??= clock.Elapsed;
                    if (clock.Elapsed - leftSince.Value >= (leaveFor ?? TakeOverWait))
                        return Outcome.Claimed;
                    held.Dispose();
                    held = null;
                }
                else if (clock.Elapsed >= wait)
                {
                    break;
                }
                Thread.Sleep(100);
            }

            if (!takingOver && anotherTrayRuns())
                return Outcome.AnotherTrayRuns;
            held = new LateClaim(name, LateClaimEvery);
            return Outcome.Late;
        }

        private static bool LateTrayRuns(string name)
        {
            try
            {
                if (!Mutex.TryOpenExisting(LateName(name), out Mutex? late))
                    return false;
                late.Dispose();
                return true;
            }
            catch (UnauthorizedAccessException)
            {
                return true;        // an elevated tray's, or another account's
            }
        }

        internal static Mutex? TryCreate(string name)
        {
            try
            {
                var mutex = new Mutex(false, name, out bool createdNew);
                if (createdNew)
                    return mutex;
                // Kept open, it would keep the other tray's claim after that tray has gone.
                mutex.Dispose();
            }
            catch (UnauthorizedAccessException) { }        // claimed by an elevated tray, or another account's
            catch (IOException) { }                         // the name is taken by another kind of object
            catch (WaitHandleCannotBeOpenedException) { }
            return null;
        }

        /// <summary>
        /// The claim of a tray that runs without it: taken once the name is free, so that a tray started after the one in
        /// its way has gone still finds the session claimed.
        /// </summary>
        internal sealed class LateClaim : IDisposable
        {
            private readonly object _sync = new();
            private readonly string _name;
            private Timer? _timer;
            private Mutex? _mutex;
            private bool _disposed;

            // Kept open while this tray runs without the claim, so that a tray that gets the name meanwhile gives way to this one.
            private Mutex? _lateMark;

            internal LateClaim(string name, TimeSpan every)
            {
                _name = name;
                try { _lateMark = new Mutex(false, LateName(name)); }
                catch (Exception e) when (e is UnauthorizedAccessException or IOException or WaitHandleCannotBeOpenedException) { }
                _timer = new Timer(_ => TryNow(), null, TimeSpan.Zero, every);
            }

            internal bool Held
            {
                get { lock (_sync) return _mutex is not null; }
            }

            private void TryNow()
            {
                lock (_sync)
                {
                    if (_disposed || (_mutex is not null))
                        return;
                    _mutex = TryCreate(_name);
                    if (_mutex is null)
                        return;
                    _timer?.Dispose();
                    _timer = null;
                    _lateMark?.Dispose();
                    _lateMark = null;
                }
            }

            public void Dispose()
            {
                lock (_sync)
                {
                    _disposed = true;
                    _timer?.Dispose();
                    _timer = null;
                    _mutex?.Dispose();
                    _mutex = null;
                    _lateMark?.Dispose();
                    _lateMark = null;
                }
            }
        }
    }
}

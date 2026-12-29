using System;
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

        /// <summary>
        /// Claims the session for this tray. Returns false when another tray has it and this one is to close.
        /// <paramref name="takingOver"/>: started to take over from a tray that closes as it does (an elevated tray started
        /// for a change, or the tray the service starts after an elevated one gave way). It waits longer for that tray to go,
        /// and then runs anyway: two trays rather than a change the user confirmed lost. <paramref name="held"/> is the
        /// claim, kept until the tray exits; null when the tray runs without one.
        /// </summary>
        /// <remarks>
        /// A program of the user can take the name first, and then the trays the installer, the service or the Start menu
        /// start close at once: the firewall keeps blocking, and such a program could as well end the tray itself.
        /// </remarks>
        internal static bool Claim(string name, bool takingOver, TimeSpan wait, out IDisposable? held)
        {
            DateTime end = DateTime.UtcNow + wait;
            while (true)
            {
                held = TryCreate(name);
                if (held is not null)
                    return true;
                if (DateTime.UtcNow >= end)
                    return takingOver;
                Thread.Sleep(100);
            }
        }

        private static Mutex? TryCreate(string name)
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
    }
}

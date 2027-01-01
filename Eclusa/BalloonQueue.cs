using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows.Forms;

namespace Eclusa
{
    /// <summary>
    /// A notice of the tray icon, and what a click on it does. <paramref name="FromService"/>: one of the service's notices,
    /// which a tray taking over from this one does not show again if this one showed it. <paramref name="Topic"/>: what
    /// the notice is about, if only the newest one on it is worth showing; it takes the place of any that still waits.
    /// </summary>
    internal sealed record Balloon(string Text, ToolTipIcon Icon, int PeriodMs, Action? Clicked = null, bool FromService = false, string? Topic = null);

    /// <summary>
    /// Shows the tray's notices one at a time. Windows keeps a second one back while the first is on screen, and a click on
    /// the first then reaches nobody: it only makes way for the second.
    /// </summary>
    internal sealed class BalloonQueue
    {
        private readonly Queue<Balloon> Waiting = new();
        private readonly Action<Balloon> Show;
        private readonly Func<int> DisplaySeconds;
        private readonly Func<TimeSpan> Now;
        // Do Not Disturb puts a balloon in the notification center without showing it; otherwise it appears within a few seconds.
        private const int SecondsToAppear = 7;

        private bool JustShown;
        private bool WasOnScreen;
        private int SecondsUnseen;
        private int SecondsLeft;
        // When a balloon that a click acts on ended here without a click, and when a notification was last seen keeping the
        // keyboard since (see ClickableMayBeOnScreen).
        private TimeSpan? ClickableEnded;
        private TimeSpan ClickableKeptKeyboard;

        /// <summary>
        /// How long after a balloon that a click acts on ended here, without a click, Windows may be taken to show it still;
        /// counted again from each time a notification is seen keeping the keyboard (<see cref="NotificationKeepsKeyboard"/>),
        /// up to <see cref="ClickableMayLingerAtMost"/>.
        /// </summary>
        internal static readonly TimeSpan ClickableMayLinger = TimeSpan.FromMinutes(2);

        /// <summary>The longest a balloon that a click acts on is taken to stay on screen after it ended here.</summary>
        internal static readonly TimeSpan ClickableMayLingerAtMost = TimeSpan.FromMinutes(10);

        /// <param name="show">Shows a balloon. From then on, Tick() has to be called every second while IsBusy.</param>
        /// <param name="displaySeconds">How long Windows leaves a notification on screen.</param>
        /// <param name="now">Any clock that only goes forward; a stopwatch started here if none.</param>
        internal BalloonQueue(Action<Balloon> show, Func<int> displaySeconds, Func<TimeSpan>? now = null)
        {
            Show = show;
            DisplaySeconds = displaySeconds;
            if (now is null)
            {
                var watch = System.Diagnostics.Stopwatch.StartNew();
                now = () => watch.Elapsed;
            }
            Now = now;
        }

        /// <summary>A balloon is on screen; what is added now waits.</summary>
        internal bool IsBusy { get; private set; }

        /// <summary>Balloons wait for the one on screen to go.</summary>
        internal bool HasWaiting => Waiting.Count != 0;

        /// <summary>
        /// A notice of the service went without ever being seen on screen (Do Not Disturb, a locked session): what it said
        /// may be only in the notification center, which loses it with the icon. Kept for the life of the tray. The tray's
        /// own confirmations do not count: they are not handed over.
        /// </summary>
        internal bool MissedServiceNotice { get; private set; }

        /// <summary>A notice of the service is on screen, or waits for its turn.</summary>
        internal bool HasServiceNotice => (IsBusy && (Last?.FromService == true)) || Waiting.Any(b => b.FromService);

        /// <summary>
        /// The balloon shown last, the one a click is for: also after it has left the screen, from the notification center.
        /// </summary>
        internal Balloon? Last { get; private set; }

        /// <summary>
        /// Adds a balloon. One with a <see cref="Balloon.Topic"/> takes the place of the first that waits on the same topic,
        /// and the others on it go: each password refused while a notice is on screen would otherwise wait its turn, and
        /// the one that says why the last was refused would come after all of them, when it no longer fits what was done.
        /// </summary>
        internal void Add(Balloon balloon)
        {
            if ((balloon.Topic is not null) && Waiting.Any(b => b.Topic == balloon.Topic))
            {
                var kept = new List<Balloon>(Waiting.Count);
                bool placed = false;
                foreach (Balloon waiting in Waiting)
                {
                    if (waiting.Topic != balloon.Topic)
                        kept.Add(waiting);
                    else if (!placed)
                    {
                        kept.Add(balloon);
                        placed = true;
                    }
                }
                Waiting.Clear();
                foreach (Balloon b in kept)
                    Waiting.Enqueue(b);
            }
            else
                Waiting.Enqueue(balloon);
            ShowNext();
        }

        /// <summary>
        /// A balloon that a click acts on ended here without a click, less than <see cref="ClickableMayLinger"/> ago: Windows
        /// may show it still, since it leaves a notification that took the keyboard on screen after this queue has counted it
        /// gone, and after its icon has gone too. Not once a balloon of this queue was clicked, from the screen or from the
        /// notification center.
        /// </summary>
        internal bool ClickableMayBeOnScreen => !IsBusy && ClickableMayStay;

        /// <summary>
        /// As <see cref="ClickableMayBeOnScreen"/>, also while a newer balloon is on screen: Windows holds that one back
        /// behind the older one while the older one keeps the keyboard.
        /// </summary>
        internal bool ClickableMayStay
        {
            get
            {
                if (ClickableEnded is not TimeSpan ended)
                    return false;
                TimeSpan now = Now();
                TimeSpan lastSeen = (ClickableKeptKeyboard > ended) ? ClickableKeptKeyboard : ended;
                return (now - ended < ClickableMayLingerAtMost) && (now - lastSeen < ClickableMayLinger);
            }
        }

        /// <summary>
        /// A notification has the keyboard while <see cref="ClickableMayStay"/>: it may be that balloon, which Windows
        /// then leaves on screen. The while is counted again from now.
        /// </summary>
        internal void NotificationKeepsKeyboard()
        {
            if (ClickableMayStay)
                ClickableKeptKeyboard = Now();
        }

        /// <summary>The balloon on screen is gone, or no longer counted as on screen (see Tick). ShowNext() then shows what waits.</summary>
        internal void End()
        {
            if (IsBusy && (Last?.Clicked is not null))
            {
                ClickableEnded = Now();
                ClickableKeptKeyboard = TimeSpan.Zero;
            }
            IsBusy = false;
        }

        /// <summary>The balloon on screen, or the last one from the notification center, was clicked: Windows has taken it away.</summary>
        internal void EndByClick()
        {
            ClickableEnded = null;
            IsBusy = false;
        }

        /// <summary>
        /// Windows says that a balloon has gone. It often says so twice, and by the second time the next one may be on
        /// screen: within the first second, this is not about the one on screen.
        /// </summary>
        internal void Closed()
        {
            if (JustShown)
                return;
            // Windows may also close one that never came on screen.
            if (IsBusy)
                NoteIfMissed();
            End();
        }

        private void NoteIfMissed()
        {
            MissedServiceNotice |= !WasOnScreen && (Last?.FromService == true);
        }

        /// <summary>
        /// Ends a balloon that has left the screen, because Windows does not always say so. It is no use to count the time
        /// instead: Windows leaves a notification on screen for as long as nobody uses the computer, or the mouse is over it.
        /// Only if one never seems to go, the seconds in which the user is there count, so that the next ones still come.
        /// </summary>
        internal void Tick(bool notificationOnScreen, bool userIsActive)
        {
            JustShown = false;
            if (notificationOnScreen)
            {
                WasOnScreen = true;
                if (userIsActive && (--SecondsLeft <= 0))
                    End();
            }
            else if (WasOnScreen || (++SecondsUnseen >= SecondsToAppear))
            {
                NoteIfMissed();
                End();
            }
        }

        internal void ShowNext()
        {
            if (IsBusy || (Waiting.Count == 0))
                return;

            IsBusy = true;
            JustShown = true;
            WasOnScreen = false;
            SecondsUnseen = 0;
            SecondsLeft = DisplaySeconds() + 30;
            Last = Waiting.Dequeue();
            Show(Last);
        }
    }
}

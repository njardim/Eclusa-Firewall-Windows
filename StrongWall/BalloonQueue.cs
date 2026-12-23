using System;
using System.Collections.Generic;
using System.Windows.Forms;

namespace StrongWall
{
    /// <summary>A notice of the tray icon, and what a click on it does.</summary>
    internal sealed record Balloon(string Text, ToolTipIcon Icon, int PeriodMs, Action? Clicked = null);

    /// <summary>
    /// Shows the tray's notices one at a time. Windows keeps a second one back while the first is on screen, and a click on
    /// the first then reaches nobody: it only makes way for the second.
    /// </summary>
    internal sealed class BalloonQueue
    {
        private readonly Queue<Balloon> Waiting = new();
        private readonly Action<Balloon> Show;
        private readonly Func<int> DisplaySeconds;
        private int SecondsShown;
        private int SecondsLeft;

        /// <param name="show">Shows a balloon. From then on, Tick() has to be called every second while IsBusy.</param>
        /// <param name="displaySeconds">How long Windows leaves a notification on screen.</param>
        internal BalloonQueue(Action<Balloon> show, Func<int> displaySeconds)
        {
            Show = show;
            DisplaySeconds = displaySeconds;
        }

        /// <summary>A balloon is on screen; what is added now waits.</summary>
        internal bool IsBusy { get; private set; }

        /// <summary>
        /// The balloon shown last, the one a click is for: also after it has left the screen, from the notification center.
        /// </summary>
        internal Balloon? Last { get; private set; }

        internal void Add(Balloon balloon)
        {
            Waiting.Enqueue(balloon);
            ShowNext();
        }

        /// <summary>The balloon on screen was clicked. ShowNext() then shows what waits.</summary>
        internal void End()
        {
            IsBusy = false;
        }

        /// <summary>
        /// Windows says that a balloon has gone. It often says so twice, and by the second time the next one may be on
        /// screen: within the first second, this is not about the one on screen.
        /// </summary>
        internal void Closed()
        {
            if (SecondsShown > 0)
                End();
        }

        /// <summary>
        /// Ends the balloon on screen when its time is over, because Windows does not always say that one has gone. The time
        /// starts again while the mouse is over it, as it does for Windows, but not for more than a minute.
        /// </summary>
        internal void Tick(bool mouseOverNotification)
        {
            ++SecondsShown;
            SecondsLeft = mouseOverNotification ? Seconds : SecondsLeft - 1;
            if ((SecondsLeft <= 0) || (SecondsShown >= Seconds + 60))
                End();
        }

        // Two more than Windows takes: the notification comes in and goes out slowly.
        private int Seconds => DisplaySeconds() + 2;

        internal void ShowNext()
        {
            if (IsBusy || (Waiting.Count == 0))
                return;

            IsBusy = true;
            SecondsShown = 0;
            SecondsLeft = Seconds;
            Last = Waiting.Dequeue();
            Show(Last);
        }
    }
}

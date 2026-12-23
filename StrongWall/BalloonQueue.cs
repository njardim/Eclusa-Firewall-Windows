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

        /// <param name="show">Shows a balloon. End() has to be called once it is gone.</param>
        internal BalloonQueue(Action<Balloon> show)
        {
            Show = show;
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

        /// <summary>The balloon on screen was clicked, closed or has timed out. ShowNext() then shows what waits.</summary>
        internal void End()
        {
            IsBusy = false;
        }

        internal void ShowNext()
        {
            if (IsBusy || (Waiting.Count == 0))
                return;

            IsBusy = true;
            Last = Waiting.Dequeue();
            Show(Last);
        }
    }
}

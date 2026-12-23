using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.Collections.Generic;
using System.Windows.Forms;

namespace StrongWall.Tests
{
    /// <summary>
    /// With two notices at once, Windows keeps the second back and a click on the first is lost: they come one at a time.
    /// </summary>
    [TestClass]
    public class BalloonQueueTests
    {
        private static Balloon Notice(string text, System.Action? clicked = null) => new(text, ToolTipIcon.Info, 5000, clicked);

        [TestMethod]
        public void ASecondNoticeWaitsUntilTheFirstIsGone()
        {
            var shown = new List<string>();
            var queue = new BalloonQueue(b => shown.Add(b.Text));

            queue.Add(Notice("first"));
            queue.Add(Notice("second"));
            queue.Add(Notice("third"));
            queue.ShowNext();
            CollectionAssert.AreEqual(new[] { "first" }, shown);
            Assert.IsTrue(queue.IsBusy);

            queue.End();
            queue.ShowNext();
            CollectionAssert.AreEqual(new[] { "first", "second" }, shown);

            queue.End();
            queue.ShowNext();
            CollectionAssert.AreEqual(new[] { "first", "second", "third" }, shown);

            queue.End();
            queue.ShowNext();
            Assert.IsFalse(queue.IsBusy);
            Assert.AreEqual(3, shown.Count);
        }

        [TestMethod]
        public void AClickIsForTheNoticeOnScreenNotForTheOneThatWaits()
        {
            var clicked = new List<string>();
            var queue = new BalloonQueue(_ => { });

            queue.Add(Notice("first", () => clicked.Add("first")));
            queue.Add(Notice("second", () => clicked.Add("second")));
            queue.Last!.Clicked!();
            CollectionAssert.AreEqual(new[] { "first" }, clicked);

            // Also once it has left the screen, from the notification center, while nothing newer was shown.
            queue.End();
            Assert.AreEqual("first", queue.Last!.Text);
            queue.ShowNext();
            Assert.AreEqual("second", queue.Last!.Text);
        }

        [TestMethod]
        public void ANoticeAddedWhileNoneIsOnScreenComesAtOnce()
        {
            var shown = new List<string>();
            var queue = new BalloonQueue(b => shown.Add(b.Text));

            queue.Add(Notice("first"));
            queue.End();
            queue.Add(Notice("second"));
            CollectionAssert.AreEqual(new[] { "first", "second" }, shown);
        }
    }
}

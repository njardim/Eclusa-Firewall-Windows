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
            var queue = new BalloonQueue(b => shown.Add(b.Text), () => 5);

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
            var queue = new BalloonQueue(_ => { }, () => 5);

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
            var queue = new BalloonQueue(b => shown.Add(b.Text), () => 5);

            queue.Add(Notice("first"));
            queue.End();
            queue.Add(Notice("second"));
            CollectionAssert.AreEqual(new[] { "first", "second" }, shown);
        }

        [TestMethod]
        public void AWordOfWindowsAboutTheLastNoticeDoesNotEndTheNextOne()
        {
            var shown = new List<string>();
            var queue = new BalloonQueue(b => shown.Add(b.Text), () => 5);
            foreach (string text in new[] { "first", "second", "third" })
                queue.Add(Notice(text));

            queue.Tick(false);
            queue.Closed();
            queue.ShowNext();
            queue.Closed();     // Windows says it twice
            queue.ShowNext();
            CollectionAssert.AreEqual(new[] { "first", "second" }, shown);
            Assert.IsTrue(queue.IsBusy);

            queue.Tick(false);
            queue.Closed();
            queue.ShowNext();
            CollectionAssert.AreEqual(new[] { "first", "second", "third" }, shown);
        }

        [TestMethod]
        public void ANoticeEndsWhenItsTimeIsOver()
        {
            var queue = new BalloonQueue(_ => { }, () => 5);
            queue.Add(Notice("first"));
            for (int second = 1; second < 7; ++second)
            {
                queue.Tick(false);
                Assert.IsTrue(queue.IsBusy, $"after {second} s");
            }
            queue.Tick(false);
            Assert.IsFalse(queue.IsBusy);
        }

        [TestMethod]
        public void ANoticeStaysWhileTheMouseIsOverItButNotForEver()
        {
            var queue = new BalloonQueue(_ => { }, () => 5);
            queue.Add(Notice("first"));
            for (int second = 0; second < 20; ++second)
                queue.Tick(true);
            for (int second = 0; second < 6; ++second)
                queue.Tick(false);
            Assert.IsTrue(queue.IsBusy);
            queue.Tick(false);
            Assert.IsFalse(queue.IsBusy);

            queue.Add(Notice("second"));
            for (int second = 0; second < 66; ++second)
                queue.Tick(true);
            Assert.IsTrue(queue.IsBusy);
            queue.Tick(true);
            Assert.IsFalse(queue.IsBusy);
        }
    }
}

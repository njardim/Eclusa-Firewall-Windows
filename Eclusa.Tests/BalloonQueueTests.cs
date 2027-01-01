using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.Collections.Generic;
using System.Windows.Forms;

namespace Eclusa.Tests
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
        public void ANoticeThatAClickActsOnMayStayOnScreenForAWhileAfterItEndedHere()
        {
            var now = System.TimeSpan.Zero;
            var queue = new BalloonQueue(_ => { }, () => 5, () => now);
            Assert.IsFalse(queue.ClickableMayBeOnScreen, "nothing was shown");

            queue.Add(Notice("rules changed", () => { }));
            Assert.IsFalse(queue.ClickableMayBeOnScreen, "while on screen it is busy, which says more");
            for (int i = 0; queue.IsBusy; ++i)      // on screen while the user is there: no longer counted after 5 + 30 s
            {
                Assert.IsTrue(i < 40);
                now += System.TimeSpan.FromSeconds(1);
                queue.Tick(notificationOnScreen: true, userIsActive: true);
            }
            Assert.IsTrue(queue.ClickableMayBeOnScreen, "Windows may still show it");
            now += BalloonQueue.ClickableMayLinger - System.TimeSpan.FromSeconds(1);
            Assert.IsTrue(queue.ClickableMayBeOnScreen);
            now += System.TimeSpan.FromSeconds(1);
            Assert.IsFalse(queue.ClickableMayBeOnScreen, "only for a while");

            // One that a click does nothing on leaves it as it was; a click on the screen or in the notification center ends it.
            queue.Add(Notice("password needed", () => { }));
            queue.Closed();
            queue.Tick(notificationOnScreen: false, userIsActive: true);
            queue.Closed();
            Assert.IsTrue(queue.ClickableMayBeOnScreen);
            queue.Add(Notice("settings updated"));
            queue.Tick(notificationOnScreen: false, userIsActive: true);
            queue.Closed();
            Assert.IsTrue(queue.ClickableMayBeOnScreen, "it may be on screen still, beside the newer one");
            queue.EndByClick();
            Assert.IsFalse(queue.ClickableMayBeOnScreen, "clicked: Windows took it away");

            queue.Add(Notice("rules changed", () => { }));
            queue.EndByClick();
            Assert.IsFalse(queue.IsBusy);
            Assert.IsFalse(queue.ClickableMayBeOnScreen);
        }

        [TestMethod]
        public void OnlyANoticeThatAClickActsOnIsTakenToStayAndANotificationKeepingTheKeyboardKeepsItLonger()
        {
            var now = System.TimeSpan.Zero;
            var queue = new BalloonQueue(_ => { }, () => 5, () => now);
            void EndOnScreen()
            {
                queue.Tick(notificationOnScreen: true, userIsActive: true);
                queue.Closed();
            }

            queue.Add(Notice("settings updated"));
            EndOnScreen();
            Assert.IsFalse(queue.IsBusy);
            Assert.IsFalse(queue.ClickableMayBeOnScreen, "a click does nothing on it");

            queue.Add(Notice("password needed", () => { }));
            EndOnScreen();
            Assert.IsTrue(queue.ClickableMayBeOnScreen);
            now += System.TimeSpan.FromMinutes(1);
            queue.Add(Notice("settings updated"));
            EndOnScreen();
            now += System.TimeSpan.FromSeconds(61);
            Assert.IsFalse(queue.ClickableMayBeOnScreen, "the newer one, which a click does nothing on, does not count it again");

            // While a notification keeps the keyboard, the while counts again from then, up to its limit.
            queue.Add(Notice("password needed", () => { }));
            EndOnScreen();
            System.TimeSpan ended = now;
            now += System.TimeSpan.FromSeconds(110);
            queue.NotificationKeepsKeyboard();
            now = ended + System.TimeSpan.FromSeconds(229);
            Assert.IsTrue(queue.ClickableMayBeOnScreen);
            now = ended + System.TimeSpan.FromSeconds(231);
            Assert.IsFalse(queue.ClickableMayBeOnScreen, "2 minutes after it was last seen keeping the keyboard");
            queue.NotificationKeepsKeyboard();
            Assert.IsFalse(queue.ClickableMayBeOnScreen, "once it has run out, a notification with the keyboard does not bring it back");

            // Also while a newer one waits behind it on screen.
            queue.Add(Notice("password needed", () => { }));
            EndOnScreen();
            ended = now;
            queue.Add(Notice("settings updated"));
            now += System.TimeSpan.FromSeconds(100);
            Assert.IsTrue(queue.IsBusy);
            Assert.IsFalse(queue.ClickableMayBeOnScreen, "busy, which says more");
            Assert.IsTrue(queue.ClickableMayStay);
            queue.NotificationKeepsKeyboard();
            now += System.TimeSpan.FromSeconds(50);
            EndOnScreen();
            now = ended + System.TimeSpan.FromSeconds(210);
            Assert.IsTrue(queue.ClickableMayBeOnScreen, "counted from when the keyboard was last seen kept");

            queue.Add(Notice("password needed", () => { }));
            EndOnScreen();
            ended = now;
            while (now - ended < BalloonQueue.ClickableMayLingerAtMost)
            {
                Assert.IsTrue(queue.ClickableMayBeOnScreen);
                queue.NotificationKeepsKeyboard();
                now += System.TimeSpan.FromMinutes(1);
            }
            Assert.IsFalse(queue.ClickableMayBeOnScreen, "not for longer than its limit");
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
        public void OnlyTheNewestNoticeOnATopicWaitsAndInThePlaceOfTheFirst()
        {
            var shown = new List<string>();
            var queue = new BalloonQueue(b => shown.Add(b.Text), () => 5);
            Balloon Refusal(string text) => new(text, ToolTipIcon.Error, 5000, Topic: EclusaController.PasswordRefusalTopic);

            queue.Add(Refusal("wrong 1"));          // on screen: it stays, Windows shows it already
            queue.Add(Notice("rules changed"));
            queue.Add(Refusal("wrong 2"));
            queue.Add(Notice("update"));
            queue.Add(Refusal("wrong 3"));
            queue.Add(Refusal("wait 2 min or elevate"));
            queue.Add(Notice("no topic"));
            queue.Add(Notice("no topic"));          // without a topic, nothing takes another's place

            while (queue.IsBusy)
            {
                queue.End();
                queue.ShowNext();
            }
            CollectionAssert.AreEqual(new[] { "wrong 1", "rules changed", "wait 2 min or elevate", "update", "no topic", "no topic" }, shown);

            queue.Add(Refusal("wrong 4"));
            queue.Add(Refusal("wrong 5"));
            queue.End();
            queue.ShowNext();
            Assert.AreEqual("wrong 5", queue.Last!.Text, "the one already shown is not taken back: the newer one comes after it");
            Assert.AreEqual(8, shown.Count);
        }

        [TestMethod]
        public void AWordOfWindowsAboutTheLastNoticeDoesNotEndTheNextOne()
        {
            var shown = new List<string>();
            var queue = new BalloonQueue(b => shown.Add(b.Text), () => 5);
            foreach (string text in new[] { "first", "second", "third" })
                queue.Add(Notice(text));

            queue.Tick(true, false);
            queue.Closed();
            queue.ShowNext();
            queue.Closed();     // Windows says it twice
            queue.ShowNext();
            CollectionAssert.AreEqual(new[] { "first", "second" }, shown);
            Assert.IsTrue(queue.IsBusy);

            queue.Tick(true, false);
            queue.Closed();
            queue.ShowNext();
            CollectionAssert.AreEqual(new[] { "first", "second", "third" }, shown);
        }

        [TestMethod]
        public void ANoticeStaysWhileNobodyIsThere()
        {
            // Windows leaves it on screen as well: a second one would wait behind it and take the click when the user is back.
            var shown = new List<string>();
            var queue = new BalloonQueue(b => shown.Add(b.Text), () => 5);
            queue.Add(Notice("first"));
            queue.Add(Notice("second"));
            for (int second = 0; second < 3600; ++second)
                queue.Tick(true, false);
            queue.ShowNext();
            CollectionAssert.AreEqual(new[] { "first" }, shown);
        }

        [TestMethod]
        public void ANoticeThatLeavesTheScreenEndsEvenIfWindowsDoesNotSaySo()
        {
            var queue = new BalloonQueue(_ => { }, () => 5);
            queue.Add(Notice("first"));
            queue.Tick(false, true);    // not on screen yet
            queue.Tick(true, true);
            queue.Tick(true, true);
            Assert.IsTrue(queue.IsBusy);
            queue.Tick(false, true);
            Assert.IsFalse(queue.IsBusy);
        }

        [TestMethod]
        public void ANoticeThatDoNotDisturbKeepsOffTheScreenEnds()
        {
            var queue = new BalloonQueue(_ => { }, () => 300);
            for (int notice = 0; notice < 2; ++notice)      // the count starts again for the next one
            {
                queue.Add(Notice("notice"));
                for (int second = 1; second < 7; ++second)
                {
                    queue.Tick(false, false);
                    Assert.IsTrue(queue.IsBusy, $"after {second} s");
                }
                queue.Tick(false, false);
                Assert.IsFalse(queue.IsBusy);
            }
        }

        // A notice of the service that was never on screen is only in the notification center, which goes with this tray's
        // icon: the tray that takes over has to show it again. The tray's own confirmations are not handed over.
        [TestMethod]
        public void AServiceNoticeNeverOnScreenIsRemembered()
        {
            var queue = new BalloonQueue(_ => { }, () => 300);
            queue.Add(Notice("confirmation"));
            for (int second = 0; second < 7; ++second)
                queue.Tick(false, false);
            Assert.IsFalse(queue.IsBusy);
            Assert.IsFalse(queue.MissedServiceNotice, "a confirmation of the tray");
            Assert.IsFalse(queue.HasServiceNotice);

            queue.Add(ServiceNotice("seen"));
            Assert.IsTrue(queue.HasServiceNotice, "on screen");
            queue.Add(Notice("confirmation"));
            queue.Tick(true, true);
            queue.Tick(false, true);
            Assert.IsFalse(queue.MissedServiceNotice, "it was on screen");
            Assert.IsFalse(queue.HasServiceNotice, "only a confirmation waits");
            queue.ShowNext();
            Assert.IsFalse(queue.HasServiceNotice, "a confirmation is on screen");
            queue.End();

            queue.Add(ServiceNotice("missed"));
            for (int second = 0; second < 7; ++second)
                queue.Tick(false, false);
            Assert.IsTrue(queue.MissedServiceNotice);
        }

        // Windows may close a notice that never came on screen; within the first second its word is about the one before.
        [TestMethod]
        public void AServiceNoticeWindowsClosedUnseenIsRemembered()
        {
            var queue = new BalloonQueue(_ => { }, () => 300);
            queue.Add(ServiceNotice("notice"));
            queue.Closed();
            Assert.IsTrue(queue.IsBusy, "the word was about the one before");
            queue.Tick(false, false);
            queue.Closed();
            Assert.IsFalse(queue.IsBusy);
            Assert.IsTrue(queue.MissedServiceNotice);

            var seen = new BalloonQueue(_ => { }, () => 300);
            seen.Add(ServiceNotice("notice"));
            seen.Tick(true, false);
            seen.Closed();
            seen.Closed();      // Windows often says so twice
            Assert.IsFalse(seen.MissedServiceNotice);
        }

        private static Balloon ServiceNotice(string text) => new(text, ToolTipIcon.Info, 5000, FromService: true);

        [TestMethod]
        public void ANoticeThatNeverSeemsToGoDoesNotHoldBackTheNextOneForEver()
        {
            var queue = new BalloonQueue(_ => { }, () => 5);
            queue.Add(Notice("first"));
            for (int second = 1; second < 35; ++second)
            {
                queue.Tick(true, true);
                Assert.IsTrue(queue.IsBusy, $"after {second} s");
            }
            queue.Tick(true, true);
            Assert.IsFalse(queue.IsBusy);
        }
    }
}

using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;

namespace Eclusa.Tests
{
    /// <summary>AutoLearn's notice about programs that wait for the password comes back if it is ignored.</summary>
    [TestClass]
    public class PendingNoticeTests
    {
        private static readonly TimeSpan Start = TimeSpan.FromHours(1);
        private static readonly TimeSpan Later = Start + PendingNotice.RepeatAfter;

        [TestMethod]
        public void MorePromptsAreAnnouncedAtOnce()
        {
            var notice = new PendingNotice();
            Assert.IsFalse(notice.IsDue(0, Start, true));
            Assert.IsTrue(notice.IsDue(1, Start, false));

            notice.Shown(1, Start);
            Assert.IsFalse(notice.IsDue(1, Start, true));
            Assert.IsTrue(notice.IsDue(2, Start, false));
        }

        [TestMethod]
        public void AnIgnoredNoticeComesBackWithoutAnotherProgram()
        {
            var notice = new PendingNotice();
            notice.Shown(2, Start);

            Assert.IsFalse(notice.IsDue(2, Later - TimeSpan.FromSeconds(1), true));
            Assert.IsTrue(notice.IsDue(2, Later, true));
            Assert.IsTrue(notice.IsDue(1, Later, true), "also when fewer wait");
            Assert.IsFalse(notice.IsDue(0, Later, true), "not when none waits any more");

            notice.Shown(2, Later);
            Assert.IsFalse(notice.IsDue(2, Later + TimeSpan.FromMinutes(1), true), "one at a time");
            Assert.IsTrue(notice.IsDue(2, Later + PendingNotice.RepeatAfter, true), "and again");
        }

        [TestMethod]
        public void ARepetitionWaitsForTheUserToComeBack()
        {
            var notice = new PendingNotice();
            notice.Shown(1, Start);
            Assert.IsFalse(notice.IsDue(1, Later + TimeSpan.FromHours(8), false));
            Assert.IsTrue(notice.IsDue(1, Later + TimeSpan.FromHours(8), true));
        }

        [TestMethod]
        public void AfterTheProgramsWereReviewedTheNextOneIsAnnouncedAtOnce()
        {
            var notice = new PendingNotice();
            notice.Shown(5, Start);
            notice.Reset();
            Assert.IsTrue(notice.IsDue(1, Start, false));
        }
    }
}

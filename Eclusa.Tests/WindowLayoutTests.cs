using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.Drawing;
using System.Windows.Forms;

namespace Eclusa.Tests
{
    /// <summary>Saved window sizes follow the scale of the screen, and windows open entirely on it.</summary>
    [TestClass]
    public class WindowLayoutTests
    {
        private static readonly Rectangle Small = new(0, 0, 1280, 728);     // 1280x800 with a taskbar at 150%
        private static readonly Rectangle Right = new(1280, 0, 1920, 1040);

        [TestMethod]
        public void ScaleLayouts_AnotherScale_ScalesSizesAndColumnsButNotPositions()
        {
            var settings = new ControllerSettings
            {
                LayoutDpi = 96,
                SettingsFormWindowSize = new Size(748, 468),
                SettingsFormWindowLoc = new Point(86, 79),
            };
            settings.SettingsFormAppListColumnWidths["application"] = 100;
            settings.WindowPlacements["WildcardPatternForm"] = new SavedWindowPlacement { X = 10, Y = 20, Width = 400, Height = 200 };

            settings.ScaleLayouts(144);

            Assert.AreEqual(new Size(1122, 702), settings.SettingsFormWindowSize);
            Assert.AreEqual(new Point(86, 79), settings.SettingsFormWindowLoc);
            Assert.AreEqual(150, settings.SettingsFormAppListColumnWidths["application"]);
            Assert.AreEqual(600, settings.WindowPlacements["WildcardPatternForm"].Width);
            Assert.AreEqual(300, settings.WindowPlacements["WildcardPatternForm"].Height);
            Assert.AreEqual(10, settings.WindowPlacements["WildcardPatternForm"].X);
            Assert.AreEqual(new Size(0, 0), settings.ConnFormWindowSize, "a window without a saved size stays without one");

            settings.ScaleLayouts(144);
            Assert.AreEqual(new Size(1122, 702), settings.SettingsFormWindowSize, "only once per change");

            settings.ScaleLayouts(96);
            Assert.AreEqual(new Size(748, 468), settings.SettingsFormWindowSize);
        }

        [TestMethod]
        public void ScaleLayouts_UnknownScale_KeepsTheSizes()
        {
            var settings = new ControllerSettings { SettingsFormWindowSize = new Size(748, 468) };
            settings.ScaleLayouts(144);
            Assert.AreEqual(new Size(748, 468), settings.SettingsFormWindowSize);
            Assert.AreEqual(144, settings.LayoutDpi);

            ControllerSettings roundTripped = SerializationHelper.Deserialize(SerializationHelper.Serialize(settings), new ControllerSettings());
            Assert.AreEqual(144, roundTripped.LayoutDpi);
        }

        [TestMethod]
        public void FitToScreens_BottomBehindTheTaskbar_MovesUp()
        {
            Assert.AreEqual(new Rectangle(76, 26, 1122, 702), Utils.FitToScreens(new Rectangle(76, 70, 1122, 702), true, Small, new[] { Small }));
            // Too tall: smaller if it can be resized, otherwise at least its title bar stays on screen.
            Assert.AreEqual(new Rectangle(76, 0, 1144, 728), Utils.FitToScreens(new Rectangle(76, 70, 1144, 730), true, Small, new[] { Small }));
            Assert.AreEqual(new Rectangle(76, 0, 600, 900), Utils.FitToScreens(new Rectangle(76, 70, 600, 900), false, Small, new[] { Small }));
        }

        [TestMethod]
        public void FitToScreens_WhereTheUserPutIt_Stays()
        {
            var middle = new Rectangle(100, 50, 800, 500);
            Assert.AreEqual(middle, Utils.FitToScreens(middle, true, Small, new[] { Small }));
            // At the edge of the screen, with the transparent border beyond it.
            var edge = new Rectangle(-7, 0, 647, 735);
            Assert.AreEqual(new Rectangle(-7, 0, 647, 728), Utils.FitToScreens(edge, true, Small, new[] { Small }));
            // Across two monitors.
            var across = new Rectangle(1000, 100, 600, 400);
            Assert.AreEqual(across, Utils.FitToScreens(across, true, Right, new[] { Small, Right }));
        }

        [TestMethod]
        public void FitToScreens_MonitorGone_ComesBack()
        {
            Assert.AreEqual(new Rectangle(480, 100, 800, 500), Utils.FitToScreens(new Rectangle(2000, 100, 800, 500), true, Small, new[] { Small }));
            Assert.AreEqual(new Rectangle(0, 0, 800, 500), Utils.FitToScreens(new Rectangle(-3000, -900, 800, 500), true, Small, new[] { Small }));
        }

        /// <summary>A window the way the designer writes it: Windows Forms cuts it to the screen when its size is set.</summary>
        private static Form WindowOf(Size whole, FormBorderStyle border, out Button close, out ListView list)
        {
            var form = new Form();
            form.SuspendLayout();
            list = new ListView { Bounds = new Rectangle(12, 12, whole.Width - 24, whole.Height - 80), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };
            close = new Button { Bounds = new Rectangle(whole.Width - 102, whole.Height - 45, 90, 33), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            form.FormBorderStyle = border;
            form.ClientSize = whole;
            form.Controls.Add(list);
            form.Controls.Add(close);
            form.ResumeLayout(false);
            form.PerformLayout();
            return form;
        }

        [TestMethod]
        public void AResizableWindowLargerThanTheScreen_KeepsItsControlsInside()
        {
            Size whole = SystemInformation.MaxWindowTrackSize + new Size(300, 200);
            using Form form = WindowOf(whole, FormBorderStyle.Sizable, out Button close, out ListView list);
            Assert.IsTrue(form.ClientSize.Width < whole.Width, "control: Windows Forms has cut the window");

            Utils.KeepControlsReachable(form, whole);
            foreach (Size size in new[] { form.Size, new Size(900, 500), new Size(700, 400) })
            {
                form.Size = size;
                Assert.AreEqual(form.ClientSize.Width - 12, close.Right, $"the button, {size}");
                Assert.AreEqual(form.ClientSize.Height - 12, close.Bottom, $"the button, {size}");
                Assert.AreEqual(form.ClientSize.Width - 12, list.Right, $"the list, {size}");
                Assert.AreEqual(12, list.Left);
            }
        }

        [TestMethod]
        public void AResizableWindowThatFits_StaysAsDesigned()
        {
            var whole = new Size(600, 400);
            using Form form = WindowOf(whole, FormBorderStyle.Sizable, out Button close, out _);
            Utils.KeepControlsReachable(form, whole);
            Assert.AreEqual(whole, form.ClientSize);
            Assert.AreEqual(new Point(498, 355), close.Location);
        }

        [TestMethod]
        public void AFixedWindowTallerThanTheScreen_ScrollsToItsButtons()
        {
            foreach (int more in new[] { -60, 200 })     // taller than the free part of the screen, and than all of it
            {
                Size whole = new(600, SystemInformation.MaxWindowTrackSize.Height + more);
                using Form form = WindowOf(whole, FormBorderStyle.FixedDialog, out Button close, out _);
                var workArea = new Rectangle(0, 0, 1000, SystemInformation.MaxWindowTrackSize.Height - 90);
                form.StartPosition = FormStartPosition.Manual;
                form.Show();

                Utils.ScrollIfTaller(form, whole, workArea);

                Assert.AreEqual(workArea.Height, form.Height);
                Assert.IsTrue(form.VerticalScroll.Visible, "it scrolls");
                Assert.IsFalse(form.HorizontalScroll.Visible, "only up and down");
                Assert.AreEqual(whole.Width, form.ClientSize.Width);
                Assert.AreEqual(new Point(498, whole.Height - 45), close.Location, "the button stays at its place");
                form.ScrollControlIntoView(close);
                Assert.IsTrue(form.ClientRectangle.Contains(close.Bounds), $"the button can be reached: {close.Bounds} in {form.ClientRectangle}");
            }
        }

        [TestMethod]
        public void AFixedWindowThatFits_DoesNotScroll()
        {
            var whole = new Size(600, 400);
            using Form form = WindowOf(whole, FormBorderStyle.FixedDialog, out _, out _);
            Utils.ScrollIfTaller(form, whole, new Rectangle(0, 0, 1000, 700));
            Assert.IsFalse(form.AutoScroll);
            Assert.AreEqual(whole, form.ClientSize);
        }
    }
}

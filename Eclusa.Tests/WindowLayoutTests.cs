using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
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

        /// <summary>
        /// A window the way the designer writes it, for a screen on which everything is scaled. Its size is the one after that.
        /// </summary>
        private static Form WindowOf(Size whole, FormBorderStyle border, out Button close, out ListView list, float scale = 1)
        {
            Rectangle Designed(int x, int y, int width, int height) =>
                new((int)Math.Round(x / scale), (int)Math.Round(y / scale), (int)Math.Round(width / scale), (int)Math.Round(height / scale));

            var form = new Form { AutoScaleMode = AutoScaleMode.Font };
            SizeF unit = form.CurrentAutoScaleDimensions;
            form.SuspendLayout();
            list = new ListView { Bounds = Designed(12, 12, whole.Width - 24, whole.Height - 80), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };
            close = new Button { Bounds = Designed(whole.Width - 102, whole.Height - 46, 90, 34), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            form.AutoScaleDimensions = new SizeF(unit.Width / scale, unit.Height / scale);
            form.FormBorderStyle = border;
            form.ClientSize = Designed(0, 0, whole.Width, whole.Height).Size;
            form.Controls.Add(list);
            form.Controls.Add(close);
            form.ResumeLayout(false);
            form.PerformLayout();
            return form;
        }

        private static void AreNear(int expected, int actual, string what)
        {
            // Windows Forms does not scale the border of a list, so scaled ones are some pixels smaller than designed.
            Assert.IsTrue(Math.Abs(expected - actual) <= 4, $"{what}: {actual} instead of {expected}");
        }

        [TestMethod]
        [DataRow(1f)]
        [DataRow(2f)]
        public void AResizableWindowLargerThanTheScreen_KeepsItsControlsInside(float scale)
        {
            Size whole = SystemInformation.MaxWindowTrackSize + new Size(300, 200);
            using (Form before = WindowOf(whole, FormBorderStyle.Sizable, out Button cut, out _, scale))
            {
                before.Show();
                Console.WriteLine($"without the correction, scale {scale}: window {before.Size}, inside {before.ClientSize}, button {cut.Bounds}");
                Assert.IsTrue((scale == 1) || (cut.Left > before.ClientSize.Width), "control: a scaled window loses its button");
            }

            using Form form = WindowOf(whole, FormBorderStyle.Sizable, out Button close, out ListView list, scale);
            Utils.KeepControlsReachable(form, whole);
            form.Show();
            foreach (Size size in new[] { form.Size, new Size(900, 500), new Size(700, 400) })
            {
                form.Size = size;
                AreNear(form.ClientSize.Width - 12, close.Right, $"right of the button, {size}");
                AreNear(form.ClientSize.Height - 12, close.Bottom, $"bottom of the button, {size}");
                AreNear(form.ClientSize.Width - 12, list.Right, $"right of the list, {size}");
                AreNear(12, list.Left, $"left of the list, {size}");
            }
        }

        [TestMethod]
        public void AResizableWindowThatFits_StaysAsDesigned()
        {
            var whole = new Size(600, 400);
            using Form form = WindowOf(whole, FormBorderStyle.Sizable, out Button close, out _);
            Utils.KeepControlsReachable(form, whole);
            Assert.AreEqual(whole, form.ClientSize);
            Assert.AreEqual(new Point(498, 354), close.Location);
        }

        [TestMethod]
        [DataRow(1f, -60)]      // taller than the free part of the screen
        [DataRow(1f, 200)]      // taller than all of it
        [DataRow(2f, 200)]
        public void AFixedWindowTallerThanTheScreen_ScrollsToItsButtons(float scale, int more)
        {
            Size whole = new(600, SystemInformation.MaxWindowTrackSize.Height + more);
            using Form form = WindowOf(whole, FormBorderStyle.FixedDialog, out Button close, out _, scale);
            using var banner = new Panel { Bounds = new Rectangle(0, 0, whole.Width + 16, 10) };    // as wide as the window with its frame
            form.Controls.Add(banner);
            Utils.KeepControlsReachable(form, whole);
            form.Show();

            Rectangle workArea = Screen.FromControl(form).WorkingArea;
            Assert.AreEqual(workArea.Height, form.Height);
            Assert.IsTrue(form.VerticalScroll.Visible, "it scrolls");
            Assert.IsFalse(form.HorizontalScroll.Visible, "only up and down");
            Assert.AreEqual(whole.Width, form.ClientSize.Width);
            AreNear(498, close.Left - form.AutoScrollPosition.X, "left of the button");
            AreNear(whole.Height - 46, close.Top - form.AutoScrollPosition.Y, "top of the button");
            form.ScrollControlIntoView(close);
            Assert.IsTrue(form.ClientRectangle.Contains(close.Bounds), $"the button can be reached: {close.Bounds} in {form.ClientRectangle}");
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

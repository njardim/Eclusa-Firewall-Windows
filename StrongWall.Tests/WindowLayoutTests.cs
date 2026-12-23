using Microsoft.VisualStudio.TestTools.UnitTesting;
using System.Drawing;

namespace StrongWall.Tests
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
    }
}

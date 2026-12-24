using DarkModeForms;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Drawing;
using System.Windows.Forms;

namespace Eclusa.Tests
{
    /// <summary>In the dark theme, disabled check boxes and radio buttons are dark, and their texts are where they were.</summary>
    [TestClass]
    public class DisabledCheckTests
    {
        private static readonly Color Back = Color.FromArgb(32, 32, 32);
        private static readonly Color Text = Color.FromArgb(176, 176, 176);

        private static ButtonBase Create(Type type, bool isChecked, RightToLeft direction, float fontSize)
        {
            var control = (ButtonBase)Activator.CreateInstance(type);
            if (control is CheckBox box)
                box.Checked = isChecked;
            else
                ((RadioButton)control).Checked = isChecked;
            control.Font = new Font("Microsoft Sans Serif", fontSize);
            control.RightToLeft = direction;
            control.Text = "HHH blocklist";
            control.BackColor = Back;
            control.ForeColor = Color.White;
            control.AutoSize = true;
            control.UseCompatibleTextRendering = false;     // as the application sets it for all
            control.CreateControl();
            control.Size = control.PreferredSize;
            return control;
        }

        private static Bitmap Draw(Control control)
        {
            var picture = new Bitmap(control.Width, control.Height);
            control.DrawToBitmap(picture, new Rectangle(Point.Empty, control.Size));
            return picture;
        }

        // The columns with something else than the background, from the side of the text: the text begins after the last gap
        // that is wider than those between letters.
        private static (int First, int Last) TextColumns(Bitmap picture, bool rightToLeft, int glyph)
        {
            int first = -1, last = -1;
            for (int x = rightToLeft ? 0 : (glyph + 1); x < (rightToLeft ? (picture.Width - glyph - 1) : picture.Width); ++x)
            {
                for (int y = 0; y < picture.Height; ++y)
                {
                    if (picture.GetPixel(x, y).GetBrightness() > 0.35f)
                    {
                        if (first < 0)
                            first = x;
                        last = x;
                        break;
                    }
                }
            }
            return (first, last);
        }

        [TestMethod]
        [DataRow(typeof(CheckBox), RightToLeft.No, 8.25f)]
        [DataRow(typeof(CheckBox), RightToLeft.No, 12f)]
        [DataRow(typeof(CheckBox), RightToLeft.Yes, 8.25f)]
        [DataRow(typeof(RadioButton), RightToLeft.No, 8.25f)]
        [DataRow(typeof(RadioButton), RightToLeft.Yes, 8.25f)]
        public void ADisabledOneIsDarkAndItsTextStaysInPlace(Type type, RightToLeft direction, float fontSize)
        {
            using ButtonBase control = Create(type, false, direction, fontSize);
            using Bitmap enabled = Draw(control);
            control.Paint += (_, e) => DarkModeCS.PaintDisabledCheck(e.Graphics, control, Text);
            control.Enabled = false;
            using Bitmap disabled = Draw(control);

            for (int x = 0; x < disabled.Width; ++x)
                for (int y = 0; y < disabled.Height; ++y)
                    Assert.IsTrue(disabled.GetPixel(x, y).GetBrightness() <= Text.GetBrightness() + 0.02f, $"too light at {x},{y}: {disabled.GetPixel(x, y)}");

            using Graphics g = Graphics.FromImage(enabled);
            int glyph = CheckBoxRenderer.GetGlyphSize(g, System.Windows.Forms.VisualStyles.CheckBoxState.UncheckedNormal).Width;
            (int First, int Last) before = TextColumns(enabled, direction == RightToLeft.Yes, glyph);
            (int First, int Last) after = TextColumns(disabled, direction == RightToLeft.Yes, glyph);
            Console.WriteLine($"{type.Name} {direction} {fontSize}: enabled {before}, disabled {after}, width {enabled.Width}, glyph {glyph}");
            Assert.IsTrue(before.First >= 0 && after.First >= 0, "both have a text");
            Assert.IsTrue(Math.Abs(before.First - after.First) <= 2, $"the text begins at {after.First}, enabled at {before.First}");
            Assert.IsTrue(Math.Abs(before.Last - after.Last) <= 2, $"the text ends at {after.Last}, enabled at {before.Last}");
        }

        [TestMethod]
        [DataRow(ContentAlignment.TopLeft, RightToLeft.No)]
        [DataRow(ContentAlignment.MiddleRight, RightToLeft.No)]
        [DataRow(ContentAlignment.MiddleCenter, RightToLeft.No)]
        [DataRow(ContentAlignment.TopLeft, RightToLeft.Yes)]
        public void ADisabledLabelCanBeReadAndItsTextStaysInPlace(ContentAlignment align, RightToLeft direction)
        {
            using var label = new Label
            {
                Text = "HHH TCP:", Font = new Font("Microsoft Sans Serif", 8.25f), Size = new Size(140, 24), TextAlign = align, RightToLeft = direction,
                BackColor = Back, ForeColor = Color.White, UseCompatibleTextRendering = false
            };
            label.CreateControl();
            using Bitmap enabled = Draw(label);
            label.Paint += (_, e) => DarkModeCS.PaintDisabledLabel(e.Graphics, label, Text);
            label.Enabled = false;
            using Bitmap disabled = Draw(label);

            (int First, int Last) before = TextColumns(enabled, true, -1);
            (int First, int Last) after = TextColumns(disabled, true, -1);
            Console.WriteLine($"{align} {direction}: enabled {before}, disabled {after}");
            Assert.IsTrue(before.First >= 0 && after.First >= 0, "both have a text that can be read");
            Assert.IsTrue(Math.Abs(before.First - after.First) <= 2, $"the text begins at {after.First}, enabled at {before.First}");
            Assert.IsTrue(Math.Abs(before.Last - after.Last) <= 2, $"the text ends at {after.Last}, enabled at {before.Last}");
        }

        [TestMethod]
        [DataRow(TextImageRelation.Overlay, RightToLeft.No)]
        [DataRow(TextImageRelation.Overlay, RightToLeft.Yes)]
        [DataRow(TextImageRelation.ImageBeforeText, RightToLeft.No)]
        [DataRow(TextImageRelation.ImageBeforeText, RightToLeft.Yes)]
        public void ADisabledButtonCanBeReadAndItsTextStaysInPlace(TextImageRelation relation, RightToLeft direction)
        {
            using var icon = new Bitmap(16, 16);
            using (Graphics g = Graphics.FromImage(icon))
                g.Clear(Color.Red);
            using var button = new Button
            {
                Text = "HHH", Font = new Font("Microsoft Sans Serif", 8.25f), Size = new Size(120, 33), RightToLeft = direction, FlatStyle = FlatStyle.Flat,
                Image = icon, ImageAlign = ContentAlignment.MiddleLeft, TextImageRelation = relation, BackColor = Back, ForeColor = Color.White, UseCompatibleTextRendering = false
            };
            button.FlatAppearance.BorderColor = Back;
            button.CreateControl();
            using Bitmap enabled = Draw(button);
            button.Paint += (_, e) => DarkModeCS.PaintDisabledButton(e.Graphics, button, Text);
            button.Enabled = false;
            using Bitmap disabled = Draw(button);

            const int ICON = 16 + 8;
            (int First, int Last) before = TextColumns(enabled, direction == RightToLeft.Yes, ICON);
            (int First, int Last) after = TextColumns(disabled, direction == RightToLeft.Yes, ICON);
            Console.WriteLine($"{relation} {direction}: enabled {before}, disabled {after}");
            Assert.IsTrue(before.First >= 0 && after.First >= 0, "both have a text that can be read");
            Assert.IsTrue(Math.Abs(before.First - after.First) <= 2, $"the text begins at {after.First}, enabled at {before.First}");
            Assert.IsTrue(Math.Abs(before.Last - after.Last) <= 2, $"the text ends at {after.Last}, enabled at {before.Last}");
        }

        [TestMethod]
        [DataRow(typeof(CheckBox))]
        [DataRow(typeof(RadioButton))]
        public void ACheckedOneShowsIt(Type type)
        {
            Bitmap Disabled(bool isChecked)
            {
                using ButtonBase control = Create(type, isChecked, RightToLeft.No, 8.25f);
                control.Paint += (_, e) => DarkModeCS.PaintDisabledCheck(e.Graphics, control, Text);
                control.Enabled = false;
                return Draw(control);
            }

            using Bitmap off = Disabled(false), on = Disabled(true);
            int different = 0;
            for (int x = 0; x < 13; ++x)
                for (int y = 0; y < off.Height; ++y)
                    different += off.GetPixel(x, y) != on.GetPixel(x, y) ? 1 : 0;
            Assert.IsTrue(different >= 8, $"{different} pixels of the mark");
        }
    }
}

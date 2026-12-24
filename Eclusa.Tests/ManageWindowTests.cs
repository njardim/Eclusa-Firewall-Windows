using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;

namespace Eclusa.Tests
{
    /// <summary>The Manage window, opened as the user sees it: every option and button is whole in every language.</summary>
    [TestClass]
    public class ManageWindowTests
    {
        // With a value, a folder for pictures of the two tabs in every language, for a person to look at.
        private const string PICTURES_VARIABLE = "ECLUSA_TEST_PICTURES";

        // As Program does before the first window: without this, texts are measured and drawn in a way the application never uses.
        [AssemblyInitialize]
        public static void DrawAsTheApplicationDoes(TestContext context)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
        }

        // Shows the window in that language, at its first size, and hands it over. Windows Forms needs a single-threaded apartment.
        private static void WithManage(string language, Action<SettingsForm> look)
        {
            Exception? failure = null;
            var thread = new Thread(() =>
            {
                Thread.CurrentThread.CurrentCulture = Thread.CurrentThread.CurrentUICulture = new CultureInfo(language);
                ControllerSettings? before = ActiveConfig.Controller;
                var databaseBefore = GlobalInstances.AppDatabase;
                try
                {
                    ActiveConfig.Controller = new ControllerSettings { UiTheme = "light" };
                    GlobalInstances.AppDatabase = new DatabaseClasses.AppDatabase();
                    using var form = new SettingsForm(new ServerConfiguration { ActiveProfileName = "Default" }, new ControllerSettings { UiTheme = "light" }) { ShowInTaskbar = false };
                    form.Show();
                    look(form);
                    // Disposed, not closed: closing saves the window's place in the profile of whoever runs the tests.
                }
                catch (Exception e)
                {
                    failure = e;
                }
                finally
                {
                    ActiveConfig.Controller = before;
                    GlobalInstances.AppDatabase = databaseBefore;
                }
            });
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            thread.Join();
            if (failure is not null)
                throw new AssertFailedException($"{language}: {failure}", failure);
        }

        private static T Find<T>(Control form, string name) where T : Control
        {
            return (T)form.Controls.Find(name, true).Single();
        }

        private static IEnumerable<Control> Below(Control parent)
        {
            return parent.Controls.Cast<Control>().SelectMany(c => Below(c).Prepend(c));
        }

        private static void Show(Form form, TabPage page)
        {
            Find<TabControl>(form, "tabControl1").SelectedTab = page;
            Application.DoEvents();
        }

        private static void AssertWhole(string language, Control page, bool wide = true)
        {
            foreach (Control control in Below(page))
            {
                string name = $"{language}: {control.Name} '{control.Text}' {control.Bounds}";
                // In a small window the page scrolls to what is below its edge.
                if (wide || (control.Parent != page))
                    Assert.IsTrue(control.Parent.ClientRectangle.Contains(control.Bounds), $"{name} is inside {control.Parent.Name} {control.Parent.ClientRectangle}.");
                foreach (Control other in control.Parent.Controls)
                    Assert.IsTrue((other == control) || !other.Bounds.IntersectsWith(control.Bounds), $"{name} is clear of {other.Name} {other.Bounds}.");

                Size text = TextRenderer.MeasureText(control.Text, control.Font);
                if ((control is Button button) && wide)
                {
                    Assert.IsTrue(text.Width + button.Image.Width + 14 <= button.Width, $"{name} has room for its text ({text.Width}) and its image ({button.Image.Width}) on one line.");
                }
                else if ((control is GroupBox) && wide)
                {
                    Assert.IsTrue(text.Width + 16 <= control.Width, $"{name} has room for its title ({text.Width}).");
                }
                else if (control is Label or CheckBox)
                {
                    // A check box's text begins after the box.
                    int width = control.Width - ((control is CheckBox) ? 16 : 0);
                    Size needed = TextRenderer.MeasureText(control.Text, control.Font, new Size(width, int.MaxValue), TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl | TextFormatFlags.NoPadding);
                    Assert.IsTrue((needed.Width <= width) && (needed.Height <= control.Height), $"{name} has room for its text ({needed}).");
                }
            }
        }

        [TestMethod]
        [DataRow("en")]
        [DataRow("bg")]
        [DataRow("cs")]
        [DataRow("de")]
        [DataRow("es")]
        [DataRow("fr")]
        [DataRow("he-IL")]
        [DataRow("hu")]
        [DataRow("it")]
        [DataRow("ja")]
        [DataRow("ko")]
        [DataRow("nl")]
        [DataRow("pl")]
        [DataRow("pt-PT")]
        [DataRow("ru")]
        [DataRow("tr")]
        [DataRow("uk")]
        [DataRow("zh")]
        public void EveryOptionAndButtonIsWhole(string language)
        {
            WithManage(language, form =>
            {
                foreach (string name in new[] { "tabPage1", "tabPage4" })
                {
                    var page = Find<TabPage>(form, name);
                    Show(form, page);

                    string? folder = Environment.GetEnvironmentVariable(PICTURES_VARIABLE);
                    if (!string.IsNullOrEmpty(folder))
                    {
                        Directory.CreateDirectory(folder);
                        using var picture = new Bitmap(form.Width, form.Height);
                        form.DrawToBitmap(picture, new Rectangle(Point.Empty, form.Size));
                        picture.Save(Path.Combine(folder, $"{(name == "tabPage1" ? "general" : "maintenance")}-{language}.png"), ImageFormat.Png);
                    }

                    AssertWhole(language, page);
                    Assert.IsFalse(page.VerticalScroll.Visible || page.HorizontalScroll.Visible, $"{language}: {name} fits without scrolling.");
                }
            });
        }

        [TestMethod]
        public void InASmallWindow_TheOptionsScroll()
        {
            WithManage("pt-PT", form =>
            {
                form.Size = new Size(form.Width * 2 / 3, form.Height / 2);
                foreach (string name in new[] { "tabPage1", "tabPage4" })
                {
                    var page = Find<TabPage>(form, name);
                    Show(form, page);
                    Assert.IsTrue(page.VerticalScroll.Visible && !page.HorizontalScroll.Visible, $"{name} scrolls, and only up and down.");
                    AssertWhole("pt-PT, narrow", page, wide: false);
                }
            });
        }

        [TestMethod]
        public void TheTabKeyGoesThroughTheOptionsInTheOrderTheyAreRead()
        {
            WithManage("en", form =>
            {
                foreach (string name in new[] { "tabPage1", "tabPage4" })
                {
                    var page = Find<TabPage>(form, name);
                    Show(form, page);
                    var order = new List<Point>();
                    for (Control? c = page.GetNextControl(null, true); c is not null; c = page.GetNextControl(c, true))
                    {
                        if (c.TabStop && c.CanSelect && (c.Controls.Count == 0))
                            order.Add(page.PointToClient(c.Parent.PointToScreen(c.Location)));
                    }

                    Assert.IsTrue(order.Count >= 5, $"{name}: {order.Count} controls take the keyboard.");
                    // Group by group: down inside each, and from the left group to the one on its right.
                    var groups = Below(page).OfType<GroupBox>().Select(g => page.RectangleToClient(g.Parent.RectangleToScreen(g.Bounds))).ToList();
                    var expected = order.OrderBy(p => { Rectangle g = groups.Single(r => r.Contains(p)); return (g.Top, g.Left, p.Y, p.X); }).ToList();
                    CollectionAssert.AreEqual(expected, order, name);
                }
            });
        }

        private static void FindCutButtons(Control window, List<string> cut)
        {
            foreach (Button button in Below(window).OfType<Button>().Where(b => (b.Image is not null) && !b.AutoSize))
            {
                // Text in the middle of the button leaves the icon's width on both sides.
                int width = button.Width - ((button.TextImageRelation == TextImageRelation.Overlay) ? (2 * (button.Image.Width + 6)) : (button.Image.Width + 14));
                Size text = TextRenderer.MeasureText(button.Text, button.Font, new Size(width, int.MaxValue), TextFormatFlags.WordBreak);
                if ((text.Width > width) || (text.Height > button.Height - 4))
                    cut.Add($"{window.Name}.{button.Name} '{button.Text}' {button.Size}, {button.TextImageRelation}: {text} does not fit in {width}");
            }
        }

        [TestMethod]
        [DataRow("en")]
        [DataRow("bg")]
        [DataRow("cs")]
        [DataRow("de")]
        [DataRow("es")]
        [DataRow("fr")]
        [DataRow("he-IL")]
        [DataRow("hu")]
        [DataRow("it")]
        [DataRow("ja")]
        [DataRow("ko")]
        [DataRow("nl")]
        [DataRow("pl")]
        [DataRow("pt-PT")]
        [DataRow("ru")]
        [DataRow("tr")]
        [DataRow("uk")]
        [DataRow("zh")]
        public void NoButtonHasItsIconOverItsText(string language)
        {
            WithManage(language, form =>
            {
                var cut = new List<string>();
                FindCutButtons(form, cut);
                var program = new FirewallExceptionV3(new ExecutableSubject(@"C:\Program Files\Test\1.0.0\test.exe"), new TcpUdpPolicy());
                var windows = new Func<Form>[]
                {
                    () => new PasswordForm(), () => new SetPasswordForm(), () => new ApplicationExceptionForm(program), () => new AppFinderForm(),
                    () => new ProcessesForm(false), () => new ServicesForm(), () => new UwpPackagesForm(false),
                    () => new AutoLearnAlertForm(new AutoLearnCandidate { AppPath = @"C:\Program Files\Test\1.0.0\test.exe", Protocol = Protocol.TCP, RemoteIp = "192.0.2.1", RemotePort = 443 }, new ControllerSettings { UiTheme = "light" }, _ => { }),
                    () => new WildcardPatternForm(@"C:\Program Files\Test\1.0.0\test.exe", null)
                };
                foreach (Func<Form> open in windows)
                {
                    using Form window = open();
                    FindCutButtons(window, cut);
                }
                Assert.AreEqual(0, cut.Count, string.Join("; ", cut));
            });
        }

        // A password can be set with any number of characters, so no window may cut it: what is typed or pasted would be
        // another password, and the right one would be refused for ever.
        [TestMethod]
        public void NoWindowCutsALongPassword()
        {
            string password = new('x', 200);
            var boxes = new List<string>();
            void Check(Form form)
            {
                foreach (TextBox box in Below(form).OfType<TextBox>().Where(b => b.UseSystemPasswordChar))
                {
                    boxes.Add($"{form.Name}.{box.Name}");
                    Assert.IsTrue(box.MaxLength >= password.Length, $"{form.Name}.{box.Name} takes only {box.MaxLength} characters.");
                }
            }

            WithManage("en", form =>
            {
                Check(form);
                using var prompt = new PasswordForm();
                Check(prompt);
                using var first = new SetPasswordForm();
                Check(first);
            });
            Assert.AreEqual(5, boxes.Count, string.Join(", ", boxes));
        }
    }
}

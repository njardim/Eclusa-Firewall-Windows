using System.Collections.Generic;
using System.Drawing;
using System.Windows.Forms;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Eclusa.Tests
{
    [TestClass]
    public class CommandLineTests
    {
        [TestMethod]
        public void Options_AreReadInAnyOrderAndCaseAndTheValuesKeepTheirs()
        {
            var cli = new CmdLineArgs();
            cli.ParseArgs(new[] { "update-creator", "/OUTPUT-FOLDER", @"C:\Out", "/base-url", "https://Example.org/", "/project-dir", "/Sign" });
            Assert.AreEqual(StartupCommand.UpdateCreator, cli.Command);
            Assert.AreEqual(@"C:\Out", cli.UpdateCreator.OutputFolder.Value);
            Assert.AreEqual("https://Example.org/", cli.UpdateCreator.BaseUrl.Value);
            Assert.AreEqual("/Sign", cli.UpdateCreator.ProjectDir.Value);
            Assert.IsNull(cli.UpdateCreator.SignKeyFile.Value);
        }

        [TestMethod]
        public void Options_MissingOrUnknownOnesAreRefused()
        {
            Assert.AreEqual("/output-file", Assert.ThrowsExactly<MissingCommandlineOptionException>(
                () => new CmdLineArgs().ParseArgs(new[] { "profile-creator", "/executable-path", "a.exe" })).OptionName);
            Assert.AreEqual("/output-file", Assert.ThrowsExactly<MissingCommandlineValueException>(
                () => new CmdLineArgs().ParseArgs(new[] { "profile-creator", "/executable-path", "a.exe", "/output-file" })).OptionName);
            Assert.AreEqual("/Other", Assert.ThrowsExactly<InvalidCommandlineOptionException>(
                () => new CmdLineArgs().ParseArgs(new[] { "resx-optimizer", "/resource-dir", "a", "/Other", "/output-folder", "b", "/compare" })).OptionName);
            new CmdLineArgs().ParseArgs(new[] { "update-keygen" });     // nothing is required
        }

        [TestMethod]
        public void ListWindows_AClickOnTheSameColumnTurnsItRound()
        {
            using var list = new ListView();
            list.ListViewItemSorter = new ListViewItemComparer(0);
            foreach ((int column, bool ascending) in new[] { (0, false), (0, true), (2, true), (2, false), (1, true) })
            {
                ListViewItemComparer.SortBy(list, column);
                var sorter = (ListViewItemComparer)list.ListViewItemSorter;
                Assert.AreEqual(column, sorter.Column);
                Assert.AreEqual(ascending, sorter.Ascending);
            }
        }

        [TestMethod]
        public void ListWindows_OpenWhereTheyWereWithTheirColumns()
        {
            static (Form, ListView) Window()
            {
                var list = new ListView();
                list.Columns.Add(new ColumnHeader { Tag = "name", Width = 60 });
                list.Columns.Add(new ColumnHeader { Tag = "path", Width = 70 });
                var form = new Form { StartPosition = FormStartPosition.Manual, Size = new Size(400, 300) };
                form.Controls.Add(list);
                return (form, list);
            }

            var widths = new Dictionary<string, int> { ["gone"] = 5 };
            (Form first, ListView firstList) = Window();
            using (first)
            {
                first.Bounds = new Rectangle(20, 30, 500, 350);
                firstList.Columns[1].Width = 123;
                (FormWindowState state, Size size, Point location) = WindowPlacement.OfList(first, firstList, widths);
                Assert.AreEqual(2, widths.Count);

                (Form second, ListView secondList) = Window();
                using (second)
                {
                    WindowPlacement.RestoreList(second, secondList, state, size, location, widths);
                    Assert.AreEqual(first.Bounds, second.Bounds);
                    Assert.AreEqual(60, secondList.Columns[0].Width);
                    Assert.AreEqual(123, secondList.Columns[1].Width);
                }
            }

            // Nothing saved yet: the window keeps its own size.
            (Form fresh, ListView freshList) = Window();
            using (fresh)
            {
                WindowPlacement.RestoreList(fresh, freshList, FormWindowState.Minimized, Size.Empty, Point.Empty, new Dictionary<string, int>());
                Assert.AreEqual(new Size(400, 300), fresh.Size);
                Assert.AreEqual(FormWindowState.Normal, fresh.WindowState);
            }
        }
    }
}

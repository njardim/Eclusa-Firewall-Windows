using System;
using System.Reflection;
using System.Threading;
using System.Windows.Forms;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Eclusa.Tests
{
    /// <summary>
    /// The search for known programs runs on its own thread and shows what it finds in the window. It used to go on after the
    /// window was closed in its title bar, and the first thing it then found ended the tray.
    /// </summary>
    [TestClass]
    public class AppFinderTests
    {
        [TestMethod]
        [Timeout(60000)]
        public void ClosedInTheTitleBar_TheSearchHasEnded()
        {
            WithAppFinder((form, search) =>
            {
                ActiveConfig.Controller = null!;    // the window's place is then not saved in the profile of whoever runs the tests
                form.Close();
                Assert.IsFalse(search.IsAlive);
            });
        }

        [TestMethod]
        [Timeout(60000)]
        public void GoneWithoutClosing_TheSearchEndsByItself()
        {
            WithAppFinder((form, search) =>
            {
                form.Dispose();
                Assert.IsTrue(search.Join(TimeSpan.FromSeconds(30)));
            });
        }

        private static void WithAppFinder(Action<AppFinderForm, Thread> look)
        {
            Exception? failure = null;
            var thread = new Thread(() =>
            {
                ControllerSettings? before = ActiveConfig.Controller;
                var databaseBefore = GlobalInstances.AppDatabase;
                try
                {
                    ActiveConfig.Controller = new ControllerSettings { UiTheme = "light" };
                    GlobalInstances.AppDatabase = new DatabaseClasses.AppDatabase();
                    using var form = new AppFinderForm { ShowInTaskbar = false };
                    form.Show();
                    FieldInfo searcher = typeof(AppFinderForm).GetField("SearcherThread", BindingFlags.Instance | BindingFlags.NonPublic)!;
                    Thread? search;
                    while ((search = (Thread?)searcher.GetValue(form)) is null)     // it starts once the window is shown
                        Application.DoEvents();
                    look(form, search);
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
                throw new AssertFailedException(failure.ToString(), failure);
        }
    }
}

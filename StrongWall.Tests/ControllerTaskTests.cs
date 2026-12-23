using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace StrongWall.Tests
{
    /// <summary>
    /// The task that starts the tray is written only when it is missing or was changed: written while the user logs on, it
    /// misses the logon.
    /// </summary>
    [TestClass]
    public class ControllerTaskTests
    {
        private const string Wanted = """
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <RegistrationInfo><Author>StrongWall</Author></RegistrationInfo>
              <Triggers><LogonTrigger /></Triggers>
              <Principals><Principal id="Author"><GroupId>S-1-5-4</GroupId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
              <Settings><Enabled>true</Enabled><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>
              <Actions Context="Author"><Exec><Command>C:\Program Files\StrongWall\StrongWall.exe</Command></Exec></Actions>
            </Task>
            """;

        [TestMethod]
        public void IsSameTask_AsRegistered_IsNotWrittenAgain()
        {
            Assert.IsTrue(StrongWallDoctor.IsSameTask(Wanted, Wanted));
            // Windows adds the path to the registration info; the order of the settings does not matter.
            string registered = Wanted
                .Replace("<Author>StrongWall</Author>", "<Author>StrongWall</Author><URI>\\StrongWall Controller</URI>")
                .Replace("<Enabled>true</Enabled><ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n<Enabled>true</Enabled>");
            Assert.AreNotEqual(Wanted, registered);
            Assert.IsTrue(StrongWallDoctor.IsSameTask(registered, Wanted));
        }

        [TestMethod]
        [DataRow("<Enabled>true</Enabled>", "<Enabled>false</Enabled>", DisplayName = "disabled")]
        [DataRow("C:\\Program Files\\StrongWall\\StrongWall.exe", "C:\\Temp\\other.exe", DisplayName = "another program")]
        [DataRow("<LogonTrigger />", "", DisplayName = "no trigger")]
        [DataRow("<LogonTrigger />", "<LogonTrigger><UserId>PC\\ana</UserId></LogonTrigger>", DisplayName = "one user only")]
        [DataRow("HighestAvailable", "LeastPrivilege", DisplayName = "not elevated")]
        public void IsSameTask_Changed_IsWrittenAgain(string from, string to)
        {
            string changed = Wanted.Replace(from, to);
            Assert.AreNotEqual(Wanted, changed);
            Assert.IsFalse(StrongWallDoctor.IsSameTask(changed, Wanted));
        }

        [TestMethod]
        public void IsSameTask_MissingOrUnreadable_IsWritten()
        {
            Assert.IsFalse(StrongWallDoctor.IsSameTask(null, Wanted));
            Assert.IsFalse(StrongWallDoctor.IsSameTask("", Wanted));
            Assert.IsFalse(StrongWallDoctor.IsSameTask("not XML", Wanted));
        }
    }
}

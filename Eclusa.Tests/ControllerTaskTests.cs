using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Eclusa.Tests
{
    /// <summary>
    /// The task that starts the tray is written only when it is missing or was changed, not at every start of Windows.
    /// </summary>
    [TestClass]
    public class ControllerTaskTests
    {
        private const string Wanted = """
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <RegistrationInfo><Author>Eclusa Firewall</Author></RegistrationInfo>
              <Triggers><LogonTrigger /></Triggers>
              <Principals><Principal id="Author"><GroupId>S-1-5-4</GroupId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
              <Settings><Enabled>true</Enabled><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>
              <Actions Context="Author"><Exec><Command>C:\Program Files\Eclusa\Eclusa.exe</Command></Exec></Actions>
            </Task>
            """;

        [TestMethod]
        public void IsSameTask_AsRegistered_IsNotWrittenAgain()
        {
            Assert.IsTrue(EclusaDoctor.IsSameTask(Wanted, Wanted));
            // Windows adds the path to the registration info; the order of the settings does not matter.
            string registered = Wanted
                .Replace("<Author>Eclusa Firewall</Author>", "<Author>Eclusa Firewall</Author><URI>\\Eclusa Firewall Controller</URI>")
                .Replace("<Enabled>true</Enabled><ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n<Enabled>true</Enabled>");
            Assert.AreNotEqual(Wanted, registered);
            Assert.IsTrue(EclusaDoctor.IsSameTask(registered, Wanted));
        }

        [TestMethod]
        [DataRow("<Enabled>true</Enabled>", "<Enabled>false</Enabled>", DisplayName = "disabled")]
        [DataRow("C:\\Program Files\\Eclusa\\Eclusa.exe", "C:\\Temp\\other.exe", DisplayName = "another program")]
        [DataRow("<LogonTrigger />", "", DisplayName = "no trigger")]
        [DataRow("<LogonTrigger />", "<LogonTrigger><UserId>PC\\ana</UserId></LogonTrigger>", DisplayName = "one user only")]
        [DataRow("HighestAvailable", "LeastPrivilege", DisplayName = "not elevated")]
        public void IsSameTask_Changed_IsWrittenAgain(string from, string to)
        {
            string changed = Wanted.Replace(from, to);
            Assert.AreNotEqual(Wanted, changed);
            Assert.IsFalse(EclusaDoctor.IsSameTask(changed, Wanted));
        }

        [TestMethod]
        public void IsSameTask_MissingOrUnreadable_IsWritten()
        {
            Assert.IsFalse(EclusaDoctor.IsSameTask(null, Wanted));
            Assert.IsFalse(EclusaDoctor.IsSameTask("", Wanted));
            Assert.IsFalse(EclusaDoctor.IsSameTask("not XML", Wanted));
        }
    }
}

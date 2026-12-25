using System;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Eclusa.Windows;

namespace Eclusa.Tests
{
    /// <summary>
    /// The service starts the administrator's tray elevated, without a prompt: the variables a program without elevation can
    /// set for the user must not reach it.
    /// </summary>
    [TestClass]
    public class SessionProcessTests
    {
        private static readonly string[] Computer =
        {
            "=C:=C:\\Windows", "ComSpec=C:\\Windows\\system32\\cmd.exe", "Path=C:\\Windows\\system32;C:\\Windows", "SystemRoot=C:\\Windows",
            "TEMP=C:\\Windows\\TEMP", "USERNAME=SYSTEM", "USERPROFILE=C:\\Users\\Default", "windir=C:\\Windows",
        };

        [TestMethod]
        [DataRow("COR_ENABLE_PROFILING=1")]
        [DataRow("COR_PROFILER={11111111-2222-3333-4444-555555555555}")]
        [DataRow("cor_profiler_path=C:\\Users\\ana\\evil.dll")]
        [DataRow("COR_PROFILER_PATH_64=C:\\Users\\ana\\evil.dll")]
        [DataRow("APPDOMAIN_MANAGER_ASM=evil")]
        [DataRow("APPDOMAIN_MANAGER_TYPE=Evil")]
        [DataRow("COMPlus_Version=v4.0.30319")]
        [DataRow("COMPLUS_InstallRoot=C:\\Users\\ana\\clr")]
        [DataRow("DEVPATH=C:\\Users\\ana")]
        [DataRow("TEMPLATE=C:\\Users\\ana")]
        public void BuildEnvironment_WhatTheUserAdds_IsLeftOut(string variable)
        {
            Assert.AreEqual(SessionProcess.BuildEnvironment(Computer, Array.Empty<string>()), SessionProcess.BuildEnvironment(Computer, new[] { variable }));
        }

        // The CLR reads from the user's registry what it does not find in the environment.
        [TestMethod]
        [DataRow("COR_ENABLE_PROFILING=0")]
        [DataRow("COMPlus_JitName=clrjit.dll")]
        [DataRow("COMPlus_AltJitName=clrjit.dll")]
        [DataRow("COMPlus_GCName=|")]
        [DataRow("COMPlus_config=|")]
        public void BuildEnvironment_WhatTheClrWouldReadFromTheUsersRegistry_IsAlwaysSet(string variable)
        {
            string name = variable.Substring(0, variable.IndexOf('=') + 1);
            string[] variables = SessionProcess.BuildEnvironment(Computer.Append(name + "x"), new[] { name + "y" }).Split('\0');
            CollectionAssert.AreEqual(new[] { variable }, variables.Where(v => v.StartsWith(name, StringComparison.OrdinalIgnoreCase)).ToArray());
        }

        [TestMethod]
        public void BuildEnvironment_WhatTheUserChanges_IsTheComputersOwn()
        {
            string[] variables = Build("Path=C:\\Windows\\system32;C:\\Users\\ana\\bin", "windir=C:\\Users\\ana", "SYSTEMROOT=C:\\Users\\ana", "ComSpec=C:\\Users\\ana\\cmd.exe");
            CollectionAssert.IsSubsetOf(new[] { "Path=C:\\Windows\\system32;C:\\Windows", "windir=C:\\Windows", "SystemRoot=C:\\Windows", "ComSpec=C:\\Windows\\system32\\cmd.exe" }, variables);
            Assert.IsFalse(variables.Any(v => v.Contains("ana")));
        }

        [TestMethod]
        public void BuildEnvironment_WhoTheUserIs_ReplacesTheSystems()
        {
            string[] variables = Build("USERNAME=ana", "USERPROFILE=C:\\Users\\ana", "APPDATA=C:\\Users\\ana\\AppData\\Roaming", "temp=C:\\Users\\ana\\AppData\\Local\\Temp");
            CollectionAssert.IsSubsetOf(new[] { "USERNAME=ana", "USERPROFILE=C:\\Users\\ana", "APPDATA=C:\\Users\\ana\\AppData\\Roaming", "TEMP=C:\\Users\\ana\\AppData\\Local\\Temp" }, variables);
        }

        [TestMethod]
        public void BuildEnvironment_IsSortedWithoutRepeatedNamesAndEndsTwice()
        {
            string block = SessionProcess.BuildEnvironment(Computer, new[] { "USERNAME=ana", "username=ana" });
            StringAssert.EndsWith(block, "\0\0");
            string[] names = block.Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries).Select(v => v.Substring(0, v.IndexOf('=', 1))).ToArray();
            CollectionAssert.AreEqual(names.OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToArray(), names);
            Assert.AreEqual(names.Length, names.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        }

        private static string[] Build(params string[] user) =>
            SessionProcess.BuildEnvironment(Computer, user).Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
    }
}

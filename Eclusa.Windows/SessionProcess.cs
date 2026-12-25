using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Eclusa.Windows
{
    /// <summary>
    /// Starts a program on the desktop of a logged-on user. Only for a service that runs as LocalSystem.
    /// </summary>
    /// <remarks>
    /// The program is elevated when the user is an administrator, without a prompt, so nothing the user's other programs
    /// can write may decide what it loads. That rules out a scheduled task with the highest run level: anyone in the
    /// session can run it, and it takes the user's environment variables, with which the CLR loads a profiler
    /// (COR_PROFILER) or an application domain manager (APPDOMAIN_MANAGER_ASM) into the process, and Windows looks for DLLs
    /// (PATH). Here the program gets the computer's variables, which only an administrator can change, and of the user's
    /// only those that say who and where the user is.
    ///
    /// What the CLR does not find in the environment it looks for in the user's registry, in
    /// HKCU\Software\Microsoft\.NETFramework, elevated or not. So the settings with which it loads a DLL are in the
    /// environment too, with a value that does what it does when nobody sets them. An empty one counts as not set, and |
    /// cannot be in the name of a file. A39 in Eclusa.VmTests looks for other settings.
    /// </remarks>
    public static class SessionProcess
    {
        private static readonly string[] UserVariables =
        {
            "APPDATA", "CLIENTNAME", "HOMEDRIVE", "HOMEPATH", "HOMESHARE", "LOCALAPPDATA", "LOGONSERVER", "SESSIONNAME",
            "TEMP", "TMP", "USERDNSDOMAIN", "USERDOMAIN", "USERDOMAIN_ROAMINGPROFILE", "USERNAME", "USERPROFILE",
        };

        private static readonly string[] ClrVariables =
        {
            "COR_ENABLE_PROFILING=0", "COMPlus_JitName=clrjit.dll", "COMPlus_AltJitName=clrjit.dll", "COMPlus_GCName=|",
            "COMPlus_config=|",     // a configuration file, which can name an application domain manager
        };

        [SuppressUnmanagedCodeSecurity]
        private static class NativeMethods
        {
            [DllImport("wtsapi32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool WTSQueryUserToken(uint sessionId, out SafeAccessTokenHandle token);

            [DllImport("wtsapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "WTSEnumerateSessionsW")]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool WTSEnumerateSessions(IntPtr server, uint reserved, uint version, out IntPtr sessionInfo, out int count);

            [DllImport("wtsapi32.dll")]
            internal static extern void WTSFreeMemory(IntPtr memory);

            [DllImport("advapi32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool GetTokenInformation(SafeAccessTokenHandle token, int informationClass, out int information, int length, out int returnLength);

            [DllImport("advapi32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool GetTokenInformation(SafeAccessTokenHandle token, int informationClass, out IntPtr information, int length, out int returnLength);

            [DllImport("userenv.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool CreateEnvironmentBlock(out IntPtr environment, IntPtr token, [MarshalAs(UnmanagedType.Bool)] bool inherit);

            [DllImport("userenv.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool DestroyEnvironmentBlock(IntPtr environment);

            [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "CreateProcessAsUserW")]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool CreateProcessAsUser(SafeAccessTokenHandle token, string applicationName, StringBuilder commandLine, IntPtr processAttributes, IntPtr threadAttributes,
                [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, uint creationFlags, [In] char[] environment, string currentDirectory, ref STARTUPINFO startupInfo, out PROCESS_INFORMATION processInformation);

            [DllImport("kernel32.dll")]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool CloseHandle(IntPtr handle);
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFO
        {
            public int cb;
            public string? lpReserved;
            public string? lpDesktop;
            public string? lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2;
            public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess, hThread;
            public uint dwProcessId, dwThreadId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WTS_SESSION_INFO
        {
            public uint SessionId;
            public IntPtr WinStationName;
            public int State;
        }

        /// <summary>The sessions of this computer, whether or not a user is logged on to them.</summary>
        public static uint[] GetSessionIds()
        {
            if (!NativeMethods.WTSEnumerateSessions(IntPtr.Zero, 0, 1, out IntPtr sessions, out int count))
                throw new Win32Exception();
            try
            {
                var ids = new uint[count];
                for (int i = 0; i < count; ++i)
                    ids[i] = Marshal.PtrToStructure<WTS_SESSION_INFO>(sessions + i * Marshal.SizeOf<WTS_SESSION_INFO>()).SessionId;
                return ids;
            }
            finally { NativeMethods.WTSFreeMemory(sessions); }
        }

        /// <summary>Starts a program without arguments as the user logged on to a session, elevated if the user can be.</summary>
        public static void Start(uint sessionId, string executablePath)
        {
            const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;

            if (!NativeMethods.WTSQueryUserToken(sessionId, out SafeAccessTokenHandle userToken))
                throw new Win32Exception();

            using (userToken)
            using (SafeAccessTokenHandle? elevatedToken = GetElevatedToken(userToken))
            {
                SafeAccessTokenHandle token = elevatedToken ?? userToken;
                char[] environment = BuildEnvironment(ReadEnvironment(IntPtr.Zero), ReadEnvironment(token.DangerousGetHandle())).ToCharArray();
                var startup = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>(), lpDesktop = @"winsta0\default" };
                if (!NativeMethods.CreateProcessAsUser(token, executablePath, new StringBuilder("\"" + executablePath + "\""), IntPtr.Zero, IntPtr.Zero, false,
                    CREATE_UNICODE_ENVIRONMENT, environment, Path.GetDirectoryName(executablePath)!, ref startup, out PROCESS_INFORMATION process))
                    throw new Win32Exception();

                NativeMethods.CloseHandle(process.hThread);
                NativeMethods.CloseHandle(process.hProcess);
            }
        }

        // An administrator logs on with two tokens, linked to each other. Null when there is no other one: a standard user, or
        // an administrator without UAC, whose only token is elevated already.
        private static SafeAccessTokenHandle? GetElevatedToken(SafeAccessTokenHandle userToken)
        {
            const int TokenElevationType = 18;
            const int TokenLinkedToken = 19;
            const int TokenElevationTypeLimited = 3;

            if (!NativeMethods.GetTokenInformation(userToken, TokenElevationType, out int type, sizeof(int), out _))
                throw new Win32Exception();
            if (type != TokenElevationTypeLimited)
                return null;
            if (!NativeMethods.GetTokenInformation(userToken, TokenLinkedToken, out IntPtr linked, IntPtr.Size, out _))
                throw new Win32Exception();
            return new SafeAccessTokenHandle(linked);
        }

        // The variables a new process of this user would get; without a token, the computer's alone.
        private static List<string> ReadEnvironment(IntPtr token)
        {
            if (!NativeMethods.CreateEnvironmentBlock(out IntPtr block, token, false))
                throw new Win32Exception();
            try
            {
                var variables = new List<string>();
                for (IntPtr next = block; Marshal.PtrToStringUni(next) is { Length: > 0 } variable; next += (variable.Length + 1) * sizeof(char))
                    variables.Add(variable);
                return variables;
            }
            finally { NativeMethods.DestroyEnvironmentBlock(block); }
        }

        /// <summary>
        /// The environment block of the new process, from "name=value" lists: every variable of the computer, the user's own only
        /// when they are in <see cref="UserVariables"/>, and <see cref="ClrVariables"/> whatever the computer has.
        /// </summary>
        internal static string BuildEnvironment(IEnumerable<string> computer, IEnumerable<string> user)
        {
            // CreateProcess expects them in this order.
            var variables = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string variable in computer)
                Set(variable);
            foreach (string variable in user)
            {
                if (Array.Exists(UserVariables, name => variable.StartsWith(name + "=", StringComparison.OrdinalIgnoreCase)))
                    Set(variable);
            }
            foreach (string variable in ClrVariables)
                Set(variable);

            var block = new StringBuilder();
            foreach (KeyValuePair<string, string> variable in variables)
                block.Append(variable.Key).Append('=').Append(variable.Value).Append('\0');
            return block.Append('\0').ToString();

            void Set(string variable)
            {
                int equals = variable.IndexOf('=', 1);      // the names of the current directory of each drive start with one
                if (equals > 0)
                    variables[variable.Substring(0, equals)] = variable.Substring(equals + 1);
            }
        }
    }
}

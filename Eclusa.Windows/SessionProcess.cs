using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Eclusa.Windows
{
    /// <summary>
    /// Starts a program on the desktop of a logged-on user, as that user and without elevation. Only for a service that
    /// runs as LocalSystem.
    /// </summary>
    /// <remarks>
    /// An administrator logs on with two linked tokens; <c>WTSQueryUserToken</c> gives the one without elevation, and that is
    /// the one used. Earlier versions used the linked one, to start the tray elevated without a prompt, and then had to keep
    /// everything the user's other programs can set out of it: the CLR loads a profiler (COR_PROFILER) or an application
    /// domain manager named in the environment or in HKCU\Software\Microsoft\.NETFramework, and Windows looks for DLLs in
    /// PATH. That list could never be shown to be complete. A program without elevation needs no such care: the user's other
    /// programs can write into it anyway. So it gets the environment Windows gives every program of the user. Elevation is
    /// asked for when a change needs it, with the Windows prompt (see EclusaController.ElevateFor).
    ///
    /// An administrator without UAC, or the built-in Administrator without Admin Approval Mode, has one token, which is
    /// elevated: every program of theirs runs elevated, this one too.
    /// </remarks>
    public static class SessionProcess
    {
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

            [DllImport("userenv.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool CreateEnvironmentBlock(out IntPtr environment, IntPtr token, [MarshalAs(UnmanagedType.Bool)] bool inherit);

            [DllImport("userenv.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool DestroyEnvironmentBlock(IntPtr environment);

            [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "CreateProcessAsUserW")]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool CreateProcessAsUser(SafeAccessTokenHandle token, string applicationName, StringBuilder commandLine, IntPtr processAttributes, IntPtr threadAttributes,
                [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, uint creationFlags, IntPtr environment, string currentDirectory, ref STARTUPINFO startupInfo, out PROCESS_INFORMATION processInformation);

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

        /// <summary>
        /// The user logged on to session <paramref name="sessionId"/>, and whether the programs Windows starts for them run as
        /// an elevated administrator (one token only: UAC off, or the built-in Administrator without Admin Approval Mode).
        /// False if nobody is logged on there.
        /// </summary>
        public static bool TryDescribeUser(uint sessionId, out string? userSid, out bool elevatedAdministrator)
        {
            userSid = null;
            elevatedAdministrator = false;
            if (!NativeMethods.WTSQueryUserToken(sessionId, out SafeAccessTokenHandle userToken))
                return false;

            using (userToken)
            {
                using var identity = new System.Security.Principal.WindowsIdentity(userToken.DangerousGetHandle());
                userSid = identity.User?.Value;
                // A token without elevation has the Administrators group for denying only, which IsInRole does not count.
                elevatedAdministrator = new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
                return userSid is not null;
            }
        }

        /// <summary>
        /// Starts a program as the user logged on to a session, with that user's own token: without elevation, unless the user
        /// has no other (see the remarks). <paramref name="arguments"/> follow the quoted path as they are.
        /// </summary>
        public static void Start(uint sessionId, string executablePath, string? arguments = null)
        {
            const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;

            if (!NativeMethods.WTSQueryUserToken(sessionId, out SafeAccessTokenHandle userToken))
                throw new Win32Exception();

            using (userToken)
            {
                if (!NativeMethods.CreateEnvironmentBlock(out IntPtr environment, userToken.DangerousGetHandle(), false))
                    throw new Win32Exception();
                try
                {
                    var commandLine = new StringBuilder("\"" + executablePath + "\"");
                    if (!string.IsNullOrEmpty(arguments))
                        commandLine.Append(' ').Append(arguments);
                    var startup = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>(), lpDesktop = @"winsta0\default" };
                    if (!NativeMethods.CreateProcessAsUser(userToken, executablePath, commandLine, IntPtr.Zero, IntPtr.Zero, false,
                        CREATE_UNICODE_ENVIRONMENT, environment, Path.GetDirectoryName(executablePath)!, ref startup, out PROCESS_INFORMATION process))
                        throw new Win32Exception();

                    NativeMethods.CloseHandle(process.hThread);
                    NativeMethods.CloseHandle(process.hProcess);
                }
                finally { NativeMethods.DestroyEnvironmentBlock(environment); }
            }
        }
    }
}

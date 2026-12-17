using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;

namespace StrongWall.Windows
{
    /// <summary>
    /// Runs code with a Windows privilege enabled for the current thread only.
    /// </summary>
    /// <remarks>
    /// The privilege is enabled on a private impersonation copy of the process token that is attached to the calling
    /// thread for the duration of the callback, so the process token itself is never modified and other threads are
    /// unaffected. Any impersonation already active on the thread is restored afterwards. If the original security
    /// context cannot be restored the process is terminated, because continuing on a thread with the wrong token would
    /// be a security defect.
    /// (Written for StrongWall to replace the MSDN Magazine "Privilege" sample, whose licence is not GPL-compatible.)
    /// </remarks>
    public static class PrivilegeScope
    {
        public const string SeSecurityPrivilege = "SeSecurityPrivilege";

        private const int SecurityImpersonation = 2;               // SECURITY_IMPERSONATION_LEVEL
        private const uint TOKEN_IMPERSONATE = 0x0004;
        private const uint TOKEN_QUERY = 0x0008;
        private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        private const int ERROR_NOT_ALL_ASSIGNED = 1300;
        private const int ERROR_NO_TOKEN = 1008;

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        // TOKEN_PRIVILEGES with exactly one LUID_AND_ATTRIBUTES entry.
        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_PRIVILEGES_1
        {
            public uint PrivilegeCount;
            public LUID Luid;
            public uint Attributes;
        }

        [SuppressUnmanagedCodeSecurity]
        private static class NativeMethods
        {
            [DllImport("kernel32.dll")]
            internal static extern IntPtr GetCurrentThread();

            [DllImport("advapi32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool OpenThreadToken(IntPtr threadHandle, uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool openAsSelf, out SafeAccessTokenHandle tokenHandle);

            [DllImport("advapi32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool ImpersonateSelf(int impersonationLevel);

            [DllImport("advapi32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool RevertToSelf();

            // A null thread pointer means "the calling thread".
            [DllImport("advapi32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool SetThreadToken(IntPtr pThread, SafeAccessTokenHandle token);

            [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "LookupPrivilegeValueW")]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool LookupPrivilegeValue(string? systemName, string name, out LUID luid);

            [DllImport("advapi32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle tokenHandle, [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
                ref TOKEN_PRIVILEGES_1 newState, uint bufferLength, IntPtr previousState, IntPtr returnLength);
        }

        /// <summary>Runs <paramref name="action"/> with <paramref name="privilegeName"/> enabled on the calling thread.</summary>
        /// <exception cref="PrivilegeNotHeldException">The process token does not hold the privilege.</exception>
        /// <exception cref="Win32Exception">A token operation failed; <paramref name="action"/> was not run.</exception>
        public static void Run(string privilegeName, Action action)
        {
            if (string.IsNullOrEmpty(privilegeName))
                throw new ArgumentException("A privilege name is required.", nameof(privilegeName));
            if (action is null)
                throw new ArgumentNullException(nameof(action));

            if (!NativeMethods.LookupPrivilegeValue(null, privilegeName, out LUID luid))
                throw new Win32Exception(Marshal.GetLastWin32Error());

            // Remember an impersonation token that may already be attached to this thread, to restore it at the end.
            SafeAccessTokenHandle? previousToken = null;
            if (!NativeMethods.OpenThreadToken(NativeMethods.GetCurrentThread(), TOKEN_IMPERSONATE, true, out SafeAccessTokenHandle existing))
            {
                int err = Marshal.GetLastWin32Error();
                existing.Dispose();
                if (err != ERROR_NO_TOKEN)
                    throw new Win32Exception(err);
            }
            else
            {
                previousToken = existing;
            }

            try
            {
                if (!NativeMethods.ImpersonateSelf(SecurityImpersonation))
                    throw new Win32Exception(Marshal.GetLastWin32Error());

                try
                {
                    EnableOnThreadToken(privilegeName, luid);
                    action();
                }
                finally
                {
                    bool restored = (previousToken is null)
                        ? NativeMethods.RevertToSelf()
                        : NativeMethods.SetThreadToken(IntPtr.Zero, previousToken);
                    if (!restored)
                        Environment.FailFast("PrivilegeScope: could not restore the thread's original security context.");
                }
            }
            finally
            {
                previousToken?.Dispose();
            }
        }

        private static void EnableOnThreadToken(string privilegeName, LUID luid)
        {
            if (!NativeMethods.OpenThreadToken(NativeMethods.GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, true, out SafeAccessTokenHandle token))
            {
                int err = Marshal.GetLastWin32Error();
                token.Dispose();
                throw new Win32Exception(err);
            }

            using (token)
            {
                var tp = new TOKEN_PRIVILEGES_1
                {
                    PrivilegeCount = 1,
                    Luid = luid,
                    Attributes = SE_PRIVILEGE_ENABLED,
                };

                // AdjustTokenPrivileges reports success even when it could not enable the privilege; the last error
                // then is ERROR_NOT_ALL_ASSIGNED, meaning the token does not hold the privilege at all.
                bool ok = NativeMethods.AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
                int err = Marshal.GetLastWin32Error();
                if (!ok)
                    throw new Win32Exception(err);
                if (err == ERROR_NOT_ALL_ASSIGNED)
                    throw new PrivilegeNotHeldException(privilegeName);
            }
        }
    }
}


using System;
using System.Security;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.ComponentModel;

namespace Eclusa.Windows
{
    public readonly struct ProcessSnapshotEntry
    {
        public readonly string ImagePath;
        public readonly long CreationTime;
        public readonly uint ProcessId;
        public readonly uint ParentProcessId;

        public ProcessSnapshotEntry(string path, long creationTime, uint pid, uint parentPid)
        {
            ImagePath = path;
            CreationTime = creationTime;
            ProcessId = pid;
            ParentProcessId = parentPid;
        }
    }

    public static class ProcessManager
    {
        private const int ERROR_INSUFFICIENT_BUFFER = 122;

        [SuppressUnmanagedCodeSecurity]
        protected static class NativeMethods
        {
            [DllImport("kernel32", SetLastError = true)]
            internal static extern SafeObjectHandle OpenProcess(ProcessAccessFlags dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

            [DllImport("ntdll")]
            internal static extern int NtQueryInformationProcess(SafeObjectHandle hProcess, int processInformationClass, IntPtr processInformation, int processInformationLength, out int returnLength);

            [DllImport("shell32", SetLastError = true, CharSet = CharSet.Unicode)]
            internal static extern IntPtr CommandLineToArgvW(string lpCmdLine, out int pNumArgs);

            [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)]
            internal static extern bool QueryFullProcessImageName(SafeObjectHandle hProcess, QueryFullProcessImageNameFlags dwFlags, [Out] StringBuilder lpExeName, ref int size);

            [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)]
            internal static unsafe extern bool QueryFullProcessImageName(SafeObjectHandle hProcess, QueryFullProcessImageNameFlags dwFlags, [Out] char* lpExeName, ref int size);

            [DllImport("kernel32", SetLastError = true)]
            internal static extern SafeObjectHandle CreateToolhelp32Snapshot(SnapshotFlags flags, int id);
            [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)]
            internal static extern bool Process32First(SafeObjectHandle hSnapshot, [In, Out] ref PROCESSENTRY32 lppe);
            [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)]
            internal static extern bool Process32Next(SafeObjectHandle hSnapshot, [In, Out] ref PROCESSENTRY32 lppe);

            [DllImport("user32", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool PostThreadMessage(int threadId, uint msg, UIntPtr wParam, IntPtr lParam);

            [DllImport("kernel32", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool GetProcessTimes(SafeObjectHandle hProcess, out long lpCreationTime, out long lpExitTime, out long lpKernelTime, out long lpUserTime);

            [DllImport("advapi32", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool OpenProcessToken(
                SafeObjectHandle ProcessToken,
                TokenAccessLevels DesiredAccess,
                out SafeObjectHandle TokenHandle);

            [DllImport("advapi32", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool GetTokenInformation(
                SafeObjectHandle TokenHandle,
                TokenInformationClass TokenInformationClass,
                HeapSafeHandle TokenInformation,
                int TokenInformationLength,
                out int ReturnLength);

            [DllImport("advapi32", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool GetTokenInformation(
                IntPtr TokenHandle,
                TokenInformationClass TokenInformationClass,
                out int TokenInformation,
                int TokenInformationLength,
                out int ReturnLength);

            [DllImport("kernel32", SetLastError = true, EntryPoint = "OpenProcess")]
            internal static extern Microsoft.Win32.SafeHandles.SafeWaitHandle OpenProcessToWait(ProcessAccessFlags dwDesiredAccess, bool bInheritHandle, uint dwProcessId);
        }

        protected enum TokenInformationClass
        {
            TokenUser = 1,
            TokenGroups,
            TokenPrivileges,
            TokenOwner,
            TokenPrimaryGroup,
            TokenDefaultDacl,
            TokenSource,
            TokenType,
            TokenImpersonationLevel,
            TokenStatistics,
            TokenRestrictedSids,
            TokenSessionId,
            TokenGroupsAndPrivileges,
            TokenSessionReference,
            TokenSandBoxInert,
            TokenAuditPolicy,
            TokenOrigin,
            TokenElevationType,
            TokenLinkedToken,
            TokenElevation,
            TokenHasRestrictions,
            TokenAccessInformation,
            TokenVirtualizationAllowed,
            TokenVirtualizationEnabled,
            TokenIntegrityLevel,
            TokenUIAccess,
            TokenMandatoryPolicy,
            TokenLogonSid,
            TokenIsAppContainer,
            TokenCapabilities,
            TokenAppContainerSid,
            TokenAppContainerNumber,
            TokenUserClaimAttributes,
            TokenDeviceClaimAttributes,
            TokenRestrictedUserClaimAttributes,
            TokenRestrictedDeviceClaimAttributes,
            TokenDeviceGroups,
            TokenRestrictedDeviceGroups,
            TokenSecurityAttributes,
            TokenIsRestricted,
            TokenProcessTrustLevel,
            TokenPrivateNameSpace,
            TokenSingletonAttributes,
            TokenBnoIsolation,
            TokenChildProcessFlags,
            TokenIsLessPrivilegedAppContainer,
            TokenIsSandboxed,
            TokenOriginatingProcessTrustLevel,
            MaxTokenInfoClass
        }

        [StructLayout(LayoutKind.Sequential)]
        protected struct TOKEN_APPCONTAINER_INFORMATION
        {
            public IntPtr TokenAppContainer;
        };

        [Flags]
        internal enum TokenAccessLevels
        {
            AssignPrimary = 0x00000001,
            Duplicate = 0x00000002,
            Impersonate = 0x00000004,
            TokenQuery = 0x00000008,
            QuerySource = 0x00000010,
            AdjustPrivileges = 0x00000020,
            AdjustGroups = 0x00000040,
            AdjustDefault = 0x00000080,
            AdjustSessionId = 0x00000100,

            Read = 0x00020000 | TokenQuery,

            Write = 0x00020000 | AdjustPrivileges | AdjustGroups | AdjustDefault,

            AllAccess = 0x000F0000 |
                AssignPrimary |
                Duplicate |
                Impersonate |
                TokenQuery |
                QuerySource |
                AdjustPrivileges |
                AdjustGroups |
                AdjustDefault |
                AdjustSessionId,

            MaximumAllowed = 0x02000000
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal unsafe struct PROCESSENTRY32
        {
            public uint dwSize;
            public uint cntUsage;
            public uint th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID;
            public uint cntThreads;
            public uint th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            public fixed char szExeFile[PathMapper.SHORT_MAX_PATH_CHARS];
        };

        [Flags]
        internal enum SnapshotFlags : uint
        {
            HeapList = 0x00000001,
            Process = 0x00000002,
            Thread = 0x00000004,
            Module = 0x00000008,
            Module32 = 0x00000010,
            All = (HeapList | Process | Thread | Module),
            Inherit = 0x80000000,
            NoHeaps = 0x40000000
        }

        [Flags]
        public enum ProcessAccessFlags
        {
            All = 0x001F0FFF,
            Terminate = 0x00000001,
            CreateThread = 0x00000002,
            VMOperation = 0x00000008,
            VMRead = 0x00000010,
            VMWrite = 0x00000020,
            DupHandle = 0x00000040,
            SetInformation = 0x00000200,
            QueryInformation = 0x00000400,
            Synchronize = 0x00100000,
            ReadControl = 0x00020000,
            QueryLimitedInformation = 0x00001000,
        }

        [Flags]
        public enum QueryFullProcessImageNameFlags
        {
            Win32Format = 0,
            NativeFormat = 1
        }

        public static string ExecutablePath { get; } = GetCurrentExecutablePath();
        private static string GetCurrentExecutablePath()
        {
            using var proc = Process.GetCurrentProcess();
            var pid = unchecked((uint)proc.Id);
            return GetProcessPath(pid) ?? proc.MainModule.FileName;
        }
        public static string GetProcessPath(uint processId)
        {
            StringBuilder? buffer = null;
            return GetProcessPath(processId, ref buffer);
        }

        /// <summary>
        /// The image path and the session of a process, read through one handle so that both belong to the same
        /// process even if its id is reused meanwhile. An empty path when the process cannot be opened; a null session
        /// when it cannot be read.
        /// </summary>
        public static string GetProcessPathAndSession(uint processId, out uint? sessionId)
        {
            return GetProcessPathAndSession(processId, out sessionId, out _, out _, false);
        }

        /// <summary>
        /// The path and session of a process, the SID of the user it runs as (null if the token cannot be read), and whether
        /// it logged on as a service (its token holds the SERVICE group, S-1-5-6, which the service control manager gives
        /// the services it starts, whatever their account), all read through one handle, so that a process id reused
        /// meanwhile cannot mix two processes.
        /// </summary>
        public static string GetProcessPathAndSession(uint processId, out uint? sessionId, out string? userSid, out bool serviceLogon)
        {
            return GetProcessPathAndSession(processId, out sessionId, out userSid, out serviceLogon, true);
        }

        private static string GetProcessPathAndSession(uint processId, out uint? sessionId, out string? userSid, out bool serviceLogon, bool readUser)
        {
            const int ProcessSessionInformation = 24;       // PROCESS_SESSION_INFORMATION: one ULONG
            sessionId = null;
            userSid = null;
            serviceLogon = false;
            using var hProcess = NativeMethods.OpenProcess(ProcessAccessFlags.QueryLimitedInformation, false, processId);
            if (hProcess.IsInvalid)
                return string.Empty;
            unsafe
            {
                uint session;
                if (NativeMethods.NtQueryInformationProcess(hProcess, ProcessSessionInformation, (IntPtr)(&session), sizeof(uint), out _) == 0)
                    sessionId = session;
            }
            if (readUser)
                ReadTokenIdentity(hProcess, out userSid, out serviceLogon);
            StringBuilder? buffer = null;
            return GetProcessPath(hProcess, ref buffer);
        }

        private static void ReadTokenIdentity(SafeObjectHandle hProcess, out string? userSid, out bool serviceLogon)
        {
            const string SERVICE_GROUP = "S-1-5-6";
            const uint SE_GROUP_ENABLED = 0x4;
            userSid = null;
            serviceLogon = false;
            if (!NativeMethods.OpenProcessToken(hProcess, TokenAccessLevels.TokenQuery, out SafeObjectHandle hToken))
                return;
            using (hToken)
            {
                // TOKEN_USER: a SID_AND_ATTRIBUTES whose SID follows it in the same buffer (a SID is at most 68 bytes).
                const int userInfoSize = 256;
                using (var userInfo = new HeapSafeHandle(userInfoSize))
                {
                    if (NativeMethods.GetTokenInformation(hToken, TokenInformationClass.TokenUser, userInfo, userInfoSize, out _))
                    {
                        IntPtr sid = Marshal.ReadIntPtr(userInfo.DangerousGetHandle());
                        userSid = (sid == IntPtr.Zero) ? null : SafeSidHandle.ToStringSid(sid);
                    }
                }

                // TOKEN_GROUPS: a DWORD count, then SID_AND_ATTRIBUTES entries aligned as a pointer, their SIDs after them.
                int groupsSize = 4096;
                for (int attempt = 0; attempt < 2; ++attempt)
                {
                    using var groups = new HeapSafeHandle(groupsSize);
                    if (!NativeMethods.GetTokenInformation(hToken, TokenInformationClass.TokenGroups, groups, groupsSize, out int needed))
                    {
                        if ((needed <= groupsSize) || (needed > 1024 * 1024))
                            return;
                        groupsSize = needed;
                        continue;
                    }
                    IntPtr start = groups.DangerousGetHandle();
                    int count = Marshal.ReadInt32(start);
                    int entrySize = 2 * IntPtr.Size;     // PSID Sid; DWORD Attributes, padded to the pointer size
                    for (int i = 0; i < count; ++i)
                    {
                        IntPtr entry = start + IntPtr.Size + (i * entrySize);
                        if ((entry.ToInt64() + entrySize) > (start.ToInt64() + groupsSize))
                            return;
                        uint attributes = (uint)Marshal.ReadInt32(entry + IntPtr.Size);
                        if (((attributes & SE_GROUP_ENABLED) != 0)
                            && string.Equals(SafeSidHandle.ToStringSid(Marshal.ReadIntPtr(entry)), SERVICE_GROUP, StringComparison.OrdinalIgnoreCase))
                        {
                            serviceLogon = true;
                            return;
                        }
                    }
                    return;
                }
            }
        }

        public static string GetProcessPath(uint processId, ref StringBuilder? buffer)
        {
            using var hProcess = NativeMethods.OpenProcess(ProcessAccessFlags.QueryLimitedInformation, false, processId);
            return GetProcessPath(hProcess, ref buffer);
        }

        public static string GetProcessPath(SafeObjectHandle hProcess, ref StringBuilder? buffer)
        {
            // This method needs Windows Vista or newer OS
            System.Diagnostics.Debug.Assert(Environment.OSVersion.Version.Major >= 6);

            if (hProcess.IsInvalid)
                return string.Empty;

            int num_chars = PathMapper.SHORT_MAX_PATH_CHARS;
            if (buffer is null)
            {
                // First, try a smaller buffer on the stack.
                // This is more eficient both memory and performance-wise, and covers most cases.
                unsafe
                {
                    var stack_buffer = stackalloc char[PathMapper.SHORT_MAX_PATH_CHARS];
                    if (NativeMethods.QueryFullProcessImageName(hProcess, QueryFullProcessImageNameFlags.NativeFormat, stack_buffer, ref num_chars))
                        return num_chars == 0
                            ? string.Empty
                            : PathMapper.Instance.ConvertPathIgnoreErrors(new ReadOnlySpan<char>(stack_buffer, num_chars), PathFormat.Win32);
                }
                if (ERROR_INSUFFICIENT_BUFFER != Marshal.GetLastWin32Error())
                    return string.Empty;
            }

            buffer ??= new StringBuilder(PathMapper.LONG_MAX_PATH_CHARS);
            buffer.Clear();
            buffer.EnsureCapacity(PathMapper.LONG_MAX_PATH_CHARS);
            num_chars = buffer.Capacity;
            if (NativeMethods.QueryFullProcessImageName(hProcess, QueryFullProcessImageNameFlags.NativeFormat, buffer, ref num_chars))
                return num_chars == 0
                    ? string.Empty
                    : PathMapper.Instance.ConvertPathIgnoreErrors(buffer.ToString(), PathFormat.Win32);

            return string.Empty;
        }

        private static bool GetProcessCreationTime(SafeObjectHandle hProcess, out long creationTime)
        {
            return NativeMethods.GetProcessTimes(hProcess, out creationTime, out _, out _, out _);
        }

        private static IEnumerable<PROCESSENTRY32> CreateToolhelp32Snapshot()
        {
            const int ERROR_NO_MORE_FILES = 18;

            var pe32 = new PROCESSENTRY32 { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32>() };
            using var hSnapshot = NativeMethods.CreateToolhelp32Snapshot(SnapshotFlags.Process, 0);
            if (hSnapshot.IsInvalid)
                throw new Win32Exception(Marshal.GetLastWin32Error());

            if (!NativeMethods.Process32First(hSnapshot, ref pe32))
            {
                int errno = Marshal.GetLastWin32Error();
                if (errno == ERROR_NO_MORE_FILES)
                    yield break;
                throw new Win32Exception(errno);
            }
            do
            {
                yield return pe32;
            } while (NativeMethods.Process32Next(hSnapshot, ref pe32));
        }

        /// <summary>
        /// The processes that <paramref name="parentPid"/> started and that still run. A process records only its parent's
        /// id, which an earlier process may have had: one that started before the parent is not its child.
        /// </summary>
        public static List<uint> GetChildProcesses(uint parentPid)
        {
            var children = new List<uint>();
            using var hParent = NativeMethods.OpenProcess(ProcessAccessFlags.QueryLimitedInformation, false, parentPid);
            if (hParent.IsInvalid || !GetProcessCreationTime(hParent, out long parentCreated))
                return children;
            foreach (PROCESSENTRY32 p in CreateToolhelp32Snapshot())
            {
                if ((p.th32ParentProcessID != parentPid) || (p.th32ProcessID == parentPid) || (p.th32ProcessID == 0))
                    continue;
                using var hChild = NativeMethods.OpenProcess(ProcessAccessFlags.QueryLimitedInformation, false, p.th32ProcessID);
                if (!hChild.IsInvalid && GetProcessCreationTime(hChild, out long childCreated) && (childCreated >= parentCreated))
                    children.Add(p.th32ProcessID);
            }
            return children;
        }

        /// <summary>The command line a process was started with, or null if it cannot be read (it is gone, or protected).</summary>
        public static string? GetCommandLine(uint pid)
        {
            const int ProcessCommandLineInformation = 60;   // Windows 8.1 and later
            const int MaxSize = 16 + 2 * 32768;             // a UNICODE_STRING and the longest command line
            using var hProcess = NativeMethods.OpenProcess(ProcessAccessFlags.QueryLimitedInformation, false, pid);
            if (hProcess.IsInvalid)
                return null;
            NativeMethods.NtQueryInformationProcess(hProcess, ProcessCommandLineInformation, IntPtr.Zero, 0, out int size);
            if ((size < 2 * IntPtr.Size) || (size > MaxSize))
                return null;
            using var buffer = new AllocHLocalSafeHandle(size);
            if (buffer.IsInvalid)
                return null;
            IntPtr info = buffer.DangerousGetHandle();
            if (NativeMethods.NtQueryInformationProcess(hProcess, ProcessCommandLineInformation, info, size, out _) != 0)
                return null;
            // UNICODE_STRING: the length in bytes, the capacity, then the pointer to the text, which follows it in the same
            // buffer. A pointer anywhere else is not read: the service must not fault on a layout it did not expect.
            int length = (ushort)Marshal.ReadInt16(info);
            IntPtr text = Marshal.ReadIntPtr(info, IntPtr.Size);
            if (length == 0)
                return string.Empty;
            long start = text.ToInt64() - info.ToInt64();
            if ((start < 2 * IntPtr.Size) || (start + length > size))
                return null;
            return Marshal.PtrToStringUni(text, length / 2);
        }

        /// <summary>A command line taken apart as the program it starts takes it apart (CommandLineToArgvW).</summary>
        public static string[] SplitCommandLine(string commandLine)
        {
            IntPtr argv = NativeMethods.CommandLineToArgvW(commandLine, out int argc);
            if (argv == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error());
            using var owner = new AllocHLocalSafeHandle(argv, true);
            var args = new string[argc];
            for (int i = 0; i < argc; ++i)
                args[i] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(argv, i * IntPtr.Size)) ?? string.Empty;
            return args;
        }

        public static IEnumerable<ProcessSnapshotEntry> CreateToolhelp32SnapshotExtended()
        {
            StringBuilder? sbuilder = null;
            foreach (var p in CreateToolhelp32Snapshot())
            {
                using var hProcess = NativeMethods.OpenProcess(ProcessAccessFlags.QueryLimitedInformation, false, p.th32ProcessID);
                GetProcessCreationTime(hProcess, out long creationTime);
                yield return new ProcessSnapshotEntry(
                    (p.th32ProcessID != 0) ? GetProcessPath(hProcess, ref sbuilder) : "System",
                    creationTime,
                    p.th32ProcessID,
                    p.th32ParentProcessID
                );
            }
        }

        public static void WakeMessageQueues(Process p)
        {
            foreach (ProcessThread thread in p.Threads)
            {
                using (thread)
                {
                    const uint WM_NULL = 0;
                    NativeMethods.PostThreadMessage(thread.Id, WM_NULL, UIntPtr.Zero, IntPtr.Zero);
                }
            }
        }

        public static void TerminateProcess(Process p, int timeoutMs)
        {
            if (p.MainWindowHandle == IntPtr.Zero)
            {
                foreach (ProcessThread thread in p.Threads)
                {
                    using (thread)
                    {
                        const uint WM_QUIT = 0x0012;
                        NativeMethods.PostThreadMessage(thread.Id, WM_QUIT, UIntPtr.Zero, IntPtr.Zero);
                    }
                }
            }
            else
            {
                p.CloseMainWindow();
            }
            if (!p.WaitForExit(timeoutMs))
            {
                p.Kill();
                p.WaitForExit(1000);
            }
        }

        public static string? GetAppContainerSid(uint pid)
        {
            using var hProcess = NativeMethods.OpenProcess(ProcessAccessFlags.QueryInformation, false, pid);
            if (!NativeMethods.OpenProcessToken(hProcess, TokenAccessLevels.TokenQuery, out SafeObjectHandle hToken))
                return null;

            try
            {
                const int hTokenInfoMemSize = 128;
                using var hTokenInfo = new HeapSafeHandle(hTokenInfoMemSize);
                if (!NativeMethods.GetTokenInformation(hToken, TokenInformationClass.TokenAppContainerSid, hTokenInfo, hTokenInfoMemSize, out _))
                    return null;

                var tokenAppContainerInfo = Marshal.PtrToStructure<TOKEN_APPCONTAINER_INFORMATION>(hTokenInfo.DangerousGetHandle());
                if (tokenAppContainerInfo.TokenAppContainer == IntPtr.Zero)
                    return null;

                return SafeSidHandle.ToStringSid(tokenAppContainerInfo.TokenAppContainer);
            }
            finally
            {
                hToken.Dispose();
            }
        }

        /// <summary>
        /// Whether this process runs without elevation with a token linked to an elevated one: an administrator's program
        /// that was not elevated. False for a standard user, for an elevated program, and without UAC.
        /// </summary>
        public static bool IsLimitedWithLinkedToken()
        {
            const int TokenElevationTypeLimited = 3;
            return GetTokenElevationType() == TokenElevationTypeLimited;
        }

        // TOKEN_ELEVATION_TYPE of this process: 1 one token only, 2 elevated, 3 not elevated (0 if unknown).
        private static int GetTokenElevationType()
        {
            using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
            return NativeMethods.GetTokenInformation(identity.Token, TokenInformationClass.TokenElevationType, out int type, sizeof(int), out _) ? type : 0;
        }

        /// <summary>The SID of the user a process runs as, or null if it cannot be read (the process is gone, or protected).</summary>
        public static string? GetProcessUserSid(uint pid)
        {
            using var hProcess = NativeMethods.OpenProcess(ProcessAccessFlags.QueryLimitedInformation, false, pid);
            if (hProcess.IsInvalid)
                return null;

            if (!NativeMethods.OpenProcessToken(hProcess, TokenAccessLevels.TokenQuery | TokenAccessLevels.Duplicate, out SafeObjectHandle hToken))
                return null;

            using (hToken)
            {
                using var wi = new System.Security.Principal.WindowsIdentity(hToken.DangerousGetHandle());
                return wi.User?.Value;
            }
        }

        private sealed class ProcessExitHandle : System.Threading.WaitHandle
        {
            internal ProcessExitHandle(Microsoft.Win32.SafeHandles.SafeWaitHandle handle)
            {
                SafeWaitHandle = handle;
            }
        }

        /// <summary>
        /// A handle signalled when the process exits. It is opened at once, so that a later process given the same id cannot
        /// take its place. Null when the process cannot be opened, usually because it is gone already.
        /// </summary>
        public static System.Threading.WaitHandle? OpenExitHandle(uint processId)
        {
            Microsoft.Win32.SafeHandles.SafeWaitHandle handle = NativeMethods.OpenProcessToWait(ProcessAccessFlags.Synchronize, false, processId);
            if (handle.IsInvalid)
            {
                handle.Dispose();
                return null;
            }
            return new ProcessExitHandle(handle);
        }

        public static bool IsProcessElevatedAdmin(uint pid)
        {
            using var hProcess = NativeMethods.OpenProcess(ProcessAccessFlags.QueryLimitedInformation, false, pid);
            if (hProcess.IsInvalid)
                return false;

            if (!NativeMethods.OpenProcessToken(hProcess, TokenAccessLevels.TokenQuery | TokenAccessLevels.Duplicate, out SafeObjectHandle hToken))
                return false;

            using (hToken)
            {
                using var wi = new System.Security.Principal.WindowsIdentity(hToken.DangerousGetHandle());
                if (wi.IsSystem)
                    return true;

                var wp = new System.Security.Principal.WindowsPrincipal(wi);
                return wp.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
        }
    }
}

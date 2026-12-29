using Microsoft.Samples.TaskDialog;
using Microsoft.Win32;
using Eclusa.Windows;
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace Eclusa
{
    internal static class ExtensionMethods
    {
        internal static void Append(this StringBuilder sb, ReadOnlySpan<char> str)
        {
            for (int i = 0; i < str.Length; ++i)
                sb.Append(str[i]);
        }
    }

    internal static class Utils
    {
        [SuppressUnmanagedCodeSecurity]
        internal static class UnsafeNativeMethods
        {
            internal enum ChangeWindowMessageFilterFlags : uint { Add = 1, Remove = 2 };

            [DllImport("user32.dll")]
            internal static extern bool ChangeWindowMessageFilter(uint msg, ChangeWindowMessageFilterFlags flags);
        }

        [SuppressUnmanagedCodeSecurity]
        internal static class SafeNativeMethods
        {
            [DllImport("user32.dll", CharSet = CharSet.Unicode)]
            internal static extern uint RegisterWindowMessage([MarshalAs(UnmanagedType.LPWStr)] string lpString);

            [DllImport("user32.dll")]
            internal static extern IntPtr WindowFromPoint(Point pt);

            [DllImport("user32.dll")]
            internal static extern IntPtr GetAncestor(IntPtr hWnd, uint gaFlags);

            [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
            internal static extern int GetClassName(IntPtr hWnd, System.Text.StringBuilder lpClassName, int nMaxCount);

            [DllImport("user32.dll", SetLastError = true)]
            internal static extern int GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

            [DllImport("user32.dll")]
            internal static extern IntPtr GetForegroundWindow();

            [DllImport("user32.dll", CharSet = CharSet.Unicode)]
            internal static extern IntPtr FindWindowEx(IntPtr hWndParent, IntPtr hWndChildAfter, string lpszClass, string? lpszWindow);

            [DllImport("user32.dll")]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool IsWindowVisible(IntPtr hWnd);

            internal delegate bool EnumThreadWindowsProc(IntPtr hWnd, IntPtr lParam);

            [DllImport("user32.dll")]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool EnumThreadWindows(uint dwThreadId, EnumThreadWindowsProc lpfn, IntPtr lParam);

            [DllImport("kernel32.dll")]
            internal static extern uint GetCurrentThreadId();

            internal const uint ASFW_ANY = unchecked((uint)-1);

            [DllImport("user32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool AllowSetForegroundWindow(uint dwProcessId);

            [DllImport("dwmapi.dll")]
            internal static extern int DwmGetWindowAttribute(IntPtr hwnd, int dwAttribute, out int pvAttribute, int cbAttribute);

            [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool WTSQuerySessionInformation(IntPtr hServer, int sessionId, int infoClass, out IntPtr ppBuffer, out uint pBytesReturned);

            [DllImport("wtsapi32.dll")]
            internal static extern void WTSFreeMemory(IntPtr pMemory);

            [DllImport("kernel32.dll")]
            internal static extern ulong GetTickCount64();

            [DllImport("User32.dll", SetLastError = true)]
            internal static extern int GetSystemMetrics(int nIndex);

            [StructLayout(LayoutKind.Sequential)]
            internal struct LASTINPUTINFO
            {
                public uint cbSize;
                public uint dwTime;
            }

            [DllImport("user32.dll")]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);

            [DllImport("user32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool SystemParametersInfo(uint uiAction, uint uiParam, out uint pvParam, uint fWinIni);

            // PULONG in the native signatures is a 32-bit ULONG on every Windows ABI, hence `out uint`.
            // Taking the SafePipeHandle (instead of DangerousGetHandle()) keeps the handle alive and
            // protected against recycling for the duration of the native call.
            [DllImport("kernel32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle Pipe, out uint ClientProcessId);

            [DllImport("kernel32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool GetNamedPipeClientSessionId(Microsoft.Win32.SafeHandles.SafePipeHandle Pipe, out uint ClientSessionId);

            [DllImport("kernel32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

            [DllImport("Wer.dll", CharSet = CharSet.Unicode, PreserveSig = false)]
            internal static extern void WerAddExcludedApplication(
                [MarshalAs(UnmanagedType.LPWStr)]
                string pwzExeName,
                [MarshalAs(UnmanagedType.Bool)]
                bool bAllUsers
            );

            [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
            [return: MarshalAs(UnmanagedType.U4)]
            internal static extern int GetLongPathName(
                [MarshalAs(UnmanagedType.LPWStr)]
                string lpszShortPath,
                [MarshalAs(UnmanagedType.LPWStr)]
                StringBuilder lpszLongPath,
                [MarshalAs(UnmanagedType.U4)]
                int cchBuffer
            );


            #region DoMouseRightClick
            [DllImport("user32.dll", CharSet = CharSet.Auto, CallingConvention = CallingConvention.StdCall)]
            public static extern void mouse_event(uint dwFlags, uint dx, uint dy, uint cButtons, IntPtr dwExtraInfo);
            private const uint MOUSEEVENTF_LEFTDOWN = 0x02;
            private const uint MOUSEEVENTF_LEFTUP = 0x04;
            private const uint MOUSEEVENTF_RIGHTDOWN = 0x08;
            private const uint MOUSEEVENTF_RIGHTUP = 0x10;
            internal static void DoMouseRightClick()
            {
                //Call the imported function with the cursor's current position
                uint X = (uint)System.Windows.Forms.Cursor.Position.X;
                uint Y = (uint)System.Windows.Forms.Cursor.Position.Y;
                mouse_event(MOUSEEVENTF_RIGHTDOWN | MOUSEEVENTF_RIGHTUP, X, Y, 0, IntPtr.Zero);
            }

            /// <summary>Clicks the main button of the mouse where the cursor is.</summary>
            internal static void DoMouseMainClick()
            {
                // These name the physical buttons; with the buttons swapped, the main one is the right one.
                bool swapped = System.Windows.Forms.SystemInformation.MouseButtonsSwapped;
                mouse_event(swapped ? (MOUSEEVENTF_RIGHTDOWN | MOUSEEVENTF_RIGHTUP) : (MOUSEEVENTF_LEFTDOWN | MOUSEEVENTF_LEFTUP), 0, 0, 0, IntPtr.Zero);
            }
            #endregion
        }

        private static readonly System.Security.Cryptography.RNGCryptoServiceProvider _csprng = new();

        public static string HexEncode(byte[] binstr)
        {
            const string hexAlphabet = "0123456789ABCDEF";
            char[] result = new char[binstr.Length * 2];
            for (int i = 0; i < binstr.Length; ++i)
            {
                byte b = binstr[i];
                result[i * 2] = hexAlphabet[b >> 4];
                result[i * 2 + 1] = hexAlphabet[b & 0x0F];
            }
            return new string(result);
        }

#if NET48
        // Use string.IsNullOrEmpty() on .Net 5 and newer.
        // On .Net 4.8, use this instead of string.IsNullOrEmpty() due to nullability annotation.
        public static bool IsNullOrEmpty([NotNullWhen(false)] string? str)
        {
            return (str is null) || (str == string.Empty);
        }
#endif

        public static bool DisableMessageUIPI(string msg)
        {
            var msgId = SafeNativeMethods.RegisterWindowMessage(msg);
            if (0 == msgId)
                return false;

            return UnsafeNativeMethods.ChangeWindowMessageFilter(msgId, UnsafeNativeMethods.ChangeWindowMessageFilterFlags.Add);
        }

        public static T OnlyFirst<T>(IEnumerable<T> items)
        {
            using IEnumerator<T> iter = items.GetEnumerator();
            iter.MoveNext();
            return iter.Current;
        }

        /// <summary>
        /// Returns the correctly cased version of a local file or directory path. Returns the input path on error.
        /// </summary>
        public static string? GetExactPath(string? path)
        {
            try
            {
                // DirectoryInfo accepts either a file path or a directory path,
                // and most of its properties work for either.
                // However, its Exists property only works for a directory path.
                if (!(Directory.Exists(path) || File.Exists(path)))
                    return path;

                var dir = new DirectoryInfo(path);
                var parent = dir.Parent;    // will be null if there is no parent
                var result = string.Empty;

                while (parent != null)
                {
                    result = Path.Combine(OnlyFirst(parent.EnumerateFileSystemInfos(dir.Name)).Name, result);

                    dir = parent;
                    parent = parent.Parent;
                }

                // Handle the root part (i.e., drive letter)
                string root = dir.FullName;
                if (root.Contains(":"))
                {
                    // Drive letter
                    root = root.ToUpperInvariant();
                    result = Path.Combine(root, result);
                    return result;
                }
                else
                {
                    // Error
                    return path;
                }
            }
            catch
            {
                return path;
            }
        }

        /// <summary>
        /// Shows <paramref name="dialog"/> modally over <paramref name="owner"/> and gives the owner the foreground
        /// back when it closes. An owned window always stays above its owner, so TopMost is cleared: a topmost dialog
        /// over a normal owner splits them into different z-order bands, and other programs' windows can then end up
        /// between the dialog and the owner, which makes the owner vanish behind them once the dialog closes.
        /// </summary>
        internal static DialogResult ShowModalOver(Form dialog, Form owner)
        {
            dialog.TopMost = false;
            try
            {
                return dialog.ShowDialog(owner);
            }
            finally
            {
                RestoreForeground(owner);
            }
        }

        /// <summary>
        /// Re-activates <paramref name="form"/> after a dialog or picker it opened has closed. Windows may already have
        /// handed the activation to another program's window; the user's click that closed the dialog was ours, so
        /// this process may still take the foreground back.
        /// </summary>
        internal static void RestoreForeground(Form form)
        {
            if (form.IsDisposed || !form.IsHandleCreated || !form.Visible)
                return;

            try
            {
                form.Activate();
            }
            catch
            {
            }
        }

        internal static void SetRightToLeft(Control ctrl)
        {
            RightToLeft rtl = System.Windows.Forms.Application.CurrentCulture.TextInfo.IsRightToLeft ? RightToLeft.Yes : RightToLeft.No;
            ctrl.RightToLeft = rtl;
        }

        public static bool IsPathFullyQualifiedLocal(string? path)
        {
            return (path != null)
                && (path.Length >= 3)
                && (char.IsLetter(path[0]))
                && (path[1] == Path.VolumeSeparatorChar)
                && ( (path[2] == Path.DirectorySeparatorChar) || (path[2] == Path.AltDirectorySeparatorChar) );
        }

        internal static bool IsPathFullyQualified(string? path)
        {
            return NetworkPath.IsUncPath(path) || IsPathFullyQualifiedLocal(path);
        }

        internal static bool IsSystemShuttingDown()
        {
            const int SM_SHUTTINGDOWN = 0x2000;
            return 0 != SafeNativeMethods.GetSystemMetrics(SM_SHUTTINGDOWN);
        }

        internal static string ProgramFilesx86()
        {
            if ((8 == IntPtr.Size) || (!String.IsNullOrEmpty(Environment.GetEnvironmentVariable("PROCESSOR_ARCHITEW6432"))))
                return Environment.GetEnvironmentVariable("ProgramFiles(x86)");
            else
                return Environment.GetEnvironmentVariable("ProgramFiles");
        }

        internal static int GetArrayHashCode<TElem>(TElem[] arr)
        {
            return ((IStructuralEquatable)arr).GetHashCode(EqualityComparer<TElem>.Default);
        }

        internal static bool AppsUseLightTheme()
        {
            try
            {
                return 0 != (int)Registry.GetValue(@"HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1);
            }
            catch
            {
                return true;
            }
        }

        internal static bool IsDarkModeActive(ControllerSettings settings)
        {
            if (string.Equals(settings.UiTheme, "dark", StringComparison.InvariantCultureIgnoreCase))
                return true;
            else if (string.Equals(settings.UiTheme, "light", StringComparison.InvariantCultureIgnoreCase))
                return false;
            else
                return !AppsUseLightTheme();
        }

        internal static void CompressDeflate(string inputFile, string outputFile)
        {
            using var inFile = new FileStream(inputFile, FileMode.Open, FileAccess.Read);
            using var outFile = new FileStream(outputFile, FileMode.Create, FileAccess.Write);
            using var compressedOutFile = new DeflateStream(outFile, CompressionMode.Compress, true);

            byte[] buffer = new byte[4096];
            int numRead;
            while ((numRead = inFile.Read(buffer, 0, buffer.Length)) != 0)
            {
                compressedOutFile.Write(buffer, 0, numRead);
            }
        }

        internal static void DecompressDeflate(Stream inStream, Stream outStream, long maxDecompressedBytes = 64 * 1024 * 1024)
        {
            using var decompressor = new DeflateStream(inStream, CompressionMode.Decompress, true);

            byte[] buffer = new byte[4096];
            long totalRead = 0;
            int numRead;
            while ((numRead = decompressor.Read(buffer, 0, buffer.Length)) != 0)
            {
                totalRead += numRead;
                if (totalRead > maxDecompressedBytes)
                    throw new InvalidDataException($"Decompressed stream exceeded maximum allowed size of {maxDecompressedBytes} bytes.");

                outStream.Write(buffer, 0, numRead);
            }
        }

        internal static string GetPathOfProcessUseTwService(uint pid, Controller controller)
        {
            // Shortcut for special case
            if ((pid == 0) || (pid == 4))
                return "System";

            string ret = GetLongPathName(ProcessManager.GetProcessPath(pid));
            if (string.IsNullOrEmpty(ret))
                ret = controller.TryGetProcessPath(pid);

            return ret;
        }

        internal static string GetPathOfProcess(uint pid)
        {
            // Shortcut for special case
            if ((pid == 0) || (pid == 4))
                return "System";

            return GetLongPathName(ProcessManager.GetProcessPath(pid));
        }

        internal static uint GetPidUnderCursor(int x, int y)
        {
            _ = SafeNativeMethods.GetWindowThreadProcessId(SafeNativeMethods.WindowFromPoint(new System.Drawing.Point(x, y)), out uint procId);
            return procId;
        }

        /// <summary>
        /// Whether this session is locked. The lock screen lies on the same desktop as the user's windows, and shows
        /// notifications: a window opened from one is under the lock screen, where the user cannot see it.
        /// </summary>
        internal static bool IsSessionLocked()
        {
            const int WTS_CURRENT_SESSION = -1;
            const int WTSSessionInfoEx = 25;
            const int WTS_SESSIONSTATE_LOCK = 0;
            if (!SafeNativeMethods.WTSQuerySessionInformation(IntPtr.Zero, WTS_CURRENT_SESSION, WTSSessionInfoEx, out IntPtr info, out uint length))
                return false;
            try
            {
                // WTSINFOEX: Level, which is 1; then, from byte 8, SessionId, SessionState and SessionFlags.
                return (length >= 20) && (Marshal.ReadInt32(info) == 1) && (Marshal.ReadInt32(info, 16) == WTS_SESSIONSTATE_LOCK);
            }
            finally
            {
                SafeNativeMethods.WTSFreeMemory(info);
            }
        }

        /// <summary>Whether a user is logged on to this session.</summary>
        internal static bool IsUserLoggedOn(uint sessionId)
        {
            const int WTSUserName = 5;
            if (!SafeNativeMethods.WTSQuerySessionInformation(IntPtr.Zero, (int)sessionId, WTSUserName, out IntPtr name, out _))
                return false;
            try { return !string.IsNullOrEmpty(Marshal.PtrToStringUni(name)); }
            finally { SafeNativeMethods.WTSFreeMemory(name); }
        }

        /// <summary>
        /// How many seconds Windows leaves a notification on screen: 5, unless the user chose more in the accessibility settings.
        /// </summary>
        internal static int GetNotificationSeconds()
        {
            const uint SPI_GETMESSAGEDURATION = 0x2016;
            return SafeNativeMethods.SystemParametersInfo(SPI_GETMESSAGEDURATION, 0, out uint seconds, 0) && (seconds >= 5) && (seconds <= 300) ? (int)seconds : 5;
        }

        /// <summary>Dots per inch of the screen, as this process sees them: 96 at 100%, 144 at 150%.</summary>
        internal static int GetScreenDpi()
        {
            using Graphics screen = Graphics.FromHwnd(IntPtr.Zero);
            return (int)Math.Round(screen.DpiX);
        }

        /// <summary>
        /// True if a notification of Windows has the keyboard. A click on a notification leaves it there for some seconds,
        /// even after the notification has gone. False while the session is locked: under the lock screen, the Windows
        /// password would be typed into a window that took the keyboard.
        /// </summary>
        internal static bool NotificationHasKeyboard()
        {
            IntPtr front = SafeNativeMethods.GetForegroundWindow();
            if (front == IntPtr.Zero)
                return false;

            var name = new System.Text.StringBuilder(256);
            _ = SafeNativeMethods.GetClassName(front, name, name.Capacity);
            return (name.ToString() == NotificationWindowClass) && BelongsToNotifications(front) && !IsSessionLocked();
        }

        private const string NotificationWindowClass = "Windows.UI.Core.CoreWindow";

        private static bool BelongsToNotifications(IntPtr window)
        {
            _ = SafeNativeMethods.GetWindowThreadProcessId(window, out uint pid);
            return string.Equals(System.IO.Path.GetFileName(GetPathOfProcess(pid)), "ShellExperienceHost.exe", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>The window that has the keyboard, for a log: its class and the name of its program.</summary>
        internal static string DescribeForegroundWindow() => DescribeWindow(SafeNativeMethods.GetForegroundWindow());

        internal static IntPtr ForegroundWindow() => SafeNativeMethods.GetForegroundWindow();

        /// <summary>A window, for a log: its class and the name of its program.</summary>
        internal static string DescribeWindow(IntPtr front)
        {
            try
            {
                if (front == IntPtr.Zero)
                    return "no window";
                var name = new System.Text.StringBuilder(256);
                _ = SafeNativeMethods.GetClassName(front, name, name.Capacity);
                _ = SafeNativeMethods.GetWindowThreadProcessId(front, out uint pid);
                string program = System.IO.Path.GetFileName(GetPathOfProcess(pid));
                return $"{name} of {(string.IsNullOrEmpty(program) ? "process " + pid.ToString(CultureInfo.InvariantCulture) : program)}";
            }
            catch (Exception e)
            {
                return $"a window that could not be described ({e.GetType().Name})";
            }
        }

        /// <summary>Whether a notification of Windows, of any program, or the notification center is on screen.</summary>
        internal static bool IsNotificationOnScreen()
        {
            const int DWMWA_CLOAKED = 14;
            IntPtr window = IntPtr.Zero;
            while ((window = SafeNativeMethods.FindWindowEx(IntPtr.Zero, window, NotificationWindowClass, null)) != IntPtr.Zero)
            {
                // Windows keeps the window for the next notification, cloaked.
                if (SafeNativeMethods.IsWindowVisible(window)
                    && (SafeNativeMethods.DwmGetWindowAttribute(window, DWMWA_CLOAKED, out int cloaked, sizeof(int)) == 0) && (cloaked == 0)
                    && BelongsToNotifications(window))
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>
        /// Whether the calling thread shows a window: a form, a dialog box, a message, a file picker, an open menu. Those a
        /// task dialog or a message box shows are not forms, and only this finds them.
        /// </summary>
        internal static bool ThreadShowsWindow()
        {
            bool shown = false;
            SafeNativeMethods.EnumThreadWindows(SafeNativeMethods.GetCurrentThreadId(), (window, _) =>
            {
                shown = SafeNativeMethods.IsWindowVisible(window);
                return !shown;
            }, IntPtr.Zero);
            return shown;
        }

        /// <summary>
        /// Whether a process this one started still runs (a password reset, an update), which may still need it. Only its
        /// own: another tray in the session is not waited for.
        /// </summary>
        internal static bool StartedProcessRunning()
        {
            try
            {
                using Process self = Process.GetCurrentProcess();
                return ProcessManager.GetChildProcesses((uint)self.Id).Count != 0;
            }
            catch (Exception e)
            {
                // Not known: the elevated tray gives way rather than stay elevated.
                LogException(e, LOG_ID_GUI);
                return false;
            }
        }

        /// <summary>Whether the user has touched the mouse or the keyboard in the last ten seconds.</summary>
        internal static bool IsUserActive()
        {
            var last = new SafeNativeMethods.LASTINPUTINFO { cbSize = (uint)Marshal.SizeOf<SafeNativeMethods.LASTINPUTINFO>() };
            return SafeNativeMethods.GetLastInputInfo(ref last) && (unchecked((uint)Environment.TickCount - last.dwTime) < 10000);
        }

        /// <summary>
        /// Clicks a control of the calling thread with the mouse, unless another window covers it. False if it is covered.
        /// The cursor stays there: the click is still on its way when this returns.
        /// </summary>
        internal static bool ClickWithMouse(System.Windows.Forms.Control control)
        {
            Point middle = control.PointToScreen(new Point(control.Width / 2, control.Height / 2));
            if (SafeNativeMethods.WindowFromPoint(middle) != control.Handle)
                return false;

            System.Windows.Forms.Cursor.Position = middle;
            SafeNativeMethods.DoMouseMainClick();
            return true;
        }

        /// <summary>
        /// Whether the window at this point is part of Windows itself (taskbar, notification, Start, desktop) and not one
        /// that a program opened.
        /// </summary>
        internal static bool IsShellSurfaceUnderCursor(int x, int y)
        {
            const uint GA_ROOT = 2;
            IntPtr root = SafeNativeMethods.GetAncestor(SafeNativeMethods.WindowFromPoint(new System.Drawing.Point(x, y)), GA_ROOT);
            var name = new System.Text.StringBuilder(256);
            _ = SafeNativeMethods.GetClassName(root, name, name.Capacity);
            return IsShellSurfaceClass(name.ToString());
        }

        /// <param name="rootClassName">Class of a top-level window. File Explorer's windows ("CabinetWClass") are not in the
        /// list, and store applications are inside an "ApplicationFrameWindow".</param>
        internal static bool IsShellSurfaceClass(string rootClassName) => rootClassName is
            "Shell_TrayWnd" or "Shell_SecondaryTrayWnd"                                 // taskbar
            or "NotifyIconOverflowWindow" or "TopLevelWindowForOverflowXamlIsland"      // hidden tray icons
            or "Windows.UI.Core.CoreWindow" or "ControlCenterWindow"                    // notifications, Start, search, quick settings
            or "XamlExplorerHostIslandWindow"                                           // task switcher
            or "Progman" or "WorkerW";                                                  // desktop

        /// <summary>
        /// Converts a short path to a long path.
        /// </summary>
        /// <param name="shortPath">A path that may contain short path elements (~1).</param>
        /// <returns>The long path. Null or empty if the input is null or empty. Returns the input path in case of error.</returns>
        internal static string GetLongPathName(string? shortPath)
        {
            if (Utils.IsNullOrEmpty(shortPath))
                return string.Empty;

            var builder = new StringBuilder(255);
            int result = SafeNativeMethods.GetLongPathName(shortPath, builder, builder.Capacity);
            if ((result > 0) && (result < builder.Capacity))
            {
                return builder.ToString(0, result);
            }
            else
            {
                if (result > 0)
                {
                    builder = new StringBuilder(result);
                    result = SafeNativeMethods.GetLongPathName(shortPath, builder, builder.Capacity);
                    return builder.ToString(0, result);
                }
                else
                {
                    // Path not found or other error
                    return shortPath;
                }
            }
        }

        internal static string RandomString(int length)
        {
            const string chars = @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            const int maxUnbiasedByte = 256 - (256 % 62); // 248
            char[] buffer = new char[length];
            byte[] rndBytes = new byte[Math.Max(16, length)];
            int pos = 0;
            while (pos < length)
            {
                _csprng.GetBytes(rndBytes);
                for (int i = 0; (i < rndBytes.Length) && (pos < length); ++i)
                {
                    if (rndBytes[i] < maxUnbiasedByte)
                        buffer[pos++] = chars[rndBytes[i] % chars.Length];
                }
            }
            return new string(buffer);
        }

        internal static T DeepClone<T>(T obj) where T : ISerializable<T>
        {
            return SerializationHelper.Deserialize(SerializationHelper.Serialize(obj), obj);
        }

        /// <summary>
        /// Single definition of "absolute https:// URI", shared by every update-related code path
        /// (descriptor validation, module download, installer download and redirect handling).
        /// </summary>
        internal static bool IsHttpsUri([NotNullWhen(true)] Uri? uri)
        {
            return (uri is not null)
                && uri.IsAbsoluteUri
                && string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        }

        internal static bool TryParseHttpsUri(string? text, [NotNullWhen(true)] out Uri? uri)
        {
            if (Uri.TryCreate(text, UriKind.Absolute, out uri) && IsHttpsUri(uri))
                return true;

            uri = null;
            return false;
        }

        internal static Process StartProcess(string path, string args, bool asAdmin, bool hideWindow = false)
        {
            if (string.IsNullOrWhiteSpace(path))
                throw new ArgumentException("Process or target path cannot be null or empty.", nameof(path));

            bool isWebUri = Uri.TryCreate(path, UriKind.Absolute, out Uri? parsedUri)
                && (string.Equals(parsedUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(parsedUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase));

            var psi = new ProcessStartInfo(path, args);
            if (isWebUri)
            {
                psi.UseShellExecute = true;
            }
            else if (Directory.Exists(path))
            {
                psi.UseShellExecute = true;
                psi.WorkingDirectory = path;
            }
            else
            {
                psi.WorkingDirectory = Path.GetDirectoryName(path) ?? string.Empty;
            }

            if (asAdmin && RunningAsAdmin())
            {
                // Elevated already: the program is started directly, elevated too. Through ShellExecute it would be found
                // with the user's file associations (HKCU\Software\Classes), which the user's other programs can change.
                psi.UseShellExecute = false;
            }
            else if (asAdmin)
            {
                psi.Verb = "runas";
                psi.UseShellExecute = true;
            }
            if (hideWindow)
                psi.WindowStyle = ProcessWindowStyle.Hidden;

            return Process.Start(psi);
        }

        /// <summary>
        /// Opens a web page or one of Eclusa's documents for the user, as a double click would. An elevated Eclusa has the
        /// service open it as the user without elevation, so that what opens it is not elevated too (see OpenForUserTarget).
        /// Throws if it could not be opened.
        /// </summary>
        internal static void OpenForUser(string target)
        {
            if (!RunningAsAdmin())
            {
                StartProcessAndForget(target, string.Empty, false);
                return;
            }
            AskServiceToOpen(target, false);
        }

        /// <summary>
        /// Shows <paramref name="file"/> selected in its folder, for the user. Never runs it, even if it is a program, or
        /// something else by the time the folder opens. Throws if it could not be shown.
        /// </summary>
        internal static void ShowInFolder(string file)
        {
            if (!RunningAsAdmin())
            {
                string explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
                using Process? _ = Process.Start(new ProcessStartInfo(explorer, "/select,\"" + file + "\"") { UseShellExecute = false });
                return;
            }
            AskServiceToOpen(file, true);
        }

        private static void AskServiceToOpen(string target, bool select)
        {
            // What the service starts cannot come to the front by itself: it was not started by the program the user just
            // clicked in. This one may let it, until the user's next click or key.
            SafeNativeMethods.AllowSetForegroundWindow(SafeNativeMethods.ASFW_ANY);
            MessageType resp = GlobalInstances.Controller.OpenForUser(target, select);
            if (resp != MessageType.OPEN_FOR_USER)
                throw new InvalidOperationException($"The service did not open it for the user ({resp}).");
        }

        /// <summary>
        /// <see cref="OpenForUser"/> or <see cref="ShowInFolder"/>, and a message over <paramref name="owner"/> if it failed:
        /// in an elevated tray it depends on the service, which may be restarting or may refuse it.
        /// </summary>
        internal static void OpenForUserOrSay(IWin32Window? owner, string target, bool select = false)
        {
            try
            {
                if (select)
                    ShowInFolder(target);
                else
                    OpenForUser(target);
            }
            catch (Exception e)
            {
                LogException(e, LOG_ID_GUI);
                MessageBox.Show(owner, Resources.Messages.OperationFailed, Resources.Messages.Eclusa, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        internal static void StartProcessAndForget(string path, string args, bool asAdmin, bool hideWindow = false)
        {
            using var _ = StartProcess(path, args, asAdmin, hideWindow);
        }

        internal static bool RunningAsAdmin()
        {
            using var wi = WindowsIdentity.GetCurrent();
            var wp = new WindowsPrincipal(wi);
            return wp.IsInRole(WindowsBuiltInRole.Administrator);
        }

        // The whole image, as large as it fits in the middle of a transparent one of that size.
        internal static Bitmap FitImage(Image source, int width, int height)
        {
            var canvas = new Bitmap(width, height);
            using Graphics g = Graphics.FromImage(canvas);
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            g.SmoothingMode = SmoothingMode.HighQuality;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;

            float scale = Math.Min((float)width / source.Width, (float)height / source.Height);
            int drawW = Math.Max(1, (int)Math.Round(source.Width * scale));
            int drawH = Math.Max(1, (int)Math.Round(source.Height * scale));
            g.DrawImage(source, new Rectangle((width - drawW) / 2, (height - drawH) / 2, drawW, drawH));
            return canvas;
        }

        // The images in Resources.Icons are several times larger than they are shown, to be sharp on every screen.
        // This gives one at its place's size, stated for a screen at 100%.
        internal static Bitmap FitIcon(Image source, int size = 16)
        {
            int px = (int)Math.Round(size * DpiScalingFactor);
            return FitImage(source, px, px);
        }

        internal static Bitmap FitIcon(Icon source, int size = 16)
        {
            int px = (int)Math.Round(size * DpiScalingFactor);
            using var nearest = new Icon(source, px, px);
            using Bitmap image = nearest.ToBitmap();
            return FitImage(image, px, px);
        }

        // An icon at the left of a button, with the text in the middle of the button. Where the text would then lie over the
        // icon, it follows the icon instead.
        internal static void SetIcon(Button button, Image icon)
        {
            button.Image = icon;
            int beside = icon.Width + (int)Math.Round(6 * DpiScalingFactor);
            if ((button.TextImageRelation == TextImageRelation.Overlay)
                && (TextRenderer.MeasureText(button.Text, button.Font).Width + 2 * beside > button.Width))
                button.TextImageRelation = TextImageRelation.ImageBeforeText;
        }

        internal static void FitIcons(ToolStrip menu)
        {
            int px = (int)Math.Round(16 * DpiScalingFactor);
            menu.ImageScalingSize = new Size(px, px);
            foreach (ToolStripItem item in menu.Items)
            {
                if (item.Image is not null)
                    item.Image = FitIcon(item.Image);
                if ((item is ToolStripDropDownItem parent) && parent.HasDropDownItems)
                    FitIcons(parent.DropDown);
            }
        }

        internal static Bitmap? GetIconContained(string filePath, int targetWidth, int targetHeight)
        {
            static Bitmap ContainFit(Bitmap img, int tw, int th)
            {
                if ((img.Width == tw) && (img.Height == th))
                    return (Bitmap)img.Clone();
                return FitImage(img, tw, th);
            }

            try
            {
                switch (Path.GetExtension(filePath).ToUpperInvariant())
                {
                    case ".PNG":
                    case ".BMP":
                    case ".JPG":
                    case ".JPEG":
                    {
                        using var img = (Bitmap)Bitmap.FromFile(filePath);
                        return ContainFit(img, targetWidth, targetHeight);
                    }
                    default:
                    {
                        var icnSize = ((targetWidth == 16) && (targetHeight == 16)) ? IconTools.ShellIconSize.SmallIcon : IconTools.ShellIconSize.LargeIcon;
                        using var icon = IconTools.GetIconForExtension(filePath, icnSize);
                        using var img = icon.ToBitmap();
                        return ContainFit(img, targetWidth, targetHeight);
                    }
                }
            }
            catch
            {
                return null;
            }
        }

        private static float? _DpiScalingFactor;
        internal static float DpiScalingFactor
        {
            get
            {
                if (!_DpiScalingFactor.HasValue)
                {
                    using System.Drawing.Graphics graphics = System.Drawing.Graphics.FromHwnd(IntPtr.Zero);
                    float dpiX = graphics.DpiX;
                    float dpiY = graphics.DpiY;
                    _DpiScalingFactor = dpiX / 96.0f;
                }

                return _DpiScalingFactor.Value;
            }
        }

        internal static void CenterControlInParent(Control control)
        {
            Control parent = control.Parent;

            control.Location = new Point(
                parent.Width / 2 - control.Width / 2,
                parent.Height / 2 - control.Height / 2
                );
        }

        /// <summary>
        /// Call it right after InitializeComponent(): makes everything in a window reachable on a screen that is too small
        /// for it, such as one of 1280x800 at 150%.
        /// </summary>
        internal static void KeepControlsReachable(Form form)
        {
            var designed = (Size)new System.ComponentModel.ComponentResourceManager(form.GetType()).GetObject("$this.ClientSize");
            SizeF unit = form.AutoScaleDimensions;      // of this screen by now; every window is designed for 6 by 13
            KeepControlsReachable(form, new Size((int)Math.Ceiling(designed.Width * unit.Width / 6), (int)Math.Ceiling(designed.Height * unit.Height / 13)));
        }

        /// <param name="whole">The client area in which the controls have their designed places.</param>
        internal static void KeepControlsReachable(Form form, Size whole)
        {
            if (WindowPlacement.IsResizable(form))
            {
                // While it scales a window, Windows Forms cuts it to the size of the screen, but not its controls. It remembers
                // how far they reach beyond the edge, and keeps that distance from then on, whatever the size of the window.
                var beyond = new Size(Math.Max(0, whole.Width - form.ClientSize.Width), Math.Max(0, whole.Height - form.ClientSize.Height));
                if (beyond.IsEmpty)
                    return;

                foreach (Control control in form.Controls)
                {
                    if (control.Dock != DockStyle.None)
                        continue;
                    Rectangle place = control.Bounds;
                    if (control.Anchor.HasFlag(AnchorStyles.Right))
                    {
                        if (control.Anchor.HasFlag(AnchorStyles.Left))
                            place.Width -= beyond.Width;
                        else
                            place.X -= beyond.Width;
                    }
                    if (control.Anchor.HasFlag(AnchorStyles.Bottom))
                    {
                        if (control.Anchor.HasFlag(AnchorStyles.Top))
                            place.Height -= beyond.Height;
                        else
                            place.Y -= beyond.Height;
                    }
                    control.Bounds = place;
                }
            }
            else
            {
                // The controls stay where they are designed to be, however much of the window Windows shows.
                foreach (Control control in form.Controls)
                    control.Anchor = AnchorStyles.Top | AnchorStyles.Left;
                form.Load += (_, _) => ScrollIfTaller(form, whole, Screen.FromRectangle(form.Bounds).WorkingArea);
            }
        }

        /// <summary>Lets a window that cannot be resized scroll, if it is taller than the screen.</summary>
        internal static void ScrollIfTaller(Form form, Size whole, Rectangle workArea)
        {
            Size frame = form.Size - form.ClientSize;
            if (whole.Height + frame.Height <= workArea.Height)
                return;

            // A banner that reaches beyond the edge would only bring a second scroll bar.
            foreach (Control control in form.Controls)
                control.Width = Math.Min(control.Width, Math.Max(1, whole.Width - control.Left));

            form.AutoScrollMinSize = whole;
            form.Size = new Size(whole.Width + frame.Width + SystemInformation.VerticalScrollBarWidth, workArea.Height);
            FixupFormPosition(form);
        }

        /// <summary>
        /// Moves a window that is about to open, and makes it smaller if it can be resized, so that all of it is on
        /// screen: monitors may have been removed, rearranged or resized since its place was saved, and Windows chooses
        /// the place of a new window without looking at its size, which can put its buttons behind the taskbar.
        /// </summary>
        internal static void FixupFormPosition(Form form)
        {
            bool resizable = (form.FormBorderStyle == FormBorderStyle.Sizable) || (form.FormBorderStyle == FormBorderStyle.SizableToolWindow);
            Rectangle fitted = FitToScreens(form.Bounds, resizable, Screen.FromRectangle(form.Bounds).WorkingArea, Screen.AllScreens.Select(s => s.WorkingArea));
            if (fitted != form.Bounds)
                form.Bounds = fitted;
        }

        /// <param name="workArea">The screen the window belongs on.</param>
        /// <param name="allWorkAreas">Every screen: a window across two of them stays there.</param>
        internal static Rectangle FitToScreens(Rectangle window, bool resizable, Rectangle workArea, IEnumerable<Rectangle> allWorkAreas)
        {
            if (resizable)
                window.Size = new Size(Math.Min(window.Width, workArea.Width), Math.Min(window.Height, workArea.Height));

            // Windows draws the outermost pixels at the sides and the bottom transparent, so a window at the edge of the
            // screen reaches a little beyond it.
            const int EDGE = 16;
            var needed = Rectangle.FromLTRB(window.Left + EDGE, window.Top, window.Right - EDGE, window.Bottom - EDGE);
            long visible = 0;
            foreach (Rectangle area in allWorkAreas)
            {
                Rectangle part = Rectangle.Intersect(area, needed);
                visible += (long)part.Width * part.Height;
            }
            if (visible >= (long)needed.Width * needed.Height)
                return window;

            window.X = Math.Max(workArea.Left, Math.Min(window.X, workArea.Right - window.Width));
            window.Y = Math.Max(workArea.Top, Math.Min(window.Y, workArea.Bottom - window.Height));
            return window;
        }

        /// <summary>A saved window state to restore: a window must never reopen minimized.</summary>
        internal static FormWindowState RestorableWindowState(FormWindowState saved)
        {
            return (saved == FormWindowState.Maximized) ? FormWindowState.Maximized : FormWindowState.Normal;
        }

        internal static void Invoke(SynchronizationContext syncCtx, SendOrPostCallback method)
        {
            syncCtx?.Send(method, null);
        }

        internal static void Invoke(Control ctrl, MethodInvoker method)
        {
            if (ctrl.InvokeRequired)
                ctrl.BeginInvoke(method);
            else
                method.Invoke();
        }

        internal static void SplitFirstLine(string str, out string firstLine, out string restLines)
        {
            string[] lines = str.Split(new string[] { Environment.NewLine }, StringSplitOptions.None);

            firstLine = lines[0];
            restLines = string.Empty;

            if (lines.Length > 1)
            {
                restLines = lines[1];
                for (int i = 2; i < lines.Length; ++i)
                    restLines += Environment.NewLine + lines[i];
            }
        }

        internal static DialogResult ShowMessageBox(string msg, string title, TaskDialogCommonButtons buttons, TaskDialogIcon icon, IWin32Window? parent = null)
        {
            Utils.SplitFirstLine(msg, out string firstLine, out string contentLines);

            var taskDialog = new TaskDialog
            {
                WindowTitle = title,
                MainInstruction = firstLine,
                CommonButtons = buttons,
                MainIcon = icon,
                Content = contentLines
            };
            if (parent is null)
                return (DialogResult)taskDialog.Show();
            else
                return (DialogResult)taskDialog.Show(parent);
        }

        /// <summary>
        /// Before an exception that lets a program which runs other programs' code (see CodeRunnerPrograms) use the
        /// network: warns and asks, with No as the default. True if there is no such exception or the user confirms.
        /// </summary>
        internal static bool ConfirmCodeRunnerExceptions(IEnumerable<FirewallExceptionV3> exceptions, IWin32Window? parent = null)
        {
            List<string> names = CodeRunnerPrograms.FindAllowed(exceptions);
            if (names.Count == 0)
                return true;

            string text = string.Format(CultureInfo.CurrentCulture, Resources.Messages.CodeRunnerExceptionWarning, string.Join(", ", names));
            Utils.SplitFirstLine(text, out string firstLine, out string contentLines);
            var taskDialog = new TaskDialog
            {
                WindowTitle = Resources.Messages.Eclusa,
                MainInstruction = firstLine,
                Content = contentLines,
                MainIcon = TaskDialogIcon.Warning,
                CommonButtons = TaskDialogCommonButtons.Yes | TaskDialogCommonButtons.No,
                DefaultButton = (int)DialogResult.No,
                AllowDialogCancellation = true
            };
            int result = (parent is null) ? taskDialog.Show() : taskDialog.Show(parent);
            return result == (int)DialogResult.Yes;
        }

        internal static Version EclusaVersion { get; } = typeof(Utils).Assembly.GetName().Version;

        private readonly static object logLocker = new();
        internal static readonly string LOG_ID_SERVICE = "service";
        internal static readonly string LOG_ID_GUI = "gui";
        internal static readonly string LOG_ID_CLI = "cli";
        internal static readonly string LOG_ID_INSTALLER = "installer";
        internal static void LogException(Exception e, string logname)
        {
            Utils.Log(
                string.Join(
                    Environment.NewLine, new string[] {
                    $"Eclusa version: {Utils.EclusaVersion}",
                    $"Windows version: {VersionInfo.WindowsVersionString}",
                    e.ToString()
                }),
                logname
            );
        }
        internal static void Log(string info, string logname)
        {
            try
            {
                lock (logLocker)
                {
                    // Name of the current log file (fall back to per-user AppData if ProgramData is read-only for non-admin GUI)
                    static void WriteLogEntry(string baseDir, string logname, string info)
                    {
                        string logdir = Path.Combine(baseDir, "logs");
                        string logfile = Path.Combine(logdir, $"{logname}.log");

                        if (!Directory.Exists(logdir))
                            Directory.CreateDirectory(logdir);

                        if (File.Exists(logfile))
                        {
                            var fi = new FileInfo(logfile);
                            if (fi.Length > 512 * 1024)
                            {
                                using var fs = new FileStream(logfile, FileMode.Truncate, FileAccess.Write);
                            }
                        }

                        using var sw = new StreamWriter(logfile, true, Encoding.UTF8);
                        sw.WriteLine();
                        sw.WriteLine("------- " + DateTime.Now.ToString(CultureInfo.InvariantCulture) + " -------");
                        sw.WriteLine(info);
                        sw.WriteLine();
                    }

                    try
                    {
                        WriteLogEntry(AppPaths.AppDataPath, logname, info);
                    }
                    catch (UnauthorizedAccessException)
                    {
                        WriteLogEntry(AppPaths.UserDataPath, logname, info);
                    }
                }
            }
            catch
            {
                // Ignore exceptions - logging should not itself cause new problems
            }
        }

        internal static void SetDoubleBuffering(Control control, bool enable)
        {
            try
            {
                var doubleBufferPropertyInfo = control.GetType().GetProperty("DoubleBuffered", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                doubleBufferPropertyInfo.SetValue(control, enable, null);
            }
            catch { }
        }
    }
}

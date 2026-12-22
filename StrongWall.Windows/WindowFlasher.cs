using System;
using System.Runtime.InteropServices;

namespace StrongWall.Windows
{

    public static class WindowFlasher
    {
        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FlashWindowEx(ref FLASHWINFO pwfi);

        [StructLayout(LayoutKind.Sequential)]
        private struct FLASHWINFO
        {
            public uint cbSize;
            public IntPtr hwnd;
            public uint dwFlags;
            public uint uCount;
            public uint dwTimeout;
        }

        private const uint FLASHW_ALL = 3;  // the caption and the taskbar button

        public static bool Flash(IntPtr formHndl, uint count)
        {
            var fi = new FLASHWINFO
            {
                cbSize = Convert.ToUInt32(Marshal.SizeOf<FLASHWINFO>()),
                hwnd = formHndl,
                dwFlags = FLASHW_ALL,
                uCount = count,
                dwTimeout = 0
            };
            return FlashWindowEx(ref fi);
        }
    }
}

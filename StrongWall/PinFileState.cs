using Microsoft.Win32.SafeHandles;
using System;
using System.IO;
using System.Runtime.InteropServices;

namespace StrongWall
{
    /// <summary>
    /// What the service remembers about a pinned file between full checks (see ExecutablePin): while all of it is
    /// unchanged, the file is taken to be the one last checked. Size and times alone can be given back to a different
    /// file; the file's identity on its volume (NTFS file index) changes whenever the file is replaced rather than written
    /// in place, and the change time moves with every write and attribute change, and SetFileTime cannot set it.
    /// What can still put back every field is a write in place followed by setting the change time back with
    /// SetFileInformationByHandle; the folder watcher sees the write itself, and the next full check reads the file.
    /// </summary>
    internal readonly record struct PinFileState(bool Exists, long Length, DateTime LastWriteUtc, DateTime CreationUtc, long ChangeTime, uint VolumeSerial, ulong FileIndex)
    {
        internal static readonly PinFileState Missing = new(false, -1, DateTime.MinValue, DateTime.MinValue, 0, 0, 0);

        internal static PinFileState Read(string path)
        {
            try
            {
                var fi = new FileInfo(path);
                if (!fi.Exists)
                    return Missing;

                long changeTime = 0;
                uint volume = 0;
                ulong index = 0;
                using (SafeFileHandle h = NativeMethods.CreateFile(path, FILE_READ_ATTRIBUTES, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero))
                {
                    if (!h.IsInvalid)
                    {
                        if (NativeMethods.GetFileInformationByHandle(h, out BY_HANDLE_FILE_INFORMATION info))
                        {
                            volume = info.VolumeSerialNumber;
                            index = ((ulong)info.FileIndexHigh << 32) | info.FileIndexLow;
                        }
                        if (NativeMethods.GetFileInformationByHandleEx(h, FileBasicInfo, out FILE_BASIC_INFO basic, (uint)Marshal.SizeOf<FILE_BASIC_INFO>()))
                            changeTime = basic.ChangeTime;
                    }
                }
                // Without the identity (a file system that does not have it, or the file could not be opened) the fields
                // stay zero, and the state compares like size and times alone.
                return new PinFileState(true, fi.Length, fi.LastWriteTimeUtc, fi.CreationTimeUtc, changeTime, volume, index);
            }
            catch
            {
                return Missing;
            }
        }

        private const uint FILE_READ_ATTRIBUTES = 0x0080;
        private const uint FILE_SHARE_ALL = 0x00000001 | 0x00000002 | 0x00000004;   // read, write, delete
        private const uint OPEN_EXISTING = 3;
        private const int FileBasicInfo = 0;

        [StructLayout(LayoutKind.Sequential)]
        private struct BY_HANDLE_FILE_INFORMATION
        {
            public uint FileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FILE_BASIC_INFO
        {
            public long CreationTime;
            public long LastAccessTime;
            public long LastWriteTime;
            public long ChangeTime;
            public uint FileAttributes;
        }

        private static class NativeMethods
        {
            [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateFileW")]
            internal static extern SafeFileHandle CreateFile(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

            [DllImport("kernel32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);

            [DllImport("kernel32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            internal static extern bool GetFileInformationByHandleEx(SafeFileHandle hFile, int FileInformationClass, out FILE_BASIC_INFO lpFileInformation, uint dwBufferSize);
        }
    }
}

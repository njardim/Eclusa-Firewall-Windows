using System;
using System.Runtime.InteropServices;

namespace Eclusa.Windows.WFP
{
    public static class PInvokeHelper
    {
        public static T PtrToStructure<T>(IntPtr src) where T : unmanaged
        {
            var ret = default(T);
            var size = Marshal.SizeOf<T>();
            unsafe
            {
                System.Diagnostics.Debug.Assert(sizeof(T) == size);
                Buffer.MemoryCopy(src.ToPointer(), &ret, size, size);
            }
            return ret;
        }

        public static void StructureToPtr<T>(T src, IntPtr dst) where T : unmanaged
        {
            var size = Marshal.SizeOf<T>();
            unsafe
            {
                System.Diagnostics.Debug.Assert(sizeof(T) == size);
                Buffer.MemoryCopy(&src, dst.ToPointer(), size, size);
            }
        }

        public static SafeHGlobalHandle CreateWfpBlob(IntPtr dataPtr, int dataSize, bool nullTerminateUnicodeData = false)
        {
            // Reserve buffer
            var bufSize = nullTerminateUnicodeData ? dataSize + 2 : dataSize;
            var blobSize = Marshal.SizeOf<Interop.FWP_BYTE_BLOB>();
            var nativeMemHndl = SafeHGlobalHandle.Alloc(blobSize + bufSize);
            var blobPtr = nativeMemHndl.DangerousGetHandle();
            var bufPtr = blobPtr + blobSize;

            // Prepare blob structure
            Interop.FWP_BYTE_BLOB blob;
            blob.data = bufPtr;
            blob.size = (uint)bufSize;

            // Copy all into native memory
            unsafe
            {
                if (nullTerminateUnicodeData)
                {
                    var strBufPtr = (char*)bufPtr.ToPointer();
                    var strLen = dataSize / 2;
                    strBufPtr[strLen] = (char)0;
                }
                Buffer.MemoryCopy(&blob, blobPtr.ToPointer(), blobSize, blobSize);
                Buffer.MemoryCopy(dataPtr.ToPointer(), bufPtr.ToPointer(), dataSize, dataSize);
            }

            return nativeMemHndl;
        }

        public static void AssertUnmanagedType<T>() where T : unmanaged
        { }

        [DllImport("advapi32", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ConvertSidToStringSid(IntPtr Sid, out AllocHLocalSafeHandle StringSid);

        internal static string? ConvertSidToStringSid(IntPtr pSid)
        {
            if (!ConvertSidToStringSid(pSid, out AllocHLocalSafeHandle ptrStrSid))
                return null;

            using (ptrStrSid)
                return Marshal.PtrToStringUni(ptrStrSid.DangerousGetHandle());
        }
    }
}

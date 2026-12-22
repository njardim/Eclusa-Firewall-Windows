using System;
using System.Runtime.InteropServices;
using System.Runtime.ConstrainedExecution;
using System.Security;
using Microsoft.Win32.SafeHandles;

namespace StrongWall.Windows.WFP
{
    public sealed class FwpmEngineSafeHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        [SuppressUnmanagedCodeSecurity]
        internal static class NativeMethods
        {
            [DllImport("FWPUClnt.dll", EntryPoint = "FwpmEngineClose0")]
            [ReliabilityContract(Consistency.WillNotCorruptState, Cer.MayFail)]
            internal static extern uint FwpmEngineClose0(
                [In] IntPtr engineHandle);
        }

        public FwpmEngineSafeHandle()
            : base(true)
        {
        }

        [ReliabilityContract(Consistency.WillNotCorruptState, Cer.MayFail)]
        [PrePrepareMethod]
        protected override bool ReleaseHandle()
        {
            return (0 == NativeMethods.FwpmEngineClose0(handle));
        }
    }

    public sealed class FwpmMemorySafeHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        [SuppressUnmanagedCodeSecurity]
        internal static class NativeMethods
        {
            [DllImport("FWPUClnt.dll", EntryPoint = "FwpmFreeMemory0")]
            [ReliabilityContract(Consistency.WillNotCorruptState, Cer.MayFail)]
            internal static extern void FwpmFreeMemory0(
                [In] ref IntPtr p);
        }

        public FwpmMemorySafeHandle()
            : base(true)
        {
        }

        [ReliabilityContract(Consistency.WillNotCorruptState, Cer.Success)]
        [PrePrepareMethod]
        protected override bool ReleaseHandle()
        {
            NativeMethods.FwpmFreeMemory0(ref handle);
            return true;
        }
    }

    public sealed class FwpmFilterSubscriptionSafeHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        [SuppressUnmanagedCodeSecurity]
        private static class NativeMethods
        {
            [DllImport("FWPUClnt.dll", EntryPoint = "FwpmFilterUnsubscribeChanges0")]
            [ReliabilityContract(Consistency.WillNotCorruptState, Cer.MayFail)]
            internal static extern uint FwpmFilterUnsubscribeChanges0(
                [In] FwpmEngineSafeHandle engineHandle,
                [In] IntPtr changeHandle);
        }

        private readonly FwpmEngineSafeHandle _safeEngineHandle;

        public FwpmFilterSubscriptionSafeHandle(IntPtr wrappedHndl, FwpmEngineSafeHandle engineHndl) : base(true)
        {
            bool success = false;
            engineHndl.DangerousAddRef(ref success);
            if (!success)
            {
                _ = NativeMethods.FwpmFilterUnsubscribeChanges0(engineHndl, wrappedHndl);
                throw new Exception("Failed to add reference.");
            }

            _safeEngineHandle = engineHndl;
            SetHandle(wrappedHndl);
        }

        [ReliabilityContract(Consistency.WillNotCorruptState, Cer.MayFail)]
        [PrePrepareMethod]
        protected override bool ReleaseHandle()
        {
            if (0 == NativeMethods.FwpmFilterUnsubscribeChanges0(_safeEngineHandle, handle))
            {
                _safeEngineHandle.DangerousRelease();
                return true;
            }
            return false;
        }
    }

    public sealed class FwpmNetEventSubscriptionSafeHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        [SuppressUnmanagedCodeSecurity]
        private static class NativeMethods
        {
            [DllImport("FWPUClnt.dll", EntryPoint = "FwpmNetEventUnsubscribe0")]
            [ReliabilityContract(Consistency.WillNotCorruptState, Cer.MayFail)]
            internal static extern uint FwpmNetEventUnsubscribe0(
                [In] FwpmEngineSafeHandle engineHandle,
                [In] IntPtr changeHandle);
        }

        private readonly FwpmEngineSafeHandle _safeEngineHandle;

        public FwpmNetEventSubscriptionSafeHandle(IntPtr wrappedHndl, FwpmEngineSafeHandle engineHndl) : base(true)
        {
            bool success = false;
            engineHndl.DangerousAddRef(ref success);
            if (!success)
            {
                _ = NativeMethods.FwpmNetEventUnsubscribe0(engineHndl, wrappedHndl);
                throw new Exception("Failed to add reference.");
            }

            _safeEngineHandle = engineHndl;
            SetHandle(wrappedHndl);
        }

        [ReliabilityContract(Consistency.WillNotCorruptState, Cer.MayFail)]
        [PrePrepareMethod]
        protected override bool ReleaseHandle()
        {
            if (0 == NativeMethods.FwpmNetEventUnsubscribe0(_safeEngineHandle, handle))
            {
                _safeEngineHandle.DangerousRelease();
                return true;
            }
            return false;
        }
    }

    public sealed class FwpmFilterEnumSafeHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        [SuppressUnmanagedCodeSecurity]
        private static class NativeMethods
        {
            [DllImport("FWPUClnt.dll", EntryPoint = "FwpmFilterDestroyEnumHandle0")]
            [ReliabilityContract(Consistency.WillNotCorruptState, Cer.MayFail)]
            internal static extern uint FwpmFilterDestroyEnumHandle0(
                [In] FwpmEngineSafeHandle engineHandle,
                [In] IntPtr enumHandle);
        }

        private readonly FwpmEngineSafeHandle _safeEngineHandle;

        public FwpmFilterEnumSafeHandle(IntPtr wrappedHndl, FwpmEngineSafeHandle engineHndl) : base(true)
        {
            bool success = false;
            engineHndl.DangerousAddRef(ref success);
            if (!success)
            {
                _ = NativeMethods.FwpmFilterDestroyEnumHandle0(engineHndl, wrappedHndl);
                throw new Exception("Failed to add reference.");
            }

            _safeEngineHandle = engineHndl;
            SetHandle(wrappedHndl);
        }

        [ReliabilityContract(Consistency.WillNotCorruptState, Cer.MayFail)]
        [PrePrepareMethod]
        protected override bool ReleaseHandle()
        {
            if (0 == NativeMethods.FwpmFilterDestroyEnumHandle0(_safeEngineHandle, handle))
            {
                _safeEngineHandle.DangerousRelease();
                return true;
            }
            return false;
        }
    }
}

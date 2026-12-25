using System;
using System.Security;
using System.Runtime.InteropServices;

namespace Eclusa.Windows.WFP
{
    /// <summary>The keys of the filters that match a template.</summary>
    public sealed class FilterKeyEnumerator : IDisposable
    {
        [SuppressUnmanagedCodeSecurity]
        private static class NativeMethods
        {
            [DllImport("FWPUClnt.dll", EntryPoint = "FwpmFilterCreateEnumHandle0")]
            public static extern uint FwpmFilterCreateEnumHandle0(
                [In] FwpmEngineSafeHandle engineHandle,
                [In] Interop.FWPM_FILTER_ENUM_TEMPLATE0 enumTemplate,
                out IntPtr enumHandle);

            [DllImport("FWPUClnt.dll", EntryPoint = "FwpmFilterEnum0")]
            public static extern uint FwpmFilterEnum0(
                [In] FwpmEngineSafeHandle engineHandle,
                [In] FwpmFilterEnumSafeHandle enumHandle,
                [In] int numEntriesRequested,
                [Out] out FwpmMemorySafeHandle entries,
                [Out] out int numEntriesReturned);
        }

        private const int NUM_ENTRY_REQUEST_SIZE = 16;
        private readonly Engine _engine;
        private readonly FwpmFilterEnumSafeHandle _enumSafeHandle;
        private readonly SafeHGlobalHandle _providerGuidHandle;

        private FwpmMemorySafeHandle? _entries;
        private IntPtr _entryListItemPtr;
        private int _entriesRemain;

        public FilterKeyEnumerator GetEnumerator() => this;

        public Guid Current { get; private set; }

        public FilterKeyEnumerator(Engine engine, Interop.FWPM_FILTER_ENUM_TEMPLATE0 template, Guid providerKey)
        {
            _engine = engine;

            _providerGuidHandle = SafeHGlobalHandle.FromStruct(providerKey);
            try
            {
                template.providerKey = _providerGuidHandle.DangerousGetHandle();

                var err = NativeMethods.FwpmFilterCreateEnumHandle0(engine.NativePtr, template, out IntPtr outHndl);
                if (0 == err)
                    _enumSafeHandle = new FwpmFilterEnumSafeHandle(outHndl, engine.NativePtr);
                else
                    throw new WfpException(err, "FwpmFilterCreateEnumHandle0");
            }
            catch
            {
                _providerGuidHandle.Dispose();
                throw;
            }
        }

        public bool MoveNext()
        {
            if (0 == _entriesRemain)
            {
                _entries?.Dispose();

                var err = NativeMethods.FwpmFilterEnum0(_engine.NativePtr, _enumSafeHandle, NUM_ENTRY_REQUEST_SIZE, out _entries, out _entriesRemain);
                if (0 != err)
                    throw new WfpException(err, "FwpmFilterEnum0");
                if (0 == _entriesRemain)
                    return false;

                _entryListItemPtr = _entries.DangerousGetHandle();
            }

            PInvokeHelper.AssertUnmanagedType<Interop.FWPM_FILTER0_NoStrings>();
            unsafe
            {
                IntPtr* ptrListPtr = (IntPtr*)_entryListItemPtr;
                Interop.FWPM_FILTER0_NoStrings* filtPtr = (Interop.FWPM_FILTER0_NoStrings*)ptrListPtr->ToPointer();
                Current = filtPtr->filterKey;
                _entryListItemPtr = new IntPtr(++ptrListPtr);
            }

            --_entriesRemain;
            return true;
        }

        public void Dispose()
        {
            _enumSafeHandle.Dispose();
            _entries?.Dispose();
            _providerGuidHandle.Dispose();
        }
    }
}

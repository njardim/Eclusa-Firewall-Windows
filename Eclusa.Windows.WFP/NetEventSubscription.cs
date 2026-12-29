using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security;

namespace Eclusa.Windows.WFP
{
    public struct NetEventData
    {
        public Interop.FWPM_NET_EVENT_TYPE EventType;
        public ulong? filterId;

        public DateTime timeStamp;
        public Interop.NetEventHeaderValidField flags;
        public IpProtocol? ipProtocol;
        public ushort? localPort;
        public ushort? remotePort;
        public string? appId;
        public Interop.FwpmDirection? direction;
        public string? packageId;
        public byte[]? localAddr;
        public byte[]? remoteAddr;

        public NetEventData(Interop.FWPM_NET_EVENT2 nativeEvent) : this()
        {
            this.EventType = nativeEvent.type;
            this.timeStamp = nativeEvent.header.timeStamp.Local;
            this.flags = nativeEvent.header.flags;

            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_APP_ID_SET) != 0)
            {
                appId = nativeEvent.header.appId.MarshalAsNullTerminatedUniString();
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) != 0)
            {
                ipProtocol = (IpProtocol)nativeEvent.header.ipProtocol;
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET) != 0)
            {
                localAddr = nativeEvent.header.localAddr.ToByteArray(nativeEvent.header.ipVersion == Interop.FWP_IP_VERSION.FWP_IP_VERSION_V6);
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET) != 0)
            {
                localPort = nativeEvent.header.localPort;
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) != 0)
            {
                remoteAddr = nativeEvent.header.remoteAddr.ToByteArray(nativeEvent.header.ipVersion == Interop.FWP_IP_VERSION.FWP_IP_VERSION_V6);
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) != 0)
            {
                remotePort = nativeEvent.header.remotePort;
            }
            if ((flags & Interop.NetEventHeaderValidField.FWPM_NET_EVENT_FLAG_PACKAGE_ID_SET) != 0)
            {
                string? sid = PInvokeHelper.ConvertSidToStringSid(nativeEvent.header.packageSid);
                if ((sid != null) && sid.StartsWith("S-1-15-2-"))
                    packageId = sid;
            }

            if (nativeEvent.type == Interop.FWPM_NET_EVENT_TYPE.FWPM_NET_EVENT_TYPE_CLASSIFY_DROP)
            {
                Interop.FWPM_NET_EVENT_CLASSIFY_DROP1 classify = PInvokeHelper.PtrToStructure<Interop.FWPM_NET_EVENT_CLASSIFY_DROP1>(nativeEvent.EventInfo);
                filterId = classify.filterId;
                direction = classify.msFwpDirection;
            }
            if (nativeEvent.type == Interop.FWPM_NET_EVENT_TYPE.FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW)
            {
                Interop.FWPM_NET_EVENT_CLASSIFY_ALLOW0 classify = PInvokeHelper.PtrToStructure<Interop.FWPM_NET_EVENT_CLASSIFY_ALLOW0>(nativeEvent.EventInfo);
                filterId = classify.filterId;
                direction = classify.msFwpDirection;
            }
        }

    }

    public delegate void NetEventCallback(NetEventData data);

    public sealed class NetEventSubscription : IDisposable
    {
        [SuppressUnmanagedCodeSecurity]
        internal static class NativeMethods
        {
            [UnmanagedFunctionPointer(CallingConvention.StdCall)]
            internal delegate void FWPM_NET_EVENT_CALLBACK1(IntPtr context, IntPtr netEvent2);

            [DllImport("FWPUClnt.dll")]
            internal static extern uint FwpmNetEventSubscribe1(
                [In] FwpmEngineSafeHandle engineHandle,
                [In] ref Interop.FWPM_NET_EVENT_SUBSCRIPTION0 subscription,
                [In] FWPM_NET_EVENT_CALLBACK1 callback,
                IntPtr context,
                out IntPtr changeHandle);
        }

        private readonly NetEventCallback _callback;
        private readonly FwpmNetEventSubscriptionSafeHandle _changeHandle;
        private readonly NativeMethods.FWPM_NET_EVENT_CALLBACK1 _nativeCallbackDelegate1;

        internal NetEventSubscription(Engine engine, NetEventCallback callback)
        {
            _callback = callback;
            _nativeCallbackDelegate1 = new NativeMethods.FWPM_NET_EVENT_CALLBACK1(NativeCallbackHandler1);

            var subs0 = new Interop.FWPM_NET_EVENT_SUBSCRIPTION0
            {
                sessionKey = engine.SessionKey,
                enumTemplate = IntPtr.Zero
            };

            var err = NativeMethods.FwpmNetEventSubscribe1(engine.NativePtr, ref subs0, _nativeCallbackDelegate1, IntPtr.Zero, out IntPtr outHndl);
            if (0 == err)
                _changeHandle = new FwpmNetEventSubscriptionSafeHandle(outHndl, engine.NativePtr);
            else
                throw new WfpException(err, "FwpmNetEventSubscribe1");
        }

        private void NativeCallbackHandler1(IntPtr context, IntPtr netEvent1)
        {
            var ev = PInvokeHelper.PtrToStructure<Interop.FWPM_NET_EVENT2>(netEvent1);
            try { _callback(new NetEventData(ev)); }
            catch { Debug.Assert(false); }
        }

        public void Dispose()
        {
            _changeHandle.Dispose();
        }
    }
}

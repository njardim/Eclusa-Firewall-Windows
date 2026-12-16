using System;
using System.ComponentModel;
using System.Security.Permissions;
using System.ServiceProcess;
using System.Runtime.InteropServices;

namespace StrongWall.Windows.Services
{
    public class ServiceControlManager : IDisposable
    {
        private const uint SERVICE_NO_CHANGE = 0xFFFFFFFF;

        private bool disposed;
        private readonly SafeServiceHandle SCManager;

        private SafeServiceHandle OpenService(string serviceName, ServiceAccessRights desiredAccess)
        {
            // Open the service
            var service = NativeMethods.OpenService(
                SCManager,
                serviceName,
                desiredAccess);

            // Verify if the service is opened
            if (service.IsInvalid)
                throw new Win32Exception();

            return service;
        }

        [SecurityPermission(SecurityAction.LinkDemand, UnmanagedCode = true)]
        public ServiceControlManager()
        {
            // Open the service control manager
            SCManager = NativeMethods.OpenSCManager(
                null,
                null,
                ServiceControlAccessRights.SC_MANAGER_CONNECT);

            // Verify if the SC is opened
            if (SCManager.IsInvalid)
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        /// <summary>Number of automatic restarts after consecutive failures before the service is left stopped.</summary>
        public const int RestartAttempts = 8;
        /// <summary>Delay before each automatic restart, in milliseconds.</summary>
        public const uint RestartDelayMs = 15000;
        /// <summary>Failure-free running time after which the failure count starts again from zero, in seconds.</summary>
        public const uint FailureCountResetSeconds = 24 * 60 * 60;

        /// <summary>
        /// Sets the nominated service to restart on failure: <see cref="RestartAttempts"/> restarts, each after
        /// <see cref="RestartDelayMs"/>, then no further action. The service control manager repeats the last action
        /// once the list runs out, so the list ends with an explicit "do nothing"; otherwise a service that keeps
        /// crashing would be restarted forever. Stops that report an error exit code count as failures too.
        /// </summary>
        [SecurityPermission(SecurityAction.LinkDemand, UnmanagedCode = true)]
        public void SetRestartOnFailure(string serviceName, bool restartOnFailure)
        {
            int SC_ACTION_SIZE = Marshal.SizeOf<SC_ACTION>();

            // Open the service. SC_ACTION_RESTART requires SERVICE_START on the handle.
            using var service = OpenService(
                serviceName,
                ServiceAccessRights.SERVICE_CHANGE_CONFIG |
                ServiceAccessRights.SERVICE_START);

            SC_ACTION[] actions = BuildFailureActions(restartOnFailure);
            using var actionPtr = SafeHGlobalHandle.Alloc(SC_ACTION_SIZE * actions.Length);
            for (int i = 0; i < actions.Length; ++i)
                actionPtr.MarshalFromStruct(actions[i], i * SC_ACTION_SIZE);

            // Set up the failure actions
            var failureActions = new SERVICE_FAILURE_ACTIONS
            {
                dwResetPeriod = restartOnFailure ? FailureCountResetSeconds : 0,
                cActions = (uint)actions.Length,
                lpsaActions = actionPtr.DangerousGetHandle(),
                lpRebootMsg = null,
                lpCommand = null
            };
            using var failureActionsPtr = SafeHGlobalHandle.FromManagedStruct(failureActions);

            // Make the change
            if (!NativeMethods.ChangeServiceConfig2(
                service,
                ServiceConfig2InfoLevel.SERVICE_CONFIG_FAILURE_ACTIONS,
                failureActionsPtr.DangerousGetHandle()))
            {
                var err_code = Marshal.GetLastWin32Error();
                throw new Win32Exception(err_code, $"ChangeServiceConfig2 failed with error {err_code}.");
            }

            // Also treat a stop with a non-zero exit code as a failure, not only a crash. Best effort: the actions
            // above are what matters, so a failure here is not reported.
            var flag = new SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures = restartOnFailure ? 1 : 0 };
            using var flagPtr = SafeHGlobalHandle.FromManagedStruct(flag);
            _ = NativeMethods.ChangeServiceConfig2(
                service,
                ServiceConfig2InfoLevel.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
                flagPtr.DangerousGetHandle());
        }

        /// <summary>
        /// The failure-action list written by <see cref="SetRestartOnFailure"/>: on the Nth failure the service control
        /// manager runs element N-1, and the last element for every failure past the end of the list.
        /// </summary>
        public static SC_ACTION[] BuildFailureActions(bool restartOnFailure)
        {
            if (!restartOnFailure)
                return new[] { new SC_ACTION { Type = SC_ACTION_TYPE.SC_ACTION_NONE, Delay = 0 } };

            var actions = new SC_ACTION[RestartAttempts + 1];
            for (int i = 0; i < RestartAttempts; ++i)
                actions[i] = new SC_ACTION { Type = SC_ACTION_TYPE.SC_ACTION_RESTART, Delay = RestartDelayMs };
            actions[RestartAttempts] = new SC_ACTION { Type = SC_ACTION_TYPE.SC_ACTION_NONE, Delay = 0 };
            return actions;
        }

        [SecurityPermission(SecurityAction.LinkDemand, UnmanagedCode = true)]
        public void SetStartupMode(string serviceName, ServiceStartMode mode)
        {
            using var service = OpenService(
                serviceName,
                ServiceAccessRights.SERVICE_CHANGE_CONFIG |
                ServiceAccessRights.SERVICE_QUERY_CONFIG
            );
            var result = NativeMethods.ChangeServiceConfig(
                service,
                SERVICE_NO_CHANGE,
                (uint)mode,
                SERVICE_NO_CHANGE,
                null,
                null,
                IntPtr.Zero,
                null,
                null,
                null,
                null);

            if (result == false)
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        [SecurityPermission(SecurityAction.LinkDemand, UnmanagedCode = true)]
        public void SetLoadOrderGroup(string serviceName, string group)
        {
            using var service = OpenService(
                serviceName,
                ServiceAccessRights.SERVICE_CHANGE_CONFIG |
                ServiceAccessRights.SERVICE_QUERY_CONFIG
            );
            var result = NativeMethods.ChangeServiceConfig(
                service,
                SERVICE_NO_CHANGE,
                SERVICE_NO_CHANGE,
                SERVICE_NO_CHANGE,
                null,
                group,
                IntPtr.Zero,
                null,
                null,
                null,
                null);

            if (result == false)
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        [SecurityPermission(SecurityAction.LinkDemand, UnmanagedCode = true)]
        public uint GetStartupMode(string serviceName)
        {
            using var service = OpenService(serviceName, ServiceAccessRights.SERVICE_QUERY_CONFIG);

            var result = NativeMethods.QueryServiceConfig(service, IntPtr.Zero, 0, out uint structSize);
            using var buff = SafeHGlobalHandle.Alloc(structSize);

            result = NativeMethods.QueryServiceConfig(service, buff.DangerousGetHandle(), structSize, out structSize);
            if (result == false)
                throw new Win32Exception(Marshal.GetLastWin32Error());

            QUERY_SERVICE_CONFIG query_srv_config = Marshal.PtrToStructure<QUERY_SERVICE_CONFIG>(buff.DangerousGetHandle());
            return query_srv_config.dwStartType;
        }

        [SecurityPermission(SecurityAction.LinkDemand, UnmanagedCode = true)]
        public uint? GetServicePid(string serviceName)
        {
            using var service = OpenService(serviceName, ServiceAccessRights.SERVICE_QUERY_STATUS);

            var result = NativeMethods.QueryServiceStatusEx(service, ServiceInfoLevel.SC_STATUS_PROCESS_INFO, IntPtr.Zero, 0, out uint structSize);
            using var buff = SafeHGlobalHandle.Alloc(structSize);

            result = NativeMethods.QueryServiceStatusEx(service, ServiceInfoLevel.SC_STATUS_PROCESS_INFO, buff.DangerousGetHandle(), structSize, out structSize);
            if (result == false)
                throw new Win32Exception(Marshal.GetLastWin32Error());

            SERVICE_STATUS_PROCESS query_srv_status = Marshal.PtrToStructure<SERVICE_STATUS_PROCESS>(buff.DangerousGetHandle());

            return query_srv_status.dwCurrentState switch
            {
                ServiceState.Running or
                ServiceState.PausePending or
                ServiceState.Paused or
                ServiceState.ContinuePending => query_srv_status.dwProcessId,
                _ => null,
            };
        }

        protected virtual void Dispose(bool disposing)
        {
            if (disposed)
                return;

            if (disposing)
            {
                // Release managed resources

                SCManager.Dispose();
            }

            // Release unmanaged resources.
            // Set large fields to null.
            // Call Dispose on your base class.

            disposed = true;
        }

        public void Dispose()
        {
            // Do not change this code. Put cleanup code in 'Dispose(bool disposing)' method
            Dispose(disposing: true);
            GC.SuppressFinalize(this);
        }
    }
}

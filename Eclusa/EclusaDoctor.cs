using System;
using System.Collections.Generic;
using System.Configuration.Install;
using System.Diagnostics;
using System.Linq;
using System.ServiceProcess;
using System.Xml;
using System.Xml.Linq;
using TaskScheduler;
using Eclusa.Windows;
using Eclusa.Windows.Services;
using Eclusa.Windows.WFP;
using Eclusa.Windows.WFP.Interop;
using System.IO;

namespace Eclusa
{
    internal static class EclusaDoctor
    {
        private static readonly string CONTROLLER_START_TASKSCH_NAME = "Eclusa Firewall Controller";

        internal static bool IsServiceRunning(string logContext, bool installing)
        {
#if !DEBUG
            try
            {
                using var sc = new ServiceController(EclusaService.SERVICE_NAME);
                return (sc.Status == ServiceControllerStatus.Running) || (sc.Status == ServiceControllerStatus.StartPending);
            }
            catch(Exception e)
            {
                if (!installing) Utils.LogException(e, logContext);
                return false;
            }
#else
            return true;
#endif
        }

        internal static bool IsServiceStopped()
        {
#if !DEBUG
            try
            {
                using var sc = new ServiceController(EclusaService.SERVICE_NAME);
                return (sc.Status == ServiceControllerStatus.Stopped);
            }
            catch
            {
                return false;
            }
#else
            return true;
#endif
        }

        internal static bool EnsureServiceInstalledAndRunning(string logContext, bool installing)
        {
            if (EclusaDoctor.IsServiceRunning(logContext, installing))
                return true;

            if (Utils.RunningAsAdmin())
            {
                // Run installers
                try
                {
                    ManagedInstallerClass.InstallHelper(new string[] { "/i", AppPaths.ExecutablePath });
                }
                catch
                {
                    // One common cause why service installation fails is the service already being present
                    // (for reasons such as manual deletion or crappy 3rd party uninstallers).
                    // As a workaround we try uninstalling and reinstalling the service once.

                    try { ManagedInstallerClass.InstallHelper(new string[] { "/u", AppPaths.ExecutablePath }); }
                    catch { }   // errors ignored on purpose

                    try { ManagedInstallerClass.InstallHelper(new string[] { "/i", AppPaths.ExecutablePath }); }
                    catch (Exception e) { Utils.LogException(e, logContext); }
                }

                // Ensure dependencies
                EclusaDoctor.EnsureHealth(logContext);

                // Start service
                try
                {
                    using var sc = new ServiceController(EclusaService.SERVICE_NAME);
                    if (sc.Status == ServiceControllerStatus.Stopped)
                    {
                        sc.Start();
                        sc.WaitForStatus(ServiceControllerStatus.Running, System.TimeSpan.FromSeconds(15));
                    }
                }
                catch (Exception e)
                {
                    Utils.LogException(e, logContext);
                    return false;
                }
            }
            else
            {
                // We are not running as admin.
                try
                {
                    using Process p = Utils.StartProcess(AppPaths.ExecutablePath, "/install", true);
                    p.WaitForExit();
                    return (p.ExitCode == 0);
                }
                catch (Exception e)
                {
                    Utils.LogException(e, logContext);
                    return false;
                }
            }

            return true;
        }

        /// <summary>
        /// Removes Eclusa. With <paramref name="forUpgrade"/> (the installer removing the old version while a new one is
        /// installed), only the service and its processes stop and the service is unregistered: the persistent WFP filters
        /// stay, so the computer stays filtered by the last configuration until the new version's service replaces them in
        /// one transaction, and so do the hosts file, the controller's logon task and the Hyper-V firewall defaults, which
        /// the new version keeps. A real removal also takes those away.
        /// </summary>
        internal static bool Uninstall(bool forUpgrade)
        {
            if (!forUpgrade && !ConfirmUninstall())
                return false;

            if (forUpgrade)
                Utils.Log("Removing the previous version for an upgrade; the firewall filters stay in force.", Utils.LOG_ID_INSTALLER);

            return UninstallCore(forUpgrade);
        }

        private static bool ConfirmUninstall()
        {
            using (var frm = new System.Windows.Forms.Form())
            {
                // See http://www.codeproject.com/Articles/18612/TopMost-MessageBox
                // for an explanation as for why this is needed.
                frm.Size = new System.Drawing.Size(1, 1);
                frm.ShowInTaskbar = false;
                frm.StartPosition = System.Windows.Forms.FormStartPosition.Manual;
                System.Drawing.Rectangle rect = System.Windows.Forms.SystemInformation.VirtualScreen;
                frm.Location = new System.Drawing.Point(rect.Right + 10, rect.Bottom + 10);
                frm.Show();
                frm.Focus();
                frm.BringToFront();
                frm.TopMost = true;

                if (System.Windows.Forms.MessageBox.Show(frm,
                    Resources.Messages.DidYouInitiateTheUninstall,
                    Resources.Messages.Eclusa,
                    System.Windows.Forms.MessageBoxButtons.YesNo,
                    System.Windows.Forms.MessageBoxIcon.Exclamation) != System.Windows.Forms.DialogResult.Yes)
                {
                    return false;
                }
            }
            return true;
        }

        private static bool UninstallCore(bool forUpgrade)
        {
            // Stop service
            try
            {
                if (EclusaDoctor.IsServiceRunning(Utils.LOG_ID_INSTALLER, false))
                {
                    var twController = new Controller("EclusaController");

                    // Stop server. No password is asked: uninstalling needs an administrator, and the service accepts
                    // a stop from an administrator even while locked, so that a forgotten password is recovered by
                    // uninstalling and installing again (a fresh install wipes the old configuration and password).
                    twController.RequestServerStop();
                    DateTime startTs = DateTime.Now;
                    while (!IsServiceStopped() && ((DateTime.Now - startTs) < TimeSpan.FromSeconds(15)))
                        System.Threading.Thread.Sleep(200);
                    if (!IsServiceStopped())
                    {
                        Utils.Log("Failed to stop service during uninstall.", Utils.LOG_ID_INSTALLER);
                        return false;
                    }
                }
            }
            catch (Exception e)
            {
                Utils.LogException(e, Utils.LOG_ID_INSTALLER);
                return false;
            }

            // Terminate remaining Eclusa processes (e.g. controller)
            {
                using var ownProc = Process.GetCurrentProcess();
                int ownPid = ownProc.Id;
                Process[] procs = Process.GetProcesses();
                try
                {
                    foreach (Process p in procs)
                    {
                        try
                        {
                            if (string.Equals(p.ProcessName, "Eclusa", StringComparison.OrdinalIgnoreCase) && (p.Id != ownPid))
                            {
                                ProcessManager.TerminateProcess(p, 2000);
                            }
                        }
                        catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_INSTALLER); }
                    }
                }
                finally
                {
                    foreach (var p in procs)
                        p.Dispose();
                }
            }

            // The service undoes this when it stops, unless it was not running because it had gone down during AutoLearn.
            FirewallLogWatcher.RestoreAuditPolicyLeftOn(Utils.LOG_ID_INSTALLER);

            if (forUpgrade)
            {
                AppPaths.EmptyFolder(AppPaths.PrivateTemp, true);
                try
                {
                    ManagedInstallerClass.InstallHelper(new string[] { "/u", AppPaths.ExecutablePath });
                }
                catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_INSTALLER); }
                return true;
            }

            try
            {
                // Remove persistent WFP objects
                using var WfpEngine = new Engine("Eclusa Uninstall Session", "", FWPM_SESSION_FLAGS.None, 5000);
                using var trx = WfpEngine.BeginTransaction();
                EclusaServer.DeleteWfpObjects(WfpEngine, true);
                trx.Commit();
            }
            catch (Exception e)
            {
                Utils.LogException(e, Utils.LOG_ID_INSTALLER);
                return false;
            }


            // Remove Eclusa's Windows Firewall rules and put its default actions back, if the service did not.
            try { WindowsFirewall.RemoveAfterUninstall(); }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_INSTALLER); }

            // Put WSL's Hyper-V firewall defaults back if Eclusa set them to Block.
            HyperVFirewall.RestoreDefaults(Utils.LOG_ID_INSTALLER);

            try
            {
                // Disable automatic start of controller
                var taskService = new TaskScheduler.TaskScheduler();
                taskService.Connect();
                taskService.GetFolder(@"\").DeleteTask(CONTROLLER_START_TASKSCH_NAME, 0);
            }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_INSTALLER); }

            try
            {
                // Put back the user's original hosts file
                using HostsFileManager hosts = new();
                hosts.DisableCustomHostsFile();
            }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_INSTALLER); }

            AppPaths.EmptyFolder(AppPaths.PrivateTemp, true);

            try
            {
                ManagedInstallerClass.InstallHelper(new string[] { "/u", AppPaths.ExecutablePath });
            }
            catch (Exception e) { Utils.LogException(e, Utils.LOG_ID_INSTALLER); }

            return true;
        }

        private static string? GetTaskXml(ITaskFolder folder, string name)
        {
            try { return folder.GetTask(name).Definition.XmlText; }
            catch { return null; }      // it does not exist, or cannot be read: it is written again
        }

        /// <summary>
        /// Whether two scheduled tasks start the same thing in the same way. Their registration info does not count:
        /// Windows adds the task's own path to it.
        /// </summary>
        internal static bool IsSameTask(string? registeredXml, string wantedXml)
        {
            if (string.IsNullOrEmpty(registeredXml))
                return false;

            // The order of the settings does not matter, so every value is compared with its place in the document.
            static IEnumerable<string> Values(string xml) => XDocument.Parse(xml).Root.Elements()
                .Where(section => section.Name.LocalName != "RegistrationInfo")
                .SelectMany(section => section.DescendantsAndSelf())
                .Where(element => !element.HasElements)
                .Select(element => string.Join("/", element.AncestorsAndSelf().Select(e => e.Name.LocalName)) + "=" + element.Value.Trim())
                .OrderBy(value => value, StringComparer.Ordinal);

            try { return Values(registeredXml!).SequenceEqual(Values(wantedXml)); }
            catch (XmlException) { return false; }
        }

        internal static void EnsureHealth(string logContext)
        {
            // Ensure that Eclusa's dependencies can be started
            try
            {
                EnsureServiceDependencies();
            }
            catch (InvalidOperationException e)
            {
                if (!Utils.IsSystemShuttingDown())
                    Utils.LogException(e, logContext);
            }
            catch (Exception e)
            {
                Utils.LogException(e, logContext);
            }

            // Ensure that Eclusa itself can be started
            try
            {
                using var scm = new ServiceControlManager();
                scm.SetStartupMode(EclusaService.SERVICE_NAME, ServiceStartMode.Automatic);
                scm.SetRestartOnFailure(EclusaService.SERVICE_NAME, true);
            }
            catch (System.ComponentModel.Win32Exception e)
            {
                const int E_FAIL = -2147467259;
                if (!(Utils.IsSystemShuttingDown() && (e.ErrorCode == E_FAIL)))
                    Utils.LogException(e, logContext);
            }
            catch (Exception e)
            {
                Utils.LogException(e, logContext);
            }

            // Ensure that controller will be started for users
            try
            {
                const string INTERACTIVE_GROUP_SID = "S-1-5-4";
                const int TASK_CREATE_OR_UPDATE = 6;
                var taskService = new TaskScheduler.TaskScheduler();
                taskService.Connect();
                var td = taskService.NewTask(0);
                td.RegistrationInfo.Author = "Eclusa Firewall";
                td.RegistrationInfo.Description = "This task starts the Eclusa tray icon when a user is logged in.";
                td.Settings.Enabled = true;
                td.Principal.GroupId = INTERACTIVE_GROUP_SID;
                td.Principal.LogonType = _TASK_LOGON_TYPE.TASK_LOGON_INTERACTIVE_TOKEN;
                td.Principal.RunLevel = _TASK_RUNLEVEL.TASK_RUNLEVEL_HIGHEST;
                td.Settings.Compatibility = _TASK_COMPATIBILITY.TASK_COMPATIBILITY_V2;
                td.Settings.Enabled = true;
                td.Settings.StopIfGoingOnBatteries = false;
                td.Settings.Hidden = false;
                td.Settings.DisallowStartIfOnBatteries = false;
                td.Settings.ExecutionTimeLimit = "PT0S";
                td.Settings.MultipleInstances = _TASK_INSTANCES_POLICY.TASK_INSTANCES_PARALLEL;
                td.Triggers.Create(_TASK_TRIGGER_TYPE2.TASK_TRIGGER_LOGON);
                var act = (IExecAction)td.Actions.Create(_TASK_ACTION_TYPE.TASK_ACTION_EXEC);
                act.Path = AppPaths.ExecutablePath;

                // Only if it is missing or was changed. The service gets here at every start of Windows, while the user logs
                // on and this task starts the tray: there is no reason to write it again then.
                ITaskFolder rootFolder = taskService.GetFolder(@"\");
                if (!IsSameTask(GetTaskXml(rootFolder, CONTROLLER_START_TASKSCH_NAME), td.XmlText))
                    rootFolder.RegisterTaskDefinition(CONTROLLER_START_TASKSCH_NAME, td, TASK_CREATE_OR_UPDATE, null, null, _TASK_LOGON_TYPE.TASK_LOGON_INTERACTIVE_TOKEN);
            }
            catch (System.Runtime.InteropServices.COMException e)
            {
                if (!Utils.IsSystemShuttingDown())
                    Utils.LogException(e, logContext);
            }
            catch (Exception e)
            {
                Utils.LogException(e, logContext);
            }
        }

        // Windows starts the tray within a second of the logon.
        private static readonly TimeSpan ControllerStartAllowance = TimeSpan.FromMinutes(1);

        /// <summary>
        /// Checks, a minute after a logon, that the tray runs. Once in several hundred restarts of the tests it did not, and
        /// nothing showed why. Without the tray the user has no menu and gets no notices. Only once per logon: a user who
        /// closes the tray later on wants it closed.
        /// </summary>
        internal static void CheckControllerAfterLogon(uint sessionId, string logContext)
        {
            System.Threading.Tasks.Task.Delay(ControllerStartAllowance).ContinueWith(_ => EnsureControllerRunning(sessionId, logContext));
        }

        /// <summary>The same for a user who logged on while Windows started, before the service was there to be told.</summary>
        internal static void CheckControllerAfterBoot(string logContext)
        {
            if (Utils.SafeNativeMethods.GetTickCount64() > TimeSpan.FromMinutes(5).TotalMilliseconds)
                return;

            uint sessionId = Utils.SafeNativeMethods.WTSGetActiveConsoleSessionId();
            if ((sessionId != uint.MaxValue) && Utils.IsUserLoggedOn(sessionId))
                CheckControllerAfterLogon(sessionId, logContext);
        }

        private static void EnsureControllerRunning(uint sessionId, string logContext)
        {
            try
            {
                if (IsControllerRunning(sessionId) || !Utils.IsUserLoggedOn(sessionId))
                    return;

                const int TASK_RUN_USE_SESSION_ID = 4;
                var taskService = new TaskScheduler.TaskScheduler();
                taskService.Connect();
                IRegisteredTask task = taskService.GetFolder(@"\").GetTask(CONTROLLER_START_TASKSCH_NAME);
                Utils.Log($"The tray was not running {ControllerStartAllowance.TotalSeconds} seconds after a user logged on to session {sessionId}; starting it. "
                    + $"Its task last ran at {task.LastRunTime:yyyy-MM-dd HH:mm:ss}, with the result 0x{task.LastTaskResult:X8}.", logContext);
                task.RunEx(null, TASK_RUN_USE_SESSION_ID, (int)sessionId, null);
            }
            catch (Exception e)
            {
                Utils.LogException(e, logContext);
            }
        }

        private static bool IsControllerRunning(uint sessionId)
        {
            Process[] processes = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(AppPaths.ExecutablePath));
            try { return processes.Any(p => p.SessionId == sessionId); }
            finally
            {
                foreach (Process p in processes)
                    p.Dispose();
            }
        }

        private static void EnsureServiceDependencies()
        {
            // First, do a recursive scan of all service dependencies
            var deps = new HashSet<string>();
            foreach (var srv in EclusaService.ServiceDependencies)
            {
                using var sc = new ServiceController(srv);
                ScanServiceDependencies(sc, deps);
            }

            // Enable services we need
            using var scm = new ServiceControlManager();
            foreach (string srv in deps)
            {
                if (scm.GetStartupMode(srv) == (uint)ServiceStartMode.Disabled)
                    scm.SetStartupMode(srv, ServiceStartMode.Manual);
            }
        }

        private static void ScanServiceDependencies(ServiceController srv, HashSet<string> allDeps)
        {
            if (allDeps.Contains(srv.ServiceName))
                return;

            allDeps.Add(srv.ServiceName);

            ServiceController[] servicesDependedOn = srv.ServicesDependedOn;
            try
            {
                foreach (ServiceController depOn in servicesDependedOn)
                {
                    ScanServiceDependencies(depOn, allDeps);
                }
            }
            finally
            {
                foreach (ServiceController depOn in servicesDependedOn)
                {
                    depOn.Dispose();
                }
            }
        }
    }
}

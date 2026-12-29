using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Configuration.Install;
using System.Diagnostics;
using System.Linq;
using System.ServiceProcess;
using System.Threading.Tasks;
using Eclusa.Windows;
using Eclusa.Windows.Services;
using Eclusa.Windows.WFP;
using Eclusa.Windows.WFP.Interop;
using System.IO;

namespace Eclusa
{
    internal static class EclusaDoctor
    {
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
                // Windows runs the service as LocalSystem from where this program is. Elsewhere, by default, every user can
                // put another program or a DLL there: a folder created in C:\ lets them, for example.
                if (!WildcardPathMatcher.IsInProgramOrWindowsFolder(AppPaths.ExecutablePath))
                {
                    Utils.Log($"The service was not installed: {AppPaths.ExecutablePath} is outside Program Files, where only administrators can write.", logContext);
                    return false;
                }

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
        /// one transaction, and so do the hosts file and the Hyper-V firewall defaults, which the new version keeps. A real
        /// removal also takes those away.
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
                    var controller = new Controller();

                    // Stop server. No password is asked: uninstalling needs an administrator, and the service accepts
                    // a stop from an administrator even while locked, so that a forgotten password is recovered by
                    // uninstalling and installing again (a fresh install wipes the old configuration and password).
                    controller.RequestServerStop();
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

            RemoveFormerControllerTask(logContext);
        }

        /// <summary>
        /// Earlier versions started the tray with a scheduled task with the highest run level. Any program in the session could
        /// run it, with environment variables of its choice, and so get code into an elevated process. The service now starts
        /// the tray without elevation: see <see cref="SessionProcess"/>.
        /// </summary>
        private static void RemoveFormerControllerTask(string logContext)
        {
            try
            {
                var taskService = new TaskScheduler.TaskScheduler();
                taskService.Connect();
                taskService.GetFolder(@"\").DeleteTask("Eclusa Firewall Controller", 0);
            }
            catch (FileNotFoundException) { }       // no earlier version was installed, or it is gone already
            catch (Exception e)
            {
                if (!Utils.IsSystemShuttingDown())
                    Utils.LogException(e, logContext);
            }
        }

        /// <summary>
        /// Starts the tray of a user who logged on, and checks a minute later that it runs: the first try may come before
        /// Windows is ready for it. Without the tray the user has no menu and gets no notices. Only once per logon: a user
        /// who closes the tray later on wants it closed.
        /// </summary>
        internal static void StartControllerAfterLogon(uint sessionId, string logContext)
        {
            Task.Run(async () =>
            {
                EnsureControllerRunning(sessionId, null, logContext);
                await Task.Delay(ControllerStartAllowance).ConfigureAwait(false);
                EnsureControllerRunning(sessionId, $"The tray was not running {ControllerStartAllowance.TotalSeconds} seconds after a user logged on to session {sessionId}; starting it.", logContext);
            });
        }

        private static readonly TimeSpan ControllerStartAllowance = TimeSpan.FromMinutes(1);

        /// <summary>
        /// An elevated tray that has nothing left to do gives way to one without elevation (see
        /// EclusaController.HandBackIfIdle): once process <paramref name="processId"/> has exited, starts the tray of session
        /// <paramref name="sessionId"/> as its user, and checks a minute later that it runs. Waiting for the exit keeps two
        /// trays from running at once, which would fight over the hotkeys.
        /// </summary>
        internal static void StartControllerAfterExit(uint processId, uint sessionId, Guid told, string logContext)
        {
            // Opened now, while the caller still waits for the answer: its id cannot have gone to another process yet.
            System.Threading.WaitHandle? exited = ProcessManager.OpenExitHandle(processId);
            Task.Run(async () =>
            {
                using (exited)
                {
                    if ((exited is not null) && !exited.WaitOne(ControllerExitAllowance))
                    {
                        Utils.Log($"The elevated tray in session {sessionId} did not exit within {ControllerExitAllowance.TotalSeconds} seconds of handing over; no tray was started for it.", logContext);
                        return;
                    }
                }
                string arguments = HandBackArguments(told);
                EnsureControllerRunning(sessionId, null, logContext, arguments);
                // A tray started from the Start menu just before the hand-over counts as the session's tray here, and then
                // closes, because the elevated one still held the session: looked at again once such a tray has gone.
                await Task.Delay(TrayInstance.StartWait + TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                EnsureControllerRunning(sessionId, $"The tray was not running {(TrayInstance.StartWait + TimeSpan.FromSeconds(2)).TotalSeconds} seconds after an elevated tray in session {sessionId} handed over; starting it.", logContext, arguments);
                await Task.Delay(ControllerStartAllowance).ConfigureAwait(false);
                EnsureControllerRunning(sessionId, $"The tray was not running {ControllerStartAllowance.TotalSeconds} seconds after an elevated tray in session {sessionId} handed over; starting it.", logContext, arguments);
            });
        }

        // The changeset goes onto the command line as the service writes a Guid, whatever the tray sent.
        internal static string HandBackArguments(Guid told) => "controller " + ControllerCliArgs.HandBackOption + ControllerCliArgs.ToldArguments(told);

        /// <summary>
        /// Whether an elevated tray in a session has a tray without elevation to give way to: unless the session's own user
        /// runs every program as an elevated administrator (UAC off, or the built-in Administrator without Admin Approval
        /// Mode) and the elevated tray is theirs. A tray elevated with another account's credentials always gives way.
        /// </summary>
        internal static bool HasTrayToGiveWayTo(bool sessionUserElevated, string? sessionUserSid, string? elevatedTraySid)
        {
            bool sameUser = (sessionUserSid is not null) && string.Equals(sessionUserSid, elevatedTraySid, StringComparison.OrdinalIgnoreCase);
            return !sessionUserElevated || !sameUser;
        }

        private static readonly TimeSpan ControllerExitAllowance = TimeSpan.FromSeconds(30);

        /// <summary>The same for users who logged on while Windows started, before the service was there to be told.</summary>
        internal static void StartControllersAfterBoot(string logContext)
        {
            if (Utils.SafeNativeMethods.GetTickCount64() > TimeSpan.FromMinutes(5).TotalMilliseconds)
                return;

            try
            {
                foreach (uint sessionId in SessionProcess.GetSessionIds())
                {
                    if (Utils.IsUserLoggedOn(sessionId))
                        StartControllerAfterLogon(sessionId, logContext);
                }
            }
            catch (Exception e)
            {
                Utils.LogException(e, logContext);
            }
        }

        private static readonly object ControllerStartLock = new();

        private static void EnsureControllerRunning(uint sessionId, string? note, string logContext, string? arguments = null)
        {
            try
            {
                // A logon while the service starts gets here twice.
                lock (ControllerStartLock)
                {
                    if (IsControllerRunning(sessionId) || !Utils.IsUserLoggedOn(sessionId))
                        return;
                    if (note is not null)
                        Utils.Log(note, logContext);
                    SessionProcess.Start(sessionId, AppPaths.ExecutablePath, arguments);
                }
            }
            catch (Exception e)
            {
                Utils.LogException(e, logContext);
            }
        }

        // Only a tray counts: an update, a password reset or a web page opened for an elevated tray is an Eclusa.exe too, and
        // the session would be left without a tray once it ends.
        private static bool IsControllerRunning(uint sessionId)
        {
            Process[] processes = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(AppPaths.ExecutablePath));
            try { return processes.Any(p => (p.SessionId == sessionId) && IsTray((uint)p.Id)); }
            finally
            {
                foreach (Process p in processes)
                    p.Dispose();
            }
        }

        /// <summary>
        /// When the oldest tray in session <paramref name="sessionId"/> other than this process started (UTC); null when none
        /// runs. <see cref="DateTime.MinValue"/> for a tray whose start cannot be read (another account's).
        /// </summary>
        internal static DateTime? OtherTrayStarted(uint sessionId)
        {
            int self;
            using (Process me = Process.GetCurrentProcess())
                self = me.Id;
            Process[] processes = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(AppPaths.ExecutablePath));
            try
            {
                DateTime? oldest = null;
                foreach (Process p in processes)
                {
                    try
                    {
                        if ((p.Id == self) || (p.SessionId != sessionId) || !IsTray((uint)p.Id))
                            continue;
                        DateTime started;
                        try { started = p.StartTime.ToUniversalTime(); }
                        catch (Exception e) when (e is Win32Exception or NotSupportedException) { started = DateTime.MinValue; }
                        if ((oldest is null) || (started < oldest.Value))
                            oldest = started;
                    }
                    catch (InvalidOperationException) { }   // it has exited
                }
                return oldest;
            }
            finally
            {
                foreach (Process p in processes)
                    p.Dispose();
            }
        }

        /// <summary>
        /// Whether a tray that takes over from another (<see cref="ControllerCliArgs.TakesOver"/>: an elevated one started for
        /// a change, which may not hold the tray's name yet) runs in session <paramref name="sessionId"/>, other than this
        /// process. One whose command line cannot be read counts, unless it has exited.
        /// </summary>
        internal static bool TrayTakingOverRuns(uint sessionId)
        {
            int self;
            using (Process me = Process.GetCurrentProcess())
                self = me.Id;
            Process[] processes = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(AppPaths.ExecutablePath));
            try
            {
                return processes.Any(p =>
                {
                    try
                    {
                        return (p.Id != self) && (p.SessionId == sessionId)
                            && (MatchesArguments((uint)p.Id, CmdLineArgs.TakesOverTray) ?? StillRuns(p.Id));
                    }
                    catch (InvalidOperationException) { return false; }     // it has exited
                });
            }
            finally
            {
                foreach (Process p in processes)
                    p.Dispose();
            }
        }

        // A process whose command line cannot be read counts, as every Eclusa process used to: two trays are the smaller harm.
        private static bool IsTray(uint processId) => MatchesArguments(processId, CmdLineArgs.StartsTray) ?? true;

        /// <summary>Whether the arguments a process was started with (the program left out) match; null when they cannot be read.</summary>
        private static bool? MatchesArguments(uint processId, Func<string[], bool> match)
        {
            try
            {
                string? commandLine = ProcessManager.GetCommandLine(processId);
                if (commandLine is null)
                    return null;
                return match(ProcessManager.SplitCommandLine(commandLine).Skip(1).ToArray());
            }
            catch (Exception)
            {
                return null;
            }
        }

        // An exited process's command line cannot be read either. One that cannot be looked at (another account's) still runs.
        private static bool StillRuns(int processId)
        {
            try
            {
                using Process p = Process.GetProcessById(processId);
                return !p.HasExited;
            }
            catch (ArgumentException)
            {
                return false;
            }
            catch (Exception)
            {
                return true;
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

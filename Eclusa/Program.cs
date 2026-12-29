using Eclusa.Utilities;
using Eclusa.Windows;
using Microsoft.Samples.TaskDialog;
using System;
using System.IO;
using System.Net;
using System.Threading;

namespace Eclusa
{
    static class Program
    {
        public enum ExitCode
        {
            Success = 0,
            GenericError,
            AlreadyRunning,
            BadArgs,
            ResxDiffers,
            InsufficientPrivileges
        }

        internal static bool RestartOnQuit { get; set; }
        internal static System.Globalization.CultureInfo? DefaultOsCulture { get; set; }

        private static ExitCode RunStartupCommand(CmdLineArgs cliArgs)
        {
            switch (cliArgs.Command)
            {
                case StartupCommand.Update:
                    try
                    {
                        Updater.StartUpdate();
                        return ExitCode.Success;
                    }
                    catch (InsufficientPrivilegesException e)
                    {
                        Console.Error.WriteLine($"Error: {e.Message}");
                        return ExitCode.InsufficientPrivileges;
                    }
                case StartupCommand.Install:
                    return EclusaDoctor.EnsureServiceInstalledAndRunning(Utils.LOG_ID_INSTALLER, true) ? ExitCode.Success : ExitCode.GenericError;
                case StartupCommand.Uninstall:
                    return EclusaDoctor.Uninstall(forUpgrade: false) ? ExitCode.Success : ExitCode.GenericError;
                case StartupCommand.UninstallForUpgrade:
                    return EclusaDoctor.Uninstall(forUpgrade: true) ? ExitCode.Success : ExitCode.GenericError;
                case StartupCommand.Controller:
                    return StartController(cliArgs);
                case StartupCommand.SetPassword:
                    return PasswordSetup.RunCommand(cliArgs.SetPassword.Language.Value);
                case StartupCommand.ResetPassword:
                    return PasswordSetup.RunResetCommand(cliArgs.SetPassword.Language.Value);
                case StartupCommand.OpenWebPage:
                    return OpenWebPage(cliArgs.OpenWebPage.Url.Value);
                case StartupCommand.SelfHosted:
                    using (var srv = new EclusaService())
                    {
                        StartService(srv);
                        var ret = StartController(cliArgs);
                        srv.Stop();
                        srv.StoppedEvent.WaitOne();
                        return ret;
                    }
                case StartupCommand.Service:
                    using (var srv = new EclusaService())
                    {
#if !DEBUG
                        Eclusa.Windows.PathMapper.Instance.AutoUpdate = false;
#endif
                        var exitCode = StartService(srv);

#if DEBUG
                        Console.WriteLine("Kill process to terminate...");
                        srv.StoppedEvent.WaitOne();
#endif
                        return exitCode;
                    }
                case StartupCommand.ProfileCreator:
                    {
                        var cmdArgs = cliArgs.ProfileCreator;
                        File.WriteAllText(cmdArgs.OutputFile.Value, DevelToolCli.CreateProfile(cmdArgs.ExecutablePath.Value!));
                        return ExitCode.Success;
                    }
                case StartupCommand.DatabaseCreator:
                    {
                        var cmdArgs = cliArgs.DatabaseCreator;
                        DevelToolCli.CreateDatabase(cmdArgs.SourceFolder.Value!, cmdArgs.OutputFolder.Value!);
                        return ExitCode.Success;
                    }
                case StartupCommand.UpdateCreator:
                    {
                        var cmdArgs = cliArgs.UpdateCreator;
                        DevelToolCli.CreateUpdate(cmdArgs.BaseUrl.Value!, cmdArgs.ProjectDir.Value!, cmdArgs.OutputFolder.Value!, cmdArgs.SignKeyFile.Value);
                        return ExitCode.Success;
                    }
                case StartupCommand.UpdateKeyGen:
                    {
                        var cmdArgs = cliArgs.UpdateKeyGen;
                        DevelToolCli.GenerateUpdateKeyPair(cmdArgs.OutputPublicFile.Value, cmdArgs.OutputPrivateFile.Value);
                        return ExitCode.Success;
                    }
                case StartupCommand.ResXOptimizer:
                    {
                        var cmdArgs = cliArgs.ResXOptimizer;
                        return DevelToolCli.OptimizeResX(DevelToolCli.CollectResxLocalizations(cmdArgs.ResourceDir.Value!), cmdArgs.OutputFolder.Value!, cmdArgs.Compare.Value)
                            ? ExitCode.Success
                            : ExitCode.ResxDiffers;
                    }
                case StartupCommand.BatchSigner:
                    {
                        var cmdArgs = cliArgs.BatchSigner;
                        bool signSuccess = DevelToolCli.BatchSign(
                            cmdArgs.CertificateName.Value ?? string.Empty,
                            cmdArgs.SignDir.Value!,
                            cmdArgs.SigntoolPath.Value!,
                            cmdArgs.TimestampUrl.Value!);
                        if (!signSuccess)
                        {
                            Console.Error.WriteLine("Some files couldn't be signed.");
                            return ExitCode.GenericError;
                        }
                        return ExitCode.Success;
                    }
                default:
                    throw new InvalidOperationException();
            }

            throw new InvalidOperationException();
        }

        private static ExitCode StartService(EclusaService tw)
        {
#if DEBUG
            // A Debug build runs the service as an ordinary process. A Release build runs it only under the service control
            // manager, which starts it once; a mutex, which any program can create first, would only let others stop it.
            using var SingleInstanceMutex = new Mutex(true, @"Global\EclusaService", out bool mutexok);
            if (!mutexok)
            {
                return ExitCode.AlreadyRunning;
            }

            if (!Utils.RunningAsAdmin())
            {
                Console.Error.WriteLine($"Error: {new InsufficientPrivilegesException().Message}");
                return ExitCode.InsufficientPrivileges;
            }

            tw.Start(Array.Empty<string>());
            tw.StartedEvent.WaitOne();
#else
            Eclusa.Windows.Services.ServiceBase.Run(tw);
#endif
            return ExitCode.Success;
        }

        // A web page, opened as a double click on a link would: started by the service as the user, without elevation, for an
        // elevated tray (OpenForUserTarget). Only https, as the service checked already.
        private static ExitCode OpenWebPage(string? url)
        {
            string? page = OpenForUserTarget.WebPage(url);
            if (page is null)
                return ExitCode.BadArgs;
            try
            {
                using System.Diagnostics.Process? _ = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(page) { UseShellExecute = true });
                return ExitCode.Success;
            }
            catch (Exception e)
            {
                Utils.LogException(e, Utils.LOG_ID_GUI);
                return ExitCode.GenericError;
            }
        }

        private static ExitCode StartController(CmdLineArgs opts)
        {
            bool takingOver = opts.Controller.TakesOver;
            uint session = CurrentSession();
            TrayInstance.Outcome claimed = TrayInstance.Claim(TrayInstance.SessionName, takingOver,
                takingOver ? TrayInstance.TakeOverWait : TrayInstance.StartWait,
                () => EclusaDoctor.OtherTrayStarted(session) is not null, out IDisposable? claim);
            if (claimed == TrayInstance.Outcome.AnotherTrayRuns)
            {
                if (!TellAlreadyRunning(session, opts))
                {
                    Utils.Log("Another tray runs in this session; this one closes.", Utils.LOG_ID_GUI);
                    return ExitCode.AlreadyRunning;
                }
                // While the message was open, this process counted as the session's tray: if the tray that ran has gone in
                // the meantime (an elevated one that gave way), the service started none, and this one becomes it. The name
                // decides between it and another start that said so too, which counts as a tray as much as this one; not if
                // an elevated tray started for a change runs, which may not have claimed the name yet. Asked again once this
                // one has the name: the tray that held it frees it only after it has started such a tray.
                claimed = EclusaDoctor.TrayTakingOverRuns(session)
                    ? TrayInstance.Outcome.AnotherTrayRuns
                    : TrayInstance.Claim(TrayInstance.SessionName, false, TrayInstance.StartWait, () => EclusaDoctor.OtherTrayStarted(session) is not null, out claim);
                if ((claimed == TrayInstance.Outcome.Claimed) && EclusaDoctor.TrayTakingOverRuns(session))
                {
                    claim?.Dispose();
                    claim = null;
                    claimed = TrayInstance.Outcome.AnotherTrayRuns;
                }
                if (claimed == TrayInstance.Outcome.AnotherTrayRuns)
                {
                    Utils.Log("Another tray runs in this session; this one closes.", Utils.LOG_ID_GUI);
                    return ExitCode.AlreadyRunning;
                }
                Utils.Log("The tray that ran in this session has gone while this one said so; this one runs.", Utils.LOG_ID_GUI);
            }
            using IDisposable? _ = claim;
            if (claimed == TrayInstance.Outcome.Late)
            {
                Utils.Log(takingOver
                    ? "The tray this one takes over from did not close; both run until it does."
                    : "The tray's name in this session is held, but no tray runs; this one runs, and takes the name once it is free.", Utils.LOG_ID_GUI);
            }

            // Start controller application
            System.Windows.Forms.Application.EnableVisualStyles();
            System.Windows.Forms.Application.SetCompatibleTextRenderingDefault(false);
            do
            {
                RestartOnQuit = false;
                System.Windows.Forms.Application.Run(new EclusaController(opts));
            } while (RestartOnQuit);
            return ExitCode.Success;
        }

        private static uint CurrentSession()
        {
            using System.Diagnostics.Process self = System.Diagnostics.Process.GetCurrentProcess();
            return (uint)self.SessionId;
        }

        /// <summary>
        /// A person who starts Eclusa while its tray runs, from the Start menu or "as administrator", is told where it is and
        /// how changes get elevated. Not the installer and the service, which may start a tray a moment after the other: only
        /// when the tray that runs started <see cref="AutomaticStartsApart"/> or more before this one, and never for the tray
        /// the service starts after a hand-back. True when the message was shown, once the person has closed it.
        /// </summary>
        private static bool TellAlreadyRunning(uint session, CmdLineArgs opts)
        {
            try
            {
                if (opts.Controller.HandBack.Value)
                    return false;
                DateTime? other = EclusaDoctor.OtherTrayStarted(session);
                DateTime self;
                using (System.Diagnostics.Process me = System.Diagnostics.Process.GetCurrentProcess())
                    self = me.StartTime.ToUniversalTime();
                // Unknown when another account's tray started (the installer's, run with an administrator's credentials, may be
                // one): said nothing about, rather than a message to a start that may not be a person's.
                if ((other is null) || (other.Value == DateTime.MinValue) || (self - other.Value < AutomaticStartsApart))
                    return false;

                string language = ControllerSettings.Load().Language;
                if (!language.Equals("auto", StringComparison.OrdinalIgnoreCase))
                    Thread.CurrentThread.CurrentUICulture = new System.Globalization.CultureInfo(language);
                System.Windows.Forms.Application.EnableVisualStyles();
                Utils.ShowMessageBox(Resources.Messages.EclusaAlreadyRuns, Resources.Messages.Eclusa, TaskDialogCommonButtons.Ok, TaskDialogIcon.Information);
                return true;
            }
            catch (Exception e)
            {
                Utils.LogException(e, Utils.LOG_ID_GUI);
                return false;
            }
        }

        private static readonly TimeSpan AutomaticStartsApart = TimeSpan.FromSeconds(10);

        /// <summary>
        /// Der Haupteinstiegspunkt für die Anwendung.
        /// </summary>
        [STAThread]
        static int Main(string[] args)
        {
            using var parentConsole = new AttachedParentConsole();

            HierarchicalStopwatch.Enable = File.Exists(Path.Combine(AppPaths.AppDataPath, "enable-timings"));
            HierarchicalStopwatch.LogFileBase = Path.Combine(AppPaths.AppDataPath, @"logs\timings");

            DefaultOsCulture ??= Thread.CurrentThread.CurrentUICulture;

            // WerAddExcludedApplication will fail every time we are not running as admin,
            // so wrap it around a try-catch.
            try
            {
                // Prevent Windows Error Reporting running for us
                Utils.SafeNativeMethods.WerAddExcludedApplication(AppPaths.ExecutablePath, true);
            }
            catch { }

            // Setup TLS 1.2 & 1.3 support, if supported
            if (ServicePointManager.SecurityProtocol != 0)
            {
                try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; } catch { }
                try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls13; } catch { }
            }

            // Parse comman-line options
            var opts = new CmdLineArgs();
            try { opts.ParseArgs(args); }
            catch (Exception e)
            {
                Console.Error.WriteLine(e.Message);
                return (int)ExitCode.BadArgs;
            }

            // After this point the command mode is always valid,
            // guaranteed by the call to ParseArgs() above.
            if (opts.Command == StartupCommand.Invalid)
            {
                // Logic error. We should never get here.
                Console.Error.WriteLine("Unexpected error.");
                return (int)ExitCode.GenericError;
            }

#if !DEBUG
            // Register an unhandled exception handler - lol

            void UnhandledException_Gui(object sender, UnhandledExceptionEventArgs e)
            {
                Utils.LogException((Exception)e.ExceptionObject, Utils.LOG_ID_GUI);
            }
            void UnhandledException_Cli(object sender, UnhandledExceptionEventArgs e)
            {
                Utils.LogException((Exception)e.ExceptionObject, Utils.LOG_ID_CLI);
            }
            void UnhandledException_Service(object sender, UnhandledExceptionEventArgs e)
            {
                Utils.LogException((Exception)e.ExceptionObject, Utils.LOG_ID_SERVICE);
            }
            void UnhandledException_Installer(object sender, UnhandledExceptionEventArgs e)
            {
                Utils.LogException((Exception)e.ExceptionObject, Utils.LOG_ID_INSTALLER);
            }

            switch (opts.Command)
            {
                case StartupCommand.Install:
                case StartupCommand.Uninstall:
                case StartupCommand.UninstallForUpgrade:
                    AppDomain.CurrentDomain.UnhandledException += UnhandledException_Installer;
                    break;
                case StartupCommand.Controller:
                case StartupCommand.Update:
                case StartupCommand.SetPassword:
                case StartupCommand.ResetPassword:
                case StartupCommand.OpenWebPage:
                    AppDomain.CurrentDomain.UnhandledException += UnhandledException_Gui;
                    break;
                case StartupCommand.SelfHosted:
                    AppDomain.CurrentDomain.UnhandledException += UnhandledException_Gui;
                    AppDomain.CurrentDomain.UnhandledException += UnhandledException_Service;
                    break;
                case StartupCommand.Service:
                    AppDomain.CurrentDomain.UnhandledException += UnhandledException_Service;
                    break;
                case StartupCommand.ProfileCreator:
                case StartupCommand.DatabaseCreator:
                case StartupCommand.UpdateCreator:
                case StartupCommand.UpdateKeyGen:
                case StartupCommand.ResXOptimizer:
                case StartupCommand.BatchSigner:
                    AppDomain.CurrentDomain.UnhandledException += UnhandledException_Cli;
                    break;
                default:
                    throw new InvalidOperationException();
            }
#endif

            return (int)RunStartupCommand(opts);
        } // Main

    } // class
} //namespace

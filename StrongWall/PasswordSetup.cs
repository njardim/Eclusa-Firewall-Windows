using System;
using System.Diagnostics;
using System.Globalization;
using System.Threading;
using System.Windows.Forms;

namespace StrongWall
{
    // Setting the first password, and an administrator's reset of a forgotten one. The controller asks for the first
    // password when it starts and none is set. While "Require admin rights for changes" is on (new installations) the
    // controller sets it itself; with the option off the service takes the first password only from an administrator, so
    // a controller that is not elevated starts "StrongWall.exe set-password" with elevation (UAC). A reset always runs
    // in an elevated "StrongWall.exe reset-password". The elevated process shows the password form itself: the password
    // never travels on a command line, where other programs could read it.
    internal static class PasswordSetup
    {
        internal const string CommandName = "set-password";
        internal const string ResetCommandName = "reset-password";

        /// <summary>
        /// Shows the password form and sends the new password. False if the user closed the form; otherwise
        /// <paramref name="resp"/> is the service's answer (SET_PASSPHRASE on success). Must run elevated.
        /// </summary>
        internal static bool ShowAndSend(Controller service, IWin32Window? owner, out MessageType resp)
        {
            resp = MessageType.INVALID_COMMAND;
            using var form = new SetPasswordForm();
            if (form.ShowDialog(owner) != DialogResult.OK)
                return false;

            // No password is set, so the service is not locked and needs no authorization for this change.
            resp = service.SetPassphrase(form.Password);
            return true;
        }

        /// <summary>
        /// The elevated "set-password" command. <paramref name="language"/>: the UI language of the controller that
        /// started it (an elevation with another account's credentials would otherwise use that account's settings).
        /// </summary>
        internal static Program.ExitCode RunCommand(string? language)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            try { ActiveConfig.Controller = ControllerSettings.Load(); }
            catch { ActiveConfig.Controller = new ControllerSettings(); }

            if (!Utils.IsNullOrEmpty(language))
            {
                try
                {
                    var culture = new CultureInfo(language);
                    Thread.CurrentThread.CurrentUICulture = culture;
                    Application.CurrentCulture = culture;
                }
                catch (CultureNotFoundException) { }
            }

            if (!Utils.RunningAsAdmin())
            {
                MessageBox.Show(Resources.Messages.ChangingPasswordRequiresElevation, Resources.Messages.StrongWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                return Program.ExitCode.InsufficientPrivileges;
            }

            var service = new Controller("StrongWallController");
            Guid changeset = Guid.Empty;
            MessageType stateResp = service.GetServerConfig(out _, out ServerState? state, ref changeset);
            if ((stateResp != MessageType.GET_SETTINGS) || (state is null))
            {
                MessageBox.Show(Resources.Messages.TheStrongWallServiceIsUnavailable, Resources.Messages.StrongWall, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return Program.ExitCode.GenericError;
            }

            if (state.HasPassword)
            {
                // Changing an existing password asks for the current one first, which only Manage does.
                MessageBox.Show(Resources.Messages.PasswordAlreadySet, Resources.Messages.StrongWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return Program.ExitCode.Success;
            }

            if (!ShowAndSend(service, null, out MessageType resp))
                return Program.ExitCode.Success;

            if (resp == MessageType.SET_PASSPHRASE)
            {
                MessageBox.Show(Resources.Messages.PasswordHasBeenSet, Resources.Messages.StrongWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return Program.ExitCode.Success;
            }

            MessageBox.Show(Resources.Messages.OperationFailed, Resources.Messages.StrongWall, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return Program.ExitCode.GenericError;
        }

        /// <summary>
        /// The elevated "reset-password" command: an administrator sets a new password without the current one, keeping
        /// the settings (uninstalling deletes them). With no password set, it sets the first one instead.
        /// </summary>
        internal static Program.ExitCode RunResetCommand(string? language)
        {
            Application.EnableVisualStyles();
            ApplyLanguage(language);
            if (!Utils.RunningAsAdmin())
                return Program.ExitCode.InsufficientPrivileges;

            var service = new Controller("StrongWallController");
            Guid changeset = Guid.Empty;
            MessageType stateResp = service.GetServerConfig(out _, out ServerState? state, ref changeset);
            if ((stateResp != MessageType.GET_SETTINGS) || (state is null))
            {
                MessageBox.Show(Resources.Messages.TheStrongWallServiceIsUnavailable, Resources.Messages.StrongWall, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return Program.ExitCode.GenericError;
            }

            using var form = new SetPasswordForm();
            if (form.ShowDialog() != DialogResult.OK)
                return Program.ExitCode.Success;

            MessageType resp = state.HasPassword ? service.ResetPassphrase(form.Password) : service.SetPassphrase(form.Password);
            bool ok = resp == (state.HasPassword ? MessageType.RESET_PASSPHRASE : MessageType.SET_PASSPHRASE);
            MessageBox.Show(ok ? Resources.Messages.PasswordHasBeenSet : Resources.Messages.OperationFailed, Resources.Messages.StrongWall, MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Error);
            return ok ? Program.ExitCode.Success : Program.ExitCode.GenericError;
        }

        // Starts "reset-password" elevated (UAC), in the controller's UI language. False if it could not start (the user
        // declined the elevation prompt).
        internal static bool StartReset()
        {
            try
            {
                string language = Thread.CurrentThread.CurrentUICulture.Name;
                string args = Utils.IsNullOrEmpty(language) ? ResetCommandName : $"{ResetCommandName} /language {language}";
                using Process? proc = Utils.StartProcess(AppPaths.ExecutablePath, args, true);
                return proc is not null;
            }
            catch (System.ComponentModel.Win32Exception)
            {
                return false;
            }
        }

        private static void ApplyLanguage(string? language)
        {
            try { ActiveConfig.Controller = ControllerSettings.Load(); }
            catch { ActiveConfig.Controller = new ControllerSettings(); }
            if (Utils.IsNullOrEmpty(language))
                return;
            try
            {
                var culture = new CultureInfo(language);
                Thread.CurrentThread.CurrentUICulture = culture;
                Application.CurrentCulture = culture;
            }
            catch (CultureNotFoundException) { }
        }
    }
}

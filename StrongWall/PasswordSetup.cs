using System;
using System.Globalization;
using System.Threading;
using System.Windows.Forms;

namespace StrongWall
{
    // Setting the first password. The controller offers it when it starts and none is set ("Set password" / "Not now").
    // The service accepts SET_PASSPHRASE only from an administrator, so a controller that is not elevated starts
    // "StrongWall.exe set-password" with elevation (UAC), and that process shows the password form itself: the password
    // never travels on a command line, where other programs could read it.
    internal static class PasswordSetup
    {
        internal const string CommandName = "set-password";

        /// <summary>
        /// Shows the password form and sends the new password. False if the user chose "Not now"; otherwise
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
    }
}

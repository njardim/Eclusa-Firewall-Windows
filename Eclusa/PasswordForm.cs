using DarkModeForms;
using System;
using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;

namespace Eclusa
{
    internal partial class PasswordForm : Form
    {
        internal string Passphrase { get; private set; } = string.Empty;
        private readonly DarkModeCS? DarkMode;

        /// <summary>
        /// What the next password prompt is for, shown in its title: set by an elevated tray that begins a change it was
        /// started for (EclusaController.TakeElevatedAction), whose only window is this prompt. Any program can start such a
        /// tray behind a genuine Eclusa prompt; the title says which change the password would let through.
        /// </summary>
        internal static string? NextPurpose;

        // Time since the prompt was shown: losing the keyboard in its first seconds is logged, since a password typed
        // meanwhile goes partly elsewhere and is then refused as wrong.
        private readonly Stopwatch SinceShown = new();
        private const int EarlyMilliseconds = 3000;

        internal PasswordForm()
        {
            InitializeComponent();
            WindowPlacement.Remember(this, "PasswordForm");
            Utils.SetRightToLeft(this);
            try
            {
                if (Utils.IsDarkModeActive(ActiveConfig.Controller))
                    this.DarkMode = new(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
            }
            catch {
                // PasswordForm can be shown during uninstall (if Eclusa is locked), and ActiveConfig.Controller will be null
                // and throw a NullReferenceExcpetion. We on purpose suppress all exceptions instead of doing a targeted null-check.
                // Being unable to activate dark mode isn't critical and really no errors that happen here should prevent the
                // form from working due to the possible installer context, so this is more robust.
            }
            this.Icon = Resources.Icons.firewall;
            Utils.SetIcon(btnOK, GlobalInstances.ApplyBtnIcon);
            Utils.SetIcon(btnCancel, GlobalInstances.CancelBtnIcon);
            this.pictureBox1.SizeMode = PictureBoxSizeMode.Zoom;
            this.pictureBox1.Image = Utils.FitIcon(Resources.Icons._lock, 96);
            AddForgotLink();
            Deactivate += PasswordForm_Deactivate;
            if (!Utils.IsNullOrEmpty(NextPurpose))
            {
                Text = $"{Text} \u2013 {NextPurpose!.Replace("&", string.Empty)}";
                NextPurpose = null;
            }
        }

        // Below the buttons: an administrator's reset of a forgotten password, in an elevated process (UAC). The prompt is
        // cancelled, so the action that asked for the password does not go on.
        private void AddForgotLink()
        {
            int gap = Math.Max(4, btnOK.Height / 6);
            int buttonsTop = btnOK.Top;
            var link = new LinkLabel
            {
                Name = "lnkForgot",
                AutoSize = true,
                Text = Resources.Messages.PasswordForgotLink,
                Location = new System.Drawing.Point(txtPassphrase.Left, btnOK.Bottom + gap)
            };
            link.LinkClicked += (_, _) =>
            {
                btnCancel_Click(this, EventArgs.Empty);
                PasswordSetup.StartReset();
            };
            Controls.Add(link);
            ClientSize = new System.Drawing.Size(ClientSize.Width, Math.Max(ClientSize.Height, link.Bottom + gap));
            // The buttons are anchored to the bottom: growing the window moved them down, over the link.
            btnOK.Top = buttonsTop;
            btnCancel.Top = buttonsTop;
        }

        private void btnOK_Click(object sender, EventArgs e)
        {
            Passphrase = txtPassphrase.Text;
            txtPassphrase.Clear();
            this.DialogResult = System.Windows.Forms.DialogResult.OK;
        }

        private void btnCancel_Click(object sender, EventArgs e)
        {
            Passphrase = string.Empty;
            txtPassphrase.Clear();
            this.DialogResult = System.Windows.Forms.DialogResult.Cancel;
        }

        private void PasswordForm_Deactivate(object? sender, EventArgs e)
        {
            if (SinceShown.IsRunning && (SinceShown.ElapsedMilliseconds < EarlyMilliseconds) && (DialogResult == DialogResult.None))
                Utils.Log($"The password prompt lost the keyboard {SinceShown.ElapsedMilliseconds} ms after it opened, to {Utils.DescribeForegroundWindow()}.", Utils.LOG_ID_GUI);
        }

        private void PasswordForm_Shown(object sender, EventArgs e)
        {
            // When the window that led here has just closed, Windows has given the keyboard to whatever was behind it, such
            // as a notification, and the password would be typed there. The user's click was ours, so it can be taken back.
            SinceShown.Start();
            Activate();
            txtPassphrase.Focus();
            if (Utils.ForegroundWindow() != Handle)
                Utils.Log($"The password prompt opened without the keyboard, which is in {Utils.DescribeForegroundWindow()}.", Utils.LOG_ID_GUI);

            // A click on Eclusa's own notification also leads here, and leaves the keyboard with that notification.
            // Windows 11 then refuses it to every other program, whatever it calls; only a click with the mouse moves it.
            // So this makes the click the user would need, on the password box, and puts the cursor back.
            int looks = 20, clicks = 0;
            Point? cursorWas = null;
            Point clickedAt = Point.Empty;
            var timer = new Timer { Interval = 100 };
            FormClosed += (_, _) => timer.Dispose();
            timer.Tick += (_, _) =>
            {
                if (cursorWas is Point back)
                {
                    cursorWas = null;
                    if (Cursor.Position == clickedAt)
                        Cursor.Position = back;
                }
                else if (--looks <= 0)
                {
                    timer.Stop();
                }
                else if ((clicks < 3) && Utils.NotificationHasKeyboard())
                {
                    Point now = Cursor.Position;
                    IntPtr holder = Utils.ForegroundWindow();
                    if (Utils.ClickWithMouse(txtPassphrase))
                    {
                        ++clicks;
                        cursorWas = now;
                        clickedAt = Cursor.Position;
                        Utils.Log($"The password prompt clicked its box {SinceShown.ElapsedMilliseconds} ms after it opened, to take the keyboard back from {Utils.DescribeWindow(holder)}.", Utils.LOG_ID_GUI);
                    }
                }
            };
            timer.Start();
        }
    }
}

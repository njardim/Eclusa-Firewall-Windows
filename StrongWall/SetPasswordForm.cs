using DarkModeForms;
using System;
using System.Drawing;
using System.Windows.Forms;

namespace StrongWall
{
    // Sets the first password (see PasswordSetup). Two fields and two buttons, "Set password" and "Not now"; changing an
    // existing password stays in Manage.
    internal sealed class SetPasswordForm : Form
    {
        internal string Password { get; private set; } = string.Empty;

        private readonly TextBox _txtPassword;
        private readonly TextBox _txtConfirm;
        // Kept so that the theme's handlers live as long as the form.
        private readonly DarkModeCS? _darkMode;

        internal SetPasswordForm()
        {
            float scale = Utils.DpiScalingFactor;
            int S(int px) => (int)Math.Round(px * scale);

            SuspendLayout();

            AutoScaleMode = AutoScaleMode.None;
            Text = Resources.Messages.StrongWall;
            Icon = Resources.Icons.firewall;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = true;
            StartPosition = FormStartPosition.CenterScreen;
            Font = SystemFonts.MessageBoxFont ?? DefaultFont;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(S(12));

            var layout = new TableLayoutPanel
            {
                Name = "layout",
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                ColumnCount = 2,
                RowCount = 4,
                Dock = DockStyle.Fill
            };
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

            var lblInstruction = new Label
            {
                Name = "lblInstruction",
                AutoSize = true,
                MaximumSize = new Size(S(380), 0),
                Font = new Font(Font, FontStyle.Bold),
                Text = Resources.Messages.PasswordSetupInstruction,
                UseMnemonic = false,
                Margin = new Padding(S(3), S(3), S(3), S(12))
            };

            var lblPassword = new Label
            {
                Name = "lblPassword",
                AutoSize = true,
                Anchor = AnchorStyles.Left,
                Text = Resources.Messages.PasswordSetupNewLabel,
                UseMnemonic = false
            };
            _txtPassword = new TextBox
            {
                Name = "txtPassword",
                UseSystemPasswordChar = true,
                Width = S(220),
                Anchor = AnchorStyles.Left | AnchorStyles.Right
            };

            var lblConfirm = new Label
            {
                Name = "lblConfirm",
                AutoSize = true,
                Anchor = AnchorStyles.Left,
                Text = Resources.Messages.PasswordSetupConfirmLabel,
                UseMnemonic = false
            };
            _txtConfirm = new TextBox
            {
                Name = "txtConfirm",
                UseSystemPasswordChar = true,
                Width = S(220),
                Anchor = AnchorStyles.Left | AnchorStyles.Right
            };

            var btnDefine = new Button
            {
                Name = "btnDefine",
                AutoSize = true,
                MinimumSize = new Size(S(104), S(30)),
                Text = Resources.Messages.PasswordSetupDefine,
                Image = GlobalInstances.ApplyBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnDefine.Click += BtnDefine_Click;

            var btnNotNow = new Button
            {
                Name = "btnNotNow",
                AutoSize = true,
                MinimumSize = new Size(S(104), S(30)),
                Text = Resources.Messages.PasswordSetupNotNow,
                Image = GlobalInstances.CancelBtnIcon,
                TextImageRelation = TextImageRelation.ImageBeforeText,
                DialogResult = DialogResult.Cancel
            };

            var buttons = new FlowLayoutPanel
            {
                Name = "buttons",
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                FlowDirection = FlowDirection.RightToLeft,
                WrapContents = false,
                Dock = DockStyle.Fill,
                Margin = new Padding(0, S(12), 0, 0)
            };
            buttons.Controls.Add(btnNotNow);
            buttons.Controls.Add(btnDefine);

            layout.Controls.Add(lblInstruction, 0, 0);
            layout.SetColumnSpan(lblInstruction, 2);
            layout.Controls.Add(lblPassword, 0, 1);
            layout.Controls.Add(_txtPassword, 1, 1);
            layout.Controls.Add(lblConfirm, 0, 2);
            layout.Controls.Add(_txtConfirm, 1, 2);
            layout.Controls.Add(buttons, 0, 3);
            layout.SetColumnSpan(buttons, 2);
            Controls.Add(layout);

            AcceptButton = btnDefine;
            CancelButton = btnNotNow;

            ResumeLayout(true);

            WindowPlacement.Remember(this, "SetPasswordForm");
            Utils.SetRightToLeft(this);
            try
            {
                if (Utils.IsDarkModeActive(ActiveConfig.Controller))
                    _darkMode = new(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
            }
            catch
            {
                // Shown by the elevated "set-password" command too, where the controller settings may be missing. The
                // theme is not worth failing over.
            }

            Shown += (_, _) => _txtPassword.Focus();
            FormClosed += (_, _) =>
            {
                _txtPassword.Clear();
                _txtConfirm.Clear();
            };
        }

        private void BtnDefine_Click(object? sender, EventArgs e)
        {
            if (string.IsNullOrEmpty(_txtPassword.Text))
            {
                MessageBox.Show(this, Resources.Messages.PasswordCannotBeEmpty, Resources.Messages.StrongWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                _txtPassword.Focus();
                return;
            }

            if (!PasswordLock.IsAcceptablePassword(_txtPassword.Text))
            {
                MessageBox.Show(this, string.Format(System.Globalization.CultureInfo.CurrentCulture, Resources.Messages.PasswordTooShort, PasswordLock.MIN_PASSWORD_LENGTH), Resources.Messages.StrongWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                _txtPassword.Focus();
                return;
            }

            if (!string.Equals(_txtPassword.Text, _txtConfirm.Text, StringComparison.Ordinal))
            {
                MessageBox.Show(this, Resources.Messages.PasswordFieldsDoNotMatch, Resources.Messages.StrongWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                _txtConfirm.Clear();
                _txtConfirm.Focus();
                return;
            }

            Password = _txtPassword.Text;
            _txtPassword.Clear();
            _txtConfirm.Clear();
            DialogResult = DialogResult.OK;
        }
    }
}

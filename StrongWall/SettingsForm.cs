using DarkModeForms;
using Microsoft.Samples.TaskDialog;
using StrongWall.Utilities;
using StrongWall.Windows;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Windows.Forms;

namespace StrongWall
{
    internal partial class SettingsForm : Form
    {
        private class IdWithName
        {
            internal string Id;
            internal string Name;

            internal IdWithName(string id, string name)
            {
                Id = id;
                Name = name;
            }

            public override string ToString()
            {
                return Name;
            }
        }

        internal ConfigContainer TmpConfig;

        private readonly AsyncIconScanner IconScanner;
        private readonly List<ListViewItem> ExceptionItems = new();
        private readonly List<ListViewItem> FilteredExceptionItems = new();
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? ListRepaintFilter;
        private bool LoadingSettings;
        private string? m_NewPassword;
        // Service configuration as it was when the form opened, plus what AutoLearn allowed meanwhile (the service already
        // has those), to tell whether OK would send any change to the service.
        private readonly ServerConfiguration m_BaselineService;
        private readonly bool m_OriginalRequireAdminForChanges;
        // The password OK confirmed, for the controller to send the changes with; taken (and forgotten here) once.
        private string? m_ApplyPassword;
        private CheckBox? chkAutoLearnPasswordEveryAllow;
        private ToolTip? AutoLearnPasswordEveryAllowToolTip;
        private Size IconSize = new((int)Math.Round(16 * Utils.DpiScalingFactor), (int)Math.Round(16 * Utils.DpiScalingFactor));
        private UwpPackageList AppPackageList = new();
        private Label? lblSecondBarrier;
        private ToolTip? SecondBarrierToolTip;
        private ToolTip? AutoUpdateCheckToolTip;

        // Windows Firewall problems the service reported when Manage opened (WindowsFirewall.PROBLEM_* codes), for the
        // status line at the bottom of the window. Set before the form is shown.
        internal List<string> WindowsFirewallProblems { get; set; } = new();

        // Asks for the password and has the service check it; null if the user cancels or it is wrong. OK calls it when
        // it would change the service, so that a wrong password keeps the window and its edits. Set before the form is shown.
        internal Func<string?>? AuthorizeApply { get; set; }

        internal string? TakeApplyPassword()
        {
            string? password = m_ApplyPassword;
            m_ApplyPassword = null;
            return password;
        }

        internal SettingsForm(ServerConfiguration service, ControllerSettings controller)
        {
            InitializeComponent();
            Utils.SetRightToLeft(this);
            if (Utils.IsDarkModeActive(controller))
            {
                this.DarkMode = new(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                this.ListRepaintFilter = new WmPaintFilter(listApplications);
            }
            this.IconList.ImageSize = IconSize;
            this.Icon = Resources.Icons.firewall;
            this.btnOK.Image = GlobalInstances.ApplyBtnIcon;
            this.btnCancel.Image = GlobalInstances.CancelBtnIcon;
            this.btnAppAutoDetect.Image = GlobalInstances.UninstallBtnIcon;
            this.btnAppAdd.Image = GlobalInstances.AddBtnIcon;
            this.btnAppModify.Image = GlobalInstances.ModifyBtnIcon;
            this.btnAppRemove.Image = GlobalInstances.RemoveBtnIcon;
            this.btnAppRemoveAll.Image = GlobalInstances.RemoveBtnIcon;
            this.btnImport.Image = GlobalInstances.ImportBtnIcon;
            this.btnExport.Image = GlobalInstances.ExportBtnIcon;
            this.btnUpdate.Image = GlobalInstances.UpdateBtnIcon;
            this.btnWeb.Image = GlobalInstances.WebBtnIcon;
            this.btnGithub.Image = Utils.FitIcon(Resources.Icons.github_mark);
            this.btnDonate.BackgroundImage = Resources.Icons.donate;

            const string TEMP_EXE_ICON_KEY = "generic-executable";
            const string TEMP_STORE_ICON_KEY = "store";
            IconList.Images.Add(TEMP_EXE_ICON_KEY, Utils.GetIconContained(".exe", IconSize.Width, IconSize.Height) ?? Utils.FitIcon(Resources.Icons.executable));
            IconList.Images.Add(TEMP_STORE_ICON_KEY, Utils.FitIcon(Resources.Icons.store));
            IconList.Images.Add("deleted", Utils.FitIcon(Resources.Icons.delete));
            IconList.Images.Add("network-drive", Utils.FitIcon(Resources.Icons.network_drive_small));
            IconList.Images.Add("window", Utils.FitIcon(Resources.Icons.window));
            IconList.Images.Add("system", Utils.FitIcon(Resources.Icons.windows_small));
            IconScanner = new AsyncIconScanner(
                lvi =>
                {
                    var ex = (lvi.Tag as FirewallExceptionV3)!;
                    if (ex.Subject is AppContainerSubject acSubj)
                    {
                        var package = AppPackageList.FindPackage(acSubj.Sid);
                        if (package.HasValue)
                            return package.Value.IconPath;
                    }
                    else if (ex.Subject is ExecutableSubject exeSubj)
                    {
                        return exeSubj.ExecutablePath;
                    }
                    return null;
                },
                IconList.Images.IndexOfKey(TEMP_EXE_ICON_KEY),
                IconList.Images.IndexOfKey(TEMP_STORE_ICON_KEY)
            );

            listApplications.AllowDrop = true;
            listApplications.DragEnter += ListApplications_DragEnter;
            listApplications.DragDrop += ListApplications_DragDrop;

            TmpConfig = new ConfigContainer(service, controller);
            TmpConfig.Service.Normalize();
            m_OriginalRequireAdminForChanges = TmpConfig.Service.RequireAdminForChanges;
            m_BaselineService = Utils.DeepClone(TmpConfig.Service);
        }

        private void ListApplications_DragDrop(object sender, DragEventArgs e)
        {
            var list = new List<FirewallExceptionV3>();

            string[] files = (string[])e.Data.GetData(DataFormats.FileDrop, false);
            foreach (string file in files)
            {
                try
                {
                    list.AddRange(GlobalInstances.AppDatabase.GetExceptionsForApp(new ExecutableSubject(file), true, out _, this));
                }
                catch { }
            }

            if (!Utils.ConfirmCodeRunnerExceptions(list, this))
                return;

            TmpConfig.Service.ActiveProfile.AddExceptions(list);
            RebuildExceptionsList();
        }

        private void ListApplications_DragEnter(object sender, DragEventArgs e)
        {
            if (e.Data.GetDataPresent(DataFormats.FileDrop))
                e.Effect = DragDropEffects.All;
            else
                e.Effect = DragDropEffects.None;
        }

        internal string? NewPassword
        {
            get { return m_NewPassword; }
        }

        // Set when OK is pressed: true if the service configuration differs from the one the form was opened with.
        internal bool ServiceConfigChanged { get; private set; }

        // revisionBefore, revisionAfter: the service's configuration around this Allow. If the copy being edited is of the
        // one before, with these exceptions it is of the one after; if not, something else changed too, and OK must not
        // overwrite it (the service refuses a copy of an older revision).
        internal void AddLearnedExceptionsLive(List<FirewallExceptionV3> exceptions, Guid revisionBefore, Guid revisionAfter)
        {
            if ((exceptions is null) || (exceptions.Count == 0) || IsDisposed)
                return;

            // The service applied these already: they are no change of the user's, so OK does not ask for the password
            // because of them alone.
            m_BaselineService.ActiveProfile.AddExceptions(exceptions.ConvertAll(Utils.DeepClone));
            TmpConfig.Service.ActiveProfile.AddExceptions(exceptions);
            if (m_BaselineService.Revision == revisionBefore)
            {
                m_BaselineService.Revision = revisionAfter;
                TmpConfig.Service.Revision = revisionAfter;
            }
            RebuildExceptionsList();
        }

        private void InitSettingsUI()
        {
            LoadingSettings = true;
            try
            {
                // General page
                chkAutoUpdateCheck.Checked = TmpConfig.Service.AutoUpdateCheck;
                chkAskForExceptionDetails.Checked = TmpConfig.Controller.AskForExceptionDetails;
                chkEnableHotkeys.Checked = TmpConfig.Controller.EnableGlobalHotkeys;
                chkRequireAdminForChanges.Checked = TmpConfig.Service.RequireAdminForChanges;
                chkAutoLearnAskInbound.Checked = TmpConfig.Service.AutoLearnAskInbound;
                if (chkAutoLearnPasswordEveryAllow is not null)
                    chkAutoLearnPasswordEveryAllow.Checked = TmpConfig.Service.AutoLearnPasswordEveryAllow;
                comboLanguages.SelectedIndex = 0;
                for (int i = 0; i < comboLanguages.Items.Count; ++i)
                {
                    IdWithName item = (IdWithName)comboLanguages.Items[i];
                    if (item.Id.Equals(TmpConfig.Controller.Language, StringComparison.OrdinalIgnoreCase))
                    {
                        comboLanguages.SelectedIndex = i;
                        break;
                    }
                }
                comboUiTheme.SelectedIndex = 0;
                for (int i = 0; i < comboUiTheme.Items.Count; ++i)
                {
                    IdWithName item = (IdWithName)comboUiTheme.Items[i];
                    if (item.Id.Equals(TmpConfig.Controller.UiTheme, StringComparison.OrdinalIgnoreCase))
                    {
                        comboUiTheme.SelectedIndex = i;
                        break;
                    }
                }

                // Fill Machine Settings tab
                chkDisplayOffBlock.Checked = TmpConfig.Service.ActiveProfile.DisplayOffBlock;
                chkLockHostsFile.Checked = TmpConfig.Service.LockHostsFile;
                chkBootTimeBlock.Checked = TmpConfig.Service.EnableBootTimeFiltering;
                chkHostsBlocklist.Checked = TmpConfig.Service.Blocklists.EnableHostsBlocklist;
                chkBlockMalwarePorts.Checked = TmpConfig.Service.Blocklists.EnablePortBlocklist;
                chkEnableBlocklists.Checked = TmpConfig.Service.Blocklists.EnableBlocklists;
                chkEnableBlocklists_CheckedChanged(this, EventArgs.Empty);

                // Fill lists of special exceptions
                listRecommendedGlobalProfiles.BeginUpdate();
                listOptionalGlobalProfiles.BeginUpdate();
                listRecommendedGlobalProfiles.Items.Clear();
                listOptionalGlobalProfiles.Items.Clear();
                foreach (DatabaseClasses.Application app in GlobalInstances.AppDatabase.KnownApplications)
                {
                    if (app.HasFlag("TWUI:Special") && !app.HasFlag("TWUI:Hidden"))
                    {
                        // Get localized name
                        var item = new IdWithName(app.Name, app.LocalizedName);

                        // Construct default name in case no localization exists
                        if (string.IsNullOrEmpty(item.Name))
                            item.Name = item.Id.Replace('_', ' ');

                        CheckedListBox listBox = app.HasFlag("TWUI:Recommended") ? listRecommendedGlobalProfiles : listOptionalGlobalProfiles;
                        int itemIdx = listBox.Items.Add(item);
                        listBox.SetItemChecked(itemIdx, TmpConfig.Service.ActiveProfile.SpecialExceptions.Contains(item.Id));
                    }
                }
                listRecommendedGlobalProfiles.EndUpdate();
                listOptionalGlobalProfiles.EndUpdate();

                // Fill list of applications
                RebuildExceptionsList();
            }
            finally
            {
                LoadingSettings = false;
            }
        }

        private void RebuildExceptionsList()
        {
            IconScanner.CancelScan();
            AppPackageList = new UwpPackageList();

            ExceptionItems.Clear();
            for (int i = 0; i < TmpConfig.Service.ActiveProfile.AppExceptions.Count; ++i)
            {
                FirewallExceptionV3 ex = TmpConfig.Service.ActiveProfile.AppExceptions[i];
                ExceptionItems.Add(ListItemFromAppException(ex, AppPackageList));
            }

            ExceptionItems.Sort(listApplications.ListViewItemSorter as ListViewItemComparer);

            ApplyExceptionFilter();

            // Load application icons asynchronously
            IconScanner.Rescan(ExceptionItems, listApplications, IconList);
        }

        private void ApplyExceptionFilter()
        {
            string filter = txtExceptionListFilter.Text.Trim().ToUpperInvariant();
            FilteredExceptionItems.Clear();

            if (string.IsNullOrEmpty(filter))
            {
                // No filter, add everything
                for (int i = 0; i < ExceptionItems.Count; ++i)
                {
                    FilteredExceptionItems.Add(ExceptionItems[i]);
                }
            }
            else
            {
                // Apply filter
                for (int i = 0; i < ExceptionItems.Count; ++i)
                {
                    string sub0 = ExceptionItems[i].SubItems[0].Text.ToUpperInvariant();
                    string sub1 = ExceptionItems[i].SubItems[1].Text.ToUpperInvariant();
                    if (sub0.Contains(filter) || sub1.Contains(filter))
                        FilteredExceptionItems.Add(ExceptionItems[i]);
                }
            }

            // Update visible list
            listApplications.VirtualListSize = FilteredExceptionItems.Count;
            listApplications.Refresh();

            // Update buttons
            listApplications_SelectedIndexChanged(listApplications, EventArgs.Empty);
        }

        private ListViewItem ListItemFromAppException(FirewallExceptionV3 ex, UwpPackageList packageList)
        {
            Color deletedRowBackColor = (DarkMode != null) && DarkMode.IsDarkMode ? Color.Black : Color.LightGray;
            Color blockedRowBackColor = (DarkMode != null) && DarkMode.IsDarkMode ? Color.IndianRed : Color.LightPink;

            var li = new ListViewItem() { Tag = ex };

            var exeSubj = ex.Subject as ExecutableSubject;
            var srvSubj = ex.Subject as ServiceSubject;
            var uwpSubj = ex.Subject as AppContainerSubject;

            switch (ex.Subject.SubjectType)
            {
                case SubjectType.Executable:
                    li.Text = exeSubj!.ExecutableName;
                    li.SubItems.Add(Resources.Messages.SubjectTypeExecutable);
                    li.SubItems.Add(exeSubj.ExecutablePath);
                    break;
                case SubjectType.Service:
                    li.Text = srvSubj!.ServiceName;
                    li.SubItems.Add(Resources.Messages.SubjectTypeService);
                    li.SubItems.Add(srvSubj.ExecutablePath);
                    break;
                case SubjectType.Global:
                    li.Text = Resources.Messages.AllApplications;
                    li.SubItems.Add(Resources.Messages.SubjectTypeGlobal);
                    li.SubItems.Add(string.Empty);
                    li.ImageIndex = IconList.Images.IndexOfKey("window");
                    break;
                case SubjectType.AppContainer:
                    li.Text = uwpSubj!.DisplayName;
                    li.SubItems.Add(Resources.Messages.SubjectTypeUwpApp);
                    li.SubItems.Add(uwpSubj.PublisherId + ", " + uwpSubj.Publisher);
                    li.ImageIndex = IconScanner.GetCachedIconIndex(IconList, li, IconScanner.TemporaryIconIdx[1]);
                    break;
                default:
                    throw new NotImplementedException();
            }
            li.SubItems.Add(ex.CreationDate.ToString("yyyy/MM/dd HH:mm"));

            if (ex.Policy.PolicyType == PolicyType.HardBlock)
            {
                li.BackColor = blockedRowBackColor;
            }

            if (uwpSubj is not null)
            {
                var package = packageList.FindPackage(uwpSubj.Sid);
                if (!package.HasValue || !packageList.IsAppContainerApp(package.Value))
                {
                    li.ImageIndex = IconList.Images.IndexOfKey("deleted");
                    li.BackColor = deletedRowBackColor;
                }
            }

            if (exeSubj is not null)
            {
                if (NetworkPath.IsNetworkPath(exeSubj.ExecutablePath))
                {
                    /* We do not load icons from network drives, to avoid 30s timeout if the drive is unavailable.
                     * If this is ever changed in the future, also remember that .Net's Icon.ExtractAssociatedIcon() 
                     * does not work with UNC paths. For workaround see:
                     * http://stackoverflow.com/questions/1842226/how-to-get-the-associated-icon-from-a-network-share-file
                     */
                    li.ImageIndex = IconList.Images.IndexOfKey("network-drive");
                }
                else if (exeSubj.ExecutablePath == "System")
                {
                    li.ImageIndex = IconList.Images.IndexOfKey("system");
                }
                else if (File.Exists(exeSubj.ExecutablePath))
                {
                    // Real icon will be loaded later asynchronously, for now just assign a generic icon
                    li.ImageIndex = IconScanner.GetCachedIconIndex(IconList, li, IconScanner.TemporaryIconIdx[0]);
                }
                else
                {
                    li.ImageIndex = IconList.Images.IndexOfKey("deleted");
                    li.BackColor = deletedRowBackColor;
                }
            }

            return li;
        }

        private void btnOK_Click(object sender, EventArgs e)
        {
            // Copy the UI state into the configuration first, so we can tell what would be sent to the service.
            TmpConfig.Controller.AskForExceptionDetails = chkAskForExceptionDetails.Checked;
            TmpConfig.Controller.EnableGlobalHotkeys = chkEnableHotkeys.Checked;
            TmpConfig.Service.AutoUpdateCheck = chkAutoUpdateCheck.Checked;
            TmpConfig.Controller.SettingsTabIndex = tabControl1.SelectedIndex;
            TmpConfig.Service.LockHostsFile = chkLockHostsFile.Checked;
            TmpConfig.Service.EnableBootTimeFiltering = chkBootTimeBlock.Checked;
            TmpConfig.Service.RequireAdminForChanges = chkRequireAdminForChanges.Checked;
            TmpConfig.Service.AutoLearnAskInbound = chkAutoLearnAskInbound.Checked;
            if (chkAutoLearnPasswordEveryAllow is not null)
                TmpConfig.Service.AutoLearnPasswordEveryAllow = chkAutoLearnPasswordEveryAllow.Checked;
            TmpConfig.Service.Blocklists.EnablePortBlocklist = chkBlockMalwarePorts.Checked;
            TmpConfig.Service.Blocklists.EnableHostsBlocklist = chkHostsBlocklist.Checked;
            TmpConfig.Service.Blocklists.EnableBlocklists = chkEnableBlocklists.Checked;
            TmpConfig.Service.ActiveProfile.DisplayOffBlock = chkDisplayOffBlock.Checked;

            TmpConfig.Controller.Language = ((IdWithName)comboLanguages.SelectedItem).Id;
            TmpConfig.Controller.UiTheme = ((IdWithName)comboUiTheme.SelectedItem).Id;

            bool serviceChanged = !System.Linq.Enumerable.SequenceEqual(SerializationHelper.Serialize(m_BaselineService), SerializationHelper.Serialize(TmpConfig.Service));

            // The service refuses these changes from a non-elevated controller. Say so now, while the user can still
            // elevate and retry, instead of closing the form and losing the edits to a generic error.
            // While the option is on, every change needs an administrator, turning it off included. Turning it on does not.
            if (!Utils.RunningAsAdmin() && m_OriginalRequireAdminForChanges && serviceChanged)
            {
                MessageBox.Show(this, Resources.Messages.ChangesRequireAdministrator, Resources.Messages.StrongWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                return;
            }

            // Check password input
            if (chkChangePassword.Checked)
            {
                // Changing the password needs no administrator: the current one, asked below before the window closes,
                // goes with the change and the service checks it.
                if (txtPassword.Text != txtPasswordAgain.Text)
                {
                    MessageBox.Show(this, Resources.Messages.PasswordFieldsDoNotMatch, Resources.Messages.StrongWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                    return;
                }

                // The password is mandatory: it can be changed, not removed (the service refuses an empty one).
                if (string.IsNullOrEmpty(txtPassword.Text))
                {
                    MessageBox.Show(this, Resources.Messages.PasswordCannotBeEmpty, Resources.Messages.StrongWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                    return;
                }

                // The service refuses a shorter one; say why here instead of failing after saving.
                if (!PasswordLock.IsAcceptablePassword(txtPassword.Text))
                {
                    MessageBox.Show(this, string.Format(System.Globalization.CultureInfo.CurrentCulture, Resources.Messages.PasswordTooShort, PasswordLock.MIN_PASSWORD_LENGTH), Resources.Messages.StrongWall, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                    return;
                }
            }

            // A change to the service, or a new password, needs the current password: asked now and checked by the
            // service, so that a wrong one (or Cancel) leaves the window open with every edit, the new password included.
            // Options that only concern this controller (language, theme, hotkeys) need none.
            m_ApplyPassword = null;
            if ((serviceChanged || chkChangePassword.Checked) && (AuthorizeApply is not null))
            {
                m_ApplyPassword = AuthorizeApply();
                if (m_ApplyPassword is null)
                    return;
            }

            // Set password and wipe UI text box buffers immediately
            m_NewPassword = chkChangePassword.Checked ? txtPassword.Text : null;
            txtPassword.Clear();
            txtPasswordAgain.Clear();

            ServiceConfigChanged = serviceChanged;
            this.DialogResult = DialogResult.OK;
        }

        private void btnCancel_Click(object sender, EventArgs e)
        {
            m_ApplyPassword = null;
            txtPassword.Clear();
            txtPasswordAgain.Clear();
            this.DialogResult = DialogResult.Cancel;
        }

        private void listRecommendedGlobalProfiles_ItemCheck(object sender, ItemCheckEventArgs e)
        {
            if (LoadingSettings) return;

            CheckedListBox clb = (CheckedListBox)sender;
            IdWithName item = (IdWithName)clb.Items[e.Index];
            if ((e.NewValue == CheckState.Checked) && !ConfirmSpecialException(item.Id))
            {
                e.NewValue = CheckState.Unchecked;
                return;
            }
            if (e.NewValue == CheckState.Checked)
            {
                TmpConfig.Service.ActiveProfile.SpecialExceptions.Add(item.Id);
            }
            else
            {
                TmpConfig.Service.ActiveProfile.SpecialExceptions.Remove(item.Id);
            }
        }

        // Special exceptions that let traffic pass without the firewall seeing which program it belongs to ask first:
        // BITS transfers files for any program that asks; forwarded traffic belongs to other devices, virtual machines
        // and containers; WSL 2 opens its adapter to every program here and to every program inside it. True if the user
        // confirms, or if the exception needs no confirmation.
        private bool ConfirmSpecialException(string id)
        {
            string warning;
            if (string.Equals(id, "BITS", StringComparison.OrdinalIgnoreCase))
                warning = Resources.Messages.BitsSpecialExceptionWarning;
            else if (string.Equals(id, StrongWallServer.IP_FORWARDING_EXCEPTION, StringComparison.OrdinalIgnoreCase))
                warning = Resources.Messages.ForwardingSpecialExceptionWarning;
            else if (string.Equals(id, StrongWallServer.WSL_EXCEPTION, StringComparison.OrdinalIgnoreCase))
                warning = Resources.Messages.WslSpecialExceptionWarning;
            else
                return true;

            Utils.SplitFirstLine(warning, out string firstLine, out string content);
            var dialog = new TaskDialog
            {
                CustomMainIcon = Resources.Icons.firewall,
                WindowTitle = Resources.Messages.StrongWall,
                MainInstruction = firstLine,
                Content = content,
                AllowDialogCancellation = true,
                CommonButtons = TaskDialogCommonButtons.Yes | TaskDialogCommonButtons.No
            };
            return dialog.Show(this) == (int)DialogResult.Yes;
        }

        private void listOptionalGlobalProfiles_ItemCheck(object sender, ItemCheckEventArgs e)
        {
            // The code is exactly the same as for listRecommendedGlobalProfiles
            listRecommendedGlobalProfiles_ItemCheck(sender, e);
        }

        private void btnAppRemove_Click(object sender, EventArgs e)
        {
            for (int i = listApplications.SelectedIndices.Count - 1; i >= 0; --i)
            {
                ListViewItem li = FilteredExceptionItems[listApplications.SelectedIndices[i]];
                TmpConfig.Service.ActiveProfile.AppExceptions.Remove((FirewallExceptionV3)li.Tag);
            }

            listApplications.SelectedIndices.Clear();
            RebuildExceptionsList();
        }

        private void btnAppRemoveAll_Click(object sender, EventArgs e)
        {
            if (MessageBox.Show(this, Resources.Messages.AreYouSureYouWantToRemoveAllExceptions, Resources.Messages.StrongWall, MessageBoxButtons.YesNo, MessageBoxIcon.Exclamation) == System.Windows.Forms.DialogResult.No)
                return;

            TmpConfig.Service.ActiveProfile.AppExceptions.Clear();
            RebuildExceptionsList();
        }

        private void btnAppModify_Click(object sender, EventArgs e)
        {
            ListViewItem li = FilteredExceptionItems[listApplications.SelectedIndices[0]];
            FirewallExceptionV3 oldEx = (FirewallExceptionV3)li.Tag;
            FirewallExceptionV3 newEx = Utils.DeepClone(oldEx);
            newEx.RegenerateId();
            using (var f = new ApplicationExceptionForm(newEx, true))
            {
                if (Utils.ShowModalOver(f, this) == System.Windows.Forms.DialogResult.OK)
                {
                    // Remove old rule
                    TmpConfig.Service.ActiveProfile.AppExceptions.Remove(oldEx);
                    // Add new rule
                    TmpConfig.Service.ActiveProfile.AddExceptions(f.ExceptionSettings);
                    RebuildExceptionsList();
                }
            }

            listApplications.Focus();
        }

        private void btnAppAdd_Click(object sender, EventArgs e)
        {
            using var f = new ApplicationExceptionForm(FirewallExceptionV3.Default);
            if (Utils.ShowModalOver(f, this) == DialogResult.OK)
            {
                TmpConfig.Service.ActiveProfile.AddExceptions(f.ExceptionSettings);
                RebuildExceptionsList();
            }
        }

        private void chkEnablePassword_CheckedChanged(object sender, EventArgs e)
        {
            txtPassword.Enabled = txtPasswordAgain.Enabled = chkChangePassword.Checked;
        }

        private void SettingsForm_Shown(object sender, EventArgs e)
        {
            this.BringToFront();
            this.Activate();
        }

        private static void OpenProjectHomepage()
        {
            try
            {
                Utils.StartProcessAndForget(@"https://github.com/njardim/StrongWall", string.Empty, false);
            }
            catch { }
        }

        private void btnWeb_Click(object sender, EventArgs e)
        {
            OpenProjectHomepage();
        }

        private void listApplications_DoubleClick(object sender, EventArgs e)
        {
            if (listApplications.SelectedIndices.Count == 0)
                return;

            btnAppModify_Click(this, EventArgs.Empty);
        }

        private void btnUpdate_Click(object sender, EventArgs e)
        {
            try
            {
                Updater.StartUpdate();
            }
            catch (InsufficientPrivilegesException)
            {
                try
                {
                    Utils.StartProcessAndForget(AppPaths.ExecutablePath, "update", true);
                }
                catch (Win32Exception)
                {
                    // We expect to fail if the user cancels the UAC dialog. This is alright, swallow exception.
                }
            }
        }

        private void btnAppAutoDetect_Click(object sender, EventArgs e)
        {
            using var aff = new AppFinderForm();
            if (Utils.ShowModalOver(aff, this) == DialogResult.OK)
            {
                TmpConfig.Service.ActiveProfile.AddExceptions(aff.SelectedExceptions);
                RebuildExceptionsList();
            }
        }

        private void lblAboutHomepageLink_LinkClicked(object sender, LinkLabelLinkClickedEventArgs e)
        {
            OpenProjectHomepage();
        }

        private void lblLinkLicense_LinkClicked(object sender, LinkLabelLinkClickedEventArgs e)
        {
            try
            {
                var psi = new ProcessStartInfo(Path.Combine(Path.GetDirectoryName(AppPaths.ExecutablePath), "License.rtf")) { UseShellExecute = true };
                Process.Start(psi)?.Dispose();
            }
            catch { }
        }

        private void btnDonate_Click(object sender, EventArgs e)
        {
            OpenProjectHomepage();
        }

        private void btnDonate_MouseEnter(object sender, EventArgs e)
        {
            btnDonate.BorderStyle = BorderStyle.FixedSingle;
        }

        private void btnDonate_MouseLeave(object sender, EventArgs e)
        {
            btnDonate.BorderStyle = BorderStyle.None;
        }

        private void btnImport_Click(object sender, EventArgs e)
        {
            ofd.Filter = string.Format(CultureInfo.CurrentCulture, "{0} (*.sws;*.tws)|*.sws;*.tws|{1} (*)|*", Resources.Messages.StrongWallSettingsFileFilter, Resources.Messages.AllFilesFileFilter);
            if (ofd.ShowDialog(this) == DialogResult.OK)
            {
                try
                {
                    TmpConfig = SerializationHelper.DeserializeFromFile(ofd.FileName, new ConfigContainer(), true);
                    TmpConfig.Service ??= new ServerConfiguration();
                    TmpConfig.Controller ??= new ControllerSettings();
                    TmpConfig.Service.Normalize();
                    TmpConfig.Service.Revision = m_BaselineService.Revision;    // it replaces the settings this window opened with
                    TmpConfig.Controller.NormalizeLanguage();
                }
                catch
                {
                    // Fail import.
                    MessageBox.Show(this, Resources.Messages.ConfigurationImportError, Resources.Messages.StrongWall, MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }

                InitSettingsUI();
                MessageBox.Show(this, Resources.Messages.ConfigurationHasBeenImported, Resources.Messages.StrongWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private void btnExport_Click(object sender, EventArgs e)
        {
            sfd.Filter = string.Format(CultureInfo.CurrentCulture, "{0} (*.sws)|*.sws|{1} (*)|*", Resources.Messages.StrongWallSettingsFileFilter, Resources.Messages.AllFilesFileFilter);
            sfd.DefaultExt = "sws";
            if (sfd.ShowDialog(this) == DialogResult.OK)
            {
                SerializationHelper.SerializeToFile(this.TmpConfig, sfd.FileName);
                MessageBox.Show(this, Resources.Messages.ConfigurationHasBeenExported, Resources.Messages.StrongWall, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        // Status line beside OK/Cancel: whether Windows Firewall is in place as the second barrier, with the details in a
        // tooltip. Placed from the buttons' actual bounds, so it follows the form's DPI scaling and right-to-left layout.
        private void ShowSecondBarrierStatus()
        {
            List<string> details = StrongWallController.DescribeWindowsFirewallProblems(WindowsFirewallProblems);
            int left = tabControl1.Left;
            int right = Math.Min(btnOK.Left, btnCancel.Left) - tabControl1.Left;   // same gap before the buttons as at the edge
            if (right <= left)
                return;

            lblSecondBarrier = new Label
            {
                AutoSize = false,
                AutoEllipsis = true,
                TextAlign = ContentAlignment.MiddleLeft,
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                Bounds = new Rectangle(left, btnOK.Top, right - left, btnOK.Height),
                Text = (details.Count == 0)
                    ? Resources.Messages.SecondBarrierActive
                    : string.Format(CultureInfo.CurrentCulture, Resources.Messages.SecondBarrierProblems, string.Join(" ", details)),
            };
            Controls.Add(lblSecondBarrier);   // the dark theme styles controls as they are added, so colour it afterwards
            if (details.Count != 0)
            {
                lblSecondBarrier.ForeColor = (DarkMode is null) ? Color.Firebrick : Color.LightSalmon;
                SecondBarrierToolTip = new ToolTip(components) { AutoPopDelay = 30000 };
                SecondBarrierToolTip.SetToolTip(lblSecondBarrier, string.Join(Environment.NewLine, details));
            }
        }

        // In "Password protection": the note says what the password policy is now (it can be changed, not removed), and
        // the AutoLearn option sits below the password fields. Added here, once the form is laid out and scaled, at
        // positions taken from the controls already there; the dark theme styles controls as they are added.
        private void AddPasswordProtectionOptions()
        {
            label9.Text = string.Format(CultureInfo.CurrentCulture, Resources.Messages.PasswordPolicyNote, PasswordLock.MIN_PASSWORD_LENGTH);

            int gap = (int)Math.Round(4 * Utils.DpiScalingFactor);
            int left = chkChangePassword.Left;
            chkAutoLearnPasswordEveryAllow = new CheckBox
            {
                Name = "chkAutoLearnPasswordEveryAllow",
                AutoSize = true,
                UseVisualStyleBackColor = true,
                Text = Resources.Messages.AutoLearnPasswordEveryAllow,
                Location = new Point(left, txtPasswordAgain.Bottom + gap),
                MaximumSize = new Size(Math.Max(0, groupBox1.ClientSize.Width - left - gap), 0),
                TabIndex = txtPasswordAgain.TabIndex + 1,
                Checked = TmpConfig.Service.AutoLearnPasswordEveryAllow,
            };
            groupBox1.Controls.Add(chkAutoLearnPasswordEveryAllow);
            AutoLearnPasswordEveryAllowToolTip = new ToolTip(components) { AutoPopDelay = 30000 };
            AutoLearnPasswordEveryAllowToolTip.SetToolTip(chkAutoLearnPasswordEveryAllow, Resources.Messages.AutoLearnPasswordEveryAllowToolTip);
        }

        private void SettingsForm_Load(object sender, EventArgs e)
        {
            ShowSecondBarrierStatus();

            // The automatic update check is the one network access StrongWall gives itself: say what it opens.
            AutoUpdateCheckToolTip = new ToolTip(components) { AutoPopDelay = 30000 };
            AutoUpdateCheckToolTip.SetToolTip(chkAutoUpdateCheck, Resources.Messages.AutoUpdateCheckToolTip);
            AddPasswordProtectionOptions();
            if (TmpConfig.Controller.SettingsFormWindowSize.Width != 0)
                this.Size = TmpConfig.Controller.SettingsFormWindowSize;
            // Location and size are saved together; a saved size means the location is valid too (X may be 0 or negative).
            if (TmpConfig.Controller.SettingsFormWindowSize.Width != 0)
            {
                this.Location = TmpConfig.Controller.SettingsFormWindowLoc;
                Utils.FixupFormPosition(this);
            }

            foreach (ColumnHeader col in listApplications.Columns)
            {
                if (ActiveConfig.Controller.SettingsFormAppListColumnWidths.TryGetValue((string)col.Tag, out int width))
                    col.Width = width;
            }

            Utils.SetDoubleBuffering(listApplications, true);
            listApplications.ListViewItemSorter = new ListViewItemComparer(0, IconList);
            tabControl1.SelectedIndex = TmpConfig.Controller.SettingsTabIndex;

            comboLanguages.Items.Add(new IdWithName("auto", "Automatic"));
            comboLanguages.Items.Add(new IdWithName("bg", "български"));
            comboLanguages.Items.Add(new IdWithName("cs", "Čeština"));
            comboLanguages.Items.Add(new IdWithName("de", "Deutsch"));
            comboLanguages.Items.Add(new IdWithName("en", "English"));
            comboLanguages.Items.Add(new IdWithName("es", "Español"));
            comboLanguages.Items.Add(new IdWithName("fr", "Français"));
            comboLanguages.Items.Add(new IdWithName("it", "Italiano"));
            comboLanguages.Items.Add(new IdWithName("he-IL", "עברית"));
            comboLanguages.Items.Add(new IdWithName("hu", "Magyar"));
            comboLanguages.Items.Add(new IdWithName("nl", "Nederlands"));
            comboLanguages.Items.Add(new IdWithName("pl", "Polski"));
            comboLanguages.Items.Add(new IdWithName("pt-PT", "Português (Portugal)"));
            comboLanguages.Items.Add(new IdWithName("ru", "Русский"));
            comboLanguages.Items.Add(new IdWithName("tr", "Türkçe"));
            comboLanguages.Items.Add(new IdWithName("ja", "日本語"));
            comboLanguages.Items.Add(new IdWithName("ko", "한국어"));
            comboLanguages.Items.Add(new IdWithName("uk", "Українська"));
            comboLanguages.Items.Add(new IdWithName("zh", "汉语"));

            comboUiTheme.Items.Add(new IdWithName("auto", Resources.Messages.UiThemeAuto));
            comboUiTheme.Items.Add(new IdWithName("light", Resources.Messages.UiThemeLight));
            comboUiTheme.Items.Add(new IdWithName("dark", Resources.Messages.UiThemeDark));

            lblVersion.Text = string.Format(CultureInfo.CurrentCulture, "{0} {1}", lblVersion.Text, Application.ProductVersion);

            InitSettingsUI();
        }

        private void txtExceptionListFilter_TextChanged(object sender, EventArgs e)
        {
            ApplyExceptionFilter();
        }

        private void listApplications_ColumnClick(object sender, ColumnClickEventArgs e)
        {
            var oldSorter = (ListViewItemComparer)listApplications.ListViewItemSorter;
            var newSorter = new ListViewItemComparer(e.Column, IconList);
            if ((oldSorter != null) && (oldSorter.Column == newSorter.Column))
                newSorter.Ascending = !oldSorter.Ascending;

            listApplications.ListViewItemSorter = newSorter;
            RebuildExceptionsList();
        }

        private void chkEnableBlocklists_CheckedChanged(object sender, EventArgs e)
        {
            chkHostsBlocklist.Enabled = chkEnableBlocklists.Checked;
            chkBlockMalwarePorts.Enabled = chkEnableBlocklists.Checked;
        }

        private void lblLinkAttributions_LinkClicked(object sender, LinkLabelLinkClickedEventArgs e)
        {
            try
            {
                var psi = new ProcessStartInfo(Path.Combine(Path.GetDirectoryName(AppPaths.ExecutablePath), "doc", "Attributions.txt")) { UseShellExecute = true };
                Process.Start(psi)?.Dispose();
            }
            catch { }
        }

        private void SettingsForm_KeyDown(object sender, KeyEventArgs e)
        {
            if (listApplications.Focused && (e.KeyCode == Keys.Delete))
            {
                btnAppRemove_Click(btnAppRemove, EventArgs.Empty);
                e.Handled = true;
            }
        }

        private void SettingsForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            // RestoreBounds when minimized: Location is then the off-screen placeholder (-32000, -32000).
            Rectangle bounds = (this.WindowState == FormWindowState.Normal) ? this.Bounds : this.RestoreBounds;
            TmpConfig.Controller.SettingsFormWindowSize = bounds.Size;
            TmpConfig.Controller.SettingsFormWindowLoc = bounds.Location;
            ActiveConfig.Controller.SettingsFormWindowSize = bounds.Size;
            ActiveConfig.Controller.SettingsFormWindowLoc = bounds.Location;
            // The selected tab is remembered also when the window is closed with Cancel.
            ActiveConfig.Controller.SettingsTabIndex = tabControl1.SelectedIndex;

            TmpConfig.Controller.SettingsFormAppListColumnWidths.Clear();
            ActiveConfig.Controller.SettingsFormAppListColumnWidths.Clear();
            foreach (ColumnHeader col in listApplications.Columns)
            {
                TmpConfig.Controller.SettingsFormAppListColumnWidths.Add((string)col.Tag, col.Width);
                ActiveConfig.Controller.SettingsFormAppListColumnWidths.Add((string)col.Tag, col.Width);
            }

            ActiveConfig.Controller.Save();

            IconScanner.Dispose();
        }

        private void listApplications_RetrieveVirtualItem(object sender, RetrieveVirtualItemEventArgs e)
        {
            e.Item = FilteredExceptionItems[e.ItemIndex];
        }

        private void listApplications_VirtualItemsSelectionRangeChanged(object sender, ListViewVirtualItemsSelectionRangeChangedEventArgs e)
        {
            listApplications_SelectedIndexChanged(sender, EventArgs.Empty);
        }

        private void listApplications_SelectedIndexChanged(object sender, EventArgs e)
        {
            bool AnyItemSelected = listApplications.SelectedIndices.Count != 0;
            bool SingleItemSelected = listApplications.SelectedIndices.Count == 1;
            btnAppModify.Enabled = SingleItemSelected;
            btnAppRemove.Enabled = AnyItemSelected;
        }

        private void btnGithub_Click(object sender, EventArgs e)
        {
            OpenProjectHomepage();
        }
    }
}

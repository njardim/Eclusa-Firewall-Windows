namespace Eclusa
{
    partial class SettingsForm
    {
        /// <summary>
        /// Erforderliche Designervariable.
        /// </summary>
        private System.ComponentModel.IContainer components = null;

        /// <summary>
        /// Verwendete Ressourcen bereinigen.
        /// </summary>
        /// <param name="disposing">True, wenn verwaltete Ressourcen gelöscht werden sollen; andernfalls False.</param>
        protected override void Dispose(bool disposing)
        {
            if (disposing && (components != null))
            {
                components.Dispose();
            }
            base.Dispose(disposing);
        }

        #region Vom Windows Form-Designer generierter Code

        /// <summary>
        /// Erforderliche Methode für die Designerunterstützung.
        /// Der Inhalt der Methode darf nicht mit dem Code-Editor geändert werden.
        /// </summary>
        private void InitializeComponent()
        {
            this.components = new System.ComponentModel.Container();
            System.ComponentModel.ComponentResourceManager resources = new System.ComponentModel.ComponentResourceManager(typeof(SettingsForm));
            this.btnCancel = new System.Windows.Forms.Button();
            this.btnOK = new System.Windows.Forms.Button();
            this.tabPage3 = new System.Windows.Forms.TabPage();
            this.txtExceptionListFilter = new System.Windows.Forms.TextBox();
            this.btnAppRemoveAll = new System.Windows.Forms.Button();
            this.btnAppAutoDetect = new System.Windows.Forms.Button();
            this.label3 = new System.Windows.Forms.Label();
            this.btnAppRemove = new System.Windows.Forms.Button();
            this.btnAppModify = new System.Windows.Forms.Button();
            this.btnAppAdd = new System.Windows.Forms.Button();
            this.listApplications = new System.Windows.Forms.ListView();
            this.columnApp = ((System.Windows.Forms.ColumnHeader)(new System.Windows.Forms.ColumnHeader()));
            this.columnType = ((System.Windows.Forms.ColumnHeader)(new System.Windows.Forms.ColumnHeader()));
            this.columnDetails = ((System.Windows.Forms.ColumnHeader)(new System.Windows.Forms.ColumnHeader()));
            this.columnLastModified = ((System.Windows.Forms.ColumnHeader)(new System.Windows.Forms.ColumnHeader()));
            this.IconList = new System.Windows.Forms.ImageList(this.components);
            this.label4 = new System.Windows.Forms.Label();
            this.tabPage2 = new System.Windows.Forms.TabPage();
            this.label5 = new System.Windows.Forms.Label();
            this.label2 = new System.Windows.Forms.Label();
            this.label1 = new System.Windows.Forms.Label();
            this.listOptionalGlobalProfiles = new System.Windows.Forms.CheckedListBox();
            this.listRecommendedGlobalProfiles = new System.Windows.Forms.CheckedListBox();
            this.tabPage1 = new System.Windows.Forms.TabPage();
            this.layoutGeneral = new System.Windows.Forms.TableLayoutPanel();
            this.groupInterface = new System.Windows.Forms.GroupBox();
            this.layoutInterface = new System.Windows.Forms.TableLayoutPanel();
            this.label11 = new System.Windows.Forms.Label();
            this.comboLanguages = new System.Windows.Forms.ComboBox();
            this.label13 = new System.Windows.Forms.Label();
            this.comboUiTheme = new System.Windows.Forms.ComboBox();
            this.chkAskForExceptionDetails = new System.Windows.Forms.CheckBox();
            this.chkEnableHotkeys = new System.Windows.Forms.CheckBox();
            this.groupAutoLearn = new System.Windows.Forms.GroupBox();
            this.layoutAutoLearn = new System.Windows.Forms.TableLayoutPanel();
            this.chkAutoLearnAskInbound = new System.Windows.Forms.CheckBox();
            this.chkAutoLearnPasswordEveryAllow = new System.Windows.Forms.CheckBox();
            this.groupSettingsProtection = new System.Windows.Forms.GroupBox();
            this.layoutSettingsProtection = new System.Windows.Forms.TableLayoutPanel();
            this.chkRequireAdminForChanges = new System.Windows.Forms.CheckBox();
            this.chkChangePassword = new System.Windows.Forms.CheckBox();
            this.label7 = new System.Windows.Forms.Label();
            this.txtPassword = new System.Windows.Forms.TextBox();
            this.label8 = new System.Windows.Forms.Label();
            this.txtPasswordAgain = new System.Windows.Forms.TextBox();
            this.label9 = new System.Windows.Forms.Label();
            this.groupNetworkProtection = new System.Windows.Forms.GroupBox();
            this.layoutNetworkProtection = new System.Windows.Forms.TableLayoutPanel();
            this.chkBootTimeBlock = new System.Windows.Forms.CheckBox();
            this.chkLockHostsFile = new System.Windows.Forms.CheckBox();
            this.chkDisplayOffBlock = new System.Windows.Forms.CheckBox();
            this.chkEnableBlocklists = new System.Windows.Forms.CheckBox();
            this.chkBlockMalwarePorts = new System.Windows.Forms.CheckBox();
            this.chkHostsBlocklist = new System.Windows.Forms.CheckBox();
            this.tabControl1 = new System.Windows.Forms.TabControl();
            this.tabPage4 = new System.Windows.Forms.TabPage();
            this.layoutMaintenance = new System.Windows.Forms.TableLayoutPanel();
            this.groupBackup = new System.Windows.Forms.GroupBox();
            this.layoutBackup = new System.Windows.Forms.TableLayoutPanel();
            this.lblBackupNote = new System.Windows.Forms.Label();
            this.btnExport = new System.Windows.Forms.Button();
            this.btnImport = new System.Windows.Forms.Button();
            this.groupUpdates = new System.Windows.Forms.GroupBox();
            this.layoutUpdates = new System.Windows.Forms.TableLayoutPanel();
            this.chkAutoUpdateCheck = new System.Windows.Forms.CheckBox();
            this.btnUpdate = new System.Windows.Forms.Button();
            this.groupAbout = new System.Windows.Forms.GroupBox();
            this.layoutAbout = new System.Windows.Forms.TableLayoutPanel();
            this.lblVersion = new System.Windows.Forms.Label();
            this.label12 = new System.Windows.Forms.Label();
            this.label6 = new System.Windows.Forms.Label();
            this.lblAboutHomepageLink = new System.Windows.Forms.LinkLabel();
            this.lblLinkLicense = new System.Windows.Forms.LinkLabel();
            this.lblLinkAttributions = new System.Windows.Forms.LinkLabel();
            this.groupHelp = new System.Windows.Forms.GroupBox();
            this.layoutHelp = new System.Windows.Forms.TableLayoutPanel();
            this.btnFaq = new System.Windows.Forms.Button();
            this.btnGithub = new System.Windows.Forms.Button();
            this.sfd = new System.Windows.Forms.SaveFileDialog();
            this.ofd = new System.Windows.Forms.OpenFileDialog();
            this.tabPage3.SuspendLayout();
            this.tabPage2.SuspendLayout();
            this.tabControl1.SuspendLayout();
            this.tabPage1.SuspendLayout();
            this.layoutGeneral.SuspendLayout();
            this.groupInterface.SuspendLayout();
            this.layoutInterface.SuspendLayout();
            this.groupAutoLearn.SuspendLayout();
            this.layoutAutoLearn.SuspendLayout();
            this.groupSettingsProtection.SuspendLayout();
            this.layoutSettingsProtection.SuspendLayout();
            this.groupNetworkProtection.SuspendLayout();
            this.layoutNetworkProtection.SuspendLayout();
            this.tabPage4.SuspendLayout();
            this.layoutMaintenance.SuspendLayout();
            this.groupBackup.SuspendLayout();
            this.layoutBackup.SuspendLayout();
            this.groupUpdates.SuspendLayout();
            this.layoutUpdates.SuspendLayout();
            this.groupAbout.SuspendLayout();
            this.layoutAbout.SuspendLayout();
            this.groupHelp.SuspendLayout();
            this.layoutHelp.SuspendLayout();
            this.SuspendLayout();
            // 
            // btnCancel
            // 
            resources.ApplyResources(this.btnCancel, "btnCancel");
            this.btnCancel.DialogResult = System.Windows.Forms.DialogResult.Cancel;
            this.btnCancel.Name = "btnCancel";
            this.btnCancel.UseVisualStyleBackColor = true;
            this.btnCancel.Click += new System.EventHandler(this.btnCancel_Click);
            // 
            // btnOK
            // 
            resources.ApplyResources(this.btnOK, "btnOK");
            this.btnOK.Name = "btnOK";
            this.btnOK.UseVisualStyleBackColor = true;
            this.btnOK.Click += new System.EventHandler(this.btnOK_Click);
            // 
            // tabPage3
            // 
            this.tabPage3.Controls.Add(this.txtExceptionListFilter);
            this.tabPage3.Controls.Add(this.btnAppRemoveAll);
            this.tabPage3.Controls.Add(this.btnAppAutoDetect);
            this.tabPage3.Controls.Add(this.label3);
            this.tabPage3.Controls.Add(this.btnAppRemove);
            this.tabPage3.Controls.Add(this.btnAppModify);
            this.tabPage3.Controls.Add(this.btnAppAdd);
            this.tabPage3.Controls.Add(this.listApplications);
            this.tabPage3.Controls.Add(this.label4);
            resources.ApplyResources(this.tabPage3, "tabPage3");
            this.tabPage3.Name = "tabPage3";
            this.tabPage3.UseVisualStyleBackColor = true;
            // 
            // txtExceptionListFilter
            // 
            resources.ApplyResources(this.txtExceptionListFilter, "txtExceptionListFilter");
            this.txtExceptionListFilter.Name = "txtExceptionListFilter";
            this.txtExceptionListFilter.TextChanged += new System.EventHandler(this.txtExceptionListFilter_TextChanged);
            // 
            // btnAppRemoveAll
            // 
            resources.ApplyResources(this.btnAppRemoveAll, "btnAppRemoveAll");
            this.btnAppRemoveAll.Name = "btnAppRemoveAll";
            this.btnAppRemoveAll.UseVisualStyleBackColor = true;
            this.btnAppRemoveAll.Click += new System.EventHandler(this.btnAppRemoveAll_Click);
            // 
            // btnAppAutoDetect
            // 
            resources.ApplyResources(this.btnAppAutoDetect, "btnAppAutoDetect");
            this.btnAppAutoDetect.Name = "btnAppAutoDetect";
            this.btnAppAutoDetect.UseVisualStyleBackColor = true;
            this.btnAppAutoDetect.Click += new System.EventHandler(this.btnAppAutoDetect_Click);
            // 
            // label3
            // 
            resources.ApplyResources(this.label3, "label3");
            this.label3.Name = "label3";
            // 
            // btnAppRemove
            // 
            resources.ApplyResources(this.btnAppRemove, "btnAppRemove");
            this.btnAppRemove.Name = "btnAppRemove";
            this.btnAppRemove.UseVisualStyleBackColor = true;
            this.btnAppRemove.Click += new System.EventHandler(this.btnAppRemove_Click);
            // 
            // btnAppModify
            // 
            resources.ApplyResources(this.btnAppModify, "btnAppModify");
            this.btnAppModify.Name = "btnAppModify";
            this.btnAppModify.UseVisualStyleBackColor = true;
            this.btnAppModify.Click += new System.EventHandler(this.btnAppModify_Click);
            // 
            // btnAppAdd
            // 
            resources.ApplyResources(this.btnAppAdd, "btnAppAdd");
            this.btnAppAdd.Name = "btnAppAdd";
            this.btnAppAdd.UseVisualStyleBackColor = true;
            this.btnAppAdd.Click += new System.EventHandler(this.btnAppAdd_Click);
            // 
            // listApplications
            // 
            resources.ApplyResources(this.listApplications, "listApplications");
            this.listApplications.Columns.AddRange(new System.Windows.Forms.ColumnHeader[] {
            this.columnApp,
            this.columnType,
            this.columnDetails,
            this.columnLastModified});
            this.listApplications.FullRowSelect = true;
            this.listApplications.GridLines = true;
            this.listApplications.HideSelection = false;
            this.listApplications.Name = "listApplications";
            this.listApplications.SmallImageList = this.IconList;
            this.listApplications.UseCompatibleStateImageBehavior = false;
            this.listApplications.View = System.Windows.Forms.View.Details;
            this.listApplications.VirtualMode = true;
            this.listApplications.ColumnClick += new System.Windows.Forms.ColumnClickEventHandler(this.listApplications_ColumnClick);
            this.listApplications.RetrieveVirtualItem += new System.Windows.Forms.RetrieveVirtualItemEventHandler(this.listApplications_RetrieveVirtualItem);
            this.listApplications.SelectedIndexChanged += new System.EventHandler(this.listApplications_SelectedIndexChanged);
            this.listApplications.VirtualItemsSelectionRangeChanged += new System.Windows.Forms.ListViewVirtualItemsSelectionRangeChangedEventHandler(this.listApplications_VirtualItemsSelectionRangeChanged);
            this.listApplications.DoubleClick += new System.EventHandler(this.listApplications_DoubleClick);
            // 
            // columnApp
            // 
            this.columnApp.Tag = "colApplication";
            resources.ApplyResources(this.columnApp, "columnApp");
            // 
            // columnType
            // 
            this.columnType.Tag = "colType";
            resources.ApplyResources(this.columnType, "columnType");
            // 
            // columnDetails
            // 
            this.columnDetails.Tag = "colDetails";
            resources.ApplyResources(this.columnDetails, "columnDetails");
            // 
            // columnLastModified
            // 
            this.columnLastModified.Tag = "colLastModified";
            resources.ApplyResources(this.columnLastModified, "columnLastModified");
            // 
            // IconList
            // 
            this.IconList.ColorDepth = System.Windows.Forms.ColorDepth.Depth32Bit;
            resources.ApplyResources(this.IconList, "IconList");
            this.IconList.TransparentColor = System.Drawing.Color.Transparent;
            // 
            // label4
            // 
            resources.ApplyResources(this.label4, "label4");
            this.label4.Name = "label4";
            // 
            // tabPage2
            // 
            this.tabPage2.Controls.Add(this.label5);
            this.tabPage2.Controls.Add(this.label2);
            this.tabPage2.Controls.Add(this.label1);
            this.tabPage2.Controls.Add(this.listOptionalGlobalProfiles);
            this.tabPage2.Controls.Add(this.listRecommendedGlobalProfiles);
            resources.ApplyResources(this.tabPage2, "tabPage2");
            this.tabPage2.Name = "tabPage2";
            this.tabPage2.UseVisualStyleBackColor = true;
            // 
            // label5
            // 
            resources.ApplyResources(this.label5, "label5");
            this.label5.Name = "label5";
            // 
            // label2
            // 
            resources.ApplyResources(this.label2, "label2");
            this.label2.Name = "label2";
            // 
            // label1
            // 
            resources.ApplyResources(this.label1, "label1");
            this.label1.Name = "label1";
            // 
            // listOptionalGlobalProfiles
            // 
            resources.ApplyResources(this.listOptionalGlobalProfiles, "listOptionalGlobalProfiles");
            this.listOptionalGlobalProfiles.CheckOnClick = true;
            this.listOptionalGlobalProfiles.FormattingEnabled = true;
            this.listOptionalGlobalProfiles.Name = "listOptionalGlobalProfiles";
            this.listOptionalGlobalProfiles.Sorted = true;
            this.listOptionalGlobalProfiles.ItemCheck += new System.Windows.Forms.ItemCheckEventHandler(this.listOptionalGlobalProfiles_ItemCheck);
            // 
            // listRecommendedGlobalProfiles
            // 
            resources.ApplyResources(this.listRecommendedGlobalProfiles, "listRecommendedGlobalProfiles");
            this.listRecommendedGlobalProfiles.CheckOnClick = true;
            this.listRecommendedGlobalProfiles.FormattingEnabled = true;
            this.listRecommendedGlobalProfiles.Name = "listRecommendedGlobalProfiles";
            this.listRecommendedGlobalProfiles.Sorted = true;
            this.listRecommendedGlobalProfiles.ItemCheck += new System.Windows.Forms.ItemCheckEventHandler(this.listRecommendedGlobalProfiles_ItemCheck);
            // 
            // tabPage1
            // 
            resources.ApplyResources(this.tabPage1, "tabPage1");
            this.tabPage1.AutoScroll = true;
            this.tabPage1.Controls.Add(this.layoutGeneral);
            this.tabPage1.Name = "tabPage1";
            this.tabPage1.Padding = new System.Windows.Forms.Padding(6, 8, 6, 8);
            this.tabPage1.UseVisualStyleBackColor = true;
            // 
            // layoutGeneral
            // 
            resources.ApplyResources(this.layoutGeneral, "layoutGeneral");
            this.layoutGeneral.AutoSize = true;
            this.layoutGeneral.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.layoutGeneral.ColumnCount = 2;
            this.layoutGeneral.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle(System.Windows.Forms.SizeType.Percent, 50F));
            this.layoutGeneral.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle(System.Windows.Forms.SizeType.Percent, 50F));
            this.layoutGeneral.Controls.Add(this.groupInterface, 0, 0);
            this.layoutGeneral.Controls.Add(this.groupAutoLearn, 1, 0);
            this.layoutGeneral.Controls.Add(this.groupSettingsProtection, 0, 1);
            this.layoutGeneral.Controls.Add(this.groupNetworkProtection, 1, 1);
            this.layoutGeneral.Dock = System.Windows.Forms.DockStyle.Top;
            this.layoutGeneral.Name = "layoutGeneral";
            this.layoutGeneral.RowCount = 2;
            this.layoutGeneral.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutGeneral.RowStyles.Add(new System.Windows.Forms.RowStyle());
            // 
            // groupInterface
            // 
            resources.ApplyResources(this.groupInterface, "groupInterface");
            this.groupInterface.AutoSize = true;
            this.groupInterface.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.groupInterface.Controls.Add(this.layoutInterface);
            this.groupInterface.Dock = System.Windows.Forms.DockStyle.Fill;
            this.groupInterface.Margin = new System.Windows.Forms.Padding(6, 4, 6, 4);
            this.groupInterface.Name = "groupInterface";
            this.groupInterface.Padding = new System.Windows.Forms.Padding(8, 5, 8, 4);
            this.groupInterface.TabStop = false;
            // 
            // layoutInterface
            // 
            resources.ApplyResources(this.layoutInterface, "layoutInterface");
            this.layoutInterface.AutoSize = true;
            this.layoutInterface.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.layoutInterface.ColumnCount = 2;
            this.layoutInterface.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle());
            this.layoutInterface.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle(System.Windows.Forms.SizeType.Percent, 100F));
            this.layoutInterface.Controls.Add(this.label11, 0, 0);
            this.layoutInterface.Controls.Add(this.comboLanguages, 1, 0);
            this.layoutInterface.Controls.Add(this.label13, 0, 1);
            this.layoutInterface.Controls.Add(this.comboUiTheme, 1, 1);
            this.layoutInterface.Controls.Add(this.chkAskForExceptionDetails, 0, 2);
            this.layoutInterface.Controls.Add(this.chkEnableHotkeys, 0, 3);
            this.layoutInterface.Dock = System.Windows.Forms.DockStyle.Top;
            this.layoutInterface.Name = "layoutInterface";
            this.layoutInterface.RowCount = 4;
            this.layoutInterface.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutInterface.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutInterface.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutInterface.RowStyles.Add(new System.Windows.Forms.RowStyle());
            // 
            // label11
            // 
            resources.ApplyResources(this.label11, "label11");
            this.label11.AutoSize = true;
            this.label11.Dock = System.Windows.Forms.DockStyle.Fill;
            this.label11.Name = "label11";
            this.label11.TextAlign = System.Drawing.ContentAlignment.MiddleLeft;
            // 
            // comboLanguages
            // 
            resources.ApplyResources(this.comboLanguages, "comboLanguages");
            this.comboLanguages.Dock = System.Windows.Forms.DockStyle.Fill;
            this.comboLanguages.DropDownStyle = System.Windows.Forms.ComboBoxStyle.DropDownList;
            this.comboLanguages.FormattingEnabled = true;
            this.comboLanguages.Name = "comboLanguages";
            // 
            // label13
            // 
            resources.ApplyResources(this.label13, "label13");
            this.label13.AutoSize = true;
            this.label13.Dock = System.Windows.Forms.DockStyle.Fill;
            this.label13.Name = "label13";
            this.label13.TextAlign = System.Drawing.ContentAlignment.MiddleLeft;
            // 
            // comboUiTheme
            // 
            resources.ApplyResources(this.comboUiTheme, "comboUiTheme");
            this.comboUiTheme.Dock = System.Windows.Forms.DockStyle.Fill;
            this.comboUiTheme.DropDownStyle = System.Windows.Forms.ComboBoxStyle.DropDownList;
            this.comboUiTheme.FormattingEnabled = true;
            this.comboUiTheme.Name = "comboUiTheme";
            // 
            // chkAskForExceptionDetails
            // 
            resources.ApplyResources(this.chkAskForExceptionDetails, "chkAskForExceptionDetails");
            this.layoutInterface.SetColumnSpan(this.chkAskForExceptionDetails, 2);
            this.chkAskForExceptionDetails.AutoSize = true;
            this.chkAskForExceptionDetails.Dock = System.Windows.Forms.DockStyle.Fill;
            this.chkAskForExceptionDetails.Name = "chkAskForExceptionDetails";
            this.chkAskForExceptionDetails.UseVisualStyleBackColor = true;
            // 
            // chkEnableHotkeys
            // 
            resources.ApplyResources(this.chkEnableHotkeys, "chkEnableHotkeys");
            this.layoutInterface.SetColumnSpan(this.chkEnableHotkeys, 2);
            this.chkEnableHotkeys.AutoSize = true;
            this.chkEnableHotkeys.Dock = System.Windows.Forms.DockStyle.Fill;
            this.chkEnableHotkeys.Name = "chkEnableHotkeys";
            this.chkEnableHotkeys.UseVisualStyleBackColor = true;
            // 
            // groupAutoLearn
            // 
            resources.ApplyResources(this.groupAutoLearn, "groupAutoLearn");
            this.groupAutoLearn.AutoSize = true;
            this.groupAutoLearn.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.groupAutoLearn.Controls.Add(this.layoutAutoLearn);
            this.groupAutoLearn.Dock = System.Windows.Forms.DockStyle.Fill;
            this.groupAutoLearn.Margin = new System.Windows.Forms.Padding(6, 4, 6, 4);
            this.groupAutoLearn.Name = "groupAutoLearn";
            this.groupAutoLearn.Padding = new System.Windows.Forms.Padding(8, 5, 8, 4);
            this.groupAutoLearn.TabStop = false;
            // 
            // layoutAutoLearn
            // 
            resources.ApplyResources(this.layoutAutoLearn, "layoutAutoLearn");
            this.layoutAutoLearn.AutoSize = true;
            this.layoutAutoLearn.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.layoutAutoLearn.ColumnCount = 1;
            this.layoutAutoLearn.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle(System.Windows.Forms.SizeType.Percent, 100F));
            this.layoutAutoLearn.Controls.Add(this.chkAutoLearnAskInbound, 0, 0);
            this.layoutAutoLearn.Controls.Add(this.chkAutoLearnPasswordEveryAllow, 0, 1);
            this.layoutAutoLearn.Dock = System.Windows.Forms.DockStyle.Top;
            this.layoutAutoLearn.Name = "layoutAutoLearn";
            this.layoutAutoLearn.RowCount = 2;
            this.layoutAutoLearn.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutAutoLearn.RowStyles.Add(new System.Windows.Forms.RowStyle());
            // 
            // chkAutoLearnAskInbound
            // 
            resources.ApplyResources(this.chkAutoLearnAskInbound, "chkAutoLearnAskInbound");
            this.chkAutoLearnAskInbound.AutoSize = true;
            this.chkAutoLearnAskInbound.Dock = System.Windows.Forms.DockStyle.Fill;
            this.chkAutoLearnAskInbound.Name = "chkAutoLearnAskInbound";
            this.chkAutoLearnAskInbound.UseVisualStyleBackColor = true;
            // 
            // chkAutoLearnPasswordEveryAllow
            // 
            resources.ApplyResources(this.chkAutoLearnPasswordEveryAllow, "chkAutoLearnPasswordEveryAllow");
            this.chkAutoLearnPasswordEveryAllow.AutoSize = true;
            this.chkAutoLearnPasswordEveryAllow.Dock = System.Windows.Forms.DockStyle.Fill;
            this.chkAutoLearnPasswordEveryAllow.Name = "chkAutoLearnPasswordEveryAllow";
            this.chkAutoLearnPasswordEveryAllow.UseVisualStyleBackColor = true;
            // 
            // groupSettingsProtection
            // 
            resources.ApplyResources(this.groupSettingsProtection, "groupSettingsProtection");
            this.groupSettingsProtection.AutoSize = true;
            this.groupSettingsProtection.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.groupSettingsProtection.Controls.Add(this.layoutSettingsProtection);
            this.groupSettingsProtection.Dock = System.Windows.Forms.DockStyle.Fill;
            this.groupSettingsProtection.Margin = new System.Windows.Forms.Padding(6, 4, 6, 4);
            this.groupSettingsProtection.Name = "groupSettingsProtection";
            this.groupSettingsProtection.Padding = new System.Windows.Forms.Padding(8, 5, 8, 4);
            this.groupSettingsProtection.TabStop = false;
            // 
            // layoutSettingsProtection
            // 
            resources.ApplyResources(this.layoutSettingsProtection, "layoutSettingsProtection");
            this.layoutSettingsProtection.AutoSize = true;
            this.layoutSettingsProtection.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.layoutSettingsProtection.ColumnCount = 2;
            this.layoutSettingsProtection.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle());
            this.layoutSettingsProtection.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle(System.Windows.Forms.SizeType.Percent, 100F));
            this.layoutSettingsProtection.Controls.Add(this.chkRequireAdminForChanges, 0, 0);
            this.layoutSettingsProtection.Controls.Add(this.chkChangePassword, 0, 1);
            this.layoutSettingsProtection.Controls.Add(this.label7, 0, 2);
            this.layoutSettingsProtection.Controls.Add(this.txtPassword, 1, 2);
            this.layoutSettingsProtection.Controls.Add(this.label8, 0, 3);
            this.layoutSettingsProtection.Controls.Add(this.txtPasswordAgain, 1, 3);
            this.layoutSettingsProtection.Controls.Add(this.label9, 0, 4);
            this.layoutSettingsProtection.Dock = System.Windows.Forms.DockStyle.Top;
            this.layoutSettingsProtection.Name = "layoutSettingsProtection";
            this.layoutSettingsProtection.RowCount = 5;
            this.layoutSettingsProtection.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutSettingsProtection.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutSettingsProtection.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutSettingsProtection.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutSettingsProtection.RowStyles.Add(new System.Windows.Forms.RowStyle());
            // 
            // chkRequireAdminForChanges
            // 
            resources.ApplyResources(this.chkRequireAdminForChanges, "chkRequireAdminForChanges");
            this.layoutSettingsProtection.SetColumnSpan(this.chkRequireAdminForChanges, 2);
            this.chkRequireAdminForChanges.AutoSize = true;
            this.chkRequireAdminForChanges.Dock = System.Windows.Forms.DockStyle.Fill;
            this.chkRequireAdminForChanges.Name = "chkRequireAdminForChanges";
            this.chkRequireAdminForChanges.UseVisualStyleBackColor = true;
            // 
            // chkChangePassword
            // 
            resources.ApplyResources(this.chkChangePassword, "chkChangePassword");
            this.layoutSettingsProtection.SetColumnSpan(this.chkChangePassword, 2);
            this.chkChangePassword.AutoSize = true;
            this.chkChangePassword.Dock = System.Windows.Forms.DockStyle.Fill;
            this.chkChangePassword.Name = "chkChangePassword";
            this.chkChangePassword.UseVisualStyleBackColor = true;
            this.chkChangePassword.CheckedChanged += new System.EventHandler(this.chkEnablePassword_CheckedChanged);
            // 
            // label7
            // 
            resources.ApplyResources(this.label7, "label7");
            this.label7.AutoSize = true;
            this.label7.Dock = System.Windows.Forms.DockStyle.Fill;
            this.label7.Name = "label7";
            this.label7.TextAlign = System.Drawing.ContentAlignment.MiddleLeft;
            // 
            // txtPassword
            // 
            resources.ApplyResources(this.txtPassword, "txtPassword");
            this.txtPassword.Dock = System.Windows.Forms.DockStyle.Fill;
            this.txtPassword.Enabled = false;
            this.txtPassword.Name = "txtPassword";
            this.txtPassword.UseSystemPasswordChar = true;
            // 
            // label8
            // 
            resources.ApplyResources(this.label8, "label8");
            this.label8.AutoSize = true;
            this.label8.Dock = System.Windows.Forms.DockStyle.Fill;
            this.label8.Name = "label8";
            this.label8.TextAlign = System.Drawing.ContentAlignment.MiddleLeft;
            // 
            // txtPasswordAgain
            // 
            resources.ApplyResources(this.txtPasswordAgain, "txtPasswordAgain");
            this.txtPasswordAgain.Dock = System.Windows.Forms.DockStyle.Fill;
            this.txtPasswordAgain.Enabled = false;
            this.txtPasswordAgain.Name = "txtPasswordAgain";
            this.txtPasswordAgain.UseSystemPasswordChar = true;
            // 
            // label9
            // 
            resources.ApplyResources(this.label9, "label9");
            this.layoutSettingsProtection.SetColumnSpan(this.label9, 2);
            this.label9.AutoSize = true;
            this.label9.Dock = System.Windows.Forms.DockStyle.Fill;
            this.label9.Margin = new System.Windows.Forms.Padding(3, 3, 3, 5);
            this.label9.Name = "label9";
            // 
            // groupNetworkProtection
            // 
            resources.ApplyResources(this.groupNetworkProtection, "groupNetworkProtection");
            this.groupNetworkProtection.AutoSize = true;
            this.groupNetworkProtection.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.groupNetworkProtection.Controls.Add(this.layoutNetworkProtection);
            this.groupNetworkProtection.Dock = System.Windows.Forms.DockStyle.Fill;
            this.groupNetworkProtection.Margin = new System.Windows.Forms.Padding(6, 4, 6, 4);
            this.groupNetworkProtection.Name = "groupNetworkProtection";
            this.groupNetworkProtection.Padding = new System.Windows.Forms.Padding(8, 5, 8, 4);
            this.groupNetworkProtection.TabStop = false;
            // 
            // layoutNetworkProtection
            // 
            resources.ApplyResources(this.layoutNetworkProtection, "layoutNetworkProtection");
            this.layoutNetworkProtection.AutoSize = true;
            this.layoutNetworkProtection.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.layoutNetworkProtection.ColumnCount = 1;
            this.layoutNetworkProtection.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle(System.Windows.Forms.SizeType.Percent, 100F));
            this.layoutNetworkProtection.Controls.Add(this.chkBootTimeBlock, 0, 0);
            this.layoutNetworkProtection.Controls.Add(this.chkLockHostsFile, 0, 1);
            this.layoutNetworkProtection.Controls.Add(this.chkDisplayOffBlock, 0, 2);
            this.layoutNetworkProtection.Controls.Add(this.chkEnableBlocklists, 0, 3);
            this.layoutNetworkProtection.Controls.Add(this.chkBlockMalwarePorts, 0, 4);
            this.layoutNetworkProtection.Controls.Add(this.chkHostsBlocklist, 0, 5);
            this.layoutNetworkProtection.Dock = System.Windows.Forms.DockStyle.Top;
            this.layoutNetworkProtection.Name = "layoutNetworkProtection";
            this.layoutNetworkProtection.RowCount = 6;
            this.layoutNetworkProtection.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutNetworkProtection.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutNetworkProtection.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutNetworkProtection.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutNetworkProtection.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutNetworkProtection.RowStyles.Add(new System.Windows.Forms.RowStyle());
            // 
            // chkBootTimeBlock
            // 
            resources.ApplyResources(this.chkBootTimeBlock, "chkBootTimeBlock");
            this.chkBootTimeBlock.AutoSize = true;
            this.chkBootTimeBlock.Dock = System.Windows.Forms.DockStyle.Fill;
            this.chkBootTimeBlock.Name = "chkBootTimeBlock";
            this.chkBootTimeBlock.UseVisualStyleBackColor = true;
            // 
            // chkLockHostsFile
            // 
            resources.ApplyResources(this.chkLockHostsFile, "chkLockHostsFile");
            this.chkLockHostsFile.AutoSize = true;
            this.chkLockHostsFile.Dock = System.Windows.Forms.DockStyle.Fill;
            this.chkLockHostsFile.Name = "chkLockHostsFile";
            this.chkLockHostsFile.UseVisualStyleBackColor = true;
            // 
            // chkDisplayOffBlock
            // 
            resources.ApplyResources(this.chkDisplayOffBlock, "chkDisplayOffBlock");
            this.chkDisplayOffBlock.AutoSize = true;
            this.chkDisplayOffBlock.Dock = System.Windows.Forms.DockStyle.Fill;
            this.chkDisplayOffBlock.Name = "chkDisplayOffBlock";
            this.chkDisplayOffBlock.UseVisualStyleBackColor = true;
            // 
            // chkEnableBlocklists
            // 
            resources.ApplyResources(this.chkEnableBlocklists, "chkEnableBlocklists");
            this.chkEnableBlocklists.AutoSize = true;
            this.chkEnableBlocklists.Dock = System.Windows.Forms.DockStyle.Fill;
            this.chkEnableBlocklists.Name = "chkEnableBlocklists";
            this.chkEnableBlocklists.UseVisualStyleBackColor = true;
            this.chkEnableBlocklists.CheckedChanged += new System.EventHandler(this.chkEnableBlocklists_CheckedChanged);
            // 
            // chkBlockMalwarePorts
            // 
            resources.ApplyResources(this.chkBlockMalwarePorts, "chkBlockMalwarePorts");
            this.chkBlockMalwarePorts.AutoSize = true;
            this.chkBlockMalwarePorts.Dock = System.Windows.Forms.DockStyle.Fill;
            this.chkBlockMalwarePorts.Margin = new System.Windows.Forms.Padding(21, 3, 3, 3);
            this.chkBlockMalwarePorts.Name = "chkBlockMalwarePorts";
            this.chkBlockMalwarePorts.UseVisualStyleBackColor = true;
            // 
            // chkHostsBlocklist
            // 
            resources.ApplyResources(this.chkHostsBlocklist, "chkHostsBlocklist");
            this.chkHostsBlocklist.AutoSize = true;
            this.chkHostsBlocklist.Dock = System.Windows.Forms.DockStyle.Fill;
            this.chkHostsBlocklist.Margin = new System.Windows.Forms.Padding(21, 3, 3, 3);
            this.chkHostsBlocklist.Name = "chkHostsBlocklist";
            this.chkHostsBlocklist.UseVisualStyleBackColor = true;
            // 
            // tabControl1
            // 
            resources.ApplyResources(this.tabControl1, "tabControl1");
            this.tabControl1.Controls.Add(this.tabPage1);
            this.tabControl1.Controls.Add(this.tabPage3);
            this.tabControl1.Controls.Add(this.tabPage2);
            this.tabControl1.Controls.Add(this.tabPage4);
            this.tabControl1.Name = "tabControl1";
            this.tabControl1.SelectedIndex = 0;
            // 
            // tabPage4
            // 
            resources.ApplyResources(this.tabPage4, "tabPage4");
            this.tabPage4.AutoScroll = true;
            this.tabPage4.Controls.Add(this.layoutMaintenance);
            this.tabPage4.Name = "tabPage4";
            this.tabPage4.Padding = new System.Windows.Forms.Padding(6, 8, 6, 8);
            this.tabPage4.UseVisualStyleBackColor = true;
            // 
            // layoutMaintenance
            // 
            resources.ApplyResources(this.layoutMaintenance, "layoutMaintenance");
            this.layoutMaintenance.AutoSize = true;
            this.layoutMaintenance.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.layoutMaintenance.ColumnCount = 2;
            this.layoutMaintenance.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle(System.Windows.Forms.SizeType.Percent, 50F));
            this.layoutMaintenance.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle(System.Windows.Forms.SizeType.Percent, 50F));
            this.layoutMaintenance.Controls.Add(this.groupBackup, 0, 0);
            this.layoutMaintenance.Controls.Add(this.groupUpdates, 1, 0);
            this.layoutMaintenance.Controls.Add(this.groupAbout, 0, 1);
            this.layoutMaintenance.Controls.Add(this.groupHelp, 1, 1);
            this.layoutMaintenance.Dock = System.Windows.Forms.DockStyle.Top;
            this.layoutMaintenance.Name = "layoutMaintenance";
            this.layoutMaintenance.RowCount = 2;
            this.layoutMaintenance.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutMaintenance.RowStyles.Add(new System.Windows.Forms.RowStyle());
            // 
            // groupBackup
            // 
            resources.ApplyResources(this.groupBackup, "groupBackup");
            this.groupBackup.AutoSize = true;
            this.groupBackup.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.groupBackup.Controls.Add(this.layoutBackup);
            this.groupBackup.Dock = System.Windows.Forms.DockStyle.Fill;
            this.groupBackup.Margin = new System.Windows.Forms.Padding(6, 4, 6, 4);
            this.groupBackup.Name = "groupBackup";
            this.groupBackup.Padding = new System.Windows.Forms.Padding(8, 5, 8, 4);
            this.groupBackup.TabStop = false;
            // 
            // layoutBackup
            // 
            resources.ApplyResources(this.layoutBackup, "layoutBackup");
            this.layoutBackup.AutoSize = true;
            this.layoutBackup.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.layoutBackup.ColumnCount = 2;
            this.layoutBackup.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle(System.Windows.Forms.SizeType.Percent, 50F));
            this.layoutBackup.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle(System.Windows.Forms.SizeType.Percent, 50F));
            this.layoutBackup.Controls.Add(this.lblBackupNote, 0, 0);
            this.layoutBackup.Controls.Add(this.btnExport, 0, 1);
            this.layoutBackup.Controls.Add(this.btnImport, 1, 1);
            this.layoutBackup.Dock = System.Windows.Forms.DockStyle.Top;
            this.layoutBackup.Name = "layoutBackup";
            this.layoutBackup.RowCount = 2;
            this.layoutBackup.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutBackup.RowStyles.Add(new System.Windows.Forms.RowStyle());
            // 
            // lblBackupNote
            // 
            resources.ApplyResources(this.lblBackupNote, "lblBackupNote");
            this.layoutBackup.SetColumnSpan(this.lblBackupNote, 2);
            this.lblBackupNote.AutoSize = true;
            this.lblBackupNote.Dock = System.Windows.Forms.DockStyle.Fill;
            this.lblBackupNote.Margin = new System.Windows.Forms.Padding(3, 3, 3, 5);
            this.lblBackupNote.Name = "lblBackupNote";
            // 
            // btnExport
            // 
            resources.ApplyResources(this.btnExport, "btnExport");
            this.btnExport.Dock = System.Windows.Forms.DockStyle.Fill;
            this.btnExport.ImageAlign = System.Drawing.ContentAlignment.MiddleLeft;
            this.btnExport.Name = "btnExport";
            this.btnExport.Size = new System.Drawing.Size(127, 34);
            this.btnExport.TextImageRelation = System.Windows.Forms.TextImageRelation.ImageBeforeText;
            this.btnExport.UseVisualStyleBackColor = true;
            this.btnExport.Click += new System.EventHandler(this.btnExport_Click);
            // 
            // btnImport
            // 
            resources.ApplyResources(this.btnImport, "btnImport");
            this.btnImport.Dock = System.Windows.Forms.DockStyle.Fill;
            this.btnImport.ImageAlign = System.Drawing.ContentAlignment.MiddleLeft;
            this.btnImport.Name = "btnImport";
            this.btnImport.Size = new System.Drawing.Size(127, 34);
            this.btnImport.TextImageRelation = System.Windows.Forms.TextImageRelation.ImageBeforeText;
            this.btnImport.UseVisualStyleBackColor = true;
            this.btnImport.Click += new System.EventHandler(this.btnImport_Click);
            // 
            // groupUpdates
            // 
            resources.ApplyResources(this.groupUpdates, "groupUpdates");
            this.groupUpdates.AutoSize = true;
            this.groupUpdates.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.groupUpdates.Controls.Add(this.layoutUpdates);
            this.groupUpdates.Dock = System.Windows.Forms.DockStyle.Fill;
            this.groupUpdates.Margin = new System.Windows.Forms.Padding(6, 4, 6, 4);
            this.groupUpdates.Name = "groupUpdates";
            this.groupUpdates.Padding = new System.Windows.Forms.Padding(8, 5, 8, 4);
            this.groupUpdates.TabStop = false;
            // 
            // layoutUpdates
            // 
            resources.ApplyResources(this.layoutUpdates, "layoutUpdates");
            this.layoutUpdates.AutoSize = true;
            this.layoutUpdates.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.layoutUpdates.ColumnCount = 2;
            this.layoutUpdates.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle(System.Windows.Forms.SizeType.Percent, 60F));
            this.layoutUpdates.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle(System.Windows.Forms.SizeType.Percent, 40F));
            this.layoutUpdates.Controls.Add(this.chkAutoUpdateCheck, 0, 0);
            this.layoutUpdates.Controls.Add(this.btnUpdate, 0, 1);
            this.layoutUpdates.Dock = System.Windows.Forms.DockStyle.Top;
            this.layoutUpdates.Name = "layoutUpdates";
            this.layoutUpdates.RowCount = 2;
            this.layoutUpdates.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutUpdates.RowStyles.Add(new System.Windows.Forms.RowStyle());
            // 
            // chkAutoUpdateCheck
            // 
            resources.ApplyResources(this.chkAutoUpdateCheck, "chkAutoUpdateCheck");
            this.layoutUpdates.SetColumnSpan(this.chkAutoUpdateCheck, 2);
            this.chkAutoUpdateCheck.AutoSize = true;
            this.chkAutoUpdateCheck.Dock = System.Windows.Forms.DockStyle.Fill;
            this.chkAutoUpdateCheck.Name = "chkAutoUpdateCheck";
            this.chkAutoUpdateCheck.UseVisualStyleBackColor = true;
            // 
            // btnUpdate
            // 
            resources.ApplyResources(this.btnUpdate, "btnUpdate");
            this.btnUpdate.Dock = System.Windows.Forms.DockStyle.Fill;
            this.btnUpdate.ImageAlign = System.Drawing.ContentAlignment.MiddleLeft;
            this.btnUpdate.Name = "btnUpdate";
            this.btnUpdate.Size = new System.Drawing.Size(127, 34);
            this.btnUpdate.TextImageRelation = System.Windows.Forms.TextImageRelation.ImageBeforeText;
            this.btnUpdate.UseVisualStyleBackColor = true;
            this.btnUpdate.Click += new System.EventHandler(this.btnUpdate_Click);
            // 
            // groupAbout
            // 
            resources.ApplyResources(this.groupAbout, "groupAbout");
            this.groupAbout.AutoSize = true;
            this.groupAbout.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.groupAbout.Controls.Add(this.layoutAbout);
            this.groupAbout.Dock = System.Windows.Forms.DockStyle.Fill;
            this.groupAbout.Margin = new System.Windows.Forms.Padding(6, 4, 6, 4);
            this.groupAbout.Name = "groupAbout";
            this.groupAbout.Padding = new System.Windows.Forms.Padding(8, 5, 8, 4);
            this.groupAbout.TabStop = false;
            // 
            // layoutAbout
            // 
            resources.ApplyResources(this.layoutAbout, "layoutAbout");
            this.layoutAbout.AutoSize = true;
            this.layoutAbout.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.layoutAbout.ColumnCount = 2;
            this.layoutAbout.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle());
            this.layoutAbout.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle(System.Windows.Forms.SizeType.Percent, 100F));
            this.layoutAbout.Controls.Add(this.lblVersion, 0, 0);
            this.layoutAbout.Controls.Add(this.label12, 0, 1);
            this.layoutAbout.Controls.Add(this.label6, 0, 2);
            this.layoutAbout.Controls.Add(this.lblAboutHomepageLink, 0, 3);
            this.layoutAbout.Controls.Add(this.lblLinkLicense, 0, 4);
            this.layoutAbout.Controls.Add(this.lblLinkAttributions, 1, 4);
            this.layoutAbout.Dock = System.Windows.Forms.DockStyle.Top;
            this.layoutAbout.Name = "layoutAbout";
            this.layoutAbout.RowCount = 5;
            this.layoutAbout.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutAbout.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutAbout.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutAbout.RowStyles.Add(new System.Windows.Forms.RowStyle());
            this.layoutAbout.RowStyles.Add(new System.Windows.Forms.RowStyle());
            // 
            // lblVersion
            // 
            resources.ApplyResources(this.lblVersion, "lblVersion");
            this.layoutAbout.SetColumnSpan(this.lblVersion, 2);
            this.lblVersion.AutoSize = true;
            this.lblVersion.Dock = System.Windows.Forms.DockStyle.Fill;
            this.lblVersion.Margin = new System.Windows.Forms.Padding(3, 3, 3, 5);
            this.lblVersion.Name = "lblVersion";
            // 
            // label12
            // 
            resources.ApplyResources(this.label12, "label12");
            this.layoutAbout.SetColumnSpan(this.label12, 2);
            this.label12.AutoSize = true;
            this.label12.Dock = System.Windows.Forms.DockStyle.Fill;
            this.label12.Margin = new System.Windows.Forms.Padding(3, 3, 3, 5);
            this.label12.Name = "label12";
            // 
            // label6
            // 
            resources.ApplyResources(this.label6, "label6");
            this.layoutAbout.SetColumnSpan(this.label6, 2);
            this.label6.AutoSize = true;
            this.label6.Dock = System.Windows.Forms.DockStyle.Fill;
            this.label6.Margin = new System.Windows.Forms.Padding(3, 3, 3, 5);
            this.label6.Name = "label6";
            // 
            // lblAboutHomepageLink
            // 
            resources.ApplyResources(this.lblAboutHomepageLink, "lblAboutHomepageLink");
            this.layoutAbout.SetColumnSpan(this.lblAboutHomepageLink, 2);
            this.lblAboutHomepageLink.AutoSize = true;
            this.lblAboutHomepageLink.Dock = System.Windows.Forms.DockStyle.Fill;
            this.lblAboutHomepageLink.Margin = new System.Windows.Forms.Padding(3, 2, 3, 2);
            this.lblAboutHomepageLink.Name = "lblAboutHomepageLink";
            this.lblAboutHomepageLink.TabStop = true;
            this.lblAboutHomepageLink.LinkClicked += new System.Windows.Forms.LinkLabelLinkClickedEventHandler(this.lblAboutHomepageLink_LinkClicked);
            // 
            // lblLinkLicense
            // 
            resources.ApplyResources(this.lblLinkLicense, "lblLinkLicense");
            this.lblLinkLicense.AutoSize = true;
            this.lblLinkLicense.Dock = System.Windows.Forms.DockStyle.Fill;
            this.lblLinkLicense.Margin = new System.Windows.Forms.Padding(3, 2, 3, 2);
            this.lblLinkLicense.Name = "lblLinkLicense";
            this.lblLinkLicense.TabStop = true;
            this.lblLinkLicense.LinkClicked += new System.Windows.Forms.LinkLabelLinkClickedEventHandler(this.lblLinkLicense_LinkClicked);
            // 
            // lblLinkAttributions
            // 
            resources.ApplyResources(this.lblLinkAttributions, "lblLinkAttributions");
            this.lblLinkAttributions.AutoSize = true;
            this.lblLinkAttributions.Dock = System.Windows.Forms.DockStyle.Fill;
            this.lblLinkAttributions.Margin = new System.Windows.Forms.Padding(3, 2, 3, 2);
            this.lblLinkAttributions.Name = "lblLinkAttributions";
            this.lblLinkAttributions.TabStop = true;
            this.lblLinkAttributions.LinkClicked += new System.Windows.Forms.LinkLabelLinkClickedEventHandler(this.lblLinkAttributions_LinkClicked);
            // 
            // groupHelp
            // 
            resources.ApplyResources(this.groupHelp, "groupHelp");
            this.groupHelp.AutoSize = true;
            this.groupHelp.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.groupHelp.Controls.Add(this.layoutHelp);
            this.groupHelp.Dock = System.Windows.Forms.DockStyle.Fill;
            this.groupHelp.Margin = new System.Windows.Forms.Padding(6, 4, 6, 4);
            this.groupHelp.Name = "groupHelp";
            this.groupHelp.Padding = new System.Windows.Forms.Padding(8, 5, 8, 4);
            this.groupHelp.TabStop = false;
            // 
            // layoutHelp
            // 
            resources.ApplyResources(this.layoutHelp, "layoutHelp");
            this.layoutHelp.AutoSize = true;
            this.layoutHelp.AutoSizeMode = System.Windows.Forms.AutoSizeMode.GrowAndShrink;
            this.layoutHelp.ColumnCount = 2;
            this.layoutHelp.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle(System.Windows.Forms.SizeType.Percent, 60F));
            this.layoutHelp.ColumnStyles.Add(new System.Windows.Forms.ColumnStyle(System.Windows.Forms.SizeType.Percent, 40F));
            this.layoutHelp.Controls.Add(this.btnFaq, 0, 0);
            this.layoutHelp.Controls.Add(this.btnGithub, 1, 0);
            this.layoutHelp.Dock = System.Windows.Forms.DockStyle.Top;
            this.layoutHelp.Name = "layoutHelp";
            this.layoutHelp.RowCount = 1;
            this.layoutHelp.RowStyles.Add(new System.Windows.Forms.RowStyle());
            // 
            // btnFaq
            // 
            resources.ApplyResources(this.btnFaq, "btnFaq");
            this.btnFaq.Dock = System.Windows.Forms.DockStyle.Fill;
            this.btnFaq.ImageAlign = System.Drawing.ContentAlignment.MiddleLeft;
            this.btnFaq.Name = "btnFaq";
            this.btnFaq.Size = new System.Drawing.Size(127, 34);
            this.btnFaq.TextImageRelation = System.Windows.Forms.TextImageRelation.ImageBeforeText;
            this.btnFaq.UseVisualStyleBackColor = true;
            this.btnFaq.Click += new System.EventHandler(this.btnFaq_Click);
            // 
            // btnGithub
            // 
            resources.ApplyResources(this.btnGithub, "btnGithub");
            this.btnGithub.Dock = System.Windows.Forms.DockStyle.Fill;
            this.btnGithub.ImageAlign = System.Drawing.ContentAlignment.MiddleLeft;
            this.btnGithub.Name = "btnGithub";
            this.btnGithub.Size = new System.Drawing.Size(127, 34);
            this.btnGithub.TextImageRelation = System.Windows.Forms.TextImageRelation.ImageBeforeText;
            this.btnGithub.UseVisualStyleBackColor = true;
            this.btnGithub.Click += new System.EventHandler(this.btnGithub_Click);
            // 
            // sfd
            // 
            this.sfd.DefaultExt = "eclusa";
            // 
            // SettingsForm
            // 
            resources.ApplyResources(this, "$this");
            this.AutoScaleMode = System.Windows.Forms.AutoScaleMode.Font;
            this.Controls.Add(this.btnCancel);
            this.Controls.Add(this.btnOK);
            this.Controls.Add(this.tabControl1);
            this.KeyPreview = true;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.Name = "SettingsForm";
            this.FormClosing += new System.Windows.Forms.FormClosingEventHandler(this.SettingsForm_FormClosing);
            this.Load += new System.EventHandler(this.SettingsForm_Load);
            this.Shown += new System.EventHandler(this.SettingsForm_Shown);
            this.KeyDown += new System.Windows.Forms.KeyEventHandler(this.SettingsForm_KeyDown);
            this.tabPage3.ResumeLayout(false);
            this.tabPage3.PerformLayout();
            this.tabPage2.ResumeLayout(false);
            this.tabPage2.PerformLayout();
            this.layoutHelp.ResumeLayout(false);
            this.layoutHelp.PerformLayout();
            this.groupHelp.ResumeLayout(false);
            this.groupHelp.PerformLayout();
            this.layoutAbout.ResumeLayout(false);
            this.layoutAbout.PerformLayout();
            this.groupAbout.ResumeLayout(false);
            this.groupAbout.PerformLayout();
            this.layoutUpdates.ResumeLayout(false);
            this.layoutUpdates.PerformLayout();
            this.groupUpdates.ResumeLayout(false);
            this.groupUpdates.PerformLayout();
            this.layoutBackup.ResumeLayout(false);
            this.layoutBackup.PerformLayout();
            this.groupBackup.ResumeLayout(false);
            this.groupBackup.PerformLayout();
            this.layoutMaintenance.ResumeLayout(false);
            this.layoutMaintenance.PerformLayout();
            this.tabPage4.ResumeLayout(false);
            this.tabPage4.PerformLayout();
            this.layoutNetworkProtection.ResumeLayout(false);
            this.layoutNetworkProtection.PerformLayout();
            this.groupNetworkProtection.ResumeLayout(false);
            this.groupNetworkProtection.PerformLayout();
            this.layoutSettingsProtection.ResumeLayout(false);
            this.layoutSettingsProtection.PerformLayout();
            this.groupSettingsProtection.ResumeLayout(false);
            this.groupSettingsProtection.PerformLayout();
            this.layoutAutoLearn.ResumeLayout(false);
            this.layoutAutoLearn.PerformLayout();
            this.groupAutoLearn.ResumeLayout(false);
            this.groupAutoLearn.PerformLayout();
            this.layoutInterface.ResumeLayout(false);
            this.layoutInterface.PerformLayout();
            this.groupInterface.ResumeLayout(false);
            this.groupInterface.PerformLayout();
            this.layoutGeneral.ResumeLayout(false);
            this.layoutGeneral.PerformLayout();
            this.tabPage1.ResumeLayout(false);
            this.tabPage1.PerformLayout();
            this.tabControl1.ResumeLayout(false);
            this.ResumeLayout(false);

        }

        #endregion

        private System.Windows.Forms.Button btnCancel;
        private System.Windows.Forms.Button btnOK;
        private System.Windows.Forms.TabPage tabPage3;
        private System.Windows.Forms.Label label3;
        private System.Windows.Forms.Button btnAppRemove;
        private System.Windows.Forms.Button btnAppModify;
        private System.Windows.Forms.Button btnAppAdd;
        private System.Windows.Forms.ListView listApplications;
        private System.Windows.Forms.ColumnHeader columnApp;
        private System.Windows.Forms.ColumnHeader columnDetails;
        private System.Windows.Forms.Label label4;
        private System.Windows.Forms.TabPage tabPage2;
        private System.Windows.Forms.Label label5;
        private System.Windows.Forms.Label label2;
        private System.Windows.Forms.Label label1;
        private System.Windows.Forms.CheckedListBox listOptionalGlobalProfiles;
        private System.Windows.Forms.CheckedListBox listRecommendedGlobalProfiles;
        private System.Windows.Forms.TabPage tabPage1;
        private System.Windows.Forms.TabControl tabControl1;
        private System.Windows.Forms.SaveFileDialog sfd;
        private System.Windows.Forms.TabPage tabPage4;
        private System.Windows.Forms.Button btnAppAutoDetect;
        private System.Windows.Forms.ImageList IconList;
        private System.Windows.Forms.OpenFileDialog ofd;
        private System.Windows.Forms.Button btnAppRemoveAll;
        private System.Windows.Forms.TextBox txtExceptionListFilter;
        private System.Windows.Forms.ColumnHeader columnType;
        private System.Windows.Forms.ColumnHeader columnLastModified;
        private System.Windows.Forms.TableLayoutPanel layoutGeneral;
        private System.Windows.Forms.GroupBox groupInterface;
        private System.Windows.Forms.TableLayoutPanel layoutInterface;
        private System.Windows.Forms.Label label11;
        private System.Windows.Forms.ComboBox comboLanguages;
        private System.Windows.Forms.Label label13;
        private System.Windows.Forms.ComboBox comboUiTheme;
        private System.Windows.Forms.CheckBox chkAskForExceptionDetails;
        private System.Windows.Forms.CheckBox chkEnableHotkeys;
        private System.Windows.Forms.GroupBox groupAutoLearn;
        private System.Windows.Forms.TableLayoutPanel layoutAutoLearn;
        private System.Windows.Forms.CheckBox chkAutoLearnAskInbound;
        private System.Windows.Forms.CheckBox chkAutoLearnPasswordEveryAllow;
        private System.Windows.Forms.GroupBox groupSettingsProtection;
        private System.Windows.Forms.TableLayoutPanel layoutSettingsProtection;
        private System.Windows.Forms.CheckBox chkRequireAdminForChanges;
        private System.Windows.Forms.CheckBox chkChangePassword;
        private System.Windows.Forms.Label label7;
        private System.Windows.Forms.TextBox txtPassword;
        private System.Windows.Forms.Label label8;
        private System.Windows.Forms.TextBox txtPasswordAgain;
        private System.Windows.Forms.Label label9;
        private System.Windows.Forms.GroupBox groupNetworkProtection;
        private System.Windows.Forms.TableLayoutPanel layoutNetworkProtection;
        private System.Windows.Forms.CheckBox chkBootTimeBlock;
        private System.Windows.Forms.CheckBox chkLockHostsFile;
        private System.Windows.Forms.CheckBox chkDisplayOffBlock;
        private System.Windows.Forms.CheckBox chkEnableBlocklists;
        private System.Windows.Forms.CheckBox chkBlockMalwarePorts;
        private System.Windows.Forms.CheckBox chkHostsBlocklist;
        private System.Windows.Forms.TableLayoutPanel layoutMaintenance;
        private System.Windows.Forms.GroupBox groupBackup;
        private System.Windows.Forms.TableLayoutPanel layoutBackup;
        private System.Windows.Forms.Label lblBackupNote;
        private System.Windows.Forms.Button btnExport;
        private System.Windows.Forms.Button btnImport;
        private System.Windows.Forms.GroupBox groupUpdates;
        private System.Windows.Forms.TableLayoutPanel layoutUpdates;
        private System.Windows.Forms.CheckBox chkAutoUpdateCheck;
        private System.Windows.Forms.Button btnUpdate;
        private System.Windows.Forms.GroupBox groupAbout;
        private System.Windows.Forms.TableLayoutPanel layoutAbout;
        private System.Windows.Forms.Label lblVersion;
        private System.Windows.Forms.Label label12;
        private System.Windows.Forms.Label label6;
        private System.Windows.Forms.LinkLabel lblAboutHomepageLink;
        private System.Windows.Forms.LinkLabel lblLinkLicense;
        private System.Windows.Forms.LinkLabel lblLinkAttributions;
        private System.Windows.Forms.GroupBox groupHelp;
        private System.Windows.Forms.TableLayoutPanel layoutHelp;
        private System.Windows.Forms.Button btnFaq;
        private System.Windows.Forms.Button btnGithub;
    }
}

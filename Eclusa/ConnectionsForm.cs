using DarkModeForms;
using Eclusa.Windows;
using Eclusa.Windows.NetStat;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Windows.Forms;

namespace Eclusa
{
    internal partial class ConnectionsForm : Form
    {
        private readonly EclusaController Controller;
        private ServiceKey View;
        private readonly AsyncIconScanner IconScanner;
        private readonly Size IconSize = new((int)Math.Round(16 * Utils.DpiScalingFactor), (int)Math.Round(16 * Utils.DpiScalingFactor));
        private readonly DarkModeCS? DarkMode;
        private readonly WmPaintFilter? ListRepaintFilter;
        private bool EnableListUpdate = false;

        // view: the service's key for reading the firewall log, given back when this window closes.
        internal ConnectionsForm(EclusaController ctrl, ServiceKey view)
        {
            View = view;
            InitializeComponent();
            Utils.KeepControlsReachable(this);
            Utils.SetRightToLeft(this);
            if (Utils.IsDarkModeActive(ActiveConfig.Controller))
            {
                this.DarkMode = new(this, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                this.ListRepaintFilter = new WmPaintFilter(list);
            }
            Utils.FitIcons(contextMenuStrip1);
            this.IconList.ImageSize = IconSize;
            this.Icon = Resources.Icons.firewall;
            this.Controller = ctrl;

            const string TEMP_EXE_ICON_KEY = "generic-executable";
            const string TEMP_STORE_ICON_KEY = "store";
            this.IconList.Images.Add(TEMP_EXE_ICON_KEY, Utils.GetIconContained(".exe", IconSize.Width, IconSize.Height) ?? Utils.FitIcon(Resources.Icons.executable));
            this.IconList.Images.Add(TEMP_STORE_ICON_KEY, Utils.FitIcon(Resources.Icons.store));
            this.IconList.Images.Add("system", Utils.FitIcon(Resources.Icons.windows_small));
            this.IconList.Images.Add("network-drive", Utils.FitIcon(Resources.Icons.network_drive_small));
            this.IconScanner = new AsyncIconScanner(
                lvi =>
                {
                    var pi = (lvi.Tag as ProcessInfo)!;
                    return pi.Package.HasValue
                        ? pi.Package.Value.IconPath
                        : pi.Path;
                },
                IconList.Images.IndexOfKey(TEMP_EXE_ICON_KEY),
                IconList.Images.IndexOfKey(TEMP_STORE_ICON_KEY)
            );
        }

        private void btnClose_Click(object sender, EventArgs e)
        {
            this.Close();
        }

        // The view key lets the service name programs in other users' sessions too.
        private static string GetPathFromPidCached(Dictionary<uint, string> cache, uint pid, string? viewKey)
        {
            if (cache.TryGetValue(pid, out string path))
                return path;
            else
            {
                string ret = Utils.GetPathOfProcessUseTwService(pid, GlobalInstances.Controller, viewKey);
                cache.Add(pid, ret);
                return ret;
            }
        }

        private void UpdateList()
        {
            if (!EnableListUpdate)
            {
                return;
            }

            IconScanner.CancelScan();
            var fwLogRequest = GlobalInstances.Controller.BeginReadFwLog(View.Value);

            var packageList = new UwpPackageList();
            var itemColl = new List<ListViewItem>();
            var procCache = new Dictionary<uint, string>();
            var servicePids = new ServicePidMap();

            (List<TcpRow> Tcp, List<UdpRow> Udp) ReadTables()
            {
                var tcp = new List<TcpRow>();
                foreach (TcpRow tcpRow in NetStat.GetTcpRows())
                {
                    if ((chkShowListen.Checked && (tcpRow.State == TcpState.Listen))
                      || (chkShowActive.Checked && (tcpRow.State != TcpState.Listen)))
                    {
                        tcp.Add(tcpRow);
                    }
                }
                return (tcp, chkShowListen.Checked ? new List<UdpRow>(NetStat.GetUdpRows()) : new List<UdpRow>());
            }

            // Retrieve IP tables while waiting for log entries
            DateTime now = DateTime.Now;
            var (tcpRows, udpRows) = ReadTables();

            // Finished reading tables, continues with log processing
            var fwLog = Eclusa.Controller.EndReadFwLog(fwLogRequest.Response, out bool refused);
            if (refused)
            {
                // The view key lasts a few minutes, less if the session was locked: the password renews it, and without it
                // this window has nothing to show.
                ServiceKey? renewed = Controller.BeginView();
                if (renewed is null)
                {
                    BeginInvoke(new Action(Close));
                    return;
                }
                View.Dispose();
                View = renewed;
                fwLog = Eclusa.Controller.EndReadFwLog(GlobalInstances.Controller.BeginReadFwLog(View.Value).Response, out _);

                // Read again: the password prompt can stay open for minutes, and a process id read before it may belong to
                // another program by now.
                now = DateTime.Now;
                servicePids = new ServicePidMap();
                (tcpRows, udpRows) = ReadTables();
            }

            // Named only now, with a key the service still takes.
            foreach (TcpRow tcpRow in tcpRows)
            {
                var path = GetPathFromPidCached(procCache, tcpRow.ProcessId, View.Value);
                var pi = ProcessInfo.Create(tcpRow.ProcessId, path, packageList, servicePids);
                ConstructListItem(itemColl, pi, "TCP", tcpRow.LocalEndPoint, tcpRow.RemoteEndPoint, tcpRow.State.ToString(), now, RuleDirection.Invalid, packageList);
            }
            var dummyEP = new IPEndPoint(0, 0);
            foreach (UdpRow udpRow in udpRows)
            {
                var path = GetPathFromPidCached(procCache, udpRow.ProcessId, View.Value);
                var pi = ProcessInfo.Create(udpRow.ProcessId, path, packageList, servicePids);
                ConstructListItem(itemColl, pi, "UDP", udpRow.LocalEndPoint, dummyEP, "Listen", now, RuleDirection.Invalid, packageList);
            }

            // Show log entries if requested by user
            if (chkShowBlocked.Checked)
            {
                // Preconstruct a constant value we might use many times. We force an IPv6-address simply because
                // we like its string representation (::) more than the IPv4 equivalent (0.0.0.0).
                var unspecifiedEndpoint = new IPEndPoint(new IPAddress(new byte[16]), 0);

                // Try to resolve PIDs heuristically
                var ProcessPathInfoMap = new Dictionary<string, List<ProcessSnapshotEntry>>();
                foreach (var p in ProcessManager.CreateToolhelp32SnapshotExtended())
                {
                    if (string.IsNullOrEmpty(p.ImagePath))
                        continue;

                    var key = p.ImagePath.ToLowerInvariant();
                    if (!ProcessPathInfoMap.ContainsKey(key))
                        ProcessPathInfoMap.Add(key, new List<ProcessSnapshotEntry>());
                    ProcessPathInfoMap[key].Add(p);
                }

                foreach (var e in fwLog)
                {
                    if (e.AppPath is null) continue;

                    var key = e.AppPath.ToLowerInvariant();
                    if (!ProcessPathInfoMap.ContainsKey(key))
                        continue;

                    var p = ProcessPathInfoMap[key];
                    if ((p.Count == 1) && (p[0].CreationTime < e.Timestamp.ToFileTime()))
                        e.ProcessId = p[0].ProcessId;
                }

                var filteredLog = new List<FirewallLogEntry>();
                TimeSpan refSpan = TimeSpan.FromMinutes(5);
                for (int i = 0; i < fwLog.Length; ++i)
                {
                    FirewallLogEntry newEntry = fwLog[i];

                    // Ignore log entries older than refSpan
                    TimeSpan span = now - newEntry.Timestamp;
                    if (span > refSpan)
                        continue;

                    // This is a list of blocked applications, so only list each application once
                    // with its most recent block for the same filter group.
                    // Input list is presumed to be sorted in ascending order by timestamp.
                    if (newEntry.Event == FirewallLogEvent.ClassifyDrop)
                    {
                        bool matchFound = false;
                        for (int j = 0; j < filteredLog.Count; ++j)
                        {
                            FirewallLogEntry oldEntry = filteredLog[j];
                            if (oldEntry.Equals(newEntry, false))
                            {
                                matchFound = true;
                                oldEntry.Timestamp = newEntry.Timestamp;
                                break;
                            }
                        }

                        if (!matchFound)
                            filteredLog.Add(newEntry);
                    }
                }

                for (int i = 0; i < filteredLog.Count; ++i)
                {
                    FirewallLogEntry entry = filteredLog[i];

                    // Correct path capitalization
                    // TODO: Do this in the service, and minimize overhead. Right now if GetExactPath() fails,
                    // for example due to missing file system privileges, capitalization will not be corrected.
                    // The service has much more privileges, so doing this in the service would allow more paths
                    // to be corrected.
                    entry.AppPath = Utils.GetExactPath(entry.AppPath);

                    var blockedReasonText = entry.FilterGroup switch
                    {
                        FilterGroup.DefaultAction => Resources.Messages.FilterGroupDefaultAction,
                        FilterGroup.PortScan => Resources.Messages.FilterGroupPortScan,
                        FilterGroup.RawSocket => Resources.Messages.FilterGroupRawSocket,
                        FilterGroup.Blocklist => Resources.Messages.FilterGroupBlocklist,
                        FilterGroup.User => Resources.Messages.FilterGroupUser,
                        FilterGroup.ExternalApp => Resources.Messages.FilterGroupExternalApp,
                        _ => "???"
                    };
                    var blockedStateText = string.Format(Resources.Messages.ConnectionsBlockedEntryTemplate, blockedReasonText);
                    var localEndPoint = entry.LocalIp is null ? unspecifiedEndpoint : new IPEndPoint(new IPAddress(entry.LocalIp), entry.LocalPort);
                    var remoteEndPoint = entry.RemoteIp is null ? unspecifiedEndpoint : new IPEndPoint(new IPAddress(entry.RemoteIp), entry.RemotePort);

                    var pi = ProcessInfo.Create(entry.ProcessId, entry.AppPath ?? string.Empty, entry.PackageId, packageList, servicePids);
                    ConstructListItem(itemColl, pi, entry.Protocol.ToString(), localEndPoint, remoteEndPoint, blockedStateText, entry.Timestamp, entry.Direction, packageList);
                }
            }

            // Add items to list
            list.BeginUpdate();
            list.Items.Clear();
            list.Items.AddRange(itemColl.ToArray());
            list.EndUpdate();

            // Load process icons asynchronously
            IconScanner.Rescan(itemColl, list, IconList);
        }

        private void ConstructListItem(List<ListViewItem> itemColl, ProcessInfo e, string protocol, IPEndPoint localEP, IPEndPoint remoteEP, string state, DateTime ts, RuleDirection dir, UwpPackageList uwpList)
        {
            try
            {
                // If the process isn't running in an appContainer, we don't want to treat it as UWP package
                if (e.Package.HasValue && !uwpList.IsAppContainerApp(e.Package.Value))
                    e.Package = null;

                // Construct list item
                string name = e.Package.HasValue ? e.Package.Value.Name : System.IO.Path.GetFileName(e.Path);
                string title = (e.Pid != 0) ? $"{name} ({e.Pid})" : $"{name}";
                ListViewItem li = new(title) { Tag = e, ToolTipText = e.Path };

                // Add icon
                if (e.Package.HasValue)
                {
                    li.ImageIndex = IconScanner.GetCachedIconIndex(IconList, li, IconScanner.TemporaryIconIdx[1]);
                }
                else if (e.Path == "System")
                {
                    li.ImageIndex = IconList.Images.IndexOfKey("system");
                }
                else if (NetworkPath.IsNetworkPath(e.Path))
                {
                    li.ImageIndex = IconList.Images.IndexOfKey("network-drive");
                }
                else
                {
                    li.ImageIndex = IconScanner.GetCachedIconIndex(IconList, li, IconScanner.TemporaryIconIdx[0]);
                }

                if (e.Pid == 0)
                    li.SubItems.Add(string.Empty);
                else
                    li.SubItems.Add(string.Join(", ", e.Services.ToArray()));
                li.SubItems.Add(protocol);
                li.SubItems.Add(localEP.Port.ToString(CultureInfo.InvariantCulture).PadLeft(5));
                li.SubItems.Add(localEP.Address.ToString());
                li.SubItems.Add(remoteEP.Port.ToString(CultureInfo.InvariantCulture).PadLeft(5));
                li.SubItems.Add(remoteEP.Address.ToString());
                switch (dir)
                {
                    case RuleDirection.In:
                        li.SubItems.Add(Resources.Messages.TrafficIn);
                        break;
                    case RuleDirection.Out:
                        li.SubItems.Add(Resources.Messages.TrafficOut);
                        break;
                    default:
                        li.SubItems.Add(string.Empty);
                        break;
                }
                li.SubItems.Add(state);
                li.SubItems.Add(ts.ToString("yyyy/MM/dd HH:mm:ss"));
                itemColl.Add(li);
            }
            catch
            {
                // Most probably process ID has become invalid,
                // but we also catch other errors too.
                // Simply do not add item to the list.
                return;
            }
        }

        private void list_ColumnClick(object sender, ColumnClickEventArgs e)
        {
            ListViewItemComparer.SortBy(list, e.Column);
        }

        private void btnRefresh_Click(object sender, EventArgs e)
        {
            UpdateList();
        }

        private void chkShowListen_CheckedChanged(object sender, EventArgs e)
        {
            UpdateList();
        }

        private void chkShowBlocked_CheckedChanged(object sender, EventArgs e)
        {
            UpdateList();
        }

        private void chkShowActive_CheckedChanged(object sender, EventArgs e)
        {
            UpdateList();
        }

        private void ConnectionsForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            View.Dispose();
            ControllerSettings settings = ActiveConfig.Controller;
            (settings.ConnFormWindowState, settings.ConnFormWindowSize, settings.ConnFormWindowLoc) = WindowPlacement.OfList(this, list, settings.ConnFormColumnWidths);
            settings.ConnFormShowConnections = this.chkShowActive.Checked;
            settings.ConnFormShowOpenPorts = this.chkShowListen.Checked;
            settings.ConnFormShowBlocked = this.chkShowBlocked.Checked;

            ActiveConfig.Controller.Save();
            IconScanner.Dispose();
        }

        private void ConnectionsForm_Load(object sender, EventArgs e)
        {
            Utils.SetDoubleBuffering(list, true);
            list.ListViewItemSorter = new ListViewItemComparer(9, null, false);

            ControllerSettings settings = ActiveConfig.Controller;
            WindowPlacement.RestoreList(this, list, settings.ConnFormWindowState, settings.ConnFormWindowSize, settings.ConnFormWindowLoc, settings.ConnFormColumnWidths);
            this.chkShowActive.Checked = settings.ConnFormShowConnections;
            this.chkShowListen.Checked = settings.ConnFormShowOpenPorts;
            this.chkShowBlocked.Checked = settings.ConnFormShowBlocked;

            EnableListUpdate = true;
            UpdateList();
        }

        // The program's file, shown selected in its folder by "Open folder" (Utils.ShowInFolder).
        private static bool TryGetExistingProcessFile(ProcessInfo? pi, out string filePath)
        {
            filePath = string.Empty;
            if (pi is null || Utils.IsNullOrEmpty(pi.Path) || string.Equals(pi.Path, "System", StringComparison.OrdinalIgnoreCase))
                return false;

            try
            {
                if (!System.IO.File.Exists(pi.Path))
                    return false;

                filePath = pi.Path;
                return true;
            }
            catch
            {
                return false;
            }
        }

        private void contextMenuStrip1_Opening(object sender, System.ComponentModel.CancelEventArgs e)
        {
            if (list.SelectedIndices.Count < 1)
            {
                e.Cancel = true;
                return;
            }

            // Don't allow Kill if we don't have a PID
            bool hasPid = true;
            foreach (ListViewItem li in list.SelectedItems)
            {
                hasPid &= ((ProcessInfo)li.Tag).Pid != 0;
            }
            mnuCloseProcess.Enabled = hasPid;

            bool singleSelection = list.SelectedItems.Count == 1;
            ProcessInfo? singlePi = singleSelection ? (list.SelectedItems[0].Tag as ProcessInfo) : null;
            mnuCopyPath.Enabled = singleSelection && singlePi is not null && !Utils.IsNullOrEmpty(singlePi.Path);
            mnuOpenFolder.Enabled = singleSelection && TryGetExistingProcessFile(singlePi, out _);
        }

        private void mnuCloseProcess_Click(object sender, EventArgs e)
        {
            foreach (ListViewItem li in list.SelectedItems)
            {
                var pi = (ProcessInfo)li.Tag;

                try
                {
                    using Process proc = Process.GetProcessById(unchecked((int)pi.Pid));
                    try
                    {
                        if (!proc.CloseMainWindow())
                            proc.Kill();

                        if (!proc.WaitForExit(5000))
                            throw new ApplicationException();
                        else
                            UpdateList();
                    }
                    catch (InvalidOperationException)
                    {
                        // The process has already exited. Fine, that's just what we want :)
                    }
                    catch
                    {
                        MessageBox.Show(this, string.Format(CultureInfo.CurrentCulture, Resources.Messages.CouldNotCloseProcess, proc.ProcessName, pi.Pid), Resources.Messages.Eclusa, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                    }
                }
                catch
                {
                    // The app has probably already quit. Leave it at that.
                }
            }
        }

        private void mnuUnblock_Click(object sender, EventArgs e)
        {
            // The password, if the service needs it, is asked when the change starts and sent with it.
            // When changes need an administrator, the elevated tray opens Connections again, where the user picks once more:
            // what is picked here, without elevation, is not carried over.
            using ServiceKey? action = Controller.BeginTrayAction(ElevatedAction.Connections);
            if (action is null)
                return;

            var selection = new List<ProcessInfo>();
            foreach (ListViewItem li in list.SelectedItems)
            {
                selection.Add((ProcessInfo)li.Tag);
            }
            Controller.WhitelistProcesses(selection, action);
        }

        private void mnuCopyRemoteAddress_Click(object sender, EventArgs e)
        {
            if (list.SelectedItems.Count < 1)
                return;

            ListViewItem li = list.SelectedItems[0];
            string clipboardData = li.SubItems[6].Text;

            var dataObject = new DataObject();
            dataObject.SetData(DataFormats.UnicodeText, false, clipboardData);
            try
            {
                Clipboard.SetDataObject(dataObject, true, 20, 100);
            }
            catch
            {
                // Fail silently :(
            }
        }

        private void mnuVirusTotal_Click(object sender, EventArgs e)
        {
            string url;
            try
            {
                ListViewItem li = list.SelectedItems[0];

                const string urlTemplate = @"https://www.virustotal.com/latest-scan/{0}";
                string hash = Hasher.HashFileInUse(((ProcessInfo)li.Tag).Path);
                url = string.Format(CultureInfo.InvariantCulture, urlTemplate, hash);
            }
            catch
            {
                MessageBox.Show(this, Resources.Messages.CannotGetPathOfProcess, Resources.Messages.Eclusa, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                return;
            }
            Utils.OpenForUserOrSay(this, url);
        }

        private void mnuFileNameOnTheWeb_Click(object sender, EventArgs e)
        {
            string url;
            try
            {
                ListViewItem li = list.SelectedItems[0];

                const string urlTemplate = @"https://www.google.com/search?q={0}";
                string filename = System.IO.Path.GetFileName(((ProcessInfo)li.Tag).Path);
                url = string.Format(CultureInfo.InvariantCulture, urlTemplate, Uri.EscapeDataString(filename));
            }
            catch
            {
                MessageBox.Show(this, Resources.Messages.CannotGetPathOfProcess, Resources.Messages.Eclusa, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                return;
            }
            Utils.OpenForUserOrSay(this, url);
        }

        private void mnuRemoteAddressOnTheWeb_Click(object sender, EventArgs e)
        {
            string url;
            try
            {
                ListViewItem li = list.SelectedItems[0];

                const string urlTemplate = @"https://www.google.com/search?q={0}";
                string address = li.SubItems[6].Text;
                url = string.Format(CultureInfo.InvariantCulture, urlTemplate, Uri.EscapeDataString(address));
            }
            catch
            {
                MessageBox.Show(this, Resources.Messages.CannotGetPathOfProcess, Resources.Messages.Eclusa, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                return;
            }
            Utils.OpenForUserOrSay(this, url);
        }

        private void ConnectionsForm_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.KeyData == Keys.F5)
            {
                btnRefresh_Click(btnRefresh, EventArgs.Empty);
                e.Handled = true;
            }
        }

        private void mnuCopyPath_Click(object sender, EventArgs e)
        {
            if (list.SelectedItems.Count < 1)
                return;

            var li = list.SelectedItems[0];
            var pi = li.Tag as ProcessInfo;
            if (pi is null || Utils.IsNullOrEmpty(pi.Path))
                return;

            var dataObject = new DataObject();
            dataObject.SetData(DataFormats.UnicodeText, false, pi.Path);
            try
            {
                Clipboard.SetDataObject(dataObject, true, 20, 100);
            }
            catch
            {
                // Fail silently :(
            }
        }

        private void mnuOpenFolder_Click(object sender, EventArgs e)
        {
            if (list.SelectedItems.Count < 1)
                return;

            var pi = list.SelectedItems[0].Tag as ProcessInfo;
            if (!TryGetExistingProcessFile(pi, out string filePath))
            {
                MessageBox.Show(this, Resources.Messages.CannotGetPathOfProcess, Resources.Messages.Eclusa, MessageBoxButtons.OK, MessageBoxIcon.Exclamation);
                return;
            }

            // The folder opens with the program selected: opening the folder itself could run a program put in its place.
            Utils.OpenForUserOrSay(this, filePath, select: true);
        }
    }
}

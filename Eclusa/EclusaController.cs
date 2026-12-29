using Microsoft.Samples.TaskDialog;
using Eclusa.Utilities;
using Eclusa.Windows;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Threading;
using System.Windows.Forms;

namespace Eclusa
{
    internal sealed partial class EclusaController : ApplicationContext
    {
        private readonly MouseInterceptor MouseInterceptor = new();
        private readonly System.Threading.Timer UpdateTimer;
        private readonly System.Windows.Forms.Timer ServiceTimer;
        private readonly System.Windows.Forms.Timer NoticeTimer;
        private readonly System.Windows.Forms.Timer AutoLearnTimer;
        private readonly DateTime AppStarted = DateTime.Now;
        private readonly List<Form> ActiveForms = new();
        private ServerState FirewallState = new();

        // Sequential FIFO AutoLearn confirmation queue
        private readonly Queue<AutoLearnCandidate> _clientAutoLearnQueue = new();
        private readonly HashSet<string> _clientAutoLearnSeen = new(StringComparer.OrdinalIgnoreCase);
        private AutoLearnAlertForm? _activeAutoLearnForm;
        private int _autoLearnSessionId;
        private bool _autoLearnClientActive;
        private bool _autoLearnPollInFlight;
        private bool _autoLearnProcessingCurrent;
        // The notice about prompts that wait because this controller may not read them (no valid key, or not elevated).
        private readonly PendingNotice _autoLearnPendingNotice = new();
        private readonly System.Diagnostics.Stopwatch _autoLearnPendingClock = System.Diagnostics.Stopwatch.StartNew();
        // The AutoLearn key the service gave this controller process when it entered AutoLearn with the password (or
        // confirmed the password during it): it lets this process read the prompts and, unless every Allow asks for the
        // password, send its Allow answers, and nothing else (see CallerKeys). The service stays locked during
        // AutoLearn. Memory only; forgotten when AutoLearn ends, on Lock, when the session locks, or when the service
        // refuses it (expired or revoked), and once it is older than the service lets it live (CallerKeys.Lifetime, counted
        // from when the password was given): without that, a quiet AutoLearn would never tell this tray that the key is
        // gone, and an elevated tray holding it would never give way (HandBackIfIdle). Counted from when this tray got it,
        // which is after the service issued it, so a key the service still takes is never dropped.
        private string? _autoLearnKey;
        private readonly System.Diagnostics.Stopwatch _autoLearnKeyAge = new();

        private string? AutoLearnKey
        {
            get
            {
                if ((_autoLearnKey is not null) && (_autoLearnKeyAge.Elapsed >= CallerKeys.Lifetime))
                    _autoLearnKey = null;
                return _autoLearnKey;
            }
            set
            {
                _autoLearnKey = value;
                _autoLearnKeyAge.Restart();
            }
        }

        // Traffic rate monitoring
        private readonly System.Threading.Timer TrafficTimer;
        private readonly TrafficRateMonitor TrafficMonitor = new();
        private bool TrafficRateVisible_ = true;
        private bool TrayMenuShowing_;

        private readonly BalloonQueue Balloons;
        private readonly System.Windows.Forms.Timer BalloonTimer;
        [AllowNull]
        private SynchronizationContext SyncCtx;

        private Hotkey? HotKeyWhitelistExecutable;
        private Hotkey? HotKeyWhitelistProcess;
        private Hotkey? HotKeyWhitelistWindow;
        // A tray that starts while the one it takes over from is still exiting may find the hotkeys taken: it tries again.
        private System.Windows.Forms.Timer? HotkeyRetryTimer;
        private int _hotkeyRetries;

        // An elevated tray gives way to one without elevation once it has had nothing to do for this long (HandBackIfIdle).
        private static readonly TimeSpan HandBackDelay = TimeSpan.FromSeconds(60);
        private readonly IdleClock _handBackClock = new(HandBackDelay);
        private readonly System.Diagnostics.Stopwatch _handBackWatch = System.Diagnostics.Stopwatch.StartNew();
        private System.Windows.Forms.Timer? HandBackTimer;
        // The /then action is taken once per process: the tray restarts itself in-process after a language change.
        private static bool _elevatedActionTaken;
        // /language is taken once per process, like /then.
        private static bool _languageTaken;
        // The /then action waits for the service's first answer, which tells the mode.
        private bool _elevatedActionWaitsForService;
        // A tray that takes over from another (/then, or the service after a hand-back) is told the settings changeset whose
        // notices that one had shown. If the service's is still the same, nothing has been added since, and they are not
        // shown again; otherwise they all are: a notice told twice rather than one never told (ShowServiceNotices).
        private Guid _toldChangeset;
        // The changeset whose notices this tray has passed to its balloons: told to the tray that takes over (ToldChangeset).
        private Guid _noticesChangeset;

        private readonly CmdLineArgs StartupOpts;

        private bool m_Locked;
        private bool Locked
        {
            get { return m_Locked; }
            set
            {
                m_Locked = value;
                FirewallState.Locked = value;

                // With a password the service is always locked; the only thing Lock can still take away is this
                // controller's AutoLearn key, so that answering prompts needs the password again.
                mnuLock.Text = Resources.Messages.Lock;
                mnuLock.Visible = FirewallState.HasPassword && (FirewallState.Mode == FirewallMode.Learning) && (AutoLearnKey is not null);
            }
        }

        public EclusaController(CmdLineArgs opts)
        {
            this.StartupOpts = opts;
            _toldChangeset = opts.Controller.ToldChangeset;

            ActiveConfig.Controller = ControllerSettings.Load();
            try
            {
                // The language of the tray that elevated this one (ElevateFor), for the first start only: a language chosen
                // in Manage afterwards restarts the tray in-process and must win.
                string? handedLanguage = _languageTaken ? null : opts.Controller.Language.Value;
                _languageTaken = true;
                CultureInfo? handed = null;
                if (!Utils.IsNullOrEmpty(handedLanguage))
                {
                    try { handed = new CultureInfo(handedLanguage!); }
                    catch (CultureNotFoundException) { }
                }
                if (handed is not null)
                {
                    Thread.CurrentThread.CurrentUICulture = handed;
                    System.Windows.Forms.Application.CurrentCulture = handed;
                }
                else if (!ActiveConfig.Controller.Language.Equals("auto", StringComparison.InvariantCultureIgnoreCase))
                {
                    Thread.CurrentThread.CurrentUICulture = new CultureInfo(ActiveConfig.Controller.Language);
                    System.Windows.Forms.Application.CurrentCulture = Thread.CurrentThread.CurrentUICulture;
                }
                else
                {
                    Thread.CurrentThread.CurrentUICulture = Program.DefaultOsCulture;
                    System.Windows.Forms.Application.CurrentCulture = Program.DefaultOsCulture;
                }
            }
            catch { }

            InitializeComponent();
            Utils.SetRightToLeft(TrayMenu);
            MouseInterceptor.MouseLButtonDown += new MouseInterceptor.MouseHookLButtonDown(MouseInterceptor_MouseLButtonDown);
            TrafficTimer = new System.Threading.Timer(TrafficTimerTick, null, Timeout.Infinite, Timeout.Infinite);
            UpdateTimer = new System.Threading.Timer(UpdateTimerTick, null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(240));
            ServiceTimer = new System.Windows.Forms.Timer(components);
            AutoLearnTimer = new System.Windows.Forms.Timer(components) { Interval = 750 };
            AutoLearnTimer.Tick += AutoLearnTimer_Tick;
            NoticeTimer = new System.Windows.Forms.Timer(components) { Interval = 30000, Enabled = true };
            NoticeTimer.Tick += NoticeTimer_Tick;
            Balloons = new BalloonQueue(ShowBalloon, Utils.GetNotificationSeconds);
            BalloonTimer = new System.Windows.Forms.Timer(components) { Interval = 1000 };
            BalloonTimer.Tick += BalloonTimer_Tick;
            Tray.BalloonTipClosed += Tray_BalloonTipClosed;

            System.Windows.Forms.Application.Idle += Application_Idle;
            using var p = Process.GetCurrentProcess();
            ProcessManager.WakeMessageQueues(p);
        }

        private void Application_Idle(object sender, EventArgs e)
        {
            if (SyncCtx == null)
            {
                SyncCtx = SynchronizationContext.Current;
                System.Windows.Forms.Application.Idle -= Application_Idle;
                InitController();
            }
        }

        private void TrayMenu_Closed(object sender, ToolStripDropDownClosedEventArgs e)
        {
            TrayMenuShowing = false;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && (components != null))
            {
                Microsoft.Win32.SystemEvents.SessionSwitch -= SystemEvents_SessionSwitch;
                StopAndClearAutoLearnClientState();

                // Manually added
                HotKeyWhitelistExecutable?.Dispose();
                HotKeyWhitelistProcess?.Dispose();
                HotKeyWhitelistWindow?.Dispose();
                MouseInterceptor.Dispose();

                using (WaitHandle wh = new AutoResetEvent(false))
                {
                    UpdateTimer.Dispose(wh);
                    wh.WaitOne();
                }

                using (WaitHandle wh = new AutoResetEvent(false))
                {
                    TrafficTimer.Dispose(wh);
                    wh.WaitOne();
                }
                TrafficMonitor?.Dispose();

                components.Dispose();
                PathMapper.Instance.Dispose();
            }

            base.Dispose(disposing);
        }

        private void UpdateTimerTick(object state)
        {
            // This is an automatic update check in the background.
            // If we fail (for whatever reason, no internet, server down etc.), do it silently.
            try
            {
                if (ActiveConfig.Service.AutoUpdateCheck)
                {
                    UpdateModule? MainAppModule = FirewallState.Update?.GetModule(UpdateDescriptor.MODULE_NAME_MAINBIN);
                    if (MainAppModule is null)
                        return;

                    if (Version.TryParse(MainAppModule.ComponentVersion, out Version? remoteVersion)
                        && Version.TryParse(Application.ProductVersion, out Version? localVersion)
                        && (remoteVersion > localVersion))
                    {
                        Utils.Invoke(SyncCtx, (SendOrPostCallback)delegate (object o)
                        {
                            string prompt = string.Format(CultureInfo.CurrentCulture, Eclusa.Resources.Messages.UpdateAvailableBubble, MainAppModule.ComponentVersion);
                            ShowBalloonTip(prompt, ToolTipIcon.Info, 5000, StartUpdate, MainAppModule.UpdateURL);
                        });
                    }
                }
            }
            catch { }
        }

        private void TrafficTimerTick(object? _)
        {
            if (!Monitor.TryEnter(TrafficTimer))
                return;

            try
            {
                TrafficMonitor.Update();
                UpdateTrafficRateText(TrafficMonitor.BytesReceivedPerSec, TrafficMonitor.BytesSentPerSec);
                TrafficRateVisible = true;
            }
            catch
            {
                TrafficRateVisible = false;
            }
            finally
            {
                Monitor.Exit(TrafficTimer);
            }
        }

        void UpdateTrafficRateText(long rxRate, long txRate)
        {
            if (TrayMenuShowing && TrafficRateVisible)
            {
                float KBytesRxPerSec = (float)rxRate / 1024;
                float KBytesTxPerSec = (float)txRate / 1024;
                float MBytesRxPerSec = KBytesRxPerSec / 1024;
                float MBytesTxPerSec = KBytesTxPerSec / 1024;

                string rxDisplay = (MBytesRxPerSec > 1)
                    ? string.Format(CultureInfo.CurrentCulture, "{0:f} MiB/s", MBytesRxPerSec)
                    : string.Format(CultureInfo.CurrentCulture, "{0:f} KiB/s", KBytesRxPerSec);

                string txDisplay = (MBytesTxPerSec > 1)
                    ? string.Format(CultureInfo.CurrentCulture, "{0:f} MiB/s", MBytesTxPerSec)
                    : string.Format(CultureInfo.CurrentCulture, "{0:f} KiB/s", KBytesTxPerSec);

                string trafficRateText = string.Format(CultureInfo.CurrentCulture, "{0}: {1}    {2}: {3}", Resources.Messages.TrafficIn, rxDisplay, Resources.Messages.TrafficOut, txDisplay);

                Utils.Invoke(TrayMenu, (MethodInvoker)delegate
                {
                    mnuTrafficRate.Text = trafficRateText;
                });
            }
        }

        private bool TrayMenuShowing
        {
            get => TrayMenuShowing_;
            set
            {
                TrayMenuShowing_ = value;

                // Update more often while visible
                if ((TrafficMonitor != null) && TrayMenuShowing_)
                {
                    TrafficTimerTick(null);
                    TrafficTimer.Change(2000, 2000);
                }
                else
                    TrafficTimer.Change(Timeout.Infinite, Timeout.Infinite);
            }
        }

        private bool TrafficRateVisible
        {
            get => TrafficRateVisible_;
            set
            {
                if (value != TrafficRateVisible_)
                {
                    TrafficRateVisible_ = value;
                    Utils.Invoke(TrayMenu, (MethodInvoker)delegate
                    {
                        mnuTrafficRate.Visible = TrafficRateVisible_;
                        toolStripMenuItem1.Visible = TrafficRateVisible_;
                    });
                }
            }
        }

        private void StartUpdate(object sender, AnyEventArgs e)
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
                    // User cancelled the UAC elevation prompt.
                }
            }
        }

        void HotKeyWhitelistProcess_Pressed(object sender, HandledEventArgs e)
        {
            mnuWhitelistByProcess_Click(this, EventArgs.Empty);
        }

        void HotKeyWhitelistExecutable_Pressed(object sender, HandledEventArgs e)
        {
            mnuWhitelistByExecutable_Click(this, EventArgs.Empty);
        }

        void HotKeyWhitelistWindow_Pressed(object sender, HandledEventArgs e)
        {
            mnuWhitelistByWindow_Click(this, EventArgs.Empty);
        }

        private void mnuQuit_Click(object sender, EventArgs e)
        {
            StopAndClearAutoLearnClientState();
            Tray.Visible = false;
            ExitThread();
        }

        // The mode menu's image while the service has not said which mode it is in.
        private System.Drawing.Bitmap? _unknownModeImage;

        // In the size Windows shows next to the clock; made once, because the display is updated often.
        private readonly Dictionary<FirewallMode, System.Drawing.Icon> _trayIcons = new();

        private void ShowTrayIcon(FirewallMode mode, Func<System.Drawing.Icon> image)
        {
            if (!_trayIcons.TryGetValue(mode, out System.Drawing.Icon icon))
                _trayIcons[mode] = icon = new System.Drawing.Icon(image(), SystemInformation.SmallIconSize);
            Tray.Icon = icon;
        }

        private void UpdateDisplay()
        {
            // Update UI based on current firewall mode
            string FirewallModeName = Resources.Messages.FirewallModeUnknown;
            switch (FirewallState.Mode)
            {
                case FirewallMode.Normal:
                    ShowTrayIcon(FirewallMode.Normal, () => Resources.Icons.shield_green_small);
                    mnuMode.Image = mnuModeNormal.Image;
                    FirewallModeName = Resources.Messages.FirewallModeNormal;
                    break;

                case FirewallMode.BlockAll:
                    ShowTrayIcon(FirewallMode.BlockAll, () => Resources.Icons.shield_yellow_small);
                    mnuMode.Image = mnuModeBlockAll.Image;
                    FirewallModeName = Resources.Messages.FirewallModeBlockAll;
                    break;

                case FirewallMode.Learning:
                    ShowTrayIcon(FirewallMode.Learning, () => Resources.Icons.shield_purple_small);
                    mnuMode.Image = mnuModeLearn.Image;
                    FirewallModeName = Resources.Messages.FirewallModeLearn;
                    break;

                default:
                    ShowTrayIcon(FirewallMode.Unknown, () => Resources.Icons.shield_grey_small);
                    mnuMode.Image = _unknownModeImage ??= Utils.FitIcon(Resources.Icons.shield_grey_small);
                    FirewallModeName = Resources.Messages.FirewallModeUnknown;
                    break;
            }

            Tray.Text = string.Format(CultureInfo.CurrentCulture, "Eclusa\r\n{0}: {1}",
                Resources.Messages.Mode, FirewallModeName);

            // Find out if we are locked and if we have a password
            this.Locked = FirewallState.Locked;

            mnuEnableHostsBlocklist.Checked = ActiveConfig.Service.Blocklists.EnableBlocklists;
            SyncAutoLearnPollingState();
        }

        private void SetMode(FirewallMode mode, bool confirmPendingPrompts = true)
        {
            if (confirmPendingPrompts
                && (mode != FirewallMode.Learning)
                && (FirewallState.Mode == FirewallMode.Learning)
                && !ConfirmLeavingAutoLearnWithPendingPrompts())
            {
                return;
            }

            // A switch that cannot give any program more access (to Block all from anything; to Normal from AutoLearn)
            // needs neither the password nor elevation, so that blocking in a hurry is never held up
            // (PasswordLock.IsRestrictingModeSwitch, EclusaServer.NeedsElevation). Every other switch needs both:
            // without elevation, the switch is made in an elevated tray, after the Windows prompt, which asks for the
            // password there; a password typed here would not help.
            bool restricting = PasswordLock.IsRestrictingModeSwitch(FirewallState.Mode, mode);
            if (!restricting && ChangesNeedElevation())
            {
                ElevateOrExplain((mode == FirewallMode.Learning) ? ElevatedAction.Learning : ElevatedAction.Normal);
                return;
            }
            string? password = null;
            if (!restricting && !AskPasswordIfLocked(out password))
                return;

            if (mode != FirewallMode.Learning)
            {
                // Immediately cancel any active or queued AutoLearn confirmation dialogs as soon as the user exits AutoLearn.
                StopAndClearAutoLearnClientState();
            }

            string? newAutoLearnKey = null;
            bool saved = true;
            PipeMessage SendModeSwitch(string? pwd)
            {
                PipeMessage r = GlobalInstances.Controller.SwitchFirewallMode(mode, pwd, out string? key, out saved);
                newAutoLearnKey = key;
                return r;
            }
            // During a cooldown that programs without elevation caused, the password still works in an elevated tray: the
            // switch is offered there, after the Windows prompt.
            ElevatedAction elevated = (mode == FirewallMode.Learning) ? ElevatedAction.Learning : ElevatedAction.Normal;
            if (!SendChange(SendModeSwitch, password, out PipeMessage answer, elevated))
            {
                // Cancelled, or the password was refused (the user has been told). The mode did not change.
                SyncAutoLearnPollingState();
                return;
            }
            string usermsg = mode switch
            {
                FirewallMode.Normal => Resources.Messages.TheFirewallIsNowOperatingAsRecommended,
                FirewallMode.BlockAll => Resources.Messages.TheFirewallIsNowBlockingAllInAndOut,
                FirewallMode.Learning => Resources.Messages.TheFirewallIsNowLearning,
                _ => string.Empty
            };

            MessageType resp = answer.Type;
            switch (resp)
            {
                case MessageType.MODE_SWITCH:
                    FirewallState.Mode = mode;
                    SyncAutoLearnPollingState();
                    if (mode == FirewallMode.Learning)
                        AutoLearnKey = newAutoLearnKey;
                    if (saved)
                        ShowBalloonTip(usermsg, ToolTipIcon.Info);
                    else
                        ShowBalloonTip(usermsg + Environment.NewLine + Resources.Messages.ModeNotSavedNotice, ToolTipIcon.Warning, 10000);
                    break;
                default:
                    SyncAutoLearnPollingState();
                    DefaultPopups(resp);
                    break;
            }
        }

        private void mnuModeNormal_Click(object sender, EventArgs e)
        {
            SetMode(FirewallMode.Normal);
            UpdateDisplay();
        }

        private void mnuModeBlockAll_Click(object sender, EventArgs e)
        {
            SetMode(FirewallMode.BlockAll);
            UpdateDisplay();
        }

        // Returns true if the local copy of the settings have been updated.
        private bool LoadSettingsFromServer()
        {
            return LoadSettingsFromServer(out bool _, false);
        }

        // Returns true if the local copy of the settings have been updated.
        private bool LoadSettingsFromServer(out bool comError, bool force = false)
        {
            // The tray gets the configuration without the exceptions. Answering AutoLearn prompts needs them, and the
            // AutoLearn key gets them: read again when the copy at hand was read before that key was given.
            string? sentKey = AutoLearnKey;
            force |= (sentKey is not null) && ActiveConfig.Service.ExceptionsOmitted;
            Guid inChangeset = force ? Guid.Empty : GlobalInstances.ClientChangeset;
            Guid outChangeset = inChangeset;
            MessageType ret = GlobalInstances.Controller.GetServerConfig(out ServerConfiguration? config, out ServerState? state, ref outChangeset, sentKey);

            comError = (MessageType.COM_ERROR == ret);
            return ApplySettingsFromServer(ret, config, state, inChangeset, outChangeset, sentKey);
        }

        private bool ApplySettingsFromServer(MessageType ret, ServerConfiguration? config, ServerState? state, Guid inChangeset, Guid outChangeset, string? sentKey)
        {
            bool updated = (inChangeset != outChangeset);

            if (MessageType.GET_SETTINGS == ret)
            {
                // Update our config based on what we received
                GlobalInstances.ClientChangeset = outChangeset;
                if (config is not null)
                {
                    ActiveConfig.Service = config;
                    // The service did not take the AutoLearn key: it expired, was revoked, or AutoLearn ended.
                    if (config.ExceptionsOmitted && (sentKey is not null) && ReferenceEquals(sentKey, AutoLearnKey))
                        AutoLearnKey = null;
                }
                if (state is not null)
                    FirewallState = state;
            }
            else
            {
                // Controller settings are per-user and live in %APPDATA%, independent of the service: a transient IPC
                // failure must not replace them with defaults (the next ActiveConfig.Controller.Save() would then
                // overwrite the user's file). Only the server-side view is reset to a placeholder, and the client
                // changeset is invalidated so that the next successful poll downloads the real configuration again
                // instead of being answered "unchanged" while the placeholder is still displayed.
                ShowServiceUnavailable();
                return updated;
            }

            HandleClientNotifs(FirewallState);

            ShowServiceNotices();

            if (_elevatedActionWaitsForService && Tray.Visible && (FirewallState.Mode != FirewallMode.Unknown))
            {
                _elevatedActionWaitsForService = false;
                SyncCtx?.Post(delegate { TakeElevatedAction(); }, null);
            }

            if (updated)
                UpdateDisplay();

            return updated;
        }

        // The last known mode is not shown as if it still held: nobody can say so now.
        private void ShowServiceUnavailable()
        {
            GlobalInstances.ClientChangeset = Guid.Empty;
            ActiveConfig.Service = new ServerConfiguration { ActiveProfileName = Resources.Messages.Default, ExceptionsOmitted = true };
            FirewallState = new ServerState();
            UpdateDisplay();
        }

        // See if there is a new notification for the client
        private void HandleClientNotifs(ServerState state)
        {
            for (int i = 0; i < state.ClientNotifs.Count; ++i)
            {
                switch (state.ClientNotifs[i])
                {
                    case MessageType.DATABASE_UPDATED:
                        LoadDatabase();
                        break;
                }
            }
            state.ClientNotifs.Clear();
        }

        // The service never calls its controllers. Without this, what it has to tell (a program blocked because its file
        // changed, Windows Firewall turned off, a mode another user chose) would wait until the user opens the menu.
        private bool _noticePollInFlight;
        private int _unansweredPolls;

        private bool CanApplyInBackground => Tray.Visible && !TrayMenuShowing && (System.Windows.Forms.Application.OpenForms.Count == 0);

        private void NoticeTimer_Tick(object sender, EventArgs e)
        {
            if (_noticePollInFlight || (SyncCtx is null) || !CanApplyInBackground)
                return;

            Guid inChangeset = GlobalInstances.ClientChangeset;
            string? sentKey = AutoLearnKey;
            _noticePollInFlight = true;

            ThreadPool.QueueUserWorkItem(delegate
            {
                Guid outChangeset = inChangeset;
                ServerConfiguration? config = null;
                ServerState? state = null;
                MessageType ret = MessageType.COM_ERROR;
                try
                {
                    ret = GlobalInstances.Controller.GetServerConfig(out config, out state, ref outChangeset, sentKey);
                }
                catch
                {
                }

                SyncCtx?.Post(delegate
                {
                    _noticePollInFlight = false;
                    _unansweredPolls = (ret == MessageType.GET_SETTINGS) ? 0 : _unansweredPolls + 1;
                    if ((ret != MessageType.GET_SETTINGS) || (state is null))
                    {
                        // Once may be a service that is starting again; twice, half a minute apart, is shown in the icon.
                        if ((_unansweredPolls >= 2) && (FirewallState.Mode != FirewallMode.Unknown) && CanApplyInBackground)
                            ShowServiceUnavailable();
                        return;
                    }

                    if ((inChangeset == GlobalInstances.ClientChangeset) && CanApplyInBackground)
                        ApplySettingsFromServer(ret, config, state, inChangeset, outChangeset, sentKey);
                    else
                        HandleClientNotifs(state);  // the service sends these once; the rest comes again with the next poll
                }, null);
            });
        }

        // What the service has to tell the user. The first settings are read before the tray icon is there, and without it
        // Windows drops the balloons: the notices wait until it is.
        private void ShowServiceNotices()
        {
            if (!Tray.Visible)
                return;

            // In a tray that took over from another, the notices current at its start were shown there if nothing changed
            // since: they are only taken as told here, and later ones are shown.
            _seedingNotices = SeedsToldNotices(_toldChangeset, GlobalInstances.ClientChangeset);
            _toldChangeset = Guid.Empty;
            _noticesChangeset = GlobalInstances.ClientChangeset;
            try
            {
                NotifyChangedExecutables(FirewallState.ChangedExecutables ?? new List<string>());
                NotifyRetiredSpecialExceptions(FirewallState.RetiredSpecialExceptions ?? new List<string>());
                NotifyInheritanceRemoved(FirewallState.InheritanceRemoved ?? new List<string>());
                NotifyRetiredModes(FirewallState.RetiredModes ?? new List<string>());
                NotifyConfigRecovery(FirewallState.ConfigRecovery);
                NotifyPendingDatabase(FirewallState.PendingDatabaseChanges ?? new List<string>());
                NotifyWindowsFirewallProblems(FirewallState.WindowsFirewallProblems ?? new List<string>());
            }
            finally
            {
                _seedingNotices = false;
            }
        }

        private bool _seedingNotices;

        /// <summary>
        /// Whether the notices of the settings at hand (<paramref name="current"/>) were shown by the tray this one takes over
        /// from, which had shown those of <paramref name="told"/>: the service changes the changeset whenever what it has to
        /// tell changes.
        /// </summary>
        internal static bool SeedsToldNotices(Guid told, Guid current)
        {
            return (told != Guid.Empty) && (told == current);
        }

        /// <summary>
        /// What to tell the tray that takes over from this one (ElevateFor, HandBackIfIdle): the changeset whose notices it
        /// has shown, unless one of them is still on screen or waits for its balloon, one was never seen on screen (it goes
        /// with this tray's icon), or the settings at hand are newer than the last shown. The tray's own confirmations do not
        /// matter here.
        /// </summary>
        private Guid ToldChangeset()
        {
            bool shown = Tray.Visible && !Balloons.HasServiceNotice && !Balloons.MissedServiceNotice;
            return (shown && (GlobalInstances.ClientChangeset == _noticesChangeset)) ? _noticesChangeset : Guid.Empty;
        }

        private void ShowNotice(string msg, ToolTipIcon icon, int period_ms)
        {
            // Without its icon, Windows shows nothing.
            if (!_seedingNotices && Tray.Visible)
                Balloons.Add(new Balloon(msg, icon, period_ms, FromService: true));
        }

        // Programs the service blocks because their file changed after their exception was granted (see ExecutablePin):
        // told once per program, again only if it becomes blocked again after being resolved.
        private readonly HashSet<string> _notifiedChangedExecutables = new(StringComparer.OrdinalIgnoreCase);

        private void NotifyChangedExecutables(List<string> changed)
        {
            List<string> fresh = changed.FindAll(p => !_notifiedChangedExecutables.Contains(p));
            _notifiedChangedExecutables.IntersectWith(changed);
            _notifiedChangedExecutables.UnionWith(fresh);
            if (fresh.Count == 0)
                return;

            string names = string.Join(", ", fresh.ConvertAll(p => Path.GetFileName(p)));
            ShowNotice(string.Format(CultureInfo.CurrentCulture, Resources.Messages.PinnedExecutableChanged, names), ToolTipIcon.Warning, 10000);
        }

        // Special exceptions the service turned off while upgrading the configuration: told once per controller session.
        private bool _retiredSpecialExceptionsNotified;

        private void NotifyRetiredSpecialExceptions(List<string> retired)
        {
            if (_retiredSpecialExceptionsNotified || (retired.Count == 0))
                return;
            _retiredSpecialExceptionsNotified = true;
            ShowNotice(string.Format(CultureInfo.CurrentCulture, Resources.Messages.RetiredSpecialExceptionsNotice, DescribeDatabaseEntries(retired)), ToolTipIcon.Info, 10000);
        }

        // Programs whose child processes stopped getting the network through their exception (retired feature): told once
        // per controller session.
        private bool _inheritanceRemovedNotified;

        private void NotifyInheritanceRemoved(List<string> programs)
        {
            if (_inheritanceRemovedNotified || (programs.Count == 0))
                return;
            _inheritanceRemovedNotified = true;

            string names = string.Join(", ", programs.ConvertAll(p => Path.GetFileName(p)));
            ShowNotice(string.Format(CultureInfo.CurrentCulture, Resources.Messages.ChildInheritanceRetiredNotice, names), ToolTipIcon.Info, 10000);
        }

        // Retired settings that allowed traffic for every program and that the service turned off at start (see
        // FirewallModes): told once per controller session.
        private bool _retiredModesNotified;

        private void NotifyRetiredModes(List<string> retired)
        {
            if (_retiredModesNotified || (retired.Count == 0))
                return;
            _retiredModesNotified = true;
            ShowNotice(Resources.Messages.RetiredModesNotice, ToolTipIcon.Info, 15000);
        }

        // The service could not read its settings file when it started: told once per controller session.
        private bool _configRecoveryNotified;

        private void NotifyConfigRecovery(ConfigRecovery recovery)
        {
            if (_configRecoveryNotified || (recovery == ConfigRecovery.None))
                return;
            _configRecoveryNotified = true;
            string text = (recovery == ConfigRecovery.Reset) ? Resources.Messages.ConfigResetNotice : Resources.Messages.ConfigRestoredNotice;
            ShowNotice(text, ToolTipIcon.Warning, 15000);
        }

        // A downloaded database the service holds back because it changes special exceptions in use: told once per set of
        // changed entries, again only if a later download changes a different set. Applied from Manage.
        private string _notifiedPendingDatabase = string.Empty;

        private void NotifyPendingDatabase(List<string> changed)
        {
            string key = string.Join("\n", changed);
            if (string.Equals(key, _notifiedPendingDatabase, StringComparison.OrdinalIgnoreCase))
                return;
            _notifiedPendingDatabase = key;
            if (changed.Count == 0)
                return;

            ShowNotice(string.Format(CultureInfo.CurrentCulture, Resources.Messages.DatabaseUpdatePendingNotice, DescribeDatabaseEntries(changed)), ToolTipIcon.Info, 10000);
        }

        // Database entry names (special exceptions) as the user sees them in Manage.
        private static string DescribeDatabaseEntries(List<string> ids)
        {
            var names = new List<string>();
            foreach (string id in ids)
            {
                string? name = GlobalInstances.AppDatabase?.GetApplicationByName(id)?.LocalizedName;
                names.Add(string.IsNullOrEmpty(name) || string.Equals(name, id, StringComparison.Ordinal) ? id.Replace('_', ' ') : name!);
            }
            return string.Join(", ", names);
        }

        // Asked when Manage opens while a database update waits: the update changes what special exceptions in use
        // allow, so it is applied only with the user's yes, sent with the password Manage asked for when it opened.
        // Saying no keeps the current rules and asks again the next time Manage opens.
        private void OfferPendingDatabase(string? password)
        {
            List<string> changed = FirewallState.PendingDatabaseChanges ?? new List<string>();
            if ((changed.Count == 0) || ChangesNeedElevation())
                return;

            string[] text = string.Format(CultureInfo.CurrentCulture, Resources.Messages.DatabaseUpdateApplyPrompt, DescribeDatabaseEntries(changed)).Split(new[] { '\n' }, 2);
            var dialog = new TaskDialog
            {
                CustomMainIcon = Resources.Icons.firewall,
                WindowTitle = Resources.Messages.Eclusa,
                MainInstruction = text[0].Trim(),
                Content = (text.Length > 1) ? text[1].Trim() : string.Empty,
                AllowDialogCancellation = true,
                CommonButtons = TaskDialogCommonButtons.Yes | TaskDialogCommonButtons.No,
                DefaultButton = (int)DialogResult.No
            };
            if (dialog.Show() != (int)DialogResult.Yes)
                return;

            if (!SendChange(pwd => GlobalInstances.Controller.ApplyDatabaseUpdate(pwd), password, out PipeMessage resp))
                return;
            if (resp.Type != MessageType.APPLY_DATABASE_UPDATE)
                DefaultPopups(resp.Type);
            LoadSettingsFromServer(out _, force: true);
        }

        // Asked once per user, when Manage opens, on an installation that predates "Require admin rights for changes" being
        // on by default: with it, a program running as the user cannot change the firewall even if it learns the
        // password, because the service only takes changes from an elevated administrator. Turning it on needs only the
        // password (turning it off needs an administrator), so it is offered whether or not this controller is elevated;
        // the offer's text says that each change then shows the Windows prompt. The change is sent with the password
        // Manage asked for when it opened. Asked again if the change does not go through.
        // Asked once more of an administrator whose tray now runs without elevation: an earlier no was given while that
        // tray was elevated, where the password was out of reach of the user's other programs. It no longer is.
        // Returns whether it turned the option on.
        private bool OfferRequireAdminForChanges(string? password)
        {
            if (ActiveConfig.Service.RequireAdminForChanges)
                return false;
            bool limitedAdministrator = ProcessManager.IsLimitedWithLinkedToken();
            if (ActiveConfig.Controller.RequireAdminOffered && (!limitedAdministrator || ActiveConfig.Controller.RequireAdminOfferedWithoutElevation))
                return false;

            Utils.SplitFirstLine(Resources.Messages.RequireAdminOfferPrompt, out string firstLine, out string content);
            var dialog = new TaskDialog
            {
                CustomMainIcon = Resources.Icons.firewall,
                WindowTitle = Resources.Messages.Eclusa,
                MainInstruction = firstLine,
                Content = content,
                AllowDialogCancellation = true,
                CommonButtons = TaskDialogCommonButtons.Yes | TaskDialogCommonButtons.No,
                DefaultButton = (int)DialogResult.Yes
            };
            bool yes = dialog.Show() == (int)DialogResult.Yes;
            if (yes)
            {
                ServerConfiguration conf = Utils.DeepClone(ActiveConfig.Service);
                conf.RequireAdminForChanges = true;
                PipeMessage resp = ApplyFirewallSettings(conf, knownPassword: password);
                if (resp.Type != MessageType.PUT_SETTINGS)
                    return false;
            }
            ActiveConfig.Controller.RequireAdminOffered = true;
            if (limitedAdministrator)
                ActiveConfig.Controller.RequireAdminOfferedWithoutElevation = true;
            ActiveConfig.Controller.Save();
            return yes;
        }

        // Problems with Windows Firewall as the second barrier (WindowsFirewall.PROBLEM_*): told once per problem, again only
        // if it comes back after being resolved. The number of rejected rules is not part of the key, so a count that
        // changes does not repeat the notice.
        private readonly HashSet<string> _notifiedFirewallProblems = new(StringComparer.Ordinal);

        private void NotifyWindowsFirewallProblems(List<string> problems)
        {
            var current = new HashSet<string>(problems.ConvertAll(p => p.StartsWith(WindowsFirewall.PROBLEM_RULES_REJECTED, StringComparison.Ordinal) ? WindowsFirewall.PROBLEM_RULES_REJECTED : p), StringComparer.Ordinal);
            bool fresh = !current.IsSubsetOf(_notifiedFirewallProblems);
            _notifiedFirewallProblems.IntersectWith(current);
            _notifiedFirewallProblems.UnionWith(current);
            if (!fresh)
                return;

            ShowNotice(string.Format(CultureInfo.CurrentCulture, Resources.Messages.SecondBarrierProblemNotice, string.Join(" ", DescribeWindowsFirewallProblems(problems))), ToolTipIcon.Warning, 10000);
        }

        /// <summary>One sentence per kind of Windows Firewall problem the service reports (WindowsFirewall.PROBLEM_* codes).</summary>
        internal static List<string> DescribeWindowsFirewallProblems(IEnumerable<string> codes)
        {
            var lines = new List<string>();
            var kinds = new HashSet<string>(StringComparer.Ordinal);
            foreach (string code in codes)
            {
                int sep = code.IndexOf(':');
                string kind = (sep < 0) ? code : code.Substring(0, sep);
                string arg = (sep < 0) ? string.Empty : code.Substring(sep + 1);
                if (!kinds.Add(kind))
                    continue;

                string? text = kind switch
                {
                    WindowsFirewall.PROBLEM_UNAVAILABLE => Resources.Messages.FwProblemUnavailable,
                    WindowsFirewall.PROBLEM_SERVICE_STOPPED => Resources.Messages.FwProblemServiceStopped,
                    WindowsFirewall.PROBLEM_PROFILE_OFF => Resources.Messages.FwProblemProfileOff,
                    WindowsFirewall.PROBLEM_NOT_BLOCKING => Resources.Messages.FwProblemNotBlocking,
                    WindowsFirewall.PROBLEM_POLICY_OVERRIDE => Resources.Messages.FwProblemPolicyOverride,
                    WindowsFirewall.PROBLEM_RULES_REJECTED => string.Format(CultureInfo.CurrentCulture, Resources.Messages.FwProblemRulesRejected, arg),
                    _ => null,
                };
                if (text is not null)
                    lines.Add(text);
            }
            return lines;
        }

        private void TrayMenu_Opening(object sender, CancelEventArgs e)
        {
            bool running = EclusaDoctor.IsServiceRunning(Utils.LOG_ID_GUI, false);
            bool? locked = running ? GlobalInstances.Controller.IsServerLocked : null;

            // The menu shows what the service says now, also when it went away or came back since the last time it was asked.
            if (locked is null)
                ShowServiceUnavailable();
            else if (FirewallState.Mode == FirewallMode.Unknown)
                LoadSettingsFromServer(out _, force: true);

            if (!running)
            {
                ShowBalloonTip(Resources.Messages.TheEclusaServiceIsUnavailable, ToolTipIcon.Error, 10000);
                e.Cancel = true;
                return;
            }

            TrayMenuShowing = true;

            this.Locked = locked ?? this.Locked;
            UpdateDisplay();
        }

        private void mnuWhitelistByExecutable_Click(object sender, EventArgs e)
        {
            if (FlashIfOpen(typeof(SettingsForm)))
                return;

            using ServiceKey? action = BeginTrayAction(ElevatedAction.Executable);
            if (action is null)
                return;

            using var dummy = new Form();
            try
            {
                ActiveForms.Add(dummy);
                if (ofd.ShowDialog() != System.Windows.Forms.DialogResult.OK)
                    return;
            }
            finally
            {
                ActiveForms.Remove(dummy);
            }

            var subj = new ExecutableSubject(PathMapper.Instance.ConvertPathIgnoreErrors(ofd.FileName, PathFormat.Win32));
            AddExceptions(GlobalInstances.AppDatabase.GetExceptionsForApp(subj, true, out _), action);
        }

        // action: from BeginTrayAction, when the caller's action started.
        public void WhitelistProcesses(List<ProcessInfo> list, ServiceKey action)
        {
            var exceptions = new List<FirewallExceptionV3>();
            foreach (var sel in list)
            {
                if (string.IsNullOrEmpty(sel.Path))
                    continue;

                var subjects = new List<ExceptionSubject>();
                if (sel.Package.HasValue)
                    subjects.Add(new AppContainerSubject(sel.Package.Value));
                else if (sel.Services.Count > 0)
                {
                    foreach (var srv in sel.Services)
                        subjects.Add(new ServiceSubject(sel.Path, srv));
                }
                else
                    subjects.Add(new ExecutableSubject(sel.Path));

                foreach (var subj in subjects)
                {
                    // Check if we already have an exception for this subject
                    bool found = false;
                    foreach (var ex in exceptions)
                    {
                        if (ex.Subject.Equals(subj))
                        {
                            found = true;
                            break;
                        }
                    }
                    if (found)
                        continue;

                    // Try to recognize app based on this file
                    exceptions.AddRange(GlobalInstances.AppDatabase.GetExceptionsForApp(subj, true, out _));
                }
            }

            AddExceptions(exceptions, action);
        }

        private void mnuWhitelistByProcess_Click(object sender, EventArgs e)
        {
            if (FlashIfOpen(typeof(SettingsForm)))
                return;

            using ServiceKey? action = BeginTrayAction(ElevatedAction.Process);
            if (action is null)
                return;

            var selection = new List<ProcessInfo>();
            using (var pf = new ProcessesForm(true))
            {
                try
                {
                    ActiveForms.Add(pf);

                    if (pf.ShowDialog(null) == DialogResult.Cancel)
                        return;

                    selection.AddRange(pf.Selection);
                }
                finally
                {
                    ActiveForms.Remove(pf);
                }
            }
            WhitelistProcesses(selection, action);
        }

        // knownPassword: the password the user gave when the change started (Manage, tray actions); if there is none and
        // the service needs it, the user is asked now.
        internal PipeMessage ApplyFirewallSettings(ServerConfiguration srvConfig, bool showUI = true, string? knownPassword = null)
        {
            string? password = knownPassword;
            if ((password is null) && !AskPasswordIfLocked(out password))
                return PipeMessageLocked.Instance;

            if (!SendChange(pwd => GlobalInstances.Controller.SetServerConfig(srvConfig, pwd), password, out PipeMessage resp))
                return PipeMessageLocked.Instance;
            switch (resp.Type)
            {
                case MessageType.PUT_SETTINGS:
                    var respArgs = (PipeMessagePutSettings)resp;
                    ActiveConfig.Service = respArgs.Config;
                    GlobalInstances.ClientChangeset = respArgs.Changeset;
                    if (respArgs.State is not null)
                    {
                        // What the service has to tell comes with the change too: shown now, so that the notices this
                        // tray has shown are those of the changeset it holds (ToldChangeset).
                        FirewallState = respArgs.State;
                        ShowServiceNotices();
                    }
                    if (showUI)
                    {
                        if (respArgs.Warning)
                            ShowBalloonTip(Resources.Messages.SettingHaveChangedRetry, ToolTipIcon.Warning);
                        else
                            ShowBalloonTip(Resources.Messages.TheFirewallSettingsHaveBeenUpdated, ToolTipIcon.Info);
                    }
                    break;
                case MessageType.RESPONSE_ERROR:
                    if (showUI)
                        ShowBalloonTip(ChangesNeedElevation() ? Resources.Messages.ChangesRequireAdministrator : Resources.Messages.CouldNotApplySettingsInternalError, ToolTipIcon.Warning);
                    break;
                default:
                    if (showUI)
                        DefaultPopups(resp.Type);
                    LoadSettingsFromServer();
                    break;
            }

            return resp;
        }

        // True when the service is set to accept changes only from an elevated administrator and this controller
        // is not elevated, which is the likely reason for a RESPONSE_ERROR to a change request. Such a change starts an
        // elevated tray for it (ElevateFor).
        private static bool ChangesNeedElevation()
        {
            return ActiveConfig.Service.RequireAdminForChanges && !Utils.RunningAsAdmin();
        }

        private void DefaultPopups(MessageType op)
        {
            switch (op)
            {
                default:
                    ShowBalloonTip(Resources.Messages.Success, ToolTipIcon.Info);
                    break;
                case MessageType.RESPONSE_ERROR:
                    if (ChangesNeedElevation())
                        ShowBalloonTip(Resources.Messages.ChangesRequireAdministrator, ToolTipIcon.Warning);
                    else
                        ShowBalloonTip(Resources.Messages.OperationFailed, ToolTipIcon.Error);
                    break;
                case MessageType.RESPONSE_LOCKED:
                    ShowBalloonTip(Resources.Messages.EclusaIsCurrentlyLocked, ToolTipIcon.Warning);
                    break;
                case MessageType.COM_ERROR:
                    ShowBalloonTip(Resources.Messages.CommunicationWithTheServiceError, ToolTipIcon.Error);
                    break;
            }
        }

        public bool FlashIfOpen(Type formType)
        {
            foreach (var openForm in ActiveForms)
            {
                if (openForm.GetType() == formType)
                {
                    openForm.Activate();
                    openForm.BringToFront();
                    WindowFlasher.Flash(openForm.Handle, 2);
                    return true;
                }
            }

            return false;
        }
        public bool FlashIfOpen(Form frm)
        {
            return FlashIfOpen(frm.GetType());
        }

        private void mnuManage_Click(object sender, EventArgs e)
        {
            // The settings form should not be used with other windows at the same time
            if (ActiveForms.Count != 0)
            {
                FlashIfOpen(ActiveForms[0]);
                return;
            }
            // An "allow by window" still waiting for its click would add an exception behind Manage's back.
            CancelWindowPick();

            // When changes need an administrator, Manage opens in an elevated tray, after the Windows prompt, so that what is
            // changed in it can be applied. If the prompt is cancelled it opens here: to look, and for this user's own
            // options and password (SettingsForm refuses the rest).
            if (ChangesNeedElevation() && (ElevateFor(ElevatedAction.Manage) != ElevationStart.Declined))
                return;

            // Manage asks for the password before it opens, every time, because it shows what Eclusa allows and
            // blocks. That password serves only the offers made while Manage opens and is then dropped: it is not kept
            // while Manage stays open. OK asks for it again when it would change the service (configuration or
            // password) and checks it before the window closes, so that a wrong password does not lose the edits; that
            // one lives only until the changes are sent. (A .NET string cannot be wiped; the aim is to keep it
            // short-lived, not to erase it.) Without a password set nothing can be changed, so Manage first offers to
            // set one, as every change does, and does not open.
            LoadSettingsFromServer(out _, force: true);
            if (!BeginChange(out string? openPassword))
                return;
            // Turned on just now, the option makes this Manage one that could change nothing: it opens elevated instead, with
            // nothing typed in it yet. If the prompt is cancelled, it opens here as above.
            if (OfferRequireAdminForChanges(openPassword) && ChangesNeedElevation() && (ElevateFor(ElevatedAction.Manage) != ElevationStart.Declined))
                return;
            OfferPendingDatabase(openPassword);

            // The service gives the exceptions only to a process that showed the password: the key is asked for with the
            // one just typed, used for this one read and given back.
            ServerConfiguration? fullConfig = null;
            LoadSettingsFromServer();
            if (openPassword is not null)
            {
                GlobalInstances.Controller.TryUnlockServer(openPassword, KeyPurpose.View, out _, out string? viewKey, out _);
                if (viewKey is not null)
                {
                    using var view = new ServiceKey(GlobalInstances.Controller, viewKey);
                    fullConfig = GlobalInstances.Controller.GetFullServerConfig(view.Value);
                }
            }
            openPassword = null;
            if (fullConfig is null)
            {
                DefaultPopups(MessageType.RESPONSE_ERROR);
                return;
            }

            string? managePassword = null;
            using var sf = new SettingsForm(fullConfig, Utils.DeepClone(ActiveConfig.Controller))
            {
                WindowsFirewallProblems = new List<string>(FirewallState.WindowsFirewallProblems ?? new List<string>()),
                AuthorizeApply = AskVerifiedPassword,
            };
            ActiveForms.Add(sf);
            try
            {
                if (sf.ShowDialog() == System.Windows.Forms.DialogResult.OK)
                {
                    managePassword = sf.TakeApplyPassword();
                    var oldLang = ActiveConfig.Controller.Language;

                    // Whoever changes this option in Manage has decided: Manage does not offer it afterwards.
                    if (sf.TmpConfig.Service.RequireAdminForChanges != ActiveConfig.Service.RequireAdminForChanges)
                    {
                        ActiveConfig.Controller.RequireAdminOffered = true;
                        ActiveConfig.Controller.RequireAdminOfferedWithoutElevation = true;
                    }

                    // Save settings. Only the options edited in Manage are taken from its working copy: replacing the
                    // whole object would throw away the window layouts saved while Manage was open.
                    ActiveConfig.Controller.ApplyUserOptionsFrom(sf.TmpConfig.Controller);
                    ActiveConfig.Controller.Save();

                    // Only a changed service configuration is sent, with the password OK confirmed. Unchanged, nothing
                    // is sent (and no password was asked); without elevation, the form lets OK through only then.
                    if (sf.ServiceConfigChanged)
                        ApplyFirewallSettings(sf.TmpConfig.Service, knownPassword: managePassword);

                    // Handle password change request
                    string? newPassword = sf.NewPassword;
                    if (newPassword is not null)
                    {
                        // Pass the raw passphrase directly so the service derives PBKDF2-SHA256 (Tw370) server-side
                        // without creating an unsalted SHA-256 hash equivalent token on the client. The current password
                        // goes with it, as with every change.
                        var changing = Stopwatch.StartNew();
                        bool sent = SendChange(pwd => GlobalInstances.Controller.SetPassphrase(newPassword, pwd), managePassword, out PipeMessage answer);
                        MessageType resp = answer.Type;
                        // Logged: a change the service answers late may still be carried out after this was told it failed.
                        Utils.Log(FormattableString.Invariant($"New password from Manage: the service answered {resp} after {changing.Elapsed.TotalSeconds:0.0} s."), Utils.LOG_ID_GUI);
                        if (!sent)
                            return;
                        if (resp != MessageType.SET_PASSPHRASE)
                        {
                            // Only display a popup for setting the password if it did not succeed
                            DefaultPopups(resp);
                            return;
                        }
                        else
                        {
                            // If the operation is successfull, do not report anything as we will be setting
                            // the other settings too and we want to avoid multiple popups.
                            FirewallState.HasPassword = !string.IsNullOrEmpty(newPassword);
                        }
                    }

                    if (oldLang != ActiveConfig.Controller.Language)
                    {
                        Program.RestartOnQuit = true;
                        ExitThread();
                    }
                }
            }
            finally
            {
                ActiveForms.Remove(sf);
                managePassword = null;
                ApplyControllerSettings();
                UpdateDisplay();
            }
        }

        // Allow by window, from the password until the window is clicked or the user cancels.
        private ServiceKey? _windowAction;

        private bool CancelWindowPick()
        {
            if (!MouseInterceptor.IsStarted)
                return false;
            MouseInterceptor.Stop();
            _windowAction?.Dispose();
            _windowAction = null;
            return true;
        }

        private void mnuWhitelistByWindow_Click(object sender, EventArgs e)
        {
            if (FlashIfOpen(typeof(SettingsForm)))
                return;

            if (CancelWindowPick())
            {
                ShowBalloonTip(Resources.Messages.WhitelistingCancelled, ToolTipIcon.Info);
            }
            else
            {
                // The password comes first: the mouse is not hooked, and no window can be picked, without it.
                _windowAction?.Dispose();
                _windowAction = BeginTrayAction(ElevatedAction.Window);
                if (_windowAction is null)
                    return;
                MouseInterceptor.Start();
                ShowBalloonTip(Resources.Messages.ClickOnAWindowWhitelisting, ToolTipIcon.Info);
            }
        }

        private static readonly uint OwnProcessId = (uint)System.Diagnostics.Process.GetCurrentProcess().Id;

        internal void MouseInterceptor_MouseLButtonDown(int x, int y)
        {
            // Read now: by the time the code below runs, this click may have closed or moved the window. Eclusa's own
            // windows cannot be chosen; the click only goes to them, so that the tray menu can cancel the choice. Nor can the
            // taskbar, a notification or the desktop: dismissing Eclusa's own balloon would give the network to a part of
            // Windows that nobody meant.
            uint pid = Utils.GetPidUnderCursor(x, y);
            if ((pid == OwnProcessId) || Utils.IsShellSurfaceUnderCursor(x, y))
                return;

            // So, this looks crazy, doesn't it?
            // Call a method in a parallel thread just so that it can be called
            // on this same thread again?
            //
            // The point is, the body will execute on this same thread *after* this procedure
            // has terminated. We want this procedure to terminate before
            // calling MouseInterceptor.Dispose() or else it will lock up our UI thread for a 
            // couple of seconds. It will lock up because we are currently running in a hook procedure,
            // and MouseInterceptor.Dispose() unhooks us while we are running.
            // This apparently brings Windows temporarily to its knees. Anyway, starting
            // another thread that will invoke the body on our own thread again makes sure that the hook
            // has terminated by the time we unhook it, resolving all our problems.

            ThreadPool.QueueUserWorkItem((WaitCallback)delegate (object state)
            {
                Utils.Invoke(SyncCtx, (SendOrPostCallback)delegate (object o)
                {
                    MouseInterceptor.Stop();

                    using ServiceKey? action = _windowAction;
                    _windowAction = null;
                    if (action is null)
                        return;

                    var exePath = Utils.GetPathOfProcessUseTwService(pid, GlobalInstances.Controller);
                    var packageList = new UwpPackageList();
                    var package = packageList.FindPackageForProcess(pid);

                    ExceptionSubject subj;
                    if (package.HasValue && packageList.IsAppContainerApp(package.Value))
                    {
                        subj = new AppContainerSubject(package.Value);
                    }
                    else if (string.IsNullOrEmpty(exePath))
                    {
                        ShowBalloonTip(Resources.Messages.CannotGetExecutablePathWhitelisting, ToolTipIcon.Error);
                        return;
                    }
                    else
                    {
                        subj = new ExecutableSubject(exePath);
                    }

                    AddExceptions(GlobalInstances.AppDatabase.GetExceptionsForApp(subj, true, out _), action);
                });
            });
        }

        // Called when a user double-clicks on a popup to edit the most recent exception
        private void EditRecentException(object sender, AnyEventArgs e)
        {
            if (FlashIfOpen(typeof(SettingsForm)))
                return;

            // Only an elevated tray adds exceptions when changes need an administrator, and it keeps running while this
            // notice can be clicked (HandBackIfIdle); the exception itself cannot follow it to another tray.
            using ServiceKey? action = BeginTrayAction(ElevatedAction.None);
            if (action is null)
                return;

            using var f = new ApplicationExceptionForm((FirewallExceptionV3)e.Arg!);
            if (f.ShowDialog() == DialogResult.Cancel)
                return;

            // Add exceptions, along with other files that belong to this app. The form already warned about programs
            // that run other programs' code.
            AddExceptions(f.ExceptionSettings, action, false, confirmedInForm: true);
        }

        // action: from BeginTrayAction. Only these exceptions are sent, with that one-use key; the service adds them to its
        // own configuration, which the tray neither has nor sends.
        // confirmedInForm: the caller showed the exception form, which already warned about programs that run other
        // programs' code.
        internal void AddExceptions(List<FirewallExceptionV3> list, ServiceKey action, bool showEditUi = true, bool confirmedInForm = false)
        {
            if (list.Count == 0)
                // Nothing to do
                return;

            LoadSettingsFromServer();

            bool single = (list.Count == 1);

            if (single && ActiveConfig.Controller.AskForExceptionDetails && showEditUi)
            {
                using var f = new ApplicationExceptionForm(list[0]);
                if (f.ShowDialog() == DialogResult.Cancel)
                    return;

                list.Clear();
                list.AddRange(f.ExceptionSettings);
                single = (list.Count == 1);
                confirmedInForm = true;
            }

            // Whitelisting by window, process or executable without the form: warn here instead.
            if (!confirmedInForm && !Utils.ConfirmCodeRunnerExceptions(list))
                return;

            // The form shows one exception only; the others of an application that has several come from the database.
            bool setInForm = confirmedInForm && single;
            PipeMessage resp = GlobalInstances.Controller.AddExceptions(list, action.Value, setInForm);
            if (resp.Type == MessageType.RESPONSE_LOCKED)
            {
                // The key expired while the user was choosing, or a Lock revoked it: ask again rather than lose the choice.
                using ServiceKey? renewed = BeginTrayAction(ElevatedAction.None);
                if (renewed is null)
                    return;
                resp = GlobalInstances.Controller.AddExceptions(list, renewed.Value, setInForm);
                if (resp.Type == MessageType.ADD_EXCEPTIONS)
                    renewed.MarkUsed();
            }
            switch (resp.Type)
            {
                case MessageType.ADD_EXCEPTIONS:
                    action.MarkUsed();
                    LoadSettingsFromServer();
                    if (!single)
                    {
                        ShowBalloonTip(Resources.Messages.TheFirewallSettingsHaveBeenUpdated, ToolTipIcon.Info);
                    }
                    else
                    {
                        bool signedAndValid = false;
                        if (list[0].Subject is ExecutableSubject exesub)
                            signedAndValid = exesub.IsSigned && exesub.CertValid;

                        if (signedAndValid)
                            ShowBalloonTip(string.Format(CultureInfo.CurrentCulture, Resources.Messages.FirewallRulesForRecognizedChanged, list[0].Subject.ToString()), ToolTipIcon.Info, 5000, EditRecentException, Utils.DeepClone(list[0]));
                        else
                            ShowBalloonTip(string.Format(CultureInfo.CurrentCulture, Resources.Messages.FirewallRulesForUnrecognizedChanged, list[0].Subject.ToString()), ToolTipIcon.Info, 5000, EditRecentException, Utils.DeepClone(list[0]));
                    }
                    break;
                case MessageType.RESPONSE_ERROR:
                    if (ChangesNeedElevation())
                        ShowBalloonTip(Resources.Messages.ChangesRequireAdministrator, ToolTipIcon.Warning);
                    else
                        ShowBalloonTip(string.Format(CultureInfo.CurrentCulture, Resources.Messages.CouldNotWhitelistProcess, list[0].Subject.ToString()), ToolTipIcon.Warning);
                    break;
                default:
                    DefaultPopups(resp.Type);
                    LoadSettingsFromServer();
                    break;
            }
        }

        // ----- Password model -----
        // With a password set, the service is locked at all times except during AutoLearn. Every change carries the
        // password and the service checks it with that change alone; it never unlocks for it, so no other program can
        // slip a change of its own in. The password is asked when a change starts, and nothing changes before it is
        // applied:
        //  * Manage asks when it opens, every time, since it shows what is allowed and blocked; that password is used
        //    for the offers made while it opens and then dropped. OK asks again when it changes the service. Changing
        //    the password there needs the current one, not an administrator; nor does setting the first one.
        //  * Connections asks when it opens, every time, since it shows what is blocked, and keeps only a view key.
        //  * Tray actions ask when they start (before any picker) and keep only a one-use key for that change
        //    (BeginTrayAction).
        //  * AutoLearn asks every time it starts. The service then gives this controller an AutoLearn key, which lets it
        //    answer Allow without the password for CallerKeys.Lifetime (10 minutes) from when the password was given,
        //    unless every Allow asks for it; then the password is asked again. The service stays locked meanwhile.
        // The password is mandatory: while none is set the service accepts no change that could open access, and every
        // change offers to set one instead (OfferPasswordSetupForChange).

        // Password prompts on screen. No AutoLearn alert opens over one (see ProcessNextAutoLearnCandidate): it would take
        // the focus, and the keys typed for the password would answer the alert.
        private int _passwordPromptsOpen;

        // Shows the password prompt. False if the user cancels.
        private bool AskPassword(out string? password)
        {
            password = null;
            using var pf = new PasswordForm();
            ++_passwordPromptsOpen;
            try
            {
                if (pf.ShowDialog() != DialogResult.OK)
                    return false;
            }
            finally
            {
                --_passwordPromptsOpen;
                ShowNextAutoLearnAlertLater();
            }

            password = pf.Passphrase;
            return true;
        }

        // Shows the next AutoLearn alert, if one waits, once the caller is done.
        private void ShowNextAutoLearnAlertLater()
        {
            int sessionId = _autoLearnSessionId;
            SyncCtx?.Post(delegate
            {
                if ((sessionId == _autoLearnSessionId) && (FirewallState.Mode == FirewallMode.Learning))
                    ProcessNextAutoLearnCandidate();
            }, null);
        }

        // Asks the service whether changes need the password. False if it does not answer (the user is told): without an
        // answer, neither the password prompt nor the offer to set a first password would be right.
        private bool TryReadLocked(out bool locked)
        {
            bool? answer = GlobalInstances.Controller.IsServerLocked;
            locked = answer ?? true;
            if (answer is null)
            {
                DefaultPopups(MessageType.COM_ERROR);
                return false;
            }
            this.Locked = locked;
            return true;
        }

        // Asks for the password a change needs. With no password set, offers to set one and cancels the change (false).
        // False if the user cancels.
        private bool AskPasswordIfLocked(out string? password)
        {
            password = null;
            if (!TryReadLocked(out bool locked))
                return false;
            if (!locked)
                return OfferPasswordSetupForChange();
            return AskPassword(out password);
        }

        /// <summary>
        /// Called when a change starts, before any picker or form: asks for the password and checks it, so that a wrong
        /// password is caught before the user picks or edits anything. The service stays locked; the caller sends
        /// <paramref name="password"/> with the change. With no password set, offers to set one and returns false. False
        /// if the user cancels or the password is wrong (the user is told).
        /// </summary>
        internal bool BeginChange(out string? password)
        {
            password = null;
            if (!TryReadLocked(out bool locked))
                return false;
            if (!locked)
                return OfferPasswordSetupForChange();

            password = AskVerifiedPassword();
            return password is not null;
        }

        /// <summary>
        /// Starts an action that allows something chosen in the tray or in Connections: asks for the password and gets the
        /// service's key for one change by this process, before the user chooses anything. The password is not kept. Null
        /// if the user cancels or may not make changes (the user is told). Dispose it when the action ends.
        /// </summary>
        /// <param name="elevateFor">
        /// When changes need an administrator and this tray runs without elevation, what the elevated tray begins with (see
        /// ElevateFor); this tray then closes and null is returned.
        /// </param>
        internal ServiceKey? BeginTrayAction(ElevatedAction elevateFor)
        {
            if (ChangesNeedElevation())
            {
                ElevateOrExplain(elevateFor);
                return null;
            }
            return AskForKey(KeyPurpose.TrayAction);
        }

        /// <summary>
        /// Before Connections, which shows what Eclusa blocks: asks for the password and gets the service's key for
        /// reading it. The service refuses the firewall log to any process without one. Null if the user cancels.
        /// </summary>
        internal ServiceKey? BeginView()
        {
            return AskForKey(KeyPurpose.View);
        }

        private ServiceKey? AskForKey(KeyPurpose purpose)
        {
            if (!TryReadLocked(out bool locked))
                return null;
            if (!locked)
            {
                OfferPasswordSetupForChange();
                return null;
            }

            if (AskVerifiedPassword(purpose, out string? key) is null)
                return null;
            if (key is null)
            {
                DefaultPopups(MessageType.RESPONSE_ERROR);
                return null;
            }
            return new ServiceKey(GlobalInstances.Controller, key);
        }

        /// <summary>
        /// Asks for the password and has the service check it, without unlocking it. Null if the user cancels or the
        /// password is wrong (the user is told). Manage calls it from OK, before closing.
        /// </summary>
        private string? AskVerifiedPassword() => AskVerifiedPassword(KeyPurpose.None, out _);

        private string? AskVerifiedPassword(KeyPurpose purpose, out string? key)
        {
            key = null;
            if (!AskPassword(out string? typed) || (typed is null))
                return null;

            MessageType resp = GlobalInstances.Controller.TryUnlockServer(typed, purpose, out string? autoLearnKey, out key, out int? retryAfterSeconds);
            switch (resp)
            {
                case MessageType.UNLOCK:
                    // The service only confirmed the password and stays locked. During AutoLearn it also gave this
                    // controller a new AutoLearn key, which it keeps for answering prompts.
                    if (autoLearnKey is not null)
                        AutoLearnKey = autoLearnKey;
                    this.Locked = GlobalInstances.Controller.IsServerLocked ?? this.Locked;
                    return typed;
                case MessageType.RESPONSE_ERROR:
                    ShowPasswordRefusal(retryAfterSeconds);
                    return null;
                default:
                    DefaultPopups(resp);
                    return null;
            }
        }

        internal enum PasswordRefusal
        {
            /// <summary>The service checked the password and it was wrong.</summary>
            WrongPassword,
            /// <summary>Not checked, during a cooldown: only waiting helps.</summary>
            Wait,
            /// <summary>Not checked, during a cooldown of callers without elevation: an elevated Eclusa's password is still checked.</summary>
            WaitOrElevate,
        }

        // What to tell the user when the service refused a password: a cooldown is not called a wrong password.
        internal static PasswordRefusal RefusalNotice(int? retryAfterSeconds, bool elevated)
        {
            if (retryAfterSeconds is null)
                return PasswordRefusal.WrongPassword;
            return elevated ? PasswordRefusal.Wait : PasswordRefusal.WaitOrElevate;
        }

        // A wait as the notices show it: seconds up to a minute and a half, then whole minutes, rounded up.
        internal static string WaitText(int seconds)
        {
            seconds = Math.Max(1, seconds);
            return (seconds <= 90)
                ? string.Format(CultureInfo.CurrentCulture, "{0} s", seconds)
                : string.Format(CultureInfo.CurrentCulture, "{0} min", (seconds + 59) / 60);
        }

        /// <summary>
        /// Tells the user why the service refused a password. During a cooldown of callers without elevation, when
        /// <paramref name="elevate"/> names the change, it is offered in an elevated tray (the Windows prompt), whose
        /// password the cooldown does not hold back.
        /// </summary>
        private void ShowPasswordRefusal(int? retryAfterSeconds, ElevatedAction? elevate = null)
        {
            switch (RefusalNotice(retryAfterSeconds, Utils.RunningAsAdmin()))
            {
                case PasswordRefusal.WrongPassword:
                    ShowBalloonTip(Resources.Messages.UnlockFailed, ToolTipIcon.Error);
                    break;
                case PasswordRefusal.Wait:
                    ShowBalloonTip(string.Format(CultureInfo.CurrentCulture, Resources.Messages.PasswordCooldown, WaitText(retryAfterSeconds!.Value)), ToolTipIcon.Warning, 10000);
                    break;
                case PasswordRefusal.WaitOrElevate:
                    if ((elevate is ElevatedAction action) && (ElevateFor(action) == ElevationStart.Started))
                        break;
                    ShowBalloonTip(string.Format(CultureInfo.CurrentCulture, Resources.Messages.PasswordCooldownUseAdministrator, WaitText(retryAfterSeconds!.Value)), ToolTipIcon.Warning, 15000);
                    break;
            }
        }

        /// <summary>
        /// Sends a change with <paramref name="password"/> (null when the service does not need it). If the service
        /// refuses it as locked, because the password is wrong or the lock state changed in the meantime, the user is
        /// asked once more. False if the user cancels or the password is refused again (the user is told).
        /// </summary>
        private bool SendChange(Func<string?, PipeMessage> send, string? password, out PipeMessage resp, ElevatedAction? elevateOnCooldown = null)
        {
            resp = send(password);
            if (resp.Type != MessageType.RESPONSE_LOCKED)
                return true;

            // A password the user gave and the service refused denies the change: it is not asked again, the user can
            // start the action over. Entering AutoLearn with a wrong password is refused this way.
            if (password is not null)
            {
                ShowPasswordRefusal(PipeMessageLocked.RetryAfterOf(resp), elevateOnCooldown);
                return false;
            }

            // No password was asked when the change started (a restricting mode switch, or the state changed in the
            // meantime): ask once now, or offer to set one if there is none.
            if (!AskPasswordIfLocked(out password) || (password is null))
                return false;

            resp = send(password);
            if (resp.Type != MessageType.RESPONSE_LOCKED)
                return true;

            ShowPasswordRefusal(PipeMessageLocked.RetryAfterOf(resp), elevateOnCooldown);
            return false;
        }

        // A locked session may be left alone for a while: the key that answers AutoLearn prompts without the password goes,
        // so the next prompt after unlocking asks for it again. The service revokes the session's key too, when it is
        // told of the lock; this only shortens the key's life in this process.
        private void SystemEvents_SessionSwitch(object sender, Microsoft.Win32.SessionSwitchEventArgs e)
        {
            if ((e.Reason == Microsoft.Win32.SessionSwitchReason.SessionLock)
                || (e.Reason == Microsoft.Win32.SessionSwitchReason.ConsoleDisconnect)
                || (e.Reason == Microsoft.Win32.SessionSwitchReason.RemoteDisconnect))
            {
                AutoLearnKey = null;
            }
        }

        private void mnuLock_Click(object sender, EventArgs e)
        {
            MessageType lockResp = GlobalInstances.Controller.LockServer();
            if ((lockResp == MessageType.LOCK) || (lockResp == MessageType.RESPONSE_LOCKED))
            {
                // The service revoked the AutoLearn key.
                AutoLearnKey = null;
                this.Locked = true;
            }

            UpdateDisplay();
        }

        private void mnuEnableHostsBlocklist_Click(object sender, EventArgs e)
        {
            // The item shows the state; clicking it asks for the other one.
            SetBlocklists(!mnuEnableHostsBlocklist.Checked);
        }

        private void SetBlocklists(bool enable)
        {
            if (FlashIfOpen(typeof(SettingsForm)))
                return;

            if (ChangesNeedElevation())
            {
                ElevateOrExplain(enable ? ElevatedAction.BlocklistsOn : ElevatedAction.BlocklistsOff);
                mnuEnableHostsBlocklist.Checked = ActiveConfig.Service.Blocklists.EnableBlocklists;
                return;
            }

            LoadSettingsFromServer();
            if (ActiveConfig.Service.Blocklists.EnableBlocklists == enable)
            {
                mnuEnableHostsBlocklist.Checked = enable;
                return;
            }

            // Copy, so that settings are not changed if they cannot be saved
            ServerConfiguration confCopy = Utils.DeepClone(ActiveConfig.Service);
            confCopy.Blocklists.EnableBlocklists = enable;
            if (confCopy.Blocklists.EnableBlocklists
                && !confCopy.Blocklists.EnableHostsBlocklist
                && !confCopy.Blocklists.EnablePortBlocklist)
            {
                confCopy.Blocklists.EnableHostsBlocklist = true;
            }
            ApplyFirewallSettings(confCopy);

            mnuEnableHostsBlocklist.Checked = ActiveConfig.Service.Blocklists.EnableBlocklists;
        }

        private void ShowBalloonTip(string msg, ToolTipIcon icon, int period_ms = 5000, EventHandler<AnyEventArgs>? balloonClicked = null, object? handlerArg = null)
        {
            // Without its icon, Windows shows nothing.
            if (Tray.Visible)
                Balloons.Add(new Balloon(msg, icon, period_ms, (balloonClicked is null) ? null : () => balloonClicked(Tray, new AnyEventArgs(handlerArg))));
        }

        private void ShowBalloon(Balloon balloon)
        {
            BalloonTimer.Stop();
            BalloonTimer.Start();
            Tray.ShowBalloonTip(balloon.PeriodMs, Resources.Messages.Eclusa, balloon.Text, balloon.Icon);
            Thread.Sleep(500);
        }

        private void BalloonTimer_Tick(object sender, EventArgs e)
        {
            // While Windows is locked, nobody sees the next one.
            if (Utils.IsSessionLocked())
                return;

            Balloons.Tick(Utils.IsNotificationOnScreen(), Utils.IsUserActive());
            ShowNextBalloon();
        }

        private void Tray_BalloonTipClosed(object sender, EventArgs e)
        {
            Balloons.Closed();
            ShowNextBalloon();
        }

        private void ShowNextBalloon()
        {
            if (Balloons.IsBusy)
                return;

            BalloonTimer.Stop();
            if (Tray.Visible)
                Balloons.ShowNext();
        }

        private void SetHotkey(System.ComponentModel.ComponentResourceManager resman, ref Hotkey? hk, HandledEventHandler hkCallback, Keys keyCode, ToolStripMenuItem menu, string mnuName)
        {
            if (ActiveConfig.Controller.EnableGlobalHotkeys)
            {   // enable hotkey
                if (hk == null)
                {
                    hk = new Hotkey(keyCode, true, true, false, false);
                    hk.Pressed += hkCallback;
                    if (!hk.Register())
                        RetryHotkeysLater();
                    resman.ApplyResources(menu, mnuName);
                }
            }
            else
            {   // disable hotkey
                hk?.Dispose();
                hk = null;
                menu.ShortcutKeyDisplayString = string.Empty;
            }
        }

        // The tray this one takes over from (ElevateFor, HandBackIfIdle) may still hold the hotkeys for a moment.
        private void RetryHotkeysLater()
        {
            if (HotkeyRetryTimer is not null)
                return;
            _hotkeyRetries = 0;
            HotkeyRetryTimer = new System.Windows.Forms.Timer(components) { Interval = 1000 };
            HotkeyRetryTimer.Tick += (sender, args) =>
            {
                bool missing = false;
                foreach (Hotkey? hk in new[] { HotKeyWhitelistWindow, HotKeyWhitelistExecutable, HotKeyWhitelistProcess })
                {
                    if ((hk is not null) && !hk.Registered && !hk.Register())
                        missing = true;
                }
                if (!missing || (++_hotkeyRetries >= 10))
                {
                    HotkeyRetryTimer.Stop();
                    HotkeyRetryTimer.Dispose();
                    HotkeyRetryTimer = null;
                }
            };
            HotkeyRetryTimer.Start();
        }

        private void ApplyControllerSettings()
        {
            var resources = new System.ComponentModel.ComponentResourceManager(typeof(EclusaController));
            SetHotkey(resources, ref HotKeyWhitelistWindow, new HandledEventHandler(HotKeyWhitelistWindow_Pressed), Keys.W, mnuWhitelistByWindow, "mnuWhitelistByWindow");
            SetHotkey(resources, ref HotKeyWhitelistExecutable, new HandledEventHandler(HotKeyWhitelistExecutable_Pressed), Keys.E, mnuWhitelistByExecutable, "mnuWhitelistByExecutable");
            SetHotkey(resources, ref HotKeyWhitelistProcess, new HandledEventHandler(HotKeyWhitelistProcess_Pressed), Keys.P, mnuWhitelistByProcess, "mnuWhitelistByProcess");
        }

        private void mnuElevate_Click(object sender, EventArgs e)
        {
            switch (ElevateFor(ElevatedAction.None))
            {
                case ElevationStart.Declined:
                    ShowBalloonTip(Resources.Messages.CouldNotElevatePrivileges, ToolTipIcon.Error);
                    break;
                case ElevationStart.ManageOpen:
                    ShowBalloonTip(Resources.Messages.CloseManageFirst, ToolTipIcon.Warning);
                    break;
            }
        }

        private enum ElevationStart
        {
            /// <summary>The elevated tray was started; this one is closing.</summary>
            Started,
            /// <summary>The prompt was cancelled or the tray could not be started: this one stays, and nothing happened.</summary>
            Declined,
            /// <summary>Manage is open here, with edits that closing it would throw away: it was brought to the front instead.</summary>
            ManageOpen,
        }

        /// <summary>
        /// For a change that needs an administrator, from a tray without elevation: starts an elevated tray, after the Windows
        /// prompt, that begins with <paramref name="action"/> (TakeElevatedAction), and closes this one. Not while Manage is
        /// open here (after its own prompt was cancelled): closing this tray would close Manage and lose what was typed in it.
        /// </summary>
        /// <remarks>
        /// The tray runs without elevation, so that nothing the user's other programs can set (the environment, the user's
        /// registry) reaches an elevated process without the prompt. The elevated tray gives way to one without elevation as
        /// soon as it has nothing left to do (HandBackIfIdle).
        /// </remarks>
        private ElevationStart ElevateFor(ElevatedAction action)
        {
            if (FlashIfOpen(typeof(SettingsForm)))
                return ElevationStart.ManageOpen;

            try
            {
                // The language goes along: with another account's credentials, the elevated tray would otherwise speak that
                // account's language (as PasswordSetup.StartReset does).
                // So do the notices this one has shown, so that the elevated tray does not show them again.
                Utils.StartProcessAndForget(AppPaths.ExecutablePath, ControllerCliArgs.ElevatedCommandLine(action, CultureInfo.CurrentUICulture.Name, ToldChangeset()), true);
            }
            catch (Win32Exception)
            {
                return ElevationStart.Declined;       // the prompt was cancelled
            }
            catch (Exception e)
            {
                Utils.LogException(e, Utils.LOG_ID_GUI);
                return ElevationStart.Declined;
            }

            CancelWindowPick();
            // Hidden first, as Quit does: a process that exits with its icon still shown leaves the icon behind until the
            // mouse passes over it.
            Tray.Visible = false;
            System.Windows.Forms.Application.Exit();
            return ElevationStart.Started;
        }

        /// <summary>The same, and a notice when nothing started: the change needs an administrator, or Manage is open here.</summary>
        private void ElevateOrExplain(ElevatedAction action)
        {
            switch (ElevateFor(action))
            {
                case ElevationStart.Declined:
                    ShowBalloonTip(Resources.Messages.ChangesRequireAdministrator, ToolTipIcon.Warning);
                    break;
                case ElevationStart.ManageOpen:
                    ShowBalloonTip(Resources.Messages.CloseManageFirst, ToolTipIcon.Warning);
                    break;
            }
        }

        /// <summary>
        /// In an elevated tray started by ElevateFor: begins what the tray without elevation was asked to do. Once, after the
        /// service answered and the start-up notices were shown; if the service has not answered yet, once it does
        /// (LoadSettingsFromServer). Every change still asks for the password here.
        /// </summary>
        /// <remarks>
        /// Any program of the user can start an elevated tray with /then, behind a genuine Eclusa prompt. For the changes
        /// whose only window is the password prompt (a mode, the blocklists on or off), that prompt names the change in its
        /// title, so that the password is not given to a change the user did not choose.
        /// </remarks>
        private void TakeElevatedAction()
        {
            ElevatedAction action = StartupOpts.Controller.ThenAction;
            if (_elevatedActionTaken || (action == ElevatedAction.None))
                return;
            if (FirewallState.Mode == FirewallMode.Unknown)
            {
                _elevatedActionWaitsForService = true;
                return;
            }
            _elevatedActionTaken = true;
            _elevatedActionWaitsForService = false;

            if (!Utils.RunningAsAdmin())
            {
                // Started without elevation after all (Windows without UAC gives a standard user's runas no elevation).
                ShowBalloonTip(Resources.Messages.ChangesRequireAdministrator, ToolTipIcon.Warning);
                return;
            }

            PasswordForm.NextPurpose = action switch
            {
                ElevatedAction.Normal => mnuModeNormal.Text,
                ElevatedAction.Learning => mnuModeLearn.Text,
                ElevatedAction.AutoLearn => mnuModeLearn.Text,
                ElevatedAction.BlocklistsOn => mnuEnableHostsBlocklist.Text,
                ElevatedAction.BlocklistsOff => Resources.Messages.DisableBlocklists,
                _ => null
            };
            try
            {
                TakeElevatedActionNow(action);
            }
            finally
            {
                PasswordForm.NextPurpose = null;
            }
        }

        private void TakeElevatedActionNow(ElevatedAction action)
        {
            switch (action)
            {
                case ElevatedAction.Manage:
                    mnuManage_Click(this, EventArgs.Empty);
                    break;
                case ElevatedAction.Executable:
                    mnuWhitelistByExecutable_Click(this, EventArgs.Empty);
                    break;
                case ElevatedAction.Process:
                    mnuWhitelistByProcess_Click(this, EventArgs.Empty);
                    break;
                case ElevatedAction.Window:
                    mnuWhitelistByWindow_Click(this, EventArgs.Empty);
                    break;
                case ElevatedAction.Connections:
                    mnuConnections_Click(this, EventArgs.Empty);
                    break;
                case ElevatedAction.Normal:
                    mnuModeNormal_Click(this, EventArgs.Empty);
                    break;
                case ElevatedAction.Learning:
                    mnuModeLearn_Click(this, EventArgs.Empty);
                    break;
                case ElevatedAction.AutoLearn:
                    if ((FirewallState.Mode == FirewallMode.Learning) && (AutoLearnKey is null) && RenewAutoLearnKey())
                        UpdateDisplay();
                    break;
                case ElevatedAction.BlocklistsOn:
                    SetBlocklists(true);
                    break;
                case ElevatedAction.BlocklistsOff:
                    SetBlocklists(false);
                    break;
            }
        }

        /// <summary>
        /// An elevated tray gives way to the session user's tray without elevation once it has had nothing to do for
        /// <see cref="HandBackDelay"/>: no window, menu, dialog, pick, balloon, AutoLearn prompt or AutoLearn key of its own,
        /// and no process it started still running (a password reset or an update). Nor a notification on screen for a while
        /// after a balloon of its own that a click acts on (BalloonQueue.ClickableMayBeOnScreen): Windows may leave that balloon
        /// on screen after this tray has counted it gone (a notification that took the keyboard stays), and also after this tray
        /// has exited, when a click on it reaches nobody and the next tray's balloons wait behind it. Any notification counts,
        /// as which one it is cannot be told; the while is short, and longer only while a notification keeps the keyboard, so
        /// that another program's notification, which may stay until the user acts, does not keep this tray elevated for
        /// long. Another tray in the session does not
        /// hold it: the service then starts none. The service
        /// starts the other one when this one has exited, so that the two never run at once. It decides whether there is one
        /// to give way to: there is, unless the session's own user runs every program elevated (UAC off, or the built-in
        /// Administrator without Admin Approval Mode); an elevation with another account's credentials gives way too.
        /// </summary>
        private void HandBackIfIdle()
        {
            if (Balloons.ClickableMayStay && Utils.NotificationHasKeyboard())
                Balloons.NotificationKeepsKeyboard();
            bool idle = IsIdleForHandBack(
                Tray.Visible,
                FirewallState.Mode != FirewallMode.Unknown,
                TrayMenuShowing,
                System.Windows.Forms.Application.OpenForms.Count,
                MouseInterceptor.IsStarted,
                AutoLearnKey is not null,
                (_activeAutoLearnForm is not null) || (_clientAutoLearnQueue.Count != 0),
                Balloons.IsBusy || Balloons.HasWaiting,
                () => Utils.ThreadShowsWindow() || Utils.StartedProcessRunning(),
                Balloons.ClickableMayBeOnScreen,
                Utils.IsNotificationOnScreen);
            if (!_handBackClock.IsDue(idle, _handBackWatch.Elapsed))
                return;

            _handBackClock.Reset();
            MessageType resp;
            try
            {
                resp = GlobalInstances.Controller.StartTrayAfterExit(ToldChangeset());
            }
            catch (Exception e)
            {
                Utils.LogException(e, Utils.LOG_ID_GUI);
                return;     // tried again later
            }
            if (resp == MessageType.RESPONSE_ERROR)
            {
                // Nothing to give way to: this user's programs all run elevated (or the service could not tell who the
                // session's user is, which needs nobody to be logged on). The tray stays.
                HandBackTimer?.Stop();
                return;
            }
            if (resp != MessageType.START_TRAY_AFTER_EXIT)
                return;     // the service could not be reached: tried again later

            HandBackTimer?.Stop();
            Tray.Visible = false;
            ExitThread();
        }

        /// <summary>
        /// Whether an elevated tray has nothing to do (HandBackIfIdle). The last checks are the costliest: only asked when the
        /// rest hold, and whether a notification is on screen only when <paramref name="clickableMayBeOnScreen"/>.
        /// </summary>
        internal static bool IsIdleForHandBack(bool trayShown, bool modeKnown, bool menuShowing, int openForms, bool pickingWindow,
            bool holdsAutoLearnKey, bool autoLearnPromptWaiting, bool balloonShowing, Func<bool> showsOtherWindow,
            bool clickableMayBeOnScreen, Func<bool> notificationOnScreen)
        {
            return trayShown && modeKnown && !menuShowing && (openForms == 0) && !pickingWindow && !holdsAutoLearnKey
                && !autoLearnPromptWaiting && !balloonShowing && !showsOtherWindow()
                && !(clickableMayBeOnScreen && notificationOnScreen());
        }

        private void mnuConnections_Click(object sender, EventArgs e)
        {
            if (FlashIfOpen(typeof(SettingsForm)))
                return;
            if (FlashIfOpen(typeof(ConnectionsForm)))
                return;

            // Connections shows what Eclusa blocks, so it asks for the password first, as Manage does.
            ServiceKey? view = BeginView();
            if (view is null)
                return;

            using var cf = new ConnectionsForm(this, view);
            try
            {
                ActiveForms.Add(cf);
                cf.ShowDialog();
            }
            finally
            {
                ActiveForms.Remove(cf);
            }
        }

        private void Tray_MouseClick(object sender, MouseEventArgs e)
        {
            if (e.Button == System.Windows.Forms.MouseButtons.Left)
            {
                Utils.SafeNativeMethods.DoMouseRightClick();
            }

            if (e.Button == System.Windows.Forms.MouseButtons.Middle)
            {
                mnuConnections_Click(sender, e);
            }
        }

        private void Tray_BalloonTipClicked(object sender, EventArgs e)
        {
            Balloon? clicked = Balloons.Last;
            Balloons.EndByClick();
            // Posted: what the click leads to comes first.
            SyncCtx?.Post(delegate { ShowNextBalloon(); }, null);

            // Enter on the lock screen, meant to leave it, clicks a notification shown there. What that opens would lie
            // under the lock screen and take the Windows password typed next. AutoLearn's notice comes back after the unlock.
            if (Utils.IsSessionLocked())
            {
                _autoLearnPendingNotice.Reset();
                return;
            }

            clicked?.Clicked?.Invoke();
        }

        private void LoadDatabase()
        {
            try
            {
                GlobalInstances.AppDatabase = DatabaseClasses.AppDatabase.Load();
            }
            catch
            {
                GlobalInstances.AppDatabase = new DatabaseClasses.AppDatabase();
                ThreadPool.QueueUserWorkItem((WaitCallback)delegate (object state)
                {
                    Utils.Invoke(SyncCtx, (SendOrPostCallback)delegate (object o)
                    {
                        ShowBalloonTip(Resources.Messages.DatabaseIsMissingOrCorrupt, ToolTipIcon.Warning);
                    });
                });

                throw;
            }
        }

        private void mnuModeLearn_Click(object sender, EventArgs e)
        {
            // AutoLearn starts only from Normal, so that starting it never changes which applications can use the network
            // (the service refuses it too). Explained here before any password is asked.
            if ((FirewallState.Mode != FirewallMode.Normal) && (FirewallState.Mode != FirewallMode.Learning))
            {
                Utils.SplitFirstLine(Resources.Messages.AutoLearnOnlyFromNormal, out string onlyFirstLine, out string onlyContent);
                var info = new TaskDialog
                {
                    CustomMainIcon = Resources.Icons.firewall,
                    WindowTitle = Resources.Messages.Eclusa,
                    MainInstruction = onlyFirstLine,
                    Content = onlyContent,
                    AllowDialogCancellation = true,
                    CommonButtons = TaskDialogCommonButtons.Ok
                };
                info.Show();
                return;
            }

            // The password is asked at once and is the confirmation: a wrong one denies AutoLearn (SetMode). With no
            // password set, AutoLearn cannot start (SetMode offers to set one).
            SetMode(FirewallMode.Learning);
            UpdateDisplay();
        }

        private void SyncAutoLearnPollingState()
        {
            if (FirewallState.Mode == FirewallMode.Learning)
            {
                if (!_autoLearnClientActive)
                {
                    unchecked { ++_autoLearnSessionId; }
                    _autoLearnClientActive = true;
                    _clientAutoLearnQueue.Clear();
                    _clientAutoLearnSeen.Clear();
                    _autoLearnProcessingCurrent = false;
                }

                if (!AutoLearnTimer.Enabled)
                {
                    AutoLearnTimer.Enabled = true;
                }
            }
            else if (_autoLearnClientActive || AutoLearnTimer.Enabled || (_clientAutoLearnQueue.Count > 0) || (_activeAutoLearnForm is not null))
            {
                StopAndClearAutoLearnClientState();
            }
        }

        private void StopAndClearAutoLearnClientState()
        {
            unchecked { ++_autoLearnSessionId; }
            _autoLearnClientActive = false;
            AutoLearnKey = null;
            _autoLearnProcessingCurrent = false;

            if (AutoLearnTimer != null)
            {
                AutoLearnTimer.Enabled = false;
            }

            _clientAutoLearnQueue.Clear();
            _clientAutoLearnSeen.Clear();

            AutoLearnAlertForm? activeForm = _activeAutoLearnForm;
            _activeAutoLearnForm = null;
            if (activeForm is not null)
            {
                activeForm.DismissSilently();
                activeForm.Dispose();
            }
        }

        private static bool IsExecutableAlreadyAllowedInActiveProfile(string appPath)
        {
            if (Utils.IsNullOrEmpty(appPath))
                return true;

            List<FirewallExceptionV3> appExceptions = ActiveConfig.Service.ActiveProfile.AppExceptions;
            for (int i = 0; i < appExceptions.Count; ++i)
            {
                if ((appExceptions[i].Subject is ExecutableSubject exeSubj)
                    && string.Equals(exeSubj.ExecutablePath, appPath, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        // Whether an inbound request can still be offered: the application's exceptions must all be TCP/UDP ones (the
        // kind this prompt extends) and must not already open listening on every port. Explicit blocks, unrestricted
        // and custom-rule exceptions are left as the user made them. localNetworkOnly: whether any of them is limited
        // to the local network, which the new rule keeps (see AutoLearnSessionQueue.CreateInboundPolicy).
        private static bool CanOfferInbound(string appPath, out bool localNetworkOnly)
        {
            localNetworkOnly = false;
            if (Utils.IsNullOrEmpty(appPath))
                return false;

            bool found = false;
            List<FirewallExceptionV3> appExceptions = ActiveConfig.Service.ActiveProfile.AppExceptions;
            for (int i = 0; i < appExceptions.Count; ++i)
            {
                if (!((appExceptions[i].Subject is ExecutableSubject exeSubj)
                    && string.Equals(exeSubj.ExecutablePath, appPath, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                if (appExceptions[i].Policy is not TcpUdpPolicy tcpUdp)
                    return false;
                if ((tcpUdp.AllowedLocalTcpListenerPorts == "*") && (tcpUdp.AllowedLocalUdpListenerPorts == "*"))
                    return false;

                found = true;
                localNetworkOnly |= tcpUdp.LocalNetworkOnly;
            }

            return found;
        }

        // Whether a prompt is still worth showing, given the exceptions as they are now.
        private static bool IsAutoLearnCandidateStillOpen(AutoLearnCandidate candidate)
        {
            // The AutoLearn key expired and the configuration was read without the exceptions: it cannot be told, and
            // Allow asks for the password first.
            if (ActiveConfig.Service.ExceptionsOmitted)
                return true;

            return candidate.IsInboundRequest
                ? CanOfferInbound(candidate.AppPath, out _)
                : !IsExecutableAlreadyAllowedInActiveProfile(candidate.AppPath);
        }

        private void AutoLearnTimer_Tick(object sender, EventArgs e)
        {
            if (FirewallState.Mode != FirewallMode.Learning)
            {
                StopAndClearAutoLearnClientState();
                return;
            }

            // Polling continues while the service is password-locked: it then releases no candidate details,
            // only the number of prompts waiting, so the user can be told to unlock instead of seeing nothing.
            if (_autoLearnPollInFlight || (SyncCtx is null))
                return;

            int sessionId = _autoLearnSessionId;
            string? autoLearnKey = AutoLearnKey;
            _autoLearnPollInFlight = true;

            ThreadPool.QueueUserWorkItem(delegate
            {
                AutoLearnCandidate[] fetched = Array.Empty<AutoLearnCandidate>();
                int pendingCount = 0;
                try
                {
                    PipeRequest req = GlobalInstances.Controller.BeginReadAutoLearnPrompts(autoLearnKey);
                    fetched = Controller.EndReadAutoLearnPrompts(req.Response, out pendingCount);
                }
                catch
                {
                }

                try
                {
                    SyncCtx?.Post(delegate
                    {
                        _autoLearnPollInFlight = false;

                        if ((sessionId != _autoLearnSessionId) || (FirewallState.Mode != FirewallMode.Learning))
                            return;

                        if ((fetched.Length == 0) && (pendingCount > 0))
                        {
                            // The service always releases a batch when prompts are pending, unless this controller has
                            // no valid AutoLearn key (a password is set) or the service only accepts answers from an
                            // elevated administrator (and this controller is not one).
                            if (ChangesNeedElevation())
                            {
                                NotifyAutoLearnPendingNeedsElevation(pendingCount);
                            }
                            else
                            {
                                // The key, if any, was revoked (Lock, a new password): forget it, the password renews it.
                                if (ReferenceEquals(AutoLearnKey, autoLearnKey))
                                    AutoLearnKey = null;
                                NotifyAutoLearnPendingWhileLocked(pendingCount);
                            }
                            return;
                        }

                        _autoLearnPendingNotice.Reset();
                        EnqueueFetchedAutoLearnCandidates(fetched);
                        ProcessNextAutoLearnCandidate();
                    }, null);
                }
                catch
                {
                    _autoLearnPollInFlight = false;
                }
            });
        }

        private void EnqueueFetchedAutoLearnCandidates(AutoLearnCandidate[] fetched)
        {
            if ((fetched.Length > 0) && ActiveConfig.Service.ExceptionsOmitted)
                LoadSettingsFromServer();

            for (int i = 0; i < fetched.Length; ++i)
            {
                AutoLearnCandidate candidate = fetched[i];
                if ((candidate is null) || Utils.IsNullOrEmpty(candidate.AppPath))
                    continue;

                if (!IsAutoLearnCandidateStillOpen(candidate))
                    continue;

                if (_clientAutoLearnSeen.Add(candidate.PromptKey))
                {
                    _clientAutoLearnQueue.Enqueue(candidate);
                }
            }
        }

        private void NotifyAutoLearnPendingWhileLocked(int pendingCount)
        {
            // While Windows is locked, nobody could read or answer it: the first poll after the unlock announces them.
            // While another notice is on screen, maybe this one with fewer prompts, a later poll does.
            if (!_autoLearnPendingNotice.IsDue(pendingCount, _autoLearnPendingClock.Elapsed, Utils.IsUserActive()) || Utils.IsSessionLocked())
                return;

            this.Locked = true;
            if (Balloons.IsBusy)
                return;

            _autoLearnPendingNotice.Shown(pendingCount, _autoLearnPendingClock.Elapsed);
            ShowBalloonTip(
                string.Format(CultureInfo.CurrentCulture, Resources.Messages.AutoLearnPendingWhileLocked, pendingCount),
                ToolTipIcon.Warning,
                10000,
                (sender, args) =>
                {
                    // The password renews this controller's AutoLearn key; the prompts then arrive with the next poll.
                    if ((FirewallState.Mode == FirewallMode.Learning) && RenewAutoLearnKey())
                        UpdateDisplay();
                });
        }

        // Asks for the password and gets a new AutoLearn key from the service. False if the user cancels or the password
        // is wrong (the user is told).
        private bool RenewAutoLearnKey()
        {
            if (!AskPassword(out string? typed) || (typed is null))
                return false;

            MessageType resp = GlobalInstances.Controller.TryUnlockServer(typed, KeyPurpose.None, out string? key, out _, out int? retryAfterSeconds);
            if ((resp == MessageType.UNLOCK) && (key is not null))
            {
                AutoLearnKey = key;
                _autoLearnPendingNotice.Reset();
                return true;
            }

            if (resp == MessageType.RESPONSE_ERROR)
                ShowPasswordRefusal(retryAfterSeconds);
            else if (resp != MessageType.UNLOCK)
                DefaultPopups(resp);
            // UNLOCK without a key: AutoLearn ended in the meantime, so there is nothing to renew.
            return false;
        }

        private void NotifyAutoLearnPendingNeedsElevation(int pendingCount)
        {
            // Same rules as above; there is nothing to unlock, the user has to elevate.
            if (!_autoLearnPendingNotice.IsDue(pendingCount, _autoLearnPendingClock.Elapsed, Utils.IsUserActive()) || Utils.IsSessionLocked() || Balloons.IsBusy)
                return;

            _autoLearnPendingNotice.Shown(pendingCount, _autoLearnPendingClock.Elapsed);
            ShowBalloonTip(
                string.Format(CultureInfo.CurrentCulture, Resources.Messages.AutoLearnPendingNeedsElevation, pendingCount),
                ToolTipIcon.Warning,
                10000,
                (sender, args) =>
                {
                    // A click elevates at once, as "Elevate" would, and the elevated tray asks for the password.
                    if ((FirewallState.Mode == FirewallMode.Learning) && ChangesNeedElevation())
                        ElevateOrExplain(ElevatedAction.AutoLearn);
                });
        }

        /// <summary>
        /// Called before leaving AutoLearn mode, which needs no password. Leaving discards every
        /// pending prompt on both sides, so if any exist the user is asked first; returns false when the user
        /// chooses to review them, in which case they are queued for display and the mode is NOT changed.
        /// </summary>
        private bool ConfirmLeavingAutoLearnWithPendingPrompts()
        {
            AutoLearnCandidate[] serverPending = Array.Empty<AutoLearnCandidate>();
            int serverRemaining = 0;
            try
            {
                PipeRequest req = GlobalInstances.Controller.BeginReadAutoLearnPrompts(AutoLearnKey);
                serverPending = Controller.EndReadAutoLearnPrompts(req.Response, out serverRemaining);
            }
            catch
            {
            }

            int total = _clientAutoLearnQueue.Count
                + ((_activeAutoLearnForm is not null) ? 1 : 0)
                + serverPending.Length
                + serverRemaining;
            if (total == 0)
                return true;

            DialogResult answer = MessageBox.Show(
                string.Format(CultureInfo.CurrentCulture, Resources.Messages.AutoLearnPendingBeforeModeChange, total),
                Resources.Messages.Eclusa,
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button1);

            if (answer != DialogResult.Yes)
                return true;

            // Keep AutoLearn running and show what was just fetched; the rest keeps arriving through polling.
            EnqueueFetchedAutoLearnCandidates(serverPending);
            ProcessNextAutoLearnCandidate();

            // The service gave only a count: this tray may not answer the prompts (no elevation), or its key is gone. Get
            // what lets it, as a click on the "waiting" notice would; the prompts then arrive with the next poll.
            if ((serverPending.Length == 0) && (serverRemaining > 0))
            {
                if (ChangesNeedElevation())
                    ElevateOrExplain(ElevatedAction.AutoLearn);
                else if (RenewAutoLearnKey())
                    UpdateDisplay();
            }
            return false;
        }

        private void ProcessNextAutoLearnCandidate()
        {
            if (FirewallState.Mode != FirewallMode.Learning)
            {
                StopAndClearAutoLearnClientState();
                return;
            }

            if (_autoLearnProcessingCurrent || (_activeAutoLearnForm is not null) || (_passwordPromptsOpen > 0))
                return;

            while (_clientAutoLearnQueue.Count > 0)
            {
                AutoLearnCandidate next = _clientAutoLearnQueue.Dequeue();
                if (!IsAutoLearnCandidateStillOpen(next))
                    continue;

                _autoLearnProcessingCurrent = true;
                PresentAutoLearnCandidate(next, _autoLearnSessionId);
                return;
            }
        }

        private void PresentAutoLearnCandidate(AutoLearnCandidate candidate, int sessionId)
        {
            if ((sessionId != _autoLearnSessionId) || (FirewallState.Mode != FirewallMode.Learning))
                return;

            if (!IsAutoLearnCandidateStillOpen(candidate))
            {
                _autoLearnProcessingCurrent = false;
                ProcessNextAutoLearnCandidate();
                return;
            }

            AutoLearnAlertForm? alertForm = null;
            try
            {
                alertForm = new AutoLearnAlertForm(
                    candidate,
                    ActiveConfig.Controller,
                    decision => OnAutoLearnAlertDecision(candidate, decision, sessionId));

                _activeAutoLearnForm = alertForm;
                alertForm.Show();
                alertForm.Activate();
            }
            catch
            {
                _activeAutoLearnForm = null;
                _autoLearnProcessingCurrent = false;
                alertForm?.Dispose();

                if ((sessionId == _autoLearnSessionId) && (FirewallState.Mode == FirewallMode.Learning))
                {
                    ProcessNextAutoLearnCandidate();
                }
            }
        }

        private void OnAutoLearnAlertDecision(AutoLearnCandidate candidate, AutoLearnDecision decision, int sessionId)
        {
            AutoLearnAlertForm? closedForm = _activeAutoLearnForm;
            _activeAutoLearnForm = null;
            closedForm?.Dispose();

            // AutoLearn restarted meanwhile: what follows belongs to the new session.
            if (sessionId != _autoLearnSessionId)
                return;

            if ((FirewallState.Mode != FirewallMode.Learning) || (decision == AutoLearnDecision.StopAutoLearn))
                _autoLearnProcessingCurrent = false;
            if (FirewallState.Mode != FirewallMode.Learning)
                return;

            if (decision == AutoLearnDecision.StopAutoLearn)
            {
                // Run now, like Allow, so no queued prompt can pop up before AutoLearn is left. The application
                // that raised this prompt is not allowed: it stays blocked.
                StopAutoLearnFromAlert();
                return;
            }

            // Allow may ask for the password. Until it is done this prompt still counts as being answered, so that polling
            // does not open the next alert over it.
            try
            {
                if (decision == AutoLearnDecision.Allow)
                    AllowAutoLearnCandidateImmediately(candidate);
            }
            finally
            {
                // If AutoLearn ended or restarted meanwhile, the flag belongs to the new session.
                if (sessionId == _autoLearnSessionId)
                    _autoLearnProcessingCurrent = false;
                ShowNextAutoLearnAlertLater();
            }
        }

        // "Stop AutoLearn" in the alert: leave AutoLearn at once for Normal mode, which filters exactly like AutoLearn, so
        // leaving changes no access: what was allowed stays allowed (including what was just allowed), everything else
        // stays blocked. It needs no password. The user asked to stop, so the remaining prompts are discarded without
        // the "review them first?" question; their applications stay blocked.
        private void StopAutoLearnFromAlert()
        {
            SetMode(FirewallMode.Normal, confirmPendingPrompts: false);
            UpdateDisplay();
        }

        private void AllowAutoLearnCandidateImmediately(AutoLearnCandidate candidate)
        {
            if (Utils.IsNullOrEmpty(candidate.AppPath))
                return;

            LoadSettingsFromServer();

            // Allow opens only the process the prompt was about. For an application the database knows, that
            // executable gets the rule its profile defines for it; the profile's other programs (updaters, helpers)
            // stay blocked until they ask and are allowed themselves. The service refuses anything wider.
            var subj = new ExecutableSubject(candidate.AppPath);
            List<FirewallExceptionV3> exceptions;
            if (candidate.IsInboundRequest)
            {
                // The application keeps its exception; Allow adds listening, which merges into it (same subject). Without
                // the exceptions (the AutoLearn key expired), the password gets them first.
                if (ActiveConfig.Service.ExceptionsOmitted && !ChangesNeedElevation())
                {
                    if (!RenewAutoLearnKey())
                        return;
                    LoadSettingsFromServer();
                }
                if (!CanOfferInbound(candidate.AppPath, out bool localNetworkOnly))
                    return;
                exceptions = new List<FirewallExceptionV3> { new(subj, AutoLearnSessionQueue.CreateInboundPolicy(localNetworkOnly)) };
            }
            else
            {
                exceptions = GlobalInstances.AppDatabase.GetExceptionsForApp(subj, false, out _).FindAll(ex =>
                    (ex.Subject is ExecutableSubject exe) && string.Equals(exe.ExecutablePath, candidate.AppPath, StringComparison.OrdinalIgnoreCase));
                if (exceptions.Count == 0)
                {
                    // Unknown application: grant only the direction the blocked attempt needed, not full TCP/UDP access.
                    exceptions = new List<FirewallExceptionV3> { new(subj, AutoLearnSessionQueue.CreatePolicyForUnknownApp(candidate)) };
                }
            }

            // AutoLearn exceptions are permanent; the service accepts no other kind here.
            for (int i = 0; i < exceptions.Count; ++i)
                exceptions[i].Timer = AppExceptionTimer.Permanent;
            _clientAutoLearnSeen.Add(candidate.PromptKey);

            PipeMessage resp;
            if (ActiveConfig.Service.AutoLearnPasswordEveryAllow)
            {
                // Manage > General: every Allow asks for the password; the key only lets this controller read prompts.
                // A wrong password is not asked again: the application stays blocked, and the user is told.
                if (!AskPassword(out string? allowPassword) || (allowPassword is null))
                    return;
                resp = GlobalInstances.Controller.AllowAutoLearnCandidate(candidate.AppPath, candidate.IsInboundRequest, exceptions, allowPassword);
                if (resp.Type == MessageType.RESPONSE_LOCKED)
                {
                    ShowPasswordRefusal(PipeMessageLocked.RetryAfterOf(resp));
                    return;
                }
            }
            else
            {
                resp = GlobalInstances.Controller.AllowAutoLearnCandidate(candidate.AppPath, candidate.IsInboundRequest, exceptions, AutoLearnKey);
                if ((resp.Type == MessageType.RESPONSE_LOCKED) && !ChangesNeedElevation() && RenewAutoLearnKey())
                {
                    // The key was missing, had expired or had been revoked; the user pressed Allow, so retry once with
                    // the new one.
                    resp = GlobalInstances.Controller.AllowAutoLearnCandidate(candidate.AppPath, candidate.IsInboundRequest, exceptions, AutoLearnKey);
                }
            }

            switch (resp.Type)
            {
                case MessageType.AUTOLEARN_ALLOW:
                    var allowed = (PipeMessageAutoLearnAllow)resp;
                    LoadSettingsFromServer(out _, force: true);
                    for (int i = 0; i < ActiveForms.Count; ++i)
                    {
                        if (ActiveForms[i] is SettingsForm sf && !sf.IsDisposed)
                            sf.AddLearnedExceptionsLive(allowed.Exceptions.ConvertAll(Utils.DeepClone), allowed.RevisionBefore, allowed.RevisionAfter);
                    }
                    break;
                case MessageType.RESPONSE_LOCKED:
                    // Cancelled, or the password was refused (the user has been told). The application stays blocked.
                    break;
                case MessageType.RESPONSE_ERROR when ChangesNeedElevation():
                    // The user pressed Allow, so do not drop the decision silently.
                    ShowBalloonTip(Resources.Messages.ChangesRequireAdministrator, ToolTipIcon.Warning);
                    break;
                default:
                    DefaultPopups(resp.Type);
                    break;
            }
        }

        private void InitController()
        {
            mnuTrafficRate.Text = string.Format(CultureInfo.CurrentCulture, "{0}: {1}   {2}: {3}", Resources.Messages.TrafficIn, "...", Resources.Messages.TrafficOut, "...");

            // Disable UIPI filter for the TaskbarCreated broadcast so we can received it even when running with admin privileges 
            Utils.DisableMessageUIPI("TaskbarCreated");

            // Forget the AutoLearn key when the session locks; the service revokes it as well.
            Microsoft.Win32.SystemEvents.SessionSwitch += SystemEvents_SessionSwitch;

            // We will load our database parallel to other things to improve startup performance
            using (var barrier = new ThreadBarrier(2))
            {
                ThreadPool.QueueUserWorkItem((WaitCallback)delegate (object state)
                {
                    try
                    {
                        LoadDatabase();
                    }
                    catch { }
                    finally
                    {
                        barrier.Wait();
                    }
                });

                // --------------- CODE BETWEEN HERE MUST NOT USE DATABASE, SINCE IT IS BEING LOADED PARALLEL ---------------
                // BEGIN
                TrayMenu.Closed += TrayMenu_Closed;
                Tray.ContextMenuStrip = TrayMenu;
                mnuElevate.Visible = !Utils.RunningAsAdmin();
                Utils.FitIcons(TrayMenu);
                mnuModeBlockAll.Image = Utils.FitIcon(Resources.Icons.shield_yellow_small);
                mnuModeNormal.Image = Utils.FitIcon(Resources.Icons.shield_green_small);
                mnuModeLearn.Image = Utils.FitIcon(Resources.Icons.shield_purple_small);
                TrayMenuShowing = false;

                ApplyControllerSettings();
                GlobalInstances.InitClient();

                // Every elevated tray asks to give way once idle; the service says whether there is a tray to give way to.
                if (Utils.RunningAsAdmin())
                {
                    HandBackTimer = new System.Windows.Forms.Timer(components) { Interval = 5000 };
                    HandBackTimer.Tick += (sender, args) => HandBackIfIdle();
                    HandBackTimer.Start();
                }

                barrier.Wait();
                // END
                // --------------- CODE BETWEEN HERE MUST NOT USE DATABASE, SINCE IT IS BEING LOADED PARALLEL ---------------
                // --- THREAD BARRIER ---
            }

            LoadSettingsFromServer(out bool comError, true);
#if !DEBUG
            if (comError)
            {
                if (EclusaDoctor.EnsureServiceInstalledAndRunning(Utils.LOG_ID_GUI, false))
                    LoadSettingsFromServer(out comError, true);
                else
                    MessageBox.Show(Resources.Messages.TheEclusaServiceIsUnavailable, Resources.Messages.Eclusa, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
#endif

            if ((FirewallState.Mode != FirewallMode.Unknown) || (!StartupOpts.Controller.Startup.Value))
            {
                Tray.Visible = true;

                // Posted, so that start-up finishes before the dialog is shown.
                SyncCtx?.Post(delegate { ShowServiceNotices(); if (OfferPasswordSetupIfMissing()) TakeElevatedAction(); }, null);
            }
            else
            {
                // Keep on trying to reach the service
                ServiceTimer.Tick += ServiceTimer_Tick;
                ServiceTimer.Interval = 2000;
                ServiceTimer.Enabled = true;
            }
        }

        private void ServiceTimer_Tick(object sender, EventArgs e)
        {
            LoadSettingsFromServer(out bool comError, true);
            bool maxTimeElapsed = (DateTime.Now - AppStarted) > TimeSpan.FromSeconds(90);
            if (!comError || maxTimeElapsed)
            {
                ServiceTimer.Enabled = false;
                Tray.Visible = true;
                SyncCtx?.Post(delegate { ShowServiceNotices(); if (OfferPasswordSetupIfMissing()) TakeElevatedAction(); }, null);
            }
        }

        // Offered once per process (the controller restarts itself in-process after a language change), as soon as the
        // service is reachable, whenever no password is set. The password is mandatory: until it is set, the service
        // accepts no change that could open access. Setting it needs no elevation (EclusaServer.RequiresAdministrator).
        private static bool _passwordSetupOffered;

        private const int ID_SET_PASSWORD = 100;

        // False when the user declined it and the tray is closing.
        private bool OfferPasswordSetupIfMissing()
        {
            if (_passwordSetupOffered || FirewallState.HasPassword || (FirewallState.Mode == FirewallMode.Unknown))
                return true;
            _passwordSetupOffered = true;

            // Mandatory, and without elevation (EclusaServer.RequiresAdministrator): the form has no "Not now", and
            // closing it shows why the password is needed; dismissing that too closes Eclusa's tray (the firewall keeps
            // blocking) and the next start asks again.
            while (!FirewallState.HasPassword)
            {
                if (PasswordSetup.ShowAndSend(GlobalInstances.Controller, null, out MessageType resp))
                {
                    if (resp != MessageType.SET_PASSPHRASE)
                        DefaultPopups(resp);
                    LoadSettingsFromServer(out _, force: true);
                    continue;
                }
                if (!ShowPasswordSetupDialog(Resources.Messages.PasswordSetupInstruction, Resources.Messages.PasswordSetupContent, false))
                {
                    ExitThread();
                    return false;
                }
            }
            ShowBalloonTip(Resources.Messages.PasswordHasBeenSet, ToolTipIcon.Info);
            UpdateDisplay();
            return true;
        }

        // A change was started with no password set. The service would refuse it: nobody could tell it from a change made
        // by another program. Offers to set the password; the change itself is cancelled (always false) and the user
        // repeats it once the password is set.
        private bool OfferPasswordSetupForChange()
        {
            Utils.SplitFirstLine(Resources.Messages.PasswordRequiredForChange, out string firstLine, out string content);
            if (ShowPasswordSetupDialog(firstLine, content, true))
                StartPasswordSetup();
            return false;
        }

        // True if the user chose "Set password".
        private static bool ShowPasswordSetupDialog(string instruction, string content, bool withCancel)
        {
            var dialog = new TaskDialog
            {
                CustomMainIcon = Resources.Icons.firewall,
                WindowTitle = Resources.Messages.Eclusa,
                MainInstruction = instruction,
                Content = content,
                AllowDialogCancellation = true,
                Buttons = new[] { new TaskDialogButton(ID_SET_PASSWORD, Resources.Messages.PasswordSetupDefine) },
                DefaultButton = ID_SET_PASSWORD
            };
            if (withCancel)
                dialog.CommonButtons = TaskDialogCommonButtons.Cancel;
            return dialog.Show() == ID_SET_PASSWORD;
        }

        private void StartPasswordSetup()
        {
            if (!PasswordSetup.ShowAndSend(GlobalInstances.Controller, null, out MessageType resp))
                return;
            if (resp == MessageType.SET_PASSPHRASE)
                ShowBalloonTip(Resources.Messages.PasswordHasBeenSet, ToolTipIcon.Info);
            else
                DefaultPopups(resp);
            LoadSettingsFromServer(out _, force: true);
            UpdateDisplay();
        }
    }

    internal class AnyEventArgs : EventArgs
    {
        public static new AnyEventArgs Empty { get; } = new AnyEventArgs();

        private readonly object? _arg;

        public AnyEventArgs(object? arg = null)
        {
            _arg = arg;
        }
        public object? Arg
        {
            get { return _arg; }
        }
    }
}

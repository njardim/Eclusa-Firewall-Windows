using System;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;

namespace StrongWall
{
    /// <summary>
    /// The Hyper-V firewall (Windows 11 22H2 and later, WSL 2.0 and later) filters WSL 2's traffic in the virtual switch,
    /// before the host's network stack, where StrongWall's WFP filters cannot see it. Its default for WSL allows all
    /// outgoing traffic, so StrongWall sets both WSL defaults to Block unless the WSL 2 special exception allows WSL
    /// (and puts them back to Windows' own defaults when it does, or when StrongWall is uninstalled).
    /// Best effort: on older Windows the cmdlet does not exist and nothing is done; the WFP forwarding filters still apply
    /// to WSL in NAT mode. A user can turn the Hyper-V firewall off for their own WSL in .wslconfig (firewall=false),
    /// which is why the forwarding filters stay as a second barrier.
    /// </summary>
    internal static class HyperVFirewall
    {
        // VMCreatorId under which WSL registers its Hyper-V firewall settings.
        internal const string WSL_VM_CREATOR_ID = "{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}";

        private const int EXIT_NOT_SUPPORTED = 3;
        private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(120);
        private static readonly object Locker = new();
        private static bool? Requested;
        private static Task Worker = Task.CompletedTask;

        // Present while StrongWall has WSL's defaults set to Block, so that only StrongWall's own change is undone.
        internal static string MarkerPath => Path.Combine(AppPaths.AppDataPath, "hyperv-wsl-blocked");

        // WSL is blocked in the Hyper-V firewall whenever the WSL 2 special exception does not apply: always in Block all.
        internal static bool ShouldBlockWsl(FirewallMode mode, bool wslException)
        {
            if (mode == FirewallMode.BlockAll)
                return true;
            return !wslException;
        }

        internal static string BuildScript(bool block)
        {
            string action = block ? "Block" : "NotConfigured";
            string settings = $"-Name '{WSL_VM_CREATOR_ID}' -DefaultInboundAction {action} -DefaultOutboundAction {action}";
            // Until WSL is installed there is nothing for Set to change: New prepares the settings WSL will find.
            string create = block ? $"New-NetFirewallHyperVVMSetting {settings} | Out-Null" : string.Empty;
            return "$ErrorActionPreference = 'Stop'; "
                + $"if (-not (Get-Command Set-NetFirewallHyperVVMSetting -ErrorAction SilentlyContinue)) {{ exit {EXIT_NOT_SUPPORTED} }}; "
                + $"if (Get-NetFirewallHyperVVMSetting -Name '{WSL_VM_CREATOR_ID}' -ErrorAction SilentlyContinue) {{ Set-NetFirewallHyperVVMSetting {settings} }} else {{ {create} }}; "
                + "exit 0";
        }

        /// <summary>
        /// Asks for WSL's Hyper-V firewall defaults to be set, in the background and in order. Block is applied once per
        /// service start and on each change, so a setting changed meanwhile is restored; unblocking only undoes StrongWall's
        /// own change.
        /// </summary>
        internal static void SetWslBlocked(bool block)
        {
            lock (Locker)
            {
                if (Requested == block)
                    return;
                Requested = block;
                Worker = Worker.ContinueWith(_ => Apply(block, Utils.LOG_ID_SERVICE), System.Threading.Tasks.TaskScheduler.Default);
            }
        }

        /// <summary>Uninstall: puts WSL's defaults back if StrongWall changed them. Synchronous.</summary>
        internal static void RestoreDefaults(string logContext)
        {
            if (File.Exists(MarkerPath))
                Apply(false, logContext);
        }

        private static void Apply(bool block, string logContext)
        {
            try
            {
                if (!block && !File.Exists(MarkerPath))
                    return;

                int exitCode = RunPowerShell(BuildScript(block), out string error);
                if (exitCode == 0)
                {
                    if (block)
                        File.WriteAllText(MarkerPath, string.Empty);
                    else
                        File.Delete(MarkerPath);
                    Utils.Log(block ? "WSL 2 blocked in the Hyper-V firewall." : "WSL 2's Hyper-V firewall defaults restored.", logContext);
                }
                else if (exitCode != EXIT_NOT_SUPPORTED)
                {
                    Utils.Log($"Could not {(block ? "block WSL 2 in" : "restore WSL 2's defaults in")} the Hyper-V firewall (PowerShell exit code {exitCode}). {error}", logContext);
                }
            }
            catch (Exception e)
            {
                Utils.LogException(e, logContext);
            }
        }

        private static int RunPowerShell(string script, out string error)
        {
            error = string.Empty;
            string powershell = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe");
            var psi = new ProcessStartInfo(powershell, $"-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{script}\"")
            {
                UseShellExecute = false,
                RedirectStandardError = true,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
                WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.System)
            };
            using var p = Process.Start(psi);
            if (p is null)
                return -1;
            Task<string> stderr = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit((int)Timeout.TotalMilliseconds))
            {
                try { p.Kill(); } catch { }
                return -2;
            }
            if (stderr.Wait(5000))
                error = System.Text.RegularExpressions.Regex.Replace(stderr.Result, "\\s+", " ").Trim();
            if (error.Length > 600)
                error = error.Substring(0, 600);
            return p.ExitCode;
        }
    }
}

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;

namespace StrongWall
{
    /// <summary>
    /// Windows programs that run code supplied by other programs: script hosts, command shells, DLL and COM hosts,
    /// installers, .NET build and registration tools, and downloaders. An exception for one of them gives the network to
    /// every script, library or command that uses it, which is how malware commonly reaches the network through a trusted
    /// Windows binary (MITRE ATT&amp;CK T1218, T1127, T1105). AutoLearn never offers them, the service refuses an AutoLearn
    /// Allow for them, and adding one in Manage asks for confirmation first.
    /// </summary>
    internal static class CodeRunnerPrograms
    {
        private static readonly HashSet<string> FileNames = new(StringComparer.OrdinalIgnoreCase)
        {
            // Script hosts and shells
            "powershell.exe", "powershell_ise.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
            // DLL and COM hosts
            "rundll32.exe", "regsvr32.exe", "dllhost.exe", "odbcconf.exe", "cmstp.exe",
            // Installers, .NET build and registration tools that load arbitrary assemblies
            "msiexec.exe", "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe",
            // Management and help hosts that fetch and run remote content
            "wmic.exe", "hh.exe",
            // Downloaders
            "certutil.exe", "bitsadmin.exe", "curl.exe", "ftp.exe", "finger.exe",
        };

        // Original file names in the version resource that differ from the file name: PowerShell 7 is a .NET apphost
        // whose version resource names its managed assembly.
        private static readonly HashSet<string> ExtraOriginalNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "pwsh.dll",
        };

        /// <summary>True if the file name, without looking at the file, is one of these programs.</summary>
        internal static bool IsKnownFileName(string? path)
        {
            if (Utils.IsNullOrEmpty(path))
                return false;

            string name;
            try
            {
                name = Path.GetFileName(path);
            }
            catch (ArgumentException)
            {
                return false;
            }
            return FileNames.Contains(name);
        }

        /// <summary>
        /// True if the version resource names one of these programs, which also catches a renamed copy (for example
        /// powershell.exe copied to a user folder under another name). Windows binaries keep their name with a ".MUI"
        /// suffix there.
        /// </summary>
        internal static bool IsKnownOriginalName(string? originalFileName)
        {
            if (Utils.IsNullOrEmpty(originalFileName))
                return false;

            string name = originalFileName.Trim();
            if (name.EndsWith(".mui", StringComparison.OrdinalIgnoreCase))
                name = name.Substring(0, name.Length - 4);
            return FileNames.Contains(name) || ExtraOriginalNames.Contains(name);
        }

        /// <summary>
        /// By file name or, for a file that exists, by the original name in its version resource. A missing or unreadable
        /// file is judged by its name alone.
        /// </summary>
        internal static bool Is(string? path)
        {
            if (IsKnownFileName(path))
                return true;

            try
            {
                if (Utils.IsNullOrEmpty(path) || !File.Exists(path))
                    return false;
                return IsKnownOriginalName(FileVersionInfo.GetVersionInfo(path).OriginalFilename);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// The exceptions in <paramref name="exceptions"/> that would let one of these programs use the network: an
        /// executable subject that is one of them, with any policy other than a hard block.
        /// </summary>
        internal static List<string> FindAllowed(IEnumerable<FirewallExceptionV3> exceptions)
        {
            var names = new List<string>();
            foreach (var ex in exceptions)
            {
                if ((ex?.Subject is not ExecutableSubject exe) || (ex.Policy is null) || (ex.Policy is HardBlockPolicy))
                    continue;
                if (!Is(exe.ExecutablePath))
                    continue;

                string name = exe.ExecutableName;
                if (!names.Exists(n => string.Equals(n, name, StringComparison.OrdinalIgnoreCase)))
                    names.Add(name);
            }
            return names;
        }
    }
}

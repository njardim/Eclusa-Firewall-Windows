using System;

namespace Eclusa
{
    /// <summary>
    /// What an elevated tray may have the service open as the user without elevation (<see cref="MessageType.OPEN_FOR_USER"/>):
    /// a web page over https, a folder, or a document in Eclusa's own folder. The service opens it with explorer.exe, which
    /// finds what opens it the way a double click would, as the user and without elevation.
    /// </summary>
    /// <remarks>
    /// An elevated program that opens a link or a document itself (ShellExecute) looks up what opens it in
    /// HKCU\Software\Classes, which the user's programs can write, and runs that elevated: the way round the Windows prompt
    /// known from fodhelper.exe. Eclusa's tray runs elevated only while the user does what needs it (see
    /// EclusaController.ElevateFor), and opens nothing itself while it does.
    /// </remarks>
    internal static class OpenForUserTarget
    {
        private const int MaxLength = 4096;

        /// <summary>
        /// The command line arguments for explorer.exe that open <paramref name="target"/>, or null if it is not one of what
        /// may be opened. The file system is looked at through <paramref name="directoryExists"/> and
        /// <paramref name="fileExists"/>.
        /// </summary>
        internal static string? ToExplorerArguments(string? target, string installFolder, Func<string, bool> directoryExists, Func<string, bool> fileExists)
        {
            if (string.IsNullOrWhiteSpace(target) || (target!.Length > MaxLength) || HasControlCharacter(target))
                return null;

            // A web page: https only, as Eclusa's own links and searches are.
            if (target.StartsWith(Uri.UriSchemeHttps + "://", StringComparison.OrdinalIgnoreCase))
            {
                if (!Uri.TryCreate(target, UriKind.Absolute, out Uri? uri) || (uri.Scheme != Uri.UriSchemeHttps) || Utils.IsNullOrEmpty(uri.Host))
                    return null;
                return Quote(uri.AbsoluteUri);      // escaped: no quote or space is left in it
            }

            // A local path, written out in full from a drive letter. Not a share (\\server\...) or a device (\\?\, \\.\),
            // which explorer.exe would reach over the network or through the object namespace.
            if ((target.Length < 3) || !IsAsciiLetter(target[0]) || (target[1] != ':') || (target[2] != '\\')
                || (target.IndexOfAny(new[] { '"', '*', '?', '<', '>', '|' }) >= 0) || (target.IndexOf(':', 2) >= 0))
            {
                return null;
            }

            // Written out as it is, so that what is checked is what is opened: no "." or "..", no empty name, none that
            // Windows would shorten (a name ending in a dot or a space). The tray's own paths are never like that.
            string path = (target.Length > 3) ? target.TrimEnd('\\') : target;
            if (path.Length < 3)
                return null;
            if ((path.Length > 3) && Array.Exists(path.Substring(3).Split('\\'), name =>
                (name.Length == 0) || (name.Trim('.').Length == 0) || name.EndsWith(".", StringComparison.Ordinal) || (name.Trim() != name)))
            {
                return null;
            }

            // explorer.exe takes "C:\", not "C:" or a quoted "C:\"; and a backslash before the closing quote would escape it.
            if (directoryExists(path))
                return (path.Length == 3) ? path : Quote(path);

            string folder = installFolder.TrimEnd('\\') + "\\";
            if (path.StartsWith(folder, StringComparison.OrdinalIgnoreCase) && fileExists(path))
                return Quote(path);

            return null;
        }

        private static string Quote(string s) => "\"" + s + "\"";

        private static bool IsAsciiLetter(char c) => ((c >= 'A') && (c <= 'Z')) || ((c >= 'a') && (c <= 'z'));

        private static bool HasControlCharacter(string s)
        {
            foreach (char c in s)
            {
                if (char.IsControl(c))
                    return true;
            }
            return false;
        }
    }
}

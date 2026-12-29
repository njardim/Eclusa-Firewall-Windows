using System;

namespace Eclusa
{
    /// <summary>
    /// What an elevated tray may have the service open as the user without elevation (<see cref="MessageType.OPEN_FOR_USER"/>):
    /// a web page over https, a document in Eclusa's own folder, or a file shown selected in its folder.
    /// </summary>
    /// <remarks>
    /// An elevated program that opens a link or a document itself (ShellExecute) looks up what opens it in
    /// HKCU\Software\Classes, which the user's programs can write, and runs that elevated: the way round the Windows prompt
    /// known from fodhelper.exe. Eclusa's tray runs elevated only while the user does what needs it (see
    /// EclusaController.ElevateFor), and opens none of these itself while it does.
    ///
    /// Nothing that another user can replace is opened as a double click would: a folder under C:\Users\Public or on a
    /// removable drive can be swapped for a program of the same name between the check and the opening, and a double click
    /// on a program runs it. A file outside Eclusa's folder is only shown, selected in its folder, which runs nothing
    /// whatever is there by then.
    /// </remarks>
    internal static class OpenForUserTarget
    {
        private const int MaxLength = 4096;

        /// <summary>The program the service starts as the user, and its arguments.</summary>
        internal readonly struct Command
        {
            internal Command(bool byEclusa, string arguments)
            {
                ByEclusa = byEclusa;
                Arguments = arguments;
            }

            /// <summary>Eclusa.exe (a web page, see <see cref="OpenWebPageCommandName"/>); otherwise explorer.exe.</summary>
            internal bool ByEclusa { get; }
            internal string Arguments { get; }
        }

        /// <summary>
        /// Eclusa.exe run as the user opens a web page with ShellExecute, as the tray without elevation does. explorer.exe
        /// is not used for web pages: what it does with an address on its command line is not documented, and it has been
        /// seen to open a File Explorer window instead of the browser.
        /// </summary>
        internal const string OpenWebPageCommandName = "open-web-page";

        /// <summary>
        /// What the service starts as the user for <paramref name="target"/>, or null if it may not be opened. With
        /// <paramref name="select"/>, <paramref name="target"/> is a file to show in its folder; otherwise a web page or a
        /// document in <paramref name="installFolder"/>. The file system is looked at through <paramref name="fileExists"/>.
        /// </summary>
        internal static Command? ToCommand(string? target, bool select, string installFolder, Func<string, bool> fileExists)
        {
            if (!select && (WebPage(target) is string page))
                return new Command(true, OpenWebPageCommandName + " " + OpenWebPageCliArgs.UrlOption + " " + Quote(page));

            string? path = LocalPath(target);
            if ((path is null) || !fileExists(path))
                return null;

            if (select)
                return new Command(false, "/select," + Quote(path));

            string folder = installFolder.TrimEnd('\\') + "\\";
            if (path.StartsWith(folder, StringComparison.OrdinalIgnoreCase))
                return new Command(false, Quote(path));

            return null;
        }

        /// <summary>
        /// <paramref name="target"/> as an https address with a host, escaped (no quote or space is left in it), or null.
        /// Eclusa's own links and searches are all https.
        /// </summary>
        internal static string? WebPage(string? target)
        {
            if (!IsPlausible(target) || !target!.StartsWith(Uri.UriSchemeHttps + "://", StringComparison.OrdinalIgnoreCase))
                return null;
            if (!Uri.TryCreate(target, UriKind.Absolute, out Uri? uri) || (uri.Scheme != Uri.UriSchemeHttps) || Utils.IsNullOrEmpty(uri.Host))
                return null;
            return uri.AbsoluteUri;
        }

        /// <summary>
        /// <paramref name="target"/> if it is the full path of a file from a drive letter, written exactly as Windows reads
        /// it; otherwise null.
        /// </summary>
        /// <remarks>
        /// Not a share (\\server\...) or a device (\\?\, \\.\), which would be reached over the network or through the object
        /// namespace. Written out as it is, so that what is checked is what is opened: no "." or "..", no empty name, none
        /// that Windows would shorten (a name ending in a dot or a space), no "/" that Windows would read as "\", no stream
        /// (":") or wildcard. The tray's own paths are never like that.
        /// </remarks>
        internal static string? LocalPath(string? target)
        {
            if (!IsPlausible(target))
                return null;
            string path = target!;
            if ((path.Length < 4) || !IsAsciiLetter(path[0]) || (path[1] != ':') || (path[2] != '\\')
                || (path.IndexOfAny(new[] { '"', '*', '?', '<', '>', '|', '/' }) >= 0) || (path.IndexOf(':', 2) >= 0))
            {
                return null;
            }
            if (Array.Exists(path.Substring(3).Split('\\'), name =>
                (name.Length == 0) || (name.Trim('.').Length == 0) || name.EndsWith(".", StringComparison.Ordinal) || (name.Trim() != name)))
            {
                return null;
            }
            return path;
        }

        private static bool IsPlausible(string? target) => !string.IsNullOrWhiteSpace(target) && (target!.Length <= MaxLength) && !HasControlCharacter(target);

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

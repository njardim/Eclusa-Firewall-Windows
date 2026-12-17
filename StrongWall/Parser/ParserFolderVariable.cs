using System;
using System.IO;
using StrongWall.Windows;

namespace StrongWall.Parser
{
    public sealed class ParserFolderVariable : ParserVariable
    {
        internal const string OPENING_TAG = "{folder:";

        public ParserFolderVariable(int start) : base(start, OPENING_TAG) { }

        internal override string Resolve(string str)
        {
            try
            {
                // Registry path
                return str switch
                {
                    "pf" or "pf64" => ProgramFilesx64(),
                    "pf32" => Utils.ProgramFilesx86(),
                    "sys32" => NativeSys32(),
                    "twpath" => AppPaths.ExecutableFolder,
                    "LocalAppData" => Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "windows" => Environment.GetEnvironmentVariable("windir"),
                    _ => str,
                };
            }
            catch
            {
                return str;
            }
        }

        private static string ProgramFilesx64()
        {
            if (VersionInfo.Is64BitOs)
                return Environment.GetEnvironmentVariable("ProgramW6432");
            else
                return Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        }

        private static string NativeSys32()
        {
            if (VersionInfo.Is64BitOs)
                return Path.Combine(Environment.GetEnvironmentVariable("windir"), "System32");
            else
                return Environment.GetFolderPath(Environment.SpecialFolder.System);
        }

        internal static bool IsStartTag(string str, int pos)
        {
            return IsOpeningTagAt(OPENING_TAG, str, pos);
        }

    }
}

using System;
using System.IO;

namespace StrongWall.Parser
{
    public sealed class ParserNoTrailingSlashVariable : ParserVariable
    {
        internal const string OPENING_TAG = "{NoTrailingSlash:";

        public ParserNoTrailingSlashVariable(int start) : base(start, OPENING_TAG) { }

        internal override string Resolve(string str)
        {
            if (string.IsNullOrEmpty(str))
                return str;

            if (str[str.Length - 1] == '\\')
                return str.Substring(0, str.Length - 1);
            else
                return str;
        }

        internal static bool IsStartTag(string str, int pos)
        {
            return IsOpeningTagAt(OPENING_TAG, str, pos);
        }

    }
}

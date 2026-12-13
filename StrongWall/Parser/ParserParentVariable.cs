using System;
using System.Collections.Generic;
using System.IO;

namespace StrongWall.Parser
{
    public sealed class ParserParentVariable : ParserVariable
    {
        internal const string OPENING_TAG = "{parent:";

        public ParserParentVariable(int start) : base(start, OPENING_TAG) { }

        internal override string Resolve(string str)
        {
            try
            {
                return Path.GetDirectoryName(str);
            }
            catch
            {
                return str;
            }
        }

        internal static bool IsStartTag(string str, int pos)
        {
            return IsOpeningTagAt(OPENING_TAG, str, pos);
        }

    }
}

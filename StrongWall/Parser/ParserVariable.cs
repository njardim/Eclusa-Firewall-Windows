using System;

namespace StrongWall.Parser
{
    public abstract class ParserVariable
    {
        internal readonly int Start;
        private readonly string OpeningTag;

        protected ParserVariable(int start, string openingTag)
        {
            Start = start;
            OpeningTag = openingTag;
        }

        internal abstract string Resolve(string str);

        internal string GetOpeningTag()
        {
            return OpeningTag;
        }

        internal int GetOpeningTagLength()
        {
            return OpeningTag.Length;
        }

        // True if 'str' contains 'openingTag' at 'pos' and at least one character follows it.
        protected static bool IsOpeningTagAt(string openingTag, string str, int pos)
        {
            int tagLen = openingTag.Length;
            return (str.Length > pos + tagLen) && (string.CompareOrdinal(openingTag, 0, str, pos, tagLen) == 0);
        }
    }
}

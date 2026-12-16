using System;
using StrongWall.Windows;
using Microsoft.Win32;

namespace StrongWall.Parser
{
    public sealed class ParserRegistryVariable : ParserVariable
    {
        internal const string OPENING_TAG = "{reg:";

        public ParserRegistryVariable(int start) : base(start, OPENING_TAG) { }

        internal override string Resolve(string str)
        {
            try
            {
                // Registry path
                string[] tokens = str.Split(':');
                string keyPath = tokens[0];
                string keyValue = tokens[1];

                return RegistryHive.LocalMachine.GetReg64StrValue(keyPath, keyValue) ?? str;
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

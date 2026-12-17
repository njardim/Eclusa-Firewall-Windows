using System;
using System.Collections.Generic;
using System.Text;

namespace StrongWall.Parser
{
    public static class RecursiveParser
    {
        public static string ResolveString(string input)
        {
            var stack = new Stack<ParserVariable>();

            for (int i = 0; i < input.Length; ++i)
            {
                if (ParserRegistryVariable.IsStartTag(input, i))
                {
                    var var = new ParserRegistryVariable(i);
                    stack.Push(var);
                    i += var.GetOpeningTagLength() - 1;
                }
                else if (ParserNoTrailingSlashVariable.IsStartTag(input, i))
                {
                    var var = new ParserNoTrailingSlashVariable(i);
                    stack.Push(var);
                    i += var.GetOpeningTagLength() - 1;
                }
                else if (ParserFolderVariable.IsStartTag(input, i))
                {
                    var var = new ParserFolderVariable(i);
                    stack.Push(var);
                    i += var.GetOpeningTagLength() - 1;
                }
                else if (ParserParentVariable.IsStartTag(input, i))
                {
                    var var = new ParserParentVariable(i);
                    stack.Push(var);
                    i += var.GetOpeningTagLength() - 1;
                }
                else if (input[i] == '}')
                {
                    if (stack.Count < 1)
                        return input;

                    var var = stack.Pop();
                    int tagValueStart = var.Start + var.GetOpeningTagLength();
                    int tagValueEnd = i;
                    string varStr = input.Substring(tagValueStart, tagValueEnd - tagValueStart);
                    string resolved = var.Resolve(varStr) ?? string.Empty;

                    // Replace only this occurrence (the span [var.Start, i]). A global string.Replace would also
                    // rewrite identical tags further right while the cursor is only adjusted once, which either
                    // skips unresolved tags or drives the cursor negative (IndexOutOfRangeException).
                    // Enclosing tags still on the stack start before var.Start, so their offsets stay valid.
                    input = input.Substring(0, var.Start) + resolved + input.Substring(i + 1);

                    // Continue scanning right after the substituted text (the resolved value is not re-parsed).
                    i = var.Start + resolved.Length - 1;
                }
            }

            return input;
        }

    }
}

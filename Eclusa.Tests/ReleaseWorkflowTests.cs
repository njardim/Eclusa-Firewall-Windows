using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Eclusa.Tests
{
    // The signing secrets reach one job only, "sign", which runs only for a pushed v* tag inside the "release"
    // environment. Every other job builds from the committed public key and holds no secret. There is no YAML parser
    // among the locked packages, so these tests read the workflow text job by job.
    [TestClass]
    public class ReleaseWorkflowTests
    {
        // Any expression that names the secrets context: secrets.X, secrets['X'], toJSON(secrets), format('{0}', secrets.X),
        // as GitHub reads it (Expressions).
        private static readonly SecretReads AnySecret = new();
        private const string PUBLIC_KEY_FILE = ".github/update-public-key.txt";

        private static string ReadRepositoryText(params string[] parts)
        {
            return File.ReadAllText(Phase1HardeningTests.FindRepositoryFile(Path.Combine(parts))).Replace("\r\n", "\n");
        }

        private static string Workflow() => ReadRepositoryText(".github", "workflows", "build.yml");

        // Each ${{ }} expression of a text, as GitHub's template reader finds it: it ends at the first "}}" outside a
        // string literal ('...', where '' is a quote), so a format('{{"k":"{0}"}}', ...) does not end it early. One left
        // open runs to the end of the text.
        internal static IEnumerable<(int Index, string Text)> Expressions(string text)
        {
            int start = text.IndexOf("${{", StringComparison.Ordinal);
            while (start >= 0)
            {
                bool inString = false;
                int end = start + 3;
                for (; end < text.Length; end++)
                {
                    if (text[end] == '\'')
                        inString = !inString;
                    else if (!inString && (text[end] == '}') && (end + 1 < text.Length) && (text[end + 1] == '}'))
                        break;
                }
                end = Math.Min(end + 2, text.Length);
                yield return (start, text.Substring(start, end - start));
                start = text.IndexOf("${{", end, StringComparison.Ordinal);
            }
        }

        internal sealed class SecretReads
        {
            private static readonly Regex Name = new(@"\bsecrets\b", RegexOptions.IgnoreCase);

            // Where the first expression that names the secrets context starts, or -1.
            internal int First(string text) => Expressions(text).Where(e => Name.IsMatch(e.Text)).Select(e => e.Index).DefaultIfEmpty(-1).First();

            internal bool IsMatch(string text) => First(text) >= 0;

            // Outside the sign job: an expression that names the secrets context, read as written and as a YAML
            // single-quoted value reads it (each '' a quote, which Expressions alone would take as an empty string and so
            // end the expression early), or a "secrets:" key, which hands secrets to a reusable workflow (inherit or a
            // mapping). The word alone, in a name or a comment, is not a read.
            private static readonly Regex Key = new(@"^[ \t]*(-[ \t]*)?[""']?secrets[""']?[ \t]*:", RegexOptions.IgnoreCase | RegexOptions.Multiline);

            internal static bool Named(string text)
            {
                var reads = new SecretReads();
                return reads.IsMatch(text) || reads.IsMatch(text.Replace("''", "'")) || Key.IsMatch(text);
            }
        }

        // The triggers of a workflow: its on: value, written inline ("on: push", "on: [push, pull_request]") or as a block of
        // keys or list items. Null when the workflow has no on: line of its own.
        internal static List<string>? Triggers(string yaml)
        {
            string[] lines = WithoutCommentLines(yaml).Split('\n');
            int at = Array.FindIndex(lines, l => Regex.IsMatch(l, @"^[""']?on[""']?[ \t]*:"));
            if (at < 0)
                return null;
            var names = new List<string>();
            string inline = lines[at].Substring(lines[at].IndexOf(':') + 1).Trim();
            int next = at + 1;
            // A flow sequence or mapping goes on over the lines that follow until its brackets close.
            static int Open(string text) => text.Count(c => (c == '[') || (c == '{')) - text.Count(c => (c == ']') || (c == '}'));
            while ((Open(inline) > 0) && (next < lines.Length))
                inline += " " + lines[next++].Trim();
            foreach (Match m in Regex.Matches(inline, @"[A-Za-z_][A-Za-z0-9_-]*"))
                names.Add(m.Value);
            for (int i = next; (i < lines.Length) && ((lines[i].Trim().Length == 0) || char.IsWhiteSpace(lines[i][0])); i++)
            {
                Match key = Regex.Match(lines[i], @"^  (?:-[ \t]*)?[""']?([A-Za-z_][A-Za-z0-9_-]*)[""']?[ \t]*(?::|$)");
                if (key.Success)
                    names.Add(key.Groups[1].Value);
                else if (Regex.IsMatch(lines[i], @"^ {1,2}\S"))
                    names.Add(lines[i].Trim());     // anything else at a trigger's indent: not one of the allowed names
            }
            return names;
        }

        // Whole-line YAML comments say what a job must never do; they are not part of what it does.
        private static string WithoutCommentLines(string text)
        {
            return string.Join("\n", text.Split('\n').Where(l => !l.TrimStart().StartsWith("#", StringComparison.Ordinal)));
        }

        private static int JobsLine(string yaml)
        {
            Match jobs = Regex.Match(yaml, @"^jobs:[ \t]*$", RegexOptions.Multiline);
            Assert.IsTrue(jobs.Success, "The workflow has no jobs: section.");
            return jobs.Index;
        }

        // A job's first line, as GitHub reads it: the name may be quoted and followed by a comment.
        private static readonly Regex JobHead = new(@"^  [""']?([A-Za-z0-9_-]+)[""']?[ \t]*:[ \t]*(?:#.*)?$", RegexOptions.Multiline);

        // Job name -> the job's text, from its "  name:" line up to the next job. Whole-line comments are left out unless
        // asked for: GitHub still evaluates ${{ }} on a "#" line inside a run: script, where it is a shell comment. Every
        // line of the jobs: section belongs to one job: a line this reading would put in the wrong job fails the test.
        internal static Dictionary<string, string> JobBlocks(string yaml, bool withComments = false)
        {
            string body = yaml.Substring(JobsLine(yaml));
            body = body.Substring(body.IndexOf('\n') + 1);
            foreach (string line in body.Split('\n'))
            {
                if ((line.Trim().Length == 0) || line.TrimStart().StartsWith("#", StringComparison.Ordinal))
                    continue;
                Assert.IsTrue(line.StartsWith("  ", StringComparison.Ordinal), $"Nothing may follow the jobs: section: '{line}'.");
                Assert.IsTrue(line.StartsWith("   ", StringComparison.Ordinal) || JobHead.IsMatch(line), $"Not read as a job: '{line}'.");
            }
            MatchCollection heads = JobHead.Matches(body);
            Assert.IsTrue((heads.Count > 0) && (body.Substring(0, heads[0].Index).Split('\n').All(l => (l.Trim().Length == 0) || l.TrimStart().StartsWith("#", StringComparison.Ordinal))),
                "Every job starts with a line of its own.");
            var jobs = new Dictionary<string, string>(StringComparer.Ordinal);
            for (int i = 0; i < heads.Count; i++)
            {
                int end = (i + 1 < heads.Count) ? heads[i + 1].Index : body.Length;
                string job = body.Substring(heads[i].Index, end - heads[i].Index);
                jobs.Add(heads[i].Groups[1].Value, withComments ? job : WithoutCommentLines(job));
            }
            return jobs;
        }

        // The job's if:, with the lines YAML folds into it (a plain value may go on over more indented lines).
        private static string JobIf(string job)
        {
            string[] lines = job.Split('\n');
            int at = Array.FindIndex(lines, l => Regex.IsMatch(l, @"^    if:"));
            Assert.IsTrue(at >= 0, "The job has no if: of its own.");
            string condition = lines[at].Substring(lines[at].IndexOf(':') + 1).Trim();
            for (int i = at + 1; i < lines.Length; i++)
            {
                // A plain value goes on past empty and blank lines, as long as what follows is indented more than the key.
                if (lines[i].Trim().Length == 0)
                    continue;
                if (!lines[i].StartsWith("     ", StringComparison.Ordinal))
                    break;
                condition += " " + lines[i].Trim();
            }
            return condition;
        }

        // Only a pushed v* tag, and nothing that could add another case: no "||", no "!", no other event.
        private static readonly Regex TagPushOnly = new(@"^github\.event_name == 'push' && startsWith\(github\.ref, 'refs/tags/v'\)( && github\.repository == '[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+')?$");

        [TestMethod]
        public void OnlyTheSignJobReadsSecrets()
        {
            string yaml = Workflow();
            // Read with comment lines: a "#" line inside a run: script is a shell comment, and GitHub still substitutes
            // the secret into the script.
            Assert.IsFalse(SecretReads.Named(yaml.Substring(0, JobsLine(yaml))), "No secret may be set for the whole workflow.");

            Dictionary<string, string> jobs = JobBlocks(yaml, withComments: true);
            CollectionAssert.AreEquivalent(new[] { "build", "sign", "publish" }, jobs.Keys.ToArray());
            foreach (KeyValuePair<string, string> job in jobs.Where(j => j.Key != "sign"))
                Assert.IsFalse(SecretReads.Named(job.Value), $"Job '{job.Key}' must not name the secrets.");
            Assert.IsTrue(AnySecret.IsMatch(jobs["sign"]), "The sign job is where the signing key is read.");
            StringAssert.DoesNotMatch(jobs["sign"], new Regex(@"secrets:\s*inherit"), "The sign job hands its secrets to no other workflow.");

            foreach (string expression in new[] { "${{ toJSON(secrets) }}", "${{ secrets['X'] }}", "${{format('{0}', secrets.X)}}", "${{ SECRETS.X }}",
                "${{ format('{{\"k\":\"{0}\"}}', secrets.X) }}", "${{ format('it''s {{x}}', secrets.X) }}", "${{ github.sha }} ${{ secrets.X" })
                Assert.IsTrue(AnySecret.IsMatch(expression), expression);
            Assert.IsFalse(AnySecret.IsMatch("${{ github.sha }} secrets"), "Only inside an expression.");
            Assert.IsFalse(AnySecret.IsMatch("${{ format('}}') }} secrets"));
            foreach (string named in new[] { "      ALL: '${{ format(''{{\"s\":{0}}}'', toJSON(secrets)) }}'\n", "    secrets: inherit\n", "      - secrets:\n",
                "  # ${{ secrets.X }}\n", "${{ format('it''s {{x}}', secrets.X) }}" })
                Assert.IsTrue(SecretReads.Named(named), named);
            Assert.IsFalse(SecretReads.Named("      - name: Check that the build needs no secrets\n        run: git secrets --scan # no secrets here\n"), "the word alone");

            string workflows = Path.GetDirectoryName(Phase1HardeningTests.FindRepositoryFile(Path.Combine(".github", "workflows", "build.yml")))!;
            string actions = Path.Combine(Path.GetDirectoryName(workflows)!, "actions");
            foreach (string other in Directory.GetFiles(workflows).Where(f => !string.Equals(Path.GetFileName(f), "build.yml", StringComparison.OrdinalIgnoreCase))
                .Concat(Directory.Exists(actions) ? Directory.GetFiles(actions, "action.y*ml", SearchOption.AllDirectories) : Array.Empty<string>()))
            {
                Assert.IsFalse(SecretReads.Named(File.ReadAllText(other).Replace("\r\n", "\n")), $"{Path.GetFileName(other)} must not name the secrets.");
            }
        }

        [TestMethod]
        public void SignJob_RunsOnlyOnATagPushInTheReleaseEnvironment()
        {
            string sign = JobBlocks(Workflow())["sign"];
            StringAssert.Matches(sign, new Regex(@"^    needs:[ \t]*build[ \t]*$", RegexOptions.Multiline));
            StringAssert.Matches(JobIf(sign), TagPushOnly, "Only a pushed v* tag: a manual run on a tag must not sign.");
            StringAssert.DoesNotMatch(sign, new Regex(@"continue-on-error|\b(always|failure|cancelled)[ \t]*\("), "A failed tag check must stop the job.");
            StringAssert.Matches(sign, new Regex(@"^    environment:[ \t]*(release[ \t]*$|\n      name:[ \t]*release[ \t]*$)", RegexOptions.Multiline),
                "The secrets live in the release environment, which only v* tags may use.");
            StringAssert.Matches(sign, new Regex(@"^      contents:[ \t]*read[ \t]*$", RegexOptions.Multiline));
            StringAssert.DoesNotMatch(sign, new Regex(@":[ \t]*write\b"), "The job that holds the keys must not be able to write to the repository.");
            StringAssert.DoesNotMatch(sign, new Regex(@"^    env:", RegexOptions.Multiline), "Secrets belong to the steps that use them, not to the whole job.");
        }

        [TestMethod]
        public void SignJob_ChecksTheTagBeforeAnySecret()
        {
            string sign = JobBlocks(Workflow())["sign"];
            int firstSecret = AnySecret.First(sign);
            int tagFormat = sign.IndexOf("-notmatch '^v[0-9]+", StringComparison.Ordinal);
            int onMain = sign.IndexOf("merge-base --is-ancestor", StringComparison.Ordinal);
            Assert.IsTrue(tagFormat >= 0 && tagFormat < firstSecret, "The tag must name a version before any secret is read.");
            Assert.IsTrue(onMain >= 0 && onMain < firstSecret, "The tagged commit must be on main before any secret is read.");
        }

        [TestMethod]
        public void SignJob_UsesOnlyThisRunsArtifactsAndNoCache()
        {
            Dictionary<string, string> jobs = JobBlocks(Workflow());
            StringAssert.DoesNotMatch(jobs["sign"], new Regex(@"\b(run-id|github-token):"), "Only an artifact of this run may be signed.");
            foreach (string name in new[] { "build", "sign" })
                StringAssert.DoesNotMatch(jobs[name], new Regex(@"actions/cache"), $"A cache written on a branch could be restored by a tag run ({name}).");
        }

        [TestMethod]
        public void PublishJob_NeedsSignAndHoldsOnlyTheToken()
        {
            string publish = JobBlocks(Workflow())["publish"];
            StringAssert.Matches(publish, new Regex(@"^    needs:[ \t]*sign[ \t]*$", RegexOptions.Multiline));
            StringAssert.Matches(JobIf(publish), TagPushOnly);
            StringAssert.Matches(publish, new Regex(@"^      contents:[ \t]*write[ \t]*$", RegexOptions.Multiline));
            Assert.IsFalse(SecretReads.Named(publish));
            StringAssert.DoesNotMatch(publish, new Regex(@"^    environment:", RegexOptions.Multiline));
            StringAssert.Contains(publish, "--verify-tag", "Publishing must never create a tag of its own.");
        }

        // The serial the sign job gives the database and hosts list is embedded in every build of the same commit, as the
        // floor below which the installed Eclusa accepts neither (ModuleSerials.FloorOf).
        [TestMethod]
        public void BuildJob_EmbedsTheCommitTimeAsTheShippedSerial()
        {
            string build = JobBlocks(Workflow())["build"];
            StringAssert.Contains(build, "git log -1 --format=%ct HEAD");
            StringAssert.Contains(build, "$keyArgs += \"/p:ModuleSerialEpoch=$commitTime\"");
            Assert.AreEqual(2, Regex.Matches(build, @"^[ \t]*msbuild Eclusa(\.Tests)?/Eclusa(\.Tests)?\.csproj .*@keyArgs[ \t]*$", RegexOptions.Multiline).Count,
                "Both builds: Eclusa.Tests rebuilds Eclusa.exe, which would lose the serial.");
            StringAssert.Contains(ReadRepositoryText("build.ps1"), "$KeyArg += ' /p:ModuleSerialEpoch=' + $ModuleSerialEpoch");
            StringAssert.Contains(ReadRepositoryText("Eclusa", "Eclusa.csproj"), "<_Parameter1>Eclusa.ModuleSerialEpoch</_Parameter1>");
        }

        [TestMethod]
        public void SignJob_SerialIsTheTaggedCommitsTime()
        {
            string sign = JobBlocks(Workflow())["sign"];
            int commitTime = sign.IndexOf("git log -1 --format=%ct", StringComparison.Ordinal);
            int setSerial = sign.IndexOf("$env:ECLUSA_MODULE_SERIAL_EPOCH = ", StringComparison.Ordinal);
            int creator = sign.IndexOf("'update-creator'", StringComparison.Ordinal);
            Assert.IsTrue((commitTime >= 0) && (commitTime < setSerial) && (setSerial < creator),
                "update.json's database and hosts list serial must be the tagged commit's time, not the build time.");
        }

        [TestMethod]
        public void PublishJob_LatestIsTheHighestVersionAndSuffixesArePrereleases()
        {
            string publish = JobBlocks(Workflow())["publish"];
            StringAssert.Contains(publish, "\"--latest=$latest\"", "Latest must be chosen, not left to the newest release.");
            StringAssert.Contains(publish, "'--prerelease'");
            StringAssert.Contains(publish, "$tag.Contains('-')");
            StringAssert.Contains(publish, "-lt $was", "A release whose database or hosts list is older than Latest's must fail.");
        }

        [TestMethod]
        public void BuildJob_EmbedsTheCommittedPublicKeyAndNeverSigns()
        {
            string build = JobBlocks(Workflow())["build"];
            StringAssert.Contains(build, PUBLIC_KEY_FILE);
            StringAssert.Contains(build, "UpdatePublicKeyBase64");
            foreach (string forbidden in new[] { "UPDATE_SIGNING_PRIVATE_KEY", "ECLUSA_UPDATE_SIGNING_KEY", "CODESIGN_", "signtool", "update-creator", "environment:" })
                Assert.IsFalse(build.Contains(forbidden), $"The build job runs for every branch and pull request, so it must not use '{forbidden}'.");
        }

        [TestMethod]
        public void Workflows_HaveNoPrivilegedTriggers()
        {
            string dir = Path.GetDirectoryName(Phase1HardeningTests.FindRepositoryFile(Path.Combine(".github", "workflows", "build.yml")))!;
            // Every file: GitHub runs .yaml workflows as well as .yml ones.
            string[] files = Directory.GetFiles(dir);
            Assert.IsTrue(files.Length >= 2);
            // Only these: every other trigger a stranger can fire (pull_request_target, workflow_run, issue_comment, issues,
            // discussion...) runs in this repository with its secrets and token, for code or text it did not check. A schedule
            // (CodeQL's weekly run) runs only the default branch's own workflow, and nobody outside can start it.
            var allowed = new HashSet<string>(StringComparer.Ordinal) { "push", "pull_request", "workflow_dispatch", "schedule" };
            foreach (string file in files)
            {
                string yaml = File.ReadAllText(file).Replace("\r\n", "\n");
                List<string>? triggers = Triggers(yaml);
                Assert.IsTrue((triggers is not null) && (triggers.Count > 0), $"{Path.GetFileName(file)} has no on: of its own.");
                foreach (string trigger in triggers!)
                    Assert.IsTrue(allowed.Contains(trigger), $"{Path.GetFileName(file)} must not use the trigger '{trigger}'.");
                string text = WithoutCommentLines(yaml);
                foreach (string trigger in new[] { "pull_request_target", "workflow_run" })
                    Assert.IsFalse(text.Contains(trigger), $"{Path.GetFileName(file)} must not use {trigger}, which runs with secrets for code it did not check out.");
            }
            CollectionAssert.AreEqual(new[] { "push", "pull_request" }, Triggers("on: [push, pull_request]\njobs:\n"));
            CollectionAssert.AreEqual(new[] { "issue_comment" }, Triggers("\"on\": issue_comment\n"));
            CollectionAssert.AreEqual(new[] { "push", "issues" }, Triggers("on:\n  push:\n    branches: [main]\n  # issue_comment:\n  issues:\n    types: [opened]\njobs:\n"));
            CollectionAssert.AreEqual(new[] { "pull_request", "discussion" }, Triggers("on:\n  - pull_request\n  - discussion\n"));
            CollectionAssert.AreEqual(new[] { "push", "pull_request", "issue_comment" }, Triggers("on: [push, pull_request,\n      issue_comment]\njobs:\n"));

            string vm = WithoutCommentLines(ReadRepositoryText(".github", "workflows", "vm-tests.yml"));
            Assert.IsFalse(SecretReads.Named(vm));
            Assert.IsFalse(vm.Contains("environment:"));
        }

        // These tests read text line by line: a line break YAML knows and they do not (a lone CR, U+0085, U+2028, U+2029)
        // could hide a job or a trigger inside a comment, and an anchor and its alias could copy a step's secrets into
        // another job without naming them there.
        [TestMethod]
        public void Workflows_UseOnlyYamlTheseTestsRead()
        {
            string workflows = Path.GetDirectoryName(Phase1HardeningTests.FindRepositoryFile(Path.Combine(".github", "workflows", "build.yml")))!;
            string actions = Path.Combine(Path.GetDirectoryName(workflows)!, "actions");
            IEnumerable<string> files = Directory.GetFiles(workflows)
                .Concat(Directory.Exists(actions) ? Directory.GetFiles(actions, "action.y*ml", SearchOption.AllDirectories) : Array.Empty<string>());
            // A YAML anchor or alias is "&" or "*" and a name that makes up a whole value: after a line's sequence dashes
            // and key, up to the end of the line or a comment (an anchor also before the inline value it names), or an item
            // of a flow collection. Globs, operators and text inside a script ("-Include *.dll,*.exe", "rm -- *.tmp",
            // "&$exe", "Label: *x") are not.
            const string NAME = @"[&*][^\s,\[\]{}()$""'][^\s,\[\]{}""']*";
            var anchorOrAlias = new Regex(@"^[ \t]*(?:-[ \t]+)*(?:[^\s#'""-][^#\n]*?:[ \t]+)?(?:" + NAME + @"[ \t]*(?:$|#)|&" + NAME.Substring(4) + @"[ \t]+[^\s#])"
                + @"|[\[{,][ \t]*" + NAME + @"[ \t]*[,\]}]", RegexOptions.Multiline);
            foreach (string file in files)
            {
                string text = File.ReadAllText(file).Replace("\r\n", "\n");
                Assert.IsFalse(Regex.IsMatch(text, "[\r\u0085\u2028\u2029]"), $"{Path.GetFileName(file)}: a line break other than LF or CRLF.");
                Assert.IsFalse(anchorOrAlias.IsMatch(WithoutCommentLines(text)), $"{Path.GetFileName(file)}: a YAML anchor or alias.");
            }
            Assert.IsTrue(anchorOrAlias.IsMatch("    env: &keyenv\n"));
            Assert.IsTrue(anchorOrAlias.IsMatch("        env: *keyenv\n"));
            Assert.IsTrue(anchorOrAlias.IsMatch("      <<: *defaults\n"));
            Assert.IsTrue(anchorOrAlias.IsMatch("    env: &keyenv # the signing key\n"));
            Assert.IsTrue(anchorOrAlias.IsMatch("        env: *keyenv # same as sign\n"));
            Assert.IsTrue(anchorOrAlias.IsMatch("        env: &a { X: 1 }\n"));
            Assert.IsTrue(anchorOrAlias.IsMatch("        env: *key.env\n"));
            Assert.IsFalse(anchorOrAlias.IsMatch("      - 'v*'\n          $x = \"*\"\n        run: Get-ChildItem *.msi\n"));
            Assert.IsTrue(anchorOrAlias.IsMatch("        env: [*a, *b]\n"));
            Assert.IsTrue(anchorOrAlias.IsMatch("      - *step\n"));
            Assert.IsFalse(anchorOrAlias.IsMatch("          Get-ChildItem -Include *.dll,*.exe\n          rm -f -- *.tmp\n          Write-Host \"Assets: *.msi and *.zip\"\n"
                + "          & $exe -x\n          &$exe\n          &(\"tool\") -x\n          Write-Host \"Label: *x\"\n"));
        }

        [TestMethod]
        public void BuildMsiAction_KeepsTheOnlyWixPin()
        {
            string action = ReadRepositoryText(".github", "actions", "build-msi", "action.yml");
            StringAssert.Matches(action, new Regex(@"^  using:[ \t]*composite[ \t]*$", RegexOptions.Multiline));
            StringAssert.Contains(action, "WIX_NUPKG_SHA256: '15d50463c73dce31fbea5440ac33af47e92d54d4188166d207e9e39577b8fe0f'");
            Assert.IsFalse(SecretReads.Named(action));

            string yaml = Workflow();
            Assert.IsFalse(yaml.Contains("WIX_NUPKG_URL"), "The WiX pin lives in the action only.");
            Dictionary<string, string> jobs = JobBlocks(yaml);
            StringAssert.Contains(jobs["build"], "uses: ./.github/actions/build-msi");
            StringAssert.Contains(jobs["sign"], "uses: ./.github/actions/build-msi");
        }

        [TestMethod]
        public void CommittedPublicKey_IsOneP256Point()
        {
            string[] lines = ReadRepositoryText(".github", "update-public-key.txt").Split('\n')
                .Select(l => l.Replace("\uFEFF", string.Empty).Trim())
                .Where(l => (l.Length > 0) && !l.StartsWith("#", StringComparison.Ordinal))
                .ToArray();
            Assert.AreEqual(1, lines.Length, "The workflow reads exactly one key line.");

            byte[] raw = Convert.FromBase64String(lines[0]);
            Assert.AreEqual(64, raw.Length, "Q.X || Q.Y of a P-256 key.");
            var p = new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = raw.Take(32).ToArray(), Y = raw.Skip(32).ToArray() }
            };
            p.Validate();
            using ECDsa key = ECDsa.Create(p);   // throws when the point is not on the curve
            Assert.AreEqual(256, key.KeySize);
        }
    }
}

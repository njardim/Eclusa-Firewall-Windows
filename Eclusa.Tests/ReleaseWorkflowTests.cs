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
        // Any expression that names the secrets context: secrets.X, secrets['X'], toJSON(secrets), format('{0}', secrets.X).
        private static readonly Regex AnySecret = new(@"\$\{\{(?:(?!\}\}).)*?\bsecrets\b", RegexOptions.IgnoreCase | RegexOptions.Singleline);
        private const string TAG_PUSH = "github.event_name == 'push'";
        private const string TAG_REF = "startsWith(github.ref, 'refs/tags/v')";
        private const string PUBLIC_KEY_FILE = ".github/update-public-key.txt";

        private static string ReadRepositoryText(params string[] parts)
        {
            return File.ReadAllText(Phase1HardeningTests.FindRepositoryFile(Path.Combine(parts))).Replace("\r\n", "\n");
        }

        private static string Workflow() => ReadRepositoryText(".github", "workflows", "build.yml");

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

        private static string JobIf(string job)
        {
            Match m = Regex.Match(job, @"^    if:[ \t]*(.+)$", RegexOptions.Multiline);
            Assert.IsTrue(m.Success, "The job has no if: of its own.");
            return m.Groups[1].Value;
        }

        [TestMethod]
        public void OnlyTheSignJobReadsSecrets()
        {
            string yaml = Workflow();
            // Read with comment lines: a "#" line inside a run: script is a shell comment, and GitHub still substitutes
            // the secret into the script.
            Assert.IsFalse(AnySecret.IsMatch(yaml.Substring(0, JobsLine(yaml))), "No secret may be set for the whole workflow.");

            Dictionary<string, string> jobs = JobBlocks(yaml, withComments: true);
            CollectionAssert.AreEquivalent(new[] { "build", "sign", "publish" }, jobs.Keys.ToArray());
            foreach (KeyValuePair<string, string> job in jobs.Where(j => j.Key != "sign"))
            {
                Assert.IsFalse(AnySecret.IsMatch(job.Value), $"Job '{job.Key}' must not read a secret.");
                StringAssert.DoesNotMatch(job.Value, new Regex(@"secrets:\s*inherit"), job.Key);
            }
            Assert.IsTrue(AnySecret.IsMatch(jobs["sign"]), "The sign job is where the signing key is read.");

            foreach (string expression in new[] { "${{ toJSON(secrets) }}", "${{ secrets['X'] }}", "${{format('{0}', secrets.X)}}", "${{ SECRETS.X }}" })
                Assert.IsTrue(AnySecret.IsMatch(expression), expression);
            Assert.IsFalse(AnySecret.IsMatch("${{ github.sha }} secrets"), "Only inside an expression.");

            foreach (string other in Directory.GetFiles(Path.GetDirectoryName(Phase1HardeningTests.FindRepositoryFile(Path.Combine(".github", "workflows", "build.yml")))!)
                .Where(f => !string.Equals(Path.GetFileName(f), "build.yml", StringComparison.OrdinalIgnoreCase)))
            {
                Assert.IsFalse(AnySecret.IsMatch(File.ReadAllText(other)), $"{Path.GetFileName(other)} must not read a secret.");
            }
        }

        [TestMethod]
        public void SignJob_RunsOnlyOnATagPushInTheReleaseEnvironment()
        {
            string sign = JobBlocks(Workflow())["sign"];
            StringAssert.Matches(sign, new Regex(@"^    needs:[ \t]*build[ \t]*$", RegexOptions.Multiline));
            string condition = JobIf(sign);
            StringAssert.Contains(condition, TAG_PUSH, "A manual run on a tag must not sign.");
            StringAssert.Contains(condition, TAG_REF);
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
            int firstSecret = AnySecret.Match(sign).Index;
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
            string condition = JobIf(publish);
            StringAssert.Contains(condition, TAG_PUSH);
            StringAssert.Contains(condition, TAG_REF);
            StringAssert.Matches(publish, new Regex(@"^      contents:[ \t]*write[ \t]*$", RegexOptions.Multiline));
            Assert.IsFalse(AnySecret.IsMatch(publish));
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
            foreach (string file in files)
            {
                string text = WithoutCommentLines(File.ReadAllText(file));
                foreach (string trigger in new[] { "pull_request_target", "workflow_run" })
                    Assert.IsFalse(text.Contains(trigger), $"{Path.GetFileName(file)} must not use {trigger}, which runs with secrets for code it did not check out.");
            }

            string vm = WithoutCommentLines(ReadRepositoryText(".github", "workflows", "vm-tests.yml"));
            Assert.IsFalse(AnySecret.IsMatch(vm));
            Assert.IsFalse(vm.Contains("environment:"));
        }

        [TestMethod]
        public void BuildMsiAction_KeepsTheOnlyWixPin()
        {
            string action = ReadRepositoryText(".github", "actions", "build-msi", "action.yml");
            StringAssert.Matches(action, new Regex(@"^  using:[ \t]*composite[ \t]*$", RegexOptions.Multiline));
            StringAssert.Contains(action, "WIX_NUPKG_SHA256: '15d50463c73dce31fbea5440ac33af47e92d54d4188166d207e9e39577b8fe0f'");
            Assert.IsFalse(AnySecret.IsMatch(action));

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

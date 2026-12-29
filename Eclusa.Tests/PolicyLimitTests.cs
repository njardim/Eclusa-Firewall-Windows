using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using Eclusa.DatabaseClasses;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Eclusa.Tests
{
    // N-2: no user exception may apply to every program, whoever sends it (a tray action, AutoLearn, an imported file).
    [TestClass]
    public class PolicyLimitTests
    {
        private const string PACKAGE = "S-1-15-2-2551677095-2355617680-2852706747-2516014405-3166108815-1532911458-1281476458";

        [TestMethod]
        public void PackageSid_OnlyAnAppContainerPackage()
        {
            Assert.IsTrue(AppContainerSubject.IsPackageSid(PACKAGE));
            Assert.IsTrue(AppContainerSubject.IsPackageSid(PACKAGE.ToLowerInvariant()), "SIDs are not case-sensitive");
            Assert.IsTrue(AppContainerSubject.IsPackageSid(PACKAGE + "-1-2-3-4"), "a child AppContainer");

            foreach (string? sid in new[]
            {
                null, "", "   ", "S-1-0-0", "S-1-1-0", "S-1-5-18",
                "S-1-15-2-1", "S-1-15-2-2",
                "S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122",
                "S-1-15-2-1-2-3-4-5-6", "S-1-15-2-1-2-3-4-5-6-7-8", "S-1-15-2-1-2-3-4-5-6-7-8-9",
                "S-1-15-2-4294967296-2-3-4-5-6-7", "S-1-15-2-+1-2-3-4-5-6-7", "S-1-15-2-a-2-3-4-5-6-7",
                " " + PACKAGE, PACKAGE + " ", PACKAGE + "-", "S-1-15-2--2-3-4-5-6-7",
            })
            {
                Assert.IsFalse(AppContainerSubject.IsPackageSid(sid), $"'{sid}'");
            }
        }

        [TestMethod]
        public void TrayAddition_RefusesSubjectsThatNameNoProgram()
        {
            var policy = new UnrestrictedPolicy();
            foreach (ExceptionSubject subject in new ExceptionSubject[]
            {
                new AppContainerSubject(null!, "Microsoft Store", "x", "x"),
                new AppContainerSubject("", "Microsoft Store", "x", "x"),
                new AppContainerSubject("S-1-0-0", "Microsoft Store", "x", "x"),
                new AppContainerSubject("S-1-15-2-1", "ALL APPLICATION PACKAGES", "x", "x"),
                new ServiceSubject("  ", "Dnscache"),
                new ExecutableSubject("*"),
                new ExecutableSubject("  "),
                GlobalSubject.Instance,
            })
            {
                string what = $"{subject.GetType().Name} '{(subject as ExecutableSubject)?.ExecutablePath ?? (subject as AppContainerSubject)?.Sid}'";
                Assert.IsFalse(ExceptionSubject.NamesProgram(subject), what);
                Assert.IsFalse(EclusaServer.IsValidTrayAddition(new List<FirewallExceptionV3> { new(subject, policy) }), what);
            }

            Assert.IsTrue(EclusaServer.IsValidTrayAddition(new List<FirewallExceptionV3> { new(new AppContainerSubject(PACKAGE, "App", "x", "x"), policy) }));
            Assert.IsTrue(EclusaServer.IsValidTrayAddition(new List<FirewallExceptionV3> { new(new ExecutableSubject(@"C:\Apps\a.exe"), policy) }));
            Assert.IsTrue(EclusaServer.IsValidTrayAddition(new List<FirewallExceptionV3> { new(new ServiceSubject(@"C:\Windows\System32\svchost.exe", "Dnscache"), policy) }));

            // What a program that took the tray's key could send: a package exception with no SID at all.
            string json = "{\"Type\":" + (int)MessageType.ADD_EXCEPTIONS + ",\"Exceptions\":[{\"Subject\":{\"SubjectType\":4,\"DisplayName\":\"Microsoft Store\",\"Publisher\":\"x\",\"PublisherId\":\"x\"},\"Policy\":{\"PolicyType\":2}}],\"Authorization\":\"k\"}";
            PipeMessage sent = SerializationHelper.Deserialize<PipeMessage>(Encoding.UTF8.GetBytes(json), PipeMessageComError.Instance);
            Assert.AreEqual(MessageType.ADD_EXCEPTIONS, sent.Type, "the message is read");
            FirewallExceptionV3 crafted = ((PipeMessageAddExceptions)sent).Exceptions[0];
            Assert.IsInstanceOfType(crafted.Subject, typeof(AppContainerSubject));
            Assert.IsNotNull(crafted.Policy);
            Assert.IsFalse(EclusaServer.IsValidTrayAddition(((PipeMessageAddExceptions)sent).Exceptions), "and refused: no SID");
        }

        private static List<RuleDef> UserRules(ExceptionSubject subject, ExceptionPolicy policy)
        {
            var rules = new List<RuleDef>();
            EclusaServer.GetRulesForException(FilterGroup.User, new FirewallExceptionV3(subject, policy), rules, 1, 2);
            return rules;
        }

        private static IEnumerable<ExceptionPolicy> Policies()
        {
            yield return new UnrestrictedPolicy();
            yield return new TcpUdpPolicy { AllowedLocalTcpListenerPorts = "*", AllowedLocalUdpListenerPorts = "*", AllowedRemoteTcpConnectPorts = "*", AllowedRemoteUdpConnectPorts = "*" };
            yield return new RuleListPolicy { Rules = new List<RuleDef> { new() { Name = "all", Action = RuleAction.Allow, Protocol = Protocol.Any, Direction = RuleDirection.InOut } } };
            yield return HardBlockPolicy.Instance;
        }

        [TestMethod]
        public void UserRuleWithoutProgram_IsNeverInstalledNorMirrored()
        {
            foreach (ExceptionSubject subject in new ExceptionSubject[] { new AppContainerSubject(null!, "Store", "x", "x"), GlobalSubject.Instance })
            {
                foreach (ExceptionPolicy policy in Policies())
                {
                    List<RuleDef> rules = UserRules(subject, policy);
                    Assert.IsTrue(rules.Count > 0);
                    foreach (RuleDef r in rules)
                    {
                        RuleConditions c = RuleBuild.Read(r);
                        Assert.IsFalse(c.Install, $"{subject.SubjectType} {policy.PolicyType} '{r.Name}'");
                        StringAssert.Contains(c.Problems[0], "names no program");
                    }
                    Assert.AreEqual(0, WindowsFirewall.CollectInboundAllows(rules).Count, $"{subject.SubjectType} {policy.PolicyType}: nothing copied inbound");
                    Assert.AreEqual(0, WindowsFirewall.CollectOutboundAllows(rules).Count, $"{subject.SubjectType} {policy.PolicyType}: nothing copied outbound");
                }
            }

            // Controls: a program's rules, the default block and the blocklist, and the service's own rules for every program.
            List<RuleDef> program = UserRules(new ExecutableSubject(@"C:\Apps\a.exe"), new UnrestrictedPolicy());
            Assert.IsTrue(RuleBuild.Read(program[0]).Install);
            Assert.AreEqual(1, WindowsFirewall.CollectInboundAllows(program).Count);
            Assert.IsTrue(RuleBuild.Read(UserRules(new AppContainerSubject(PACKAGE, "App", "x", "x"), new UnrestrictedPolicy())[0]).Install);
            Assert.IsTrue(RuleBuild.Read(new RuleDef(Guid.NewGuid(), FilterGroup.DefaultAction, "Block everything", GlobalSubject.Instance, RuleAction.Block, RuleDirection.InOut, Protocol.Any, 1)).Install);
            Assert.IsTrue(RuleBuild.Read(new RuleDef(Guid.NewGuid(), FilterGroup.Blocklist, "Malware ports", GlobalSubject.Instance, RuleAction.Block, RuleDirection.InOut, Protocol.TcpUdp, 1)).Install);

            RuleDef special = UserRules(GlobalSubject.Instance, new RuleListPolicy { Rules = new List<RuleDef> { new() { Name = "ICMPv6", Action = RuleAction.Allow, Protocol = Protocol.ICMPv6, IcmpTypesAndCodes = "135,136", Direction = RuleDirection.InOut } } })[0];
            special.ForEveryProgram = true;
            Assert.IsTrue(RuleBuild.Read(special).Install);
            Assert.IsTrue(special.ShallowCopy().ForEveryProgram, "kept in copies");

            // Never from a file: a rule list that says so is still for no program.
            string template = "{\"Name\":\"x\",\"Action\":1,\"Protocol\":1024,\"Direction\":3,\"ForEveryProgram\":true}";
            RuleDef read = System.Text.Json.JsonSerializer.Deserialize(template, SourceGenerationContext.Default.RuleDef)!;
            Assert.IsFalse(read.ForEveryProgram);
        }

        [TestMethod]
        public void SpecialExceptionsForEveryProgram_AreIcmpAllowsOnly()
        {
            // The only user rules that may name no program: they must stay ICMP permissions ("Filtered ICMP traffic", on by
            // default, and "Local machine pingable").
            string folder = Path.GetDirectoryName(Phase1HardeningTests.FindRepositoryFile(Path.Combine("Eclusa", "Database", "SpecialApplications", "Special Filtered ICMP traffic.json")))!;
            int global = 0;
            foreach (string file in Directory.GetFiles(folder, "*.json"))
            {
                Application app = SerializationHelper.DeserializeFromFile(file, new Application());
                foreach (SubjectIdentity id in app.Components)
                {
                    if (id.Subject is not GlobalSubject)
                        continue;
                    ++global;
                    var list = id.Policy as RuleListPolicy;
                    Assert.IsNotNull(list, $"{app.Name}: a rule list");
                    foreach (RuleDef r in list!.Rules)
                    {
                        Assert.AreEqual(RuleAction.Allow, r.Action, $"{app.Name}, '{r.Name}'");
                        Assert.IsTrue((r.Protocol == Protocol.ICMPv4) || (r.Protocol == Protocol.ICMPv6), $"{app.Name}, '{r.Name}': ICMP only");
                    }
                }
            }
            Assert.AreEqual(2, global, "Filtered ICMP traffic and Local machine pingable");
        }

        [TestMethod]
        public void SavedSettings_DropExceptionsThatNameNoProgram()
        {
            var config = new ServerConfiguration { ActiveProfileName = "Default" };
            config.ActiveProfile.AppExceptions.Add(new FirewallExceptionV3(new ExecutableSubject(@"C:\Apps\a.exe"), new UnrestrictedPolicy()));
            config.ActiveProfile.AppExceptions.Add(new FirewallExceptionV3(new AppContainerSubject(null!, "Store", "x", "x"), new UnrestrictedPolicy()));
            config.ActiveProfile.AppExceptions.Add(new FirewallExceptionV3(GlobalSubject.Instance, new UnrestrictedPolicy()));
            List<string> removed = config.RemoveExceptionsWithoutProgram();
            Assert.AreEqual(2, removed.Count);
            Assert.AreEqual(1, config.ActiveProfile.AppExceptions.Count);
            Assert.AreEqual(0, config.RemoveExceptionsWithoutProgram().Count);
        }
    }
}

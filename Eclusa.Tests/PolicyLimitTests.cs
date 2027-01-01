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
                new ServiceSubject("*", "Dnscache"),
                new ServiceSubject(@"C:\Windows\System32\svchost.exe", "*"),
                new ServiceSubject(@"C:\Windows\System32\svchost.exe", "  "),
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
            Assert.IsTrue(EclusaServer.IsValidTrayAddition(new List<FirewallExceptionV3> { new(new ServiceSubject("", "Dnscache"), policy) }),
                "A service whose image path the Services list could not read: its SID still scopes it.");

            // What a program that took the tray's key could send: a package exception with no SID at all.
            string json = "{\"Type\":" + (int)MessageType.ADD_EXCEPTIONS + ",\"Exceptions\":[{\"Subject\":{\"SubjectType\":4,\"DisplayName\":\"Microsoft Store\",\"Publisher\":\"x\",\"PublisherId\":\"x\"},\"Policy\":{\"PolicyType\":2}}],\"Authorization\":\"k\"}";
            PipeMessage sent = SerializationHelper.Deserialize<PipeMessage>(Encoding.UTF8.GetBytes(json), PipeMessageComError.Instance);
            Assert.AreEqual(MessageType.ADD_EXCEPTIONS, sent.Type, "the message is read");
            FirewallExceptionV3 crafted = ((PipeMessageAddExceptions)sent).Exceptions[0];
            Assert.IsInstanceOfType(crafted.Subject, typeof(AppContainerSubject));
            Assert.IsNotNull(crafted.Policy);
            Assert.IsFalse(EclusaServer.IsValidTrayAddition(((PipeMessageAddExceptions)sent).Exceptions), "and refused: no SID");

            // A service without "ExecutablePath" reads as the empty path the Services list gives, never null: a null path with
            // a wildcard pattern made every rule install throw (Path.GetFileName(null) as a dictionary key).
            string service = "{\"Type\":" + (int)MessageType.ADD_EXCEPTIONS + ",\"Exceptions\":[{\"Subject\":{\"SubjectType\":3,\"ServiceName\":\"Dnscache\"},\"Policy\":{\"PolicyType\":2},\"WildcardPattern\":\"C:\\\\Apps\\\\*\\\\x.exe\"}],\"Authorization\":\"k\"}";
            var pathless = (ServiceSubject)((PipeMessageAddExceptions)SerializationHelper.Deserialize<PipeMessage>(Encoding.UTF8.GetBytes(service), PipeMessageComError.Instance)).Exceptions[0].Subject;
            Assert.AreEqual(string.Empty, pathless.ExecutablePath);
            Assert.IsTrue(ExceptionSubject.NamesProgram(pathless), "its service SID scopes it");
            Assert.AreEqual(string.Empty, new ServiceSubject(null!, "Dnscache").ExecutablePath);

            // A template is filed under the name Path.GetFileName gives, and no path, however written, makes it throw:
            // every rule install would.
            foreach (string path in new[] { @"C:\Apps\Tool.exe", "Tool.exe", @"\\server\share\Tool.exe", "C:/Apps/Tool.exe", "C:Tool.exe" })
                Assert.AreEqual(System.IO.Path.GetFileName(path), EclusaServer.TemplateFileName(path), path);
            Assert.AreEqual("a|b.exe", EclusaServer.TemplateFileName(@"C:\Apps\a|b.exe"));
            Assert.AreEqual("\"x\u0001.exe", EclusaServer.TemplateFileName("C:\\\"x\u0001.exe"));
            Assert.IsNull(EclusaServer.TemplateFileName(@"C:\Apps\"));
            Assert.IsNull(EclusaServer.TemplateFileName(string.Empty));
            Assert.IsNull(EclusaServer.TemplateFileName(null));

            // A rule list never holds null, whatever a file says: building its rules would throw, and every rule install with it.
            string nullRule = "{\"Subject\":{\"SubjectType\":2,\"ExecutablePath\":\"C:\\\\Apps\\\\Tool.exe\"},\"Policy\":{\"PolicyType\":4,\"Rules\":[null]}}";
            FirewallExceptionV3 withNull = SerializationHelper.Deserialize(Encoding.UTF8.GetBytes(nullRule), FirewallExceptionV3.Default);
            Assert.AreEqual(0, ((RuleListPolicy)withNull.Policy).Rules.Count);
            Assert.AreEqual(0, UserRules(withNull.Subject, withNull.Policy).Count);
            Assert.AreEqual(0, new RuleListPolicy { Rules = null! }.Rules.Count);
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
            Assert.IsTrue(RuleBuild.Read(UserRules(new ServiceSubject("", "Dnscache"), new UnrestrictedPolicy())[0]).Install, "the service SID scopes it");
            Assert.IsFalse(RuleBuild.Read(UserRules(new ServiceSubject("*", "Dnscache"), new UnrestrictedPolicy())[0]).Install, "'*' names no file");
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

        // ---- AutoLearn: the service stores its own grant ----

        private const string APP = @"C:\Apps\Client.exe";
        private const string UPDATER = @"C:\Apps\Updater.exe";

        private static List<FirewallExceptionV3> UnknownToTheDatabase(ExecutableSubject s) => new DatabaseClasses.AppDatabase().GetExceptionsForApp(s, false, out _);

        private static PipeMessageAutoLearnAllow Asking(bool inbound, params FirewallExceptionV3[] exs) =>
            PipeMessageAutoLearnAllow.CreateRequest(APP, inbound, new List<FirewallExceptionV3>(exs), "key");

        private static FirewallExceptionV3 For(string path, ExceptionPolicy policy) => new(new ExecutableSubject(path), policy);

        private static string Json(ExceptionPolicy p) => Encoding.UTF8.GetString(SerializationHelper.Serialize(p));

        [TestMethod]
        public void AutoLearnGrant_IsWhatThePromptAllowsWhateverTheTraySends()
        {
            var queue = new AutoLearnSessionQueue();
            queue.SetActive(true);
            var outbound = new AutoLearnCandidate { AppPath = APP, Direction = RuleDirection.Out };
            Assert.IsTrue(queue.TryEnqueue(outbound));
            var none = new List<FirewallExceptionV3>();

            // An application the database does not know: connect out on every port, nothing else (AppDatabase's own answer).
            List<FirewallExceptionV3> grant = AutoLearnSessionQueue.BuildGrant(outbound, none, UnknownToTheDatabase)!;
            Assert.AreEqual(1, grant.Count);
            Assert.AreEqual(Json(TcpUdpPolicy.OutboundOnly()), Json(grant[0].Policy));
            Assert.AreEqual(AppExceptionTimer.Permanent, grant[0].Timer);
            Assert.IsNull(grant[0].WildcardPattern);
            Assert.IsFalse(grant[0].PinExactFile);

            // The controller asks for exactly that: accepted as it is.
            List<FirewallExceptionV3>? stored = EclusaServer.AutoLearnGrantFor(Asking(false, AutoLearnSessionQueue.BuildGrant(outbound, none, UnknownToTheDatabase)!.ToArray()),
                queue, none, UnknownToTheDatabase, out string? refusal, out bool differs);
            Assert.IsNotNull(stored, refusal);
            Assert.IsFalse(differs);

            // Asking for more is refused, with the reason.
            FirewallExceptionV3 wildcard = For(APP, TcpUdpPolicy.OutboundOnly());
            wildcard.WildcardPattern = @"C:\Apps\*\Client.exe";
            FirewallExceptionV3 pinned = For(APP, TcpUdpPolicy.OutboundOnly());
            pinned.PinExactFile = true;
            FirewallExceptionV3 temporary = For(APP, TcpUdpPolicy.OutboundOnly());
            temporary.Timer = AppExceptionTimer.For_1_Hour;
            foreach (FirewallExceptionV3[] wider in new[]
            {
                new[] { For(APP, new UnrestrictedPolicy()) },
                new[] { For(APP, new TcpUdpPolicy { AllowedRemoteTcpConnectPorts = "*", AllowedRemoteUdpConnectPorts = "*", AllowedLocalTcpListenerPorts = "*" }) },
                new[] { For(APP, new RuleListPolicy { Rules = new List<RuleDef> { new() { Name = "all", Action = RuleAction.Allow, Protocol = Protocol.Any, Direction = RuleDirection.InOut } } }) },
                new[] { For(UPDATER, TcpUdpPolicy.OutboundOnly()) },
                new[] { For(APP, TcpUdpPolicy.OutboundOnly()), For(APP, TcpUdpPolicy.OutboundOnly()) },
                new[] { wildcard }, new[] { pinned }, new[] { temporary },
                Array.Empty<FirewallExceptionV3>(),
            })
            {
                Assert.IsNull(EclusaServer.AutoLearnGrantFor(Asking(false, wider), queue, none, UnknownToTheDatabase, out refusal, out _), refusal ?? "accepted");
                Assert.IsFalse(string.IsNullOrEmpty(refusal));
            }

            // Asking for less, or for what an older database gave, stores the grant: never what was sent.
            stored = EclusaServer.AutoLearnGrantFor(Asking(false, For(APP, new TcpUdpPolicy { AllowedRemoteTcpConnectPorts = "443" })), queue, none, UnknownToTheDatabase, out refusal, out differs);
            Assert.IsNotNull(stored, refusal);
            Assert.IsTrue(differs);
            Assert.AreEqual(Json(TcpUdpPolicy.OutboundOnly()), Json(stored![0].Policy));

            // A known application: only that executable's component, never the updater's.
            List<FirewallExceptionV3> Known(ExecutableSubject s) => new() { new(s, new TcpUdpPolicy { AllowedRemoteTcpConnectPorts = "80,443" }), For(UPDATER, TcpUdpPolicy.OutboundOnly()) };
            grant = AutoLearnSessionQueue.BuildGrant(outbound, none, Known)!;
            Assert.AreEqual(1, grant.Count);
            Assert.AreEqual(APP, ((ExecutableSubject)grant[0].Subject).ExecutablePath);
            Assert.AreEqual("80,443", ((TcpUdpPolicy)grant[0].Policy).AllowedRemoteTcpConnectPorts);
            Assert.IsNull(EclusaServer.AutoLearnGrantFor(Asking(false, For(APP, TcpUdpPolicy.OutboundOnly())), queue, none, Known, out refusal, out _), "every port where the database gives two");

            // A known application without a component for that program: what the blocked attempt needed.
            List<FirewallExceptionV3> OtherOnly(ExecutableSubject s) => new() { For(UPDATER, TcpUdpPolicy.OutboundOnly()) };
            Assert.IsNull(((TcpUdpPolicy)AutoLearnSessionQueue.BuildGrant(outbound, none, OtherOnly)![0].Policy).AllowedLocalTcpListenerPorts);
            var listened = new AutoLearnCandidate { AppPath = APP, IsListen = true, Direction = RuleDirection.In };
            Assert.AreEqual("*", ((TcpUdpPolicy)AutoLearnSessionQueue.BuildGrant(listened, none, OtherOnly)![0].Policy).AllowedLocalTcpListenerPorts);
        }

        [TestMethod]
        public void AutoLearnGrant_TakesNoIdOrDateFromTheController()
        {
            var queue = new AutoLearnSessionQueue();
            queue.SetActive(true);
            var outbound = new AutoLearnCandidate { AppPath = APP, Direction = RuleDirection.Out };
            Assert.IsTrue(queue.TryEnqueue(outbound));

            FirewallExceptionV3 otherBlock = For(UPDATER, HardBlockPolicy.Instance);
            FirewallExceptionV3 ownBlock = For(APP, HardBlockPolicy.Instance);
            foreach (FirewallExceptionV3 named in new[] { otherBlock, ownBlock })
            {
                FirewallExceptionV3 sent = For(APP, TcpUdpPolicy.OutboundOnly());
                sent.Id = named.Id;
                sent.CreationDate = DateTime.MaxValue;
                DateTime before = DateTime.UtcNow;
                List<FirewallExceptionV3> grant = EclusaServer.AutoLearnGrantFor(Asking(false, sent), queue, new List<FirewallExceptionV3>(), UnknownToTheDatabase, out string? refusal, out _)!;
                Assert.IsNotNull(grant, refusal);
                Assert.AreNotEqual(named.Id, grant[0].Id);
                Assert.IsTrue((grant[0].CreationDate >= before.AddSeconds(-1)) && (grant[0].CreationDate <= DateTime.UtcNow.AddSeconds(1)));

                // Stored as AutoLearn stores it: the other program's block stays, and the program stays blocked (the union
                // of a block and an allow is the block).
                var profile = new ServerProfileConfiguration("Default");
                profile.AppExceptions.Add(otherBlock);
                profile.AppExceptions.Add(ownBlock);
                profile.AddExceptions(grant);
                Assert.IsTrue(profile.AppExceptions.Contains(otherBlock));
                Assert.AreEqual(2, profile.AppExceptions.Count);
                Assert.IsTrue(profile.AppExceptions.TrueForAll(ex => ex.Policy is HardBlockPolicy));
            }
        }

        [TestMethod]
        public void AutoLearnGrant_InboundOnlyExtendsTcpUdpExceptions()
        {
            var queue = new AutoLearnSessionQueue();
            queue.SetActive(true);
            var inbound = new AutoLearnCandidate { AppPath = APP, IsListen = true, Direction = RuleDirection.In, IsInboundRequest = true };
            Assert.IsTrue(queue.TryEnqueue(inbound));

            var local = new List<FirewallExceptionV3> { For(APP, new TcpUdpPolicy { AllowedRemoteTcpConnectPorts = "443", LocalNetworkOnly = true }) };
            List<FirewallExceptionV3> grant = AutoLearnSessionQueue.BuildGrant(inbound, local, UnknownToTheDatabase)!;
            Assert.AreEqual(Json(AutoLearnSessionQueue.CreateInboundPolicy(localNetworkOnly: true)), Json(grant[0].Policy), "stays on the local network");
            Assert.IsNotNull(EclusaServer.AutoLearnGrantFor(Asking(true, AutoLearnSessionQueue.BuildGrant(inbound, local, UnknownToTheDatabase)!.ToArray()), queue, local, UnknownToTheDatabase, out string? refusal, out _), refusal);
            Assert.IsNull(EclusaServer.AutoLearnGrantFor(Asking(true, For(APP, AutoLearnSessionQueue.CreateInboundPolicy(localNetworkOnly: false))), queue, local, UnknownToTheDatabase, out refusal, out _),
                "the internet where the exception is local");

            foreach (ExceptionPolicy existing in new ExceptionPolicy[]
            {
                new UnrestrictedPolicy(), HardBlockPolicy.Instance,
                new RuleListPolicy { Rules = new List<RuleDef>() },
                new TcpUdpPolicy { AllowedLocalTcpListenerPorts = "*", AllowedLocalUdpListenerPorts = "*" },
            })
            {
                var exs = new List<FirewallExceptionV3> { For(APP, existing) };
                Assert.IsNull(AutoLearnSessionQueue.BuildGrant(inbound, exs, UnknownToTheDatabase), existing.PolicyType.ToString());
                Assert.IsNull(EclusaServer.AutoLearnGrantFor(Asking(true, For(APP, AutoLearnSessionQueue.CreateInboundPolicy(false))), queue, exs, UnknownToTheDatabase, out refusal, out _));
                StringAssert.Contains(refusal, "inbound");
            }
            Assert.IsNull(AutoLearnSessionQueue.BuildGrant(inbound, new List<FirewallExceptionV3>(), UnknownToTheDatabase), "no exception to extend");

            Assert.AreSame(inbound, queue.FindQueued(inbound.PromptKey));
            queue.SetActive(false);
            Assert.IsNull(queue.FindQueued(inbound.PromptKey));
            Assert.IsNull(EclusaServer.AutoLearnGrantFor(Asking(true, grant.ToArray()), queue, local, UnknownToTheDatabase, out refusal, out _));
            StringAssert.Contains(refusal, "queued");
        }

        // ---- Import: what the file opens and what it turns off ----

        private static ServerConfiguration Settings()
        {
            var config = new ServerConfiguration { ActiveProfileName = "Default" };
            config.RequireAdminForChanges = true;
            config.AutoLearnPasswordEveryAllow = true;
            config.EnableBootTimeFiltering = true;
            config.LockHostsFile = true;
            config.AutoUpdateCheck = true;
            config.Blocklists.EnableBlocklists = true;
            config.Blocklists.EnablePortBlocklist = true;
            config.Blocklists.EnableHostsBlocklist = true;
            config.ActiveProfile.DisplayOffBlock = true;
            config.ActiveProfile.SpecialExceptions.Add(EclusaServer.FILTERED_ICMP_EXCEPTION);
            config.ActiveProfile.AppExceptions.Add(For(APP, new TcpUdpPolicy { AllowedRemoteTcpConnectPorts = "443", AllowedRemoteUdpConnectPorts = "443" }));
            config.ActiveProfile.AppExceptions.Add(For(@"C:\Apps\Bad.exe", HardBlockPolicy.Instance));
            return config;
        }

        [TestMethod]
        public void ImportReview_SaysWhatTheFileOpensAndTurnsOff()
        {
            ServerConfiguration current = Settings();
            Assert.IsTrue(ConfigImportReview.Of(current, Settings()).IsEmpty, "the same settings: nothing to say");

            ServerConfiguration imported = Settings();
            imported.ActiveProfile.SpecialExceptions.Add("BITS");
            imported.ActiveProfile.SpecialExceptions.Add(EclusaServer.WSL_EXCEPTION);
            imported.ActiveProfile.SpecialExceptions.Add(EclusaServer.FILTERED_ICMP_EXCEPTION.ToUpperInvariant());
            imported.ActiveProfile.AppExceptions.Add(For(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", TcpUdpPolicy.OutboundOnly()));
            imported.ActiveProfile.AppExceptions.Add(For(@"C:\Apps\Bad.exe", new UnrestrictedPolicy()));      // the block goes
            imported.ActiveProfile.AppExceptions.Add(For(APP, new TcpUdpPolicy { AllowedRemoteTcpConnectPorts = "443" }));   // already granted
            imported.ActiveProfile.AppExceptions.Add(For(APP, new TcpUdpPolicy { AllowedLocalTcpListenerPorts = "*" }));    // more than granted
            imported.ActiveProfile.AppExceptions.Add(new FirewallExceptionV3(new AppContainerSubject(null!, "Store", "x", "x"), new UnrestrictedPolicy()));
            imported.RequireAdminForChanges = false;
            imported.Blocklists.EnableBlocklists = false;
            imported.ActiveProfile.DisplayOffBlock = false;
            imported.AutoUpdateCheck = false;

            ConfigImportReview review = ConfigImportReview.Of(current, imported);
            CollectionAssert.AreEqual(new[] { "BITS", EclusaServer.WSL_EXCEPTION }, review.SpecialsOn, "what was on already is not listed, whatever its case");
            CollectionAssert.AreEqual(new[] { "powershell.exe", "Bad.exe", "Client.exe" }, review.NewAllows.ConvertAll(ex => ex.Subject.ToString()));
            Assert.AreEqual(TcpUdpPolicy.OutboundOnly().AllowedRemoteTcpConnectPorts, ((TcpUdpPolicy)review.NewAllows[0].Policy).AllowedRemoteTcpConnectPorts);
            CollectionAssert.AreEqual(new[] { "powershell.exe" }, review.CodeRunners);
            Assert.AreEqual(1, review.WithoutProgram.Count);
            Assert.AreEqual(ImportTurnsOff.RequireAdminForChanges | ImportTurnsOff.PortBlocklist | ImportTurnsOff.HostsBlocklist | ImportTurnsOff.DisplayOffBlock | ImportTurnsOff.AutoUpdateCheck, review.TurnedOff);

            // Turning protections on is not news; a temporary exception or a wildcard pattern is not what a permanent exception grants.
            ServerConfiguration stricter = Settings();
            current.RequireAdminForChanges = false;
            current.LockHostsFile = false;
            Assert.IsTrue(ConfigImportReview.Of(current, stricter).IsEmpty);
            FirewallExceptionV3 wildcard = For(APP, new TcpUdpPolicy { AllowedRemoteTcpConnectPorts = "443" });
            wildcard.WildcardPattern = @"C:\Apps\*\Client.exe";
            stricter.ActiveProfile.AppExceptions.Add(wildcard);
            Assert.AreEqual(1, ConfigImportReview.Of(current, stricter).NewAllows.Count);
            ServerConfiguration temporary = Settings();
            temporary.ActiveProfile.AppExceptions[0].Timer = AppExceptionTimer.For_1_Hour;
            Assert.AreEqual(1, ConfigImportReview.Of(temporary, Settings()).NewAllows.Count, "a temporary exception ends: the import would keep it for good");
        }

        // A program the user's allow does not reach today, because a block (even for an hour) or a pin to another file
        // keeps it out, is opened by an import that lifts the block or brings the same allow without that pin.
        [TestMethod]
        public void ImportReview_SaysWhichBlocksItLifts()
        {
            static FirewallExceptionV3 Timed(FirewallExceptionV3 ex, AppExceptionTimer timer, DateTime created)
            {
                ex.Timer = timer;
                ex.CreationDate = created;
                return ex;
            }
            var t0 = new DateTime(2026, 12, 29, 10, 0, 0, DateTimeKind.Utc);
            DateTime t1 = t0.AddMinutes(10);        // when the review runs

            ServerConfiguration blocked = Settings();
            blocked.ActiveProfile.AppExceptions.Add(Timed(For(APP, HardBlockPolicy.Instance), AppExceptionTimer.For_1_Hour, t0));
            ConfigImportReview lifted = ConfigImportReview.Of(blocked, Settings(), t1);
            CollectionAssert.AreEqual(new[] { APP }, lifted.LiftedBlocks.ConvertAll(ConfigImportReview.Describe), "allowed and blocked for an hour now; only allowed after the import");
            Assert.AreEqual(0, lifted.NewAllows.Count, "the allow itself is not new");

            ServerConfiguration keepsBlock = Settings();
            keepsBlock.ActiveProfile.AppExceptions.Add(For(APP, HardBlockPolicy.Instance));
            Assert.IsTrue(ConfigImportReview.Of(blocked, keepsBlock, t1).IsEmpty, "the file blocks it for good: still blocked");

            ServerConfiguration blocksForAnHour = Settings();
            blocksForAnHour.ActiveProfile.AppExceptions.Add(Timed(For(APP, HardBlockPolicy.Instance), AppExceptionTimer.For_1_Hour, t0));
            Assert.IsTrue(ConfigImportReview.Of(blocked, blocksForAnHour, t1).IsEmpty, "a block in the file that ends when the current one does");
            ServerConfiguration blocksLess = Settings();
            blocksLess.ActiveProfile.AppExceptions.Add(Timed(For(APP, HardBlockPolicy.Instance), AppExceptionTimer.For_5_Minutes, t0));
            Assert.AreEqual(1, ConfigImportReview.Of(blocked, blocksLess, t1).LiftedBlocks.Count, "a block in the file that ends sooner");
            ServerConfiguration untilRestart = Settings();
            untilRestart.ActiveProfile.AppExceptions.Add(Timed(For(APP, HardBlockPolicy.Instance), AppExceptionTimer.Until_Reboot, t0));
            Assert.AreEqual(1, ConfigImportReview.Of(blocked, untilRestart, t1).LiftedBlocks.Count, "a restart has no date: it may come first");
            ServerConfiguration future = Settings();
            future.ActiveProfile.AppExceptions.Add(Timed(For(APP, HardBlockPolicy.Instance), AppExceptionTimer.For_5_Minutes, t0.AddDays(1)));
            Assert.AreEqual(1, ConfigImportReview.Of(blocked, future, t0.AddMinutes(1)).LiftedBlocks.Count, "the service dates it now at the latest, not tomorrow");
            Assert.IsTrue(ConfigImportReview.Of(blocked, future, t0.AddMinutes(55)).IsEmpty, "dated now, it ends when the current block does");

            // The file's own newer temporary allow suspends its permanent block (WithoutSuspendedBlocks).
            ServerConfiguration suspends = Settings();
            suspends.ActiveProfile.AppExceptions.Add(Timed(For(APP, HardBlockPolicy.Instance), AppExceptionTimer.Permanent, t0));
            suspends.ActiveProfile.AppExceptions.Add(Timed(For(APP, new TcpUdpPolicy { AllowedRemoteTcpConnectPorts = "443" }), AppExceptionTimer.For_24_Hours, t0.AddMinutes(5)));
            Assert.AreEqual(1, ConfigImportReview.Of(blocked, suspends, t1).LiftedBlocks.Count, "blocked for good in name only");

            // An export imported again changes nothing, temporary exceptions and suspended blocks included: the service
            // keeps its own date for an exception it already holds (DateFromController), so each one ends when it would have.
            ServerConfiguration mixed = Settings();
            mixed.ActiveProfile.AppExceptions.Add(Timed(For(APP, HardBlockPolicy.Instance), AppExceptionTimer.For_4_Hours, t0));
            mixed.ActiveProfile.AppExceptions.Add(Timed(new(new ServiceSubject(@"C:\Windows\System32\svchost.exe", "dosvc"), HardBlockPolicy.Instance), AppExceptionTimer.Until_Reboot, t0));
            mixed.ActiveProfile.AppExceptions.Add(Timed(For(UPDATER, HardBlockPolicy.Instance), AppExceptionTimer.Permanent, t0));
            mixed.ActiveProfile.AppExceptions.Add(Timed(For(UPDATER, new UnrestrictedPolicy()), AppExceptionTimer.For_30_Minutes, t0.AddMinutes(1)));
            mixed.ActiveProfile.AppExceptions.Add(Timed(For(@"C:\Apps\Chat.exe", new UnrestrictedPolicy()), AppExceptionTimer.For_9_Hours, t0));
            ServerConfiguration exported = SerializationHelper.Deserialize(SerializationHelper.Serialize(mixed), new ServerConfiguration());
            Assert.IsTrue(ConfigImportReview.Of(mixed, exported, t0.AddMinutes(10)).IsEmpty, "an export imported again");
            // The same exceptions under Ids the service does not hold: they keep their own dates, no later than now.
            exported.ActiveProfile.AppExceptions.ForEach(ex => ex.RegenerateId());
            ConfigImportReview other = ConfigImportReview.Of(mixed, exported, t0.AddMinutes(10));
            Assert.AreEqual(0, other.LiftedBlocks.Count, "the same dates: each block ends and resumes when it would have");
            Assert.AreEqual(0, other.NewAllows.Count);
            ServerConfiguration longer = SerializationHelper.Deserialize(SerializationHelper.Serialize(mixed), new ServerConfiguration());
            longer.ActiveProfile.AppExceptions.Find(ex => ex.Subject.Equals(new ExecutableSubject(UPDATER)) && (ex.Policy is not HardBlockPolicy))!.Timer = AppExceptionTimer.For_24_Hours;
            ConfigImportReview suspendsLonger = ConfigImportReview.Of(mixed, longer, t0.AddMinutes(10));
            CollectionAssert.AreEqual(new[] { UPDATER }, suspendsLonger.NewAllows.ConvertAll(ConfigImportReview.Describe), "an allow for a day, where there is one for 30 minutes");
            Assert.AreEqual(0, suspendsLonger.LiftedBlocks.Count, "not repeated as a lifted block");

            // What has ended is not counted: the service drops the file's at once, and the current one no longer applies.
            ConfigImportReview later = ConfigImportReview.Of(mixed, exported, t0.AddHours(10));
            Assert.IsTrue(later.IsEmpty, "every temporary exception of the export has ended; the permanent ones are the same");
            ServerConfiguration ended = Settings();
            ended.ActiveProfile.AppExceptions.Add(Timed(For(@"C:\Apps\Chat.exe", new UnrestrictedPolicy()), AppExceptionTimer.For_30_Minutes, t0));
            Assert.IsTrue(ConfigImportReview.Of(Settings(), ended, t0.AddMinutes(30)).IsEmpty, "an allow that ended when the review runs");
            Assert.AreEqual(1, ConfigImportReview.Of(Settings(), ended, t0.AddMinutes(29)).NewAllows.Count);
            // Manage may still hold one that the service has dropped since it ended: the file's exception under its Id then
            // keeps its own date there, and the review does not take it to have ended with the old one.
            ServerConfiguration stale = Settings();
            stale.ActiveProfile.AppExceptions.Add(Timed(For(@"C:\Apps\Chat.exe", TcpUdpPolicy.OutboundOnly()), AppExceptionTimer.For_1_Hour, t0.AddHours(-2)));
            ServerConfiguration reused = SerializationHelper.Deserialize(SerializationHelper.Serialize(stale), new ServerConfiguration());
            FirewallExceptionV3 wider = reused.ActiveProfile.AppExceptions.Find(ex => ex.Subject.Equals(new ExecutableSubject(@"C:\Apps\Chat.exe")))!;
            wider.Policy = new UnrestrictedPolicy();
            wider.WildcardPattern = @"C:\Users\*";
            wider.CreationDate = t0.AddMinutes(-10);
            CollectionAssert.AreEqual(new[] { @"C:\Apps\Chat.exe" }, ConfigImportReview.Of(stale, reused, t0).NewAllows.ConvertAll(ex => ((ExecutableSubject)ex.Subject).ExecutablePath),
                "the Id of an allow that ended, with a date of its own that has not");
            wider.CreationDate = t0.AddHours(-2);
            Assert.IsTrue(ConfigImportReview.Of(stale, reused, t0).IsEmpty, "both dates have ended");
            ServerConfiguration blockStale = Settings();
            blockStale.ActiveProfile.AppExceptions.Add(Timed(For(APP, HardBlockPolicy.Instance), AppExceptionTimer.For_1_Hour, t0.AddMinutes(-50)));
            ServerConfiguration blockLater = SerializationHelper.Deserialize(SerializationHelper.Serialize(blockStale), new ServerConfiguration());
            FirewallExceptionV3 sameBlock = blockLater.ActiveProfile.AppExceptions.Find(ex => ex.Policy is HardBlockPolicy && ex.Subject.Equals(new ExecutableSubject(APP)))!;
            sameBlock.CreationDate = t0;
            Assert.IsTrue(ConfigImportReview.Of(blockStale, blockLater, t0).IsEmpty, "a later date of its own does not make the block end later");
            sameBlock.CreationDate = t0.AddMinutes(-55);
            Assert.IsTrue(ConfigImportReview.Of(blockStale, blockLater, t0).IsEmpty, "nor an earlier one sooner: the service keeps the date of a block it holds");
            Assert.AreEqual(1, ConfigImportReview.Of(blockStale, Settings(), t0).LiftedBlocks.Count, "without it in the file, it is lifted");
            ServerConfiguration endedBlock = Settings();
            endedBlock.ActiveProfile.AppExceptions.Add(Timed(For(@"C:\Apps\Chat.exe", HardBlockPolicy.Instance), AppExceptionTimer.For_30_Minutes, t0));
            Assert.IsTrue(ConfigImportReview.Of(endedBlock, Settings(), t0.AddMinutes(31)).IsEmpty, "a current block that has ended lifts nothing");

            // A timer the service never ends, below Until_Reboot, is read as Permanent, here as in the service: a file
            // cannot pass an allow for good as one that ends, nor suspend a block for good.
            Assert.AreEqual(AppExceptionTimer.Permanent, new FirewallExceptionV3(new ExecutableSubject(APP), HardBlockPolicy.Instance) { Timer = (AppExceptionTimer)(-2) }.Timer);
            ServerConfiguration hour = Settings();
            hour.ActiveProfile.AppExceptions.Add(Timed(For(@"C:\Apps\Chat.exe", new UnrestrictedPolicy()), AppExceptionTimer.For_1_Hour, t0));
            ServerConfiguration forever = SerializationHelper.Deserialize(SerializationHelper.Serialize(hour), new ServerConfiguration());
            forever.ActiveProfile.AppExceptions.Find(ex => ex.Subject.Equals(new ExecutableSubject(@"C:\Apps\Chat.exe")))!.Timer = (AppExceptionTimer)(-2);
            Assert.AreEqual(1, ConfigImportReview.Of(hour, forever, t1).NewAllows.Count);
            string crafted = System.Text.RegularExpressions.Regex.Replace(Encoding.UTF8.GetString(SerializationHelper.Serialize(hour)), @"""Timer"":\s*60\b", "\"Timer\": -7");
            Assert.IsTrue(crafted.Contains("\"Timer\": -7"));
            ServerConfiguration read = SerializationHelper.Deserialize(Encoding.UTF8.GetBytes(crafted), new ServerConfiguration());
            Assert.AreEqual(AppExceptionTimer.Permanent, read.ActiveProfile.AppExceptions.Find(ex => ex.Subject.Equals(new ExecutableSubject(@"C:\Apps\Chat.exe")))!.Timer);

            // Dated no later than when it was reviewed, so that the service, which keeps such a date, applies what was reviewed.
            ServerConfiguration tomorrow = Settings();
            tomorrow.ActiveProfile.AppExceptions.Add(Timed(For(@"C:\Apps\Chat.exe", new UnrestrictedPolicy()), AppExceptionTimer.For_1_Hour, t0.AddDays(1)));
            ConfigImportReview.DateNoLaterThan(tomorrow, t1);
            Assert.IsTrue(tomorrow.ActiveProfile.AppExceptions.TrueForAll(ex => ex.CreationDate <= t1));

            // A block on a service, under a special exception that allows its program: the file has the special and no block.
            const string SVCHOST = @"C:\Windows\System32\svchost.exe";
            ServerConfiguration dosvc = Settings();
            dosvc.ActiveProfile.SpecialExceptions.Add("Windows_Update");
            dosvc.ActiveProfile.AppExceptions.Add(new(new ServiceSubject(SVCHOST, "dosvc"), HardBlockPolicy.Instance));
            ServerConfiguration special = Settings();
            special.ActiveProfile.SpecialExceptions.Add("Windows_Update");
            ConfigImportReview service = ConfigImportReview.Of(dosvc, special, t1);
            Assert.AreEqual(0, service.SpecialsOn.Count);
            CollectionAssert.AreEqual(new[] { $"dosvc ({SVCHOST})" }, service.LiftedBlocks.ConvertAll(ConfigImportReview.Describe));
            ServerConfiguration wholeFile = Settings();
            wholeFile.ActiveProfile.SpecialExceptions.Add("Windows_Update");
            wholeFile.ActiveProfile.AppExceptions.Add(For(SVCHOST, HardBlockPolicy.Instance));
            Assert.IsTrue(ConfigImportReview.Of(dosvc, wholeFile, t1).IsEmpty, "blocking the file blocks its services");
            ServerConfiguration byName = Settings();
            byName.ActiveProfile.SpecialExceptions.Add("Windows_Update");
            byName.ActiveProfile.AppExceptions.Add(new(new ServiceSubject("", "dosvc"), HardBlockPolicy.Instance));
            Assert.IsTrue(ConfigImportReview.Of(dosvc, byName, t1).IsEmpty, "blocking the service by name blocks it wherever it runs");
            Assert.AreEqual(1, ConfigImportReview.Of(wholeFile, special, t1).LiftedBlocks.Count);
            Assert.AreEqual(1, ConfigImportReview.Of(wholeFile, dosvc, t1).LiftedBlocks.Count, "a service's block does not keep the whole file blocked");

            // A block beside an allow of the same file as another subject kind.
            ServerConfiguration fooSvc = Settings();
            fooSvc.ActiveProfile.AppExceptions.Add(For(@"C:\Program Files\Foo\foo.exe", new UnrestrictedPolicy()));
            fooSvc.ActiveProfile.AppExceptions.Add(new(new ServiceSubject(@"C:\Program Files\Foo\foo.exe", "FooSvc"), HardBlockPolicy.Instance));
            ServerConfiguration fooOnly = Settings();
            fooOnly.ActiveProfile.AppExceptions.Add(For(@"C:\Program Files\Foo\foo.exe", new UnrestrictedPolicy()));
            Assert.AreEqual(1, ConfigImportReview.Of(fooSvc, fooOnly, t1).LiftedBlocks.Count);

            // A block whose wildcard pattern also blocks other files: kept only with the same pattern.
            ServerConfiguration template = Settings();
            FirewallExceptionV3 patterned = For(UPDATER, HardBlockPolicy.Instance);
            patterned.WildcardPattern = @"C:\Apps\*\Updater.exe";
            template.ActiveProfile.AppExceptions.Add(patterned);
            ServerConfiguration plain = Settings();
            plain.ActiveProfile.AppExceptions.Add(For(UPDATER, HardBlockPolicy.Instance));
            Assert.AreEqual(1, ConfigImportReview.Of(template, plain, t1).LiftedBlocks.Count);
            Assert.IsTrue(ConfigImportReview.Of(plain, template, t1).IsEmpty, "a pattern only adds to what is blocked");

            // An allow listed as new is not listed again as a lifted block.
            ServerConfiguration bad = Settings();
            bad.ActiveProfile.AppExceptions.RemoveAll(ex => ex.Policy is HardBlockPolicy);
            bad.ActiveProfile.AppExceptions.Add(For(@"C:\Apps\Bad.exe", new UnrestrictedPolicy()));
            ConfigImportReview opened = ConfigImportReview.Of(Settings(), bad);
            CollectionAssert.AreEqual(new[] { @"C:\Apps\Bad.exe" }, opened.NewAllows.ConvertAll(ConfigImportReview.Describe));
            Assert.AreEqual(0, opened.LiftedBlocks.Count);

            var pin = new ExecutablePin { Path = APP, Sha256 = new string('a', 64) };
            ServerConfiguration pinned = Settings();
            pinned.ActiveProfile.AppExceptions[0].Pin = pin;
            Assert.AreEqual(1, ConfigImportReview.Of(pinned, Settings()).NewAllows.Count, "without the pin, the service pins it to the file there now");
            ServerConfiguration samePin = Settings();
            samePin.ActiveProfile.AppExceptions[0].Pin = new ExecutablePin { Path = APP, Sha256 = new string('a', 64) };
            Assert.IsTrue(ConfigImportReview.Of(pinned, samePin, t1).IsEmpty, "an export imported again keeps its pins");
            samePin.ActiveProfile.AppExceptions[0].Pin!.Sha256 = new string('b', 64);
            Assert.AreEqual(1, ConfigImportReview.Of(pinned, samePin, t1).NewAllows.Count, "another file");
        }

        [TestMethod]
        public void ImportReview_NamesProgramsInFull()
        {
            Assert.AreEqual(APP, ConfigImportReview.Describe(For(APP, new UnrestrictedPolicy())));
            FirewallExceptionV3 wildcard = For(APP, new UnrestrictedPolicy());
            wildcard.WildcardPattern = @"C:\Apps\*\Client.exe";
            Assert.AreEqual(APP + " \u2192 " + @"C:\Apps\*\Client.exe", ConfigImportReview.Describe(wildcard));
            Assert.AreEqual(@"Dnscache (C:\Windows\System32\svchost.exe)", ConfigImportReview.Describe(new(new ServiceSubject(@"C:\Windows\System32\svchost.exe", "Dnscache"), new UnrestrictedPolicy())));
            Assert.AreEqual("Dnscache", ConfigImportReview.Describe(new(new ServiceSubject("", "Dnscache"), new UnrestrictedPolicy())));
            Assert.AreEqual($"App ({PACKAGE})", ConfigImportReview.Describe(new(new AppContainerSubject(PACKAGE, "App", "x", "x"), new UnrestrictedPolicy())));
            Assert.AreEqual("Store", ConfigImportReview.Describe(new(new AppContainerSubject(null!, "Store", "x", "x"), new UnrestrictedPolicy())));
            Assert.AreEqual("Global", ConfigImportReview.Describe(new(GlobalSubject.Instance, new UnrestrictedPolicy())));
            Assert.AreEqual("Executable", ConfigImportReview.Describe(new(new ExecutableSubject("  "), new UnrestrictedPolicy())), "no blank entry");
            Assert.AreEqual("Dnscache", ConfigImportReview.Describe(new(new ServiceSubject("  ", "Dnscache"), new UnrestrictedPolicy())));
            Assert.AreEqual("?", ConfigImportReview.Describe(null));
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

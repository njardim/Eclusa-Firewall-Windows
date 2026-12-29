using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace Eclusa.Tests
{
    /// <summary>
    /// What a program ends up with when an exception is added for it and it has others already: never more than the user
    /// allowed, and what the user set in the form exactly.
    /// </summary>
    [TestClass]
    public class ExceptionAddModeTests
    {
        private const string App = @"C:\Apps\Client.exe";
        private static DateTime Clock = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        // Each one is newer than the one before.
        private static FirewallExceptionV3 New(ExceptionPolicy policy, AppExceptionTimer timer = AppExceptionTimer.Permanent, string app = App)
        {
            Clock = Clock.AddMinutes(1);
            return new FirewallExceptionV3(new ExecutableSubject(app), policy) { Timer = timer, CreationDate = Clock };
        }

        private static ServerProfileConfiguration ProfileWith(params FirewallExceptionV3[] exceptions)
        {
            var profile = new ServerProfileConfiguration("Default");
            profile.AppExceptions.AddRange(exceptions);
            return profile;
        }

        private static void Add(ServerProfileConfiguration profile, FirewallExceptionV3 added, ExceptionAddMode mode)
        {
            profile.AddExceptions(new[] { added }, mode);
        }

        private static TcpUdpPolicy Tcp(string ports, bool lan = false) => new() { AllowedRemoteTcpConnectPorts = ports, LocalNetworkOnly = lan };

        [TestMethod]
        public void Form_NarrowerChoice_TakesThePlaceOfTheWiderOne()
        {
            ServerProfileConfiguration profile = ProfileWith(New(new UnrestrictedPolicy()));
            Add(profile, New(Tcp("443", lan: true)), ExceptionAddMode.Replace);

            var policy = (TcpUdpPolicy)profile.AppExceptions.Single().Policy;
            Assert.AreEqual("443", policy.AllowedRemoteTcpConnectPorts);
            Assert.IsTrue(policy.LocalNetworkOnly);
            Assert.IsNull(policy.AllowedLocalTcpListenerPorts);
        }

        [TestMethod]
        public void Form_LeavesOtherProgramsAlone()
        {
            ServerProfileConfiguration profile = ProfileWith(New(new UnrestrictedPolicy(), app: @"C:\Apps\Other.exe"));
            Add(profile, New(Tcp("443")), ExceptionAddMode.Replace);
            Assert.AreEqual(2, profile.AppExceptions.Count);
        }

        [TestMethod]
        [DataRow(ExceptionAddMode.Allow)]
        [DataRow(ExceptionAddMode.Replace)]
        public void Allow_AfterABlockTheUserSet_LiftsIt(object mode)
        {
            ServerProfileConfiguration profile = ProfileWith(New(HardBlockPolicy.Instance));
            Add(profile, New(TcpUdpPolicy.OutboundOnly()), (ExceptionAddMode)mode);
            Assert.AreEqual(PolicyType.TcpUdpOnly, profile.AppExceptions.Single().Policy.PolicyType);
        }

        [TestMethod]
        public void AutomaticAddition_DoesNotLiftABlock()
        {
            ServerProfileConfiguration profile = ProfileWith(New(HardBlockPolicy.Instance));
            profile.AddExceptions(new[] { New(TcpUdpPolicy.OutboundOnly()) });
            Assert.AreEqual(PolicyType.HardBlock, profile.AppExceptions.Single().Policy.PolicyType);

            // Nor does opening Manage, or importing a file that has both.
            profile = ProfileWith(New(HardBlockPolicy.Instance), New(TcpUdpPolicy.OutboundOnly()));
            profile.Normalize();
            Assert.AreEqual(PolicyType.HardBlock, profile.AppExceptions.Single().Policy.PolicyType);
        }

        [TestMethod]
        public void Block_AfterAnAllow_Blocks()
        {
            foreach (ExceptionAddMode mode in Enum.GetValues(typeof(ExceptionAddMode)))
            {
                ServerProfileConfiguration profile = ProfileWith(New(new UnrestrictedPolicy()));
                Add(profile, New(HardBlockPolicy.Instance), mode);
                Assert.AreEqual(PolicyType.HardBlock, profile.AppExceptions.Single().Policy.PolicyType, mode.ToString());
            }
        }

        [TestMethod]
        public void LocalNetworkException_IsNeverOpenedToTheInternetByAnother()
        {
            // What listens on the local network keeps listening there only, whatever else the program is allowed.
            foreach (ExceptionPolicy local in new ExceptionPolicy[] { new TcpUdpPolicy(unrestricted: true) { LocalNetworkOnly = true }, new UnrestrictedPolicy { LocalNetworkOnly = true } })
            {
                ServerProfileConfiguration profile = ProfileWith(New(local));
                Add(profile, New(TcpUdpPolicy.OutboundOnly()), ExceptionAddMode.Allow);
                profile.Normalize();

                Assert.AreEqual(2, profile.AppExceptions.Count, local.ToString());
                Assert.IsTrue(profile.AppExceptions.Any(ex => (ex.Policy.PolicyType == local.PolicyType) && IsLocal(ex.Policy)));
                var internet = (TcpUdpPolicy)profile.AppExceptions.Single(ex => !IsLocal(ex.Policy)).Policy;
                Assert.AreEqual("*", internet.AllowedRemoteTcpConnectPorts);
                Assert.IsNull(internet.AllowedLocalTcpListenerPorts);
            }
        }

        private static bool IsLocal(ExceptionPolicy policy) => (policy as TcpUdpPolicy)?.LocalNetworkOnly ?? ((UnrestrictedPolicy)policy).LocalNetworkOnly;

        [TestMethod]
        public void Union_IsOnePolicyOnlyWhenItAllowsTheSame()
        {
            var rules = new RuleListPolicy();
            rules.Rules.Add(new RuleDef(Guid.Empty, FilterGroup.User, "Block", new ExecutableSubject(App), RuleAction.Block, RuleDirection.Out, Protocol.TCP, 0));

            var joined = (TcpUdpPolicy)ExceptionPolicy.Union(Tcp("443"), new TcpUdpPolicy { AllowedRemoteTcpConnectPorts = "80", AllowedLocalUdpListenerPorts = "53" })!;
            Assert.AreEqual("443,80", joined.AllowedRemoteTcpConnectPorts);
            Assert.AreEqual("53", joined.AllowedLocalUdpListenerPorts);
            Assert.IsFalse(joined.LocalNetworkOnly);

            Assert.AreEqual("*", ((TcpUdpPolicy)ExceptionPolicy.Union(Tcp("*"), Tcp("443", lan: true))!).AllowedRemoteTcpConnectPorts);
            Assert.IsNull(ExceptionPolicy.Union(Tcp("443"), Tcp("*", lan: true)));

            Assert.IsFalse(((UnrestrictedPolicy)ExceptionPolicy.Union(new UnrestrictedPolicy { LocalNetworkOnly = true }, new UnrestrictedPolicy())!).LocalNetworkOnly);
            Assert.AreEqual(PolicyType.Unrestricted, ExceptionPolicy.Union(Tcp("443"), new UnrestrictedPolicy())!.PolicyType);

            // A rule list can block too: nothing that allows more may swallow it.
            Assert.IsNull(ExceptionPolicy.Union(rules, new UnrestrictedPolicy()));
            Assert.IsNull(ExceptionPolicy.Union(new UnrestrictedPolicy { LocalNetworkOnly = true }, rules));
            Assert.IsNull(ExceptionPolicy.Union(Tcp("443"), rules));
            Assert.AreEqual(1, ((RuleListPolicy)ExceptionPolicy.Union(rules, Utils.DeepClone<ExceptionPolicy>(rules))!).Rules.Count, "The same rules twice.");
        }

        [TestMethod]
        [DataRow(ExceptionAddMode.Extend)]
        [DataRow(ExceptionAddMode.Allow)]
        [DataRow(ExceptionAddMode.Replace)]
        public void AllowedAgain_KeepsTheWildcardAndTheExactFile(object mode)
        {
            FirewallExceptionV3 older = New(TcpUdpPolicy.OutboundOnly());
            older.WildcardPattern = @"C:\Apps\*\Client.exe";
            older.PinExactFile = true;
            ServerProfileConfiguration profile = ProfileWith(older);

            Add(profile, New(TcpUdpPolicy.OutboundOnly()), (ExceptionAddMode)mode);
            FirewallExceptionV3 result = profile.AppExceptions.Single();
            Assert.AreEqual(@"C:\Apps\*\Client.exe", result.WildcardPattern);
            Assert.IsTrue(result.PinExactFile);
        }

        [TestMethod]
        public void Wildcard_DoesNotGetWhatOnlyOneFileWasAllowed()
        {
            FirewallExceptionV3 template = New(Tcp("443"));
            template.WildcardPattern = @"C:\Apps\*\Client.exe";
            ServerProfileConfiguration profile = ProfileWith(template);

            Add(profile, New(new UnrestrictedPolicy()), ExceptionAddMode.Allow);
            Assert.AreEqual(2, profile.AppExceptions.Count);
            Assert.AreEqual("443", ((TcpUdpPolicy)profile.AppExceptions.Single(ex => ex.WildcardPattern is not null).Policy).AllowedRemoteTcpConnectPorts);
        }

        [TestMethod]
        public void TemporaryException_DoesNotEndAPermanentOne()
        {
            foreach (ExceptionAddMode mode in Enum.GetValues(typeof(ExceptionAddMode)))
            {
                FirewallExceptionV3 permanent = New(HardBlockPolicy.Instance);
                FirewallExceptionV3 temporary = New(TcpUdpPolicy.OutboundOnly(), AppExceptionTimer.For_1_Hour);
                ServerProfileConfiguration profile = ProfileWith(permanent);
                Add(profile, temporary, mode);
                CollectionAssert.AreEquivalent(new[] { permanent, temporary }, profile.AppExceptions, mode.ToString());

                // While it lasts the program is allowed; the block is in force before and after.
                CollectionAssert.AreEqual(new[] { temporary }, ServerProfileConfiguration.WithoutSuspendedBlocks(profile.AppExceptions));
                CollectionAssert.AreEqual(new[] { permanent }, ServerProfileConfiguration.WithoutSuspendedBlocks(new[] { permanent }));
            }
        }

        [TestMethod]
        public void BlockSetDuringATemporaryException_IsInForceAtOnce()
        {
            var exceptions = new List<FirewallExceptionV3> { New(TcpUdpPolicy.OutboundOnly(), AppExceptionTimer.For_1_Hour), New(HardBlockPolicy.Instance) };
            CollectionAssert.AreEqual(exceptions, ServerProfileConfiguration.WithoutSuspendedBlocks(exceptions));
        }

        [TestMethod]
        public void AllowedAgain_AfterItsFileChanged_CountsForEveryExceptionOfTheProgram()
        {
            FirewallExceptionV3 local = New(new TcpUdpPolicy(unrestricted: true) { LocalNetworkOnly = true });
            local.Pin = new ExecutablePin { Path = App, Sha256 = "old" };
            ServerProfileConfiguration profile = ProfileWith(local);

            Add(profile, New(TcpUdpPolicy.OutboundOnly()), ExceptionAddMode.Allow);
            ExecutablePins.EnsurePins(profile.AppExceptions, _ => true, (path, exact) => new ExecutablePin { Path = path, Exact = exact, Sha256 = "new" });
            Assert.AreEqual(2, profile.AppExceptions.Count);
            Assert.IsTrue(profile.AppExceptions.All(ex => ex.Pin!.Sha256 == "new"));
        }

        [TestMethod]
        public void ExceptionsPinnedToDifferentFiles_AreNotJoined()
        {
            FirewallExceptionV3 old = New(new UnrestrictedPolicy());
            old.Pin = new ExecutablePin { Path = App, Sha256 = "old" };
            FirewallExceptionV3 current = New(Tcp("443"));
            current.Pin = new ExecutablePin { Path = App, Sha256 = "new" };
            ServerProfileConfiguration profile = ProfileWith(old);
            profile.AddExceptions(new[] { current });
            Assert.AreEqual(2, profile.AppExceptions.Count);
        }

        [TestMethod]
        public void SetInForm_TravelsToTheService_AndIsOffForAnOlderTray()
        {
            var exceptions = new List<FirewallExceptionV3> { New(Tcp("443")) };
            static PipeMessageAddExceptions Read(string json) =>
                (PipeMessageAddExceptions)SerializationHelper.Deserialize<PipeMessage>(System.Text.Encoding.UTF8.GetBytes(json), PipeMessageComError.Instance);
            static string Write(PipeMessage message) => System.Text.Encoding.UTF8.GetString(SerializationHelper.Serialize(message));

            string json = Write(PipeMessageAddExceptions.CreateRequest(exceptions, "k", setInForm: true));
            Assert.IsTrue(Read(json).SetInForm);
            Assert.IsFalse(Read(Write(PipeMessageAddExceptions.CreateRequest(exceptions, "k", setInForm: false))).SetInForm);
            StringAssert.Contains(json, "\"SetInForm\": true");
            Assert.IsFalse(Read(json.Replace("\"SetInForm\": true", "\"Unknown\": 0")).SetInForm);
        }

        // ---- N-5: an Id links an edit to the exception it was made from, within one program only ----

        private const string Other = @"C:\Apps\Other.exe";

        [TestMethod]
        [DataRow(ExceptionAddMode.Extend)]
        [DataRow(ExceptionAddMode.Allow)]
        [DataRow(ExceptionAddMode.Replace)]
        public void AnId_NeverRemovesAnotherProgramsException(object mode)
        {
            foreach (AppExceptionTimer timer in new[] { AppExceptionTimer.Permanent, AppExceptionTimer.For_5_Minutes })
            {
                for (int layout = 0; layout < 3; ++layout)
                {
                    FirewallExceptionV3 block = New(HardBlockPolicy.Instance, app: Other);
                    FirewallExceptionV3 own = New(Tcp("443"));
                    ServerProfileConfiguration profile = layout switch
                    {
                        0 => ProfileWith(block),
                        1 => ProfileWith(own, block),
                        _ => ProfileWith(block, own),
                    };
                    FirewallExceptionV3 added = New(new UnrestrictedPolicy(), timer);
                    added.Id = block.Id;
                    Add(profile, added, (ExceptionAddMode)mode);
                    Assert.IsTrue(profile.AppExceptions.Contains(block), $"{mode}, {timer}, layout {layout}");
                    Assert.IsInstanceOfType(block.Policy, typeof(HardBlockPolicy));
                }
            }
        }

        [TestMethod]
        public void OneIdOnTwoPrograms_BothStay()
        {
            FirewallExceptionV3 a = New(Tcp("443"));
            FirewallExceptionV3 b = New(HardBlockPolicy.Instance, app: Other);
            b.Id = a.Id;
            var profile = new ServerProfileConfiguration("Default");
            profile.AddExceptions(new[] { a, b });
            Assert.AreEqual(2, profile.AppExceptions.Count);
            profile.Normalize();
            Assert.AreEqual(2, profile.AppExceptions.Count);
        }

        [TestMethod]
        public void EditFromTheNotice_SupersedesTheExceptionItWasMadeFrom()
        {
            FirewallExceptionV3 allowed = New(Tcp("443"));
            ServerProfileConfiguration profile = ProfileWith(allowed);
            FirewallExceptionV3 edited = New(Tcp("80"), AppExceptionTimer.For_5_Minutes);
            edited.Id = allowed.Id;
            Add(profile, edited, ExceptionAddMode.Replace);
            Assert.AreEqual(AppExceptionTimer.For_5_Minutes, profile.AppExceptions.Single().Timer);
        }
    }
}

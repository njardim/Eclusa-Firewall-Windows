using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Eclusa.Utilities;

namespace Eclusa.Tests
{
    [TestClass]
    public class SecurityAndConfigTests
    {
        // Writes a configuration file in the pre-3.7.0 AES-CBC format, so the migration path can be tested.
        // Production code only needs to READ this legacy format (to migrate it to DPAPI); the writer lives
        // here so the shipped binary carries no way to produce new files under the hard-coded legacy key.
        private static void WriteLegacyAesConfigFixture<T>(T obj, string filePath, string key, string iv) where T : ISerializable<T>
        {
            using var symmetricKey = new AesCryptoServiceProvider();
            symmetricKey.Mode = CipherMode.CBC;
            symmetricKey.Key = Encoding.ASCII.GetBytes(key);
            symmetricKey.IV = Encoding.ASCII.GetBytes(iv);

            using var fs = new FileStream(filePath, FileMode.Create, FileAccess.Write, FileShare.None);
            using var cryptoStream = new CryptoStream(fs, symmetricKey.CreateEncryptor(), CryptoStreamMode.Write);
            SerializationHelper.Serialize(cryptoStream, obj);
        }

        [TestMethod]
        public void ControllerSettings_LegacyPtBrLanguage_AutomaticallyMigratesToPtPt()
        {
            // IJsonOnDeserialized must automatically migrate pt-BR -> pt-PT and coalesce null dictionaries
            // without requiring callers to invoke NormalizeLanguage() manually.
            byte[] legacyJson = Encoding.UTF8.GetBytes("{\"Language\":\"pt-BR\",\"UiTheme\":\"dark\",\"ConnFormColumnWidths\":null}");
            var deserialized = SerializationHelper.Deserialize(legacyJson, new ControllerSettings());
            Assert.AreEqual("pt-PT", deserialized.Language);
            Assert.IsNotNull(deserialized.ConnFormColumnWidths);

            // Imported .eclusa ConfigContainer files must also trigger IJsonOnDeserialized on nested ControllerSettings
            byte[] importedTws = Encoding.UTF8.GetBytes("{\"Controller\":{\"Language\":\"PT-br\"}}");
            var container = SerializationHelper.Deserialize(importedTws, new ConfigContainer());
            Assert.AreEqual("pt-PT", container.Controller.Language);

            var existingPt = new ControllerSettings { Language = "pt-PT" };
            existingPt.NormalizeLanguage();
            Assert.AreEqual("pt-PT", existingPt.Language);

            var autoLang = new ControllerSettings { Language = "auto" };
            autoLang.NormalizeLanguage();
            Assert.AreEqual("auto", autoLang.Language);
        }

        [TestMethod]
        public void ControllerSettings_WindowPlacementsRoundTripAndManageOkKeepsLayouts()
        {
            // Window positions survive a save/load cycle, including negative coordinates (monitor left of the primary).
            var settings = new ControllerSettings();
            settings.WindowPlacements["ApplicationExceptionForm"] = new SavedWindowPlacement { X = -1500, Y = 0, Width = 640, Height = 480, Maximized = true };
            var loaded = SerializationHelper.Deserialize(SerializationHelper.Serialize(settings), new ControllerSettings());
            Assert.IsTrue(loaded.WindowPlacements.TryGetValue("ApplicationExceptionForm", out SavedWindowPlacement? p));
            Assert.AreEqual(-1500, p!.X);
            Assert.AreEqual(0, p.Y);
            Assert.AreEqual(640, p.Width);
            Assert.AreEqual(480, p.Height);
            Assert.IsTrue(p.Maximized);

            // A file written before WindowPlacements existed (or with it null) still loads with an empty map.
            var legacy = SerializationHelper.Deserialize(Encoding.UTF8.GetBytes("{\"Language\":\"de\",\"WindowPlacements\":null}"), new ControllerSettings());
            Assert.IsNotNull(legacy.WindowPlacements);

            // OK in Manage applies the edited options but keeps the layouts saved meanwhile by windows opened from it.
            var active = new ControllerSettings { Language = "en" };
            active.WindowPlacements["ProcessesPicker"] = new SavedWindowPlacement { X = 10, Y = 20, Width = 300, Height = 200 };
            active.ProcessesFormWindowSize = new System.Drawing.Size(800, 600);
            var edited = new ControllerSettings { Language = "pt-PT", UiTheme = "dark", EnableGlobalHotkeys = false, AskForExceptionDetails = true, SettingsTabIndex = 3 };
            active.ApplyUserOptionsFrom(edited);
            Assert.AreEqual("pt-PT", active.Language);
            Assert.AreEqual("dark", active.UiTheme);
            Assert.IsFalse(active.EnableGlobalHotkeys);
            Assert.IsTrue(active.AskForExceptionDetails);
            Assert.AreEqual(3, active.SettingsTabIndex);
            Assert.IsTrue(active.WindowPlacements.ContainsKey("ProcessesPicker"));
            Assert.AreEqual(800, active.ProcessesFormWindowSize.Width);

            Assert.AreEqual(System.Windows.Forms.FormWindowState.Normal, Utils.RestorableWindowState(System.Windows.Forms.FormWindowState.Minimized));
            Assert.AreEqual(System.Windows.Forms.FormWindowState.Maximized, Utils.RestorableWindowState(System.Windows.Forms.FormWindowState.Maximized));
        }

        [TestMethod]
        public void PasswordLock_Tw370VerificationAndRateLimiting_EnforcesCooldownAndStaysLocked()
        {
            string originalPath = PasswordLock.PasswordFilePath;
            string tempDir = Path.Combine(Path.GetTempPath(), "EclusaTests_Pwd_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string tempPwdFile = Path.Combine(tempDir, "pwd");

            try
            {
                PasswordLock.PasswordFilePath = tempPwdFile;
                PasswordLock.ResetRateLimit();

                byte[] salt = Encoding.UTF8.GetBytes("16ByteTestSalt!!");
                var pbkdf2 = new Pbkdf2(Pbkdf2.HashFunction.SHA_256, 200_000, salt, "S3cureP@ssphrase!");
                File.WriteAllText(tempPwdFile, pbkdf2.ToString(Pbkdf2.StorageFormat.Tw370), Encoding.UTF8);

                // With a password the service is locked, and a correct password never unlocks it.
                Assert.IsTrue(PasswordLock.IsLocked);
                Assert.IsTrue(PasswordLock.Verify("S3cureP@ssphrase!"));
                Assert.IsTrue(PasswordLock.IsLocked);
                Assert.IsFalse(PasswordLock.Verify("WrongAttempt"));
                Assert.IsTrue(PasswordLock.IsLocked);

                PasswordLock.ResetRateLimit();

                // Trigger 5 consecutive failed attempts to activate exponential backoff cooldown
                for (int i = 0; i < 5; ++i)
                {
                    Assert.IsFalse(PasswordLock.Verify("WrongPassword_" + i));
                }

                Assert.IsTrue(PasswordLock.IsInCooldown);
                Assert.AreEqual(5, PasswordLock.FailedAttempts);

                // During active cooldown, even the VALID password must be rejected
                Assert.IsFalse(PasswordLock.Verify("S3cureP@ssphrase!"));

                // Resetting rate limit allows valid password to succeed immediately
                PasswordLock.ResetRateLimit();
                Assert.IsFalse(PasswordLock.IsInCooldown);
                Assert.IsTrue(PasswordLock.Verify("S3cureP@ssphrase!"));
                Assert.IsTrue(PasswordLock.IsLocked);

                // If running elevated (always true in GitHub Actions Windows CI), also verify SetPass ACL creation
                // and transparent migration from legacy pre-hashed Tw352 format to Tw370
                if (Utils.RunningAsAdmin())
                {
                    string legacyClientSha256 = Hasher.HashString("LegacyPass123!");
                    var legacyHasher = new Pbkdf2(Pbkdf2.HashFunction.SHA_256, 200_000, salt, legacyClientSha256);
                    File.WriteAllText(tempPwdFile, legacyHasher.ToString(Pbkdf2.StorageFormat.Tw352), Encoding.UTF8);

                    Assert.IsTrue(PasswordLock.Verify("LegacyPass123!"));

                    string upgradedOnDisk = File.ReadAllText(tempPwdFile, Encoding.UTF8).Trim();
                    Assert.IsTrue(upgradedOnDisk.StartsWith("Rfc2898-TWv370;SHA-256;", StringComparison.Ordinal));
                    Assert.IsTrue(PasswordLock.Verify("LegacyPass123!"));
                }
            }
            finally
            {
                PasswordLock.ResetRateLimit();
                PasswordLock.PasswordFilePath = originalPath;
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [TestMethod]
        public void ServerConfiguration_DpapiStorageAndLegacyMigration_ProtectsAndFailsClosedOnTamper()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "EclusaTests_Cfg_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string dpapiFile = Path.Combine(tempDir, "config_dpapi");
            string legacyFile = Path.Combine(tempDir, "config_legacy");

            try
            {
                var cfg = new ServerConfiguration
                {
                    ActiveProfileName = "Default",
                    EnableBootTimeFiltering = true,
                    LockHostsFile = false,
                    StartupMode = FirewallMode.BlockAll
                };
                cfg.ActiveProfile.DisplayOffBlock = true;

                cfg.Save(dpapiFile);

                byte[] rawBytes = File.ReadAllBytes(dpapiFile);
                Assert.IsTrue(rawBytes.Length > 16);
                Assert.AreEqual("SWDP01", Encoding.ASCII.GetString(rawBytes, 0, 6));

                var loaded = ServerConfiguration.Load(dpapiFile);
                Assert.AreEqual("Default", loaded.ActiveProfileName);
                Assert.IsTrue(loaded.EnableBootTimeFiltering);
                Assert.IsFalse(loaded.LockHostsFile);
                Assert.AreEqual(FirewallMode.BlockAll, loaded.StartupMode);
                Assert.IsTrue(loaded.ActiveProfile.DisplayOffBlock);

                // Adversarial tamper check: corrupting a DPAPI payload with "SWDP01" header must fail closed
                rawBytes[rawBytes.Length - 1] ^= 0xFF;
                File.WriteAllBytes(dpapiFile, rawBytes);
                Assert.ThrowsExactly<CryptographicException>(() => ServerConfiguration.Load(dpapiFile));

                // Verify transparent migration from pre-3.7.0 AES-obfuscated configuration
                string legacyKey = Hasher.HashString(@";n~3+i=wV;eg6Q@f").Substring(0, 16);
                const string legacyIv = @"0!.&3x=GGu%>$G&5";
                WriteLegacyAesConfigFixture(cfg, legacyFile, legacyKey, legacyIv);

                byte[] beforeMigration = File.ReadAllBytes(legacyFile);
                Assert.AreNotEqual("SWDP01", Encoding.ASCII.GetString(beforeMigration, 0, Math.Min(6, beforeMigration.Length)));

                var migrated = ServerConfiguration.Load(legacyFile);
                Assert.IsTrue(migrated.EnableBootTimeFiltering);
                Assert.AreEqual(FirewallMode.BlockAll, migrated.StartupMode);

                byte[] afterMigration = File.ReadAllBytes(legacyFile);
                Assert.AreEqual("SWDP01", Encoding.ASCII.GetString(afterMigration, 0, 6));
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [TestMethod]
        public void ServerConfiguration_RequireAdminForChanges_DefaultsOffRoundTripsAndLoadsOldConfigsAsOff()
        {
            var cfg = new ServerConfiguration { ActiveProfileName = "Default" };
            Assert.IsFalse(cfg.RequireAdminForChanges, "The option must be off by default.");

            cfg.RequireAdminForChanges = true;
            ServerConfiguration roundTripped = SerializationHelper.Deserialize(SerializationHelper.Serialize(cfg), new ServerConfiguration());
            Assert.IsTrue(roundTripped.RequireAdminForChanges);

            // A configuration saved before the option existed has no such member and must load with it off.
            var json = System.Text.Json.Nodes.JsonNode.Parse(SerializationHelper.Serialize(cfg))!.AsObject();
            Assert.IsTrue(json.Remove(nameof(ServerConfiguration.RequireAdminForChanges)), "Serialized name changed; update the test.");
            ServerConfiguration oldConfig = SerializationHelper.Deserialize(Encoding.UTF8.GetBytes(json.ToJsonString()), new ServerConfiguration());
            Assert.IsFalse(oldConfig.RequireAdminForChanges);
            Assert.AreEqual("Default", oldConfig.ActiveProfileName);
        }

        [TestMethod]
        public void UpdateDescriptor_EcdsaP256SignatureAndValidation_RejectsTamperingAndDowngrades()
        {
            UpdateDescriptor.GenerateSigningKeyPair(out string publicKeyBase64, out string privateKeyBase64);
            Assert.AreEqual(publicKeyBase64, UpdateDescriptor.DerivePublicKeyFromPrivateKey(privateKeyBase64));

            var descriptor = new UpdateDescriptor
            {
                Modules = new[]
                {
                    new UpdateModule
                    {
                        Component = "Eclusa_x86",
                        ComponentVersion = "1.0.0",
                        DownloadHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                        UpdateURL = "https://github.com/njardim/StrongWall/releases/download/v1.0.0/Eclusa_x86.msi"
                    },
                    new UpdateModule
                    {
                        Component = "Database",
                        ComponentVersion = "2026-12-07T00:00:00Z",
                        DownloadHash = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
                        UpdateURL = "https://github.com/njardim/StrongWall/releases/download/v1.0.0/database.def"
                    }
                }
            };

            descriptor.Sign(privateKeyBase64);
            Assert.IsFalse(string.IsNullOrWhiteSpace(descriptor.Signature));
            Assert.IsTrue(descriptor.VerifySignature(publicKeyBase64));

            // Also verify 65-byte SEC1 uncompressed public key format (0x04 || X || Y)
            byte[] rawPub = Convert.FromBase64String(publicKeyBase64);
            byte[] sec1Pub = new byte[65];
            sec1Pub[0] = 0x04;
            Buffer.BlockCopy(rawPub, 0, sec1Pub, 1, 64);
            Assert.IsTrue(descriptor.VerifySignature(Convert.ToBase64String(sec1Pub)));

            // Full JSON round-trip through UpdateChecker.ValidateAndParseDescriptor
            byte[] jsonBytes = SerializationHelper.Serialize(descriptor);
            var validated = UpdateChecker.ValidateAndParseDescriptor(jsonBytes, publicKeyBase64);
            Assert.AreEqual("1.0.0", validated.GetModule("Eclusa_x86")?.ComponentVersion);

            // Fail-closed when no public key is provided
            Assert.ThrowsExactly<CryptographicException>(() => UpdateChecker.ValidateAndParseDescriptor(jsonBytes, null));
            Assert.ThrowsExactly<CryptographicException>(() => UpdateChecker.ValidateAndParseDescriptor(jsonBytes, "   "));

            // Fail-closed when signed with a different keypair
            UpdateDescriptor.GenerateSigningKeyPair(out string wrongPubKey, out _);
            Assert.ThrowsExactly<CryptographicException>(() => UpdateChecker.ValidateAndParseDescriptor(jsonBytes, wrongPubKey));

            // Fail-closed on any field mutation (hash, version, or URL)
            descriptor.Modules[0].DownloadHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
            byte[] tamperedBytes = SerializationHelper.Serialize(descriptor);
            Assert.IsFalse(descriptor.VerifySignature(publicKeyBase64));
            Assert.ThrowsExactly<CryptographicException>(() => UpdateChecker.ValidateAndParseDescriptor(tamperedBytes, publicKeyBase64));

            // Reject non-HTTPS URLs during signing/canonicalization
            var insecureDescriptor = new UpdateDescriptor
            {
                Modules = new[]
                {
                    new UpdateModule
                    {
                        Component = "Eclusa_x86",
                        ComponentVersion = "1.0.0",
                        DownloadHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                        UpdateURL = "http://evil.example.com/Eclusa_x86.msi"
                    }
                }
            };
            Assert.ThrowsExactly<CryptographicException>(() => insecureDescriptor.Sign(privateKeyBase64));

            // Reject duplicate Component names (case-insensitive) to prevent module shadowing ambiguity
            var duplicateComponentDescriptor = new UpdateDescriptor
            {
                Modules = new[]
                {
                    new UpdateModule
                    {
                        Component = "Database",
                        ComponentVersion = "2026-12-07T00:00:00Z",
                        DownloadHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                        UpdateURL = "https://github.com/njardim/StrongWall/releases/download/v1.0.0/database.def"
                    },
                    new UpdateModule
                    {
                        Component = "database",
                        ComponentVersion = "2026-12-08T00:00:00Z",
                        DownloadHash = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
                        UpdateURL = "https://github.com/njardim/StrongWall/releases/download/v1.0.0/database2.def"
                    }
                }
            };
            Assert.ThrowsExactly<CryptographicException>(() => duplicateComponentDescriptor.Sign(privateKeyBase64));

            // Multi-round keypair generation sanity check (exercises 32-byte big-endian coordinate padding)
            for (int round = 0; round < 16; ++round)
            {
                UpdateDescriptor.GenerateSigningKeyPair(out string pubRound, out string privRound);
                Assert.AreEqual(64, Convert.FromBase64String(pubRound).Length);
                Assert.AreEqual(96, Convert.FromBase64String(privRound).Length);
                Assert.AreEqual(pubRound, UpdateDescriptor.DerivePublicKeyFromPrivateKey(privRound));
            }
        }

        [TestMethod]
        public void UpdateKeys_KeygenWritesNoByteOrderMarkAndParsingToleratesOne()
        {
            // A key file uploaded as-is into a CI secret must not carry a UTF-8 BOM ...
            string tempDir = Path.Combine(Path.GetTempPath(), "EclusaTests_Keygen_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string pubFile = Path.Combine(tempDir, "update.pub");
            try
            {
                DevelToolCli.GenerateUpdateKeyPair(pubFile, null);
                byte[] pubBytes = File.ReadAllBytes(pubFile);
                Assert.IsTrue(pubBytes.Length > 0);
                Assert.AreNotEqual((byte)0xEF, pubBytes[0], "update-keygen must not write a byte order mark.");
                Assert.AreEqual(64, Convert.FromBase64String(Encoding.ASCII.GetString(pubBytes)).Length);
            }
            finally
            {
                try { Directory.Delete(tempDir, true); } catch { }
            }

            // ... and one that slipped in anyway (older keygen, editor, secret, environment variable) is ignored.
            UpdateDescriptor.GenerateSigningKeyPair(out string publicKeyBase64, out string privateKeyBase64);
            string privateWithBom = "﻿" + privateKeyBase64 + "\r\n";
            Assert.AreEqual(publicKeyBase64, UpdateDescriptor.DerivePublicKeyFromPrivateKey(privateWithBom));

            var descriptor = new UpdateDescriptor
            {
                Modules = new[]
                {
                    new UpdateModule
                    {
                        Component = "Eclusa_x64",
                        ComponentVersion = "1.0.0",
                        DownloadHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                        UpdateURL = "https://github.com/njardim/StrongWall/releases/download/v1.0.0/Eclusa_x64.msi"
                    },
                }
            };
            descriptor.Sign(privateWithBom);
            Assert.IsTrue(descriptor.VerifySignature("﻿" + publicKeyBase64));
        }

        [TestMethod]
        public void FilesystemProtection_IsAdminProtectedFile_BlocksUserWritableUpdatePublicKey()
        {
            string originalPubPath = UpdateChecker.PublicKeyFilePath;
            string tempDir = Path.Combine(Path.GetTempPath(), "EclusaTests_Acl_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string pubFile = Path.Combine(tempDir, "update.pub");

            try
            {
                UpdateDescriptor.GenerateSigningKeyPair(out string pubKeyBase64, out _);
                File.WriteAllText(pubFile, pubKeyBase64, Encoding.UTF8);

                // Explicitly grant BuiltinUsersSid WriteData to simulate a pre-created user-writable file in ProgramData
                var fi = new FileInfo(pubFile);
                var acl = fi.GetAccessControl();
                var usersSid = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinUsersSid, null);
                acl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    usersSid,
                    System.Security.AccessControl.FileSystemRights.WriteData,
                    System.Security.AccessControl.AccessControlType.Allow));
                fi.SetAccessControl(acl);

                Assert.IsFalse(FilesystemProtection.IsAdminProtectedFile(pubFile));

                UpdateChecker.PublicKeyFilePath = pubFile;
                if (string.IsNullOrWhiteSpace(UpdateChecker.BUILTIN_PUBLIC_KEY_BASE64))
                {
                    Assert.IsNull(UpdateChecker.GetConfiguredPublicKey());
                }

                if (Utils.RunningAsAdmin())
                {
                    FilesystemProtection.EnsureFile(pubFile, UserAccess.ReadOnly);
                    Assert.IsTrue(FilesystemProtection.IsAdminProtectedFile(pubFile));
                    if (string.IsNullOrWhiteSpace(UpdateChecker.BUILTIN_PUBLIC_KEY_BASE64))
                    {
                        Assert.AreEqual(pubKeyBase64, UpdateChecker.GetConfiguredPublicKey());
                    }
                }
            }
            finally
            {
                UpdateChecker.PublicKeyFilePath = originalPubPath;
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [TestMethod]
        public void LegacyTinyWallConfigs_XmlPre30AndJsonV3_ImportAndNormalizeCleanly()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "EclusaTests_LegacyTws_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string xmlTwsPath = Path.Combine(tempDir, "legacy_pre30.tws");
            string xxeTwsPath = Path.Combine(tempDir, "malicious_xxe.tws");
            string jsonTwsPath = Path.Combine(tempDir, "legacy_v3.tws");

            try
            {
                var sourceContainer = new ConfigContainer();
                sourceContainer.Controller.Language = "pt-BR";
                sourceContainer.Service.ActiveProfileName = "Default";
                sourceContainer.Service.ActiveProfile.SpecialExceptions.Add("TinyWall");
                sourceContainer.Service.ActiveProfile.SpecialExceptions.Add("StrongWall");
                sourceContainer.Service.ActiveProfile.SpecialExceptions.Add("Windows Update");
                sourceContainer.Service.ActiveProfile.AppExceptions.Add(
                    new FirewallExceptionV3(
                        GlobalSubject.Instance,
                        new TcpUdpPolicy(unrestricted: false) { AllowedRemoteTcpConnectPorts = "443" }));

                Type[] knownTypes =
                {
                    typeof(BlockListSettings),
                    typeof(ServerProfileConfiguration),
                    typeof(ServerConfiguration),
                    typeof(ExceptionSubject),
                    typeof(GlobalSubject),
                    typeof(ExecutableSubject),
                    typeof(ServiceSubject),
                    typeof(AppContainerSubject),
                    typeof(ExceptionPolicy),
                    typeof(HardBlockPolicy),
                    typeof(UnrestrictedPolicy),
                    typeof(TcpUdpPolicy),
                    typeof(RuleListPolicy),
                    typeof(RuleDef),
                    typeof(System.Collections.Generic.List<RuleDef>),
                    typeof(FirewallExceptionV3)
                };

                string serializedXml;
                using (var ms = new MemoryStream())
                {
                    var dcs = new System.Runtime.Serialization.DataContractSerializer(typeof(ConfigContainer), knownTypes);
                    dcs.WriteObject(ms, sourceContainer);
                    serializedXml = Encoding.UTF8.GetString(ms.ToArray());
                }

                // Rewrite the DataContract namespace from "Eclusa" back to pre-3.0 "TinyWall"
                string legacyTinyWallXml = serializedXml
                    .Replace("=\"Eclusa\"", "=\"TinyWall\"")
                    .Replace("http://schemas.datacontract.org/2004/07/Eclusa", "http://schemas.datacontract.org/2004/07/TinyWall");
                File.WriteAllText(xmlTwsPath, legacyTinyWallXml, Encoding.UTF8);

                var importedXml = SerializationHelper.DeserializeFromFile(xmlTwsPath, new ConfigContainer(), readOnlySource: true);
                importedXml.Service.Normalize();
                importedXml.Controller.NormalizeLanguage();

                Assert.AreEqual("pt-PT", importedXml.Controller.Language);
                Assert.AreEqual("Default", importedXml.Service.ActiveProfileName);
                Assert.IsFalse(importedXml.Service.ActiveProfile.HasSpecialException("TinyWall"));
                Assert.IsFalse(importedXml.Service.ActiveProfile.HasSpecialException("StrongWall"));
                Assert.IsTrue(importedXml.Service.ActiveProfile.HasSpecialException("Windows Update"));
                Assert.AreEqual(1, importedXml.Service.ActiveProfile.AppExceptions.Count);
                Assert.AreEqual(SubjectType.Global, importedXml.Service.ActiveProfile.AppExceptions[0].Subject.SubjectType);
                Assert.AreEqual("443", ((TcpUdpPolicy)importedXml.Service.ActiveProfile.AppExceptions[0].Policy).AllowedRemoteTcpConnectPorts);

                // The same for the namespaces StrongWall used, the name before Eclusa
                string strongWallXml = serializedXml
                    .Replace("=\"Eclusa\"", "=\"StrongWall\"")
                    .Replace("http://schemas.datacontract.org/2004/07/Eclusa", "http://schemas.datacontract.org/2004/07/StrongWall");
                Assert.AreNotEqual(serializedXml, strongWallXml);
                string strongWallPath = Path.Combine(tempDir, "strongwall.sws");
                File.WriteAllText(strongWallPath, strongWallXml, Encoding.UTF8);
                var importedStrongWall = SerializationHelper.DeserializeFromFile(strongWallPath, new ConfigContainer(), readOnlySource: true);
                Assert.IsTrue(importedStrongWall.Service.ActiveProfile.HasSpecialException("Windows Update"));
                Assert.AreEqual("443", ((TcpUdpPolicy)importedStrongWall.Service.ActiveProfile.AppExceptions[0].Policy).AllowedRemoteTcpConnectPorts);

                // Adversarial check: DTD / XXE declarations in legacy XML files must be rejected
                string dtdXml = "<!DOCTYPE ConfigContainer [<!ENTITY xxe \"boom\">]>\n" + legacyTinyWallXml;
                File.WriteAllText(xxeTwsPath, dtdXml, Encoding.UTF8);
                // DataContractSerializer.ReadObject wraps reader-level XmlExceptions (here: "DTD is prohibited")
                // into a SerializationException, so assert on the wrapper AND on the XmlException root cause.
                var dtdRejection = Assert.ThrowsExactly<System.Runtime.Serialization.SerializationException>(() =>
                    SerializationHelper.DeserializeFromFile(xxeTwsPath, new ConfigContainer(), readOnlySource: true));
                Assert.IsInstanceOfType(dtdRejection.InnerException, typeof(System.Xml.XmlException));

                // TinyWall v3.x JSON .tws export containing legacy "TinyWall" special exception and "pt-BR" culture
                string legacyV3Json =
                    "{\"Service\":{\"ActiveProfileName\":\"Default\",\"Profiles\":[{\"ProfileName\":\"Default\",\"SpecialExceptions\":[\"TinyWall\",\"StrongWall\",\"DNS\"]}]}," +
                    "\"Controller\":{\"Language\":\"pt-BR\"}}";
                File.WriteAllText(jsonTwsPath, legacyV3Json, Encoding.UTF8);

                var importedJson = SerializationHelper.DeserializeFromFile(jsonTwsPath, new ConfigContainer(), readOnlySource: true);
                importedJson.Service.Normalize();
                importedJson.Controller.NormalizeLanguage();

                Assert.AreEqual("pt-PT", importedJson.Controller.Language);
                Assert.IsFalse(importedJson.Service.ActiveProfile.HasSpecialException("TinyWall"));
                Assert.IsFalse(importedJson.Service.ActiveProfile.HasSpecialException("StrongWall"));
                Assert.IsTrue(importedJson.Service.ActiveProfile.HasSpecialException("DNS"));
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [TestMethod]
        public void DevelToolCli_CreateUpdate_FailsClosedWithoutSigningKeyAndProducesVerifiedSignatureWithKey()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "EclusaTests_CreateUpd_" + Guid.NewGuid().ToString("N"));
            string projectDir = Path.Combine(tempDir, "MsiSetup");
            string releaseBinDir = Path.Combine(projectDir, @"bin\Release");
            string appDataDir = Path.Combine(projectDir, @"Sources\CommonAppData\Eclusa");
            string progFilesDir = Path.Combine(projectDir, @"Sources\ProgramFiles\Eclusa");
            string outputDir = Path.Combine(tempDir, "out");
            string keyFile = Path.Combine(tempDir, "update_priv.key");

            Directory.CreateDirectory(releaseBinDir);
            Directory.CreateDirectory(appDataDir);
            Directory.CreateDirectory(progFilesDir);
            Directory.CreateDirectory(outputDir);

            string? prevEnvKey = Environment.GetEnvironmentVariable(DevelToolCli.UPDATE_SIGNING_KEY_ENV_VAR);
            try
            {
                Environment.SetEnvironmentVariable(DevelToolCli.UPDATE_SIGNING_KEY_ENV_VAR, null);

                File.WriteAllText(Path.Combine(releaseBinDir, "Eclusa_x86.msi"), "dummy-x86-msi-payload", Encoding.UTF8);
                File.WriteAllText(Path.Combine(releaseBinDir, "Eclusa_x64.msi"), "dummy-x64-msi-payload", Encoding.UTF8);
                File.WriteAllText(Path.Combine(releaseBinDir, "Eclusa_arm64.msi"), "dummy-arm64-msi-payload", Encoding.UTF8);
                File.WriteAllText(Path.Combine(appDataDir, "hosts.custom"), "0.0.0.0 malware.example\r\n", Encoding.UTF8);
                File.WriteAllText(Path.Combine(appDataDir, "profiles.json"), "{\"KnownApplications\":[]}", Encoding.UTF8);
                File.Copy(typeof(DevelToolCli).Assembly.Location, Path.Combine(progFilesDir, "Eclusa.exe"), overwrite: true);

                const string releaseUrl = "https://github.com/njardim/StrongWall/releases/download/v1.0.0";

                // Without /sign-key-file or ECLUSA_UPDATE_SIGNING_KEY, CreateUpdate must fail closed
                Assert.ThrowsExactly<CryptographicException>(() =>
                    DevelToolCli.CreateUpdate(releaseUrl, projectDir, outputDir, signKeyFile: null));
                Assert.IsFalse(File.Exists(Path.Combine(outputDir, "update.json")));

                // With a valid ECDSA P-256 private key, CreateUpdate produces a signed update.json verifiable by UpdateChecker
                UpdateDescriptor.GenerateSigningKeyPair(out string publicKeyBase64, out string privateKeyBase64);
                File.WriteAllText(keyFile, privateKeyBase64, Encoding.UTF8);

                DevelToolCli.CreateUpdate(releaseUrl, projectDir, outputDir, signKeyFile: keyFile);

                string updateJsonPath = Path.Combine(outputDir, "update.json");
                string templateJsonPath = Path.Combine(outputDir, "update_template.json");
                Assert.IsTrue(File.Exists(updateJsonPath));
                Assert.IsTrue(File.Exists(templateJsonPath));
                Assert.IsTrue(File.Exists(Path.Combine(outputDir, "Eclusa_x64.msi")));

                var validated = UpdateChecker.ValidateAndParseDescriptor(File.ReadAllBytes(updateJsonPath), publicKeyBase64);
                Assert.AreEqual(5, validated.Modules.Length);
                Assert.IsNotNull(validated.GetModule("Eclusa_x86"));
                Assert.IsNotNull(validated.GetModule("Eclusa_x64"));
                Assert.IsNotNull(validated.GetModule("Eclusa_arm64"));
                Assert.IsNotNull(validated.GetModule("Database"));
                Assert.IsNotNull(validated.GetModule("HostsFile"));

                var template = SerializationHelper.Deserialize(File.ReadAllBytes(templateJsonPath), new UpdateDescriptor());
                Assert.IsNull(template.Signature);
                Assert.AreEqual("[HOSTS_SHA256_PLACEHOLDER]", template.GetModule(UpdateDescriptor.MODULE_NAME_HOSTS)?.DownloadHash);
            }
            finally
            {
                Environment.SetEnvironmentVariable(DevelToolCli.UPDATE_SIGNING_KEY_ENV_VAR, prevEnvKey);
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [TestMethod]
        public void DatabaseCreator_AllBundledProfiles_CompileAndDeserializeCleanly()
        {
            string?[] roots =
            {
                AppContext.BaseDirectory,
                Path.GetDirectoryName(typeof(SecurityAndConfigTests).Assembly.Location),
                Directory.GetCurrentDirectory()
            };

            string? dbSourceDir = null;
            foreach (string? root in roots)
            {
                string? probe = root;
                while (!string.IsNullOrEmpty(probe))
                {
                    string candidate = Path.Combine(probe, "Eclusa", "Database");
                    if (Directory.Exists(candidate))
                    {
                        dbSourceDir = candidate;
                        break;
                    }
                    probe = Path.GetDirectoryName(probe);
                }
                if (dbSourceDir is not null)
                    break;
            }

            Assert.IsNotNull(dbSourceDir, "Could not locate Eclusa/Database folder relative to test assembly.");

            string tempOut = Path.Combine(Path.GetTempPath(), "EclusaTests_Db_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempOut);
            try
            {
                DevelToolCli.CreateDatabase(dbSourceDir!, tempOut);
                string compiledPath = Path.Combine(tempOut, "profiles.json");
                Assert.IsTrue(File.Exists(compiledPath));

                var db = SerializationHelper.DeserializeFromFile(compiledPath, new DatabaseClasses.AppDatabase());
                Assert.IsTrue(db.KnownApplications.Count >= 29, $"Expected at least 29 profiles, got {db.KnownApplications.Count}.");

                Assert.IsNotNull(db.GetApplicationByName("Microsoft Edge"));
                Assert.IsNotNull(db.GetApplicationByName("Microsoft OneDrive"));
                Assert.IsNotNull(db.GetApplicationByName("Microsoft Teams"));
                Assert.IsNotNull(db.GetApplicationByName("Visual Studio Code"));
                Assert.IsNotNull(db.GetApplicationByName("WSL_2"));

                // Edge traversal is an opt-in special exception: off unless the user turns it on.
                var edge = db.GetApplicationByName("Edge_traversal");
                Assert.IsNotNull(edge);
                Assert.IsTrue(edge!.HasFlag("TWUI:Special"));
                Assert.IsFalse(edge.HasFlag("TWUI:Recommended"));
                Assert.AreEqual(0, edge.Components.Count);

                // Forwarded traffic is an opt-in special exception handled by the service (no rules of its own).
                var forwarding = db.GetApplicationByName(EclusaServer.IP_FORWARDING_EXCEPTION);
                Assert.IsNotNull(forwarding);
                Assert.IsTrue(forwarding!.HasFlag("TWUI:Special"));
                Assert.IsFalse(forwarding.HasFlag("TWUI:Recommended"));
                Assert.AreEqual(0, forwarding.Components.Count);

                // Outgoing echo requests can carry data out for any program, so they are an opt-in special exception and
                // the recommended (enabled by default) ICMP exception must not contain them.
                var ping = db.GetApplicationByName("Outgoing_ping");
                Assert.IsNotNull(ping);
                Assert.IsTrue(ping!.HasFlag("TWUI:Special"));
                Assert.IsFalse(ping.HasFlag("TWUI:Recommended"));
                var icmp = db.GetApplicationByName("Filtered_ICMP_Traffic");
                Assert.IsNotNull(icmp);
                Assert.IsTrue(icmp!.HasFlag("TWUI:Recommended"));
                foreach (var component in icmp.Components)
                {
                    foreach (var rule in ((RuleListPolicy)component.Policy).Rules)
                    {
                        bool outbound = (rule.Direction & RuleDirection.Out) != 0;
                        bool echoRequest = (rule.IcmpTypesAndCodes == "8") || (rule.IcmpTypesAndCodes == "128");
                        Assert.IsFalse(outbound && echoRequest, $"Recommended ICMP exception still allows '{rule.Name}'.");
                    }
                }

                // svchost.exe hosts many services, among them WebDAV (WebClient) that any user can drive. The Windows
                // Update exception (recommended, so on by default) allows only named services, through their service SID,
                // never svchost.exe as a whole.
                var windowsUpdate = db.GetApplicationByName("Windows_Update");
                Assert.IsNotNull(windowsUpdate);
                var updateServices = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var component in windowsUpdate!.Components)
                {
                    Assert.IsInstanceOfType(component.Subject, typeof(ServiceSubject));
                    updateServices.Add(((ServiceSubject)component.Subject).ServiceName);
                }
                foreach (string service in new[] { "wuauserv", "dosvc", "UsoSvc", "WaaSMedicSvc", "NlaSvc" })
                    Assert.IsTrue(updateServices.Contains(service), "Windows Update exception lacks " + service);
                Assert.IsFalse(updateServices.Contains("WebClient"), "WebDAV must not be part of the Windows Update exception.");

                // BITS transfers files for any program that asks, so it is not part of Windows Update but an opt-in of its own.
                Assert.IsFalse(updateServices.Contains("bits"), "BITS must not be part of the Windows Update exception.");
                var bits = db.GetApplicationByName("BITS");
                Assert.IsNotNull(bits);
                Assert.IsTrue(bits!.HasFlag("TWUI:Special"));
                Assert.IsFalse(bits.HasFlag("TWUI:Recommended"));

                // Blocked by default: what is on by default is only what Windows needs to work, each part limited to its
                // own program or service and to the ports it uses.
                foreach (string optional in new[] { "Windows_Network_Discovery", "Windows_Store_Update", "LLMNR_mDNS" })
                {
                    var app = db.GetApplicationByName(optional);
                    Assert.IsNotNull(app, optional);
                    Assert.IsFalse(app!.HasFlag("TWUI:Recommended"), optional + " must not be on by default.");
                }
                foreach (var app in db.KnownApplications)
                {
                    if (!app.HasFlag("TWUI:Recommended"))
                        continue;
                    foreach (var component in app.Components)
                    {
                        if (app.Name != "Filtered_ICMP_Traffic")
                            Assert.IsNotInstanceOfType(component.Subject, typeof(GlobalSubject), $"{app.Name} is on by default for every program.");
                        if (component.Subject is ExecutableSubject exe && !(component.Subject is ServiceSubject))
                            Assert.IsFalse(exe.ExecutablePath.EndsWith("svchost.exe", StringComparison.OrdinalIgnoreCase), $"{app.Name} is on by default for every svchost service.");
                        if (component.Policy is TcpUdpPolicy tcpUdp)
                        {
                            Assert.AreNotEqual("*", tcpUdp.AllowedRemoteTcpConnectPorts, $"{app.Name} reaches every TCP port.");
                            Assert.AreNotEqual("*", tcpUdp.AllowedRemoteUdpConnectPorts, $"{app.Name} reaches every UDP port.");
                            Assert.IsTrue(string.IsNullOrEmpty(tcpUdp.AllowedLocalTcpListenerPorts) && string.IsNullOrEmpty(tcpUdp.AllowedLocalUdpListenerPorts), $"{app.Name} listens by default.");
                        }
                        else if (component.Policy is RuleListPolicy ruleList)
                        {
                            foreach (var rule in ruleList.Rules)
                                Assert.AreNotEqual("*", rule.RemotePorts ?? string.Empty, $"{app.Name} rule '{rule.Name}' reaches every port.");
                        }
                    }
                }
                var dns = db.GetApplicationByName("Windows_DNS_Client");
                foreach (var component in dns!.Components)
                {
                    foreach (var rule in ((RuleListPolicy)component.Policy).Rules)
                        Assert.IsTrue(rule.LocalPorts is null || (rule.LocalPorts != "5353" && rule.LocalPorts != "5355"), "LLMNR and mDNS must not be part of the DNS client exception.");
                }

                // Remote Desktop and file sharing are off by default, and once turned on they accept connections only from
                // the local network (remote access goes through a VPN); the Remote Desktop client may still connect out.
                foreach (string remoteAccess in new[] { "Windows_Remote_Desktop", "File_and_Printer_Sharing" })
                {
                    var app = db.GetApplicationByName(remoteAccess);
                    Assert.IsNotNull(app, remoteAccess);
                    Assert.IsFalse(app!.HasFlag("TWUI:Recommended"), remoteAccess + " must not be on by default.");
                    foreach (var component in app.Components)
                    {
                        var tcpUdp = (TcpUdpPolicy)component.Policy;
                        bool listens = !string.IsNullOrEmpty(tcpUdp.AllowedLocalTcpListenerPorts) || !string.IsNullOrEmpty(tcpUdp.AllowedLocalUdpListenerPorts);
                        if (listens)
                            Assert.IsTrue(tcpUdp.LocalNetworkOnly, $"{remoteAccess}: {((ExecutableSubject)component.Subject).ExecutablePath} accepts connections from outside the local network.");
                    }
                }

                // An allowed application only connects out: listening on every port is never part of a bundled profile.
                foreach (var app in db.KnownApplications)
                {
                    if (app.HasFlag("TWUI:Special"))
                        continue;
                    foreach (var component in app.Components)
                    {
                        if (component.Policy is TcpUdpPolicy tcpUdp)
                            Assert.IsFalse(tcpUdp.AllowedLocalTcpListenerPorts == "*" || tcpUdp.AllowedLocalUdpListenerPorts == "*", $"Profile '{app.Name}' listens on every port.");
                    }
                }

                Assert.IsNull(db.GetApplicationByName("Internet Explorer"));
                Assert.IsNull(db.GetApplicationByName("Skype"));

                foreach (var app in db.KnownApplications)
                {
                    Assert.IsFalse(string.IsNullOrWhiteSpace(app.Name));
                    Assert.IsTrue(
                        (app.Components.Count > 0) || app.HasFlag("TWSRV:FLAG"),
                        $"Profile '{app.Name}' has neither components nor TWSRV:FLAG.");
                }
            }
            finally
            {
                try { Directory.Delete(tempOut, recursive: true); } catch { }
            }
        }

        [TestMethod]
        public void AutoLearnSessionQueue_EnforcesFifoFilteringDeduplicationAndInstantModeExitWipe()
        {
            const string selfPath = @"C:\Program Files\Eclusa\Eclusa.exe";

            // AutoLearn blocks by default: only BLOCKED connection/listen attempts ask for consent. An ALLOWED event means an
            // exception already lets the traffic through, so it never raises a prompt.
            Assert.IsFalse(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.ALLOWED_CONNECTION,
                    AppPath = @"C:\Apps\Browser.exe",
                    Protocol = Protocol.TCP,
                    Direction = RuleDirection.Out,
                    RemoteIp = "93.184.216.34",
                    RemotePort = 443
                },
                selfPath,
                out _));
            Assert.IsFalse(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.ALLOWED_LISTEN,
                    AppPath = @"C:\Apps\Server.exe",
                    Protocol = Protocol.TCP,
                    LocalIp = "0.0.0.0",
                    LocalPort = 8443
                },
                selfPath,
                out _));

            // Filtered events: local socket bind (5158), loopback, unspecified remote IP, System, svchost.exe, and Eclusa itself
            Assert.IsFalse(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.ALLOWED_LOCAL_BIND,
                    AppPath = @"C:\Apps\Browser.exe",
                    Protocol = Protocol.TCP,
                    RemoteIp = "93.184.216.34",
                    RemotePort = 443
                },
                selfPath,
                out _));

            Assert.IsFalse(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.BLOCKED_CONNECTION,
                    AppPath = @"C:\Apps\Browser.exe",
                    Protocol = Protocol.TCP,
                    RemoteIp = "127.0.0.1",
                    RemotePort = 8080
                },
                selfPath,
                out _));

            Assert.IsFalse(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.BLOCKED_CONNECTION,
                    AppPath = @"C:\Apps\Browser.exe",
                    Protocol = Protocol.TCP,
                    RemoteIp = "::ffff:127.0.0.1",
                    RemotePort = 8080
                },
                selfPath,
                out _));

            Assert.IsFalse(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.BLOCKED_CONNECTION,
                    AppPath = @"C:\Apps\Browser.exe",
                    Protocol = Protocol.UDP,
                    RemoteIp = "::",
                    RemotePort = 53
                },
                selfPath,
                out _));

            Assert.IsFalse(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.BLOCKED_CONNECTION,
                    AppPath = "System",
                    Protocol = Protocol.TCP,
                    RemoteIp = "1.1.1.1",
                    RemotePort = 443
                },
                selfPath,
                out _));

            Assert.IsFalse(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.BLOCKED_CONNECTION,
                    AppPath = @"C:\Windows\System32\svchost.exe",
                    Protocol = Protocol.UDP,
                    RemoteIp = "1.1.1.1",
                    RemotePort = 53
                },
                selfPath,
                out _));

            Assert.IsFalse(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.BLOCKED_CONNECTION,
                    AppPath = selfPath,
                    Protocol = Protocol.TCP,
                    RemoteIp = "140.82.121.4",
                    RemotePort = 443
                },
                selfPath,
                out _));

            // Valid outbound connections create accurate candidates
            Assert.IsTrue(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.BLOCKED_CONNECTION,
                    AppPath = @"C:\Apps\FirstApp.exe",
                    ProcessId = 1010,
                    Protocol = Protocol.TCP,
                    Direction = RuleDirection.Out,
                    RemoteIp = "93.184.216.34",
                    RemotePort = 443
                },
                selfPath,
                out AutoLearnCandidate? c1));
            Assert.IsNotNull(c1);
            Assert.AreEqual(@"C:\Apps\FirstApp.exe", c1!.AppPath);
            Assert.AreEqual("93.184.216.34", c1.RemoteIp);
            Assert.AreEqual(443, c1.RemotePort);
            Assert.AreEqual(Protocol.TCP, c1.Protocol);
            Assert.AreEqual(RuleDirection.Out, c1.Direction);
            Assert.IsFalse(c1.IsListen);

            Assert.IsTrue(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.BLOCKED_CONNECTION,
                    AppPath = @"C:\Apps\SecondApp.exe",
                    ProcessId = 2020,
                    Protocol = Protocol.UDP,
                    Direction = RuleDirection.Out,
                    RemoteIp = "2606:4700:4700::1111",
                    RemotePort = 53
                },
                selfPath,
                out AutoLearnCandidate? c2));
            Assert.IsNotNull(c2);
            Assert.AreEqual("2606:4700:4700::1111", c2!.RemoteIp);

            Assert.IsTrue(AutoLearnSessionQueue.TryCreateCandidate(
                new FirewallLogWatcher.LogEntry
                {
                    Event = FirewallLogWatcher.EventLogEvent.BLOCKED_LISTEN,
                    AppPath = @"C:\Apps\ThirdServer.exe",
                    ProcessId = 3030,
                    Protocol = Protocol.TCP,
                    LocalIp = "0.0.0.0",
                    LocalPort = 8443
                },
                selfPath,
                out AutoLearnCandidate? c3));
            Assert.IsNotNull(c3);
            Assert.IsTrue(c3!.IsListen);
            Assert.AreEqual(RuleDirection.In, c3.Direction);
            Assert.AreEqual(8443, c3.LocalPort);

            var queue = new AutoLearnSessionQueue();
            Assert.IsFalse(queue.IsActive);
            Assert.IsFalse(queue.TryEnqueue(c1));

            queue.SetActive(true);
            Assert.IsTrue(queue.IsActive);
            Assert.IsTrue(queue.TryEnqueue(c1));
            // Duplicate executable path in the same session (even with different casing) is suppressed
            Assert.IsFalse(queue.TryEnqueue(new AutoLearnCandidate
            {
                AppPath = @"c:\apps\firstapp.exe",
                Protocol = Protocol.TCP,
                RemoteIp = "1.1.1.1",
                RemotePort = 80
            }));
            Assert.IsTrue(queue.TryEnqueue(c2));
            Assert.IsTrue(queue.TryEnqueue(c3));
            Assert.AreEqual(3, queue.CountPending());

            // Strict FIFO dequeue
            AutoLearnCandidate[] firstPop = queue.DequeueBatch(1, null, out int remainingAfterFirstPop);
            Assert.AreEqual(1, firstPop.Length);
            Assert.AreEqual(@"C:\Apps\FirstApp.exe", firstPop[0].AppPath);
            Assert.AreEqual(2, remainingAfterFirstPop);
            Assert.AreEqual(2, queue.CountPending());

            // Instant wipe when user disables AutoLearn even while items remain queued
            queue.SetActive(false);
            Assert.IsFalse(queue.IsActive);
            Assert.AreEqual(0, queue.CountPending());
            Assert.AreEqual(0, queue.DequeueBatch(10, null, out _).Length);
            Assert.IsFalse(queue.TryEnqueue(c2));
        }

        [TestMethod]
        public void AutoLearnSessionQueue_RoutesPromptsToTheOwningSessionAndSharesSessionlessOnes()
        {
            AutoLearnCandidate Make(string path) => new()
            {
                AppPath = path,
                Protocol = Protocol.TCP,
                Direction = RuleDirection.Out,
                RemoteIp = "93.184.216.34",
                RemotePort = 443
            };

            var queue = new AutoLearnSessionQueue();
            queue.SetActive(true);
            Assert.IsTrue(queue.TryEnqueue(Make(@"C:\Apps\UserOneApp.exe"), ownerSessionId: 1));
            Assert.IsTrue(queue.TryEnqueue(Make(@"C:\Apps\UserTwoApp.exe"), ownerSessionId: 2));
            Assert.IsTrue(queue.TryEnqueue(Make(@"C:\Apps\SomeService.exe"), ownerSessionId: 0));
            Assert.IsTrue(queue.TryEnqueue(Make(@"C:\Apps\ExitedProcess.exe"), ownerSessionId: null));

            // Session 2's controller only sees its own prompt plus session-less ones, never session 1's.
            Assert.AreEqual(3, queue.CountPending(2));
            Assert.AreEqual(3, queue.CountPending(1));
            Assert.AreEqual(4, queue.CountPending());

            AutoLearnCandidate[] forTwo = queue.DequeueBatch(32, 2, out int remainingForTwo);
            CollectionAssert.AreEqual(
                new[] { @"C:\Apps\UserTwoApp.exe", @"C:\Apps\SomeService.exe", @"C:\Apps\ExitedProcess.exe" },
                Array.ConvertAll(forTwo, c => c.AppPath));
            Assert.AreEqual(0, remainingForTwo);

            // Session 1's prompt was not consumed by session 2's controller.
            Assert.AreEqual(1, queue.CountPending(1));
            AutoLearnCandidate[] forOne = queue.DequeueBatch(1, 1, out int remainingForOne);
            Assert.AreEqual(1, forOne.Length);
            Assert.AreEqual(@"C:\Apps\UserOneApp.exe", forOne[0].AppPath);
            Assert.AreEqual(0, remainingForOne);
            Assert.AreEqual(0, queue.CountPending());
        }

        [TestMethod]
        public void TwMessageReadAutoLearnPrompts_RoundTripsThroughPolymorphicJsonConverter()
        {
            var candidate = new AutoLearnCandidate
            {
                AppPath = @"C:\Program Files\Mozilla Firefox\firefox.exe",
                ProcessId = 4242,
                Protocol = Protocol.TCP,
                Direction = RuleDirection.Out,
                RemoteIp = "34.107.221.82",
                RemotePort = 443,
                LocalIp = "192.168.1.50",
                LocalPort = 54123,
                IsListen = false,
                Timestamp = new DateTime(2026, 12, 10, 12, 0, 0, DateTimeKind.Utc)
            };

            TwMessage msg = TwMessageReadAutoLearnPrompts.CreateRequest().CreateResponse(new[] { candidate }, 7);
            byte[] utf8Json = SerializationHelper.Serialize(msg);
            TwMessage roundTripped = SerializationHelper.Deserialize<TwMessage>(utf8Json, TwMessageComError.Instance);

            Assert.AreEqual(MessageType.READ_AUTOLEARN_PROMPTS, roundTripped.Type);
            var typed = roundTripped as TwMessageReadAutoLearnPrompts;
            Assert.IsNotNull(typed);
            Assert.AreEqual(1, typed!.Candidates.Length);
            Assert.AreEqual(candidate.AppPath, typed.Candidates[0].AppPath);
            Assert.AreEqual(443, typed.Candidates[0].RemotePort);
            Assert.AreEqual(Protocol.TCP, typed.Candidates[0].Protocol);
            Assert.AreEqual(7, typed.PendingCount);
        }

        [TestMethod]
        public void AutoLearnAllow_UnknownAppGetsOnlyTheDirectionItAskedFor()
        {
            // An outbound attempt is granted outbound TCP/UDP only: no listening port is opened to the network.
            TcpUdpPolicy outbound = AutoLearnSessionQueue.CreatePolicyForUnknownApp(new AutoLearnCandidate
            {
                AppPath = @"C:\Apps\Client.exe",
                Direction = RuleDirection.Out,
                IsListen = false
            });
            Assert.AreEqual("*", outbound.AllowedRemoteTcpConnectPorts);
            Assert.AreEqual("*", outbound.AllowedRemoteUdpConnectPorts);
            Assert.IsNull(outbound.AllowedLocalTcpListenerPorts);
            Assert.IsNull(outbound.AllowedLocalUdpListenerPorts);
            Assert.IsFalse(outbound.LocalNetworkOnly);

            // A listen attempt, or a blocked inbound connection, also gets the listening ports.
            TcpUdpPolicy listen = AutoLearnSessionQueue.CreatePolicyForUnknownApp(new AutoLearnCandidate
            {
                AppPath = @"C:\Apps\Server.exe",
                Direction = RuleDirection.In,
                IsListen = true
            });
            Assert.AreEqual("*", listen.AllowedLocalTcpListenerPorts);
            Assert.AreEqual("*", listen.AllowedLocalUdpListenerPorts);
            Assert.AreEqual("*", listen.AllowedRemoteTcpConnectPorts);

            TcpUdpPolicy inbound = AutoLearnSessionQueue.CreatePolicyForUnknownApp(new AutoLearnCandidate
            {
                AppPath = @"C:\Apps\Peer.exe",
                Direction = RuleDirection.In,
                IsListen = false
            });
            Assert.AreEqual("*", inbound.AllowedLocalUdpListenerPorts);
        }

        [TestMethod]
        public void PasswordLock_TheServiceStaysLockedInEveryModeAndEachChangeIsCheckedOnItsOwn()
        {
            Assert.AreEqual(512_000, PasswordLock.PBKDF2_ITERATIONS);

            string originalPath = PasswordLock.PasswordFilePath;
            string tempDir = Path.Combine(Path.GetTempPath(), "EclusaTests_PwdModel_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            string tempPwdFile = Path.Combine(tempDir, "pwd");
            try
            {
                PasswordLock.PasswordFilePath = tempPwdFile;
                PasswordLock.ResetRateLimit();

                // No password: nothing is locked and every check passes.
                Assert.IsFalse(PasswordLock.IsLocked);
                Assert.IsTrue(PasswordLock.Verify("anything"));

                // Stored with the current parameters, so that checking does not rewrite the file.
                byte[] salt = Encoding.UTF8.GetBytes("16ByteTestSalt!!");
                var pbkdf2 = new Pbkdf2(Pbkdf2.HashFunction.SHA_256, PasswordLock.PBKDF2_ITERATIONS, salt, "Corr3ct horse!");
                File.WriteAllText(tempPwdFile, pbkdf2.ToString(Pbkdf2.StorageFormat.Tw370), Encoding.UTF8);

                // Checking a change's password does not unlock the service: there is no open window, in any mode.
                Assert.IsTrue(PasswordLock.IsLocked);
                Assert.IsTrue(PasswordLock.Verify("Corr3ct horse!"));
                Assert.IsTrue(PasswordLock.IsLocked);

                Assert.IsFalse(PasswordLock.Verify("wrong"));
                Assert.IsFalse(PasswordLock.Verify(null));
                Assert.AreEqual(2, PasswordLock.FailedAttempts, "Wrong passwords on changes count towards the cooldown.");
            }
            finally
            {
                PasswordLock.ResetRateLimit();
                PasswordLock.PasswordFilePath = originalPath;
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

#pragma warning disable CS0618 // a locked client asking for a retired mode is refused like any opening switch
        [TestMethod]
        public void PasswordLock_OnlyChangeRequestsCarryThePasswordAndOnlyRestrictingRequestsPassWhileLocked()
        {
            var config = new ServerConfiguration { ActiveProfileName = "Default" };
            Assert.AreEqual("pw", PasswordLock.AuthorizationOf(TwMessagePutSettings.CreateRequest(config, "pw")));
            Assert.AreEqual("pw", PasswordLock.AuthorizationOf(TwMessageModeSwitch.CreateRequest(FirewallMode.Learning, "pw")));
            Assert.AreEqual("pw", PasswordLock.AuthorizationOf(TwMessageSetPassword.CreateRequest("new", "pw")));
            Assert.IsNull(PasswordLock.AuthorizationOf(TwMessageSimple.CreateRequest(MessageType.LOCK)));
            Assert.IsNull(PasswordLock.AuthorizationOf(TwMessageModeSwitch.CreateRequest(FirewallMode.Normal)));

            // The password survives the pipe's JSON, and responses never echo it.
            TwMessage request = TwMessageModeSwitch.CreateRequest(FirewallMode.Learning, "pw");
            var parsed = SerializationHelper.Deserialize<TwMessage>(SerializationHelper.Serialize(request), TwMessageComError.Instance) as TwMessageModeSwitch;
            Assert.IsNotNull(parsed);
            Assert.AreEqual(FirewallMode.Learning, parsed!.Mode);
            Assert.AreEqual("pw", parsed.Authorization);
            Assert.IsNull(parsed.CreateResponse(FirewallMode.Learning).Authorization);
            var put = (TwMessagePutSettings)TwMessagePutSettings.CreateRequest(config, "pw");
            Assert.IsNull(put.CreateResponse(Guid.NewGuid(), config, null, false).Authorization);

            Assert.IsTrue(PasswordLock.IsAllowedWhileLocked(MessageType.LOCK, FirewallMode.Normal, null, false));
            Assert.IsTrue(PasswordLock.IsAllowedWhileLocked(MessageType.MODE_SWITCH, FirewallMode.Learning, FirewallMode.Normal, false));
            Assert.IsTrue(PasswordLock.IsAllowedWhileLocked(MessageType.MODE_SWITCH, FirewallMode.Learning, FirewallMode.BlockAll, false));
            Assert.IsFalse(PasswordLock.IsAllowedWhileLocked(MessageType.MODE_SWITCH, FirewallMode.Learning, FirewallMode.AllowOutgoing, false));
            Assert.IsTrue(PasswordLock.IsAllowedWhileLocked(MessageType.MODE_SWITCH, FirewallMode.Normal, FirewallMode.BlockAll, false), "Block all never waits for the password.");
            Assert.IsFalse(PasswordLock.IsAllowedWhileLocked(MessageType.MODE_SWITCH, FirewallMode.BlockAll, FirewallMode.Normal, true), "Normal opens the exceptions again.");
            Assert.IsFalse(PasswordLock.IsAllowedWhileLocked(MessageType.MODE_SWITCH, FirewallMode.BlockAll, FirewallMode.Learning, true));
            Assert.IsFalse(PasswordLock.IsAllowedWhileLocked(MessageType.MODE_SWITCH, FirewallMode.Normal, FirewallMode.Learning, true));
            Assert.IsTrue(PasswordLock.IsAllowedWhileLocked(MessageType.STOP_SERVICE, FirewallMode.Normal, null, true));
            Assert.IsFalse(PasswordLock.IsAllowedWhileLocked(MessageType.STOP_SERVICE, FirewallMode.Normal, null, false));
            Assert.IsFalse(PasswordLock.IsAllowedWhileLocked(MessageType.PUT_SETTINGS, FirewallMode.Learning, null, true));
#pragma warning restore CS0618
            Assert.IsFalse(PasswordLock.IsAllowedWhileLocked(MessageType.SET_PASSPHRASE, FirewallMode.Normal, null, true));
        }

        [TestMethod]
        public void ServiceFailureActions_RestartForeverWithGrowingDelays()
        {
            // Plan P2.2 (R-01.3): the service is never left stopped after repeated failures.
            var actions = Eclusa.Windows.Services.ServiceControlManager.BuildFailureActions(true);
            uint[] expected = { 15000, 15000, 15000, 60000, 60000, 60000, 300000 };
            Assert.AreEqual(expected.Length, actions.Length);
            for (int i = 0; i < expected.Length; ++i)
            {
                Assert.AreEqual(Eclusa.Windows.Services.SC_ACTION_TYPE.SC_ACTION_RESTART, actions[i].Type, $"action {i}");
                Assert.AreEqual(expected[i], actions[i].Delay, $"action {i}");
            }
            // The service control manager repeats the last action for every further failure: it must be a restart.
            Assert.AreEqual(Eclusa.Windows.Services.SC_ACTION_TYPE.SC_ACTION_RESTART, actions[actions.Length - 1].Type);

            var none = Eclusa.Windows.Services.ServiceControlManager.BuildFailureActions(false);
            Assert.AreEqual(1, none.Length);
            Assert.AreEqual(Eclusa.Windows.Services.SC_ACTION_TYPE.SC_ACTION_NONE, none[0].Type);
        }

        [TestMethod]
        public void AutoLearnInbound_IsAskedSeparatelyAndNeverWidensAnExistingException()
        {
            var cfg = new ServerConfiguration { ActiveProfileName = "Default" };
            Assert.IsFalse(cfg.AutoLearnAskInbound, "Asking about incoming connections must be off by default.");
            cfg.AutoLearnAskInbound = true;
            Assert.IsTrue(SerializationHelper.Deserialize(SerializationHelper.Serialize(cfg), new ServerConfiguration()).AutoLearnAskInbound);

            Assert.IsTrue(AutoLearnSessionQueue.IsInbound(new AutoLearnCandidate { IsListen = true, Direction = RuleDirection.In }));
            Assert.IsTrue(AutoLearnSessionQueue.IsInbound(new AutoLearnCandidate { IsListen = false, Direction = RuleDirection.In }));
            Assert.IsFalse(AutoLearnSessionQueue.IsInbound(new AutoLearnCandidate { IsListen = false, Direction = RuleDirection.Out }));

            // One prompt per application and session, and one more for an inbound request.
            var queue = new AutoLearnSessionQueue();
            queue.SetActive(true);
            const string app = @"C:\Apps\Server.exe";
            Assert.IsTrue(queue.TryEnqueue(new AutoLearnCandidate { AppPath = app, Direction = RuleDirection.Out }));
            Assert.IsFalse(queue.TryEnqueue(new AutoLearnCandidate { AppPath = app, Direction = RuleDirection.Out }));
            Assert.IsTrue(queue.TryEnqueue(new AutoLearnCandidate { AppPath = app, IsListen = true, Direction = RuleDirection.In, IsInboundRequest = true }));
            Assert.IsFalse(queue.TryEnqueue(new AutoLearnCandidate { AppPath = app, IsListen = true, Direction = RuleDirection.In, IsInboundRequest = true }));

            // Allow adds listening and merges into the existing exception, keeping its connect ports.
            TcpUdpPolicy inbound = AutoLearnSessionQueue.CreateInboundPolicy(localNetworkOnly: true);
            Assert.AreEqual("*", inbound.AllowedLocalTcpListenerPorts);
            Assert.AreEqual("*", inbound.AllowedLocalUdpListenerPorts);
            Assert.IsNull(inbound.AllowedRemoteTcpConnectPorts);

            var profile = new ServerProfileConfiguration("Default");
            profile.AddExceptions(new[] { new FirewallExceptionV3(GlobalSubject.Instance, new TcpUdpPolicy { AllowedRemoteTcpConnectPorts = "443", LocalNetworkOnly = true }) });
            profile.AddExceptions(new[] { new FirewallExceptionV3(GlobalSubject.Instance, AutoLearnSessionQueue.CreateInboundPolicy(localNetworkOnly: true)) });
            Assert.AreEqual(1, profile.AppExceptions.Count);
            var merged = (TcpUdpPolicy)profile.AppExceptions[0].Policy;
            Assert.AreEqual("443", merged.AllowedRemoteTcpConnectPorts);
            Assert.AreEqual("*", merged.AllowedLocalTcpListenerPorts);
            Assert.IsTrue(merged.LocalNetworkOnly, "A local-network-only exception must stay local-network-only.");
        }

        [TestMethod]
        public void AutoLearnAllow_OpensOnlyTheQueuedProcessAndTheKeyTravelsOnlyWhereItShould()
        {
            const string app = @"C:\Apps\Client.exe";
            const string other = @"C:\Apps\Updater.exe";
            var queue = new AutoLearnSessionQueue();

            FirewallExceptionV3 For(string path) => new(new ExecutableSubject(path), new TcpUdpPolicy { AllowedRemoteTcpConnectPorts = "*" });
            TwMessageAutoLearnAllow Allow(bool inbound, params FirewallExceptionV3[] exs) =>
                TwMessageAutoLearnAllow.CreateRequest(app, inbound, new List<FirewallExceptionV3>(exs), "key");

            // Nothing is accepted outside AutoLearn, or for an application that was never queued.
            Assert.IsFalse(EclusaServer.IsValidAutoLearnAllow(Allow(false, For(app)), queue));
            queue.SetActive(true);
            Assert.IsFalse(EclusaServer.IsValidAutoLearnAllow(Allow(false, For(app)), queue));

            Assert.IsTrue(queue.TryEnqueue(new AutoLearnCandidate { AppPath = app, Direction = RuleDirection.Out }));
            Assert.IsTrue(EclusaServer.IsValidAutoLearnAllow(Allow(false, For(app)), queue));

            // Only that executable: not another program of the same application, not an empty or temporary grant, and
            // not the inbound kind when only the outbound prompt was queued.
            Assert.IsFalse(EclusaServer.IsValidAutoLearnAllow(Allow(false, For(app), For(other)), queue));
            Assert.IsFalse(EclusaServer.IsValidAutoLearnAllow(Allow(false), queue));
            FirewallExceptionV3 temporary = For(app);
            temporary.Timer = AppExceptionTimer.For_5_Minutes;
            Assert.IsFalse(EclusaServer.IsValidAutoLearnAllow(Allow(false, temporary), queue));
            Assert.IsFalse(EclusaServer.IsValidAutoLearnAllow(Allow(true, For(app)), queue));
            Assert.IsFalse(EclusaServer.IsValidAutoLearnAllow(
                TwMessageAutoLearnAllow.CreateRequest(app, false, new List<FirewallExceptionV3> { new(GlobalSubject.Instance, new TcpUdpPolicy(true)) }, "key"), queue));

            // Leaving AutoLearn forgets what was queued.
            queue.SetActive(false);
            Assert.IsFalse(EclusaServer.IsValidAutoLearnAllow(Allow(false, For(app)), queue));

            // The Allow carries the key through the pipe's JSON, with its exceptions; the answer does not carry the key.
            TwMessageAutoLearnAllow request = Allow(false, For(app));
            Assert.AreEqual("key", PasswordLock.AuthorizationOf(request));
            var parsed = SerializationHelper.Deserialize<TwMessage>(SerializationHelper.Serialize<TwMessage>(request), TwMessageComError.Instance) as TwMessageAutoLearnAllow;
            Assert.IsNotNull(parsed);
            Assert.AreEqual(app, parsed!.AppPath);
            Assert.AreEqual(1, parsed.Exceptions.Count);
            Assert.AreEqual(app, ((ExecutableSubject)parsed.Exceptions[0].Subject).ExecutablePath);
            Assert.AreEqual("key", parsed.Authorization);
            Assert.IsNull(parsed.CreateResponse(Guid.Empty, Guid.Empty).Authorization);

            // The key is given only in answers (entering AutoLearn, unlocking it), never sent back by requests.
            var modeResp = SerializationHelper.Deserialize<TwMessage>(SerializationHelper.Serialize<TwMessage>(
                TwMessageModeSwitch.CreateRequest(FirewallMode.Learning, "pw").CreateResponse(FirewallMode.Learning, "k1")), TwMessageComError.Instance) as TwMessageModeSwitch;
            Assert.AreEqual("k1", modeResp!.AutoLearnKey);
            Assert.IsNull(modeResp.Authorization);
            Assert.IsNull(TwMessageModeSwitch.CreateRequest(FirewallMode.Learning, "pw").AutoLearnKey);
            var unlockResp = SerializationHelper.Deserialize<TwMessage>(SerializationHelper.Serialize<TwMessage>(
                TwMessageUnlock.CreateRequest("pw").CreateResponse("k2")), TwMessageComError.Instance) as TwMessageUnlock;
            Assert.AreEqual("k2", unlockResp!.AutoLearnKey);
            Assert.AreEqual(string.Empty, unlockResp.Password);
            var read = TwMessageReadAutoLearnPrompts.CreateRequest("k3");
            Assert.AreEqual("k3", read.Authorization);
            Assert.IsNull(read.CreateResponse(Array.Empty<AutoLearnCandidate>(), 0).Authorization);

            // A privileged command that is never accepted while locked, and DATABASE_UPDATED keeps its number.
            Assert.IsTrue((int)MessageType.AUTOLEARN_ALLOW > 2047);
            Assert.IsFalse(PasswordLock.IsAllowedWhileLocked(MessageType.AUTOLEARN_ALLOW, FirewallMode.Learning, null, true));
            Assert.AreEqual(2056, (int)MessageType.DATABASE_UPDATED);
        }

        [TestMethod]
        public void AutoLearn_StartsOnlyFromNormal()
        {
            Assert.IsTrue(EclusaServer.CanEnterLearning(FirewallMode.Normal, FirewallMode.Learning));
            Assert.IsTrue(EclusaServer.CanEnterLearning(FirewallMode.Learning, FirewallMode.Learning));
            Assert.IsFalse(EclusaServer.CanEnterLearning(FirewallMode.BlockAll, FirewallMode.Learning), "Would open the existing exceptions.");

            // Other switches are not affected.
            Assert.IsTrue(EclusaServer.CanEnterLearning(FirewallMode.BlockAll, FirewallMode.Normal));
            Assert.IsTrue(EclusaServer.CanEnterLearning(FirewallMode.Learning, FirewallMode.Normal));
            Assert.IsTrue(EclusaServer.CanEnterLearning(FirewallMode.Normal, FirewallMode.BlockAll));
        }

        [TestMethod]
        public void WindowsFirewall_InboundRulesMirrorOnlyWhatEclusaLetsProgramsReceive()
        {
            var id = Guid.NewGuid();
            const string server = @"C:\Apps\Server.exe";
            const string svchost = @"C:\Windows\System32\svchost.exe";
            var rules = new List<RuleDef>
            {
                new(id, FilterGroup.User, "Full access", new ExecutableSubject(server), RuleAction.Allow, RuleDirection.InOut, Protocol.Any, 1),
                new(id, FilterGroup.User, "TCP/UDP Listen Ports", new ServiceSubject(svchost, "TermService"), RuleAction.Allow, RuleDirection.In, Protocol.TcpUdp, 1) { LocalPorts = "3389" },
                new(id, FilterGroup.User, "TCP Listen Ports", new ExecutableSubject("System"), RuleAction.Allow, RuleDirection.In, Protocol.TCP, 1) { LocalPorts = "139, 445" },
                new(id, FilterGroup.User, "ICMP", new ExecutableSubject(server), RuleAction.Allow, RuleDirection.In, Protocol.ICMPv4, 1) { IcmpTypesAndCodes = "8:*" },
                new(id, FilterGroup.User, "App package", new AppContainerSubject("S-1-15-2-1", "App", "Publisher", "Id"), RuleAction.Allow, RuleDirection.InOut, Protocol.TCP, 1) { LocalPorts = "*" },
                new(id, FilterGroup.DefaultAction, "Allow local subnet", GlobalSubject.Instance, RuleAction.Allow, RuleDirection.InOut, Protocol.Any, 1) { RemoteAddresses = RuleDef.LOCALSUBNET_ID },
                // Outbound only, or blocked: nothing to receive.
                new(id, FilterGroup.User, "TCP/UDP Outbound Ports", new ExecutableSubject(@"C:\Apps\Client.exe"), RuleAction.Allow, RuleDirection.Out, Protocol.TcpUdp, 1),
                new(id, FilterGroup.User, "Block", new ExecutableSubject(@"C:\Apps\Bad.exe"), RuleAction.Block, RuleDirection.InOut, Protocol.Any, 1),
            };

            const int any = WindowsFirewall.NET_FW_IP_PROTOCOL_ANY;
            var expected = new HashSet<InboundAllow>
            {
                new(server, null, null, any, null, null),
                new(svchost, "TermService", null, (int)Protocol.TCP, "3389", null),
                new(svchost, "TermService", null, (int)Protocol.UDP, "3389", null),
                new("System", null, null, (int)Protocol.TCP, "139,445", null),
                new(server, null, null, (int)Protocol.ICMPv4, null, null, null, "8:*"),
                new(null, null, "S-1-15-2-1", (int)Protocol.TCP, null, null),
                new(null, null, null, any, null, WindowsFirewall.LOCAL_NETWORK_ADDRESSES),
            };
            var actual = WindowsFirewall.CollectInboundAllows(rules);
            Assert.IsTrue(expected.SetEquals(actual), string.Join("; ", actual));

            var everything = new RuleDef(id, FilterGroup.DefaultAction, "Allow everything", GlobalSubject.Instance, RuleAction.Allow, RuleDirection.InOut, Protocol.Any, 1);
            CollectionAssert.AreEqual(new[] { new InboundAllow(null, null, null, any, null, null) }, new List<InboundAllow>(WindowsFirewall.CollectInboundAllows(new[] { everything })));

            // An exception limited to the local network (file sharing, for one) is limited the same way in Windows
            // Firewall, so the second barrier does not accept from anywhere what Eclusa accepts only from the local
            // network.
            var smb = new RuleDef(id, FilterGroup.User, "TCP Listen Ports", new ExecutableSubject("System"), RuleAction.Allow, RuleDirection.In, Protocol.TCP, 1) { LocalPorts = "445", RemoteAddresses = RuleDef.LOCALSUBNET_ID };
            CollectionAssert.AreEqual(new[] { new InboundAllow("System", null, null, (int)Protocol.TCP, "445", WindowsFirewall.LOCAL_NETWORK_ADDRESSES) }, new List<InboundAllow>(WindowsFirewall.CollectInboundAllows(new[] { smb })));
            var smbClient = new RuleDef(id, FilterGroup.User, "TCP Outbound Ports", new ExecutableSubject("System"), RuleAction.Allow, RuleDirection.Out, Protocol.TCP, 1) { RemotePorts = "445", RemoteAddresses = RuleDef.LOCALSUBNET_ID };
            CollectionAssert.AreEqual(new[] { new OutboundAllow("System", null, null, (int)Protocol.TCP, "445", WindowsFirewall.LOCAL_NETWORK_ADDRESSES) }, new List<OutboundAllow>(WindowsFirewall.CollectOutboundAllows(new[] { smbClient })));

            // A rule's name identifies what it allows, edge traversal included.
            var tcp = new InboundAllow(svchost, "TermService", null, (int)Protocol.TCP, "3389", null);
            var udp = tcp with { Protocol = (int)Protocol.UDP };
            string name = WindowsFirewall.InboundRuleName(tcp, false);
            StringAssert.StartsWith(name, "Eclusa Compat In [");
            Assert.AreEqual("Eclusa Compat In [".Length + 17, name.Length);
            Assert.AreEqual(name, WindowsFirewall.InboundRuleName(tcp with { }, false));
            Assert.AreNotEqual(name, WindowsFirewall.InboundRuleName(udp, false));
            Assert.AreNotEqual(name, WindowsFirewall.InboundRuleName(tcp, true));
            var packageTcp = new InboundAllow(null, null, "S-1-15-2-1", (int)Protocol.TCP, null, null);
            Assert.AreNotEqual(WindowsFirewall.InboundRuleName(packageTcp, false), WindowsFirewall.InboundRuleName(packageTcp with { Protocol = (int)Protocol.UDP }, false), "No program path: the other fields still tell rules apart.");
            Assert.AreNotEqual(WindowsFirewall.InboundRuleName(new InboundAllow(null, null, null, any, null, null), false), WindowsFirewall.InboundRuleName(new InboundAllow(null, null, null, any, null, WindowsFirewall.LOCAL_NETWORK_ADDRESSES), false));
        }

        [TestMethod]
        public void WindowsFirewall_OutboundRulesMirrorOnlyWhatEclusaLetsProgramsSend()
        {
            var id = Guid.NewGuid();
            const string client = @"C:\Apps\Client.exe";
            const string browser = @"C:\Apps\Browser.exe";
            const string svchost = @"C:\Windows\System32\svchost.exe";
            var rules = new List<RuleDef>
            {
                new(id, FilterGroup.User, "Full access", new ExecutableSubject(client), RuleAction.Allow, RuleDirection.InOut, Protocol.Any, 1),
                new(id, FilterGroup.User, "DNS", new ServiceSubject(svchost, "Dnscache"), RuleAction.Allow, RuleDirection.Out, Protocol.TcpUdp, 1) { RemotePorts = "53" },
                new(id, FilterGroup.User, "Web", new ExecutableSubject(browser), RuleAction.Allow, RuleDirection.Out, Protocol.TCP, 1) { RemotePorts = "80, 443", LocalPorts = "1234" },
                new(id, FilterGroup.User, "App package", new AppContainerSubject("S-1-15-2-1", "App", "Publisher", "Id"), RuleAction.Allow, RuleDirection.Out, Protocol.UDP, 1) { RemotePorts = "*" },
                new(id, FilterGroup.DefaultAction, "Allow local subnet", GlobalSubject.Instance, RuleAction.Allow, RuleDirection.InOut, Protocol.Any, 1) { RemoteAddresses = RuleDef.LOCALSUBNET_ID },
                // Inbound only, or blocked: nothing to send.
                new(id, FilterGroup.User, "Listen", new ExecutableSubject(@"C:\Apps\Server.exe"), RuleAction.Allow, RuleDirection.In, Protocol.TCP, 1) { LocalPorts = "8080" },
                new(id, FilterGroup.User, "Block", new ExecutableSubject(@"C:\Apps\Bad.exe"), RuleAction.Block, RuleDirection.InOut, Protocol.Any, 1),
            };

            const int any = WindowsFirewall.NET_FW_IP_PROTOCOL_ANY;
            var expected = new HashSet<OutboundAllow>
            {
                new(client, null, null, any, null, null),
                new(svchost, "Dnscache", null, (int)Protocol.TCP, "53", null),
                new(svchost, "Dnscache", null, (int)Protocol.UDP, "53", null),
                new(browser, null, null, (int)Protocol.TCP, "80,443", null),
                new(null, null, "S-1-15-2-1", (int)Protocol.UDP, null, null),
                new(null, null, null, any, null, WindowsFirewall.LOCAL_NETWORK_ADDRESSES),
            };
            var actual = WindowsFirewall.CollectOutboundAllows(rules);
            Assert.IsTrue(expected.SetEquals(actual), string.Join("; ", actual));

            // Allow outbound mode: every program may send, and nothing may come in.
            var allowOutbound = new RuleDef(id, FilterGroup.DefaultAction, "Allow outbound", GlobalSubject.Instance, RuleAction.Allow, RuleDirection.Out, Protocol.Any, 1);
            CollectionAssert.AreEqual(new[] { new OutboundAllow(null, null, null, any, null, null) }, new List<OutboundAllow>(WindowsFirewall.CollectOutboundAllows(new[] { allowOutbound })));
            Assert.AreEqual(0, WindowsFirewall.CollectInboundAllows(new[] { allowOutbound }).Count);
            Assert.AreEqual(0, WindowsFirewall.CollectOutboundAllows(new[] { rules[5] }).Count, "A listen permission lets nothing out.");

            // An outbound rule's name identifies what it allows and never collides with an inbound rule.
            var dnsTcp = new OutboundAllow(svchost, "Dnscache", null, (int)Protocol.TCP, "53", null);
            string name = WindowsFirewall.OutboundRuleName(dnsTcp);
            StringAssert.StartsWith(name, "Eclusa Compat Out [");
            Assert.AreEqual("Eclusa Compat Out [".Length + 17, name.Length);
            Assert.AreEqual(name, WindowsFirewall.OutboundRuleName(dnsTcp with { }));
            Assert.AreNotEqual(name, WindowsFirewall.OutboundRuleName(dnsTcp with { Protocol = (int)Protocol.UDP }));
            Assert.AreNotEqual(name, WindowsFirewall.OutboundRuleName(dnsTcp with { RemotePorts = "54" }));
            Assert.AreNotEqual(name, WindowsFirewall.OutboundRuleName(dnsTcp with { InterfaceAlias = "vEthernet (WSL)" }));

            // Inbound rule names without an interface stay what earlier versions gave them, so an upgrade keeps those
            // rules instead of recreating them; an interface makes it a different rule.
            var rdp = new InboundAllow(svchost, "TermService", null, (int)Protocol.TCP, "3389", null);
            string key = string.Join("\u001f", new[] { svchost, "TermService", string.Empty, "6", "3389", string.Empty, "noedge" });
            byte[] hash;
            using (var sha = SHA256.Create())
                hash = sha.ComputeHash(Encoding.UTF8.GetBytes(key));
            var legacy = new StringBuilder("Eclusa Compat In [");
            for (int i = 0; i < 8; ++i)
                legacy.Append(hash[i].ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
            legacy.Append(']');
            Assert.AreEqual(legacy.ToString(), WindowsFirewall.InboundRuleName(rdp, false));
            Assert.AreNotEqual(legacy.ToString(), WindowsFirewall.InboundRuleName(rdp with { InterfaceAlias = "vEthernet (WSL)" }, false));
        }

        [TestMethod]
        public void WindowsFirewall_NeverWidensARuleItCannotRepresentAndPutsBackTheDefaultsItReplaced()
        {
            const int tcp = (int)Protocol.TCP;

            // A program path must be absolute ("System" is Windows Firewall's name for the kernel). Anything else cannot be
            // a rule: no rule is added, so Windows Firewall keeps blocking it, rather than a rule for every program.
            var valid = WindowsFirewall.ValidateRuleValues(@"C:\Apps\Client.exe", null, tcp, "80,443,1000-2000");
            Assert.IsNotNull(valid);
            Assert.AreEqual(@"C:\Apps\Client.exe", valid!.Value.Application);
            Assert.AreEqual("80,443,1000-2000", valid.Value.Ports);
            Assert.IsNotNull(WindowsFirewall.ValidateRuleValues("System", null, tcp, "445"));
            Assert.IsNull(WindowsFirewall.ValidateRuleValues("Client.exe", null, tcp, null));
            Assert.IsNull(WindowsFirewall.ValidateRuleValues(@"C:\Apps\bad|name.exe", null, tcp, null));
            Assert.IsNotNull(WindowsFirewall.ValidateRuleValues(null, "S-1-15-2-1", tcp, null));
            Assert.IsNull(WindowsFirewall.ValidateRuleValues(null, "not-a-sid", tcp, null));

            // A port list Windows Firewall would refuse is left out: the rule is broader than Eclusa's own filter,
            // which still limits the ports, never narrower.
            Assert.IsNull(WindowsFirewall.ValidateRuleValues(@"C:\Apps\Client.exe", null, tcp, "443-80")!.Value.Ports);
            Assert.IsNull(WindowsFirewall.ValidateRuleValues(@"C:\Apps\Client.exe", null, tcp, "70000")!.Value.Ports);
            Assert.IsNull(WindowsFirewall.ValidateRuleValues(@"C:\Apps\Client.exe", null, (int)Protocol.ICMPv4, "80")!.Value.Ports);
            Assert.IsTrue(WindowsFirewall.IsValidPortList("53"));
            Assert.IsTrue(WindowsFirewall.IsValidPortList("1-65535"));
            Assert.IsFalse(WindowsFirewall.IsValidPortList(string.Empty));
            Assert.IsFalse(WindowsFirewall.IsValidPortList("80-"));
            Assert.IsFalse(WindowsFirewall.IsValidPortList("1-2-3"));
            Assert.IsFalse(WindowsFirewall.IsValidPortList("http"));

            // Address lists compare the same however Windows Firewall writes them back: order, case, mask or prefix.
            Assert.AreEqual(WindowsFirewall.NormalizeAddressList(WindowsFirewall.LOCAL_NETWORK_ADDRESSES),
                WindowsFirewall.NormalizeAddressList("FF02::/16, fe80::/10,239.0.0.0/255.0.0.0,224.0.0.0/255.255.255.0,169.254.0.0/255.255.0.0,255.255.255.255/255.255.255.255,localsubnet"));
            Assert.AreNotEqual(WindowsFirewall.NormalizeAddressList(WindowsFirewall.LOCAL_NETWORK_ADDRESSES), WindowsFirewall.NormalizeAddressList("LocalSubnet"));
            Assert.AreNotEqual(WindowsFirewall.NormalizeAddressList("10.0.0.0/8"), WindowsFirewall.NormalizeAddressList("10.0.0.0/16"));
            Assert.AreEqual(WindowsFirewall.NormalizeAddressList("10.0.0.1,fe80::1"), WindowsFirewall.NormalizeAddressList("FE80::1-fe80::1,10.0.0.1-10.0.0.1"), "Windows Firewall writes one address as a range.");
            Assert.AreNotEqual(WindowsFirewall.NormalizeAddressList("10.0.0.1"), WindowsFirewall.NormalizeAddressList("10.0.0.1-10.0.0.2"));
            Assert.IsNull(WindowsFirewall.NormalizeAddressList("*"));
            Assert.IsNull(WindowsFirewall.NormalizeAddressList(null));
            Assert.AreEqual("10.0.0.0/255.0.255.0", WindowsFirewall.NormalizeAddressList("10.0.0.0/255.0.255.0"), "A mask with gaps is kept as written.");

            // The default actions found before Eclusa set Block are saved and read back exactly; anything that is not a
            // block (0) or allow (1) action is ignored rather than written back to Windows Firewall.
            var saved = new Dictionary<string, int> { ["Inbound.Domain"] = 0, ["Outbound.Domain"] = 1, ["Outbound.Public"] = 1 };
            CollectionAssert.AreEquivalent(saved, WindowsFirewall.ParseDefaults(WindowsFirewall.FormatDefaults(saved)));
            var parsed = WindowsFirewall.ParseDefaults("Inbound.Private=7\nnonsense\n=1\nOutbound.Private= 1 \r\n");
            Assert.AreEqual(1, parsed.Count);
            Assert.AreEqual(1, parsed["outbound.private"], "Keys compare without case.");
        }

        [TestMethod]
        public void WindowsFirewallProblems_AreDescribedOncePerKind()
        {
            var lines = EclusaController.DescribeWindowsFirewallProblems(new[]
            {
                WindowsFirewall.PROBLEM_PROFILE_OFF + ":Domain",
                WindowsFirewall.PROBLEM_PROFILE_OFF + ":Public",
                WindowsFirewall.PROBLEM_RULES_REJECTED + ":3",
                "SomethingNewer",
            });
            Assert.AreEqual(2, lines.Count, string.Join(" | ", lines));
            Assert.AreEqual(Resources.Messages.FwProblemProfileOff, lines[0]);
            Assert.AreEqual(string.Format(System.Globalization.CultureInfo.CurrentCulture, Resources.Messages.FwProblemRulesRejected, "3"), lines[1]);
            Assert.AreEqual(0, EclusaController.DescribeWindowsFirewallProblems(new List<string>()).Count);
        }

        [TestMethod]
        public void CodeRunnerPrograms_AreNeverAllowedByAutoLearnAndNeedConfirmationElsewhere()
        {
            string sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
            string powershell = Path.Combine(sys32, @"WindowsPowerShell\v1.0\powershell.exe");
            string cmd = Path.Combine(sys32, "cmd.exe");

            Assert.IsTrue(CodeRunnerPrograms.IsKnownFileName(powershell));
            Assert.IsTrue(CodeRunnerPrograms.IsKnownFileName(@"C:\WINDOWS\SYSTEM32\RUNDLL32.EXE"), "Names compare without case.");
            Assert.IsTrue(CodeRunnerPrograms.IsKnownFileName(@"C:\Program Files\Git\mingw64\bin\curl.exe"), "Any location.");
            Assert.IsFalse(CodeRunnerPrograms.IsKnownFileName(@"C:\Apps\Client.exe"));
            Assert.IsFalse(CodeRunnerPrograms.IsKnownFileName(null));
            Assert.IsFalse(CodeRunnerPrograms.IsKnownFileName("bad|path"));

            Assert.IsTrue(CodeRunnerPrograms.IsKnownOriginalName("PowerShell.EXE.MUI"));
            Assert.IsTrue(CodeRunnerPrograms.IsKnownOriginalName("Cmd.Exe.MUI"));
            Assert.IsTrue(CodeRunnerPrograms.IsKnownOriginalName("pwsh.dll"));
            Assert.IsFalse(CodeRunnerPrograms.IsKnownOriginalName("Client.exe"));
            Assert.IsFalse(CodeRunnerPrograms.IsKnownOriginalName(null));

            // Even if a prompt for one got queued, the service refuses its Allow.
            var queue = new AutoLearnSessionQueue();
            queue.SetActive(true);
            Assert.IsTrue(queue.TryEnqueue(new AutoLearnCandidate { AppPath = powershell, Direction = RuleDirection.Out }));
            Assert.IsFalse(EclusaServer.IsValidAutoLearnAllow(TwMessageAutoLearnAllow.CreateRequest(powershell, false,
                new List<FirewallExceptionV3> { new(new ExecutableSubject(powershell), new TcpUdpPolicy { AllowedRemoteTcpConnectPorts = "*" }) }, "key"), queue));

            // Manage warns only for an exception that lets one of them use the network, once per program.
            var allowing = new List<FirewallExceptionV3>
            {
                new(new ExecutableSubject(powershell), new TcpUdpPolicy { AllowedRemoteTcpConnectPorts = "*" }),
                new(new ExecutableSubject(powershell.ToUpperInvariant()), new UnrestrictedPolicy()),
                new(new ExecutableSubject(@"C:\Apps\Client.exe"), new UnrestrictedPolicy()),
            };
            CollectionAssert.AreEqual(new[] { "powershell.exe" }, CodeRunnerPrograms.FindAllowed(allowing).ConvertAll(n => n.ToLowerInvariant()));
            Assert.AreEqual(0, CodeRunnerPrograms.FindAllowed(new[] { new FirewallExceptionV3(new ExecutableSubject(powershell), HardBlockPolicy.Instance) }).Count,
                "A block needs no warning.");

            // A renamed copy is recognised by the original name in its version resource. Checked on the Windows binaries
            // themselves, so that the ".MUI" form of that name is confirmed on a real system.
            string tempDir = Path.Combine(Path.GetTempPath(), "sw-coderunner-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                foreach (string original in new[] { cmd, powershell })
                {
                    if (!File.Exists(original))
                        Assert.Inconclusive("Needs Windows: " + original);
                    string renamed = Path.Combine(tempDir, "notepad-" + Path.GetFileNameWithoutExtension(original) + ".exe");
                    File.Copy(original, renamed);
                    Assert.IsFalse(CodeRunnerPrograms.IsKnownFileName(renamed));
                    Assert.IsTrue(CodeRunnerPrograms.Is(renamed), "Renamed copy of " + original + " not recognised; OriginalFilename = "
                        + System.Diagnostics.FileVersionInfo.GetVersionInfo(renamed).OriginalFilename);
                }
                Assert.IsFalse(CodeRunnerPrograms.Is(Path.Combine(tempDir, "missing.exe")));
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [TestMethod]
        public void ExecutablePins_PinOnlyAllowingUserWritableExecutablesAndKeepExistingPins()
        {
            const string userApp = @"C:\Users\alice\AppData\Local\Tool\tool.exe";
            const string programApp = @"C:\Program Files\Tool\tool.exe";
            var computed = new List<string>();
            bool IsWritable(string p) => p.StartsWith(@"C:\Users\", StringComparison.OrdinalIgnoreCase);
            ExecutablePin Compute(string p) { computed.Add(p); return new ExecutablePin { Path = p, Sha256 = "AA" }; }
            FirewallExceptionV3 Allow(string p) => new(new ExecutableSubject(p), new TcpUdpPolicy { AllowedRemoteTcpConnectPorts = "*" });

            var user = Allow(userApp);
            var program = Allow(programApp);
            var block = new FirewallExceptionV3(new ExecutableSubject(userApp), HardBlockPolicy.Instance) { Pin = new ExecutablePin { Path = userApp, Sha256 = "BB" } };
            var service = new FirewallExceptionV3(new ServiceSubject(@"C:\Windows\System32\svchost.exe", "wuauserv"), new TcpUdpPolicy(true));
            var list = new List<FirewallExceptionV3> { user, program, block, service };

            Assert.IsTrue(ExecutablePins.EnsurePins(list, IsWritable, (p, _) => Compute(p)));
            Assert.AreEqual("AA", user.Pin?.Sha256, "An allowing exception in a user folder is pinned.");
            Assert.IsNull(program.Pin, "Program Files needs no pin.");
            Assert.IsNull(block.Pin, "A block needs no pin.");
            Assert.IsNull(service.Pin);
            CollectionAssert.AreEqual(new[] { userApp }, computed);

            // An existing pin for the same path is kept, even though the file may have changed: that is what it guards.
            computed.Clear();
            Assert.IsFalse(ExecutablePins.EnsurePins(list, IsWritable, (p, _) => Compute(p)));
            Assert.AreEqual(0, computed.Count);

            // A pin taken for another path (the exception's file was changed in Manage) is taken again.
            user.Subject = new ExecutableSubject(@"C:\Users\alice\Downloads\other.exe");
            Assert.IsTrue(ExecutablePins.EnsurePins(list, IsWritable, (p, _) => Compute(p)));
            Assert.AreEqual(@"C:\Users\alice\Downloads\other.exe", user.Pin?.Path);
            program.Pin = new ExecutablePin { Path = @"C:\Users\old.exe", Sha256 = "CC" };
            Assert.IsTrue(ExecutablePins.EnsurePins(list, IsWritable, (p, _) => Compute(p)));
            Assert.IsNull(program.Pin, "A stale pin on a path that needs none is dropped.");

            // Pins from a controller are kept only if the service already has that same pin.
            var known = new List<FirewallExceptionV3> { user };
            var edited = Utils.DeepClone(user);
            var forged = Allow(userApp);
            forged.Pin = new ExecutablePin { Path = userApp, Signer = "CN=Attacker" };
            ExecutablePins.SanitizeIncoming(new[] { edited, forged }, known);
            Assert.IsTrue(user.Pin!.IsSameAs(edited.Pin), "An edited exception keeps its pin.");
            Assert.IsNull(forged.Pin, "A pin the service did not take is dropped.");

            // The pin travels with the configuration, and the changed programs with the state.
            var roundTripped = SerializationHelper.Deserialize(SerializationHelper.Serialize(user), Allow(programApp));
            Assert.IsTrue(user.Pin.IsSameAs(roundTripped.Pin));
            var state = new ServerState { ChangedExecutables = new List<string> { userApp } };
            CollectionAssert.AreEqual(new[] { userApp }, SerializationHelper.Deserialize(SerializationHelper.Serialize(state), new ServerState()).ChangedExecutables);
        }

        [TestMethod]
        public void ExecutablePins_UserFoldersAreWritableSystemFoldersAreNotAndAChangedFileNoLongerMatches()
        {
            string sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
            string kernel32 = Path.Combine(sys32, "kernel32.dll");
            if (!File.Exists(kernel32))
                Assert.Inconclusive("Needs Windows.");

            Assert.IsFalse(ExecutablePins.IsUserWritable(kernel32), "System32 is writable only by TrustedInstaller and administrators.");

            string tempDir = Path.Combine(Path.GetTempPath(), "sw-pin-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                string tool = Path.Combine(tempDir, "tool.exe");
                File.WriteAllBytes(tool, Encoding.ASCII.GetBytes("not a signed program"));
                Assert.IsTrue(ExecutablePins.IsUserWritable(tool), "A file in the user's temp folder can be replaced by the user.");

                ExecutablePin pin = ExecutablePins.Compute(tool);
                Assert.IsNull(pin.Signer);
                Assert.IsNotNull(pin.Sha256, "An unsigned file is pinned by its hash.");
                Assert.IsTrue(ExecutablePins.Matches(pin, tool));

                File.WriteAllBytes(tool, Encoding.ASCII.GetBytes("a replaced program!!"));
                Assert.IsFalse(ExecutablePins.Matches(pin, tool), "A replaced file no longer matches.");
                File.Delete(tool);
                Assert.IsFalse(ExecutablePins.Matches(pin, tool));

                ExecutablePin missing = ExecutablePins.Compute(tool);
                Assert.IsNull(missing.Signer);
                Assert.IsNull(missing.Sha256, "A file missing when pinned matches nothing that appears there later.");
                File.WriteAllBytes(tool, new byte[] { 1, 2, 3 });
                Assert.IsFalse(ExecutablePins.Matches(missing, tool));
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [TestMethod]
        public void ExecutablePins_ASignedFileIsPinnedToItsSignerAndATamperedCopyNoLongerMatches()
        {
            string signed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"dotnet\dotnet.exe");
            if (!File.Exists(signed) || (ExecutablePins.GetValidSigner(signed) is null))
                Assert.Inconclusive("Needs a validly signed dotnet.exe: " + signed);

            string tempDir = Path.Combine(Path.GetTempPath(), "sw-pin-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            try
            {
                string copy = Path.Combine(tempDir, "app.exe");
                File.Copy(signed, copy);
                ExecutablePin pin = ExecutablePins.Compute(copy);
                Assert.AreEqual(ExecutablePins.GetValidSigner(signed), pin.Signer, "A signed file is pinned by its signer, so signed updates keep it.");
                Assert.IsNull(pin.Sha256);
                Assert.IsTrue(ExecutablePins.Matches(pin, copy));

                // Flip one byte inside the signed headers: the signature no longer verifies.
                byte[] bytes = File.ReadAllBytes(copy);
                bytes[0x300] ^= 0xFF;
                File.WriteAllBytes(copy, bytes);
                Assert.IsFalse(ExecutablePins.Matches(pin, copy), "A tampered copy no longer matches its signer pin.");
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }

        [TestMethod]
        public void ServerConfiguration_BootTimeFiltering_OnByDefaultAndAnExplicitOffSurvives()
        {
            var cfg = new ServerConfiguration { ActiveProfileName = "Default" };
            Assert.IsTrue(cfg.EnableBootTimeFiltering, "Boot-time filtering must be on for new configurations.");

            // A user who turned it off keeps it off: the value is written even when false.
            cfg.EnableBootTimeFiltering = false;
            byte[] saved = SerializationHelper.Serialize(cfg);
            var json = System.Text.Json.Nodes.JsonNode.Parse(saved)!.AsObject();
            Assert.IsTrue(json.ContainsKey(nameof(ServerConfiguration.EnableBootTimeFiltering)), "An explicit off must be saved.");
            Assert.IsFalse(SerializationHelper.Deserialize(saved, new ServerConfiguration()).EnableBootTimeFiltering);
        }

        [TestMethod]
        public void ExplicitConsent_AnAllowedUnknownApplicationOnlyConnectsOutAndNothingIsAllowedByItself()
        {
            static void AssertOutboundOnly(ExceptionPolicy policy, string what)
            {
                Assert.IsInstanceOfType(policy, typeof(TcpUdpPolicy), what);
                var p = (TcpUdpPolicy)policy;
                Assert.AreEqual("*", p.AllowedRemoteTcpConnectPorts, what);
                Assert.AreEqual("*", p.AllowedRemoteUdpConnectPorts, what);
                Assert.IsTrue(string.IsNullOrEmpty(p.AllowedLocalTcpListenerPorts) && string.IsNullOrEmpty(p.AllowedLocalUdpListenerPorts), what + " must not listen.");
            }

            // Tray, Manage and drag-and-drop: an application the database does not know.
            var db = new DatabaseClasses.AppDatabase();
            List<FirewallExceptionV3> unknown = db.GetExceptionsForApp(new ExecutableSubject(@"C:\Tools\unknown-app.exe"), false, out DatabaseClasses.Application? app);
            Assert.IsNull(app);
            Assert.AreEqual(1, unknown.Count);
            AssertOutboundOnly(unknown[0].Policy, "Unknown executable");

            // Manage > Add application starts from the same default, and so does a database entry without a policy.
            AssertOutboundOnly(FirewallExceptionV3.Default.Policy, "Manage default");
            AssertOutboundOnly(new DatabaseClasses.SubjectIdentity(GlobalSubject.Instance).Policy, "Database default");

            // /autowhitelist no longer allows anything: it is accepted and ignored.
            string[] args = { "/autowhitelist", "/startup" };
            var cli = new ControllerCliArgs();
            cli.Parse(ref args);
            Assert.IsTrue(cli.Startup.Value);
            Assert.AreEqual(0, args.Length, "The retired switch must be consumed, not passed on.");
        }

        [TestMethod]
        public void ServerConfiguration_Upgrade_TurnsOffFormerDefaultsOnceAndKeepsLaterChoices()
        {
            // A version 1 configuration, as every earlier version saved it: the version is always written.
            var old = new ServerConfiguration { ActiveProfileName = "Default", ConfigVersion = 1 };
            old.ActiveProfile.SpecialExceptions.AddRange(new[] { "Windows_Update", "Windows_Network_Discovery", "windows_store_update", "VPN_PPTP" });
            byte[] saved = SerializationHelper.Serialize(old);
            var json = System.Text.Json.Nodes.JsonNode.Parse(saved)!.AsObject();
            Assert.IsTrue(json.ContainsKey(nameof(ServerConfiguration.ConfigVersion)), "The version must always be saved.");

            ServerConfiguration loaded = SerializationHelper.Deserialize(saved, new ServerConfiguration());
            List<string> retired = loaded.UpgradeToCurrentVersion().RetiredSpecialExceptions;
            CollectionAssert.AreEquivalent(new[] { "Windows_Network_Discovery", "Windows_Store_Update" }, retired);
            CollectionAssert.AreEquivalent(new[] { "Windows_Update", "VPN_PPTP" }, loaded.ActiveProfile.SpecialExceptions,
                "Only the former defaults go; what the user turned on stays.");
            Assert.AreEqual(ServerConfiguration.CurrentConfigVersion, loaded.ConfigVersion);

            // Turned on again by the user after the upgrade: stays on.
            loaded.ActiveProfile.SpecialExceptions.Add("Windows_Network_Discovery");
            ServerConfiguration again = SerializationHelper.Deserialize(SerializationHelper.Serialize(loaded), new ServerConfiguration());
            Assert.IsTrue(again.UpgradeToCurrentVersion().IsEmpty);
            CollectionAssert.Contains(again.ActiveProfile.SpecialExceptions, "Windows_Network_Discovery");

            // A new configuration is current and has nothing to upgrade.
            Assert.AreEqual(ServerConfiguration.CurrentConfigVersion, new ServerConfiguration().ConfigVersion);
        }
        [TestMethod]
        public void PasswordLock_WithoutAPasswordOnlyRequestsThatCannotOpenAccessPass()
        {
            // Setting the first password and stopping the service: administrators only.
            Assert.IsTrue(PasswordLock.IsAllowedWithoutPassword(MessageType.SET_PASSPHRASE, FirewallMode.Normal, null, true));
            // The first password no longer needs an administrator by itself: EclusaServer.RequiresAdministrator decides (Phase3HardeningTests).
            Assert.IsTrue(PasswordLock.IsAllowedWithoutPassword(MessageType.SET_PASSPHRASE, FirewallMode.Normal, null, false));
            Assert.IsTrue(PasswordLock.IsAllowedWithoutPassword(MessageType.STOP_SERVICE, FirewallMode.Normal, null, true));
            Assert.IsFalse(PasswordLock.IsAllowedWithoutPassword(MessageType.STOP_SERVICE, FirewallMode.Normal, null, false));
            Assert.IsTrue(PasswordLock.IsAllowedWithoutPassword(MessageType.LOCK, FirewallMode.Normal, null, false));

            // Nothing that could open access, not even for an administrator.
            Assert.IsFalse(PasswordLock.IsAllowedWithoutPassword(MessageType.PUT_SETTINGS, FirewallMode.Normal, null, true));
            Assert.IsFalse(PasswordLock.IsAllowedWithoutPassword(MessageType.AUTOLEARN_ALLOW, FirewallMode.Learning, null, true));
            Assert.IsFalse(PasswordLock.IsAllowedWithoutPassword(MessageType.MODE_SWITCH, FirewallMode.Normal, FirewallMode.Learning, true));
#pragma warning disable CS0618 // the retired modes are refused, and need the password like any opening switch
            Assert.IsFalse(PasswordLock.IsAllowedWithoutPassword(MessageType.MODE_SWITCH, FirewallMode.Normal, FirewallMode.AllowOutgoing, true));
            Assert.IsFalse(PasswordLock.IsAllowedWithoutPassword(MessageType.MODE_SWITCH, FirewallMode.Normal, FirewallMode.Disabled, true));
#pragma warning restore CS0618
            Assert.IsFalse(PasswordLock.IsAllowedWithoutPassword(MessageType.MODE_SWITCH, FirewallMode.BlockAll, FirewallMode.Normal, true));

            // Mode switches that can only restrict.
            Assert.IsTrue(PasswordLock.IsAllowedWithoutPassword(MessageType.MODE_SWITCH, FirewallMode.Normal, FirewallMode.BlockAll, false));
            Assert.IsTrue(PasswordLock.IsAllowedWithoutPassword(MessageType.MODE_SWITCH, FirewallMode.Learning, FirewallMode.BlockAll, false));
            Assert.IsTrue(PasswordLock.IsAllowedWithoutPassword(MessageType.MODE_SWITCH, FirewallMode.BlockAll, FirewallMode.BlockAll, false));
            Assert.IsTrue(PasswordLock.IsAllowedWithoutPassword(MessageType.MODE_SWITCH, FirewallMode.Learning, FirewallMode.Normal, false));
            Assert.IsFalse(PasswordLock.IsAllowedWithoutPassword(MessageType.MODE_SWITCH, FirewallMode.Normal, null, false));
        }

        [TestMethod]
        public void SelfUpdateRule_MatchesOnlyTheAdministratorsGroupAndSurvivesRuleCopies()
        {
            // BUILTIN\Administrators: enabled for LocalSystem and elevated administrators, deny-only or absent otherwise.
            Assert.AreEqual("S-1-5-32-544", EclusaServer.ADMINISTRATORS_GROUP_SID);
            Assert.AreEqual(new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null).Value,
                EclusaServer.ADMINISTRATORS_GROUP_SID);

            var rule = new RuleDef(EclusaServer.SELF_UPDATE_RULE_ID, FilterGroup.User, "TCP/UDP Outbound Ports",
                new ExecutableSubject(@"C:\Program Files\Eclusa\Eclusa.exe"), RuleAction.Allow, RuleDirection.Out, Protocol.TCP, 0)
            {
                RemotePorts = "443",
                LocalUserSid = EclusaServer.ADMINISTRATORS_GROUP_SID
            };
            Assert.AreEqual(EclusaServer.ADMINISTRATORS_GROUP_SID, rule.ShallowCopy().LocalUserSid);

            // The WFP condition the rule becomes: the process token must hold the group (FWPM_CONDITION_ALE_USER_ID).
            using var condition = new Eclusa.Windows.WFP.UserIdFilterCondition(EclusaServer.ADMINISTRATORS_GROUP_SID, Eclusa.Windows.WFP.RemoteOrLocal.Local);
            Assert.AreEqual(Eclusa.Windows.WFP.ConditionKeys.FWPM_CONDITION_ALE_USER_ID, condition.FieldKey);
        }
        [TestMethod]
        public void ForwardedTraffic_IsBlockedUnlessASpecialExceptionAllowsItAndBlockAllAlwaysBlocksIt()
        {
            // Nothing forwarded passes by default, in Normal and AutoLearn alike.
            foreach (var mode in new[] { FirewallMode.Normal, FirewallMode.Learning })
            {
                Assert.AreEqual(EclusaServer.ForwardingPolicy.Blocked, EclusaServer.GetForwardingPolicy(mode, false, false), mode.ToString());
                Assert.AreEqual(EclusaServer.ForwardingPolicy.WslOnly, EclusaServer.GetForwardingPolicy(mode, false, true), mode.ToString());
                Assert.AreEqual(EclusaServer.ForwardingPolicy.Allowed, EclusaServer.GetForwardingPolicy(mode, true, true), mode.ToString());
            }
            Assert.AreEqual(EclusaServer.ForwardingPolicy.Blocked, EclusaServer.GetForwardingPolicy(FirewallMode.BlockAll, true, true));

            // WSL 2 in the Hyper-V firewall follows the WSL 2 special exception.
            Assert.IsTrue(HyperVFirewall.ShouldBlockWsl(FirewallMode.Normal, false));
            Assert.IsTrue(HyperVFirewall.ShouldBlockWsl(FirewallMode.Learning, false));
            Assert.IsFalse(HyperVFirewall.ShouldBlockWsl(FirewallMode.Normal, true));
            Assert.IsTrue(HyperVFirewall.ShouldBlockWsl(FirewallMode.BlockAll, true));

            string block = HyperVFirewall.BuildScript(true);
            StringAssert.Contains(block, "Set-NetFirewallHyperVVMSetting -Name '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -DefaultInboundAction Block -DefaultOutboundAction Block");
            StringAssert.Contains(block, "New-NetFirewallHyperVVMSetting -Name '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -DefaultInboundAction Block -DefaultOutboundAction Block", "Blocked before WSL is installed, too.");
            StringAssert.Contains(HyperVFirewall.BuildScript(false), "-DefaultInboundAction NotConfigured -DefaultOutboundAction NotConfigured");
            Assert.IsFalse(HyperVFirewall.BuildScript(false).Contains("New-NetFirewall"), "Undoing the block creates nothing.");
            // The script travels inside a double-quoted -Command argument.
            Assert.IsFalse(block.Contains("\""));
        }
    }
}

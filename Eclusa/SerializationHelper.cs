using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Microsoft.Win32.SafeHandles;
using Eclusa.Utilities;

namespace Eclusa
{
    public interface ISerializable<T>
    {
        public JsonTypeInfo<T> GetJsonTypeInfo();
    }

    [JsonSourceGenerationOptions(
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        GenerationMode = JsonSourceGenerationMode.Default,
        IgnoreReadOnlyFields = false,
        IgnoreReadOnlyProperties = false,
        IncludeFields = true,
        PropertyNamingPolicy = JsonKnownNamingPolicy.Unspecified,
        WriteIndented = true
        )]
    [JsonSerializable(typeof(PipeMessage))]
    [JsonSerializable(typeof(PipeMessageGetSettings))]
    [JsonSerializable(typeof(PipeMessagePutSettings))]
    [JsonSerializable(typeof(PipeMessageComError))]
    [JsonSerializable(typeof(PipeMessageError))]
    [JsonSerializable(typeof(PipeMessageLocked))]
    [JsonSerializable(typeof(PipeMessageGetProcessPath))]
    [JsonSerializable(typeof(PipeMessageReadFwLog))]
    [JsonSerializable(typeof(PipeMessageReadAutoLearnPrompts))]
    [JsonSerializable(typeof(AutoLearnCandidate))]
    [JsonSerializable(typeof(AutoLearnCandidate[]))]
    [JsonSerializable(typeof(PipeMessageIsLocked))]
    [JsonSerializable(typeof(PipeMessageUnlock))]
    [JsonSerializable(typeof(PipeMessageModeSwitch))]
    [JsonSerializable(typeof(PipeMessageSetPassword))]
    [JsonSerializable(typeof(PipeMessageResetPassword))]
    [JsonSerializable(typeof(PipeMessageReleaseKey))]
    [JsonSerializable(typeof(PipeMessageAddExceptions))]
    [JsonSerializable(typeof(PipeMessageAutoLearnAllow))]
    [JsonSerializable(typeof(PipeMessageSimple))]
    [JsonSerializable(typeof(PipeMessageApplyDatabaseUpdate))]
    [JsonSerializable(typeof(PipeMessageQueueWildcardScan))]
    [JsonSerializable(typeof(PipeMessageDisplayPowerEvent))]
    [JsonSerializable(typeof(GlobalSubject))]
    [JsonSerializable(typeof(AppContainerSubject))]
    [JsonSerializable(typeof(ExecutableSubject))]
    [JsonSerializable(typeof(ServiceSubject))]
    [JsonSerializable(typeof(HardBlockPolicy))]
    [JsonSerializable(typeof(UnrestrictedPolicy))]
    [JsonSerializable(typeof(TcpUdpPolicy))]
    [JsonSerializable(typeof(RuleListPolicy))]
    [JsonSerializable(typeof(FirewallExceptionV3))]
    [JsonSerializable(typeof(ServerConfiguration))]
    [JsonSerializable(typeof(ControllerSettings))]
    [JsonSerializable(typeof(UpdateDescriptor))]
    [JsonSerializable(typeof(ConfigContainer))]
    [JsonSerializable(typeof(ServerState))]
    [JsonSerializable(typeof(DatabaseClasses.SubjectIdentity))]
    [JsonSerializable(typeof(DatabaseClasses.Application))]
    [JsonSerializable(typeof(DatabaseClasses.AppDatabase))]
    internal partial class SourceGenerationContext : JsonSerializerContext
    {
    }

    public static class SerializationHelper
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CancelIoEx(SafePipeHandle hFile, IntPtr lpOverlapped);

        public static byte[] Serialize<T>(T obj) where T : ISerializable<T>
        {
            return JsonSerializer.SerializeToUtf8Bytes(obj, obj.GetJsonTypeInfo());
        }

        public static void Serialize<T>(Stream stream, T obj) where T : ISerializable<T>
        {
            JsonSerializer.Serialize(stream, obj, obj.GetJsonTypeInfo());
        }

        public static T Deserialize<T>(byte[] utf8bytes, T defInstance) where T : ISerializable<T>
        {
            return JsonSerializer.Deserialize(utf8bytes, defInstance.GetJsonTypeInfo()) ?? throw new NullResultExceptions(nameof(JsonSerializer.Deserialize));
        }

        public static T Deserialize<T>(Stream stream, T defInstance) where T : ISerializable<T>
        {
            return JsonSerializer.Deserialize(stream, defInstance.GetJsonTypeInfo()) ?? throw new NullResultExceptions(nameof(JsonSerializer.Deserialize));
        }

        public static void SerializeToPipe<T>(PipeStream pipe, T obj) where T : ISerializable<T>
        {
            // Pipe might be message-based, so we want to make sure the whole serialized object
            // gets written to the pipe in a single write. To ensure this, we serialize to a
            // byte-array first.

            var utf8Bytes = Serialize(obj);
            pipe.Write(utf8Bytes, 0, utf8Bytes.Length);
            pipe.Flush();
        }

        // 16 MiB cap prevents local IPC clients from exhausting memory in the SYSTEM service.
        private const int MAX_PIPE_MESSAGE_BYTES = 16 * 1024 * 1024;

        public static T DeserializeFromPipe<T>(PipeStream pipe, int timeout_ms, T defInstance) where T : ISerializable<T>
        {
            bool pipeClosed = false;
            Exception? readError = null;
            var buf = new byte[4 * 1024];

            using var memoryStream = new MemoryStream();
            var readDone = new System.Threading.ManualResetEventSlim(false);
            bool callbackPending = false;

            try
            {
                do
                {
                    int len = 0;
                    readDone.Reset();
                    callbackPending = true;
                    pipe.BeginRead(buf, 0, buf.Length, delegate (IAsyncResult r)
                    {
                        try
                        {
                            len = pipe.EndRead(r);
                            if (len == 0)
                                pipeClosed = true;
                        }
                        catch (Exception ex)
                        {
                            readError = ex;
                        }
                        finally
                        {
                            try
                            {
                                readDone.Set();
                            }
                            catch (ObjectDisposedException)
                            {
                            }
                        }
                    }, null);

                    if (!readDone.Wait(timeout_ms))
                    {
                        try
                        {
                            if (!pipe.SafePipeHandle.IsInvalid && !pipe.SafePipeHandle.IsClosed)
                            {
                                _ = CancelIoEx(pipe.SafePipeHandle, IntPtr.Zero);
                            }
                        }
                        catch
                        {
                        }

                        // Wait briefly for the aborted overlapped read callback to complete EndRead and release buf/readDone.
                        callbackPending = !readDone.Wait(2000);
                        throw new TimeoutException("Timeout while waiting for answer from service.");
                    }

                    callbackPending = false;

                    if (readError is not null)
                        throw new IOException("Pipe read failed.", readError);

                    if (pipeClosed)
                        throw new IOException("Pipe closed.");

                    if (memoryStream.Length + len > MAX_PIPE_MESSAGE_BYTES)
                        throw new InvalidDataException($"IPC message exceeded maximum allowed size of {MAX_PIPE_MESSAGE_BYTES} bytes.");

                    memoryStream.Write(buf, 0, len);
                    timeout_ms = 1000;
                } while (!pipe.IsMessageComplete);

                memoryStream.Flush();
                memoryStream.Position = 0;

                return Deserialize(memoryStream, defInstance);
            }
            finally
            {
                if (!callbackPending)
                {
                    readDone.Dispose();
                }
            }
        }

        public static T DeserializeFromFile<T>(string filepath, T defInstance) where T : ISerializable<T>
        {
            using var stream = new FileStream(filepath, FileMode.Open, FileAccess.Read);
            return Deserialize(stream, defInstance);
        }

        public static void SerializeToFile<T>(T obj, string filepath) where T : ISerializable<T>
        {
            using var fileUpdater = new AtomicFileUpdater(filepath);
            using (var stream = new FileStream(fileUpdater.TemporaryFilePath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                Serialize(stream, obj);
            }
            fileUpdater.Commit();
        }

        // 6-byte magic header ("SWDP01") identifying machine-bound Windows DPAPI configuration files.
        private static readonly byte[] DPAPI_MAGIC = new byte[] { (byte)'S', (byte)'W', (byte)'D', (byte)'P', (byte)'0', (byte)'1' };

        private static bool HasDpapiHeader(byte[] data)
        {
            if (data.Length <= DPAPI_MAGIC.Length)
                return false;

            for (int i = 0; i < DPAPI_MAGIC.Length; ++i)
            {
                if (data[i] != DPAPI_MAGIC[i])
                    return false;
            }
            return true;
        }

        public static void SerializeToDpapiFile<T>(T obj, string filePath, byte[] entropy) where T : ISerializable<T>
        {
            byte[] plainBytes = Serialize(obj);
            byte[] protectedBytes = ProtectedData.Protect(plainBytes, entropy, DataProtectionScope.LocalMachine);

            using var fileUpdater = new AtomicFileUpdater(filePath);
            using (var fs = new FileStream(fileUpdater.TemporaryFilePath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(DPAPI_MAGIC, 0, DPAPI_MAGIC.Length);
                fs.Write(protectedBytes, 0, protectedBytes.Length);
            }
            fileUpdater.Commit();
        }

        public static T DeserializeFromDpapiFile<T>(string filePath, byte[] entropy, string legacyKey, string legacyIv, T defInst) where T : ISerializable<T>
        {
            byte[] fileBytes = File.ReadAllBytes(filePath);
            if (HasDpapiHeader(fileBytes))
            {
                byte[] protectedBytes = new byte[fileBytes.Length - DPAPI_MAGIC.Length];
                Buffer.BlockCopy(fileBytes, DPAPI_MAGIC.Length, protectedBytes, 0, protectedBytes.Length);
                byte[] plainBytes = ProtectedData.Unprotect(protectedBytes, entropy, DataProtectionScope.LocalMachine);
                return Deserialize(plainBytes, defInst);
            }

            // Automatically migrate legacy AES-obfuscated JSON server configuration to machine-bound DPAPI
            T migrated = DeserializeFromEncryptedFile(filePath, legacyKey, legacyIv, defInst);
            try
            {
                SerializeToDpapiFile(migrated, filePath, entropy);
            }
            catch
            {
                // Ignore if source is on a read-only path; caller still receives deserialized config
            }
            return migrated;
        }

        public static T DeserializeFromEncryptedFile<T>(string filepath, string key, string iv, T defInst) where T : ISerializable<T>
        {
            using var symmetricKey = new AesCryptoServiceProvider();
            symmetricKey.Mode = CipherMode.CBC;
            symmetricKey.Key = Encoding.ASCII.GetBytes(key);
            symmetricKey.IV = Encoding.ASCII.GetBytes(iv);

            using var fs = new FileStream(filepath, FileMode.Open, FileAccess.Read);
            using var cryptoStream = new CryptoStream(fs, symmetricKey.CreateDecryptor(), CryptoStreamMode.Read);
            return Deserialize<T>(cryptoStream, defInst);
        }
    }
}

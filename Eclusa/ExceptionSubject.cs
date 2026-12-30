using System;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Eclusa.Windows;
using Eclusa.Parser;

namespace Eclusa
{
    public class ExceptionSubjectConverter : PolymorphicJsonConverter<ExceptionSubject>
    {
        public override string DiscriminatorPropertyName => "SubjectType";

        public override ExceptionSubject? DeserializeDerived(ref Utf8JsonReader reader, int discriminator)
        {
            var ret = (SubjectType)discriminator switch
            {
                SubjectType.Global => (ExceptionSubject?)JsonSerializer.Deserialize<GlobalSubject>(ref reader, SourceGenerationContext.Default.GlobalSubject),
                SubjectType.AppContainer => (ExceptionSubject?)JsonSerializer.Deserialize<AppContainerSubject>(ref reader, SourceGenerationContext.Default.AppContainerSubject),
                SubjectType.Executable => (ExceptionSubject?)JsonSerializer.Deserialize<ExecutableSubject>(ref reader, SourceGenerationContext.Default.ExecutableSubject),
                SubjectType.Service => (ExceptionSubject?)JsonSerializer.Deserialize<ServiceSubject>(ref reader, SourceGenerationContext.Default.ServiceSubject),
                _ => throw new JsonException($"Tried to deserialize unsupported type with discriminator {(SubjectType)discriminator}."),
            };
            return ret;
        }

        public override void SerializeDerived(Utf8JsonWriter writer, ExceptionSubject value, JsonSerializerOptions options)
        {
            switch (value)
            {
                case GlobalSubject typedVal:
                    JsonSerializer.Serialize<GlobalSubject>(writer, typedVal, SourceGenerationContext.Default.GlobalSubject); break;
                case AppContainerSubject typedVal:
                    JsonSerializer.Serialize<AppContainerSubject>(writer, typedVal, SourceGenerationContext.Default.AppContainerSubject); break;
                case ServiceSubject typedVal:
                    JsonSerializer.Serialize<ServiceSubject>(writer, typedVal, SourceGenerationContext.Default.ServiceSubject); break;
                case ExecutableSubject typedVal:
                    JsonSerializer.Serialize<ExecutableSubject>(writer, typedVal, SourceGenerationContext.Default.ExecutableSubject); break;
                default:
                    throw new JsonException($"Tried to serialize unsupported type {value.GetType()}.");
            }
        }
    }

    public enum SubjectType
    {
        Invalid,
        Global,
        Executable,
        Service,
        AppContainer
    }

    // -----------------------------------------------------------------------

    [JsonConverter(typeof(ExceptionSubjectConverter))]
    public abstract class ExceptionSubject : IEquatable<ExceptionSubject>
    {
        [JsonPropertyOrder(-1)]
        public abstract SubjectType SubjectType { get; }

        /// <summary>
        /// Whether an exception for this subject is for particular programs: a service with its program, a program file,
        /// or an app package by its package SID. A global subject, or one without them, would make its rules apply to
        /// every program, which no user exception may do. Checked, not thrown, so that one bad entry does not make a
        /// saved configuration unreadable.
        /// </summary>
        internal static bool NamesProgram(ExceptionSubject? subject)
        {
            return subject switch
            {
                // The service's SID scopes it: a service whose image path cannot be read (the Services list gives it an
                // empty path) still names one program. A path that is there must name a file.
                ServiceSubject service => IsProgramPath(service.ServiceName) && IsNoneOrProgramPath(service.ExecutablePath),
                ExecutableSubject exe => IsProgramPath(exe.ExecutablePath),
                AppContainerSubject package => AppContainerSubject.IsPackageSid(package.Sid),
                _ => false,
            };
        }

        internal static bool IsProgramPath(string? path)
        {
            return !string.IsNullOrWhiteSpace(path) && (path!.Trim() != "*");
        }

        internal static bool IsNoneOrProgramPath(string? path)
        {
            return string.IsNullOrEmpty(path) || IsProgramPath(path);
        }

        public abstract bool Equals(ExceptionSubject other);

        public override bool Equals(object obj)
        {
            if (obj == null)
                return false;

            if (obj is ExceptionSubject other)
                return Equals(other);
            else
                return false;
        }

        public override int GetHashCode()
        {
            throw new NotImplementedException();
        }

        public static ExceptionSubject Construct(string arg1, string? arg2 = null)
        {
            if (string.IsNullOrEmpty(arg1))
                throw new ArgumentException($"Argument {nameof(arg1)} may not be null or empty.");

            // Try GlobalSubject
            if (arg1.Equals("*"))
            {
                if (!string.IsNullOrEmpty(arg2))
                    throw new ArgumentException($"Argument {nameof(arg2)} may not be null or empty if {nameof(arg1)} is a wildcard.");
                return GlobalSubject.Instance;
            }

            // Try ExecutableSubject
            if (string.IsNullOrEmpty(arg2))
            {
                return new ExecutableSubject(arg1);
            }

            // Try ServiceSubject
            return new ServiceSubject(arg1, arg2!);
        }
    }

    // -----------------------------------------------------------------------

    public class InvalidSubject : ExceptionSubject
    {
        public static InvalidSubject Instance { get; } = new InvalidSubject();

        public override SubjectType SubjectType
        {
            get
            {
                return SubjectType.Invalid;
            }
        }

        public override bool Equals(ExceptionSubject other)
        {
            if (other is null)
                return false;

            return (other is InvalidSubject);
        }

        public override int GetHashCode()
        {
            return this.GetType().GetHashCode();
        }

        public override string ToString()
        {
            return "Invalid";
        }
    }

    // -----------------------------------------------------------------------

    public class GlobalSubject : ExceptionSubject
    {
        public static GlobalSubject Instance { get; } = new GlobalSubject();

        public override SubjectType SubjectType
        {
            get
            {
                return SubjectType.Global;
            }
        }

        public override bool Equals(ExceptionSubject other)
        {
            if (other is null)
                return false;

            return (other is GlobalSubject);
        }

        public override int GetHashCode()
        {
            return this.GetType().GetHashCode();
        }

        public override string ToString()
        {
            return "Global";
        }
    }

    // -----------------------------------------------------------------------

    public class ExecutableSubject : ExceptionSubject
    {
        public override SubjectType SubjectType
        {
            get
            {
                return SubjectType.Executable;
            }
        }

        public string ExecutablePath { get; private set; }

        [JsonIgnore]
        public string ExecutableName
        {
            get { return System.IO.Path.GetFileName(ExecutablePath); }
        }

        [JsonConstructor]
        public ExecutableSubject(string executablePath)
        {
            this.ExecutablePath = executablePath;
        }

        private string? _HashSha1;
        [JsonIgnore]
        public string HashSha1
        {
            get
            {
                _HashSha1 ??= Hasher.HashFileSha1(this.ExecutablePath);
                return _HashSha1;
            }
        }

        private string? _CertSubject;
        [JsonIgnore]
        public string? CertSubject
        {
            get
            {
                if (_CertSubject is null)
                {
                    try
                    {
                        using X509Certificate cert = X509Certificate.CreateFromSignedFile(this.ExecutablePath);
                        _CertSubject = cert.Subject;
                    }
                    catch { }
                }
                return _CertSubject;
            }
        }

        private WinTrust.VerifyResult? _CertStatus;
        [JsonIgnore]
        public bool CertValid
        {
            get
            {
                if (!_CertStatus.HasValue)
                {
                    _CertStatus = WinTrust.VerifyFileAuthenticode(this.ExecutablePath);
                }
                return WinTrust.VerifyResult.SIGNATURE_VALID == _CertStatus;
            }
        }

        [JsonIgnore]
        public bool IsSigned
        {
            get
            {
                if (!_CertStatus.HasValue)
                {
                    _CertStatus = WinTrust.VerifyFileAuthenticode(this.ExecutablePath);
                }
                return WinTrust.VerifyResult.SIGNATURE_MISSING != _CertStatus;
            }
        }

        public static string ResolvePath(string path)
        {
            string ret = path;
            ret = Environment.ExpandEnvironmentVariables(RecursiveParser.ResolveString(ret));
            if (NetworkPath.IsNetworkPath(ret))
            {
                if (!NetworkPath.IsUncPath(ret))
                {
                    try
                    {
                        ret = NetworkPath.GetUncPath(ret);
                    }
                    catch { }
                }
            }

            return ret;
        }

        public virtual ExecutableSubject ToResolved()
        {
            return new ExecutableSubject(ResolvePath(ExecutablePath));
        }

        public override bool Equals(ExceptionSubject other)
        {
            if (other is null)
                return false;

            if (SubjectType == other.SubjectType)
            {
                var o = (ExecutableSubject)other;
                return string.Equals(ExecutablePath, o.ExecutablePath, StringComparison.OrdinalIgnoreCase);
            }
            else
                return false;
        }

        public override int GetHashCode()
        {
            unchecked
            {
                const int OFFSET_BASIS = unchecked((int)2166136261u);
                const int FNV_PRIME = 16777619;

                int hash = OFFSET_BASIS;
                if (null != ExecutablePath)
                    hash = (hash ^ StringComparer.OrdinalIgnoreCase.GetHashCode(ExecutablePath)) * FNV_PRIME;

                return hash;
            }
        }

        public override string ToString()
        {
            return ExecutableName;
        }
    }

    // -----------------------------------------------------------------------

    public class ServiceSubject : ExecutableSubject
    {
        public override SubjectType SubjectType
        {
            get
            {
                return SubjectType.Service;
            }
        }

        public string ServiceName { get; private set; }

        // A file without a path for the service ("ExecutablePath" missing or null) reads as an empty path, the form the
        // Services list gives a service whose image path it cannot read.
        [JsonConstructor]
        public ServiceSubject(string executablePath, string serviceName) :
            base(executablePath ?? string.Empty)
        {
            if (string.IsNullOrEmpty(serviceName))
                throw new ArgumentException($"Argument {nameof(serviceName)} may not be null or empty.");

            this.ServiceName = serviceName;
        }

        public override ExecutableSubject ToResolved()
        {
            return new ServiceSubject(ResolvePath(ExecutablePath), ServiceName);
        }

        public override bool Equals(ExceptionSubject other)
        {
            if (other is null)
                return false;

            if (SubjectType == other.SubjectType)
            {
                var o = (ServiceSubject)other;
                return string.Equals(ExecutablePath, o.ExecutablePath, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(ServiceName, o.ServiceName, StringComparison.OrdinalIgnoreCase);
            }
            else
                return false;
        }

        public override int GetHashCode()
        {
            unchecked
            {
                const int OFFSET_BASIS = unchecked((int)2166136261u);
                const int FNV_PRIME = 16777619;

                int hash = OFFSET_BASIS;
                if (null != ExecutablePath)
                    hash = (hash ^ StringComparer.OrdinalIgnoreCase.GetHashCode(ExecutablePath)) * FNV_PRIME;
                if (null != ServiceName)
                    hash = (hash ^ StringComparer.OrdinalIgnoreCase.GetHashCode(ServiceName)) * FNV_PRIME;

                return hash;
            }
        }

        public override string ToString()
        {
            return $"{ServiceName} ({ExecutableName})";
        }
    }

    // -----------------------------------------------------------------------

    public class AppContainerSubject : ExceptionSubject
    {
        public override SubjectType SubjectType
        {
            get
            {
                return SubjectType.AppContainer;
            }
        }

        public string Sid { get; private set; }

        public string DisplayName { get; private set; }

        public string Publisher { get; private set; }

        public string PublisherId { get; private set; }

        /// <summary>
        /// Whether <paramref name="sid"/> is an app package's SID: S-1-15-2- and 7 sub-authorities (a package), or 11 (a
        /// child AppContainer), each a decimal 32-bit number. Not ALL APPLICATION PACKAGES (S-1-15-2-1), a capability
        /// (S-1-15-3-...) or any other SID: a filter on one of those would not stand for one package. No OS call.
        /// </summary>
        internal static bool IsPackageSid(string? sid)
        {
            const string PREFIX = "S-1-15-2-";
            if ((sid is null) || !sid.StartsWith(PREFIX, StringComparison.OrdinalIgnoreCase))
                return false;
            string[] parts = sid.Substring(PREFIX.Length).Split('-');
            if ((parts.Length != 7) && (parts.Length != 11))
                return false;
            foreach (string part in parts)
            {
                if ((part.Length == 0) || (part.Length > 10) || !uint.TryParse(part, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out _))
                    return false;
            }
            return true;
        }

        [JsonConstructor]
        public AppContainerSubject(string sid, string displayName, string publisher, string publisherId)
        {
            this.Sid = sid;
            this.DisplayName = displayName;
            this.Publisher = publisher;
            this.PublisherId = publisherId;
        }

        public AppContainerSubject(UwpPackageList.Package package) :
            this(package.Sid, package.Name, package.Publisher, package.PublisherId)
        { }

        public override bool Equals(ExceptionSubject other)
        {
            if (other is null)
                return false;

            if (other is AppContainerSubject o)
                return string.Equals(Sid, o.Sid, StringComparison.OrdinalIgnoreCase);
            else
                return false;
        }

        public override int GetHashCode()
        {
            unchecked
            {
                const int OFFSET_BASIS = unchecked((int)2166136261u);
                const int FNV_PRIME = 16777619;

                int hash = OFFSET_BASIS;
                if (null != Sid)
                    hash = (hash ^ StringComparer.OrdinalIgnoreCase.GetHashCode(Sid)) * FNV_PRIME;

                return hash;
            }
        }

        public override string ToString()
        {
            return DisplayName;
        }
    }

    // -----------------------------------------------------------------------
}

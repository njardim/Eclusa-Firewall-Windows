using System;
using System.Text.Json.Serialization;

namespace Eclusa
{
    public enum FilterGroup
    {
        Invalid,
        DefaultAction,
        PortScan,
        RawSocket,
        Blocklist,
        User,
        ExternalApp,
        NumCategories
    }

    public class RuleDef
    {
        public static readonly string LOCALSUBNET_ID = "LocalSubnet";

        public string? Name;
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
        public Guid ExceptionId;
        public RuleAction Action;

        public string? AppContainerSid;
        public string? Application;
        public string? ServiceName;
        public string? LocalPorts;
        public string? RemotePorts;
        public string? LocalAddresses;
        public string? RemoteAddresses;
        public string? IcmpTypesAndCodes;

        public Protocol Protocol;
        public RuleDirection Direction;
        [JsonIgnore]
        public ulong Weight;
        [JsonIgnore]
        public FilterGroup Category;
        [JsonIgnore]
        public bool RawSocketPermit;
        // When set, the rule only matches connections whose process token holds this group (or user) SID enabled.
        // Used to limit Eclusa's own update connection to the service and to elevated administrators.
        [JsonIgnore]
        public string? LocalUserSid;

        // Set by the service, only on the rules of the special exceptions from its own database that are for every program
        // (ICMP): no other user rule may lack a program (RuleBuild.Read). Never read from a file or a message.
        [JsonIgnore]
        public bool ForEveryProgram;

        public RuleDef()
        { }

        public RuleDef ShallowCopy()
        {
            var copy = new RuleDef
            {
                Name = this.Name,
                ExceptionId = this.ExceptionId,
                Action = this.Action,
                Application = this.Application,
                ServiceName = this.ServiceName,
                AppContainerSid = this.AppContainerSid,
                LocalPorts = this.LocalPorts,
                RemotePorts = this.RemotePorts,
                LocalAddresses = this.LocalAddresses,
                RemoteAddresses = this.RemoteAddresses,
                IcmpTypesAndCodes = this.IcmpTypesAndCodes,
                Protocol = this.Protocol,
                Direction = this.Direction,
                Weight = this.Weight,
                Category = this.Category,
                RawSocketPermit = this.RawSocketPermit,
                LocalUserSid = this.LocalUserSid,
                ForEveryProgram = this.ForEveryProgram,
            };
            return copy;
        }

        /// <summary>Whether the rule is for particular programs: a package by its package SID, a service or a program file.</summary>
        internal static bool NamesProgram(RuleDef r)
        {
            if (!Utils.IsNullOrEmpty(r.AppContainerSid))
                return AppContainerSubject.IsPackageSid(r.AppContainerSid);
            if (!ExceptionSubject.IsNoneOrProgramPath(r.Application) || !ExceptionSubject.IsNoneOrProgramPath(r.ServiceName))
                return false;   // "*" or blanks: installed as written, they would name no file or no service
            return ExceptionSubject.IsProgramPath(r.Application) || ExceptionSubject.IsProgramPath(r.ServiceName);
        }

        public void SetSubject(ExceptionSubject subject)
        {
            if (subject != null)
            {
                switch (subject)
                {
                    case ServiceSubject service:
                        this.Application = service.ExecutablePath;
                        this.ServiceName = service.ServiceName;
                        this.AppContainerSid = null;
                        break;
                    case ExecutableSubject exe:
                        this.Application = exe.ExecutablePath;
                        this.ServiceName = null;
                        this.AppContainerSid = null;
                        break;
                    case AppContainerSubject uwp:
                        this.Application = null;
                        this.ServiceName = null;
                        this.AppContainerSid = uwp.Sid;
                        break;
                    case GlobalSubject _:
                        this.Application = null;
                        this.ServiceName = null;
                        this.AppContainerSid = null;
                        break;
                    default:
                        throw new NotImplementedException();
                }
            }
        }

        public RuleDef(Guid exceptionId, FilterGroup category, string name, ExceptionSubject subject, RuleAction action, RuleDirection direction, Protocol protocol, ulong weight)
        {
            SetSubject(subject);
            this.Category = category;
            this.Name = name;
            this.ExceptionId = exceptionId;
            this.Action = action;
            this.Direction = direction;
            this.Protocol = protocol;
            this.Weight = weight;
        }
    }
}

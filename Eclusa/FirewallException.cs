using System;
using System.Text.Json.Serialization.Metadata;

namespace Eclusa
{
    // The default value must have value Zero.
    public enum AppExceptionTimer
    {
        Permanent = 0,
        Until_Reboot = -1,
        For_5_Minutes = 5,
        For_30_Minutes = 30,
        For_1_Hour = 60,
        For_4_Hours = 240,
        For_9_Hours = 540,
        For_24_Hours = 1440,
        Invalid
    }

    public class FirewallExceptionV3 : ISerializable<FirewallExceptionV3>
    {
        public static FirewallExceptionV3 Default { get; } = new FirewallExceptionV3(InvalidSubject.Instance, TcpUdpPolicy.OutboundOnly());

        public Guid Id { get; set; }

        public DateTime CreationDate
        {
            get => _creationDate;
            // Always UTC: comparing dates ignores their kind, and local time repeats an hour when summer time ends, which gave
            // a temporary exception one hour more, or less. Earlier versions saved local time, with its offset.
            set => _creationDate = value.ToUniversalTime();
        }
        private DateTime _creationDate;

        public AppExceptionTimer Timer
        {
            get => _timer;
            // A value below Until_Reboot (a crafted or damaged file) is one the service never ends, yet it would count as
            // temporary where a temporary allow suspends a block (ServerProfileConfiguration.WithoutSuspendedBlocks), for
            // good: it is read as Permanent, the same way everywhere.
            set => _timer = ((int)value < (int)AppExceptionTimer.Until_Reboot) ? AppExceptionTimer.Permanent : value;
        }
        private AppExceptionTimer _timer;

        public ExceptionSubject Subject { get; set; }

        public ExceptionPolicy Policy { get; set; }

        // Retired: child processes no longer get the network through their parent's exception, because the rule a child
        // got was for its path, so every copy of that program (powershell.exe, cmd.exe, ...) had the network while it
        // lasted. Kept only so that older configurations still load and the upgrade can tell the user (see
        // ServerConfiguration.UpgradeToCurrentVersion); the service never reads it and always clears it.
        public bool ChildProcessesInherit { get; set; }

        public string? WildcardPattern { get; set; }

        // The user's choice: pin this exception to the exact file (its hash) even if it is signed, so that an update needs
        // to be allowed again. Applies only where a pin does (see Pin).
        public bool PinExactFile { get; set; }

        // Set by the service, for an allowing exception whose executable others may replace:
        // the file the exception was granted to (see ExecutablePin). Null otherwise.
        public ExecutablePin? Pin { get; set; }

        public FirewallExceptionV3(ExceptionSubject subject, ExceptionPolicy policy)
        {
            Timer = AppExceptionTimer.Permanent;
            CreationDate = DateTime.UtcNow;
            RegenerateId();

            Subject = subject;
            Policy = policy;
        }

        public void RegenerateId()
        {
            Id = Guid.NewGuid();
        }

        public override string ToString()
        {
            return Subject.ToString();
        }

        public JsonTypeInfo<FirewallExceptionV3> GetJsonTypeInfo()
        {
            return SourceGenerationContext.Default.FirewallExceptionV3;
        }
    }
}

using System;
using System.Collections.Generic;
using System.Linq;

namespace Eclusa
{
    public class InvalidCommandlineOptionException : Exception
    {
        public string OptionName { get; init; }

        public InvalidCommandlineOptionException(string optionName) : base($"Unrecognized commandline option \"{optionName}\".")
        {
            OptionName = optionName;
        }
    }

    public class MissingCommandlineValueException : Exception
    {
        public string OptionName { get; init; }

        public MissingCommandlineValueException(string optionName) : base($"Commandline option \"{optionName}\" is missing its argument.")
        {
            OptionName = optionName;
        }
    }

    public class MissingCommandlineOptionException : Exception
    {
        public string OptionName { get; init; }

        public MissingCommandlineOptionException(string optionName) : base($"Missing required commandline option \"{optionName}\".")
        {
            OptionName = optionName;
        }
    }

    public abstract class CliArg
    {
        public required string Name { get; init; }

        /// <summary>The option is at <paramref name="i"/>, which moves to the last argument that belongs to it.</summary>
        internal abstract void Read(string[] args, ref int i);
        internal virtual void ThrowIfRequiredAndUnassigned() { }
    }

    public sealed class CliFlag : CliArg
    {
        public bool Value { get; private set; }

        internal override void Read(string[] args, ref int i)
        {
            Value = true;
        }
    }

    public sealed class CliValue : CliArg
    {
        public bool IsRequired { get; init; }
        public string? Value { get; private set; }

        internal override void Read(string[] args, ref int i)
        {
            Value = (++i < args.Length) ? args[i] : throw new MissingCommandlineValueException(Name);
        }

        internal override void ThrowIfRequiredAndUnassigned()
        {
            if (IsRequired && Utils.IsNullOrEmpty(Value))
                throw new MissingCommandlineOptionException(Name);
        }
    }

    public abstract class CliArgsBase
    {
        protected abstract CliArg[] Options { get; }

        /// <summary>Takes the options it knows out of <paramref name="args"/>, in upper or lower case.</summary>
        public void Parse(ref string[] args)
        {
            CliArg[] options = Options;
            var unknown = new List<string>();
            for (int i = 0; i < args.Length; ++i)
            {
                string arg = args[i].ToLowerInvariant();
                CliArg? option = Array.Find(options, o => o.Name == arg);
                if (option is null)
                    unknown.Add(args[i]);
                else
                    option.Read(args, ref i);
            }

            foreach (CliArg option in options)
                option.ThrowIfRequiredAndUnassigned();
            args = unknown.ToArray();
        }
    }

    /// <summary>
    /// What a tray without elevation was asked to do when it found that the change needs an administrator: it starts an
    /// elevated tray with <c>/then</c> and this, which picks it up (see EclusaController.ElevateFor). It only says which window
    /// or step to begin with; the change itself is still chosen, and the password typed, in the elevated tray.
    /// </summary>
    public enum ElevatedAction
    {
        None,
        Manage,
        Executable,
        Process,
        Window,
        Connections,
        Normal,
        Learning,
        AutoLearn,
        // Which way goes along, so that the elevated tray's password prompt names the change and does not turn the
        // blocklists the other way if they changed in between.
        BlocklistsOn,
        BlocklistsOff,
    }

    public class ControllerCliArgs : CliArgsBase
    {
        // It used to add an exception for every known application found on the disk, with nobody choosing them. It is still
        // accepted, so that an old shortcut or script does not fail, and does nothing.
        private readonly CliFlag _retiredAutoWhitelist = new() { Name = "/autowhitelist" };
        public CliFlag Startup { get; init; } = new() { Name = "/startup" };
        public CliValue Then { get; init; } = new() { Name = "/then" };
        // The language of the tray that elevated this one (ElevateFor), which may run as another account.
        public CliValue Language { get; init; } = new() { Name = "/language" };
        // Started by the service after an elevated tray gave way (EclusaDoctor.StartControllerAfterExit).
        public CliFlag HandBack { get; init; } = new() { Name = HandBackOption };
        // The settings changeset whose notices the tray this one takes over from had shown (ElevateFor, HandBackIfIdle): if
        // the service's is still the same, they are not shown again (EclusaController.ShowServiceNotices).
        public CliValue Told { get; init; } = new() { Name = ToldOption };

        internal const string HandBackOption = "/handback";
        internal const string ToldOption = "/told";

        protected override CliArg[] Options => new CliArg[] { Startup, Then, Language, HandBack, Told, _retiredAutoWhitelist };

        /// <summary>What <c>/told</c> says; <see cref="Guid.Empty"/> when it is missing or not a changeset.</summary>
        public Guid ToldChangeset => ParseChangeset(Told.Value);

        internal static Guid ParseChangeset(string? value)
        {
            return Guid.TryParseExact(value, "D", out Guid changeset) ? changeset : Guid.Empty;
        }

        /// <summary>The <c>/told</c> option for <paramref name="changeset"/>, with its leading space; empty for none.</summary>
        internal static string ToldArguments(Guid changeset)
        {
            return (changeset == Guid.Empty) ? string.Empty : " " + ToldOption + " " + changeset.ToString("D");
        }

        /// <summary>What <c>/then</c> asks for; <see cref="ElevatedAction.None"/> when it is missing or unknown.</summary>
        public ElevatedAction ThenAction => ParseAction(Then.Value);

        /// <summary>
        /// Started to take over from a tray that closes as this one starts: an elevated tray (ElevateFor, always with
        /// <c>/then</c>). See TrayInstance. Not the tray the service starts after an elevated one gave way
        /// (<c>/handback</c>): the service starts it once that tray has exited, and it too gives way to a tray that runs.
        /// </summary>
        public bool TakesOver => Then.Value is not null;

        internal static ElevatedAction ParseAction(string? value)
        {
            if (Utils.IsNullOrEmpty(value) || (value!.Length > 20))
                return ElevatedAction.None;
            foreach (ElevatedAction action in (ElevatedAction[])Enum.GetValues(typeof(ElevatedAction)))
            {
                if (string.Equals(ActionName(action), value, StringComparison.OrdinalIgnoreCase))
                    return action;
            }
            return ElevatedAction.None;
        }

        internal static string ActionName(ElevatedAction action) => action.ToString().ToLowerInvariant();

        /// <summary>
        /// The command line of an elevated tray that begins with <paramref name="action"/>, in <paramref name="language"/> if
        /// given, after a tray that had shown the notices of <paramref name="told"/>.
        /// </summary>
        internal static string ElevatedCommandLine(ElevatedAction action, string? language = null, Guid told = default)
        {
            // Always with /then, "none" included: it says that this tray takes over from the one that starts it.
            string line = "controller /then " + ActionName(action);
            if (IsLanguageName(language))
                line += " /language " + language;
            return line + ToldArguments(told);
        }

        // A culture name as CultureInfo.Name writes it (en-US, pt-PT, zh-Hans): nothing that could take the command line apart.
        internal static bool IsLanguageName(string? language)
        {
            if (Utils.IsNullOrEmpty(language) || (language!.Length > 20))
                return false;
            foreach (char c in language)
            {
                if (!(((c >= 'a') && (c <= 'z')) || ((c >= 'A') && (c <= 'Z')) || ((c >= '0') && (c <= '9')) || (c == '-')))
                    return false;
            }
            return true;
        }
    }

    /// <summary>The web page that Eclusa.exe, started as the user by the service, opens (see OpenForUserTarget).</summary>
    public class OpenWebPageCliArgs : CliArgsBase
    {
        internal const string UrlOption = "/url";

        public CliValue Url { get; init; } = new() { Name = UrlOption, IsRequired = true };

        protected override CliArg[] Options => new CliArg[] { Url };
    }

    public class SetPasswordCliArgs : CliArgsBase
    {
        public CliValue Language { get; init; } = new() { Name = "/language" };

        protected override CliArg[] Options => new CliArg[] { Language };
    }

    public class ProfileCreatorCliArgs : CliArgsBase
    {
        public CliValue ExecutablePath { get; init; } = new() { Name = "/executable-path", IsRequired = true };
        public CliValue OutputFile { get; init; } = new() { Name = "/output-file", IsRequired = true };

        protected override CliArg[] Options => new CliArg[] { ExecutablePath, OutputFile };
    }

    public class DatabaseCreatorCliArgs : CliArgsBase
    {
        public CliValue SourceFolder { get; init; } = new() { Name = "/source-folder", IsRequired = true };
        public CliValue OutputFolder { get; init; } = new() { Name = "/output-folder", IsRequired = true };

        protected override CliArg[] Options => new CliArg[] { SourceFolder, OutputFolder };
    }

    public class UpdateCreatorCliArgs : CliArgsBase
    {
        public CliValue BaseUrl { get; init; } = new() { Name = "/base-url", IsRequired = true };
        public CliValue ProjectDir { get; init; } = new() { Name = "/project-dir", IsRequired = true };
        public CliValue OutputFolder { get; init; } = new() { Name = "/output-folder", IsRequired = true };
        public CliValue SignKeyFile { get; init; } = new() { Name = "/sign-key-file" };

        protected override CliArg[] Options => new CliArg[] { BaseUrl, ProjectDir, OutputFolder, SignKeyFile };
    }

    public class UpdateKeyGenCliArgs : CliArgsBase
    {
        public CliValue OutputPublicFile { get; init; } = new() { Name = "/public-out" };
        public CliValue OutputPrivateFile { get; init; } = new() { Name = "/private-out" };

        protected override CliArg[] Options => new CliArg[] { OutputPublicFile, OutputPrivateFile };
    }

    public class ResXOptimizerCliArgs : CliArgsBase
    {
        public CliValue ResourceDir { get; init; } = new() { Name = "/resource-dir", IsRequired = true };
        public CliValue OutputFolder { get; init; } = new() { Name = "/output-folder", IsRequired = true };
        public CliFlag Compare { get; init; } = new() { Name = "/compare" };

        protected override CliArg[] Options => new CliArg[] { ResourceDir, OutputFolder, Compare };
    }

    public class BatchSignerCliArgs : CliArgsBase
    {
        public CliValue CertificateName { get; init; } = new() { Name = "/certificate-name", IsRequired = true };
        public CliValue SignDir { get; init; } = new() { Name = "/sign-dir", IsRequired = true };
        public CliValue SigntoolPath { get; init; } = new() { Name = "/signtool-path", IsRequired = true };
        public CliValue TimestampUrl { get; init; } = new() { Name = "/timestamp-url", IsRequired = true };

        protected override CliArg[] Options => new CliArg[] { CertificateName, SignDir, SigntoolPath, TimestampUrl };
    }

    public enum StartupCommand
    {
        // Default to check for uninitilaized values
        Invalid,

        // Only for developers:
        Service,
        Controller,
        SelfHosted,
        Install,
        Uninstall,
        UninstallForUpgrade,
        ProfileCreator,
        DatabaseCreator,
        UpdateCreator,
        UpdateKeyGen,
        ResXOptimizer,
        BatchSigner,

        // Only the following are meant for end-users:
        Update,
        SetPassword,
        ResetPassword,

        // Started by the service as the user, for an elevated tray (OpenForUserTarget):
        OpenWebPage
    }

    public class CmdLineArgs
    {
        public StartupCommand Command { get; set; } = StartupCommand.Invalid;

        public ControllerCliArgs Controller { get; } = new();
        public SetPasswordCliArgs SetPassword { get; } = new();
        public OpenWebPageCliArgs OpenWebPage { get; } = new();
        public ProfileCreatorCliArgs ProfileCreator { get; } = new();
        public DatabaseCreatorCliArgs DatabaseCreator { get; } = new();
        public UpdateCreatorCliArgs UpdateCreator { get; } = new();
        public UpdateKeyGenCliArgs UpdateKeyGen { get; } = new();
        public ResXOptimizerCliArgs ResXOptimizer { get; } = new();
        public BatchSignerCliArgs BatchSigner { get; } = new();

        // The installer's removal of the old version during an upgrade (see EclusaDoctor.Uninstall).
        internal const string UninstallForUpgradeCommandName = "uninstall-upgrade";

        /// <summary>The command <paramref name="arg"/> names; <see cref="StartupCommand.Invalid"/> for an option, which says no command.</summary>
        internal static StartupCommand ParseCommand(string arg)
        {
            // Leading forward slash is optional for command arg.
            var commandStr = arg.ToLowerInvariant();
            if (commandStr.StartsWith("/")) commandStr = commandStr.Substring(1);
            return commandStr switch
            {
                "update" => StartupCommand.Update,
                PasswordSetup.CommandName => StartupCommand.SetPassword,
                PasswordSetup.ResetCommandName => StartupCommand.ResetPassword,
                OpenForUserTarget.OpenWebPageCommandName => StartupCommand.OpenWebPage,
                "service" => StartupCommand.Service,
                "controller" => StartupCommand.Controller,
                "selfhosted" => StartupCommand.SelfHosted,
                "install" => StartupCommand.Install,
                "uninstall" => StartupCommand.Uninstall,
                UninstallForUpgradeCommandName => StartupCommand.UninstallForUpgrade,
                "profile-creator" => StartupCommand.ProfileCreator,
                "database-creator" => StartupCommand.DatabaseCreator,
                "update-creator" => StartupCommand.UpdateCreator,
                "update-keygen" => StartupCommand.UpdateKeyGen,
                "resx-optimizer" => StartupCommand.ResXOptimizer,
                "batch-signer" => StartupCommand.BatchSigner,
                _ when arg.StartsWith("/") => StartupCommand.Invalid,
                _ => throw new InvalidCommandlineOptionException(arg)
            };
        }

        /// <summary>
        /// Whether a process started with these arguments (the program left out) in a user's session is a tray: no command
        /// (options only), controller or selfhosted. Its other commands (update, reset-password, open-web-page...) are not.
        /// </summary>
        internal static bool StartsTray(string[] args)
        {
            if (args.Length == 0)
                return true;
            try
            {
                return ParseCommand(args[0]) is StartupCommand.Controller or StartupCommand.SelfHosted or StartupCommand.Invalid;
            }
            catch (InvalidCommandlineOptionException)
            {
                return false;
            }
        }

        /// <summary>
        /// Whether a process started with these arguments (the program left out) is a tray that takes over from another
        /// (<see cref="ControllerCliArgs.TakesOver"/>: an elevated one started for a change). Arguments a tray would not start
        /// with are not one: that process stops at once.
        /// </summary>
        internal static bool TakesOverTray(string[] args)
        {
            if (!StartsTray(args))
                return false;
            try
            {
                string[] options = ((args.Length != 0) && (ParseCommand(args[0]) != StartupCommand.Invalid)) ? args.Skip(1).ToArray() : args;
                var controller = new ControllerCliArgs();
                controller.Parse(ref options);
                // What is left over, Program rejects (ParseArgs).
                return controller.TakesOver && (options.Length == 0);
            }
            catch (Exception e) when (e is InvalidCommandlineOptionException or MissingCommandlineValueException or MissingCommandlineOptionException)
            {
                return false;
            }
        }

        public void ParseArgs(string[] args)
        {
            // Determine the main command first. This is done separately from the rest of the args
            // because their validation could depend on the selected command.
            if (args.Length != 0)
                Command = ParseCommand(args[0]);

            string[] optsOnly;
            if (Command == StartupCommand.Invalid)
            {
                // No command was defined, so we select a fallback default
                Command = Environment.UserInteractive ? StartupCommand.Controller : StartupCommand.Service;
                optsOnly = args;
            }
            else
            {
                // There was a command, consume it from the processed args
                optsOnly = new string[args.Length - 1];
                Array.Copy(args, 1, optsOnly, 0, args.Length - 1);
            }

            switch (Command)
            {
                case StartupCommand.Controller:
                    Controller.Parse(ref optsOnly);
                    break;
                case StartupCommand.SelfHosted:
                    Controller.Parse(ref optsOnly);
                    break;
                case StartupCommand.SetPassword:
                case StartupCommand.ResetPassword:
                    SetPassword.Parse(ref optsOnly);
                    break;
                case StartupCommand.OpenWebPage:
                    OpenWebPage.Parse(ref optsOnly);
                    break;
                case StartupCommand.ProfileCreator:
                    ProfileCreator.Parse(ref optsOnly);
                    break;
                case StartupCommand.DatabaseCreator:
                    DatabaseCreator.Parse(ref optsOnly);
                    break;
                case StartupCommand.UpdateCreator:
                    UpdateCreator.Parse(ref optsOnly);
                    break;
                case StartupCommand.UpdateKeyGen:
                    UpdateKeyGen.Parse(ref optsOnly);
                    break;
                case StartupCommand.ResXOptimizer:
                    ResXOptimizer.Parse(ref optsOnly);
                    break;
                case StartupCommand.BatchSigner:
                    BatchSigner.Parse(ref optsOnly);
                    break;
            }

            // Whatever remains in optsOnly are the unrecognized arguments
            if (optsOnly.Length > 0)
                throw new InvalidCommandlineOptionException(optsOnly[0]);
        }

    }
}

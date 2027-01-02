# Security policy

## Reporting a vulnerability

**Please do not open a public issue for a vulnerability.** Report it in private: [Report a vulnerability](https://github.com/njardim/Eclusa-Firewall-Windows/security/advisories/new). Only you and we can read it until there is a fix. You can write in English or in Portuguese.

Tell us:

- the version of Eclusa Firewall (*Manage → Maintenance*), the version of Windows (`winver`), and whether it is x64, x86 or ARM64;
- whether Eclusa was installed with the MSI or runs from the Portable ZIP;
- the kind of account (an administrator with UAC, a standard user) and whether *Require admin rights for changes* (*Manage → General → Settings protection*) is on;
- what happens, and the steps that lead to it.

The logs help: `service.log` in `C:\ProgramData\Eclusa\logs`, and `gui.log` there or in `%APPDATA%\Eclusa\logs`. They name the programs on the computer, their folders and your account, so read them before you send them.

## What we want to know

- A program that Eclusa blocks can use the network, other than in the cases that the README describes.
- A program that does not have the passphrase can change a rule or switch to a mode that opens access, or can get the exceptions or the firewall log from the service.
- With *Require admin rights for changes* on, a program that runs without elevation can change a rule or switch to a mode that opens access without Windows' prompt (UAC).
- A program that runs without elevation can stop the service, or turn Eclusa off in another way.
- The service, which runs as SYSTEM, the installer or the updater can be made to run code, or to change a file, for a program that runs without elevation.
- A way around the passphrase or its cooldown after wrong attempts.
- Another program passes an exception that Eclusa pinned to a file.
- Eclusa installs an update, a profile database or a hosts blocklist that the release key did not sign.
- Eclusa says that it is blocking when it is not, or its filters do not come back after a restart, an upgrade or a failure of the service.
- A problem in how we build, sign and publish the installers and the updates.

## What is not a vulnerability here

- The limits that the README states under [Key Capabilities & Security Architecture](README.md#key-capabilities--security-architecture), such as what Windows' prompt cannot stop.
- Anything that needs code which already runs elevated as an administrator, or as SYSTEM: it can turn any firewall off.
- Switching to Block all, locking Eclusa, or leaving AutoLearn without the passphrase: the README allows these to every program, on purpose.
- A flaw in Windows that affects every program, such as in UAC or in the Windows Filtering Platform. Report it to [Microsoft](https://msrc.microsoft.com/create-report), and tell us too if there is something that we can do about it.
- Anything that needs physical access to an unlocked computer, or to its disk.
- A problem that exists only in Debug builds, in builds without the update key (which cannot install updates), or in builds that do not come from this repository.

## Supported versions

Until the first release, fixes go to the `main` branch. After that, only the newest version on [Releases](https://github.com/njardim/Eclusa-Firewall-Windows/releases) gets fixes. A newer version installs over the one you have, and keeps your passphrase and your exceptions.

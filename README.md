# StrongWall

StrongWall is an updated TinyWall fork.

StrongWall is a lightweight, non-intrusive, secure-by-default firewall controller and Windows Filtering Platform (WFP) service for Windows 10 (21H2+) and Windows 11 (x64, x86, and ARM64). It hardens Windows network filtering without kernel drivers, nagging popups, or external runtime dependencies.

---

## Key Capabilities & Security Architecture

- **Non-Intrusive Whitelisting & Filtered AutoLearn**: Blocks unauthorized outbound and inbound traffic by default without intrusive prompts in Normal mode. Applications can be whitelisted by executable, running process, open window, UWP package, Windows service, digitally signed wildcard path, or interactively confirmed in AutoLearn mode. AutoLearn keeps the default block: a new application gets network access only after the user clicks **Allow** in its **StrongWall AutoLearn Alert** (one at a time, oldest first), and Allow opens only that executable: an application the built-in database does not know gets outbound access only, plus listening ports only if it tried to listen, and a known application's other programs (updaters, helpers) stay blocked until they ask and are allowed themselves; **Block** keeps it blocked and **Stop AutoLearn** switches to Normal mode, which filters exactly like AutoLearn, so leaving changes no access. AutoLearn starts only from Normal mode, whose rules it keeps, so starting it never changes access; from another mode StrongWall asks you to switch to Normal first (the service refuses it as well). Starting AutoLearn with a passphrase set asks for it at once, and a wrong one denies AutoLearn. Programs that run other programs' code (script hosts and shells such as `powershell.exe`, `pwsh.exe`, `cmd.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`; DLL and COM hosts such as `rundll32.exe`, `regsvr32.exe`, `dllhost.exe`; installers and .NET build tools such as `msiexec.exe`, `msbuild.exe`; downloaders such as `certutil.exe`, `bitsadmin.exe`, `curl.exe`) are never offered by AutoLearn, including renamed copies recognised by the original name in their version resource, and the service refuses an Allow for them: an exception for one gives the network to every script that uses it. They can be allowed only in *Manage* or the tray actions, after a warning whose default answer is No. Optionally (*Manage → General*, off by default), AutoLearn also asks when an application that already has an exception tries to accept connections from other computers; without the option those attempts stay blocked silently.
- **Hardened IPC & Privilege Boundaries**:
  - Named pipe communication (`StrongWallController`) is restricted via explicit `PipeSecurity` ACLs: full control for `NT AUTHORITY\SYSTEM` and `BUILTIN\Administrators`, read/write only for `NT AUTHORITY\INTERACTIVE` (console and Remote Desktop sessions; service accounts, scheduled-task/batch and network logons cannot connect). The server keeps a pipe instance bound at all times and caps messages at 16 MiB.
  - The service rejects internal-only control messages over IPC and requires an elevated administrator caller to stop the service or to set, change or remove the passphrase.
  - **Access model:** the passphrase is mandatory. Until one is set, the service accepts no change that could open access (only locking, switching to Block all or from a more open mode to Normal, and, from an administrator, stopping the service or setting the passphrase): the controller asks to set it when it starts, and offers it again whenever a change is started (*Set password*; setting it needs an administrator, UAC). A standard user on a machine whose administrator has not set it therefore keeps the default protection and cannot change it. With a passphrase set, the service is always locked, AutoLearn included, and **every change carries the passphrase**, which the service checks with that change alone (PBKDF2, same brute-force cooldown) without ever unlocking: there is no unlocked window another program could use. The passphrase is asked when a change starts: *Manage* asks once when it opens, keeps it only while it is open (no time limit) and asks again the next time; tray actions ask before their picker. AutoLearn asks when it starts and the service gives that controller a random AutoLearn key, valid until AutoLearn ends, that authorizes only reading the prompts and Allow for an application the service itself queued a prompt for in that session; no other change is accepted with it, so another program cannot use AutoLearn to open the network. Lock or a new passphrase revokes the key. Leaving AutoLearn for Normal or Block all, locking, and stopping the service by an administrator are accepted without it; a forgotten passphrase is recovered by uninstalling and reinstalling, which deletes the settings. The check that the pipe client is `StrongWall.exe` is a sanity check, not a security boundary: code running as the same user can satisfy it.
  - **Optional: require administrator rights for changes** (*Manage → General*, off by default). When on, the service accepts mode switches, settings and exceptions only from an elevated controller; standard users and non-elevated processes can still view the state and lock the firewall. This is Windows' own administrator check (UAC), not the StrongWall passphrase: a standard user is asked for an administrator's credentials by "Elevate", and an administrator whose controller started elevated at logon sees no prompt. Turning the option on or off itself requires an elevated administrator. Unlike the passphrase, it also stops malware running in the user's non-elevated session from changing the firewall.
  - **Windows (Defender) Firewall:** StrongWall's filters decide what passes, and Windows Firewall stays on as a second barrier in both directions. StrongWall sets its default action to Block for incoming and outgoing traffic on every network profile and gives it one rule per permission StrongWall itself grants, inbound (program, service or app package; protocol; local ports) and outbound (the same with remote ports), all grouped as *StrongWall*; a permission StrongWall limits to the local network (file sharing, the local subnet exception, everything while the display is off) is limited to the local network there too. Whatever StrongWall does not allow, Windows Firewall blocks too. The defaults found before are saved and put back when the service stops or StrongWall is uninstalled; after a crash both barriers stay closed. A rule changed or deleted by someone else is restored within seconds, or at the next five-minute check. The rules also keep StrongWall's ICMP types (one rule per type), explicit remote addresses and subnets, and the process-token limit of StrongWall's own update connection; address lists that name the DNS servers or the default gateway stay unlimited by address in Windows Firewall, whose keywords may not match the addresses StrongWall finds, and a limit Windows Firewall refuses is left out of that rule (logged), so Windows Firewall is never narrower than StrongWall. A rule Windows Firewall rejects as a whole (a program path or package it cannot represent) is never replaced by a broader one: that program stays blocked by Windows Firewall and the rule is tried again at every check. A network profile someone turned off is turned back on, unless Group Policy controls Windows Firewall. StrongWall manages only its own rules: those named *StrongWall Compat ...* or in the *StrongWall* group. Problems with the second barrier (service stopped, a profile turned off or not blocking by default, Group Policy in control, rejected rules) are shown once in the tray and at the bottom of Manage, and logged. Edge traversal (unsolicited traffic through NAT, such as Teredo) stays off unless the optional special exception *Incoming connections through NAT (edge traversal)* is on. Rules that Windows or other programs added to Windows Firewall stay as they are.
  - **StrongWall's own connection:** the built-in exception that lets `StrongWall.exe` reach HTTPS (port 443) for updates only matches processes whose token holds `BUILTIN\Administrators` enabled: the service (LocalSystem) and the elevated `StrongWall.exe update`. The controller runs as the user without it, so code injected into a `StrongWall.exe` started by a standard user or a non-elevated program (for example through the CLR's `APPDOMAIN_MANAGER_*` or `COR_PROFILER` environment variables) gets no network access from it.
  - **Forwarded traffic and WSL 2:** traffic the computer routes for others (Mobile hotspot, Internet Connection Sharing, the NAT of Hyper-V virtual machines, WSL 2 and containers) belongs to no local program, so the per-program filters never see it. StrongWall blocks it at the WFP forwarding layers (`IPFORWARD`, also as a boot-time filter) unless the optional special exception *Forwarded traffic* is on (it asks for confirmation); the WSL 2 special exception allows only what goes to or comes from WSL 2's adapter, and Block all blocks everything. On Windows 11 22H2 and later, WSL 2 is also filtered by the Hyper-V firewall inside the virtual switch, where WFP does not see it: StrongWall sets WSL's default inbound and outbound actions there to Block unless the WSL 2 special exception is on, and puts back Windows' defaults when it is turned on or StrongWall is uninstalled. Limits: a user can turn the Hyper-V firewall off for their own WSL in `.wslconfig` (`firewall=false`; the forwarding filters still apply in NAT mode), WSL's *mirrored* networking mode and virtual machines on an external (bridged) virtual switch send their traffic straight to the network adapter, past the host's forwarding path.
  - **Service recovery:** if the service fails, Windows restarts it up to 8 times, 15 seconds apart (the failure count resets after a day). While it is down, its persistent filters stay in force, so the machine stays blocked rather than open.
- **Cryptographic Configuration & Password Protection**:
  - Machine-level service configuration is encrypted at rest with Windows DPAPI (`DataProtectionScope.LocalMachine` with application-specific entropy).
  - Password locking derives keys directly on the privileged service using PBKDF2-HMAC-SHA256 (512,000 iterations, 16-byte cryptographic salt; older hashes are re-derived on the next successful check), constant-time verification (`FixedTimeEquals`), immediate UI credential buffer clearing, and an exponential brute-force cooldown after 5 failed attempts that doubles up to 15 minutes and is kept across restarts (in a file only SYSTEM and administrators can write). A new or changed password needs at least 10 characters; the service enforces it.
- **Cryptographically Signed Auto-Updater**:
  - Release metadata (`update.json`) is signed with **ECDSA P-256 (SHA-256)** and verified in fail-closed mode against a public key embedded into `StrongWall.exe` at build time; a build without an embedded key cannot install updates. The signed descriptor pins the SHA-256 hash of every installer, and downloads are HTTPS-only.
  - Authenticode is defence in depth on top of that: an installer with an invalid signature is always rejected, and when the running `StrongWall.exe` is itself Authenticode-signed, the update installer must carry a valid signature from the same publisher.
- **Low-Latency WFP Engine & Optional Boot-Time Protection**:
  - Incremental WFP filter synchronization updates only added/removed rules inside atomic WFP transactions, avoiding network glitches when modifying exceptions.
  - Instant child-process rule inheritance reacts directly to WFP drop events without polling delays.
  - **Exceptions pinned to the allowed file:** WFP matches a program by its path, so an exception for a program in a folder a standard user can write to (the user profile, `AppData`, `Downloads`, or any folder whose permissions let a non-administrator modify, delete or rename what is in it) would pass to any program copied over that path. The service therefore pins such an exception, when it is granted, to the file there: its publisher if it has a valid Authenticode signature (so signed updates keep working), otherwise its SHA-256. If the file is later replaced by anything else, the exception's rules are replaced by a block of that path, the tray icon tells the user once, and the program can be allowed again in *Manage* (by adding it again) or in AutoLearn. A folder watcher triggers the check within moments of a change, with a full re-check every 30 minutes; without a kernel driver a short window remains between the replacement and the rule reload. Programs in folders only administrators can change (such as *Program Files*) are not pinned.
  - Windows services inside `svchost.exe` are allowed one by one through their service SID, never `svchost.exe` as a whole: the recommended **Windows Update** exception covers only Windows Update (`wuauserv`), Delivery Optimization (`DoSvc`), Update Orchestrator (`UsoSvc`) and Windows Update Medic (`WaaSMedicSvc`) on ports 80/443, plus Network Location Awareness (`NlaSvc`) on port 80 for Windows' internet connectivity check. Other services, such as WebDAV (`WebClient`), stay blocked unless allowed in *Manage → Application exceptions*. If Windows starts using another service for updates, the *Connections* window shows it as blocked.
  - **Blocked by default, inbound and outbound.** The only special exceptions on by default are what Windows needs to work, each limited to its own service or program and to the ports it uses: DHCP client, DNS client (DNS, DoH and DoT to the configured DNS servers), Windows Time (`W32Time`, UDP 123), Windows Update (above), Microsoft Defender (HTTPS only) and the ICMP messages the network stack needs. Everything else is opt-in in *Manage → Special exceptions*: network discovery, local name resolution (LLMNR and mDNS, which other machines on the network can use to answer for a name), Microsoft Store updates, file and printer sharing, ping, VPN, remote desktop and **BITS**. BITS transfers files for any program that asks it to, so StrongWall cannot see which program is behind a transfer (MITRE ATT&CK T1197); turning it on asks for confirmation. Bundled application profiles only connect out: none of them listens on every port. Allowing an application the database does not know, from the tray icon, *Manage* or by dragging it onto *Manage*, lets it connect out only; listening is a separate choice in *Manage*. When an application has related programs (updaters, helpers), only the selected file is allowed unless the user also picks the others. A new installation allows no application by itself: *Manage → Detect* lists the known applications found on the disk, none of them ticked. Configurations saved by earlier versions have network discovery and Microsoft Store updates turned off once when the service starts, and the tray icon says so.
  - Kernel-enforced **Boot-Time WFP Filters**, on by default for new installations (*Manage → General*), block non-loopback traffic during early Windows startup, before the filtering engine (BFE) and the StrongWall service are running. A saved configuration keeps its own setting. During boot only address configuration passes, and only where the matching special exception is on: DHCP with *Windows DHCP client* (DHCPv6 limited to the local link), IPv6 neighbour and router discovery with *Filtered ICMP traffic*; nothing in Block all.
  - **Upgrades keep the filters:** when a newer version replaces this one, the old version's removal stops the service but leaves the persistent WFP filters in force, and the new version's service replaces them in one transaction. (An upgrade from a version before this change still removes them for a few seconds.)
  - **Hosts blocklist updates** can only block: an update in which any entry points a name at an address other than a blocking one (`0.0.0.0`, `127.0.0.1`, `::`, `::1` and the standard local entries) is refused as a whole.
- **Localization & UI**: 18 languages: English, European Portuguese (`pt-PT`), bg, cs, de, es, fr, he-IL, hu, it, ja, ko, nl, pl, ru, tr, uk and zh. Every translatable string has a translation in each language; product names, `OK` and texts identical to English are left to the English fallback. Strings added after the TinyWall fork (AutoLearn alert, UI themes, connection filter groups, administrator prompts) were translated without native-speaker review, so corrections are welcome. Dark/light/automatic UI themes; no external `.NET` runtime to install on Windows 10 and Windows 11.

---

## Building StrongWall

### Prerequisites

- Windows 10 (21H2+) or Windows 11
- Visual Studio 2026 (version 18.0 or newer) with **.NET Framework 4.8 Targeting Pack** and C# 11 / MSBuild
- [.NET SDK 10](https://dotnet.microsoft.com/download/dotnet/10.0), 10.0.4xx feature band (the version in `global.json` or a later 10.0.4xx patch): `global.json` pins the SDK, and therefore the C# compiler, used by local, CI and release builds. This band requires Visual Studio 18.0 or newer; Visual Studio 2022 is not supported
- [WiX Toolset v3.14](https://wixtoolset.org/) (required only when building `.msi` installers)

### Visual Studio / MSBuild

1. Open `StrongWall.sln` in Visual Studio, or build from a Developer PowerShell prompt:
   ```powershell
   dotnet restore StrongWall/StrongWall.csproj
   dotnet restore StrongWall.Tests/StrongWall.Tests.csproj
   msbuild StrongWall/StrongWall.csproj /p:Configuration=Release /p:Platform=AnyCPU /p:RestorePackages=false
   msbuild StrongWall.Tests/StrongWall.Tests.csproj /p:Configuration=Release /p:Platform=AnyCPU /p:RestorePackages=false
   ```
2. Run the automated unit and security test suite:
   ```powershell
   dotnet test StrongWall.Tests/StrongWall.Tests.csproj -c Release --no-build
   ```

> **Note for Debug Builds**: When compiled in `Debug` configuration, `StrongWall.exe` expects `profiles.json` and `hosts.custom` alongside the executable in `StrongWall\bin\Debug\`. Generate `profiles.json` with:
> ```powershell
> StrongWall\bin\Debug\StrongWall.exe database-creator /source-folder StrongWall\Database /output-folder StrongWall\bin\Debug
> copy StrongWall\Resources\hosts StrongWall\bin\Debug\hosts.custom
> ```

### Full Local Packaging (`build.ps1`)

1. Copy `build-config.ini.template` to `build-config.ini` and adjust paths/certificate settings.
2. Execute `build.ps1` in PowerShell:
   ```powershell
   .\build.ps1 --skip-sign --skip-update
   ```
   Omit `--skip-sign` and `--skip-update` when building signed release installers and `update.json` descriptors.
   Unless `--skip-update` is passed, `build.ps1` requires the update signing key (`update-sign-key-file` in `build-config.ini`, or the `STRONGWALL_UPDATE_SIGNING_KEY` environment variable): it embeds the matching public key into `StrongWall.exe` and signs `update.json` with the private key. Builds made with `--skip-update` carry no update key and cannot install updates.
   When building manually with MSBuild, pass the key as `/p:UpdatePublicKeyBase64=<64-byte Base64 public key>` to every MSBuild invocation of the solution's projects.

---

## Automated CI/CD & Signed Releases (GitHub Actions)

The repository includes a complete GitHub Actions workflow at `.github/workflows/build.yml`:

- **Continuous Integration (`push`, `pull_request`, `workflow_dispatch`)**:
  - Runs on a single toolchain, GitHub's `windows-2025` image with Visual Studio 2026 (MSBuild 18, asserted by the workflow) and the .NET SDK pinned by `global.json`; release assets are produced by this same toolchain. Dependabot (`.github/dependabot.yml`) proposes the SDK's servicing patches weekly; moving to another SDK major version is a manual decision.
  - Builds `Debug` and `Release` configurations, runs the `StrongWall.Tests` MSTest suite, validates all localized `.resx` resources (`resx-optimizer /compare`), compiles `profiles.json`, builds native `StrongWall_x64.msi`, `StrongWall_x86.msi`, and `StrongWall_arm64.msi` installers plus a Portable `.zip`, and publishes `SHA256SUMS.txt` artifacts.
- **Automated GitHub Releases (tags matching `v*`, e.g. `v1.0` or `v1.0.0`)**:
  - Generate an ECDSA P-256 signing keypair once using:
    ```powershell
    StrongWall.exe update-keygen
    ```
  - Store the printed `UPDATE_SIGNING_PRIVATE_KEY` value in the repository's **Settings -> Secrets and variables -> Actions** secrets (`UPDATE_SIGNING_PRIVATE_KEY`). When the secret is set, the workflow derives the corresponding 64-byte public verification key, embeds it into `StrongWall.exe` through the `UpdatePublicKeyBase64` MSBuild property (and checks that it is present in the built binary), and signs `update.json` during release publishing.
  - Optional Authenticode signing is automatically enabled if `CODESIGN_PFX_BASE64`, `CODESIGN_PFX_PASSWORD`, and (optionally) `CODESIGN_TIMESTAMP_URL` secrets are configured.

---

## License

StrongWall is free and open-source software licensed under the **GNU General Public License v3.0 (GPLv3)** (or, at your option, any later version). See [`LICENSE.txt`](LICENSE.txt) for the full license text.

### Third-Party Components Included in Source

| Component | Path | Author | License |
| --- | --- | --- | --- |
| TaskDialog | `Microsoft.Samples/TaskDialog/` | KevinGre ([CodeProject](https://www.codeproject.com/Articles/17026/TaskDialog-for-WinForms)) | Public Domain (see `Microsoft.Samples/TaskDialog/LICENSE.txt`) |
| DarkModeCS.cs | `StrongWall/` | BlueMystic ([Dark-Mode-Forms](https://github.com/BlueMystical/Dark-Mode-Forms)) | MIT (see `StrongWall/DarkModeCS.cs.LICENSE`) |
| Everything else | | Károly Pados ([TinyWall](https://github.com/pylorak/TinyWall)) and StrongWall contributors | GPLv3 |

Thread privilege elevation (`StrongWall.Windows/PrivilegeScope.cs`) is original code under GPLv3. It replaces Microsoft's `Privilege.cs` MSDN Magazine sample, whose license forbids combination with copyleft software and was therefore incompatible with GPLv3.

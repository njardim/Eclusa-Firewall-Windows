"""Block A of Docs/testes-vm.md. Each test starts from a saved state of the VM, so one failure does not spoil the next."""
import base64
import json
import os
import re
import socket
import time
import uuid

from driver import ANA, APPS, PASSWORD, RUI, SITE, Failed
from vm import VmError

NEW = r"C:\vmtest\msi\new.msi"
OLD = r"C:\vmtest\msi\old.msi"                  # the version before it
EXPORTED = r"C:\Users\Public\settings.eclusa"
# The versions under test, from the installers' names in the workflow.
VERSION, OLD_VERSION = (re.search(rf"^\s*{name} \d+ \w+-([\d.]+)-", os.environ["INSTALLERS"], re.M)[1] for name in ("new", "old"))
if os.environ.get("PREVIOUS") == "true":
    VERSION = OLD_VERSION
AUDIT = "{0CCE9226-69AE-11D9-BED3-505054503030}"
CONFIG = r"C:\ProgramData\Eclusa\config"
TRAY_CLOSES = 8          # a second tray waits 3 s for the first to close, then closes (TrayInstance.StartWait)

TESTS = []


def test(name, title, start, saves=None):
    def register(function):
        TESTS.append((name, title, start, saves, function))
        return function
    return register


# ---- first start and default block ----

@test("A1", "instalar e definir a password no primeiro arranque", "clean", "a1")
def a1(s):
    s.check(s.curl() == "0", "control: before installing, curl.exe reaches the network")
    s.check(s.connects("alpha") == "ok", "control: before installing, alpha reaches the network")
    s.install(NEW, basic=False)
    setup = dict(proc="msiexec", win="MsiDialogCloseClass")
    s.ui("find", 60, **setup)
    # Welcome, warning about remote access, licence (accept, then next), install. Up to 1.2.1 there was a folder in between.
    folder = ("%n",) if VERSION == "1.2.1" else ()
    for step, key in enumerate(("%n", "%n", "%a", "%n", *folder, "%i"), 1):
        time.sleep(1.5)
        s.ui("focus", **setup)
        s.vm.screenshot(f"wizard-{step}")
        s.keys(key)
    s.uac()
    s.ui("find", 180, proc="Eclusa", id="txtConfirm")
    s.vm.screenshot("first-password")
    s.check(not s.consent_open(), "setting the first password does not ask for elevation")
    s.check(not s.wait_tray()["elevated"], "the tray that asks for it runs without elevation")
    s.check(not s.there(0, proc="Eclusa", name="Not now"), "there is no 'Not now'")
    # The installer starts a tray, and so does the service it has just started, in the first minutes after Windows started.
    time.sleep(TRAY_CLOSES)
    trays = s.tray_processes()
    s.check(len(trays) == 1, f"one tray runs: {trays}")
    s.ui("focus", **setup)
    s.vm.screenshot("wizard-end")
    s.keys("%f")
    s.wait_msi()
    s.check(s.products()[0][1].startswith(VERSION), f"installed: {s.products()}")


@test("A2", "sem password o tabuleiro fecha e a rede continua bloqueada", "a1")
def a2(s):
    s.ui("focus", proc="Eclusa", id="txtPassword")
    s.keys("%{F4}")
    s.ui("find", 10, proc="Eclusa", win="#32770", type="Button", name="Set password")
    s.vm.screenshot("why-a-password")
    s.keys("{ESC}")
    end = time.time() + 15
    while s.tray_processes() and time.time() < end:
        time.sleep(0.5)
    s.check(not s.tray_processes(), "closing the explanation closes the tray")
    s.expect_curl_blocked("nobody allowed it and no password is set")
    s.expect_blocked("alpha", "nobody allowed it")
    s.vm.call("ana", "start", file=r"C:\Program Files\Eclusa\Eclusa.exe", shell=True)
    s.check(bool(s.there(30, proc="Eclusa", id="txtConfirm")), "starting Eclusa again asks for the password again")


@test("A3", "comprimento mínimo da password", "a1", "installed")
def a3(s):
    s.set_first_password("Nove-9999")
    s.check(bool(s.there(8, proc="Eclusa", name="at least 10 characters")), "9 characters are refused, with the reason")
    s.keys("{ENTER}")
    s.check(bool(s.there(3, proc="Eclusa", id="txtConfirm")), "the form stays open")
    s.set_first_password("Dez-101010", "Dez-101011")
    s.check(bool(s.there(8, proc="Eclusa", name="do not match")), "two different passwords are refused")
    s.keys("{ENTER}")
    s.set_first_password("Dez-101010")
    s.check(s.ui("gone", 15, proc="Eclusa", id="txtConfirm"), "10 characters are accepted")
    # From here on the tests use the usual password: change it in Manage.
    s.open_manage("Dez-101010")
    s.tab("General")
    s.ui("click", id="chkChangePassword", **s.MANAGE)
    s.type_into(PASSWORD, id="txtPassword", **s.MANAGE)
    s.type_into(PASSWORD, id="txtPasswordAgain", **s.MANAGE)
    written = password_written(s)
    s.apply_manage("Dez-101010")
    s.check(s.ui("gone", 15, **s.MANAGE), "Manage closes")
    # The tray sends the new password once Manage has closed, and the service takes seconds to check the old one and store
    # it. A snapshot pauses Windows: taken before then, it holds the change half done, and A4 restarts Windows soon after
    # loading it, which can end the change and leave the old password to every test that follows.
    end = time.time() + 60
    while ((now := password_written(s)) in ("", written)) and (time.time() < end):
        time.sleep(1)
    s.check(bool(written) and (now not in ("", written)), "the service stores the new password")


def password_written(s):
    """When the service last wrote its password file, which it writes anew for each password it sets; empty if unknown."""
    return s.ps(r"(Get-Item -LiteralPath C:\ProgramData\Eclusa\pwd -Force -ErrorAction SilentlyContinue).LastWriteTimeUtc.Ticks; exit 0", check=False).strip()


@test("A4", "reinício: há endereço IP e nada sem permissão tem rede", "installed", "ready")
def a4(s):
    # A program that starts with Windows, before anybody logs on, and keeps trying.
    s.ps(rf"""
        $ip = (Resolve-DnsName example.com -Type A | ? IPAddress | select -First 1).IPAddress
        $a = New-ScheduledTaskAction -Execute '{APPS}\watcher.exe' -Argument "watch C:\vmtest\out\boot.log $ip 443"
        Register-ScheduledTask boot-watch -Action $a -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest | Out-Null""")
    restart(s)
    s.ps("Unregister-ScheduledTask boot-watch -Confirm:$false; Get-Process watcher -ErrorAction SilentlyContinue | Stop-Process -Force; exit 0")
    tries = s.ps(r"Get-Content C:\vmtest\out\boot.log").splitlines()
    through = [t for t in tries if t.endswith(" ok")]
    s.note(f"from the start of Windows: {len(tries)} tries, first {tries[0] if tries else '-'}, last {tries[-1] if tries else '-'}")
    s.check(len(tries) > 20 and not through, f"no try got through while Windows started ({len(through)})")
    s.check("10.0.2.15" in s.ps("ipconfig"), "the computer has its address (DHCP)")
    s.expect_curl_blocked("after the restart")
    s.expect_blocked("alpha", "after the restart")
    s.check(not s.wait_tray()["elevated"], "an administrator's tray starts without elevation")
    end = time.time() + 60
    while (wsl := wsl_defaults(s)) != "Block Block" and time.time() < end:
        time.sleep(3)
    s.check(wsl == "Block Block", f"the Hyper-V firewall blocks WSL 2 even before it is installed: {wsl or 'nothing set'}")


def wsl_defaults(s):
    return s.ps("""$x = Get-NetFirewallHyperVVMSetting -PolicyStore ActiveStore -Name '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -ErrorAction SilentlyContinue
        if ($x) { "$($x.DefaultInboundAction) $($x.DefaultOutboundAction)" }; exit 0""", check=False)


def restart(s, user="ana", early=None):
    """early: what to do as soon as Windows is up, about when the user logs on."""
    s.vm.restarting()
    s.ps("shutdown /r /t 3", check=False)   # not at once: the answer has to get out first
    s.forget()
    s.vm.wait_agent("system", 240)
    if early:
        early()
    s.vm.wait_agent(user, 240)
    rescued = s.ps(r"Get-Content C:\vmtest\out\rescue.txt -ErrorAction SilentlyContinue; Remove-Item C:\vmtest\out\rescue.txt -ErrorAction SilentlyContinue; exit 0")
    if rescued:
        s.note("a test agent had to be started again: " + rescued)
    time.sleep(8)
    end = time.time() + 240
    while True:
        try:
            s.keys("{ESC}")     # Windows opens the Start menu at a user's first logon
            return
        except VmError as e:    # "Preparing Windows" still covers the desktop
            if "denied" not in str(e) or time.time() > end:
                raise
            time.sleep(10)


# ---- allowing programs ----

# admin: "Require admin rights for changes" is on, as in a new installation: a tray without elevation asks Windows first.

def by_file(s, admin=True):
    s.expect_blocked("alpha", "before it is allowed")
    s.allow_by_file(rf"{APPS}\alpha.exe", admin)
    s.expect_network("alpha", "it was chosen")
    s.expect_blocked("beta", "only alpha was chosen")
    s.expect_curl_blocked("only alpha was chosen")


def by_process(s, admin=True):
    s.open_window("beta")
    s.expect_blocked("beta", "before it is allowed")
    s.tray("Whitelist by process")
    if admin:
        s.elevation()
    s.expect_password_prompt("Whitelist by process")
    s.check(not s.there(proc="Eclusa", id="listView"), "the list of processes is not shown before the password")
    s.give_password()
    s.ui("click", proc="Eclusa", win="ProcessesForm|Processes - Eclusa", name=r"^beta(\.exe)?$", timeout=20)
    s.vm.screenshot("processes")
    s.ui("click", proc="Eclusa", win="ProcessesForm|Processes - Eclusa", id="btnOK")
    s.expect_network("beta", "it was chosen")
    s.expect_blocked("gamma", "it was not chosen")
    s.close_window("beta")


BALLOON = dict(win="Windows.UI.Core.CoreWindow", type="Text", name="Click on the inner area")


def wait_pick(s):
    """The service takes a moment to check the password; a balloon then says that a window can be clicked."""
    time.sleep(5)
    s.vm.screenshot("click-a-window")


def by_window(s, admin=True):
    s.open_window("gamma", top=430)     # below the password prompt, which Windows opens anywhere near the upper left corner
    s.expect_blocked("gamma", "before it is allowed")
    s.tray("Whitelist by window")
    if admin:
        s.elevation()
    s.expect_password_prompt("Whitelist by window")
    s.ui("click", win="gamma window")
    s.expect_blocked("gamma", "a click on its window before the password allows nothing")
    s.give_password()
    wait_pick(s)
    s.tray("Whitelist by window")
    s.check(bool(s.toast("cancelled")), "choosing the option again cancels it")
    s.ui("click", win="gamma window")
    s.expect_blocked("gamma", "the choice was cancelled")
    s.tray("Whitelist by window")
    if admin:
        s.elevation()       # none if the elevated tray has not given way yet
    s.expect_password_prompt("Whitelist by window, again")
    s.give_password()
    wait_pick(s)
    # Clicks on Windows itself choose nothing: the balloon that explains what to do, the taskbar and the desktop.
    s.check(bool(s.there(8, **BALLOON)), "a balloon says what to do")
    s.ui("click", **BALLOON)
    s.ui("clickat", x=90, y=780)
    s.ui("clickat", x=1000, y=120)
    time.sleep(2)
    s.ui("click", win="gamma window")   # would do nothing if one of those had been taken as the choice
    s.expect_network("gamma", "its window was clicked")
    s.expect_blocked("delta", "nobody chose it")
    s.close_window("gamma")
    s.check(set(s.exceptions(admin=admin)) == {"alpha.exe", "beta.exe", "gamma.exe"}, "only the three programs chosen are allowed")


test("A5", "permitir por executável", "ready", "a5")(by_file)
test("A6", "permitir por processo", "a5", "a6")(by_process)
test("A7", "permitir por janela", "a6")(by_window)


@test("A7-prep", "permitir o terceiro programa, para os testes seguintes", "a6", "allowed")
def third(s):
    s.allow_by_file(rf"{APPS}\gamma.exe")
    s.expect_network("gamma", "it was chosen")
    # The tests that start from here find the tray as after a logon: the elevated one gives way once it has nothing open.
    s.hand_back()


@test("A5-A7b", "o mesmo sem elevação, com a opção de administrador desligada", "ready")
def without_elevation(s):
    s.open_manage()
    s.check(s.checkbox("chkRequireAdminForChanges"), "a new installation requires an administrator for changes")
    s.checkbox("chkRequireAdminForChanges", False)
    s.apply_manage()
    s.ui("gone", 15, **s.MANAGE)
    s.start_tray(elevated=False)
    by_file(s, admin=False)
    by_process(s, admin=False)
    by_window(s, admin=False)
    s.check(not s.consent_open() and not s.tray_elevated(), "Windows was not asked for elevation: the tray is still without it")


@test("A8", "cancelar não cria exceções", "allowed")
def a8(s):
    # Windows' prompt first: declined, nothing is asked or opened, the tray says why and stays as it was.
    s.check(not s.tray_elevated(), "control: the tray runs without elevation, as after a logon")
    for item in ("executable", "process", "window"):
        s.tray("Whitelist by " + item)
        s.elevation(accept=False)
        s.expect_no_password_prompt(f"Whitelist by {item}, the elevation declined")
        s.check(not s.there(id="1148", **s.OPEN_FILE) and not s.there(proc="Eclusa", id="listView"), "declining the elevation opens nothing")
    s.check(bool(s.toast("requires administrator rights")), "the tray says why")
    s.keys("^+p")       # the same through its key
    s.elevation(accept=False)
    s.expect_no_password_prompt("Ctrl+Shift+P, the elevation declined")
    s.check(not s.tray_elevated(), "the tray is still without elevation")
    before = s.exceptions()
    for item in ("executable", "process", "window"):
        s.tray("Whitelist by " + item)
        s.elevation()       # none if the elevated tray has not given way yet
        s.expect_password_prompt("Whitelist by " + item)
        s.cancel_password()
        s.check(not s.there(2, id="1148", **s.OPEN_FILE) and not s.there(proc="Eclusa", id="listView"), "cancelling the password opens nothing")
    s.tray("Whitelist by executable")
    s.elevation()
    s.expect_password_prompt("Whitelist by executable")
    s.give_password()
    s.ui("find", 10, id="1148", **s.OPEN_FILE)
    s.keys("{ESC}")
    s.tray("Whitelist by process")
    s.elevation()
    s.expect_password_prompt("Whitelist by process")
    s.give_password()
    processes = dict(proc="Eclusa", win="ProcessesForm|Processes - Eclusa")
    s.ui("click", 15, id="btnCancel", **processes)
    s.check(s.ui("gone", 10, **processes), "Cancel closes the list of processes")   # a menu opened before that takes the click away
    s.tray("Whitelist by window")
    s.elevation()
    s.expect_password_prompt("Whitelist by window")
    s.give_password()
    s.tray("Whitelist by window")       # cancels the choice, in the tray that waits for it
    after = s.exceptions()
    s.check(before == after, f"the exceptions are the same: {after}")


@test("A9", "a escolha não se perde se a autorização expirar", "allowed")
def a9(s):
    s.tray("Whitelist by executable")
    s.elevation()
    s.expect_password_prompt("Whitelist by executable")
    s.give_password()
    s.ui("find", 15, id="1148", **s.OPEN_FILE)
    time.sleep(130)
    s.choose_file(rf"{APPS}\delta.exe")
    s.expect_password_prompt("the authorization expired while choosing")
    s.expect_blocked("delta", "the password was not given again yet")
    s.give_password()
    s.expect_network("delta", "the choice was kept")


# ---- Manage ----

@test("A10", "Gerir pede a elevação do Windows antes da password e mostra as exceções, também sem ela", "allowed")
def a10(s):
    s.check(not s.tray_elevated(), "control: the tray runs without elevation, as after a logon")
    s.tray("Manage")
    s.check(s.elevation(accept=False), "Windows asks for elevation first")      # and Eclusa has not asked for its password yet
    s.expect_password_prompt("Manage, the elevation declined")
    s.give_password("wrong-password")
    s.check(not s.there(3, **s.MANAGE), "a wrong password does not open Manage")
    s.open_manage(accept=False)
    s.check(not s.tray_elevated(), "declined, Manage opens without elevation")
    names = s.listed()
    s.vm.screenshot("manage-without-elevation")
    s.check({"alpha.exe", "beta.exe", "gamma.exe"} <= set(names), f"it lists what was allowed: {names}")
    s.close_manage()
    s.open_manage()
    s.check(s.tray_elevated(), "accepted, Manage opens in an elevated tray")
    names = s.listed()
    s.vm.screenshot("manage")
    s.check({"alpha.exe", "beta.exe", "gamma.exe"} <= set(names), f"it lists what was allowed: {names}")
    s.check("eclusa.exe" not in names, "cancelling the choice of a window did not allow Eclusa itself")
    log = s.ps(r"Get-Content C:\ProgramData\Eclusa\logs\service.log -ErrorAction SilentlyContinue; exit 0")
    s.check("is not as Eclusa set it" not in log, "the service recognises its own Windows Firewall rules")


@test("A11", "password errada em Aplicar não perde as alterações", "allowed")
def a11(s):
    s.open_manage()
    s.tab("Application Exceptions")
    s.ui("click", name=r"^alpha\.exe$", **s.MANAGE)
    s.ui("click", id="btnAppModify", **s.MANAGE)
    editor = dict(proc="Eclusa", win="ApplicationExceptionForm|Add/Modify Firewall Exception - Eclusa")
    s.ui("click", 10, id="chkRestrictToLocalNetwork", **editor)
    s.check(s.ui("find", id="chkRestrictToLocalNetwork", **editor)["checked"], "alpha is limited to the local network in the editor")
    s.ui("click", id="btnOK", **editor)
    s.ui("gone", 10, **editor)
    s.ui("click", id="btnOK", **s.MANAGE)
    s.expect_password_prompt("Apply")
    s.give_password("wrong-password")
    s.check(bool(s.there(3, **s.MANAGE)), "Manage stays open after the wrong password")
    s.expect_network("alpha", "nothing was applied yet")
    s.apply_manage()
    s.check(s.ui("gone", 15, **s.MANAGE), "with the right one it closes")
    end = time.time() + 15
    while s.connects("alpha") == "ok" and time.time() < end:
        time.sleep(1)
    s.expect_blocked("alpha", "it is now limited to the local network")
    s.expect_network("beta", "it was not changed")


@test("A12", "mudar uma opção no tabuleiro não apaga exceções", "allowed")
def a12(s):
    # Declined, the option stays as it was: "on" below would otherwise be "off".
    s.tray("Enable blocklists")
    s.elevation(accept=False)
    s.expect_no_password_prompt("Enable blocklists, the elevation declined")
    before = s.exceptions()
    for turn in ("on", "off"):
        s.tray("Enable blocklists")
        s.elevation()
        s.expect_password_prompt("Enable blocklists")
        s.give_password()
        time.sleep(3)
        s.open_manage()
        s.check(s.checkbox("chkEnableBlocklists") == (turn == "on"), f"the blocklists are {turn}")
        after = s.listed()
        s.close_manage()
        s.check(before == after and len(after) >= 3, f"all exceptions are still there: {after}")
        for program in ("alpha", "beta", "gamma"):
            s.expect_network(program, "still allowed")
    s.expect_blocked("delta", "still not allowed")


# After starting in Block all the computer has no address. Windows waits up to 32 s for the answer to a request it has already
# sent before it sends another; the rest is for the address, its DNS and the test itself.
RETURN = 45


@test("A23", "Gerir aberto: o tabuleiro não altera exceções, e Bloquear tudo sobrevive", "allowed")
def a23(s):
    s.open_manage()
    for item in ("executable", "process", "window"):
        s.tray("Whitelist by " + item)
        s.expect_no_password_prompt(f"Whitelist by {item} while Manage is open", 1.5)
    for key in "epw":
        s.keys("^+" + key)
        s.expect_no_password_prompt(f"Ctrl+Shift+{key.upper()} while Manage is open", 1.5)
    s.check(not s.there(id="1148", **s.OPEN_FILE) and not s.there(proc="Eclusa", id="listView"), "nothing to choose from opens")
    s.check(not s.consent_open(), "and Windows is not asked for elevation")
    s.tray("Change mode", "Block all")
    time.sleep(3)
    s.expect_blocked("alpha", "Block all")
    option = not s.checkbox("chkAutoLearnAskInbound")
    s.checkbox("chkAutoLearnAskInbound", option)
    s.apply_manage()
    s.check(s.ui("gone", 15, **s.MANAGE), "Manage applies the option")
    s.expect_blocked("alpha", "Manage did not undo Block all")
    restart(s)
    s.wait_tray()
    s.expect_blocked("alpha", "Block all survives the restart")
    s.tray("Change mode", "Normal protection")
    s.elevation(accept=False)
    s.expect_no_password_prompt("leaving Block all, the elevation declined")
    s.expect_blocked("alpha", "declined, it stays in Block all")
    s.open_manage()
    s.check(s.checkbox("chkAutoLearnAskInbound") == option, "the option was saved")
    s.check({"alpha.exe", "beta.exe", "gamma.exe"} <= set(s.listed()), "so were the exceptions")
    s.close_manage()
    s.tray("Change mode", "Normal protection")
    s.elevation()
    s.expect_password_prompt("leaving Block all")
    s.give_password()
    s.expect_network("alpha", "back in Normal", timeout=RETURN)


@test("A24", "outro programa no lugar do permitido não herda a rede", "allowed")
def a24(s):
    tool = r"C:\ProgramData\Teste\tool.exe"
    s.ps(rf"New-Item C:\ProgramData\Teste -ItemType Directory | Out-Null; Copy-Item '{APPS}\delta.exe' {tool}")
    s.allow_by_file(tool)
    s.expect_network(tool, "it was chosen")
    s.ps(r"Remove-Item C:\ProgramData\Teste -Recurse -Force")
    s.ps(rf"""
        $c = New-Object PSCredential('rui', (ConvertTo-SecureString '{RUI}' -AsPlainText -Force))
        $script = "md C:\ProgramData\Teste; copy '{APPS}\epsilon.exe' {tool}"
        $e = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
        Start-Process powershell.exe -Credential $c -WorkingDirectory C:\ -ArgumentList '-NoProfile', '-EncodedCommand', $e -Wait""", "ana-high")
    owner = s.ps(rf"(Get-Acl {tool}).Owner; (Get-FileHash {tool}).Hash -eq (Get-FileHash '{APPS}\epsilon.exe').Hash")
    s.check("rui" in owner and "True" in owner, "a standard user put another program in its place")
    s.expect_blocked(tool, "it is not the program that was allowed")
    text = s.toast("program file changed|changed after you allowed", 130)    # the service looks every minute, and the tray asks it every 30 s
    s.vm.screenshot("changed-file")
    s.check(bool(text), f"the tray says so: {text}")
    s.expect_network("alpha", "the others are not affected")


# What the computer's address, its DNS and two allowed programs (one to an address, one to a name) do, ten times a second.
RETURN_LOG = r"""
    $ErrorActionPreference = 'Continue'
    function now { (Get-Date).ToUniversalTime().ToString('HH:mm:ss.fff') }
    $last = ''; $name = $null; $lastName = ''; $end = (Get-Date).AddSeconds(200)
    $log = [IO.StreamWriter]::new('C:\vmtest\out\return.log', $false); $log.AutoFlush = $true
    while ((Get-Date) -lt $end) {
        $ip = ([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ? { $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback' } | % {
            $p = $_.GetIPProperties()
            (($p.UnicastAddresses | ? { $_.Address.AddressFamily -eq 'InterNetwork' } | % { "$($_.Address) $($_.DuplicateAddressDetectionState)" }) -join ' ') + ' dns ' + ($p.DnsAddresses -join ' ') }) -join '; '
        if ($ip -ne $last) { $log.WriteLine("$(now) address $ip"); $last = $ip }
        if (-not $name) { $asked = now; $name = [Net.Dns]::GetHostAddressesAsync('example.com') }
        elseif ($name.IsCompleted) {
            $r = if ($name.IsFaulted) { $name.Exception.InnerException.SocketErrorCode } else { 'ok' }
            if ($r -ne $lastName) { $log.WriteLine("$(now) name $r (asked $asked)"); $lastName = $r }
            $name = $null
        }
        Start-Sleep -Milliseconds 100
    }"""


@test("A35", "arrancar em Bloquear tudo e voltar a Normal: a rede volta logo", "allowed")
def a35(s):
    site = s.ps(f"wevtutil sl Microsoft-Windows-Dhcp-Client/Operational /e:true /q:true; (Resolve-DnsName {SITE} -Type A | ? IPAddress | select -First 1).IPAddress")
    encoded = base64.b64encode(RETURN_LOG.encode("utf-16-le")).decode()
    for wait, state in ((5, "Windows is still asking"), (150, "Windows gave up")):     # for an address
        s.tray("Change mode", "Block all")
        restart(s)
        s.wait_tray()
        s.expect_blocked("alpha", "Block all survives the restart")
        time.sleep(wait)
        s.ps(rf"""
            Remove-Item C:\vmtest\out\alpha.log, C:\vmtest\out\beta.log -ErrorAction SilentlyContinue
            Start-Process '{APPS}\alpha.exe' -ArgumentList 'watch C:\vmtest\out\alpha.log {site} 443'
            Start-Process '{APPS}\beta.exe' -ArgumentList 'watch C:\vmtest\out\beta.log {SITE} 443'""", "ana")
        s.ps(f"Start-Process powershell.exe -ArgumentList '-NoProfile', '-EncodedCommand', '{encoded}'")
        s.tray("Change mode", "Normal protection")
        s.elevation()       # the tray Windows starts is without elevation; the time counts from the password
        s.expect_password_prompt("leaving Block all")
        began = s.ps("(Get-Date).ToUniversalTime().ToString('HH:mm:ss.fff')")
        s.give_password()
        end = time.time() + 150
        while time.time() < end and "ok" not in s.ps(r"Select-String -Path C:\vmtest\out\beta.log -Pattern ' ok' | select -First 1 | % Line", check=False):
            time.sleep(2)
        time.sleep(3)
        s.note(f"{state}; password given at {began}")
        for line in s.ps(r"""
                foreach ($p in 'alpha', 'beta') {
                    $last = ''; Get-Content "C:\vmtest\out\$p.log" | % { $t, $r = $_ -split ' ', 2; if ($r -ne $last) { "$t $p $r"; $last = $r } } | select -Last 8 }
                Get-Content C:\vmtest\out\return.log
                Get-WinEvent -LogName Microsoft-Windows-Dhcp-Client/Operational, Microsoft-Windows-Dhcp-Client/Admin -ErrorAction SilentlyContinue | ? TimeCreated -gt (Get-Date).AddMinutes(-4) | ? Id -in 50009, 1001, 50013, 50028 |
                    % { "$($_.TimeCreated.ToUniversalTime().ToString('HH:mm:ss.fff')) dhcp $($_.Id) $(($_.Message -split "`n")[0])" }""", check=False).splitlines():
            s.note(line.strip())
        back = s.ps(r"(Select-String -Path C:\vmtest\out\beta.log -Pattern ' ok' | select -First 1).Line; Get-Process alpha, beta -ErrorAction SilentlyContinue | Stop-Process -Force; exit 0")
        s.check(back, f"the network is back: {state}")
        clock = lambda t: sum(float(x) * k for x, k in zip(t.split()[0].split(":"), (3600, 60, 1)))
        took = (clock(back) - clock(began)) % 86400
        s.check(took < RETURN, f"it took less than {RETURN} s: {took:.1f} s")


# ---- AutoLearn ----

ALERT = dict(proc="Eclusa", win="Eclusa AutoLearn Alert")


def start_autolearn(s):
    """In an elevated tray: the tray without elevation asks Windows first, and the elevated one keeps the AutoLearn key."""
    s.tray("Change mode", "Autolearn")
    s.elevation()
    s.expect_password_prompt("starting AutoLearn")
    s.give_password()
    time.sleep(3)


PASSWORD_BALLOON = dict(win="Windows.UI.Core.CoreWindow", type="Text", name="password is needed again")
# A tray without elevation cannot answer for an administrator: its notice says so, and a click on it asks Windows first.
ELEVATION_BALLOON = dict(win="Windows.UI.Core.CoreWindow", type="Text", name="waiting for your decision, which requires administrator")
NOTICE = dict(win="Windows.UI.Core.CoreWindow", type="Text", name="waiting for your decision")    # either of them


def keep_notifications(s, seconds=30):
    """Settings > Accessibility > "Dismiss notifications after this amount of time": five seconds are too few here."""
    s.ps(r"""
        Add-Type -Namespace Vm -Name Spi -MemberDefinition '[DllImport("user32.dll", SetLastError = true)] public static extern bool SystemParametersInfo(uint action, uint param, IntPtr value, uint update); [DllImport("user32.dll")] public static extern bool SystemParametersInfo(uint action, uint param, out uint value, uint update);'
        [Vm.Spi]::SystemParametersInfo(0x2017, 0, [IntPtr]SECONDS, 3) | Out-Null
        $now = [uint32]0; [Vm.Spi]::SystemParametersInfo(0x2016, 0, [ref]$now, 0) | Out-Null
        if ($now -ne SECONDS) { throw "notifications stay for $now s" }""".replace("SECONDS", str(seconds)), to="ana")


def click_balloon(s, again, balloon=PASSWORD_BALLOON):
    """Clicks Eclusa's balloon about the password (or another one). Windows shows it for a limited time: until it is on
    screen, again() makes Eclusa show the next one. Like a person, this waits a second, until the balloon has slid
    into place, uses only the mouse (the agent's usual click first brings the window to the front, which gives a
    notification the keyboard), and clicks once more while the balloon is still there. A balloon that goes right after a
    click was clicked: the caller then checks what that opened, and that click is never repeated. One that goes later
    has only expired."""
    end = time.time() + 180
    while time.time() < end:
        if s.there(6, **balloon):
            time.sleep(1)
            clicked = 0
            while True:
                try:
                    s.ui("click", 0, mouse=True, **balloon)
                    clicked = time.time()
                except VmError as e:
                    if not re.search("not found|no place on screen", str(e)):
                        raise
                    break
                while time.time() - clicked < 1.2:
                    # Two looks: in A14 on 23 December one look missed it 1.0 s after the click, and it was on screen 8 s later.
                    if s.there(0, **s.PROMPT) or (balloon is not PASSWORD_BALLOON and s.consent_open()) or not (s.there(0, **balloon) or s.there(0.5, **balloon)):
                        s.note(f"the balloon went {time.time() - clicked:.1f} s after the click")
                        return
                s.note("the balloon is still there: Windows did not take the click")
            s.vm.screenshot("balloon-expired")
        s.note("no balloon to click yet")
        again()
    raise Failed("the balloon does not come, or does not react to clicks")


def expect_keyboard(s, what):
    """The password prompt is in front within 3 seconds (a notification that was clicked takes one to go) and stays there."""
    end = time.time() + 3
    while not s.ui("foreground")["name"].startswith("Password") and time.time() < end:
        time.sleep(0.2)
    front = s.ui("foreground")
    s.note(f"in front after {3 - max(0, end - time.time()):.1f} s: {front['name']!r}, {front.get('class')} of "
           + s.ps(f"(Get-Process -Id {front.get('pid') or 0}).ProcessName", check=False).strip())
    time.sleep(2)
    s.check(s.ui("foreground")["name"].startswith("Password"), what)


def lock_and_unlock(s, meanwhile=lambda: None):
    s.vm.call("ana", "lock")
    time.sleep(4)
    s.vm.screenshot("locked")
    locked = "@(Get-Process LogonUI -ErrorAction SilentlyContinue).Count"
    s.check(s.ps(locked).strip() != "0", "the session is locked")
    meanwhile()
    for attempt in range(1, 6):
        if attempt % 2:
            s.vm.press("ret")   # leaves the picture, clicks a notification on it, or closes the message of the try before
        else:
            s.ui("clickat", x=400, y=300)       # what a person does when typing does nothing
        time.sleep(3)
        s.vm.type_keys(ANA + "\n")
        time.sleep(6)
        if s.ps(locked).strip() == "0":
            break
        front = s.ui("foreground")
        s.note(f"the session is still locked (try {attempt}); the keyboard is with {front['name']!r}, {front.get('class')} of "
               + s.ps(f"(Get-Process -Id {front.get('pid') or 0}).ProcessName", check=False).strip())
        s.vm.screenshot("still-locked")
    else:
        raise Failed("the session does not unlock")
    s.vm.screenshot("unlocked")
    s.check(not s.there(0, **s.PROMPT), "Eclusa did not ask for its password under the lock screen")


def leave_autolearn(s):
    s.tray("Change mode", "Normal protection")
    if s.there(3, win="#32770", proc="Eclusa", type="Button", name="^No$"):
        s.vm.screenshot("leaving-autolearn")    # programs still waiting for an answer: do not review them
        s.ui("click", win="#32770", proc="Eclusa", type="Button", name="^No$")     # a notification may have the keyboard
    time.sleep(3)


def wait_alert(s, program, timeout=40):
    """Runs a program until AutoLearn asks about it."""
    end = time.time() + timeout
    while time.time() < end:
        r = s.connects(program)
        s.check(r != "ok", f"{program} stays blocked until it is allowed ({r})")
        for _ in range(8):
            asked = s.there(0, id="lblExecutablePath", **ALERT)
            if [t for t in asked if f"{program}.exe" in t["name"].lower()]:
                return
            if asked:
                s.note(f"AutoLearn also asks about {asked[0]['name']}: blocked")
                answer(s, "btnBlock")
            time.sleep(0.5)
    raise Failed(f"AutoLearn did not ask about {program}")


def answer(s, button):
    s.ui("click", id=button, **ALERT)


def from_other_computer():
    """What a computer on the local network gets from port 5201 of the VM."""
    try:
        with socket.create_connection(("127.0.0.1", 15201), 8) as c:
            c.settimeout(8)
            return c.recv(100).decode()
    except OSError:
        return ""


@test("A13", "aprendizagem: só o programa permitido ganha rede, para fora e para dentro", "allowed")
def a13(s):
    s.tray("Change mode", "Autolearn")
    s.elevation(accept=False)
    s.expect_no_password_prompt("starting AutoLearn, the elevation declined")
    s.check(bool(s.toast("requires administrator rights")), "declined, the tray says why")
    s.open_manage()
    s.checkbox("chkAutoLearnAskInbound", True)
    s.apply_manage()
    s.ui("gone", 15, **s.MANAGE)
    start_autolearn(s)
    wait_alert(s, "delta")
    s.vm.screenshot("autolearn-alert")
    answer(s, "btnAllow")
    s.expect_no_password_prompt("Allow within 10 minutes", 2)
    s.expect_network("delta", "it was allowed")
    s.expect_curl_blocked("another program was allowed")
    if s.there(5, **ALERT):
        s.keys("{ESC}")
    s.vm.call("ana", "start", file=rf"{APPS}\alpha.exe", args="listen 5201")
    time.sleep(1)
    s.check(from_other_computer() == "", "another computer does not reach alpha, which is allowed out only")
    asked, end = None, time.time() + 40
    while not asked and time.time() < end:
        from_other_computer()
        for t in s.there(2, id="lblPromptMessage", **ALERT):
            if "alpha" in t["name"].lower():
                asked = t["name"]
            else:
                answer(s, "btnBlock")
    s.check(asked is not None, f"AutoLearn asks about the incoming connection: {asked}")
    s.vm.screenshot("autolearn-inbound")
    answer(s, "btnAllow")
    end = time.time() + 20
    while (reply := from_other_computer()) == "" and time.time() < end:
        time.sleep(1)
    s.check("hello from alpha" in reply, f"allowed, alpha answers the other computer: {reply.strip()!r}")


@test("A14", "aprendizagem: a password volta a ser pedida", "allowed")
def a14(s):
    keep_notifications(s)
    start_autolearn(s)
    wait_alert(s, "delta")
    # A balloon comes after the unlock and is not answered. Nobody uses the computer for 10 minutes, so Windows leaves it on
    # screen: one more must not wait behind it, or the click on it is lost.
    lock_and_unlock(s, lambda: s.expect_blocked("watcher", "the session is locked"))
    s.check(bool(s.there(20, **PASSWORD_BALLOON)), "a balloon says that a program waits")
    answer(s, "btnAllow")
    s.expect_password_prompt("the session was locked meanwhile")
    s.give_password()
    s.expect_network("delta", "the password was given")
    wait_alert(s, "watcher")        # what the balloon was about; Windows' own programs may have been waiting too
    answer(s, "btnBlock")
    time.sleep(605)
    # The service names no program any more; a balloon says how many wait, and leads to the password.
    def epsilon_waits():
        s.expect_blocked("epsilon", "10 minutes have passed")
        s.check(not [t for t in s.there(0, id="lblExecutablePath", **ALERT) if "epsilon" in t["name"].lower()], "no alert names epsilon")
        if s.there(0, **ALERT):
            answer(s, "btnBlock")   # fetched before the 10 minutes were over
    s.note("the balloon is still on screen" if s.there(0, **PASSWORD_BALLOON) else "the balloon has gone")
    epsilon_waits()
    # The elevated tray says that the password is needed. Had it given way meanwhile (its key gone, nothing open for a minute),
    # the tray without elevation would say that an administrator is needed, and a click on that asks Windows first.
    click_balloon(s, epsilon_waits, NOTICE)
    s.elevation()
    s.expect_password_prompt("10 minutes have passed")
    s.give_password()
    wait_alert(s, "epsilon")
    answer(s, "btnAllow")
    s.expect_no_password_prompt("Allow within 10 minutes", 2)
    s.expect_network("epsilon", "the password was given")
    leave_autolearn(s)
    start_autolearn(s)     # checks that it asks again


@test("A28", "nenhum alerta tapa o pedido de password", "allowed")
def a28(s):
    s.open_manage()
    s.checkbox("chkAutoLearnPasswordEveryAllow", True)
    s.apply_manage()
    s.ui("gone", 15, **s.MANAGE)
    start_autolearn(s)
    wait_alert(s, "delta")
    s.connects("epsilon")
    answer(s, "btnAllow")
    s.expect_password_prompt("every Allow asks for it")
    for _ in range(20):
        s.connects("epsilon") if _ % 7 == 0 else None
        s.check(not s.there(0, **ALERT), "no alert opens over the password prompt") if _ in (0, 6, 13, 19) else None
        time.sleep(0.6)
    s.vm.screenshot("prompt-alone")
    s.check(s.ui("foreground")["name"].startswith("Password"), "the password prompt keeps the keyboard")
    s.give_password()
    s.expect_network("delta", "the password was given")
    wait_alert(s, "epsilon")
    s.check(True, "the next alert comes afterwards")


@test("A30", "o pedido de password abre à frente de um alerta e de uma notificação do Windows, com o teclado", "allowed")
def a30(s):
    keep_notifications(s)
    start_autolearn(s)
    wait_alert(s, "delta")
    # This takes back the authorization, as the 10 minutes do. The program that tries meanwhile is announced afterwards.
    lock_and_unlock(s, lambda: s.expect_blocked("epsilon", "the session is locked"))
    s.check(bool(s.there(0, **ALERT)), "control: the alert about delta is still open")
    def another_waits():        # Eclusa shows the balloon again only when more programs wait
        s.expect_blocked("epsilon", "the session was locked meanwhile")
        s.expect_curl_blocked("the session was locked meanwhile")
    click_balloon(s, another_waits)
    s.expect_password_prompt("the balloon was clicked with an alert open")
    s.vm.screenshot("prompt-over-alert")
    expect_keyboard(s, "it has the keyboard")
    s.cancel_password()
    # Windows gives the keyboard to its own notifications at times; when the alert closes, it goes back to them.
    s.ps(r"""
        [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
        [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
        $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
        $xml.LoadXml('<toast scenario="reminder"><visual><binding template="ToastGeneric"><text>VM test notice</text></binding></visual><actions><action content="Later" arguments="later"/></actions></toast>')
        $app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
        [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show((New-Object Windows.UI.Notifications.ToastNotification $xml))""", to="ana")
    s.ui("focus", 20, win="Windows.UI.Core.CoreWindow", type="Text", name="VM test notice")
    time.sleep(1)
    s.check("notification" in s.ui("foreground")["name"].lower(), "control: a notification of Windows has the keyboard")
    answer(s, "btnAllow")
    s.expect_password_prompt("Allow, with the notification on screen")
    expect_keyboard(s, "it has the keyboard, not the notification")
    s.vm.screenshot("prompt-with-notification")
    s.vm.type_keys(PASSWORD + "\n")
    s.check(s.ui("gone", 10, **s.PROMPT), "what is typed reaches it")
    s.expect_network("delta", "the password was given")


@test("A32", "clicar no aviso abre o pedido de password, mesmo com outro programa à espera", "allowed")
def a32(s):
    keep_notifications(s)
    start_autolearn(s)
    lock_and_unlock(s)      # takes back the authorization
    def blocked(program):
        r = s.connects(program)
        s.check(r != "ok", f"{program} is blocked: the session was locked meanwhile ({r})")
    blocked("epsilon")
    s.check(bool(s.there(20, **PASSWORD_BALLOON)), "the balloon comes")
    # A second balloon at this moment would wait behind the first one, and Windows would lose the click on the first.
    blocked("delta")
    time.sleep(2)
    s.ui("click", 0, mouse=True, **PASSWORD_BALLOON)
    s.expect_password_prompt("the balloon was clicked while another program waits")
    s.give_password()
    wait_alert(s, "delta")


@test("A34", "o aviso de programas à espera volta 10 minutos depois de ser ignorado", "allowed")
def a34(s):
    keep_notifications(s, 5)
    start_autolearn(s)
    lock_and_unlock(s)      # takes back the authorization
    s.check(s.connects("epsilon") != "ok", "epsilon is blocked")
    first = s.there(30, **PASSWORD_BALLOON)
    s.check(bool(first), "the notice comes")
    # The elevated tray in which AutoLearn started lost its key with the lock. With nothing open it gives way to a tray without
    # elevation, which cannot answer the prompts either: it says so at once, and from then on it is the one that reminds.
    # From here on the user works in another window and ignores the notices. Windows leaves one that took the keyboard on
    # screen, and the elevated tray waits for its own to go: a click on it would reach nobody once it has gone.
    s.open_window("beta")
    def meanwhile():
        if s.there(0, **ALERT):     # about programs fetched before the lock: they would keep it
            answer(s, "btnBlock")
        if not s.foreground_name().startswith("beta"):
            try:
                s.ui("click", win="beta window")
            except VmError as e:    # an alert that came meanwhile covers it: answered next time
                s.note(f"beta could not be clicked: {str(e)[:120]}")
    s.hand_back(300, meanwhile)
    first = s.there(30, **ELEVATION_BALLOON)
    s.check(bool(first), "the tray without elevation says that the decision needs an administrator")
    # Its own programs may join those that wait, which brings the notice back at once, so the time counts from the last notice
    # with a new number.
    def number(notice):
        return int(notice[0]["name"].split()[0])
    began = time.time()
    since, waiting, visible, again = 0, number(first), True, None
    while again is None and time.time() - began < 2400:
        if not s.ui("foreground")["name"].startswith("beta"):
            s.ui("click", win="beta window")
        s.keys("{DOWN}")
        seen, now = s.there(0, **NOTICE), time.time() - began
        if not seen:
            visible = False
        elif number(seen) != waiting:
            s.note(f"{now:.0f} s: {number(seen)} programs wait instead of {waiting}")
            since, waiting, visible = now, number(seen), True
        elif not visible:
            again = now - since
        if now - since > 720:
            break
        time.sleep(3)
    s.vm.screenshot("notice-again")
    s.check(again is not None, f"it comes back while the same {waiting} programs wait")
    s.check(540 < again < 720, f"10 minutes after it was last shown ({again:.0f} s)")
    s.close_window("beta")
    # A click on it asks Windows for elevation, and the elevated tray for the password; another program brings it back.
    # The notice that came back has been on screen for up to 8 s by now, and Windows takes it away about then: twice on
    # 31 December the click came as it went, and reached nobody. So it is left to go, and the fresh one that another
    # program brings is clicked as soon as it is in place, as when this passed.
    gone = time.time() + 60
    while s.there(0, **ELEVATION_BALLOON) and time.time() < gone:
        time.sleep(1)
    click_balloon(s, lambda: s.connects("delta"), ELEVATION_BALLOON)
    s.check(s.elevation(), "the notice asks Windows for elevation")
    s.expect_password_prompt("the notice was clicked")
    s.give_password()
    wait_alert(s, "epsilon")


@test("A15", "Mostrar ligações: password para abrir, elevação e password para desbloquear, e atualizar ao fim de 10 minutos", "allowed")
def a15(s):
    window = dict(proc="Eclusa", win="ConnectionsForm|Connections - Eclusa")

    def set_box(box, on, what):
        # The window may still be opening: a click that lands beside the box leaves it as it was.
        for attempt in (1, 2, 3):
            if s.ui("find", id=box, **window)["checked"] == on:
                break
            if attempt > 1:
                s.note(f"'{what}' is still {'off' if on else 'on'} after click {attempt - 1}")
            s.ui("click", id=box, **window)
            time.sleep(1)
        s.check(s.ui("find", id=box, **window)["checked"] == on, f"'{what}' is {'on' if on else 'off'}")

    def delta_listed():
        set_box("chkShowBlocked", True, "Show blocked apps")
        s.check(s.connects("delta") == "denied", "delta is blocked")
        began = time.time()
        while not s.there(4, name=r"^delta\.exe", **window):
            if time.time() > began + 20:
                raise Failed("Connections does not list delta as blocked")
            s.ui("click", id="btnRefresh", **window)
        s.check(True, f"the program that was just blocked is listed ({time.time() - began:.0f} s)")

    def unblock_delta():
        s.ui("click", name=r"^delta\.exe", right=True, **window)
        s.ui("click", proc="Eclusa", type="MenuItem", name="^Unblock")

    def open_folder():
        # From the elevated tray, through the service as the user: the folder opens with the program selected, and nothing
        # is run, the program least of all (another file could have been put in its place).
        before = {p["pid"] for p in s.vm.call("system", "processes", proc="delta")}
        s.ui("click", name=r"^delta\.exe", right=True, **window)
        s.ui("click", proc="Eclusa", type="MenuItem", name="^Open folder")
        s.check(bool(s.there(20, proc="explorer", win=r"VmTest.*")), "Open folder shows the program's folder")
        time.sleep(3)
        started = [p for p in s.vm.call("system", "processes", proc="delta") if p["pid"] not in before]
        s.check(not started, f"and runs nothing ({started})")
        s.ps(r"""(New-Object -ComObject Shell.Application).Windows() | ? { $_.LocationURL -like '*VmTest*' } | % { $_.Quit() }; exit 0""", to="ana")
        s.check(s.ui("gone", 10, proc="explorer", win=r"VmTest.*"), "the folder is closed again")

    s.tray("Show connections")
    s.expect_password_prompt("Show connections")
    s.check(not s.there(**window), "nothing is shown before the password")
    s.give_password()
    s.ui("find", 15, **window)
    s.check(not s.consent_open(), "looking needs no elevation")
    # Services, in session 0, are still named for the tray without elevation, through the service.
    set_box("chkShowListen", True, "Show listening ports")
    s.ui("click", id="btnRefresh", **window)
    s.check(bool(s.there(15, name=r"^(lsass|wininit|services)\.exe", **window)), "a service that listens is listed by its name")
    set_box("chkShowListen", False, "Show listening ports")
    delta_listed()
    s.vm.screenshot("connections")
    unblock_delta()
    if s.elevation():
        # The tray that asked has closed, and its window with it. The elevated tray opens Connections again, where the
        # program is chosen once more: nothing chosen without elevation is taken over.
        s.expect_password_prompt("Show connections, in the elevated tray")
        s.give_password()
        s.ui("find", 15, **window)
        delta_listed()
        open_folder()
        unblock_delta()
    s.expect_password_prompt("Unblock")
    s.expect_blocked("delta", "the password was not given yet")
    s.give_password()
    s.expect_network("delta", "it was unblocked")
    time.sleep(605)
    s.ui("click", id="btnRefresh", **window)
    s.expect_password_prompt("Refresh after 10 minutes")
    s.cancel_password()
    s.check(s.ui("gone", 10, **window), "cancelling closes the window")


# ---- how it looks ----

@test("B5", "ecrã a 100% claro e a 150% escuro: imagens e textos inteiros", "allowed")
def b5(s):
    look(s, "100-light")
    answer(s, "btnBlock")
    leave_autolearn(s)
    s.ps(r"""
        Set-ItemProperty HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize AppsUseLightTheme 0 -Type DWord
        Set-ItemProperty HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize SystemUsesLightTheme 0 -Type DWord
        Set-ItemProperty 'HKCU:\Control Panel\Desktop' LogPixels 144 -Type DWord
        Set-ItemProperty 'HKCU:\Control Panel\Desktop' Win8DpiScaling 1 -Type DWord""", to="ana")
    restart(s)
    s.wait_tray()
    look(s, "150-dark")


def tab_to(s, id, window):
    for _ in range(40):
        if s.ui("find", id=id, **window)["focused"]:
            return
        s.keys("{TAB}")
    s.check(False, f"the Tab key reaches {id}")


def on_screen(s, *ids, **window):
    """All of these controls lie inside their window, and above the taskbar."""
    left, top, width, height = s.ui("find", **{k: v for k, v in window.items() if k != "id"}, type="Window")["rect"]
    bottom = min(top + height, s.ui("find", win="Shell_TrayWnd")["rect"][1])
    for id in ids:
        x, y, w, h = s.ui("find", id=id, **window)["rect"]
        s.check(left <= x and x + w <= min(left + width, 1280) and top <= y and y + h <= bottom, f"{id} is on the screen: {x},{y} {w}x{h}")


def look(s, label):
    """Pictures for a person to judge: nothing here says whether an image is right."""
    def shot(name):
        time.sleep(1.5)     # windows fade in
        s.vm.screenshot(f"{label}-{name}")

    def icon(mode):
        s.ui("click", win="Shell_TrayWnd", type="Button", name="(?i)^show hidden icons")
        shot("icon-" + mode)
        s.keys("{ESC}")

    s.ui("tray")
    s.ui("find", 5, proc="Eclusa", type="MenuItem", name="^Change mode")
    shot("menu")
    s.ui("click", proc="Eclusa", type="MenuItem", name="^Change mode")
    shot("modes")
    s.close_menu()
    s.tray("Manage")
    s.elevation()
    s.expect_password_prompt("Manage")
    shot("password")
    s.give_password()
    for tab in ("General", "Special Exceptions", "Maintenance", "Application Exceptions"):
        s.tab(tab)
        shot("manage-" + tab.split()[0].lower())
    s.ui("click", name=r"^alpha\.exe$", **s.MANAGE)
    s.ui("click", id="btnAppModify", **s.MANAGE)
    editor = dict(proc="Eclusa", win="ApplicationExceptionForm|Add/Modify Firewall Exception - Eclusa")
    s.ui("find", 10, id="btnCancel", **editor)
    shot("exception")
    tab_to(s, "btnCancel", editor)      # at 150% it is below the edge of this small screen
    shot("exception-end")
    on_screen(s, "btnOK", "btnCancel", **editor)
    s.keys("{ESC}")
    s.check(s.ui("gone", 10, **editor), "Escape closes the exception")
    s.ui("click", id="btnAppAutoDetect", **s.MANAGE)
    finder = dict(proc="Eclusa", win="AppFinderForm|Application Finder - Eclusa")
    s.ui("find", 10, id="btnCancel", **finder)
    shot("finder")
    tab_to(s, "btnCancel", finder)
    shot("finder-end")
    on_screen(s, "btnCancel", **finder)
    s.keys("{ESC}")
    s.check(s.ui("gone", 10, **finder), "Escape closes the application finder")
    s.close_manage()        # with its button, which must be on the screen at 150% too
    window = dict(proc="Eclusa", win="ConnectionsForm|Connections - Eclusa")
    s.connects("alpha")     # so that the list is not empty
    s.tray("Show connections")
    s.give_password()
    s.ui("find", 15, id="btnRefresh", **window)
    row = (s.there(10, type="ListItem", **window) or s.there(type="DataItem", **window))[0]
    s.ui("click", name="^" + re.escape(row["name"].split()[0]), right=True, **window)
    shot("connections")
    s.keys("{ESC}")
    s.check(s.ui("gone", 5, proc="Eclusa", type="MenuItem", name="^Unblock"), "Escape closes the menu of the list")
    on_screen(s, "list", "btnRefresh", "btnClose", **window)    # designed 1016 wide: too wide for this screen at 150%
    s.ui("click", id="btnClose", mouse=True, **window)
    s.check(s.ui("gone", 10, **window), "its button closes the connections")
    icon("normal")
    s.tray("Change mode", "Block all")
    time.sleep(10)      # its balloon covers the icons
    icon("block-all")
    s.tray("Change mode", "Normal protection")      # AutoLearn starts only from there
    s.elevation()
    s.expect_password_prompt("leaving Block all")
    s.give_password()
    time.sleep(3)
    start_autolearn(s)
    wait_alert(s, "delta")
    shot("autolearn")
    icon("autolearn")


# ---- the password and the administrator ----

@test("A16", "um administrador repõe a password esquecida", "allowed")
def a16(s):
    s.start_tray(elevated=False)
    other = "Outra-Pass-2027"

    def forgot(accept):
        # In the password prompt of Manage opened without elevation: an elevated tray would start the reset without asking.
        s.tray("Manage")
        s.elevation(accept=False)
        s.expect_password_prompt("Manage, without elevation")
        s.ui("click", id="lnkForgot", **s.PROMPT)
        s.uac(accept=accept)

    forgot(False)
    time.sleep(2)
    s.check(not s.there(2, proc="Eclusa", id="txtConfirm"), "declining the elevation offers nothing")
    if s.asks_password(0):
        s.cancel_password()
    names = s.exceptions()
    s.start_tray(elevated=False)        # instead of the elevated tray in which Manage opened
    forgot(True)
    s.set_first_password(other)
    s.check(bool(s.there(15, proc="Eclusa", name="password has been set")), "an administrator sets another one")
    s.keys("{ENTER}")
    if s.asks_password(2):
        s.cancel_password()
    s.tray("Manage")
    s.elevation(accept=False)
    s.expect_password_prompt("Manage, with the old password")
    s.give_password(PASSWORD)
    s.check(not s.there(3, **s.MANAGE), "the old password no longer works")
    s.check(s.exceptions(other) == names, "the new one does, and the exceptions are the same")


@test("A17", "mudar a própria password pede a atual e não um administrador", "allowed")
def a17(s):
    s.start_tray(elevated=False)
    other = "Outra palavra-passe, bastante mais comprida do que 16 letras (2027)"
    s.open_manage(accept=False)     # declined: Manage opens without elevation, where one's own password can be changed
    s.check(not s.tray_elevated(), "Manage is open without elevation")
    s.tab("General")
    s.ui("click", id="chkChangePassword", **s.MANAGE)
    s.type_into(other, id="txtPassword", **s.MANAGE)
    s.type_into(other, id="txtPasswordAgain", **s.MANAGE)
    s.ui("click", id="btnOK", **s.MANAGE)
    s.expect_password_prompt("changing the password")
    s.give_password("wrong-password")
    s.check(bool(s.there(3, **s.MANAGE)), "a wrong current password changes nothing")
    s.apply_manage(PASSWORD)
    s.check(not s.consent_open(), "no elevation is asked")
    s.check(s.ui("gone", 15, **s.MANAGE), "Manage closes")
    s.check(not s.tray_elevated(), "the tray is still without elevation")
    s.check({"alpha.exe", "beta.exe", "gamma.exe"} <= set(s.exceptions(other)), "the new password opens Manage")


@test("A18", "conta normal com a opção de administrador ligada", "allowed")
def a18(s):
    s.ps(rf"""
        $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        Set-ItemProperty $k AutoAdminLogon 1; Set-ItemProperty $k DefaultUserName rui; Set-ItemProperty $k DefaultPassword '{RUI}'
        Remove-ItemProperty $k AutoLogonCount -ErrorAction SilentlyContinue; exit 0""")
    restart(s, "rui")
    s.check(not s.wait_tray()["elevated"], "a standard user's tray is not elevated")
    s.expect_network("alpha", "allowed for everybody", to="rui")
    s.tray("Whitelist by executable")
    s.elevation(accept=False)       # Windows asks for an administrator's credentials
    s.expect_no_password_prompt("no administrator was given")
    s.check(bool(s.toast("requires administrator rights")), "the reason is given")
    s.vm.screenshot("needs-administrator")
    s.tray("Change mode", "Block all")
    time.sleep(3)
    s.expect_no_password_prompt("Block all")
    s.check(not s.consent_open(), "Block all needs no administrator")
    s.expect_blocked("alpha", "Block all, chosen by a standard user", to="rui")
    s.tray("Elevate")
    s.uac(password=ANA)
    s.wait_tray(elevated=True)
    s.tray("Change mode", "Normal protection")
    s.elevation()       # elevated already
    s.expect_password_prompt("leaving Block all")
    s.give_password()
    s.expect_network("alpha", "back in Normal", to="rui")
    s.allow_by_file(rf"{APPS}\delta.exe", credentials=ANA)
    s.expect_network("delta", "the elevated tray may allow programs", to="rui")
    # It runs as the administrator: once it has nothing open, the standard user's own tray takes its place.
    took = s.hand_back()
    users = s.tray_users()
    s.check(len(users) == 1 and users[0].lower().endswith("\\rui"), f"the tray that is back is the standard user's, without elevation ({users}, {took:.0f} s)")
    s.allow_by_file(rf"{APPS}\epsilon.exe", credentials=ANA)
    s.expect_network("epsilon", "an administrator's credentials, given for the change, allow it", to="rui")


@test("A19", "ligar a opção basta com a password, desligá-la exige administrador", "ready")
def a19(s):
    s.open_manage()
    s.checkbox("chkRequireAdminForChanges", False)
    s.apply_manage()
    s.ui("gone", 15, **s.MANAGE)
    s.start_tray(elevated=False)
    s.open_manage(admin=False)      # with the option off, Windows is not asked
    s.check(not s.checkbox("chkRequireAdminForChanges"), "the option is off")
    s.checkbox("chkRequireAdminForChanges", True)
    s.apply_manage()
    s.check(not s.consent_open() and s.ui("gone", 15, **s.MANAGE), "turning it on needs only the password")
    s.open_manage(accept=False)     # on: Windows asks first; declined, Manage opens without elevation
    s.check(s.checkbox("chkRequireAdminForChanges"), "the option is on")
    s.checkbox("chkRequireAdminForChanges", False)
    s.ui("click", id="btnOK", **s.MANAGE)
    s.check(bool(s.there(5, proc="Eclusa", name="requires administrator rights")), "turning it off without elevation is refused")
    s.keys("{ENTER}")
    s.close_manage()
    s.open_manage()
    s.check(s.checkbox("chkRequireAdminForChanges"), "the option is still on")
    s.checkbox("chkRequireAdminForChanges", False)
    s.apply_manage()
    s.check(s.ui("gone", 15, **s.MANAGE), "elevated, Manage applies it")
    s.open_manage(admin=False)
    s.check(not s.checkbox("chkRequireAdminForChanges"), "elevated, it can be turned off")


@test("A40", "o tabuleiro elevado para uma alteração dá lugar a um sem elevação quando fica um minuto sem nada aberto", "allowed")
def a40(s):
    s.check(not s.tray_elevated(), "control: the tray runs without elevation, as after a logon")
    s.open_manage()
    trays = s.tray_processes()
    s.check(len(trays) == 1 and trays[0]["elevated"], "Manage opens in an elevated tray, which took the place of the other one")
    time.sleep(80)
    s.check(s.tray_elevated() and bool(s.there(**s.MANAGE)), "while Manage is open, the elevated tray stays, however long")
    s.close_manage()
    # It has the keys, which the tray it replaced may still have held when it started.
    s.keys("^+e")
    s.check(not s.elevation(), "Ctrl+Shift+E in the elevated tray asks Windows for nothing")
    s.expect_password_prompt("Ctrl+Shift+E in the elevated tray")
    s.cancel_password()
    took = s.hand_back()
    back = time.time()
    s.check(took < 100, f"with nothing open it gives way within a minute and a half ({took:.0f} s)")
    users = s.tray_users()
    s.check(len(users) == 1 and users[0].lower().endswith("\\ana"), f"one tray is back, the user's own, without elevation ({users})")
    # The one that is back has the keys too, and a change asks Windows again.
    s.keys("^+e")
    s.elevation(accept=False)
    s.check(bool(s.toast("requires administrator rights")), "declined, the tray says why")
    s.check(not s.tray_elevated(), "and it stays without elevation")
    # The service looks again a minute after it started that tray, and starts no second one.
    time.sleep(max(0, 75 - (time.time() - back)))
    s.check(len(s.tray_processes()) == 1, "a minute later there is still one tray")
    log = s.ps(r"Get-Content C:\ProgramData\Eclusa\logs\service.log -Tail 30 -ErrorAction SilentlyContinue; exit 0")
    s.check("handed over" not in log and "handing over" not in log, "the service's log has nothing to say about it")
    found = icons(s)
    s.check(len(found) == 1, f"one icon: the trays that went took theirs with them ({found})")


@test("A42", "importar: a revisão diz o que o ficheiro abre, e uma exceção de pacote sem SID não abre nada", "allowed")
def a42(s):
    # An exported file with two exceptions added by hand: delta, and an app package without a package SID, which earlier
    # versions installed as a permission for every program.
    crafted = r"C:\Users\Public\crafted.eclusa"
    s.export_settings(EXPORTED)
    config = json.loads(base64.b64decode(s.ps(rf"[Convert]::ToBase64String([IO.File]::ReadAllBytes('{EXPORTED}'))")).decode("utf-8-sig"))
    service = config["Service"]
    profile = next(p for p in service["Profiles"] if p["ProfileName"] == service["ActiveProfileName"])
    store = {"SubjectType": 4, "DisplayName": "Store for everyone", "Publisher": "x", "PublisherId": "x"}
    for subject in ({"SubjectType": 2, "ExecutablePath": rf"{APPS}\delta.exe"}, store):
        profile["AppExceptions"].append({"Id": str(uuid.uuid4()), "Subject": subject, "Policy": {"PolicyType": 2}})
    data = base64.b64encode(json.dumps(config).encode("utf-8")).decode()
    s.ps(rf"[IO.File]::WriteAllBytes('{crafted}', [Convert]::FromBase64String('{data}'))")
    before = s.exceptions()

    review = s.import_settings(crafted, answer="No")
    s.check("delta.exe" in review and "Store for everyone" in review, f"the review names what the file allows and what Eclusa ignores: {review[:400]!r}")
    s.check(not s.there(3, proc="Eclusa", name="configuration file has been successfully"), "No imports nothing")
    s.check(s.listed() == before, "Manage still lists its own exceptions")
    s.close_manage()

    s.import_settings(crafted)
    s.expect_network("delta", "allowed by the imported file")
    s.expect_curl_blocked("the package exception without a SID opens nothing")
    s.expect_blocked("epsilon", "the package exception without a SID opens nothing")
    s.check("store for everyone" not in s.exceptions(), "the service did not keep it")
    log = s.ps(r"Get-Content C:\ProgramData\Eclusa\logs\service.log -Tail 200 -ErrorAction SilentlyContinue; exit 0")
    s.check("Ignored exceptions that name no program" in log, "the service logs what it ignored")


@test("A41", "palavras-passe erradas sem elevação não travam a password dada na Eclusa elevada", "allowed")
def a41(s):
    connections = dict(proc="Eclusa", win="ConnectionsForm|Connections - Eclusa")
    log = r"Get-Content C:\ProgramData\Eclusa\logs\service.log -Tail 300 -ErrorAction SilentlyContinue; exit 0"

    def show_connections(password, why):
        s.tray("Show connections")
        s.expect_password_prompt(why)
        s.give_password(password)
        s.check(not s.there(3, **connections), f"Connections stays closed: {why}")

    def guess(n):
        # A program without elevation that keeps guessing goes through the same pipe as this tray.
        show_connections(f"wrong-guess-{n}", f"wrong password {n}, without elevation")
        if s.notification_has_keyboard():
            s.dismiss_notification()

    def leave_block_all_elevated(why):
        s.expect_password_prompt(f"leaving Block all in the elevated tray: {why}")
        s.give_password()
        s.expect_network("alpha", f"the elevated tray's password is checked during the wait: {why}")

    s.check(not s.tray_elevated(), "the tray runs without elevation")
    s.tray("Change mode", "Block all")
    time.sleep(3)
    s.expect_blocked("alpha", "Block all")

    # Eleven wrong passwords, each as soon as the service checks one again (the wait doubles from 2 s after the fifth),
    # end in a wait of 128 s for every caller without elevation.
    for n in range(1, 12):
        guess(n)
        if n == 1:
            s.check(bool(s.toast("Unlock failed")), "a password the service checked is called wrong")
        if 5 <= n < 11:
            time.sleep(2 ** (n - 4) + 1)
    def notification_on_screen():
        return any(w.get("class") == "Windows.UI.Core.CoreWindow" and "notification" in (w.get("name") or "").lower() for w in s.ui("windows"))

    began = time.time()
    show_connections(PASSWORD, "the right password, during the wait")
    # A notice on screen stays while the mouse is over it or nobody uses the computer, and the next waits for it. Of the
    # refusals that came meanwhile only the newest waits: at most the one on screen, and one Windows may hold back, are older.
    stale = 0
    while not (notice := s.toast(r"without administrator rights.*Elevate")) and (stale < 2) and notification_on_screen():
        stale += 1
        s.note(f"an older notice is on screen: dismissed ({stale})")
        s.dismiss_notification()
    s.check(bool(notice), f"the tray says that only an elevated Eclusa checks the password now, and for how long ({notice}; {stale} older notices dismissed first)")

    s.tray("Change mode", "Normal protection")
    s.elevation()
    leave_block_all_elevated("option on")
    took = time.time() - began
    s.check(took < 120, f"while the wait for callers without elevation lasted ({took:.0f} s of 128)")

    lines = s.ps(log).splitlines()
    wrong = [l for l in lines if "A password was refused: it is not the password" in l]
    named = r"process \d+ \(C:\\Program Files\\Eclusa\\Eclusa\.exe\), session \d+, without elevation"
    s.check(len(wrong) >= 11 and all(re.search(named, l) for l in wrong[-11:]), f"the log names the process, its program, session and elevation ({wrong[-1:]})")
    s.check(any("Failed tries in a row without elevation: 11." in l for l in wrong), "and counts the tries without elevation")
    s.check(any("none is checked until the wait is over" in l and "without elevation" in l for l in lines), "the right password refused during the wait is logged too")

    # With "Require admin rights for changes" off, the tray without elevation sends the switch itself; refused during the
    # wait, it offers the switch in an elevated tray at once.
    s.open_manage()
    s.checkbox("chkRequireAdminForChanges", False)
    s.apply_manage()
    s.check(s.ui("gone", 15, **s.MANAGE), "the option is off")
    s.tray("Change mode", "Block all")
    time.sleep(3)
    s.expect_blocked("alpha", "Block all again")
    s.start_tray(elevated=False)
    time.sleep(max(0, began + 132 - time.time()))
    guess(12)       # counted: the wait after it is 256 s
    s.tray("Change mode", "Normal protection")
    s.expect_password_prompt("leaving Block all without elevation, option off")
    s.give_password()
    s.check(s.elevation(), "refused during the wait, the switch is offered in an elevated tray")
    leave_block_all_elevated("option off")


# ---- failure, upgrade and removal ----

@test("A20", "o serviço cai: a rede fica bloqueada e ele volta sozinho", "allowed")
def a20(s):
    first = s.service_pid()
    s.watch()
    time.sleep(2)
    s.ps(f"Stop-Process -Id {first} -Force")
    s.check(not s.service_pid(), "the service process is gone")
    s.expect_curl_blocked("while the service is down")
    s.check(s.wait_service() and s.service_pid(), "the service comes back by itself")     # Windows may give it the same pid
    s.expect_network("alpha", "the exceptions are back")
    tries, through = s.watched()
    s.check(len(tries) > 20 and not through, f"nothing got through meanwhile: {len(tries)} tries, {len(through)} successes")
    profiles = s.ps("Get-NetFirewallProfile -PolicyStore ActiveStore | % { \"$($_.Name) $($_.Enabled) $($_.DefaultInboundAction) $($_.DefaultOutboundAction)\" }").splitlines()
    s.check(len(profiles) == 3 and all(p.endswith("True Block Block") for p in profiles), f"Windows Firewall: {profiles}")


def no_task(s):
    """Earlier versions started the tray with a task at the highest run level, which any program in the session could run with
    its own environment variables."""
    left = s.ps("Get-ScheduledTask | ? { $_.Actions.Execute -match 'Eclusa' } | % TaskName; exit 0")
    s.check(not left, f"no scheduled task starts Eclusa ({left or 'none'})")


@test("A31", "o ícone do tabuleiro arranca sempre com o Windows, sem elevação", "allowed")
def a31(s):
    for _ in range(5):
        restart(s)
        s.check(not s.wait_tray()["elevated"], "the tray starts when the user logs on, without elevation")
        s.check(len(s.tray_processes()) == 1, "only one")
    log = s.ps(r"Get-Content C:\ProgramData\Eclusa\logs\service.log -Tail 12 -ErrorAction SilentlyContinue; exit 0")
    s.check("The tray was not running" not in log, "each time at the first try")
    no_task(s)


# Nothing is registered under them. The CLR looks for each value in the environment first and then in the registry.
PROFILERS = {"environment": "{5E0C1A36-7B1D-4C52-9A36-3D2F6B8A0A36}", "registry": "{5E0C1A36-7B1D-4C52-9A36-3D2F6B8A0A37}"}


@test("A36", "com um profiler do .NET nas variáveis e no registo da pessoa, o tabuleiro arranca sem elevação e nada da Eclusa fica elevado sem o UAC", "allowed")
def a36(s):
    # The CLR loads the profiler these values name into every .NET program of the user, and reports one it cannot load.
    s.ps(rf"""
        New-Item 'HKCU:\Software\Microsoft\.NETFramework' -Force | Out-Null
        Set-ItemProperty 'HKCU:\Environment' COR_ENABLE_PROFILING '1'
        Set-ItemProperty 'HKCU:\Environment' COR_PROFILER '{PROFILERS["environment"]}'
        Set-ItemProperty 'HKCU:\Software\Microsoft\.NETFramework' COR_ENABLE_PROFILING 1
        Set-ItemProperty 'HKCU:\Software\Microsoft\.NETFramework' COR_PROFILER '{PROFILERS["registry"]}'""", to="ana")
    restart(s)

    def told_to_load(pid):
        time.sleep(5)
        said = s.ps(rf"""
            $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
            Get-WinEvent -FilterHashtable @{{ LogName = 'Application'; ProviderName = '.NET Runtime'; StartTime = $boot }} -ErrorAction SilentlyContinue |
                ? {{ $_.Message -match '\(decimal\): {pid}\b' }} | % Message; exit 0""")
        return [where for where, profiler in PROFILERS.items() if profiler in said]

    tray = s.wait_tray()
    s.check(not tray["elevated"], "the tray started with Windows runs without elevation")
    # The service looks again a minute after the logon. Until then nothing of Eclusa runs elevated, and nothing asks for it.
    elevated, asked, end = set(), False, time.time() + 75
    while time.time() < end:
        elevated |= {t["pid"] for t in s.tray_processes() if t["elevated"]}
        asked = asked or s.consent_open()
        time.sleep(3)
    s.check(not elevated and not asked, f"no Eclusa.exe runs elevated in the session, and Windows is not asked ({sorted(elevated) or 'none'})")
    s.check(len(s.tray_processes()) == 1, "one tray")
    found = told_to_load(tray["pid"])
    s.check(found == ["environment"], f"control: like any program of the user, the tray was told to by the environment ({', '.join(found) or 'nothing'})")
    no_task(s)
    # An accepted risk, recorded: Windows builds the environment of a program it elevates with its prompt from the user's
    # profile, so the tray elevated for a change gets these too, after the user's consent.
    s.open_manage()
    pid = s.wait_tray(elevated=True)["pid"]
    s.note(f"the tray elevated with the prompt of Windows was told to load a profiler by: {', '.join(told_to_load(pid)) or 'nothing'}")
    s.close_manage()


LICENCE = r"C:\Program Files\Eclusa\License.rtf"
PROJECT_PAGE = "https://github.com/njardim/Eclusa-Firewall-Windows"


@test("A39", "o que o tabuleiro elevado abre corre como a pessoa, sem elevação, mesmo com o programa que o abre trocado no registo dela", "allowed")
def a39(s):
    # What any program of the user may do without elevation: have .rtf files opened by a program of its choice. An elevated
    # program that opened one itself would run that program elevated: the way round the prompt known from fodhelper.exe.
    s.ps(rf"""
        New-Item 'HKCU:\Software\Classes\VmTest.Rtf\shell\open\command' -Value '"{APPS}\epsilon.exe" window 40' -Force | Out-Null
        New-Item 'HKCU:\Software\Classes\.rtf' -Value 'VmTest.Rtf' -Force | Out-Null
        Remove-Item 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.rtf\UserChoice' -Recurse -ErrorAction SilentlyContinue; exit 0""", to="ana")

    def opened(what, how):
        """The processes of the program that opened it; it is closed again."""
        s.check(bool(s.there(20, win="epsilon window")), f"{what} opens with the program the user chose: {how}")
        found = s.vm.call("system", "processes", proc="epsilon")
        s.close_window("epsilon")
        return found

    def helper_gone():
        """The Eclusa process that opens a web page as the user has exited: only the elevated tray is left."""
        end = time.time() + 20
        while time.time() < end and not s.tray_elevated():
            time.sleep(1)

    # The same for web pages, which a small Eclusa process started by the service as the user opens: the program the user's
    # registry names for https (the default browser's, overridden for this user alone) is not started elevated either.
    keys = s.ps(r"""
        $progId = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice' -ErrorAction SilentlyContinue).ProgId
        @('https') + @($progId | ? { $_ }) | ? { -not (Test-Path "HKCU:\Software\Classes\$_") }""", to="ana").split()
    s.note(f"https is opened through {keys} for this test")
    s.ps(rf"""
        foreach ($key in @({','.join(f"'{k}'" for k in keys)})) {{
            New-Item "HKCU:\Software\Classes\$key\shell\open\command" -Value '"{APPS}\epsilon.exe" window 40' -Force | Out-Null
            New-ItemProperty "HKCU:\Software\Classes\$key\shell\open\command" -Name DelegateExecute -Value '' -Force | Out-Null
            New-ItemProperty "HKCU:\Software\Classes\$key" -Name 'URL Protocol' -Value '' -Force | Out-Null
        }}
        exit 0""", to="ana")

    try:
        s.check(s.ps(f"Test-Path '{LICENCE}'") == "True", "control: Eclusa's licence is installed")
        s.vm.call("ana-high", "start", file=LICENCE, shell=True)
        found = opened("the licence", "by an elevated program of the user")
        s.check(found and all(p["elevated"] for p in found), f"control: opened by an elevated program of the user, it runs elevated too ({found})")
        s.vm.call("ana-high", "start", file=PROJECT_PAGE, shell=True)
        found = opened("the project's page", "by an elevated program of the user")
        s.check(found and all(p["elevated"] for p in found), f"control: the same for a web page ({found})")
        s.open_manage()
        s.check(s.tray_elevated(), "Manage is open in an elevated tray")
        s.tab("Maintenance")
        x, y, w, h = s.ui("find", id="lblLinkLicense", **s.MANAGE)["rect"]
        s.ui("clickat", x=x + 12, y=y + min(h // 2, 8))     # on the word: the link is as wide as its column
        found = opened("the licence", "from Manage, in the elevated tray")
        s.check(found and not any(p["elevated"] for p in found), f"the elevated tray has the service open it as the user, without elevation ({found})")
        x, y, w, h = s.ui("find", id="lblAboutHomepageLink", **s.MANAGE)["rect"]
        s.ui("clickat", x=x + 12, y=y + min(h // 2, 8))
        found = opened("the project's page", "from Manage, in the elevated tray")
        s.check(found and not any(p["elevated"] for p in found), f"a web page too: Eclusa opens it as the user, without elevation ({found})")
        helper_gone()
        s.check(s.tray_elevated() and bool(s.there(**s.MANAGE)), "Manage is still open in the elevated tray")
        s.close_manage()
    finally:
        # Every later https link of this user would start the probe: what the test added goes.
        s.ps(rf"""
            foreach ($key in @({','.join(f"'{k}'" for k in keys)})) {{ Remove-Item "HKCU:\Software\Classes\$key" -Recurse -Force -ErrorAction SilentlyContinue }}
            exit 0""", to="ana", check=False)


def icons(s):
    """The texts of Eclusa's icon, on the taskbar or behind its arrow, as a person would look for it."""
    s.ui("click", win="Shell_TrayWnd", type="Button", name="(?i)^show hidden icons")
    time.sleep(2)
    names = [e["name"] for e in s.there(proc="explorer", type="Button") if e.get("name")]
    s.keys("{ESC}")
    found = [n for n in names if "Eclusa" in n and "running window" not in n]
    s.note(f"Eclusa's icon: {found}; all buttons: {names}")
    return found


def wait_icon(s, text, timeout):
    end = time.time() + timeout
    while True:
        if any(text in n for n in icons(s)):
            return True
        if time.time() > end:
            return False
        time.sleep(5)


@test("A38", "sem o serviço, o ícone não continua a mostrar o último modo", "allowed")
def a38(s):
    s.check(wait_icon(s, "Normal", 0), "the icon says Normal")
    s.ps("sc.exe config Eclusa start= disabled | Out-Null")     # or Windows starts it again at once
    s.ps(f"Stop-Process -Id {s.service_pid()} -Force")
    s.check(wait_icon(s, "Unknown", 100), "without the service it says Unknown, without opening the menu")
    s.vm.screenshot("unknown")
    s.expect_curl_blocked("the filters stay")
    s.ps("sc.exe config Eclusa start= auto | Out-Null; Start-Service Eclusa")
    s.check(wait_icon(s, "Normal", 60), "and Normal again once the service is back")


def update_rule_users(s):
    """Whose token Eclusa's own update rule asks for: (Windows Firewall, WFP), as the SDDL texts each one holds."""
    mirror = s.ps(r"""
        @(Get-NetFirewallRule -Group Eclusa -Direction Outbound | Get-NetFirewallSecurityFilter |
            ? { $_.LocalUser -and $_.LocalUser -ne 'Any' } | % LocalUser | Sort-Object -Unique) -join ' '""")
    wfp = s.ps(r"""
        netsh wfp show filters file=C:\vmtest\out\wfp.xml | Out-Null
        [xml]$x = Get-Content C:\vmtest\out\wfp.xml
        @($x.SelectNodes('//item[filterKey]') | ? { $_.providerKey -match '9c4f72e1-5b8a-4d3e-8f19-3a7c6e2d9b45' } |
            % { $_.SelectNodes('.//item[fieldKey="FWPM_CONDITION_ALE_USER_ID"]') } | % { $_.conditionValue.InnerText } |
            Sort-Object -Unique) -join ' '""")
    return mirror, wfp


def only(sddls, *sids):
    """Every token limit found allows exactly one of these SIDs (as a SID or its SDDL alias)."""
    found = re.findall(r"\(A;;CC;;;([^)]+)\)", sddls)
    return bool(found) and all(sid in sids for sid in found)


SYSTEM_ONLY, ADMINISTRATORS = ("SY", "S-1-5-18"), ("BA", "S-1-5-32-544")


def update_connections(s, since, pid=None):
    """Eclusa.exe's connections to port 443 that WFP let through and blocked since `since`, from Windows' audit."""
    lines = s.ps(rf"""
        Get-WinEvent -FilterHashtable @{{ LogName = 'Security'; Id = 5156, 5157; StartTime = [datetime]'{since}' }} -ErrorAction SilentlyContinue |
            ? {{ $_.Message -match '\\eclusa\.exe' -and $_.Message -match 'Destination Port:\s+443\b' }} |
            % {{ "$($_.Id) $([regex]::Match($_.Message, 'Process ID:\s+(\d+)').Groups[1].Value)" }}; exit 0""").split()
    events = list(zip(lines[::2], lines[1::2]))
    mine = [(id, p) for id, p in events if (pid is None) or (p == str(pid))]
    return [p for id, p in mine if id == "5156"], [p for id, p in mine if id == "5157"]


@test("A43", "a ligação da Eclusa às atualizações só serve o serviço, e um administrador só durante 10 minutos depois de procurar atualizações", "allowed")
def a43(s):
    # Windows' audit of WFP connections, allowed and blocked, shows whose connections pass.
    s.ps(f"auditpol /set /subcategory:'{AUDIT}' /success:enable /failure:enable | Out-Null")
    mirror, wfp = update_rule_users(s)
    s.check(only(mirror, *SYSTEM_ONLY), f"with automatic checks on, the rule in Windows Firewall is for the service alone ({mirror or 'none'})")
    s.check(only(wfp, *SYSTEM_ONLY), f"and so is the WFP filter ({wfp or 'none'})")
    log = s.ps(r"Get-Content C:\ProgramData\Eclusa\logs\service.log -ErrorAction SilentlyContinue; exit 0")
    refused = [line for line in log.splitlines() if "Eclusa.exe" in line and re.search(r"refused part of the rule|rejected the", line)]
    s.check(not refused, f"Windows Firewall took the rule as it is ({refused or 'nothing refused'})")

    # The service's own check: it is due (no release has ever been read), and runs within a minute or two of a start.
    since = s.ps("Get-Date -Format o")
    s.ps(f"Stop-Process -Id {s.service_pid()} -Force")
    s.check(s.wait_service() and s.service_pid(), "the service comes back")
    service, end = s.service_pid(), time.time() + 180
    while time.time() < end:
        passed, blocked = update_connections(s, since, service)
        if passed or blocked:
            break
        time.sleep(10)
    s.check(passed and not blocked, f"the service's update check reaches the server ({len(passed)} through, {len(blocked)} blocked)")

    # An administrator's manual check opens it to elevated Eclusa processes, and says who asked.
    since = s.ps("Get-Date -Format o")
    updater = int(s.ps(r"(Start-Process 'C:\Program Files\Eclusa\Eclusa.exe' -ArgumentList 'update' -PassThru).Id", "ana-high"))
    time.sleep(20)
    session = s.ps(f"(Get-Process -Id {updater} -ErrorAction SilentlyContinue).SessionId; exit 0")
    log = s.ps(r"Get-Content C:\ProgramData\Eclusa\logs\service.log -Tail 20 -ErrorAction SilentlyContinue; exit 0")
    s.check(f"for a manual update check by process {updater} in session {session}" in log, f"the service logs the opening, with the process and session (updater {updater}, session {session})")
    mirror, wfp = update_rule_users(s)
    s.check(only(mirror, *ADMINISTRATORS) and only(wfp, *ADMINISTRATORS), f"for now it is for elevated Eclusa processes ({mirror or 'none'}; {wfp or 'none'})")
    passed, blocked = update_connections(s, since, updater)
    s.check(passed and not blocked, f"the elevated updater reaches the server ({len(passed)} through, {len(blocked)} blocked)")
    s.vm.screenshot("manual-check")
    s.ps(f"Stop-Process -Id {updater} -Force -ErrorAction SilentlyContinue; exit 0")


@test("A33", "o tabuleiro abre-se se faltar um minuto depois do início de sessão, e fica fechado se for a pessoa a fechá-lo", "allowed")
def a33(s):
    s.check(bool(icons(s)), "the icon is there")

    # As after the one restart of all these tests that left no tray: it goes as soon as Windows has started it.
    def no_tray():
        stopped = s.ps(r"""
            $until = (Get-Date).AddSeconds(120)
            while ((Get-Date) -lt $until) {
                $tray = Get-Process Eclusa -ErrorAction SilentlyContinue | ? SessionId -ne 0
                if ($tray) { $tray | Stop-Process -Force; Get-Date -Format 'HH:mm:ss.fff'; break }
                Start-Sleep -Milliseconds 100
            }; exit 0""", timeout=150).strip()
        s.note(f"the tray was stopped at {stopped or '-'}")
        s.check(bool(stopped), "Windows starts the tray")

    restart(s, early=no_tray)
    s.check(not s.tray_processes(), "control: without help the tray is not there")
    began = time.time()
    tray = s.wait_tray(timeout=90)
    s.check(not tray["elevated"], f"it is started, as at a logon, without elevation ({time.time() - began:.0f} s later, at {s.ps('Get-Date -Format HH:mm:ss')})")
    time.sleep(5)
    s.check(bool(icons(s)), "with its icon")
    log = s.ps(r"Get-Content C:\ProgramData\Eclusa\logs\service.log -Tail 12")
    s.note(log)
    s.check("The tray was not running" in log, "the service's log says so")

    s.tray("Quit")
    time.sleep(90)
    s.check(not s.tray_processes(), "it stays closed when the user closes it")


def audit(s):
    return s.ps(f"(auditpol /get /subcategory:'{AUDIT}' /r | ? {{ $_ }} | ConvertFrom-Csv).'Inclusion Setting'")


@test("A29", "a auditoria do Windows volta ao que era depois de uma falha", "allowed")
def a29(s):
    before = audit(s)
    s.note(f"before AutoLearn: {before}")
    start_autolearn(s)
    during = audit(s)
    s.check("Failure" in during and during != before, f"during AutoLearn: {during}")
    pid = s.service_pid()
    s.ps(f"Stop-Process -Id {pid} -Force")
    s.check(s.wait_service() and s.service_pid(), "the service comes back")
    time.sleep(5)
    s.check(audit(s) == before, f"after the failure: {audit(s)}")


@test("A27", "definições ilegíveis: usa a cópia e avisa", "allowed")
def a27(s):
    before = s.exceptions()
    s.quit_tray()
    s.ps(f"Get-Process Eclusa | Stop-Process -Force; Set-Content {CONFIG} 'x'; Get-Content {CONFIG}")
    s.check(s.wait_service(), "the service comes back")
    s.start_tray(elevated=True)
    text = s.toast("last good copy", 25)
    s.vm.screenshot("restored-settings")
    s.check(bool(text), f"the tray says it used the copy: {text}")
    s.check(s.exceptions() == before, f"all exceptions are there: {before}")
    s.expect_network("alpha", "it is still allowed")


def cancel_msi(s, wait_for, timeout=90):
    """Presses Cancel in the installer's progress window and confirms."""
    s.ui("find", timeout, proc="msiexec", type="Button", name="^&?Cancel")
    end = time.time() + wait_for
    while time.time() < end:
        time.sleep(0.1)
    s.ui("click", 3, proc="msiexec", type="Button", name="^&?Cancel")
    s.vm.screenshot("cancelling")
    if s.there(5, proc="msiexec", type="Button", name="^&?Yes"):
        s.ui("click", proc="msiexec", type="Button", name="^&?Yes")


def uninstall(s):
    code = s.products()[0][2]
    s.ps(rf"Start-Process msiexec.exe -ArgumentList '/x {code} /qb /l*v C:\vmtest\out\uninstall.log'; exit 0", "ana")
    s.uac()
    s.ui("find", 60, type="Button", name="^&?Yes")
    s.vm.screenshot("confirm-uninstall")


@test("A26", "desinstalação cancelada: a Eclusa continua a proteger", "allowed")
def a26(s):
    uninstall(s)
    s.ui("click", type="Button", name="^&?Yes")
    cancel_msi(s, 0)
    s.wait_msi()
    s.note("last lines of the log: " + s.ps(r"Get-Content C:\vmtest\out\uninstall.log | select -Last 400 | sls 'return value|Installation success|User cancel' | select -Last 6 | % Line", check=False).replace("\n", " / "))
    s.check(len(s.products()) == 1, f"Eclusa is still installed: {s.products()}")
    s.check(s.wait_service(timeout=60), "its service runs again without opening anything")
    s.expect_curl_blocked("nobody allowed it")
    s.expect_network("alpha", "it is still allowed")


@test("A22", "desinstalar repõe a rede e não deixa regras", "allowed")
def a22(s):
    uninstall(s)
    s.ui("click", type="Button", name="^&?Yes")
    s.wait_msi()
    s.check(not s.products(), "Eclusa is no longer installed")
    s.check(s.service() == "", "its service is gone")
    s.expect_network("delta", "nothing blocks it any more")
    s.check(s.curl() == "0", "curl.exe reaches the network again")
    s.check(s.ps("@(Get-NetFirewallRule | ? Group -eq 'Eclusa').Count") == "0", "no Windows Firewall rule is left")
    left = s.ps(r"netsh wfp show filters file=C:\vmtest\out\wfp.xml | Out-Null; @(Select-String C:\vmtest\out\wfp.xml -Pattern 'Eclusa').Count")
    s.check(left == "0", f"no filter is left ({left})")
    s.check("Block" not in wsl_defaults(s), f"the Hyper-V firewall no longer blocks WSL 2 ({wsl_defaults(s) or 'nothing set'})")
    # The settings stay until the next installation, which removes them (RemoveAppDataDir in Product.wxs): only for administrators.
    kept = s.ps(r"Get-ChildItem C:\ProgramData\Eclusa -Recurse -File -Force -ErrorAction SilentlyContinue | % FullName; exit 0").splitlines()
    s.note("files left: " + (", ".join(kept) or "none"))
    seen = s.ps(r"Get-ChildItem C:\ProgramData\Eclusa -Recurse -File -Force -ErrorAction SilentlyContinue | ? { try { [IO.File]::OpenRead($_.FullName).Dispose(); $true } catch { $false } } | % FullName; exit 0", to="ana")
    s.check(not seen, f"a program without elevation can read none of them ({seen or 'none'})")


def install_old(s, msi):
    s.install(msi)
    time.sleep(5)
    s.vm.screenshot("old-version")
    s.quit_tray()
    s.start_tray(elevated=True)
    if s.there(10, proc="Eclusa", type="Button", name="Set password") and not s.there(0, proc="Eclusa", id="txtConfirm"):
        s.ui("click", proc="Eclusa", type="Button", name="Set password")
    s.set_first_password()
    s.ui("gone", 15, proc="Eclusa", id="txtConfirm")
    time.sleep(2)
    for program in ("alpha", "beta"):
        s.allow_by_file(rf"{APPS}\{program}.exe")
        s.expect_network(program, "allowed in the old version")
    s.expect_curl_blocked("in the old version")


def upgraded(s):
    products = s.products()
    s.check(len(products) == 1 and products[0][1].startswith(VERSION), f"one Eclusa Firewall, {VERSION}: {products}")
    s.check(s.wait_service(), "the service runs")
    no_task(s)
    known = s.ps(r"""@((Select-String C:\ProgramData\Eclusa\profiles.json -Pattern '"UI:SPECIAL"' -AllMatches).Matches).Count""")
    s.check(int(known) > 10, f"the new version's database of programs is there: {known} special exceptions")
    s.expect_curl_blocked("after the upgrade")
    for program in ("alpha", "beta"):
        s.expect_network(program, "still allowed")
    s.start_tray(elevated=True)
    s.check({"alpha.exe", "beta.exe"} <= set(s.exceptions()), "the password and the exceptions are kept")


@test("A37", "instalar fora de Program Files é recusado", "clean")
def a37(s):
    # A folder created in C:\ lets every user change what is in it, and the service runs as LocalSystem.
    s.ps(r"New-Item C:\Eclusa -ItemType Directory | Out-Null")
    s.check(s.ps(r"Set-Content C:\Eclusa\planted.txt x; Test-Path C:\Eclusa\planted.txt", to="ana") == "True", "control: any user can write to that folder")
    code = s.ps(rf"(Start-Process msiexec.exe -ArgumentList '/i {NEW} /qn INSTALLDIR=C:\Eclusa /l*v C:\vmtest\out\folder.log' -Wait -PassThru).ExitCode", timeout=240)
    s.check(code == "1603", f"the installer refuses that folder ({code})")
    s.check(not s.products() and not s.service(), "nothing is installed")
    s.check(s.ps(r"Test-Path C:\Eclusa\Eclusa.exe") == "False", "and nothing was put there")
    s.install(NEW)
    path = s.ps("(Get-CimInstance Win32_Service -Filter \"Name='Eclusa'\").PathName")
    s.check(r"C:\Program Files\Eclusa\Eclusa.exe" in path, f"without a folder, the service runs from Program Files ({path})")


@test("A21a-prep", "instalar a versão anterior", "clean", "old")
def a21a_old(s):
    install_old(s, OLD)


@test("A21a", "atualizar da versão anterior: a rede não abre", "old")
def a21a(s):
    s.watch()
    s.install(NEW)
    time.sleep(3)
    tries, through = s.watched()
    s.check(len(tries) > 50 and not through, f"nothing got through during the upgrade: {len(tries)} tries, {len(through)} successes {through[:3]}")
    upgraded(s)


@test("A21b", "exportar as definições, desinstalar, voltar a instalar e importá-las", "allowed")
def a21b(s):
    s.export_settings(EXPORTED)
    listed = s.exceptions()
    uninstall(s)
    s.ui("click", type="Button", name="^&?Yes")
    s.wait_msi()
    s.check(not s.products(), "Eclusa is no longer installed")
    s.install(NEW)
    s.expect_curl_blocked("in the new installation")
    s.expect_blocked("alpha", "a new installation allows nothing by itself")
    s.set_first_password()
    s.ui("gone", 15, proc="Eclusa", id="txtConfirm")
    s.start_tray(elevated=True)
    s.import_settings(EXPORTED)
    for program in ("alpha", "beta", "gamma"):
        s.expect_network(program, "allowed by the imported settings")
    s.check(s.exceptions() == listed, f"Manage lists the same exceptions as before: {listed}")
    s.expect_curl_blocked("nobody allowed it")


@test("A25", "atualização cancelada: a versão antiga fica e protege", "old")
def a25(s):
    s.watch()
    s.install(NEW, wait=False)
    cancel_msi(s, 1.5)
    s.wait_msi()
    products = s.products()
    s.check(len(products) == 1 and products[0][1].startswith(OLD_VERSION), f"the old version is still installed: {products}")
    tries, through = s.watched()
    s.check(not through, f"nothing got through: {len(tries)} tries, {len(through)} successes {through[:3]}")
    s.expect_curl_blocked("after cancelling")
    s.check(s.wait_service(timeout=60), "the old version's service runs again without opening anything")
    s.start_tray(elevated=True)
    s.expect_network("alpha", "still allowed")
    s.check({"alpha.exe", "beta.exe"} <= set(s.exceptions()), "the password and the exceptions are kept")
    s.quit_tray()
    s.install(NEW)
    upgraded(s)

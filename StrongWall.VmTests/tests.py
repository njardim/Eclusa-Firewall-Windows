"""Block A of Docs/testes-vm.md. Each test starts from a saved state of the VM, so one failure does not spoil the next."""
import re
import socket
import time

from swtest import ANA, APPS, PASSWORD, RUI, Failed
from vm import VmError

NEW = r"C:\vmtest\msi\new.msi"
OLD_BRANCH = r"C:\vmtest\msi\old-branch.msi"    # 1.0.0 with the code of the three pull requests
OLD_MAIN = r"C:\vmtest\msi\old-main.msi"        # 1.0.0 as in main
AUDIT = "{0CCE9226-69AE-11D9-BED3-505054503030}"
CONFIG = r"C:\ProgramData\StrongWall\config"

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
    # Welcome, warning about remote access, licence (accept, then next), folder, install.
    for step, key in enumerate(("%n", "%n", "%a", "%n", "%n", "%i"), 1):
        time.sleep(1.5)
        s.ui("focus", **setup)
        s.vm.screenshot(f"wizard-{step}")
        s.keys(key)
    s.uac()
    s.ui("find", 180, proc="StrongWall", id="txtConfirm")
    s.vm.screenshot("first-password")
    s.check(not s.consent_open(), "setting the first password does not ask for elevation")
    s.check(not s.wait_tray()["elevated"], "the tray that asks for it runs without elevation")
    s.check(not s.there(0, proc="StrongWall", name="Not now"), "there is no 'Not now'")
    s.ui("focus", **setup)
    s.vm.screenshot("wizard-end")
    s.keys("%f")
    s.wait_msi()
    s.check(s.products()[0][1].startswith("1.1.0"), f"installed: {s.products()}")


@test("A2", "sem password o tabuleiro fecha e a rede continua bloqueada", "a1")
def a2(s):
    s.ui("focus", proc="StrongWall", id="txtPassword")
    s.keys("%{F4}")
    s.ui("find", 10, proc="StrongWall", win="#32770", type="Button", name="Set password")
    s.vm.screenshot("why-a-password")
    s.keys("{ESC}")
    end = time.time() + 15
    while s.tray_processes() and time.time() < end:
        time.sleep(0.5)
    s.check(not s.tray_processes(), "closing the explanation closes the tray")
    s.expect_curl_blocked("nobody allowed it and no password is set")
    s.expect_blocked("alpha", "nobody allowed it")
    s.vm.call("ana", "start", file=r"C:\Program Files\StrongWall\StrongWall.exe", shell=True)
    s.check(bool(s.there(30, proc="StrongWall", id="txtConfirm")), "starting StrongWall again asks for the password again")


@test("A3", "comprimento mínimo da password", "a1", "installed")
def a3(s):
    s.set_first_password("Nove-9999")
    s.check(bool(s.there(8, proc="StrongWall", name="at least 10 characters")), "9 characters are refused, with the reason")
    s.keys("{ENTER}")
    s.check(bool(s.there(3, proc="StrongWall", id="txtConfirm")), "the form stays open")
    s.set_first_password("Dez-101010", "Dez-101011")
    s.check(bool(s.there(8, proc="StrongWall", name="do not match")), "two different passwords are refused")
    s.keys("{ENTER}")
    s.set_first_password("Dez-101010")
    s.check(s.ui("gone", 15, proc="StrongWall", id="txtConfirm"), "10 characters are accepted")
    # From here on the tests use the usual password: change it in Manage.
    s.open_manage("Dez-101010")
    s.tab("General")
    s.ui("click", id="chkChangePassword", **s.MANAGE)
    s.type_into(PASSWORD, id="txtPassword", **s.MANAGE)
    s.type_into(PASSWORD, id="txtPasswordAgain", **s.MANAGE)
    s.apply_manage("Dez-101010")
    s.check(s.ui("gone", 15, **s.MANAGE), "Manage closes")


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
    s.check(s.wait_tray()["elevated"], "an administrator's tray starts elevated")
    end = time.time() + 60
    while (wsl := wsl_defaults(s)) != "Block Block" and time.time() < end:
        time.sleep(3)
    s.check(wsl == "Block Block", f"the Hyper-V firewall blocks WSL 2 even before it is installed: {wsl or 'nothing set'}")


def wsl_defaults(s):
    return s.ps("""$x = Get-NetFirewallHyperVVMSetting -PolicyStore ActiveStore -Name '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -ErrorAction SilentlyContinue
        if ($x) { "$($x.DefaultInboundAction) $($x.DefaultOutboundAction)" }; exit 0""", check=False)


def restart(s, user="ana"):
    s.vm.restarting()
    s.ps("shutdown /r /t 3", check=False)   # not at once: the answer has to get out first
    s.forget()
    s.vm.wait_agent("system", 240)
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

def by_file(s):
    s.expect_blocked("alpha", "before it is allowed")
    s.allow_by_file(rf"{APPS}\alpha.exe")
    s.expect_network("alpha", "it was chosen")
    s.expect_blocked("beta", "only alpha was chosen")
    s.expect_curl_blocked("only alpha was chosen")


def by_process(s):
    s.open_window("beta")
    s.expect_blocked("beta", "before it is allowed")
    s.tray("Whitelist by process")
    s.expect_password_prompt("Whitelist by process")
    s.check(not s.there(proc="StrongWall", id="listView"), "the list of processes is not shown before the password")
    s.give_password()
    s.ui("click", proc="StrongWall", win="ProcessesForm|Processes - StrongWall", name=r"^beta(\.exe)?$", timeout=20)
    s.vm.screenshot("processes")
    s.ui("click", proc="StrongWall", win="ProcessesForm|Processes - StrongWall", id="btnOK")
    s.expect_network("beta", "it was chosen")
    s.expect_blocked("gamma", "it was not chosen")
    s.close_window("beta")


BALLOON = dict(win="Windows.UI.Core.CoreWindow", type="Text", name="Click on the inner area")


def wait_pick(s):
    """The service takes a moment to check the password; a balloon then says that a window can be clicked."""
    time.sleep(5)
    s.vm.screenshot("click-a-window")


def by_window(s):
    s.open_window("gamma", top=430)     # below the password prompt, which Windows opens anywhere near the upper left corner
    s.expect_blocked("gamma", "before it is allowed")
    s.tray("Whitelist by window")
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
    s.check(set(s.exceptions()) == {"alpha.exe", "beta.exe", "gamma.exe"}, "only the three programs chosen are allowed")


test("A5", "permitir por executável", "ready", "a5")(by_file)
test("A6", "permitir por processo", "a5", "a6")(by_process)
test("A7", "permitir por janela", "a6")(by_window)


@test("A7-prep", "permitir o terceiro programa, para os testes seguintes", "a6", "allowed")
def third(s):
    s.allow_by_file(rf"{APPS}\gamma.exe")
    s.expect_network("gamma", "it was chosen")


@test("A5-A7b", "o mesmo sem elevação, com a opção de administrador desligada", "ready")
def without_elevation(s):
    s.open_manage()
    s.check(s.checkbox("chkRequireAdminForChanges"), "a new installation requires an administrator for changes")
    s.checkbox("chkRequireAdminForChanges", False)
    s.apply_manage()
    s.ui("gone", 15, **s.MANAGE)
    s.start_tray(elevated=False)
    by_file(s)
    by_process(s)
    by_window(s)


@test("A8", "cancelar não cria exceções", "allowed")
def a8(s):
    before = s.exceptions()
    for item in ("executable", "process", "window"):
        s.tray("Whitelist by " + item)
        s.expect_password_prompt("Whitelist by " + item)
        s.cancel_password()
        s.check(not s.there(2, id="1148", **s.OPEN_FILE) and not s.there(proc="StrongWall", id="listView"), "cancelling the password opens nothing")
    s.tray("Whitelist by executable")
    s.give_password()
    s.ui("find", 10, id="1148", **s.OPEN_FILE)
    s.keys("{ESC}")
    s.tray("Whitelist by process")
    s.give_password()
    processes = dict(proc="StrongWall", win="ProcessesForm|Processes - StrongWall")
    s.ui("click", 15, id="btnCancel", **processes)
    s.check(s.ui("gone", 10, **processes), "Cancel closes the list of processes")   # a menu opened before that takes the click away
    s.tray("Whitelist by window")
    s.give_password()
    s.tray("Whitelist by window")
    after = s.exceptions()
    s.check(before == after, f"the exceptions are the same: {after}")


@test("A9", "a escolha não se perde se a autorização expirar", "allowed")
def a9(s):
    s.tray("Whitelist by executable")
    s.give_password()
    s.ui("find", 15, id="1148", **s.OPEN_FILE)
    time.sleep(130)
    s.choose_file(rf"{APPS}\delta.exe")
    s.expect_password_prompt("the authorization expired while choosing")
    s.expect_blocked("delta", "the password was not given again yet")
    s.give_password()
    s.expect_network("delta", "the choice was kept")


# ---- Manage ----

@test("A10", "Gerir pede a password e mostra as exceções", "allowed")
def a10(s):
    s.tray("Manage")
    s.expect_password_prompt("Manage")
    s.give_password("wrong-password")
    s.check(not s.there(3, **s.MANAGE), "a wrong password does not open Manage")
    s.open_manage()
    names = s.listed()
    s.vm.screenshot("manage")
    s.check({"alpha.exe", "beta.exe", "gamma.exe"} <= set(names), f"it lists what was allowed: {names}")
    s.check("strongwall.exe" not in names, "cancelling the choice of a window did not allow StrongWall itself")
    log = s.ps(r"Get-Content C:\ProgramData\StrongWall\logs\service.log -ErrorAction SilentlyContinue; exit 0")
    s.check("is not as StrongWall set it" not in log, "the service recognises its own Windows Firewall rules")


@test("A11", "password errada em Aplicar não perde as alterações", "allowed")
def a11(s):
    s.open_manage()
    s.tab("Application Exceptions")
    s.ui("click", name=r"^alpha\.exe$", **s.MANAGE)
    s.ui("click", id="btnAppModify", **s.MANAGE)
    editor = dict(proc="StrongWall", win="ApplicationExceptionForm|Add/Modify Firewall Exception - StrongWall")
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
    before = s.exceptions()
    for turn in ("on", "off"):
        s.tray("Enable blocklists")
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


@test("A23", "Gerir aberto: o tabuleiro não altera exceções, e Bloquear tudo sobrevive", "allowed")
def a23(s):
    s.open_manage()
    for item in ("executable", "process", "window"):
        s.tray("Whitelist by " + item)
        s.expect_no_password_prompt(f"Whitelist by {item} while Manage is open", 1.5)
    for key in "epw":
        s.keys("^+" + key)
        s.expect_no_password_prompt(f"Ctrl+Shift+{key.upper()} while Manage is open", 1.5)
    s.check(not s.there(id="1148", **s.OPEN_FILE) and not s.there(proc="StrongWall", id="listView"), "nothing to choose from opens")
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
    s.open_manage()
    s.check(s.checkbox("chkAutoLearnAskInbound") == option, "the option was saved")
    s.check({"alpha.exe", "beta.exe", "gamma.exe"} <= set(s.listed()), "so were the exceptions")
    s.close_manage()
    s.tray("Change mode", "Normal protection")
    s.expect_password_prompt("leaving Block all")
    s.give_password()
    s.expect_network("alpha", "back in Normal")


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


# ---- AutoLearn ----

ALERT = dict(proc="StrongWall", win="StrongWall AutoLearn Alert")


def start_autolearn(s):
    s.tray("Change mode", "Autolearn")
    s.expect_password_prompt("starting AutoLearn")
    s.give_password()
    time.sleep(3)


PASSWORD_BALLOON = dict(win="Windows.UI.Core.CoreWindow", type="Text", name="password is needed again")


def keep_notifications(s, seconds=30):
    """Settings > Accessibility > "Dismiss notifications after this amount of time": five seconds are too few here."""
    s.ps(r"""
        Add-Type -Namespace Vm -Name Spi -MemberDefinition '[DllImport("user32.dll", SetLastError = true)] public static extern bool SystemParametersInfo(uint action, uint param, IntPtr value, uint update); [DllImport("user32.dll")] public static extern bool SystemParametersInfo(uint action, uint param, out uint value, uint update);'
        [Vm.Spi]::SystemParametersInfo(0x2017, 0, [IntPtr]SECONDS, 3) | Out-Null
        $now = [uint32]0; [Vm.Spi]::SystemParametersInfo(0x2016, 0, [ref]$now, 0) | Out-Null
        if ($now -ne SECONDS) { throw "notifications stay for $now s" }""".replace("SECONDS", str(seconds)), to="ana")


def click_balloon(s, again):
    """Clicks StrongWall's balloon about the password. Windows shows it for a limited time: until it is on
    screen, again() makes StrongWall show the next one. Like a person, this waits a second, until the balloon has slid
    into place, uses only the mouse (the agent's usual click first brings the window to the front, which gives a
    notification the keyboard), and clicks once more while the balloon is still there. A balloon that goes right after a
    click was clicked: the caller then checks what that opened, and that click is never repeated. One that goes later
    has only expired."""
    end = time.time() + 180
    while time.time() < end:
        if s.there(6, **PASSWORD_BALLOON):
            time.sleep(1)
            clicked = 0
            while True:
                try:
                    s.ui("click", 0, mouse=True, **PASSWORD_BALLOON)
                    clicked = time.time()
                except VmError as e:
                    if not re.search("not found|no place on screen", str(e)):
                        raise
                    break
                while time.time() - clicked < 1.2:
                    # Two looks: in A14 on 23 December one look missed it 1.0 s after the click, and it was on screen 8 s later.
                    if s.there(0, **s.PROMPT) or not (s.there(0, **PASSWORD_BALLOON) or s.there(0.5, **PASSWORD_BALLOON)):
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
    s.check(not s.there(0, **s.PROMPT), "StrongWall did not ask for its password under the lock screen")


def leave_autolearn(s):
    s.tray("Change mode", "Normal protection")
    if s.there(3, win="#32770", proc="StrongWall", type="Button", name="^No$"):
        s.vm.screenshot("leaving-autolearn")    # programs still waiting for an answer: do not review them
        s.keys("n")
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
    lock_and_unlock(s)
    answer(s, "btnAllow")
    s.expect_password_prompt("the session was locked meanwhile")
    s.give_password()
    s.expect_network("delta", "the password was given")
    time.sleep(605)
    # The service names no program any more; a balloon says how many wait, and leads to the password.
    def epsilon_waits():
        s.expect_blocked("epsilon", "10 minutes have passed")
        s.check(not [t for t in s.there(0, id="lblExecutablePath", **ALERT) if "epsilon" in t["name"].lower()], "no alert names epsilon")
        if s.there(0, **ALERT):
            answer(s, "btnBlock")   # fetched before the 10 minutes were over
    epsilon_waits()
    click_balloon(s, epsilon_waits)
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
    def another_waits():        # StrongWall shows the balloon again only when more programs wait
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


@test("T14", "TEMPORARY: the balloon leads to the password, again and again", "allowed")
def t14(s):
    keep_notifications(s)
    began, n, lost = time.time(), 0, 0
    while time.time() - began < 45 * 60:
        n += 1
        start_autolearn(s)
        wait_alert(s, "delta")
        if n % 2:
            answer(s, "btnBlock")       # A14 had answered its alerts, A30 had one open
        lock_and_unlock(s)
        s.expect_blocked("epsilon", "the session was locked meanwhile")
        s.check(bool(s.there(20, **PASSWORD_BALLOON)), "the balloon comes")
        time.sleep(1)
        s.ui("click", 0, mouse=True, **PASSWORD_BALLOON)
        clicked, seen, prompted = time.time(), None, False
        while time.time() - clicked < 9 and not prompted:
            alert = [t["name"].rsplit("\\", 1)[-1] for t in s.there(0, id="lblExecutablePath", **ALERT)]
            balloon = [t["name"][:14] for t in s.there(0, **PASSWORD_BALLOON)]
            prompted = bool(s.there(0, **s.PROMPT))
            now = f"balloon {balloon}, alert {alert}, prompt {prompted}, front {s.ui('foreground')['name']!r}"
            if now != seen:
                s.note(f"{time.time() - clicked:.2f} s: {now}")
                seen = now
        if prompted:
            s.cancel_password()
        else:
            lost += 1
            s.vm.screenshot("no-prompt")
        s.note(f"round {n}: {'the prompt came' if prompted else 'NO PROMPT'}")
        if s.there(0, **ALERT):
            answer(s, "btnBlock")
        leave_autolearn(s)
    s.check(not lost, f"the balloon led to the password in {n - lost} of {n} rounds")


@test("R1", "TEMPORARY: restarts until the tray does not start", "installed")
def r1(s):
    began, n = time.time(), 0
    while time.time() - began < 55 * 60:
        n += 1
        if n > 1 and n % 2:     # the first logon after installing, as in A4; the others are later ones
            s.vm.load("installed")
            s.forget()
        restart(s)
        try:
            s.wait_tray(timeout=40)
        except Failed:
            raise Failed(f"no tray after restart {n} ({'first' if n % 2 else 'second'} logon); its task: {task_events(s)}")
    s.note(f"the tray started after each of {n} restarts")


FOCUS = r"""
using System; using System.Diagnostics; using System.Drawing; using System.IO; using System.Runtime.InteropServices; using System.Text; using System.Windows.Forms; using System.Windows.Automation;
static class N {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", SetLastError = true)] public static extern bool AttachThreadInput(uint a, uint b, bool on);
    [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
    [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, int x, int y, uint data, UIntPtr extra);
    [DllImport("user32.dll")] public static extern void SwitchToThisWindow(IntPtr h, bool alt);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
    [DllImport("user32.dll", SetLastError = true)] public static extern bool SystemParametersInfo(uint a, uint b, IntPtr c, uint d);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassName(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
}
class P : Form {
    static string log, how; static NotifyIcon icon; static Stopwatch clock = Stopwatch.StartNew();
    static void Log(string s) { File.AppendAllText(log, clock.ElapsedMilliseconds + " " + s + "\r\n"); }
    static string Front() {
        IntPtr h = N.GetForegroundWindow(); uint pid; N.GetWindowThreadProcessId(h, out pid);
        var t = new StringBuilder(200); N.GetWindowText(h, t, 200); string p = "?"; try { p = Process.GetProcessById((int)pid).ProcessName; } catch { }
        return "[" + t + "] " + p;
    }
    TextBox box = new TextBox { Left = 20, Top = 20, Width = 200 }; int ticks; Timer timer = new Timer { Interval = 100 };
    P() {
        Text = "FocusProbe"; TopMost = true; FormBorderStyle = FormBorderStyle.FixedDialog; ClientSize = new Size(300, 100); StartPosition = FormStartPosition.Manual; Location = new Point(150, 150); Controls.Add(box);
        Shown += delegate { Log("shown, front " + Front()); Activate(); box.Focus(); Log("activated, front " + Front()); timer.Start(); };
        timer.Tick += delegate {
            ticks++;
            if (ticks == 5) { Log("before, front " + Front()); try { Log("result " + Apply()); } catch (Exception e) { Log("exception " + e.Message); } Log("after, front " + Front()); }
            if (ticks == 7 || ticks == 10 || ticks == 25) Log("later, front " + Front() + (box.Focused ? ", box focused" : ""));
            if (ticks == 26) Close();
        };
    }
    object Apply() {
        uint pid, t; IntPtr front = N.GetForegroundWindow();
        switch (how) {
            case "attach":
                t = N.GetWindowThreadProcessId(front, out pid); bool on = N.AttachThreadInput(N.GetCurrentThreadId(), t, true); int err = Marshal.GetLastWin32Error();
                N.BringWindowToTop(Handle); bool r = N.SetForegroundWindow(Handle); if (on) N.AttachThreadInput(N.GetCurrentThreadId(), t, false); return on + " " + err + " " + r;
            case "alt": N.keybd_event(0x12, 0, 0, UIntPtr.Zero); r = N.SetForegroundWindow(Handle); N.keybd_event(0x12, 0, 2, UIntPtr.Zero); return r;
            case "switch": N.SwitchToThisWindow(Handle, true); return null;
            case "timeout": bool ok = N.SystemParametersInfo(0x2001, 0, IntPtr.Zero, 2); return ok + " " + N.SetForegroundWindow(Handle);
            case "minimize": N.ShowWindow(Handle, 6); N.ShowWindow(Handle, 9); return N.SetForegroundWindow(Handle);
            case "unballoon": icon.Visible = false; icon.Visible = true; return N.SetForegroundWindow(Handle);
            case "uia": AutomationElement.FromHandle(box.Handle).SetFocus(); return null;
            case "click": Point old = Cursor.Position; Cursor.Position = box.PointToScreen(new Point(5, 5)); N.mouse_event(2, 0, 0, 0, UIntPtr.Zero); N.mouse_event(4, 0, 0, 0, UIntPtr.Zero); Application.DoEvents(); Cursor.Position = old; return null;
            default: return "nothing";
        }
    }
    static void Open() { using (var f = new P()) f.ShowDialog(); icon.Visible = false; Application.Exit(); }
    static void After(int ms, Action what) { var t = new Timer { Interval = ms }; t.Tick += delegate { t.Dispose(); what(); }; t.Start(); }
    [STAThread] static void Main(string[] a) {
        how = a[0]; log = a[2]; Log("== " + how + " " + a[1]);
        icon = new NotifyIcon { Icon = SystemIcons.Shield, Text = "FocusProbe", Visible = true };
        if (a[1] == "balloon") {
            icon.BalloonTipClicked += delegate { Log("clicked, front " + Front()); if (how == "hidefirst") { icon.Visible = false; Open(); } else if (how == "wait") After(700, Open); else Open(); };
            icon.ShowBalloonTip(5000, "FocusProbe", "the password is needed again", ToolTipIcon.Warning);
        } else After(3000, Open);
        After(40000, delegate { Log("no click"); Application.Exit(); });
        Application.Run();
        Log("end");
    }
}
"""


@test("F1", "TEMPORARY: what gives a window the keyboard back from a notification", "clean")
def f1(s):
    s.vm.call("system", "ps", script="Set-Content C:\\vmtest\\out\\focus.cs @'\n" + FOCUS + "\n'@")
    print(s.ps(r"""
        $wpf = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\WPF'
        & C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /target:winexe /out:C:\vmtest\out\focus.exe /r:$wpf\UIAutomationClient.dll /r:$wpf\UIAutomationTypes.dll /r:$wpf\WindowsBase.dll C:\vmtest\out\focus.cs"""))
    for seconds, user, ways in ((30, "ana-high", "none attach alt switch timeout minimize unballoon hidefirst wait uia click"), (30, "ana", "none attach alt switch minimize unballoon click"), (5, "ana-high", "none attach alt unballoon click")):
        keep_notifications(s, seconds)
        s.ps(f"Add-Content C:\\vmtest\\out\\focus.log '#### {user}, notifications stay {seconds} s'")
        for how in ways.split():
            s.vm.call(user, "start", file=r"C:\vmtest\out\focus.exe", args=rf"{how} balloon C:\vmtest\out\focus.log")
            try:
                s.ui("find", 15, **PASSWORD_BALLOON)
                time.sleep(1)
                s.ui("click", 5, mouse=True, **PASSWORD_BALLOON)
            except VmError as e:
                s.note(f"{how}: {e}")
            s.ps("$end = (Get-Date).AddSeconds(50); while ((Get-Process focus -ErrorAction SilentlyContinue) -and (Get-Date) -lt $end) { sleep -Milliseconds 300 }; exit 0")
            if how == "none":
                s.vm.screenshot(f"focus-{user}")
    for line in s.ps(r"Get-Content C:\vmtest\out\focus.log").splitlines():
        s.note(line)
    # The other case: a notification has the keyboard, and the window opens without any click.
    s.ps(r"Remove-Item C:\vmtest\out\focus.log")
    for how in "none attach alt switch timeout minimize uia click".split():
        s.ps(r"""
            [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
            [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
            $app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
            [Windows.UI.Notifications.ToastNotificationManager]::History.Clear($app)
            $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
            $xml.LoadXml('<toast scenario="reminder"><visual><binding template="ToastGeneric"><text>VM test notice</text></binding></visual><actions><action content="Later" arguments="later"/></actions></toast>')
            [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show((New-Object Windows.UI.Notifications.ToastNotification $xml))""", to="ana")
        s.vm.call("ana-high", "start", file=r"C:\vmtest\out\focus.exe", args=rf"{how} later C:\vmtest\out\focus.log")
        try:
            s.ui("focus", 5, win="Windows.UI.Core.CoreWindow", type="Text", name="VM test notice")
        except VmError as e:
            s.note(f"{how}: {e}")
        s.ps("$end = (Get-Date).AddSeconds(50); while ((Get-Process focus -ErrorAction SilentlyContinue) -and (Get-Date) -lt $end) { sleep -Milliseconds 300 }; exit 0")
    for line in s.ps(r"Get-Content C:\vmtest\out\focus.log").splitlines():
        s.note(line)


@test("A32", "TEMPORARY: a notification that is not StrongWall's on the lock screen", "allowed")
def a32(s):
    keep_notifications(s)
    s.ps(r"""
        [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
        [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
        $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
        $xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text>VM test notice</text></binding></visual></toast>')
        $app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
        [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show((New-Object Windows.UI.Notifications.ToastNotification $xml))""", to="ana")
    time.sleep(2)
    lock_and_unlock(s)


@test("A15", "Mostrar ligações: password para abrir, desbloquear e atualizar ao fim de 10 minutos", "allowed")
def a15(s):
    window = dict(proc="StrongWall", win="ConnectionsForm|Connections - StrongWall")
    s.tray("Show connections")
    s.expect_password_prompt("Show connections")
    s.check(not s.there(**window), "nothing is shown before the password")
    s.give_password()
    s.ui("find", 15, **window)
    if not s.ui("find", id="chkShowBlocked", **window)["checked"]:
        s.ui("click", id="chkShowBlocked", **window)
    s.check(s.connects("delta") == "denied", "delta is blocked")
    began = time.time()
    while not s.there(4, name=r"^delta\.exe", **window):
        if time.time() > began + 20:
            raise Failed("Connections does not list delta as blocked")
        s.ui("click", id="btnRefresh", **window)
    s.check(True, f"the program that was just blocked is listed ({time.time() - began:.0f} s)")
    s.vm.screenshot("connections")
    s.ui("click", name=r"^delta\.exe", right=True, **window)
    s.ui("click", proc="StrongWall", type="MenuItem", name="^Unblock")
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
    s.ui("find", 5, proc="StrongWall", type="MenuItem", name="^Change mode")
    shot("menu")
    s.ui("click", proc="StrongWall", type="MenuItem", name="^Change mode")
    shot("modes")
    s.close_menu()
    s.tray("Manage")
    s.expect_password_prompt("Manage")
    shot("password")
    s.give_password()
    for tab in ("General", "Special Exceptions", "Maintenance", "Application Exceptions"):
        s.tab(tab)
        shot("manage-" + tab.split()[0].lower())
    s.ui("click", name=r"^alpha\.exe$", **s.MANAGE)
    s.ui("click", id="btnAppModify", **s.MANAGE)
    editor = dict(proc="StrongWall", win="ApplicationExceptionForm|Add/Modify Firewall Exception - StrongWall")
    s.ui("find", 10, id="btnCancel", **editor)
    shot("exception")
    s.keys("{ESC}")     # at 150% its buttons are below the edge of this small screen
    s.check(s.ui("gone", 10, **editor), "Escape closes the exception")
    s.close_manage()        # with its button, which must be on the screen at 150% too
    window = dict(proc="StrongWall", win="ConnectionsForm|Connections - StrongWall")
    s.connects("alpha")     # so that the list is not empty
    s.tray("Show connections")
    s.give_password()
    s.ui("find", 15, id="btnRefresh", **window)
    row = (s.there(10, type="ListItem", **window) or s.there(type="DataItem", **window))[0]
    s.ui("click", name="^" + re.escape(row["name"].split()[0]), right=True, **window)
    shot("connections")
    s.keys("{ESC}")
    s.check(s.ui("gone", 5, proc="StrongWall", type="MenuItem", name="^Unblock"), "Escape closes the menu of the list")
    s.keys("%{F4}")     # designed 1016 wide: at 150% this 1280 screen cuts off its buttons, on the right
    s.check(s.ui("gone", 10, **window), "Alt+F4 closes the connections")
    icon("normal")
    s.tray("Change mode", "Block all")
    time.sleep(10)      # its balloon covers the icons
    icon("block-all")
    s.tray("Change mode", "Normal protection")      # AutoLearn starts only from there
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
    s.tray("Manage")
    s.ui("click", id="lnkForgot", **s.PROMPT)
    s.uac(accept=False)
    time.sleep(2)
    s.check(not s.there(2, proc="StrongWall", id="txtConfirm"), "declining the elevation offers nothing")
    if s.asks_password(0):
        s.cancel_password()
    names = s.exceptions()
    s.tray("Manage")
    s.ui("click", id="lnkForgot", **s.PROMPT)
    s.uac()
    s.set_first_password(other)
    s.check(bool(s.there(15, proc="StrongWall", name="password has been set")), "an administrator sets another one")
    s.keys("{ENTER}")
    if s.asks_password(2):
        s.cancel_password()
    s.tray("Manage")
    s.give_password(PASSWORD)
    s.check(not s.there(3, **s.MANAGE), "the old password no longer works")
    s.check(s.exceptions(other) == names, "the new one does, and the exceptions are the same")


@test("A17", "mudar a própria password pede a atual e não um administrador", "allowed")
def a17(s):
    s.start_tray(elevated=False)
    other = "Outra-Pass-2027"
    s.open_manage()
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
    s.expect_no_password_prompt("the change needs an administrator")
    s.check(bool(s.toast("requires administrator rights")), "the reason is given")
    s.vm.screenshot("needs-administrator")
    s.tray("Change mode", "Block all")
    time.sleep(3)
    s.expect_no_password_prompt("Block all")
    s.expect_blocked("alpha", "Block all, chosen by a standard user", to="rui")
    s.tray("Elevate")
    s.uac(password=ANA)
    s.wait_tray(elevated=True)
    s.tray("Change mode", "Normal protection")
    s.expect_password_prompt("leaving Block all")
    s.give_password()
    s.expect_network("alpha", "back in Normal", to="rui")
    s.allow_by_file(rf"{APPS}\delta.exe")
    s.expect_network("delta", "the elevated tray may allow programs", to="rui")


@test("A19", "ligar a opção basta com a password, desligá-la exige administrador", "ready")
def a19(s):
    s.open_manage()
    s.checkbox("chkRequireAdminForChanges", False)
    s.apply_manage()
    s.ui("gone", 15, **s.MANAGE)
    s.start_tray(elevated=False)
    s.open_manage()
    s.check(not s.checkbox("chkRequireAdminForChanges"), "the option is off")
    s.checkbox("chkRequireAdminForChanges", True)
    s.apply_manage()
    s.check(not s.consent_open() and s.ui("gone", 15, **s.MANAGE), "turning it on needs only the password")
    s.open_manage()
    s.check(s.checkbox("chkRequireAdminForChanges"), "the option is on")
    s.checkbox("chkRequireAdminForChanges", False)
    s.ui("click", id="btnOK", **s.MANAGE)
    s.check(bool(s.there(5, proc="StrongWall", name="requires administrator rights")), "turning it off without elevation is refused")
    s.keys("{ENTER}")
    s.close_manage()
    s.open_manage()
    s.check(s.checkbox("chkRequireAdminForChanges"), "the option is still on")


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


TASK = "StrongWall Controller"


def task_events(s):
    """What Windows did with the task that starts the tray since it started (needs the Task Scheduler log, off by default),
    and when the user logged on."""
    return s.ps(rf"""
        $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
        $task = Get-WinEvent -FilterHashtable @{{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; StartTime = $boot }} -ErrorAction SilentlyContinue | ? {{ $_.Message -match '{TASK}' }}
        $logon = Get-WinEvent -FilterHashtable @{{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Winlogon'; Id = 7001; StartTime = $boot }} -ErrorAction SilentlyContinue
        @($task) + @($logon) | ? {{ $_ }} | sort TimeCreated | % {{ $_.TimeCreated.ToString('HH:mm:ss.fff') + ' ' + $(if ($_.Id -eq 7001) {{ 'logon' }} else {{ $_.Id }}) }}; exit 0""").splitlines()


@test("A31", "o ícone do tabuleiro arranca sempre com o Windows", "allowed")
def a31(s):
    written = 0
    for _ in range(5):
        restart(s)
        time.sleep(10)
        events = task_events(s)
        written += any(e.endswith((" 106", " 140")) for e in events)
        s.note(f"tray running: {bool(s.tray_processes())}; " + ", ".join(events))
        s.check(s.wait_tray()["elevated"], "the tray starts when the user logs on")
    s.check(not written, f"StrongWall does not write its task again while Windows starts ({written} of 5)")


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
    s.ps(f"Get-Process StrongWall | Stop-Process -Force; Set-Content {CONFIG} 'x'; Get-Content {CONFIG}")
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


@test("A26", "desinstalação cancelada: o StrongWall continua a proteger", "allowed")
def a26(s):
    uninstall(s)
    s.ui("click", type="Button", name="^&?Yes")
    cancel_msi(s, 0)
    s.wait_msi()
    s.note("last lines of the log: " + s.ps(r"Get-Content C:\vmtest\out\uninstall.log | select -Last 400 | sls 'return value|Installation success|User cancel' | select -Last 6 | % Line", check=False).replace("\n", " / "))
    s.check(len(s.products()) == 1, f"StrongWall is still installed: {s.products()}")
    s.check(s.wait_service(timeout=60), "its service runs again without opening anything")
    s.expect_curl_blocked("nobody allowed it")
    s.expect_network("alpha", "it is still allowed")


@test("A22", "desinstalar repõe a rede e não deixa regras", "allowed")
def a22(s):
    uninstall(s)
    s.ui("click", type="Button", name="^&?Yes")
    s.wait_msi()
    s.check(not s.products(), "StrongWall is no longer installed")
    s.check(s.service() == "", "its service is gone")
    s.expect_network("delta", "nothing blocks it any more")
    s.check(s.curl() == "0", "curl.exe reaches the network again")
    s.check(s.ps("@(Get-NetFirewallRule | ? Group -eq 'StrongWall').Count") == "0", "no Windows Firewall rule is left")
    left = s.ps(r"netsh wfp show filters file=C:\vmtest\out\wfp.xml | Out-Null; @(Select-String C:\vmtest\out\wfp.xml -Pattern 'StrongWall').Count")
    s.check(left == "0", f"no filter is left ({left})")
    s.check("Block" not in wsl_defaults(s), f"the Hyper-V firewall no longer blocks WSL 2 ({wsl_defaults(s) or 'nothing set'})")
    # The settings stay until the next installation, which removes them (RemoveAppDataDir in Product.wxs): only for administrators.
    kept = s.ps(r"Get-ChildItem C:\ProgramData\StrongWall -Recurse -File -Force -ErrorAction SilentlyContinue | % FullName; exit 0").splitlines()
    s.note("files left: " + (", ".join(kept) or "none"))
    seen = s.ps(r"Get-ChildItem C:\ProgramData\StrongWall -Recurse -File -Force -ErrorAction SilentlyContinue | ? { try { [IO.File]::OpenRead($_.FullName).Dispose(); $true } catch { $false } } | % FullName; exit 0", to="ana")
    s.check(not seen, f"a program without elevation can read none of them ({seen or 'none'})")


def install_old(s, msi):
    s.install(msi)
    time.sleep(5)
    s.vm.screenshot("old-version")
    s.quit_tray()
    s.start_tray(elevated=True)
    if s.there(10, proc="StrongWall", type="Button", name="Set password") and not s.there(0, proc="StrongWall", id="txtConfirm"):
        s.ui("click", proc="StrongWall", type="Button", name="Set password")
    s.set_first_password()
    s.ui("gone", 15, proc="StrongWall", id="txtConfirm")
    time.sleep(2)
    for program in ("alpha", "beta"):
        s.allow_by_file(rf"{APPS}\{program}.exe")
        s.expect_network(program, "allowed in the old version")
    s.expect_curl_blocked("in the old version")


def upgraded(s, offer=False):
    products = s.products()
    s.check(len(products) == 1 and products[0][1].startswith("1.1.0"), f"one StrongWall, 1.1.0: {products}")
    s.check(s.wait_service(), "the service runs")
    s.expect_curl_blocked("after the upgrade")
    for program in ("alpha", "beta"):
        s.expect_network(program, "still allowed")
    s.start_tray(elevated=True)
    if offer:
        s.open_manage(offer=True)
        s.close_manage()
    s.check({"alpha.exe", "beta.exe"} <= set(s.exceptions()), "the password and the exceptions are kept")


@test("A21a-prep", "instalar a 1.0.0 com o código dos três PRs", "clean", "old-branch")
def a21a_old(s):
    install_old(s, OLD_BRANCH)


@test("A21a", "atualizar da 1.0.0 dos três PRs: a rede não abre", "old-branch")
def a21a(s):
    s.watch()
    s.install(NEW)
    time.sleep(3)
    tries, through = s.watched()
    s.check(len(tries) > 50 and not through, f"nothing got through during the upgrade: {len(tries)} tries, {len(through)} successes {through[:3]}")
    upgraded(s)


@test("A21b-prep", "instalar a 1.0.0 do main", "clean", "old-main")
def a21b_old(s):
    install_old(s, OLD_MAIN)


@test("A21b", "atualizar da 1.0.0 do main", "old-main")
def a21b(s):
    s.watch()
    s.install(NEW, wait=False)
    # This old version's own uninstaller asks, also when it is being replaced.
    s.ui("find", 90, name="Did you initiate the uninstall/update")
    s.vm.screenshot("old-version-asks")
    s.ui("click", type="Button", name="^&?Yes")
    s.wait_msi()
    time.sleep(3)
    tries, through = s.watched()
    s.note(f"known limit: the old version opens the network while it is removed; {len(through)} of {len(tries)} tries got through"
           + (f", from {through[0][:12]} to {through[-1][:12]}" if through else ""))
    upgraded(s, offer=True)     # the main branch's version had that option off


@test("A25", "atualização cancelada: a versão antiga fica e protege", "old-branch")
def a25(s):
    s.watch()
    s.install(NEW, wait=False)
    cancel_msi(s, 1.5)
    s.wait_msi()
    products = s.products()
    s.check(len(products) == 1 and products[0][1].startswith("1.0.0"), f"the old version is still installed: {products}")
    tries, through = s.watched()
    s.check(not through, f"nothing got through: {len(tries)} tries, {len(through)} successes {through[:3]}")
    s.expect_curl_blocked("after cancelling")
    s.note(f"the service after cancelling: {s.service() or 'not registered'}")
    s.start_tray(elevated=True)
    s.check(s.wait_service(), "opening StrongWall as administrator brings the service back")
    s.expect_network("alpha", "still allowed")
    s.check({"alpha.exe", "beta.exe"} <= set(s.exceptions()), "the password and the exceptions are kept")
    s.quit_tray()
    s.install(NEW)
    upgraded(s)

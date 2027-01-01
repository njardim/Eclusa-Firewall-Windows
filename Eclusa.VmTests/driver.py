"""What the tests of Eclusa share: the wizard, the tray menu, the password prompt, Manage, and whether programs reach the network."""
import re
import time

from vm import Vm, VmError

PASSWORD = "Teste-Vm-2026"          # Eclusa's; protects nothing outside the VM
ANA, RUI = "Vm-Ana-2026", "Vm-Rui-2026"
APPS = r"C:\Program Files\VmTest"
SITE = "example.com"


class Failed(Exception):
    """The program under test did something wrong (as opposed to VmError: the test could not be carried out)."""


class Eclusa:
    def __init__(self, vm: Vm):
        self.vm = vm
        self._desk = None
        self.last_password_trace = ""   # where the keyboard was while the last password was typed

    # ---- reporting ----

    def check(self, ok, what):
        print(f"    {'ok  ' if ok else 'FAIL'} {what}", flush=True)
        if not ok:
            raise Failed(what)

    def note(self, text):
        print(f"    .    {text}", flush=True)

    # ---- the screen ----

    def forget(self):
        """After a restart or a snapshot, the desktop agent may be another one."""
        self._desk = None

    def ui(self, op, timeout=15, **q):
        for attempt in (1, 2):
            if self._desk is None:
                self._desk = self.vm.call("system", "desk")
            try:
                return self.vm.call(self._desk, op, timeout, **q)
            except VmError as e:
                if attempt == 2 or "no agent" not in str(e):
                    raise
                self._desk = None

    def there(self, timeout=0, **q):
        return self.ui("all", timeout, **q)

    def type_into(self, text, **q):
        """Returns where the keyboard was while the text was typed (VmAgent's Ui.SetText)."""
        return self.ui("type", text=text, **q) or ""

    def keys(self, text):
        self.ui("keys", text=text)

    def ps(self, script, to="system", timeout=60, check=True):
        return self.vm.ps(script, to, timeout, check)

    def toast(self, pattern, timeout=12):
        """Waits for a balloon with this text: on screen, or in Windows' own list if it stays quiet."""
        end = time.time() + timeout
        while time.time() < end:
            for w in self.ui("windows"):
                if w.get("class") == "Windows.UI.Core.CoreWindow" and "notification" in (w.get("name") or "").lower():
                    texts = " | ".join(e.get("name") or "" for e in self.there(win="Windows.UI.Core.CoreWindow", type="Text"))
                    if re.search(pattern, texts, re.I):
                        return texts
            if re.search(pattern, self._notifications(), re.I):
                return "(in the notification list)"
            time.sleep(0.5)
        return None

    def _notifications(self):
        return self.ps(r"""
            Get-ChildItem C:\Users\*\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db* -Force | % {
                $f = [IO.File]::Open($_.FullName, 'Open', 'Read', 'ReadWrite,Delete')
                $m = New-Object IO.MemoryStream; $f.CopyTo($m); $f.Close()
                [regex]::Matches([Text.Encoding]::UTF8.GetString($m.ToArray()), '<text[^>]*>([^<]{4,300})</text>') | % { $_.Groups[1].Value }
            }""", check=False)

    # ---- elevation prompt (only the VM's own keyboard reaches it) ----

    def consent_open(self):
        return self.ps("@(Get-Process consent -ErrorAction SilentlyContinue).Count") != "0"

    def uac(self, accept=True, password=None, timeout=40):
        end = time.time() + timeout
        while not self.consent_open():
            if time.time() > end:
                self.vm.screenshot("no-uac")
                raise Failed("Windows did not ask for elevation")
            time.sleep(0.3)
        for attempt in (1, 2, 3):
            time.sleep(3)
            self.vm.screenshot("uac")
            if not accept:
                self.vm.press("esc")
            elif password:
                self.vm.type_keys(password + "\n")
            else:
                self.vm.press("alt", "y")
            for _ in range(16):
                if not self.consent_open():
                    return
                time.sleep(0.5)
            # Windows leaves the prompt flashing in the taskbar when the program that needs it is not in front.
            buttons = [b["name"] for b in self.there(0, win="Shell_TrayWnd", type="Button")]
            self.note(f"the elevation prompt is still open (try {attempt}); in the taskbar: {', '.join(n for n in buttons if n)}")
            waiting = "User Account Control|requesting your permission"     # its title for an unsigned installer
            if any(re.search(waiting, n) for n in buttons):
                self.ui("click", win="Shell_TrayWnd", type="Button", name=waiting)
        self.vm.screenshot("uac-stuck")
        raise VmError("the elevation prompt did not close")

    # ---- can a program use the network? ----

    def connects(self, program, to="ana", host=SITE, port=443):
        """'ok', 'denied' (by a firewall on this computer) or 'failed <reason>'."""
        path = program if "\\" in program else rf"{APPS}\{program}.exe"
        return self.ps(rf"""
            $r = "C:\vmtest\out\$([guid]::NewGuid()).txt"
            $p = Start-Process '{path}' -ArgumentList 'connect {host} {port}', $r -PassThru
            if (-not $p.WaitForExit(20000)) {{ $p.Kill(); 'failed hung'; exit }}
            Get-Content $r""", to)

    def expect_network(self, program, why, timeout=20, **q):
        end, last = time.time() + timeout, None
        while time.time() < end:
            last = self.connects(program, **q)
            if last == "ok":
                break
            time.sleep(1)
        self.check(last == "ok", f"{program} reaches the network: {why} ({last})")

    def expect_blocked(self, program, why, **q):
        for _ in range(3):
            r = self.connects(program, **q)
            self.check(r != "ok", f"{program} is blocked: {why} ({r})")

    def curl(self, to="ana"):
        return self.ps(f"curl.exe -s -o NUL -m 6 https://{SITE}; $LASTEXITCODE; exit 0", to)

    def expect_curl_blocked(self, why):
        code = self.curl()
        self.check(code != "0", f"curl.exe is blocked: {why} (exit {code})")

    # A program nobody allowed that tries to connect about ten times a second.
    def watch(self):
        self.ps(rf"""
            Remove-Item C:\vmtest\out\watch.log -ErrorAction SilentlyContinue
            $ip = (Resolve-DnsName {SITE} -Type A | ? IPAddress | select -First 1).IPAddress
            Start-Process '{APPS}\watcher.exe' -ArgumentList 'watch C:\vmtest\out\watch.log', $ip, 443""", "ana")

    def watched(self, stop=True):
        """(tries, those that got through)"""
        if stop:
            self.ps("Get-Process watcher -ErrorAction SilentlyContinue | Stop-Process -Force; exit 0")
        lines = self.ps(r"Get-Content C:\vmtest\out\watch.log").splitlines()
        return lines, [line for line in lines if line.endswith(" ok")]

    # ---- the tray ----

    def tray_processes(self):
        return [p for p in self.vm.call("system", "processes", proc="Eclusa") if p["session"] != 0]

    def service_pid(self):
        pids = [p["pid"] for p in self.vm.call("system", "processes", proc="Eclusa") if p["session"] == 0]
        return pids[0] if pids else None

    def wait_tray(self, elevated=None, timeout=60):
        """The tray once it runs; with `elevated`, once every tray in the session is (or is not) elevated: a tray that takes
        over from another one starts before that one has gone."""
        end = time.time() + timeout
        while time.time() < end:
            trays = self.tray_processes()
            if trays and (elevated is None or all(t["elevated"] == elevated for t in trays)):
                time.sleep(2)
                return trays[0]
            time.sleep(0.5)
        raise Failed(f"Eclusa's tray is not running{'' if elevated is None else ' elevated' if elevated else ' without elevation'}")

    def tray_elevated(self):
        """Whether the tray that runs now is elevated: one that Windows' prompt started for a change, and that has not given
        way yet, or one started 'as administrator'."""
        trays = self.tray_processes()
        return bool(trays) and all(t["elevated"] for t in trays)

    def tray_users(self):
        """Who each Eclusa.exe in a user's session runs as (COMPUTER\\name)."""
        return self.ps("Get-Process Eclusa -IncludeUserName | ? SessionId -ne 0 | % UserName; exit 0").splitlines()

    def quit_tray(self):
        self.ps("Get-Process Eclusa | ? SessionId -ne 0 | Stop-Process -Force; exit 0")

    def start_tray(self, elevated, user="ana"):
        """Restarts the tray as the user would from the Start menu, or 'as administrator'. One started as administrator gives
        way to one without elevation once it has had nothing open for a minute, as the one Windows' prompt starts for a
        change does."""
        self.quit_tray()
        self.vm.call(f"{user}-high" if elevated else user, "start", file=r"C:\Program Files\Eclusa\Eclusa.exe", shell=True)
        return self.wait_tray(elevated)

    # ---- elevation for a change ----

    def elevation(self, accept=True, password=None, timeout=20):
        """Follows a change that needs an administrator, just started in the tray while "Require admin rights for changes" is
        on. A tray without elevation asks Windows for it before anything else, its own password included: this answers that
        prompt (accept, with an administrator's password when the account is a standard one, or decline) and, accepted,
        waits for the elevated tray that takes the place of the other one and begins the change. A tray that is elevated
        already (it has not given way since an earlier change, or was started 'as administrator') goes on without a prompt.
        Returns whether Windows asked."""
        end = time.time() + timeout
        while not self.consent_open():
            if self.tray_elevated():
                return False
            try:
                early = self.asks_password(0)
            except VmError:     # the elevation prompt took the screen meanwhile
                early = False
            if early:
                self.vm.screenshot("password-before-uac")
                self.check(False, "a tray without elevation asks Windows for elevation before Eclusa asks for its password")
            if time.time() > end:
                self.vm.screenshot("no-uac")
                raise Failed("a tray without elevation asks Windows for elevation for a change that needs an administrator")
            time.sleep(0.3)
        self.check(any(not t["elevated"] for t in self.tray_processes()), "the elevation prompt is for a tray without elevation")
        self.uac(accept, password)
        if accept:
            self.wait_tray(elevated=True)
        return True

    def hand_back(self, timeout=150, meanwhile=None):
        """Waits until an elevated tray has given way to one without elevation, as it does after a minute with nothing open,
        and returns the seconds that took (about 0 when no tray was elevated). Meanwhile a key that does nothing keeps the user
        at the computer: Windows leaves a notification on screen while nobody uses it, and the tray waits for its
        notifications to go. It leaves one that took the keyboard there too, and the tray waits for any notification on screen
        after a balloon that a click acts on: like a person who wants it out of the way, the user dismisses one that keeps the
        keyboard for 20 s. meanwhile() is called every few seconds too. Giving way asks Windows for nothing."""
        began = time.time()
        kept = None
        while self.tray_elevated() or not self.tray_processes():
            if meanwhile:
                meanwhile()
            if self.notification_has_keyboard():
                kept = kept or time.time()
                if time.time() - kept > 20:
                    self.note("a notification keeps the keyboard: the user dismisses it")
                    self.vm.screenshot("notification-kept")
                    self.dismiss_notification()
                    kept = None
            else:
                kept = None
            if self.consent_open():
                self.vm.screenshot("uac-on-hand-back")
                self.check(False, "giving way to a tray without elevation asks Windows for nothing")
            if time.time() - began > timeout:
                self.vm.screenshot("no-hand-back")
                raise Failed(f"the elevated tray gives way to one without elevation within {timeout} s")
            self.vm.press("ctrl")
            time.sleep(3)
        took = time.time() - began
        self.wait_tray(elevated=False)
        self.note(f"the tray runs without elevation after {took:.0f} s")
        return took

    def foreground_name(self):
        """The name of the window that has the keyboard; empty when there is none, as while one is closing."""
        try:
            return self.ui("foreground").get("name") or ""
        except VmError:
            return ""

    def notification_has_keyboard(self):
        return "notification" in self.foreground_name().lower()

    def dismiss_notification(self):
        try:
            self.ui("click", 3, win="Windows.UI.Core.CoreWindow", type="Button", name="^Dismiss this notification")
        except VmError as e:
            self.note(f"its button did not dismiss it ({str(e)[:120]}): Escape")
            self.vm.press("esc")

    def tray(self, *path):
        for attempt in (1, 2, 3):
            self.ui("tray", proc="Eclusa")
            try:
                for item in path:
                    self.ui("find", 5, proc="Eclusa", type="MenuItem", name="^" + item)
                    time.sleep(0.4)     # a menu that is still opening loses clicks
                    self.ui("click", timeout=5, proc="Eclusa", type="MenuItem", name="^" + item)
                if self.ui("gone", 4, proc="Eclusa", type="MenuItem", name="^" + path[-1]):
                    return
                self.note(f"the menu stayed open after the click on '{path[-1]}' (try {attempt})")
                self.vm.screenshot("menu-still-open")
                if attempt == 3:
                    raise Failed(f"'{path[-1]}' in the menu does not react")
                self.close_menu()
            except VmError as e:
                if attempt == 3 or not re.search("not found|no place on screen|is covered by", str(e)):
                    raise
                self.note(f"the menu was opened again: {str(e)[:200]}")
                self.vm.screenshot("menu-lost")
                self.close_menu()

    def close_menu(self):
        """Closes the tray menu. Escape is sent only while it is open: it would close Manage. The menu is known by its own
        item: windows with an icon have a menu item too ("System")."""
        for attempt in range(10):
            if not self.there(0, proc="Eclusa", type="MenuItem", name="^Change mode"):
                break
            if attempt < 3:
                self.keys("{ESC}")
            else:   # the Start menu, which Windows opens at a first logon, took the keyboard: click on the empty desktop
                self.ui("clickat", x=1200, y=200)
            time.sleep(0.5)
        else:
            raise VmError("the tray menu does not close")
        time.sleep(0.5)

    # ---- the password ----

    PROMPT = dict(proc="Eclusa", win="PasswordForm|Password - Eclusa")

    def asks_password(self, timeout=8):
        return bool(self.there(timeout, id="txtPassphrase", **self.PROMPT))

    def expect_password_prompt(self, why, timeout=30):
        """The prompt may come from an elevated tray that is still starting."""
        self.check(self.asks_password(timeout), f"the password is asked: {why}")

    def expect_no_password_prompt(self, why, wait=3):
        time.sleep(wait)
        self.check(not self.asks_password(0), f"no password is asked: {why}")

    def give_password(self, password=PASSWORD):
        trace = self.type_into(password, id="txtPassphrase", **self.PROMPT)
        self.last_password_trace = trace
        held = re.search(r"the box holds (-?\d+) of (\d+)", trace)
        if held and held.group(1) == held.group(2) and "after character" not in trace:
            self.note(f"the password box holds all {held.group(2)} characters")
        else:
            self.note(f"the keyboard while the password was typed: {trace}")
        # The keys go wherever the keyboard is: if it is no longer in the prompt, some of them may have gone elsewhere, and
        # Eclusa then refuses the password. Said here, so that a test that fails after it shows why.
        front = self.foreground_name()
        if not front.startswith("Password"):
            notices = [n.get("name") for n in self.there(0, win="Windows.UI.Core.CoreWindow", type="Text")]
            self.note(f"after the password was typed the keyboard is in '{front}'; notifications on screen: {notices}")
            self.vm.screenshot("password-typed-elsewhere")
        self.ui("click", id="btnOK", **self.PROMPT)
        self.check(self.ui("gone", 10, **self.PROMPT), "the password prompt closes")

    def cancel_password(self):
        self.ui("click", id="btnCancel", **self.PROMPT)
        self.ui("gone", 10, **self.PROMPT)

    def set_first_password(self, password=PASSWORD, repeat=None):
        self.type_into(password, proc="Eclusa", id="txtPassword", timeout=60)
        self.type_into(repeat or password, proc="Eclusa", id="txtConfirm")
        self.ui("click", proc="Eclusa", id="btnDefine")

    # ---- Manage ----

    MANAGE = dict(proc="Eclusa", win="SettingsForm|Eclusa Firewall Settings")

    def open_manage(self, password=PASSWORD, admin=True, accept=True):
        """admin: "Require admin rights for changes" is on, so that a tray without elevation asks Windows first. Declined
        (accept=False), Manage opens without elevation: to look, and for the user's own password and options."""
        self.tray("Manage")
        if admin:
            self.elevation(accept)
        self.expect_password_prompt("Manage")
        self.check(not self.there(**self.MANAGE), "Manage is not open before the password")
        self.give_password(password)
        self.ui("find", 20, **self.MANAGE)

    def tab(self, name):
        self.ui("click", type="TabItem", name=f"^{name}", **self.MANAGE)

    def close_manage(self):
        self.ui("click", id="btnCancel", **self.MANAGE)
        self.check(self.ui("gone", 10, **self.MANAGE), "Manage closes")

    def apply_manage(self, password=PASSWORD):
        self.ui("click", id="btnOK", **self.MANAGE)
        self.expect_password_prompt("Apply in Manage")
        self.give_password(password)

    def listed(self):
        """The exceptions in the open Manage window, as program file names."""
        self.tab("Application Exceptions")
        rows = self.ui("rows", id="listApplications", **self.MANAGE)
        return sorted(r[0].lower() for r in rows)

    def exceptions(self, password=PASSWORD, admin=True):
        self.open_manage(password, admin)
        names = self.listed()
        self.close_manage()
        return names

    def checkbox(self, box, value=None):
        """Reads an option of Manage, or sets it."""
        self.tab("Maintenance" if box == "chkAutoUpdateCheck" else "General")
        state = self.ui("find", id=box, **self.MANAGE)["checked"]
        if value is not None and state != value:
            self.ui("click", id=box, **self.MANAGE)
            state = self.ui("find", id=box, **self.MANAGE)["checked"]
            if state != value:
                raise VmError(f"{box} did not change")
        return state

    def export_settings(self, path):
        self.open_manage()
        self.tab("Maintenance")
        self.ui("click", id="btnExport", **self.MANAGE)
        save = dict(proc="Eclusa", win="#32770|Save As")
        self.ui("find", 15, id="1001", **save)
        time.sleep(0.7)
        self.type_into(path, id="1001", **save)
        self.keys("{ENTER}")
        self.ui("find", 15, proc="Eclusa", name="configuration file has been successfully")
        self.vm.screenshot("exported")
        self.ui("click", proc="Eclusa", win="#32770", type="Button", name="^OK$")
        self.close_manage()

    IMPORT_REVIEW = dict(proc="Eclusa", win="#32770", name="^This file changes what Eclusa allows")

    def import_settings(self, path, answer="Yes"):
        """Imports in Manage and applies. Since 1.3.0 Import first says what the file opens and turns off, when it does:
        answer is the button pressed there; with "No" nothing is imported and Manage stays open. Returns the review's text,
        empty if none appeared (an earlier version, or a file that changes nothing)."""
        self.open_manage()
        self.tab("Maintenance")
        self.ui("click", id="btnImport", **self.MANAGE)
        self.choose_file(path)
        review = ""
        if self.there(5, **self.IMPORT_REVIEW):
            review = " | ".join(e.get("name") or "" for e in self.there(0, proc="Eclusa", win="#32770", type="Text"))
            self.vm.screenshot("import-review")
            self.ui("click", proc="Eclusa", win="#32770", type="Button", name=f"^&?{answer}$")
            if answer != "Yes":
                return review
        self.ui("find", 15, proc="Eclusa", name="configuration file has been successfully")
        self.vm.screenshot("imported")
        self.ui("click", proc="Eclusa", win="#32770", type="Button", name="^OK$")
        self.apply_manage()
        return review

    # ---- allowing programs ----

    OPEN_FILE = dict(proc="Eclusa", win="#32770|Open")

    def choose_file(self, path):
        self.ui("find", 15, id="1148", **self.OPEN_FILE)
        time.sleep(0.7)
        self.type_into(path, id="1148", type="Edit", **self.OPEN_FILE)
        self.keys("{ENTER}")
        self.check(self.ui("gone", 10, id="1148", **self.OPEN_FILE), "the file window closes")

    def allow_by_file(self, path, admin=True, credentials=None):
        """admin: as in open_manage; credentials: the administrator's password a standard account gives Windows' prompt."""
        self.tray("Whitelist by executable")
        if admin:
            self.elevation(password=credentials)
        self.expect_password_prompt("Whitelist by executable")
        self.check(not self.there(id="1148", **self.OPEN_FILE), "no file can be chosen before the password")
        self.give_password()
        self.choose_file(path)

    def open_window(self, program, top=40):
        self.vm.call("ana", "start", file=rf"{APPS}\{program}.exe", args=f"window {top}")
        self.ui("find", 10, win=f"{program} window")

    def close_window(self, program):
        self.ps(f"Get-Process {program} -ErrorAction SilentlyContinue | Stop-Process -Force; exit 0")

    # ---- the installer ----

    def install(self, msi, basic=True, password=None, wait=True):
        """Starts an MSI from the ordinary account and answers the elevation prompt."""
        self.ps(rf"""$p = Start-Process msiexec.exe -ArgumentList '/i {msi} {'/qb' if basic else ''} /l*v C:\vmtest\out\msi.log' -PassThru; exit 0""", "ana")
        if basic:
            self.uac()
            if wait:
                self.wait_msi()

    def wait_msi(self, timeout=240):
        end = time.time() + timeout
        while time.time() < end:
            if self.ps(r"""@(Get-CimInstance Win32_Process -Filter "Name='msiexec.exe'" | ? { $_.CommandLine -match '\s/[ix]' }).Count""") == "0":
                return
            time.sleep(1)
        self.vm.screenshot("msi-stuck")
        raise VmError("the installer did not finish")

    def products(self):
        """The installed products of that name as [name, version, product code]."""
        out = self.ps(r"""
            Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
                ? DisplayName -match 'Eclusa' | % { "$($_.DisplayName)|$($_.DisplayVersion)|$($_.PSChildName)" }""")
        return [line.split("|") for line in out.splitlines()]

    def service(self):
        return self.ps("(Get-Service Eclusa -ErrorAction SilentlyContinue).Status; exit 0")

    def wait_service(self, status="Running", timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            if self.service() == status:
                return True
            time.sleep(0.5)
        return False

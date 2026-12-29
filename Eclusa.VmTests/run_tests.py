"""Runs the tests on an installed Windows image and writes what happened to <results>/."""
import argparse
import json
import os
import re
import shutil
import subprocess
import time
import traceback
from pathlib import Path

import tests
from build_image import tools_cd
from driver import Failed, Eclusa
from vm import Vm, VmError


def prepare(vm):
    """The programs and installers the tests use, copied from the CD to where a user would have them."""
    try:
        vm.wait_agent("system", 150)
    except VmError as e:
        # Reported and tried once more: nothing of Eclusa is installed yet.
        print(f"Windows starts again: {e}", flush=True)
        vm.restarting()
        vm.qmp("system_reset")
    for agent in ("system", "ana-high", "ana"):
        print(agent, "=", vm.wait_agent(agent, 300), flush=True)
    # The tasks that start the agents hide their console with conhost, which needs Windows' console driver. That is loaded
    # when a first console program starts: a task that came earlier ended with 0x80070003. The driver now starts with
    # Windows, and this looks every minute whether a task still ended that way, says so and runs it again.
    print(vm.ps(r"""
        sc.exe qc condrv | Select-String START_TYPE
        sc.exe config condrv start= system
        Set-Content C:\vmtest\rescue.ps1 @'
foreach ($name in 'vmagent-system', 'vmagent-ana-high', 'vmagent-ana', 'vmagent-rui') {
    $last = Get-ScheduledTaskInfo $name
    if ($last.LastTaskResult -ne 2147942403 -or (Get-ScheduledTask $name).State -eq 'Running') { continue }
    "$name ended with 0x80070003 at $($last.LastRunTime)" | Add-Content C:\vmtest\out\rescue.txt
    Start-ScheduledTask $name
}
'@
        schtasks.exe /create /f /tn vmagent-rescue /ru SYSTEM /sc minute /mo 1 /tr 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\vmtest\rescue.ps1'"""), flush=True)
    # Windows' own notice about programs that start with it comes minutes after a logon, takes the keyboard and answers an
    # Enter meant for something else by opening Settings. A30 tests Eclusa with a notification in front on purpose.
    vm.ps(r"""
        $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\Windows.SystemToast.StartupApp'
        New-Item $k -Force | New-ItemProperty -Name Enabled -Value 0 -PropertyType DWord -Force | Out-Null""", to="ana")
    print(vm.ps(r"""
        # OneDrive opens its own windows over the tests, for every user.
        New-Item HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive -Force | New-ItemProperty -Name DisableFileSyncNGSC -Value 1 -PropertyType DWord -Force | Out-Null
        Get-Process OneDrive* -ErrorAction SilentlyContinue | Stop-Process -Force
        $cd = (Get-Volume | ? FileSystemLabel -eq 'VMTEST').DriveLetter + ':\vmtest'
        New-Item C:\vmtest\out, C:\vmtest\msi, 'C:\Program Files\VmTest' -ItemType Directory -Force | Out-Null
        icacls C:\vmtest\out /grant '*S-1-1-0:(OI)(CI)F' | Out-Null
        Copy-Item "$cd\programs\*" 'C:\Program Files\VmTest'
        Copy-Item "$cd\msi\*" C:\vmtest\msi
        Get-ChildItem C:\vmtest\msi, 'C:\Program Files\VmTest' -Filter *.* | ? Extension -match 'msi|exe' | % { "$($_.Name) $($_.Length)" }"""), flush=True)


EVIDENCE = r"""
    '## Eclusa processes'
    Get-CimInstance Win32_Process -Filter "Name='Eclusa.exe'" | % { "$($_.ProcessId) session $($_.SessionId) started $($_.CreationDate.ToString('HH:mm:ss.fff')) parent $($_.ParentProcessId): $($_.CommandLine)" }
    Get-ChildItem C:\ProgramData\Eclusa\logs\*, C:\Users\*\AppData\Roaming\Eclusa\logs\* -ErrorAction SilentlyContinue | % { '## ' + $_.FullName; Get-Content $_.FullName -Tail 60 }
    '## the password: when it was written, and the failed tries'
    Get-ChildItem C:\ProgramData\Eclusa\pwd* -ErrorAction SilentlyContinue | % { "$($_.Name) written $($_.LastWriteTime.ToString('HH:mm:ss.fff')), $($_.Length) bytes" }
    Get-Content C:\ProgramData\Eclusa\pwd.attempts -ErrorAction SilentlyContinue
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    '## errors in the logs of Windows'
    Get-WinEvent -FilterHashtable @{ LogName = 'Application', 'System'; Level = 1, 2; StartTime = $boot } -MaxEvents 15 -ErrorAction SilentlyContinue | % { "$($_.TimeCreated.ToString('HH:mm:ss.fff')) $($_.ProviderName) $($_.Id) $($_.Message)" }
    exit 0"""


def outline(windows):
    """One line for each element of the window dump that shows something: a notice's text, a dialog's buttons."""
    lines = []
    def walk(e, depth):
        if not isinstance(e, dict):
            return
        text = (e.get("name") or "").replace("\n", " ")[:150]
        if depth == 0 or text or e.get("value"):
            value = f" = {e['value']!r}"[:80] if e.get("value") else ""
            lines.append(f"{'  ' * depth}{e.get('type')} {text!r}{value} [{e.get('class')}] pid {e.get('pid')}")
        for child in e.get("children", []):
            walk(child, depth + 1)
    for w in windows or []:
        walk(w, 0)
    return lines


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("image"); parser.add_argument("agent"); parser.add_argument("programs"); parser.add_argument("msi"); parser.add_argument("results")
    parser.add_argument("--only", default="", help="names of tests, separated by spaces; what they start from runs too")
    parser.add_argument("--repeat", type=int, default=0, help="then run REPEAT more times the tests of --chain, each time from the start")
    parser.add_argument("--chain", default="A3 A4 A5 A5", help="tests that follow each other, the first from a state already reached")
    parser.add_argument("--minutes", type=float, default=0, help="start no round that would end after this many minutes from the start")
    options = parser.parse_args()
    results = Path(options.results)
    work = results.parent / "run"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    results.mkdir(parents=True, exist_ok=True)

    chosen = {name.upper() for name in options.only.split()}
    makes = {saves: name for name, _, _, saves, _ in tests.TESTS if saves}   # state: the test that leaves it
    for name, _, start, _, _ in reversed(tests.TESTS):
        if name.upper() in chosen and start in makes:
            chosen.add(makes[start].upper())
    selected = [t for t in tests.TESTS if not chosen or t[0].upper() in chosen]

    disk = work / "disk.qcow2"
    tools_cd(work / "tools.iso", [*Path(options.agent).glob("VmAgent.exe*"), Path(options.programs), Path(options.msi)])

    vm = Vm(disk, [work / "tools.iso"], work, results / "screens")
    s = Eclusa(vm)
    outcome, states, freezes, began = [], {"clean"}, [], time.time()
    try:
        for attempt in (1, 2):
            subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", str(Path(options.image).resolve()), "-F", "qcow2", str(disk)], check=True)
            vm.start()
            try:
                prepare(vm)
                time.sleep(20)
                vm.save("clean")
                break
            except VmError as e:
                # Reported and tried once more with a new machine: nothing of Eclusa is installed yet.
                if attempt == 2:
                    raise
                print(f"The machine starts over: {e}", flush=True)
                vm.kill()
        def run(name, title, start, saves, function, label=None):
            label = label or name
            print(f"\n=== {label}: {title}", flush=True)
            clock, problem, kind = time.time(), "", "passed"
            s.last_password_trace = ""
            if start not in states:
                kind, problem = "not run", f"needs the state '{start}', which was not reached"
            else:
                for attempt in (1, 2):
                    kind, problem = "passed", ""
                    try:
                        vm.load(start)
                        s.forget()
                        function(s)
                        if saves:
                            vm.save(saves)
                            states.add(saves)
                    except Failed as e:
                        kind, problem = "failed", str(e)
                    except Exception as e:
                        kind, problem = "error", f"{type(e).__name__}: {e}"
                        traceback.print_exc()
                    if kind != "error" or not vm.frozen():
                        break
                    problem = "Windows stopped responding"
                    vm.screenshot(f"{label}-frozen-{attempt}")
                    print(f"    Windows stopped responding (attempt {attempt}): {vm.state()}", flush=True)
                    freezes.append(label)
                try:
                    vm.screenshot(f"{label}-{kind}")
                    if kind in ("failed", "error"):
                        log = vm.ps(EVIDENCE, check=False)
                        (results / f"{label}-logs.txt").write_text(log, encoding="utf-8")
                        # Also in the job's log, which can be read where the evidence cannot be downloaded.
                        print(f"    --- evidence of {label}", *("    " + line for line in log.splitlines()[:200]), sep="\n", flush=True)
                        windows = s.ui("dump", 60)
                        (results / f"{label}-windows.json").write_text(json.dumps(windows, indent=1), encoding="utf-8")
                        print("    --- windows on the screen", *("    " + line for line in outline(windows)[:120]), sep="\n", flush=True)
                        front = s.ui("foreground")
                        print(f"    --- the keyboard is in '{front.get('name')}' [{front.get('class')}]", flush=True)
                        if s.last_password_trace:
                            print(f"    --- the keyboard while the last password was typed: {s.last_password_trace}", flush=True)
                except Exception as e:
                    print("    could not collect evidence:", e, flush=True)
            outcome.append({"test": label, "title": title, "result": kind, "problem": problem, "seconds": round(time.time() - clock)})
            print(f"=== {label} {kind.upper()} in {outcome[-1]['seconds']} s {problem}", flush=True)
            (results / "results.json").write_text(json.dumps(outcome, indent=1, ensure_ascii=False), encoding="utf-8")
            return kind

        for name, title, start, saves, function in selected:
            run(name, title, start, saves, function)

        # Each round runs the chain again from the state its first test starts from, so that its states are made anew. A
        # test that does not pass ends the round when a later one would start from the state it should have made: it
        # would start from an older one. The same test twice from one state (A5 A5) are two tries of it.
        by_name = {t[0].upper(): t for t in tests.TESTS}
        chain = [by_name[n.upper()] for n in options.chain.split()]
        # A5#2 and A5#2.2: the first and the second try of A5 in round 2.
        labels = [f"{t[0]}#{{}}" + (f".{n}" if (n := [c[0] for c in chain[:i + 1]].count(t[0])) > 1 else "") for i, t in enumerate(chain)]
        longest = 0
        # A part that never reached the state the chain starts from (a subset of tests) has no rounds to run.
        for round_ in range(2, (options.repeat + 2) if chain[0][2] in states else 2):
            if options.minutes and (time.time() - began + longest) / 60 > options.minutes:
                print(f"\nNo more rounds: round {round_} would end after {options.minutes:.0f} min.", flush=True)
                break
            started = time.time()
            for i, (name, title, start, saves, function) in enumerate(chain):
                if run(name, title, start, saves, function, labels[i].format(round_)) != "passed" and saves and any(t[2] == saves for t in chain[i + 1:]):
                    for j, later in enumerate(chain[i + 1:], i + 1):
                        outcome.append({"test": labels[j].format(round_), "title": later[1], "result": "not run", "problem": f"{labels[i].format(round_)} did not pass", "seconds": 0})
                    break
            longest = max(longest, time.time() - started)
    finally:
        vm.kill()

    lines = ["| Teste | O que verifica | Resultado | Segundos |", "|---|---|---|---|"]
    lines += [f"| {o['test']} | {o['title']} | {o['result']}{': ' + re.sub(r'[|\n]', ' ', o['problem'])[:300] if o['problem'] else ''} | {o['seconds']} |" for o in outcome]
    text = "\n".join(lines) + "\n"
    if freezes:
        text += f"\nWindows stopped responding and the test started again in: {', '.join(freezes)}\n"
    print("\n" + text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(text)
    bad = [o["test"] for o in outcome if o["result"] != "passed"]
    print(f"{len(outcome) - len(bad)} of {len(outcome)} passed in {(time.time() - began) / 60:.0f} min" + (f"; not passed: {', '.join(bad)}" if bad else ""))
    return 1 if bad or not outcome else 0


if __name__ == "__main__":
    raise SystemExit(main())

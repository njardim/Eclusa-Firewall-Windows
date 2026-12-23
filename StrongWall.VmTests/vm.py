"""A Windows 11 virtual machine on QEMU/KVM, driven through a serial port so that it needs no network of its own."""
import json
import os
import re
import socket
import subprocess
import threading
import time
from pathlib import Path


class VmError(Exception):
    pass


class Vm:
    """Runs one VM. `disk` is a qcow2 file; `cds` are ISO files."""

    def __init__(self, disk, cds, work, shots, memory="6G"):
        self.disk, self.cds, self.memory = Path(disk), [Path(c) for c in cds], memory
        self.work, self.shots = Path(work), Path(shots)
        self.work.mkdir(parents=True, exist_ok=True)
        self.shots.mkdir(parents=True, exist_ok=True)
        self.process = self._qmp = self._serial = None
        self._answers, self._next_id, self._arrived = {}, 0, threading.Condition()
        self._hello = threading.Event()
        self._wedged = False
        self._shot = 0

    # ---- the machine ----

    def start(self):
        # Fresh UEFI settings: Windows also leaves its boot loader where firmware looks by default. qcow2, or there are no snapshots.
        subprocess.run(["qemu-img", "convert", "-O", "qcow2", "/usr/share/OVMF/OVMF_VARS_4M.fd", str(self.work / "uefi-vars.qcow2")], check=True)
        for name in ("com1.sock", "qmp.sock"):
            (self.work / name).unlink(missing_ok=True)
        command = [
            "qemu-system-x86_64", "-name", "win11", "-machine", "q35,accel=kvm", "-m", self.memory, "-smp", str(os.cpu_count()),
            "-cpu", "host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_vpindex,hv_runtime,hv_time,hv_synic,hv_stimer",
            "-rtc", "base=utc", "-display", "none", "-vga", "std",
            "-drive", "if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
            "-drive", f"if=pflash,format=qcow2,unit=1,file={self.work}/uefi-vars.qcow2",
            "-device", "qemu-xhci", "-device", "usb-tablet",
            "-drive", f"file={self.disk},if=none,id=disk,format=qcow2,cache=unsafe,discard=unmap,detect-zeroes=unmap",
            "-device", "ide-hd,drive=disk,bus=ide.0,bootindex=1,rotation_rate=1",
            # 15201 on the host reaches port 5201 in the VM: the host is "another computer on the local network".
            "-netdev", "user,id=net,hostfwd=tcp:127.0.0.1:15201-:5201", "-device", "e1000e,netdev=net,mac=52:54:00:12:34:56",
            "-serial", f"unix:{self.work}/com1.sock,server=on,wait=off", "-serial", f"file:{self.work}/com2.log",
            "-qmp", f"unix:{self.work}/qmp.sock,server=on,wait=off",
        ]
        for n, cd in enumerate(self.cds, 1):
            command += ["-drive", f"file={cd},if=none,id=cd{n},media=cdrom,readonly=on",
                        "-device", f"ide-cd,drive=cd{n},bus=ide.{n}" + (",bootindex=2" if n == 1 else "")]
        self.process = subprocess.Popen(command, stdout=open(self.work / "qemu.log", "a"), stderr=subprocess.STDOUT)
        monitor = self._connect("qmp.sock")
        monitor.settimeout(300)     # QEMU has stopped for good while saving or restoring the machine
        self._qmp = monitor.makefile("rw", encoding="utf-8")
        self._qmp.readline()
        self.qmp("qmp_capabilities")
        self._hello.clear()
        self._serial = self._connect("com1.sock")
        threading.Thread(target=self._read_serial, daemon=True).start()

    def _connect(self, name):
        for _ in range(100):
            if self.process.poll() is not None:
                raise VmError("QEMU stopped: " + (self.work / "qemu.log").read_text()[-2000:])
            try:
                s = socket.socket(socket.AF_UNIX)
                s.connect(str(self.work / name))
                return s
            except OSError:
                time.sleep(0.1)
        raise VmError("QEMU does not answer on " + name)

    def qmp(self, command, **arguments):
        self._qmp.write(json.dumps({"execute": command, **({"arguments": arguments} if arguments else {})}) + "\n")
        self._qmp.flush()
        while True:
            try:
                line = self._qmp.readline()
            except OSError as e:
                # Waiting for the disk (D) or for itself (S, futex)?
                threads = subprocess.run(f"ps -L -o stat=,wchan:25=,time=,comm= -p {self.process.pid}; free -m | sed -n 2p; uptime; grep -E 'Dirty|Writeback:' /proc/meminfo",
                                         shell=True, capture_output=True, text=True).stdout
                raise VmError(f"QEMU does not finish {command} {arguments}: {e}\n{threads}")
            answer = json.loads(line or '{"error": "QEMU is gone"}')
            if "error" in answer:
                raise VmError(f"{command}: {answer['error']}")
            if "return" in answer:
                return answer["return"]

    def monitor(self, line):
        out = self.qmp("human-monitor-command", **{"command-line": line})
        if "rror" in out:
            raise VmError(f"{line}: {out}")
        return out

    def save(self, name):
        # Windows sometimes freezes on these machines with one processor inside the kernel and its interrupts off. A snapshot
        # taken when that has begun freezes again each time it is loaded: wait until it is over, or give the snapshot up.
        for _ in range(30):
            if not self._stuck():
                break
        else:
            self._wedged = True
            raise VmError(f"a processor keeps its interrupts off: no snapshot '{name}'")
        self.monitor(f"savevm {name}")

    def load(self, name):
        self._wedged = False
        self.monitor(f"loadvm {name}")

    def _stuck(self):
        """Whether a processor that is not idle had its interrupts off each time in two seconds."""
        stuck = None
        for _ in range(5):
            cpus = re.findall(r"CPU#(\d+).*?RFL=(\w+).*?HLT=(\d)", self.monitor("info registers -a"), re.S)
            off = {cpu for cpu, flags, idle in cpus if idle == "0" and not int(flags, 16) & 0x200}
            stuck = off if stuck is None else stuck & off
            if not stuck:
                return False
            time.sleep(0.5)
        return True

    def frozen(self):
        """Whether Windows itself has stopped: not even the agent's ping gets an answer."""
        if self._wedged:
            return True
        for _ in range(3):
            try:
                self.call("system", "ping", 0)
                return False
            except VmError:
                pass
        return True

    def state(self):
        """What the virtual processors and the runner are doing, to explain a frozen Windows."""
        registers = re.findall(r"CPU#\d+|RIP=\w+ RFL=\w+|HLT=\d", self.monitor("info registers -a"))
        host = subprocess.run("free -m | sed -n 2p; df -m / | tail -1; uptime", shell=True, capture_output=True, text=True).stdout
        return " ".join([self.monitor("info status").strip(), *registers]) + "\n" + host

    def restarting(self):
        """To be called before Windows restarts, so that wait_agent waits for the new one."""
        self._hello.clear()

    def stop(self, timeout=120):
        """Shuts Windows down and waits for the machine to go off."""
        self.qmp("system_powerdown")
        try:
            self.process.wait(timeout)
        except subprocess.TimeoutExpired:
            self.kill()
            raise VmError("Windows did not shut down in time")

    def kill(self):
        if self.process and self.process.poll() is None:
            self.process.kill()
            self.process.wait()

    def screenshot(self, name):
        self._shot += 1
        file = self.shots / f"{self._shot:03d}-{re.sub(r'[^A-Za-z0-9_.-]+', '-', name)}.png"
        self.qmp("screendump", filename=str(file), format="png")
        return file

    def press(self, *keys):
        """Presses keys together on the VM's keyboard: the only input that reaches the UAC prompt and the lock screen."""
        self.qmp("send-key", keys=[{"type": "qcode", "data": k} for k in keys])
        time.sleep(0.15)

    def type_keys(self, text):
        names = {"-": "minus", " ": "spc", ".": "dot", "\n": "ret", "\\": "backslash", "/": "slash", ":": "semicolon"}
        for c in text:
            key = names.get(c, c.lower())
            self.press(*(["shift", key] if c.isupper() or c == ":" else [key]))

    # ---- the agents in it ----

    def _read_serial(self):
        serial, pending = self._serial, b""
        while True:
            try:
                data = serial.recv(65536)
            except OSError:
                return
            if not data:
                return
            pending += data
            *lines, pending = pending.split(b"\n")
            for line in lines:
                try:
                    answer = json.loads(line.strip(b"\r\0 "))
                except ValueError:
                    continue
                if "hello" in answer:
                    self._hello.set()
                if "req" in answer:
                    with self._arrived:
                        self._answers[answer["req"]] = answer
                        self._arrived.notify_all()

    def call(self, to, op, timeout=15, **arguments):
        """Has the agent `to` (system, ana, ana-high or rui) run `op`; see Operations.Run in agent/VmAgent.cs."""
        with self._arrived:
            self._next_id += 1
            number = self._next_id
        request = {"req": number, "to": to, "op": op, "timeout": timeout, **{k: v for k, v in arguments.items() if v is not None}}
        # The serial line can lose characters while Windows is busy. Asking again is safe: the agent runs a request once, and
        # repeats the answer it gave.
        end = time.time() + timeout + 20
        while True:
            self._serial.sendall(json.dumps(request).encode("ascii") + b"\n")
            with self._arrived:
                if self._arrived.wait_for(lambda: number in self._answers, max(0, min(10, end - time.time()))):
                    answer = self._answers.pop(number)
                    break
            if time.time() >= end:
                raise VmError(f"{to} did not answer {op} within {timeout + 20} s")
        if not answer["ok"]:
            raise VmError(answer["error"])
        return answer.get("result")

    def ps(self, script, to="system", timeout=60, check=True):
        """Runs PowerShell in the VM and returns what it printed."""
        r = self.call(to, "ps", timeout, script=script)
        if r["err"].startswith("#< CLIXML") and 'S="Error"' not in r["err"]:
            r["err"] = ""       # only progress ("Preparing modules for first use")
        if check and (r["timedout"] or r["code"] != 0 or r["err"].strip()):
            raise VmError(f"PowerShell as {to}: exit {r['code']}{', timed out' if r['timedout'] else ''}: {r['err'].strip()[:1500]} {r['out'].strip()[-500:]}")
        return r["out"].strip()

    def wait_agent(self, to, timeout=300, progress=None):
        end, next_shot, listen = time.time() + timeout, time.time() + 60, time.time() + 90
        while time.time() < end:
            if self.process.poll() is not None:
                raise VmError("QEMU stopped: " + (self.work / "qemu.log").read_text()[-2000:])
            # The agent speaks first: nothing is sent to a computer that is still starting, or to the Windows that is going away.
            if not self._hello.is_set() and time.time() < listen:
                self._hello.wait(2)
                continue
            try:
                with self._arrived:
                    self._next_id += 1
                    number = self._next_id
                self._serial.sendall(json.dumps({"req": number, "to": to, "op": "ping"}).encode() + b"\n")
                with self._arrived:
                    if self._arrived.wait_for(lambda: number in self._answers, 5):
                        answer = self._answers.pop(number)
                        if answer["ok"]:
                            return answer["result"]
                        time.sleep(2)
            except OSError as e:
                raise VmError(f"the serial port closed: {e}")
            if progress and time.time() > next_shot:
                next_shot = time.time() + 60
                progress()
        self.screenshot(f"no-agent-{to}")
        said = (self.work / "com2.log").read_text(errors="replace")[-600:]
        raise VmError(f"the agent {to} did not start within {timeout} s; it said: {said!r}")

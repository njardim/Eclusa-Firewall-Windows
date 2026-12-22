"""Installs Windows 11 (Microsoft's evaluation edition) without anybody at the keyboard and leaves a clean qcow2 image."""
import hashlib
import shutil
import subprocess
import sys
import time
from pathlib import Path

from vm import Vm, VmError

here = Path(__file__).parent


def tools_cd(target, extra=()):
    """The CD with the agent. Setup also looks for autounattend.xml in its root."""
    root = Path(target).with_suffix(".d")
    shutil.rmtree(root, ignore_errors=True)
    (root / "vmtest").mkdir(parents=True)
    shutil.copy(here / "image/autounattend.xml", root)
    for name in ("specialize.cmd", "boot.cmd", "tasks.ps1"):
        text = (here / "image" / name).read_text()
        (root / "vmtest" / name).write_text(text, newline="\r\n")
    (root / "vmtest/agent.cmd").write_text((here / "agent.cmd").read_text(), newline="\r\n")
    for file in extra:
        file = Path(file)
        (shutil.copytree if file.is_dir() else shutil.copy)(file, root / "vmtest" / file.name)
    subprocess.run(["genisoimage", "-quiet", "-J", "-joliet-long", "-r", "-V", "VMTEST", "-o", str(target), str(root)], check=True)


def main(windows_iso, agent, output, work):
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    disk = work / "install.qcow2"
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", str(disk), "64G"], check=True)
    tools_cd(work / "tools.iso", Path(agent).glob("VmAgent.exe*"))

    began = time.time()
    vm = Vm(disk, [windows_iso, work / "tools.iso"], work, work / "shots")
    vm.start()
    try:
        for _ in range(25):         # "Press any key to boot from CD or DVD"
            vm.press("spc")
            time.sleep(0.6)
        still = {"screen": None, "minutes": 0}

        def progress():
            shot = vm.screenshot("install")
            screen = hashlib.sha256(shot.read_bytes()).digest()
            still.update(screen=screen, minutes=still["minutes"] + 1 if screen == still["screen"] else 0)
            print(f"{(time.time() - began) / 60:.0f} min, {shot.name}, disk {disk.stat().st_blocks * 512 / 2**30:.1f} GB", flush=True)
            if still["minutes"] >= 8:
                raise VmError("the screen has not changed for 8 minutes")

        print("system agent:", vm.wait_agent("system", 3600, progress), f"after {(time.time() - began) / 60:.1f} min", flush=True)
        time.sleep(20)
        print(vm.ps("(Get-CimInstance Win32_OperatingSystem | Format-List Caption, Version, OSArchitecture | Out-String).Trim(); Get-LocalUser | ? Enabled | % Name; Get-Content C:\\vmtest\\tasks.log", timeout=120), flush=True)
        vm.ps(r"""
            Set-Service wuauserv -StartupType Disabled; Stop-Service wuauserv -Force
            Remove-Item C:\Windows\SoftwareDistribution\Download\* -Recurse -Force -ErrorAction SilentlyContinue
            compact.exe /compactos:always | Out-Null
            Optimize-Volume -DriveLetter C -ReTrim
            exit 0""", timeout=900, check=False)
        vm.ps("shutdown /r /t 0")
        time.sleep(15)
        for agent_name in ("system", "ana-high", "ana"):
            print(agent_name, "=", vm.wait_agent(agent_name, 300, progress), flush=True)
        vm.screenshot("installed")
        vm.ps("Optimize-Volume -DriveLetter C -ReTrim; exit 0", timeout=300, check=False)
        vm.ps("shutdown /s /t 0")
        vm.process.wait(180)
    except BaseException:
        try:
            vm.screenshot("failed")
            # If Setup itself failed, its logs are on a RAM disk: a command prompt copies them to the disk the workflow reads.
            vm.press("shift", "f10")
            time.sleep(4)
            vm.type_keys("xcopy x:\\windows\\panther c:\\pe-logs /e /i /y\n")
            time.sleep(8)
            vm.screenshot("failed-logs")
        finally:
            vm.kill()
        raise
    print(f"installed in {(time.time() - began) / 60:.1f} min; {disk.stat().st_blocks * 512 / 2**30:.1f} GB", flush=True)
    subprocess.run(["qemu-img", "convert", "-O", "qcow2", "-c", "-o", "compression_type=zstd", "-W", "-m", "8", str(disk), str(output)], check=True)
    disk.unlink()
    print(f"image: {Path(output).stat().st_size / 2**30:.1f} GB, {(time.time() - began) / 60:.1f} min in all", flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:])

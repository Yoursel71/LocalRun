"""Runs the guest with QEMU from the virt-manager Flatpak. Nothing here needs root.

Isolation has two independent layers:

1. The Flatpak sandbox has no network at all, and sees only the image (read-only) and the
   folders of the current run. QEMU could not reach a network even if it were taken over.
2. QEMU's user-mode network is restricted. Its only opening is 10.10.10.1:8000, which
   leads to a Unix socket served by the guest gateway.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from .controller import ControllerStatus, VmRun
from .samples import private_dir

FLATPAK_APP = "org.virt_manager.virt-manager"
TOOLS = "/app/lib/extensions/Qemu/bin"
FIRMWARE = "/app/lib/extensions/Qemu/share/qemu/edk2-x86_64-secure-code.fd"
FIRMWARE_VARS = "/app/lib/extensions/Qemu/share/qemu/edk2-i386-vars.fd"
MAC = "52:54:00:10:10:02"
MEMORY_MB, CPUS = 6144, 4
# What one run may use. The overlay grows with everything the guest writes, and the kernel
# refuses to let it grow past this, so a sample cannot fill the disk of this computer.
RUN_SPACE, RUN_MEMORY = 15 * 10**9, (MEMORY_MB + 1024) * 1024**2

# $1 TPM state, $2 TPM socket, $3 largest file in blocks of 512 bytes, the rest is the QEMU
# command line. With XFSZ ignored, a write past the limit fails instead of ending QEMU.
_LAUNCH = (
    f'state="$1"; tpm="$2"; trap "" XFSZ; ulimit -f "$3" || exit 1; shift 3; "{TOOLS}/swtpm" socket --tpm2 --tpmstate dir="$state" --ctrl type=unixio,path="$tpm" --terminate & '
    'for _ in $(seq 100); do [ -S "$tpm" ] && break; sleep 0.05; done; '
    f'exec "{TOOLS}/qemu-system-x86_64" "$@"'
)


@dataclass(frozen=True)
class Image:
    """The clean Windows image. After it is built, no run may write to it."""
    directory: Path

    @property
    def disk(self) -> Path: return self.directory / "windows.qcow2"
    @property
    def variables(self) -> Path: return self.directory / "vars.fd"
    @property
    def tpm(self) -> Path: return self.directory / "tpm"
    @property
    def info_path(self) -> Path: return self.directory / "image.json"

    def info(self) -> dict | None:
        try:
            info = json.loads(self.info_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        complete = self.disk.is_file() and self.variables.is_file() and self.tpm.is_dir()
        return info if complete and re.fullmatch(r"LOCALRUN-GUEST-[0-9a-f]{32}", str(info.get("serial"))) else None


def flatpak(command: str, *arguments: str, readable: tuple[Path, ...] = (), writable: tuple[Path, ...] = ()) -> list[str]:
    """--sandbox drops every permission of the application; only what is listed is added back."""
    return [
        "flatpak", "run", "--die-with-parent", "--sandbox", "--unshare=network", "--device=kvm",
        *(f"--filesystem={path}:ro" for path in readable), *(f"--filesystem={path}" for path in writable),
        f"--command={command}", FLATPAK_APP, *arguments,
    ]


def _plain(path: Path) -> str:
    """QEMU splits options at commas, Flatpak splits at colons."""
    text = str(path)
    if re.search(r"[,:\s\"'$`\\]", text):
        raise RuntimeError(f"The sandbox folder must not contain spaces, commas, colons, or quotes: {text}")
    return text


def qemu_arguments(*, name: str, serial: str, disk: Path, variables: Path, sockets: Path, discs: list[Path], gateway: Path | None, log: Path | None = None) -> list[str]:
    """The whole virtual computer. -nodefaults means that what is not listed does not exist:
    no shared folder, USB passthrough, sound, clipboard, or guest agent channel."""
    network = "user,id=net0,ipv6=off,restrict=on,net=10.10.10.0/24,host=10.10.10.254,dns=10.10.10.253,dhcpstart=10.10.10.100"
    if gateway:
        # socat would write its errors, with paths of this computer, to the guest.
        network += f",guestfwd=tcp:10.10.10.1:8000-cmd:{TOOLS}/socat -lf /dev/null - UNIX-CONNECT:{_plain(gateway)}"
    arguments = [
        "-name", name, "-nodefaults", "-no-user-config", "-display", "none",
        # Without elevateprivileges=deny: it kills socat, which the network code starts with setsid().
        # Flatpak already takes every capability away and sets no_new_privs for all of them.
        "-sandbox", "on,obsolete=deny,resourcecontrol=deny",
        "-machine", "q35,accel=kvm,smm=on,vmport=off", "-global", "driver=cfi.pflash01,property=secure,value=on",
        "-cpu", "host", "-smp", f"{CPUS},sockets=1,cores={CPUS},threads=1", "-m", str(MEMORY_MB), "-rtc", "base=localtime",
        "-smbios", f"type=1,manufacturer=LocalRun,product=LocalRun Sandbox,serial={serial}",
        "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={FIRMWARE}",
        "-drive", f"if=pflash,unit=1,format=raw,file={_plain(variables)}",
        "-chardev", f"socket,id=tpm0,path={_plain(sockets / 'tpm.sock')}", "-tpmdev", "emulator,id=tpm,chardev=tpm0", "-device", "tpm-crb,tpmdev=tpm",
        "-drive", f"if=none,id=disk0,format=qcow2,file={_plain(disk)},cache=unsafe,discard=unmap,detect-zeroes=unmap",
        "-device", "nvme,drive=disk0,serial=LOCALRUN0,bootindex=0,addr=0x4",
        "-netdev", network, "-device", f"e1000e,netdev=net0,mac={MAC},addr=0x5",
        "-device", "qemu-xhci,addr=0x6", "-device", "usb-tablet",  # absolute pointer; the keyboard is q35's own PS/2 one
        "-device", "VGA,xres=1280,yres=800,addr=0x2",
        # A Unix socket in an owner-only folder: narrower than a port on 127.0.0.1.
        "-vnc", f"unix:{_plain(sockets / 'vnc.sock')}", "-qmp", f"unix:{_plain(sockets / 'qmp.sock')},server=on,wait=off",
    ]
    for index, disc in enumerate(discs):
        arguments += ["-drive", f"if=none,id=cd{index},media=cdrom,readonly=on,format=raw,file={_plain(disc)}", "-device", f"ide-cd,drive=cd{index},bus=ide.{index},bootindex={index + 1}"]
    if log:
        arguments += ["-serial", f"file:{_plain(log)}"]
    return arguments


def launch(image_paths: tuple[Path, ...], folders: tuple[Path, ...], tpm: Path, sockets: Path, arguments: list[str], errors: Path, largest_file: int | None = None) -> subprocess.Popen:
    blocks = str(largest_file // 512) if largest_file else "unlimited"
    command = flatpak("sh", "-c", _LAUNCH, "sh", str(tpm), str(sockets / "tpm.sock"), blocks, *arguments, readable=image_paths, writable=folders)
    with errors.open("wb") as output:
        return subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=output, start_new_session=True)


def run_tool(tool: str, *arguments: str, readable: tuple[Path, ...] = (), writable: tuple[Path, ...] = (), timeout: float = 120) -> str:
    completed = subprocess.run(flatpak(f"{TOOLS}/{tool}", *arguments, readable=readable, writable=writable), capture_output=True, text=True, timeout=timeout, check=False)
    if completed.returncode:
        raise RuntimeError(f"{tool} failed: {completed.stderr.strip()[-300:]}")
    return completed.stdout


class Qmp:
    """One short conversation with QEMU's control socket."""

    def __init__(self, path: Path, timeout: float = 5) -> None:
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(timeout)
        self.stream = None
        try:
            self.socket.connect(str(path))
            self.stream = self.socket.makefile("rw", encoding="utf-8")
            self.stream.readline()
            self("qmp_capabilities")
        except Exception:
            self.close()
            raise

    def __call__(self, command: str, **arguments):
        self.stream.write(json.dumps({"execute": command, **({"arguments": arguments} if arguments else {})}) + "\n")
        self.stream.flush()
        while line := self.stream.readline():
            answer = json.loads(line)
            if "return" in answer:
                return answer["return"]
            if "error" in answer:
                raise OSError(answer["error"].get("desc", "QEMU refused the command"))
        raise OSError("QEMU closed the connection")

    def __enter__(self): return self
    def __exit__(self, *_): self.close()

    def close(self) -> None:
        # The stream keeps the connection open on its own, and QEMU serves one client at a time.
        if self.stream:
            self.stream.close()
        self.socket.close()


def end_process(process: subprocess.Popen, control: Path, patience: float = 10) -> None:
    """Ask, then insist. --die-with-parent takes QEMU and the TPM down with the wrapper."""
    if process.poll() is None:
        try:
            with Qmp(control) as qmp:
                qmp("quit")
        except (OSError, ValueError):
            pass
        try:
            process.wait(patience)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(10)


def available_memory() -> int:
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) * 1024
    return 0


def machines_named(prefix: str) -> list[int]:
    """Our own QEMU processes, found by the -name that only LocalRun gives."""
    found = []
    for entry in Path("/proc").glob("[0-9]*"):
        try:
            if entry.stat().st_uid != os.getuid():
                continue
            words = (entry / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if b"-name" in words[:-1] and words[words.index(b"-name") + 1].startswith(prefix.encode()):
            found.append(int(entry.name))
    return found


class QemuController:
    def __init__(self, image: Image) -> None:
        self.image = image
        # Cleaning up must never touch a machine of another LocalRun with its own folder.
        self.prefix = f"localrun-{hashlib.sha256(str(image.directory).encode()).hexdigest()[:8]}-run-"
        self.machines: dict[str, tuple[subprocess.Popen, VmRun]] = {}

    def status(self) -> ControllerStatus:
        if not shutil.which("flatpak"):
            return ControllerStatus(False, "The sandbox needs the Virtual Machine Manager Flatpak (org.virt_manager.virt-manager).")
        if not os.access("/dev/kvm", os.R_OK | os.W_OK):
            return ControllerStatus(False, "This user cannot use hardware virtualization (/dev/kvm).")
        if not shutil.which("xorriso"):
            return ControllerStatus(False, "The sandbox needs xorriso to make the disc for the guest.")
        if not self.image.info():
            return ControllerStatus(False, "The Windows image for the sandbox has not been set up on this computer.", ["Run sandbox/build-image.sh with the path of a Windows 11 ISO."])
        if shutil.disk_usage(self.image.directory).free < RUN_SPACE:
            return ControllerStatus(False, f"A run needs {RUN_SPACE // 10**9} GB of free disk space.")
        if not self.machines and available_memory() < RUN_MEMORY:
            return ControllerStatus(False, f"A run needs {RUN_MEMORY // 1024**3} GB of free memory. Close some programs first.")
        return ControllerStatus(True)

    def start(self, run: VmRun) -> None:
        """Must be called from a thread that lives as long as the machine: --die-with-parent watches it."""
        info = self.image.info()
        if not info:
            raise RuntimeError("The Windows image is missing or incomplete.")
        overlay, variables, tpm = run.directory / "overlay.qcow2", run.directory / "vars.fd", private_dir(run.directory / "tpm")
        run_tool("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(self.image.disk), str(overlay), readable=(self.image.directory,), writable=(run.directory,))
        shutil.copyfile(self.image.variables, variables)
        shutil.copytree(self.image.tpm, tpm, dirs_exist_ok=True, copy_function=shutil.copyfile)
        arguments = qemu_arguments(name=f"{self.prefix}{run.run_id}", serial=info["serial"], disk=overlay, variables=variables, sockets=run.sockets, discs=[run.media], gateway=run.sockets / "agent.sock")
        process = launch((self.image.directory,), (run.directory, run.sockets), tpm, run.sockets, arguments, run.directory / "qemu.log", RUN_SPACE)
        self.machines[run.run_id] = (process, run)
        deadline = time.monotonic() + 20
        while not (run.sockets / "vnc.sock").exists():
            if process.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError(f"QEMU did not start: {(run.directory / 'qemu.log').read_text(errors='replace').strip()[-300:]}")
            time.sleep(0.05)

    def alive(self, run_id: str) -> bool:
        machine = self.machines.get(run_id)
        return bool(machine) and machine[0].poll() is None

    def screenshot(self, run_id: str) -> bytes | None:
        machine = self.machines.get(run_id)
        if not machine:
            return None
        target = machine[1].directory / "screen.png"
        try:
            with Qmp(machine[1].sockets / "qmp.sock") as qmp:
                qmp("screendump", filename=str(target), format="png")
            return target.read_bytes()
        except (OSError, ValueError):
            return None

    def vnc_socket(self, run_id: str) -> Path | None:
        machine = self.machines.get(run_id)
        return machine[1].sockets / "vnc.sock" if machine and self.alive(run_id) else None

    def destroy(self, run_id: str) -> None:
        if machine := self.machines.get(run_id):
            end_process(machine[0], machine[1].sockets / "qmp.sock")
            del self.machines[run_id]
        self._kill(f"{self.prefix}{run_id}")

    def cleanup_leftovers(self) -> list[str]:
        self._kill(self.prefix)
        return []

    @staticmethod
    def _kill(prefix: str) -> None:
        deadline = time.monotonic() + 10
        while left := machines_named(prefix):
            for pid in left:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if time.monotonic() > deadline:
                raise RuntimeError("A virtual machine of an earlier run is still running.")
            time.sleep(0.1)

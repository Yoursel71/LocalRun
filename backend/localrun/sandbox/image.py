"""Builds the clean Windows image. Used by sandbox/build-image.sh; safe to repeat.

    python -m localrun.sandbox.image --iso Windows.iso --program PUBLISHED_FILES
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .qemu import FIRMWARE_VARS, Image, Qmp, end_process, flatpak, launch, qemu_arguments, run_tool
from .samples import private_dir, sandbox_path, socket_dir

GUEST_FILES = Path(__file__).resolve().parents[3] / "sandbox" / "guest"
DISK_SIZE = "60G"
NEEDED_SPACE = 80 * 1024**3  # what "df -h" calls 80G
BUILD_LIMIT = 2 * 3600
SETTLED = "LOCALRUN IMAGE READY"
# Preferred editions; the first one that the disc contains is installed.
EDITIONS = ("Enterprise", "Professional", "ProfessionalWorkstation", "Education", "ProfessionalEducation", "Core")
TIME_ZONES = {"tr-TR": "Turkey Standard Time"}
# LocalAccounts wants the localized name of S-1-5-32-544. Turkish Windows keeps the English
# name (checked in samsrv.dll.mui of build 26300); the others here are not tested.
ADMINISTRATORS = {"de-DE": "Administratoren", "fr-FR": "Administrateurs", "es-ES": "Administradores", "pt-BR": "Administradores"}


class BuildError(RuntimeError):
    pass


@dataclass(frozen=True)
class Edition:
    index: int
    name: str
    edition: str
    language: str
    build: str


def read_editions(iso: Path) -> list[Edition]:
    """Finds install.wim inside the ISO by its signature and reads its list of images."""
    block = 64 * 1024 * 1024
    with iso.open("rb") as file:
        base = 0
        while data := file.read(block):
            position = data.find(b"MSWIM\0\0\0")
            while position >= 0:
                if (base + position) % 2048 == 0 and (editions := _wim_editions(file, base + position)):
                    return editions
                position = data.find(b"MSWIM\0\0\0", position + 1)
            base += len(data)
            file.seek(base)
    raise BuildError("The ISO contains no install.wim. Discs with install.esd are not supported.")


def _wim_editions(file, start: int) -> list[Edition]:
    file.seek(start)
    header = file.read(208)
    if len(header) < 208:
        return []
    size = int.from_bytes(header[72:79], "little")
    offset = struct.unpack("<Q", header[80:88])[0]
    if not 0 < size < 4 * 1024 * 1024:
        return []
    file.seek(start + offset)
    try:
        root = ET.fromstring(file.read(size).decode("utf-16").lstrip("\ufeff"))
    except (UnicodeDecodeError, ET.ParseError):
        return []
    editions = [
        Edition(int(image.get("INDEX", "0")), image.findtext("NAME") or "", image.findtext("WINDOWS/EDITIONID") or "", image.findtext("WINDOWS/LANGUAGES/DEFAULT") or "en-US", image.findtext("WINDOWS/VERSION/BUILD") or "")
        for image in root.findall("IMAGE")
    ]
    return [item for item in editions if item.edition and item.edition != "WindowsPE"]


def choose_edition(editions: list[Edition]) -> Edition:
    for wanted in EDITIONS:
        for item in editions:
            if item.edition in {wanted, f"{wanted}Eval"}:
                return item
    raise BuildError(f"No supported edition on this disc: {', '.join(item.edition for item in editions)}")


def write_guest_disc(output: Path, staging: Path, program: Path, edition: Edition, serial: str) -> None:
    values = {"@LANGUAGE@": edition.language, "@INDEX@": str(edition.index), "@TIMEZONE@": TIME_ZONES.get(edition.language, "UTC"), "@ADMINISTRATORS@": ADMINISTRATORS.get(edition.language, "Administrators")}
    for name in ("LocalRun.Agent.exe", "LocalRun.Runner.exe"):
        if not (program / name).is_file():
            raise BuildError(f"{name} is missing in {program}")
    folder = staging / "localrun"
    shutil.copytree(program, folder / "program", ignore=shutil.ignore_patterns("*.pdb"))
    for source, target in (("autounattend.xml", staging / "autounattend.xml"), ("unattend.xml", folder / "unattend.xml"), ("apply.cmd", folder / "apply.cmd")):
        text = (GUEST_FILES / source).read_bytes().decode("utf-8")
        for key, value in values.items():
            text = text.replace(key, value)
        target.write_bytes(text.encode("utf-8"))
    # Windows PowerShell reads a script without a byte order mark in the local code page.
    (folder / "program" / "install.ps1").write_text((GUEST_FILES / "install.ps1").read_text(encoding="utf-8"), encoding="utf-8-sig")
    (folder / "guest.marker").write_text(serial, encoding="ascii")
    completed = subprocess.run(["xorriso", "-as", "mkisofs", "-quiet", "-V", "LOCALRUN_GUEST", "-J", "-joliet-long", "-r", "-o", str(output), str(staging)], capture_output=True, text=True, timeout=300, check=False)
    if completed.returncode:
        raise BuildError(f"The guest disc could not be made: {completed.stderr.strip()[-300:]}")


def free_space(path: Path) -> int:
    while not path.exists():
        path = path.parent
    return shutil.disk_usage(path).free


def build(iso: Path, program: Path, directory: Path, *, replace: bool = False, say=print) -> None:
    image = Image(directory)
    if image.info() and not replace:
        raise BuildError(f"An image already exists in {directory}. Use --replace to build a new one.")
    if (free := free_space(directory)) < NEEDED_SPACE:
        raise BuildError(f"Only {free // 1024**3} GB are free; {NEEDED_SPACE // 1024**3} GB are needed.")
    iso = iso.resolve(strict=True)
    edition = choose_edition(read_editions(iso))
    say(f"Windows edition: {edition.name} ({edition.language}, build {edition.build}), image {edition.index}")

    work = private_dir(directory.with_name("image-build"))
    for leftover in work.iterdir():  # only ever filled by this function
        shutil.rmtree(leftover) if leftover.is_dir() else leftover.unlink()
    serial = f"LOCALRUN-GUEST-{secrets.token_hex(16)}"
    target, sockets = Image(work), socket_dir(f"build{secrets.token_hex(4)}")
    guest_disc, log = work / "localrun-guest.iso", work / "guest.log"
    log.touch()
    write_guest_disc(guest_disc, private_dir(work / "staging"), program, edition, serial)
    shutil.rmtree(work / "staging")
    private_dir(target.tpm)
    run_tool("qemu-img", "create", "-q", "-f", "qcow2", str(target.disk), DISK_SIZE, writable=(work,))
    target.variables.write_bytes(subprocess.run(flatpak("cat", FIRMWARE_VARS), capture_output=True, timeout=60, check=True).stdout)

    sockets.mkdir(mode=0o700)
    # No gateway: while it is built, the guest reaches nothing at all.
    arguments = qemu_arguments(name=f"localrun-build-{serial[-8:]}", serial=serial, disk=target.disk, variables=target.variables, sockets=sockets, discs=[iso, guest_disc], gateway=None, log=log)
    process = launch((iso,), (work, sockets), target.tpm, sockets, arguments, work / "qemu.log")
    say(f"Installing. Progress: {log}   Screen: {work / 'screen.png'}")
    try:
        threading.Thread(target=_press_key, args=(process, sockets / "qmp.sock"), daemon=True).start()
        _follow(process, log, say, lambda: _picture(sockets / "qmp.sock", work / "screen.png"))
    finally:
        end_process(process, sockets / "qmp.sock")
        shutil.rmtree(sockets, ignore_errors=True)
    if SETTLED not in log.read_text(errors="replace"):
        raise BuildError(f"Windows was not installed completely. See {log}, {work / 'qemu.log'}, and {work / 'screen.png'}")
    run_tool("qemu-img", "check", "-q", str(target.disk), writable=(work,), timeout=900)
    guest_disc.unlink()
    (work / "screen.png").unlink(missing_ok=True)
    target.info_path.write_text(json.dumps({"serial": serial, "edition": edition.name, "language": edition.language, "build": edition.build, "created_at": datetime.now(timezone.utc).isoformat()}), encoding="utf-8")
    for path in (target.disk, target.variables):
        path.chmod(0o400)
    if directory.exists():
        shutil.rmtree(directory)
    work.rename(directory)
    say(f"The image is ready: {directory}")


def _press_key(process: subprocess.Popen, control: Path) -> None:
    """The unmodified Windows disc starts only after a key is pressed within five seconds."""
    deadline = time.monotonic() + 14
    while process.poll() is None and time.monotonic() < deadline:
        try:
            with Qmp(control, 2) as qmp:
                qmp("send-key", keys=[{"type": "qcode", "data": "ret"}])
        except (OSError, ValueError):
            pass
        time.sleep(0.7)


def _picture(control: Path, target: Path) -> None:
    """The last picture of the screen explains a failed installation."""
    try:
        with Qmp(control, 2) as qmp:
            qmp("screendump", filename=str(target), format="png")
    except (OSError, ValueError):
        pass


def _follow(process: subprocess.Popen, log: Path, say, picture) -> None:
    deadline, seen, turn = time.monotonic() + BUILD_LIMIT, 0, 0
    while process.poll() is None:
        if time.monotonic() > deadline:
            raise BuildError("The installation took longer than two hours.")
        lines = re.findall(r"LOCALRUN ([^\r\n]+)[\r\n]", log.read_text(errors="replace"))
        for line in lines[seen:]:
            say(f"{datetime.now():%H:%M:%S}  {line.strip()}")
        seen = len(lines)
        if (turn := turn + 1) % 10 == 0:
            picture()
        time.sleep(1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, required=True, help="Windows 11 ISO, used read-only")
    parser.add_argument("--program", type=Path, required=True, help="folder with the published agent and runner")
    parser.add_argument("--replace", action="store_true", help="replace an existing image")
    options = parser.parse_args()
    if os.name != "posix" or os.geteuid() == 0:
        print("Run this as your normal user on Linux, not as root.", file=sys.stderr)
        return 2
    try:
        build(options.iso, options.program, sandbox_path() / "image", replace=options.replace, say=lambda text: print(text, flush=True))
    except (BuildError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"Failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

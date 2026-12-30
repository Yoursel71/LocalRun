"""The virtual computer itself: what it is given, how it is built, and that it goes away."""
import json
import os
import re
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from localrun.sandbox import image, qemu
from localrun.sandbox.controller import VmRun

SERIAL = "LOCALRUN-GUEST-" + "ab" * 16


def arguments(tmp_path: Path, **changes) -> list[str]:
    options = {"name": "localrun-x-run-1", "serial": SERIAL, "disk": tmp_path / "o.qcow2", "variables": tmp_path / "v.fd", "sockets": tmp_path, "discs": [tmp_path / "run.iso"], "gateway": tmp_path / "agent.sock"}
    return qemu.qemu_arguments(**{**options, **changes})


def values(command: list[str], option: str) -> list[str]:
    return [command[index + 1] for index, word in enumerate(command) if word == option]


def test_the_only_way_out_is_the_agent_address(tmp_path):
    network, = values(arguments(tmp_path), "-netdev")
    assert "restrict=on" in network and "ipv6=off" in network and "hostfwd" not in network and "smb=" not in network
    assert re.findall(r"guestfwd=([^-]+)", network) == ["tcp:10.10.10.1:8000"]
    assert network.endswith(f"UNIX-CONNECT:{tmp_path}/agent.sock")
    building, = values(arguments(tmp_path, gateway=None), "-netdev")
    assert "guestfwd" not in building and "restrict=on" in building


def test_nothing_connects_the_guest_with_the_desktop(tmp_path):
    command = arguments(tmp_path)
    text = " ".join(command).lower()
    assert "-nodefaults" in command and "-no-user-config" in command
    for forbidden in ("spice", "virtfs", "9p", "vhost", "usb-host", "vfio", "virtserial", "qxl", "clipboard", "vdagent", "audiodev", "-monitor", "tcp::", "0.0.0.0"):
        assert forbidden not in text, forbidden
    assert values(command, "-vnc") == [f"unix:{tmp_path}/vnc.sock"] and values(command, "-display") == ["none"]
    assert values(command, "-qmp")[0].startswith("unix:")
    # The guest may know that it is a virtual machine; LocalRun does not hide that.
    assert values(command, "-cpu") == ["host"]


def test_discs_are_read_only(tmp_path):
    discs = [drive for drive in values(arguments(tmp_path, discs=[tmp_path / "a.iso", tmp_path / "b.iso"]), "-drive") if "media=cdrom" in drive]
    assert len(discs) == 2 and all("readonly=on" in drive for drive in discs)


def test_the_wrapper_has_no_network_and_sees_only_named_folders(tmp_path):
    command = qemu.flatpak("sh", "x", readable=(tmp_path / "image",), writable=(tmp_path / "run",))
    assert {"--sandbox", "--unshare=network", "--die-with-parent"} <= set(command)
    assert [word for word in command if word.startswith("--filesystem")] == [f"--filesystem={tmp_path}/image:ro", f"--filesystem={tmp_path}/run"]
    assert not [word for word in command if "share=network" in word and not word.startswith("--unshare")]


@pytest.mark.parametrize("name", ["a,readonly=off", "a:b", "a b", "a'b", "a$(id)"])
def test_folder_names_cannot_add_options(tmp_path, name):
    with pytest.raises(RuntimeError):
        arguments(tmp_path, disk=tmp_path / name)


def fake_image(directory: Path) -> qemu.Image:
    (directory / "tpm").mkdir(parents=True)
    (directory / "tpm" / "state").write_text("clean")
    (directory / "windows.qcow2").write_text("base")
    (directory / "vars.fd").write_text("vars")
    for name in ("windows.qcow2", "vars.fd"):
        (directory / name).chmod(0o400)
    (directory / "image.json").write_text(json.dumps({"serial": SERIAL}))
    return qemu.Image(directory)


def test_an_incomplete_image_is_no_image(tmp_path):
    made = fake_image(tmp_path / "image")
    assert made.info()["serial"] == SERIAL
    made.info_path.write_text(json.dumps({"serial": "LOCALRUN-GUEST-x,file=/etc"}))
    assert made.info() is None
    assert not qemu.QemuController(qemu.Image(tmp_path / "none")).status().ready


def test_low_space_and_memory_are_said_before_a_run(tmp_path, monkeypatch):
    controller = qemu.QemuController(fake_image(tmp_path / "image"))
    monkeypatch.setattr(qemu.shutil, "which", lambda name: name)
    monkeypatch.setattr(qemu.os, "access", lambda *_: True)
    monkeypatch.setattr(qemu, "available_memory", lambda: 1024**3)
    monkeypatch.setattr(qemu, "RUN_SPACE", 1)
    assert "memory" in controller.status().reason
    monkeypatch.setattr(qemu, "RUN_SPACE", 10**18)
    assert "disk space" in controller.status().reason


def test_every_run_gets_its_own_copy_and_the_image_stays_clean(tmp_path, monkeypatch):
    controller, commands = qemu.QemuController(fake_image(tmp_path / "image")), []
    run = VmRun("r1", tmp_path / "work", tmp_path / "work" / "run.iso", tmp_path / "s")
    run.directory.mkdir(); run.sockets.mkdir()

    class Machine:
        pid = 0
        def poll(self): return None

    def launch(readable, writable, tpm, sockets, command, errors, largest_file):
        assert largest_file == qemu.RUN_SPACE
        commands.append((readable, writable, tpm, command))
        (sockets / "vnc.sock").touch()
        return Machine()

    monkeypatch.setattr(qemu, "run_tool", lambda *words, **options: commands.append((words, options)))
    monkeypatch.setattr(qemu, "launch", launch)
    controller.start(run)
    (words, options), (readable, writable, tpm, command) = commands
    assert words[0] == "qemu-img" and str(controller.image.disk) in words and options["readable"] == (controller.image.directory,)
    assert readable == (controller.image.directory,) and writable == (run.directory, run.sockets)
    assert tpm == run.directory / "tpm" and (tpm / "state").read_text() == "clean"
    assert not any(str(controller.image.directory) in word for word in command)
    (run.directory / "vars.fd").write_text("changed")  # the copy is writable, the original is not
    assert controller.image.variables.read_text() == "vars"


def test_a_sample_cannot_fill_the_disk_of_this_computer(tmp_path, monkeypatch):
    """The real launch script, with stand-ins for the TPM and QEMU."""
    tools = tmp_path / "bin"
    tools.mkdir()
    (tools / "swtpm").write_text("#!/bin/sh\n")
    (tools / "qemu-system-x86_64").write_text('#!/bin/sh\nhead -c 3000000 /dev/zero > "$1"\necho still running > "$2"\n')
    for tool in tools.iterdir(): tool.chmod(0o755)
    monkeypatch.setattr(qemu, "_LAUNCH", qemu._LAUNCH.replace(qemu.TOOLS, str(tools)).replace("seq 100", "seq 1"))
    monkeypatch.setattr(qemu, "flatpak", lambda *words, **_folders: list(words))
    disk, note = tmp_path / "overlay", tmp_path / "note"
    for limit, size in ((1024 * 1024, 1024 * 1024), (None, 3000000)):
        qemu.launch((), (), tmp_path, tmp_path, [str(disk), str(note)], tmp_path / "log", limit).wait(10)
        assert disk.stat().st_size == size and note.read_text() == "still running\n"


def test_cleanup_ends_only_our_own_machines(tmp_path):
    controller, other = qemu.QemuController(qemu.Image(tmp_path / "a")), qemu.QemuController(qemu.Image(tmp_path / "b"))
    def machine(name): return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)", "-name", name])
    mine, foreign, windows = machine(f"{controller.prefix}r1"), machine(f"{other.prefix}r1"), machine("windows")
    try:
        # A child of this process stays a zombie until it is read, and a zombie has no command line.
        controller.cleanup_leftovers()
        assert mine.wait(5) != 0 and foreign.poll() is None and windows.poll() is None
        controller.destroy("never-started")
    finally:
        for process in (mine, foreign, windows):
            process.kill(); process.wait()


def fake_iso(path: Path, editions: list[tuple[str, str]]) -> Path:
    items = "".join(f'<IMAGE INDEX="{index}"><NAME>{name}</NAME><WINDOWS><EDITIONID>{edition}</EDITIONID><LANGUAGES><DEFAULT>tr-TR</DEFAULT></LANGUAGES><VERSION><BUILD>26300</BUILD></VERSION></WINDOWS></IMAGE>' for index, (name, edition) in enumerate(editions, 1))
    listing = ("\ufeff<WIM>" + items + "</WIM>").encode("utf-16-le")
    header = bytearray(208)
    header[:8] = b"MSWIM\0\0\0"
    header[72:79] = len(listing).to_bytes(7, "little")
    header[80:88] = struct.pack("<Q", 208)
    path.write_bytes(b"MSWIM\0\0\0 not aligned".ljust(4096, b"\0") + bytes(header) + listing)
    return path


def test_the_edition_is_read_from_the_disc(tmp_path):
    iso = fake_iso(tmp_path / "w.iso", [("Windows 11 Home", "Core"), ("Windows 11 Education", "Education"), ("Windows 11 Pro", "Professional")])
    chosen = image.choose_edition(image.read_editions(iso))
    assert (chosen.index, chosen.edition, chosen.language) == (3, "Professional", "tr-TR")
    assert image.choose_edition(image.read_editions(fake_iso(tmp_path / "e.iso", [("Evaluation", "EnterpriseEval")]))).index == 1
    with pytest.raises(image.BuildError):
        image.choose_edition(image.read_editions(fake_iso(tmp_path / "s.iso", [("Server", "ServerStandard")])))
    (tmp_path / "empty.iso").write_bytes(b"\0" * 4096)
    with pytest.raises(image.BuildError):
        image.read_editions(tmp_path / "empty.iso")


def test_the_guest_disc_is_complete(tmp_path, monkeypatch):
    program, staging = tmp_path / "program", tmp_path / "staging"
    program.mkdir(); staging.mkdir()
    for name in ("LocalRun.Agent.exe", "LocalRun.Runner.exe", "LocalRun.Agent.pdb"):
        (program / name).write_bytes(b"MZ")
    monkeypatch.setattr(image.subprocess, "run", lambda *_, **__: subprocess.CompletedProcess([], 0, "", ""))
    image.write_guest_disc(tmp_path / "g.iso", staging, program, image.Edition(4, "Windows 11 Pro", "Professional", "tr-TR", "26300"), SERIAL)
    files = {str(path.relative_to(staging)): path.read_bytes() for path in staging.rglob("*") if path.is_file()}
    assert set(files) == {"autounattend.xml", "localrun/unattend.xml", "localrun/apply.cmd", "localrun/guest.marker", "localrun/program/LocalRun.Agent.exe", "localrun/program/LocalRun.Runner.exe", "localrun/program/install.ps1"}
    assert files["localrun/guest.marker"] == SERIAL.encode()
    for name in ("autounattend.xml", "localrun/unattend.xml", "localrun/apply.cmd"):
        assert not re.search(rb"@[A-Z]+@", files[name]), name
    assert b"/index:4 " in files["localrun/apply.cmd"] and b"\n" not in files["localrun/apply.cmd"].replace(b"\r\n", b"")
    for name in ("autounattend.xml", "localrun/unattend.xml"):
        ET.fromstring(files[name])
        assert b"ProductKey" not in files[name] and b"tr-TR" in files[name]
    assert files["localrun/program/install.ps1"].startswith(b"\xef\xbb\xbf")


def test_guest_files_do_not_weaken_windows():
    text = "\n".join(path.read_text(encoding="utf-8") for path in image.GUEST_FILES.iterdir()).lower()
    for forbidden in ("disableantispyware", "set-mppreference", "add-mppreference", "slmgr", "labconfig", "bypasstpm", "productkey", "enablelua", "advfirewall", "testsigning"):
        assert forbidden not in text, forbidden
    # Localized names break on Turkish Windows, so the script uses SIDs.
    assert "*s-1-5-32-544:" in text and "builtin\\" not in text


def test_a_full_disk_stops_the_build_before_anything_is_written(tmp_path, monkeypatch):
    monkeypatch.setattr(image, "free_space", lambda _: 51 * 1024**3)
    with pytest.raises(image.BuildError, match="51 GB are free; 80 GB"):
        image.build(tmp_path / "w.iso", tmp_path, tmp_path / "sandbox" / "image")
    assert list(tmp_path.iterdir()) == []


def test_an_existing_image_is_not_replaced_by_accident(tmp_path):
    fake_image(tmp_path / "image")
    with pytest.raises(image.BuildError, match="--replace"):
        image.build(tmp_path / "w.iso", tmp_path, tmp_path / "image")

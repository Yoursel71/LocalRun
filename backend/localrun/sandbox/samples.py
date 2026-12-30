"""Stores submitted files as inert, owner-only data outside the repository."""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

MAX_SAMPLE = 200 * 1024 * 1024
ALLOWED_TYPES = frozenset({"exe", "msi", "bat", "cmd", "ps1", "js", "vbs", "lnk", "docx", "xlsx", "pdf", "zip"})
_RESERVED = re.compile(r"(?:con|prn|aux|nul|com\d|lpt\d)(?:\..*)?$", re.IGNORECASE)


class SampleRejected(ValueError):
    """The submitted file cannot be accepted; the message is shown to the user."""


def sandbox_path() -> Path:
    configured = os.getenv("LOCALRUN_SANDBOX_DIR")
    base = Path(configured) if configured else Path(os.getenv("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "localrun" / "sandbox"
    return base.expanduser().absolute()


def private_dir(path: Path) -> Path:
    """Create a directory only its owner can enter, and never inside a Git working tree."""
    resolved = path.resolve()
    if any((parent / ".git").exists() for parent in (resolved, *resolved.parents)):
        raise SampleRejected(f"{resolved} is inside a Git repository. Set LOCALRUN_SANDBOX_DIR to a folder outside it.")
    resolved.mkdir(parents=True, exist_ok=True, mode=0o700)
    resolved.chmod(0o700)
    return resolved


def socket_dir(run_id: str) -> Path:
    """Short, owner-only, and in memory where the system offers it."""
    base = os.getenv("XDG_RUNTIME_DIR")
    return Path(base if base and Path(base).is_dir() else tempfile.gettempdir()) / f"localrun-{run_id[:13]}"


def clean_file_name(name: str) -> str:
    """The name the file gets inside the guest. It is never used as a path on this computer."""
    name = "".join(char for char in re.split(r"[\\/]", name)[-1] if char.isprintable() and char not in '<>:"|?*').strip(" .")
    if not name or len(name) > 150 or _RESERVED.match(name):
        raise SampleRejected("The file name is empty, too long, or reserved by Windows.")
    extension = name.rpartition(".")[2].lower() if "." in name else ""
    if extension not in ALLOWED_TYPES:
        raise SampleRejected(f"Supported files: {', '.join(sorted(ALLOWED_TYPES))}.")
    return name


@dataclass(frozen=True)
class StoredSample:
    sha256: str
    size: int
    path: Path


class SampleWriter:
    """Hashes while writing. The final name is the hash, so no original extension survives."""

    def __init__(self, directory: Path, limit: int = MAX_SAMPLE) -> None:
        self.directory, self.limit = private_dir(directory), limit
        self.temporary = self.directory / f".incoming-{secrets.token_hex(8)}"
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        self.file = os.fdopen(os.open(self.temporary, flags, 0o600), "wb")
        self.digest, self.size = hashlib.sha256(), 0

    def write(self, chunk: bytes) -> None:
        self.size += len(chunk)
        if self.size > self.limit:
            raise SampleRejected(f"The file is larger than {self.limit // (1024 * 1024)} MB.")
        self.digest.update(chunk)
        self.file.write(chunk)

    def commit(self) -> StoredSample:
        self.file.close()
        if not self.size:
            self.discard()
            raise SampleRejected("The file is empty.")
        sha256 = self.digest.hexdigest()
        path = self.directory / f"{sha256}.bin"
        os.replace(self.temporary, path)
        path.chmod(0o600)
        return StoredSample(sha256, self.size, path)

    def discard(self) -> None:
        self.file.close()
        self.temporary.unlink(missing_ok=True)


def build_run_iso(output: Path, manifest: Path, sample: Path | None) -> None:
    """A read-only disc with run.json and, for an analysis, the file as sample.bin.

    xorriso copies bytes; it does not interpret the sample.
    """
    tool = shutil.which("xorriso")
    if not tool:
        raise RuntimeError("xorriso is not installed, so the disc for the guest cannot be made.")
    entries = [f"run.json={manifest}"] + ([f"sample.bin={sample}"] if sample else [])
    completed = subprocess.run(
        [tool, "-as", "mkisofs", "-quiet", "-V", "LOCALRUN_RUN", "-J", "-r", "-graft-points", "-o", str(output), *entries],
        capture_output=True, text=True, timeout=120, check=False,
    )
    if completed.returncode:
        raise RuntimeError(f"The disc for the guest could not be made: {completed.stderr.strip()[-300:]}")
    output.chmod(0o600)

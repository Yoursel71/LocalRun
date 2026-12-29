"""What the run manager needs from a virtual machine, whatever starts it."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol


@dataclass(frozen=True)
class ControllerStatus:
    ready: bool
    reason: str | None = None
    steps: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class VmRun:
    run_id: str
    directory: Path  # private to this run and deleted with it
    media: Path
    sockets: Path  # short path for Unix sockets, which cannot exceed 107 characters


class VmController(Protocol):
    def status(self) -> ControllerStatus: ...

    def start(self, run: VmRun) -> None:
        """Boot a fresh copy of the clean image with the run's disc attached."""

    def alive(self, run_id: str) -> bool: ...

    def screenshot(self, run_id: str) -> bytes | None:
        """The guest screen as PNG, or None while there is none."""

    def vnc_socket(self, run_id: str) -> Path | None: ...

    def destroy(self, run_id: str) -> None:
        """Stop the machine and delete its state. Must succeed when nothing is left."""

    def cleanup_leftovers(self) -> list[str]:
        """Remove machines and overlays that a crash left behind."""


class UnavailableController:
    """Used until a Windows image exists, so the interface can say what is missing."""

    def status(self) -> ControllerStatus:
        return ControllerStatus(False, "The Windows image for the sandbox has not been set up on this computer.")

    def start(self, run: VmRun) -> None:
        raise RuntimeError("The sandbox is not set up.")

    def alive(self, run_id: str) -> bool:
        return False

    def screenshot(self, run_id: str) -> bytes | None:
        return None

    def vnc_socket(self, run_id: str) -> Path | None:
        return None

    def destroy(self, run_id: str) -> None:
        return None

    def cleanup_leftovers(self) -> list[str]:
        return []

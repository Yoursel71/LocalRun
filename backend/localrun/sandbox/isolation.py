"""Judges the isolation self-test that the guest runs before anything else."""
from __future__ import annotations

from pathlib import Path

# name -> (label, may the guest reach it?)
EXPECTED: dict[str, tuple[str, bool]] = {
    "agent_endpoint": ("LocalRun agent address", True),
    "dashboard_refused": ("Dashboard data is refused", True),
    "internet": ("Internet (1.1.1.1:443)", False),
    "lan_gateway": ("Home network router", False),
    "host_ssh": ("This computer, port 22", False),
    "host_dashboard": ("This computer, port 5173", False),
    "dns": ("DNS lookup", False),
    "ipv6": ("Internet over IPv6", False),
}


def evaluate(reported: dict[str, dict]) -> list[dict]:
    """Every expected check must be present. A missing answer counts as a failure."""
    rows = []
    for name, (label, allowed) in EXPECTED.items():
        item = reported.get(name)
        reachable = item.get("reachable") if item else None
        passed = reachable is allowed
        if name == "dashboard_refused":
            passed = bool(item) and item.get("status") == 403
        rows.append({"name": name, "label": label, "passed": passed, "detail": (item or {}).get("detail") or ("No answer from the guest" if not item else None)})
    return rows


def boot_id() -> str:
    """Changes on every start of this computer, so an old self-test never counts."""
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return "unknown"


def lan_gateway() -> str | None:
    """The router address the guest must fail to reach."""
    try:
        rows = [line.split() for line in Path("/proc/net/route").read_text().splitlines()[1:]]
    except OSError:
        return None
    for row in rows:
        if row[1] == "00000000" and row[2] != "00000000":
            return ".".join(str(byte) for byte in reversed(bytes.fromhex(row[2])))
    return None

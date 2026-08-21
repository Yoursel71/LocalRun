from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from ..schemas import EventCreate

SECTIONS = {
    "keys added": ("registry", "create"), "keys deleted": ("registry", "delete"),
    "values added": ("registry", "create"), "values deleted": ("registry", "delete"),
    "values modified": ("registry", "modify"), "files added": ("file", "create"),
    "files deleted": ("file", "delete"), "files modified": ("file", "modify"),
}


def parse_regshot_diff(path: Path) -> list[EventCreate]:
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    events: list[EventCreate] = []
    current: tuple[str, str] | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        normalized = line.rstrip(":").lower()
        matched = next((value for key, value in SECTIONS.items() if normalized.startswith(key)), None)
        if matched:
            current = matched
            continue
        if not current or not line or line.startswith(("---", "====")) or line.lower().startswith("total changes"):
            continue
        if line.startswith("[") and line.endswith("]"):
            continue
        target, _, detail = line.partition(": ")
        events.append(EventCreate(timestamp=datetime.now(timezone.utc), source="regshot", category=current[0], action=current[1], target=target, detail=detail or None))
    if not events:
        raise ValueError("No Regshot changes were found")
    return events


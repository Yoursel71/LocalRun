from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

from ..schemas import EventCreate
from .common import parse_hashes


def parse_autoruns_csv(path: Path) -> list[EventCreate]:
    events: list[EventCreate] = []
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as stream:
        reader = csv.DictReader(stream)
        fields = set(reader.fieldnames or [])
        if not ({"Entry", "Entry Location"} <= fields or {"Autorun Entry", "Entry Location"} <= fields):
            raise ValueError("Not an Autoruns CSV export")
        for row in reader:
            category_name = (row.get("Category") or "").lower()
            category = "service" if "service" in category_name else "task" if "task" in category_name else "persistence"
            entry = row.get("Entry") or row.get("Autorun Entry") or "autorun"
            image = row.get("Image Path") or row.get("Launch String") or None
            hashes = parse_hashes(",".join(
                f"{key}={row[key]}" for key in ("MD5", "SHA-1", "SHA-256", "SHA1", "SHA256") if row.get(key)
            ).replace("SHA-1", "SHA1").replace("SHA-256", "SHA256"))
            events.append(EventCreate(
                timestamp=datetime.now(timezone.utc), source="autoruns", category=category, action="enabled" if (row.get("Enabled") or "Yes").lower() not in {"no", "false"} else "disabled",
                process_name=PureWindowsPath(image).name if image else None, process_path=image,
                target=" · ".join(part for part in (row.get("Entry Location"), entry) if part),
                detail=" · ".join(part for part in (row.get("Description"), row.get("Signer"), row.get("Company")) if part) or None,
                raw_json=json.dumps(row, ensure_ascii=False), **hashes,
            ))
    return events


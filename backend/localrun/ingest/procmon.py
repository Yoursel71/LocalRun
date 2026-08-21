from __future__ import annotations

import csv
import json
from pathlib import Path

from ..schemas import EventCreate
from .common import as_int, parse_timestamp


def _category(operation: str) -> str:
    op = operation.lower()
    if op.startswith("reg"):
        return "registry"
    if op.startswith(("tcp", "udp")):
        return "network"
    if "process" in op or "thread" in op or "image" in op:
        return "process"
    return "file"


def _file_action(operation: str) -> str:
    op = operation.lower()
    if "delete" in op or "disposition" in op:
        return "delete"
    if "write" in op or "set" in op or "rename" in op:
        return "modify"
    if "create" in op:
        return "create"
    if "read" in op or "query" in op:
        return "read"
    return operation


def parse_procmon_csv(path: Path) -> list[EventCreate]:
    events: list[EventCreate] = []
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as stream:
        reader = csv.DictReader(stream)
        if not reader.fieldnames or "Operation" not in reader.fieldnames:
            raise ValueError("Not a Procmon CSV export: missing Operation column")
        for row in reader:
            operation = (row.get("Operation") or "unknown").strip()
            category = _category(operation)
            path_value = (row.get("Path") or "").strip() or None
            detail = (row.get("Detail") or "").strip()
            result = (row.get("Result") or "").strip()
            events.append(
                EventCreate(
                    timestamp=parse_timestamp(row.get("Time of Day") or row.get("Time") or ""),
                    source="procmon",
                    category=category,
                    action=_file_action(operation) if category == "file" else operation,
                    process_pid=as_int(row.get("PID")),
                    process_name=(row.get("Process Name") or "").strip() or None,
                    target=path_value,
                    detail=" · ".join(part for part in (result, detail) if part) or None,
                    protocol=operation.split()[0].lower() if category == "network" else None,
                    raw_json=json.dumps(row, ensure_ascii=False),
                )
            )
    return events


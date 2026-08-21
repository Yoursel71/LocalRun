from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from ..schemas import EventCreate
from .common import as_int, parse_timestamp

IP_PORT = re.compile(r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?::(?P<port>\d{1,5}))?")
DOMAIN = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}\b")
STAMP = re.compile(r"(?P<ts>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)")


def parse_fakenet_log(path: Path) -> list[EventCreate]:
    events: list[EventCreate] = []
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        lower = line.lower()
        if not any(token in lower for token in ("dns", "tcp", "udp", "http", "connection", "request")):
            continue
        addresses = list(IP_PORT.finditer(line))
        domains = DOMAIN.findall(line)
        stamp = STAMP.search(line)
        protocol = next((item for item in ("dns", "http", "https", "tcp", "udp") if item in lower), "network")
        destination = addresses[-1] if addresses else None
        events.append(EventCreate(
            timestamp=parse_timestamp(stamp.group("ts").replace(",", ".")) if stamp else datetime.now(timezone.utc),
            source="fakenet-ng", category="network", action="dns_query" if protocol == "dns" else "connection",
            protocol=protocol, dst_ip=destination.group("ip") if destination else None,
            dst_port=as_int(destination.group("port")) if destination else None,
            domain=domains[-1] if domains else None, target=domains[-1] if domains else (destination.group(0) if destination else None), detail=line.strip(),
        ))
    if not events:
        raise ValueError("No FakeNet-NG network records were found")
    return events


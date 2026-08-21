from __future__ import annotations

import csv
import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from ..schemas import EventCreate
from .common import as_int

FIELDS = [
    "frame.time_epoch",
    "_ws.col.Protocol",
    "ip.src",
    "ipv6.src",
    "tcp.srcport",
    "udp.srcport",
    "ip.dst",
    "ipv6.dst",
    "tcp.dstport",
    "udp.dstport",
    "dns.qry.name",
    "http.host",
    "tls.handshake.extensions_server_name",
]


def _first(*values: str) -> str | None:
    return next((value.split(",")[0] for value in values if value), None)


def parse_tshark_rows(output: str) -> list[EventCreate]:
    events: list[EventCreate] = []
    reader = csv.reader(output.splitlines(), delimiter="\t")
    for values in reader:
        values += [""] * (len(FIELDS) - len(values))
        row = dict(zip(FIELDS, values))
        try:
            timestamp = datetime.fromtimestamp(float(row["frame.time_epoch"]), timezone.utc)
        except (TypeError, ValueError):
            continue
        domain = _first(row["dns.qry.name"], row["http.host"], row["tls.handshake.extensions_server_name"])
        protocol = (row["_ws.col.Protocol"] or "unknown").lower()
        events.append(
            EventCreate(
                timestamp=timestamp,
                source="tshark",
                category="network",
                action="dns_query" if row["dns.qry.name"] else "connection",
                protocol=protocol,
                src_ip=_first(row["ip.src"], row["ipv6.src"]),
                src_port=as_int(_first(row["tcp.srcport"], row["udp.srcport"])),
                dst_ip=_first(row["ip.dst"], row["ipv6.dst"]),
                dst_port=as_int(_first(row["tcp.dstport"], row["udp.dstport"])),
                domain=domain,
                target=domain or _first(row["ip.dst"], row["ipv6.dst"]),
                raw_json=json.dumps(row),
            )
        )
    return events


def parse_pcap(path: Path) -> list[EventCreate]:
    configured = os.getenv("TSHARK_PATH")
    executable = configured or shutil.which("tshark")
    if not executable:
        raise RuntimeError("tshark was not found. Install Wireshark or set TSHARK_PATH.")
    command = [executable, "-n", "-r", str(path), "-T", "fields", "-E", "separator=\\t", "-E", "quote=n"]
    for field in FIELDS:
        command.extend(["-e", field])
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "tshark failed to parse the capture")
    return parse_tshark_rows(result.stdout)


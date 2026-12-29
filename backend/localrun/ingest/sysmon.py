from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path, PureWindowsPath

from Evtx.Evtx import Evtx

from ..schemas import EventCreate
from .common import as_int, parse_hashes, parse_timestamp

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def event_from_xml(xml: str) -> EventCreate | None:
    root = ET.fromstring(xml)
    event_id = root.findtext("e:System/e:EventID", namespaces=NS)
    time_node = root.find("e:System/e:TimeCreated", NS)
    timestamp = time_node.attrib.get("SystemTime", "") if time_node is not None else ""
    data = {
        node.attrib.get("Name", ""): node.text or ""
        for node in root.findall("e:EventData/e:Data", NS)
    }
    base = dict(
        timestamp=parse_timestamp(timestamp),
        source="sysmon",
        process_pid=as_int(data.get("ProcessId")),
        process_name=PureWindowsPath(data.get("Image", "")).name or None,
        process_path=data.get("Image") or None,
        raw_json=json.dumps({"event_id": event_id, **data}, ensure_ascii=False),
    )
    if event_id == "1":
        return EventCreate(
            **base,
            category="process",
            action="create",
            process_ppid=as_int(data.get("ParentProcessId")),
            target=data.get("CommandLine") or data.get("Image"),
            detail=data.get("User"),
            **parse_hashes(data.get("Hashes")),
        )
    if event_id == "3":
        return EventCreate(
            **base,
            category="network",
            action="connect",
            protocol=(data.get("Protocol") or "").lower() or None,
            src_ip=data.get("SourceIp") or None,
            src_port=as_int(data.get("SourcePort")),
            dst_ip=data.get("DestinationIp") or None,
            dst_port=as_int(data.get("DestinationPort")),
            domain=data.get("DestinationHostname") or None,
            target=data.get("DestinationHostname") or data.get("DestinationIp"),
        )
    if event_id in {"4", "16"}:
        return EventCreate(
            **base,
            category="telemetry",
            action="sysmon_state" if event_id == "4" else "sysmon_config_change",
            target="Sysmon",
            detail=data.get("State") or data.get("Configuration") or data.get("Version"),
        )
    if event_id in {"11", "23", "26"}:
        return EventCreate(
            **base,
            category="file",
            action={"11": "create", "23": "delete", "26": "delete"}[event_id],
            target=data.get("TargetFilename"),
            **parse_hashes(data.get("Hashes")),
        )
    if event_id in {"12", "13", "14"}:
        return EventCreate(
            **base,
            category="registry",
            action={"12": "create/delete", "13": "set", "14": "rename"}[event_id],
            target=data.get("TargetObject"),
            detail=data.get("Details") or data.get("NewName"),
        )
    if event_id == "22":
        return EventCreate(
            **base,
            category="network",
            action="dns_query",
            domain=data.get("QueryName") or None,
            target=data.get("QueryName") or None,
            detail=data.get("QueryResults") or None,
            protocol="dns",
        )
    if event_id in {"8", "10"}:
        # CreateRemoteThread / ProcessAccess report the *acting* process as
        # SourceProcessId/SourceImage, not the generic ProcessId/Image the other
        # event IDs use -- override base's process fields to the source, not the
        # (unset) generic ones, so this attributes to the injecting process.
        source_image = data.get("SourceImage")
        target_pid = as_int(data.get("TargetProcessId"))
        target_image = data.get("TargetImage")
        return EventCreate(
            **{
                **base,
                "process_pid": as_int(data.get("SourceProcessId")),
                "process_name": PureWindowsPath(source_image or "").name or None,
                "process_path": source_image or None,
            },
            category="injection",
            action="remote_thread" if event_id == "8" else "process_access",
            target=target_image or (f"pid:{target_pid}" if target_pid else None),
            detail=json.dumps(
                {"target_pid": target_pid, "target_image": target_image, "granted_access": data.get("GrantedAccess"), "start_module": data.get("StartModule")},
                ensure_ascii=False,
            ),
        )
    if event_id == "25":
        return EventCreate(
            **base,
            category="injection",
            action="process_tampering",
            target=data.get("Image"),
            detail=data.get("Type"),
        )
    if event_id in {"19", "20", "21"}:
        # Filter, consumer, then the binding that makes them run. Only the binding is a
        # working subscription, so only it is a "create"; the others are its details.
        created = (data.get("Operation") or "").lower() == "created"
        part = {"19": "filter_", "20": "consumer_", "21": ""}[event_id]
        return EventCreate(
            **base,
            category="wmi",
            action=part + ("create" if created else "delete"),
            target=data.get("Consumer") or data.get("Name"),
            detail=data.get("Destination") or data.get("Query") or data.get("Filter"),
        )
    return None


def parse_sysmon_evtx(path: Path) -> list[EventCreate]:
    events: list[EventCreate] = []
    with Evtx(str(path)) as log:
        for record in log.records():
            parsed = event_from_xml(record.xml())
            if parsed:
                events.append(parsed)
    return events

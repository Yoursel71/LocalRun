from __future__ import annotations

import json
from base64 import b64encode
from datetime import datetime, timedelta, timezone
from hashlib import sha256

from sqlalchemy import select

from .db import SessionLocal, init_db
from .detection.engine import invalidate_analysis_cache
from .models import Analysis, LabContext, NormalizedEvent
from .schemas import EventCreate
from .service import store_analysis


def demo_events() -> list[EventCreate]:
    start = datetime(2026, 8, 21, 9, 14, 3, tzinfo=timezone.utc)
    rows = [
        (0, "sysmon", "process", "create", 4120, 980, "notepad.exe", r"C:\Windows\System32\notepad.exe", "notepad.exe benign-demo.txt", None, None, None, None),
        (1, "sysmon", "file", "create", 4120, 980, "notepad.exe", None, r"C:\Lab\benign-demo.txt", "SHA256=6f0d10f4c5f9d1f73a7f3872f753a61dc7be1c5df50b52a8e5710cd3ee353101", None, None, None),
        (3, "procmon", "registry", "set", 4120, None, "notepad.exe", None, r"HKCU\Software\LocalRunDemo\LastOpened", "SUCCESS · Type: REG_SZ, Length: 42", None, None, None),
        (6, "sysmon", "process", "create", 4288, 4120, "powershell.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -NoProfile -Command Resolve-DnsName example.com", None, None, None, None),
        (7, "sysmon", "network", "dns_query", 4288, 4120, "powershell.exe", None, "example.com", "93.184.216.34", "dns", None, "example.com"),
        (8, "tshark", "network", "connection", 4288, None, "powershell.exe", None, "example.com", None, "tcp", "93.184.216.34", "example.com"),
        (12, "procmon", "file", "modify", 4120, None, "notepad.exe", None, r"C:\Lab\benign-demo.txt", "SUCCESS · Offset: 0, Length: 31", None, None, None),
        (15, "sysmon", "file", "delete", 4120, None, "notepad.exe", None, r"C:\Lab\benign-demo.tmp", None, None, None, None),
    ]
    result: list[EventCreate] = []
    for offset, source, category, action, pid, ppid, name, path, target, detail, protocol, dst_ip, domain in rows:
        result.append(EventCreate(
            timestamp=start + timedelta(seconds=offset), source=source, category=category, action=action,
            process_pid=pid, process_ppid=ppid, process_name=name, process_path=path, target=target,
            detail=detail, protocol=protocol, src_ip="10.10.10.25" if category == "network" else None,
            src_port=51842 if action == "connection" else None, dst_ip=dst_ip,
            dst_port=443 if action == "connection" else (53 if action == "dns_query" else None), domain=domain,
            sha256="6f0d10f4c5f9d1f73a7f3872f753a61dc7be1c5df50b52a8e5710cd3ee353101" if category == "file" and action == "create" else None,
        ))
    return result


STEALER_DEMO_NAME = "DEMO: fake controller app (synthetic stealer)"


def stealer_demo_events() -> list[EventCreate]:
    """Hand-written telemetry telling a full infostealer story. No sample exists.

    Names are invented; addresses are from the reserved 203.0.113.0/24 block. Apart from
    api.telegram.org, which is only ever a text label here, hosts use the .invalid TLD.
    The encoded command decodes to: Write-Output 'LocalRun demo'
    """
    start = datetime(2026, 12, 29, 11, 0, 0, tzinfo=timezone.utc)
    setup = r"C:\Users\labuser\Downloads\GamepadBridgeSetup.exe"
    roaming = r"C:\Users\labuser\AppData\Roaming"
    folder = roaming + r"\GamepadBridge"
    helper = folder + r"\padhelper.exe"
    powershell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    profile = r"C:\Users\labuser\AppData\Local\Google\Chrome\User Data"
    firefox = r"C:\Users\labuser\AppData\Roaming\Mozilla\Firefox\Profiles\lab.default-release"
    encoded = b64encode("Write-Output 'LocalRun demo'".encode("utf-16-le")).decode()
    digest = sha256(b"localrun synthetic demo").hexdigest()
    host, address = "gamepad-update.invalid", "203.0.113.50"

    def row(seconds: float, category: str, action: str, pid: int, name: str, **fields) -> EventCreate:
        return EventCreate(
            timestamp=start + timedelta(seconds=seconds), source="synthetic-demo", category=category,
            action=action, process_pid=pid, process_name=name, **fields,
        )

    rows = [
        row(0, "process", "create", 5120, "GamepadBridgeSetup.exe", process_ppid=3044, process_path=setup, target=f'"{setup}"'),
        row(2, "process", "create", 5344, "powershell.exe", process_ppid=5120, process_path=powershell, target=f"powershell.exe -WindowStyle Hidden -EncodedCommand {encoded}"),
        row(4, "file", "create", 5344, "powershell.exe", target=helper, sha256=digest),
        row(6, "process", "create", 5608, "padhelper.exe", process_ppid=5344, process_path=helper, target=f'"{helper}" --background'),
        row(8, "registry", "set", 5608, "padhelper.exe", target=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\GamepadBridge", detail=json.dumps({"data": helper})),
        row(9, "task", "create", 5608, "padhelper.exe", target=r"\GamepadBridgeUpdate"),
        row(9.6, "process", "create", 5720, "powershell.exe", process_ppid=5608, process_path=powershell, target=f'powershell.exe -Command Add-MpPreference -ExclusionPath "{folder}"'),
        *(row(10 + index * .3, "process", "create", 5800 + index * 4, command.split()[0] + ".exe", process_ppid=5608,
              process_path=rf"C:\Windows\System32\{command.split()[0]}.exe", target=command)
          for index, command in enumerate(("whoami /all", "systeminfo", "ipconfig /all", "tasklist", "net user"))),
        row(12, "file", "open_sensitive", 5608, "padhelper.exe", target=profile + r"\Default\Login Data"),
        row(12.4, "file", "open_sensitive", 5608, "padhelper.exe", target=profile + r"\Default\Network\Cookies"),
        row(12.8, "file", "open_sensitive", 5608, "padhelper.exe", target=profile + r"\Local State"),
        row(13.5, "file", "open_sensitive", 5608, "padhelper.exe", target=firefox + r"\logins.json"),
        row(13.9, "file", "open_sensitive", 5608, "padhelper.exe", target=firefox + r"\key4.db"),
        row(14.3, "file", "open_sensitive", 5608, "padhelper.exe", target=roaming + r"\discord\Local Storage\leveldb\000005.ldb"),
        row(14.6, "file", "open_sensitive", 5608, "padhelper.exe", target=roaming + r"\Telegram Desktop\tdata\key_datas"),
        row(14.9, "file", "open_sensitive", 5608, "padhelper.exe", target=r"C:\Program Files (x86)\Steam\config\loginusers.vdf"),
        row(15.2, "file", "open_sensitive", 5608, "padhelper.exe", target=profile + r"\Default\Local Extension Settings\nkbihfbeogaeaoehlefnkodbefgpgknn\000003.log"),
        row(16, "dns", "query", 5608, "padhelper.exe", domain=host, target=host, protocol="dns"),
    ]
    rows += [
        row(17 + beat * 10, "network", "connect", 5608, "padhelper.exe", target=host, domain=host, protocol="tcp",
            src_ip="10.10.10.2", src_port=51900 + beat, dst_ip=address, dst_port=8443)
        for beat in range(6)
    ]
    # A real host name, because the rule recognizes the service by name. The address is reserved.
    bot = "api.telegram.org"
    rows.append(row(70, "dns", "query", 5608, "padhelper.exe", domain=bot, target=bot, protocol="dns"))
    rows.append(row(71, "network", "connect", 5608, "padhelper.exe", target=bot, domain=bot, protocol="tcp",
                    src_ip="10.10.10.2", src_port=51960, dst_ip="203.0.113.60", dst_port=443))
    rows.append(row(75, "file", "delete", 5608, "padhelper.exe", target=setup))
    return rows


def ensure_stealer_demo(after: datetime) -> Analysis:
    with SessionLocal() as db:
        analysis = db.scalar(select(Analysis).where(Analysis.name == STEALER_DEMO_NAME))
        if not analysis:
            analysis = store_analysis(db, STEALER_DEMO_NAME, "synthetic-demo", stealer_demo_events())
            # Sort next to the benign demo so upgrading never buries a real capture.
            analysis.created_at = after + timedelta(seconds=1)
            analysis.root_process_pid = 5120
            db.commit()
        elif analysis.source_name == "synthetic-demo":
            _refresh_demo(db, analysis)
        return analysis


def _refresh_demo(db, analysis: Analysis) -> None:
    """Bring a demo stored by an older version up to date. Only the app's own rows change."""
    rows = stealer_demo_events()
    stored = db.scalars(select(NormalizedEvent).where(NormalizedEvent.analysis_id == analysis.id)).all()
    if len(stored) == len(rows) or any(event.source != "synthetic-demo" for event in stored):
        return
    for event in stored: db.delete(event)
    db.add_all(NormalizedEvent(analysis_id=analysis.id, **row.model_dump()) for row in rows)
    db.commit()
    invalidate_analysis_cache(analysis.id)


def ensure_demo() -> Analysis:
    init_db()
    with SessionLocal() as db:
        analysis = db.scalar(select(Analysis).where(Analysis.name == "Benign workstation activity"))
        if not analysis:
            analysis = store_analysis(db, "Benign workstation activity", "synthetic-demo", demo_events())
        context = db.scalar(select(LabContext).where(LabContext.analysis_id == analysis.id))
        if not context:
            db.add(LabContext(
                analysis_id=analysis.id, environment_type="hyper-v", hostname="LAB-WIN11",
                os_name="Windows 11 Enterprise", os_build="26100", network_mode="internal",
                checkpoint_name="clean-baseline", sysmon_installed=True, sysmon_running=True,
                collector_versions_json='{"sysmon":"15.x","procmon":"4.x"}',
                captured_at=datetime(2026, 8, 21, 9, 14, 0, tzinfo=timezone.utc),
                raw_json='{"schema":"localrun.lab-context/v1","demo":true,"network_isolated":true,"internet_access":false,"default_gateway_present":false,"dns_present":false,"shared_resources_enabled":false,"agent_version":"demo"}',
            ))
            db.commit()
    ensure_stealer_demo(analysis.created_at)
    return analysis


if __name__ == "__main__":
    analysis = ensure_demo()
    print(f"Demo analysis ready: id={analysis.id}")

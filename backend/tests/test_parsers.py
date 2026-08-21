from pathlib import Path

from localrun.ingest.autoruns import parse_autoruns_csv
from localrun.ingest.fakenet import parse_fakenet_log
from localrun.ingest.pcap import parse_tshark_rows
from localrun.ingest.procmon import parse_procmon_csv
from localrun.ingest.regshot import parse_regshot_diff
from localrun.ingest.sysmon import event_from_xml


def test_procmon_csv(tmp_path: Path):
    export = tmp_path / "procmon.csv"
    export.write_text(
        '"Time of Day","Process Name","PID","Operation","Path","Result","Detail"\n'
        '"09:14:03.101","notepad.exe","4120","CreateFile","C:\\\\Lab\\\\demo.txt","SUCCESS","Desired Access: Generic Write"\n',
        encoding="utf-8",
    )
    events = parse_procmon_csv(export)
    assert len(events) == 1
    assert events[0].category == "file"
    assert events[0].action == "create"
    assert events[0].process_pid == 4120


def test_sysmon_process_xml():
    xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><EventID>1</EventID><TimeCreated SystemTime="2026-08-21T09:14:03.000Z"/></System>
      <EventData>
        <Data Name="ProcessId">4120</Data><Data Name="ParentProcessId">980</Data>
        <Data Name="Image">C:\\Windows\\System32\\notepad.exe</Data>
        <Data Name="CommandLine">notepad.exe demo.txt</Data>
        <Data Name="Hashes">SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</Data>
      </EventData>
    </Event>"""
    event = event_from_xml(xml)
    assert event is not None
    assert event.category == "process"
    assert event.process_ppid == 980
    assert event.sha256 == "a" * 64


def test_sysmon_configuration_change_xml():
    xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><EventID>16</EventID><TimeCreated SystemTime="2026-08-21T09:14:03.000Z"/></System>
      <EventData><Data Name="Configuration">Configuration updated</Data></EventData>
    </Event>"""
    event = event_from_xml(xml)
    assert event is not None
    assert event.category == "telemetry"
    assert event.action == "sysmon_config_change"


def test_tshark_tab_rows():
    row = "1724231643.000000\tTCP\t10.10.10.25\t\t51842\t\t93.184.216.34\t\t443\t\t\texample.com\t"
    events = parse_tshark_rows(row)
    assert len(events) == 1
    assert events[0].domain == "example.com"
    assert events[0].dst_port == 443
    assert events[0].category == "network"


def test_autoruns_csv(tmp_path: Path):
    export = tmp_path / "autoruns.csv"
    export.write_text('"Entry Location","Entry","Enabled","Category","Image Path"\n"HKLM\\Run","Demo","Yes","Logon","C:\\demo.exe"\n', encoding="utf-8")
    events = parse_autoruns_csv(export)
    assert events[0].category == "persistence"
    assert events[0].action == "enabled"


def test_regshot_diff(tmp_path: Path):
    export = tmp_path / "regshot.txt"
    export.write_text("Keys added: 1\n---\nHKCU\\Software\\Demo\nFiles deleted: 1\n---\nC:\\Lab\\old.tmp\n", encoding="utf-8")
    events = parse_regshot_diff(export)
    assert [(e.category, e.action) for e in events] == [("registry", "create"), ("file", "delete")]


def test_fakenet_log(tmp_path: Path):
    export = tmp_path / "fakenet.log"
    export.write_text("2026-08-21 09:14:10 [DNS] Requested example.com from 10.10.10.25:51842\n", encoding="utf-8")
    events = parse_fakenet_log(export)
    assert events[0].domain == "example.com"
    assert events[0].protocol == "dns"

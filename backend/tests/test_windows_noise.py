from __future__ import annotations

import json

from fastapi.testclient import TestClient

from localrun.db import SessionLocal
from localrun.detection import analyze
from localrun.main import app

from test_detection import create_analysis, event

SYSTEM32 = r"C:\Windows\System32"
MICROSOFT = '{"signed":true,"signature_valid":"true","signer_subject":"CN=Microsoft Windows, O=Microsoft Corporation, C=US","publisher":"Microsoft Corporation"}'
# How the agent reports a catalog-signed Windows file: no embedded signature found.
NO_EMBEDDED = '{"signed":false,"signature_valid":"false","publisher":"Microsoft Corporation"}'


def process(at: float, pid: int, ppid: int, name: str, path: str | None = None, detail: str | None = MICROSOFT, target: str | None = None):
    return event(at, "process", "create", pid=pid, ppid=ppid, name=name, path=path or rf"{SYSTEM32}\{name}", target=target or name, detail=detail)


def boot() -> list:
    return [
        event(0, "process", "create", pid=4, ppid=0, name="System", path="System"),
        event(0, "process", "create", pid=100, ppid=4, name="Registry", path="Registry"),
        process(.1, 300, 4, "smss.exe"), process(.2, 400, 300, "csrss.exe"), process(.2, 410, 300, "wininit.exe"),
        process(.3, 420, 300, "winlogon.exe"), process(.4, 500, 410, "services.exe"), process(.4, 510, 410, "lsass.exe"),
        process(.5, 600, 500, "svchost.exe", target=r"C:\Windows\System32\svchost.exe -k netsvcs -p"),
        process(.5, 610, 500, "svchost.exe", target=r"C:\Windows\System32\svchost.exe -k DcomLaunch -p"),
    ]


def idle_windows() -> list:
    return boot() + [
        process(1, 700, 500, "MsMpEng.exe", r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25110.5-0\MsMpEng.exe"),
        process(1, 710, 500, "spoolsv.exe", detail=NO_EMBEDDED), process(1, 720, 500, "SearchIndexer.exe", detail=NO_EMBEDDED),
        process(1, 730, 420, "dwm.exe", detail=NO_EMBEDDED), process(1, 740, 420, "userinit.exe", detail=NO_EMBEDDED),
        process(1.1, 750, 740, "explorer.exe", r"C:\Windows\explorer.exe"),
        process(1.2, 760, 610, "RuntimeBroker.exe", detail=NO_EMBEDDED),
        process(1.2, 770, 610, "SearchHost.exe", r"C:\Windows\SystemApps\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\SearchHost.exe"),
        process(1.3, 780, 610, "WmiPrvSE.exe", rf"{SYSTEM32}\wbem\WmiPrvSE.exe", detail=NO_EMBEDDED),
        process(1.4, 790, 600, "taskhostw.exe", detail=NO_EMBEDDED), process(1.5, 795, 600, "SecurityHealthHost.exe"),
        event(3, "file", "create", pid=600, name="svchost", target=r"C:\Windows\SoftwareDistribution\Download\update.exe", sha256="b" * 64),
        event(4, "dns", "query", pid=600, name="svchost", domain="update.microsoft.invalid", target="update.microsoft.invalid", protocol="dns"),
        event(5, "network", "connect", pid=600, name="svchost", domain="update.microsoft.invalid", dst_ip="203.0.113.80", dst_port=443, protocol="tcp"),
        event(6, "network", "connect", pid=610, name="svchost", dst_ip="203.0.113.81", dst_port=7680, protocol="tcp"),
        event(7, "registry", "modify", pid=600, name="svchost", target=r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters", detail='{"value_name":"CacheLimit"}'),
    ]


def result_for(name: str, rows):
    analysis_id = create_analysis(name, rows)
    with SessionLocal() as db:
        return analysis_id, analyze(db, analysis_id)


def profiles(result):
    return {item.pid: item for item in result.process_profiles}


def test_idle_windows_is_silent_and_every_process_is_hidden_by_default():
    analysis_id, result = result_for("noise-idle", idle_windows())
    assert result.findings == [] and result.verdict.score == 0 and result.root_process is None
    assert result.story.steps == [] and result.story.matrix == []
    visible = [item.name for item in result.process_profiles if not item.windows_normal]
    assert visible == []
    assert result.story.normal_windows_count == len(result.process_profiles) == 21
    svchost = profiles(result)[600]
    assert svchost.windows_basis == {"location": SYSTEM32, "parent": "started by services.exe", "signature": "Microsoft signature valid"}
    assert svchost.display_class == "trusted"
    # Hidden is not deleted.
    with TestClient(app) as client:
        assert len(client.get(f"/api/analyses/{analysis_id}/events").json()) == len(idle_windows())


def test_fake_svchost_is_never_hidden():
    fakes = [
        process(2, 900, 500, "svchost.exe", r"C:\Users\lab\AppData\Roaming\svchost.exe", NO_EMBEDDED),  # wrong folder
        process(2, 901, 500, "svchost.exe", r"C:\Windows\System32\spool\drivers\color\svchost.exe", None),  # System32 subfolder
        process(2, 902, 750, "svchost.exe"),  # right file, wrong parent
        process(2, 903, 500, "svchost.exe", detail=NO_EMBEDDED),  # svchost.exe is never unsigned
        process(2, 904, 500, "svchost.exe", detail='{"signed":true,"signature_valid":"true","signer_subject":"CN=Other Vendor"}'),
        process(2, 905, 500, "svchost.exe", "svchost.exe", None),  # name only: location unknown
        process(2, 906, 900, "SecurityHealthHost.exe"),  # started by a fake
    ]
    _id, result = result_for("noise-fake", idle_windows() + fakes)
    rows = profiles(result)
    assert not any(rows[pid].windows_normal for pid in range(900, 907))
    assert rows[600].windows_normal


def test_system_file_written_during_the_capture_is_not_trusted():
    rows = idle_windows() + [
        event(8, "file", "create", pid=600, name="svchost", target=rf"{SYSTEM32}\newsvc.exe"),
        process(9, 910, 500, "newsvc.exe"),
    ]
    _id, result = result_for("noise-replaced", rows)
    assert not profiles(result)[910].windows_normal


def test_windows_tools_started_by_the_sample_stay_visible():
    sample = r"C:\Users\lab\Downloads\sample.exe"
    tools = ["powershell.exe", "cmd.exe", "rundll32.exe", "mshta.exe", "schtasks.exe", "whoami.exe", "conhost.exe", "svchost.exe"]
    rows = idle_windows() + [process(10, 1000, 750, "sample.exe", sample, NO_EMBEDDED)]
    rows += [process(11 + index, 1001 + index, 1000, name) for index, name in enumerate(tools)]
    _id, result = result_for("noise-sample-tools", rows)
    by_pid = profiles(result)
    for pid in range(1000, 1001 + len(tools)):
        assert not by_pid[pid].windows_normal
        assert by_pid[pid].display_class == "sample"


def test_injected_windows_process_becomes_visible():
    sample = r"C:\Users\lab\Downloads\sample.exe"
    rows = idle_windows() + [
        process(10, 1000, 750, "sample.exe", sample, NO_EMBEDDED),
        event(11, "injection", "remote_thread", pid=1000, name="sample.exe", target=r"C:\Windows\explorer.exe", detail='{"target_pid":750,"target_image":"C:\\\\Windows\\\\explorer.exe"}'),
        event(12, "image", "load", pid=790, name="taskhostw", target=r"C:\Users\lab\AppData\Local\Temp\x.dll"),
    ]
    _id, result = result_for("noise-injected", rows)
    by_pid = profiles(result)
    assert not by_pid[750].windows_normal and by_pid[750].display_class != "trusted"
    assert not by_pid[790].windows_normal
    assert by_pid[600].windows_normal
    assert any("started a thread inside explorer.exe" in step.text for step in result.story.steps)


def update_night() -> list:
    """What a real, untouched Windows does while it idles: updates, services, tasks, OneDrive."""
    onedrive = r"C:\Users\lab\AppData\Local\Microsoft\OneDrive\OneDrive.exe"
    servicing = r"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.26100.1_none_a\TiWorker.exe"
    patch = r"C:\Windows\SoftwareDistribution\Download\Install\AM_Delta_Patch_1.443.exe"
    edge_temp = r"C:\Program Files (x86)\Microsoft\Temp\EU1234.tmp\MicrosoftEdgeUpdate.exe"
    return [
        process(20, 800, 610, "TiWorker.exe", servicing), process(20, 810, 500, "TrustedInstaller.exe", r"C:\Windows\servicing\TrustedInstaller.exe"),
        *(event(21 + index / 10, "file", "write", pid=800, name="TiWorker", target=rf"{SYSTEM32}\updated{index}.dll") for index in range(25)),
        event(22, "file", "write", pid=4, name="System", target=r"C:\Program Files\Vendor\lib.dll"),
        *(event(23 + index, "registry", "modify", pid=500, name="services", target=rf"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\{name}", detail='{"value_name":"ImagePath"}') for index, name in enumerate(("wuauserv", "WinDefend", "MpKsl1a2b3c4d"))),
        event(26, "service", "create", target=r"C:\ProgramData\Microsoft\Windows Defender\Definition Updates\{A1}\MpKslDrv.sys"),
        event(26, "service", "create", target=r"\SystemRoot\System32\drivers\newdriver.sys"),
        event(27, "task", "create", target=r"\Microsoft\Windows\UpdateOrchestrator\Schedule Work"),
        event(28, "file", "create", pid=600, name="svchost", target=patch), process(29, 820, 600, "AM_Delta_Patch_1.443.exe", patch),
        event(31, "network", "connect", pid=820, name="AM_Delta_Patch_1.443", dst_ip="203.0.113.81", dst_port=443, protocol="tcp"),
        event(33, "file", "delete", pid=600, name="svchost", target=patch),
        process(30, 830, 750, "OneDrive.exe", onedrive, target=f'"{onedrive}" /background'),
        event(31, "network", "connect", pid=830, name="OneDrive", dst_ip="203.0.113.82", dst_port=443, protocol="tcp"),
        process(32, 840, 600, "MicrosoftEdgeUpdate.exe", r"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe"),
        event(33, "file", "create", pid=840, name="MicrosoftEdgeUpdate", target=edge_temp), process(34, 850, 840, "MicrosoftEdgeUpdate.exe", edge_temp),
        event(35, "registry", "modify", pid=600, name="svchost", target=r"HKCU\Software\Classes\AppX9kvz\shell\open\command", detail='{"value_name":"DelegateExecute"}'),
    ]


def test_windows_update_and_service_records_raise_nothing():
    _id, result = result_for("noise-update", idle_windows() + update_night())
    assert [(item.rule_id, item.process_name, item.target) for item in result.findings] == []
    assert result.verdict.score == 0 and result.root_process is None and result.story.steps == []
    # Kept with a reason instead of dropped.
    reasons = {item.rule_id for item in result.suppressed_findings if "Windows" in (item.suppressed_reason or "")}
    assert {"EXISTING_EXECUTABLE_MODIFIED", "REG_PERSISTENCE", "SERVICE_CREATED", "TASK_CREATED", "FILE_DROP_EXECUTED"} <= reasons


def test_the_same_records_stay_visible_when_a_sample_could_have_caused_them():
    sample = r"C:\Users\lab\Downloads\sample.exe"
    key = r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\helper"
    rows = idle_windows() + [
        process(10, 1000, 750, "sample.exe", sample, NO_EMBEDDED),
        event(11, "registry", "create", pid=500, name="services", target=key), event(11.1, "registry", "modify", pid=500, name="services", target=key, detail='{"value_name":"ImagePath"}'),
        event(11.2, "service", "create", target=r"C:\Users\lab\AppData\Roaming\helper.exe"),
        event(12, "task", "create", target=r"\Microsoft\Windows\helper"),
    ]
    _id, result = result_for("noise-sample-service", rows)
    assert {"REG_PERSISTENCE", "SERVICE_CREATED", "TASK_CREATED"} <= {item.rule_id for item in result.findings}


def test_onedrive_look_alikes_are_not_excused():
    path = r"C:\Users\lab\AppData\Local\Microsoft\OneDrive\OneDrive.exe"
    for index, (where, detail) in enumerate(((path, NO_EMBEDDED), (path, None), (r"C:\Users\lab\AppData\Roaming\OneDrive.exe", MICROSOFT))):
        _id, result = result_for(f"noise-onedrive-{index}", idle_windows() + [process(10, 1000, 750, "OneDrive.exe", where, detail)])
        assert not profiles(result)[1000].windows_normal
        assert "PROC_APPDATA_EXEC" in {item.rule_id for item in result.findings}


ONEDRIVE = r"C:\Users\lab\AppData\Local\Microsoft\OneDrive\OneDrive.exe"


def onedrive_with(library: str, *before) -> set[str]:
    rows = idle_windows() + [*before, process(10, 1000, 750, "OneDrive.exe", ONEDRIVE), event(11, "image", "load", pid=1000, name="OneDrive", target=library)]
    _id, result = result_for("noise-onedrive-library", rows)
    return {item.rule_id for item in result.findings}


def test_onedrive_may_load_its_own_libraries_but_not_planted_ones():
    own = r"C:\Users\lab\AppData\Local\Microsoft\OneDrive\26.1.0.1\FileSyncClient.dll"  # seen in a real Windows 11
    assert not onedrive_with(own)
    assert "PROC_APPDATA_EXEC" in onedrive_with(r"C:\Users\lab\AppData\Local\Temp\version.dll")
    planted = r"C:\Users\lab\AppData\Local\Microsoft\OneDrive\version.dll"
    assert "PROC_APPDATA_EXEC" in onedrive_with(planted, event(9, "file", "create", pid=750, name="explorer", target=planted))


def test_store_app_registration_is_quiet_even_while_a_sample_runs():
    sample = process(10, 1000, 750, "sample.exe", r"C:\Users\lab\Downloads\sample.exe", NO_EMBEDDED)
    def written(key: str, pid: int, name: str) -> set[str]:
        row = event(12, "registry", "modify", pid=pid, name=name, target=rf"\REGISTRY\USER\S-1-5-21-1-2-3-1000_CLASSES\{key}\SHELL\OPEN\COMMAND", detail='{"value_name":"DelegateExecute"}')
        _id, result = result_for("noise-appx", idle_windows() + [sample, row])
        return {item.rule_id for item in result.findings if item.process_pid == pid}
    store = "APPXWS790R9W5RBB9W3P8P4QB2N97S5H6PC3"
    assert "REG_PERSISTENCE" not in written(store, 600, "svchost")
    assert "REG_PERSISTENCE" in written(store, 1000, "sample")
    assert "REG_PERSISTENCE" in written("txtfile", 600, "svchost")


def test_kernel_threads_in_memory_compression_are_not_injection():
    def thread(target: int, name: str): return event(12, "injection", "remote_thread", pid=1000, name="sample.exe", target=name, detail=json.dumps({"target_pid": target, "target_image": name}))
    compression = event(.2, "process", "create", pid=90, ppid=4, name="MemCompression", path="MemCompression")
    sample = process(10, 1000, 750, "sample.exe", r"C:\Users\lab\Downloads\sample.exe", NO_EMBEDDED)
    def found(*rows) -> set[str]:
        _id, result = result_for("noise-memcompression", idle_windows() + [compression, sample, *rows])
        return {item.rule_id for item in result.findings}
    assert "SYSMON_REMOTE_THREAD" not in found(thread(90, "MemCompression"))
    assert "SYSMON_REMOTE_THREAD" in found(thread(750, "explorer.exe"))
    # The name alone excuses nothing: this one was started by the sample from a real file.
    fake = process(11, 95, 1000, "MemCompression", r"C:\Users\lab\MemCompression", NO_EMBEDDED)
    assert "SYSMON_REMOTE_THREAD" in found(fake, thread(95, "MemCompression"))


def test_opening_a_run_key_is_not_an_autostart_entry():
    key = r"\REGISTRY\MACHINE\Software\Microsoft\Windows\CurrentVersion\Run"
    sample = process(10, 1000, 750, "sample.exe", r"C:\Users\lab\Downloads\sample.exe", NO_EMBEDDED)
    opened = [event(12, category, "create", pid=1000, name="sample", target=key, detail='{"value_name":"","etw_event":"Registry/Create"}') for category in ("registry", "persistence")]
    _id, result = result_for("noise-run-opened", idle_windows() + [sample, *opened])
    assert "REG_PERSISTENCE" not in {item.rule_id for item in result.findings}
    written = event(13, "registry", "modify", pid=1000, name="sample", target=key, detail='{"value_name":"x","etw_event":"Registry/SetValue"}')
    _id, result = result_for("noise-run-written", idle_windows() + [sample, *opened, written])
    assert "REG_PERSISTENCE" in {item.rule_id for item in result.findings}


def test_the_powershell_policy_probe_is_not_a_dropped_script():
    temp = r"C:\Users\lab\AppData\Local\Temp"
    probe = rf"{temp}\__PSScriptPolicyTest_54aev4et.en5.ps1"
    shell = process(10, 1000, 750, "powershell.exe", rf"{SYSTEM32}\WindowsPowerShell\v1.0\powershell.exe", target="powershell -NoProfile")
    _id, result = result_for("noise-policy-probe", idle_windows() + [shell, event(11, "file", "create", pid=1000, name="powershell", target=probe)])
    assert not {"FILE_TEMP_DROP", "SCRIPT_CREATED"} & {item.rule_id for item in result.findings}
    # The random name can look like a picture that is really a script.
    _id, result = result_for("noise-policy-probe-picture", idle_windows() + [shell, event(11, "file", "create", pid=1000, name="powershell", target=rf"{temp}\__PSScriptPolicyTest_1ofhmm0t.png.ps1")])
    assert not {"FILE_TEMP_DROP", "SCRIPT_CREATED", "DOUBLE_EXTENSION_FILE"} & {item.rule_id for item in result.findings}
    # Any other script, or one with this name that is then run, stays visible.
    _id, result = result_for("noise-real-script", idle_windows() + [shell, event(11, "file", "create", pid=1000, name="powershell", target=rf"{temp}\stage.ps1")])
    assert "SCRIPT_CREATED" in {item.rule_id for item in result.findings}
    runs = process(12, 1001, 1000, "powershell.exe", rf"{SYSTEM32}\WindowsPowerShell\v1.0\powershell.exe", target=f"powershell -File {probe}")
    _id, result = result_for("noise-probe-run", idle_windows() + [shell, event(11, "file", "create", pid=1000, name="powershell", target=probe), runs])
    assert "SCRIPT_CREATED" in {item.rule_id for item in result.findings}


def test_windows_security_registers_its_own_link():
    rows = idle_windows() + [process(9, 1000, 750, "sample.exe", r"C:\Users\lab\Downloads\sample.exe", NO_EMBEDDED), process(10, 900, 500, "SecurityHealthService.exe")]
    def write(at, pid, name, key): return event(at, "registry", "modify", pid=pid, name=name, target=rf"\REGISTRY\MACHINE\SOFTWARE\Classes\{key}\Shell\Open\Command", detail='{"value_name":"","etw_event":"Registry/SetValue"}')
    _id, result = result_for("noise-security-link", rows + [write(11, 900, "SecurityHealthService", "WdMam")])
    assert "REG_PERSISTENCE" not in {item.rule_id for item in result.findings}
    for pid, name, key in ((900, "SecurityHealthService", "txtfile"), (1000, "sample", "WdMam")):
        _id, result = result_for(f"noise-security-link-{pid}-{key}", rows + [write(11, pid, name, key)])
        assert "REG_PERSISTENCE" in {item.rule_id for item in result.findings}


def test_store_app_links_are_housekeeping_only_for_microsoft_apps():
    links = r"C:\Users\lab\AppData\Local\Microsoft\WindowsApps"
    rows = idle_windows() + [process(9, 1000, 750, "sample.exe", r"C:\Users\lab\Downloads\sample.exe", NO_EMBEDDED)]
    def link(package, pid=600, name="svchost"): return [event(11, "file", "create", pid=pid, name=name, target=path) for path in (rf"{links}\olk.exe", rf"{links}\{package}\olk.exe")]
    def drops(name, extra):
        _id, result = result_for(name, rows + extra)
        return {item.rule_id for item in result.findings} & {"FILE_APPDATA_DROP", "EXISTING_EXECUTABLE_MODIFIED"}
    backup = event(12, "file", "write", pid=600, name="svchost", target=rf"{links}\Backup\Microsoft.OutlookForWindows_8wekyb3d8bbwe\olk.exe")
    assert not drops("noise-store-link", [*link("Microsoft.OutlookForWindows_8wekyb3d8bbwe"), backup])
    assert drops("noise-store-foreign", link("Someone.Else_abcdefghjkmnp"))
    assert drops("noise-store-sample", link("Microsoft.OutlookForWindows_8wekyb3d8bbwe", 1000, "sample"))

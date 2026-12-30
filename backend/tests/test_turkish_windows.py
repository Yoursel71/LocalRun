"""Rules must not depend on the language of Windows. On disk Windows keeps English folder
names; what changes are OneDrive's folders, account names, tool output, and letter case."""
from __future__ import annotations

import pytest

from test_behaviors import command, rules, run, sample
from test_detection import event
from test_windows_noise import NO_EMBEDDED, idle_windows, process

HOME = r"C:\Users\Işıl Çağrı"


def turkish(rows):
    """The same capture from a user profile with Turkish letters."""
    for row in rows:
        for field in ("process_path", "target"):
            if value := getattr(row, field):
                setattr(row, field, value.replace(r"C:\Users\lab", HOME).replace(r"C:\Users\analyst", HOME))
    return rows


def test_an_idle_turkish_windows_is_quiet():
    result = run("idle-turkish", turkish(idle_windows()))
    assert result.verdict.score == 0 and not result.findings


@pytest.mark.parametrize("folders", [
    ("OneDrive\\Belgeler", "OneDrive\\Masaüstü", "OneDrive\\Resimler"),
    ("OneDrive - Örnek Şirketi\\Belgeler", "OneDrive - Örnek Şirketi\\Masaüstü", "Documents"),
])
def test_ransomware_in_localized_onedrive_folders(folders):
    image = HOME + r"\AppData\Local\Temp\crypt.exe"
    rows = [event(0, "process", "create", pid=1600, ppid=50, name="crypt.exe", path=image)]
    rows += [event(1 + i * .5, "file", "rename", pid=1600, name="crypt.exe", target=rf"{HOME}\{folders[i % 3]}\dosya{i}.docx.kilitli") for i in range(24)]
    assert {"MASS_FILE_MODIFICATION", "EXTENSION_FUNNELING"} <= rules(run("ransomware-turkish", rows))


def test_onedrives_own_program_folder_is_not_user_content():
    from localrun.detection.rules import _is_user_content_path
    assert not _is_user_content_path(HOME.lower() + r"\appdata\local\microsoft\onedrive\logs\a.log")
    assert _is_user_content_path(HOME.lower() + "\\onedrive\\belgeler\\a.docx")


def test_startup_folder_and_run_key_with_turkish_names():
    startup = HOME + r"\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\GÜNCELLEYİCİ.exe"
    found = run("startup-turkish", sample(event(12, "file", "create", pid=1000, name="sample", target=startup)))
    assert "STARTUP_FOLDER_DROP" in rules(found)
    line = rf'reg.exe ADD "HKCU\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\RUN" /v İşlem /t REG_SZ /d "{HOME}\AppData\Roaming\İŞLEM.exe" /f'
    assert "REG_TOOL_RUNKEY" in rules(run("runkey-turkish", sample(command(line))))


def test_a_new_account_with_turkish_letters():
    found = rules(run("account-turkish", sample(command("net.exe user Gizliİşçi Parola1! /add"))))
    assert "USER_ACCOUNT_CREATED" in found


def test_a_program_beside_the_user_keeps_its_verdict_in_any_language():
    path = HOME + r"\Downloads\Fatura İndir.exe"
    rows = idle_windows() + [process(10, 1000, 750, "Fatura İndir.exe", path, NO_EMBEDDED), process(11, 1100, 1000, "powershell.exe", target="powershell.exe -c Set-MpPreference -DisableRealtimeMonitoring $true")]
    result = run("defender-turkish", rows)
    assert "DEFENDER_DISABLED" in rules(result) and result.root_process["pid"] == 1000

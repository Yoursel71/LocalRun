"""MITRE ATT&CK mapping for detection rules.

IDs, names, and tactics were checked against Enterprise ATT&CK 20.2, which splits
the former Defense Evasion tactic into Stealth and Defense Impairment.

ATT&CK lists several tactics for many techniques. Each technique here carries only
the tactic its rule actually observes, so the matrix never claims, for example,
privilege escalation because a Run key was written.
"""
from __future__ import annotations

from dataclasses import dataclass

# Kill-chain order, as shown in the Enterprise matrix.
TACTICS: tuple[tuple[str, str], ...] = (
    ("TA0001", "Initial Access"), ("TA0002", "Execution"), ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"), ("TA0005", "Stealth"), ("TA0112", "Defense Impairment"),
    ("TA0006", "Credential Access"), ("TA0007", "Discovery"), ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"), ("TA0011", "Command and Control"), ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
)
_TACTIC_IDS = {name: tactic_id for tactic_id, name in TACTICS}


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str

    @property
    def tactic_id(self) -> str:
        return _TACTIC_IDS[self.tactic]

    def as_dict(self) -> dict[str, str]:
        return {"id": self.id, "name": self.name, "tactic": self.tactic, "tactic_id": self.tactic_id}


TECHNIQUES: dict[str, Technique] = {item.id: item for item in (
    Technique("T1204.002", "Malicious File", "Execution"),
    Technique("T1059", "Command and Scripting Interpreter", "Execution"),
    Technique("T1059.001", "PowerShell", "Execution"),
    Technique("T1059.003", "Windows Command Shell", "Execution"),
    Technique("T1059.005", "Visual Basic", "Execution"),
    Technique("T1059.007", "JavaScript", "Execution"),
    Technique("T1569.002", "Service Execution", "Execution"),
    Technique("T1547.001", "Registry Run Keys / Startup Folder", "Persistence"),
    Technique("T1547.004", "Winlogon Helper DLL", "Persistence"),
    Technique("T1543.003", "Windows Service", "Persistence"),
    Technique("T1053.005", "Scheduled Task", "Persistence"),
    Technique("T1546.001", "Change Default File Association", "Persistence"),
    Technique("T1546.010", "AppInit DLLs", "Persistence"),
    Technique("T1546.012", "Image File Execution Options Injection", "Persistence"),
    Technique("T1554", "Compromise Host Software Binary", "Persistence"),
    Technique("T1136.001", "Local Account", "Persistence"),
    Technique("T1546.003", "Windows Management Instrumentation Event Subscription", "Persistence"),
    Technique("T1548.002", "Bypass User Account Control", "Privilege Escalation"),
    Technique("T1027.010", "Command Obfuscation", "Stealth"),
    Technique("T1036.005", "Match Legitimate Resource Name or Location", "Stealth"),
    Technique("T1036.007", "Double File Extension", "Stealth"),
    Technique("T1055", "Process Injection", "Stealth"),
    Technique("T1055.012", "Process Hollowing", "Stealth"),
    Technique("T1070.004", "File Deletion", "Stealth"),
    Technique("T1140", "Deobfuscate/Decode Files or Information", "Stealth"),
    Technique("T1218.005", "Mshta", "Stealth"),
    Technique("T1218.010", "Regsvr32", "Stealth"),
    Technique("T1218.011", "Rundll32", "Stealth"),
    Technique("T1564.001", "Hidden Files and Directories", "Stealth"),
    Technique("T1564.002", "Hidden Users", "Stealth"),
    Technique("T1564.003", "Hidden Window", "Stealth"),
    Technique("T1685", "Disable or Modify Tools", "Defense Impairment"),
    Technique("T1685.005", "Clear Windows Event Logs", "Defense Impairment"),
    Technique("T1686.003", "Windows Host Firewall", "Defense Impairment"),
    Technique("T1003.001", "LSASS Memory", "Credential Access"),
    Technique("T1003.002", "Security Account Manager", "Credential Access"),
    Technique("T1528", "Steal Application Access Token", "Credential Access"),
    Technique("T1552.001", "Credentials In Files", "Credential Access"),
    Technique("T1539", "Steal Web Session Cookie", "Credential Access"),
    Technique("T1555.003", "Credentials from Web Browsers", "Credential Access"),
    Technique("T1016", "System Network Configuration Discovery", "Discovery"),
    Technique("T1018", "Remote System Discovery", "Discovery"),
    Technique("T1033", "System Owner/User Discovery", "Discovery"),
    Technique("T1049", "System Network Connections Discovery", "Discovery"),
    Technique("T1057", "Process Discovery", "Discovery"),
    Technique("T1069.001", "Local Groups", "Discovery"),
    Technique("T1082", "System Information Discovery", "Discovery"),
    Technique("T1087.001", "Local Account", "Discovery"),
    Technique("T1482", "Domain Trust Discovery", "Discovery"),
    Technique("T1005", "Data from Local System", "Collection"),
    Technique("T1080", "Taint Shared Content", "Lateral Movement"),
    Technique("T1091", "Replication Through Removable Media", "Lateral Movement"),
    Technique("T1071", "Application Layer Protocol", "Command and Control"),
    Technique("T1071.004", "DNS", "Command and Control"),
    Technique("T1105", "Ingress Tool Transfer", "Command and Control"),
    Technique("T1102", "Web Service", "Command and Control"),
    Technique("T1219.002", "Remote Desktop Software", "Command and Control"),
    Technique("T1572", "Protocol Tunneling", "Command and Control"),
    Technique("T1571", "Non-Standard Port", "Command and Control"),
    Technique("T1486", "Data Encrypted for Impact", "Impact"),
    Technique("T1490", "Inhibit System Recovery", "Impact"),
)}

# Every rule is listed. An empty tuple is a decision, not an omission: the
# observation alone (a dropped file, a new hash) does not match any technique, and
# naming one would claim more than the telemetry shows. CRED_STORE_ACCESS_THEN_EGRESS
# is deliberately not mapped to Exfiltration: the content sent is never observed.
RULE_TECHNIQUES: dict[str, tuple[str, ...]] = {
    "PROC_TEMP_EXEC": ("T1204.002",),
    "PROC_APPDATA_EXEC": ("T1204.002",),
    "PROC_USER_WRITABLE_EXEC": ("T1204.002",),
    "UNSIGNED_USER_EXEC": ("T1204.002",),
    "FILE_DROP_EXECUTED": ("T1204.002",),
    "FILE_RENAME_EXECUTED": ("T1204.002",),
    "SYSTEM_NAME_MASQUERADE": ("T1036.005",),
    "DOWNLOAD_DROP_EXECUTE": ("T1105", "T1204.002"),
    "POWERSHELL_ENCODED": ("T1059.001", "T1027.010"),
    "POWERSHELL_OBFUSCATED": ("T1059.001", "T1027.010"),
    "POWERSHELL_HIDDEN": ("T1059.001", "T1564.003"),
    "ATTRIB_HIDE": ("T1564.001",),
    "DOWNLOAD_TOOL_EXEC": ("T1105",),
    "SHADOW_COPY_DELETE": ("T1490",),
    "REG_TOOL_RUNKEY": ("T1547.001",),
    "LOLBIN_MSHTA": ("T1218.005",),
    "LOLBIN_REGSVR32": ("T1218.010",),
    "LOLBIN_RUNDLL32": ("T1218.011",),
    "SCRIPT_HOST_EXEC": ("T1059.005",),
    "CMD_CHAINING": ("T1059.003",),
    "OFFICE_SHELL_CHILD": ("T1059",),
    "BROWSER_SHELL_CHILD": ("T1059",),
    "SERVICE_INTERACTIVE_CHILD": ("T1569.002",),
    "NETWORK_PROCESS_SHELL_CHILD": ("T1059",),
    "RECURRING_NETWORK_COMMAND_PATTERN": ("T1059",),
    "FILE_TEMP_DROP": (),
    "FILE_TEMP_DLL": (),
    "FILE_TEMP_RUNTIME_DLL": (),
    "FILE_APPDATA_DROP": (),
    "SCRIPT_CREATED": (),
    "NEW_EXEC_HASH": (),
    "EXECUTABLE_QUICK_DELETE": ("T1070.004",),
    "REG_PERSISTENCE": ("T1547.001",),  # refined by persistence_technique()
    "SERVICE_CREATED": ("T1543.003",),
    "TASK_CREATED": ("T1053.005",),
    "UNCOMMON_DEST_PORT": ("T1571",),
    "FIRST_SEEN_DESTINATION": (),
    "USER_WRITABLE_NETWORK": ("T1071",),
    "PROCESS_QUICK_NETWORK": ("T1071",),
    "DROPPED_EXEC_NETWORK": ("T1071",),
    "DNS_NETWORK_CORRELATION": ("T1071",),
    "REGULAR_BEACON_INTERVAL": ("T1071",),
    "REPEATED_DNS": ("T1071.004",),
    "CRED_BROWSER_STORE_ACCESS": ("T1555.003",),  # cookies are refined to T1539
    "CRED_DPAPI_MASTERKEY_ACCESS": ("T1555.003",),
    "CRED_MULTI_BROWSER_ENUM": ("T1555.003",),
    "CRED_STORE_ACCESS_THEN_EGRESS": ("T1071",),
    "SYSMON_REMOTE_THREAD": ("T1055",),
    "SYSMON_PROCESS_ACCESS_SENSITIVE": ("T1055",),  # lsass is refined to T1003.001
    "SELF_REPLICATION": (),
    "REMOVABLE_DRIVE_WRITE": ("T1091",),
    "AUTORUN_INF_DROP": ("T1091",),
    "NETWORK_SHARE_SPREAD": ("T1080",),
    "EXISTING_EXECUTABLE_MODIFIED": ("T1554",),
    "MASS_FILE_MODIFICATION": ("T1486",),
    "EXTENSION_FUNNELING": ("T1486",),
    "HIGH_ENTROPY_REWRITE": ("T1486",),
    "RANSOM_NOTE_DROPPED": ("T1486",),
    "DEFENDER_DISABLED": ("T1685",),
    "DEFENDER_EXCLUSION": ("T1685",),
    "FIREWALL_DISABLED": ("T1686.003",),
    "EVENT_LOG_CLEARED": ("T1685.005",),
    "RECOVERY_DISABLED": ("T1490",),
    "UAC_BYPASS_REGISTRY": ("T1548.002",),
    "UAC_BYPASS_LAUNCH": ("T1548.002",),
    "LSASS_DUMP": ("T1003.001",),
    "SAM_HIVE_ACCESS": ("T1003.002",),
    # The app decides: a Discord token is T1528, session files are T1552.001.
    "APP_SESSION_ACCESS": ("T1552.001",),
    "WALLET_ACCESS": ("T1005",),
    "DISCOVERY_BURST": ("T1082",),  # refined to one technique per command seen
    "STARTUP_FOLDER_DROP": ("T1547.001",),
    "WMI_PERSISTENCE": ("T1546.003",),
    "USER_ACCOUNT_CREATED": ("T1136.001",),
    "USER_ACCOUNT_HIDDEN": ("T1564.002",),
    "REMOTE_ACCESS_TOOL_INSTALLED": ("T1219.002",),
    # Not Exfiltration Over Webhook (T1567.004): only the host is recorded, not the content.
    "WEB_SERVICE_CONTACT": ("T1102",),
    "DOUBLE_EXTENSION_EXEC": ("T1036.007", "T1204.002"),
    "DOUBLE_EXTENSION_FILE": ("T1036.007",),
    "PROCESS_TAMPERING": ("T1055.012",),
    "YARA_MATCH": (),  # a rule may name techniques in its own metadata
}

_PERSISTENCE_TECHNIQUES = {
    "Run/RunOnce value": "T1547.001",
    "Explorer policy Run value": "T1547.001",
    "Winlogon startup value": "T1547.004",
    "Service executable value": "T1543.003",
    "Image File Execution Options debugger": "T1546.012",
    "AppInit DLLs value": "T1546.010",
    "Shell open command": "T1546.001",
}


def persistence_technique(kind: str | None) -> str:
    return _PERSISTENCE_TECHNIQUES.get(kind or "", "T1547.001")

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any

from .models import BehaviorChain, Finding, ProcessRisk
from .scoring import bounded_score

# Maps a rule to the behavioral categories it is evidence for. A rule may belong to
# more than one category. Deliberately does not attempt family attribution (e.g.
# "RedLine") -- only the behavioral categories this brief scopes for.
RULE_CATEGORIES: dict[str, tuple[str, ...]] = {
    "CRED_BROWSER_STORE_ACCESS": ("stealer",),
    "CRED_DPAPI_MASTERKEY_ACCESS": ("stealer",),
    "CRED_MULTI_BROWSER_ENUM": ("stealer",),
    "CRED_STORE_ACCESS_THEN_EGRESS": ("stealer",),
    "APP_SESSION_ACCESS": ("stealer",),
    "WALLET_ACCESS": ("stealer",),
    "SAM_HIVE_ACCESS": ("stealer",),
    "LSASS_DUMP": ("stealer",),
    "REMOTE_ACCESS_TOOL_INSTALLED": ("rat",),
    "RECOVERY_DISABLED": ("ransomware",),
    "NETWORK_PROCESS_SHELL_CHILD": ("rat",),
    "RECURRING_NETWORK_COMMAND_PATTERN": ("rat",),
    "REGULAR_BEACON_INTERVAL": ("rat",),
    "SYSMON_REMOTE_THREAD": ("rat",),
    "SYSMON_PROCESS_ACCESS_SENSITIVE": ("rat",),
    "SELF_REPLICATION": ("worm",),
    "REMOVABLE_DRIVE_WRITE": ("worm",),
    "NETWORK_SHARE_SPREAD": ("worm",),
    "AUTORUN_INF_DROP": ("worm",),
    "EXISTING_EXECUTABLE_MODIFIED": ("worm",),
    "SHADOW_COPY_DELETE": ("ransomware",),
    "MASS_FILE_MODIFICATION": ("ransomware",),
    "EXTENSION_FUNNELING": ("ransomware",),
    "HIGH_ENTROPY_REWRITE": ("ransomware",),
    "RANSOM_NOTE_DROPPED": ("ransomware",),
    "DOWNLOAD_DROP_EXECUTE": ("trojan_downloader",),
    "DOWNLOAD_TOOL_EXEC": ("trojan_downloader",),
    "LOLBIN_MSHTA": ("trojan_downloader",),
    "LOLBIN_REGSVR32": ("trojan_downloader",),
    "LOLBIN_RUNDLL32": ("trojan_downloader",),
}
# Below this atomic finding score, an un-chained finding is too weak on its own to
# register a category signal -- it still counts once corroborated into a chain.
MIN_UNCHAINED_FINDING_SCORE = 10


@dataclass(frozen=True)
class CategorySignal:
    category: str  # "rat" | "worm" | "ransomware" | "stealer" | "trojan_downloader"
    confidence: int  # 0-100
    contributing_chains: tuple[str, ...] = field(default_factory=tuple)
    contributing_rules: tuple[str, ...] = field(default_factory=tuple)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def classify_categories(
    chains: list[BehaviorChain], findings: list[Finding], process_risks: list[ProcessRisk]
) -> list[CategorySignal]:
    """Independent per-category confidence signals, never a single is_virus verdict.

    Real samples trigger several categories at once (Kaspersky's own naming is
    compound -- Trojan-Ransom, Trojan-Spy -- for exactly this reason), so this
    returns one CategorySignal per category actually touched, not a single label.
    Confidence is computed with the same probability-style diminishing-returns
    combination process risk uses (scoring.bounded_score), over *chains* -- the
    corroborated unit -- so noise from one disconnected atomic rule cannot alone
    drive a high-confidence category claim the way corroborated behavior can.
    """
    finding_by_id = {item.id: item for item in findings}
    points_by_category: dict[str, list[int]] = defaultdict(list)
    rules_by_category: dict[str, set[str]] = defaultdict(set)
    chains_by_category: dict[str, set[str]] = defaultdict(set)
    chained_finding_ids: set[str] = set()

    for chain in chains:
        touched: dict[str, set[str]] = defaultdict(set)
        for finding_id in chain.findings:
            chained_finding_ids.add(finding_id)
            item = finding_by_id.get(finding_id)
            if not item:
                continue
            for category in RULE_CATEGORIES.get(item.rule_id, ()):
                touched[category].add(item.rule_id)
        for category, rule_ids in touched.items():
            points_by_category[category].append(chain.score)
            rules_by_category[category] |= rule_ids
            chains_by_category[category].add(chain.chain_id)

    # A single strong, category-defining rule (e.g. SELF_REPLICATION) is decisive on
    # its own and should not require a same-process second category to form a chain
    # before it can register -- only unchained findings are considered here so
    # already-corroborated evidence is not double-counted.
    for item in findings:
        if item.id in chained_finding_ids or item.score < MIN_UNCHAINED_FINDING_SCORE:
            continue
        for category in RULE_CATEGORIES.get(item.rule_id, ()):
            points_by_category[category].append(item.score)
            rules_by_category[category].add(item.rule_id)

    signals = [
        CategorySignal(
            category=category,
            confidence=bounded_score(points),
            contributing_chains=tuple(sorted(chains_by_category.get(category, ()))),
            contributing_rules=tuple(sorted(rules_by_category[category])),
        )
        for category, points in points_by_category.items()
        if points
    ]
    return sorted(signals, key=lambda item: -item.confidence)

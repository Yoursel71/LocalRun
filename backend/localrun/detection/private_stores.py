"""Files where chat apps, Steam, crypto wallets, and Windows keep sign-in data.

Only a path decides what a file is. Its owner may open it: that needs the owner's
process name *and* an image path in the owner's own folder, so a sample that merely
calls itself discord.exe is still reported.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class PrivateStore:
    kind: str  # "app" | "wallet" | "hive"
    label: str
    pattern: re.Pattern[str]
    owners: frozenset[str]  # process names without .exe
    owner_folder: str  # must appear in the owner's image path
    technique: str


def _store(kind: str, label: str, pattern: str, owners: str, folder: str, technique: str) -> PrivateStore:
    return PrivateStore(kind, label, re.compile(pattern), frozenset(owners.split()), folder, technique)


_BROWSERS = "chrome msedge brave opera vivaldi chromium"
_EXTENSION_WALLETS = {
    "nkbihfbeogaeaoehlefnkodbefgpgknn": "MetaMask", "ejbalbakoplchlghecdalmeeeajnimhm": "MetaMask",
    "bfnaelmomeimhlpmgjnjophhpkkoljpa": "Phantom", "hnfanknocfeofbddgcijnmhnfnkdnaad": "Coinbase Wallet",
    "ibnejdfjmmkpcnlpebklmnkoeoihofec": "TronLink", "fhbohimaelbohpjbbldcngcnapndodjp": "Binance Wallet",
}
STORES: tuple[PrivateStore, ...] = (
    _store("app", "Discord", r"\\discord(?:canary|ptb)?\\(?:local storage\\leveldb|session storage|local state$|(?:network\\)?cookies$)", "discord discordcanary discordptb", "\\discord", "T1528"),
    _store("app", "Telegram", r"\\telegram desktop\\tdata(?:\\|$)|\\tdata\\key_datas?$", "telegram updater", "\\telegram", "T1552.001"),
    _store("app", "Steam", r"\\steam\\(?:config\\(?:loginusers|config)\.vdf|local\.vdf|ssfn\d+)$", "steam steamwebhelper steamservice gameoverlayui steamerrorreporter", "\\steam", "T1552.001"),
    _store("wallet", "Exodus", r"\\exodus\\exodus\.wallet(?:\\|$)", "exodus", "\\exodus", "T1005"),
    _store("wallet", "Electrum", r"\\electrum[^\\]*\\wallets(?:\\|$)", "electrum", "\\electrum", "T1005"),
    _store("wallet", "Ethereum", r"\\ethereum\\keystore(?:\\|$)", "geth mist", "\\", "T1005"),
    _store("wallet", "Atomic Wallet", r"\\atomic\\local storage\\leveldb", "atomic atomicwallet", "\\atomic", "T1005"),
    _store("wallet", "Coinomi", r"\\coinomi\\coinomi\\wallets(?:\\|$)", "coinomi", "\\coinomi", "T1005"),
    _store("wallet", "Bitcoin", r"\\(?:bitcoin|litecoin|dogecoin|dash|dashcore)\\(?:.*\\)?wallet\.dat$", "bitcoin-qt bitcoind litecoin-qt litecoind dogecoin-qt dogecoind dash-qt dashd", "\\", "T1005"),
    *(_store("wallet", name, rf"\\local extension settings\\{extension}(?:\\|$)", _BROWSERS, "\\", "T1005") for extension, name in _EXTENSION_WALLETS.items()),
    _store("hive", "SAM", r"\\system32\\config\\(?:regback\\)?sam$", "", "\\", "T1003.002"),
    _store("hive", "SECURITY", r"\\system32\\config\\(?:regback\\)?security$", "", "\\", "T1003.002"),
    _store("hive", "SYSTEM", r"\\system32\\config\\(?:regback\\)?system$", "", "\\", "T1003.002"),
)


def private_store(path: str | None) -> PrivateStore | None:
    value = (path or "").replace("/", "\\").lower()
    return next((store for store in STORES if store.pattern.search(value)), None) if "\\" in value else None


def is_owner(store: PrivateStore, name: str, image_path: str | None) -> bool:
    """``name`` is lower case without .exe. An unknown image path is not held against the owner."""
    if name not in store.owners:
        return False
    path = (image_path or "").replace("/", "\\").lower()
    return "\\" not in path or store.owner_folder in path.rpartition("\\")[0] + "\\"

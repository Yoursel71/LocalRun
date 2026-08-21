from __future__ import annotations

import hashlib
import os
from pathlib import Path
from threading import Lock
from typing import Any

try:
    import yara  # type: ignore
except ImportError:  # Optional defensive scanner.
    yara = None


class YaraEngine:
    def __init__(self, external_rule_dir: str | Path | None = None) -> None:
        self.rule_dirs = [Path(__file__).with_name("rules")]
        configured = external_rule_dir or os.getenv("LOCALRUN_YARA_RULE_DIR")
        if configured: self.rule_dirs.append(Path(configured))
        self.rules: list[tuple[str, Any]] = []
        self.errors: list[dict[str, str]] = []
        self._cache: dict[str, list[dict[str, Any]]] = {}
        self._lock = Lock()
        self._load()

    def _load(self) -> None:
        if yara is None:
            self.errors.append({"file": "yara-python", "error": "yara-python is not installed; YARA scanning is disabled"})
            return
        for directory in self.rule_dirs:
            if not directory.is_dir():
                if directory != self.rule_dirs[0]: self.errors.append({"file": str(directory), "error": "rule directory does not exist"})
                continue
            for path in sorted([*directory.glob("*.yar"), *directory.glob("*.yara")]):
                try:
                    self.rules.append((path.stem, yara.compile(filepath=str(path))))
                except Exception as exception:
                    self.errors.append({"file": str(path), "error": str(exception)})

    def status(self) -> dict[str, Any]:
        return {"available": yara is not None, "rules_loaded": len(self.rules), "compilation_errors": self.errors}

    def scan_file(self, path: str | Path, sha256: str | None = None) -> list[dict[str, Any]]:
        candidate = Path(path)
        if not self.rules or not candidate.is_file(): return []
        digest = sha256 or self._sha256(candidate)
        with self._lock:
            cached = self._cache.get(digest)
            if cached is not None: return cached
        matches: list[dict[str, Any]] = []
        for namespace, ruleset in self.rules:
            try:
                for match in ruleset.match(str(candidate), timeout=5):
                    meta = dict(match.meta)
                    severity = str(meta.get("severity", "medium")).lower()
                    score = {"info": 5, "low": 15, "medium": 35, "high": 65, "critical": 85}.get(severity, 35)
                    matches.append({
                        "rule": match.rule, "namespace": namespace, "tags": list(match.tags),
                        "meta": meta, "file": str(candidate), "sha256": digest,
                        "severity": severity, "score": score,
                    })
            except Exception as exception:
                self.errors.append({"file": str(candidate), "error": f"scan failed: {exception}"})
        with self._lock:
            if len(self._cache) >= 2048: self._cache.pop(next(iter(self._cache)))
            self._cache[digest] = matches
        return matches

    @staticmethod
    def _sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        return digest.hexdigest()


_engine: YaraEngine | None = None
_engine_lock = Lock()


def get_yara_engine() -> YaraEngine:
    global _engine
    with _engine_lock:
        if _engine is None: _engine = YaraEngine()
        return _engine

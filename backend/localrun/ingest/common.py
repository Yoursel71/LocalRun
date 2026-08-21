from __future__ import annotations

from datetime import datetime, timezone


def parse_timestamp(value: str) -> datetime:
    value = value.strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        for fmt in ("%m/%d/%Y %I:%M:%S.%f %p", "%H:%M:%S.%f", "%H:%M:%S"):
            try:
                parsed = datetime.strptime(value, fmt)
                break
            except ValueError:
                continue
        else:
            return datetime.now(timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def as_int(value: str | None) -> int | None:
    try:
        return int(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def parse_hashes(value: str | None) -> dict[str, str | None]:
    hashes = {"md5": None, "sha1": None, "sha256": None}
    for item in (value or "").split(","):
        if "=" not in item:
            continue
        key, digest = item.split("=", 1)
        key = key.strip().lower()
        if key in hashes:
            hashes[key] = digest.strip().lower()
    return hashes

"""Results file: load, save, severity levels and the plan of what to scan next."""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timedelta, timezone

from . import __version__
from .catalog import Target
from .fetch import LARGE_UPLOAD_LIMIT

SCHEMA_VERSION = 1
# status: scanned | pending | not_found | too_large | error
RETRY_STATUSES = ("pending", "error", "not_found")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def severity(malicious: int, suspicious: int) -> str:
    """Heuristic grade from the number of engines that flag the file.

    A single detection is common for harmless apps (generic heuristics), so it is
    "low". The grade informs the user; it is not a verdict.
    """
    flagged = malicious + suspicious
    if flagged == 0:
        return "clean"
    if flagged <= 2:
        return "low"
    if flagged <= 5:
        return "medium"
    return "high"


def load(path: str) -> dict:
    if not os.path.exists(path):
        return {"schemaVersion": SCHEMA_VERSION, "apps": []}
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict) or data.get("schemaVersion") != SCHEMA_VERSION:
        raise ValueError("unsupported results file")
    return data


def index(results: dict) -> dict[str, dict]:
    return {f"{e['package']}|{e['distribution']}": e for e in results.get("apps", [])}


def save(path: str, entries: dict[str, dict], catalog_generated_at: str, now: datetime, summary: dict | None = None) -> None:
    document = {
        "schemaVersion": SCHEMA_VERSION,
        "generatedAt": iso(now),
        "catalogGeneratedAt": catalog_generated_at,
        "tool": f"corefetch-scanner/{__version__}",
        "apps": [entries[k] for k in sorted(entries)],
    }
    if summary is not None:
        document["summary"] = summary
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(document, handle, ensure_ascii=False, indent=1, sort_keys=True)
        handle.write("\n")
    os.replace(tmp, path)


def matches(target: Target, entry: dict) -> bool:
    return (entry.get("fingerprint") == target.fingerprint
            and (not target.expected_sha256 or not entry.get("sha256")
                 or entry["sha256"].lower() == target.expected_sha256))


def plan(targets: list[Target], previous: dict[str, dict], now: datetime,
         rescan_days: int, upload: bool = True):
    """Prioritize existing pending reports, new releases, retryable failures, then old reports."""
    new, retry, pending, stale = [], [], [], []
    limit = now - timedelta(days=rescan_days) if rescan_days > 0 else None

    def due(old, hours):
        return old.get("checkedAt", "") <= iso(now - timedelta(hours=hours))

    for target in targets:
        old = previous.get(target.key)
        if old is None or not matches(target, old):
            new.append(target)
            continue
        state = old.get("status")
        if state == "pending":
            attempts = old.get("pollAttempts", 0)
            hours = min(24, 2 ** min(5, max(0, attempts))) if isinstance(attempts, int) else 1
            if due(old, hours):
                (pending if old.get("sha256") else retry).append(target)
        elif state == "too_large":
            # Revisit legacy 32 MB exclusions once large uploads are enabled.
            if upload and not old.get("sizeLimitExceeded") and 0 < old.get("apkSize", target.apk_size) <= LARGE_UPLOAD_LIMIT:
                retry.append(target)
            elif old.get("sha256") and due(old, 168):
                stale.append(target)
        elif state == "not_found":
            if old.get("uploadDeferred") or due(old, 24):
                (retry if upload or not old.get("sha256") else pending).append(target)
        elif state == "error":
            if due(old, 4):
                retry.append(target)
        elif state == "scanned" and limit and old.get("checkedAt", "") < iso(limit):
            stale.append(target)
    pending.sort(key=lambda t: previous[t.key].get("checkedAt", ""))
    retry.sort(key=lambda t: previous[t.key].get("checkedAt", ""))
    return new + retry, pending, stale

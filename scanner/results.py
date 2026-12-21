"""Results file: load, save, severity levels and the plan of what to scan next."""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timedelta, timezone

from . import __version__
from .catalog import Target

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


def save(path: str, entries: dict[str, dict], catalog_generated_at: str, now: datetime) -> None:
    document = {
        "schemaVersion": SCHEMA_VERSION,
        "generatedAt": iso(now),
        "catalogGeneratedAt": catalog_generated_at,
        "tool": f"corefetch-scanner/{__version__}",
        "apps": [entries[k] for k in sorted(entries)],
    }
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(document, handle, ensure_ascii=False, indent=1, sort_keys=True)
        handle.write("\n")
    os.replace(tmp, path)


def plan(targets: list[Target], previous: dict[str, dict], now: datetime, rescan_days: int):
    """Split work into: full (download + hash + lookup) and lookup (hash already known).

    Order: new or changed releases first, then entries waiting for analysis, then stale ones.
    """
    full, pending, stale = [], [], []
    limit = now - timedelta(days=rescan_days) if rescan_days > 0 else None
    for target in targets:
        old = previous.get(target.key)
        if old is None or old.get("fingerprint") != target.fingerprint:
            full.append(target)
        elif old.get("status") == "too_large":
            continue
        elif old.get("status") == "not_found" and old.get("sha256"):
            # Seen nowhere on VirusTotal and not uploaded: look again at most once a day.
            if old.get("checkedAt", "") < iso(now - timedelta(days=1)):
                pending.append(target)
        elif old.get("status") in RETRY_STATUSES:
            (pending if old.get("sha256") else full).append(target)
        elif limit and old.get("checkedAt", "") < iso(limit):
            stale.append(target)
    return full, pending, stale

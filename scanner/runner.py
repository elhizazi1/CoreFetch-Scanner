"""Orchestration: decide what to scan, scan it within the request budget, save progress."""
from __future__ import annotations

from . import fetch, results as res
from .catalog import Target
from .vt import QuotaExceeded, VirusTotal, VTError, parse_report

SAVE_EVERY = 20


def _base(target: Target) -> dict:
    return {
        "package": target.package,
        "distribution": target.distribution,
        "name": target.name,
        "repository": target.repository,
        "versionName": target.version_name,
        "releaseTag": target.release_tag,
        "apkUrl": target.apk_url,
        "apkSize": target.apk_size,
        "fingerprint": target.fingerprint,
    }


def _from_report(entry: dict, report: dict | None, sha256: str, now_iso: str) -> dict:
    entry = dict(entry, sha256=sha256, checkedAt=now_iso)
    entry.pop("error", None)
    if report is None:
        entry.update(status="not_found")
        return entry
    parsed = parse_report(report, sha256)
    entry.update(engines=parsed["engines"], detections=parsed["detections"],
                 scannedAt=parsed["scannedAt"], vtUrl=parsed["vtUrl"])
    if parsed["analysed"]:
        entry.update(status="scanned",
                     level=res.severity(parsed["engines"]["malicious"], parsed["engines"]["suspicious"]))
    else:
        entry.update(status="pending")
    return entry


def scan_full(target: Target, vt: VirusTotal, upload: bool, now_iso: str,
              download=fetch.download) -> dict:
    entry = _base(target)
    try:
        got = download(target.apk_url)
    except fetch.FetchError as exc:
        return dict(entry, status="error", error=str(exc)[:120], checkedAt=now_iso)
    try:
        entry["apkSize"] = got.size
        report = vt.lookup(got.sha256)
        if report is not None:
            return _from_report(entry, report, got.sha256, now_iso)
        entry.update(sha256=got.sha256, checkedAt=now_iso)
        if got.path is None:
            return dict(entry, status="too_large")
        if upload:
            vt.upload(got.path, f"{target.package}.apk")
            return dict(entry, status="pending", vtUrl="https://www.virustotal.com/gui/file/" + got.sha256)
        return dict(entry, status="not_found")
    finally:
        fetch.discard(got)


def scan_lookup(target: Target, previous: dict, vt: VirusTotal, now_iso: str) -> dict:
    return _from_report(_base(target), vt.lookup(previous["sha256"]), previous["sha256"], now_iso)


def run(targets: list[Target], previous: dict[str, dict], vt: VirusTotal, *, now, limit: int = 0,
        upload: bool = True, rescan_days: int = 30, save=None, download=fetch.download, log=print) -> dict:
    now_iso = res.iso(now)
    entries = {k: v for k, v in previous.items() if k in {t.key for t in targets}}
    full, pending, stale = res.plan(targets, previous, now, rescan_days)
    queue = [("full", t) for t in full] + [("lookup", t) for t in pending + stale]
    if limit > 0:
        queue = queue[:limit]
    summary = {"planned": len(queue), "done": 0, "errors": 0, "stopped": ""}
    for mode, target in queue:
        try:
            if mode == "full":
                entry = scan_full(target, vt, upload, now_iso, download)
            else:
                entry = scan_lookup(target, previous[target.key], vt, now_iso)
        except QuotaExceeded as exc:
            summary["stopped"] = str(exc)
            log(f"Stopping: {exc}")
            break
        except VTError as exc:
            summary["errors"] += 1
            log(f"{target.package}: {exc}")
            if "API key" in str(exc):
                summary["stopped"] = str(exc)
                break
            continue
        entries[target.key] = entry
        summary["done"] += 1
        if entry.get("status") == "error":
            summary["errors"] += 1
        log(f"[{summary['done']}/{len(queue)}] {target.package}: {entry['status']}"
            + (f" ({entry['level']})" if entry.get("level") else ""))
        if save and summary["done"] % SAVE_EVERY == 0:
            save(entries)
    if save:
        save(entries)
    summary["requests"] = vt.requests_made
    return summary

"""Orchestration: decide what to scan, scan it within the request budget, save progress."""
from __future__ import annotations

from . import fetch, results as res
from .catalog import Target
from .vt import QuotaExceeded, VirusTotal, VTError, parse_report
from datetime import datetime, timedelta
from collections import Counter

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
              download=fetch.download, previous: dict | None = None) -> dict:
    entry = _base(target)
    known_missing = ""
    if previous and previous.get("sha256") and res.matches(target, previous):
        # Legacy excluded or deferred APK: check its already-known hash before downloading it again.
        known_missing = previous["sha256"]
        report = vt.lookup(known_missing)
        if report is not None:
            entry["apkSize"] = previous.get("apkSize", target.apk_size)
            return _from_report(entry, report, known_missing, now_iso)
    try:
        got = download(target.apk_url)
    except fetch.FetchError as exc:
        if known_missing:
            entry["sha256"] = known_missing
            entry["apkSize"] = previous.get("apkSize", target.apk_size)
        if "larger than the allowed maximum" in str(exc):
            return dict(entry, status="too_large", sizeLimitExceeded=True, checkedAt=now_iso)
        return dict(entry, status="error", error=str(exc)[:120], checkedAt=now_iso)
    try:
        entry["apkSize"] = got.size
        if target.expected_sha256 and got.sha256 != target.expected_sha256:
            return dict(entry, status="error", error="APK hash differs from catalog", checkedAt=now_iso)
        report = None if got.sha256 == known_missing else vt.lookup(got.sha256)
        if report is not None:
            return _from_report(entry, report, got.sha256, now_iso)
        entry.update(sha256=got.sha256, checkedAt=now_iso)
        if got.path is None:
            return dict(entry, status="too_large")
        if upload:
            try:
                analysis = vt.upload(got.path, f"{target.package}.apk")
            except QuotaExceeded as exc:
                exc.entry = dict(entry, status="not_found", uploadDeferred=True)
                raise
            result = dict(entry, status="pending", submittedAt=now_iso,
                          vtUrl="https://www.virustotal.com/gui/file/" + got.sha256)
            if analysis:
                result["analysisId"] = analysis
            return result
        return dict(entry, status="not_found")
    finally:
        fetch.discard(got)


def scan_lookup(target: Target, previous: dict, vt: VirusTotal, now_iso: str) -> dict:
    sha = previous["sha256"]
    report = vt.lookup(sha)
    result = _from_report(_base(target), report, sha, now_iso)
    if previous.get("status") == "pending":
        submitted = previous.get("submittedAt") or previous.get("checkedAt") or now_iso
        if report is None:
            # A missing hash immediately after submission is not a failed analysis.
            # After 48 hours without a record, allow a later retry of the upload.
            threshold = res.iso(datetime.fromisoformat(now_iso.replace("Z", "+00:00")) - timedelta(hours=48))
            if submitted >= threshold:
                result.update(status="pending", vtUrl="https://www.virustotal.com/gui/file/" + sha)
        if result["status"] == "pending":
            result["submittedAt"] = submitted
            attempts = previous.get("pollAttempts", 0)
            result["pollAttempts"] = min(5, attempts + 1) if isinstance(attempts, int) else 1
            if previous.get("analysisId"):
                result["analysisId"] = previous["analysisId"]
    if previous.get("status") == "too_large" and result["status"] == "not_found":
        return dict(previous, checkedAt=now_iso)
    # Do not discard a known report on temporary absence; keep the last verified result.
    if previous.get("status") == "scanned" and result["status"] != "scanned":
        return dict(previous, checkedAt=now_iso)
    return result


def run(targets: list[Target], previous: dict[str, dict], vt: VirusTotal, *, now, limit: int = 0,
        upload: bool = True, rescan_days: int = 0, save=None, download=fetch.download, log=print) -> dict:
    now_iso = res.iso(now)
    current = {t.key: t for t in targets}
    entries = {k: v for k, v in previous.items() if k in current and res.matches(current[k], v)}
    full, pending, stale = res.plan(targets, previous, now, rescan_days, upload)
    # Keep the oldest waiting reports first, but don't let a persistent backlog
    # of unavailable reports monopolize every run and starve new versions.
    first_pending = min(100, max(1, vt.budget - min(40, vt.budget // 3))) if full else len(pending)
    queue = ([("lookup", t) for t in pending[:first_pending]]
             + [("full", t) for t in full]
             + [("lookup", t) for t in pending[first_pending:] + stale])
    if limit > 0:
        queue = queue[:limit]
    summary = {"planned": len(queue), "done": 0, "errors": 0, "stopped": ""}
    for mode, target in queue:
        try:
            if vt.requests_made >= vt.budget:
                raise QuotaExceeded("request budget for this run is used up")
            if mode == "full":
                entry = scan_full(target, vt, upload, now_iso, download, previous.get(target.key))
            else:
                entry = scan_lookup(target, previous[target.key], vt, now_iso)
        except QuotaExceeded as exc:
            if getattr(exc, "entry", None):
                entries[target.key] = exc.entry
            summary["stopped"] = str(exc)
            log(f"Stopping: {exc}")
            break
        except VTError as exc:
            summary["errors"] += 1
            log(f"{target.package}: {exc}")
            if "API key" in str(exc):
                summary["stopped"] = str(exc)
                break
            prior = entries.get(target.key)
            if prior is None:
                entries[target.key] = dict(_base(target), status="error", error="VirusTotal request failed",
                                           checkedAt=now_iso)
            elif prior.get("status") != "scanned":
                entries[target.key] = dict(prior, checkedAt=now_iso)
            continue
        entries[target.key] = entry
        summary["done"] += 1
        if entry.get("status") == "error":
            summary["errors"] += 1
        log(f"[{summary['done']}/{len(queue)}] {target.package}: {entry['status']}"
            + (f" ({entry['level']})" if entry["status"] == "scanned" else ""))
        if save and summary["done"] % SAVE_EVERY == 0:
            save(dict(entries))
    if save:
        save(dict(entries))
    summary["requests"] = vt.requests_made
    summary["eligible"] = len(targets)
    summary["unprocessed"] = len(targets) - len(entries)
    summary["statuses"] = dict(Counter(e.get("status", "unknown") for e in entries.values()))
    return summary

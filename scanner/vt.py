"""Small VirusTotal v3 client: hash lookup, small and large-file uploads, and report parsing.

The API key is read from the environment by the caller and is never logged.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from .fetch import UPLOAD_LIMIT, LARGE_UPLOAD_LIMIT

API = "https://www.virustotal.com/api/v3"
GUI_FILE = "https://www.virustotal.com/gui/file/"
MAX_DETECTIONS = 20


class VTError(Exception):
    pass


class QuotaExceeded(VTError):
    """VirusTotal answered 429, or the local request budget for this run is spent."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise VTError("VirusTotal redirect refused")


def default_transport(method: str, url: str, headers: dict, body: bytes | None, timeout: int = 60):
    if body and len(body) > UPLOAD_LIMIT:
        timeout = max(timeout, 300)
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.build_opener(_NoRedirect).open(request, timeout=timeout) as response:  # noqa: S310 (https only)
            return response.status, response.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()
    except urllib.error.URLError as err:
        raise VTError(f"network error: {type(err.reason).__name__}") from err


class VirusTotal:
    def __init__(self, api_key: str, budget: int = 450, min_interval: float = 15.5,
                 transport=default_transport, sleep=time.sleep, clock=time.monotonic,
                 quota_day=None, utc_day=lambda: datetime.now(timezone.utc).date().isoformat()):
        if not api_key:
            raise VTError("missing API key")
        self._key = api_key
        self.budget = budget
        self.requests_made = 0
        self._interval = min_interval
        self._transport = transport
        self._sleep = sleep
        self._clock = clock
        self._last = None
        self._quota_day = quota_day
        self._utc_day = utc_day

    def _request(self, method: str, path: str, body: bytes | None = None, content_type: str | None = None):
        self.require_budget(1)
        if self._quota_day and self._utc_day() != self._quota_day:
            raise QuotaExceeded("UTC day changed; resume on the next run")
        if self._last is not None:
            wait = self._interval - (self._clock() - self._last)
            if wait > 0:
                self._sleep(wait)
        if self._quota_day and self._utc_day() != self._quota_day:
            raise QuotaExceeded("UTC day changed; resume on the next run")
        headers = {"x-apikey": self._key, "accept": "application/json", "User-Agent": "corefetch-scanner"}
        if content_type:
            headers["content-type"] = content_type
        self.requests_made += 1
        self._last = self._clock()
        status, payload = self._transport(method, API + path if path.startswith("/") else _upload_url(path), headers, body)
        if status == 429:
            raise QuotaExceeded("VirusTotal quota reached (HTTP 429)")
        if status in (401, 403):
            raise VTError(f"VirusTotal rejected the API key (HTTP {status})")
        return status, payload

    def lookup(self, sha256: str) -> dict | None:
        """Report for a hash, or None if VirusTotal has never seen the file."""
        status, payload = self._request("GET", f"/files/{sha256}")
        if status == 404:
            return None
        if status != 200:
            raise VTError(f"unexpected HTTP {status} on lookup")
        try:
            return json.loads(payload)
        except ValueError as exc:
            raise VTError("invalid JSON from VirusTotal") from exc

    def require_budget(self, count: int) -> None:
        if self.requests_made + count > self.budget:
            raise QuotaExceeded("request budget for this run is used up")

    def upload(self, path: str, filename: str = "app.apk") -> str:
        size = os.path.getsize(path)
        if size > LARGE_UPLOAD_LIMIT:
            raise VTError("APK exceeds the supported upload size")
        large = size > UPLOAD_LIMIT
        self.require_budget(2 if large else 1)
        endpoint = "/files"
        if large:
            status, payload = self._request("GET", "/files/upload_url")
            if status != 200:
                raise VTError(f"unexpected HTTP {status} on upload URL")
            try:
                endpoint = _upload_url(json.loads(payload)["data"])
            except (ValueError, KeyError, TypeError) as exc:
                raise VTError("invalid VirusTotal upload URL") from exc
        with open(path, "rb") as handle:
            data = handle.read()
        boundary = uuid.uuid4().hex
        head = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{_safe(filename)}"\r\n'
                "Content-Type: application/octet-stream\r\n\r\n").encode()
        body = head + data + f"\r\n--{boundary}--\r\n".encode()
        status, payload = self._request("POST", endpoint, body, f"multipart/form-data; boundary={boundary}")
        if status != 200:
            raise VTError(f"unexpected HTTP {status} on upload")
        try:
            analysis = json.loads(payload).get("data", {}).get("id")
            return analysis if isinstance(analysis, str) else ""
        except (ValueError, AttributeError):
            return ""


def _upload_url(value: str) -> str:
    # The documented response may contain http: upgrade it; never send credentials over HTTP.
    try:
        parsed = urlsplit(value)
        valid = (parsed.scheme in ("http", "https") and parsed.hostname == "www.virustotal.com"
                 and parsed.port in (None, 443) and not parsed.username and not parsed.password
                 and not parsed.fragment and parsed.path.startswith(("/_ah/upload/", "/api/v3/files/")))
    except (ValueError, TypeError, AttributeError):
        valid = False
    if not valid:
        raise VTError("unsafe VirusTotal upload URL")
    return urlunsplit(("https", parsed.netloc, parsed.path, parsed.query, ""))


def _safe(name: str) -> str:
    return "".join(c for c in name if c.isalnum() or c in "._-")[:80] or "app.apk"


def _int(value) -> int:
    return value if isinstance(value, int) and value >= 0 else 0


def parse_report(report: dict, sha256: str) -> dict:
    """Reduce a VirusTotal file report to the few fields the catalog needs."""
    attrs = ((report or {}).get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    counts = {
        "malicious": _int(stats.get("malicious")),
        "suspicious": _int(stats.get("suspicious")),
        "harmless": _int(stats.get("harmless")),
        "undetected": _int(stats.get("undetected")),
    }
    counts["total"] = sum(counts.values())
    detections = []
    for engine, result in sorted((attrs.get("last_analysis_results") or {}).items()):
        if isinstance(result, dict) and result.get("category") in ("malicious", "suspicious"):
            detections.append({
                "engine": str(engine)[:60],
                "category": result["category"],
                "result": str(result.get("result") or "")[:120],
            })
    scan_date = attrs.get("last_analysis_date")
    scanned_at = (datetime.fromtimestamp(scan_date, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                  if isinstance(scan_date, int) and scan_date > 0 else "")
    return {
        "engines": counts,
        "detections": detections[:MAX_DETECTIONS],
        "scannedAt": scanned_at,
        "vtUrl": GUI_FILE + sha256,
        "analysed": counts["total"] > 0 and bool(scanned_at),
    }

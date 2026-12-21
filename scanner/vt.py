"""Small VirusTotal v3 client: hash lookup, small-file upload, and report parsing.

The API key is read from the environment by the caller and is never logged.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone

API = "https://www.virustotal.com/api/v3"
GUI_FILE = "https://www.virustotal.com/gui/file/"
MAX_DETECTIONS = 20


class VTError(Exception):
    pass


class QuotaExceeded(VTError):
    """VirusTotal answered 429, or the local request budget for this run is spent."""


def default_transport(method: str, url: str, headers: dict, body: bytes | None, timeout: int = 60):
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 (https only)
            return response.status, response.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()
    except urllib.error.URLError as err:
        raise VTError(f"network error: {type(err.reason).__name__}") from err


class VirusTotal:
    def __init__(self, api_key: str, budget: int = 450, min_interval: float = 15.5,
                 transport=default_transport, sleep=time.sleep, clock=time.monotonic):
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

    def _request(self, method: str, path: str, body: bytes | None = None, content_type: str | None = None):
        if self.requests_made >= self.budget:
            raise QuotaExceeded("request budget for this run is used up")
        if self._last is not None:
            wait = self._interval - (self._clock() - self._last)
            if wait > 0:
                self._sleep(wait)
        headers = {"x-apikey": self._key, "accept": "application/json", "User-Agent": "corefetch-scanner"}
        if content_type:
            headers["content-type"] = content_type
        self.requests_made += 1
        self._last = self._clock()
        status, payload = self._transport(method, API + path, headers, body)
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

    def upload(self, path: str, filename: str = "app.apk") -> None:
        with open(path, "rb") as handle:
            data = handle.read()
        boundary = uuid.uuid4().hex
        head = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{_safe(filename)}"\r\n'
                "Content-Type: application/octet-stream\r\n\r\n").encode()
        body = head + data + f"\r\n--{boundary}--\r\n".encode()
        status, _ = self._request("POST", "/files", body, f"multipart/form-data; boundary={boundary}")
        if status != 200:
            raise VTError(f"unexpected HTTP {status} on upload")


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
        "analysed": counts["total"] > 0,
    }

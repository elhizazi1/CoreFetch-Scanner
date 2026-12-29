"""Download an APK once, hash it while streaming, and keep it only if it must be uploaded."""
from __future__ import annotations

import hashlib
import os
import tempfile
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlparse

MAX_APK_BYTES = 600 * 1024 * 1024
UPLOAD_LIMIT = 32 * 1024 * 1024  # VirusTotal simple upload threshold
LARGE_UPLOAD_LIMIT = MAX_APK_BYTES  # below VirusTotal's 650 MB maximum
REDIRECT_SUFFIXES = ("github.com", "githubusercontent.com", "gitlab.com")


class FetchError(Exception):
    pass


def redirect_allowed(url: str) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    return (parsed.scheme == "https" and parsed.port in (None, 443) and not parsed.username
            and any(host == s or host.endswith("." + s) for s in REDIRECT_SUFFIXES))


class _SafeRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not redirect_allowed(newurl):
            raise FetchError("redirect to a host that is not allowed")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@dataclass
class Downloaded:
    sha256: str
    size: int
    path: str | None  # set when the file is retained for upload


def default_open(url: str, timeout: int = 60):
    opener = urllib.request.build_opener(_SafeRedirects)
    request = urllib.request.Request(url, headers={"User-Agent": "corefetch-scanner"})
    return opener.open(request, timeout=timeout)


def download(url: str, open_url=default_open, max_bytes: int = MAX_APK_BYTES, keep_small: bool = True, keep_limit: int = LARGE_UPLOAD_LIMIT) -> Downloaded:
    digest = hashlib.sha256()
    total = 0
    handle = None
    path = None
    try:
        with open_url(url) as response:
            length = response.headers.get("Content-Length") if getattr(response, "headers", None) else None
            if length and length.isdigit() and int(length) > max_bytes:
                raise FetchError("file is larger than the allowed maximum")
            if keep_small and (not length or int(length) <= keep_limit):
                fd, path = tempfile.mkstemp(suffix=".apk")
                handle = os.fdopen(fd, "wb")
            while True:
                chunk = response.read(1024 * 256)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise FetchError("file is larger than the allowed maximum")
                digest.update(chunk)
                if handle is not None:
                    if total > keep_limit:
                        handle.close()
                        os.unlink(path)
                        handle = None
                        path = None
                    else:
                        handle.write(chunk)
        if handle is not None:
            handle.close()
            handle = None
        if total == 0:
            raise FetchError("empty download")
        return Downloaded(digest.hexdigest(), total, path)
    except FetchError:
        _cleanup(handle, path)
        raise
    except Exception as exc:  # network and protocol errors
        _cleanup(handle, path)
        raise FetchError(f"download failed: {type(exc).__name__}") from exc


def _cleanup(handle, path) -> None:
    if handle is not None:
        try:
            handle.close()
        except OSError:
            pass
    if path and os.path.exists(path):
        os.unlink(path)


def discard(downloaded: Downloaded) -> None:
    if downloaded.path and os.path.exists(downloaded.path):
        os.unlink(downloaded.path)

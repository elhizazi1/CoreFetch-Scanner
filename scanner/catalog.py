"""Read a CoreFetch-style catalog and pick the APKs that need scanning."""
from __future__ import annotations

import json
import re
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlparse

# Only publisher-hosted releases are scanned. F-Droid, IzzyOnDroid and Google Play
# already vet what they distribute, so those entries are skipped.
SCANNED_DISTRIBUTIONS = ("", "github", "gitlab")
DOWNLOAD_HOSTS = ("github.com", "gitlab.com")
MAX_CATALOG_BYTES = 200 * 1024 * 1024


@dataclass(frozen=True)
class Target:
    package: str
    distribution: str
    name: str
    repository: str
    version_name: str
    release_tag: str
    apk_url: str
    apk_size: int
    expected_sha256: str = ""

    @property
    def key(self) -> str:
        return f"{self.package}|{self.distribution}"

    @property
    def fingerprint(self) -> str:
        """Changes whenever a new release (or a replaced asset) is published."""
        return "|".join((self.release_tag, self.apk_url, str(self.apk_size)))


def host_allowed(url: str, hosts: tuple[str, ...] = DOWNLOAD_HOSTS) -> bool:
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    return (
        parsed.scheme == "https"
        and port in (None, 443)
        and not parsed.username
        and any(host == h for h in hosts)
    )


def load_catalog(source: str, timeout: int = 60) -> dict:
    """`source` is a file path or an https URL."""
    if source.startswith("https://"):
        request = urllib.request.Request(source, headers={"User-Agent": "corefetch-scanner"})
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 (https only)
            raw = response.read(MAX_CATALOG_BYTES + 1)
        if len(raw) > MAX_CATALOG_BYTES:
            raise ValueError("catalog is too large")
        data = json.loads(raw)
    else:
        with open(source, encoding="utf-8") as handle:
            data = json.load(handle)
    if not isinstance(data, dict) or not isinstance(data.get("apps"), list):
        raise ValueError("not a catalog: missing 'apps' list")
    return data


def _text(value) -> str:
    return value.strip() if isinstance(value, str) else ""


def _sha(value) -> str:
    value = _text(value).lower()
    return value if re.fullmatch(r"[a-f0-9]{64}", value) else ""


def select_targets(catalog: dict) -> list[Target]:
    targets: dict[str, Target] = {}
    for app in catalog.get("apps", []):
        if not isinstance(app, dict):
            continue
        distribution = _text(app.get("distribution")).lower()
        if distribution not in SCANNED_DISTRIBUTIONS:
            continue
        distribution = distribution or "github"
        package = _text(app.get("package"))
        apk = app.get("apk") if isinstance(app.get("apk"), dict) else {}
        url = _text(apk.get("download"))
        if not package or not host_allowed(url):
            continue
        size = apk.get("size")
        target = Target(
            package=package,
            distribution=distribution,
            name=_text(app.get("name")) or package,
            repository=_text(app.get("repository")),
            version_name=_text(app.get("versionName")) or _text(app.get("version")),
            release_tag=_text(app.get("releaseTag")),
            apk_url=url,
            apk_size=size if isinstance(size, int) and size >= 0 else 0,
            expected_sha256=_sha(apk.get("sha256")),
        )
        targets.setdefault(target.key, target)
    return sorted(targets.values(), key=lambda t: t.key)

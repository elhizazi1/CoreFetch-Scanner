import hashlib
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from scanner import fetch, results as res
from scanner.catalog import Target, host_allowed, select_targets
from scanner.runner import run, scan_full
from scanner.vt import QuotaExceeded, VirusTotal, VTError, parse_report

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
SHA = "a" * 64


def app(package, url="https://github.com/o/r/releases/download/v1/a.apk", **extra):
    row = {"package": package, "name": package, "repository": "o/r", "releaseTag": "v1",
           "apk": {"download": url, "size": 10}}
    row.update(extra)
    return row


def target(package="p.one", tag="v1"):
    return Target(package, "github", package, "o/r", "1.0", tag,
                  "https://github.com/o/r/releases/download/%s/a.apk" % tag, 10)


def report(malicious=0, suspicious=0, harmless=60, undetected=10, engines=None):
    results = {e: {"category": c, "result": r} for e, c, r in (engines or [])}
    return {"data": {"attributes": {
        "last_analysis_stats": {"malicious": malicious, "suspicious": suspicious,
                                "harmless": harmless, "undetected": undetected},
        "last_analysis_results": results, "last_analysis_date": 1766318400}}}


class CatalogTests(unittest.TestCase):
    def test_only_publisher_hosted_releases_are_selected(self):
        catalog = {"apps": [
            app("a.github"),
            app("b.gitlab", "https://gitlab.com/o/r/-/releases/v1/a.apk", distribution="gitlab"),
            app("c.fdroid", distribution="fdroid"),
            app("d.izzy", distribution="izzy"),
            app("e.play", distribution="google_play"),
            app("f.badhost", "https://evil.example/a.apk"),
            app("g.http", "http://github.com/a.apk"),
            {"package": "h.noapk", "name": "x"},
            app("a.github"),
        ]}
        self.assertEqual([t.package for t in select_targets(catalog)], ["a.github", "b.gitlab"])

    def test_host_allowlist_is_exact(self):
        self.assertTrue(host_allowed("https://github.com/a/b"))
        self.assertFalse(host_allowed("https://github.com.evil.example/a"))
        self.assertFalse(host_allowed("https://user@github.com/a"))
        self.assertFalse(host_allowed("https://github.com:8443/a"))

    def test_fingerprint_changes_with_the_release(self):
        self.assertNotEqual(target(tag="v1").fingerprint, target(tag="v2").fingerprint)


class ResultsTests(unittest.TestCase):
    def test_severity_grades(self):
        self.assertEqual(res.severity(0, 0), "clean")
        self.assertEqual(res.severity(1, 0), "low")
        self.assertEqual(res.severity(1, 1), "low")
        self.assertEqual(res.severity(3, 0), "medium")
        self.assertEqual(res.severity(5, 1), "high")

    def test_plan_orders_new_pending_and_stale(self):
        old = (NOW - timedelta(days=40))
        t_new, t_changed, t_pending, t_stale, t_fresh, t_big = (
            target("new"), target("changed", "v2"), target("pending"), target("stale"), target("fresh"), target("big"))
        previous = {
            "changed|github": {"fingerprint": target("changed", "v1").fingerprint, "status": "scanned", "sha256": SHA},
            "pending|github": {"fingerprint": t_pending.fingerprint, "status": "pending", "sha256": SHA,
                               "checkedAt": res.iso(NOW - timedelta(hours=2))},
            "stale|github": {"fingerprint": t_stale.fingerprint, "status": "scanned", "sha256": SHA,
                             "checkedAt": res.iso(old)},
            "fresh|github": {"fingerprint": t_fresh.fingerprint, "status": "scanned", "sha256": SHA,
                             "checkedAt": res.iso(NOW)},
            "big|github": {"fingerprint": t_big.fingerprint, "status": "too_large", "sha256": SHA},
        }
        full, pending, stale = res.plan([t_new, t_changed, t_pending, t_stale, t_fresh, t_big], previous, NOW, 30)
        self.assertEqual([t.package for t in full], ["new", "changed", "big"])
        self.assertEqual([t.package for t in pending], ["pending"])
        self.assertEqual([t.package for t in stale], ["stale"])

    def test_not_found_is_retried_at_most_daily(self):
        t = target("nf")
        entry = {"fingerprint": t.fingerprint, "status": "not_found", "sha256": SHA, "checkedAt": res.iso(NOW)}
        self.assertEqual(res.plan([t], {t.key: entry}, NOW, 0), ([], [], []))
        entry["checkedAt"] = res.iso(NOW - timedelta(days=2))
        self.assertEqual(len(res.plan([t], {t.key: entry}, NOW, 0, upload=False)[1]), 1)

    def test_save_is_sorted_and_loadable(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r.json")
            res.save(path, {"b|github": {"package": "b", "distribution": "github"},
                            "a|github": {"package": "a", "distribution": "github"}}, "cat", NOW)
            data = res.load(path)
            self.assertEqual([e["package"] for e in data["apps"]], ["a", "b"])
            self.assertEqual(data["schemaVersion"], 1)
            self.assertEqual(set(res.index(data)), {"a|github", "b|github"})


class VirusTotalTests(unittest.TestCase):
    def make(self, responses, budget=10):
        calls = []
        sleeps = []
        clock = [0.0]

        def transport(method, url, headers, body):
            calls.append((method, url, headers, body))
            return responses.pop(0)

        def sleep(seconds):
            sleeps.append(seconds)
            clock[0] += seconds

        return VirusTotal("KEY", budget=budget, transport=transport, sleep=sleep, clock=lambda: clock[0]), calls, sleeps

    def test_lookup_not_found_returns_none(self):
        vt, calls, _ = self.make([(404, b"{}")])
        self.assertIsNone(vt.lookup(SHA))
        self.assertEqual(calls[0][1], "https://www.virustotal.com/api/v3/files/" + SHA)
        self.assertEqual(calls[0][2]["x-apikey"], "KEY")

    def test_requests_are_spaced_to_stay_under_four_per_minute(self):
        vt, _, sleeps = self.make([(404, b"{}"), (404, b"{}"), (404, b"{}")])
        for _ in range(3):
            vt.lookup(SHA)
        self.assertEqual(len(sleeps), 2)
        self.assertTrue(all(s >= 15 for s in sleeps))

    def test_budget_and_429_stop_the_run(self):
        vt, _, _ = self.make([(404, b"{}")], budget=1)
        vt.lookup(SHA)
        with self.assertRaises(QuotaExceeded):
            vt.lookup(SHA)
        vt, _, _ = self.make([(429, b"{}")])
        with self.assertRaises(QuotaExceeded):
            vt.lookup(SHA)

    def test_bad_key_is_reported_without_leaking_it(self):
        vt, _, _ = self.make([(401, b"{}")])
        with self.assertRaises(VTError) as ctx:
            vt.lookup(SHA)
        self.assertNotIn("KEY", str(ctx.exception))

    def test_upload_builds_a_multipart_request(self):
        vt, calls, _ = self.make([(200, b"{}")])
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
            f.write(b"PK-data")
        try:
            vt.upload(f.name, "my app!.apk")
        finally:
            os.unlink(f.name)
        method, url, headers, body = calls[0]
        self.assertEqual((method, url), ("POST", "https://www.virustotal.com/api/v3/files"))
        self.assertIn("multipart/form-data; boundary=", headers["content-type"])
        self.assertIn(b"PK-data", body)
        self.assertIn(b'filename="myapp.apk"', body)

    def test_parse_report(self):
        parsed = parse_report(report(2, 1, engines=[("EngineA", "malicious", "Trojan.X"),
                                                    ("EngineB", "undetected", None)]), SHA)
        self.assertEqual(parsed["engines"], {"malicious": 2, "suspicious": 1, "harmless": 60, "undetected": 10, "total": 73})
        self.assertEqual(parsed["detections"], [{"engine": "EngineA", "category": "malicious", "result": "Trojan.X"}])
        self.assertTrue(parsed["analysed"])
        self.assertEqual(parsed["scannedAt"], "2025-12-21T12:00:00Z")
        self.assertTrue(parsed["vtUrl"].endswith(SHA))

    def test_unanalysed_report_is_pending(self):
        self.assertFalse(parse_report({"data": {"attributes": {}}}, SHA)["analysed"])


class FetchTests(unittest.TestCase):
    class Response(io.BytesIO):
        def __init__(self, data, length=True):
            super().__init__(data)
            self.headers = {"Content-Length": str(len(data))} if length else {}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.close()

    def test_hash_matches_and_small_file_is_kept(self):
        data = b"apk-bytes" * 100
        got = fetch.download("https://github.com/x", open_url=lambda u: self.Response(data))
        try:
            self.assertEqual(got.sha256, hashlib.sha256(data).hexdigest())
            self.assertEqual(got.size, len(data))
            self.assertTrue(got.path and os.path.exists(got.path))
        finally:
            fetch.discard(got)
        self.assertFalse(os.path.exists(got.path))

    def test_large_file_is_hashed_and_kept_for_upload(self):
        data = b"x" * (fetch.UPLOAD_LIMIT + 10)
        got = fetch.download("https://github.com/x", open_url=lambda u: self.Response(data, length=False))
        try:
            self.assertTrue(got.path and os.path.exists(got.path))
            self.assertEqual(got.sha256, hashlib.sha256(data).hexdigest())
        finally:
            fetch.discard(got)

    def test_size_cap_and_empty_and_errors(self):
        with self.assertRaises(fetch.FetchError):
            fetch.download("https://github.com/x", open_url=lambda u: self.Response(b"x" * 50), max_bytes=10)
        with self.assertRaises(fetch.FetchError):
            fetch.download("https://github.com/x", open_url=lambda u: self.Response(b""))

        def boom(url):
            raise OSError("down")
        with self.assertRaises(fetch.FetchError):
            fetch.download("https://github.com/x", open_url=boom)

    def test_redirect_hosts(self):
        self.assertTrue(fetch.redirect_allowed("https://objects.githubusercontent.com/x"))
        self.assertTrue(fetch.redirect_allowed("https://release-assets.githubusercontent.com/x"))
        self.assertFalse(fetch.redirect_allowed("https://evilgithubusercontent.com/x"))
        self.assertFalse(fetch.redirect_allowed("http://github.com/x"))


class FakeVT:
    def __init__(self, reports, budget=100):
        self.reports = dict(reports)
        self.requests_made = 0
        self.budget = budget
        self.uploads = []

    def lookup(self, sha):
        if self.requests_made >= self.budget:
            raise QuotaExceeded("budget")
        self.requests_made += 1
        return self.reports.get(sha)

    def upload(self, path, name):
        self.requests_made += 1
        self.uploads.append(name)


def fake_download(sha=SHA, path=None):
    def download(url):
        return fetch.Downloaded(sha, 10, path)
    return download


class RunnerTests(unittest.TestCase):
    def test_known_hash_is_graded(self):
        entry = scan_full(target(), FakeVT({SHA: report(3)}), True, "T", fake_download())
        self.assertEqual((entry["status"], entry["level"]), ("scanned", "medium"))
        self.assertEqual(entry["engines"]["malicious"], 3)

    def test_unknown_small_file_is_uploaded_and_left_pending(self):
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
            f.write(b"x")
        vt = FakeVT({})
        entry = scan_full(target(), vt, True, "T", fake_download(path=f.name))
        self.assertEqual(entry["status"], "pending")
        self.assertEqual(vt.uploads, ["p.one.apk"])
        self.assertFalse(os.path.exists(f.name))

    def test_unknown_file_without_upload_or_too_large(self):
        self.assertEqual(scan_full(target(), FakeVT({}), False, "T", fake_download())["status"], "too_large")
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as f:
            f.write(b"x")
        self.assertEqual(scan_full(target(), FakeVT({}), False, "T", fake_download(path=f.name))["status"], "not_found")

    def test_download_failure_is_recorded_and_retried_later(self):
        def broken(url):
            raise fetch.FetchError("nope")
        entry = scan_full(target(), FakeVT({}), True, "T", broken)
        self.assertEqual(entry["status"], "error")

    def test_run_scans_pending_then_new_and_stops_on_quota(self):
        targets = [target("a"), target("b"), target("c")]
        previous = {"c|github": {"package": "c", "distribution": "github", "fingerprint": targets[2].fingerprint,
                                 "status": "pending", "sha256": "c" * 64, "checkedAt": "2026-12-20T00:00:00Z"}}
        vt = FakeVT({SHA: report(0), "c" * 64: report(0)}, budget=2)
        saved = []
        logs = []
        summary = run(targets, previous, vt, now=NOW, save=lambda e: saved.append(dict(e)),
                      download=fake_download(), log=logs.append)
        # c is polled first, a uses the second request; b remains unprocessed.
        self.assertEqual(summary["done"], 2)
        self.assertTrue(summary["stopped"])
        self.assertIn("a|github", saved[-1])
        self.assertNotIn("b|github", saved[-1])
        self.assertEqual(saved[-1]["c|github"]["status"], "scanned")

    def test_entries_for_removed_apps_are_dropped_and_pending_resolves(self):
        t = target("a")
        previous = {"gone|github": {"package": "gone"},
                    "a|github": {"package": "a", "distribution": "github", "fingerprint": t.fingerprint,
                                 "status": "pending", "sha256": SHA, "checkedAt": "2026-12-20T00:00:00Z"}}
        saved = []
        run([t], previous, FakeVT({SHA: report(0)}), now=NOW, save=saved.append, log=lambda m: None)
        self.assertEqual(list(saved[-1]), ["a|github"])
        self.assertEqual(saved[-1]["a|github"]["level"], "clean")

    def test_limit_caps_the_work(self):
        saved = []
        summary = run([target("a"), target("b")], {}, FakeVT({SHA: report(0)}), now=NOW, limit=1,
                      save=saved.append, download=fake_download(), log=lambda m: None)
        self.assertEqual(summary["done"], 1)


if __name__ == "__main__":
    unittest.main()

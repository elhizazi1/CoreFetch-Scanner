import json
import os
import tempfile
import unittest
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from scanner import quota, results as res, fetch
from scanner.runner import run, scan_lookup, scan_full
from scanner.vt import VirusTotal, QuotaExceeded, VTError
from tests.test_scanner import NOW, SHA, target, FakeVT, fake_download, report


class QuotaTests(unittest.TestCase):
    def test_reserve_settle_crash_and_new_day(self):
        with tempfile.TemporaryDirectory() as d:
            ledger, results, usage = [Path(d) / n for n in ("quota", "results", "usage")]
            day = "2026-12-30"
            self.assertEqual(quota.reserve(ledger, results, 150, "first", day), 150)
            quota.write(usage, {"day": day, "finished": True, "requests": 25})
            quota.settle(ledger, usage, "first")
            self.assertEqual(quota.read(ledger)["spent"], 25)
            quota.settle(ledger, usage, "first")
            self.assertEqual(quota.read(ledger)["spent"], 25)
            self.assertEqual(quota.reserve(ledger, results, 400, "second", day), 400)
            # Cancelled run never settles; its full reservation stays counted.
            self.assertEqual(quota.reserve(ledger, results, 150, "third", day), 25)
            self.assertEqual(quota.reserve(ledger, results, 150, "fourth", day), 0)
            self.assertEqual(quota.reserve(ledger, results, 150, "next", "2026-12-31"), 150)

    def test_legacy_run_today_blocks_until_tomorrow(self):
        with tempfile.TemporaryDirectory() as d:
            ledger, results = Path(d) / "quota", Path(d) / "results"
            quota.write(results, {"generatedAt": "2026-12-29T18:13:36Z"})
            self.assertEqual(quota.reserve(ledger, results, 450, "first", "2026-12-29"), 0)
            self.assertEqual(quota.reserve(ledger, results, 450, "second", "2026-12-30"), 450)

    def test_429_closes_daily_budget(self):
        with tempfile.TemporaryDirectory() as d:
            ledger, results, usage = [Path(d) / n for n in ("q", "r", "u")]
            quota.reserve(ledger, results, 150, "run", "2026-12-30")
            quota.write(usage, {"day": "2026-12-30", "finished": True, "requests": 1, "quotaExceeded": True})
            quota.settle(ledger, usage, "run")
            self.assertEqual(quota.reserve(ledger, results, 150, "next", "2026-12-30"), 0)

    def test_no_request_after_utc_boundary(self):
        vt = VirusTotal("test", quota_day="2026-12-29", utc_day=lambda: "2026-12-30",
                        transport=lambda *a: self.fail("network request"))
        with self.assertRaises(QuotaExceeded):
            vt.lookup(SHA)
        self.assertEqual(vt.requests_made, 0)


class LargeFileTests(unittest.TestCase):
    def test_large_upload_uses_official_signed_endpoint_and_two_requests(self):
        calls = []
        def transport(method, url, headers, body):
            calls.append((method, url, body))
            return (200, b'{"data":"http://www.virustotal.com/_ah/upload/test/"}') if method == "GET" else (200, b'{"data":{"id":"analysis-1"}}')
        with tempfile.NamedTemporaryFile() as file, patch("scanner.vt.UPLOAD_LIMIT", 3):
            file.write(b"abcd")
            file.flush()
            vt = VirusTotal("test", min_interval=0, transport=transport, budget=2)
            self.assertEqual(vt.upload(file.name), "analysis-1")
            self.assertEqual(vt.requests_made, 2)
            self.assertEqual(calls[1][1], "https://www.virustotal.com/_ah/upload/test/")
            self.assertIn(b"abcd", calls[1][2])
            vt = VirusTotal("test", min_interval=0, transport=lambda *a: self.fail("network request"), budget=1)
            with self.assertRaises(QuotaExceeded):
                vt.upload(file.name)

    def test_reject_non_vt_upload_destination(self):
        with tempfile.NamedTemporaryFile() as file, patch("scanner.vt.UPLOAD_LIMIT", 0):
            file.write(b"x"); file.flush()
            vt = VirusTotal("test", min_interval=0, transport=lambda *a: (200, b'{"data":"https://evil.example/upload"}'))
            with self.assertRaises(VTError):
                vt.upload(file.name)
            self.assertEqual(vt.requests_made, 1)


class IncrementalTests(unittest.TestCase):
    def pending(self, t, time=NOW - timedelta(hours=2)):
        return {"package": t.package, "distribution": t.distribution, "fingerprint": t.fingerprint,
                "sha256": SHA, "status": "pending", "checkedAt": res.iso(time), "submittedAt": res.iso(time)}

    def test_pending_404_is_not_immediately_reuploaded(self):
        t = target()
        prior = self.pending(t)
        current = scan_lookup(t, prior, FakeVT({}), res.iso(NOW))
        self.assertEqual(current["status"], "pending")
        self.assertEqual(current["submittedAt"], prior["submittedAt"])
        self.assertEqual(res.plan([t], {t.key: current}, NOW, 0), ([], [], []))

    def test_pending_completed_and_new_version_invalidates_old_report(self):
        t = target()
        prior = self.pending(t)
        current = scan_lookup(t, prior, FakeVT({SHA: report()}), res.iso(NOW))
        self.assertEqual(current["status"], "scanned")
        changed = replace(t, expected_sha256="b" * 64)
        saved = []
        summary = run([changed], {t.key: current}, FakeVT({}, budget=0), now=NOW,
                      save=saved.append, log=lambda m: None)
        self.assertEqual(saved[-1], {})
        self.assertEqual(summary["unprocessed"], 1)

    def test_download_hash_mismatch_never_uploaded_or_queried(self):
        t = replace(target(), expected_sha256="b" * 64)
        vt = FakeVT({})
        result = scan_full(t, vt, True, res.iso(NOW), fake_download())
        self.assertEqual(result["status"], "error")
        self.assertEqual(vt.requests_made, 0)

    def test_budget_interrupt_preserves_known_hash(self):
        t = target()
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"x")
        vt = VirusTotal("test", budget=1, min_interval=0, transport=lambda *a: (404, b"{}"))
        saved = []
        run([t], {}, vt, now=NOW, save=saved.append, download=fake_download(path=f.name), log=lambda m: None)
        self.assertEqual(saved[-1][t.key]["status"], "not_found")
        self.assertTrue(saved[-1][t.key]["uploadDeferred"])
        self.assertEqual(saved[-1][t.key]["sha256"], SHA)
        self.assertFalse(os.path.exists(f.name))

    def test_unchanged_scanned_reports_do_not_consume_requests(self):
        t = target()
        previous = {t.key: dict(self.pending(t), status="scanned", level="clean")}
        vt = FakeVT({})
        summary = run([t], previous, vt, now=NOW, log=lambda m: None)
        self.assertEqual(summary["requests"], 0)

    def test_old_large_files_retry(self):
        t = target()
        prior = dict(self.pending(t), status="too_large", apkSize=50_000_000)
        self.assertEqual(res.plan([t], {t.key: prior}, NOW, 0)[0], [t])

    def test_known_large_hash_does_not_require_redownload(self):
        t = target()
        prior = dict(self.pending(t), status="too_large", apkSize=50_000_000)
        vt = FakeVT({SHA: report()})
        result = scan_full(t, vt, True, res.iso(NOW), lambda url: self.fail("unexpected download"), prior)
        self.assertEqual(result["status"], "scanned")
        self.assertEqual(vt.requests_made, 1)

    def test_pending_backoff_reduces_repeat_polls(self):
        t = target()
        prior = dict(self.pending(t), pollAttempts=4, checkedAt=res.iso(NOW - timedelta(hours=4)))
        self.assertEqual(res.plan([t], {t.key: prior}, NOW, 0), ([], [], []))
        self.assertEqual(res.plan([t], {t.key: prior}, NOW + timedelta(hours=12), 0)[1], [t])

    def test_oversized_download_does_not_retry_each_run(self):
        t = target()
        def oversized(url):
            raise fetch.FetchError("file is larger than the allowed maximum")
        result = scan_full(t, FakeVT({}), True, res.iso(NOW), oversized)
        self.assertEqual(result["status"], "too_large")
        self.assertTrue(result["sizeLimitExceeded"])
        self.assertEqual(res.plan([t], {t.key: result}, NOW, 0), ([], [], []))


if __name__ == "__main__":
    unittest.main()

"""Command line: python -m scanner run --catalog URL_OR_FILE --results data/results.json"""
from __future__ import annotations

import argparse
import os
import sys

from . import results as res
from .catalog import load_catalog, select_targets
from .runner import run
from .vt import VirusTotal, VTError
from .quota import DAILY_LIMIT, write

DEFAULT_CATALOG = "https://corefetch.siwane.xyz/catalog.json"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="scanner")
    sub = parser.add_subparsers(dest="command", required=True)
    cmd = sub.add_parser("run", help="scan new and changed APKs")
    cmd.add_argument("--catalog", default=DEFAULT_CATALOG, help="catalog URL (https) or file")
    cmd.add_argument("--results", default="data/results.json")
    cmd.add_argument("--max-requests", type=int, default=450, help="VirusTotal requests allowed in this run")
    cmd.add_argument("--limit", type=int, default=0, help="scan at most N apps (0 = no limit)")
    cmd.add_argument("--rescan-days", type=int, default=0, help="re-check results older than N days (0 = never)")
    cmd.add_argument("--no-upload", action="store_true", help="do not upload files VirusTotal has never seen")
    cmd.add_argument("--dry-run", action="store_true", help="print the plan only; no downloads, no API key needed")
    cmd.add_argument("--quota-day", help="UTC day of the persisted workflow reservation")
    cmd.add_argument("--usage-file", help="record completed run usage for quota settlement")
    args = parser.parse_args(argv)
    if not 0 <= args.max_requests <= DAILY_LIMIT or args.limit < 0 or args.rescan_days < 0:
        parser.error("request budget must be 0–450; limits cannot be negative")

    catalog = load_catalog(args.catalog)
    targets = select_targets(catalog)
    previous = res.index(res.load(args.results))
    if previous and not targets:
        raise ValueError("refusing to replace existing reports with an empty catalog")
    now = res.utc_now()
    full, pending, stale = res.plan(targets, previous, now, args.rescan_days, not args.no_upload)
    print(f"Catalog apps to scan: {len(targets)} | new/changed or download retry: {len(full)} | "
          f"report lookups: {len(pending)} | stale: {len(stale)}")
    if args.dry_run or args.max_requests == 0:
        return 0

    try:
        vt = VirusTotal(os.environ.get("VT_API_KEY", ""), budget=args.max_requests, quota_day=args.quota_day)
    except VTError as exc:
        print(f"Error: {exc}. Set the VT_API_KEY environment variable.", file=sys.stderr)
        return 2

    last_entries = {}

    def save(entries):
        nonlocal last_entries
        last_entries = entries
        res.save(args.results, entries, str(catalog.get("generatedAt", "")), res.utc_now())

    summary = run(targets, previous, vt, now=now, limit=args.limit, upload=not args.no_upload,
                  rescan_days=args.rescan_days, save=save)
    res.save(args.results, last_entries, str(catalog.get("generatedAt", "")), res.utc_now(), summary)
    if args.usage_file:
        write(args.usage_file, {"day": args.quota_day, "finished": True,
                               "requests": summary["requests"],
                               "quotaExceeded": "HTTP 429" in summary["stopped"]})
    if "API key" in summary["stopped"]:
        return 2
    print(f"Done: {summary['done']} of {summary['planned']} planned | errors: {summary['errors']} | "
          f"VirusTotal requests: {summary['requests']}"
          + (f" | stopped: {summary['stopped']}" if summary["stopped"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())

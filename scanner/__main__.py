"""Command line: python -m scanner run --catalog URL_OR_FILE --results data/results.json"""
from __future__ import annotations

import argparse
import os
import sys

from . import results as res
from .catalog import load_catalog, select_targets
from .runner import run
from .vt import VirusTotal, VTError

DEFAULT_CATALOG = "https://corefetch.siwane.xyz/catalog.json"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="scanner")
    sub = parser.add_subparsers(dest="command", required=True)
    cmd = sub.add_parser("run", help="scan new and changed APKs")
    cmd.add_argument("--catalog", default=DEFAULT_CATALOG, help="catalog URL (https) or file")
    cmd.add_argument("--results", default="data/results.json")
    cmd.add_argument("--max-requests", type=int, default=450, help="VirusTotal requests allowed in this run")
    cmd.add_argument("--limit", type=int, default=0, help="scan at most N apps (0 = no limit)")
    cmd.add_argument("--rescan-days", type=int, default=30, help="re-check results older than N days (0 = never)")
    cmd.add_argument("--no-upload", action="store_true", help="do not upload files VirusTotal has never seen")
    cmd.add_argument("--dry-run", action="store_true", help="print the plan only; no downloads, no API key needed")
    args = parser.parse_args(argv)

    catalog = load_catalog(args.catalog)
    targets = select_targets(catalog)
    previous = res.index(res.load(args.results))
    now = res.utc_now()
    full, pending, stale = res.plan(targets, previous, now, args.rescan_days)
    print(f"Catalog apps to scan: {len(targets)} | new or changed: {len(full)} | "
          f"waiting for analysis: {len(pending)} | stale: {len(stale)}")
    if args.dry_run:
        return 0

    try:
        vt = VirusTotal(os.environ.get("VT_API_KEY", ""), budget=args.max_requests)
    except VTError as exc:
        print(f"Error: {exc}. Set the VT_API_KEY environment variable.", file=sys.stderr)
        return 2

    def save(entries):
        res.save(args.results, entries, str(catalog.get("generatedAt", "")), res.utc_now())

    summary = run(targets, previous, vt, now=now, limit=args.limit, upload=not args.no_upload,
                  rescan_days=args.rescan_days, save=save)
    print(f"Done: {summary['done']} of {summary['planned']} planned | errors: {summary['errors']} | "
          f"VirusTotal requests: {summary['requests']}"
          + (f" | stopped: {summary['stopped']}" if summary["stopped"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())

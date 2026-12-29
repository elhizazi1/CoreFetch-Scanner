"""Conservative quota reservations shared by all GitHub Actions runs.

Reserve and publish the ledger BEFORE making API requests. A cancelled run
keeps its reservation; a cleanly finished run refunds unused requests.
"""
from __future__ import annotations

import argparse
import json
import os
import tempfile
from pathlib import Path
from datetime import datetime, timezone

DAILY_LIMIT = 450


def day_now() -> str:
    return datetime.now(timezone.utc).date().isoformat()


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(data, out, indent=2, sort_keys=True)
            out.write("\n")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def reserve(path, results, requested, run_id, day):
    if Path(path).exists():
        ledger = read(path)
        if ledger["day"] > day or not isinstance(ledger["spent"], int) or not 0 <= ledger["spent"] <= DAILY_LIMIT:
            raise ValueError("invalid daily quota ledger")
        if ledger["day"] != day:
            ledger = {"day": day, "spent": 0}
    else:
        # An earlier version did not persist usage. Do not assume its daily quota is unused.
        used_today = Path(results).exists() and str(read(results).get("generatedAt", "")).startswith(day)
        ledger = {"day": day, "spent": DAILY_LIMIT if used_today else 0}
    if ledger.get("runId") == run_id:
        return 0
    granted = min(max(0, requested), DAILY_LIMIT - ledger["spent"])
    ledger.update(spent=ledger["spent"] + granted, runId=run_id,
                  reserved=granted, settled=False)
    write(path, ledger)
    return granted


def settle(path, usage_path, run_id):
    if not Path(usage_path).exists():
        return
    ledger, usage = read(path), read(usage_path)
    if (ledger.get("runId") != run_id or ledger.get("settled") or
            ledger.get("day") != usage.get("day") or not usage.get("finished")):
        return
    used = usage.get("requests")
    if not isinstance(used, int) or not 0 <= used <= ledger["reserved"]:
        raise ValueError("invalid scanner request count")
    if usage.get("quotaExceeded"):
        ledger["spent"] = DAILY_LIMIT
    else:
        ledger["spent"] -= ledger["reserved"] - used
    ledger["settled"] = True
    write(path, ledger)


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    r = sub.add_parser("reserve")
    r.add_argument("--ledger", required=True)
    r.add_argument("--results", required=True)
    r.add_argument("--requested", type=int, required=True)
    r.add_argument("--run-id", required=True)
    s = sub.add_parser("settle")
    s.add_argument("--ledger", required=True)
    s.add_argument("--usage", required=True)
    s.add_argument("--run-id", required=True)
    args = parser.parse_args()
    if args.command == "reserve":
        day = day_now()
        print(reserve(args.ledger, args.results, args.requested, args.run_id, day), day)
    else:
        settle(args.ledger, args.usage, args.run_id)


if __name__ == "__main__":
    main()

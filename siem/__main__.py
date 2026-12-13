"""Command line interface: python -m siem {serve,ingest,alerts,reset}."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .app import SAMPLE_DIR, SAMPLE_YEAR, create_app
from .engine import ingest_text
from .storage import Storage

COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m"}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="siem", description="Mini SIEM log monitoring system")
    p.add_argument("--db", default=os.environ.get("SIEM_DB", "siem.db"), help="SQLite database path (default: siem.db)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="start the dashboard")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=5000)
    i = sub.add_parser("ingest", help="parse log files and run detection")
    i.add_argument("files", nargs="*", help="log files (default: bundled sample data)")
    i.add_argument("--format", choices=["auto", "auth", "nginx"], default="auto")
    i.add_argument("--year", type=int, help="year for auth.log timestamps (syslog omits it)")
    a = sub.add_parser("alerts", help="print stored alerts")
    a.add_argument("--severity", choices=["critical", "high", "medium", "low"])
    sub.add_parser("reset", help="delete all stored data")
    args = p.parse_args(argv)

    if args.cmd == "serve":
        create_app(args.db).run(host=args.host, port=args.port)
        return 0

    storage = Storage(args.db)
    if args.cmd == "reset":
        storage.reset()
        print("All events and alerts deleted.")
    elif args.cmd == "ingest":
        paths = [Path(f) for f in args.files] or sorted(SAMPLE_DIR.glob("*.log"))
        year = args.year or (None if args.files else SAMPLE_YEAR)
        for path in paths:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
                r = ingest_text(storage, text, path.name, args.format, year)
            except (OSError, ValueError) as e:
                print(f"error: {path}: {e}", file=sys.stderr)
                return 1
            note = " (already ingested, skipped)" if r["duplicate"] else ""
            print(f"{path.name}: {r['parsed']} events parsed from {r['lines']} lines [{r['format']}]{note}")
        print(f"{len(storage.list_alerts())} alerts stored in {args.db}")
    elif args.cmd == "alerts":
        rows = storage.list_alerts(args.severity)
        if not rows:
            print("No alerts. Run `python -m siem ingest` first.")
        for r in rows:
            c = COLORS.get(r["severity"], "")
            print(f"{c}{r['severity'].upper():8}\033[0m {r['first_seen']}  {r['title']}  [{r['src_ip'] or r['user'] or '-'}]  x{r['count']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

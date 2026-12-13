"""Ingest + detection pipeline: parse -> store -> run rules -> store alerts."""
from __future__ import annotations

import hashlib

from .models import SEVERITY_ORDER
from .parsers import parse_lines
from .rules import DEFAULT_CONFIG, RULES
from .storage import Storage


def analyze(events, config=None):
    """Run every detection rule over the events and return alerts sorted by severity then time."""
    cfg = {**DEFAULT_CONFIG, **(config or {})}
    evs = sorted(events, key=lambda e: e.ts)
    alerts = []
    for rule in RULES:
        alerts.extend(rule(evs, cfg, list(alerts)))
    alerts.sort(key=lambda a: (SEVERITY_ORDER[a.severity], a.first_seen))
    return alerts


def ingest_text(storage: Storage, text: str, filename: str = "upload", fmt: str = "auto",
                year: int | None = None, config=None) -> dict:
    """Parse a log file, store its events, and re-run detection over everything stored."""
    sha = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
    if storage.seen_ingest(sha):
        return {"filename": filename, "duplicate": True, "lines": 0, "parsed": 0, "ignored": 0,
                "format": fmt, "alerts_total": len(storage.list_alerts())}
    events, stats, resolved = parse_lines(text.splitlines(), fmt, year)
    storage.add_events(events, sha, filename, resolved)
    alerts = analyze(storage.all_events(), config)
    storage.replace_alerts(alerts)
    return {"filename": filename, "duplicate": False, "format": resolved, "alerts_total": len(alerts), **stats}

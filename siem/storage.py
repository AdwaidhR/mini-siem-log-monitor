"""SQLite persistence for events, alerts and ingest history."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import asdict

from .models import Alert, Event, SEVERITY_ORDER

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, source TEXT, host TEXT, etype TEXT,
    user TEXT, src_ip TEXT, raw TEXT, extra TEXT);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(src_ip);
CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY, rule_id TEXT, title TEXT, severity TEXT, mitre TEXT, src_ip TEXT, user TEXT, host TEXT,
    first_seen TEXT, last_seen TEXT, count INTEGER, description TEXT, recommendation TEXT, evidence TEXT,
    status TEXT NOT NULL DEFAULT 'open');
CREATE TABLE IF NOT EXISTS ingests (
    sha256 TEXT PRIMARY KEY, filename TEXT, source TEXT, parsed INTEGER, ingested_at TEXT DEFAULT CURRENT_TIMESTAMP);
"""
STATUSES = ("open", "acknowledged", "closed")


class Storage:
    def __init__(self, path: str = "siem.db"):
        self.path = path
        with self._conn() as c:
            c.executescript(SCHEMA)

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    # ------------------------------------------------------------ ingests
    def seen_ingest(self, sha: str) -> bool:
        with self._conn() as c:
            return c.execute("SELECT 1 FROM ingests WHERE sha256=?", (sha,)).fetchone() is not None

    def add_events(self, events: list[Event], sha: str, filename: str, source: str):
        with self._conn() as c:
            c.executemany(
                "INSERT INTO events (ts,source,host,etype,user,src_ip,raw,extra) VALUES (?,?,?,?,?,?,?,?)",
                [(e.ts, e.source, e.host, e.etype, e.user, e.src_ip, e.raw, json.dumps(e.extra)) for e in events])
            c.execute("INSERT INTO ingests (sha256,filename,source,parsed) VALUES (?,?,?,?)",
                      (sha, filename, source, len(events)))

    def all_events(self) -> list[Event]:
        with self._conn() as c:
            rows = c.execute("SELECT * FROM events ORDER BY ts, id").fetchall()
        return [Event(ts=r["ts"], source=r["source"], host=r["host"], etype=r["etype"], raw=r["raw"],
                      user=r["user"], src_ip=r["src_ip"], extra=json.loads(r["extra"] or "{}")) for r in rows]

    def query_events(self, limit=100, etype=None, ip=None, q=None):
        sql, args = "SELECT ts,source,host,etype,user,src_ip,raw,extra FROM events WHERE 1=1", []
        if etype:
            sql += " AND etype=?"; args.append(etype)
        if ip:
            sql += " AND src_ip=?"; args.append(ip)
        if q:
            sql += " AND raw LIKE ?"; args.append(f"%{q}%")
        sql += " ORDER BY ts DESC, id DESC LIMIT ?"
        args.append(limit)
        with self._conn() as c:
            rows = c.execute(sql, args).fetchall()
        return [{**dict(r), "extra": json.loads(r["extra"] or "{}")} for r in rows]

    # ------------------------------------------------------------- alerts
    def replace_alerts(self, alerts: list[Alert]):
        """Replace stored alerts with a fresh analysis, preserving analyst triage status."""
        with self._conn() as c:
            old = {r["id"]: r["status"] for r in c.execute("SELECT id,status FROM alerts")}
            c.execute("DELETE FROM alerts")
            c.executemany(
                "INSERT OR REPLACE INTO alerts (id,rule_id,title,severity,mitre,src_ip,user,host,first_seen,last_seen,count,"
                "description,recommendation,evidence,status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(a.id, a.rule_id, a.title, a.severity, json.dumps(a.mitre), a.src_ip, a.user, a.host, a.first_seen,
                  a.last_seen, a.count, a.description, a.recommendation, json.dumps(a.evidence),
                  old.get(a.id, "open")) for a in alerts])

    @staticmethod
    def _alert_row(r):
        d = dict(r)
        d["mitre"] = json.loads(d["mitre"] or "[]")
        d["evidence"] = json.loads(d["evidence"] or "[]")
        return d

    def list_alerts(self, severity=None, status=None, q=None):
        sql, args = "SELECT * FROM alerts WHERE 1=1", []
        if severity:
            sql += " AND severity=?"; args.append(severity)
        if status:
            sql += " AND status=?"; args.append(status)
        if q:
            sql += " AND (title LIKE ? OR src_ip LIKE ? OR user LIKE ? OR description LIKE ?)"
            args += [f"%{q}%"] * 4
        with self._conn() as c:
            rows = [self._alert_row(r) for r in c.execute(sql, args)]
        rows.sort(key=lambda a: (SEVERITY_ORDER.get(a["severity"], 9), a["first_seen"]))
        return rows

    def get_alert(self, alert_id: str):
        with self._conn() as c:
            r = c.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        return self._alert_row(r) if r else None

    def set_status(self, alert_id: str, status: str) -> bool:
        if status not in STATUSES:
            raise ValueError(f"Status must be one of: {', '.join(STATUSES)}.")
        with self._conn() as c:
            return c.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id)).rowcount > 0

    # ------------------------------------------------------------ summary
    def summary(self):
        with self._conn() as c:
            total = c.execute("SELECT COUNT(*) n FROM events").fetchone()["n"]
            rng = c.execute("SELECT MIN(ts) a, MAX(ts) b FROM events").fetchone()
            sources = [dict(r) for r in c.execute("SELECT source, COUNT(*) count FROM events GROUP BY source")]
            buckets = {r["h"]: dict(r) for r in c.execute(
                "SELECT substr(ts,1,13) h, "
                "SUM(etype='ssh_failed') failed_logins, SUM(etype='ssh_accepted') successful_logins, "
                "SUM(etype='http_request' AND json_extract(extra,'$.status')>=400) web_errors "
                "FROM events GROUP BY h ORDER BY h")}
        alerts = self.list_alerts()
        by_sev = {s: 0 for s in SEVERITY_ORDER}
        techniques, ips = {}, {}
        for a in alerts:
            by_sev[a["severity"]] += 1
            for m in a["mitre"]:
                t = techniques.setdefault(m["id"], {**m, "alerts": 0})
                t["alerts"] += 1
            if a["src_ip"]:
                s = ips.setdefault(a["src_ip"], {"ip": a["src_ip"], "alerts": 0, "events": 0, "severity": "low"})
                s["alerts"] += 1
                s["events"] = max(s["events"], a["count"])
                if SEVERITY_ORDER[a["severity"]] < SEVERITY_ORDER[s["severity"]]:
                    s["severity"] = a["severity"]
        top = sorted(ips.values(), key=lambda s: (SEVERITY_ORDER[s["severity"]], -s["events"]))[:6]
        return {
            "events_total": total, "alerts_total": len(alerts),
            "alerts_open": sum(1 for a in alerts if a["status"] == "open"),
            "by_severity": by_sev, "sources": sources,
            "time_range": {"first": rng["a"], "last": rng["b"]},
            "timeline": self._fill_hours(buckets), "top_sources": top,
            "mitre": sorted(techniques.values(), key=lambda t: -t["alerts"]),
        }

    @staticmethod
    def _fill_hours(buckets):
        from datetime import datetime, timedelta
        if not buckets:
            return []
        keys = sorted(buckets)
        cur = datetime.fromisoformat(keys[0] + ":00:00")
        end = datetime.fromisoformat(keys[-1] + ":00:00")
        out = []
        while cur <= end and len(out) < 24 * 31:
            k = cur.strftime("%Y-%m-%dT%H")
            b = buckets.get(k, {})
            out.append({"hour": k, "failed_logins": b.get("failed_logins") or 0,
                        "successful_logins": b.get("successful_logins") or 0, "web_errors": b.get("web_errors") or 0})
            cur += timedelta(hours=1)
        return out

    def reset(self):
        with self._conn() as c:
            for t in ("events", "alerts", "ingests"):
                c.execute(f"DELETE FROM {t}")

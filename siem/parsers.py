"""Log parsers: Linux auth.log (syslog format) and nginx/Apache combined access logs."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from .models import Event

SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-/.]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
FAILED_RE = re.compile(
    r"^Failed (?P<method>[\w-]+) for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)"
)
ACCEPTED_RE = re.compile(
    r"^Accepted (?P<method>[\w-]+) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port (?P<port>\d+)"
)
SUDO_CMD_RE = re.compile(
    r"^(?P<user>\S+)\s*:\s*(?:TTY=\S+\s*;\s*)?PWD=(?P<pwd>[^;]*);\s*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.*)$"
)
SUDO_FAIL_RE = re.compile(r"authentication failure;.*\buser=(?P<user>\S+)\s*$")
USERADD_RE = re.compile(r"^new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+)")

NGINX_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: (?P<proto>[^"]*))?" '
    r'(?P<status>\d{3}) (?P<size>\d+|-) "(?P<ref>[^"]*)" "(?P<ua>[^"]*)"'
)

FORMATS = ("auto", "auth", "nginx")


def parse_auth_line(line: str, year: int) -> Event | None:
    """Parse one auth.log line. Returns None for lines that are not security-relevant."""
    line = line.rstrip("\r\n")
    m = SYSLOG_RE.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    base = dict(ts=ts.isoformat(timespec="seconds"), source="auth", host=m["host"], raw=line)
    msg, proc = m["msg"], m["proc"]

    if proc == "sshd":
        f = FAILED_RE.match(msg)
        if f:
            return Event(etype="ssh_failed", user=f["user"], src_ip=f["ip"],
                         extra={"method": f["method"], "invalid_user": bool(f["invalid"]), "port": int(f["port"])},
                         **base)
        a = ACCEPTED_RE.match(msg)
        if a:
            return Event(etype="ssh_accepted", user=a["user"], src_ip=a["ip"],
                         extra={"method": a["method"], "port": int(a["port"])}, **base)
    elif proc == "sudo":
        c = SUDO_CMD_RE.match(msg)
        if c:
            return Event(etype="sudo_command", user=c["user"],
                         extra={"target_user": c["target"], "command": c["cmd"].strip(), "pwd": c["pwd"].strip()},
                         **base)
        sf = SUDO_FAIL_RE.search(msg)
        if sf:
            return Event(etype="sudo_auth_failure", user=sf["user"], **base)
    elif proc == "useradd":
        u = USERADD_RE.match(msg)
        if u:
            return Event(etype="user_added", user=u["user"], extra={"uid": int(u["uid"])}, **base)
    return None


def parse_nginx_line(line: str) -> Event | None:
    """Parse one nginx/Apache combined-format access log line."""
    line = line.rstrip("\r\n")
    m = NGINX_RE.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc).replace(tzinfo=None)
    except ValueError:
        return None
    return Event(
        ts=ts.isoformat(timespec="seconds"), source="nginx", host="webserver", etype="http_request",
        raw=line, src_ip=m["ip"],
        extra={"method": m["method"], "path": m["path"], "status": int(m["status"]),
               "size": 0 if m["size"] == "-" else int(m["size"]), "ua": m["ua"], "referer": m["ref"]},
    )


def detect_format(lines: list[str]) -> str:
    """Guess the log format from the first non-empty lines."""
    sample = [l for l in lines if l.strip()][:20]
    if not sample:
        raise ValueError("The file is empty.")
    nginx = sum(1 for l in sample if NGINX_RE.match(l))
    syslog = sum(1 for l in sample if SYSLOG_RE.match(l))
    if nginx == 0 and syslog == 0:
        raise ValueError("Unrecognised log format. Supported: Linux auth.log (syslog) and nginx/Apache combined access logs.")
    return "nginx" if nginx >= syslog else "auth"


def parse_lines(lines: list[str], fmt: str = "auto", year: int | None = None):
    """Parse many lines. Returns (events, stats, resolved_format)."""
    if fmt not in FORMATS:
        raise ValueError(f"Unknown format '{fmt}'. Choose one of: {', '.join(FORMATS)}.")
    if fmt == "auto":
        fmt = detect_format(lines)
    year = year or datetime.now().year
    events, total = [], 0
    for line in lines:
        if not line.strip():
            continue
        total += 1
        ev = parse_nginx_line(line) if fmt == "nginx" else parse_auth_line(line, year)
        if ev:
            events.append(ev)
    return events, {"lines": total, "parsed": len(events), "ignored": total - len(events)}, fmt

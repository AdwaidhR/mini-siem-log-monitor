"""Detection rules.

Every rule has the signature ``rule(events, cfg, prior_alerts) -> list[Alert]``.
``events`` is sorted by timestamp. ``prior_alerts`` lets a rule correlate with alerts
raised earlier in the pipeline. Thresholds live in DEFAULT_CONFIG so they can be tuned.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from datetime import datetime
from urllib.parse import unquote

from .models import Alert, Event, MITRE

DEFAULT_CONFIG = {
    "bruteforce_threshold": 5,        # failed logins in one burst
    "bruteforce_gap": 60,             # seconds of silence that ends a burst
    "bruteforce_max_users": 3,        # more distinct accounts than this => password spraying
    "spray_min_users": 5,
    "spray_gap": 300,
    "compromise_lookback": 600,       # seconds
    "compromise_min_failures": 5,
    "off_hours_start": 0,             # inclusive, UTC hour
    "off_hours_end": 5,               # exclusive
    "sudo_fail_threshold": 3,
    "sudo_fail_gap": 300,
    "newuser_correlation_window": 3600,
    "web_signature_gap": 300,
    "web_404_threshold": 15,
    "web_404_gap": 60,
    "web_login_threshold": 10,
    "web_login_gap": 60,
}


# ---------------------------------------------------------------- helpers
def _dt(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


def _secs(a: str, b: str) -> float:
    return (_dt(b) - _dt(a)).total_seconds()


def _group(events, keyfn):
    out = defaultdict(list)
    for e in events:
        out[keyfn(e)].append(e)
    return out


def _bursts(events, gap):
    """Split time-sorted events into bursts separated by more than ``gap`` seconds."""
    out, cur = [], []
    for e in events:
        if cur and _secs(cur[-1].ts, e.ts) > gap:
            out.append(cur)
            cur = []
        cur.append(e)
    if cur:
        out.append(cur)
    return out


def _evidence(events, head=6, tail=2):
    raws = [e.raw for e in events]
    if len(raws) <= head + tail:
        return raws
    return raws[:head] + [f"... {len(raws) - head - tail} more matching events ..."] + raws[-tail:]


def _alert(rule_id, title, severity, mitre_ids, first, last, count, description, recommendation,
           evidence, src_ip=None, user=None, host=None, key=""):
    digest = hashlib.sha1(f"{rule_id}|{src_ip}|{user}|{first}|{key}".encode()).hexdigest()[:12]
    return Alert(id=digest, rule_id=rule_id, title=title, severity=severity,
                 mitre=[MITRE[m] for m in mitre_ids], first_seen=first, last_seen=last, count=count,
                 description=description, recommendation=recommendation, evidence=evidence,
                 src_ip=src_ip, user=user, host=host)


def _failures(events):
    return [e for e in events if e.etype == "ssh_failed" and e.src_ip]


# ------------------------------------------------------------ SSH / auth rules
def ssh_bruteforce(events, cfg, prior):
    """Many failed SSH logins from one IP against a small set of accounts."""
    alerts = []
    for ip, evs in _group(_failures(events), lambda e: e.src_ip).items():
        for b in _bursts(evs, cfg["bruteforce_gap"]):
            users = sorted({e.user for e in b})
            if len(b) >= cfg["bruteforce_threshold"] and len(users) <= cfg["bruteforce_max_users"]:
                dur = int(_secs(b[0].ts, b[-1].ts))
                alerts.append(_alert(
                    "ssh_bruteforce", "SSH brute-force attack", "high", ["T1110.001"],
                    b[0].ts, b[-1].ts, len(b),
                    f"{len(b)} failed SSH logins from {ip} in {dur}s against account(s): {', '.join(users)}.",
                    "Block the source IP at the firewall, enforce key-based authentication, and deploy fail2ban or equivalent rate limiting. Check whether any login from this IP succeeded.",
                    _evidence(b), src_ip=ip, host=b[0].host))
    return alerts


def ssh_password_spray(events, cfg, prior):
    """Failed SSH logins from one IP spread across many different accounts."""
    alerts = []
    for ip, evs in _group(_failures(events), lambda e: e.src_ip).items():
        for b in _bursts(evs, cfg["spray_gap"]):
            users = sorted({e.user for e in b})
            if len(users) >= cfg["spray_min_users"]:
                dur = int(_secs(b[0].ts, b[-1].ts))
                alerts.append(_alert(
                    "ssh_password_spray", "SSH password spraying", "high", ["T1110.003"],
                    b[0].ts, b[-1].ts, len(b),
                    f"{ip} tried {len(users)} different accounts ({len(b)} attempts in {dur}s): {', '.join(users[:10])}{'...' if len(users) > 10 else ''}.",
                    "Block the source IP, review whether any listed account exists, and confirm no account logged in from this address.",
                    _evidence(b), src_ip=ip, host=b[0].host))
    return alerts


def ssh_compromise(events, cfg, prior):
    """A successful SSH login shortly after a run of failures from the same IP."""
    fails = _group(_failures(events), lambda e: e.src_ip)
    alerts = []
    for e in events:
        if e.etype != "ssh_accepted" or not e.src_ip:
            continue
        window = [f for f in fails.get(e.src_ip, []) if 0 <= _secs(f.ts, e.ts) <= cfg["compromise_lookback"]]
        if len(window) >= cfg["compromise_min_failures"]:
            alerts.append(_alert(
                "ssh_compromise", "Successful login after brute-force attempts", "critical", ["T1110.001", "T1078"],
                window[0].ts, e.ts, len(window) + 1,
                f"{e.src_ip} logged in as '{e.user}' ({e.extra.get('method')}) after {len(window)} failed attempts in the previous "
                f"{cfg['compromise_lookback'] // 60} minutes. The account is likely compromised.",
                "Treat as an active incident: disable the account, kill its sessions, rotate credentials, block the IP, and review everything this user did after the login.",
                _evidence(window) + [e.raw], src_ip=e.src_ip, user=e.user, host=e.host))
    return alerts


def root_ssh_login(events, cfg, prior):
    """Direct SSH login as root."""
    return [_alert(
        "root_ssh_login", "Direct root login over SSH", "high", ["T1078.003"], e.ts, e.ts, 1,
        f"root logged in over SSH from {e.src_ip} using {e.extra.get('method')}.",
        "Disable PermitRootLogin, require named accounts plus sudo, and verify the source IP is expected.",
        [e.raw], src_ip=e.src_ip, user="root", host=e.host)
        for e in events if e.etype == "ssh_accepted" and e.user == "root"]


def off_hours_login(events, cfg, prior):
    """Successful SSH login during unusual hours (already covered logins are skipped)."""
    covered = {(a.src_ip, a.user, a.last_seen) for a in prior if a.rule_id == "ssh_compromise"}
    alerts = []
    for e in events:
        if e.etype != "ssh_accepted" or e.user == "root":
            continue
        hour = _dt(e.ts).hour
        if cfg["off_hours_start"] <= hour < cfg["off_hours_end"] and (e.src_ip, e.user, e.ts) not in covered:
            alerts.append(_alert(
                "off_hours_login", "SSH login during off-hours", "medium", ["T1078"], e.ts, e.ts, 1,
                f"'{e.user}' logged in from {e.src_ip} at {e.ts[11:16]} UTC, outside normal working hours.",
                "Confirm with the user or their manager that this login was expected.",
                [e.raw], src_ip=e.src_ip, user=e.user, host=e.host))
    return alerts


def sudo_failures(events, cfg, prior):
    """Repeated sudo authentication failures by one user."""
    alerts = []
    fails = [e for e in events if e.etype == "sudo_auth_failure"]
    for user, evs in _group(fails, lambda e: e.user).items():
        for b in _bursts(evs, cfg["sudo_fail_gap"]):
            if len(b) >= cfg["sudo_fail_threshold"]:
                alerts.append(_alert(
                    "sudo_failures", "Repeated sudo authentication failures", "medium", ["T1548.003"],
                    b[0].ts, b[-1].ts, len(b),
                    f"'{user}' failed sudo authentication {len(b)} times within {int(_secs(b[0].ts, b[-1].ts))}s.",
                    "Contact the user. If they were not typing, investigate for a hijacked session or someone using an unlocked terminal.",
                    _evidence(b), user=user, host=b[0].host))
    return alerts


SENSITIVE_SUDO = [
    (re.compile(r"/etc/shadow"), "reads the password hash file", "T1003.008"),
    (re.compile(r"/etc/sudoers"), "touches the sudoers configuration", "T1548.003"),
    (re.compile(r"(curl|wget)\b.*\|\s*(ba)?sh"), "downloads and executes a remote script", "T1105"),
    (re.compile(r"\bnc(at)?\b.*\s-e\b|bash -i"), "opens a possible reverse shell", "T1105"),
]


def sensitive_sudo(events, cfg, prior):
    """Privileged commands commonly used for credential theft or remote code execution."""
    alerts = []
    for e in events:
        if e.etype != "sudo_command":
            continue
        cmd = e.extra.get("command", "")
        for pattern, what, tech in SENSITIVE_SUDO:
            if pattern.search(cmd):
                alerts.append(_alert(
                    "sensitive_sudo", "Sensitive privileged command", "high", [tech], e.ts, e.ts, 1,
                    f"'{e.user}' ran a command as {e.extra.get('target_user')} that {what}: {cmd}",
                    "Verify the command was authorised. If not, isolate the host and review the user's recent sessions.",
                    [e.raw], user=e.user, host=e.host, key=cmd))
                break
    return alerts


def new_user_created(events, cfg, prior):
    """New local account. Escalates when it follows a suspected compromise on the same host."""
    compromises = [a for a in prior if a.rule_id == "ssh_compromise"]
    alerts = []
    for e in events:
        if e.etype != "user_added":
            continue
        related = [c for c in compromises if c.host == e.host and 0 <= _secs(c.last_seen, e.ts) <= cfg["newuser_correlation_window"]]
        if related:
            c = related[-1]
            alerts.append(_alert(
                "new_user_created", "New account created after suspected compromise", "high", ["T1136.001"],
                e.ts, e.ts, 1,
                f"Account '{e.user}' was created {int(_secs(c.last_seen, e.ts) // 60)} min after '{c.user}' logged in from {c.src_ip} following brute-force attempts. Likely persistence.",
                "Disable and remove the new account, then audit authorized_keys, cron jobs and services for other persistence.",
                [e.raw], user=e.user, src_ip=c.src_ip, host=e.host))
        else:
            alerts.append(_alert(
                "new_user_created", "New local account created", "medium", ["T1136.001"], e.ts, e.ts, 1,
                f"Local account '{e.user}' (UID {e.extra.get('uid')}) was created.",
                "Confirm the account matches an approved change request.",
                [e.raw], user=e.user, host=e.host))
    return alerts


# ------------------------------------------------------------------ web rules
WEB_SIGNATURES = [
    ("SQL injection", re.compile(
        r"(union(\s|/\*.*?\*/)+select|'\s*or\s*'?\d|\bor\s+1\s*=\s*1|information_schema|sleep\(\d+\)|benchmark\(|;\s*drop\s+table)", re.I)),
    ("Path traversal", re.compile(r"(\.\./|\.\.\\)")),
    ("Cross-site scripting", re.compile(r"(<script|javascript:|onerror\s*=)", re.I)),
    ("Log4Shell JNDI lookup", re.compile(r"\$\{jndi:", re.I)),
    ("Command injection", re.compile(r"((;|\|\||&&)\s*(cat|id|whoami|wget|curl)\b|/bin/(ba)?sh)", re.I)),
]
SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wpscan|nuclei|acunetix|nessus|zgrab)", re.I)


def _decode(s: str) -> str:
    return unquote(unquote(s.replace("+", " ")))


def _http(events):
    return [e for e in events if e.etype == "http_request" and e.src_ip]


def web_attack_signatures(events, cfg, prior):
    """Requests containing well-known injection or exploitation payloads."""
    hits = defaultdict(list)
    for e in _http(events):
        path = _decode(e.extra.get("path", ""))
        for name, pattern in WEB_SIGNATURES:
            text = path + " " + e.extra.get("ua", "") if name == "Log4Shell JNDI lookup" else path
            if pattern.search(text):
                hits[(e.src_ip, name)].append((e, path))
    alerts = []
    for (ip, name), items in hits.items():
        for b in _bursts([i[0] for i in items], cfg["web_signature_gap"]):
            sample = next(p for ev, p in items if ev is b[0])
            alerts.append(_alert(
                f"web_{name.lower().replace(' ', '_').replace('-', '_')}", f"Web attack: {name}", "high", ["T1190"],
                b[0].ts, b[-1].ts, len(b),
                f"{len(b)} request(s) from {ip} contained {name.lower()} payloads. First example: {sample[:120]}",
                "Block the source IP at the WAF, confirm the application is patched and uses parameterised queries / input validation, and check for 200 responses that may indicate success.",
                _evidence(b), src_ip=ip, host=b[0].host, key=name))
    return alerts


def web_scanner_useragent(events, cfg, prior):
    """Requests whose User-Agent identifies an automated attack or scanning tool."""
    alerts = []
    flagged = [e for e in _http(events) if SCANNER_UA.search(e.extra.get("ua", ""))]
    for ip, evs in _group(flagged, lambda e: e.src_ip).items():
        tool = SCANNER_UA.search(evs[0].extra["ua"]).group(1).lower()
        alerts.append(_alert(
            "web_scanner_useragent", f"Automated scanner detected ({tool})", "medium", ["T1595.002"],
            evs[0].ts, evs[-1].ts, len(evs),
            f"{ip} sent {len(evs)} requests with the '{tool}' tool signature in its User-Agent.",
            "Block or rate-limit the source. Scanner tools are often followed by exploitation attempts.",
            _evidence(evs), src_ip=ip, host=evs[0].host))
    return alerts


def web_dir_scan(events, cfg, prior):
    """A burst of 404 responses to one client, typical of forced browsing."""
    alerts = []
    notfound = [e for e in _http(events) if e.extra.get("status") == 404]
    for ip, evs in _group(notfound, lambda e: e.src_ip).items():
        for b in _bursts(evs, cfg["web_404_gap"]):
            if len(b) >= cfg["web_404_threshold"]:
                paths = sorted({e.extra["path"] for e in b})
                alerts.append(_alert(
                    "web_dir_scan", "Directory and file enumeration", "medium", ["T1595.003"],
                    b[0].ts, b[-1].ts, len(b),
                    f"{len(b)} requests from {ip} returned 404 within {int(_secs(b[0].ts, b[-1].ts))}s ({len(paths)} unique paths probed).",
                    "Block or rate-limit the source and make sure sensitive paths (.git, backups, admin panels) are not exposed.",
                    _evidence(b), src_ip=ip, host=b[0].host))
    return alerts


LOGIN_PATH = re.compile(r"(login|signin|auth)", re.I)


def web_login_bruteforce(events, cfg, prior):
    """Burst of failed web logins from one client (credential stuffing)."""
    alerts = []
    failed = [e for e in _http(events) if e.extra.get("method") == "POST"
              and LOGIN_PATH.search(e.extra.get("path", "")) and e.extra.get("status") in (401, 403)]
    for ip, evs in _group(failed, lambda e: e.src_ip).items():
        for b in _bursts(evs, cfg["web_login_gap"]):
            if len(b) >= cfg["web_login_threshold"]:
                alerts.append(_alert(
                    "web_login_bruteforce", "Web login brute-force / credential stuffing", "high", ["T1110.004"],
                    b[0].ts, b[-1].ts, len(b),
                    f"{len(b)} failed logins to {b[0].extra['path']} from {ip} in {int(_secs(b[0].ts, b[-1].ts))}s.",
                    "Add rate limiting and CAPTCHA to the login form, enforce MFA, and check for any successful login from this IP.",
                    _evidence(b), src_ip=ip, host=b[0].host))
    return alerts


# Order matters: correlation rules run after the rules they depend on.
RULES = [
    ssh_bruteforce, ssh_password_spray, ssh_compromise, root_ssh_login, off_hours_login,
    sudo_failures, sensitive_sudo, new_user_created,
    web_attack_signatures, web_scanner_useragent, web_dir_scan, web_login_bruteforce,
]


def rule_catalog():
    return [{"id": fn.__name__, "description": (fn.__doc__ or "").strip()} for fn in RULES]

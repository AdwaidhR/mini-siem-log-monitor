"""Data models shared by the parsers, detection rules, storage and API."""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# MITRE ATT&CK techniques referenced by the detection rules.
MITRE = {
    "T1110.001": {"id": "T1110.001", "name": "Password Guessing", "tactic": "Credential Access"},
    "T1110.003": {"id": "T1110.003", "name": "Password Spraying", "tactic": "Credential Access"},
    "T1110.004": {"id": "T1110.004", "name": "Credential Stuffing", "tactic": "Credential Access"},
    "T1078": {"id": "T1078", "name": "Valid Accounts", "tactic": "Initial Access"},
    "T1078.003": {"id": "T1078.003", "name": "Local Accounts", "tactic": "Persistence"},
    "T1136.001": {"id": "T1136.001", "name": "Create Account: Local Account", "tactic": "Persistence"},
    "T1548.003": {"id": "T1548.003", "name": "Sudo and Sudo Caching", "tactic": "Privilege Escalation"},
    "T1003.008": {"id": "T1003.008", "name": "/etc/passwd and /etc/shadow", "tactic": "Credential Access"},
    "T1105": {"id": "T1105", "name": "Ingress Tool Transfer", "tactic": "Command and Control"},
    "T1190": {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    "T1595.002": {"id": "T1595.002", "name": "Vulnerability Scanning", "tactic": "Reconnaissance"},
    "T1595.003": {"id": "T1595.003", "name": "Wordlist Scanning", "tactic": "Reconnaissance"},
}


@dataclass
class Event:
    """A normalised log event. Timestamps are ISO-8601 strings, treated as UTC."""

    ts: str
    source: str            # "auth" or "nginx"
    host: str
    etype: str             # ssh_failed, ssh_accepted, sudo_command, sudo_auth_failure, user_added, http_request
    raw: str
    user: str | None = None
    src_ip: str | None = None
    extra: dict = field(default_factory=dict)


@dataclass
class Alert:
    id: str
    rule_id: str
    title: str
    severity: str
    mitre: list
    first_seen: str
    last_seen: str
    count: int
    description: str
    recommendation: str
    evidence: list
    src_ip: str | None = None
    user: str | None = None
    host: str | None = None
    status: str = "open"

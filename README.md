# Mini SIEM: Log Monitoring and Alerting

A small, working SIEM written in Python. It ingests Linux `auth.log` and nginx access logs, normalises them into events, runs 12 detection rules mapped to MITRE ATT&CK, and presents the results in a SOC-style dashboard with alert triage.

![Dashboard](docs/screenshots/01-dashboard.png)

All screenshots in this repository are captured from the running application by [`scripts/take_screenshots.py`](scripts/take_screenshots.py), which also asserts that the UI behaves as described.

## Why this is useful in a SOC

A Tier 1 analyst's daily work is triaging alerts: deciding what is real, how serious it is, and what to do next. This project reproduces that loop end to end:

- **Collect** raw logs from two common sources (SSH/sudo/account events and web server traffic).
- **Detect** attack patterns with transparent, tunable rules, not black-box scoring.
- **Correlate** related activity. A successful login after a brute-force burst becomes a *critical* alert, and an account created shortly after that login is escalated as likely persistence.
- **Triage** from an analyst view: severity, ATT&CK technique, the raw evidence lines, a recommended response, and an Open / Acknowledged / Closed status.

## Features

| Area | What it does |
|---|---|
| Parsing | Linux `auth.log` (sshd, sudo, useradd) and nginx/Apache combined access logs, with format auto-detection |
| Detection | 12 rules across SSH, privilege use, account changes and web attacks (table below) |
| Correlation | Compromise detection (failures followed by success), persistence escalation, off-hours suppression of already-covered logins |
| Dashboard | Severity tiles, hourly activity chart with alert markers, top sources, ATT&CK techniques observed, searchable alert table, raw event viewer |
| Triage | Per-alert status that survives re-analysis (alert IDs are deterministic) |
| Safety | Log content is attacker-controlled, so the UI renders it with `textContent` only and the server sends a strict Content-Security-Policy |
| Interfaces | Web dashboard, JSON REST API, command-line tool |

## Detection rules

| Rule | Severity | ATT&CK | Logic (defaults) |
|---|---|---|---|
| `ssh_bruteforce` | High | T1110.001 | 5 or more failed SSH logins from one IP in a burst (gap of 60 s ends a burst) against at most 3 accounts |
| `ssh_password_spray` | High | T1110.003 | One IP fails against 5 or more different accounts within a 5-minute burst |
| `ssh_compromise` | **Critical** | T1110.001, T1078 | Successful login from an IP with 5 or more failures in the previous 10 minutes |
| `root_ssh_login` | High | T1078.003 | Any direct SSH login as `root` |
| `off_hours_login` | Medium | T1078 | Successful login between 00:00 and 05:00 UTC (skipped if already flagged as a compromise) |
| `sudo_failures` | Medium | T1548.003 | 3 or more sudo authentication failures by one user within a 5-minute burst |
| `sensitive_sudo` | High | T1003.008, T1548.003, T1105 | sudo commands that read `/etc/shadow`, edit sudoers, pipe a download into a shell, or look like a reverse shell |
| `new_user_created` | Medium, or High | T1136.001 | New local account. High if it appears within 60 min of a suspected compromise on the same host |
| `web_attack_signatures` | High | T1190 | SQL injection, path traversal, XSS, Log4Shell, command injection payloads (URL-decoded twice) |
| `web_scanner_useragent` | Medium | T1595.002 | User-Agent of sqlmap, nikto, nmap, gobuster, nuclei and similar tools |
| `web_dir_scan` | Medium | T1595.003 | 15 or more `404` responses to one client within a burst |
| `web_login_bruteforce` | High | T1110.004 | 10 or more failed `POST` requests (401/403) to a login path within a burst |

Thresholds live in `DEFAULT_CONFIG` in [`siem/rules.py`](siem/rules.py). A short design note: "brute force" and "spraying" are separated by how many accounts are targeted (3 or fewer versus 5 or more), so one attack does not raise two alerts.

## Architecture

![Architecture](docs/architecture.svg)

```
siem/
  parsers.py   regex parsers -> normalised Event objects
  rules.py     12 detection rules, thresholds, MITRE mapping
  engine.py    ingest pipeline: parse -> store -> run all rules -> store alerts
  storage.py   SQLite persistence, summaries, triage status
  app.py       Flask REST API + dashboard
  __main__.py  CLI (serve, ingest, alerts, reset)
  static/      dashboard (vanilla JS, inline SVG charts, no external requests)
data/sample/   deterministic synthetic logs (auth.log, access.log)
tests/         43 unit and API tests
scripts/       sample data generator, screenshot/UI test script
```

Every ingest stores the new events and re-runs all rules over everything in the database. This keeps correlation rules simple and correct, at the cost of re-scanning all events each time (fine for the intended scale; see Limitations). Re-uploading an identical file is detected by SHA-256 and skipped.

## Installation

Requires Python 3.10 or newer. Tested on Python 3.12 with Flask 3.1.

```bash
git clone https://github.com/AdwaidhR/mini-siem-log-monitor.git
cd mini-siem-log-monitor
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

### Dashboard

```bash
python -m siem serve             # http://127.0.0.1:5000
```

Open the page and choose **Load sample data**, or **Upload log file** to analyse your own `auth.log` or nginx `access.log`. Click an alert for its evidence, ATT&CK mapping, recommended response and triage buttons.

Auth logs do not contain a year. The sample loader uses 2026; for uploads the current year is assumed (override with the `year` form field on the API, or `--year` on the CLI).

### Command line

```bash
python -m siem ingest                       # analyse the bundled sample logs
python -m siem ingest /var/log/auth.log --year 2026
python -m siem alerts --severity high
python -m siem reset
```

Output with the sample data:

```
access.log: 381 events parsed from 381 lines [nginx]
auth.log: 99 events parsed from 115 lines [auth]
17 alerts stored in siem.db
CRITICAL 2026-03-14T02:10:02  Successful login after brute-force attempts  [198.51.100.23]  x39
HIGH     2026-03-14T02:10:02  SSH brute-force attack  [198.51.100.23]  x38
HIGH     2026-03-14T02:12:22  Sensitive privileged command  [deploy]  x1
HIGH     2026-03-14T02:13:28  New account created after suspected compromise  [198.51.100.23]  x1
...
```

### REST API

| Endpoint | Purpose |
|---|---|
| `GET /api/summary` | Totals, severity counts, hourly timeline, top sources, ATT&CK techniques |
| `GET /api/alerts?severity=&status=&q=` | List alerts |
| `GET /api/alerts/<id>` / `PATCH /api/alerts/<id>` | Alert detail / set status (`open`, `acknowledged`, `closed`) |
| `GET /api/events?type=&ip=&q=&limit=` | Raw normalised events (max 500) |
| `POST /api/ingest` | Upload a log (`file`, optional `format`, `year`) |
| `POST /api/load-sample`, `POST /api/reset` | Load bundled data / clear everything |
| `GET /api/rules` | Rule catalogue |

## Sample data and expected results

`data/sample/` holds 496 log lines (115 auth, 381 web) from one simulated day on host `web01`. It is generated by `scripts/generate_sample_data.py` with a fixed random seed, and uses only reserved documentation IP ranges (RFC 5737, RFC 2544) and private addresses. It mixes normal activity (staff logins, sudo, web browsing, a typo-then-success login) with these scenarios:

| Time (UTC) | Scenario | Detections |
|---|---|---|
| 02:10 | 38 failed logins for `root`/`deploy` from 198.51.100.23, then a successful `deploy` login, `sudo cat /etc/shadow`, a new `support` account, and `curl ... \| sh` | Brute force (High), **compromise (Critical)**, 2 sensitive sudo (High), new account after compromise (High) |
| 03:41 | `alice` logs in at an unusual hour | Off-hours login (Medium) |
| 09:41 | 12 different usernames tried once each from 203.0.113.77 | Password spraying (High) |
| 11:03 | sqlmap sends 60 injection requests from 192.0.2.44 | SQL injection (High), scanner (Medium) |
| 13:27 | gobuster sends 120 requests, all 404, from 192.0.2.55 | Directory enumeration + scanner (Medium) |
| 14:22 | `bob` fails sudo authentication 4 times | Sudo failures (Medium) |
| 15:12 | Path traversal reading `/etc/passwd` from 192.0.2.88 | Path traversal (High) |
| 16:05 | Direct root login from 192.0.2.150 | Root SSH login (High) |
| 18:44 | `${jndi:ldap://...}` in a User-Agent from 192.0.2.99 | Log4Shell (High) |
| 19:02 | `<script>` in a search query from 192.0.2.101 | XSS (High) |
| 20:30 | 45 failed `POST /login` from 192.0.2.66 | Credential stuffing (High) |

Result: **480 events, 17 alerts (1 critical, 11 high, 5 medium)**. The normal traffic produces no alerts, which the test suite checks explicitly.

| | |
|---|---|
| ![Alert detail](docs/screenshots/02-alert-detail.png) | ![Filtered](docs/screenshots/03-filtered-by-ip.png) |

## Testing

```bash
python -m unittest discover -s tests -t . -v      # 43 unit and API tests
pip install -r requirements-dev.txt && playwright install chromium
python scripts/take_screenshots.py                # browser test + regenerates docs/screenshots
```

The unit tests cover each parser (including malformed lines and timezone handling), the boundary of every rule threshold, URL-encoded payload evasion, correlation, deterministic alert IDs, API error handling, idempotent re-ingestion, and triage persistence. The browser script loads the sample data, opens an alert, changes its status, filters, searches, and fails if any browser console error or CSP violation occurs.

## Limitations and future work

- **Batch analysis, not streaming.** There is no log tailing; each upload re-analyses all stored events, which will slow down beyond a few hundred thousand events.
- **Two log sources.** Windows Event Logs, firewall logs and cloud logs are not supported (a Windows detection project is planned separately).
- **Thresholds are tuned to the sample data.** Real environments need baselining; false-positive rates against production traffic are unmeasured.
- **Syslog has no year, and year rollover (December to January) in a single file is not handled.**
- **No authentication on the dashboard.** It binds to `127.0.0.1` by default and uses Flask's development server; do not expose it to a network as is.
- **No IP reputation or GeoIP enrichment.** Planned: threat-intelligence lookups for source IPs.
- Ideas: alert notification (email/webhook), rule configuration file, Sigma rule import, log tailing.

## License

MIT. See [LICENSE](LICENSE).

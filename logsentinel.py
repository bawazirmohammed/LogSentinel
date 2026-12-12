#!/usr/bin/env python3
"""
LogSentinel - a small log analyzer that detects brute-force attacks and
suspicious activity in SSH auth logs and Nginx/Apache access logs.

Standard library only. Run `python logsentinel.py --help` for usage.
Only analyze logs from systems you own or are authorized to monitor.
"""
import argparse
import bisect
import csv
import html
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

# --------------------------------------------------------------------------
# Data models
# --------------------------------------------------------------------------


@dataclass
class Event:
    time: datetime
    source: str          # "ssh" or "web"
    ip: str
    kind: str            # failed_login | accepted_login | http
    user: str = ""
    path: str = ""
    status: int = 0
    agent: str = ""


@dataclass
class Alert:
    time: datetime
    severity: str        # Critical | High | Medium | Low
    rule: str
    ip: str
    description: str
    mitre: str
    count: int = 1


SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

MITRE = {
    "ssh_bruteforce": "T1110.001 Brute Force: Password Guessing",
    "password_spraying": "T1110.003 Brute Force: Password Spraying",
    "login_after_failures": "T1078 Valid Accounts",
    "off_hours_login": "T1078 Valid Accounts",
    "web_scanning": "T1595.003 Active Scanning: Wordlist Scanning",
    "scanner_tool": "T1595 Active Scanning",
    "sql_injection": "T1190 Exploit Public-Facing Application",
    "xss": "T1190 Exploit Public-Facing Application",
    "path_traversal": "T1190 Exploit Public-Facing Application",
    "command_injection": "T1190 Exploit Public-Facing Application",
    "sensitive_file_probe": "T1083 File and Directory Discovery",
}

# --------------------------------------------------------------------------
# Parsers
# --------------------------------------------------------------------------

SYSLOG_TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s")
ISO_TS = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)?)\s"
)
SSH_FAILED = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port \d+"
)
SSH_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for "
    r"(?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port \d+"
)
WEB_LINE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<agent>[^"]*)")?'
)


def _parse_ssh_time(line, year):
    m = ISO_TS.match(line)
    if m:
        ts = m.group("ts").replace("Z", "+00:00")
        try:
            # Drop tz info: we keep the wall-clock time recorded in the log.
            return datetime.fromisoformat(ts).replace(tzinfo=None), m.end()
        except ValueError:
            return None, 0
    m = SYSLOG_TS.match(line)
    if m:
        ts = " ".join(m.group("ts").split())
        try:
            t = datetime.strptime(f"{year} {ts}", "%Y %b %d %H:%M:%S")
        except ValueError:
            return None, 0
        # Syslog has no year; if that puts us in the future, it was last year.
        if t > datetime.now() + timedelta(days=1):
            t = t.replace(year=year - 1)
        return t, m.end()
    return None, 0


def parse_ssh(path, year):
    events = []
    with open(path, errors="replace") as fh:
        for line in fh:
            t, _ = _parse_ssh_time(line, year)
            if t is None:
                continue
            m = SSH_FAILED.search(line)
            if m:
                events.append(Event(t, "ssh", m["ip"], "failed_login", user=m["user"]))
                continue
            m = SSH_ACCEPTED.search(line)
            if m:
                events.append(Event(t, "ssh", m["ip"], "accepted_login", user=m["user"]))
    return events


def parse_web(path):
    events = []
    with open(path, errors="replace") as fh:
        for line in fh:
            m = WEB_LINE.match(line)
            if not m:
                continue
            try:
                t = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
            except ValueError:
                continue
            events.append(
                Event(t, "web", m["ip"], "http", path=m["path"],
                      status=int(m["status"]), agent=m["agent"] or "")
            )
    return events


# --------------------------------------------------------------------------
# Detection helpers
# --------------------------------------------------------------------------


def burst_detect(events, threshold, window):
    """Sliding-window detector.

    Flags any source IP with >= `threshold` events inside `window`.
    A continuing attack is merged into ONE burst instead of firing repeatedly.
    `events` must be sorted by time. Returns a list of dicts.
    """
    recent = defaultdict(deque)
    active = {}
    bursts = []
    for ev in events:
        q = recent[ev.ip]
        q.append(ev.time)
        while q and ev.time - q[0] > window:
            q.popleft()
        if len(q) >= threshold:
            if ev.ip in active:
                active[ev.ip]["end"] = ev.time
                active[ev.ip]["count"] += 1
            else:
                b = {"ip": ev.ip, "start": q[0], "end": ev.time, "count": len(q)}
                active[ev.ip] = b
                bursts.append(b)
        else:
            active.pop(ev.ip, None)
    return bursts


# Web attack signatures, matched against the URL-decoded request path.
WEB_PATTERNS = {
    "sql_injection": re.compile(
        r"(union\s+(all\s+)?select|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|"
        r"information_schema|sleep\s*\(\s*\d+|benchmark\s*\(|'\s*(or|and)\s|;\s*drop\s+table)",
        re.I),
    "xss": re.compile(r"(<\s*script|javascript:|onerror\s*=|onload\s*=|<\s*img[^>]+src)", re.I),
    "path_traversal": re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|boot\.ini)", re.I),
    "command_injection": re.compile(
        r"(;\s*(cat|ls|wget|curl|bash|sh|nc)\b|\|\s*(cat|id|whoami)\b|\$\(|`|/bin/(ba)?sh|"
        r"cmd\.exe|\$\{jndi:)", re.I),
    "sensitive_file_probe": re.compile(
        r"(/\.env\b|/\.git/|wp-config|\.htpasswd|/\.aws/|id_rsa)", re.I),
}

SCANNER_AGENTS = re.compile(
    r"(sqlmap|nikto|nmap|gobuster|dirbuster|wfuzz|masscan|hydra|zgrab|nessus|acunetix|"
    r"burpsuite|feroxbuster|nuclei)", re.I)


def decode_path(path):
    # Decode twice to catch double-encoded payloads; '+' is a space in queries.
    return urllib.parse.unquote(urllib.parse.unquote(path)).replace("+", " ")


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------


def analyze(ssh_events, web_events, args):
    alerts = []
    hourly = Counter()   # suspicious events per hour, for the report chart

    def bucket(t):
        return t.replace(minute=0, second=0, microsecond=0)

    # ---------------- SSH rules ----------------
    ssh_events = sorted(ssh_events, key=lambda e: e.time)
    fails = [e for e in ssh_events if e.kind == "failed_login"]
    accepted = [e for e in ssh_events if e.kind == "accepted_login"]
    for e in fails:
        hourly[bucket(e.time)] += 1

    # 1. Brute force: many failures from one IP in a short window
    for b in burst_detect(fails, args.brute_threshold, timedelta(seconds=args.brute_window)):
        secs = max(1, int((b["end"] - b["start"]).total_seconds()))
        sev = "High" if b["count"] >= 20 else "Medium"
        alerts.append(Alert(
            b["start"], sev, "ssh_bruteforce", b["ip"],
            f"{b['count']} failed SSH logins in {secs}s", MITRE["ssh_bruteforce"], b["count"]))

    # 2. Password spraying / user enumeration: many distinct usernames from one IP
    users_by_ip = defaultdict(list)
    for e in fails:
        users_by_ip[e.ip].append(e)
    for ip, evs in users_by_ip.items():
        names = sorted({e.user for e in evs})
        if len(names) >= args.spray_users:
            sample = ", ".join(names[:5]) + ("..." if len(names) > 5 else "")
            alerts.append(Alert(
                evs[0].time, "Medium", "password_spraying", ip,
                f"{len(names)} different usernames tried (e.g. {sample})",
                MITRE["password_spraying"], len(evs)))

    # 3. Successful login right after a run of failures = possible compromise
    fail_times = defaultdict(list)
    for e in fails:
        fail_times[e.ip].append(e.time)
    lookback = timedelta(seconds=args.lookback)
    for e in accepted:
        times = fail_times.get(e.ip, [])
        n = bisect.bisect_right(times, e.time) - bisect.bisect_left(times, e.time - lookback)
        if n >= args.brute_threshold:
            alerts.append(Alert(
                e.time, "Critical", "login_after_failures", e.ip,
                f"Successful login as '{e.user}' after {n} failures. Investigate this account.",
                MITRE["login_after_failures"], n))

    # 4. Logins outside business hours
    start_h, end_h = args.business_hours
    for e in accepted:
        if not (start_h <= e.time.hour < end_h):
            alerts.append(Alert(
                e.time, "Low", "off_hours_login", e.ip,
                f"Login as '{e.user}' at {e.time:%H:%M} (outside {start_h:02d}:00-{end_h:02d}:00)",
                MITRE["off_hours_login"]))

    # ---------------- Web rules ----------------
    web_events = sorted(web_events, key=lambda e: e.time)
    hits = {}            # (ip, category) -> [count, first_time, sample_path]
    scanner_ips = {}

    for e in web_events:
        decoded = decode_path(e.path)
        matched = False
        for cat, rx in WEB_PATTERNS.items():
            if rx.search(decoded):
                matched = True
                key = (e.ip, cat)
                if key not in hits:
                    hits[key] = [0, e.time, e.path]
                hits[key][0] += 1
        if matched or e.status == 404:
            hourly[bucket(e.time)] += 1
        if e.agent and SCANNER_AGENTS.search(e.agent) and e.ip not in scanner_ips:
            scanner_ips[e.ip] = (e.time, SCANNER_AGENTS.search(e.agent).group(1).lower())

    for (ip, cat), (count, first, sample) in hits.items():
        sev = "Medium" if cat == "sensitive_file_probe" else "High"
        shown = sample if len(sample) <= 80 else sample[:77] + "..."
        alerts.append(Alert(
            first, sev, cat, ip, f"{count} suspicious request(s), first: {shown}",
            MITRE[cat], count))

    # 5. Directory/file scanning: lots of 404s quickly
    not_found = [e for e in web_events if e.status == 404]
    for b in burst_detect(not_found, args.scan_threshold, timedelta(seconds=args.scan_window)):
        alerts.append(Alert(
            b["start"], "Medium", "web_scanning", b["ip"],
            f"{b['count']} HTTP 404 responses (likely directory/file scanning)",
            MITRE["web_scanning"], b["count"]))

    # 6. Known attack-tool user agents
    for ip, (t, tool) in scanner_ips.items():
        alerts.append(Alert(
            t, "Medium", "scanner_tool", ip, f"User-Agent identifies tool '{tool}'",
            MITRE["scanner_tool"]))

    alerts.sort(key=lambda a: (a.time, SEVERITY_ORDER[a.severity]))
    stats = {
        "ssh_events": len(ssh_events),
        "web_events": len(web_events),
        "failed_logins": len(fails),
        "accepted_logins": len(accepted),
        "unique_ips": len({e.ip for e in ssh_events} | {e.ip for e in web_events}),
    }
    return alerts, hourly, stats


# --------------------------------------------------------------------------
# Optional threat-intel enrichment (AbuseIPDB free API)
# --------------------------------------------------------------------------


def enrich(alerts, api_key, limit=20):
    """Look up the most-alerted public IPs. Returns {ip: {score, country, isp}}."""
    intel = {}
    ranked = Counter(a.ip for a in alerts).most_common()
    for ip, _ in ranked:
        if len(intel) >= limit:
            break
        try:
            if not ipaddress.ip_address(ip).is_global:
                continue    # private / documentation ranges can't be looked up
        except ValueError:
            continue
        req = urllib.request.Request(
            "https://api.abuseipdb.com/api/v2/check?"
            + urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90}),
            headers={"Key": api_key, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                d = json.load(r)["data"]
            intel[ip] = {"score": d.get("abuseConfidenceScore"),
                         "country": d.get("countryCode") or "?",
                         "isp": d.get("isp") or ""}
        except (urllib.error.URLError, KeyError, ValueError, TimeoutError) as exc:
            print(f"[warn] enrichment failed for {ip}: {exc}", file=sys.stderr)
    return intel


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------


def print_console(alerts, stats):
    print("\n=== LogSentinel summary ===")
    print(f"SSH events: {stats['ssh_events']}  |  Web requests: {stats['web_events']}  |  "
          f"Unique IPs: {stats['unique_ips']}")
    print(f"Failed logins: {stats['failed_logins']}  |  Accepted logins: {stats['accepted_logins']}")
    counts = Counter(a.severity for a in alerts)
    print("Alerts: " + (", ".join(f"{counts[s]} {s}" for s in SEVERITY_ORDER if counts[s])
                        or "none") + "\n")
    for a in sorted(alerts, key=lambda a: (SEVERITY_ORDER[a.severity], a.time)):
        print(f"[{a.severity:<8}] {a.time:%Y-%m-%d %H:%M:%S}  {a.ip:<16} {a.rule:<22} {a.description}")
    print()


def write_csv(path, alerts, intel):
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["time", "severity", "rule", "ip", "count", "mitre", "description",
                    "abuse_score", "country"])
        for a in alerts:
            i = intel.get(a.ip, {})
            w.writerow([a.time.isoformat(), a.severity, a.rule, a.ip, a.count, a.mitre,
                        a.description, i.get("score", ""), i.get("country", "")])


def write_html(path, alerts, hourly, stats, intel):
    # Log content is attacker-controlled, so EVERYTHING is escaped before it hits the page.
    esc = html.escape
    counts = Counter(a.severity for a in alerts)

    cards = "".join(
        f'<div class="card"><div class="num">{v}</div><div class="lbl">{esc(k)}</div></div>'
        for k, v in [("Failed logins", stats["failed_logins"]),
                     ("Accepted logins", stats["accepted_logins"]),
                     ("Web requests", stats["web_events"]),
                     ("Unique IPs", stats["unique_ips"]),
                     ("Alerts", len(alerts))])

    # Top offenders
    by_ip = defaultdict(lambda: {"alerts": 0, "worst": 9, "events": 0})
    for a in alerts:
        d = by_ip[a.ip]
        d["alerts"] += 1
        d["events"] += a.count
        d["worst"] = min(d["worst"], SEVERITY_ORDER[a.severity])
    names = {v: k for k, v in SEVERITY_ORDER.items()}
    top_rows = ""
    for ip, d in sorted(by_ip.items(), key=lambda kv: (kv[1]["worst"], -kv[1]["events"]))[:10]:
        i = intel.get(ip)
        rep = f'{i["score"]}% / {esc(i["country"])}' if i else "-"
        sev = names[d["worst"]]
        top_rows += (f'<tr><td>{esc(ip)}</td><td><span class="sev {sev}">{sev}</span></td>'
                     f'<td>{d["alerts"]}</td><td>{d["events"]}</td><td>{rep}</td></tr>')

    # Hourly chart
    buckets = sorted(hourly.items())
    if len(buckets) > 48:
        buckets = sorted(sorted(buckets, key=lambda kv: -kv[1])[:48])
    peak = max((c for _, c in buckets), default=1)
    bars = "".join(
        f'<div class="bar" title="{t:%Y-%m-%d %H:00}: {c}">'
        f'<div class="fill" style="height:{max(3, int(100 * c / peak))}%"></div>'
        f'<span>{t:%d %Hh}</span></div>' for t, c in buckets)

    timeline = ""
    for a in alerts:
        i = intel.get(a.ip)
        rep = f' <small>(AbuseIPDB {i["score"]}%, {esc(i["country"])})</small>' if i else ""
        timeline += (f'<tr><td>{a.time:%Y-%m-%d %H:%M:%S}</td>'
                     f'<td><span class="sev {a.severity}">{a.severity}</span></td>'
                     f'<td>{esc(a.rule)}</td><td>{esc(a.ip)}{rep}</td>'
                     f'<td>{esc(a.description)}</td><td>{esc(a.mitre)}</td></tr>')

    summary = ", ".join(f"{counts[s]} {s.lower()}" for s in SEVERITY_ORDER if counts[s]) or "no alerts"
    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LogSentinel Report</title>
<style>
:root {{ --bg:#fff; --fg:#1a1a1a; --muted:#666; --card:#f4f5f7; --line:#ddd; --accent:#2563eb; }}
@media (prefers-color-scheme: dark) {{
  :root {{ --bg:#14161a; --fg:#e8e8e8; --muted:#9aa0a6; --card:#1e2128; --line:#333; --accent:#60a5fa; }} }}
body {{ font-family: system-ui, sans-serif; background:var(--bg); color:var(--fg); margin:0; padding:24px; }}
h1 {{ margin:0 0 4px }} h2 {{ margin-top:32px }} .muted {{ color:var(--muted) }}
.cards {{ display:flex; gap:12px; flex-wrap:wrap; margin-top:16px }}
.card {{ background:var(--card); border-radius:10px; padding:14px 20px; min-width:110px }}
.num {{ font-size:26px; font-weight:600 }} .lbl {{ color:var(--muted); font-size:13px }}
.wrap {{ overflow-x:auto }}
table {{ border-collapse:collapse; width:100%; font-size:14px }}
th,td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top }}
.sev {{ padding:2px 8px; border-radius:10px; font-size:12px; font-weight:600; color:#fff }}
.Critical {{ background:#b91c1c }} .High {{ background:#ea580c }}
.Medium {{ background:#ca8a04 }} .Low {{ background:#2563eb }}
.chart {{ display:flex; align-items:flex-end; gap:4px; height:150px; padding-bottom:18px; overflow-x:auto }}
.bar {{ flex:1; min-width:22px; height:100%; display:flex; flex-direction:column; justify-content:flex-end; position:relative }}
.fill {{ background:var(--accent); border-radius:3px 3px 0 0 }}
.bar span {{ position:absolute; bottom:-18px; font-size:10px; color:var(--muted); white-space:nowrap }}
</style></head><body>
<h1>LogSentinel Report</h1>
<div class="muted">Generated {datetime.now():%Y-%m-%d %H:%M} &middot; {esc(summary)}</div>
<div class="cards">{cards}</div>
<h2>Suspicious activity per hour</h2><div class="chart">{bars or '<span class="muted">No data</span>'}</div>
<h2>Top offending IPs</h2>
<div class="wrap"><table><tr><th>IP</th><th>Worst severity</th><th>Alerts</th><th>Events</th><th>Reputation</th></tr>{top_rows}</table></div>
<h2>Alert timeline</h2>
<div class="wrap"><table><tr><th>Time</th><th>Severity</th><th>Rule</th><th>Source IP</th><th>Details</th><th>MITRE ATT&amp;CK</th></tr>{timeline}</table></div>
</body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(page)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def business_hours(value):
    m = re.fullmatch(r"(\d{1,2})-(\d{1,2})", value)
    if not m or not (0 <= int(m[1]) < int(m[2]) <= 24):
        raise argparse.ArgumentTypeError("use START-END in 24h format, e.g. 8-18")
    return int(m[1]), int(m[2])


def main():
    p = argparse.ArgumentParser(description="Detect brute-force and suspicious activity in logs.")
    p.add_argument("--ssh", metavar="FILE", help="SSH auth log (e.g. /var/log/auth.log)")
    p.add_argument("--web", metavar="FILE", help="Nginx/Apache combined access log")
    p.add_argument("--year", type=int, default=datetime.now().year,
                   help="year for syslog timestamps that omit it (default: current)")
    p.add_argument("--html", metavar="FILE", help="write an HTML report")
    p.add_argument("--csv", metavar="FILE", help="write alerts to CSV")
    p.add_argument("--enrich", action="store_true",
                   help="look up IPs on AbuseIPDB (needs ABUSEIPDB_KEY env var)")
    g = p.add_argument_group("detection thresholds")
    g.add_argument("--brute-threshold", type=int, default=5, help="failed logins to trigger (5)")
    g.add_argument("--brute-window", type=int, default=120, help="window in seconds (120)")
    g.add_argument("--spray-users", type=int, default=5, help="distinct usernames from one IP (5)")
    g.add_argument("--lookback", type=int, default=600,
                   help="seconds to look back for failures before a success (600)")
    g.add_argument("--scan-threshold", type=int, default=15, help="404s to trigger (15)")
    g.add_argument("--scan-window", type=int, default=60, help="window in seconds (60)")
    g.add_argument("--business-hours", type=business_hours, default=(8, 18),
                   help="expected login hours, e.g. 8-18 (default)")
    args = p.parse_args()

    if not args.ssh and not args.web:
        p.error("give at least one of --ssh or --web")
    for f in (args.ssh, args.web):
        if f and not os.path.isfile(f):
            p.error(f"file not found: {f}")

    ssh_events = parse_ssh(args.ssh, args.year) if args.ssh else []
    web_events = parse_web(args.web) if args.web else []
    if not ssh_events and not web_events:
        print("No parsable events found. Check the log format.", file=sys.stderr)

    alerts, hourly, stats = analyze(ssh_events, web_events, args)

    intel = {}
    if args.enrich:
        key = os.environ.get("ABUSEIPDB_KEY")
        if key:
            intel = enrich(alerts, key)
        else:
            print("[warn] --enrich needs the ABUSEIPDB_KEY environment variable", file=sys.stderr)

    print_console(alerts, stats)
    if args.csv:
        write_csv(args.csv, alerts, intel)
        print(f"CSV written to {args.csv}")
    if args.html:
        write_html(args.html, alerts, hourly, stats, intel)
        print(f"HTML report written to {args.html}")


if __name__ == "__main__":
    main()

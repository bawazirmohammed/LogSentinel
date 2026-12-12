#!/usr/bin/env python3
"""Create fake auth.log and access.log files containing known attacks,
so you can test LogSentinel without running a real attack.
All IPs are from reserved documentation ranges (RFC 5737)."""
import random
from datetime import datetime, timedelta

random.seed(7)
base = datetime.now().replace(hour=9, minute=0, second=0, microsecond=0) - timedelta(days=1)
ssh, web = [], []


def s(t, msg):
    ssh.append((t, f"{t:%b %e %H:%M:%S} labserver sshd[{random.randint(1000, 9999)}]: {msg}"))


def w(t, ip, path, status, agent="Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0", method="GET"):
    web.append((t, f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" '
                   f'{status} {random.randint(200, 5000)} "-" "{agent}"'))


# Normal SSH activity
for i in range(6):
    t = base + timedelta(minutes=random.randint(0, 480))
    s(t, f"Accepted publickey for alice from 192.0.2.10 port {random.randint(30000, 60000)} ssh2")
s(base + timedelta(minutes=30), "Failed password for alice from 192.0.2.10 port 40000 ssh2")

# 1) Brute force on one account (Hydra-style: fast, same user)
t = base + timedelta(hours=2)
for i in range(40):
    s(t + timedelta(seconds=i * 2), f"Failed password for root from 203.0.113.50 port {40000 + i} ssh2")

# 2) Password spraying: many usernames
t = base + timedelta(hours=4)
for i, u in enumerate(["admin", "test", "oracle", "postgres", "ubuntu", "guest", "git", "ftp"]):
    s(t + timedelta(seconds=i * 20),
      f"Failed password for invalid user {u} from 198.51.100.23 port {50000 + i} ssh2")

# 3) Brute force that succeeds (the worrying one)
t = base + timedelta(hours=5)
for i in range(8):
    s(t + timedelta(seconds=i * 5), f"Failed password for bob from 192.0.2.77 port {41000 + i} ssh2")
s(t + timedelta(seconds=50), "Accepted password for bob from 192.0.2.77 port 41010 ssh2")

# 4) Off-hours login
s(base.replace(hour=3) + timedelta(days=0, minutes=12),
  "Accepted publickey for alice from 192.0.2.10 port 33333 ssh2")

# Normal web traffic
for i in range(60):
    t = base + timedelta(minutes=random.randint(0, 600))
    w(t, random.choice(["192.0.2.10", "192.0.2.11", "192.0.2.12"]),
      random.choice(["/", "/index.html", "/about", "/css/site.css", "/api/items"]), 200)

# 5) Directory scanning (lots of 404s) with a scanner user agent
t = base + timedelta(hours=3)
for i, p in enumerate(["admin", "backup", "login", "old", "test", "dev", "config", "db", "wp-admin",
                       "phpmyadmin", "uploads", "private", "tmp", "api/v0", "secret", "cgi-bin", "bak"]):
    w(t + timedelta(seconds=i), "203.0.113.99", f"/{p}", 404, agent="gobuster/3.6")

# 6) Injection attempts
t = base + timedelta(hours=6)
w(t, "198.51.100.200", "/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users", 200,
  agent="sqlmap/1.7")
w(t + timedelta(seconds=3), "198.51.100.200", "/products?id=1'+OR+'1'='1", 500)
w(t + timedelta(seconds=9), "198.51.100.200", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", 200)
w(t + timedelta(seconds=15), "198.51.100.200", "/download?file=../../../../etc/passwd", 404)
w(t + timedelta(seconds=21), "198.51.100.200", "/.env", 404)

ssh.sort()
web.sort()
with open("sample_auth.log", "w") as f:
    f.write("\n".join(line for _, line in ssh) + "\n")
with open("sample_access.log", "w") as f:
    f.write("\n".join(line for _, line in web) + "\n")
print(f"Wrote sample_auth.log ({len(ssh)} lines) and sample_access.log ({len(web)} lines)")

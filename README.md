# LogSentinel

A small Python tool that detects brute-force attacks and suspicious activity in
SSH auth logs and Nginx/Apache access logs. Standard library only (Python 3.8+).

> Only analyze logs from systems you own or are authorized to monitor.

## Quick start

```bash
python3 generate_sample_logs.py        # makes sample_auth.log + sample_access.log
python3 logsentinel.py --ssh sample_auth.log --web sample_access.log \
        --html report.html --csv alerts.csv
```

On a real Ubuntu lab server:

```bash
sudo python3 logsentinel.py --ssh /var/log/auth.log --web /var/log/nginx/access.log --html report.html
```

## Detection rules

| Rule | Logic | MITRE ATT&CK |
|---|---|---|
| ssh_bruteforce | 5+ failed logins from one IP within 120 s (sliding window) | T1110.001 |
| password_spraying | 5+ distinct usernames tried from one IP | T1110.003 |
| login_after_failures | Successful login after 5+ failures in the last 10 min (**Critical**) | T1078 |
| off_hours_login | Successful login outside business hours | T1078 |
| web_scanning | 15+ HTTP 404s from one IP within 60 s | T1595.003 |
| scanner_tool | User-Agent of sqlmap, nikto, gobuster, etc. | T1595 |
| sql_injection / xss / path_traversal / command_injection | Regex signatures on the URL-decoded path | T1190 |
| sensitive_file_probe | Requests for `.env`, `.git/`, `wp-config`, etc. | T1083 |

Every threshold is a CLI flag: `python3 logsentinel.py --help`.

## Testing with a real attack (in your own lab)

1. Ubuntu VM running `openssh-server`, Kali VM on the same host-only network.
2. On Kali: `hydra -l testuser -P small-wordlist.txt ssh://<ubuntu-ip> -t 4`
3. On Ubuntu: run LogSentinel against `/var/log/auth.log`.

## Optional: IP reputation

```bash
export ABUSEIPDB_KEY=your_free_key
python3 logsentinel.py --ssh auth.log --html report.html --enrich
```

Private and documentation-range IPs (like the sample data) are skipped.

## Design notes worth explaining in interviews

- **Sliding window with burst merging:** one continuing attack is one alert, not hundreds.
- **Correlation:** "login after failures" combines two event types, which is how real SIEM rules work.
- **False positives:** NAT'd offices and shared IPs can trip thresholds. Tune and document them.
- **Report safety:** logs are attacker-controlled, so everything is HTML-escaped (log-based XSS).
- **Known limits:** syslog has no year (use `--year`), one-shot analysis rather than live tailing.

## Ideas to extend

- Live mode: tail the log and send Telegram/email alerts
- YAML config for rules and thresholds
- Output a fail2ban-style blocklist or `iptables` commands (review before applying!)
- Unit tests with `pytest` for each rule
- Parse Windows Event Logs (4625 failed logon, 4624 success)

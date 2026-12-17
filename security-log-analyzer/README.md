[← Back to Portfolio Overview](../README.md)

# Security Log Analyzer

## Background

Linux `/var/log/auth.log` records every login attempt to the system. Each record is a single log line containing a timestamp, hostname, process, and specific message. For example: `'Jan 15 03:21:04 server sshd[12345]: Failed password for root from 192.168.1.10 port 22 ssh2'`. We will use `auth.log` as our data source to extract the timestamp, event type, username, source IP, and port.

A brute force attack (MITRE ATT&CK T1110.001) involves targeting a single account with many password combinations to break into it. To detect this attack, we flag multiple unsuccessful login attempts targeting a single account from a single IP within a specified time window.

Password spraying (T1110.003) uses common passwords across many different accounts—usually only a few attempts per account to bypass per-account lockout controls. To detect this, we flag login attempts across multiple distinct usernames originating from a single IP.

Success After Failure is a high-severity alert. It occurs when a successful login is observed after multiple failed login events from the same IP. This indicates a potential brute force attempt that succeeded.

False Positives are legitimate activities that trigger false alerts. For example, a class of students accessing their accounts simultaneously over the same Wi-Fi network share a single external IP address via NAT, which can mimic a password spraying attack.

The Sliding Window Technique uses a Python `deque` to maintain log events. As new log events are processed, events older than our time window (e.g., 10 minutes) are dequeue, making event evaluation computationally cheap compared to rescanning the whole log file.

Off-Hours Successful login are logins occuring outside operational hours. Can be a strong indicator of a compromised account

# Security Log Analyzer (`logan`)

A lightweight Linux `auth.log` analyzer that inspects OpenSSH authentication activity, identifies suspicious patterns, and outputs structured reports.

## Setup and test

Python 3.11 or later is required. Install the development dependency and run the test suite:

```powershell
cd security-log-analyzer
python -m pip install -e ".[dev]"
python -m pytest
```

## Usage

Run the analyzer from the `security-log-analyzer` directory:

```powershell
python -m logan analyze samples/sample.log
```

Without `--output`, the CLI prints a summarized text report to the terminal. To create a report file, use `--output` with a `.txt`, `.json`, or `.html` extension; the format is inferred from the filename:

```powershell
python -m logan analyze samples/sample.log --output report.txt
python -m logan analyze samples/sample.log --output report.json
python -m logan analyze samples/sample.log --output report.html
```

Override any detection threshold or time window via CLI flags:

```powershell
python -m logan analyze samples/sample.log --brute-threshold 3 --spray-threshold 4 --start-hour 8 --end-hour 17
```

Run `python -m logan analyze --help` to see all available flags (`--output`, `--brute-threshold`, `--brute-window`, `--saf-threshold`, `--saf-window`, `--spray-threshold`, `--spray-window`, `--root-threshold`, `--start-hour`, `--end-hour`).

## Example Output

Running `python -m logan analyze samples/sample.log` against the sanitized sample log produces:

```text
Parsed events: 20 | Unparsed lines: 3 | Alerts: 7
[High] R2 - Success After Failure [T1110] | 203.0.113.45 | Jan 15 10:15:00 -> Jan 15 10:15:30 (4 event(s))
[Medium] R4 - Root / Invalid User Attempts [T1110] | 192.0.2.88 | Jan 15 03:20:05 -> Jan 15 03:20:11 (4 event(s))
[Medium] R4 - Root / Invalid User Attempts [T1110] | 198.51.100.22 | Jan 15 03:21:00 -> Jan 15 03:21:20 (5 event(s))
[Medium] R5 - Off-Hours Login [T1078.003] | 10.10.0.5 | Jan 15 03:22:00 -> Jan 15 03:22:00 (1 event(s))
[Low] R1 - Brute Force [T1110.001] | 198.51.100.22 | Jan 15 03:21:00 -> Jan 15 03:21:20 (5 event(s))
[Low] R1 - Brute Force [T1110.001] | 192.0.2.15 | Jan 15 14:00:00 -> Jan 15 14:00:40 (5 event(s))
[Low] R3 - Password Spray [T1110.003] | 192.0.2.15 | Jan 15 14:00:00 -> Jan 15 14:00:40 (5 event(s))
```

Using `--output report.json` exports structured alert records (truncated example):

```json
{
  "summary": {
    "parsed_events": 20,
    "unparsed_lines": 3,
    "total_alerts": 7,
    "severity_counts": { "High": 1, "Medium": 3, "Low": 3 },
    "unique_source_ips": 5
  },
  "alerts": [
    {
      "rule_id": "R2",
      "rule_name": "Success After Failure",
      "mitre_attack": "T1110",
      "severity": "High",
      "src_ip": "203.0.113.45",
      "first_seen": "Jan 15 10:15:00",
      "last_seen": "Jan 15 10:15:30",
      "evidence_count": 4
    }
  ]
}
```

Using `--output report.html` generates a standalone HTML report with summary cards, alerts grouped by severity, a per-IP timeline, and MITRE ATT&CK `T1110` tags.

## Project Structure

```
security-log-analyzer/
  README.md             # Project documentation and Background
  pyproject.toml        # Project configuration and test settings
  logan/
    __init__.py
    __main__.py         # Enables `python -m logan` execution (Stage 2)
    parser.py           # line -> LogEvent dataclass & parsing engine (Stage 1)
    rules.py            # detection rules R1-R5 -> Alert
    cli.py              # argparse CLI entry point & threshold flags (Stage 2)
    report.py           # Text, JSON, and HTML report output (Stage 3)
  tests/
    fixtures/           # Synthetic logs for testing
    test_parser.py      # Unit tests for parser
    test_rules.py       # Unit tests for detection rules
    test_cli.py         # Unit tests for CLI flag wiring
    test_report.py      # Unit tests for text, JSON, and HTML reports
  samples/              # Sanitized sample logs
```

## Known Limitations

- **Offline Batch Processing Only:** `logan` analyzes static log files on demand rather than tailing `/var/log/auth.log` or streaming `systemd-journald` events in real time.
- **No Log Rotation Continuity:** Each execution parses a single input file in isolation; attacks spanning a `logrotate` boundary (e.g., `auth.log.1` to `auth.log`) reset sliding-window counters.
- **Distributed and Slow Evasion:** Brute-force and password-spraying rules aggregate events per source IP within fixed time windows, meaning distributed botnet attacks or slow attacks spaced beyond the window threshold evade detection.
- **Shared NAT & Proxy False Positives:** Multiple legitimate users behind a shared NAT gateway, VPN, or corporate proxy share a single source IP and can trigger false-positive spraying alerts.
- **IPv4-Centric Parsing:** Detection logic and reporting are designed primarily around IPv4 addresses so IPv6 lines are dropped into the unparsed count rather than analyzed.
- **Yearless Syslog Timestamps:** Years are not attached to logs. So if a log file spans January 2026 until January 2027, `logan` will not know which January log belongs to 2026 or 2027.

## Architectural Decisions

- **Sliding-Window Eviction with `collections.deque`:** `logan` uses `collections.deque` instead of a standard `list` to store per-IP event timestamps. Evicting expired entries from the left side of the window with `popleft()` runs in $O(1)$ time, whereas `list.pop(0)` requires shifting remaining elements in memory on every eviction, taking $O(n)$ per operation.
- **Alert Deduplication with `set`:** Already-flagged source IPs are tracked in `set` structures so they do not trigger the same alert repeatedly, which prevents alert fatigue.

## AI assistance

AI assistance was used for the repository scaffold, regex parser boilerplate, `argparse` CLI wiring, and pytest fixtures/tests. Detection logic, sliding window implementation, the Background section, and Known Limitations are written by the project author.


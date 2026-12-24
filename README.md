# Log Analyzer

[![tests](https://github.com/SaiSkipper/log-analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/SaiSkipper/log-analyzer/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-none-lightgrey)

A desktop app and command-line tool that reads Apache / Nginx access logs and turns them into a
readable traffic report — and points out who is attacking your server.

![Security tab of the desktop app](docs/screenshots/security.png)

It answers questions like:

- How much traffic did we get, and when is the site busiest?
- Which pages are most visited, and which ones keep failing?
- Is anyone trying SQL injection, guessing passwords, or scanning for exposed files?

Written in pure Python (standard library only, the window uses Tkinter), so it runs anywhere
Python 3.10+ is installed.

## Desktop app

```bash
log-analyzer-app            # after installing (see below)
python -m log_analyzer.gui  # without installing
```

On Windows you can also just double-click `app.pyw`.

Open one or more log files (or click **Try the sample logs**) and you get:

- **Summary cards**: requests, unique visitors, data sent, error rate and number of threats
- **Security**: every suspicious IP, what it tried and an example request
- **Traffic**: requests per hour of the day and responses per status code
- **Top visitors & pages** and **Errors** tables (click a column heading to sort)
- **Filters** by date/time and status code, and **Export** to Markdown, JSON or text

Large files are parsed in a background thread so the window never freezes.

| Traffic | Top visitors & pages |
|---|---|
| ![Traffic charts](docs/screenshots/traffic.png) | ![Top lists](docs/screenshots/top.png) |

## Command line

The same analysis is available in the terminal, which is handy on servers and in scripts.

```text
$ log-analyzer "sample_logs/*" --top 5
════════════════════════════════════════════════════════════════
  ACCESS LOG REPORT
════════════════════════════════════════════════════════════════
  Period      2026-11-29 00:00 → 2026-11-30 23:59 (+0300)
  Requests    6,055  (16 malformed lines skipped)
  Unique IPs  325
  Data sent   122.6 MB
  Error rate  2.6%  (156 responses ≥ 400)

Status codes
  200    5,543   91.5%  ████████████████████████████
  304      355    5.9%  ██
  401       45    0.7%  █
  404       75    1.2%  █
  500       20    0.3%  █
  ...

Top pages
   1. /                                               1,059
   2. /products                                         849
   3. /api/v1/items                                     512
  ...

Security findings (6)
  ! 198.51.100.23    Brute-force login        45 requests
      e.g. /login
  ! 203.0.113.200    Scanner (many 404s)      30 requests
      e.g. /.env
  ! 203.0.113.66     SQL injection            24 requests
      e.g. /products?id=1 UNION SELECT username, password FROM users…
  ! 198.51.100.77    Cross-site scripting      5 requests
      e.g. /search?q="><img src=x onerror=alert(1)>
  ! 198.51.100.77    Path traversal            5 requests
      e.g. /download?file=../../../../etc/passwd
```

In a terminal the report is coloured (status codes, error rate, findings).
The same report as Markdown: [docs/example-report.md](docs/example-report.md).

## Features

- **Parses** the Apache/Nginx *combined* and *common* log formats with a single regular expression, also with the
  site name in front (`vhost_combined`) or extra fields at the end
- **Reads several files at once**, glob patterns and gzip-compressed rotated logs (`access.log.1.gz`)
- **Statistics**: requests, unique visitors, bandwidth, error rate, status codes, top IPs, top pages,
  most frequent errors and an hour-by-hour traffic chart
- **Security checks**:
  | Finding | How it is detected |
  |---|---|
  | SQL injection | `UNION SELECT`, `' OR '1'='1`, `OR 1=1`, `; DROP TABLE`, `SLEEP(5)` in the URL, also with `/**/` for spaces |
  | Path traversal | `../` sequences, including URL-encoded and double-encoded ones, `/etc/passwd` |
  | Cross-site scripting | `<script>`, `<iframe>`, `javascript:`, `onerror=`, `onclick=` in the URL |
  | Sensitive file probe | requests for `.env`, `.git/`, `.ssh/`, `wp-config.php`, `*.sql` backups, phpMyAdmin |
  | Brute-force login | many failed `POST` requests to a login page from one IP (401, 403, 422, 429, or 200 from WordPress) |
  | Scanner | many `404 Not Found` responses for one IP |
- **Filters** by date/time range and status code
- **Output** as coloured terminal text, Markdown or JSON, to the screen or to a file
- **Automation friendly**: `--fail-on-findings` returns exit code 3, so a cron job or CI step can alert you

## Download for Windows

**[Download LogAnalyzer-windows.zip](https://github.com/SaiSkipper/log-analyzer/releases/latest/download/LogAnalyzer-windows.zip)**,
extract it and start `LogAnalyzer.exe`. Python is not needed.

The program is built from this code by [GitHub Actions](.github/workflows/release.yml), but it is not signed with a
paid certificate. Windows may warn about it, and Smart App Control refuses to start it. If so, use Python as below.

## Installation

```bash
git clone https://github.com/SaiSkipper/log-analyzer.git
cd log-analyzer
pip install -e .
```

This installs the `log-analyzer` and `log-analyzer-app` commands. Without installing, use `python -m log_analyzer` instead.

## Usage

```bash
# Analyze one file
log-analyzer /var/log/nginx/access.log

# Several files, including compressed rotated logs (quote the pattern)
log-analyzer "/var/log/nginx/access.log*"

# Only server errors, top 5 of each list
log-analyzer access.log --status 5xx --top 5

# A specific period (--until includes the whole day)
log-analyzer access.log --since 2026-11-30 --until 2026-11-30
log-analyzer access.log --since 2026-11-30T18:00

# Save a Markdown report, or JSON for other tools
log-analyzer access.log --format markdown --output reports/today.md
log-analyzer access.log --format json > report.json

# Stricter detection: flag an IP after 3 failed logins or 10 404s
log-analyzer access.log --brute-force-threshold 3 --scan-threshold 10

# Nightly cron job: send an email only when something suspicious happened
log-analyzer access.log --fail-on-findings --no-color || mail -s "Suspicious traffic" admin@example.com < /dev/null
```

Run `log-analyzer --help` for all options.

| Exit code | Meaning |
|---|---|
| 0 | Report produced |
| 1 | A log file is missing or unreadable |
| 2 | Invalid command-line option |
| 3 | `--fail-on-findings` was given and suspicious activity was found |

## Try it with the sample logs

The repository includes two days of generated traffic for a small online shop in `sample_logs/`,
with a few attacks mixed in. To regenerate them:

```bash
python scripts/generate_sample_logs.py
log-analyzer "sample_logs/*"
```

All IP addresses in the samples come from private and documentation ranges.

## Project structure

```text
log_analyzer/
├── parser.py     # regex parsing of log lines, gzip support
├── analyzer.py   # statistics, filters and attack detection
├── report.py     # text / Markdown / JSON output
├── cli.py        # command-line interface (argparse)
└── gui.py        # desktop app (Tkinter)
app.pyw           # double-click launcher for Windows
scripts/
└── generate_sample_logs.py
sample_logs/      # access.log and access.log.1.gz
tests/            # pytest suite
```

The parts are kept separate on purpose: `parser` knows nothing about reports, `analyzer` works on
plain `LogEntry` objects, and `report` only formats a finished `Report`. The desktop app and the
command line are two thin front ends over the same code, so both always give the same results.

## Running the tests

```bash
pip install -e ".[dev]"
pytest
```

The tests also run on GitHub Actions on Linux and Windows with Python 3.10, 3.12, 3.13 and 3.14.

## Ideas for later

- Live mode that follows a log file (`tail -f`) and alerts in real time
- GeoIP lookup to show which countries the traffic comes from
- Drag and drop files onto the window

## License

MIT, see [LICENSE](LICENSE).

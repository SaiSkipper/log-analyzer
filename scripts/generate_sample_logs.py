"""Generate realistic sample access logs for trying the analyzer.

Two days of traffic for a small online shop: normal visitors following a daily
rhythm, plus a few attackers (SQL injection, brute force, a vulnerability scanner,
path traversal and XSS) and some garbage lines.

    python scripts/generate_sample_logs.py

Writes sample_logs/access.log (latest day) and sample_logs/access.log.1.gz (day before).
All IPs come from private or documentation ranges.
"""

from __future__ import annotations

import gzip
import math
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

OUTPUT_DIR = Path(__file__).resolve().parent.parent / "sample_logs"
SEED = 2026

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
    "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
]
BOT_AGENT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

PAGES = [  # (path, weight, typical size)
    ("/", 18, 15_400),
    ("/products", 14, 32_800),
    ("/products/{id}", 22, 21_300),
    ("/cart", 6, 9_100),
    ("/checkout", 3, 11_700),
    ("/api/v1/items?page={page}", 9, 4_200),
    ("/search?q={term}", 5, 18_900),
    ("/about", 2, 7_600),
    ("/contact", 2, 6_300),
    ("/login", 3, 5_200),
    ("/static/css/main.css", 6, 48_000),
    ("/static/js/app.js", 6, 131_000),
    ("/images/logo.png", 4, 22_500),
]
SEARCH_TERMS = ["laptop", "headphones", "usb+c+cable", "keyboard", "monitor", "mouse", "charger"]


def visitor_ips(rng: random.Random, count: int) -> list[str]:
    return [f"10.{rng.randint(0, 40)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}" for _ in range(count)]


def line(ip: str, when: datetime, method: str, path: str, status: int, size: int,
         referrer: str = "-", agent: str = USER_AGENTS[0], user: str = "-") -> str:
    stamp = when.strftime("%d/%b/%Y:%H:%M:%S %z")
    return f'{ip} - {user} [{stamp}] "{method} {path} HTTP/1.1" {status} {size} "{referrer}" "{agent}"'


def normal_request(rng: random.Random, ip: str, agent: str, when: datetime) -> str:
    template, _, size = rng.choices(PAGES, weights=[p[1] for p in PAGES])[0]
    path = template.format(
        id=rng.randint(1, 240), page=rng.randint(1, 12), term=rng.choice(SEARCH_TERMS)
    )
    status = 200
    if path.startswith("/static") or path.startswith("/images"):
        status = rng.choices([200, 304], weights=[3, 2])[0]
    elif path.startswith("/products/") and rng.random() < 0.04:
        path, status = f"/products/{rng.randint(900, 999)}", 404  # removed products
    elif path == "/checkout" and rng.random() < 0.06:
        status = 500  # an intermittent bug in the payment step
    elif path.startswith("/api") and rng.random() < 0.02:
        status = 503

    body = 0 if status == 304 else int(size * rng.uniform(0.85, 1.15)) if status == 200 else rng.randint(300, 900)
    referrer = rng.choice(["-", "https://shop.example.com/", "https://www.google.com/"])
    return line(ip, when, "GET", path, status, body, referrer, agent)


def traffic_weight(hour: float) -> float:
    """Quiet at night, busy in the evening."""
    return 0.15 + math.exp(-((hour - 20) ** 2) / 18) + 0.6 * math.exp(-((hour - 12) ** 2) / 10)


def generate_day(rng: random.Random, day: datetime, requests: int, attacks: bool) -> list[tuple[datetime, str]]:
    ips = visitor_ips(rng, 160)
    agents = {ip: rng.choice(USER_AGENTS) for ip in ips}
    heavy_users = ips[:8]  # a few visitors browse a lot more than others
    rows: list[tuple[datetime, str]] = []

    hours = list(range(24))
    weights = [traffic_weight(h) for h in hours]
    for _ in range(requests):
        when = day + timedelta(hours=rng.choices(hours, weights)[0], seconds=rng.randint(0, 3599))
        ip = rng.choice(heavy_users) if rng.random() < 0.25 else rng.choice(ips)
        rows.append((when, normal_request(rng, ip, agents[ip], when)))

    for _ in range(requests // 40):  # search engine crawler
        when = day + timedelta(seconds=rng.randint(0, 86_399))
        path = rng.choice(["/", "/products", f"/products/{rng.randint(1, 240)}", "/robots.txt", "/sitemap.xml"])
        rows.append((when, line("10.66.249.79", when, "GET", path, 200, rng.randint(900, 30_000), agent=BOT_AGENT)))

    if attacks:
        rows += attack_traffic(rng, day)
    else:
        rows += sql_injection(rng, day + timedelta(hours=3, minutes=12), count=6)

    for _ in range(4):  # junk that is not a valid request (TLS handshakes on port 80, etc.)
        when = day + timedelta(seconds=rng.randint(0, 86_399))
        rows.append((when, '172.16.9.14 - - [garbage] "\\x16\\x03\\x01\\x00\\xa5\\x01" 400 157 "-" "-"'))
        rows.append((when, "GET /index.html"))
    return rows


def sql_injection(rng: random.Random, start: datetime, count: int) -> list[tuple[datetime, str]]:
    payloads = [
        "1' OR '1'='1",
        "1 UNION SELECT username, password FROM users--",
        "1; DROP TABLE orders",
        "1' AND SLEEP(5)--",
        "-1 UNION ALL SELECT null, version()--",
    ]
    agent = "sqlmap/1.8.11#stable (https://sqlmap.org)"
    rows = []
    for i in range(count):
        when = start + timedelta(seconds=i * rng.randint(2, 6))
        path = "/products?id=" + quote(rng.choice(payloads))
        rows.append((when, line("203.0.113.66", when, "GET", path, rng.choice([200, 500]), rng.randint(400, 2_000), agent=agent)))
    return rows


def attack_traffic(rng: random.Random, day: datetime) -> list[tuple[datetime, str]]:
    rows = sql_injection(rng, day + timedelta(hours=2, minutes=41), count=18)

    # Password guessing against the login form, finally succeeding.
    start = day + timedelta(hours=4, minutes=5)
    agent = "python-requests/2.32.3"
    for i in range(45):
        when = start + timedelta(seconds=i * 2)
        rows.append((when, line("198.51.100.23", when, "POST", "/login", 401, 412, agent=agent)))
    when = start + timedelta(seconds=92)
    rows.append((when, line("198.51.100.23", when, "POST", "/login", 302, 0, agent=agent)))

    # Vulnerability scanner hunting for exposed files and admin panels.
    probes = [
        "/.env", "/.git/config", "/.aws/credentials", "/wp-login.php", "/wp-admin/", "/phpmyadmin/",
        "/backup.sql", "/db.sql", "/config.php.bak", "/admin", "/administrator", "/server-status",
        "/.htaccess", "/wp-config.php", "/api/v1/debug", "/actuator/env", "/console", "/.DS_Store",
        "/old/", "/test.php", "/info.php", "/shell.php", "/cgi-bin/test.cgi", "/vendor/phpunit/",
        "/storage/logs/laravel.log", "/web.config", "/.svn/entries", "/backup.zip", "/dump.sql",
        "/admin/config.yml",
    ]
    start = day + timedelta(hours=14, minutes=27)
    for i, probe in enumerate(probes):
        when = start + timedelta(seconds=i)
        rows.append((when, line("203.0.113.200", when, "GET", probe, 404, 162, agent="Mozilla/5.0 zgrab/0.x")))

    # Path traversal and XSS attempts from the same visitor.
    start = day + timedelta(hours=21, minutes=3)
    traversal = ["/download?file=../../../../etc/passwd", "/download?file=..%2F..%2F..%2Fwindows%2Fwin.ini",
                 "/images/..%252F..%252F..%252Fetc%252Fshadow"]
    xss = ["/search?q=" + quote("<script>alert(document.cookie)</script>"),
           "/search?q=" + quote('"><img src=x onerror=alert(1)>'),
           "/contact?name=" + quote("javascript:alert(1)")]
    for i in range(10):
        when = start + timedelta(seconds=i * 7)
        path = traversal[i % 3] if i % 2 == 0 else xss[i % 3]
        rows.append((when, line("198.51.100.77", when, "GET", path, rng.choice([400, 403, 404]), 320)))
    return rows


def write(rows: list[tuple[datetime, str]], path: Path) -> None:
    text = "\n".join(entry for _, entry in sorted(rows, key=lambda r: r[0])) + "\n"
    if path.suffix == ".gz":
        with gzip.open(path, "wt", encoding="utf-8") as handle:
            handle.write(text)
    else:
        path.write_text(text, encoding="utf-8")
    print(f"wrote {len(rows):,} lines to {path}")


def main() -> None:
    rng = random.Random(SEED)
    tz = timezone(timedelta(hours=3))
    OUTPUT_DIR.mkdir(exist_ok=True)

    latest = datetime(2026, 11, 30, tzinfo=tz)
    write(generate_day(rng, latest - timedelta(days=1), 2_600, attacks=False), OUTPUT_DIR / "access.log.1.gz")
    write(generate_day(rng, latest, 3_200, attacks=True), OUTPUT_DIR / "access.log")


if __name__ == "__main__":
    main()

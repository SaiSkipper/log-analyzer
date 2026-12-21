"""Turns parsed log entries into traffic statistics and security findings."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

from .parser import LogEntry

# Signatures of common attacks, matched against the URL-decoded request path.
ATTACK_PATTERNS: dict[str, re.Pattern[str]] = {
    "SQL injection": re.compile(
        r"union\s+(all\s+)?select"
        r"|'\s*or\s+'?\w+'?\s*=\s*'?\w+"
        r"|;\s*drop\s+table"
        r"|\bsleep\s*\(\s*\d+\s*\)",
        re.IGNORECASE,
    ),
    "Path traversal": re.compile(r"\.\./|\.\.\\"),
    "Cross-site scripting": re.compile(
        r"<\s*script|javascript:|on(error|load)\s*=", re.IGNORECASE
    ),
    "Sensitive file probe": re.compile(
        r"/\.(env|git|htaccess|aws)\b|wp-config\.php|/phpmyadmin|\.(sql|bak)$",
        re.IGNORECASE,
    ),
}

LOGIN_PATH = re.compile(r"/(login|signin|wp-login\.php|admin/login)\b", re.IGNORECASE)
STATUS_SPEC = re.compile(r"^[1-5](\d\d|xx)$", re.IGNORECASE)


@dataclass(frozen=True)
class Thresholds:
    """How many matching requests an IP must make before it is reported."""

    brute_force: int = 5  # failed logins
    scanner: int = 20  # "404 Not Found" responses


@dataclass(frozen=True)
class Finding:
    ip: str
    category: str
    count: int
    sample: str  # one of the offending request paths (URL-decoded for attacks)


@dataclass
class Report:
    total_requests: int
    unique_ips: int
    total_bytes: int
    first_seen: datetime | None
    last_seen: datetime | None
    malformed_lines: int
    status_codes: dict[int, int]
    methods: dict[str, int]
    top_ips: list[tuple[str, int]]
    top_paths: list[tuple[str, int]]
    top_errors: list[tuple[str, int, int]]  # (path, status, count)
    hourly: list[int]  # 24 buckets, one per hour of the day
    findings: list[Finding] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(count for status, count in self.status_codes.items() if status >= 400)

    @property
    def error_rate(self) -> float:
        return self.error_count / self.total_requests if self.total_requests else 0.0

    def to_dict(self) -> dict:
        data = asdict(self)
        data["first_seen"] = self.first_seen.isoformat() if self.first_seen else None
        data["last_seen"] = self.last_seen.isoformat() if self.last_seen else None
        data["status_codes"] = {str(k): v for k, v in self.status_codes.items()}
        data["top_ips"] = [{"ip": ip, "requests": n} for ip, n in self.top_ips]
        data["top_paths"] = [{"path": p, "requests": n} for p, n in self.top_paths]
        data["top_errors"] = [
            {"path": p, "status": s, "count": n} for p, s, n in self.top_errors
        ]
        data["error_rate"] = round(self.error_rate, 4)
        return data


# --------------------------------------------------------------------------- filters


def parse_status_filter(spec: str) -> Callable[[int], bool]:
    """Build a predicate from a spec such as "404", "5xx" or "4xx,500"."""
    parts = [part.strip() for part in spec.split(",") if part.strip()]
    if not parts or not all(STATUS_SPEC.match(part) for part in parts):
        raise ValueError(f"invalid status filter: {spec!r} (examples: 404, 5xx, 4xx,500)")

    exact = {int(p) for p in parts if p.isdigit()}
    classes = {int(p[0]) for p in parts if not p.isdigit()}
    return lambda status: status in exact or status // 100 in classes


def parse_date(text: str, end_of_day: bool = False) -> datetime:
    """Parse "YYYY-MM-DD" or "YYYY-MM-DD HH:MM".

    With end_of_day=True a bare date means "until the end of that day", so it is
    moved to the next midnight (filters use since <= time < until).
    """
    text = text.strip()
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(f"invalid date {text!r}, use YYYY-MM-DD or YYYY-MM-DD HH:MM") from None
    if end_of_day and len(text) == 10:
        moment += timedelta(days=1)
    return moment


def _comparable(timestamp: datetime, reference: datetime) -> datetime:
    """Allow comparing a log time with a date given with or without a time zone."""
    if reference.tzinfo is None:
        return timestamp.replace(tzinfo=None)
    return timestamp


def filter_entries(
    entries: Iterable[LogEntry],
    since: datetime | None = None,
    until: datetime | None = None,
    status: Callable[[int], bool] | None = None,
) -> list[LogEntry]:
    """Keep entries with since <= time < until and a matching status."""
    kept = []
    for entry in entries:
        if since and _comparable(entry.timestamp, since) < since:
            continue
        if until and _comparable(entry.timestamp, until) >= until:
            continue
        if status and not status(entry.status):
            continue
        kept.append(entry)
    return kept


# --------------------------------------------------------------------------- analysis


def _decode(path: str) -> str:
    """URL-decode twice to also catch double-encoded payloads (%2527 -> %27 -> ')."""
    return unquote_plus(unquote_plus(path))


def detect_threats(entries: Iterable[LogEntry], thresholds: Thresholds) -> list[Finding]:
    """Flag IPs whose requests look like attacks, brute force or vulnerability scans."""
    attacks: dict[tuple[str, str], list[str]] = defaultdict(list)
    failed_logins: dict[str, list[str]] = defaultdict(list)
    not_found: dict[str, list[str]] = defaultdict(list)

    for entry in entries:
        decoded = _decode(entry.path)
        for category, pattern in ATTACK_PATTERNS.items():
            if pattern.search(decoded):
                attacks[(entry.ip, category)].append(decoded)

        if entry.method == "POST" and entry.status in (401, 403) and LOGIN_PATH.search(entry.route):
            failed_logins[entry.ip].append(entry.path)

        if entry.status == 404:
            not_found[entry.ip].append(entry.path)

    findings = [
        Finding(ip, category, len(paths), paths[0])
        for (ip, category), paths in attacks.items()
    ]
    findings += [
        Finding(ip, "Brute-force login", len(paths), paths[0])
        for ip, paths in failed_logins.items()
        if len(paths) >= thresholds.brute_force
    ]
    findings += [
        Finding(ip, "Scanner (many 404s)", len(paths), paths[0])
        for ip, paths in not_found.items()
        if len(paths) >= thresholds.scanner
    ]
    findings.sort(key=lambda f: (-f.count, f.ip, f.category))
    return findings


def analyze(
    entries: list[LogEntry],
    top: int = 10,
    thresholds: Thresholds | None = None,
    malformed: int = 0,
) -> Report:
    """Compute every statistic shown in the report."""
    thresholds = thresholds or Thresholds()

    ips = Counter(entry.ip for entry in entries)
    routes = Counter(entry.route for entry in entries)
    statuses = Counter(entry.status for entry in entries)
    methods = Counter(entry.method for entry in entries)
    errors = Counter((entry.route, entry.status) for entry in entries if entry.is_error)

    hourly = [0] * 24
    for entry in entries:
        hourly[entry.timestamp.hour] += 1

    return Report(
        total_requests=len(entries),
        unique_ips=len(ips),
        total_bytes=sum(entry.size for entry in entries),
        first_seen=min((e.timestamp for e in entries), default=None),
        last_seen=max((e.timestamp for e in entries), default=None),
        malformed_lines=malformed,
        status_codes=dict(sorted(statuses.items())),
        methods=dict(methods.most_common()),
        top_ips=ips.most_common(top),
        top_paths=routes.most_common(top),
        top_errors=[(path, status, n) for (path, status), n in errors.most_common(top)],
        hourly=hourly,
        findings=detect_threats(entries, thresholds),
    )

"""Turns parsed log entries into traffic statistics and security findings."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timedelta
from urllib.parse import unquote_plus

from .parser import LogEntry, visible

# Signatures of common attacks, matched against the URL-decoded request path.
ATTACK_PATTERNS: dict[str, re.Pattern[str]] = {
    "SQL injection": re.compile(
        r"\bunion\s+(all\s+|distinct\s+)?select\b"
        r"|'\s*or\s+'?\w+'?\s*=\s*'?\w+"
        r"|['\"]\s*(or|and)\s*(['\"])[^'\"]*\3\s*=\s*['\"]"  # ' or ''='
        r"|\b(or|and)\s+\(?(\d+)\s*=\s*\(?\d+"  # or 1=1
        r"|;\s*(drop|truncate|alter)\s+table"
        r"|\b(pg_)?sleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(\s*\d+\s*,|\bwaitfor\s+delay\b"
        r"|\binformation_schema\b|\bxp_cmdshell\b",
        re.IGNORECASE,
    ),
    "Path traversal": re.compile(r"\.\./|\.\.\\|/etc/(passwd|shadow)\b|/proc/self/"),
    "Cross-site scripting": re.compile(
        r"<\s*(script|iframe|object|embed)\b|javascript:"
        r"|(?<!\w)on(error|load|click|focus|blur|input|change|toggle|submit|mouse\w{2,5}|key\w{2,5}|pointer\w{2,6})\s*=",
        re.IGNORECASE,
    ),
    "Sensitive file probe": re.compile(
        r"/\.(env|git|svn|hg|htaccess|htpasswd|aws|ssh|ds_store)\b|wp-config\.php|/phpmyadmin"
        r"|^[^?]*\.(sql|bak)(\.(gz|zip|bz2))?(?=\?|$)",
        re.IGNORECASE,
    ),
}

SQL_COMMENT = re.compile(r"/\*[^*]{0,100}\*/")  # UNION/**/SELECT hides the space
LOG_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|([\"\\]))")  # nginx writes a quote as \x22, Apache as \"

LOGIN_PATH = re.compile(r"/(log-?in|sign-?in|wp-login\.php)\b", re.IGNORECASE)
LOGIN_FAILED = (401, 403, 422, 429)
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
    # Python 3.10 reads dates only with their dashes.
    text = re.sub(r"^(\d{4})(\d\d)(\d\d)(?!\d)", r"\1-\2-\3", text.strip())
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(f"invalid date {text!r}, use YYYY-MM-DD or YYYY-MM-DD HH:MM") from None
    if end_of_day and _is_bare_date(text):
        moment += timedelta(days=1)
    return moment


def _is_bare_date(text: str) -> bool:
    try:
        date.fromisoformat(text)
    except ValueError:
        return False
    return True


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
    """Undo the log's own escapes, then URL-decode twice to also catch double-encoded
    payloads (%2527 -> %27 -> ')."""
    path = LOG_ESCAPE.sub(lambda m: chr(int(m[1], 16)) if m[1] else m[2], path)
    return unquote_plus(unquote_plus(path))


def _login_failed(entry: LogEntry) -> bool:
    """A refused login. WordPress answers a wrong password with 200 (the form again) and a right one with 302."""
    if entry.method != "POST" or not LOGIN_PATH.search(_decode(entry.route)):
        return False
    wordpress = "wp-login.php" in entry.route.lower() and "action=" not in entry.path
    return entry.status in LOGIN_FAILED or (wordpress and entry.status == 200)


def detect_threats(entries: Iterable[LogEntry], thresholds: Thresholds) -> list[Finding]:
    """Flag IPs whose requests look like attacks, brute force or vulnerability scans."""
    attacks: dict[tuple[str, str], list[str]] = defaultdict(list)
    failed_logins: dict[str, list[str]] = defaultdict(list)
    not_found: dict[str, list[str]] = defaultdict(list)

    for entry in entries:
        decoded = _decode(entry.path)
        for category, pattern in ATTACK_PATTERNS.items():
            if pattern.search(SQL_COMMENT.sub(" ", decoded) if category == "SQL injection" else decoded):
                # decoding can bring back control characters that were harmless as %1B
                attacks[(entry.ip, category)].append(visible(decoded))

        if _login_failed(entry):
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

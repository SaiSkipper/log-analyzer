"""Parsing of web server access logs (Apache / Nginx "combined" and "common" formats)."""

from __future__ import annotations

import gzip
import re
import zlib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import TextIO

# A quoted value. Apache writes a quote inside it as \\", so a backslash takes the next character along.
_QUOTED = r'[^"\\]*(?:\\.[^"\\]*)*'

# One regex handles both formats: the referrer / user-agent part is optional,
# so "common" log lines match as well as "combined" ones. Servers are often set up to add
# fields: the site in front ("vhost_combined"), the forwarded address or timings at the end.
LOG_PATTERN = re.compile(
    rf"""
    ^(?:[\w.\-*]+:\d{{1,5}}\s+)?                      # www.example.com:443
    (?P<ip>\S+)\s+                                   # client IP
    \S+\s+                                           # identd (almost always "-")
    (?P<user>[^\s\[](?:[^\[\]"]{{0,254}}[^\s\[])?)\s+  # authenticated user or "-"
    \[(?P<time>[^\]]+)\]\s+                          # [30/Nov/2026:13:55:36 +0000]
    "(?P<request>{_QUOTED})"\s+                      # GET /index.html HTTP/1.1
    (?P<status>\d{{3}})\s+
    (?P<size>\d+|-)
    (?:\s+"(?P<referrer>{_QUOTED})"\s+"(?P<user_agent>{_QUOTED})")?
    (?:\s.*)?$
    """,
    re.VERBOSE,
)

# The path is everything between the method and the protocol. It should have no spaces, but an attack
# may: "GET /?id=1 union select 2 HTTP/1.1" must not be cut off at the first one.
_REQUEST = re.compile(r"(?P<method>[A-Za-z]{1,20})\s+(?P<path>\S.*?)(?:\s+(?P<protocol>HTTP/[\d.]+))?\s*$")

_TIME = re.compile(r"(\d\d)/([A-Z][a-z]{2})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-])(\d\d)(\d\d)")
_MONTHS = {name: number for number, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1)}
NO_REQUEST = "-"  # method of a connection that sent no HTTP request (port scans, HTTPS sent to port 80)

# A request line is written by whoever sent the request. Control characters (ESC and
# friends) in it could rewrite the terminal a report is printed in, and bidi overrides
# could make a path read in a different order, so both are shown as escapes instead.
_HIDDEN = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def _escape_hidden(char: re.Match[str]) -> str:
    code = ord(char.group())
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def visible(value: str | None) -> str | None:
    """The text with control characters and bidi overrides written as escapes."""
    return None if value is None else _HIDDEN.sub(_escape_hidden, value)


@dataclass(frozen=True, slots=True)
class LogEntry:
    """A single request taken from an access log."""

    ip: str
    user: str | None
    timestamp: datetime
    method: str
    path: str
    protocol: str
    status: int
    size: int
    referrer: str | None = None
    user_agent: str | None = None

    @property
    def is_error(self) -> bool:
        return self.status >= 400

    @property
    def route(self) -> str:
        """The path without its query string: /products?id=3 -> /products."""
        return self.path.split("?", 1)[0]


@dataclass
class ParseResult:
    entries: list[LogEntry] = field(default_factory=list)
    malformed: int = 0
    damaged: list[str] = field(default_factory=list)  # compressed files that end early


def _dash_to_none(value: str | None) -> str | None:
    return None if value in (None, "", "-") else value


@lru_cache(maxsize=64)
def _zone(sign: str, hours: str, minutes: str) -> timezone:
    offset = timedelta(hours=int(hours), minutes=int(minutes))
    return timezone(-offset if sign == "-" else offset)


def parse_time(text: str) -> datetime:
    """Read "30/Nov/2026:13:55:36 +0000". Several times faster than strptime, which adds up on big logs."""
    match = _TIME.fullmatch(text)
    if match is None:
        raise ValueError(f"not a log time: {text!r}")
    day, month, year, hour, minute, second, *zone = match.groups()
    if month not in _MONTHS:
        raise ValueError(f"not a month: {month!r}")
    return datetime(int(year), _MONTHS[month], int(day), int(hour), int(minute), min(int(second), 59),
                    tzinfo=_zone(*zone))


def parse_line(line: str) -> LogEntry | None:
    """Parse one log line. Returns None when the line is not a valid entry."""
    match = LOG_PATTERN.match(line.strip().removeprefix("\ufeff"))
    if match is None:
        return None

    data = match.groupdict()
    try:
        timestamp = parse_time(data["time"])
    except ValueError:
        return None

    request = _REQUEST.match(data["request"])
    if request:
        method, path, protocol = request["method"].upper(), request["path"], request["protocol"] or ""
    else:
        method, path, protocol = NO_REQUEST, data["request"] or "-", ""

    return LogEntry(
        ip=visible(data["ip"]),
        user=visible(_dash_to_none(data["user"])),
        timestamp=timestamp,
        method=method,
        path=visible(path),
        protocol=visible(protocol),
        status=int(data["status"]),
        size=0 if data["size"] == "-" else int(data["size"]),
        referrer=visible(_dash_to_none(data["referrer"])),
        user_agent=visible(_dash_to_none(data["user_agent"])),
    )


def parse_lines(lines: Iterable[str]) -> ParseResult:
    """Parse many lines, counting the ones that could not be understood."""
    result = ParseResult()
    for line in lines:
        if not line.strip():
            continue
        entry = parse_line(line)
        if entry is None:
            result.malformed += 1
        else:
            result.entries.append(entry)
    return result


def open_log(path: Path) -> TextIO:
    """Open a log file as text. Rotated logs compressed with gzip are supported, whatever their name,
    and so are logs saved again by PowerShell (UTF-16)."""
    opener = gzip.open if _starts_with(path, open, b"\x1f\x8b") else open
    utf16 = _starts_with(path, opener, b"\xff\xfe") or _starts_with(path, opener, b"\xfe\xff")
    return opener(path, "rt", encoding="utf-16" if utf16 else "utf-8", errors="replace")


def _starts_with(path: Path, opener, magic: bytes) -> bool:
    try:
        with opener(path, "rb") as handle:
            return handle.read(len(magic)) == magic
    except (EOFError, zlib.error):
        return False


def _readable(handle: TextIO, name: str, damaged: list[str]) -> Iterator[str]:
    """The lines up to the point where a compressed file is cut off or broken."""
    try:
        yield from handle
    except (EOFError, zlib.error, gzip.BadGzipFile):
        damaged.append(name)


def parse_files(paths: Iterable[Path]) -> ParseResult:
    """Parse several log files into one result, ordered by time."""
    combined = ParseResult()
    for path in paths:
        with open_log(path) as handle:
            result = parse_lines(_readable(handle, path.name, combined.damaged))
        combined.entries.extend(result.entries)
        combined.malformed += result.malformed

    combined.entries.sort(key=lambda entry: entry.timestamp)
    return combined

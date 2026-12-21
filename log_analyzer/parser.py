"""Parsing of web server access logs (Apache / Nginx "combined" and "common" formats)."""

from __future__ import annotations

import gzip
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TextIO

# One regex handles both formats: the referrer / user-agent part is optional,
# so "common" log lines match as well as "combined" ones.
LOG_PATTERN = re.compile(
    r"""
    ^(?P<ip>\S+)\s+                                  # client IP
    \S+\s+                                           # identd (almost always "-")
    (?P<user>\S+)\s+                                 # authenticated user or "-"
    \[(?P<time>[^\]]+)\]\s+                          # [30/Nov/2026:13:55:36 +0000]
    "(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+(?P<protocol>[^"]+)"\s+
    (?P<status>\d{3})\s+
    (?P<size>\d+|-)
    (?:\s+"(?P<referrer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?
    \s*$
    """,
    re.VERBOSE,
)

TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"

# A request line is written by whoever sent the request. Control characters (ESC and
# friends) in it could rewrite the terminal a report is printed in, and bidi overrides
# could make a path read in a different order, so both are shown as escapes instead.
_HIDDEN = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def _escape_hidden(char: re.Match[str]) -> str:
    code = ord(char.group())
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def _visible(value: str | None) -> str | None:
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


def _dash_to_none(value: str | None) -> str | None:
    return None if value in (None, "", "-") else value


def parse_line(line: str) -> LogEntry | None:
    """Parse one log line. Returns None when the line is not a valid entry."""
    match = LOG_PATTERN.match(line.strip())
    if match is None:
        return None

    data = match.groupdict()
    try:
        timestamp = datetime.strptime(data["time"], TIME_FORMAT)
    except ValueError:
        return None

    return LogEntry(
        ip=_visible(data["ip"]),
        user=_visible(_dash_to_none(data["user"])),
        timestamp=timestamp,
        method=data["method"],
        path=_visible(data["path"]),
        protocol=_visible(data["protocol"]),
        status=int(data["status"]),
        size=0 if data["size"] == "-" else int(data["size"]),
        referrer=_visible(_dash_to_none(data["referrer"])),
        user_agent=_visible(_dash_to_none(data["user_agent"])),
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
    """Open a log file as text. Rotated logs compressed with gzip are supported."""
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def parse_files(paths: Iterable[Path]) -> ParseResult:
    """Parse several log files into one result, ordered by time."""
    combined = ParseResult()
    for path in paths:
        with open_log(path) as handle:
            result = parse_lines(handle)
        combined.entries.extend(result.entries)
        combined.malformed += result.malformed

    combined.entries.sort(key=lambda entry: entry.timestamp)
    return combined

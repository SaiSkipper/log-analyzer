from __future__ import annotations

from pathlib import Path

import pytest

from log_analyzer.parser import LogEntry, parse_line


def make_line(ip="10.0.0.1", time="30/Nov/2026:10:15:00 +0300", method="GET",
              path="/", status=200, size=512, agent="Mozilla/5.0") -> str:
    return f'{ip} - - [{time}] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent}"'


def make_entry(**kwargs) -> LogEntry:
    entry = parse_line(make_line(**kwargs))
    assert entry is not None
    return entry


@pytest.fixture
def log_file(tmp_path: Path) -> Path:
    lines = [
        make_line(ip="10.0.0.1", path="/", time="30/Nov/2026:09:00:00 +0300"),
        make_line(ip="10.0.0.1", path="/products?id=4", time="30/Nov/2026:09:05:00 +0300"),
        make_line(ip="10.0.0.2", path="/products?id=7", time="30/Nov/2026:10:00:00 +0300"),
        make_line(ip="10.0.0.3", path="/missing", status=404, time="30/Nov/2026:11:00:00 +0300"),
        make_line(ip="10.0.0.3", path="/checkout", status=500, time="01/Dec/2026:12:00:00 +0300"),
        "this line is garbage",
        "",
    ]
    path = tmp_path / "access.log"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path

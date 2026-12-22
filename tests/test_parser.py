import gzip
import time
from datetime import datetime, timedelta, timezone

import pytest

from log_analyzer.parser import parse_files, parse_line, parse_lines

from .conftest import make_line

COMBINED = (
    '203.0.113.9 - alice [30/Nov/2026:13:55:36 +0300] "POST /login?next=/cart HTTP/2.0" 401 412 '
    '"https://shop.example.com/" "python-requests/2.32.3"'
)
COMMON = '10.1.2.3 - - [01/Dec/2026:00:00:01 +0000] "GET /index.html HTTP/1.0" 304 -'


def test_parses_combined_format():
    entry = parse_line(COMBINED)

    assert entry is not None
    assert entry.ip == "203.0.113.9"
    assert entry.user == "alice"
    assert entry.timestamp == datetime(2026, 11, 30, 13, 55, 36, tzinfo=timezone(timedelta(hours=3)))
    assert entry.method == "POST"
    assert entry.path == "/login?next=/cart"
    assert entry.route == "/login"
    assert entry.protocol == "HTTP/2.0"
    assert entry.status == 401
    assert entry.size == 412
    assert entry.referrer == "https://shop.example.com/"
    assert entry.user_agent == "python-requests/2.32.3"
    assert entry.is_error


def test_parses_common_format_without_referrer_and_agent():
    entry = parse_line(COMMON)

    assert entry is not None
    assert entry.user is None
    assert entry.size == 0  # "-" means no body
    assert entry.referrer is None
    assert entry.user_agent is None
    assert not entry.is_error


def test_rejects_malformed_lines():
    assert parse_line("GET /index.html") is None
    assert parse_line('1.2.3.4 - - [not a date] "GET / HTTP/1.1" 200 1') is None
    assert parse_line('1.2.3.4 - - [31/Feb/2026:13:55:36 +0300] "GET / HTTP/1.1" 200 1') is None
    assert parse_line('1.2.3.4 - - [30/Foo/2026:13:55:36 +0300] "GET / HTTP/1.1" 200 1') is None


STAMP = "[30/Nov/2026:13:55:36 +0300]"


@pytest.mark.parametrize(("line", "method", "path"), [
    (rf'1.2.3.4 - - {STAMP} "GET /a HTTP/1.1" 200 5 "-" "Mozilla \"x\" y"', "GET", "/a"),
    (f'1.2.3.4 - - {STAMP} "GET /a?id=1 union select 2 HTTP/1.1" 200 5 "-" "x"', "GET", "/a?id=1 union select 2"),
    (f'www.example.com:443 1.2.3.4 - - {STAMP} "GET /a HTTP/1.1" 200 5 "-" "x"', "GET", "/a"),
    (f'1.2.3.4 - - {STAMP} "GET /a HTTP/1.1" 200 5 "-" "x" "9.9.9.9" rt=0.123', "GET", "/a"),
    (f'1.2.3.4 - Jane Doe {STAMP} "GET /a HTTP/1.1" 200 5 "-" "x"', "GET", "/a"),
    (f'\ufeff1.2.3.4 - - {STAMP} "GET /a HTTP/1.1" 200 5 "-" "x"', "GET", "/a"),
    (f'1.2.3.4 - - {STAMP} "-" 408 0 "-" "-"', "-", "-"),
    (rf'1.2.3.4 - - {STAMP} "\x16\x03\x01" 400 157 "-" "-"', "-", r"\x16\x03\x01"),
])
def test_lines_that_real_servers_write(line, method, path):
    entry = parse_line(line)

    assert entry is not None
    assert (entry.ip, entry.method, entry.path) == ("1.2.3.4", method, path)


def test_ipv6_address_is_not_taken_for_a_site_name():
    for ip in ("::1", "2001:db8::8:443", "fe80::1"):
        assert parse_line(make_line(ip=ip)).ip == ip


def test_a_hostile_line_does_not_hang():
    start = time.perf_counter()
    for line in ("a" * 100_000, "1 - " + "x " * 50_000,
                 f'1 - - {STAMP} "' + "\\" * 100_001, f'1 - - {STAMP} "GET ' + " " * 20_000 + 'x" 200 1'):
        parse_line(line)
    assert time.perf_counter() - start < 5


def test_cut_off_gzip_gives_what_can_be_read(tmp_path):
    path = tmp_path / "access.log.2.gz"
    path.write_bytes(gzip.compress("\n".join(make_line(path=f"/{n}") for n in range(5000)).encode())[:-2000])

    result = parse_files([path])

    assert 0 < len(result.entries) < 5000
    assert result.damaged == ["access.log.2.gz"]


def test_the_content_decides_how_a_file_is_read(tmp_path):
    plain, packed, utf16 = tmp_path / "a.gz", tmp_path / "b.log", tmp_path / "c.log"
    plain.write_text(make_line(), encoding="utf-8")
    packed.write_bytes(gzip.compress(make_line().encode()))
    utf16.write_text(make_line(), encoding="utf-16")

    for path in (plain, packed, utf16):
        assert len(parse_files([path]).entries) == 1, path.name


def test_parse_lines_counts_malformed_and_skips_blank_lines():
    result = parse_lines([make_line(), "", "   ", "junk", make_line(status=404)])

    assert len(result.entries) == 2
    assert result.malformed == 1


def test_parse_files_reads_gzip_and_sorts_by_time(tmp_path):
    later = tmp_path / "access.log"
    later.write_text(make_line(path="/later", time="02/Dec/2026:08:00:00 +0300") + "\n", encoding="utf-8")
    earlier = tmp_path / "access.log.1.gz"
    with gzip.open(earlier, "wt", encoding="utf-8") as handle:
        handle.write(make_line(path="/earlier", time="01/Dec/2026:08:00:00 +0300") + "\nbroken\n")

    result = parse_files([later, earlier])

    assert [e.path for e in result.entries] == ["/earlier", "/later"]
    assert result.malformed == 1


def test_control_characters_from_the_log_are_made_visible():
    # An attacker controls the request line: an ESC sequence could rewrite the terminal
    # the text report is printed in, and a bidi override could make a path read backwards.
    entry = parse_line(make_line(ip="10.0.0.9\x1b[2J", path="/a\x1b]0;owned\x07b\u202e", agent="x\x1b[31my"))

    assert entry is not None
    for value in (entry.ip, entry.path, entry.user_agent):
        assert not any(ord(c) < 32 or c in "\x7f\u202e" for c in value)
    assert entry.path == r"/a\x1b]0;owned\x07b\u202e"

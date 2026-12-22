from datetime import datetime, timedelta, timezone

import pytest

from log_analyzer.analyzer import (
    Thresholds,
    analyze,
    detect_threats,
    filter_entries,
    parse_date,
    parse_status_filter,
)

from .conftest import make_entry


def categories(findings):
    return {(f.ip, f.category) for f in findings}


# --------------------------------------------------------------------------- statistics


def test_analyze_computes_summary_and_top_lists():
    entries = [
        make_entry(ip="10.0.0.1", path="/products?id=1", size=100, time="30/Nov/2026:09:00:00 +0300"),
        make_entry(ip="10.0.0.1", path="/products?id=2", size=200, time="30/Nov/2026:09:30:00 +0300"),
        make_entry(ip="10.0.0.2", path="/", size=300, time="30/Nov/2026:18:00:00 +0300"),
        make_entry(ip="10.0.0.3", path="/gone", status=404, size=50, time="30/Nov/2026:18:10:00 +0300"),
    ]

    report = analyze(entries, top=2, malformed=3)

    assert report.total_requests == 4
    assert report.unique_ips == 3
    assert report.total_bytes == 650
    assert report.malformed_lines == 3
    assert report.top_ips == [("10.0.0.1", 2), ("10.0.0.2", 1)]
    assert report.top_paths[0] == ("/products", 2)  # query strings are grouped together
    assert report.status_codes == {200: 3, 404: 1}
    assert report.top_errors == [("/gone", 404, 1)]
    assert report.error_rate == pytest.approx(0.25)
    assert report.hourly[9] == 2 and report.hourly[18] == 2 and sum(report.hourly) == 4
    assert report.first_seen.hour == 9 and report.last_seen.hour == 18


def test_analyze_handles_no_entries():
    report = analyze([])

    assert report.total_requests == 0
    assert report.error_rate == 0
    assert report.first_seen is None
    assert report.findings == []


def test_report_to_dict_is_json_friendly():
    data = analyze([make_entry()]).to_dict()

    assert data["first_seen"] == "2026-11-30T10:15:00+03:00"
    assert data["status_codes"] == {"200": 1}
    assert data["top_ips"] == [{"ip": "10.0.0.1", "requests": 1}]


# --------------------------------------------------------------------------- threats


@pytest.mark.parametrize(
    ("path", "category"),
    [
        ("/products?id=1%27%20OR%20%271%27%3D%271", "SQL injection"),
        ("/items?id=1+UNION+SELECT+password+FROM+users", "SQL injection"),
        ("/items?id=1%2527%20or%201=1", "SQL injection"),  # double encoded
        ("/download?file=../../etc/passwd", "Path traversal"),
        ("/download?file=..%2F..%2Fwin.ini", "Path traversal"),
        ("/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "Cross-site scripting"),
        ("/search?q=%3Cimg%20src=x%20onerror=alert(1)%3E", "Cross-site scripting"),
        ("/.env", "Sensitive file probe"),
        ("/.git/config", "Sensitive file probe"),
        ("/backup.sql", "Sensitive file probe"),
    ],
)
def test_detects_attack_signatures(path, category):
    findings = detect_threats([make_entry(ip="203.0.113.5", path=path)], Thresholds())

    assert ("203.0.113.5", category) in categories(findings)


@pytest.mark.parametrize("path", ["/", "/products?id=42", "/search?q=usb+c+cable", "/blog/selecting-a-laptop",
                                  "/static/js/app.js", "/environment"])
def test_ignores_normal_requests(path):
    assert detect_threats([make_entry(path=path)], Thresholds()) == []


def test_brute_force_needs_threshold_of_failed_logins():
    attempts = [make_entry(ip="198.51.100.1", method="POST", path="/login", status=401) for _ in range(4)]

    assert detect_threats(attempts, Thresholds(brute_force=5)) == []

    attempts.append(make_entry(ip="198.51.100.1", method="POST", path="/login", status=401))
    findings = detect_threats(attempts, Thresholds(brute_force=5))
    assert categories(findings) == {("198.51.100.1", "Brute-force login")}
    assert findings[0].count == 5


def test_successful_logins_are_not_brute_force():
    logins = [make_entry(method="POST", path="/login", status=302) for _ in range(10)]

    assert detect_threats(logins, Thresholds(brute_force=3)) == []


def test_scanner_detected_from_many_404s():
    probes = [make_entry(ip="203.0.113.7", path=f"/page{i}", status=404) for i in range(3)]

    assert detect_threats(probes, Thresholds(scanner=3))[0].category == "Scanner (many 404s)"
    assert detect_threats(probes, Thresholds(scanner=4)) == []


def test_findings_sorted_by_count():
    entries = [make_entry(ip="203.0.113.1", path="/.env")] + [
        make_entry(ip="203.0.113.2", path="/a/../../etc/passwd") for _ in range(3)
    ]

    findings = detect_threats(entries, Thresholds())

    assert [f.ip for f in findings] == ["203.0.113.2", "203.0.113.1"]


# --------------------------------------------------------------------------- filters


@pytest.mark.parametrize(
    ("spec", "accepted", "rejected"),
    [
        ("404", [404], [403, 200]),
        ("5xx", [500, 503], [404]),
        ("4XX,500", [401, 404, 500], [503, 200]),
    ],
)
def test_status_filter(spec, accepted, rejected):
    predicate = parse_status_filter(spec)

    assert all(predicate(code) for code in accepted)
    assert not any(predicate(code) for code in rejected)


@pytest.mark.parametrize("spec", ["", "abc", "6xx", "40", "4xx,,9"])
def test_status_filter_rejects_bad_specs(spec):
    with pytest.raises(ValueError):
        parse_status_filter(spec)


def test_filter_by_time_with_and_without_timezone():
    entries = [
        make_entry(path="/a", time="29/Nov/2026:23:59:00 +0300"),
        make_entry(path="/b", time="30/Nov/2026:12:00:00 +0300"),
        make_entry(path="/c", time="01/Dec/2026:00:00:00 +0300"),
    ]

    naive = filter_entries(entries, since=datetime(2026, 11, 30), until=datetime(2026, 12, 1))
    assert [e.path for e in naive] == ["/b"]

    utc = timezone.utc
    aware = filter_entries(entries, since=datetime(2026, 11, 30, 9, tzinfo=utc))  # 12:00 +03:00
    assert [e.path for e in aware] == ["/b", "/c"]

    shifted = filter_entries(entries, until=datetime(2026, 11, 30, 9, tzinfo=timezone(timedelta(0))))
    assert [e.path for e in shifted] == ["/a"]


def test_filter_by_status():
    entries = [make_entry(status=200), make_entry(status=404), make_entry(status=503)]

    kept = filter_entries(entries, status=parse_status_filter("4xx,5xx"))

    assert [e.status for e in kept] == [404, 503]


@pytest.mark.parametrize(("path", "category"), [
    ("/p?id=1%20OR%201=1", "SQL injection"),
    ("/p?id=1/**/UNION/**/SELECT/**/1", "SQL injection"),
    ("/p?id=1%27%20or%20%27%27=%27", "SQL injection"),
    ("/p?id=1%20union%20select%202", "SQL injection"),
    ("/x?f=/etc/passwd", "Path traversal"),
    (r"/x?f=..\x5C..\x5Cwin", "Path traversal"),
    ("/x?q=<img%20src=x%20onclick=alert(1)>", "Cross-site scripting"),
    ("/dump.sql?x=1", "Sensitive file probe"),
    ("/.ssh/id_rsa", "Sensitive file probe"),
])
def test_attacks_that_used_to_get_through(path, category):
    assert [f.category for f in detect_threats([make_entry(path=path)], Thresholds())] == [category]


@pytest.mark.parametrize("path", [
    "/search?q=how+to+backup.sql", "/x?color=red+or+size=1", "/search?q=union+station", "/.well-known/acme",
    "/x?conversion=1&button=2", "/blog/mice-and-2-men",
])
def test_harmless_requests_that_look_a_little_odd(path):
    assert detect_threats([make_entry(path=path)], Thresholds()) == []


def test_wordpress_answers_a_wrong_password_with_200():
    failed = [make_entry(method="POST", path="/wp-login.php", status=200)] * 5
    assert [f.category for f in detect_threats(failed, Thresholds())] == ["Brute-force login"]
    fine = [make_entry(method="POST", path="/wp-login.php", status=302)] * 5
    assert detect_threats(fine, Thresholds()) == []


def test_an_encoded_control_character_never_reaches_the_report():
    [finding] = detect_threats([make_entry(path="/x?q=%1b[2J%0a../../etc")], Thresholds())
    assert finding.sample == r"/x?q=\x1b[2J\x0a../../etc"


def test_until_a_date_without_dashes_includes_the_whole_day():
    assert parse_date("20261130", end_of_day=True) == parse_date("2026-11-30", end_of_day=True)

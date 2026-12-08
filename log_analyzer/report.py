"""Renders a Report as terminal text, Markdown or JSON."""

from __future__ import annotations

import html
import json

from .analyzer import Report

BAR_CHAR = "█"
FORMATS = ("text", "markdown", "json")


class Style:
    """Minimal ANSI colouring that becomes a no-op when colour is disabled."""

    CODES = {"bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33", "cyan": "36"}

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def __call__(self, text: str, *styles: str) -> str:
        if not self.enabled or not styles:
            return text
        codes = ";".join(self.CODES[s] for s in styles)
        return f"\033[{codes}m{text}\033[0m"


# --------------------------------------------------------------------------- helpers


def human_size(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    raise AssertionError("unreachable")


def shorten(text: str, width: int = 55) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


def bar(value: int, maximum: int, width: int = 28) -> str:
    if maximum <= 0 or value <= 0:
        return ""
    return BAR_CHAR * max(1, round(width * value / maximum))


def status_colour(status: int) -> str:
    return {2: "green", 3: "cyan", 4: "yellow", 5: "red"}.get(status // 100, "dim")


def period(report: Report) -> str:
    if report.first_seen is None or report.last_seen is None:
        return "-"
    start = report.first_seen.strftime("%Y-%m-%d %H:%M")
    end = report.last_seen.strftime("%Y-%m-%d %H:%M")
    return f"{start} → {end} ({report.first_seen.strftime('%z')})"


# --------------------------------------------------------------------------- text


def format_text(report: Report, color: bool = False) -> str:
    s = Style(color)
    out: list[str] = []

    def heading(title: str) -> None:
        out.append("")
        out.append(s(title, "bold", "cyan"))

    out.append(s("═" * 64, "dim"))
    out.append(s("  ACCESS LOG REPORT", "bold"))
    out.append(s("═" * 64, "dim"))

    total = report.total_requests
    malformed = f"  ({report.malformed_lines} malformed lines skipped)" if report.malformed_lines else ""
    error_style = "red" if report.error_rate >= 0.10 else "yellow" if report.error_rate >= 0.05 else "green"
    summary = [
        ("Period", period(report)),
        ("Requests", f"{total:,}{malformed}"),
        ("Unique IPs", f"{report.unique_ips:,}"),
        ("Data sent", human_size(report.total_bytes)),
        ("Error rate", s(f"{report.error_rate:.1%}", error_style) + f"  ({report.error_count:,} responses ≥ 400)"),
    ]
    for label, value in summary:
        out.append(f"  {label:<12}{value}")

    if total == 0:
        out.append("")
        out.append("  No requests matched.")
        return "\n".join(out)

    heading("Status codes")
    biggest = max(report.status_codes.values())
    for status, count in report.status_codes.items():
        out.append(
            f"  {s(str(status), status_colour(status))}  {count:>7,}  {count / total:>6.1%}  "
            f"{s(bar(count, biggest), status_colour(status))}"
        )

    heading("Top IPs")
    for rank, (ip, count) in enumerate(report.top_ips, start=1):
        out.append(f"  {rank:>2}. {ip:<18}{count:>7,}")

    heading("Top pages")
    for rank, (path, count) in enumerate(report.top_paths, start=1):
        out.append(f"  {rank:>2}. {shorten(path, 45):<46}{count:>7,}")

    if report.top_errors:
        heading("Most frequent errors")
        for path, status, count in report.top_errors:
            out.append(f"  {s(str(status), status_colour(status))}  {shorten(path, 46):<47}{count:>6,}")

    heading("Traffic by hour")
    busiest = max(report.hourly)
    for hour, count in enumerate(report.hourly):
        out.append(f"  {hour:02d}:00 {count:>6,}  {s(bar(count, busiest, 40), 'cyan')}")

    heading(f"Security findings ({len(report.findings)})")
    if not report.findings:
        out.append(s("  ✓ Nothing suspicious found", "green"))
    for finding in report.findings:
        out.append(
            f"  {s('!', 'red', 'bold')} {finding.ip:<16} {s(f'{finding.category:<22}', 'red')}"
            f" {finding.count:>4} requests"
        )
        out.append(s(f"      e.g. {shorten(finding.sample, 58)}", "dim"))

    return "\n".join(out)


# --------------------------------------------------------------------------- markdown


def _md(text: str) -> str:
    """Make text taken from the log safe in a Markdown table cell.

    Whoever sent the request wrote this text, so it must not become HTML in a Markdown
    viewer or break the table. HTML characters and backticks become entities (inside a
    code span nothing can be escaped, so paths are not put in one) and "|" is escaped."""
    return html.escape(text, quote=False).replace("`", "&#96;").replace("|", "\\|")


def format_markdown(report: Report) -> str:
    out = [
        "# Access log report",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Period | {period(report)} |",
        f"| Requests | {report.total_requests:,} |",
        f"| Malformed lines | {report.malformed_lines:,} |",
        f"| Unique IPs | {report.unique_ips:,} |",
        f"| Data sent | {human_size(report.total_bytes)} |",
        f"| Error rate | {report.error_rate:.1%} |",
        "",
        "## Status codes",
        "",
        "| Status | Requests | Share |",
        "|---|---:|---:|",
    ]
    total = report.total_requests or 1
    out += [f"| {st} | {n:,} | {n / total:.1%} |" for st, n in report.status_codes.items()]

    out += ["", "## Top IPs", "", "| # | IP | Requests |", "|---:|---|---:|"]
    out += [f"| {i} | {_md(ip)} | {n:,} |" for i, (ip, n) in enumerate(report.top_ips, 1)]

    out += ["", "## Top pages", "", "| # | Path | Requests |", "|---:|---|---:|"]
    out += [f"| {i} | {_md(p)} | {n:,} |" for i, (p, n) in enumerate(report.top_paths, 1)]

    if report.top_errors:
        out += ["", "## Most frequent errors", "", "| Status | Path | Count |", "|---|---|---:|"]
        out += [f"| {st} | {_md(p)} | {n:,} |" for p, st, n in report.top_errors]

    out += ["", f"## Security findings ({len(report.findings)})", ""]
    if report.findings:
        out += ["| IP | Category | Requests | Example |", "|---|---|---:|---|"]
        out += [
            f"| {_md(f.ip)} | {f.category} | {f.count:,} | {_md(shorten(f.sample, 70))} |"
            for f in report.findings
        ]
    else:
        out.append("Nothing suspicious found.")

    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- json


def format_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def render(report: Report, fmt: str = "text", color: bool = False) -> str:
    if fmt == "text":
        return format_text(report, color=color)
    if fmt == "markdown":
        return format_markdown(report)
    if fmt == "json":
        return format_json(report)
    raise ValueError(f"unknown format: {fmt!r}")

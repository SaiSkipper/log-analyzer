import json

import pytest

from log_analyzer.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main, resolve_files

from .conftest import make_line


def test_text_report(log_file, capsys):
    assert main([str(log_file), "--no-color"]) == EXIT_OK

    out = capsys.readouterr().out
    assert "ACCESS LOG REPORT" in out
    assert "5  (1 malformed lines skipped)" in out
    assert "Nothing suspicious found" in out
    assert "\033[" not in out


def test_json_report(log_file, capsys):
    main([str(log_file), "--format", "json"])

    data = json.loads(capsys.readouterr().out)
    assert data["total_requests"] == 5
    assert data["unique_ips"] == 3
    assert data["top_paths"][0] == {"path": "/products", "requests": 2}


def test_markdown_report_written_to_file(log_file, tmp_path, capsys):
    target = tmp_path / "reports" / "report.md"

    assert main([str(log_file), "-f", "markdown", "-o", str(target)]) == EXIT_OK

    assert "Report saved to" in capsys.readouterr().out
    text = target.read_text(encoding="utf-8")
    assert text.startswith("# Access log report")
    assert "| 404 | 1 | 20.0% |" in text


def test_filters_by_date_and_status(log_file, capsys):
    main([str(log_file), "-f", "json", "--until", "2026-11-30"])
    assert json.loads(capsys.readouterr().out)["total_requests"] == 4  # whole day included

    main([str(log_file), "-f", "json", "--status", "5xx"])
    assert json.loads(capsys.readouterr().out)["status_codes"] == {"500": 1}


def test_fail_on_findings_exit_code(tmp_path, capsys):
    log = tmp_path / "attack.log"
    log.write_text(make_line(ip="203.0.113.9", path="/.env", status=404), encoding="utf-8")

    assert main([str(log), "--no-color"]) == EXIT_OK
    assert main([str(log), "--no-color", "--fail-on-findings"]) == EXIT_FINDINGS
    assert "Sensitive file probe" in capsys.readouterr().out


def test_missing_file_is_an_error(tmp_path, capsys):
    assert main([str(tmp_path / "nope.log")]) == EXIT_ERROR
    assert "no such file" in capsys.readouterr().err


def test_file_that_is_not_an_access_log_is_an_error(tmp_path, capsys):
    path = tmp_path / "app.log"
    path.write_text("2026-11-30 10:00:01 INFO started\n2026-11-30 10:00:02 ERROR db down\n", encoding="utf-8")
    assert main([str(path)]) == EXIT_ERROR
    err = capsys.readouterr().err
    assert "none of the 2 lines" in err and "combined" in err


def test_empty_log_is_not_an_error(tmp_path, capsys):
    path = tmp_path / "access.log"
    path.write_text("", encoding="utf-8")
    assert main([str(path)]) == EXIT_OK
    assert "No requests matched" in capsys.readouterr().out


@pytest.mark.parametrize("args", [["--status", "9xx"], ["--since", "yesterday"], ["--top", "0"]])
def test_invalid_options_exit_with_usage_error(log_file, args):
    with pytest.raises(SystemExit) as error:
        main([str(log_file), *args])
    assert error.value.code == 2


def test_resolve_files_expands_globs(tmp_path):
    (tmp_path / "a.log").write_text("", encoding="utf-8")
    (tmp_path / "b.log").write_text("", encoding="utf-8")

    found, missing = resolve_files([str(tmp_path / "*.log"), str(tmp_path / "a.log"), "none*.log"])

    assert [p.name for p in found] == ["a.log", "b.log"]  # duplicates removed
    assert missing == ["none*.log"]


def test_markdown_report_cannot_carry_html(tmp_path, capsys):
    # A backtick in the path used to close the code span, letting the rest be read as HTML.
    log = tmp_path / "access.log"
    log.write_text(make_line(ip="10.0.0.1<b>", path="/x`<img/src=x/onerror=alert(1)>`|y") + "\n", encoding="utf-8")
    target = tmp_path / "report.md"

    assert main([str(log), "-f", "markdown", "-o", str(target)]) == EXIT_OK

    text = target.read_text(encoding="utf-8")
    assert "<img" not in text and "<b>" not in text
    assert "&lt;img/src=x/onerror=alert(1)&gt;" in text


def test_the_report_never_replaces_the_log(log_file, capsys):
    before = log_file.read_text(encoding="utf-8")

    assert main([str(log_file), "--output", str(log_file)]) == 1

    assert log_file.read_text(encoding="utf-8") == before
    assert "choose another name" in capsys.readouterr().err


def test_a_report_that_cannot_be_saved_is_an_error(log_file, tmp_path, capsys):
    assert main([str(log_file), "--output", str(tmp_path)]) == 1
    assert "cannot save the report" in capsys.readouterr().err


def test_a_file_name_with_brackets(log_file, capsys):
    odd = log_file.with_name("access[1].log")
    log_file.rename(odd)
    assert main([str(odd)]) == 0

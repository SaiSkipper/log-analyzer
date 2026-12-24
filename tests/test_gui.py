from datetime import datetime

import pytest

from log_analyzer.analyzer import analyze
from log_analyzer.gui import COLORS, export_format, parse_filters, summary_cards

from .conftest import make_entry


def test_summary_cards_show_key_numbers():
    entries = [make_entry(), make_entry(status=500), make_entry(ip="203.0.113.1", path="/.env", status=404)]

    cards = summary_cards(analyze(entries))

    values = {card.title: card for card in cards}
    assert values["Requests"].value == "3"
    assert values["Unique visitors"].value == "2"
    assert values["Error rate"].value == "66.7%"
    assert values["Error rate"].color == COLORS["bad"]
    assert values["Threats found"].value == "1"
    assert values["Threats found"].color == COLORS["bad"]


def test_summary_cards_green_when_all_is_well():
    cards = {card.title: card for card in summary_cards(analyze([make_entry()]))}

    assert cards["Error rate"].color == COLORS["good"]
    assert cards["Threats found"].color == COLORS["good"]


def test_parse_filters_empty_boxes_mean_no_filter():
    filters = parse_filters("", "  ", "")

    assert filters.since is None and filters.until is None and filters.status is None


def test_parse_filters_reads_dates_and_status():
    filters = parse_filters("2026-11-30 18:00", "2026-11-30", "5xx")

    assert filters.since == datetime(2026, 11, 30, 18, 0)
    assert filters.until == datetime(2026, 12, 1)  # the whole day is included
    assert filters.status(503) and not filters.status(404)


@pytest.mark.parametrize(("since", "until", "status"), [("yesterday", "", ""), ("", "30/11/2026", ""),
                                                         ("", "", "abc")])
def test_parse_filters_rejects_bad_input(since, until, status):
    with pytest.raises(ValueError):
        parse_filters(since, until, status)


@pytest.mark.parametrize(("name", "fmt"), [("r.md", "markdown"), ("r.JSON", "json"), ("r.txt", "text"),
                                           ("report", "markdown")])
def test_export_format_follows_extension(name, fmt):
    assert export_format(name) == fmt


def test_window_opens_and_shows_sample_report(log_file):
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display available")
    root.withdraw()

    from log_analyzer.gui import App
    from log_analyzer.parser import parse_files

    try:
        app = App(root)
        app.files = [log_file]
        app.parsed = parse_files([log_file])
        app.apply_filters()

        assert app.report.total_requests == 5
        assert app.card_widgets[0][1].cget("text") == "5"
        assert len(app.ips_table.tree.get_children()) == 3

        app.status_var.set("5xx")
        app.apply_filters()
        assert app.report.total_requests == 1
    finally:
        root.destroy()


def test_an_unexpected_error_is_shown_once(monkeypatch):
    import types

    from log_analyzer import gui as module

    shown = []
    window = types.SimpleNamespace()
    module.show_errors(window)
    error = ValueError("odd file")

    def showerror(title, text):
        shown.append(text)
        window.report_callback_exception(ValueError, error, None)  # it repeats while the message is open

    monkeypatch.setattr(module.messagebox, "showerror", showerror)
    window.report_callback_exception(ValueError, error, None)
    assert len(shown) == 1 and "ValueError: odd file" in shown[0]

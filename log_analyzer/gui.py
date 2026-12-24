"""Desktop app for Log Analyzer, built with Tkinter (part of the Python standard library).

Start it with:  log-analyzer-app   or   python -m log_analyzer.gui
"""

from __future__ import annotations

import queue
import sys
import threading
import tkinter as tk
import traceback
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .analyzer import Report, analyze, filter_entries, parse_date, parse_status_filter
from .parser import ParseResult, parse_files
from .report import human_size, period, render

SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_logs"

COLORS = {
    "bg": "#f3f4f6",
    "card": "#ffffff",
    "border": "#e5e7eb",
    "text": "#111827",
    "muted": "#6b7280",
    "accent": "#2563eb",
    "good": "#16a34a",
    "warn": "#d97706",
    "bad": "#dc2626",
}
STATUS_COLORS = {2: "#16a34a", 3: "#0891b2", 4: "#d97706", 5: "#dc2626"}

FONT = ("Segoe UI", 10)
FONT_SMALL = ("Segoe UI", 8)
FONT_BOLD = ("Segoe UI Semibold", 10)
FONT_TITLE = ("Segoe UI Semibold", 16)
FONT_VALUE = ("Segoe UI Semibold", 20)

EXPORT_TYPES = [("Markdown report", "*.md"), ("JSON data", "*.json"), ("Text report", "*.txt")]
EXPORT_FORMATS = {".md": "markdown", ".json": "json", ".txt": "text"}


# --------------------------------------------------------------------------- pure helpers
# Kept free of Tkinter so they can be unit tested without opening a window.


@dataclass(frozen=True)
class Card:
    title: str
    value: str
    color: str


@dataclass(frozen=True)
class Filters:
    since: datetime | None = None
    until: datetime | None = None
    status: Callable[[int], bool] | None = None


def summary_cards(report: Report) -> list[Card]:
    rate = report.error_rate
    rate_color = COLORS["bad"] if rate >= 0.10 else COLORS["warn"] if rate >= 0.05 else COLORS["good"]
    threats = len(report.findings)
    return [
        Card("Requests", f"{report.total_requests:,}", COLORS["text"]),
        Card("Unique visitors", f"{report.unique_ips:,}", COLORS["text"]),
        Card("Data sent", human_size(report.total_bytes), COLORS["text"]),
        Card("Error rate", f"{rate:.1%}", rate_color),
        Card("Threats found", str(threats), COLORS["bad"] if threats else COLORS["good"]),
    ]


def parse_filters(since: str, until: str, status: str) -> Filters:
    """Read the filter boxes. Raises ValueError with a message fit for the user."""
    try:
        return Filters(
            since=parse_date(since) if since.strip() else None,
            until=parse_date(until, end_of_day=True) if until.strip() else None,
            status=parse_status_filter(status) if status.strip() else None,
        )
    except ValueError as error:
        raise ValueError(str(error).capitalize()) from None


def export_format(path: str) -> str:
    return EXPORT_FORMATS.get(Path(path).suffix.lower(), "markdown")


def status_color(status: int) -> str:
    return STATUS_COLORS.get(status // 100, COLORS["muted"])


# --------------------------------------------------------------------------- widgets


class BarChart(tk.Canvas):
    """A simple vertical bar chart drawn on a canvas; redraws itself when resized."""

    def __init__(self, master: tk.Misc, title: str, label_every: int = 1) -> None:
        super().__init__(master, bg=COLORS["card"], highlightthickness=1,
                         highlightbackground=COLORS["border"], height=240)
        self.title = title
        self.label_every = label_every
        self.data: list[tuple[str, int, str]] = []
        self.bind("<Configure>", lambda _event: self.redraw())

    def set_data(self, data: list[tuple[str, int, str]]) -> None:
        self.data = data
        self.redraw()

    def redraw(self) -> None:
        self.delete("all")
        width, height = self.winfo_width(), self.winfo_height()
        self.create_text(16, 14, text=self.title, anchor="nw", font=FONT_BOLD, fill=COLORS["text"])
        if not self.data or width < 60:
            return

        top, bottom, side = 56, 30, 16
        biggest = max(value for _, value, _ in self.data) or 1
        slot = (width - 2 * side) / len(self.data)
        bar_width = max(3.0, slot * 0.68)
        baseline = height - bottom
        self.create_line(side, baseline, width - side, baseline, fill=COLORS["border"])

        for index, (label, value, color) in enumerate(self.data):
            x0 = side + index * slot + (slot - bar_width) / 2
            x_mid = x0 + bar_width / 2
            bar_height = (baseline - top) * value / biggest
            if value:
                self.create_rectangle(x0, baseline - bar_height, x0 + bar_width, baseline, fill=color, width=0)
            if slot >= 34 or value == biggest:
                self.create_text(x_mid, baseline - bar_height - 4, text=f"{value:,}", anchor="s",
                                 font=FONT_SMALL, fill=COLORS["muted"])
            if index % self.label_every == 0:
                self.create_text(x_mid, baseline + 6, text=label, anchor="n", font=FONT_SMALL, fill=COLORS["muted"])


class Table(ttk.Frame):
    """A Treeview with a scrollbar and click-to-sort column headings."""

    def __init__(self, master: tk.Misc, columns: list[tuple[str, int, str]], height: int = 12) -> None:
        super().__init__(master)
        names = [name for name, _, _ in columns]
        self.tree = ttk.Treeview(self, columns=names, show="headings", height=height)
        for name, width, anchor in columns:
            self.tree.heading(name, text=name, command=lambda n=name: self.sort_by(n))
            self.tree.column(name, width=width, anchor=anchor, stretch=anchor == "w")
        scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self._descending: dict[str, bool] = {}

    def set_rows(self, rows: list[tuple], tag: str | None = None) -> None:
        self.tree.delete(*self.tree.get_children())
        for row in rows:
            self.tree.insert("", "end", values=row, tags=(tag,) if tag else ())

    def sort_by(self, column: str) -> None:
        def key(item: str):
            text = str(self.tree.set(item, column)).replace(",", "")
            return (0, float(text)) if text.replace(".", "", 1).isdigit() else (1, text.lower())

        descending = self._descending[column] = not self._descending.get(column, False)
        for position, item in enumerate(sorted(self.tree.get_children(), key=key, reverse=descending)):
            self.tree.move(item, "", position)


# --------------------------------------------------------------------------- main window


class App:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.files: list[Path] = []
        self.parsed: ParseResult | None = None
        self.report: Report | None = None
        self._jobs: queue.Queue = queue.Queue()

        root.title("Log Analyzer")
        root.geometry("1200x800")
        root.minsize(960, 640)
        root.configure(bg=COLORS["bg"])
        self._setup_style()
        self._build()
        self._show_welcome()

        root.bind("<Control-o>", lambda _e: self.open_files())
        root.bind("<Control-s>", lambda _e: self.export())

    # ------------------------------------------------------------------ layout

    def _setup_style(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", font=FONT, background=COLORS["bg"], foreground=COLORS["text"])
        style.configure("TFrame", background=COLORS["bg"])
        style.configure("Card.TFrame", background=COLORS["card"])
        style.configure("TLabel", background=COLORS["bg"])
        style.configure("Muted.TLabel", foreground=COLORS["muted"])
        style.configure("Title.TLabel", font=FONT_TITLE)
        style.configure("TButton", padding=(12, 6))
        style.configure("Accent.TButton", background=COLORS["accent"], foreground="white", borderwidth=0)
        style.map("Accent.TButton", background=[("active", "#1d4ed8"), ("disabled", "#93c5fd")])
        style.configure("Treeview", rowheight=28, background=COLORS["card"], fieldbackground=COLORS["card"],
                        bordercolor=COLORS["border"])
        style.configure("Treeview.Heading", font=FONT_BOLD, background="#f9fafb", relief="flat")
        style.map("Treeview", background=[("selected", "#dbeafe")], foreground=[("selected", COLORS["text"])])
        style.configure("TNotebook", background=COLORS["bg"], borderwidth=0)
        style.configure("TNotebook.Tab", padding=(16, 8), font=FONT_BOLD)
        style.map("TNotebook.Tab", background=[("selected", COLORS["card"])])

    def _build(self) -> None:
        # Toolbar
        toolbar = ttk.Frame(self.root, padding=(16, 12, 16, 4))
        toolbar.pack(fill="x")
        ttk.Label(toolbar, text="Log Analyzer", style="Title.TLabel").pack(side="left")
        self.export_button = ttk.Button(toolbar, text="Export report…", command=self.export, state="disabled")
        self.export_button.pack(side="right")
        ttk.Button(toolbar, text="Open log files…", style="Accent.TButton",
                   command=self.open_files).pack(side="right", padx=8)

        # Filters
        filters = ttk.Frame(self.root, padding=(16, 4, 16, 8))
        filters.pack(fill="x")
        self.since_var, self.until_var, self.status_var = tk.StringVar(), tk.StringVar(), tk.StringVar()
        for label, var, width in (("From", self.since_var, 16), ("To", self.until_var, 16),
                                  ("Status", self.status_var, 10)):
            ttk.Label(filters, text=label).pack(side="left", padx=(0, 4))
            entry = ttk.Entry(filters, textvariable=var, width=width)
            entry.pack(side="left", padx=(0, 12))
            entry.bind("<Return>", lambda _e: self.apply_filters())
        self.apply_button = ttk.Button(filters, text="Apply", command=self.apply_filters, state="disabled")
        self.apply_button.pack(side="left")
        self.clear_button = ttk.Button(filters, text="Clear", command=self.clear_filters, state="disabled")
        self.clear_button.pack(side="left", padx=6)
        ttk.Label(filters, text="e.g.  2026-11-30   ·   2026-11-30 18:00   ·   404, 5xx or 4xx,500",
                  style="Muted.TLabel").pack(side="left", padx=12)

        # Status bar
        self.status_text = tk.StringVar(value="Ready")
        ttk.Label(self.root, textvariable=self.status_text, style="Muted.TLabel",
                  padding=(16, 4)).pack(side="bottom", fill="x")

        self.body = ttk.Frame(self.root, padding=(16, 0, 16, 8))
        self.body.pack(fill="both", expand=True)
        self._build_welcome()
        self._build_dashboard()

    def _build_welcome(self) -> None:
        self.welcome = ttk.Frame(self.body)
        inner = ttk.Frame(self.welcome)
        inner.place(relx=0.5, rely=0.42, anchor="center")
        ttk.Label(inner, text="Analyze your web server logs", style="Title.TLabel").pack()
        ttk.Label(inner, style="Muted.TLabel", justify="center", text=(
            "Open Apache or Nginx access logs (.log or .gz) to see traffic statistics\n"
            "and find SQL injection, brute-force logins, scanners and more."
        )).pack(pady=(6, 18))
        buttons = ttk.Frame(inner)
        buttons.pack()
        ttk.Button(buttons, text="Open log files…", style="Accent.TButton", command=self.open_files).pack(side="left")
        if SAMPLE_DIR.is_dir():
            ttk.Button(buttons, text="Try the sample logs", command=self.open_samples).pack(side="left", padx=8)

    def _build_dashboard(self) -> None:
        self.dashboard = ttk.Frame(self.body)

        self.period_label = ttk.Label(self.dashboard, style="Muted.TLabel")
        self.period_label.pack(anchor="w", pady=(0, 6))

        cards = ttk.Frame(self.dashboard)
        cards.pack(fill="x", pady=(0, 12))
        self.card_widgets: list[tuple[tk.Label, tk.Label]] = []
        for column in range(5):
            cards.columnconfigure(column, weight=1, uniform="cards")
            frame = tk.Frame(cards, bg=COLORS["card"], highlightthickness=1,
                             highlightbackground=COLORS["border"], padx=16, pady=12)
            frame.grid(row=0, column=column, sticky="nsew", padx=(0 if column == 0 else 10, 0))
            title = tk.Label(frame, bg=COLORS["card"], fg=COLORS["muted"], font=FONT)
            value = tk.Label(frame, bg=COLORS["card"], font=FONT_VALUE)
            title.pack(anchor="w")
            value.pack(anchor="w")
            self.card_widgets.append((title, value))

        self.tabs = ttk.Notebook(self.dashboard)
        self.tabs.pack(fill="both", expand=True)

        # Security tab
        security = ttk.Frame(self.tabs, padding=12)
        self.findings_table = Table(security, [("IP address", 150, "w"), ("Threat", 190, "w"),
                                               ("Requests", 90, "e"), ("Example request", 520, "w")])
        self.findings_table.tree.tag_configure("threat", foreground=COLORS["bad"])
        self.findings_table.tree.bind("<<TreeviewSelect>>", self._show_finding)
        self.findings_table.pack(fill="both", expand=True)
        self.finding_detail = ttk.Label(security, style="Muted.TLabel", wraplength=1000, justify="left",
                                        text="Select a row to see the full request.")
        self.finding_detail.pack(fill="x", pady=(8, 0))
        self.tabs.add(security, text="Security")

        # Traffic tab
        traffic = ttk.Frame(self.tabs, padding=12)
        self.hourly_chart = BarChart(traffic, "Requests by hour of day", label_every=2)
        self.hourly_chart.pack(fill="both", expand=True)
        self.status_chart = BarChart(traffic, "Responses by status code")
        self.status_chart.pack(fill="both", expand=True, pady=(12, 0))
        self.tabs.add(traffic, text="Traffic")

        # Top lists tab
        top = ttk.Frame(self.tabs, padding=12)
        top.columnconfigure(0, weight=2)
        top.columnconfigure(1, weight=3)
        top.rowconfigure(0, weight=1)
        self.ips_table = Table(top, [("#", 40, "e"), ("IP address", 180, "w"), ("Requests", 100, "e")])
        self.ips_table.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        self.pages_table = Table(top, [("#", 40, "e"), ("Page", 360, "w"), ("Requests", 100, "e")])
        self.pages_table.grid(row=0, column=1, sticky="nsew")
        self.tabs.add(top, text="Top visitors & pages")

        # Errors tab
        errors = ttk.Frame(self.tabs, padding=12)
        self.errors_table = Table(errors, [("Status", 90, "center"), ("Page", 600, "w"), ("Count", 100, "e")])
        self.errors_table.pack(fill="both", expand=True)
        self.tabs.add(errors, text="Errors")

    def _show_welcome(self) -> None:
        self.dashboard.pack_forget()
        self.welcome.pack(fill="both", expand=True)

    def _show_dashboard(self) -> None:
        self.welcome.pack_forget()
        self.dashboard.pack(fill="both", expand=True)

    # ------------------------------------------------------------------ actions

    def open_samples(self) -> None:
        self.load(sorted(p for p in SAMPLE_DIR.iterdir() if p.is_file()))

    def open_files(self) -> None:
        chosen = filedialog.askopenfilenames(
            title="Open access logs",
            filetypes=[("Access logs", "*.log *.gz *.txt *.log.*"), ("All files", "*.*")],
        )
        if chosen:
            self.load([Path(p) for p in chosen])

    def load(self, files: list[Path]) -> None:
        """Parse in a background thread so the window stays responsive on large logs."""
        self.files = files
        self._busy(f"Reading {len(files)} file(s)…")
        threading.Thread(target=self._parse_worker, args=(files,), daemon=True).start()
        self.root.after(100, self._check_worker)

    def _parse_worker(self, files: list[Path]) -> None:
        try:
            self._jobs.put(("ok", parse_files(files)))
        except Exception as error:  # whatever it is, the window must stop waiting and say so
            self._jobs.put(("error", error))

    def _check_worker(self) -> None:
        try:
            outcome, payload = self._jobs.get_nowait()
        except queue.Empty:
            self.root.after(100, self._check_worker)
            return

        self.root.config(cursor="")
        if outcome == "error":
            self.status_text.set("Could not read the logs")
            messagebox.showerror("Log Analyzer", f"Could not read the log files:\n\n{payload}")
            return
        self.parsed = payload
        for widget in (self.apply_button, self.clear_button, self.export_button):
            widget.configure(state="normal")
        self.apply_filters()
        self._show_dashboard()

    def apply_filters(self) -> None:
        if self.parsed is None:
            return
        try:
            filters = parse_filters(self.since_var.get(), self.until_var.get(), self.status_var.get())
        except ValueError as error:
            messagebox.showwarning("Invalid filter", str(error))
            return

        entries = filter_entries(self.parsed.entries, filters.since, filters.until, filters.status)
        self.report = analyze(entries, top=25, malformed=self.parsed.malformed)
        self._refresh()

        names = ", ".join(p.name for p in self.files)
        skipped = f" · {self.parsed.malformed} unreadable lines skipped" if self.parsed.malformed else ""
        damaged = f" · only the first part of {', '.join(self.parsed.damaged)} could be read" if self.parsed.damaged else ""
        self.status_text.set(f"{names} · {len(self.parsed.entries):,} requests loaded{skipped}{damaged}")

    def clear_filters(self) -> None:
        for var in (self.since_var, self.until_var, self.status_var):
            var.set("")
        self.apply_filters()

    def export(self) -> None:
        if self.report is None:
            return
        target = filedialog.asksaveasfilename(
            title="Export report", defaultextension=".md", filetypes=EXPORT_TYPES,
            initialfile=f"log-report-{datetime.now():%Y-%m-%d}.md",
        )
        if not target:
            return
        if any(Path(target).resolve() == file.resolve() for file in self.files):
            messagebox.showwarning("Log Analyzer", "That is one of the logs. Choose another name for the report.")
            return
        try:
            Path(target).write_text(render(self.report, export_format(target)), encoding="utf-8")
        except OSError as error:
            messagebox.showerror("Log Analyzer", f"Could not save the report:\n\n{error}")
            return
        self.status_text.set(f"Report saved to {target}")

    # ------------------------------------------------------------------ display

    def _busy(self, message: str) -> None:
        self.status_text.set(message)
        self.root.config(cursor="watch")

    def _refresh(self) -> None:
        report = self.report
        assert report is not None

        self.period_label.configure(text=f"Period: {period(report)}")
        for (title, value), card in zip(self.card_widgets, summary_cards(report), strict=False):
            title.configure(text=card.title)
            value.configure(text=card.value, fg=card.color)

        self.findings_table.set_rows(
            [(f.ip, f.category, f"{f.count:,}", f.sample) for f in report.findings], tag="threat")
        self.finding_detail.configure(
            text="Select a row to see the full request." if report.findings else "✓ Nothing suspicious found.")
        self.tabs.tab(0, text=f"Security ({len(report.findings)})")

        self.hourly_chart.set_data([(f"{h:02d}", n, COLORS["accent"]) for h, n in enumerate(report.hourly)])
        self.status_chart.set_data([(str(s), n, status_color(s)) for s, n in report.status_codes.items()])

        self.ips_table.set_rows([(i, ip, f"{n:,}") for i, (ip, n) in enumerate(report.top_ips, 1)])
        self.pages_table.set_rows([(i, p, f"{n:,}") for i, (p, n) in enumerate(report.top_paths, 1)])
        self.errors_table.set_rows([(s, p, f"{n:,}") for p, s, n in report.top_errors])

    def _show_finding(self, _event: tk.Event) -> None:
        selected = self.findings_table.tree.selection()
        if selected:
            ip, category, count, sample = self.findings_table.tree.item(selected[0], "values")
            self.finding_detail.configure(text=f"{category} from {ip} ({count} requests). Example: {sample}")


def show_errors(root: tk.Tk) -> None:
    """Show an unexpected error in the window: the Windows download has no console to print one to."""
    showing = False

    def show(_kind: type[BaseException], error: BaseException, _trace: object) -> None:
        nonlocal showing
        if sys.stderr:
            traceback.print_exception(error)
        if not showing:  # an error that repeats must not pile up windows
            showing = True
            messagebox.showerror("Something went wrong",
                                 f"That did not work because of an unexpected error:\n\n{type(error).__name__}: {error}")
            showing = False

    root.report_callback_exception = show


def main() -> None:
    try:  # sharp text on high-DPI Windows screens; must happen before the window exists
        from ctypes import windll

        windll.shcore.SetProcessDpiAwareness(1)
    except (ImportError, AttributeError, OSError):
        pass
    root = tk.Tk()
    if getattr(sys, "frozen", False):
        root.iconbitmap(default=sys.executable)
    show_errors(root)
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()

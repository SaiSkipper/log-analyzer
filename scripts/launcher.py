"""What LogAnalyzer.exe runs: the app, or, with --check FOLDER, a quick try-out of the packed program.

The release workflow runs the check before it publishes, because a packed program can miss a file
that is there when the same code runs from its folder.
"""

import sys
import traceback
from pathlib import Path


def check(folder: Path) -> None:
    import tkinter as tk

    from log_analyzer import gui, report
    from log_analyzer.analyzer import analyze
    from log_analyzer.parser import parse_files

    result = analyze(parse_files(sorted(gui.SAMPLE_DIR.iterdir())).entries)
    if not result.findings or not report.render(result, "json"):
        raise RuntimeError("the attacks in the sample logs were not found")
    root = tk.Tk()
    gui.App(root)
    root.update()
    root.destroy()


def main() -> int:
    if sys.argv[1:2] != ["--check"]:
        from log_analyzer.gui import main as start

        start()
        return 0
    folder = Path(sys.argv[2])
    folder.mkdir(parents=True, exist_ok=True)
    try:
        check(folder)
    except BaseException:  # a packed window has no console, so the reason goes to a file
        (folder / "error.txt").write_text(traceback.format_exc(), encoding="utf-8")
        return 1
    (folder / "ok.txt").write_text("ok", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

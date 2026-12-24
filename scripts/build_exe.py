"""Build dist/LogAnalyzer/LogAnalyzer.exe with PyInstaller (pip install pyinstaller first).   python scripts/build_exe.py"""

import sys
from pathlib import Path

import PyInstaller.__main__

ROOT = Path(__file__).resolve().parents[1]

PyInstaller.__main__.run([
    str(ROOT / "scripts" / "launcher.py"),
    "--name", "LogAnalyzer",
    "--windowed",
    "--noconfirm",
    "--icon", str(ROOT / "scripts" / "icon.ico"),
    "--recursive-copy-metadata", "log-analyzer",  # with the licences of the libraries inside
    "--paths", str(ROOT),
    "--add-data", f"{ROOT / 'sample_logs'}:sample_logs",
    "--distpath", str(ROOT / "dist"),
    "--workpath", str(ROOT / "build" / "pyinstaller"),
    "--specpath", str(ROOT / "build"),
    *sys.argv[1:],
])

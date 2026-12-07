#!/usr/bin/env python3
"""Create a project-local virtual environment, install dependencies, and launch the GUI."""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV_DIR = ROOT / ".venv"
REQUIREMENTS = ROOT / "requirements.txt"


def venv_python() -> Path:
    if os.name == "nt":
        return VENV_DIR / "Scripts" / "python.exe"
    return VENV_DIR / "bin" / "python"


def main() -> int:
    parser = argparse.ArgumentParser(description="Set up and start the VirusTotal scanner")
    parser.add_argument("--target", choices=("windows", "linux"), default="windows" if os.name == "nt" else "linux")
    args = parser.parse_args()

    if sys.version_info < (3, 10):
        print("Python 3.10+ is required. Install it and run this launcher again.", file=sys.stderr)
        return 1

    python = venv_python()
    if not python.is_file():
        print(f"Creating the local environment: {VENV_DIR}")
        try:
            venv.EnvBuilder(with_pip=True).create(VENV_DIR)
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"Could not create the Python environment: {exc}", file=sys.stderr)
            return 1

    print("Checking/installing required packages (vt-py)…")
    install = subprocess.run(
        [str(python), "-m", "pip", "install", "--disable-pip-version-check", "-r", str(REQUIREMENTS)],
        cwd=ROOT,
    )
    if install.returncode:
        print("Package installation failed. Check your internet connection and try again.", file=sys.stderr)
        return install.returncode

    tkinter_check = subprocess.run(
        [str(python), "-c", "import tkinter"],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if tkinter_check.returncode:
        if os.name == "nt":
            print("Tkinter is missing. Re-run the Python installer and enable 'tcl/tk and IDLE'.", file=sys.stderr)
        else:
            print("Tkinter is missing. Install your system's python3-tk package, then retry.", file=sys.stderr)
        return 1

    entrypoint = ROOT / "py" / f"scanner-{args.target}.py"
    if not entrypoint.is_file():
        print(f"Scanner entry point is missing: {entrypoint}", file=sys.stderr)
        return 1
    print("Starting the VirusTotal scanner…")
    return subprocess.call([str(python), str(entrypoint)], cwd=ROOT)


if __name__ == "__main__":
    raise SystemExit(main())

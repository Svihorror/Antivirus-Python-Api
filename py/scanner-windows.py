#!/usr/bin/env python3
"""Windows entry point; the shared scanner GUI lives in scanner.py."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scanner import main  # noqa: E402

if __name__ == "__main__":
    main()

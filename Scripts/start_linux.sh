#!/usr/bin/env bash
set -e
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -n "${PYTHON:-}" ]]; then
  "$PYTHON" "$ROOT/run.py" --target linux
elif command -v python3 >/dev/null 2>&1; then
  python3 "$ROOT/run.py" --target linux
else
  echo "Python 3.10 or newer was not found. Install python3 and python3-venv, then try again." >&2
  exit 1
fi

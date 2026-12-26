#!/usr/bin/env python3
"""Thin compatibility shim delegating to `mailmigrate.cli.app`."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from mailmigrate.cli.app import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())

"""Module entry point for `python -m mailmigrate`."""

from __future__ import annotations

import sys

from mailmigrate.cli.app import main

if __name__ == "__main__":
    sys.exit(main())

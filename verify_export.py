#!/usr/bin/env python3
"""Thin compatibility shim delegating to `mailmigrate verify`."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parent / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from mailmigrate.cli.app import main  # noqa: E402

_VALUE_FLAGS = frozenset({"--dir", "--staging-dir", "--max-workers", "--min-free-gb", "--imap-timeout", "--log-dir"})


def _has_target_dir(argv: list[str]) -> bool:
    skip_next = False
    for tok in argv:
        if skip_next:
            skip_next = False
            continue
        if tok in {"--dir", "--staging-dir"} or tok.startswith("--dir=") or tok.startswith("--staging-dir="):
            return True
        if tok in _VALUE_FLAGS:
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        return True
    return False


if __name__ == "__main__":
    args = list(sys.argv[1:])
    if any(a in {"-h", "--help"} for a in args):
        print(
            "usage: verify_export.py [--json] [--verbose] [--quiet] [--dir STAGING_DIR] [target_dir]\n\n"
            "Legacy compatibility shim for `mailmigrate verify`.\n"
            "Checks local staged integrity and attachments offline.\n\n"
            "positional arguments:\n"
            "  target_dir     Staging directory to inspect (default: ./exported)\n\n"
            "options:\n"
            "  -h, --help     Show this help message and exit\n"
            "  --dir DIR      Staging directory to inspect (overrides default ./exported)\n"
            "  --json         Emit structured JSON envelope on stdout\n"
            "  -v, --verbose  Verbose logging on stderr\n"
            "  -q, --quiet    Only log errors on stderr"
        )
        sys.exit(0)
    if not _has_target_dir(args):
        args.append("./exported")
    sys.exit(main(["verify", *args]))

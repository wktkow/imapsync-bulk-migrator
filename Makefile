.PHONY: install dev test lint typecheck check clean

PYTHON ?= .venv/bin/python
PYTEST ?= .venv/bin/pytest
RUFF ?= .venv/bin/ruff
MYPY ?= .venv/bin/mypy

install:
	$(PYTHON) -m pip install -e .

dev:
	$(PYTHON) -m pip install -e ".[dev]"

test:
	$(PYTEST)

lint:
	$(RUFF) check src tests imapsync_bulk_migrator.py directadmin_indexer.py cpanel_indexer.py verify_export.py

typecheck:
	$(MYPY) src tests imapsync_bulk_migrator.py directadmin_indexer.py cpanel_indexer.py verify_export.py

check: test lint typecheck

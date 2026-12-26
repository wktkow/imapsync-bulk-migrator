# AGENTS.md — AI Agent Guide for `mailmigrate`

This file tells AI coding and operations agents how to safely operate `mailmigrate` and develop inside this repository.

## 1. Operating `mailmigrate` Safely (Ops Playbook)

Always use `--json` so outputs are deterministic and machine-parseable (`schema_version: 2`).

### Standard Safe Migration Flow
1. **Discover capabilities & schema:**
   - `mailmigrate capabilities --json`
   - `mailmigrate schema --target config` (emits raw Draft 2020-12 JSON Schema by default; with `--json` or `MAILMIGRATE_FORMAT=json`, schema is returned under `data.schema`)
2. **Create or validate config (never embed inline passwords):**
   - `mailmigrate init --preset <preset> -o migration.yaml --json` or `mailmigrate ai init "<prompt>" -o migration.yaml --json`
   - `mailmigrate config validate migration.yaml --json`
   - `mailmigrate doctor migration.yaml --json`
3. **Always dry-run before mutating any remote mailbox:**
   - `mailmigrate run migration.yaml --dir ./staging --dry-run --json`
   - Inspect `errors`, `warnings`, and (when present) `data.report` before proceeding.
4. **Execute resumable migration:**
   - `mailmigrate run migration.yaml --dir ./staging --json`
   - On failure or cancellation (`exit_code: 130`), run `mailmigrate ai diagnose ./staging --json` and `mailmigrate status ./staging --json`, fix reported issues, and rerun with the **same** `--dir`.
5. **Confirm before decommissioning old server:**
   - `mailmigrate validate migration.yaml --dir ./staging --json`
   - `mailmigrate verify ./staging --json`

### Exit Codes
- `0`: Success
- `1`: Unexpected internal error
- `2`: Invalid CLI args, config, secret file, Gmail `verified_full_imap: false`, missing `--reset-confirm`, local path, or low disk space
- `3`: Network, IMAP auth, Google API, hosting panel, or AI provider API error
- `4`: Preflight, routing conflict, audit, integrity gate, or validation failure
- `130`: Cooperative stop (`SIGINT`/`SIGTERM`)

### Non-Negotiable Safety Rules
- **Never** set `verified_full_imap: true` for Gmail without explicit human confirmation that Gmail IMAP visibility has no hidden labels or folder-size limits.
- **Never** run `--reset` without running `--dry-run` first and receiving explicit human confirmation for `--reset-confirm <target-host>`.
- **Never** commit or log files under `secrets/`, `staging/`, `exported/`, `logs/`, or `*.config.json` / `migration.yaml`.
- **Never** hand-edit `manifest.jsonl`, `export-state.json`, or `import.journal.jsonl` inside a staging directory.

---

## 2. Repository Architecture (For Coding Agents)

`src/mailmigrate/` follows a strict acyclic layered layout (no circular imports):

- **Core primitives:** `errors.py`, `redaction.py`, `email_utils.py`, `fs_safe.py`, `secrets.py`, `content_binding.py`, `executor.py`
- **Config & Routing:** `config/{models,presets,loader,schema}.py`, `routing/{models,planner}.py`
- **IMAP & Storage:** `imap/{protocol,codec,retry,matching}.py`, `storage/{layout,manifest,journal,verifier}.py`
- **Engine stages:** `engine/{preflight,exporter,auditor,importer,validator,workflow}.py`
- **Integrations:** `integrations/{http_google,gmail_api,gmail_provisioning,workspace_aliases,panels}.py`
- **AI & CLI:** `ai/{client,config_gen,folder_mapper,diagnose}.py`, `cli/{output,legacy_compat,app}.py`

### Mandatory Dev Verification
Before finishing any code change, run:
```bash
pytest
ruff check src tests imapsync_bulk_migrator.py directadmin_indexer.py cpanel_indexer.py verify_export.py
mypy src tests imapsync_bulk_migrator.py directadmin_indexer.py cpanel_indexer.py verify_export.py
```
All three must exit `0`.

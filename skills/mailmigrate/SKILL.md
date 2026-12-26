---
name: mailmigrate
description: Safely plan, execute, resume, and verify bulk IMAP mailbox migrations (Gmail, iCloud, cPanel, DirectAdmin, generic IMAP) using mailmigrate with structured JSON output and strict safety gates.
---

# mailmigrate Agent Skill

Use this skill whenever the user wants to migrate email mailboxes, merge multiple accounts into Gmail, inspect or verify staged mail exports, or troubleshoot a failed migration.

## Golden Rules
1. Always pass `--json` to `mailmigrate` commands and parse the structured JSON envelope (`ok`, `exit_code`, `summary`, `data`, `warnings`, `errors`, `next_steps`).
2. Never put real passwords or tokens inline in config files or shell arguments — always use `file:secrets/<name>` (mode `0600`) or `env:<VAR>`.
3. Never set `verified_full_imap: true` for Gmail without first confirming with the user that Gmail IMAP exposes all labels without folder-size limits.
4. Never run destructive `--reset` without running `--dry-run` first and obtaining explicit user confirmation for `--reset-confirm <target-host>`.
5. Always keep one consistent `--dir <staging-dir>` across all stages of a migration.

## Step-by-Step Procedure

### Step 1: Generate & Validate Config
- From a preset: `mailmigrate init --preset <preset> -o migration.yaml --json`
- From user description: `mailmigrate ai init "<prompt>" -o migration.yaml --json`
- Upgrading an old config: `mailmigrate config upgrade old.config.json -o migration.yaml --json`
- Validate: `mailmigrate doctor migration.yaml --json`

### Step 2: Dry-Run Plan (Read-Only on Email Servers)
```bash
mailmigrate run migration.yaml --dir ./staging --dry-run --json
```
Review `errors`, `warnings`, and (when present) `data.report.stages`. If folder mappings look incomplete, run:
```bash
mailmigrate ai map migration.yaml --live --json
```

### Step 3: Execute & Verify
```bash
mailmigrate run migration.yaml --dir ./staging --json
mailmigrate verify ./staging --json
```

### Step 4: Troubleshoot & Resume
If any command exits non-zero (`1`, `2`, `3`, `4`, or `130`):
- **Before `./staging` exists** (e.g., Step 1 `init`/`doctor` failed with `exit_code: 2`): apply `errors[].fix_hint` and `next_steps` directly.
- **During or after `run` / stage commands:**
  ```bash
  mailmigrate status ./staging --json
  mailmigrate ai diagnose ./staging --json
  ```
  (You can also pass `data.log_file` directly to `mailmigrate ai diagnose`.)
Follow `data.findings[].remediation` and `next_steps`, then rerun `mailmigrate run` with the **same** `--dir` to resume safely without duplicating already-committed messages.

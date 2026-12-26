# Safety, Recovery & Cutover

## Plain-English Safety Guarantees

- **Your old inbox is NEVER modified or deleted.** Every command only reads from your old server.
- **Your new inbox is protected from accidents.** By default (`target_mode: empty`), `mailmigrate` stops if the new inbox already has emails in it, so you can't accidentally mix mail unless you explicitly choose `target_mode: merge`.
- **Crashes and Wi-Fi drops never create duplicates.** Before uploading each email, `mailmigrate` writes a checkpoint to disk. If anything cuts out, rerunning `mailmigrate run` checks the server and picks up right where it left off.
- **Ctrl-C stops cleanly.** Pressing Ctrl-C finishes the current email safely, saves progress, and exits with code `130`.
- **Never hand-edit files inside your staging folder (`./staging`).** `mailmigrate` checks file hashes to catch corruption; manual edits will trip safety checks.

---

## If Something Stops or Fails (3-Step Recovery)

1. **See what happened in plain English:**
   ```bash
   mailmigrate ai diagnose ./staging
   ```
   *(Works offline — no AI API key needed. You can also pass a log file path.)*
2. **Check overall progress:**
   ```bash
   mailmigrate status ./staging
   ```
3. **Fix the reported issue and resume with the EXACT same `--dir`:**
   ```bash
   mailmigrate run --dir ./staging
   ```
   Already-copied and already-uploaded emails are verified and skipped automatically.

---

## Checklist Before Closing Your Old Email Server

Do **not** delete your old mailboxes or cancel old hosting until every box below is checked:

- [ ] `mailmigrate run` (or `export` + `import` + `validate`) exited with code `0`.
- [ ] `mailmigrate verify ./staging` reported `0` errors.
- [ ] `mailmigrate status ./staging` shows `pending=0` and `validated=ok` for every account (and `report=completed`, or `data.report_status: "completed"` in `--json`, if you used `mailmigrate run`).
- [ ] For Gmail migrations, you confirmed Gmail IMAP visibility settings yourself (no hidden labels or folder-size limits).
- [ ] You opened the new inbox yourself and spot-checked folders/labels, sent mail, dates, starred/read flags, and attachments.
- [ ] You updated DNS/MX records, ran a final pass for any newly arrived mail, and kept an external backup.

---

## Exit Codes

| Code | What happened | What to do |
| ---: | --- | --- |
| `0` | Success | Safe to move to the next step |
| `1` | Unexpected internal error | Run `mailmigrate ai diagnose` and inspect the log file |
| `2` | Bad CLI flag, config mistake, missing secret file, Gmail `verified_full_imap: false`, missing `--reset-confirm`, bad path, or low disk space | Fix the input shown in the error's fix hint |
| `3` | Network drop, wrong login/password, Google API error, hosting panel error, or AI provider API error | Check internet/credentials and retry |
| `4` | Safety gate blocked (preflight failure, routing conflict, target not empty, audit/validation mismatch) | Resolve every reported issue before retrying |
| `130` | Stopped via Ctrl-C (`SIGINT`/`SIGTERM`) | Check `mailmigrate status` and rerun with the same `--dir` to resume |

---

## Under the Hood: Staging Folder & Locks

Everything for a migration lives in one private staging folder (`--dir`, defaulting to `./staging`, mode `0700` dirs / `0600` files):

- `<account>/messages/*.eml` — raw downloaded email files
- `<account>/metadata/*.json` — SHA-256 content-bound metadata for each email
- `<account>/manifest.jsonl` — ordered list of every staged email
- `<account>/export-state.json` — export completion marker, server digests, IMAP `UIDVALIDITY`, and manifest SHA-256
- `<account>/import.journal.jsonl` — crash-safe write-ahead `pending` → `committed` upload log
- `<account>/validation-report.json` — latest target validation proof
- `routing-plan.json` / `gmail-configuration-plan.json` / `workspace-alias-plan.json` — locked plans saved during preflight
- `migration-report.json` — atomic final report from `mailmigrate run` (all secrets redacted)
- `.import-locks/` — kernel lock files (do not delete while running)

**Global target locks:** Writes to the same target mailbox are serialized even across separate staging directories (lock files live under `~/.local/state/mailmigrate/target-locks/`, or `$XDG_STATE_HOME/mailmigrate/target-locks/`, or `$MAILMIGRATE_STATE_DIR/target-locks/`). Messages already recorded in `import.journal.jsonl` are pinned immutable during re-exports.

---

[← Back to Docs](README.md) · [README](../README.md)

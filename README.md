# mailmigrate

Move your emails from an old email account to a new one — **with proof that every single email arrived.**

> **Your old inbox is NEVER deleted or changed.** `mailmigrate` only reads and copies from your old account.

### How it works (4 safe steps)

1. **Copy to your computer** — Saves a private copy of your emails into a folder on your computer (`./staging`).
2. **Check the copy** — Makes sure every email and attachment downloaded completely.
3. **Upload to your new inbox** — Sends the emails to your new account, saving progress after every email so Wi-Fi drops never create duplicates.
4. **Double-check every email arrived** — Confirms every email, folder/label, date, and read/starred status is on the new server before you ever close the old one.

Works with **Gmail**, **iCloud Mail**, and **any standard encrypted email server (IMAP)** — including cPanel, DirectAdmin, Roundcube, Dovecot, and Fastmail. No `imapsync` binary needed. Built for both humans and AI agents.

---

## Install

Requires **macOS or Linux** (or Windows via WSL) and **Python 3.10+**.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
mailmigrate --version
```

---

## 60-Second Quick Start

### Step 1: Create your config file (`migration.yaml`)

Pick the matching template (**preset**) from the table below, or just describe your move in plain English:

| What are you moving? | Preset (`--preset ...`) |
| --- | --- |
| Gmail → iCloud Mail | `gmail-to-icloud` |
| iCloud Mail → Gmail | `icloud-to-gmail` |
| Webmail / cPanel / DirectAdmin / other IMAP → Gmail | `imap-to-gmail` |
| One email server → another email server | `imap-to-imap` |
| Combine several old inboxes into **one** Gmail (with labels & filters) | `gmail-merge` |
| Move to a new DirectAdmin or cPanel server (auto-creates mailboxes) | `panel-imap` |

```bash
# Option A: Start from a preset
mailmigrate init --preset gmail-to-icloud -o migration.yaml

# Option B: Describe your move in plain English (works offline too; uses an LLM if an API key is set)
mailmigrate ai init "Move alice@gmail.com to alice@icloud.com" -o migration.yaml
```

Open `migration.yaml` and replace the example email addresses with your own. *(Generated Gmail configs default to `xoauth2:file:secrets/...token`; if you prefer a simpler Gmail App Password, change `source_auth` to `app_password:file:secrets/alice.gmail.app-password` as shown below.)*

Here is what a complete Gmail → iCloud config looks like:

```yaml
version: 2

source:
  provider: gmail                 # auto-fills imap.gmail.com (port 993, encrypted)
  verified_full_imap: false       # change to true AFTER checking Gmail IMAP settings below

target:
  provider: icloud                # auto-fills imap.mail.me.com (port 993, encrypted)

accounts:
  - from: alice@gmail.com
    to: alice@icloud.com
    source_auth: app_password:file:secrets/alice.gmail.app-password
    target_auth: app_password:file:secrets/alice.icloud.app-password
```

Standard folder names (like `[Gmail]/Sent Mail → Sent Messages`, `[Gmail]/Trash → Deleted Messages`, `[Gmail]/Spam → Junk`) are mapped for you automatically.

### Step 2: Save your passwords in private files

Never paste real passwords into `migration.yaml`. Create each exact file listed under `source_auth` and `target_auth` in your `migration.yaml` inside `secrets/`:

```bash
mkdir -p secrets && chmod 700 secrets
printf '%s' 'PASTE_OLD_INBOX_APP_PASSWORD' > secrets/alice.gmail.app-password
printf '%s' 'PASTE_NEW_INBOX_APP_PASSWORD' > secrets/alice.icloud.app-password
chmod 600 secrets/*   # locks these files so only your user account can read them
```

- **iCloud Mail** always requires an **App-Specific Password** (create one at [account.apple.com](https://account.apple.com) → Sign-In & Security → App-Specific Passwords).
- **Gmail** works with a **Gmail App Password** (`app_password:file:...`, easiest for simple moves) or an **OAuth2 token** (`xoauth2:file:...`, required if you want automatic Gmail labels or filters). See [Providers & Panels](docs/providers.md).
- Prefer environment variables instead of files? Use `app_password:env:GMAIL_APP_PW` or `xoauth2:env:GMAIL_TOKEN`.

> **If using Gmail (1-minute safety check):** Open Gmail on the web → **Settings (gear) → See all settings → Forwarding and POP/IMAP** → turn **Enable IMAP** on and pick **"Do not limit the number of messages in an IMAP folder"**. Then open the **Labels** tab and make sure **All Mail** and every label you care about has **Show in IMAP** checked. Once checked, change `verified_full_imap: false` to `true` in `migration.yaml`.

### Step 3: Check, practice-run, and move your emails

```bash
mailmigrate doctor            # checks your config, password files, and free disk space
mailmigrate run --dry-run     # safe practice run: tests logins & counts emails (changes nothing on your email servers)
mailmigrate run               # copies to ./staging, checks, uploads, and verifies every email
```

---

## What if Something Stops or Goes Wrong?

- **Wi-Fi dropped, laptop slept, or you pressed Ctrl-C?** Just run `mailmigrate run` again (with the same `--dir`, which defaults to `./staging`). It remembers every email already uploaded and skips it automatically — **zero duplicates**.
- **You got an error and aren't sure what to fix?** Run `mailmigrate ai diagnose` — it inspects what failed and gives you exact next steps in plain English (works offline, no AI key needed).
- **Want to check progress?** Run `mailmigrate status` to see how many emails are copied, uploaded, and double-checked.
- **Want extra proof before closing your old email?** Run `mailmigrate verify` to re-check every downloaded email and attachment on your computer.

---

## Everyday Commands

Every command supports `--json` (or `MAILMIGRATE_FORMAT=json`) for clean machine-readable output. Migration commands default to `--dir ./staging`.

| Command | What it does | Changes new inbox? |
| --- | --- | --- |
| `mailmigrate init --preset <name>` | Create a ready-to-edit `migration.yaml` | No |
| `mailmigrate ai init "<plain English>" -o migration.yaml` | Generate `migration.yaml` from a sentence (omit `-o` to print to terminal) | No |
| `mailmigrate doctor [--online]` | Check config, password files, disk space, and (with `--online`) logins | No |
| `mailmigrate run [--dry-run]` | Run the full migration (`preflight → export → audit → import → validate`) | **Yes** (unless `--dry-run`) |
| `mailmigrate status [DIR]` | Show progress, pending emails, and last run status | No |
| `mailmigrate ai diagnose [DIR\|LOG]` | Explain errors in plain English and tell you how to fix them | No |

<details>
<summary><strong>Advanced, Step-by-Step & Automation Commands</strong></summary>

| Command | What it does | Changes new inbox? |
| --- | --- | --- |
| `mailmigrate preflight` | Test logins, count emails, and save a locked folder/routing plan | No |
| `mailmigrate export` | Step 1+2 only: copy emails to `--dir` and check them | No |
| `mailmigrate audit [--remote]` | Re-check local staged files (and optionally compare against old server) | No |
| `mailmigrate import [--dry-run]` | Step 3 only: upload staged emails using a crash-safe progress log | **Yes** (unless `--dry-run`) |
| `mailmigrate validate` | Step 4 only: double-check every email, date, flag, and label arrived | No |
| `mailmigrate verify [DIR]` | Offline check of every downloaded `.eml` file and attachment in `--dir` | No |
| `mailmigrate config validate\|show\|upgrade` | Check config, print it with passwords hidden, or upgrade old JSON configs | No |
| `mailmigrate index directadmin\|cpanel` | Export mailbox list from DirectAdmin or cPanel into a config file | No |
| `mailmigrate ai map [--live]` | Suggest folder-to-label routing rules from your folders | No |
| `mailmigrate schema [--target config\|output]` | Print JSON Schema for editor autocomplete or AI agents | No |
| `mailmigrate capabilities [--json]` | Print all commands, presets, and providers (add `--json` for AI agents) | No |

</details>

<details>
<summary><strong>Plain-English Cheat Sheet (Zero Jargon)</strong></summary>

| Word | What it means |
| --- | --- |
| **IMAP** | The standard encrypted protocol email apps (Apple Mail, Thunderbird, `mailmigrate`) use to talk to email servers. |
| **YAML (`migration.yaml`)** | A simple text file with `key: value` lines that tells `mailmigrate` which email accounts to move. |
| **Preset** | A fill-in-the-blank starter `migration.yaml` for a common move (like Gmail → iCloud). |
| **Staging folder (`--dir ./staging`)** | The private folder on your computer where emails are safely copied and checked before uploading. Never hand-edit files inside it. |
| **Dry-run (`--dry-run`)** | A safe practice run that checks logins, counts emails, and saves local plans without changing anything on your email servers. |
| **App Password** | A special 16-character password generated in Apple/Google security settings so an app can sign in without your main account password. |
| **OAuth2 (`xoauth2`)** | A login token issued by Google — required when `mailmigrate` needs to create Gmail labels or filters automatically. |
| **Routing** | Rules for combining multiple old inboxes into one shared inbox (for example, putting `sales@` emails under a `Sales` Gmail label). |
| **Reset (`--reset`)** | A destructive hosting-panel option that deletes and recreates a target mailbox on DirectAdmin/cPanel before importing. Always preview with `--dry-run` first; live runs require `--reset-confirm <target-host>`. |

</details>

---

## AI-First Usage

- **For AI agents:** Read [AGENTS.md](AGENTS.md), [llms.txt](llms.txt), or install [skills/mailmigrate/SKILL.md](skills/mailmigrate/SKILL.md). Pass `--json` to any command to get a predictable JSON response (`ok`, `exit_code`, `summary`, `data`, `warnings`, `errors[].fix_hint`, `next_steps`).
- **Built-in AI commands (`ai init`, `ai map`, `ai diagnose`):** Work offline out of the box (no API key required). To enable LLM help, set `GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `AI_API_KEY` + `AI_BASE_URL` (with optional `AI_MODEL` / `AI_PROVIDER` for Ollama, LiteLLM, or OpenRouter). **Passwords, tokens, and email bodies are never sent to any AI model.**

---

## Upgrading from v1 / Legacy Configs

Old `migration.config.json` files auto-load directly; single-server `export.pass.config.json` files should be upgraded first so you can set your new `target.host`:

```bash
mailmigrate config upgrade export.pass.config.json -o migration.yaml
```

The legacy root scripts (`imapsync_bulk_migrator.py`, `directadmin_indexer.py`, `cpanel_indexer.py`, `verify_export.py`) still work as thin wrappers around `mailmigrate`, with no `imapsync` binary needed.

---

## Documentation

- [Config Reference](docs/config-reference.md) — Presets, YAML format, password syntax, merge options, and folder routing.
- [Providers & Panels](docs/providers.md) — Step-by-step setup for Gmail, iCloud Mail, generic IMAP, Google Workspace aliases, DirectAdmin, and cPanel.
- [Safety & Recovery](docs/safety-and-recovery.md) — Plain-English safety guarantees, recovery guide, exit codes, and cutover checklist.

## Development

```bash
pip install -e ".[dev]"
make check          # runs pytest, ruff, and mypy
```

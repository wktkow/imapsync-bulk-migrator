# Config Reference (v2)

`mailmigrate` reads **YAML** (recommended) or **JSON** config files. If you name your file `migration.yaml`, `migration.yml`, `migration.json`, or `migration.config.json` in the current folder, `mailmigrate` finds it automatically.

Misspelled or unknown keys are always caught with a `"did you mean..."` hint so a typo can never silently disable a safety check.

---

## Starter Templates (Presets)

Run `mailmigrate init --preset <name> -o migration.yaml` to create a clean starter file:

| Preset | Best for |
| --- | --- |
| `gmail-to-icloud` | Moving Gmail into iCloud Mail (auto-maps Sent, Trash, Spam, Drafts, All Mail) |
| `icloud-to-gmail` | Moving iCloud Mail into Gmail (auto-maps Sent Messages, Deleted Messages, Junk) |
| `imap-to-gmail` | Moving cPanel, DirectAdmin, Fastmail, or any IMAP server into Gmail |
| `imap-to-imap` | Moving between two standard IMAP servers |
| `gmail-merge` | Combining multiple old inboxes into **one** Gmail account with labels & incoming filters |
| `panel-imap` | Moving to a new DirectAdmin or cPanel server with automatic mailbox creation |

---

## Minimal Examples

### Moving between two different addresses (Gmail → iCloud)

```yaml
version: 2

source:
  provider: gmail                 # auto-fills imap.gmail.com (port 993, encrypted)
  verified_full_imap: false       # flip to true AFTER checking Gmail IMAP settings (see Providers guide)

target:
  provider: icloud                # auto-fills imap.mail.me.com (port 993, encrypted)

accounts:
  - from: alice@gmail.com
    to: alice@icloud.com
    source_auth: app_password:file:secrets/alice.gmail.app-password
    target_auth: app_password:file:secrets/alice.icloud.app-password
```

### Keeping the exact same email address (old server → new server)

Use the `email:` shorthand instead of repeating `from:` and `to:`:

```yaml
version: 2

source:
  provider: imap
  host: mail.old.example.com      # port 993 + ssl: true by default

target:
  provider: imap
  host: mail.new.example.com

accounts:
  - email: alice@example.com
    source_auth: file:secrets/alice.old.pw
    target_auth: file:secrets/alice.new.pw
```

---

## Password & Token Syntax (`auth`)

Every `auth`, `source_auth`, `target_auth`, `gmail_api_auth`, `target_gmail_api_auth`, and `target.panel.auth`/`token` accepts either a **one-line shorthand** or a **YAML object**. *(Exception: `target.workspace_aliases.admin_auth` only accepts a YAML object.)*

### One-line shorthand (easiest)
- `file:secrets/pw` — reads a password/token file using the provider's default method (`xoauth2` for Gmail, `app_password` for iCloud, `password` for generic IMAP).
- `env:MY_PASSWORD` — reads from an environment variable.
- Explicit method + source:
  - `app_password:file:secrets/icloud.pw` or `app_password:env:ICLOUD_PW`
  - `xoauth2:file:secrets/gmail.token` or `xoauth2:env:GMAIL_TOKEN`
  - `password:file:secrets/imap.pw` or `password:env:IMAP_PW`

### YAML object form (when you need a custom login `username`)
Use `password_file` for `password` / `app_password`, and `token_file` for `xoauth2` (they cannot be mixed):

```yaml
# For password or app_password:
method: app_password              # or password
password_file: secrets/pw         # or env_var: MY_PW
username: alice@example.com       # optional (for Gmail/iCloud, must match the account's from/to address)
```

```yaml
# For Gmail OAuth2 (xoauth2):
method: xoauth2
token_file: secrets/gmail.token   # or env_var: GMAIL_TOKEN
```

Relative file paths resolve from the folder containing `migration.yaml`. Trailing newlines are stripped automatically; intentional spaces inside passwords are kept.

---

## Migration Policy (`target_mode` vs `merge_mode`)

These two settings solve two **different** questions:

| Setting | Question it answers | Options |
| --- | --- | --- |
| `target_mode` | **Does your new inbox already have emails in it?** | `empty` (default — refuses to run if target already has mail, preventing accidents) or `merge` (keeps existing mail and adds migrated mail safely) |
| `merge_mode` | **Are you combining multiple old accounts into ONE new inbox?** | `one_to_one` (each old account → its own new account), `many_to_one` (multiple old accounts → one shared target), or `auto` (default — uses `many_to_one` when `routing` is configured, otherwise `one_to_one`) |

```yaml
migration:
  target_mode: empty              # empty | merge
  merge_mode: auto                # auto | one_to_one | many_to_one
  use_preset_folder_map: true     # auto-maps known pairs (like Gmail <-> iCloud)
  folder_map:
    "Old Folder": "New Folder"    # optional custom renames (cannot be combined with `routing`)
```

> **Tip:** Combining several old accounts into one inbox *without* `routing`? Set `merge_mode: many_to_one`.

---

## Folder Routing & Gmail Filters

Use `migration.routing` when combining one or more source accounts into **one shared target mailbox** and organizing each source account's folders cleanly.

### Routing into a Gmail target (labels + incoming filters)

```yaml
version: 2

source:
  provider: imap
  host: mail.old.example.com

target:
  provider: gmail
  verified_full_imap: false       # set true after checking Gmail IMAP visibility
  auth: xoauth2:file:secrets/team.gmail.token

accounts:
  - from: sales@example.com
    to: team@gmail.com
    source_auth: file:secrets/sales.pw
  - from: info@example.com
    to: team@gmail.com
    source_auth: file:secrets/info.pw

migration:
  target_mode: empty
  routing:
    accounts:
      sales@example.com:
        default_namespace: Sales        # INBOX -> Sales, Projects/2026 -> Sales/Projects/2026
      info@example.com:
        default_label: Info             # every folder -> Info
    global_rules:
      - match: { role: trash }
        exclude: true                   # skip Trash
      - match: { role: junk }
        destinations:
          - label: Imported/Junk        # keep Junk safely under a custom label (won't auto-delete)
    filters:
      - delivered_to: sales@example.com
        label: Sales
        inbox: keep                     # keep | archive
        mark_read: false
        conflict_policy: error          # error | replace
```

### Routing into a non-Gmail target (`imap` or `icloud`)

Gmail labels (`default_namespace`, `default_label`, `label: ...`) and `filters` only work when `target.provider` is `gmail`. On `imap` or `icloud` targets, route folders to a single target mailbox using `mailbox:`:

```yaml
migration:
  target_mode: empty
  routing:
    accounts:
      sales@example.com:
        rules:
          - match: { role: inbox }
            destinations:
              - mailbox: Sales/Inbox
          - match: { role: trash }
            exclude: true
```

### Routing safety rules
- All accounts in a routed migration must target **one shared mailbox**.
- `migration.routing` cannot be combined with `migration.folder_map`.
- On any one account, pick **either** `default_label` **or** `default_namespace` (not both).
- On `imap` or `icloud` targets (which have no catch-all `default_label` / `default_namespace`), **every** source folder must match a rule (`mailbox:` or `exclude: true`) — any unmatched folder stops `preflight` with a routing conflict so nothing is silently misplaced.
- Name-based folder detection (`trash`, `junk`, `sent`, `drafts`, `archive`, `inbox`) only applies to top-level folders (plus `INBOX.*` / `[Gmail]/*`), so subfolders like `Projects/Trash` are never mistaken for Trash. Server `SPECIAL-USE` flags always win.
- Routing into Gmail's system `spam` or `trash` is blocked by default because **Gmail automatically deletes Spam and Trash after 30 days**. To opt in anyway, add `allow_unsafe: true` on that destination (`{type: gmail_system, name: spam, allow_unsafe: true}`).

---

## Speed & Timeout Limits

```yaml
limits:
  max_bytes_per_second: 0         # 0 = full speed (e.g. 5000000 ≈ 5 MB/s to go easy on your server)
  retry_max_attempts: 5
  imap_timeout_sec: 60
  http_timeout_sec: 20
```

---

## IDE Autocomplete & JSON Schema

Export the exact Draft 2020-12 JSON Schema for VS Code / JetBrains autocomplete or AI agents:

```bash
mailmigrate schema -o migration.schema.json
```

---

[← Back to Docs](README.md) · [README](../README.md)

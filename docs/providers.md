# Providers & Hosting Panels

## Quick Provider Summary

| `provider` | Server & encryption | Allowed login methods | Key setup notes |
| --- | --- | --- | --- |
| `gmail` | `imap.gmail.com` (port 993, encrypted) | `app_password`, `xoauth2` | Requires Gmail IMAP turned on with **All Mail** visible in IMAP, plus `verified_full_imap: true`. |
| `icloud` | `imap.mail.me.com` (port 993, encrypted) | `app_password` | Requires an Apple **App-Specific Password**. Automatically skips iCloud's virtual `VIP` folder. |
| `imap` | Your server's `host` + `ssl: true` (port 993) or `starttls: true` (auto-sets `ssl: false`, port 143) | `password`, `app_password`, `xoauth2` | Unencrypted IMAP is refused. Known Gmail/iCloud hosts (`imap.gmail.com`, `imap.googlemail.com`, `imap.mail.me.com`) must use `provider: gmail` or `provider: icloud`. |

---

## Gmail & Google Workspace

### 1. App Password vs OAuth2 Token (which do I need?)
- **Simple mailbox copy (no automatic Gmail label/filter creation):** A **Gmail App Password** (`app_password:file:...`) is the easiest option. Create one in your Google Account → **Security → 2-Step Verification → App passwords**.
- **Automatic Gmail label & filter routing (`migration.routing`):** App passwords cannot manage Gmail labels or filters via Google's API. You need an **OAuth2 access token** (`xoauth2:file:...` on `target.auth` or `target.gmail_api_auth`) with these scopes:
  - Labels: `https://www.googleapis.com/auth/gmail.labels` (or `https://www.googleapis.com/auth/gmail.modify` / `https://mail.google.com/`)
  - Filters: `https://www.googleapis.com/auth/gmail.settings.basic`

### 2. Required Gmail IMAP Check (`verified_full_imap`)
Gmail lets users hide labels or cap IMAP folder sizes in web settings, and IMAP servers don't expose whether something is hidden. Before migrating Gmail:

1. Open Gmail on the web → **Settings (gear icon) → See all settings → Forwarding and POP/IMAP**.
2. Turn **Enable IMAP** on and select **"Do not limit the number of messages in an IMAP folder"**.
3. Open the **Labels** tab and confirm **Show in IMAP** is checked for **All Mail** and every label you want moved.
4. Set `verified_full_imap: true` on `source` / `target` in `migration.yaml` (or per account via `verified_full_imap: true` for source and `target_verified_full_imap: true` for target).

While `verified_full_imap` is `false`, `mailmigrate doctor` still passes (exit `0`) with a reminder warning, while `preflight`, `run --dry-run`, `export`, `audit` (Gmail source), `import`, and `validate` (Gmail target) stop with exit code `2` (`GMAIL_VISIBILITY_UNVERIFIED`) until you confirm and set it to `true`.

---

## iCloud Mail

1. Turn on Two-Factor Authentication for your Apple Account if it isn't already on.
2. Go to [account.apple.com](https://account.apple.com) → **Sign-In & Security → App-Specific Passwords** → generate a new password (your normal Apple ID password will not work over IMAP).
3. Save that password in a private `0600` file and reference it with `app_password:file:secrets/icloud.pw`.

**Helpful automatic handling:**
- For `@icloud.com`, `@me.com`, and `@mac.com` addresses, `mailmigrate` automatically sends the short username Apple IMAP expects (and keeps the full email for custom-domain Apple IDs).
- iCloud's virtual `VIP` mailbox is skipped automatically so messages are never duplicated.

---

## Google Workspace User Aliases (Optional)

When merging old addresses into one Google Workspace Gmail inbox, `mailmigrate` can also create missing **user email aliases** on the target account — **only after** Gmail filters verify and all historical emails finish importing. It is strictly create-only (never deletes or reassigns existing users, groups, or aliases).

**Requirements:**
- Must be paired with `migration.routing.filters` containing a `delivered_to` filter for every requested alias.
- Google Workspace allows at most **30 aliases** per user.
- `admin_auth` accepts either a **service account** (`method: service_account`, `credentials_file`, `delegated_admin`) or an **admin OAuth2 token** (`method: xoauth2`, `admin_email`, `token_file` or `env_var`).

```yaml
version: 2

source:
  provider: imap
  host: mail.old.example.com

target:
  provider: gmail
  verified_full_imap: false       # set true after checking Gmail IMAP visibility
  auth: xoauth2:file:secrets/team.gmail.token
  workspace_aliases:
    from_source_accounts: true
    exclusions: []
    admin_auth:
      method: service_account
      credentials_file: secrets/workspace-dwd.json
      delegated_admin: admin@example.com

accounts:
  - from: sales@example.com
    to: team@example.com
    source_auth: file:secrets/sales.pw

migration:
  routing:
    accounts:
      sales@example.com:
        default_namespace: Sales
    filters:
      - delivered_to: sales@example.com
        label: Sales
```

Required Admin SDK Directory scopes (for Domain-Wide Delegation or admin OAuth2):
- `https://www.googleapis.com/auth/admin.directory.user.alias`
- `https://www.googleapis.com/auth/admin.directory.user.readonly`
- `https://www.googleapis.com/auth/admin.directory.group.readonly`
- `https://www.googleapis.com/auth/admin.directory.domain.readonly`

---

## DirectAdmin & cPanel

### Auto-Creating (or Resetting) Target Mailboxes

Add `target.panel` on any `provider: imap` target so `mailmigrate` automatically creates missing mailboxes before importing:

```yaml
version: 2

source:
  provider: imap
  host: imap.old.example.com

target:
  provider: imap
  host: imap.new.example.com
  panel:
    type: cpanel                  # or directadmin
    url: https://panel.new.example.com:2083
    username: cpuser
    token: file:secrets/cpanel.api-token   # DirectAdmin uses `auth: file:secrets/da.key`
    quota_mb: 0

accounts:
  - email: alice@example.com
    source_auth: file:secrets/alice.old.pw
    target_auth: file:secrets/alice.new.pw
```

- Remote panel URLs must use `https://` (`http://` is allowed only on local loopback IPs like `127.0.0.1`).
- Mutating cPanel calls (`add_pop`, `delete_pop`) send passwords in HTTP `POST` bodies so they never appear in URL logs.
- **Destructive mailbox reset (`--reset`):** Deletes and recreates target mailboxes before importing. Always test with `--dry-run --reset` first, and pass `--reset-confirm <target-host>` for live runs (for example: `mailmigrate run --reset --reset-confirm imap.new.example.com`).

### Discovering Existing Mailboxes (`mailmigrate index`)

Pull a mailbox list straight from DirectAdmin or cPanel into a ready-to-edit `migration.yaml` (no interactive prompts):

```bash
mailmigrate index directadmin \
  --url https://panel.old.example.com:2222 \
  --user admin --secret file:secrets/da.key \
  --imap-host imap.old.example.com --all -o migration.yaml

mailmigrate index cpanel \
  --url https://panel.old.example.com:2083 \
  --user cpuser --token file:secrets/cp.token \
  --imap-host imap.old.example.com --domains example.com -o migration.yaml
```

> **Next step after indexing:** Open the generated `migration.yaml`, update `target:` to point at your **new** mail server, and save each mailbox's password into the listed `secrets/` files before running `mailmigrate doctor`.

---

[← Back to Docs](README.md) · [README](../README.md)

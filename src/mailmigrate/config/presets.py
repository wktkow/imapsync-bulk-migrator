"""Provider defaults, smart folder-map presets, and clean starter YAML templates."""

from __future__ import annotations

PROVIDER_DEFAULT_HOSTS: dict[str, str] = {
    "gmail": "imap.gmail.com",
    "icloud": "imap.mail.me.com",
}

KNOWN_PROVIDER_HOSTS: dict[str, str] = {
    **{host: prov for prov, host in PROVIDER_DEFAULT_HOSTS.items()},
    "imap.googlemail.com": "gmail",
}

PROVIDER_ALLOWED_AUTH_METHODS: dict[str, frozenset[str]] = {
    "gmail": frozenset({"xoauth2", "app_password"}),
    "icloud": frozenset({"app_password"}),
    "imap": frozenset({"password", "app_password", "xoauth2"}),
}

_PAIR_FOLDER_MAPS: dict[tuple[str, str], dict[str, str]] = {
    ("gmail", "icloud"): {
        "[Gmail]/Sent Mail": "Sent Messages",
        "[Gmail]/Drafts": "Drafts",
        "[Gmail]/Trash": "Deleted Messages",
        "[Gmail]/Spam": "Junk",
        "[Gmail]/All Mail": "Archive",
    },
    ("icloud", "gmail"): {
        "Sent Messages": "[Gmail]/Sent Mail",
        "Sent": "[Gmail]/Sent Mail",
        "Drafts": "[Gmail]/Drafts",
        "Archive": "[Gmail]/All Mail",
        "Deleted Messages": "Imported/Trash",
        "Junk": "Imported/Junk",
    },
    ("imap", "gmail"): {
        "Sent": "[Gmail]/Sent Mail",
        "Sent Messages": "[Gmail]/Sent Mail",
        "Sent Items": "[Gmail]/Sent Mail",
        "Drafts": "[Gmail]/Drafts",
        "Archive": "[Gmail]/All Mail",
        "Trash": "Imported/Trash",
        "Spam": "Imported/Spam",
        "Junk": "Imported/Junk",
    },
    ("gmail", "imap"): {
        "[Gmail]/Sent Mail": "Sent",
        "[Gmail]/Drafts": "Drafts",
        "[Gmail]/Trash": "Trash",
        "[Gmail]/Spam": "Junk",
        "[Gmail]/All Mail": "Archive",
    },
    ("icloud", "imap"): {
        "Sent Messages": "Sent",
        "Deleted Messages": "Trash",
    },
    ("imap", "icloud"): {
        "Sent": "Sent Messages",
        "Sent Items": "Sent Messages",
        "Drafts": "Drafts",
        "Trash": "Deleted Messages",
        "Deleted Items": "Deleted Messages",
        "Spam": "Junk",
        "Junk": "Junk",
        "Archive": "Archive",
    },
}

PRESET_NAMES: tuple[str, ...] = (
    "gmail-to-icloud",
    "icloud-to-gmail",
    "imap-to-gmail",
    "imap-to-imap",
    "gmail-merge",
    "panel-imap",
)


def default_folder_map_for_pair(source_provider: str, target_provider: str) -> dict[str, str]:
    """Return built-in sensible folder mappings for well-known provider pairs."""
    return dict(_PAIR_FOLDER_MAPS.get((source_provider.lower(), target_provider.lower()), {}))


def render_preset_yaml(preset: str) -> str:
    """Return a minimal, commented, ready-to-edit v2 YAML config for the chosen preset."""
    key = preset.strip().lower()
    templates: dict[str, str] = {
        "gmail-to-icloud": """# mailmigrate v2 config — Gmail to iCloud Mail
# Run `mailmigrate doctor` then `mailmigrate run --dry-run` before migrating.
version: 2

source:
  provider: gmail                 # host imap.gmail.com:993 + TLS auto-filled
  verified_full_imap: false       # set true after verifying all Gmail labels are visible in IMAP

target:
  provider: icloud                # host imap.mail.me.com:993 + TLS auto-filled

accounts:
  - from: alice@gmail.com
    to: alice@icloud.com
    source_auth: xoauth2:file:secrets/alice.gmail.token
    target_auth: app_password:file:secrets/alice.icloud.app-password

# Standard Gmail -> iCloud folder mapping is applied automatically!
""",
        "icloud-to-gmail": """# mailmigrate v2 config — iCloud Mail to Gmail
version: 2

source:
  provider: icloud

target:
  provider: gmail
  verified_full_imap: false       # set true after verifying target Gmail IMAP visibility

accounts:
  - from: alice@icloud.com
    to: alice@gmail.com
    source_auth: app_password:file:secrets/alice.icloud.app-password
    target_auth: xoauth2:file:secrets/alice.gmail.token
""",
        "imap-to-gmail": """# mailmigrate v2 config — Generic IMAP (cPanel / DirectAdmin / Roundcube) to Gmail
version: 2

source:
  provider: imap
  host: imap.old-server.example.com
  # port: 993 (default) | ssl: true (default) | starttls: false

target:
  provider: gmail
  verified_full_imap: false

accounts:
  - from: user@example.com
    to: user@gmail.com
    source_auth: password:file:secrets/user.old.password
    target_auth: xoauth2:file:secrets/user.gmail.token
""",
        "imap-to-imap": """# mailmigrate v2 config — IMAP Server to IMAP Server
version: 2

source:
  provider: imap
  host: imap.old-server.example.com

target:
  provider: imap
  host: imap.new-server.example.com

accounts:
  - from: alice@example.com
    to: alice@example.com
    source_auth: password:file:secrets/alice.old.password
    target_auth: password:file:secrets/alice.new.password
""",
        "gmail-merge": """# mailmigrate v2 config — Merge multiple IMAP mailboxes into one Gmail with labels & filters
version: 2

source:
  provider: imap
  host: imap.old-server.example.com

target:
  provider: gmail
  verified_full_imap: false
  auth: xoauth2:file:secrets/team.gmail.token

accounts:
  - from: sales@example.com
    to: team@example.com
    source_auth: password:file:secrets/sales.password
  - from: support@example.com
    to: team@example.com
    source_auth: password:file:secrets/support.password

migration:
  target_mode: empty
  routing:
    accounts:
      sales@example.com:
        default_namespace: Sales
      support@example.com:
        default_namespace: Support
    global_rules:
      - match: { role: trash }
        exclude: true
      - match: { role: junk }
        destinations:
          - label: Imported/Junk
    filters:
      - delivered_to: sales@example.com
        label: Sales
      - delivered_to: support@example.com
        label: Support
""",
        "panel-imap": """# mailmigrate v2 config — IMAP migration with DirectAdmin/cPanel auto-provisioning
version: 2

source:
  provider: imap
  host: imap.old-server.example.com

target:
  provider: imap
  host: imap.new-server.example.com
  panel:
    type: directadmin             # directadmin | cpanel
    url: https://panel.new-server.example.com:2222
    username: admin
    auth: file:secrets/da.login-key
    quota_mb: 0                   # 0 = unlimited

accounts:
  - from: alice@example.com
    to: alice@example.com
    source_auth: password:file:secrets/alice.old.password
    target_auth: password:file:secrets/alice.new.password
""",
    }
    if key not in templates:
        raise ValueError(f"Unknown preset {preset!r}. Choose from: {', '.join(PRESET_NAMES)}")
    return templates[key]

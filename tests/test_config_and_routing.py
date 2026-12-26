"""Tests for unified v2 YAML/JSON config, presets, legacy/v1 upgrade, schema, and routing planner."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mailmigrate.config import (
    PRESET_NAMES,
    cli_output_json_schema,
    config_json_schema,
    discover_config_path,
    load_config,
    parse_config_dict,
    render_preset_yaml,
    upgrade_config_to_v2_yaml,
)
from mailmigrate.errors import ConfigError
from mailmigrate.routing import (
    CUSTOM_LABEL,
    GMAIL_SYSTEM,
    RoutingConfig,
    SourceFolder,
    TargetLabel,
    detect_special_use_roles,
    resolve_routing_plan,
)


class TestUnifiedConfigV2:
    def test_minimal_gmail_to_icloud_yaml_autofills_hosts_and_folder_preset(self, tmp_path: Path) -> None:
        cfg_file = tmp_path / "migration.yaml"
        cfg_file.write_text(
            """
version: 2
source:
  provider: gmail
  verified_full_imap: true
target:
  provider: icloud
accounts:
  - from: alice@gmail.com
    to: Alice@icloud.com
    source_auth: xoauth2:file:secrets/alice.token
    target_auth: app_password:file:secrets/alice.pw
""",
            encoding="utf-8",
        )
        cfg = load_config(cfg_file)
        assert cfg.source.host == "imap.gmail.com"
        assert cfg.source.port == 993
        assert cfg.target.host == "imap.mail.me.com"
        fmap = cfg.effective_folder_map()
        assert fmap["[Gmail]/Sent Mail"] == "Sent Messages"
        assert fmap["[Gmail]/Trash"] == "Deleted Messages"
        assert fmap["[Gmail]/Spam"] == "Junk"
        # Relative secret paths resolved from config directory
        assert cfg.accounts[0].source_auth is not None
        assert cfg.accounts[0].source_auth.token_file == str(tmp_path / "secrets/alice.token")
        # iCloud username defaults cleanly to local part (case-insensitive!)
        tgt_user, _ = cfg.effective_auth(cfg.accounts[0], role="target")
        assert tgt_user == "Alice"

    def test_all_presets_render_and_parse_validly(self) -> None:
        for preset in PRESET_NAMES:
            yaml_text = render_preset_yaml(preset)
            import yaml

            parsed = parse_config_dict(yaml.safe_load(yaml_text))
            assert len(parsed.accounts) >= 1

    def test_typo_rejected_with_close_match_fix_hint(self) -> None:
        with pytest.raises(ConfigError) as exc_info:
            parse_config_dict(
                {
                    "source": {"provider": "gmail"},
                    "target": {"provider": "icloud"},
                    "accounts": [{"from": "a@gmail.com", "to": "a@icloud.com", "source_auth": "xoauth2:env:G", "target_auth": "app_password:env:I"}],
                    "limts": {"retry_max_attempts": 3},
                }
            )
        assert "limts" in str(exc_info.value)
        assert exc_info.value.fix_hint and "limits" in exc_info.value.fix_hint

    def test_missing_target_gives_clear_error_not_legacy_server_error(self) -> None:
        # Regression: v1 fell through to legacy parser and complained about missing 'server'
        with pytest.raises(ConfigError, match="missing required top-level 'target'"):
            parse_config_dict({"source": {"provider": "gmail"}, "accounts": []})

    def test_cleartext_imap_and_known_provider_host_under_imap_rejected(self) -> None:
        with pytest.raises(ConfigError, match="cleartext"):
            parse_config_dict(
                {
                    "source": {"provider": "imap", "host": "imap.old.example.com", "ssl": False, "starttls": False},
                    "target": {"provider": "imap", "host": "imap.new.example.com"},
                    "accounts": [{"email": "u@example.com", "source_auth": "env:A", "target_auth": "env:B"}],
                }
            )
        with pytest.raises(ConfigError, match="belongs to provider 'gmail'"):
            parse_config_dict(
                {
                    "source": {"provider": "imap", "host": "imap.gmail.com"},
                    "target": {"provider": "imap", "host": "imap.new.example.com"},
                    "accounts": [{"email": "u@example.com", "source_auth": "env:A", "target_auth": "env:B"}],
                }
            )

    def test_legacy_and_v1_configs_load_and_upgrade_to_v2_yaml(self, tmp_path: Path) -> None:
        legacy = tmp_path / "export.pass.config.json"
        legacy.write_text(
            json.dumps(
                {
                    "server": {"host": "imap.new.example.com", "port": 993, "ssl": True},
                    "source_server": {"host": "imap.old.example.com", "port": 993, "ssl": True},
                    "accounts": [{"email": "alice@example.com", "password": "secret-pw"}],
                }
            ),
            encoding="utf-8",
        )
        cfg = load_config(legacy)
        assert cfg.config_format == "legacy"
        assert cfg.source.host == "imap.old.example.com"
        assert cfg.target.host == "imap.new.example.com"
        upgraded = upgrade_config_to_v2_yaml(legacy)
        assert "version: 2" in upgraded
        # Must NEVER dump plaintext password into upgraded YAML!
        assert "secret-pw" not in upgraded
        assert "password:file:secrets/alice@example.com.source.password" in upgraded
        assert "password:file:secrets/alice@example.com.target.password" in upgraded

    def test_multi_account_conflicting_gmail_api_auth_rejected(self) -> None:
        # Regression: v1 only checked accounts[0]
        with pytest.raises(ConfigError, match="conflicting target_gmail_api_auth"):
            parse_config_dict(
                {
                    "source": {"provider": "imap", "host": "imap.old.example.com"},
                    "target": {"provider": "gmail", "auth": "app_password:env:TGT_APP"},
                    "accounts": [
                        {
                            "from": "a@example.com",
                            "to": "team@gmail.com",
                            "source_auth": "password:env:A",
                            "target_gmail_api_auth": "xoauth2:env:TOK1",
                        },
                        {
                            "from": "b@example.com",
                            "to": "team@gmail.com",
                            "source_auth": "password:env:B",
                            "target_gmail_api_auth": "xoauth2:env:TOK2",
                        },
                    ],
                    "migration": {
                        "merge_mode": "many_to_one",
                        "routing": {
                            "accounts": {
                                "a@example.com": {"default_label": "A"},
                                "b@example.com": {"default_label": "B"},
                            }
                        },
                    },
                }
            )

    def test_discover_config_path_and_json_schemas(self, tmp_path: Path) -> None:
        (tmp_path / "migration.yaml").write_text("version: 2\n", encoding="utf-8")
        assert discover_config_path(cwd=tmp_path) == tmp_path / "migration.yaml"
        cfg_schema = config_json_schema()
        out_schema = cli_output_json_schema()
        assert cfg_schema["$schema"].endswith("2020-12/schema")
        assert "accounts" in cfg_schema["required"]
        assert "next_steps" in out_schema["required"]


class TestRoutingFixes:
    def test_nested_user_folder_not_misclassified_as_trash_or_archive(self) -> None:
        # Regression: v1 classified `Projects/Trash` as `trash` and excluded it!
        nested_trash = SourceFolder("a@example.com", "Projects/Trash", delimiter="/")
        nested_archive = SourceFolder("a@example.com", "Clients/Archive", delimiter="/")
        top_trash = SourceFolder("a@example.com", "Trash", delimiter="/")
        inbox_trash = SourceFolder("a@example.com", "INBOX.Trash", delimiter=".")
        attr_trash = SourceFolder("a@example.com", "Deep/CustomBin", delimiter="/", attributes=("\\Trash",))

        assert detect_special_use_roles(nested_trash) == ()
        assert detect_special_use_roles(nested_archive) == ()
        assert detect_special_use_roles(top_trash) == ("trash",)
        assert detect_special_use_roles(inbox_trash) == ("trash",)
        assert detect_special_use_roles(attr_trash) == ("trash",)

    def test_default_label_and_default_namespace_together_rejected(self) -> None:
        # Regression: v1 silently split INBOX vs non-INBOX when both were set
        with pytest.raises(ConfigError, match="cannot specify both default_label and default_namespace"):
            RoutingConfig.from_dict(
                {
                    "accounts": {
                        "a@example.com": {"default_label": "A", "default_namespace": "A-NS"},
                    }
                }
            )

    def test_routing_matches_gmail_dot_and_googlemail_variants(self) -> None:
        # Regression: v1 only did `.casefold()`
        routing = RoutingConfig.from_dict(
            {
                "accounts": {
                    "j.doe@googlemail.com": {"default_namespace": "John"},
                }
            }
        )
        folders = [
            SourceFolder("jdoe@gmail.com", "INBOX"),
            SourceFolder("jdoe@gmail.com", "Projects/2026"),
        ]
        plan = resolve_routing_plan(
            routing,
            folders,
            target_labels=[TargetLabel("John", kind=CUSTOM_LABEL)],
            source_provider="gmail",
            target_provider="gmail",
        )
        assert plan.ok
        assert plan.labels_to_reuse == ("John",)
        assert plan.labels_to_create == ("John/Projects/2026",)

    def test_unsafe_gmail_spam_trash_requires_explicit_ack_and_warns(self) -> None:
        with pytest.raises(ConfigError, match="allow_unsafe: true"):
            RoutingConfig.from_dict(
                {
                    "global_rules": [
                        {"match": {"role": "junk"}, "destinations": [{"type": GMAIL_SYSTEM, "name": "spam"}]}
                    ]
                }
            )
        routing = RoutingConfig.from_dict(
            {
                "global_rules": [
                    {
                        "match": {"role": "junk"},
                        "destinations": [{"type": GMAIL_SYSTEM, "name": "spam", "allow_unsafe": True}],
                    }
                ]
            }
        )
        plan = resolve_routing_plan(routing, [SourceFolder("a@example.com", "Spam")], [])
        assert plan.ok
        assert any("auto-retention risk" in w for w in plan.warnings)

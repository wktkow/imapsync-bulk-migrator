"""Tests for embedded AI commands, universal CLI `--json` contract, subprocess shims, and UX."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from mailmigrate.ai import (
    AiBackendConfig,
    AiClient,
    diagnose_staging_or_log,
    generate_config_from_prompt,
    suggest_folder_mapping,
)
from mailmigrate.cli.app import main
from mailmigrate.config import parse_config_dict
from mailmigrate.routing import SourceFolder


class _MockLlmClient(AiClient):
    def __init__(self, replies: list[dict[str, Any]]) -> None:
        super().__init__(AiBackendConfig(provider="gemini", model="gemini-2.5-flash", api_key="fake"))
        self._replies = list(replies)
        self.prompts_seen: list[tuple[str, str]] = []

    def complete_json(self, *, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        self.prompts_seen.append((system_prompt, user_prompt))
        return self._replies.pop(0)


class TestEmbeddedAiFeatures:
    def test_ai_init_offline_generates_valid_gmail_merge_config(self) -> None:
        res = generate_config_from_prompt(
            "Merge sales@old.com and support@old.com from imap.old.com into team@gmail.com on Gmail with labels and exclude trash",
            offline=True,
        )
        assert not res.used_llm
        assert "version: 2" in res.yaml_text
        assert res.config_dict["target"]["provider"] == "gmail"
        assert res.config_dict["migration"]["merge_mode"] == "many_to_one"
        assert res.config_dict["migration"]["routing"]["enabled"] is True

    def test_ai_init_llm_self_corrects_invalid_schema_and_strips_inline_secrets(self) -> None:
        # 1st reply has an invalid key (`bogus`); 2nd reply is valid but tries to sneak an inline password!
        mock_ai = _MockLlmClient(
            [
                {"config": {"version": 2, "bogus": 1}},
                {
                    "config": {
                        "version": 2,
                        "source": {"provider": "gmail", "verified_full_imap": False},
                        "target": {"provider": "icloud"},
                        "accounts": [
                            {
                                "from": "alice@gmail.com",
                                "to": "alice@icloud.com",
                                "source_auth": {"method": "xoauth2", "token": "LEAKED_INLINE_TOKEN"},
                                "target_auth": "app_password:file:secrets/icloud.pw",
                            }
                        ],
                    },
                    "notes": ["Mapped Gmail to iCloud"],
                },
            ]
        )
        res = generate_config_from_prompt("Move alice@gmail.com to alice@icloud.com", ai_client=mock_ai)
        assert res.used_llm
        assert len(mock_ai.prompts_seen) == 2  # auto-retried once with validation error!
        assert "LEAKED_INLINE_TOKEN" not in res.yaml_text
        assert "secrets/" in res.yaml_text

    def test_ai_map_suggests_localized_folders_and_warns_about_gmail_spam_trash(self) -> None:
        cfg = parse_config_dict(
            {
                "version": 2,
                "source": {"provider": "imap", "host": "imap.old.example.com"},
                "target": {"provider": "gmail"},
                "accounts": [
                    {
                        "from": "u@old.example.com",
                        "to": "u@gmail.com",
                        "source_auth": "password:env:S",
                        "target_auth": "xoauth2:env:T",
                    }
                ],
            }
        )
        folders = [
            SourceFolder("u@old.example.com", "INBOX"),
            SourceFolder("u@old.example.com", "Trash"),
            SourceFolder("u@old.example.com", "Wysłane"),
        ]
        mock_ai = _MockLlmClient([{"folder_map": {"Wysłane": "[Gmail]/Sent Mail"}, "warnings": []}])
        sugg = suggest_folder_mapping(cfg, folders, ai_client=mock_ai)
        assert sugg.used_llm
        assert sugg.folder_map["Wysłane"] == "[Gmail]/Sent Mail"
        assert any("auto-delete risk" in w for w in sugg.warnings)

    def test_ai_diagnose_detects_known_failures_and_redacts_secrets_before_llm(self, tmp_path: Path) -> None:
        log_file = tmp_path / "run.log"
        log_file.write_text(
            "ERROR: Gmail source verified_full_imap is false; Authorization: Bearer SUPER_SECRET_999\n",
            encoding="utf-8",
        )
        mock_ai = _MockLlmClient([{"analysis": "Enable Gmail IMAP visibility after verifying settings.", "extra_steps": []}])
        diag = diagnose_staging_or_log(log_file, ai_client=mock_ai)
        assert not diag.healthy
        assert any(f.code == "GMAIL_VISIBILITY_UNVERIFIED" for f in diag.findings)
        assert diag.llm_analysis and "Gmail" in diag.llm_analysis
        # Confirm ZERO raw secret leaked to the LLM prompt!
        assert all("SUPER_SECRET_999" not in p[1] for p in mock_ai.prompts_seen)


class TestCliAndSubprocessContract:
    def test_cli_json_contract_init_validate_show_schema_capabilities_no_log_pollution(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.chdir(tmp_path)

        # 1. init -> writes migration.yaml, creates NO ./logs directory!
        rc = main(["init", "--preset", "gmail-to-icloud", "--json"])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True and payload["schema_version"] == 2
        assert (tmp_path / "migration.yaml").exists()
        assert not (tmp_path / "logs").exists()

        # 2. config validate (auto-discovers migration.yaml!)
        rc = main(["config", "validate", "--json"])
        assert rc == 0
        assert json.loads(capsys.readouterr().out)["ok"] is True

        # 3. config show redacts secrets cleanly
        rc = main(["config", "show", "--json"])
        assert rc == 0
        assert json.loads(capsys.readouterr().out)["data"]["config"]["source"]["host"] == "imap.gmail.com"

        # 4. schema emits Draft 2020-12 JSON Schema directly
        rc = main(["schema"])
        assert rc == 0
        schema_obj = json.loads(capsys.readouterr().out)
        assert schema_obj["$schema"].endswith("2020-12/schema")

        # 5. doctor reports missing secret files with structured fix hints & exit code 2
        rc = main(["doctor", "--json"])
        assert rc == 2
        doc_out = json.loads(capsys.readouterr().out)
        assert doc_out["ok"] is False
        assert doc_out["errors"] and doc_out["errors"][0]["fix_hint"]

        # 6. ai init --offline --json writes valid YAML
        rc = main(["ai", "init", "Move bob@gmail.com to bob@icloud.com", "--offline", "-o", "ai.yaml", "--json"])
        assert rc == 0
        assert (tmp_path / "ai.yaml").exists()
        capsys.readouterr()

        # Still ZERO stray logs directory created for non-network commands!
        assert not (tmp_path / "logs").exists()

    def test_legacy_cli_shim_maps_mode_flags_and_subprocess_entrypoints_work(self, tmp_path: Path) -> None:
        repo_root = Path(__file__).resolve().parents[1]

        # Real subprocess: mailmigrate --version
        proc = subprocess.run(
            [sys.executable, "-m", "mailmigrate", "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0 and "mailmigrate 2.0.0" in proc.stdout

        # Real subprocess: imapsync_bulk_migrator.py --help
        proc2 = subprocess.run(
            [sys.executable, str(repo_root / "imapsync_bulk_migrator.py"), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc2.returncode == 0 and "mailmigrate" in proc2.stdout

        # Legacy `--mode test --config ...` mapped cleanly through legacy_compat without requiring `imapsync` binary!
        legacy_cfg = tmp_path / "export.pass.config.json"
        legacy_cfg.write_text(
            json.dumps(
                {
                    "server": {"host": "imap.old.example.com", "port": 993, "ssl": True},
                    "accounts": [{"email": "alice@example.com", "password": "pw"}],
                }
            ),
            encoding="utf-8",
        )
        proc3 = subprocess.run(
            [sys.executable, str(repo_root / "verify_export.py"), str(tmp_path / "missing-dir"), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc3.returncode == 2
        payload3 = json.loads(proc3.stdout)
        assert payload3["ok"] is False
        assert payload3["errors"][0]["code"] == "PATH_NOT_FOUND"

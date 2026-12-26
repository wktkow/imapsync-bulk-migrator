"""True end-to-end migration workflow tests exercising ALL real stages without mocking stages out."""

from __future__ import annotations

import contextlib
import json
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from mailmigrate.config import parse_config_dict
from mailmigrate.engine import run_migration_workflow
from mailmigrate.errors import IntegrityGateError, MailMigrateError, OperationCancelledError
from mailmigrate.storage import StagingLayout, verify_staging_dir
from tests.conftest import make_eml
from tests.fakes import (
    FakeGmailApi,
    FakeImapMailboxStore,
    FakePanel,
    FakeWorkspaceDirectory,
    make_imap_factory,
)


def _secret_file(tmp_path: Path, name: str, value: str) -> str:
    p = tmp_path / "secrets" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(value + "\n", encoding="utf-8")
    return str(p)


class TestRealEndToEndWorkflows:
    def test_gmail_to_icloud_full_pipeline_with_preset_folders_and_mismatched_rfc822_size(self, tmp_path: Path) -> None:
        src = FakeImapMailboxStore(gmail_mode=True)
        eml1 = make_eml(subject="Welcome", message_id="<m1@gmail.com>", attachment=("doc.txt", b"hello"))
        eml2 = make_eml(subject="Sent Item", message_id="<m2@gmail.com>")
        # Deliberately report a wrong RFC822.SIZE (+12 bytes) to verify regression fix!
        src.inject_message("INBOX", eml1, flags=("\\Seen", "\\Flagged"), reported_size=len(eml1) + 12)
        src.inject_message("[Gmail]/Sent Mail", eml2, flags=("\\Seen",))

        tgt = FakeImapMailboxStore(gmail_mode=False)
        tgt.add_mailbox("Sent", attributes=("\\Sent",))
        tgt.add_mailbox("Drafts", attributes=("\\Drafts",))
        tgt.add_mailbox("Deleted Messages", attributes=("\\Trash",))
        tgt.add_mailbox("Junk", attributes=("\\Junk",))
        tgt.add_mailbox("Archive", attributes=("\\Archive",))

        cfg = parse_config_dict(
            {
                "version": 2,
                "source": {"provider": "gmail", "verified_full_imap": True},
                "target": {"provider": "icloud"},
                "accounts": [
                    {
                        "from": "alice@gmail.com",
                        "to": "alice@icloud.com",
                        "source_auth": f"xoauth2:file:{_secret_file(tmp_path, 'g.tok', 'tok-1')}",
                        "target_auth": f"app_password:file:{_secret_file(tmp_path, 'i.pw', 'app-pw')}",
                    }
                ],
            }
        )
        factory = make_imap_factory({"alice@gmail.com": src}, {"alice@icloud.com": tgt})
        staging = tmp_path / "staging"

        # 1. Dry-run first
        dry_report = run_migration_workflow(cfg, staging, dry_run=True, imap_factory=factory)
        assert dry_report["status"] == "planned"
        assert dry_report["ok"] is True
        assert len(tgt.mailboxes["INBOX"].messages) == 0

        # 2. Full real migration (preflight -> export -> audit -> import -> validate -> report)
        report = run_migration_workflow(cfg, staging, dry_run=False, imap_factory=factory)
        assert report["status"] == "completed"
        assert report["terminal_committed"] is True
        assert len(tgt.mailboxes["INBOX"].messages) == 1
        assert len(tgt.mailboxes["Sent"].messages) == 1
        assert "\\Flagged" in tgt.mailboxes["INBOX"].messages[0].flags

        # 3. Idempotent rerun appends ZERO extra copies!
        appends_before = tgt.append_calls
        rerun = run_migration_workflow(cfg, staging, dry_run=False, imap_factory=factory)
        assert rerun["status"] == "completed"
        assert tgt.append_calls == appends_before

        # 4. Offline verifier passes cleanly (skips .import-locks & report!)
        v = verify_staging_dir(staging)
        assert v.ok
        assert v.accounts[0].total_messages == 2
        assert v.accounts[0].total_attachments == 1

    def test_many_to_one_routed_gmail_merge_with_custom_keyword_filters_and_workspace_aliases(
        self, tmp_path: Path
    ) -> None:
        # Also tests Gmail custom keyword `$Forwarded` validation fix + localized `[Gmail]/Wichtig`!
        src_sales = FakeImapMailboxStore(gmail_mode=False)
        src_sales.add_mailbox("Trash", attributes=("\\Trash",))
        src_sales.add_mailbox("Projects/Trash")  # nested user folder MUST NOT be excluded as trash!
        src_sales.inject_message(
            "INBOX",
            make_eml(subject="Lead 1", message_id="<lead1@old.example.com>"),
            flags=("\\Seen", "$Forwarded"),
        )
        src_sales.inject_message("Projects/Trash", make_eml(subject="Kept project", message_id="<proj1@old.example.com>"))
        src_sales.inject_message("Trash", make_eml(subject="Deleted junk", message_id="<del1@old.example.com>"))

        src_info = FakeImapMailboxStore(gmail_mode=False)
        src_info.inject_message("INBOX", make_eml(subject="Info 1", message_id="<info1@old.example.com>"), internaldate="")

        tgt = FakeImapMailboxStore(gmail_mode=True, important_name="[Gmail]/Wichtig")
        gmail_api = FakeGmailApi()
        ws_dir = FakeWorkspaceDirectory(
            users={"team@example.com": []},
            verified_domains=["example.com"],
        )

        cfg = parse_config_dict(
            {
                "version": 2,
                "source": {"provider": "imap", "host": "imap.old.example.com"},
                "target": {
                    "provider": "gmail",
                    "verified_full_imap": True,
                    "auth": f"xoauth2:file:{_secret_file(tmp_path, 'team.tok', 'tok-team')}",
                    "workspace_aliases": {
                        "admin_auth": {
                            "method": "xoauth2",
                            "admin_email": "admin@example.com",
                            "token_file": _secret_file(tmp_path, "admin.tok", "tok-admin"),
                        }
                    },
                },
                "accounts": [
                    {
                        "from": "sales@example.com",
                        "to": "team@example.com",
                        "source_auth": f"password:file:{_secret_file(tmp_path, 's.pw', 'pw-s')}",
                    },
                    {
                        "from": "info@example.com",
                        "to": "team@example.com",
                        "source_auth": f"password:file:{_secret_file(tmp_path, 'i.pw', 'pw-i')}",
                    },
                ],
                "migration": {
                    "target_mode": "empty",
                    "routing": {
                        "accounts": {
                            "sales@example.com": {"default_namespace": "Sales"},
                            "info@example.com": {"default_label": "Info"},
                        },
                        "global_rules": [{"match": {"role": "trash"}, "exclude": True}],
                        "filters": [
                            {"delivered_to": "sales@example.com", "label": "Sales"},
                            {"delivered_to": "info@example.com", "label": "Info"},
                        ],
                    },
                },
            }
        )
        factory = make_imap_factory(
            {"sales@example.com": src_sales, "info@example.com": src_info},
            {"team@example.com": tgt},
        )
        staging = tmp_path / "routed-staging"
        report = run_migration_workflow(
            cfg,
            staging,
            imap_factory=factory,
            gmail_client=gmail_api,  # type: ignore[arg-type]
            workspace_client=ws_dir,  # type: ignore[arg-type]
        )
        assert report["status"] == "completed"
        # Top-level Trash excluded, nested Projects/Trash KEPT, info with empty internaldate KEPT!
        assert len(tgt.mailboxes["[Gmail]/All Mail"].messages) == 3
        # Labels & filters provisioned
        label_names = {lbl.name for lbl in gmail_api.list_labels()}
        assert {"Sales", "Sales/Projects/Trash", "Info"} <= label_names
        assert len(gmail_api.list_filters()) == 2
        # Workspace aliases provisioned after filters + import!
        assert set(ws_dir.list_user_aliases("team@example.com")) == {"info@example.com", "sales@example.com"}

    def test_crash_after_append_recovers_pending_journal_without_duplicate(self, tmp_path: Path) -> None:
        src = FakeImapMailboxStore(gmail_mode=False)
        src.inject_message("INBOX", make_eml(subject="Critical 1", message_id="<c1@example.com>"))
        src.inject_message("INBOX", make_eml(subject="Critical 2", message_id="<c2@example.com>"))
        tgt = FakeImapMailboxStore(gmail_mode=False)
        tgt.fail_after_append_n = 1  # crash right after 1st APPEND succeeds on server!

        cfg = parse_config_dict(
            {
                "version": 2,
                "source": {"provider": "imap", "host": "imap.old.example.com"},
                "target": {"provider": "imap", "host": "imap.new.example.com"},
                "accounts": [
                    {
                        "email": "u@example.com",
                        "source_auth": f"password:file:{_secret_file(tmp_path, 'src.pw', 'p1')}",
                        "target_auth": f"password:file:{_secret_file(tmp_path, 'tgt.pw', 'p2')}",
                    }
                ],
                "limits": {"retry_max_attempts": 1},
            }
        )
        factory = make_imap_factory({"u@example.com": src}, {"u@example.com": tgt})
        staging = tmp_path / "crash-staging"

        from mailmigrate.errors import ConnectivityError, ErrorCode

        with pytest.raises(ConnectivityError) as exc_info:
            run_migration_workflow(cfg, staging, imap_factory=factory)
        assert exc_info.value.code == ErrorCode.IMAP_OPERATION_FAILED.value
        assert isinstance(exc_info.value.__cause__, ConnectionResetError)
        assert len(tgt.mailboxes["INBOX"].messages) == 1

        # Resume cleanly: 1st pending row is recovered (NOT duplicated!), 2nd message appended!
        tgt.fail_after_append_n = None
        resumed = run_migration_workflow(cfg, staging, imap_factory=factory)
        assert resumed["status"] == "completed"
        assert len(tgt.mailboxes["INBOX"].messages) == 2

    def test_empty_target_gate_blocks_existing_mail_and_merge_mode_reuses_it(self, tmp_path: Path) -> None:
        eml = make_eml(subject="Already There", message_id="<exist@example.com>")
        src = FakeImapMailboxStore(gmail_mode=False)
        src.inject_message("INBOX", eml, internaldate="15-Jan-2026 10:00:00 +0000")
        tgt = FakeImapMailboxStore(gmail_mode=False)
        tgt.inject_message("INBOX", eml, internaldate="16-Jan-2026 10:00:00 +0000")

        base = {
            "version": 2,
            "source": {"provider": "imap", "host": "imap.old.example.com"},
            "target": {"provider": "imap", "host": "imap.new.example.com"},
            "accounts": [
                {
                    "email": "u@example.com",
                    "source_auth": f"password:file:{_secret_file(tmp_path, 's.pw', 'p1')}",
                    "target_auth": f"password:file:{_secret_file(tmp_path, 't.pw', 'p2')}",
                }
            ],
        }
        factory = make_imap_factory({"u@example.com": src}, {"u@example.com": tgt})
        cfg_empty = parse_config_dict({**base, "migration": {"target_mode": "empty"}})
        with pytest.raises(IntegrityGateError, match="not empty"):
            run_migration_workflow(cfg_empty, tmp_path / "st-empty", imap_factory=factory)

        # In merge mode, existing message is reused cleanly without duplicating!
        cfg_merge = parse_config_dict({**base, "migration": {"target_mode": "merge"}})
        rep = run_migration_workflow(cfg_merge, tmp_path / "st-merge", imap_factory=factory)
        assert rep["status"] == "completed"
        assert len(tgt.mailboxes["INBOX"].messages) == 1
        assert any("existing-content-reuse" in w for w in rep["warnings"])

    def test_non_gmail_routed_migration_creates_no_gmail_plan_or_stages(self, tmp_path: Path) -> None:
        # Regression: v1 wrote/required gmail-configuration-plan.json even for non-Gmail targets!
        src = FakeImapMailboxStore(gmail_mode=False)
        src.inject_message("INBOX", make_eml(subject="Non-Gmail", message_id="<ng1@example.com>"))
        tgt = FakeImapMailboxStore(gmail_mode=False)

        cfg = parse_config_dict(
            {
                "version": 2,
                "source": {"provider": "imap", "host": "imap.old.example.com"},
                "target": {"provider": "imap", "host": "imap.new.example.com"},
                "accounts": [
                    {
                        "email": "u@example.com",
                        "source_auth": f"password:file:{_secret_file(tmp_path, 's.pw', 'p1')}",
                        "target_auth": f"password:file:{_secret_file(tmp_path, 't.pw', 'p2')}",
                    }
                ],
                "migration": {
                    "routing": {
                        "global_rules": [
                            {"match": {"role": "inbox"}, "destinations": ["mailbox:ImportedInbox"]}
                        ]
                    }
                },
            }
        )
        staging = tmp_path / "non-gmail-routed"
        rep = run_migration_workflow(cfg, staging, imap_factory=make_imap_factory({"u@example.com": src}, {"u@example.com": tgt}))
        assert rep["status"] == "completed"
        assert not StagingLayout(staging).gmail_plan_path().exists()
        assert all("gmail" not in s["stage"] for s in rep["stages"])
        assert len(tgt.mailboxes["ImportedInbox"].messages) == 1

    def test_panel_provisioning_and_cancellation_and_report_secret_redaction(self, tmp_path: Path) -> None:
        src = FakeImapMailboxStore(gmail_mode=False)
        src.inject_message("INBOX", make_eml(subject="Panel Mail", message_id="<p1@example.com>"))
        tgt = FakeImapMailboxStore(gmail_mode=False)
        panel = FakePanel(initial={"example.com": []})

        cfg = parse_config_dict(
            {
                "version": 2,
                "source": {"provider": "imap", "host": "imap.old.example.com"},
                "target": {
                    "provider": "imap",
                    "host": "imap.new.example.com",
                    "panel": {
                        "type": "directadmin",
                        "url": "https://panel.example.com:2222",
                        "username": "admin",
                        "auth": f"file:{_secret_file(tmp_path, 'da.key', 'da-secret')}",
                    },
                },
                "accounts": [
                    {
                        "email": "alice@example.com",
                        "source_auth": f"password:file:{_secret_file(tmp_path, 's.pw', 'p1')}",
                        "target_auth": f"password:file:{_secret_file(tmp_path, 't.pw', 'p2')}",
                    }
                ],
            }
        )
        factory = make_imap_factory({"alice@example.com": src}, {"alice@example.com": tgt})
        staging = tmp_path / "panel-staging"
        rep = run_migration_workflow(cfg, staging, imap_factory=factory, panel_client=panel)
        assert rep["status"] == "completed"
        assert ("example.com", "alice") in panel.created

        # Cancellation AFTER acquiring workflow_lock writes cancelled report cleanly!
        stop = threading.Event()

        @contextlib.contextmanager
        def cancelling_factory(c: Any, a: Any, r: str) -> Iterator[Any]:
            stop.set()
            with factory(c, a, r) as s:
                yield s

        with pytest.raises(OperationCancelledError):
            run_migration_workflow(
                cfg, tmp_path / "cancel-st", stop_event=stop, imap_factory=cancelling_factory, panel_client=panel
            )
        cancel_report = json.loads((tmp_path / "cancel-st" / "migration-report.json").read_text(encoding="utf-8"))
        assert cancel_report["status"] == "cancelled"

        # Secret redaction in persisted migration-report.json (regression: v1 persisted raw secrets!)
        def failing_factory(*_args: object) -> object:
            raise RuntimeError("Upstream failed with Authorization: Bearer MY_ULTRA_SECRET_TOKEN_999")

        with pytest.raises(MailMigrateError):
            run_migration_workflow(
                cfg, tmp_path / "secret-st", imap_factory=failing_factory, panel_client=panel  # type: ignore[arg-type]
            )
        raw_report = (tmp_path / "secret-st" / "migration-report.json").read_text(encoding="utf-8")
        assert "MY_ULTRA_SECRET_TOKEN_999" not in raw_report
        assert "[REDACTED]" in raw_report

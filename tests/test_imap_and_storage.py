"""Tests for IMAP codecs, retry/RateLimiter, bipartite matching, journals, and staging verifier."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

from mailmigrate.errors import ConfigError, IntegrityGateError, OperationCancelledError
from mailmigrate.imap.codec import (
    decode_imap_utf7,
    encode_imap_utf7,
    extract_message_id_header,
    internaldates_equal,
    is_valid_gmail_msgid,
    parse_batch_fetch_responses,
    parse_flags_tokens,
    parse_gmail_labels_tokens,
    parse_list_line,
    quote_imap_search_value,
)
from mailmigrate.imap.matching import (
    capacitated_bipartite_matching,
    maximum_bipartite_matching,
    verify_gmail_duplicate_allocations,
)
from mailmigrate.imap.retry import RateLimiter, is_transient_imap_error
from mailmigrate.storage.journal import (
    EXISTING_REUSE_PROVENANCE,
    JournalEntry,
    append_journal_entry,
    journal_integrity_issues,
    load_journal,
    repair_journal_tail,
)
from mailmigrate.storage.layout import IMPORT_LOCKS_DIRNAME, StagingLayout
from mailmigrate.storage.manifest import (
    ExportState,
    ManifestRecord,
    save_export_state,
    save_manifest_records,
    write_staged_message,
)
from mailmigrate.storage.verifier import verify_staging_dir
from tests.conftest import make_eml


class TestImapCodec:
    def test_modified_utf7_round_trip(self) -> None:
        for name in ("INBOX", "Zażółć & Gęślą", "日本語/フォルダ", "A&B"):
            assert decode_imap_utf7(encode_imap_utf7(name)) == name

    def test_multispace_flags_and_utf8_gmail_labels(self) -> None:
        # Regression: v1 failed on `FLAGS  (\Seen)` and dropped non-ASCII literal Gmail labels
        assert parse_flags_tokens("1 (UID 5 FLAGS  (\\Seen $Forwarded))") == ("\\Seen", "$Forwarded")
        labels = parse_gmail_labels_tokens('1 (X-GM-LABELS ("\\Inbox" "Work/2026" "Za&AXw-&APM-&AUI-&AQc-"))')
        assert "\\Inbox" in labels
        assert "Work/2026" in labels
        assert "Zażółć" in labels

    def test_non_ascii_and_control_char_message_id_safe(self) -> None:
        # Regression: v1 crashed on non-ASCII search or control chars in Message-ID
        assert quote_imap_search_value("<abc@example.com>") == "<abc@example.com>"
        assert quote_imap_search_value("<café@example.com>") is None
        raw = b"Message-ID: <bad\x01id@example.com>\r\nSubject: Hi\r\n\r\nBody"
        assert extract_message_id_header(raw) == "<badid@example.com>"

    def test_batched_fetch_and_list_and_internaldate(self) -> None:
        mb = parse_list_line(b'(\\HasNoChildren \\Sent) "/" "[Gmail]/Sent Mail"')
        assert mb is not None and mb.name == "[Gmail]/Sent Mail" and "\\Sent" in mb.attributes

        raw_batch = [
            (b'1 (UID 10 RFC822.SIZE 5 FLAGS (\\Seen) INTERNALDATE "15-Jan-2026 10:00:00 +0000" BODY[] {5}', b"hello"),
            b")",
            (b'2 (UID 11 RFC822.SIZE 5 FLAGS () INTERNALDATE "15-Jan-2026 12:00:00 +0200" BODY[] {5}', b"world"),
            b")",
        ]
        parsed = parse_batch_fetch_responses(raw_batch)
        assert len(parsed) == 2
        assert parsed[0].uid == 10 and parsed[0].message_bytes == b"hello"
        assert parsed[1].uid == 11 and parsed[1].message_bytes == b"world"
        assert internaldates_equal(parsed[0].internaldate, parsed[1].internaldate)
        assert is_valid_gmail_msgid("18446744073709551615")
        assert not is_valid_gmail_msgid("0")
        assert not is_valid_gmail_msgid("18446744073709551616")


class TestRetryAndMatching:
    def test_transient_classifier_does_not_match_migrate_or_temporary_file(self) -> None:
        # Regression: v1 matched "rate" in "migrate" and "temporar" in "temporary file"
        assert not is_transient_imap_error(RuntimeError("rerun provider export or end-to-end migrate mode"))
        assert not is_transient_imap_error(RuntimeError("refusing unsafe temporary file"))
        assert not is_transient_imap_error(IntegrityGateError("rate limited integrity block"))
        assert not is_transient_imap_error(ConfigError("timeout invalid"))
        assert is_transient_imap_error(TimeoutError("socket timed out"))
        assert is_transient_imap_error(RuntimeError("Server temporarily unavailable, try again"))

    def test_rate_limiter_cancels_cleanly_without_holding_lock(self) -> None:
        limiter = RateLimiter(max_bytes_per_second=100)
        limiter.wait_for(50)  # schedules next slot +0.5s
        stop = threading.Event()

        def _trigger_stop() -> None:
            time.sleep(0.05)
            stop.set()

        t = threading.Thread(target=_trigger_stop)
        t.start()
        with pytest.raises(OperationCancelledError):
            limiter.wait_for(50, stop_event=stop)
        t.join()

    def test_bipartite_and_gmail_allocation_proof(self) -> None:
        match = maximum_bipartite_matching({0: [10, 11], 1: [10]})
        assert match == {0: 11, 1: 10}
        cap = capacitated_bipartite_matching({0: [1], 1: [1], 2: [2]}, {1: 2, 2: 1})
        assert len(cap) == 3

        # Incompatible Draft + Trash pinned to the same Gmail physical ID must fail!
        issues = verify_gmail_duplicate_allocations(
            [
                {
                    "source_account": "a@example.com",
                    "canonical_id": "c1",
                    "content_key": (10, "a" * 64, "2026-01-01"),
                    "system_roles": frozenset({"drafts"}),
                    "custom_labels": frozenset(),
                    "target_gmail_msgid": "12345",
                },
                {
                    "source_account": "b@example.com",
                    "canonical_id": "c2",
                    "content_key": (10, "a" * 64, "2026-01-01"),
                    "system_roles": frozenset({"trash"}),
                    "custom_labels": frozenset(),
                    "target_gmail_msgid": "12345",
                },
            ]
        )
        assert len(issues) == 1 and "Incompatible Gmail destinations" in issues[0]


class TestStorageJournalAndVerifier:
    def test_journal_deferred_tail_repair_and_provenance_anti_downgrade(self, tmp_path: Path) -> None:
        layout = StagingLayout(tmp_path / "staging")
        raw = make_eml(subject="Test")
        rec = ManifestRecord(
            canonical_id="m1",
            source_provider="imap",
            source_account="a@example.com",
            target_account="a@gmail.com",
            content_sha256="",
            rfc822_size=0,
            flags="\\Seen",
            internaldate="15-Jan-2026 10:00:00 +0000",
            message_id_header="<msg-1@example.com>",
            primary_mailbox="INBOX",
            source_mailboxes=["INBOX"],
            gmail_labels=[],
            source_mailbox_paths={"INBOX": ["INBOX"]},
            source_mailbox_attributes={"INBOX": ["\\Inbox"]},
            eml_path="",
            metadata_path="",
        )
        write_staged_message(layout, "a@example.com", rec, raw)
        entry = JournalEntry(
            canonical_id="m1",
            status="committed",
            action="existing",
            content_sha256=rec.content_sha256,
            rfc822_size=rec.rfc822_size,
            content_binding_sha256=rec.content_binding_sha256,
            target_mailbox="INBOX",
            target_endpoint={"provider": "gmail"},
            target_endpoint_sha256="ep-sha",
            target_gmail_msgid="999",
            internaldate_provenance=EXISTING_REUSE_PROVENANCE,
            internaldate_origin_action="existing",
        )
        append_journal_entry(layout, "a@example.com", entry)
        # Simulate crash-truncated trailing JSONL line
        with layout.journal_path("a@example.com").open("ab") as f:
            f.write(b'{"canonical_id":"m1","broken')

        entries, has_tail = load_journal(layout, "a@example.com")
        assert len(entries) == 1 and has_tail is True
        assert repair_journal_tail(layout, "a@example.com") is True
        entries2, has_tail2 = load_journal(layout, "a@example.com")
        assert len(entries2) == 1 and has_tail2 is False

        # Follow-up committed row dropping reuse provenance must be flagged
        downgraded = JournalEntry(
            canonical_id="m1",
            status="committed",
            action="verified",
            content_sha256=rec.content_sha256,
            rfc822_size=rec.rfc822_size,
            content_binding_sha256=rec.content_binding_sha256,
            target_mailbox="INBOX",
            target_endpoint={"provider": "gmail"},
            target_endpoint_sha256="ep-sha",
            target_gmail_msgid="999",
        )
        issues = journal_integrity_issues(
            [entry, downgraded],
            [rec],
            expected_target_endpoint_sha256="ep-sha",
            target_provider="gmail",
        )
        assert any("dropped existing-content-reuse provenance" in i for i in issues)

    def test_verifier_skips_import_locks_and_catches_broken_symlink(self, tmp_path: Path) -> None:
        # Regression: v1 verify_export.py ALWAYS failed when `.import-locks/` existed
        layout = StagingLayout(tmp_path / "staging")
        layout.ensure_root()
        (layout.root / IMPORT_LOCKS_DIRNAME).mkdir(exist_ok=True)
        (layout.root / "reports").mkdir(exist_ok=True)
        (layout.root / "reports" / "migration.json").write_text("{}", encoding="utf-8")

        raw = make_eml(subject="With Attachment", attachment=("invoice.pdf", b"%PDF-1.4 fake"))
        rec = ManifestRecord(
            canonical_id="att-1",
            source_provider="imap",
            source_account="alice@example.com",
            target_account="alice@icloud.com",
            content_sha256="",
            rfc822_size=0,
            flags="\\Seen",
            internaldate="15-Jan-2026 10:00:00 +0000",
            message_id_header="<msg-1@example.com>",
            primary_mailbox="INBOX",
            source_mailboxes=["INBOX"],
            gmail_labels=[],
            source_mailbox_paths={"INBOX": ["INBOX"]},
            source_mailbox_attributes={"INBOX": ["\\Inbox"]},
            eml_path="",
            metadata_path="",
        )
        write_staged_message(layout, "alice@example.com", rec, raw, append_manifest=False)
        msha = save_manifest_records(layout, "alice@example.com", [rec])
        save_export_state(
            layout,
            "alice@example.com",
            ExportState(
                complete=True,
                source_account="alice@example.com",
                target_account="alice@icloud.com",
                source_endpoint={},
                source_endpoint_sha256="s",
                target_endpoint={},
                target_endpoint_sha256="t",
                manifest_sha256=msha,
                canonical_messages=1,
            ),
        )
        summary = verify_staging_dir(layout.root)
        assert summary.ok
        assert len(summary.accounts) == 1
        assert summary.accounts[0].total_attachments == 1

        # Broken symlink manifest must be detected (not fall through to legacy!)
        bad_acct = layout.root / "broken@example.com"
        bad_acct.mkdir()
        (bad_acct / "manifest.jsonl").symlink_to(tmp_path / "does-not-exist.jsonl")
        summary2 = verify_staging_dir(layout.root)
        assert not summary2.ok
        assert any("manifest.jsonl is a symlink" in e for a in summary2.accounts for e in a.errors)
        _ = json.dumps(summary2.to_dict())

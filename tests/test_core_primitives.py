"""Tests for core primitives: redaction, email canonicalization, fs_safe, content binding, and executor."""

from __future__ import annotations

import os
import stat
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import pytest

from mailmigrate.content_binding import (
    CONTENT_BINDING_FIELD,
    provider_content_binding_sha256,
    verify_content_binding,
)
from mailmigrate.email_utils import (
    canonical_email,
    canonical_workspace_alias,
    provider_identity,
    reject_sanitized_path_collisions,
    validate_panel_base_url,
)
from mailmigrate.errors import ConfigError, OperationCancelledError, SecurityError
from mailmigrate.executor import run_parallel
from mailmigrate.fs_safe import (
    advisory_file_lock,
    atomic_create_once_json,
    atomic_write_bytes,
    atomic_write_json,
    ensure_private_dir,
    read_secret_file,
)
from mailmigrate.redaction import redact_structure, redact_text, sanitize_log_text


class TestRedaction:
    def test_redacts_all_credential_formats(self) -> None:
        raw = (
            "Authorization: Bearer ya29.supersecret "
            "Basic dXNlcjpwYXNzMTIz "
            "cpanel admin:MYTOKEN99 "
            "https://admin:topsecret@panel.example.com:2222/api?password=pw1 "
            "user=a@b.com\x01auth=Bearer xoauth_secret\x01\x01 "
            "api_key=sk-12345"
        )
        cleaned = redact_text(raw)
        for leak in ("ya29.supersecret", "dXNlcjpwYXNzMTIz", "MYTOKEN99", "topsecret", "pw1", "xoauth_secret", "sk-12345"):
            assert leak not in cleaned
        assert "[REDACTED]" in cleaned

    def test_redact_structure_scrubs_nested_dicts_but_keeps_filenames(self) -> None:
        obj = {
            "password": "plain-secret-value",
            "password_file": "secrets/alice.pw",
            "nested": [{"error": "HTTP 401 Bearer secret_tok_99", "token": "raw-tok"}],
        }
        red = redact_structure(obj)
        assert red["password"] == "[REDACTED]"
        assert red["password_file"] == "secrets/alice.pw"
        assert "secret_tok_99" not in red["nested"][0]["error"]
        assert red["nested"][0]["token"] == "[REDACTED]"

    def test_sanitize_log_text_strips_control_chars(self) -> None:
        out = sanitize_log_text("ok\r\nFAKE LOG LINE\x00token=xyz")
        assert "\r" not in out and "\n" not in out and "\x00" not in out
        assert "xyz" not in out


class TestEmailAndUrlUtils:
    def test_gmail_dot_and_googlemail_equivalence(self) -> None:
        assert provider_identity("gmail", "A.B.C@googlemail.com") == "abc@gmail.com"
        assert provider_identity("gmail", "abc@gmail.com") == "abc@gmail.com"

    def test_icloud_identity_is_case_insensitive(self) -> None:
        # Regression: v1 failed on `User@icloud.com` vs `user`
        assert provider_identity("icloud", "User@icloud.com") == "user"
        assert provider_identity("icloud", "USER@ME.COM") == "user"
        assert provider_identity("icloud", "user") == "user"

    def test_workspace_alias_rejects_reserved_and_control_chars(self) -> None:
        assert canonical_email("Alice@ExAmPlE.COM") == "alice@example.com"
        with pytest.raises(ConfigError):
            canonical_email("alice\x01@example.com")
        with pytest.raises(ConfigError):
            canonical_workspace_alias("postmaster@example.com")
        with pytest.raises(ConfigError):
            canonical_workspace_alias("abuse@example.com")

    def test_path_collision_rejection(self) -> None:
        with pytest.raises(ConfigError):
            reject_sanitized_path_collisions(["Alice@example.com", "alice@example.com"], context="accounts")

    def test_panel_url_requires_https_or_literal_loopback(self) -> None:
        assert validate_panel_base_url("https://panel.example.com:2222/", label="DA") == "https://panel.example.com:2222"
        assert validate_panel_base_url("http://127.0.0.1:2222", label="DA") == "http://127.0.0.1:2222"
        with pytest.raises(ConfigError):
            validate_panel_base_url("http://panel.example.com:2222", label="DA")
        with pytest.raises(ConfigError):
            validate_panel_base_url("https://user:pass@panel.example.com:2222", label="DA")


class TestFsSafe:
    def test_secret_file_reads_regular_preserves_spaces_rejects_symlink_and_hardlink(self, tmp_path: Path) -> None:
        secret = tmp_path / "pw.txt"
        secret.write_bytes(b"  pass with spaces  \r\n")
        assert read_secret_file(secret) == "  pass with spaces  "

        sym = tmp_path / "sym.txt"
        sym.symlink_to(secret)
        with pytest.raises(SecurityError, match="symlink"):
            read_secret_file(sym)

        hard = tmp_path / "hard.txt"
        os.link(secret, hard)
        with pytest.raises(SecurityError, match="hard-linked"):
            read_secret_file(hard)

    def test_secret_file_in_macos_tmp_symlink_works(self) -> None:
        # Regression: v1 failed on macOS `/tmp/...` because `/tmp -> /private/tmp`
        tmp_base = Path("/tmp")
        if not tmp_base.exists():
            pytest.skip("/tmp unavailable")
        p = tmp_base / f"mailmigrate-test-{os.getpid()}.secret"
        try:
            p.write_text("ok-secret\n", encoding="utf-8")
            assert read_secret_file(p) == "ok-secret"
        finally:
            p.unlink(missing_ok=True)

    def test_atomic_write_preserves_target_if_post_rename_fsync_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Regression: directadmin_indexer.py deleted existing file on fsync_dir failure
        target = tmp_path / "out.json"
        atomic_write_json(target, {"v": 1})
        assert target.exists()

        def boom(_dir: Path) -> None:
            raise OSError("simulated fsync error")

        monkeypatch.setattr("mailmigrate.fs_safe.fsync_dir", boom)
        with pytest.raises(OSError, match="simulated fsync error"):
            atomic_write_json(target, {"v": 2})
        # Target must STILL exist with the new atomically replaced content!
        assert target.exists()
        assert '"v": 2' in target.read_text(encoding="utf-8")

    def test_atomic_create_once_and_private_permissions(self, tmp_path: Path) -> None:
        p = tmp_path / "sub" / "plan.json"
        assert atomic_create_once_json(p, {"a": 1}) is True
        assert atomic_create_once_json(p, {"a": 2}) is False
        assert '"a": 1' in p.read_text(encoding="utf-8")
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
        d = ensure_private_dir(tmp_path / "priv")
        assert stat.S_IMODE(d.stat().st_mode) == 0o700

    def test_advisory_lock_respects_stop_event(self, tmp_path: Path) -> None:
        lock_file = tmp_path / "test.lock"
        stop = threading.Event()
        with advisory_file_lock(lock_file, label="holder"):
            def _cancel() -> None:
                time.sleep(0.08)
                stop.set()

            t = threading.Thread(target=_cancel)
            t.start()
            with (
                pytest.raises(OperationCancelledError),
                advisory_file_lock(lock_file, label="waiter", stop_event=stop, poll_interval=0.02),
            ):
                pass
            t.join()

    def test_atomic_write_rejects_symlink_target(self, tmp_path: Path) -> None:
        real = tmp_path / "real.txt"
        real.write_text("hi", encoding="utf-8")
        sym = tmp_path / "link.txt"
        sym.symlink_to(real)
        with pytest.raises(SecurityError):
            atomic_write_bytes(sym, b"bad")


class TestContentBindingAndExecutor:
    def test_content_binding_detects_tampering(self) -> None:
        row = {
            "canonical_id": "msg-1",
            "source_provider": "imap",
            "source_account": "a@example.com",
            "target_account": "b@example.com",
            "content_sha256": "a" * 64,
            "rfc822_size": 42,
            "flags": "\\Seen",
            "internaldate": "15-Jan-2026 10:00:00 +0000",
            "eml_path": "messages/msg-1.eml",
            "metadata_path": "metadata/msg-1.json",
        }
        row[CONTENT_BINDING_FIELD] = provider_content_binding_sha256(row)
        assert verify_content_binding(row, kind="provider") is None
        row["flags"] = "\\Seen \\Flagged"
        assert verify_content_binding(row, kind="provider") == f"{CONTENT_BINDING_FIELD} mismatch"

    def test_parallel_executor_preserves_order_and_cancels(self) -> None:
        @dataclass
        class Item:
            label: str
            val: int

        items = [Item(f"i-{i}", i) for i in range(6)]
        oks, errs = run_parallel("test", items, lambda x: x.val * 2, max_workers=3)
        assert not errs
        assert [r for _, r in oks] == [0, 2, 4, 6, 8, 10]

        stop = threading.Event()
        stop.set()
        with pytest.raises(OperationCancelledError):
            run_parallel("test", items, lambda x: x.val, max_workers=2, stop_event=stop)

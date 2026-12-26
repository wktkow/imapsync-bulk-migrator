"""Shared pytest fixtures isolating global target-lock state and providing clean builders."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolate_global_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Prevent every test from ever touching host `/var/tmp/mailmigrate-*`."""
    state_dir = tmp_path / "_mailmigrate_state"
    monkeypatch.setenv("MAILMIGRATE_STATE_DIR", str(state_dir))
    return state_dir


def make_eml(
    subject: str = "Hello",
    *,
    sender: str = "alice@example.com",
    recipient: str = "bob@example.com",
    message_id: str = "<msg-1@example.com>",
    body: str = "Plain text body.\r\n",
    attachment: tuple[str, bytes] | None = None,
) -> bytes:
    """Build a valid RFC822 message with optional attachment."""
    if attachment is None:
        return (
            f"From: {sender}\r\n"
            f"To: {recipient}\r\n"
            f"Subject: {subject}\r\n"
            f"Message-ID: {message_id}\r\n"
            f"MIME-Version: 1.0\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"\r\n"
            f"{body}"
        ).encode()
    fname, payload = attachment
    boundary = "----mailmigrate-test-boundary"
    import base64

    b64 = base64.b64encode(payload).decode("ascii")
    return (
        f"From: {sender}\r\n"
        f"To: {recipient}\r\n"
        f"Subject: {subject}\r\n"
        f"Message-ID: {message_id}\r\n"
        f"MIME-Version: 1.0\r\n"
        f'Content-Type: multipart/mixed; boundary="{boundary}"\r\n'
        f"\r\n"
        f"--{boundary}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"\r\n"
        f"{body}\r\n"
        f"--{boundary}\r\n"
        f'Content-Type: application/octet-stream; name="{fname}"\r\n'
        f'Content-Disposition: attachment; filename="{fname}"\r\n'
        f"Content-Transfer-Encoding: base64\r\n"
        f"\r\n"
        f"{b64}\r\n"
        f"--{boundary}--\r\n"
    ).encode()

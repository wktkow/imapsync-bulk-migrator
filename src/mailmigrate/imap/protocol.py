"""IMAP session protocol, encrypted connection factory, and basic mailbox operations.

Fixes verified v1 bugs:
- Respects explicit `timeout_sec` on EVERY connection (v1 hardcoded 60.0s in provider_ops and omitted timeout in imap_ops).
- Guarantees socket/SSL FD cleanup by calling `imap.shutdown()` in a nested `finally` even when `logout()` fails.
- Clean `ImapFactory` DI seam so unit/integration tests inject protocol-conformant fakes without monkeypatching globals.
"""

from __future__ import annotations

import contextlib
import imaplib
import re
import ssl
from collections.abc import Callable, Iterator, Sequence
from contextlib import AbstractContextManager
from typing import Any, Protocol, cast

from mailmigrate.config.models import AccountConfig, EndpointConfig, MigrationConfig
from mailmigrate.errors import (
    ConnectivityError,
    ErrorCode,
    OperationCancelledError,
    SecretError,
    SecurityError,
)
from mailmigrate.imap.codec import (
    MailboxInfo,
    parse_batch_fetch_responses,
    parse_list_line,
    parse_uid_search_data,
    parse_uidvalidity,
    quote_mailbox_name,
)
from mailmigrate.imap.retry import is_transient_imap_error

_List = list


def imap_response_text(data: Sequence[Any] | None) -> str:
    """Decode IMAP response items into readable single-line text for transient-error matching and logs."""
    parts: list[str] = []
    for item in data or ():
        if isinstance(item, bytes):
            txt = item.decode("utf-8", errors="replace").strip()
            if txt:
                parts.append(txt)
        elif isinstance(item, tuple):
            for sub in item:
                if isinstance(sub, bytes):
                    txt = sub.decode("utf-8", errors="replace").strip()
                    if txt:
                        parts.append(txt)
        elif item is not None:
            txt = str(item).strip()
            if txt:
                parts.append(txt)
    return " ".join(parts)


class ImapSession(Protocol):
    """Minimal subset of `imaplib.IMAP4` used by the migration engine."""

    capabilities: tuple[str, ...]
    untagged_responses: dict[str, _List[Any]]

    def list(self, directory: str = '""', pattern: str = "*") -> tuple[str, _List[Any]]: ...
    def select(self, mailbox: str = "INBOX", readonly: bool = False) -> tuple[str, _List[Any]]: ...
    def create(self, mailbox: str) -> tuple[str, _List[Any]]: ...
    def subscribe(self, mailbox: str) -> tuple[str, _List[Any]]: ...
    def uid(self, command: str, *args: str) -> tuple[str, _List[Any]]: ...
    def append(self, mailbox: str, flags: str, date_time: Any, message: bytes) -> tuple[str, _List[Any]]: ...
    def capability(self) -> tuple[str, _List[Any]]: ...
    def logout(self) -> tuple[str, _List[Any]]: ...
    def shutdown(self) -> None: ...


ImapFactory = Callable[
    [MigrationConfig, AccountConfig, str],
    AbstractContextManager[ImapSession],
]


def _validate_imap_credential_text(value: str, *, label: str) -> str:
    if any(ch in value for ch in ("\r", "\n", "\x00", "\x01")):
        raise SecretError(
            f"{label} contains forbidden control characters (CR/LF/NUL/SOH)",
            code=ErrorCode.SECRET_UNSAFE,
            fix_hint=f"Remove control characters or embedded newlines from {label}.",
        )
    return value


def build_xoauth2_payload(username: str, access_token: str) -> bytes:
    _validate_imap_credential_text(username, label="IMAP XOAUTH2 username")
    _validate_imap_credential_text(access_token, label="IMAP XOAUTH2 access token")
    return f"user={username}\x01auth=Bearer {access_token}\x01\x01".encode()


def _xoauth2_authenticator(username: str, access_token: str) -> Callable[[bytes], bytes]:
    sent = False

    def handler(_challenge: bytes) -> bytes:
        nonlocal sent
        if sent:
            return b""
        sent = True
        return build_xoauth2_payload(username, access_token)

    return handler


@contextlib.contextmanager
def open_imap_connection(
    config: MigrationConfig,
    account: AccountConfig,
    role: str,
) -> Iterator[ImapSession]:
    """Open an encrypted, timeout-enforced IMAP session with guaranteed socket cleanup."""
    endpoint: EndpointConfig = config.source if role == "source" else config.target
    if not endpoint.ssl and not endpoint.starttls:
        raise SecurityError(
            "Refusing cleartext IMAP connection; enable ssl or starttls",
            code=ErrorCode.PATH_UNSAFE,
        )
    username, auth = config.effective_auth(account, role=role)
    secret = auth.resolve_secret(label=f"{role} IMAP ({account.label})")
    _validate_imap_credential_text(username, label=f"{role} IMAP username ({account.label})")
    _validate_imap_credential_text(secret, label=f"{role} IMAP credential ({account.label})")
    timeout = config.limits.imap_timeout_sec
    tls_ctx = ssl.create_default_context()

    imap: imaplib.IMAP4 | None = None
    try:
        try:
            if endpoint.ssl:
                imap = imaplib.IMAP4_SSL(
                    host=endpoint.host,
                    port=endpoint.port,
                    ssl_context=tls_ctx,
                    timeout=timeout,
                )
            else:
                imap = imaplib.IMAP4(
                    host=endpoint.host,
                    port=endpoint.port,
                    timeout=timeout,
                )
                imap.starttls(ssl_context=tls_ctx)
        except Exception as exc:
            raise ConnectivityError(
                f"Failed to connect to {role} IMAP {endpoint.host}:{endpoint.port}: {exc}",
                code=ErrorCode.IMAP_CONNECT_FAILED,
                retryable=is_transient_imap_error(exc),
                fix_hint=f"Check host ({endpoint.host}), port ({endpoint.port}), TLS mode, and firewall access.",
            ) from exc

        try:
            if auth.method == "xoauth2":
                imap.authenticate("XOAUTH2", _xoauth2_authenticator(username, secret))
            else:
                imap.login(username, secret)
        except (imaplib.IMAP4.abort, TimeoutError, ConnectionError, ssl.SSLEOFError) as exc:
            raise ConnectivityError(
                f"Transient IMAP connection error during {auth.method} authentication on {endpoint.host}: {exc}",
                code=ErrorCode.IMAP_CONNECT_FAILED,
                retryable=True,
                fix_hint="Check network stability and retry; mailmigrate retries transient socket drops automatically.",
            ) from exc
        except OSError as exc:
            if exc.errno in {104, 110, 111, 54, 60, 61, 32}:
                raise ConnectivityError(
                    f"Transient IMAP socket error during {auth.method} authentication on {endpoint.host}: {exc}",
                    code=ErrorCode.IMAP_CONNECT_FAILED,
                    retryable=True,
                ) from exc
            raise ConnectivityError(
                f"IMAP authentication failed for {username} on {endpoint.host} ({auth.method}): {exc}",
                code=ErrorCode.IMAP_AUTH_FAILED,
                retryable=False,
                fix_hint="Verify credentials, app password, or OAuth token freshness/scopes.",
            ) from exc
        except imaplib.IMAP4.error as exc:
            if is_transient_imap_error(exc):
                raise ConnectivityError(
                    f"Transient IMAP server error during {auth.method} authentication on {endpoint.host}: {exc}",
                    code=ErrorCode.IMAP_CONNECT_FAILED,
                    retryable=True,
                    fix_hint="Temporary server limit or throttling; mailmigrate retries automatically.",
                ) from exc
            raise ConnectivityError(
                f"IMAP authentication failed for {username} on {endpoint.host} ({auth.method}): {exc}",
                code=ErrorCode.IMAP_AUTH_FAILED,
                retryable=False,
                fix_hint="Verify credentials, app password, or OAuth token freshness/scopes.",
            ) from exc
        except Exception as exc:
            raise ConnectivityError(
                f"IMAP authentication failed for {username} on {endpoint.host} ({auth.method}): {exc}",
                code=ErrorCode.IMAP_AUTH_FAILED,
                retryable=False,
                fix_hint="Verify credentials, app password, or OAuth token freshness/scopes.",
            ) from exc

        yield cast(ImapSession, imap)
    finally:
        if imap is not None:
            try:
                with contextlib.suppress(Exception):
                    imap.logout()
            finally:
                with contextlib.suppress(Exception):
                    imap.shutdown()


def get_capabilities(imap: ImapSession) -> set[str]:
    """Return uppercase IMAP capabilities reported by the server."""
    caps: set[str] = set()
    raw_caps = getattr(imap, "capabilities", ()) or ()
    for c in raw_caps:
        caps.add(str(c).upper())
    with contextlib.suppress(Exception):
        status, data = imap.capability()
        if status == "OK" and data:
            for item in data:
                text = item.decode("ascii", errors="ignore") if isinstance(item, (bytes, bytearray)) else str(item)
                for tok in text.split():
                    caps.add(tok.upper())
    return caps


def get_permanent_flags(imap: ImapSession, *, readonly_selected: bool = False) -> set[str] | None:
    """Return uppercase PERMANENTFLAGS advertised on the currently selected mailbox, or None.

    Per RFC 3501 §6.3.2, `EXAMINE` (`readonly=True`) legitimately returns `PERMANENTFLAGS ()` even when the
    mailbox supports full permanent flags on read-write `SELECT`. When `readonly_selected=True` and the server
    returns an empty set `()`, return `None` (unknown) rather than treating it as "no flags supported".
    """
    untagged = getattr(imap, "untagged_responses", None)
    if not isinstance(untagged, dict):
        return None
    for key in ("PERMANENTFLAGS", "OK"):
        for item in untagged.get(key) or []:
            text = item.decode("ascii", errors="ignore") if isinstance(item, (bytes, bytearray)) else str(item)
            m = re.search(r"PERMANENTFLAGS\s*\(([^)]*)\)", text, flags=re.IGNORECASE)
            if m:
                parsed = {tok.upper() for tok in m.group(1).split() if tok}
                if readonly_selected and not parsed:
                    return None
                return parsed
            if key == "PERMANENTFLAGS":
                stripped = text.strip().strip("()")
                parsed = {tok.upper() for tok in stripped.split() if tok}
                if readonly_selected and not parsed:
                    return None
                return parsed
    return None


def fetch_writable_permanent_flags(imap: ImapSession, mailbox: str) -> set[str] | None:
    """Select `mailbox` read-write (`SELECT`) to obtain accurate RFC 3501 `PERMANENTFLAGS`."""
    try:
        status, _ = imap.select(quote_mailbox_name(mailbox), readonly=False)
    except imaplib.IMAP4.readonly:
        return None
    if status != "OK":
        return None
    return get_permanent_flags(imap, readonly_selected=False)


def list_selectable_mailboxes(imap: ImapSession) -> list[MailboxInfo]:
    """List all selectable mailboxes on the IMAP server."""
    status, data = imap.list()
    if status != "OK":
        detail = imap_response_text(data)
        msg = f"IMAP LIST failed with status {status} {detail}".strip()
        raise ConnectivityError(
            msg,
            code=ErrorCode.IMAP_OPERATION_FAILED,
            retryable=is_transient_imap_error(RuntimeError(msg)),
        )
    mailboxes: list[MailboxInfo] = []
    seen: set[str] = set()
    for raw in data or []:
        if raw is None:
            continue
        info = parse_list_line(raw)
        if info is None or info.is_noselect:
            continue
        key = "INBOX" if info.name.upper() == "INBOX" else info.name
        if key not in seen:
            seen.add(key)
            mailboxes.append(info)
    mailboxes.sort(key=lambda m: (0 if m.name.upper() == "INBOX" else 1, m.name.casefold(), m.name))
    return mailboxes


def fetch_all_uids_and_uidvalidity(imap: ImapSession, mailbox: str) -> tuple[list[int], str]:
    """SELECT a mailbox read-only and return `(sorted_uids, uidvalidity)`."""
    status, sel_data = imap.select(quote_mailbox_name(mailbox), readonly=True)
    if status != "OK":
        msg = f"Failed to SELECT mailbox {mailbox!r}: {status} {imap_response_text(sel_data)}".strip()
        raise ConnectivityError(
            msg,
            code=ErrorCode.IMAP_OPERATION_FAILED,
            retryable=is_transient_imap_error(RuntimeError(msg)),
        )
    uidvalidity = parse_uidvalidity(imap)
    status, data = imap.uid("search", "ALL")
    if status != "OK":
        msg = f"UID SEARCH ALL failed in {mailbox!r}: {status} {imap_response_text(data)}".strip()
        raise ConnectivityError(
            msg,
            code=ErrorCode.IMAP_OPERATION_FAILED,
            retryable=is_transient_imap_error(RuntimeError(msg)),
        )
    return parse_uid_search_data(data, label=f"UID SEARCH ({mailbox})"), uidvalidity


def ensure_mailbox_exists(imap: ImapSession, mailbox: str) -> None:
    """Create and subscribe to `mailbox` if it does not already exist."""
    if mailbox.upper() == "INBOX":
        return
    quoted = quote_mailbox_name(mailbox)
    status, _ = imap.select(quoted, readonly=True)
    if status == "OK":
        return
    create_status, create_data = imap.create(quoted)
    if create_status != "OK":
        create_text = imap_response_text(create_data)
        text = create_text.lower()
        if "alreadyexists" not in text and "already exists" not in text:
            msg = f"Failed to CREATE mailbox {mailbox!r}: {create_status} {create_text}".strip()
            raise ConnectivityError(
                msg,
                code=ErrorCode.IMAP_OPERATION_FAILED,
                retryable=is_transient_imap_error(RuntimeError(msg)),
            )
        verify_status, verify_data = imap.select(quoted, readonly=True)
        if verify_status != "OK":
            msg = (
                f"Mailbox {mailbox!r} reported ALREADYEXISTS on CREATE but is not selectable "
                f"({verify_status} {imap_response_text(verify_data)})"
            )
            raise ConnectivityError(
                msg,
                code=ErrorCode.IMAP_OPERATION_FAILED,
                retryable=is_transient_imap_error(RuntimeError(msg)),
            )
    with contextlib.suppress(Exception):
        imap.subscribe(quoted)


def gmail_physical_mailboxes(mailboxes: Sequence[MailboxInfo]) -> list[MailboxInfo]:
    """Return Gmail mailboxes needed to cover all physical messages (`\\All`, `\\Junk`/`\\Spam`, `\\Trash`)."""
    all_mbs: list[MailboxInfo] = []
    extra_mbs: list[MailboxInfo] = []
    seen: set[str] = set()
    for mb in mailboxes:
        attrs_l = {a.casefold() for a in mb.attributes}
        if attrs_l & {"\\all", "\\allmail"}:
            if mb.name not in seen:
                seen.add(mb.name)
                all_mbs.append(mb)
        elif attrs_l & {"\\junk", "\\spam", "\\trash"} and mb.name not in seen:
            seen.add(mb.name)
            extra_mbs.append(mb)
    return [*all_mbs, *extra_mbs]


def fetch_gmail_unique_msgids_and_bytes(
    imap: ImapSession,
    mailboxes: Sequence[MailboxInfo],
    *,
    stop_event: object | None = None,
    batch_size: int = 200,
) -> tuple[set[str], int, int]:
    """Union unique Gmail `X-GM-MSGID`s and RFC822 byte sizes across `\\All`, `\\Junk`/`\\Spam`, and `\\Trash`.

    Returns `(seen_gmail_msgids, total_unique_messages, total_unique_bytes)`.
    """
    seen_gmids: set[str] = set()
    fallback_count = 0
    total_bytes = 0
    for mb in gmail_physical_mailboxes(mailboxes):
        is_set = getattr(stop_event, "is_set", None)
        if callable(is_set) and is_set():
            raise OperationCancelledError(f"Gmail physical scan cancelled at {mb.name!r}")
        uids, _ = fetch_all_uids_and_uidvalidity(imap, mb.name)
        for start in range(0, len(uids), batch_size):
            if callable(is_set) and is_set():
                raise OperationCancelledError(f"Gmail physical scan cancelled at {mb.name!r}")
            chunk = uids[start : start + batch_size]
            uid_set = ",".join(str(u) for u in chunk)
            status, data = imap.uid("fetch", uid_set, "(UID RFC822.SIZE X-GM-MSGID)")
            if status != "OK":
                msg = f"Batched UID FETCH failed in {mb.name!r} ({uid_set[:32]}): {status} {imap_response_text(data)}".strip()
                raise ConnectivityError(
                    msg,
                    code=ErrorCode.IMAP_OPERATION_FAILED,
                    retryable=is_transient_imap_error(RuntimeError(msg)),
                )
            for row in parse_batch_fetch_responses(data or []):
                if row.gmail_msgid:
                    if row.gmail_msgid in seen_gmids:
                        continue
                    seen_gmids.add(row.gmail_msgid)
                else:
                    fallback_count += 1
                total_bytes += int(row.rfc822_size or 0)
    return seen_gmids, len(seen_gmids) + fallback_count, total_bytes

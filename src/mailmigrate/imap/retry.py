"""Transient IMAP error classifier, exponential backoff, and non-blocking RateLimiter.

Fixes verified v1 bugs:
- No raw substring matching (`"rate"` in `"migrate"`, `"temporar"` in `"temporary file"`).
- Never retries fatal config, security, integrity, validation, reconciliation, or cancellation errors.
- `RateLimiter` releases its lock BEFORE sleeping so concurrent workers can check `stop_event`.
"""

from __future__ import annotations

import errno
import imaplib
import logging
import re
import socket
import ssl
import threading
import time
from collections.abc import Callable
from typing import TypeVar

from mailmigrate.errors import (
    ConfigError,
    ConnectivityError,
    ErrorCode,
    IntegrityGateError,
    MailMigrateError,
    OperationCancelledError,
    ReconciliationError,
    SecretError,
    SecurityError,
    ValidationError,
)
from mailmigrate.redaction import sanitize_log_text

T = TypeVar("T")

_NON_RETRYABLE_TYPES = (
    ConfigError,
    SecretError,
    SecurityError,
    IntegrityGateError,
    ReconciliationError,
    ValidationError,
    OperationCancelledError,
    ValueError,
    TypeError,
    KeyError,
)

_TRANSIENT_PATTERNS = re.compile(
    r"(?i)(?:"
    r"\btry\s+again\b|"
    r"\btemporarily\s+unavailable\b|"
    r"\btemporary\s+(?:error|failure|system)\b|"
    r"\brate[\s_-]*limit(?:ed|ing)?\b|"
    r"\bthrottl(?:ed|ing)\b|"
    r"\btoo\s+many\s+simultaneous\b|"
    r"\bserver\s+(?:busy|unavailable)\b|"
    r"\bconnection\s+(?:reset|closed|aborted|timed?\s*out)\b|"
    r"\btimed?\s*out\b|"
    r"\bover\s*quota\s+temporarily\b|"
    r"(?<!\w)\[unavailable\]"
    r")"
)


def _stop_requested(stop_event: object | None) -> bool:
    is_set = getattr(stop_event, "is_set", None)
    return bool(callable(is_set) and is_set())


_TRANSIENT_OS_ERRNOS: frozenset[int] = frozenset({104, 110, 111, 54, 60, 61, 32})
_NETWORK_OS_ERRNOS: frozenset[int] = _TRANSIENT_OS_ERRNOS | frozenset(
    getattr(errno, name)
    for name in (
        "ENETUNREACH",
        "EHOSTUNREACH",
        "ENETDOWN",
        "ENETRESET",
        "EHOSTDOWN",
        "ECONNABORTED",
        "ECONNREFUSED",
        "ECONNRESET",
        "ETIMEDOUT",
        "EPIPE",
    )
    if hasattr(errno, name)
)


def _is_network_imap_exc(exc: BaseException) -> bool:
    if isinstance(exc, (imaplib.IMAP4.error, TimeoutError, socket.timeout, ConnectionError, ssl.SSLError, socket.gaierror, socket.herror)):
        return True
    return isinstance(exc, OSError) and exc.errno in _NETWORK_OS_ERRNOS


def _format_exc_detail(exc: BaseException) -> str:
    raw_msg = sanitize_log_text(str(exc)).strip()
    return raw_msg or type(exc).__name__


def is_transient_imap_error(exc: BaseException) -> bool:
    """Strictly classify whether an IMAP failure is safe/appropriate to retry (inspecting wrapped __cause__)."""
    if isinstance(exc, _NON_RETRYABLE_TYPES):
        return False
    if getattr(exc, "retryable", True) is False:
        return False
    if isinstance(exc, (imaplib.IMAP4.abort, TimeoutError, socket.timeout, ConnectionError, ssl.SSLEOFError)):
        return True
    if isinstance(exc, OSError) and exc.errno in _TRANSIENT_OS_ERRNOS:
        return True
    if _TRANSIENT_PATTERNS.search(str(exc)):
        return True
    cause = exc.__cause__
    if cause is not None and cause is not exc:
        return is_transient_imap_error(cause)
    return False


def with_retry(
    fn: Callable[[], T],
    *,
    attempts: int = 5,
    label: str = "imap operation",
    stop_event: object | None = None,
    base_delay: float = 1.0,
    max_delay: float = 60.0,
) -> T:
    """Execute `fn()` with bounded exponential backoff on verified transient errors."""
    total = max(1, attempts)
    last_exc: BaseException | None = None
    for attempt in range(1, total + 1):
        if _stop_requested(stop_event):
            raise OperationCancelledError(f"{label}: stop requested before attempt {attempt}")
        try:
            return fn()
        except BaseException as exc:
            if isinstance(exc, OperationCancelledError) or _stop_requested(stop_event):
                raise OperationCancelledError(f"{label}: stop requested") from exc
            last_exc = exc
            if attempt >= total or not is_transient_imap_error(exc):
                if not isinstance(exc, MailMigrateError) and _is_network_imap_exc(exc):
                    raise ConnectivityError(
                        f"{label}: IMAP error: {_format_exc_detail(exc)}",
                        code=ErrorCode.IMAP_OPERATION_FAILED,
                        retryable=is_transient_imap_error(exc),
                        fix_hint="Check network stability and IMAP server health, then rerun to resume safely.",
                    ) from exc
                raise
            delay = min(max_delay, base_delay * (2.0 ** (attempt - 1)))
            logging.warning(
                "%s transient failure (attempt %d/%d): %s; retrying in %.1fs",
                label,
                attempt,
                total,
                _format_exc_detail(exc),
                delay,
            )
            wait = getattr(stop_event, "wait", None)
            if callable(wait):
                if wait(delay):
                    raise OperationCancelledError(f"{label}: stop requested during retry backoff") from None
            else:
                time.sleep(delay)
    assert last_exc is not None
    raise last_exc


class RateLimiter:
    """Thread-safe byte-rate limiter that NEVER holds its lock while sleeping."""

    def __init__(self, max_bytes_per_second: int = 0) -> None:
        self.max_bytes_per_second = max(0, int(max_bytes_per_second))
        self._next_slot = 0.0
        self._lock = threading.Lock()

    def wait_for(
        self,
        byte_count: int,
        *,
        stop_event: object | None = None,
        label: str = "rate limiter",
    ) -> None:
        if self.max_bytes_per_second <= 0 or byte_count <= 0:
            return
        if _stop_requested(stop_event):
            raise OperationCancelledError(f"{label}: stop requested")
        duration = byte_count / float(self.max_bytes_per_second)
        with self._lock:
            now = time.monotonic()
            scheduled = max(now, self._next_slot)
            self._next_slot = scheduled + duration
            delay = scheduled - now
        if delay > 0:
            wait = getattr(stop_event, "wait", None)
            if callable(wait):
                if wait(delay):
                    raise OperationCancelledError(f"{label}: stop requested during throttle wait")
            else:
                time.sleep(delay)
        if _stop_requested(stop_event):
            raise OperationCancelledError(f"{label}: stop requested")

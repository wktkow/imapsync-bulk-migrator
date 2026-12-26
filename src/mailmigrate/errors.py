"""Typed exit codes, error codes, structured diagnostics, and exception hierarchy."""

from __future__ import annotations

import dataclasses
import imaplib
import re
import ssl
from enum import Enum, IntEnum
from typing import Any

from mailmigrate.redaction import redact_text


class ExitCode(IntEnum):
    OK = 0
    INTERNAL_ERROR = 1
    USAGE_OR_CONFIG = 2
    CONNECTIVITY_OR_REMOTE = 3
    GATE_OR_VALIDATION = 4
    CANCELLED = 130


class ErrorCode(str, Enum):
    # Config & usage (exit 2)
    INVALID_ARGS = "INVALID_ARGS"
    CONFIG_NOT_FOUND = "CONFIG_NOT_FOUND"
    CONFIG_INVALID = "CONFIG_INVALID"
    SECRET_UNAVAILABLE = "SECRET_UNAVAILABLE"
    SECRET_UNSAFE = "SECRET_UNSAFE"
    PATH_UNSAFE = "PATH_UNSAFE"
    PATH_NOT_FOUND = "PATH_NOT_FOUND"
    DISK_SPACE_LOW = "DISK_SPACE_LOW"
    DEPENDENCY_MISSING = "DEPENDENCY_MISSING"
    GMAIL_VISIBILITY_UNVERIFIED = "GMAIL_VISIBILITY_UNVERIFIED"
    RESET_CONFIRM_REQUIRED = "RESET_CONFIRM_REQUIRED"

    # Connectivity & remote APIs (exit 3)
    IMAP_CONNECT_FAILED = "IMAP_CONNECT_FAILED"
    IMAP_AUTH_FAILED = "IMAP_AUTH_FAILED"
    IMAP_OPERATION_FAILED = "IMAP_OPERATION_FAILED"
    GMAIL_API_ERROR = "GMAIL_API_ERROR"
    WORKSPACE_API_ERROR = "WORKSPACE_API_ERROR"
    PANEL_API_ERROR = "PANEL_API_ERROR"
    AI_PROVIDER_ERROR = "AI_PROVIDER_ERROR"

    # Preflight, audit, integrity gate, routing, validation (exit 4)
    PREFLIGHT_FAILED = "PREFLIGHT_FAILED"
    ROUTING_CONFLICT = "ROUTING_CONFLICT"
    GMAIL_RECONCILIATION_CONFLICT = "GMAIL_RECONCILIATION_CONFLICT"
    ALIAS_CONFLICT = "ALIAS_CONFLICT"
    AUDIT_FAILED = "AUDIT_FAILED"
    INTEGRITY_GATE_BLOCKED = "INTEGRITY_GATE_BLOCKED"
    EMPTY_TARGET_BLOCKED = "EMPTY_TARGET_BLOCKED"
    PENDING_JOURNAL_BLOCKED = "PENDING_JOURNAL_BLOCKED"
    RESET_GATE_BLOCKED = "RESET_GATE_BLOCKED"
    VALIDATION_FAILED = "VALIDATION_FAILED"
    REPORT_WRITE_FAILED = "REPORT_WRITE_FAILED"
    LOCK_BUSY = "LOCK_BUSY"

    # Cancellation & internal (exit 130 / 1)
    CANCELLED = "CANCELLED"
    INTERNAL_ERROR = "INTERNAL_ERROR"


@dataclasses.dataclass(frozen=True)
class StructuredError:
    code: str
    category: str
    message: str
    path: str | None = None
    retryable: bool = False
    fix_hint: str | None = None
    docs_ref: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "code": self.code,
            "category": self.category,
            "message": redact_text(self.message),
            "retryable": self.retryable,
        }
        if self.path:
            payload["path"] = self.path
        if self.fix_hint:
            payload["fix_hint"] = redact_text(self.fix_hint)
        if self.docs_ref:
            payload["docs_ref"] = self.docs_ref
        return payload


class MailMigrateError(Exception):
    """Base error with machine-readable code, exit code, and fix hint."""

    exit_code: ExitCode = ExitCode.INTERNAL_ERROR
    default_code: ErrorCode = ErrorCode.INTERNAL_ERROR
    category: str = "internal"
    retryable: bool = False

    def __init__(
        self,
        message: str,
        *,
        code: ErrorCode | str | None = None,
        path: str | None = None,
        fix_hint: str | None = None,
        docs_ref: str | None = None,
        retryable: bool | None = None,
        details: list[str] | None = None,
        structured_errors: list[StructuredError] | None = None,
    ) -> None:
        safe_message = redact_text(message)
        super().__init__(safe_message)
        self.code = code.value if isinstance(code, ErrorCode) else str(code or self.default_code.value)
        self.path = path
        self.fix_hint = redact_text(fix_hint) if fix_hint else None
        self.docs_ref = docs_ref
        if retryable is not None:
            self.retryable = retryable
        self.details = [redact_text(item) for item in (details or [])]
        self.structured_errors: list[StructuredError] = list(structured_errors or [])
        self.workflow_report: dict[str, Any] | None = None

    def to_structured(self) -> StructuredError:
        return StructuredError(
            code=self.code,
            category=self.category,
            message=str(self),
            path=self.path,
            retryable=self.retryable,
            fix_hint=self.fix_hint,
            docs_ref=self.docs_ref,
        )


class ConfigError(MailMigrateError):
    exit_code = ExitCode.USAGE_OR_CONFIG
    default_code = ErrorCode.CONFIG_INVALID
    category = "config"


class SecretError(MailMigrateError):
    exit_code = ExitCode.USAGE_OR_CONFIG
    default_code = ErrorCode.SECRET_UNAVAILABLE
    category = "secret"


class SecurityError(MailMigrateError):
    exit_code = ExitCode.USAGE_OR_CONFIG
    default_code = ErrorCode.PATH_UNSAFE
    category = "security"


class ConnectivityError(MailMigrateError):
    exit_code = ExitCode.CONNECTIVITY_OR_REMOTE
    default_code = ErrorCode.IMAP_CONNECT_FAILED
    category = "connectivity"
    retryable = True


class RemoteApiError(MailMigrateError):
    exit_code = ExitCode.CONNECTIVITY_OR_REMOTE
    default_code = ErrorCode.GMAIL_API_ERROR
    category = "remote_api"

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        reasons: tuple[str, ...] = (),
        mutation_outcome_uncertain: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(message, **kwargs)
        self.status_code = status_code
        self.reasons = reasons
        self.mutation_outcome_uncertain = mutation_outcome_uncertain


class IntegrityGateError(MailMigrateError):
    exit_code = ExitCode.GATE_OR_VALIDATION
    default_code = ErrorCode.INTEGRITY_GATE_BLOCKED
    category = "integrity_gate"


class ReconciliationError(MailMigrateError):
    exit_code = ExitCode.GATE_OR_VALIDATION
    default_code = ErrorCode.GMAIL_RECONCILIATION_CONFLICT
    category = "reconciliation"


class ValidationError(MailMigrateError):
    exit_code = ExitCode.GATE_OR_VALIDATION
    default_code = ErrorCode.VALIDATION_FAILED
    category = "validation"


class OperationCancelledError(MailMigrateError):
    exit_code = ExitCode.CANCELLED
    default_code = ErrorCode.CANCELLED
    category = "cancelled"


_TRANSIENT_IMAP_TEXT_RE = re.compile(
    r"(?i)(?:\btry\s+again\b|\btemporarily\s+unavailable\b|\btemporary\s+(?:error|failure|system)\b|"
    r"\brate[\s_-]*limit(?:ed|ing)?\b|\bthrottl(?:ed|ing)?\b|\btoo\s+many\s+simultaneous\b|"
    r"\bserver\s+(?:busy|unavailable)\b|\bconnection\s+(?:reset|closed|aborted|timed?\s*out)\b|"
    r"\btimed?\s*out\b|\bover\s*quota\s+temporarily\b|(?<!\w)\[unavailable\])"
)


def error_to_structured(exc: BaseException) -> StructuredError:
    """Convert any exception into a redacted, machine-readable StructuredError."""
    if isinstance(exc, MailMigrateError):
        return exc.to_structured()
    if isinstance(exc, (imaplib.IMAP4.error, TimeoutError, ConnectionError, ssl.SSLError)):
        transient = isinstance(
            exc, (imaplib.IMAP4.abort, TimeoutError, ConnectionError, ssl.SSLEOFError)
        ) or bool(_TRANSIENT_IMAP_TEXT_RE.search(str(exc)))
        return StructuredError(
            code=ErrorCode.IMAP_OPERATION_FAILED.value,
            category="connectivity",
            message=f"{type(exc).__name__}: {redact_text(str(exc))}",
            retryable=transient,
            fix_hint="Check network stability and IMAP server health, then rerun to resume safely.",
        )
    return StructuredError(
        code=ErrorCode.INTERNAL_ERROR.value,
        category="internal",
        message=f"{type(exc).__name__}: {redact_text(str(exc))}",
        retryable=False,
        fix_hint="Inspect the log file and run `mailmigrate ai diagnose` for recovery steps.",
    )


def tag_exception_account(exc: BaseException, label: str, source_email: str = "") -> BaseException:
    """Ensure a `MailMigrateError` identifies the failing account when propagated from a worker."""
    if not isinstance(exc, MailMigrateError) or isinstance(exc, OperationCancelledError):
        return exc
    msg = str(exc)
    if label not in msg and (not source_email or source_email not in msg):
        exc.args = (f"{label}: {msg}",)
    if exc.structured_errors:
        exc.structured_errors = [
            se
            if (label in se.message or (source_email and source_email in se.message))
            else dataclasses.replace(se, message=f"{label}: {se.message}")
            for se in exc.structured_errors
        ]
    return exc

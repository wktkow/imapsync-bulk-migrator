"""Shared Google REST HTTP transport with safe retry semantics and secret redaction.

Fixes verified v1 bugs:
- Eliminates ~300 lines of duplicated HTTP/retry/error parsing between gmail_api and workspace_aliases.
- NEVER retries non-idempotent POST on HTTP 403 `backendError` (prevents duplicate Gmail filters).
- Marks HTTP 408 AND 5xx as `mutation_outcome_uncertain=True` so callers rediscover server state.
- Implements context-manager cleanup (`close()`).
"""

from __future__ import annotations

import email.utils
import random
import re
import time
from collections.abc import Callable, Mapping
from typing import Any

import requests

from mailmigrate.errors import ErrorCode, OperationCancelledError, RemoteApiError
from mailmigrate.redaction import redact_text

_SAFE_REASON_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$", flags=re.ASCII)
_SAFE_RETRY_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "DELETE"})
_RETRYABLE_STATUSES = frozenset({408, 429, 500, 502, 503, 504})
# Only pure rate-limit/quota 403 reasons (NOT backendError!) are safe to retry on GET/idempotent ops.
_RATE_LIMIT_REASONS = frozenset(
    {
        "ratelimitexceeded",
        "rate_limit_exceeded",
        "userratelimitexceeded",
        "user_rate_limit_exceeded",
        "quotaexceeded",
        "quota_exceeded",
        "resource_exhausted",
    }
)


def _stop_requested(stop_event: object | None) -> bool:
    is_set = getattr(stop_event, "is_set", None)
    return bool(callable(is_set) and is_set())


def _extract_google_reasons(response: Any) -> tuple[str, ...]:
    reasons: list[str] = []
    try:
        body = response.json()
    except Exception:
        return ()
    if not isinstance(body, Mapping):
        return ()
    err = body.get("error")
    if isinstance(err, Mapping):
        status = err.get("status")
        if isinstance(status, str) and _SAFE_REASON_RE.fullmatch(status):
            reasons.append(status)
        errors_list = err.get("errors")
        if isinstance(errors_list, list):
            for item in errors_list:
                if isinstance(item, Mapping):
                    reason = item.get("reason")
                    if isinstance(reason, str) and _SAFE_REASON_RE.fullmatch(reason) and reason not in reasons:
                        reasons.append(reason)
    return tuple(reasons)


def _retry_after_seconds(response: Any) -> float | None:
    headers = getattr(response, "headers", None) or {}
    raw = headers.get("Retry-After") or headers.get("retry-after")
    if not raw:
        return None
    text = str(raw).strip()
    try:
        return max(0.0, min(60.0, float(text)))
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(text)
        return max(0.0, min(60.0, dt.timestamp() - time.time()))
    except Exception:
        return None


class GoogleHttpClient:
    """Reusable, cancellable Google REST client with safe idempotency & redaction."""

    def __init__(
        self,
        *,
        base_url: str,
        token_provider: Callable[[], str],
        api_name: str,
        error_code: ErrorCode = ErrorCode.GMAIL_API_ERROR,
        scope_hint: str = "",
        timeout_sec: float = 20.0,
        retry_max_attempts: int = 5,
        session: Any | None = None,
        stop_event: object | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._token_provider = token_provider
        self.api_name = api_name
        self.error_code = error_code
        self.scope_hint = scope_hint
        self.timeout_sec = float(timeout_sec)
        self.retry_max_attempts = max(1, int(retry_max_attempts))
        self._owns_session = session is None
        self._session = session if session is not None else requests.Session()
        self._stop_event = stop_event

    def close(self) -> None:
        if self._owns_session and hasattr(self._session, "close"):
            self._session.close()

    def __enter__(self) -> GoogleHttpClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _sleep(self, delay: float) -> None:
        if delay <= 0:
            return
        wait = getattr(self._stop_event, "wait", None)
        if callable(wait):
            if wait(delay):
                raise OperationCancelledError(f"{self.api_name}: stop requested during retry wait")
        else:
            time.sleep(delay)

    def request_json(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        json_body: Mapping[str, Any] | None = None,
        allow_404: bool = False,
    ) -> Any:
        verb = method.upper()
        url = f"{self.base_url}/{path.lstrip('/')}"
        is_safe_method = verb in _SAFE_RETRY_METHODS

        for attempt in range(1, self.retry_max_attempts + 1):
            if _stop_requested(self._stop_event):
                raise OperationCancelledError(f"{self.api_name} {verb} {path}: stop requested")

            token = self._token_provider()
            headers = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            }
            try:
                resp = self._session.request(
                    verb,
                    url,
                    headers=headers,
                    params=dict(params) if params else None,
                    json=dict(json_body) if json_body is not None else None,
                    timeout=self.timeout_sec,
                    allow_redirects=False,
                )
            except requests.RequestException as exc:
                if _stop_requested(self._stop_event):
                    raise OperationCancelledError(f"{self.api_name}: stop requested") from exc
                if is_safe_method and attempt < self.retry_max_attempts:
                    self._sleep(min(30.0, (2.0 ** (attempt - 1)) * random.uniform(0.8, 1.2)))
                    continue
                raise RemoteApiError(
                    f"{self.api_name} {verb} failed: {type(exc).__name__}",
                    code=self.error_code,
                    retryable=is_safe_method,
                    mutation_outcome_uncertain=not is_safe_method,
                ) from exc

            status = int(getattr(resp, "status_code", 0))
            if 200 <= status < 300:
                if status == 204 or not getattr(resp, "content", b""):
                    return {}
                try:
                    return resp.json()
                except Exception as exc:
                    raise RemoteApiError(
                        f"{self.api_name} {verb} returned invalid JSON",
                        code=self.error_code,
                        status_code=status,
                        mutation_outcome_uncertain=not is_safe_method,
                    ) from exc

            if allow_404 and status == 404:
                return None

            reasons = _extract_google_reasons(resp)
            reasons_low = {r.lower() for r in reasons}
            is_rate_limited = status == 429 or (status == 403 and bool(reasons_low & _RATE_LIMIT_REASONS))
            # Fix v1 bug: POST is NEVER retried on 403 backendError or 5xx/408 (mutation state uncertain!).
            can_retry = (
                attempt < self.retry_max_attempts
                and (
                    (is_safe_method and (status in _RETRYABLE_STATUSES or is_rate_limited))
                    or (not is_safe_method and status == 429)
                )
            )
            if can_retry:
                delay = _retry_after_seconds(resp)
                if delay is None:
                    delay = min(30.0, (2.0 ** (attempt - 1)) * random.uniform(0.8, 1.2))
                self._sleep(delay)
                continue

            # Fix v1 bug: HTTP 408 AND 5xx both mean mutation outcome is uncertain!
            uncertain = (not is_safe_method) and (status == 408 or status >= 500)
            reason_suffix = f" ({', '.join(reasons)})" if reasons else ""
            fix_hint = None
            if is_rate_limited:
                fix_hint = "Google API rate/quota limit reached; wait briefly and rerun to resume safely."
            elif status in {401, 403} and self.scope_hint:
                fix_hint = f"Verify OAuth bearer token validity and required scope(s): {self.scope_hint}"
            raise RemoteApiError(
                redact_text(f"{self.api_name} {verb} {path} failed: HTTP {status}{reason_suffix}"),
                code=self.error_code,
                status_code=status,
                reasons=reasons,
                retryable=status in _RETRYABLE_STATUSES or is_rate_limited,
                mutation_outcome_uncertain=uncertain,
                fix_hint=fix_hint,
            )

        raise RemoteApiError(f"{self.api_name} {verb} {path} exhausted retries", code=self.error_code)

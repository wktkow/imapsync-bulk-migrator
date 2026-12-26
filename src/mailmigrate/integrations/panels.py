"""Unified DirectAdmin & cPanel clients, mailbox provisioner/reset, and non-interactive indexer.

Fixes verified v1 bugs:
- Eliminates duplicate DirectAdminClient, twin da_ensure.py/cpanel_ensure.py, and sibling script imports.
- cPanel mutating UAPI calls (`add_pop`, `delete_pop`) use HTTP POST form bodies instead of GET query strings
  (eliminating plaintext password leaks in server/proxy access logs!).
- Thread-safe per-call `requests.Session` (no shared non-thread-safe session across parallel workers).
- Case-insensitive local-part checks and cached per-domain listings (O(D) instead of O(N) API calls).
- Uniform secret redaction on all panel API errors.
- Supports non-interactive `--domains` / `--all` indexing and outputs clean v2 YAML (or legacy JSON).
"""

from __future__ import annotations

import logging
import re
import urllib.parse
from collections.abc import Sequence
from typing import Any, Protocol

import requests

from mailmigrate.config.models import AccountConfig, MigrationConfig, PanelConfig
from mailmigrate.email_utils import validate_panel_base_url, validate_panel_username
from mailmigrate.errors import ConfigError, ErrorCode, OperationCancelledError, RemoteApiError
from mailmigrate.redaction import redact_text, sanitize_log_text

_EXISTS_RE = re.compile(r"\b(already exists?|exists? already|account exists?|user exists?)\b", flags=re.IGNORECASE)
_NOT_FOUND_RE = re.compile(r"\b(not exist|does not exist|doesn't exist|not found|no such)\b", flags=re.IGNORECASE)


def _stop_requested(stop_event: object | None) -> bool:
    is_set = getattr(stop_event, "is_set", None)
    return bool(callable(is_set) and is_set())


class PanelClient(Protocol):
    panel_name: str

    def list_domains(self) -> list[str]: ...
    def list_mailboxes(self, domain: str) -> list[str]: ...
    def create_mailbox(self, domain: str, local_part: str, password: str, quota_mb: int = 0, *, allow_existing: bool = True) -> None: ...
    def delete_mailbox(self, domain: str, local_part: str) -> None: ...


class DirectAdminClient:
    """Thread-safe DirectAdmin CMD_API client."""

    panel_name = "directadmin"

    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        *,
        verify_ssl: bool = True,
        timeout_sec: float = 20.0,
    ) -> None:
        self.base_url = validate_panel_base_url(base_url, label="DirectAdmin")
        self.username = validate_panel_username(username, label="DirectAdmin username")
        self._password = password
        self.verify_ssl = verify_ssl
        self.timeout_sec = float(timeout_sec)

    def _request(self, method: str, path: str, *, params: dict[str, str] | None = None, data: dict[str, str] | None = None) -> tuple[Any | None, dict[str, list[str]] | None]:
        url = f"{self.base_url}/{path.lstrip('/')}"
        with requests.Session() as session:
            session.auth = (self.username, self._password)
            session.verify = self.verify_ssl
            try:
                resp = session.request(
                    method,
                    url,
                    params=params,
                    data=data,
                    timeout=self.timeout_sec,
                    allow_redirects=False,
                )
                if 300 <= resp.status_code < 400:
                    raise RemoteApiError(
                        f"DirectAdmin API rejected redirect (HTTP {resp.status_code})",
                        code=ErrorCode.PANEL_API_ERROR,
                        status_code=resp.status_code,
                    )
                resp.raise_for_status()
            except RemoteApiError:
                raise
            except Exception as exc:
                status = getattr(getattr(exc, "response", None), "status_code", None)
                detail = f"HTTP {status}" if isinstance(status, int) else type(exc).__name__
                raise RemoteApiError(
                    redact_text(f"DirectAdmin {path} request failed: {detail}"),
                    code=ErrorCode.PANEL_API_ERROR,
                    status_code=status if isinstance(status, int) else None,
                ) from None

        ctype = resp.headers.get("Content-Type", "").lower()
        text = resp.text.strip()
        if "json" in ctype or text.startswith("{") or text.startswith("["):
            try:
                return resp.json(), None
            except Exception:
                pass
        return None, urllib.parse.parse_qs(text, keep_blank_values=True, strict_parsing=False)

    @staticmethod
    def _kv_one(kv: dict[str, list[str]], key: str) -> str | None:
        vals = kv.get(key)
        return vals[0] if vals else None

    @staticmethod
    def _is_no_error(raw: Any) -> bool:
        return raw is None or str(raw).strip().lower() in {"", "0", "false"}

    @staticmethod
    def _has_truthy_success(json_obj: dict[str, Any], *, err_is_failure: bool) -> bool:
        if err_is_failure:
            return False
        raw = json_obj.get("success")
        if raw is None or raw is False:
            return False
        s = str(raw).strip()
        return bool(s) and s.lower() not in {"0", "false"}

    @staticmethod
    def _extract_json_message(json_obj: dict[str, Any], *, err_is_failure: bool) -> str:
        parts: list[str] = []
        for k in ("text", "message", "details", "result"):
            val = json_obj.get(k)
            if val is not None and str(val).strip():
                s = str(val).strip()
                if s not in parts:
                    parts.append(s)
        if err_is_failure and "error" in json_obj:
            err_s = str(json_obj["error"]).strip()
            if err_s and err_s.lower() not in {"1", "true"} and err_s not in parts:
                parts.append(err_s)
        return " — ".join(parts)

    def list_domains(self) -> list[str]:
        json_obj, kv = self._request("GET", "CMD_API_SHOW_DOMAINS", params={"json": "yes"})
        if isinstance(json_obj, list):
            return sorted({str(d).strip().lower() for d in json_obj if str(d).strip()})
        if isinstance(json_obj, dict):
            if not json_obj:
                return []
            if "error" in json_obj and not self._is_no_error(json_obj["error"]):
                raise RemoteApiError(
                    sanitize_log_text(self._extract_json_message(json_obj, err_is_failure=True) or "DirectAdmin error"),
                    code=ErrorCode.PANEL_API_ERROR,
                )
            for key in ("list", "domains"):
                if key in json_obj and json_obj[key] is not None and not isinstance(json_obj[key], list):
                    raise RemoteApiError(
                        f"Malformed DirectAdmin domain list field {key!r} (expected list)",
                        code=ErrorCode.PANEL_API_ERROR,
                    )
            for key in ("list", "domains"):
                if isinstance(json_obj.get(key), list):
                    return sorted({str(d).strip().lower() for d in json_obj[key] if str(d).strip()})
            if "error" in json_obj:
                return []
        if kv is not None:
            if not kv:
                return []
            err = self._kv_one(kv, "error")
            if err is not None and not self._is_no_error(err):
                raise RemoteApiError(
                    sanitize_log_text(self._kv_one(kv, "text") or self._kv_one(kv, "details") or "DirectAdmin error"),
                    code=ErrorCode.PANEL_API_ERROR,
                )
            items = kv.get("list[]") or kv.get("list")
            if items is not None:
                return sorted({str(d).strip().lower() for d in items if str(d).strip()})
            if "error" in kv:
                return []
        raise RemoteApiError("Unable to parse DirectAdmin domain list response", code=ErrorCode.PANEL_API_ERROR)

    def list_mailboxes(self, domain: str) -> list[str]:
        json_obj, kv = self._request("GET", "CMD_API_POP", params={"domain": domain, "action": "list", "json": "yes"})
        if isinstance(json_obj, list):
            return [str(u).strip() for u in json_obj if str(u).strip()]
        if isinstance(json_obj, dict):
            if not json_obj:
                return []
            if "error" in json_obj and not self._is_no_error(json_obj["error"]):
                raise RemoteApiError(
                    sanitize_log_text(self._extract_json_message(json_obj, err_is_failure=True) or "DirectAdmin error"),
                    code=ErrorCode.PANEL_API_ERROR,
                )
            for key in ("list", "users"):
                if key in json_obj and json_obj[key] is not None and not isinstance(json_obj[key], list):
                    raise RemoteApiError(
                        f"Malformed DirectAdmin mailbox list field {key!r} for {domain} (expected list)",
                        code=ErrorCode.PANEL_API_ERROR,
                    )
            for key in ("list", "users"):
                if isinstance(json_obj.get(key), list):
                    return [str(u).strip() for u in json_obj[key] if str(u).strip()]
            dyn = [
                v.strip()
                for k, v in json_obj.items()
                if isinstance(k, str) and k.startswith("list") and isinstance(v, str) and v.strip()
            ]
            if dyn or "error" in json_obj:
                return dyn
        if kv is not None:
            if not kv:
                return []
            err = self._kv_one(kv, "error")
            if err is not None and not self._is_no_error(err):
                raise RemoteApiError(
                    sanitize_log_text(self._kv_one(kv, "text") or self._kv_one(kv, "details") or "DirectAdmin error"),
                    code=ErrorCode.PANEL_API_ERROR,
                )
            items = kv.get("list[]") or kv.get("list") or kv.get("users[]") or kv.get("users")
            if items is not None:
                return [str(u).strip() for u in items if str(u).strip()]
            if "error" in kv:
                return []
        raise RemoteApiError(f"Unable to parse DirectAdmin mailbox list for {domain}", code=ErrorCode.PANEL_API_ERROR)

    def create_mailbox(self, domain: str, local_part: str, password: str, quota_mb: int = 0, *, allow_existing: bool = True) -> None:
        json_obj, kv = self._request(
            "POST",
            "CMD_API_POP",
            data={
                "action": "create",
                "domain": domain,
                "user": local_part,
                "passwd": password,
                "passwd2": password,
                "quota": str(max(0, int(quota_mb))),
                "json": "yes",
            },
        )
        ok = False
        msg = ""
        if isinstance(json_obj, dict):
            has_err = "error" in json_obj
            err_is_ok = has_err and self._is_no_error(json_obj["error"])
            err_is_failure = has_err and not err_is_ok
            has_success = self._has_truthy_success(json_obj, err_is_failure=err_is_failure)
            ok = err_is_ok or has_success
            msg = self._extract_json_message(json_obj, err_is_failure=err_is_failure)
        elif kv is not None:
            err = self._kv_one(kv, "error")
            ok = err is not None and self._is_no_error(err)
            msg = " — ".join(
                v.strip()
                for k in ("text", "message", "details", "result")
                if (v := self._kv_one(kv, k)) and v.strip()
            )
        if ok or (allow_existing and msg and _EXISTS_RE.search(msg)):
            return
        raise RemoteApiError(
            sanitize_log_text(msg or f"DirectAdmin create_mailbox failed for {local_part}@{domain}"),
            code=ErrorCode.PANEL_API_ERROR,
        )

    def delete_mailbox(self, domain: str, local_part: str) -> None:
        json_obj, kv = self._request(
            "POST",
            "CMD_API_POP",
            data={"action": "delete", "domain": domain, "user": local_part, "json": "yes"},
        )
        ok = False
        msg = ""
        if isinstance(json_obj, dict):
            has_err = "error" in json_obj
            err_is_ok = has_err and self._is_no_error(json_obj["error"])
            err_is_failure = has_err and not err_is_ok
            has_success = self._has_truthy_success(json_obj, err_is_failure=err_is_failure)
            ok = err_is_ok or has_success
            msg = self._extract_json_message(json_obj, err_is_failure=err_is_failure)
        elif kv is not None:
            err = self._kv_one(kv, "error")
            ok = err is not None and self._is_no_error(err)
            msg = " — ".join(
                v.strip()
                for k in ("text", "message", "details", "result")
                if (v := self._kv_one(kv, k)) and v.strip()
            )
        if ok or (msg and _NOT_FOUND_RE.search(msg)):
            return
        raise RemoteApiError(
            sanitize_log_text(msg or f"DirectAdmin delete_mailbox failed for {local_part}@{domain}"),
            code=ErrorCode.PANEL_API_ERROR,
        )


class CPanelClient:
    """Thread-safe cPanel UAPI client using HTTP POST for mutating calls (never leaking passwords in GET URLs)."""

    panel_name = "cpanel"

    def __init__(
        self,
        base_url: str,
        username: str,
        *,
        password: str | None = None,
        token: str | None = None,
        verify_ssl: bool = True,
        timeout_sec: float = 20.0,
    ) -> None:
        self.base_url = validate_panel_base_url(base_url, label="cPanel")
        if bool(password) == bool(token):
            raise ConfigError("cPanel client requires exactly one of password or token")
        self.username = validate_panel_username(username, label="cPanel username")
        self._password = password
        self._token = token
        self.verify_ssl = verify_ssl
        self.timeout_sec = float(timeout_sec)

    def _call(self, module: str, function: str, *, method: str = "GET", params: dict[str, Any] | None = None) -> Any:
        url = f"{self.base_url}/execute/{module}/{function}"
        with requests.Session() as session:
            if self._token:
                session.headers.update({"Authorization": f"cpanel {self.username}:{self._token}"})
            else:
                assert self._password is not None
                session.auth = (self.username, self._password)
            session.verify = self.verify_ssl
            try:
                if method == "POST":
                    resp = session.post(url, data=dict(params or {}), timeout=self.timeout_sec, allow_redirects=False)
                else:
                    resp = session.get(url, params=dict(params or {}), timeout=self.timeout_sec, allow_redirects=False)
                if 300 <= resp.status_code < 400:
                    raise RemoteApiError(
                        f"cPanel UAPI rejected redirect (HTTP {resp.status_code})",
                        code=ErrorCode.PANEL_API_ERROR,
                        status_code=resp.status_code,
                    )
                resp.raise_for_status()
            except RemoteApiError:
                raise
            except Exception as exc:
                status = getattr(getattr(exc, "response", None), "status_code", None)
                detail = f"HTTP {status}" if isinstance(status, int) else type(exc).__name__
                raise RemoteApiError(
                    redact_text(f"cPanel UAPI {module}/{function} failed: {detail}"),
                    code=ErrorCode.PANEL_API_ERROR,
                    status_code=status if isinstance(status, int) else None,
                ) from None
        try:
            payload = resp.json()
        except Exception as exc:
            raise RemoteApiError("Unable to parse cPanel UAPI JSON response", code=ErrorCode.PANEL_API_ERROR) from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("result"), dict):
            raise RemoteApiError("Invalid cPanel UAPI response shape", code=ErrorCode.PANEL_API_ERROR)
        result = payload["result"]
        raw_status = result.get("status")
        try:
            status_val = int(raw_status) if raw_status is not None and not isinstance(raw_status, bool) else (1 if raw_status is True else 0)
        except (ValueError, TypeError):
            status_val = 0
        if status_val != 1:
            msgs: list[str] = []
            for k in ("errors", "messages", "warnings"):
                raw = result.get(k)
                if isinstance(raw, list):
                    msgs.extend(str(i) for i in raw if i)
                elif raw:
                    msgs.append(str(raw))
            raise RemoteApiError(
                sanitize_log_text("; ".join(msgs) or f"cPanel UAPI {module}/{function} returned error"),
                code=ErrorCode.PANEL_API_ERROR,
            )
        return result.get("data")

    @staticmethod
    def _extract_email(entry: Any) -> str:
        if isinstance(entry, str) and "@" in entry:
            return entry.strip()
        if isinstance(entry, dict):
            user = entry.get("email_user") or entry.get("user")
            domain = entry.get("domain")
            if isinstance(user, str) and isinstance(domain, str) and user.strip() and domain.strip():
                return f"{user.strip()}@{domain.strip()}"
            for k in ("email", "login", "address"):
                val = entry.get(k)
                if isinstance(val, str) and "@" in val:
                    return val.strip()
        return ""

    def list_all_emails(self) -> list[str]:
        data = self._call("Email", "list_pops", method="GET", params={"skip_main": 1})
        if not isinstance(data, list):
            raise RemoteApiError("Invalid cPanel list_pops response", code=ErrorCode.PANEL_API_ERROR)
        seen: set[str] = set()
        emails: list[str] = []
        for entry in data:
            em = self._extract_email(entry)
            if em and em.casefold() not in seen:
                seen.add(em.casefold())
                emails.append(em)
        return sorted(emails, key=str.casefold)

    def list_domains(self) -> list[str]:
        return sorted({em.split("@", 1)[1].lower() for em in self.list_all_emails()})

    def list_mailboxes(self, domain: str) -> list[str]:
        dom_l = domain.lower()
        return [
            em.split("@", 1)[0]
            for em in self.list_all_emails()
            if em.split("@", 1)[1].lower() == dom_l
        ]

    def create_mailbox(self, domain: str, local_part: str, password: str, quota_mb: int = 0, *, allow_existing: bool = True) -> None:
        try:
            # HTTP POST keeps mailbox password out of URL query strings & access logs!
            self._call(
                "Email",
                "add_pop",
                method="POST",
                params={
                    "email": local_part,
                    "domain": domain,
                    "password": password,
                    "quota": str(max(0, int(quota_mb))),
                    "skip_update_db": 1,
                },
            )
        except RemoteApiError as exc:
            if allow_existing and _EXISTS_RE.search(str(exc)):
                return
            raise

    def delete_mailbox(self, domain: str, local_part: str) -> None:
        try:
            self._call(
                "Email",
                "delete_pop",
                method="POST",
                params={"email": f"{local_part}@{domain}", "domain": domain},
            )
        except RemoteApiError as exc:
            if _NOT_FOUND_RE.search(str(exc)):
                return
            raise


def build_panel_client(panel: PanelConfig) -> PanelClient:
    secret = panel.auth.resolve_secret(label=f"{panel.panel_type} panel credential")
    if panel.panel_type == "directadmin":
        return DirectAdminClient(
            panel.url,
            panel.username,
            secret,
            verify_ssl=panel.verify_ssl,
            timeout_sec=panel.timeout_sec,
        )
    return CPanelClient(
        panel.url,
        panel.username,
        password=None if panel.use_token else secret,
        token=secret if panel.use_token else None,
        verify_ssl=panel.verify_ssl,
        timeout_sec=panel.timeout_sec,
    )


def _split_local_domain(email: str) -> tuple[str, str]:
    cleaned = email.strip()
    if cleaned.count("@") != 1 or any(ch.isspace() for ch in cleaned):
        raise ConfigError(f"Panel provisioning requires local@domain email address; got {email!r}")
    local, domain = cleaned.split("@", 1)
    if not local or not domain:
        raise ConfigError(f"Panel provisioning requires local@domain email address; got {email!r}")
    return local, domain.lower()


def provision_accounts_panel(
    config: MigrationConfig,
    client: PanelClient,
    *,
    accounts: Sequence[AccountConfig] | None = None,
    quota_mb: int = 0,
    dry_run: bool = False,
    stop_event: object | None = None,
) -> dict[str, list[str]]:
    """Create missing target mailboxes via DirectAdmin or cPanel (O(D) listings, case-insensitive check)."""
    targets = list(config.accounts if accounts is None else accounts)
    by_domain: dict[str, list[tuple[AccountConfig, str]]] = {}
    for acct in targets:
        local, domain = _split_local_domain(acct.target_email)
        by_domain.setdefault(domain, []).append((acct, local))

    created: list[str] = []
    existing: list[str] = []
    seen_targets: set[tuple[str, str]] = set()
    for domain, items in sorted(by_domain.items()):
        if _stop_requested(stop_event):
            raise OperationCancelledError("panel provisioning cancelled")
        existing_fold = {u.split("@", 1)[0].casefold() for u in client.list_mailboxes(domain)}
        for acct, local in items:
            if _stop_requested(stop_event):
                raise OperationCancelledError("panel provisioning cancelled")
            tkey = (domain.lower(), local.casefold())
            if tkey in seen_targets:
                continue
            seen_targets.add(tkey)
            if local.casefold() in existing_fold:
                existing.append(acct.target_email)
                continue
            if dry_run:
                existing_fold.add(local.casefold())
                created.append(acct.target_email)
                continue
            _, tgt_auth = config.effective_auth(acct, role="target")
            pw = tgt_auth.resolve_secret(label=f"target mailbox password ({acct.target_email})")
            client.create_mailbox(domain, local, pw, quota_mb=quota_mb, allow_existing=True)
            existing_fold.add(local.casefold())
            created.append(acct.target_email)
            logging.info("[%s] created mailbox %s", client.panel_name, acct.target_email)
    return {"created": created, "existing": existing}


def reset_accounts_panel(
    config: MigrationConfig,
    client: PanelClient,
    *,
    accounts: Sequence[AccountConfig] | None = None,
    quota_mb: int = 0,
    dry_run: bool = False,
    stop_event: object | None = None,
) -> dict[str, list[str]]:
    """Destructively delete and recreate target mailboxes via DirectAdmin or cPanel."""
    targets = list(config.accounts if accounts is None else accounts)
    reset_list: list[str] = []
    seen_targets: set[tuple[str, str]] = set()
    checked_domains: set[str] = set()
    for acct in targets:
        if _stop_requested(stop_event):
            raise OperationCancelledError("panel reset cancelled")
        local, domain = _split_local_domain(acct.target_email)
        tkey = (domain.lower(), local.casefold())
        if tkey in seen_targets:
            continue
        seen_targets.add(tkey)
        if dry_run:
            # Verify panel connectivity once per unique domain on dry run
            if domain.lower() not in checked_domains:
                client.list_mailboxes(domain)
                checked_domains.add(domain.lower())
            reset_list.append(acct.target_email)
            continue
        _, tgt_auth = config.effective_auth(acct, role="target")
        pw = tgt_auth.resolve_secret(label=f"target mailbox password ({acct.target_email})")
        client.delete_mailbox(domain, local)
        client.create_mailbox(domain, local, pw, quota_mb=quota_mb, allow_existing=False)
        reset_list.append(acct.target_email)
        logging.info("[%s] reset mailbox %s", client.panel_name, acct.target_email)
    return {"reset": reset_list}


def index_panel_accounts(
    client: PanelClient,
    *,
    domains: Sequence[str] | None = None,
    select_all: bool = False,
) -> tuple[list[str], list[str]]:
    """Discover domains and all email accounts from DirectAdmin or cPanel (100% non-interactive ready)."""
    available = client.list_domains()
    if not available:
        return [], []
    if domains:
        wanted = {d.strip().lower() for d in domains if d.strip()}
        missing = sorted(wanted - set(available))
        if missing:
            raise ConfigError(
                f"Requested domain(s) not found on {client.panel_name}: {', '.join(missing)}",
                fix_hint=f"Available domains: {', '.join(available)}",
            )
        selected = sorted(wanted)
    elif select_all:
        selected = available
    else:
        selected = available

    emails_seen: set[str] = set()
    emails: list[str] = []
    for domain in selected:
        for local in client.list_mailboxes(domain):
            addr = f"{local}@{domain}" if "@" not in local else local
            if addr.casefold() not in emails_seen:
                emails_seen.add(addr.casefold())
                emails.append(addr)
    emails.sort(key=str.casefold)
    return selected, emails

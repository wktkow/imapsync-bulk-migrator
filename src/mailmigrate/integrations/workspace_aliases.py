"""Google Workspace Directory v1 create-only user-alias planner, provisioner, and verifier.

Fixes verified v1 bugs:
- Shares `GoogleHttpClient` (no duplicate retry/backoff/error parsing).
- Uses unified `OperationCancelledError` (no cancellation-proxy mismatch).
- Does NOT run redundant N-alias rediscovery on deterministic 401/403 write failures (preserves clear auth/scope error).
"""

from __future__ import annotations

import dataclasses
import json
import urllib.parse
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from mailmigrate.config.models import MigrationConfig
from mailmigrate.email_utils import canonical_email, canonical_hostname
from mailmigrate.errors import (
    ConfigError,
    ErrorCode,
    OperationCancelledError,
    ReconciliationError,
    RemoteApiError,
    SecretError,
)
from mailmigrate.fs_safe import (
    MAX_SECRET_FILE_BYTES,
    assert_no_symlink,
    atomic_create_once_json,
    canonical_json_sha256,
    read_private_file_bytes,
)
from mailmigrate.integrations.http_google import GoogleHttpClient
from mailmigrate.redaction import redact_text
from mailmigrate.secrets import resolve_secret_spec
from mailmigrate.storage.layout import StagingLayout, validate_workspace_alias_plan_entries

DIRECTORY_API_BASE_URL = "https://admin.googleapis.com/admin/directory/v1"
MAX_WORKSPACE_USER_ALIASES = 30
WORKSPACE_DIRECTORY_SCOPES = (
    "https://www.googleapis.com/auth/admin.directory.user.alias",
    "https://www.googleapis.com/auth/admin.directory.user.readonly",
    "https://www.googleapis.com/auth/admin.directory.group.readonly",
    "https://www.googleapis.com/auth/admin.directory.domain.readonly",
)


@dataclasses.dataclass(frozen=True)
class AliasPlanEntry:
    alias: str
    action: str  # create | reuse | conflict
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"alias": self.alias, "action": self.action}
        if self.reason:
            payload["reason"] = self.reason
        return payload


@dataclasses.dataclass(frozen=True)
class WorkspaceAliasPlan:
    target_user: str
    requested_aliases: tuple[str, ...]
    existing_user_aliases: tuple[str, ...]
    entries: tuple[AliasPlanEntry, ...]
    conflicts: tuple[str, ...]
    intent_sha256: str
    plan_sha256: str

    @property
    def ok(self) -> bool:
        return not self.conflicts

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 2,
            "ok": self.ok,
            "target_user": self.target_user,
            "requested_aliases": list(self.requested_aliases),
            "existing_user_aliases": list(self.existing_user_aliases),
            "entries": [e.to_dict() for e in self.entries],
            "conflicts": list(self.conflicts),
            "intent_sha256": self.intent_sha256,
            "plan_sha256": self.plan_sha256,
        }


@dataclasses.dataclass(frozen=True)
class WorkspaceAliasProvisionResult:
    created: tuple[str, ...]
    reused: tuple[str, ...]
    verified: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "created": list(self.created),
            "reused": list(self.reused),
            "verified": self.verified,
        }


class WorkspaceDirectoryClient:
    """Google Workspace Admin SDK Directory API client (create-only alias operations)."""

    def __init__(
        self,
        *,
        token_provider: Any,
        base_url: str = DIRECTORY_API_BASE_URL,
        timeout_sec: float = 20.0,
        retry_max_attempts: int = 5,
        session: Any | None = None,
        auth_session: Any | None = None,
        stop_event: object | None = None,
    ) -> None:
        self._auth_session = auth_session
        self._http = GoogleHttpClient(
            base_url=base_url,
            token_provider=token_provider,
            api_name="Workspace Directory API",
            error_code=ErrorCode.WORKSPACE_API_ERROR,
            scope_hint=", ".join(WORKSPACE_DIRECTORY_SCOPES),
            timeout_sec=timeout_sec,
            retry_max_attempts=retry_max_attempts,
            session=session,
            stop_event=stop_event,
        )

    def close(self) -> None:
        try:
            self._http.close()
        finally:
            if self._auth_session is not None:
                self._auth_session.close()
                self._auth_session = None

    def __enter__(self) -> WorkspaceDirectoryClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def get_user(self, user_key: str) -> dict[str, Any] | None:
        enc = urllib.parse.quote(user_key, safe="")
        data = self._http.request_json("GET", f"users/{enc}", allow_404=True)
        if data is None:
            return None
        if not isinstance(data, Mapping):
            raise RemoteApiError(
                f"Google Workspace Directory API get_user returned unexpected non-object response ({type(data).__name__})",
                code=ErrorCode.WORKSPACE_API_ERROR,
            )
        return dict(data)

    def list_user_aliases(self, user_key: str) -> list[str]:
        enc = urllib.parse.quote(user_key, safe="")
        data = self._http.request_json("GET", f"users/{enc}/aliases")
        if not isinstance(data, Mapping):
            raise RemoteApiError(
                f"Google Workspace Directory API list_user_aliases returned unexpected non-object response ({type(data).__name__})",
                code=ErrorCode.WORKSPACE_API_ERROR,
            )
        raw_val = data.get("aliases")
        if raw_val is not None and not isinstance(raw_val, list):
            raise RemoteApiError(
                f"Google Workspace Directory API list_user_aliases returned unexpected 'aliases' field ({type(raw_val).__name__})",
                code=ErrorCode.WORKSPACE_API_ERROR,
            )
        raw_aliases = raw_val if isinstance(raw_val, list) else []
        out: list[str] = []
        for item in raw_aliases:
            if not isinstance(item, Mapping):
                raise RemoteApiError(
                    f"Google Workspace Directory API list_user_aliases returned non-object alias entry ({type(item).__name__})",
                    code=ErrorCode.WORKSPACE_API_ERROR,
                )
            if item.get("alias") is not None:
                raw_alias = item["alias"]
                if not isinstance(raw_alias, str) or not raw_alias.strip():
                    raise RemoteApiError(
                        f"Google Workspace Directory API returned invalid alias entry: {raw_alias!r}",
                        code=ErrorCode.WORKSPACE_API_ERROR,
                    )
                try:
                    out.append(canonical_email(raw_alias, context="directory alias"))
                except ConfigError as exc:
                    raise RemoteApiError(
                        f"Google Workspace Directory API returned malformed alias address: {exc}",
                        code=ErrorCode.WORKSPACE_API_ERROR,
                    ) from None
        return sorted(set(out))

    def get_group(self, group_key: str) -> dict[str, Any] | None:
        enc = urllib.parse.quote(group_key, safe="")
        data = self._http.request_json("GET", f"groups/{enc}", allow_404=True)
        if data is None:
            return None
        if not isinstance(data, Mapping):
            raise RemoteApiError(
                f"Google Workspace Directory API get_group returned unexpected non-object response ({type(data).__name__})",
                code=ErrorCode.WORKSPACE_API_ERROR,
            )
        return dict(data)

    def list_verified_domains(self, customer: str = "my_customer") -> set[str]:
        enc = urllib.parse.quote(customer, safe="")
        data = self._http.request_json("GET", f"customer/{enc}/domains")
        if not isinstance(data, Mapping):
            raise RemoteApiError(
                f"Google Workspace Directory API list_verified_domains returned unexpected non-object response ({type(data).__name__})",
                code=ErrorCode.WORKSPACE_API_ERROR,
            )
        raw_doms = data.get("domains")
        if raw_doms is not None and not isinstance(raw_doms, list):
            raise RemoteApiError(
                f"Google Workspace Directory API list_verified_domains returned unexpected 'domains' field ({type(raw_doms).__name__})",
                code=ErrorCode.WORKSPACE_API_ERROR,
            )
        domains_raw = raw_doms if isinstance(raw_doms, list) else []
        verified: set[str] = set()
        for item in domains_raw:
            if not isinstance(item, Mapping):
                raise RemoteApiError(
                    f"Google Workspace Directory API list_verified_domains returned non-object domain entry ({type(item).__name__})",
                    code=ErrorCode.WORKSPACE_API_ERROR,
                )
            if item.get("verified") and item.get("domainName") is not None:
                raw_dom = item["domainName"]
                if not isinstance(raw_dom, str) or not raw_dom.strip():
                    raise RemoteApiError(
                        f"Google Workspace Directory API returned invalid domainName: {raw_dom!r}",
                        code=ErrorCode.WORKSPACE_API_ERROR,
                    )
                try:
                    verified.add(canonical_hostname(raw_dom, context="verified Workspace domain"))
                except ConfigError as exc:
                    raise RemoteApiError(
                        f"Google Workspace Directory API returned malformed domainName: {exc}",
                        code=ErrorCode.WORKSPACE_API_ERROR,
                    ) from None
        return verified

    def insert_user_alias(self, user_key: str, alias: str) -> dict[str, Any]:
        enc = urllib.parse.quote(user_key, safe="")
        data = self._http.request_json("POST", f"users/{enc}/aliases", json_body={"alias": alias})
        if not isinstance(data, Mapping):
            raise RemoteApiError(
                f"Google Workspace Directory API insert_user_alias returned unexpected non-object response ({type(data).__name__})",
                code=ErrorCode.WORKSPACE_API_ERROR,
            )
        return dict(data)


def build_workspace_directory_client(
    config: MigrationConfig,
    *,
    session: Any | None = None,
    stop_event: object | None = None,
) -> WorkspaceDirectoryClient:
    ws = config.target.workspace_aliases
    if not ws.enabled or ws.admin_auth is None:
        raise ConfigError("target.workspace_aliases.admin_auth is not configured", path="target.workspace_aliases")
    auth = ws.admin_auth
    if auth.method == "xoauth2":
        token = resolve_secret_spec(
            token_file=auth.token_file,
            env_var=auth.env_var,
            label="Workspace Directory admin token",
        )
        return WorkspaceDirectoryClient(
            token_provider=lambda: token,
            timeout_sec=config.limits.http_timeout_sec,
            retry_max_attempts=config.limits.retry_max_attempts,
            session=session,
            stop_event=stop_event,
        )

    # Service-account domain-wide delegation via google-auth (auto-refreshes short-lived tokens!)
    assert auth.credentials_file is not None and auth.delegated_admin is not None
    try:
        from google.auth.transport.requests import Request as GoogleAuthRequest
        from google.oauth2 import service_account
    except ImportError as exc:
        raise ConfigError(
            "google-auth is required for Workspace service_account authentication",
            code=ErrorCode.DEPENDENCY_MISSING,
        ) from exc

    raw_sa = read_private_file_bytes(
        Path(auth.credentials_file),
        label="Workspace service account credentials",
        max_bytes=MAX_SECRET_FILE_BYTES,
        reject_hard_links=True,
    )
    try:
        sa_info = json.loads(raw_sa.decode("utf-8"))
        if not isinstance(sa_info, dict):
            raise ValueError("service account file must contain a JSON object")
        creds = service_account.Credentials.from_service_account_info(
            sa_info,
            scopes=list(WORKSPACE_DIRECTORY_SCOPES),
            subject=auth.delegated_admin,
        )
    except Exception as exc:
        raise SecretError(
            redact_text(f"Invalid Workspace service account credentials file: {type(exc).__name__}: {exc}"),
            code=ErrorCode.SECRET_UNAVAILABLE,
            path=auth.credentials_file,
        ) from None
    import requests

    class _BoundedTimeoutSession(requests.Session):
        def __init__(self, timeout: float) -> None:
            super().__init__()
            self._mailmigrate_timeout = timeout

        def request(self, method: str | bytes, url: str | bytes, *args: Any, **kwargs: Any) -> Any:
            kwargs["timeout"] = self._mailmigrate_timeout
            kwargs["allow_redirects"] = False
            return super().request(method, url, *args, **kwargs)

    auth_session = _BoundedTimeoutSession(config.limits.http_timeout_sec)
    auth_req = GoogleAuthRequest(session=auth_session)

    def _get_fresh_token() -> str:
        if not creds.valid or not creds.token:
            try:
                creds.refresh(auth_req)
            except OperationCancelledError:
                raise
            except Exception as exc:
                raise RemoteApiError(
                    redact_text(f"Workspace service account token refresh failed: {type(exc).__name__}: {exc}"),
                    code=ErrorCode.WORKSPACE_API_ERROR,
                    retryable=False,
                    fix_hint="Verify domain-wide delegation scopes and delegated_admin in Google Workspace Admin Console.",
                ) from None
        assert creds.token
        return str(creds.token)

    return WorkspaceDirectoryClient(
        token_provider=_get_fresh_token,
        timeout_sec=config.limits.http_timeout_sec,
        retry_max_attempts=config.limits.retry_max_attempts,
        session=session,
        auth_session=auth_session,
        stop_event=stop_event,
    )


def discover_workspace_alias_plan(
    client: WorkspaceDirectoryClient,
    target_user: str,
    requested_aliases: Sequence[str],
) -> WorkspaceAliasPlan:
    """Read-only discovery verifying user, domains, 30-alias limit, and collision-free ownership."""
    target = canonical_email(target_user, context="workspace_aliases.target_user")
    aliases = tuple(sorted({canonical_email(a, context="workspace_aliases") for a in requested_aliases}))
    intent_sha = canonical_json_sha256({"target_user": target, "aliases": list(aliases)})

    conflicts: list[str] = []
    entries: list[AliasPlanEntry] = []

    user_obj = client.get_user(target)
    if user_obj is None:
        conflicts.append(f"Target Workspace user {target!r} does not exist")
        existing_aliases: list[str] = []
    else:
        existing_aliases = client.list_user_aliases(target)
        verified_domains = client.list_verified_domains()
        existing_set = set(existing_aliases)
        to_add_count = 0

        for alias in aliases:
            if alias in existing_set:
                entries.append(AliasPlanEntry(alias=alias, action="reuse", reason="already owned by target user"))
                continue
            domain = alias.rsplit("@", 1)[1]
            if domain not in verified_domains:
                msg = (
                    f"Alias {alias!r} domain {domain!r} could not be verified (Workspace returned no verified domains)"
                    if not verified_domains
                    else f"Alias {alias!r} domain {domain!r} is not a verified Workspace domain"
                )
                conflicts.append(msg)
                entries.append(AliasPlanEntry(alias=alias, action="conflict", reason=msg))
                continue
            owner_user = client.get_user(alias)
            if owner_user is not None:
                owner_email = str(owner_user.get("primaryEmail") or "").casefold()
                if owner_email != target.casefold():
                    msg = f"Alias {alias!r} is already owned by another user ({owner_email})"
                    conflicts.append(msg)
                    entries.append(AliasPlanEntry(alias=alias, action="conflict", reason=msg))
                    continue
            owner_group = client.get_group(alias)
            if owner_group is not None:
                msg = f"Alias {alias!r} conflicts with an existing Workspace group"
                conflicts.append(msg)
                entries.append(AliasPlanEntry(alias=alias, action="conflict", reason=msg))
                continue
            to_add_count += 1
            entries.append(AliasPlanEntry(alias=alias, action="create"))

        if len(existing_set) + to_add_count > MAX_WORKSPACE_USER_ALIASES:
            conflicts.append(
                f"Adding {to_add_count} alias(es) to {len(existing_set)} existing exceeds "
                f"Workspace limit of {MAX_WORKSPACE_USER_ALIASES} aliases per user"
            )

    plan_payload = {
        "target_user": target,
        "aliases": list(aliases),
        "entries": [e.to_dict() for e in entries],
        "conflicts": conflicts,
    }
    return WorkspaceAliasPlan(
        target_user=target,
        requested_aliases=aliases,
        existing_user_aliases=tuple(existing_aliases),
        entries=tuple(entries),
        conflicts=tuple(dict.fromkeys(conflicts)),
        intent_sha256=intent_sha,
        plan_sha256=canonical_json_sha256(plan_payload),
    )


def provision_workspace_aliases(
    client: WorkspaceDirectoryClient,
    plan: WorkspaceAliasPlan,
) -> WorkspaceAliasProvisionResult:
    """Create missing Workspace aliases in deterministic order and verify final ownership."""
    if not plan.ok:
        raise ReconciliationError(
            "Workspace alias provisioning blocked by conflicts",
            code=ErrorCode.ALIAS_CONFLICT,
            details=list(plan.conflicts),
        )
    created: list[str] = []
    reused: list[str] = []
    requested_set = {canonical_email(a, context="workspace alias") for a in plan.requested_aliases}
    seen_entry_aliases: set[str] = set()

    for entry in plan.entries:
        canon_alias = canonical_email(entry.alias, context="workspace alias")
        if canon_alias not in requested_set:
            raise ReconciliationError(
                f"Refusing to provision unrequested Workspace alias {entry.alias!r} not in requested_aliases",
                code=ErrorCode.ALIAS_CONFLICT,
            )
        if canon_alias in seen_entry_aliases:
            raise ReconciliationError(
                f"Duplicate Workspace alias entry {entry.alias!r} in alias plan",
                code=ErrorCode.ALIAS_CONFLICT,
            )
        seen_entry_aliases.add(canon_alias)
        if entry.action == "reuse":
            reused.append(canon_alias)
            continue
        if entry.action != "create":
            raise ReconciliationError(
                f"Refusing Workspace alias entry with invalid action {entry.action!r} for {canon_alias}",
                code=ErrorCode.ALIAS_CONFLICT,
            )
        try:
            client.insert_user_alias(plan.target_user, canon_alias)
            created.append(canon_alias)
        except RemoteApiError as exc:
            # Fix v1 bug: ONLY rediscover on uncertain timeout/5xx or 409 duplicate — NEVER mask 401/403!
            if exc.mutation_outcome_uncertain or exc.status_code == 409:
                current = set(client.list_user_aliases(plan.target_user))
                if canon_alias in current:
                    reused.append(canon_alias)
                    continue
            raise
    if seen_entry_aliases != requested_set:
        raise ReconciliationError(
            "Workspace alias plan entries do not match requested_aliases",
            code=ErrorCode.ALIAS_CONFLICT,
        )

    missing = verify_workspace_aliases(client, plan.target_user, plan.requested_aliases)
    if missing:
        raise ReconciliationError(
            f"Workspace alias verification failed; missing aliases: {', '.join(missing)}",
            code=ErrorCode.ALIAS_CONFLICT,
            details=[f"missing alias: {a}" for a in missing],
        )
    return WorkspaceAliasProvisionResult(created=tuple(created), reused=tuple(reused), verified=True)


def verify_workspace_aliases(
    client: WorkspaceDirectoryClient,
    target_user: str,
    expected_aliases: Sequence[str],
) -> list[str]:
    """Return list of expected aliases NOT yet owned by `target_user`."""
    current = set(client.list_user_aliases(target_user))
    return [a for a in expected_aliases if canonical_email(a) not in current]


def save_or_verify_workspace_alias_plan(layout: StagingLayout, ws_plan: WorkspaceAliasPlan) -> Path:
    """Persist `workspace-alias-plan.json` once and verify any pre-existing frozen plan matches intent and digest."""
    if not ws_plan.ok:
        raise ReconciliationError(
            "Workspace alias plan has conflicts",
            code=ErrorCode.ALIAS_CONFLICT,
            details=list(ws_plan.conflicts),
        )
    ws_plan_path = layout.workspace_alias_plan_path()
    atomic_create_once_json(
        ws_plan_path,
        ws_plan.to_dict(),
        label="workspace-alias-plan.json",
        trusted_root=layout.root,
    )
    try:
        persisted_ws = json.loads(
            read_private_file_bytes(
                ws_plan_path, label="workspace-alias-plan.json", trusted_root=layout.root
            )
        )
    except (ValueError, KeyError, TypeError) as exc:
        raise ReconciliationError(
            f"Persisted workspace-alias-plan.json is corrupt or unreadable: {exc}",
            code=ErrorCode.ALIAS_CONFLICT,
            path=str(ws_plan_path),
            fix_hint="Inspect staging integrity with `mailmigrate ai diagnose` or start a fresh --dir.",
        ) from exc
    if (
        not isinstance(persisted_ws, dict)
        or not isinstance(persisted_ws.get("requested_aliases"), list)
        or not isinstance(persisted_ws.get("entries"), list)
        or not isinstance(persisted_ws.get("conflicts"), list)
        or persisted_ws.get("target_user") != ws_plan.target_user
        or persisted_ws.get("intent_sha256") != ws_plan.intent_sha256
        or persisted_ws.get("intent_sha256")
        != canonical_json_sha256(
            {"target_user": persisted_ws["target_user"], "aliases": persisted_ws["requested_aliases"]}
        )
        or persisted_ws.get("plan_sha256")
        != canonical_json_sha256(
            {
                "target_user": persisted_ws["target_user"],
                "aliases": persisted_ws["requested_aliases"],
                "entries": persisted_ws["entries"],
                "conflicts": persisted_ws["conflicts"],
            }
        )
    ):
        raise ReconciliationError(
            "Existing workspace-alias-plan.json in staging directory is tampered or belongs to a different alias intent; "
            "use a fresh staging directory",
            code=ErrorCode.ALIAS_CONFLICT,
            path=str(ws_plan_path),
        )
    if persisted_ws["conflicts"] or persisted_ws.get("ok") is False:
        raise ReconciliationError(
            "Persisted workspace-alias-plan.json has unresolved conflicts; resolve them in a fresh staging directory",
            code=ErrorCode.ALIAS_CONFLICT,
            path=str(ws_plan_path),
            details=[str(c) for c in persisted_ws["conflicts"]],
        )
    try:
        validate_workspace_alias_plan_entries(persisted_ws)
    except ValueError as exc:
        raise ReconciliationError(
            f"Persisted workspace-alias-plan.json is inconsistent or tampered: {exc}",
            code=ErrorCode.ALIAS_CONFLICT,
            path=str(ws_plan_path),
        ) from exc
    return ws_plan_path


def load_and_verify_workspace_alias_plan(layout: StagingLayout, config: MigrationConfig) -> WorkspaceAliasPlan:
    """Load persisted `workspace-alias-plan.json` and verify integrity, target user, aliases, and zero conflicts."""
    ws_plan_path = layout.workspace_alias_plan_path()
    assert_no_symlink(ws_plan_path, label="workspace-alias-plan.json", trusted_root=layout.root)
    if not ws_plan_path.exists():
        raise ReconciliationError(
            "Missing workspace-alias-plan.json; run `mailmigrate preflight` or `mailmigrate run --dry-run` first",
            code=ErrorCode.ALIAS_CONFLICT,
            path=str(ws_plan_path),
            fix_hint="Run `mailmigrate preflight <config> --dir <staging>` before importing Workspace aliases.",
        )
    try:
        raw = json.loads(
            read_private_file_bytes(ws_plan_path, label="workspace-alias-plan.json", trusted_root=layout.root)
        )
    except (ValueError, KeyError, TypeError) as exc:
        raise ReconciliationError(
            f"Persisted workspace-alias-plan.json is corrupt or unreadable: {exc}",
            code=ErrorCode.ALIAS_CONFLICT,
            path=str(ws_plan_path),
            fix_hint="Inspect staging integrity with `mailmigrate ai diagnose` or start a fresh --dir.",
        ) from exc

    expected_target = canonical_email(
        config.target.workspace_aliases.target_user or config.accounts[0].target_email,
        context="target.workspace_aliases.target_user",
    )
    expected_aliases = sorted(
        {canonical_email(a, context="workspace alias") for a in config.workspace_alias_candidates()}
    )
    expected_intent = canonical_json_sha256({"target_user": expected_target, "aliases": expected_aliases})
    if (
        not isinstance(raw, dict)
        or not isinstance(raw.get("requested_aliases"), list)
        or not isinstance(raw.get("entries"), list)
        or not isinstance(raw.get("conflicts"), list)
        or raw.get("target_user") != expected_target
        or raw.get("requested_aliases") != expected_aliases
        or raw.get("intent_sha256") != expected_intent
        or raw.get("plan_sha256")
        != canonical_json_sha256(
            {
                "target_user": raw["target_user"],
                "aliases": raw["requested_aliases"],
                "entries": raw["entries"],
                "conflicts": raw["conflicts"],
            }
        )
    ):
        raise ReconciliationError(
            "Existing workspace-alias-plan.json in staging directory is tampered or does not match current config; "
            "use a fresh staging directory",
            code=ErrorCode.ALIAS_CONFLICT,
            path=str(ws_plan_path),
        )
    conflicts = tuple(str(c) for c in raw["conflicts"])
    if conflicts or raw.get("ok") is False:
        raise ReconciliationError(
            "Persisted workspace-alias-plan.json contains unresolved alias conflicts",
            code=ErrorCode.ALIAS_CONFLICT,
            path=str(ws_plan_path),
            details=list(conflicts),
        )
    try:
        validate_workspace_alias_plan_entries(raw)
    except ValueError as exc:
        raise ReconciliationError(
            f"Persisted workspace-alias-plan.json is inconsistent or tampered: {exc}",
            code=ErrorCode.ALIAS_CONFLICT,
            path=str(ws_plan_path),
        ) from exc
    entries: list[AliasPlanEntry] = []
    for item in raw["entries"]:
        if not isinstance(item, Mapping) or not isinstance(item.get("alias"), str) or not isinstance(item.get("action"), str):
            raise ReconciliationError(
                "Persisted workspace-alias-plan.json has malformed entry",
                code=ErrorCode.ALIAS_CONFLICT,
                path=str(ws_plan_path),
            )
        entries.append(
            AliasPlanEntry(
                alias=canonical_email(item["alias"], context="workspace-alias-plan.entries.alias"),
                action=item["action"],
                reason=str(item.get("reason") or ""),
            )
        )
    raw_existing = raw.get("existing_user_aliases", [])
    existing_aliases = tuple(str(a) for a in raw_existing) if isinstance(raw_existing, list) else ()
    return WorkspaceAliasPlan(
        target_user=expected_target,
        requested_aliases=tuple(expected_aliases),
        existing_user_aliases=existing_aliases,
        entries=tuple(entries),
        conflicts=conflicts,
        intent_sha256=expected_intent,
        plan_sha256=str(raw["plan_sha256"]),
    )

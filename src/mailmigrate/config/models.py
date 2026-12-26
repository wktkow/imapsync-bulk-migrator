"""Unified v2 configuration dataclasses."""

from __future__ import annotations

import dataclasses
from typing import Any

from mailmigrate.config.presets import default_folder_map_for_pair
from mailmigrate.email_utils import canonical_email, canonical_workspace_alias, provider_identity
from mailmigrate.routing.models import RoutingConfig
from mailmigrate.secrets import resolve_secret_spec


@dataclasses.dataclass(frozen=True)
class AuthConfig:
    method: str = "password"  # password | app_password | xoauth2
    username: str | None = None
    password: str | None = None
    password_file: str | None = None
    token_file: str | None = None
    env_var: str | None = None

    def secret_source_count(self) -> int:
        return sum(1 for v in (self.password, self.password_file, self.token_file, self.env_var) if v is not None)

    def resolve_secret(self, *, label: str = "credential") -> str:
        return resolve_secret_spec(
            password=self.password,
            password_file=self.password_file,
            token_file=self.token_file,
            env_var=self.env_var,
            label=label,
        )

    def to_redacted_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"method": self.method}
        if self.username:
            payload["username"] = self.username
        if self.password is not None:
            payload["secret"] = "[REDACTED]"
        if self.password_file:
            payload["password_file"] = self.password_file
        if self.token_file:
            payload["token_file"] = self.token_file
        if self.env_var:
            payload["env_var"] = self.env_var
        return payload


@dataclasses.dataclass(frozen=True)
class PanelConfig:
    panel_type: str  # directadmin | cpanel
    url: str
    username: str
    auth: AuthConfig
    use_token: bool = False  # True for cPanel API token auth
    quota_mb: int = 0
    verify_ssl: bool = True
    timeout_sec: float = 20.0

    def to_redacted_dict(self) -> dict[str, Any]:
        return {
            "type": self.panel_type,
            "url": self.url,
            "username": self.username,
            "use_token": self.use_token,
            "quota_mb": self.quota_mb,
            "verify_ssl": self.verify_ssl,
            "auth": self.auth.to_redacted_dict(),
        }


@dataclasses.dataclass(frozen=True)
class WorkspaceAdminAuthConfig:
    method: str  # xoauth2 | service_account
    admin_email: str | None = None
    token_file: str | None = None
    env_var: str | None = None
    credentials_file: str | None = None
    delegated_admin: str | None = None

    def to_redacted_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"method": self.method}
        for k in ("admin_email", "token_file", "env_var", "credentials_file", "delegated_admin"):
            val = getattr(self, k)
            if val:
                payload[k] = val
        return payload


@dataclasses.dataclass(frozen=True)
class WorkspaceAliasesConfig:
    enabled: bool = False
    target_user: str | None = None
    from_source_accounts: bool = True
    aliases: tuple[str, ...] = ()
    exclusions: tuple[str, ...] = ()
    conflict_policy: str = "create_only"
    admin_auth: WorkspaceAdminAuthConfig | None = None

    def to_redacted_dict(self) -> dict[str, Any]:
        if not self.enabled:
            return {"enabled": False}
        out: dict[str, Any] = {
            "enabled": True,
            "from_source_accounts": self.from_source_accounts,
            "aliases": list(self.aliases),
            "exclusions": list(self.exclusions),
            "conflict_policy": self.conflict_policy,
        }
        if self.target_user is not None:
            out["target_user"] = self.target_user
        if self.admin_auth is not None:
            out["admin_auth"] = self.admin_auth.to_redacted_dict()
        return out


@dataclasses.dataclass(frozen=True)
class EndpointConfig:
    provider: str  # gmail | icloud | imap
    host: str
    port: int = 993
    ssl: bool = True
    starttls: bool = False
    auth: AuthConfig | None = None
    gmail_api_auth: AuthConfig | None = None
    available_bytes: int | None = None
    verified_full_imap: bool = False
    workspace_aliases: WorkspaceAliasesConfig = dataclasses.field(default_factory=WorkspaceAliasesConfig)
    panel: PanelConfig | None = None

    def to_redacted_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "provider": self.provider,
            "host": self.host,
            "port": self.port,
            "ssl": self.ssl,
            "starttls": self.starttls,
        }
        if self.auth:
            payload["auth"] = self.auth.to_redacted_dict()
        if self.gmail_api_auth:
            payload["gmail_api_auth"] = self.gmail_api_auth.to_redacted_dict()
        if self.available_bytes is not None:
            payload["available_bytes"] = self.available_bytes
        if self.provider == "gmail":
            payload["verified_full_imap"] = self.verified_full_imap
        if self.workspace_aliases.enabled:
            payload["workspace_aliases"] = self.workspace_aliases.to_redacted_dict()
        if self.panel is not None:
            payload["panel"] = self.panel.to_redacted_dict()
        return payload


@dataclasses.dataclass(frozen=True)
class AccountConfig:
    source_email: str
    target_email: str
    source_auth: AuthConfig | None = None
    target_auth: AuthConfig | None = None
    target_gmail_api_auth: AuthConfig | None = None
    verified_full_imap: bool = False
    target_verified_full_imap: bool = False

    @property
    def label(self) -> str:
        if self.source_email == self.target_email:
            return self.source_email
        return f"{self.source_email}->{self.target_email}"

    def to_redacted_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "from": self.source_email,
            "to": self.target_email,
        }
        if self.source_auth:
            payload["source_auth"] = self.source_auth.to_redacted_dict()
        if self.target_auth:
            payload["target_auth"] = self.target_auth.to_redacted_dict()
        if self.target_gmail_api_auth:
            payload["target_gmail_api_auth"] = self.target_gmail_api_auth.to_redacted_dict()
        if self.verified_full_imap:
            payload["verified_full_imap"] = True
        if self.target_verified_full_imap:
            payload["target_verified_full_imap"] = True
        return payload


@dataclasses.dataclass(frozen=True)
class MigrationPolicy:
    target_mode: str = "empty"  # empty | merge
    merge_mode: str = "one_to_one"  # one_to_one | many_to_one
    folder_map: dict[str, str] = dataclasses.field(default_factory=dict)
    use_preset_folder_map: bool = True
    routing: RoutingConfig = dataclasses.field(default_factory=RoutingConfig)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "target_mode": self.target_mode,
            "merge_mode": self.merge_mode,
            "use_preset_folder_map": self.use_preset_folder_map,
        }
        if self.folder_map:
            payload["folder_map"] = dict(self.folder_map)
        if self.routing.enabled:
            payload["routing"] = self.routing.to_dict()
        return payload


@dataclasses.dataclass(frozen=True)
class LimitsConfig:
    max_bytes_per_second: int = 0
    retry_max_attempts: int = 5
    imap_timeout_sec: float = 60.0
    http_timeout_sec: float = 20.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_bytes_per_second": self.max_bytes_per_second,
            "retry_max_attempts": self.retry_max_attempts,
            "imap_timeout_sec": self.imap_timeout_sec,
            "http_timeout_sec": self.http_timeout_sec,
        }


@dataclasses.dataclass(frozen=True)
class MigrationConfig:
    source: EndpointConfig
    target: EndpointConfig
    accounts: tuple[AccountConfig, ...]
    migration: MigrationPolicy = dataclasses.field(default_factory=MigrationPolicy)
    limits: LimitsConfig = dataclasses.field(default_factory=LimitsConfig)
    config_format: str = "v2"  # v2 | v1 | legacy

    def effective_auth(self, account: AccountConfig, *, role: str) -> tuple[str, AuthConfig]:
        """Return `(username, AuthConfig)` for an account's source or target connection."""
        endpoint = self.source if role == "source" else self.target
        override = account.source_auth if role == "source" else account.target_auth
        fallback_email = account.source_email if role == "source" else account.target_email
        auth = override or endpoint.auth
        assert auth is not None
        username = auth.username
        if not username and endpoint.provider == "icloud" and "@" in fallback_email:
            local, dom = fallback_email.split("@", 1)
            if dom.strip().lower() in {"icloud.com", "me.com", "mac.com"}:
                username = local
        if not username:
            username = fallback_email
        return username.strip(), auth

    def effective_gmail_api_auth(self, account: AccountConfig | None = None) -> AuthConfig | None:
        """Return effective Gmail REST API OAuth config (app passwords are never valid for REST)."""
        acct = account or self.accounts[0]
        if acct.target_gmail_api_auth is not None:
            return acct.target_gmail_api_auth
        if self.target.gmail_api_auth is not None:
            return self.target.gmail_api_auth
        _, target_auth = self.effective_auth(acct, role="target")
        return target_auth if target_auth.method == "xoauth2" else None

    def effective_folder_map(self) -> dict[str, str]:
        """Return effective source->target folder map (preset defaults merged with user overrides)."""
        merged: dict[str, str] = {}
        if self.migration.use_preset_folder_map and not self.migration.routing.enabled:
            merged.update(default_folder_map_for_pair(self.source.provider, self.target.provider))
        merged.update(self.migration.folder_map)
        return merged

    def is_source_gmail_verified(self, account: AccountConfig) -> bool:
        if self.source.provider != "gmail":
            return True
        if len(self.accounts) == 1:
            return self.source.verified_full_imap or account.verified_full_imap
        return account.verified_full_imap or self.source.verified_full_imap

    def is_target_gmail_verified(self, account: AccountConfig) -> bool:
        if self.target.provider != "gmail":
            return True
        if len(self.accounts) == 1:
            return self.target.verified_full_imap or account.target_verified_full_imap
        return account.target_verified_full_imap or self.target.verified_full_imap

    def merge_groups(self) -> dict[str, list[AccountConfig]]:
        """Group accounts by canonical target endpoint + target login identity."""
        groups: dict[str, list[AccountConfig]] = {}
        for acct in self.accounts:
            username, _ = self.effective_auth(acct, role="target")
            user_id = provider_identity(self.target.provider, username)
            key = f"{self.target.provider}:{self.target.host}:{self.target.port}:{user_id}"
            groups.setdefault(key, []).append(acct)
        return groups

    def workspace_alias_candidates(self) -> tuple[str, ...]:
        """Return canonical sorted Workspace alias emails requested by config."""
        ws = self.target.workspace_aliases
        if not ws.enabled:
            return ()
        target_user = ws.target_user or canonical_email(self.accounts[0].target_email, context="accounts[0].to")
        candidates = set(ws.aliases)
        if ws.from_source_accounts:
            for idx, acct in enumerate(self.accounts):
                src = canonical_email(acct.source_email, context=f"accounts[{idx}].from")
                if src != target_user:
                    candidates.add(src)
        candidates.difference_update(ws.exclusions)
        return tuple(
            sorted(canonical_workspace_alias(a, context="target.workspace_aliases") for a in candidates)
        )

    def to_redacted_dict(self) -> dict[str, Any]:
        return {
            "version": 2,
            "source_format": self.config_format,
            "source": self.source.to_redacted_dict(),
            "target": self.target.to_redacted_dict(),
            "accounts": [a.to_redacted_dict() for a in self.accounts],
            "migration": self.migration.to_dict(),
            "effective_folder_map": self.effective_folder_map(),
            "limits": self.limits.to_dict(),
        }

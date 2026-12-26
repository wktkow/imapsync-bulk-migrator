"""Unified YAML/JSON config loader, compact auth parser, typo suggester, and v1/legacy upgrader."""

from __future__ import annotations

import difflib
import json
import math
import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from mailmigrate.config.models import (
    AccountConfig,
    AuthConfig,
    EndpointConfig,
    LimitsConfig,
    MigrationConfig,
    MigrationPolicy,
    PanelConfig,
    WorkspaceAdminAuthConfig,
    WorkspaceAliasesConfig,
)
from mailmigrate.config.presets import (
    KNOWN_PROVIDER_HOSTS,
    PROVIDER_ALLOWED_AUTH_METHODS,
    PROVIDER_DEFAULT_HOSTS,
)
from mailmigrate.email_utils import (
    canonical_email,
    canonical_hostname,
    canonical_workspace_alias,
    provider_identity,
    reject_sanitized_path_collisions,
    sanitize_for_path,
    validate_panel_base_url,
)
from mailmigrate.errors import ConfigError, ErrorCode
from mailmigrate.redaction import redact_text
from mailmigrate.routing.models import CUSTOM_LABEL, GENERIC_MAILBOX, GMAIL_SYSTEM, RoutingConfig

DEFAULT_CONFIG_CANDIDATES: tuple[str, ...] = (
    "migration.yaml",
    "migration.yml",
    "migration.json",
    "migration.config.json",
)

_AUTH_METHODS = frozenset({"password", "app_password", "xoauth2"})


def discover_config_path(explicit: str | Path | None = None, *, cwd: Path | None = None) -> Path:
    """Resolve an explicit config path or auto-discover the default config file in `cwd`."""
    if explicit is not None:
        p = Path(explicit)
        if not p.exists():
            raise ConfigError(
                f"Config file not found: {p}",
                code=ErrorCode.CONFIG_NOT_FOUND,
                path=str(p),
                fix_hint="Run `mailmigrate init --preset gmail-to-icloud` to create a starter migration.yaml.",
            )
        return p
    base = cwd or Path.cwd()
    for candidate in DEFAULT_CONFIG_CANDIDATES:
        p = base / candidate
        if p.exists():
            return p
    raise ConfigError(
        f"No config file found in {base} (checked: {', '.join(DEFAULT_CONFIG_CANDIDATES)})",
        code=ErrorCode.CONFIG_NOT_FOUND,
        fix_hint="Pass a config file path or run `mailmigrate init` to generate migration.yaml.",
    )


def _strict_keys(raw: Mapping[str, Any], allowed: set[str], context: str) -> None:
    non_str = [k for k in raw if not isinstance(k, str)]
    if non_str:
        rendered = ", ".join(repr(k) for k in non_str)
        raise ConfigError(
            f"{context} contains non-string key(s): {rendered}",
            path=context,
            fix_hint="Quote string keys (e.g. YAML 1.1 treats unquoted on/off/yes/no as booleans) or remove invalid keys.",
        )
    unknown = sorted(set(raw) - allowed, key=str)
    if not unknown:
        return
    hints: list[str] = []
    for bad in unknown:
        close = difflib.get_close_matches(str(bad), sorted(allowed), n=1, cutoff=0.6)
        if close:
            hints.append(f"did you mean {close[0]!r} instead of {bad!r}?")
    hint_text = " ".join(hints) or f"Allowed keys under {context}: {', '.join(sorted(allowed))}"
    raise ConfigError(
        f"{context} contains unknown field(s): {', '.join(str(k) for k in unknown)}",
        path=context,
        fix_hint=hint_text,
    )


def _bool_val(value: Any, context: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{context} must be a boolean", path=context)
    return value


def _int_val(value: Any, context: str, *, min_value: int | None = None, max_value: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{context} must be an integer", path=context)
    if min_value is not None and value < min_value:
        raise ConfigError(f"{context} must be >= {min_value}", path=context)
    if max_value is not None and value > max_value:
        raise ConfigError(f"{context} must be <= {max_value}", path=context)
    return value


def _float_val(value: Any, context: str, *, min_value: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{context} must be a number", path=context)
    result = float(value)
    if not math.isfinite(result):
        raise ConfigError(f"{context} must be a finite number (got {value!r})", path=context)
    if min_value is not None and result < min_value:
        raise ConfigError(f"{context} must be >= {min_value}", path=context)
    return result


def _opt_str(raw: Mapping[str, Any], key: str, context: str) -> str | None:
    val = raw.get(key)
    if val is None:
        return None
    if not isinstance(val, str) or not val.strip():
        raise ConfigError(f"{context}.{key} must be a non-empty string", path=f"{context}.{key}")
    if any(ch in val for ch in ("\r", "\n", "\x00")):
        raise ConfigError(f"{context}.{key} contains forbidden control characters", path=f"{context}.{key}")
    return val.strip()


def _resolve_rel_path(value: str, base_dir: Path | None) -> str:
    p = Path(value).expanduser()
    if not p.is_absolute() and base_dir is not None:
        p = base_dir / p
    return str(p)


def parse_auth_config(
    raw: Any,
    *,
    context: str,
    default_method: str = "password",
    base_dir: Path | None = None,
) -> AuthConfig | None:
    """Parse compact string auth (`xoauth2:file:secrets/tok`, `file:secrets/pw`, `env:VAR`) or dict auth."""
    if raw is None:
        return None

    if isinstance(raw, str):
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
            raise ConfigError(f"{context} contains invalid control characters", path=context)
        text = raw.strip()
        if not text:
            raise ConfigError(f"{context} cannot be an empty string", path=context)
        method = default_method
        rest = text
        # Optional leading "<method>:" prefix
        if ":" in rest:
            head, tail = rest.split(":", 1)
            if head.strip().lower() in _AUTH_METHODS:
                method = head.strip().lower()
                rest = tail.strip()
        if rest.startswith("file:"):
            file_path = rest[len("file:") :].strip()
            if not file_path:
                raise ConfigError(f"{context} file: path cannot be empty", path=context)
            resolved = _resolve_rel_path(file_path, base_dir)
            if method == "xoauth2":
                return AuthConfig(method=method, token_file=resolved)
            return AuthConfig(method=method, password_file=resolved)
        if rest.startswith("env:"):
            env_name = rest[len("env:") :].strip()
            if not env_name:
                raise ConfigError(f"{context} env: variable cannot be empty", path=context)
            return AuthConfig(method=method, env_var=env_name)
        raise ConfigError(
            f"{context} string shorthand must use 'file:<path>' or 'env:<VAR>' (optionally prefixed with method:)",
            path=context,
            fix_hint="Example: 'xoauth2:file:secrets/gmail.token' or 'app_password:env:ICLOUD_PW'",
        )

    if not isinstance(raw, Mapping):
        raise ConfigError(f"{context} must be an object or secret shorthand string", path=context)
    _strict_keys(
        raw,
        {"method", "username", "password", "token", "secret", "password_file", "token_file", "env_var"},
        context,
    )
    if "method" in raw:
        raw_method = raw["method"]
        if not isinstance(raw_method, str) or not raw_method.strip():
            raise ConfigError(
                f"{context}.method must be one of: {', '.join(sorted(_AUTH_METHODS))}",
                path=f"{context}.method",
            )
        method = raw_method.strip().lower()
    else:
        method = default_method
    if method not in _AUTH_METHODS:
        raise ConfigError(
            f"{context}.method must be one of: {', '.join(sorted(_AUTH_METHODS))}",
            path=f"{context}.method",
        )
    username = _opt_str(raw, "username", context)
    inline_sources = [k for k in ("password", "token", "secret") if raw.get(k) is not None]
    if len(inline_sources) > 1:
        raise ConfigError(f"{context} specifies multiple inline secret keys ({', '.join(inline_sources)})", path=context)
    inline_val: str | None = None
    if inline_sources:
        raw_secret = raw[inline_sources[0]]
        if not isinstance(raw_secret, str) or raw_secret == "":
            raise ConfigError(f"{context}.{inline_sources[0]} must be a non-empty string", path=context)
        inline_val = raw_secret
    pw_file = _opt_str(raw, "password_file", context)
    tok_file = _opt_str(raw, "token_file", context)
    env_var = _opt_str(raw, "env_var", context)
    auth = AuthConfig(
        method=method,
        username=username,
        password=inline_val,
        password_file=_resolve_rel_path(pw_file, base_dir) if pw_file else None,
        token_file=_resolve_rel_path(tok_file, base_dir) if tok_file else None,
        env_var=env_var,
    )
    if auth.secret_source_count() > 1:
        raise ConfigError(f"{context} must specify at most one secret source", path=context)
    if auth.method == "xoauth2" and (auth.password_file is not None or "password" in inline_sources):
        bad_key = "password_file" if auth.password_file is not None else "password"
        raise ConfigError(
            f"{context}.{bad_key} is not valid for xoauth2; use token_file or env_var",
            path=f"{context}.{bad_key}",
        )
    if auth.method in {"password", "app_password"} and (auth.token_file is not None or "token" in inline_sources):
        bad_key = "token_file" if auth.token_file is not None else "token"
        raise ConfigError(
            f"{context}.{bad_key} is only valid for xoauth2; use password_file or env_var",
            path=f"{context}.{bad_key}",
        )
    return auth


def _parse_panel(raw: Any, *, context: str, base_dir: Path | None) -> PanelConfig | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise ConfigError(f"{context} must be an object", path=context)
    _strict_keys(raw, {"type", "url", "username", "auth", "token", "quota_mb", "verify_ssl", "timeout_sec"}, context)
    panel_type = _opt_str(raw, "type", context)
    if panel_type is None or panel_type.lower() not in {"directadmin", "cpanel"}:
        raise ConfigError(f"{context}.type must be 'directadmin' or 'cpanel'", path=f"{context}.type")
    panel_type = panel_type.lower()
    url_raw = _opt_str(raw, "url", context)
    if url_raw is None:
        raise ConfigError(f"{context}.url is required", path=f"{context}.url")
    url = validate_panel_base_url(url_raw, label=panel_type)
    username = _opt_str(raw, "username", context)
    if username is None:
        raise ConfigError(f"{context}.username is required", path=f"{context}.username")
    has_auth = raw.get("auth") is not None
    has_token = raw.get("token") is not None
    if has_auth == has_token:
        raise ConfigError(
            f"{context} must configure exactly one of 'auth' or 'token'",
            path=context,
            fix_hint="Use auth: file:secrets/panel.pw (or token: file:secrets/cpanel.token for cPanel UAPI tokens).",
        )
    if has_token and panel_type != "cpanel":
        raise ConfigError(f"{context}.token is only supported for cPanel; use auth for DirectAdmin", path=context)
    auth_field = "token" if has_token else "auth"
    auth_raw = raw[auth_field]
    # Allow token_file/token on panel.token (cPanel API token) even though method is not xoauth2
    if has_token and isinstance(auth_raw, Mapping):
        normalized_raw = dict(auth_raw)
        if "token_file" in normalized_raw and "password_file" not in normalized_raw:
            normalized_raw["password_file"] = normalized_raw.pop("token_file")
        if "token" in normalized_raw and "password" not in normalized_raw:
            normalized_raw["password"] = normalized_raw.pop("token")
        auth_raw = normalized_raw
    auth = parse_auth_config(auth_raw, context=f"{context}.{auth_field}", default_method="password", base_dir=base_dir)
    assert auth is not None
    if auth.method != "password":
        raise ConfigError(
            f"{context}.{auth_field}.method {auth.method!r} is not supported for {panel_type}; use 'password'",
            path=f"{context}.{auth_field}.method",
            fix_hint=f"Use file:secrets/{panel_type}.secret or env:VAR without an xoauth2/app_password prefix.",
        )
    if auth.secret_source_count() == 0:
        raise ConfigError(f"{context}.{auth_field} must provide a secret source", path=f"{context}.{auth_field}")
    quota_mb = _int_val(raw.get("quota_mb", 0), f"{context}.quota_mb", min_value=0)
    verify_ssl = _bool_val(raw.get("verify_ssl", True), f"{context}.verify_ssl")
    timeout_sec = _float_val(raw.get("timeout_sec", 20.0), f"{context}.timeout_sec", min_value=1.0)
    return PanelConfig(
        panel_type=panel_type,
        url=url,
        username=username,
        auth=auth,
        use_token=has_token,
        quota_mb=quota_mb,
        verify_ssl=verify_ssl,
        timeout_sec=timeout_sec,
    )


def _parse_workspace_admin_auth(raw: Any, *, context: str, base_dir: Path | None) -> WorkspaceAdminAuthConfig:
    if not isinstance(raw, Mapping):
        raise ConfigError(f"{context} must be an object", path=context)
    method = _opt_str(raw, "method", context)
    if method is None or method.lower() not in {"xoauth2", "service_account"}:
        raise ConfigError(f"{context}.method must be 'service_account' or 'xoauth2'", path=f"{context}.method")
    method = method.lower()
    if method == "xoauth2":
        _strict_keys(raw, {"method", "admin_email", "token_file", "env_var"}, context)
        admin_email = canonical_email(raw.get("admin_email"), context=f"{context}.admin_email")
        tok_file = _opt_str(raw, "token_file", context)
        env_var = _opt_str(raw, "env_var", context)
        if sum(v is not None for v in (tok_file, env_var)) != 1:
            raise ConfigError(f"{context} must set exactly one of token_file or env_var", path=context)
        return WorkspaceAdminAuthConfig(
            method=method,
            admin_email=admin_email,
            token_file=_resolve_rel_path(tok_file, base_dir) if tok_file else None,
            env_var=env_var,
        )
    _strict_keys(raw, {"method", "credentials_file", "delegated_admin"}, context)
    creds_file = _opt_str(raw, "credentials_file", context)
    if creds_file is None:
        raise ConfigError(f"{context}.credentials_file is required for service_account", path=context)
    delegated_admin = canonical_email(raw.get("delegated_admin"), context=f"{context}.delegated_admin")
    return WorkspaceAdminAuthConfig(
        method=method,
        credentials_file=_resolve_rel_path(creds_file, base_dir),
        delegated_admin=delegated_admin,
    )


def _parse_workspace_aliases(raw: Any, *, context: str, base_dir: Path | None) -> WorkspaceAliasesConfig:
    if raw is None:
        return WorkspaceAliasesConfig(enabled=False)
    if not isinstance(raw, Mapping):
        raise ConfigError(f"{context} must be an object", path=context)
    _strict_keys(
        raw,
        {"enabled", "target_user", "from_source_accounts", "aliases", "exclusions", "conflict_policy", "admin_auth"},
        context,
    )
    # v2 UX: default enabled=True if settings are provided
    enabled = _bool_val(raw["enabled"], f"{context}.enabled") if "enabled" in raw else True
    if not enabled:
        if set(raw) - {"enabled"}:
            raise ConfigError(f"{context} settings require enabled: true", path=context)
        return WorkspaceAliasesConfig(enabled=False)
    target_user = (
        canonical_email(raw["target_user"], context=f"{context}.target_user")
        if raw.get("target_user") is not None
        else None
    )
    from_source = _bool_val(raw.get("from_source_accounts", True), f"{context}.from_source_accounts")
    raw_aliases = raw.get("aliases", [])
    if not isinstance(raw_aliases, list):
        raise ConfigError(f"{context}.aliases must be a list", path=f"{context}.aliases")
    aliases = tuple(
        sorted({canonical_workspace_alias(a, context=f"{context}.aliases[{i}]") for i, a in enumerate(raw_aliases)})
    )
    raw_excl = raw.get("exclusions", [])
    if not isinstance(raw_excl, list):
        raise ConfigError(f"{context}.exclusions must be a list", path=f"{context}.exclusions")
    exclusions = tuple(
        sorted({canonical_email(e, context=f"{context}.exclusions[{i}]") for i, e in enumerate(raw_excl)})
    )
    conflict_policy = str(raw.get("conflict_policy", "create_only")).strip().lower()
    if conflict_policy != "create_only":
        raise ConfigError(f"{context}.conflict_policy must be 'create_only'", path=f"{context}.conflict_policy")
    admin_auth = _parse_workspace_admin_auth(raw.get("admin_auth"), context=f"{context}.admin_auth", base_dir=base_dir)
    if not from_source and not aliases:
        raise ConfigError(f"{context} must enable from_source_accounts or list aliases", path=context)
    return WorkspaceAliasesConfig(
        enabled=True,
        target_user=target_user,
        from_source_accounts=from_source,
        aliases=aliases,
        exclusions=exclusions,
        conflict_policy=conflict_policy,
        admin_auth=admin_auth,
    )


def _default_method_for_provider(provider: str) -> str:
    if provider == "gmail":
        return "xoauth2"
    if provider == "icloud":
        return "app_password"
    return "password"


def _parse_endpoint(raw: Any, *, context: str, base_dir: Path | None) -> EndpointConfig:
    if not isinstance(raw, Mapping):
        raise ConfigError(f"{context} must be an object", path=context)
    allowed = {
        "provider",
        "host",
        "port",
        "ssl",
        "starttls",
        "auth",
        "gmail_api_auth",
        "available_bytes",
        "verified_full_imap",
        "gmail_full_visibility_verified",
        "workspace_aliases",
        "panel",
    }
    _strict_keys(raw, allowed, context)
    provider = _opt_str(raw, "provider", context)
    if provider is None or provider.lower() not in {"gmail", "icloud", "imap"}:
        raise ConfigError(f"{context}.provider must be one of: gmail, icloud, imap", path=f"{context}.provider")
    provider = provider.lower()

    # Smart v2 default: auto-fill host for gmail and icloud!
    raw_host = _opt_str(raw, "host", context)
    if raw_host is None:
        if provider in PROVIDER_DEFAULT_HOSTS:
            host = PROVIDER_DEFAULT_HOSTS[provider]
        else:
            raise ConfigError(
                f"{context}.host is required when provider is 'imap'",
                path=f"{context}.host",
                fix_hint="Set host to your IMAP server hostname (e.g. imap.example.com).",
            )
    else:
        host = canonical_hostname(raw_host, context=f"{context}.host")

    starttls = _bool_val(raw.get("starttls", False), f"{context}.starttls")
    default_ssl = not (starttls and "ssl" not in raw and provider == "imap")
    use_ssl = _bool_val(raw.get("ssl", default_ssl), f"{context}.ssl")
    default_port = 143 if (starttls and not use_ssl and provider == "imap") else 993
    port = _int_val(raw.get("port", default_port), f"{context}.port", min_value=1, max_value=65535)

    if provider in PROVIDER_DEFAULT_HOSTS:
        expected = PROVIDER_DEFAULT_HOSTS[provider]
        if host != expected:
            raise ConfigError(f"{context}.host must be {expected!r} for provider {provider!r}", path=f"{context}.host")
        if port != 993 or not use_ssl or starttls:
            raise ConfigError(
                f"Provider {provider!r} requires implicit TLS on port 993 (ssl: true, starttls: false)",
                path=context,
            )
    else:
        known_prov = KNOWN_PROVIDER_HOSTS.get(host)
        if known_prov is not None:
            raise ConfigError(
                f"{context}.host {host!r} belongs to provider {known_prov!r}; use provider: {known_prov}",
                path=f"{context}.provider",
                fix_hint=f"Change {context}.provider to {known_prov!r} (host {PROVIDER_DEFAULT_HOSTS[known_prov]!r}) so provider safeguards run.",
            )
        if use_ssl and starttls:
            raise ConfigError(
                f"{context}.ssl and {context}.starttls cannot both be true",
                path=context,
                fix_hint="Set ssl: false alongside starttls: true (port 143), or omit starttls to use implicit TLS (port 993).",
            )
        if not use_ssl and not starttls:
            raise ConfigError(
                f"{context} refuses cleartext IMAP; enable ssl: true or starttls: true",
                path=context,
                fix_hint="Use ssl: true (port 993) or ssl: false with starttls: true (port 143).",
            )

    default_method = _default_method_for_provider(provider)
    auth = parse_auth_config(raw.get("auth"), context=f"{context}.auth", default_method=default_method, base_dir=base_dir)
    if auth is not None and auth.method not in PROVIDER_ALLOWED_AUTH_METHODS[provider]:
        raise ConfigError(
            f"{context}.auth.method {auth.method!r} is not supported for {provider}; "
            f"use one of: {', '.join(sorted(PROVIDER_ALLOWED_AUTH_METHODS[provider]))}",
            path=f"{context}.auth.method",
        )

    if context != "target" and raw.get("gmail_api_auth") is not None:
        raise ConfigError(
            "gmail_api_auth is only valid under target",
            path=f"{context}.gmail_api_auth",
            fix_hint="Move gmail_api_auth to the target: section.",
        )
    gmail_api_auth = parse_auth_config(
        raw.get("gmail_api_auth"),
        context=f"{context}.gmail_api_auth",
        default_method="xoauth2",
        base_dir=base_dir,
    )
    if gmail_api_auth is not None:
        if provider != "gmail":
            raise ConfigError(f"{context}.gmail_api_auth is only valid for provider 'gmail'", path=context)
        if gmail_api_auth.method != "xoauth2":
            raise ConfigError(f"{context}.gmail_api_auth.method must be 'xoauth2'", path=context)
        if gmail_api_auth.secret_source_count() == 0:
            raise ConfigError(f"{context}.gmail_api_auth must specify a bearer token source", path=context)

    available_bytes = (
        _int_val(raw["available_bytes"], f"{context}.available_bytes", min_value=0)
        if raw.get("available_bytes") is not None
        else None
    )

    if "verified_full_imap" in raw and "gmail_full_visibility_verified" in raw:
        raise ConfigError(
            f"{context} sets both verified_full_imap and legacy gmail_full_visibility_verified; use verified_full_imap",
            path=context,
        )
    verified_raw = raw.get("verified_full_imap", raw.get("gmail_full_visibility_verified", False))
    verified = _bool_val(verified_raw, f"{context}.verified_full_imap")
    if verified and provider != "gmail":
        raise ConfigError(f"{context}.verified_full_imap is only valid for provider 'gmail'", path=context)

    if context != "target" and raw.get("workspace_aliases") is not None:
        raise ConfigError("workspace_aliases is only valid under target", path=f"{context}.workspace_aliases")
    ws_aliases = _parse_workspace_aliases(
        raw.get("workspace_aliases"), context=f"{context}.workspace_aliases", base_dir=base_dir
    )
    if ws_aliases.enabled and provider != "gmail":
        raise ConfigError("target.workspace_aliases requires target.provider='gmail'", path="target.workspace_aliases")

    if context != "target" and raw.get("panel") is not None:
        raise ConfigError("panel provisioning is only valid under target", path=f"{context}.panel")
    panel = _parse_panel(raw.get("panel"), context=f"{context}.panel", base_dir=base_dir)
    if panel is not None and provider != "imap":
        raise ConfigError(
            "target.panel provisioning is only supported for generic IMAP targets (provider: imap)",
            path="target.panel",
        )

    return EndpointConfig(
        provider=provider,
        host=host,
        port=port,
        ssl=use_ssl,
        starttls=starttls,
        auth=auth,
        gmail_api_auth=gmail_api_auth,
        available_bytes=available_bytes,
        verified_full_imap=verified,
        workspace_aliases=ws_aliases,
        panel=panel,
    )


def _parse_account(
    raw: Any,
    *,
    index: int,
    source: EndpointConfig,
    target: EndpointConfig,
    base_dir: Path | None,
) -> AccountConfig:
    ctx = f"accounts[{index}]"
    if not isinstance(raw, Mapping):
        raise ConfigError(f"{ctx} must be an object", path=ctx)
    _strict_keys(
        raw,
        {
            "from",
            "to",
            "source_email",
            "target_email",
            "email",
            "source_auth",
            "target_auth",
            "target_gmail_api_auth",
            "verified_full_imap",
            "target_verified_full_imap",
            "gmail_full_visibility_verified",
            "target_gmail_full_visibility_verified",
        },
        ctx,
    )
    same_email = _opt_str(raw, "email", ctx)
    from_email = _opt_str(raw, "from", ctx)
    source_email_alias = _opt_str(raw, "source_email", ctx)
    to_email = _opt_str(raw, "to", ctx)
    target_email_alias = _opt_str(raw, "target_email", ctx)
    if from_email and source_email_alias:
        raise ConfigError(f"{ctx} cannot set both 'from' and 'source_email'", path=ctx)
    if to_email and target_email_alias:
        raise ConfigError(f"{ctx} cannot set both 'to' and 'target_email'", path=ctx)
    src_email = from_email or source_email_alias or same_email
    tgt_email = to_email or target_email_alias or same_email
    if not src_email:
        raise ConfigError(f"{ctx}.from (or source_email/email) is required", path=f"{ctx}.from")
    if not tgt_email:
        raise ConfigError(f"{ctx}.to (or target_email/email) is required", path=f"{ctx}.to")

    src_default_method = source.auth.method if source.auth else _default_method_for_provider(source.provider)
    tgt_default_method = target.auth.method if target.auth else _default_method_for_provider(target.provider)

    src_auth = parse_auth_config(
        raw.get("source_auth"), context=f"{ctx}.source_auth", default_method=src_default_method, base_dir=base_dir
    )
    tgt_auth = parse_auth_config(
        raw.get("target_auth"), context=f"{ctx}.target_auth", default_method=tgt_default_method, base_dir=base_dir
    )
    api_auth = parse_auth_config(
        raw.get("target_gmail_api_auth"), context=f"{ctx}.target_gmail_api_auth", default_method="xoauth2", base_dir=base_dir
    )
    if "verified_full_imap" in raw and "gmail_full_visibility_verified" in raw:
        raise ConfigError(
            f"{ctx} sets both verified_full_imap and legacy gmail_full_visibility_verified; use verified_full_imap",
            path=ctx,
        )
    if "target_verified_full_imap" in raw and "target_gmail_full_visibility_verified" in raw:
        raise ConfigError(
            f"{ctx} sets both target_verified_full_imap and legacy target_gmail_full_visibility_verified; use target_verified_full_imap",
            path=ctx,
        )
    src_verified = _bool_val(
        raw.get("verified_full_imap", raw.get("gmail_full_visibility_verified", False)),
        f"{ctx}.verified_full_imap",
    )
    tgt_verified = _bool_val(
        raw.get("target_verified_full_imap", raw.get("target_gmail_full_visibility_verified", False)),
        f"{ctx}.target_verified_full_imap",
    )
    if src_verified and source.provider != "gmail":
        src_hint = (
            "For a Gmail target, set target_verified_full_imap: true (or target.verified_full_imap: true)."
            if target.provider == "gmail"
            else "Remove verified_full_imap on non-Gmail endpoints."
        )
        raise ConfigError(
            f"{ctx}.verified_full_imap is only valid when source.provider='gmail'",
            path=ctx,
            fix_hint=src_hint,
        )
    if tgt_verified and target.provider != "gmail":
        tgt_hint = (
            "For a Gmail source, set verified_full_imap: true (or source.verified_full_imap: true)."
            if source.provider == "gmail"
            else "Remove target_verified_full_imap on non-Gmail targets."
        )
        raise ConfigError(
            f"{ctx}.target_verified_full_imap is only valid when target.provider='gmail'",
            path=ctx,
            fix_hint=tgt_hint,
        )
    if api_auth is not None:
        if target.provider != "gmail":
            raise ConfigError(f"{ctx}.target_gmail_api_auth is only valid when target.provider='gmail'", path=ctx)
        if api_auth.method != "xoauth2" or api_auth.secret_source_count() == 0:
            raise ConfigError(f"{ctx}.target_gmail_api_auth must be xoauth2 with a token source", path=ctx)
    return AccountConfig(
        source_email=src_email,
        target_email=tgt_email,
        source_auth=src_auth,
        target_auth=tgt_auth,
        target_gmail_api_auth=api_auth,
        verified_full_imap=src_verified,
        target_verified_full_imap=tgt_verified,
    )


def _parse_migration_policy(raw: Any, *, accounts: tuple[AccountConfig, ...], target: EndpointConfig) -> MigrationPolicy:
    if raw is None:
        return MigrationPolicy()
    if not isinstance(raw, Mapping):
        raise ConfigError("migration must be an object", path="migration")
    _strict_keys(
        raw,
        {
            "target_mode",
            "merge_mode",
            "account_merge_mode",
            "folder_map",
            "use_preset_folder_map",
            "routing",
            # Accept v1 constants silently for backward compatibility
            "label_policy",
            "validation",
        },
        "migration",
    )
    if "label_policy" in raw and raw["label_policy"] != "single_copy_preserve_metadata":
        raise ConfigError("migration.label_policy must be 'single_copy_preserve_metadata'", path="migration.label_policy")
    if "validation" in raw and raw["validation"] != "manifest_exact":
        raise ConfigError("migration.validation must be 'manifest_exact'", path="migration.validation")

    target_mode = str(raw.get("target_mode", "empty")).strip().lower()
    if target_mode not in {"empty", "merge"}:
        raise ConfigError("migration.target_mode must be 'empty' or 'merge'", path="migration.target_mode")

    routing = RoutingConfig.from_dict(raw.get("routing"), context="migration.routing")

    if "merge_mode" in raw and "account_merge_mode" in raw:
        raise ConfigError(
            "migration sets both merge_mode and legacy account_merge_mode; use merge_mode",
            path="migration.merge_mode",
        )
    raw_merge = str(raw.get("merge_mode", raw.get("account_merge_mode", "auto"))).strip().lower()
    if raw_merge not in {"auto", "one_to_one", "many_to_one"}:
        raise ConfigError(
            "migration.merge_mode must be 'auto', 'one_to_one', or 'many_to_one'",
            path="migration.merge_mode",
        )
    if raw_merge == "auto":
        unique_targets = {provider_identity(target.provider, a.target_email) for a in accounts}
        merge_mode = "many_to_one" if (routing.enabled and len(accounts) > 1 and len(unique_targets) == 1) else "one_to_one"
    else:
        merge_mode = raw_merge

    use_preset = _bool_val(raw.get("use_preset_folder_map", True), "migration.use_preset_folder_map")
    folder_map_raw = raw.get("folder_map", {})
    if not isinstance(folder_map_raw, Mapping):
        raise ConfigError("migration.folder_map must be an object", path="migration.folder_map")
    folder_map: dict[str, str] = {}
    for k, v in folder_map_raw.items():
        if not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip():
            raise ConfigError("migration.folder_map entries must be non-empty strings", path="migration.folder_map")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in k) or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in v):
            raise ConfigError(
                "migration.folder_map keys and values must not contain control characters",
                path="migration.folder_map",
            )
        folder_map[k] = v
    if routing.enabled and folder_map:
        raise ConfigError(
            "migration.folder_map cannot be combined with migration.routing.enabled: true "
            "(routing rules replace folder_map)",
            path="migration.folder_map",
            fix_hint="Remove migration.folder_map and define folder destinations under migration.routing.global_rules or migration.routing.accounts.",
        )

    return MigrationPolicy(
        target_mode=target_mode,
        merge_mode=merge_mode,
        folder_map=folder_map,
        use_preset_folder_map=use_preset,
        routing=routing,
    )


def _parse_limits(raw: Any) -> LimitsConfig:
    if raw is None:
        return LimitsConfig()
    if not isinstance(raw, Mapping):
        raise ConfigError("limits must be an object", path="limits")
    _strict_keys(
        raw,
        {"throttle", "max_bytes_per_second", "retry_max_attempts", "imap_timeout_sec", "http_timeout_sec"},
        "limits",
    )
    if "throttle" in raw and raw["throttle"] is not None and "max_bytes_per_second" in raw and raw["max_bytes_per_second"] is not None:
        raise ConfigError(
            "limits cannot set both throttle and max_bytes_per_second; use max_bytes_per_second",
            path="limits",
        )
    max_bps = 0
    if "throttle" in raw and raw["throttle"] is not None:
        thr = raw["throttle"]
        if not isinstance(thr, Mapping):
            raise ConfigError("limits.throttle must be an object", path="limits.throttle")
        _strict_keys(thr, {"max_bytes_per_second"}, "limits.throttle")
        max_bps = _int_val(thr.get("max_bytes_per_second", 0), "limits.throttle.max_bytes_per_second", min_value=0)
    if "max_bytes_per_second" in raw and raw["max_bytes_per_second"] is not None:
        max_bps = _int_val(raw["max_bytes_per_second"], "limits.max_bytes_per_second", min_value=0)
    retry_attempts = _int_val(raw.get("retry_max_attempts", 5), "limits.retry_max_attempts", min_value=1, max_value=50)
    imap_timeout = _float_val(raw.get("imap_timeout_sec", 60.0), "limits.imap_timeout_sec", min_value=1.0)
    http_timeout = _float_val(raw.get("http_timeout_sec", 20.0), "limits.http_timeout_sec", min_value=1.0)
    return LimitsConfig(
        max_bytes_per_second=max_bps,
        retry_max_attempts=retry_attempts,
        imap_timeout_sec=imap_timeout,
        http_timeout_sec=http_timeout,
    )


_RESERVED_STAGING_ROOT_NAMES = frozenset(
    {
        "reports",
        "routing-plan.json",
        "gmail-configuration-plan.json",
        "workspace-alias-plan.json",
        "migration-report.json",
        "workflow.lock",
    }
)


def _reject_reserved_staging_names(source_names: list[str], *, context: str) -> None:
    for raw_name in source_names:
        san_src = sanitize_for_path(raw_name)
        if san_src.startswith(".") or san_src.casefold() in _RESERVED_STAGING_ROOT_NAMES:
            raise ConfigError(
                f"{context} {raw_name!r} collides with a reserved staging directory entry ({san_src!r})",
                path="accounts",
                fix_hint="Use a full email address or non-reserved source account identifier.",
            )


def _validate_cross_field_rules(cfg: MigrationConfig) -> MigrationConfig:
    """Validate cross-account, auth, routing, and Workspace alias invariants."""
    allow_many_to_one = cfg.migration.merge_mode == "many_to_one"
    unique_target_ids = {provider_identity(cfg.target.provider, a.target_email) for a in cfg.accounts}
    shared_single_target = allow_many_to_one and len(unique_target_ids) == 1
    multi_account = len(cfg.accounts) > 1

    seen_sources: dict[str, int] = {}
    seen_targets: dict[str, int] = {}
    source_users: dict[str, str] = {}
    target_users_by_target: dict[str, set[str]] = {}
    targets_by_user: dict[str, set[str]] = {}

    for idx, acct in enumerate(cfg.accounts):
        if cfg.target.panel is not None:
            canonical_email(acct.target_email, context=f"accounts[{idx}].to")
        src_id = provider_identity(cfg.source.provider, acct.source_email)
        tgt_id = provider_identity(cfg.target.provider, acct.target_email)
        if src_id in seen_sources:
            raise ConfigError(
                f"accounts[{idx}].from duplicates accounts[{seen_sources[src_id]}].from ({acct.source_email})",
                path=f"accounts[{idx}].from",
            )
        if tgt_id in seen_targets and not allow_many_to_one:
            raise ConfigError(
                f"accounts[{idx}].to duplicates accounts[{seen_targets[tgt_id]}].to ({acct.target_email})",
                path=f"accounts[{idx}].to",
                fix_hint="Set migration.merge_mode: many_to_one (or enable migration.routing) to merge multiple mailboxes into one target.",
            )
        seen_sources[src_id] = idx
        seen_targets[tgt_id] = idx

        # Check auth completeness & prevent accidental shared-credential reuse across distinct accounts
        for role, endpoint, override in (
            ("source", cfg.source, acct.source_auth),
            ("target", cfg.target, acct.target_auth),
        ):
            shared_ok = role == "target" and shared_single_target
            auth = override or endpoint.auth
            if auth is None or auth.secret_source_count() == 0:
                raise ConfigError(
                    f"accounts[{idx}].{role}_auth has no secret configured (and {role}.auth has none)",
                    path=f"accounts[{idx}].{role}_auth",
                    fix_hint=f"Set {role}_auth: file:secrets/... or env:VAR on accounts[{idx}].",
                )
            if auth.method not in PROVIDER_ALLOWED_AUTH_METHODS[endpoint.provider]:
                raise ConfigError(
                    f"accounts[{idx}].{role}_auth.method {auth.method!r} is not valid for {endpoint.provider}",
                    path=f"accounts[{idx}].{role}_auth",
                )
            if multi_account and override is None and not shared_ok:
                raise ConfigError(
                    f"accounts[{idx}].{role}_auth must be set per account in multi-account configs "
                    "(endpoint-level credentials would be reused across different accounts)",
                    path=f"accounts[{idx}].{role}_auth",
                )
            username, _ = cfg.effective_auth(acct, role=role)
            expected_email = acct.source_email if role == "source" else acct.target_email
            if endpoint.provider in {"gmail", "icloud"} and provider_identity(endpoint.provider, username) != provider_identity(endpoint.provider, expected_email):
                raise ConfigError(
                    f"accounts[{idx}].{role}_auth.username ({username!r}) must match {expected_email!r} for {endpoint.provider}",
                    path=f"accounts[{idx}].{role}_auth.username",
                )

        src_u, _ = cfg.effective_auth(acct, role="source")
        tgt_u, _ = cfg.effective_auth(acct, role="target")
        src_u_id = provider_identity(cfg.source.provider, src_u)
        tgt_u_id = provider_identity(cfg.target.provider, tgt_u)
        if src_u_id in source_users and source_users[src_u_id] != src_id:
            raise ConfigError(
                f"accounts[{idx}] reuses source login {src_u!r} across multiple source mailboxes",
                path=f"accounts[{idx}].source_auth",
            )
        source_users[src_u_id] = src_id
        target_users_by_target.setdefault(tgt_id, set()).add(tgt_u_id)
        targets_by_user.setdefault(tgt_u_id, set()).add(tgt_id)

    for tgt_u_id, tgt_ids in targets_by_user.items():
        if len(tgt_ids) > 1:
            raise ConfigError(
                f"Target login {tgt_u_id!r} is reused across different target addresses ({', '.join(sorted(tgt_ids))})",
                path="accounts",
            )
    if allow_many_to_one:
        for tgt_id, user_ids in target_users_by_target.items():
            if len(user_ids) > 1:
                raise ConfigError(
                    f"many_to_one merge into {tgt_id!r} requires every account to use the same target login",
                    path="accounts",
                )

    reject_sanitized_path_collisions([a.source_email for a in cfg.accounts], context="accounts.from")
    reject_sanitized_path_collisions([a.target_email for a in cfg.accounts], context="accounts.to")
    _reject_reserved_staging_names([a.source_email for a in cfg.accounts], context="accounts.from")

    # Routing validation
    routing = cfg.migration.routing
    if routing.enabled:
        configured_src_ids = {provider_identity(cfg.source.provider, a.source_email) for a in cfg.accounts}
        for route_acct in routing.accounts:
            if provider_identity(cfg.source.provider, route_acct) not in configured_src_ids:
                raise ConfigError(
                    f"migration.routing.accounts references unknown source account {route_acct!r}",
                    path=f"migration.routing.accounts.{route_acct}",
                )
        if len(unique_target_ids) != 1:
            raise ConfigError(
                "migration.routing requires all accounts to target one shared mailbox",
                path="migration.routing",
            )
        all_dests = [d for r in routing.global_rules for d in r.destinations]
        has_custom_default = False
        for acct_r in routing.accounts.values():
            if acct_r.default_label or acct_r.default_namespace:
                has_custom_default = True
            for r in acct_r.rules:
                all_dests.extend(r.destinations)
        has_custom = has_custom_default or any(d.kind == CUSTOM_LABEL for d in all_dests)
        has_gmail_sys = any(d.kind == GMAIL_SYSTEM for d in all_dests)
        has_mailbox = any(d.kind == GENERIC_MAILBOX for d in all_dests)
        if cfg.target.provider == "gmail":
            if has_mailbox:
                raise ConfigError(
                    "Gmail routing cannot use type: mailbox; use custom_label or gmail_system",
                    path="migration.routing",
                )
        else:
            if has_custom or has_gmail_sys or routing.filters:
                raise ConfigError(
                    "custom_label, gmail_system, and filters require target.provider='gmail'",
                    path="migration.routing",
                )
            for r in [*routing.global_rules, *(rr for ar in routing.accounts.values() for rr in ar.rules)]:
                if not r.exclude and len(r.destinations) != 1:
                    raise ConfigError(
                        "Non-Gmail routing rules must select exactly one mailbox destination",
                        path="migration.routing",
                    )

        # Deduplicate filters by canonical delivered_to
        seen_filters: dict[str, int] = {}
        for idx, flt in enumerate(routing.filters):
            if flt.delivered_to in seen_filters:
                raise ConfigError(
                    f"Duplicate Gmail filter for delivered_to {flt.delivered_to!r} at filters[{seen_filters[flt.delivered_to]}] and filters[{idx}]",
                    path=f"migration.routing.filters[{idx}]",
                )
            seen_filters[flt.delivered_to] = idx

        # Fix v1 bug: validate Gmail API auth consistently across ALL accounts (not just accounts[0])
        if cfg.target.provider == "gmail" and (has_custom or routing.filters):
            api_auths = [cfg.effective_gmail_api_auth(a) for a in cfg.accounts]
            if any(a is None for a in api_auths):
                raise ConfigError(
                    "Gmail custom labels/filters require OAuth2 (xoauth2) credentials for Gmail REST API; "
                    "app passwords cannot manage labels or filters",
                    path="target.gmail_api_auth",
                    fix_hint="Configure target.gmail_api_auth or target.auth with xoauth2:file:... or xoauth2:env:...",
                )
            distinct_api_auths = set(api_auths)
            if len(distinct_api_auths) > 1:
                raise ConfigError(
                    "Accounts sharing a Gmail target have conflicting target_gmail_api_auth settings",
                    path="accounts",
                )

    # Workspace alias validation
    ws = cfg.target.workspace_aliases
    if ws.enabled:
        if len(unique_target_ids) != 1:
            raise ConfigError(
                "target.workspace_aliases requires all accounts to target one shared Gmail mailbox",
                path="target.workspace_aliases",
            )
        shared_target = canonical_email(cfg.accounts[0].target_email, context="accounts[0].to")
        if ws.target_user is not None and ws.target_user != shared_target:
            raise ConfigError(
                f"target.workspace_aliases.target_user ({ws.target_user!r}) must match target email {shared_target!r}",
                path="target.workspace_aliases.target_user",
            )
        candidates = cfg.workspace_alias_candidates()
        if not candidates:
            raise ConfigError("target.workspace_aliases resolves to zero aliases after exclusions", path="target.workspace_aliases")
        if shared_target in candidates:
            raise ConfigError("target.workspace_aliases cannot add the target user as its own alias", path="target.workspace_aliases")
        if not routing.enabled:
            raise ConfigError(
                "target.workspace_aliases requires migration.routing with a delivered_to filter for every alias",
                path="target.workspace_aliases",
            )
        filter_addrs = {f.delivered_to for f in routing.filters}
        missing = [a for a in candidates if a not in filter_addrs]
        if missing:
            raise ConfigError(
                f"target.workspace_aliases requires a routing filter for every alias; missing: {', '.join(missing)}",
                path="migration.routing.filters",
                fix_hint=f"Add migration.routing.filters entries for: {', '.join(missing)}",
            )

    return cfg


def _parse_legacy_dict(data: Mapping[str, Any]) -> MigrationConfig:
    """Parse legacy `export.pass.config.json` / `import.pass.config.json` into unified MigrationConfig."""
    _strict_keys(data, {"server", "source_server", "accounts"}, "legacy config")
    raw_server = data.get("server")
    if not isinstance(raw_server, Mapping):
        raise ConfigError("Legacy config must include a 'server' object", path="server")

    def parse_legacy_server(raw_srv: Mapping[str, Any], ctx: str) -> EndpointConfig:
        _strict_keys(raw_srv, {"host", "port", "ssl", "starttls"}, ctx)
        host_raw = _opt_str(raw_srv, "host", ctx)
        if not host_raw:
            raise ConfigError(f"{ctx}.host is required", path=f"{ctx}.host")
        host = canonical_hostname(host_raw, context=f"{ctx}.host")
        known_prov = KNOWN_PROVIDER_HOSTS.get(host)
        if known_prov is not None:
            raise ConfigError(
                f"{ctx}.host {host!r} is a known {known_prov} host; use unified v2 provider config instead",
                path=f"{ctx}.host",
                fix_hint=f"Use v2 YAML with provider: {known_prov} (host {PROVIDER_DEFAULT_HOSTS[known_prov]!r}) so provider safeguards run.",
            )
        port = _int_val(raw_srv.get("port", 993), f"{ctx}.port", min_value=1, max_value=65535)
        use_ssl = _bool_val(raw_srv.get("ssl", True), f"{ctx}.ssl")
        starttls = _bool_val(raw_srv.get("starttls", False), f"{ctx}.starttls")
        if use_ssl and starttls:
            raise ConfigError(f"{ctx}.ssl and {ctx}.starttls cannot both be true", path=ctx)
        if not use_ssl and not starttls:
            raise ConfigError(f"{ctx} refuses cleartext IMAP; enable ssl or starttls", path=ctx)
        return EndpointConfig(provider="imap", host=host, port=port, ssl=use_ssl, starttls=starttls)

    target_ep = parse_legacy_server(raw_server, "server")
    raw_src_server = data.get("source_server")
    if raw_src_server is not None:
        if not isinstance(raw_src_server, Mapping):
            raise ConfigError("source_server must be an object", path="source_server")
        source_ep = parse_legacy_server(raw_src_server, "source_server")
    else:
        source_ep = target_ep

    accounts_raw = data.get("accounts")
    if not isinstance(accounts_raw, list) or not accounts_raw:
        raise ConfigError("Config must include a non-empty 'accounts' list", path="accounts")
    accounts: list[AccountConfig] = []
    for idx, item in enumerate(accounts_raw):
        ctx = f"accounts[{idx}]"
        if not isinstance(item, Mapping):
            raise ConfigError(f"{ctx} must be an object", path=ctx)
        _strict_keys(item, {"email", "password"}, ctx)
        email = _opt_str(item, "email", ctx)
        if not email:
            raise ConfigError(f"{ctx}.email is required", path=f"{ctx}.email")
        pw = item.get("password")
        if not isinstance(pw, str):
            raise ConfigError(f"{ctx}.password must be a string", path=f"{ctx}.password")
        auth = AuthConfig(method="password", password=pw or None)
        accounts.append(AccountConfig(source_email=email, target_email=email, source_auth=auth, target_auth=auth))

    reject_sanitized_path_collisions([a.source_email for a in accounts], context="accounts.email")
    _reject_reserved_staging_names([a.source_email for a in accounts], context="accounts.email")
    seen: set[str] = set()
    for idx, a in enumerate(accounts):
        key = provider_identity("imap", a.source_email)
        if key in seen:
            raise ConfigError(f"Duplicate account in legacy config: {a.source_email}", path=f"accounts[{idx}].email")
        seen.add(key)

    return MigrationConfig(
        source=source_ep,
        target=target_ep,
        accounts=tuple(accounts),
        migration=MigrationPolicy(target_mode="merge", merge_mode="one_to_one", use_preset_folder_map=False),
        config_format="legacy",
    )


def parse_config_dict(data: Any, *, base_dir: Path | None = None) -> MigrationConfig:
    """Parse a v2 YAML/JSON, v1 provider JSON, or legacy JSON dictionary into MigrationConfig."""
    if not isinstance(data, Mapping):
        raise ConfigError("Config root must be a YAML/JSON object", path="$")

    # Detect legacy shape (`server` without `source`/`target`)
    if "server" in data and "source" not in data and "target" not in data:
        return _parse_legacy_dict(data)

    # Helpful error if user wrote source without target or vice versa (fixes v1 fallthrough trap!)
    if ("source" in data) != ("target" in data):
        missing = "target" if "source" in data else "source"
        raise ConfigError(
            f"Config is missing required top-level '{missing}' object",
            path=missing,
            fix_hint=f"Add a '{missing}:' section specifying provider (gmail, icloud, or imap).",
        )

    _strict_keys(data, {"version", "$schema", "source", "target", "accounts", "migration", "limits"}, "config")
    version = data.get("version")
    if version is not None and (isinstance(version, bool) or not isinstance(version, int) or version not in {1, 2}):
        raise ConfigError(f"Unsupported config version: {version!r} (expected integer 2)", path="version")

    accounts_raw = data.get("accounts")
    if not isinstance(accounts_raw, list) or not accounts_raw:
        raise ConfigError("Config must include a non-empty 'accounts' list", path="accounts")
    cfg_format = (
        "v2"
        if version == 2 or any(isinstance(a, Mapping) and ("from" in a or "to" in a) for a in accounts_raw)
        else "v1"
    )

    source = _parse_endpoint(data.get("source"), context="source", base_dir=base_dir)
    target = _parse_endpoint(data.get("target"), context="target", base_dir=base_dir)
    accounts = tuple(
        _parse_account(item, index=i, source=source, target=target, base_dir=base_dir)
        for i, item in enumerate(accounts_raw)
    )
    policy = _parse_migration_policy(data.get("migration"), accounts=accounts, target=target)
    limits = _parse_limits(data.get("limits"))

    cfg = MigrationConfig(
        source=source,
        target=target,
        accounts=accounts,
        migration=policy,
        limits=limits,
        config_format=cfg_format,
    )
    return _validate_cross_field_rules(cfg)


MAX_CONFIG_FILE_BYTES = 16 * 1024 * 1024


def load_config(path: str | Path) -> MigrationConfig:
    """Load and validate a YAML or JSON migration config from disk."""
    cfg_path = Path(path)
    open_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(cfg_path), open_flags)
    except FileNotFoundError as exc:
        raise ConfigError(
            f"Config file not found: {cfg_path}",
            code=ErrorCode.CONFIG_NOT_FOUND,
            path=str(cfg_path),
        ) from exc
    except OSError as exc:
        raise ConfigError(
            f"Failed to open config file {cfg_path}: {exc}",
            code=ErrorCode.PATH_UNSAFE,
            path=str(cfg_path),
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError(
                f"Config path must be a regular file: {cfg_path}",
                code=ErrorCode.PATH_UNSAFE,
                path=str(cfg_path),
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_CONFIG_FILE_BYTES:
                raise ConfigError(
                    f"Config file exceeds maximum size ({MAX_CONFIG_FILE_BYTES} bytes): {cfg_path}",
                    code=ErrorCode.PATH_UNSAFE,
                    path=str(cfg_path),
                )
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
    except ConfigError:
        raise
    except OSError as exc:
        raise ConfigError(f"Failed to read config file {cfg_path}: {exc}", path=str(cfg_path)) from exc
    finally:
        os.close(fd)

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"Failed to read UTF-8 config file {cfg_path}: {exc}", path=str(cfg_path)) from exc

    try:
        data = json.loads(raw_text) if cfg_path.suffix.lower() == ".json" else yaml.safe_load(raw_text)
    except yaml.MarkedYAMLError as exc:
        _quoted_tok_re = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"")
        parts: list[str] = []
        if exc.problem:
            parts.append(redact_text(_quoted_tok_re.sub("[REDACTED]", str(exc.problem).strip())))
        if exc.context:
            parts.append(redact_text(_quoted_tok_re.sub("[REDACTED]", str(exc.context).strip())))
        mark = exc.problem_mark or exc.context_mark
        loc = f" (line {mark.line + 1}, column {mark.column + 1})" if mark is not None else ""
        detail = "; ".join(parts) if parts else "invalid YAML syntax"
        raise ConfigError(
            f"Syntax error parsing {cfg_path.name}{loc}: {detail}",
            path=str(cfg_path),
            fix_hint="Check YAML indentation, quoting, or punctuation at the reported line and column.",
        ) from None
    except json.JSONDecodeError as exc:
        raise ConfigError(
            f"Syntax error parsing {cfg_path.name} (line {exc.lineno}, column {exc.colno}): {redact_text(exc.msg)}",
            path=str(cfg_path),
            fix_hint="Check JSON punctuation and quoting at the reported line and column.",
        ) from None
    except Exception as exc:
        raise ConfigError(
            f"Syntax error parsing {cfg_path.name}: {type(exc).__name__}",
            path=str(cfg_path),
            fix_hint="Check YAML indentation or JSON punctuation.",
        ) from None
    return parse_config_dict(data, base_dir=cfg_path.parent)


def upgrade_config_to_v2_yaml(path: str | Path, *, out_dir: Path | None = None) -> str:
    """Load any v1 provider or legacy JSON config and emit clean, reloadable v2 YAML."""
    from mailmigrate.config.schema import dump_config_yaml

    cfg_path = Path(path)
    cfg = load_config(cfg_path)
    target_base = out_dir.resolve() if out_dir is not None else cfg_path.parent.resolve()
    return dump_config_yaml(cfg, preserve_secret_refs=True, base_dir=target_base)

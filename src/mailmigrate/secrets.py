"""Single unified secret parser & resolver (file:, env:, inline, and structured auth)."""

from __future__ import annotations

import os
from pathlib import Path

from mailmigrate.errors import ErrorCode, SecretError
from mailmigrate.fs_safe import read_secret_file


def resolve_secret_spec(
    *,
    password: str | None = None,
    password_file: str | None = None,
    token_file: str | None = None,
    env_var: str | None = None,
    label: str = "credential",
) -> str:
    """Resolve a single secret from file, environment variable, or inline value."""
    sources = [
        name
        for name, val in (
            ("password", password),
            ("password_file", password_file),
            ("token_file", token_file),
            ("env_var", env_var),
        )
        if val is not None
    ]
    if not sources:
        raise SecretError(
            f"{label} has no secret source configured",
            code=ErrorCode.SECRET_UNAVAILABLE,
            fix_hint=f"Provide a secret via file:, env:, password_file, token_file, or env_var for {label}.",
        )
    if len(sources) > 1:
        raise SecretError(
            f"{label} specifies multiple secret sources ({', '.join(sources)}); use exactly one",
            code=ErrorCode.CONFIG_INVALID,
        )

    if env_var is not None:
        value = os.environ.get(env_var)
        if value is None or value == "":
            raise SecretError(
                f"{label} environment variable {env_var!r} is not set or empty",
                code=ErrorCode.SECRET_UNAVAILABLE,
                fix_hint=f"Export {env_var} in your shell before running mailmigrate.",
            )
        return value

    if token_file is not None:
        value = read_secret_file(Path(token_file), label=f"{label} token file")
        if not value:
            raise SecretError(
                f"{label} token file is empty: {token_file}",
                code=ErrorCode.SECRET_UNAVAILABLE,
                path=token_file,
                fix_hint=f"Write a valid OAuth bearer token into {token_file}.",
            )
        return value

    if password_file is not None:
        value = read_secret_file(Path(password_file), label=f"{label} password file")
        if not value:
            raise SecretError(
                f"{label} password file is empty: {password_file}",
                code=ErrorCode.SECRET_UNAVAILABLE,
                path=password_file,
                fix_hint=f"Write the mailbox or app password into {password_file}.",
            )
        return value

    assert password is not None
    if password == "":
        raise SecretError(
            f"{label} inline secret is empty",
            code=ErrorCode.SECRET_UNAVAILABLE,
        )
    return password


def parse_cli_secret_spec(
    spec: str,
    *,
    label: str,
    base_dir: Path | None = None,
    require_ref: bool = False,
) -> str:
    """Resolve a CLI secret shorthand (`file:path`, `env:VAR`, or raw literal when allowed)."""
    if spec.startswith("file:"):
        raw = spec[len("file:") :].strip()
        if not raw:
            raise SecretError(f"{label} file: path cannot be empty", code=ErrorCode.CONFIG_INVALID)
        p = Path(raw).expanduser()
        if not p.is_absolute() and base_dir is not None:
            p = base_dir / p
        return resolve_secret_spec(password_file=str(p), label=label)
    if spec.startswith("env:"):
        var = spec[len("env:") :].strip()
        if not var:
            raise SecretError(f"{label} env: variable name cannot be empty", code=ErrorCode.CONFIG_INVALID)
        return resolve_secret_spec(env_var=var, label=label)
    if require_ref:
        raise SecretError(
            f"{label} must use 'file:<path>' or 'env:<VAR>' (inline literal secrets are not accepted on CLI flags)",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Store the credential in a 0600 file or environment variable and pass file:<path> or env:<VAR>.",
        )
    if spec == "":
        raise SecretError(f"{label} cannot be empty", code=ErrorCode.SECRET_UNAVAILABLE)
    return spec

"""Thin compatibility adapter mapping old `--mode ... --output-dir ... --input-dir ...` CLI flags."""

from __future__ import annotations

import argparse
import os
import shlex
import sys
from collections.abc import Sequence
from typing import Any, NoReturn

from mailmigrate.config.models import AuthConfig, MigrationConfig, PanelConfig
from mailmigrate.email_utils import validate_panel_username
from mailmigrate.errors import ConfigError, ErrorCode


class JsonFriendlyArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises `ConfigError(INVALID_ARGS)` instead of exiting with plain text."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("allow_abbrev", False)
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> NoReturn:
        raise ConfigError(
            message,
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Run with --help to see valid commands, flags, and argument values.",
        )

_LEGACY_DEFAULT_CONFIGS = {
    "export": "export.pass.config.json",
    "test": "export.pass.config.json",
    "audit": "export.pass.config.json",
    "import": "import.pass.config.json",
    "validate": "import.pass.config.json",
    "preflight": "migration.config.json",
    "migrate": "migration.config.json",
}


def is_legacy_mode_argv(argv: Sequence[str]) -> bool:
    return any(tok == "--mode" or tok.startswith("--mode=") for tok in argv)


def translate_legacy_argv(argv: Sequence[str]) -> tuple[list[str], dict[str, object]]:
    """Translate legacy `--mode` flags into v2 subcommand argv + optional panel override dict."""
    parser = JsonFriendlyArgumentParser(
        prog="imapsync_bulk_migrator.py",
        add_help=True,
        description=(
            "Deprecated legacy --mode compatibility shim. "
            "Prefer `mailmigrate` v2 subcommands (`mailmigrate --help`) and upgrade configs with "
            "`mailmigrate config upgrade <old.json> -o migration.yaml`."
        ),
    )
    parser.add_argument("--mode", required=True, choices=list(_LEGACY_DEFAULT_CONFIGS))
    parser.add_argument("--config", default=None)
    parser.add_argument("--output-dir", default=None)
    parser.add_argument("--input-dir", default=None)
    parser.add_argument("--max-workers", type=int, default=None)
    parser.add_argument("--ignore-errors", action="store_true")
    parser.add_argument("--log-dir", default=None)
    parser.add_argument("--min-free-gb", type=float, default=None)
    parser.add_argument("--imap-timeout", type=float, default=None)
    parser.add_argument("--no-audit-after-export", action="store_true")
    parser.add_argument("--audit-offline", action="store_true")
    parser.add_argument("--no-connectivity-test", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--report-file", default=None)
    parser.add_argument("--resync-missing", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--no-log-file", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("-q", "--quiet", action="store_true")

    # Legacy panel CLI flags
    parser.add_argument("--auto-provision-da", action="store_true")
    parser.add_argument("--da-url", default=None)
    parser.add_argument("--da-username", default=None)
    parser.add_argument("--da-password", default=None)
    parser.add_argument("--da-password-file", default=None)
    parser.add_argument("--da-password-env", default=None)
    parser.add_argument("--da-no-verify-ssl", action="store_true")
    parser.add_argument("--da-dry-run", action="store_true")
    parser.add_argument("--da-quota-mb", type=int, default=0)

    parser.add_argument("--auto-provision-cpanel", action="store_true")
    parser.add_argument("--cpanel-url", default=None)
    parser.add_argument("--cpanel-username", default=None)
    parser.add_argument("--cpanel-password", default=None)
    parser.add_argument("--cpanel-password-file", default=None)
    parser.add_argument("--cpanel-password-env", default=None)
    parser.add_argument("--cpanel-token", default=None)
    parser.add_argument("--cpanel-token-file", default=None)
    parser.add_argument("--cpanel-token-env", default=None)
    parser.add_argument("--cpanel-no-verify-ssl", action="store_true")
    parser.add_argument("--cpanel-dry-run", action="store_true")
    parser.add_argument("--cpanel-quota-mb", type=int, default=0)

    parser.add_argument("--reset", action="store_true")
    parser.add_argument("--reset-confirm", default=None)

    ns = parser.parse_args(list(argv))

    if ns.mode in {"test", "preflight", "migrate"} and ns.no_connectivity_test:
        raise ConfigError(f"--no-connectivity-test is not valid with --mode {ns.mode}", code=ErrorCode.INVALID_ARGS)
    if ns.resync_missing:
        raise ConfigError(
            "--resync-missing is removed in v2; rerun `mailmigrate export` and `mailmigrate import` with the same --dir for safe resumable sync",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Rerun with the same staging directory instead of --resync-missing.",
        )
    if ns.mode == "migrate" and ns.no_audit_after_export:
        raise ConfigError("--no-audit-after-export is not valid with --mode migrate", code=ErrorCode.INVALID_ARGS)
    if ns.auto_provision_da and ns.auto_provision_cpanel:
        raise ConfigError("Choose only one of --auto-provision-da or --auto-provision-cpanel", code=ErrorCode.INVALID_ARGS)
    if ns.da_quota_mb < 0:
        raise ConfigError("--da-quota-mb must be >= 0", code=ErrorCode.INVALID_ARGS)
    if ns.cpanel_quota_mb < 0:
        raise ConfigError("--cpanel-quota-mb must be >= 0", code=ErrorCode.INVALID_ARGS)
    if (ns.reset or ns.reset_confirm) and ns.mode not in {"import", "migrate"}:
        raise ConfigError(f"--reset is only valid with --mode import or --mode migrate (not {ns.mode})", code=ErrorCode.INVALID_ARGS)
    if (ns.auto_provision_da or ns.auto_provision_cpanel or ns.da_dry_run or ns.cpanel_dry_run) and ns.mode not in {"import", "migrate"}:
        raise ConfigError(f"Panel provisioning flags are only valid with --mode import or --mode migrate (not {ns.mode})", code=ErrorCode.INVALID_ARGS)
    if ns.dry_run and ns.mode not in {"migrate", "import", "preflight"}:
        raise ConfigError(f"--dry-run is not valid with --mode {ns.mode}", code=ErrorCode.INVALID_ARGS)
    if ns.report_file and ns.mode not in {"migrate", "preflight"}:
        raise ConfigError(f"--report-file is only valid with --mode migrate or --mode preflight (not {ns.mode})", code=ErrorCode.INVALID_ARGS)

    # Map mode -> v2 subcommand (preflight with --report-file maps cleanly to `run --dry-run --report-file`)
    cmd_map = {
        "migrate": "run",
        "preflight": "run" if ns.report_file else "preflight",
        "export": "export",
        "audit": "audit",
        "import": "import",
        "validate": "validate",
        "test": "doctor",
    }
    subcmd = cmd_map[ns.mode]
    for flag_name, flag_val in (
        ("--config", ns.config),
        ("--output-dir", ns.output_dir),
        ("--input-dir", ns.input_dir),
        ("--log-dir", ns.log_dir),
        ("--report-file", ns.report_file),
    ):
        if flag_val is not None and not str(flag_val).strip():
            raise ConfigError(
                f"{flag_name} cannot be empty or whitespace",
                code=ErrorCode.INVALID_ARGS,
                fix_hint=f"Pass a valid path to {flag_name} or omit the flag to use the default.",
            )
    cfg_path = ns.config or _LEGACY_DEFAULT_CONFIGS[ns.mode]
    staging = (
        ns.input_dir
        if ns.mode in {"audit", "import", "validate"} and ns.input_dir
        else (ns.output_dir or ns.input_dir or "./exported")
    )

    new_argv: list[str] = []
    if ns.json:
        new_argv.append("--json")
    if ns.verbose:
        new_argv.append("--verbose")
    if ns.quiet:
        new_argv.append("--quiet")

    new_argv.append(subcmd)
    new_argv.append(cfg_path)
    if ns.max_workers is not None:
        new_argv.extend(["--max-workers", str(ns.max_workers)])
    if ns.imap_timeout is not None:
        new_argv.extend(["--imap-timeout", str(ns.imap_timeout)])
    if ns.min_free_gb is not None and subcmd in {"doctor", "preflight", "export", "run"}:
        new_argv.extend(["--min-free-gb", str(ns.min_free_gb)])
    if ns.log_dir and subcmd in {"preflight", "export", "audit", "import", "validate", "run"}:
        new_argv.extend(["--log-dir", ns.log_dir])
    if ns.no_log_file and subcmd in {"preflight", "export", "audit", "import", "validate", "run"}:
        new_argv.append("--no-log-file")
    if ns.ignore_errors and subcmd in {"export", "import", "run"}:
        new_argv.append("--ignore-errors")
    if subcmd != "doctor":
        new_argv.extend(["--dir", staging])
    else:
        if ns.output_dir or ns.input_dir:
            new_argv.extend(["--dir", staging])
        new_argv.append("--online")

    if subcmd == "export" and ns.no_audit_after_export:
        new_argv.append("--no-audit")
    if subcmd == "audit" and not ns.audit_offline:
        new_argv.append("--remote")
    if ns.reset_confirm and not ns.reset:
        raise ConfigError(
            "--reset-confirm requires --reset",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Pass --reset alongside --reset-confirm (after previewing with --dry-run), or omit --reset-confirm.",
        )
    if subcmd == "run":
        if ns.mode == "preflight" or ns.dry_run or ns.da_dry_run or ns.cpanel_dry_run:
            new_argv.append("--dry-run")
        if ns.report_file:
            new_argv.extend(["--report-file", ns.report_file])
        if ns.reset:
            new_argv.append("--reset")
            if ns.reset_confirm:
                new_argv.extend(["--reset-confirm", ns.reset_confirm])
    if subcmd == "import":
        if ns.dry_run or ns.da_dry_run or ns.cpanel_dry_run:
            new_argv.append("--dry-run")
        if ns.reset:
            new_argv.append("--reset")
            if ns.reset_confirm:
                new_argv.extend(["--reset-confirm", ns.reset_confirm])

    panel_override: dict[str, object] = {}
    if ns.auto_provision_da:
        if not ns.da_url or not ns.da_username:
            raise ConfigError("--auto-provision-da requires --da-url and --da-username", code=ErrorCode.INVALID_ARGS)
        da_user = validate_panel_username(ns.da_username, label="--da-username")
        spec = _pick_one_secret(
            [
                ("file", ns.da_password_file),
                ("env", ns.da_password_env),
                ("raw", ns.da_password),
            ],
            "DirectAdmin password",
        )
        panel_override = {
            "panel": PanelConfig(
                panel_type="directadmin",
                url=ns.da_url,
                username=da_user,
                auth=spec,
                quota_mb=ns.da_quota_mb,
                verify_ssl=not ns.da_no_verify_ssl,
            )
        }
    elif ns.auto_provision_cpanel:
        if not ns.cpanel_url or not ns.cpanel_username:
            raise ConfigError("--auto-provision-cpanel requires --cpanel-url and --cpanel-username", code=ErrorCode.INVALID_ARGS)
        cp_user = validate_panel_username(ns.cpanel_username, label="--cpanel-username")
        has_pw = any(v is not None for v in (ns.cpanel_password, ns.cpanel_password_file, ns.cpanel_password_env))
        has_tok = any(v is not None for v in (ns.cpanel_token, ns.cpanel_token_file, ns.cpanel_token_env))
        if has_pw == has_tok:
            raise ConfigError("cPanel requires either password or token, not both", code=ErrorCode.INVALID_ARGS)
        if has_tok:
            spec = _pick_one_secret(
                [("file", ns.cpanel_token_file), ("env", ns.cpanel_token_env), ("raw", ns.cpanel_token)],
                "cPanel API token",
            )
        else:
            spec = _pick_one_secret(
                [("file", ns.cpanel_password_file), ("env", ns.cpanel_password_env), ("raw", ns.cpanel_password)],
                "cPanel password",
            )
        panel_override = {
            "panel": PanelConfig(
                panel_type="cpanel",
                url=ns.cpanel_url,
                username=cp_user,
                auth=spec,
                use_token=has_tok,
                quota_mb=ns.cpanel_quota_mb,
                verify_ssl=not ns.cpanel_no_verify_ssl,
            )
        }

    json_env = os.environ.get("MAILMIGRATE_FORMAT", "").strip().lower() == "json"
    if not ns.json and not json_env:
        if ns.no_connectivity_test:
            print(
                "[deprecated] --no-connectivity-test is ignored in v2 (stages connect directly during execution).",
                file=sys.stderr,
            )
        mapped_cmd = f"mailmigrate {subcmd}"
        if subcmd == "run" and ns.mode == "preflight":
            mapped_cmd += " --dry-run"
        elif subcmd == "doctor":
            mapped_cmd += " --online"
        elif subcmd == "audit" and not ns.audit_offline:
            mapped_cmd += " --remote"
        print(
            f"[deprecated] Legacy --mode {ns.mode} mapped to `{mapped_cmd}`. "
            f"Run `mailmigrate config upgrade {shlex.quote(cfg_path)} -o migration.yaml` to switch to v2 YAML.",
            file=sys.stderr,
        )
    return new_argv, panel_override


def translate_legacy_indexer_with_overrides(
    panel_type: str,
    argv: Sequence[str],
) -> tuple[list[str], dict[str, object]]:
    """Translate legacy `directadmin_indexer.py` / `cpanel_indexer.py` flags safely, keeping literal secrets out of argv re-parsing."""
    parser = JsonFriendlyArgumentParser(
        prog=f"{panel_type}_indexer.py",
        add_help=True,
        description=f"Legacy shim for `mailmigrate index {panel_type}` (discovers mailboxes and writes a config).",
    )
    parser.add_argument("--url", required=True, help=f"{panel_type} HTTPS base URL")
    parser.add_argument("--user", "--username", dest="username", required=True, help=f"{panel_type} API username")
    parser.add_argument("--secret", default=None, help="Credential shorthand: file:<path> or env:<VAR>")
    parser.add_argument("--password", default=None, help="Panel password (prefer --password-file or --password-env)")
    parser.add_argument("--password-file", default=None, help="Path to file containing panel password")
    parser.add_argument("--password-env", default=None, help="Environment variable containing panel password")
    if panel_type == "cpanel":
        parser.add_argument("--token", default=None, help="cPanel UAPI token (or file:<path> / env:<VAR>)")
        parser.add_argument("--token-file", default=None, help="Path to file containing cPanel UAPI token")
        parser.add_argument("--token-env", default=None, help="Environment variable containing cPanel UAPI token")
    parser.add_argument("--default-password", default=None, help="Default mailbox password for legacy JSON output")
    parser.add_argument("--default-password-file", default=None, help="File containing default mailbox password")
    parser.add_argument("--default-password-env", default=None, help="Env var containing default mailbox password")
    parser.add_argument("--imap-host", required=True, help="IMAP hostname to write into generated config")
    parser.add_argument("--imap-port", type=int, default=None, help="IMAP port (993 for SSL, 143 for STARTTLS)")
    parser.add_argument("--starttls", "--imap-starttls", dest="starttls", action="store_true", help="Use STARTTLS instead of implicit SSL")
    parser.add_argument("--imap-ssl", action="store_true", help="Use implicit SSL on IMAP (default)")
    parser.add_argument("--no-imap-ssl", action="store_true", help="Disable implicit SSL (uses STARTTLS)")
    parser.add_argument("--no-verify-ssl", action="store_true", help="Disable TLS verification for panel API")
    parser.add_argument("--domains", default=None, help="Comma-separated domains to include")
    parser.add_argument("--all", dest="select_all", action="store_true", help="Include all discovered domains")
    parser.add_argument("--format", dest="out_format", choices=["yaml", "legacy"], default=None, help="Output format (default: legacy)")
    parser.add_argument("-o", "--out", "--output", dest="out", default=None, help="Output config path")
    parser.add_argument("--force", "--overwrite", dest="force", action="store_true", help="Overwrite existing output file")
    parser.add_argument("--json", action="store_true", help="Output structured JSON envelope on stdout")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose logging on stderr")
    parser.add_argument("-q", "--quiet", action="store_true", help="Only log errors on stderr")

    ns = parser.parse_args(list(argv))
    if ns.imap_ssl and (ns.starttls or ns.no_imap_ssl):
        raise ConfigError("Cannot combine --imap-ssl with --imap-starttls/--no-imap-ssl", code=ErrorCode.INVALID_ARGS)
    use_starttls = bool(ns.starttls or ns.no_imap_ssl)

    # Tuple: (cred_flag, value, is_literal_raw_secret)
    secret_specs: list[tuple[str, str, bool]] = []
    if ns.secret is not None:
        secret_specs.append(("secret", ns.secret, False))
    if ns.password is not None:
        secret_specs.append(("secret", ns.password, True))
    if ns.password_file is not None:
        secret_specs.append(("secret", f"file:{ns.password_file}", False))
    if ns.password_env is not None:
        secret_specs.append(("secret", f"env:{ns.password_env}", False))
    if panel_type == "cpanel":
        if ns.token is not None:
            # Support both literal tokens AND `file:`/`env:` shorthands matching `mailmigrate index cpanel --token`!
            tok_is_ref = ns.token.startswith(("file:", "env:"))
            secret_specs.append(("token", ns.token, not tok_is_ref))
        if ns.token_file is not None:
            secret_specs.append(("token", f"file:{ns.token_file}", False))
        if ns.token_env is not None:
            secret_specs.append(("token", f"env:{ns.token_env}", False))

    if len(secret_specs) != 1:
        raise ConfigError(
            "Provide exactly one panel credential flag (--secret / --password-file / --password-env / --password"
            + (" / --token / --token-file / --token-env)" if panel_type == "cpanel" else ")"),
            code=ErrorCode.INVALID_ARGS,
        )
    cred_flag, cred_val, cred_is_literal = secret_specs[0]

    default_pw_specs: list[tuple[str, bool]] = []
    if ns.default_password is not None:
        default_pw_specs.append((ns.default_password, True))
    if ns.default_password_file is not None:
        default_pw_specs.append((f"file:{ns.default_password_file}", False))
    if ns.default_password_env is not None:
        default_pw_specs.append((f"env:{ns.default_password_env}", False))
    if len(default_pw_specs) > 1:
        raise ConfigError(
            "Provide at most one of --default-password, --default-password-file, or --default-password-env",
            code=ErrorCode.INVALID_ARGS,
        )

    out_format = ns.out_format or "legacy"
    if ns.out is not None and not str(ns.out).strip():
        raise ConfigError(
            "--out cannot be empty or whitespace",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Pass a valid output file path with -o/--out or omit it to use the default.",
        )
    out_path = ns.out or ("export.pass.config.json" if out_format == "legacy" else "migration.yaml")

    def _append_opt(argv_out: list[str], flag: str, val: str) -> None:
        if val.startswith("-"):
            argv_out.append(f"{flag}={val}")
        else:
            argv_out.extend([flag, val])

    overrides: dict[str, object] = {}
    translated: list[str] = ["index", panel_type]
    if ns.json:
        translated.append("--json")
    if ns.verbose:
        translated.append("--verbose")
    if ns.quiet:
        translated.append("--quiet")
    _append_opt(translated, "--url", ns.url)
    _append_opt(translated, "--user", ns.username)
    _append_opt(translated, "--imap-host", ns.imap_host)
    if cred_is_literal:
        if not cred_val:
            raise ConfigError(f"{panel_type} credential cannot be empty", code=ErrorCode.SECRET_UNAVAILABLE)
        overrides["literal_secret"] = cred_val
        overrides["use_token"] = cred_flag == "token"
    else:
        _append_opt(translated, f"--{cred_flag}", cred_val)
    if ns.imap_port is not None:
        translated.extend(["--imap-port", str(ns.imap_port)])
    if use_starttls:
        translated.append("--starttls")
    if ns.no_verify_ssl:
        translated.append("--no-verify-ssl")
    if ns.domains is not None:
        _append_opt(translated, "--domains", ns.domains)
    if ns.select_all:
        translated.append("--all")
    if default_pw_specs:
        dpw_val, dpw_is_literal = default_pw_specs[0]
        if dpw_is_literal:
            overrides["literal_default_password"] = dpw_val
        else:
            _append_opt(translated, "--default-password", dpw_val)
    translated.extend(["--format", out_format])
    _append_opt(translated, "-o", out_path)
    if ns.force:
        translated.append("--force")
    return translated, overrides


def translate_legacy_indexer_argv(panel_type: str, argv: Sequence[str]) -> list[str]:
    """Translate legacy `directadmin_indexer.py` / `cpanel_indexer.py` flags into `mailmigrate index <panel>` argv."""
    translated, overrides = translate_legacy_indexer_with_overrides(panel_type, argv)
    if "literal_secret" in overrides:
        flag = "token" if overrides.get("use_token") else "secret"
        val = str(overrides["literal_secret"])
        if val.startswith("-"):
            translated.append(f"--{flag}={val}")
        else:
            translated.extend([f"--{flag}", val])
    if "literal_default_password" in overrides:
        dpw = str(overrides["literal_default_password"])
        if dpw.startswith("-"):
            translated.append(f"--default-password={dpw}")
        else:
            translated.extend(["--default-password", dpw])
    return translated


def _pick_one_secret(sources: list[tuple[str, str | None]], label: str) -> AuthConfig:
    chosen = [(kind, val) for kind, val in sources if val is not None]
    if not chosen:
        raise ConfigError(f"{label} is required", code=ErrorCode.INVALID_ARGS)
    if len(chosen) > 1:
        raise ConfigError(f"{label} must be provided by only one flag", code=ErrorCode.INVALID_ARGS)
    kind, val = chosen[0]
    assert val is not None
    if kind == "file":
        return AuthConfig(method="password", password_file=val)
    if kind == "env":
        return AuthConfig(method="password", env_var=val)
    if not val:
        raise ConfigError(f"{label} cannot be empty", code=ErrorCode.SECRET_UNAVAILABLE)
    if val.startswith("file:"):
        fp = val[len("file:") :].strip()
        if not fp:
            raise ConfigError(f"{label} file: path cannot be empty", code=ErrorCode.INVALID_ARGS)
        return AuthConfig(method="password", password_file=fp)
    if val.startswith("env:"):
        ev = val[len("env:") :].strip()
        if not ev:
            raise ConfigError(f"{label} env: variable cannot be empty", code=ErrorCode.INVALID_ARGS)
        return AuthConfig(method="password", env_var=ev)
    return AuthConfig(method="password", password=val)


def attach_panel_override(cfg: MigrationConfig, panel_override: dict[str, object]) -> MigrationConfig:
    import dataclasses

    panel = panel_override.get("panel")
    if isinstance(panel, PanelConfig):
        if cfg.target.provider != "imap":
            raise ConfigError(
                f"Hosting panel provisioning/reset is only supported for target.provider='imap' (got {cfg.target.provider!r})",
                code=ErrorCode.CONFIG_INVALID,
                path="target.provider",
            )
        return dataclasses.replace(cfg, target=dataclasses.replace(cfg.target, panel=panel))
    return cfg

"""AI-first subcommand CLI (`mailmigrate`) with universal `--json`, presets, schema, and LLM commands."""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import json
import logging
import math
import os
import shlex
import signal
import stat
import sys
import threading
import traceback
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from mailmigrate import __version__
from mailmigrate.ai.client import AiClient, detect_ai_backend
from mailmigrate.ai.config_gen import generate_config_from_prompt
from mailmigrate.ai.diagnose import diagnose_staging_or_log
from mailmigrate.ai.folder_mapper import suggest_folder_mapping
from mailmigrate.cli.legacy_compat import (
    JsonFriendlyArgumentParser,
    attach_panel_override,
    is_legacy_mode_argv,
    translate_legacy_argv,
    translate_legacy_indexer_with_overrides,
)
from mailmigrate.cli.output import (
    CommandResult,
    NextStep,
    close_managed_logging,
    configure_logging,
    emit_result,
    format_bytes_human,
    log_to_file,
)
from mailmigrate.config.loader import (
    DEFAULT_CONFIG_CANDIDATES,
    discover_config_path,
    load_config,
    upgrade_config_to_v2_yaml,
)
from mailmigrate.config.models import AccountConfig, AuthConfig, EndpointConfig, MigrationConfig, PanelConfig
from mailmigrate.config.presets import (
    KNOWN_PROVIDER_HOSTS,
    PRESET_NAMES,
    render_preset_yaml,
)
from mailmigrate.config.schema import cli_output_json_schema, config_json_schema, dump_config_yaml
from mailmigrate.email_utils import (
    canonical_hostname,
    provider_identity,
    sanitize_for_path,
    validate_panel_username,
)
from mailmigrate.engine.auditor import audit_all
from mailmigrate.engine.exporter import export_all
from mailmigrate.engine.importer import (
    check_gmail_merge_group_allocations,
    check_reset_gate_preconditions,
    enforce_empty_target_before_mutations,
    import_all,
    resolve_target_destination,
    validate_existing_staging_bindings,
)
from mailmigrate.engine.preflight import run_preflight, test_connectivity
from mailmigrate.engine.validator import persist_validation_reports, validate_all
from mailmigrate.engine.workflow import (
    load_saved_routing_plan,
    run_migration_workflow,
    save_or_verify_routing_plan,
)
from mailmigrate.errors import (
    ConfigError,
    ErrorCode,
    ExitCode,
    IntegrityGateError,
    MailMigrateError,
    OperationCancelledError,
    ReconciliationError,
    SecretError,
    SecurityError,
    StructuredError,
    error_to_structured,
)
from mailmigrate.executor import run_parallel
from mailmigrate.fs_safe import (
    MAX_SECRET_FILE_BYTES,
    assert_no_symlink,
    atomic_write_bytes,
    atomic_write_json,
    canonical_json_sha256,
    check_free_space,
    read_private_file_bytes,
)
from mailmigrate.imap.protocol import ImapFactory, list_selectable_mailboxes, open_imap_connection
from mailmigrate.integrations.gmail_provisioning import (
    build_gmail_api_client,
    discover_gmail_configuration,
    gmail_api_required,
    provision_gmail_filters,
    provision_gmail_labels,
    require_gmail_configuration_plan,
    save_gmail_configuration_plan,
    verify_gmail_configuration,
)
from mailmigrate.integrations.panels import (
    build_panel_client,
    index_panel_accounts,
    provision_accounts_panel,
    reset_accounts_panel,
)
from mailmigrate.integrations.workspace_aliases import (
    WorkspaceAliasPlan,
    build_workspace_directory_client,
    discover_workspace_alias_plan,
    load_and_verify_workspace_alias_plan,
    provision_workspace_aliases,
    save_or_verify_workspace_alias_plan,
    verify_workspace_aliases,
)
from mailmigrate.redaction import redact_text
from mailmigrate.routing.models import RoutingPlan, SourceFolder
from mailmigrate.routing.planner import resolve_routing_plan
from mailmigrate.secrets import parse_cli_secret_spec, resolve_secret_spec
from mailmigrate.storage.journal import journal_integrity_issues, latest_journal_state, load_journal
from mailmigrate.storage.layout import (
    MIGRATION_REPORT_FILENAME,
    StagingLayout,
    endpoint_state_digest,
    global_target_lock,
    gmail_plan_conflict_issues,
    invalidate_validation_report,
    is_same_mailbox_endpoint,
    validate_workspace_alias_plan_entries,
    workflow_lock,
)
from mailmigrate.storage.manifest import (
    load_export_state,
    load_manifest_records,
    validate_account_staged_integrity,
)
from mailmigrate.storage.verifier import (
    is_provider_account_dir,
    verify_legacy_account,
    verify_staging_dir,
)


def _q(val: object) -> str:
    return shlex.quote(str(val))


def _has_diagnosable_staging_artifacts(staging: Path) -> bool:
    """Return True when staging contains a migration report or account-level stage artifacts."""
    if not staging.is_dir():
        return False
    with contextlib.suppress(OSError):
        return (staging / MIGRATION_REPORT_FILENAME).exists() or any(
            child.is_dir()
            and not child.name.startswith(".")
            and child.name != "reports"
            and any((child / fname).exists() for fname in ("export-state.json", "manifest.jsonl", "import.journal.jsonl"))
            for child in staging.iterdir()
        )
    return False


def _expand_exception_errors(exc: BaseException) -> list[StructuredError]:
    """Expand a `MailMigrateError` (including `structured_errors` and `details`) into structured CLI errors."""
    if isinstance(exc, MailMigrateError):
        if exc.structured_errors:
            return list(exc.structured_errors)
        errs = [exc.to_structured()]
        for detail in exc.details:
            if detail != str(exc):
                errs.append(StructuredError(code=exc.code, category=exc.category, message=detail))
        return errs
    return [error_to_structured(exc)]


def _tag_account_errors(acct: AccountConfig, exc: BaseException) -> list[StructuredError]:
    """Attach `acct.label` to structured errors that do not already identify the failing account."""
    tagged: list[StructuredError] = []
    for se in _expand_exception_errors(exc):
        if acct.source_email in se.message or acct.label in se.message:
            tagged.append(se)
        else:
            tagged.append(dataclasses.replace(se, message=f"{acct.label}: {se.message}"))
    return tagged


def _exit_code_for_failures(err_list: Sequence[tuple[Any, BaseException]], *, default: ExitCode = ExitCode.GATE_OR_VALIDATION) -> ExitCode:
    if not err_list:
        return default
    codes: list[ExitCode] = []
    for _, exc in err_list:
        if isinstance(exc, MailMigrateError):
            codes.append(exc.exit_code)
        elif error_to_structured(exc).category in {"connectivity", "remote_api"}:
            codes.append(ExitCode.CONNECTIVITY_OR_REMOTE)
        else:
            codes.append(ExitCode.INTERNAL_ERROR)
    if ExitCode.CONNECTIVITY_OR_REMOTE in codes:
        return ExitCode.CONNECTIVITY_OR_REMOTE
    if all(c == ExitCode.USAGE_OR_CONFIG for c in codes):
        return ExitCode.USAGE_OR_CONFIG
    if ExitCode.GATE_OR_VALIDATION in codes:
        return ExitCode.GATE_OR_VALIDATION
    if ExitCode.INTERNAL_ERROR in codes:
        return ExitCode.INTERNAL_ERROR
    return codes[0]


def _build_parser() -> JsonFriendlyArgumentParser:
    # Minimal universal output/verbosity flags valid on every command
    base_common = JsonFriendlyArgumentParser(add_help=False)
    base_common.add_argument("--json", dest="as_json", action="store_true", default=argparse.SUPPRESS, help="Output structured JSON envelope on stdout")
    base_common.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS, help="Verbose debug logging on stderr")
    base_common.add_argument("-q", "--quiet", action="store_true", default=argparse.SUPPRESS, help="Only log errors on stderr")

    # Focused option mixins attached ONLY to subcommands that genuinely honor them
    dir_common = JsonFriendlyArgumentParser(add_help=False)
    dir_common.add_argument("--dir", "--staging-dir", dest="staging_dir", default=argparse.SUPPRESS, help="Staging directory (default: ./staging)")

    worker_common = JsonFriendlyArgumentParser(add_help=False)
    worker_common.add_argument("--max-workers", type=int, default=argparse.SUPPRESS, help="Parallel account workers")
    worker_common.add_argument("--imap-timeout", type=float, default=argparse.SUPPRESS, help="Override IMAP socket timeout in seconds")

    disk_common = JsonFriendlyArgumentParser(add_help=False)
    disk_common.add_argument("--min-free-gb", type=float, default=argparse.SUPPRESS, help="Minimum free disk space in GiB (default: 1.0)")

    log_common = JsonFriendlyArgumentParser(add_help=False)
    log_common.add_argument("--log-dir", default=argparse.SUPPRESS, help="Directory for private 0600 run logs")
    log_common.add_argument("--no-log-file", action="store_true", default=argparse.SUPPRESS, help="Disable file logging (stderr only)")

    ignore_common = JsonFriendlyArgumentParser(add_help=False)
    ignore_common.add_argument("--ignore-errors", action="store_true", default=argparse.SUPPRESS, help="Continue other accounts when one fails")

    parser = JsonFriendlyArgumentParser(
        prog="mailmigrate",
        description="AI-first, auditable, resumable bulk IMAP mailbox migrator.",
        parents=[base_common],
    )
    parser.add_argument("--version", dest="show_version", action="store_true", help="Show mailmigrate version and exit")

    sub = parser.add_subparsers(dest="command", metavar="<command>")

    # 1. init
    p_init = sub.add_parser("init", parents=[base_common], help="Generate a starter v2 migration.yaml from a preset")
    p_init.add_argument("--preset", choices=list(PRESET_NAMES), default="gmail-to-icloud", help="Starter template preset")
    p_init.add_argument("-o", "--out", default=None, help="Output file path (default: migration.yaml)")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing file")
    p_init.add_argument("--stdout", action="store_true", help="Print YAML to stdout instead of writing a file")

    # 2. doctor
    p_doc = sub.add_parser(
        "doctor",
        parents=[base_common, dir_common, worker_common, disk_common],
        help="Check config, secrets, disk space, AI setup, and optional IMAP logins",
    )
    p_doc.add_argument("config", nargs="?", default=None, help="Path to migration.yaml/.json (auto-discovered if omitted)")
    p_doc.add_argument("--online", action="store_true", help="Also test live IMAP connectivity for every account")

    # 3. preflight
    p_pre = sub.add_parser(
        "preflight",
        parents=[base_common, dir_common, worker_common, disk_common, log_common],
        help="Check servers, folders, capacity, and freeze routing/Gmail plans",
    )
    p_pre.add_argument("config", nargs="?", default=None, help="Path to config file")
    p_pre.add_argument("--no-sizes", action="store_true", help="Skip batched message size estimation")

    # 4. export
    p_exp = sub.add_parser(
        "export",
        parents=[base_common, dir_common, worker_common, disk_common, log_common, ignore_common],
        help="Download source mailboxes to staging dir and audit",
    )
    p_exp.add_argument("config", nargs="?", default=None, help="Path to config file")
    p_exp.add_argument("--no-audit", action="store_true", help="Skip automatic post-export local audit")

    # 5. audit
    p_aud = sub.add_parser(
        "audit",
        parents=[base_common, dir_common, worker_common, log_common],
        help="Verify staged export integrity (local by default; --remote checks source IMAP)",
    )
    p_aud.add_argument("config", nargs="?", default=None, help="Path to config file")
    p_aud.add_argument("--remote", action="store_true", help="Also verify live source IMAP folder counts")

    # 6. import
    p_imp = sub.add_parser(
        "import",
        parents=[base_common, dir_common, worker_common, log_common, ignore_common],
        help="Upload staged messages into target with crash-safe resume journals",
    )
    p_imp.add_argument("config", nargs="?", default=None, help="Path to config file")
    p_imp.add_argument("--dry-run", action="store_true", help="Preview staged import & optional panel actions without changing target")
    p_imp.add_argument("--reset", action="store_true", help="Destructively delete and recreate target mailboxes via target.panel")
    p_imp.add_argument("--reset-confirm", default=None, help="Required with --reset: target IMAP host or YES")

    # 7. validate
    p_val = sub.add_parser(
        "validate",
        parents=[base_common, dir_common, worker_common, log_common],
        help="Confirm every staged message, flag, date, and label exists in target",
    )
    p_val.add_argument("config", nargs="?", default=None, help="Path to config file")
    p_val.add_argument("--offline", action="store_true", help="Validate local staged files and journals without contacting target")

    # 8. run (alias: migrate)
    p_run = sub.add_parser(
        "run",
        aliases=["migrate"],
        parents=[base_common, dir_common, worker_common, disk_common, log_common, ignore_common],
        help="Run full resumable preflight -> export -> audit -> import -> validate workflow",
    )
    p_run.add_argument("config", nargs="?", default=None, help="Path to config file")
    p_run.add_argument("--dry-run", action="store_true", help="Run discovery, planning, and report generation without remote writes")
    p_run.add_argument("--report-file", default=None, help="Custom migration report path inside --dir")
    p_run.add_argument("--reset", action="store_true", help="Destructively reset target mailboxes via target.panel before import")
    p_run.add_argument("--reset-confirm", default=None, help="Required with --reset: target IMAP host or YES")

    # 9. verify
    p_ver = sub.add_parser("verify", parents=[base_common, dir_common], help="Offline integrity & attachment check on any staging directory")
    p_ver.add_argument("target_dir", nargs="?", default=None, help="Staging directory to inspect (defaults to --dir or ./staging)")

    # 10. status
    p_st = sub.add_parser("status", parents=[base_common, dir_common], help="Show current staging progress, journals, plans, and last report")
    p_st.add_argument("target_dir", nargs="?", default=None, help="Staging directory to inspect")

    # 11. config
    p_cfg = sub.add_parser("config", parents=[base_common], help="Validate, inspect (redacted), or upgrade legacy/v1 configs to v2 YAML")
    cfg_sub = p_cfg.add_subparsers(dest="config_action", metavar="<action>")
    p_cfg_val = cfg_sub.add_parser("validate", parents=[base_common], help="Validate a YAML/JSON config file")
    p_cfg_val.add_argument("config", nargs="?", default=None, help="Path to config file (auto-discovered if omitted)")
    p_cfg_show = cfg_sub.add_parser("show", parents=[base_common], help="Print resolved config with all secrets redacted")
    p_cfg_show.add_argument("config", nargs="?", default=None, help="Path to config file (auto-discovered if omitted)")
    p_cfg_upg = cfg_sub.add_parser("upgrade", parents=[base_common], help="Convert legacy or v1 JSON config to clean v2 YAML")
    p_cfg_upg.add_argument("config", nargs="?", default=None, help="Path to existing legacy or v1 config JSON (auto-discovered if omitted)")
    p_cfg_upg.add_argument("-o", "--out", default=None, help="Write upgraded YAML to path (default: print)")
    p_cfg_upg.add_argument("--force", action="store_true", help="Overwrite output file")

    # 12. schema
    p_sch = sub.add_parser("schema", parents=[base_common], help="Export Draft 2020-12 JSON Schema for IDEs and AI agents")
    p_sch.add_argument("--target", choices=["config", "output"], default="config", help="Schema to emit")
    p_sch.add_argument("-o", "--out", default=None, help="Write schema JSON to file instead of stdout")
    p_sch.add_argument("--force", action="store_true", help="Overwrite existing output file")

    # 13. index
    p_idx = sub.add_parser("index", parents=[base_common], help="Discover mailboxes from DirectAdmin or cPanel and generate a config")
    idx_sub = p_idx.add_subparsers(dest="panel_type", metavar="<panel>")
    for panel_name in ("directadmin", "cpanel"):
        pi = idx_sub.add_parser(panel_name, parents=[base_common], help=f"Index mailboxes via {panel_name} API")
        pi.add_argument("--url", required=True, help=f"{panel_name} HTTPS base URL")
        pi.add_argument("--user", "--username", dest="username", required=True, help=f"{panel_name} API username")
        pi.add_argument("--secret", default=None, help="Password/login-key shorthand: file:<path> or env:<VAR>")
        if panel_name == "cpanel":
            pi.add_argument("--token", default=None, help="cPanel UAPI token shorthand: file:<path> or env:<VAR>")
        pi.add_argument("--imap-host", required=True, help="IMAP server hostname for generated config")
        pi.add_argument("--imap-port", type=int, default=None, help="IMAP port (993 for SSL, 143 for STARTTLS)")
        pi.add_argument("--starttls", action="store_true", help="Use STARTTLS instead of implicit SSL")
        pi.add_argument("--no-verify-ssl", action="store_true", help="Disable panel TLS certificate verification")
        pi.add_argument("--domains", default=None, help="Comma-separated domains to include (non-interactive)")
        pi.add_argument("--all", dest="select_all", action="store_true", help="Select all discovered domains (non-interactive)")
        pi.add_argument("--default-password", default=None, help=argparse.SUPPRESS)
        pi.add_argument("--format", dest="out_format", choices=["yaml", "legacy"], default="yaml", help="Generated config format")
        pi.add_argument("-o", "--out", default=None, help="Output config path (default: migration.yaml, or export.pass.config.json for --format legacy)")
        pi.add_argument("--force", action="store_true", help="Overwrite existing output file")

    # 14. ai
    ai_common = JsonFriendlyArgumentParser(add_help=False)
    ai_common.add_argument("--offline", action="store_true", default=argparse.SUPPRESS, help="Use fast deterministic offline mode (no LLM network call)")
    ai_common.add_argument("--ai-provider", default=argparse.SUPPRESS, choices=["gemini", "openai", "anthropic"], help="Override LLM provider")
    ai_common.add_argument("--ai-model", default=argparse.SUPPRESS, help="Override LLM model name")
    ai_common.add_argument("--ai-base-url", default=argparse.SUPPRESS, help="Override LLM base URL (e.g. Ollama / LiteLLM)")

    p_ai = sub.add_parser("ai", parents=[base_common, ai_common], help="AI-assisted config creation, folder mapping, and failure diagnosis")
    ai_sub = p_ai.add_subparsers(dest="ai_action", metavar="<action>")

    p_ai_init = ai_sub.add_parser("init", parents=[base_common, ai_common], help="Generate a validated v2 migration.yaml from natural language")
    p_ai_init.add_argument("prompt", help="Plain-English description of your migration")
    p_ai_init.add_argument("-o", "--out", default=None, help="Write generated YAML to path")
    p_ai_init.add_argument("--force", action="store_true", help="Overwrite output file")

    p_ai_map = ai_sub.add_parser(
        "map",
        parents=[base_common, dir_common, worker_common, ai_common],
        help="Recommend folder mappings & routing rules from live or staged folders",
    )
    p_ai_map.add_argument("config", nargs="?", default=None, help="Path to config file")
    p_ai_map.add_argument("--live", action="store_true", help="Discover source folders from live IMAP")

    p_ai_diag = ai_sub.add_parser(
        "diagnose",
        parents=[base_common, dir_common, ai_common],
        help="Diagnose errors in a staging directory, report, or log file",
    )
    p_ai_diag.add_argument("target", nargs="?", default=None, help="Staging dir, migration-report.json, or log path")

    # 15. capabilities
    sub.add_parser("capabilities", parents=[base_common], help="Print machine-readable capabilities manifest for AI agents")

    return parser


def _validate_common_args(ns: argparse.Namespace) -> None:
    if hasattr(ns, "max_workers") and ns.max_workers < 1:
        raise ConfigError(
            "--max-workers must be >= 1",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Pass a positive integer (for example: --max-workers 4).",
        )
    if hasattr(ns, "min_free_gb"):
        val = float(ns.min_free_gb)
        if not math.isfinite(val) or val < 0:
            raise ConfigError(
                "--min-free-gb must be a finite number >= 0",
                code=ErrorCode.INVALID_ARGS,
                fix_hint="Pass a non-negative number in GiB (for example: --min-free-gb 1.0).",
            )
    if hasattr(ns, "imap_timeout"):
        val = float(ns.imap_timeout)
        if not math.isfinite(val) or val < 1.0:
            raise ConfigError(
                "--imap-timeout must be a finite number >= 1.0 seconds",
                code=ErrorCode.INVALID_ARGS,
                fix_hint="Pass a timeout in seconds >= 1.0 (for example: --imap-timeout 60).",
            )
    if hasattr(ns, "staging_dir") and not str(ns.staging_dir).strip():
        raise ConfigError(
            "--dir path cannot be empty",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Pass a non-empty directory path via --dir (for example: --dir ./staging).",
        )
    if hasattr(ns, "log_dir") and not str(ns.log_dir).strip():
        raise ConfigError(
            "--log-dir path cannot be empty",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Pass a non-empty directory path via --log-dir or omit it to use ./logs.",
        )
    if getattr(ns, "report_file", None) is not None and not str(ns.report_file).strip():
        raise ConfigError(
            "--report-file path cannot be empty",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Pass a non-empty file path via --report-file or omit it for the default report path.",
        )
    if getattr(ns, "out", None) is not None and not str(ns.out).strip():
        raise ConfigError(
            "-o/--out path cannot be empty or whitespace",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Pass a non-empty output file path via -o <path>.",
        )
    if getattr(ns, "config", None) is not None and not str(ns.config).strip():
        raise ConfigError(
            "Config path cannot be empty",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Pass a valid config file path or omit it to auto-discover migration.yaml.",
        )
    if getattr(ns, "ai_model", None) is not None and not str(ns.ai_model).strip():
        raise ConfigError(
            "--ai-model cannot be empty or whitespace",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Pass a model name via --ai-model or omit the flag to use the provider default.",
        )
    if getattr(ns, "ai_base_url", None) is not None and not str(ns.ai_base_url).strip():
        raise ConfigError(
            "--ai-base-url cannot be empty or whitespace",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Pass a valid https:// (or loopback http://) URL via --ai-base-url or omit the flag.",
        )


def _resolve_single_dir_target(
    positional: str | None,
    ns: argparse.Namespace,
    *,
    default: str = "./staging",
    allow_files: bool = False,
) -> str:
    if positional is not None and not positional.strip():
        raise ConfigError(
            "Target path cannot be empty",
            code=ErrorCode.INVALID_ARGS,
            fix_hint=(
                "Pass a non-empty staging directory, report, or log path."
                if allow_files
                else "Pass a non-empty staging directory path."
            ),
        )
    if hasattr(ns, "staging_dir"):
        flag_dir = str(ns.staging_dir)
        if not flag_dir.strip():
            raise ConfigError(
                "--dir path cannot be empty",
                code=ErrorCode.INVALID_ARGS,
                fix_hint="Pass a non-empty directory path via --dir.",
            )
        if positional is not None and Path(positional) != Path(flag_dir):
            raise ConfigError(
                f"Conflicting target paths: positional {positional!r} and --dir {flag_dir!r}",
                code=ErrorCode.INVALID_ARGS,
                fix_hint="Pass either a positional path or --dir <path>, not two different paths.",
            )
    return str(positional if positional is not None else getattr(ns, "staging_dir", default))


def _warn_permissive_secret_file(
    raw_path: str | None,
    warnings: list[str],
    checked_files: set[Path],
    checked_dirs: set[Path],
) -> None:
    if os.name != "posix" or not raw_path:
        return
    p = Path(raw_path)
    if p in checked_files:
        return
    checked_files.add(p)
    with contextlib.suppress(OSError):
        if not p.is_symlink() and p.is_file():
            fmode = stat.S_IMODE(p.stat().st_mode)
            if fmode & 0o077:
                warnings.append(
                    f"Secret file {p} has permissive mode {oct(fmode)}; tighten to 0600 (`chmod 600 {_q(p)}`)."
                )
            # Check parent dir and any enclosing directory up through a `secrets`/`.secrets` root!
            for ancestor in p.parents:
                anc_parts_l = [part.lower() for part in ancestor.parts]
                if "secrets" not in anc_parts_l and ".secrets" not in anc_parts_l:
                    break
                if ancestor in checked_dirs:
                    continue
                checked_dirs.add(ancestor)
                if not ancestor.is_symlink() and ancestor.is_dir():
                    dmode = stat.S_IMODE(ancestor.stat().st_mode)
                    if dmode & 0o077:
                        warnings.append(
                            f"Secrets directory {ancestor} has permissive mode {oct(dmode)}; tighten to 0700 (`chmod 700 {_q(ancestor)}`)."
                        )


def _warn_permissive_auth_files(
    auth: AuthConfig,
    warnings: list[str],
    checked_files: set[Path],
    checked_dirs: set[Path],
) -> None:
    if auth.password:
        warnings.append(
            "Config contains an inline plaintext secret; prefer external 0600 files (`file:secrets/...`) or env vars (`env:VAR`)."
        )
    for raw_p in (auth.password_file, auth.token_file):
        _warn_permissive_secret_file(raw_p, warnings, checked_files, checked_dirs)


def _log_command_result(result: CommandResult) -> None:
    """Write redacted command outcome, warnings, and errors to the active stage log file (if enabled)."""
    is_cancel = result.exit_code == ExitCode.CANCELLED
    log_to_file(
        logging.INFO if result.ok else (logging.WARNING if is_cancel else logging.ERROR),
        f"Command {result.command} finished (ok={result.ok}, exit_code={int(result.exit_code)}): {result.summary}",
    )
    for warn in result.warnings:
        log_to_file(logging.WARNING, f"Warning: {warn}")
    for err in result.errors:
        log_to_file(logging.WARNING if is_cancel and err.code == ErrorCode.CANCELLED.value else logging.ERROR, f"[{err.code}] {err.message}")


def _enable_stage_file_logging(ns: argparse.Namespace, *, as_json: bool) -> Path | None:
    if bool(getattr(ns, "no_log_file", False)):
        ns._active_log_file = None
        return None
    log_dir = Path(getattr(ns, "log_dir", "./logs"))
    log_path = configure_logging(
        log_dir=log_dir,
        enable_file_log=True,
        verbose=bool(getattr(ns, "verbose", False)),
        quiet=bool(getattr(ns, "quiet", False)) or as_json,
    )
    ns._active_log_file = log_path
    dry_suffix = ", dry_run=True" if bool(getattr(ns, "dry_run", False)) else ""
    log_to_file(
        logging.INFO,
        f"Command started: {_resolved_command_name(ns)} "
        f"(config={getattr(ns, 'config', None) or 'auto'}, staging={getattr(ns, 'staging_dir', './staging')}{dry_suffix})",
    )
    return log_path


def _diagnose_target_for_stage(staging: Path, ns: argparse.Namespace) -> Path | None:
    """Return the active stage log file (preferred for standalone stages without migration-report.json) or staging dir."""
    active_log = getattr(ns, "_active_log_file", None)
    if isinstance(active_log, Path):
        return active_log
    if _has_diagnosable_staging_artifacts(staging):
        return staging
    return None


def _resolve_ai_client(ns: argparse.Namespace) -> AiClient | None:
    if bool(getattr(ns, "offline", False)):
        return None
    backend = detect_ai_backend(
        provider=getattr(ns, "ai_provider", None),
        model=getattr(ns, "ai_model", None),
        base_url=getattr(ns, "ai_base_url", None),
    )
    return AiClient(backend) if backend is not None else None


def _load_effective_config(
    ns: argparse.Namespace,
    *,
    panel_override: dict[str, object] | None = None,
    enable_file_log: bool = False,
    as_json: bool = False,
) -> tuple[MigrationConfig, Path]:
    cfg_path = discover_config_path(getattr(ns, "config", None))
    cfg = load_config(cfg_path)
    imap_override = getattr(ns, "imap_timeout", None)
    if imap_override is not None:
        cfg = dataclasses.replace(cfg, limits=dataclasses.replace(cfg.limits, imap_timeout_sec=float(imap_override)))
    if panel_override:
        cfg = attach_panel_override(cfg, panel_override)
    if enable_file_log:
        _enable_stage_file_logging(ns, as_json=as_json)
    return cfg, cfg_path


def _check_reset_confirmation(cfg: MigrationConfig, *, reset: bool, confirm: str | None, dry_run: bool) -> None:
    if not reset:
        if confirm is not None:
            raise ConfigError(
                "--reset-confirm requires --reset",
                code=ErrorCode.INVALID_ARGS,
                fix_hint="Pass --reset alongside --reset-confirm (after previewing with --dry-run), or omit --reset-confirm.",
            )
        return
    if cfg.target.panel is None:
        raise ConfigError(
            "--reset requires target.panel (DirectAdmin or cPanel) configured",
            code=ErrorCode.CONFIG_INVALID,
            fix_hint="Configure target.panel in migration.yaml or omit --reset.",
        )
    if dry_run:
        return
    host_norm = cfg.target.host.strip().lower().rstrip(".")
    conf_norm = (confirm or "").strip()
    if conf_norm != "YES" and conf_norm.lower().rstrip(".") != host_norm:
        raise ConfigError(
            f"Destructive --reset requires --reset-confirm {cfg.target.host!r} or --reset-confirm YES",
            code=ErrorCode.RESET_CONFIRM_REQUIRED,
            fix_hint=f"Run with --dry-run first, then pass --reset-confirm {cfg.target.host}",
        )


def _cmd_init(ns: argparse.Namespace) -> CommandResult:
    yaml_text = render_preset_yaml(ns.preset)
    if ns.stdout:
        if ns.out is not None:
            raise ConfigError(
                "Cannot combine --stdout with -o/--out",
                code=ErrorCode.INVALID_ARGS,
                fix_hint="Pass either --stdout to print YAML or -o <path> to write a file, not both.",
            )
        return CommandResult(
            ok=True,
            command="init",
            exit_code=ExitCode.OK,
            summary=f"Generated {ns.preset} starter config",
            data={"preset": ns.preset, "yaml": yaml_text},
        )
    out_path = Path(ns.out or "migration.yaml")
    if out_path.exists() and not ns.force:
        raise ConfigError(
            f"Refusing to overwrite existing file: {out_path}",
            code=ErrorCode.CONFIG_INVALID,
            path=str(out_path),
            fix_hint="Pass --force to overwrite or choose another path with -o.",
        )
    atomic_write_bytes(out_path, yaml_text.encode("utf-8"), label="starter config", private_parent=False)
    return CommandResult(
        ok=True,
        command="init",
        exit_code=ExitCode.OK,
        summary=f"Created {out_path} from preset '{ns.preset}'",
        data={"preset": ns.preset, "output_path": str(out_path)},
        next_steps=[
            NextStep(f"mailmigrate doctor {_q(out_path)}", "Verify config, secrets, and local setup"),
            NextStep(f"mailmigrate run {_q(out_path)} --dry-run", "Preview folders and migration plan safely"),
        ],
    )


def _cmd_doctor(ns: argparse.Namespace, *, imap_factory: ImapFactory, stop_event: object | None) -> CommandResult:
    cfg, cfg_path = _load_effective_config(ns)
    staging = Path(getattr(ns, "staging_dir", "./staging"))
    layout = StagingLayout(staging)
    assert_no_symlink(layout.root, label="staging directory")
    if layout.root.exists() and not layout.root.is_dir():
        raise ConfigError(
            f"Staging path is not a directory: {layout.root}",
            code=ErrorCode.INVALID_ARGS,
            path=str(layout.root),
            fix_hint="Pass a directory path via --dir.",
        )
    for ancestor in layout.root.parents:
        if ancestor.exists():
            if not ancestor.is_dir():
                raise ConfigError(
                    f"Staging directory parent is not a directory: {ancestor}",
                    code=ErrorCode.INVALID_ARGS,
                    path=str(layout.root),
                    fix_hint="Pass a directory path under an existing directory via --dir.",
                )
            break
    min_free = float(getattr(ns, "min_free_gb", 1.0))
    free_gb = check_free_space(staging, min_free)

    secret_checks: list[dict[str, Any]] = []
    errors: list[StructuredError] = []
    warnings: list[str] = []
    checked_shared_target_auth = False
    checked_auth_refs: set[AuthConfig] = set()
    checked_perm_files: set[Path] = set()
    checked_perm_dirs: set[Path] = set()

    for acct in cfg.accounts:
        for role in ("source", "target"):
            override = acct.source_auth if role == "source" else acct.target_auth
            endpoint_auth = cfg.source.auth if role == "source" else cfg.target.auth
            _, auth = cfg.effective_auth(acct, role=role)
            if role == "target" and override is None and auth is endpoint_auth and len(cfg.accounts) > 1:
                if checked_shared_target_auth:
                    continue
                checked_shared_target_auth = True
                check_acct = "target.auth"
                check_label = "target.auth (shared)"
            else:
                check_acct = acct.label
                check_label = f"{role} ({acct.label})"
            checked_auth_refs.add(auth)
            try:
                auth.resolve_secret(label=check_label)
                _warn_permissive_auth_files(auth, warnings, checked_perm_files, checked_perm_dirs)
                secret_checks.append({"account": check_acct, "role": role, "ok": True})
            except MailMigrateError as exc:
                secret_checks.append({"account": check_acct, "role": role, "ok": False, "error": str(exc)})
                errors.append(exc.to_structured())
        if cfg.source.provider == "gmail" and not cfg.is_source_gmail_verified(acct):
            warnings.append(f"Gmail source {acct.source_email} has verified_full_imap=false (required before export)")
        if cfg.target.provider == "gmail" and not cfg.is_target_gmail_verified(acct):
            warnings.append(f"Gmail target {acct.target_email} has verified_full_imap=false (required before import)")
        if cfg.config_format != "legacy":
            src_u, _ = cfg.effective_auth(acct, role="source")
            tgt_u, _ = cfg.effective_auth(acct, role="target")
            if is_same_mailbox_endpoint(cfg.source, src_u, cfg.target, tgt_u):
                warnings.append(
                    f"Self-migration detected for {acct.label}: source and target resolve to the same mailbox "
                    f"({cfg.source.host} / {src_u}); preflight/import will block this unless you change one side."
                )
        if acct.target_gmail_api_auth is not None:
            checked_auth_refs.add(acct.target_gmail_api_auth)
            try:
                acct.target_gmail_api_auth.resolve_secret(label=f"target_gmail_api_auth ({acct.label})")
                _warn_permissive_auth_files(acct.target_gmail_api_auth, warnings, checked_perm_files, checked_perm_dirs)
                secret_checks.append({"account": acct.label, "role": "target_gmail_api", "ok": True})
            except MailMigrateError as exc:
                secret_checks.append({"account": acct.label, "role": "target_gmail_api", "ok": False, "error": str(exc)})
                errors.append(exc.to_structured())

    # Also warn on inline secrets or permissive files in overridden endpoint-level source.auth / target.auth
    for ep_auth in (cfg.source.auth, cfg.target.auth):
        if ep_auth is not None and ep_auth not in checked_auth_refs:
            _warn_permissive_auth_files(ep_auth, warnings, checked_perm_files, checked_perm_dirs)

    # Validate optional auxiliary credentials (panel, Gmail API, Workspace admin)
    if cfg.target.panel is not None:
        try:
            cfg.target.panel.auth.resolve_secret(label=f"target.panel ({cfg.target.panel.panel_type})")
            _warn_permissive_auth_files(cfg.target.panel.auth, warnings, checked_perm_files, checked_perm_dirs)
            secret_checks.append({"account": "target.panel", "role": cfg.target.panel.panel_type, "ok": True})
        except MailMigrateError as exc:
            secret_checks.append({"account": "target.panel", "role": cfg.target.panel.panel_type, "ok": False, "error": str(exc)})
            errors.append(exc.to_structured())

    if cfg.target.gmail_api_auth is not None or gmail_api_required(cfg):
        api_auth = cfg.effective_gmail_api_auth()
        if api_auth is None:
            err = ConfigError(
                "Gmail custom labels/filters require target.gmail_api_auth (or target.auth) with xoauth2",
                path="target.gmail_api_auth",
            )
            secret_checks.append({"account": "target.gmail_api", "role": "gmail_api", "ok": False, "error": str(err)})
            errors.append(err.to_structured())
        elif api_auth not in checked_auth_refs:
            checked_auth_refs.add(api_auth)
            try:
                api_auth.resolve_secret(label="target.gmail_api_auth")
                _warn_permissive_auth_files(api_auth, warnings, checked_perm_files, checked_perm_dirs)
                secret_checks.append({"account": "target.gmail_api", "role": "gmail_api", "ok": True})
            except MailMigrateError as exc:
                secret_checks.append({"account": "target.gmail_api", "role": "gmail_api", "ok": False, "error": str(exc)})
                errors.append(exc.to_structured())

    if cfg.target.workspace_aliases.enabled:
        ws_auth = cfg.target.workspace_aliases.admin_auth
        if ws_auth is None:
            err = ConfigError("target.workspace_aliases.admin_auth is missing", path="target.workspace_aliases.admin_auth")
            secret_checks.append({"account": "target.workspace_aliases", "role": "workspace_admin", "ok": False, "error": str(err)})
            errors.append(err.to_structured())
        elif ws_auth.method == "xoauth2":
            try:
                resolve_secret_spec(
                    token_file=ws_auth.token_file,
                    env_var=ws_auth.env_var,
                    label="Workspace Directory admin token",
                )
                _warn_permissive_secret_file(ws_auth.token_file, warnings, checked_perm_files, checked_perm_dirs)
                secret_checks.append({"account": "target.workspace_aliases", "role": "workspace_admin", "ok": True})
            except MailMigrateError as exc:
                secret_checks.append({"account": "target.workspace_aliases", "role": "workspace_admin", "ok": False, "error": str(exc)})
                errors.append(exc.to_structured())
        else:
            try:
                assert ws_auth.credentials_file is not None
                raw_sa = read_private_file_bytes(
                    Path(ws_auth.credentials_file),
                    label="Workspace service account credentials",
                    max_bytes=MAX_SECRET_FILE_BYTES,
                    reject_hard_links=True,
                )
                sa_obj = json.loads(raw_sa.decode("utf-8"))
                if not isinstance(sa_obj, dict) or not sa_obj.get("client_email") or not sa_obj.get("private_key"):
                    raise SecretError(
                        "Workspace service account JSON is missing required client_email or private_key",
                        code=ErrorCode.SECRET_UNAVAILABLE,
                        path=ws_auth.credentials_file,
                    )
                _warn_permissive_secret_file(ws_auth.credentials_file, warnings, checked_perm_files, checked_perm_dirs)
                secret_checks.append({"account": "target.workspace_aliases", "role": "workspace_admin", "ok": True})
            except MailMigrateError as exc:
                secret_checks.append({"account": "target.workspace_aliases", "role": "workspace_admin", "ok": False, "error": str(exc)})
                errors.append(exc.to_structured())
            except Exception as exc:
                sa_err = SecretError(
                    f"Invalid Workspace service account JSON: {exc}",
                    code=ErrorCode.SECRET_UNAVAILABLE,
                    path=ws_auth.credentials_file,
                )
                secret_checks.append({"account": "target.workspace_aliases", "role": "workspace_admin", "ok": False, "error": str(sa_err)})
                errors.append(sa_err.to_structured())

    is_legacy_single_server = cfg.config_format == "legacy" and cfg.source == cfg.target
    if is_legacy_single_server:
        warnings.append(
            f"Legacy config {cfg_path.name} only defines one server ({cfg.source.host}); "
            "run `mailmigrate config upgrade` to create a v2 YAML config with a separate target.host before migrating."
        )

    online_results: list[dict[str, Any]] | None = None
    online_failed = False
    observed_online_codes: list[ExitCode] = []
    if getattr(ns, "online", False):
        if not errors:
            try:
                panel_cli = build_panel_client(cfg.target.panel) if cfg.target.panel is not None else None
                raw_online = test_connectivity(
                    cfg,
                    max_workers=int(getattr(ns, "max_workers", max(4, os.cpu_count() or 4))),
                    stop_event=stop_event,
                    imap_factory=imap_factory,
                    panel_client=panel_cli,
                    stop_on_error=False,
                )
                online_results = []
                for row in raw_online:
                    clean_roles: dict[str, Any] = {}
                    for r_name, r_info in (row.get("roles") or {}).items():
                        if isinstance(r_info, dict) and r_info.get("ok") is False:
                            online_failed = True
                            se_dict = r_info.get("structured_error")
                            if isinstance(se_dict, dict):
                                errors.append(
                                    StructuredError(
                                        code=str(se_dict.get("code") or r_info.get("code") or ErrorCode.IMAP_CONNECT_FAILED.value),
                                        category=str(se_dict.get("category") or "connectivity"),
                                        message=str(se_dict.get("message") or r_info.get("error") or "Connectivity check failed"),
                                        fix_hint=se_dict.get("fix_hint"),
                                        path=se_dict.get("path"),
                                        retryable=bool(se_dict.get("retryable", False)),
                                        docs_ref=se_dict.get("docs_ref"),
                                    )
                                )
                            else:
                                errors.append(
                                    StructuredError(
                                        code=str(r_info.get("code") or ErrorCode.IMAP_CONNECT_FAILED.value),
                                        category="connectivity",
                                        message=str(r_info.get("error") or "Connectivity check failed"),
                                    )
                                )
                            raw_ec = r_info.get("exit_code")
                            if isinstance(raw_ec, int):
                                try:
                                    observed_online_codes.append(ExitCode(raw_ec))
                                except ValueError:
                                    observed_online_codes.append(ExitCode.CONNECTIVITY_OR_REMOTE)
                            else:
                                observed_online_codes.append(ExitCode.CONNECTIVITY_OR_REMOTE)
                            clean_roles[r_name] = {
                                "ok": False,
                                "code": r_info.get("code"),
                                "error": r_info.get("error"),
                            }
                        else:
                            clean_roles[r_name] = r_info
                    online_results.append({"account": row.get("account"), "roles": clean_roles})
                    tgt_info = clean_roles.get("target", {})
                    if isinstance(tgt_info, dict) and tgt_info.get("status") == "pending_panel_provisioning":
                        msg_p = str(tgt_info.get("message") or "").strip()
                        if msg_p:
                            warnings.append(msg_p)
            except OperationCancelledError:
                raise
            except Exception as exc:
                online_failed = True
                errors.extend(_expand_exception_errors(exc))
                if isinstance(exc, MailMigrateError):
                    observed_online_codes.append(exc.exit_code)
                else:
                    se_top = error_to_structured(exc)
                    observed_online_codes.append(
                        ExitCode.CONNECTIVITY_OR_REMOTE
                        if se_top.category in {"connectivity", "remote_api"}
                        else ExitCode.INTERNAL_ERROR
                    )
        else:
            warnings.append("Skipped --online IMAP connectivity checks because config/secret checks failed.")

    if not observed_online_codes or ExitCode.CONNECTIVITY_OR_REMOTE in observed_online_codes:
        online_exit_code = ExitCode.CONNECTIVITY_OR_REMOTE
    elif all(c == ExitCode.USAGE_OR_CONFIG for c in observed_online_codes):
        online_exit_code = ExitCode.USAGE_OR_CONFIG
    elif ExitCode.GATE_OR_VALIDATION in observed_online_codes:
        online_exit_code = ExitCode.GATE_OR_VALIDATION
    elif ExitCode.INTERNAL_ERROR in observed_online_codes:
        online_exit_code = ExitCode.INTERNAL_ERROR
    else:
        online_exit_code = observed_online_codes[0]

    try:
        ai_backend = detect_ai_backend()
        ai_info: dict[str, Any] = ai_backend.to_safe_dict() if ai_backend else {"configured": False, "offline_fallback": True}
    except ConfigError as exc:
        ai_info = {"configured": False, "offline_fallback": True, "error": str(exc)}
        warnings.append(f"AI backend misconfigured ({exc}); offline fallback remains available.")
    ok = not errors
    custom_dir = getattr(ns, "staging_dir", None)
    dir_flag = f" --dir {_q(custom_dir)}" if custom_dir else ""
    if not ok:
        doctor_next_steps: list[NextStep] = []
    elif is_legacy_single_server:
        doctor_next_steps = [
            NextStep(
                f"mailmigrate config upgrade {_q(cfg_path)} -o migration.yaml",
                "Upgrade legacy single-server config to v2 YAML and configure target.host",
            )
        ]
    else:
        doctor_next_steps = [
            NextStep(f"mailmigrate run {_q(cfg_path)}{dir_flag} --dry-run", "Run read-only preflight and planning")
        ]
    return CommandResult(
        ok=ok,
        command="doctor",
        exit_code=ExitCode.OK if ok else (online_exit_code if online_failed else ExitCode.USAGE_OR_CONFIG),
        summary=(
            f"Doctor passed for {cfg_path.name} ({len(cfg.accounts)} account(s), {free_gb:.1f} GiB free)"
            if ok
            else f"Doctor found {len(errors)} setup issue(s) in {cfg_path.name}"
        ),
        data={
            "config_path": str(cfg_path),
            "config_format": cfg.config_format,
            "account_count": len(cfg.accounts),
            "free_disk_gib": round(free_gb, 2),
            "secret_checks": secret_checks,
            "online_connectivity": online_results,
            "ai_backend": ai_info,
        },
        warnings=list(dict.fromkeys(warnings)),
        errors=errors,
        next_steps=doctor_next_steps,
    )


def _cmd_preflight(ns: argparse.Namespace, *, imap_factory: ImapFactory, stop_event: object | None, as_json: bool) -> CommandResult:
    cfg, cfg_path = _load_effective_config(ns, enable_file_log=True, as_json=as_json)
    staging = Path(getattr(ns, "staging_dir", "./staging"))
    check_free_space(staging, float(getattr(ns, "min_free_gb", 1.0)))
    layout = StagingLayout(staging)
    assert_no_symlink(layout.root, label="staging directory")
    if layout.root.exists() and not layout.root.is_dir():
        raise ConfigError(
            f"Staging path is not a directory: {layout.root}",
            code=ErrorCode.INVALID_ARGS,
            path=str(layout.root),
            fix_hint="Pass a staging directory path via --dir.",
        )
    if layout.root.exists():
        with workflow_lock(layout.root, stop_event=stop_event):
            validate_existing_staging_bindings(
                cfg, layout, routing_plan=None, check_routing_digest=not cfg.migration.routing.enabled
            )
            if cfg.migration.routing.enabled and (
                layout.routing_plan_path().exists() or layout.routing_plan_path().is_symlink()
            ):
                existing_rp = load_saved_routing_plan(layout, config=cfg)
                validate_existing_staging_bindings(cfg, layout, routing_plan=existing_rp, check_routing_digest=True)
                if gmail_api_required(cfg, existing_rp) and (
                    layout.gmail_plan_path().exists() or layout.gmail_plan_path().is_symlink()
                ):
                    require_gmail_configuration_plan(layout, cfg, existing_rp)
            elif cfg.migration.routing.enabled and (
                layout.gmail_plan_path().exists() or layout.gmail_plan_path().is_symlink()
            ):
                assert_no_symlink(
                    layout.gmail_plan_path(), label="gmail-configuration-plan.json", trusted_root=layout.root
                )
                raise ReconciliationError(
                    "Staging directory contains orphan gmail-configuration-plan.json without routing-plan.json; "
                    "use a fresh staging directory",
                    code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT,
                    path=str(layout.gmail_plan_path()),
                    fix_hint="Inspect staging integrity with `mailmigrate ai diagnose` or start a fresh --dir.",
                )
            if cfg.target.workspace_aliases.enabled and (
                layout.workspace_alias_plan_path().exists() or layout.workspace_alias_plan_path().is_symlink()
            ):
                load_and_verify_workspace_alias_plan(layout, cfg)
    workers = int(getattr(ns, "max_workers", max(4, os.cpu_count() or 4)))
    pre = run_preflight(
        cfg,
        max_workers=workers,
        estimate_sizes=not getattr(ns, "no_sizes", False),
        stop_event=stop_event,
        imap_factory=imap_factory,
    )
    data = pre.to_dict()
    issues = list(pre.issues)
    warnings = list(pre.warnings)
    struct_errors: list[StructuredError] = list(pre.structured_errors)
    exit_code = pre.exit_code
    routing_candidate: RoutingPlan | None = None
    gmail_plan_candidate: Any | None = None
    ws_plan_candidate: WorkspaceAliasPlan | None = None

    # Discover & validate ALL enabled plans in memory BEFORE freezing any plan files to disk!
    if pre.ok and cfg.migration.routing.enabled:
        if cfg.target.provider == "gmail":
            gplan = discover_gmail_configuration(cfg, pre.all_source_folders(), stop_event=stop_event)
            warnings.extend(gplan.routing.warnings)
            if not gplan.ok:
                issues.extend(gplan.conflicts)
                struct_errors.extend(
                    StructuredError(code=ErrorCode.ROUTING_CONFLICT.value, category="routing", message=c)
                    for c in gplan.conflicts
                )
                exit_code = ExitCode.GATE_OR_VALIDATION
            else:
                routing_candidate = gplan.routing
                gmail_plan_candidate = gplan
        else:
            rplan = resolve_routing_plan(
                cfg.migration.routing,
                pre.all_source_folders(),
                pre.target_labels_inventory(),
                source_provider=cfg.source.provider,
                target_provider=cfg.target.provider,
            )
            warnings.extend(rplan.warnings)
            if not rplan.ok:
                plan_errs = [
                    *rplan.conflicts,
                    *(f"{e.source.source_account}/{e.source.name}: {a}" for e in rplan.entries for a in e.ambiguities),
                ]
                issues.extend(plan_errs)
                struct_errors.extend(
                    StructuredError(code=ErrorCode.ROUTING_CONFLICT.value, category="routing", message=c)
                    for c in plan_errs
                )
                exit_code = ExitCode.GATE_OR_VALIDATION
            else:
                routing_candidate = rplan

    if pre.ok and not issues and cfg.target.workspace_aliases.enabled:
        active_ws = build_workspace_directory_client(cfg, stop_event=stop_event)
        try:
            target_user = cfg.target.workspace_aliases.target_user or cfg.accounts[0].target_email
            ws_plan = discover_workspace_alias_plan(active_ws, target_user, cfg.workspace_alias_candidates())
        finally:
            active_ws.close()
        if not ws_plan.ok:
            issues.extend(ws_plan.conflicts)
            struct_errors.extend(
                StructuredError(code=ErrorCode.ALIAS_CONFLICT.value, category="workspace_aliases", message=c)
                for c in ws_plan.conflicts
            )
            data["workspace_alias_plan_preview"] = ws_plan.to_dict()
            exit_code = ExitCode.GATE_OR_VALIDATION
        else:
            ws_plan_candidate = ws_plan

    if pre.ok and not issues and (routing_candidate is not None or ws_plan_candidate is not None):
        with workflow_lock(layout.root, stop_event=stop_event):
            validate_existing_staging_bindings(cfg, layout, routing_plan=routing_candidate)
            layout.ensure_root()
            if routing_candidate is not None:
                saved_rp = save_or_verify_routing_plan(layout, routing_candidate)
                data["routing_plan"] = str(layout.routing_plan_path())
                data["routing_mapping_digest"] = saved_rp.mapping_digest
                if gmail_plan_candidate is not None and gmail_api_required(cfg, routing_plan=saved_rp):
                    gp = save_gmail_configuration_plan(layout, cfg, gmail_plan_candidate)
                    data["gmail_configuration_plan"] = str(gp)
            if ws_plan_candidate is not None:
                ws_path = save_or_verify_workspace_alias_plan(layout, ws_plan_candidate)
                data["workspace_alias_plan"] = str(ws_path)

    ok = not issues
    if not ok and not struct_errors:
        struct_errors = [
            StructuredError(code=ErrorCode.PREFLIGHT_FAILED.value, category="preflight", message=msg)
            for msg in dict.fromkeys(issues)
        ]
    has_staging_artifacts = _has_diagnosable_staging_artifacts(staging)
    has_routing_conflict = any(e.code == ErrorCode.ROUTING_CONFLICT.value for e in struct_errors)
    only_gmail_vis = bool(struct_errors) and all(
        e.code == ErrorCode.GMAIL_VISIBILITY_UNVERIFIED.value for e in struct_errors
    )
    diag_target_pre = _diagnose_target_for_stage(staging, ns)
    if only_gmail_vis:
        fail_steps = [
            NextStep(
                f"mailmigrate preflight {_q(cfg_path)} --dir {_q(staging)}",
                "Re-run preflight after verifying Gmail IMAP visibility and setting verified_full_imap: true",
            )
        ]
    elif has_routing_conflict and not has_staging_artifacts:
        fail_steps = [
            NextStep(
                f"mailmigrate ai map {_q(cfg_path)} --live",
                "Inspect live source folders and generate conflict-free routing rules",
            )
        ]
    elif diag_target_pre is not None:
        fail_steps = [NextStep(f"mailmigrate ai diagnose {_q(diag_target_pre)}", "Diagnose preflight failure")]
    else:
        fail_steps = [NextStep(f"mailmigrate doctor {_q(cfg_path)} --online", "Verify credentials, config, and IMAP connectivity")]
    return CommandResult(
        ok=ok,
        command="preflight",
        exit_code=ExitCode.OK if ok else (exit_code if exit_code != ExitCode.OK else ExitCode.GATE_OR_VALIDATION),
        summary=(
            f"Preflight passed: {pre.total_estimated_messages} message(s) ({format_bytes_human(pre.total_estimated_bytes)}) across {len(cfg.accounts)} account(s)"
            if ok
            else f"Preflight failed with {len(issues)} issue(s)"
        ),
        data=data,
        warnings=list(dict.fromkeys(warnings)),
        errors=struct_errors,
        next_steps=(
            [NextStep(f"mailmigrate run {_q(cfg_path)} --dir {_q(staging)}", "Execute the full resumable migration")]
            if ok
            else fail_steps
        ),
    )


def _cmd_export(ns: argparse.Namespace, *, imap_factory: ImapFactory, stop_event: object | None, as_json: bool) -> CommandResult:
    cfg, cfg_path = _load_effective_config(ns, enable_file_log=True, as_json=as_json)
    staging = Path(getattr(ns, "staging_dir", "./staging"))
    check_free_space(staging, float(getattr(ns, "min_free_gb", 1.0)))
    workers = int(getattr(ns, "max_workers", max(4, os.cpu_count() or 4)))
    layout = StagingLayout(staging)
    assert_no_symlink(layout.root, label="staging directory")
    if cfg.source.provider == "gmail":
        for acct in cfg.accounts:
            if not cfg.is_source_gmail_verified(acct):
                raise ConfigError(
                    f"Gmail source {acct.source_email}: source.verified_full_imap is false; confirm Gmail IMAP "
                    "visibility settings show all labels with no size limit, then set source.verified_full_imap: true",
                    code=ErrorCode.GMAIL_VISIBILITY_UNVERIFIED,
                    path="source.verified_full_imap",
                    fix_hint="Verify Gmail IMAP settings show all labels with no size limit, then set source.verified_full_imap: true.",
                )
    if layout.root.exists() and not layout.root.is_dir():
        raise ConfigError(
            f"Staging path is not a directory: {layout.root}",
            code=ErrorCode.INVALID_ARGS,
            path=str(layout.root),
            fix_hint="Pass a directory path via --dir.",
        )
    if cfg.migration.routing.enabled and not layout.root.exists():
        raise ReconciliationError(
            "Missing routing-plan.json; run `mailmigrate preflight` or `mailmigrate run --dry-run` first",
            code=ErrorCode.ROUTING_CONFLICT,
            path=str(layout.routing_plan_path()),
        )

    audit_data: dict[str, Any] | None = None
    audit_exit_code = ExitCode.OK
    with workflow_lock(layout.root, stop_event=stop_event):
        routing_plan = (
            load_saved_routing_plan(layout, config=cfg)
            if cfg.migration.routing.enabled
            else None
        )
        validate_existing_staging_bindings(cfg, layout, routing_plan=routing_plan)
        if (
            routing_plan is not None
            and gmail_api_required(cfg, routing_plan)
            and (layout.gmail_plan_path().exists() or layout.gmail_plan_path().is_symlink())
        ):
            require_gmail_configuration_plan(layout, cfg, routing_plan)
        if cfg.target.workspace_aliases.enabled and (
            layout.workspace_alias_plan_path().exists() or layout.workspace_alias_plan_path().is_symlink()
        ):
            load_and_verify_workspace_alias_plan(layout, cfg)

        ok_list, err_list = export_all(
            cfg,
            staging,
            routing_plan=routing_plan,
            max_workers=workers,
            ignore_errors=bool(getattr(ns, "ignore_errors", False)),
            stop_event=stop_event,
            imap_factory=imap_factory,
            hold_workflow_lock=False,
        )
        warnings = [w for s in ok_list for w in s.warnings]
        errors = [se for acct, exc in err_list for se in _tag_account_errors(acct, exc)]

        if not errors and not getattr(ns, "no_audit", False):
            aud = audit_all(
                cfg,
                staging,
                check_remote=False,
                routing_plan=routing_plan,
                max_workers=workers,
                stop_event=stop_event,
                imap_factory=imap_factory,
                hold_workflow_lock=False,
            )
            audit_data = aud.to_dict()
            if not aud.ok:
                audit_exit_code = aud.exit_code
                if aud.structured_errors:
                    errors.extend(aud.structured_errors)
                else:
                    errors.extend(
                        StructuredError(code=ErrorCode.AUDIT_FAILED.value, category="audit", message=msg)
                        for msg in aud.issues
                    )

    ok = not errors
    no_audit = bool(getattr(ns, "no_audit", False))
    total_msgs = sum(s.total_messages for s in ok_list)
    if ok:
        exit_code = ExitCode.OK
    elif err_list:
        exit_code = _exit_code_for_failures(err_list, default=ExitCode.GATE_OR_VALIDATION)
    else:
        exit_code = audit_exit_code if audit_exit_code != ExitCode.OK else ExitCode.GATE_OR_VALIDATION
    ok_summary = (
        f"Exported (audit skipped) {total_msgs} message(s) across {len(ok_list)} account(s) into {staging}"
        if no_audit
        else f"Exported and audited {total_msgs} message(s) across {len(ok_list)} account(s) into {staging}"
    )
    ok_steps = (
        [
            NextStep(f"mailmigrate audit {_q(cfg_path)} --dir {_q(staging)}", "Verify staged export integrity"),
            NextStep(f"mailmigrate import {_q(cfg_path)} --dir {_q(staging)}", "Import staged mail into target"),
        ]
        if no_audit
        else [NextStep(f"mailmigrate import {_q(cfg_path)} --dir {_q(staging)}", "Import staged mail into target")]
    )
    diag_target_exp = _diagnose_target_for_stage(staging, ns)
    fail_steps = (
        [NextStep(f"mailmigrate ai diagnose {_q(diag_target_exp)}", "Diagnose export failure and resume safely")]
        if diag_target_exp is not None
        else [NextStep(f"mailmigrate doctor {_q(cfg_path)} --online", "Verify config and source IMAP connectivity before retrying export")]
    )
    return CommandResult(
        ok=ok,
        command="export",
        exit_code=exit_code,
        summary=ok_summary if ok else f"Export finished with {len(errors)} error(s)",
        data={"staging_dir": str(staging), "accounts": [s.to_dict() for s in ok_list], "audit": audit_data},
        warnings=list(dict.fromkeys(warnings)),
        errors=errors,
        next_steps=ok_steps if ok else fail_steps,
    )


def _cmd_audit(ns: argparse.Namespace, *, imap_factory: ImapFactory, stop_event: object | None, as_json: bool) -> CommandResult:
    cfg, cfg_path = _load_effective_config(ns, enable_file_log=True, as_json=as_json)
    staging = Path(getattr(ns, "staging_dir", "./staging"))
    workers = int(getattr(ns, "max_workers", max(4, os.cpu_count() or 4)))
    layout = StagingLayout(staging)
    assert_no_symlink(layout.root, label="staging directory")
    if not layout.root.exists():
        raise ConfigError(
            f"Staging directory does not exist: {layout.root}",
            code=ErrorCode.PATH_NOT_FOUND,
            path=str(layout.root),
            fix_hint=f"Run `mailmigrate export {_q(cfg_path)} --dir {_q(staging)}` first or pass an existing staging directory.",
        )
    if not layout.root.is_dir():
        raise ConfigError(
            f"Staging path is not a directory: {layout.root}",
            code=ErrorCode.INVALID_ARGS,
            path=str(layout.root),
            fix_hint="Pass a staging directory path via --dir.",
        )
    if cfg.source.provider == "gmail":
        for acct in cfg.accounts:
            if not cfg.is_source_gmail_verified(acct):
                raise ConfigError(
                    f"Gmail source {acct.source_email}: source.verified_full_imap is false; confirm Gmail IMAP "
                    "visibility settings show all labels with no size limit, then set source.verified_full_imap: true",
                    code=ErrorCode.GMAIL_VISIBILITY_UNVERIFIED,
                    path="source.verified_full_imap",
                    fix_hint="Verify Gmail IMAP settings show all labels with no size limit, then set source.verified_full_imap: true.",
                )
    with workflow_lock(layout.root, stop_event=stop_event):
        routing_plan = (
            load_saved_routing_plan(layout, config=cfg)
            if cfg.migration.routing.enabled
            else None
        )
        validate_existing_staging_bindings(cfg, layout, routing_plan=routing_plan)
        if routing_plan is not None and gmail_api_required(cfg, routing_plan):
            require_gmail_configuration_plan(layout, cfg, routing_plan)
        if cfg.target.workspace_aliases.enabled:
            load_and_verify_workspace_alias_plan(layout, cfg)
        aud = audit_all(
            cfg,
            staging,
            check_remote=bool(getattr(ns, "remote", False)),
            routing_plan=routing_plan,
            max_workers=workers,
            stop_event=stop_event,
            imap_factory=imap_factory,
            hold_workflow_lock=False,
        )
    audit_warnings = list(dict.fromkeys(f"{a.source_email}: {w}" for a in aud.accounts for w in a.warnings))
    audit_errors = list(aud.structured_errors) if (not aud.ok and aud.structured_errors) else [
        StructuredError(code=ErrorCode.AUDIT_FAILED.value, category="audit", message=m) for m in aud.issues
    ]
    diag_target_aud = _diagnose_target_for_stage(staging, ns)
    audit_fail_steps = (
        [NextStep(f"mailmigrate export {_q(cfg_path)} --dir {_q(staging)}", "Export source mailboxes into staging before auditing")]
        if not _has_diagnosable_staging_artifacts(staging)
        else [NextStep(f"mailmigrate ai diagnose {_q(diag_target_aud or staging)}", "Diagnose audit issues before importing")]
    )
    return CommandResult(
        ok=aud.ok,
        command="audit",
        exit_code=ExitCode.OK if aud.ok else (aud.exit_code if aud.exit_code != ExitCode.OK else ExitCode.GATE_OR_VALIDATION),
        summary=(
            f"Audit passed for {len(aud.accounts)} account(s)"
            if aud.ok
            else f"Audit found {len(aud.issues)} issue(s)"
        ),
        data=aud.to_dict(),
        warnings=audit_warnings,
        errors=audit_errors,
        next_steps=(
            [NextStep(f"mailmigrate import {_q(cfg_path)} --dir {_q(staging)}", "Proceed to target import")]
            if aud.ok
            else audit_fail_steps
        ),
    )


def _cmd_import(
    ns: argparse.Namespace,
    *,
    imap_factory: ImapFactory,
    stop_event: object | None,
    as_json: bool,
    panel_override: dict[str, object] | None = None,
) -> CommandResult:
    cfg, cfg_path = _load_effective_config(ns, panel_override=panel_override, enable_file_log=True, as_json=as_json)
    staging = Path(getattr(ns, "staging_dir", "./staging"))
    workers = int(getattr(ns, "max_workers", max(4, os.cpu_count() or 4)))
    dry_run = bool(getattr(ns, "dry_run", False))
    reset = bool(getattr(ns, "reset", False))
    _check_reset_confirmation(cfg, reset=reset, confirm=getattr(ns, "reset_confirm", None), dry_run=dry_run)

    layout = StagingLayout(staging)
    assert_no_symlink(layout.root, label="staging directory")
    if layout.root.exists() and not layout.root.is_dir():
        raise ConfigError(
            f"Staging path is not a directory: {layout.root}",
            code=ErrorCode.INVALID_ARGS,
            path=str(layout.root),
            fix_hint="Pass a staging directory path via --dir.",
        )
    # Fail closed before routing-plan / pre-audit / Gmail API / panel checks when target Gmail visibility is unverified
    if not dry_run and cfg.target.provider == "gmail":
        for acct in cfg.accounts:
            if not cfg.is_target_gmail_verified(acct):
                raise ConfigError(
                    f"Gmail target {acct.target_email}: target.verified_full_imap is false; confirm Gmail IMAP "
                    "visibility settings before importing, then set target.verified_full_imap: true",
                    code=ErrorCode.GMAIL_VISIBILITY_UNVERIFIED,
                    path="target.verified_full_imap",
                    fix_hint="Verify target Gmail IMAP visibility settings and set target.verified_full_imap: true.",
                )

    # CRITICAL: --dry-run must NEVER mutate Gmail REST API or target IMAP mailboxes!
    if dry_run:
        for acct in cfg.accounts:
            src_u, _ = cfg.effective_auth(acct, role="source")
            tgt_u, _ = cfg.effective_auth(acct, role="target")
            if is_same_mailbox_endpoint(cfg.source, src_u, cfg.target, tgt_u):
                raise IntegrityGateError(
                    f"Refusing self-migration import for {acct.source_email} -> {acct.target_email}: "
                    "source and target resolve to the exact same mailbox",
                    code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    fix_hint="Change either source or target account/host so you are not importing a mailbox into itself.",
                )
        if reset:
            check_reset_gate_preconditions(cfg, layout)
        routing_plan = (
            load_saved_routing_plan(layout, config=cfg)
            if cfg.migration.routing.enabled
            else None
        )
        validate_existing_staging_bindings(cfg, layout, routing_plan=routing_plan)
        preview_data: dict[str, Any] = {"dry_run": True, "staging_dir": str(staging)}
        if routing_plan is not None and gmail_api_required(cfg, routing_plan):
            require_gmail_configuration_plan(layout, cfg, routing_plan)
            preview_data["gmail_configuration_plan"] = str(layout.gmail_plan_path())
        if cfg.target.workspace_aliases.enabled:
            preview_data["workspace_alias_plan"] = load_and_verify_workspace_alias_plan(layout, cfg).to_dict()
        if cfg.target.panel is not None:
            pclient = build_panel_client(cfg.target.panel)
            preview_data["panel_preview"] = (
                reset_accounts_panel(cfg, pclient, quota_mb=cfg.target.panel.quota_mb, dry_run=True, stop_event=stop_event)
                if reset
                else provision_accounts_panel(cfg, pclient, quota_mb=cfg.target.panel.quota_mb, dry_run=True, stop_event=stop_event)
            )
        acct_previews: list[dict[str, Any]] = []
        dry_errors: list[StructuredError] = []
        dry_warnings: list[str] = []
        for acct in cfg.accounts:
            acct_dir = layout.account_dir(acct.source_email)
            if acct_dir.is_symlink():
                assert_no_symlink(acct_dir, label="account directory", trusted_root=layout.root)
            for sub_name in ("messages", "metadata"):
                sub_dir = acct_dir / sub_name
                if sub_dir.is_symlink():
                    assert_no_symlink(sub_dir, label=f"staged {sub_name}/ directory", trusted_root=layout.root)
                elif sub_dir.is_dir():
                    for child_art in sorted(sub_dir.iterdir()):
                        if child_art.is_symlink():
                            assert_no_symlink(
                                child_art,
                                label=f"staged {sub_name}/{child_art.name}",
                                trusted_root=layout.root,
                            )
            manifest_path = layout.manifest_path(acct.source_email)
            if manifest_path.is_symlink():
                assert_no_symlink(manifest_path, label="manifest.jsonl", trusted_root=layout.root)
            state = None
            try:
                state = load_export_state(layout, acct.source_email)
            except SecurityError:
                raise
            except Exception as exc:
                dry_errors.append(
                    StructuredError(
                        code=ErrorCode.AUDIT_FAILED.value,
                        category="import",
                        message=f"Account {acct.source_email}: corrupt or unsafe export-state.json: {exc}",
                    )
                )
            j_entries: list[Any] = []
            committed_map: dict[str, Any] = {}
            pending_map: dict[str, Any] = {}
            committed_cnt = 0
            pending_cnt = 0
            try:
                j_entries, has_tail = load_journal(layout, acct.source_email)
                if has_tail:
                    dry_warnings.append(
                        f"Account {acct.source_email}: import.journal.jsonl has an incomplete trailing line (will repair safely on import)."
                    )
                committed_map, pending_map = latest_journal_state(j_entries)
                committed_cnt, pending_cnt = len(committed_map), len(pending_map)
            except SecurityError:
                raise
            except Exception as exc:
                dry_errors.append(
                    StructuredError(
                        code=ErrorCode.AUDIT_FAILED.value,
                        category="import",
                        message=f"Account {acct.source_email}: corrupt or unsafe import.journal.jsonl: {exc}",
                    )
                )
            total = state.canonical_messages if state else 0
            excluded_cnt = 0
            if state is not None and state.complete:
                assert_no_symlink(manifest_path, label="manifest.jsonl", trusted_root=layout.root)
                src_user, _ = cfg.effective_auth(acct, role="source")
                tgt_user, _ = cfg.effective_auth(acct, role="target")
                exp_src_sha = endpoint_state_digest(cfg.source, username=src_user)
                exp_tgt_sha = endpoint_state_digest(cfg.target, username=tgt_user)
                rp_digest = routing_plan.mapping_digest if routing_plan is not None else None
                staged_recs, _val_state, staged_issues = validate_account_staged_integrity(
                    layout,
                    acct.source_email,
                    expected_source_endpoint_sha256=exp_src_sha,
                    expected_target_endpoint_sha256=exp_tgt_sha,
                    expected_routing_plan_sha256=rp_digest,
                    require_complete=True,
                )
                for issue in staged_issues:
                    dry_errors.append(
                        StructuredError(
                            code=ErrorCode.AUDIT_FAILED.value,
                            category="import",
                            message=f"Account {acct.source_email}: {issue}",
                            path=str(manifest_path),
                        )
                    )
                if j_entries:
                    j_issues = journal_integrity_issues(
                        j_entries,
                        staged_recs,
                        expected_target_endpoint_sha256=exp_tgt_sha,
                        target_provider=cfg.target.provider,
                        expected_routing_plan_sha256=rp_digest,
                        allow_unresolved_pending=True,
                    )
                    for j_issue in j_issues:
                        dry_errors.append(
                            StructuredError(
                                code=ErrorCode.AUDIT_FAILED.value,
                                category="import",
                                message=f"Account {acct.source_email}: {j_issue}",
                                path=str(layout.journal_path(acct.source_email)),
                            )
                        )
                non_excluded_cids: set[str] = set()
                for rec in staged_recs:
                    if routing_plan is not None and resolve_target_destination(cfg, rec, (), routing_plan=routing_plan).excluded:
                        excluded_cnt += 1
                    else:
                        non_excluded_cids.add(rec.canonical_id)
                if staged_recs:
                    committed_cnt = sum(1 for cid in committed_map if cid in non_excluded_cids)
                    pending_cnt = sum(1 for cid in pending_map if cid in non_excluded_cids)
            importable_total = max(0, total - excluded_cnt)
            acct_preview: dict[str, Any] = {
                "from": acct.source_email,
                "to": acct.target_email,
                "export_complete": bool(state and state.complete),
                "staged_messages": total,
                "already_committed": committed_cnt,
                "pending_recovery": pending_cnt,
                "remaining_to_import": max(0, importable_total - committed_cnt),
            }
            if excluded_cnt:
                acct_preview["excluded_messages"] = excluded_cnt
            acct_previews.append(acct_preview)
        if cfg.target.provider == "gmail" and not dry_errors:
            for grp_accts in cfg.merge_groups().values():
                if len(grp_accts) < 2:
                    continue
                if not all(
                    any(a["from"] == ga.source_email and a["export_complete"] for a in acct_previews)
                    for ga in grp_accts
                ):
                    continue
                try:
                    check_gmail_merge_group_allocations(
                        cfg,
                        layout,
                        grp_accts,
                        (),
                        routing_plan=routing_plan,
                        stop_event=stop_event,
                    )
                except IntegrityGateError as exc:
                    dry_errors.extend(_expand_exception_errors(exc))
        preview_data["accounts"] = acct_previews
        rem_total = sum(a["remaining_to_import"] for a in acct_previews)
        dry_warnings.extend(
            f"Account {a['from']} has no completed staged export in {staging}; run `mailmigrate export` first."
            for a in acct_previews
            if not a["export_complete"]
        )
        unverified_gmail_targets = (
            [a.target_email for a in cfg.accounts if not cfg.is_target_gmail_verified(a)]
            if cfg.target.provider == "gmail"
            else []
        )
        for u_tgt in unverified_gmail_targets:
            dry_warnings.append(
                f"Gmail target {u_tgt} has target.verified_full_imap: false; confirm Gmail IMAP visibility "
                "and set target.verified_full_imap: true before running live import."
            )
        reset_cmd_suffix = f" --reset --reset-confirm {_q(cfg.target.host)}" if reset else ""
        dry_ok = not dry_errors
        all_exports_complete = all(a["export_complete"] for a in acct_previews)
        if not dry_ok:
            dry_steps = [NextStep(f"mailmigrate ai diagnose {_q(staging)}", "Inspect corrupt or unsafe staging artifacts")]
        elif unverified_gmail_targets:
            dry_steps = [
                NextStep(
                    f"mailmigrate preflight {_q(cfg_path)} --dir {_q(staging)}",
                    "After verifying Gmail IMAP visibility and setting target.verified_full_imap: true, re-run preflight before live import",
                )
            ]
        elif not all_exports_complete:
            dry_steps = [
                NextStep(
                    f"mailmigrate export {_q(cfg_path)} --dir {_q(staging)}",
                    "Complete staged export before importing",
                )
            ]
        elif rem_total == 0 and sum(a["pending_recovery"] for a in acct_previews) == 0 and not reset:
            dry_steps = [
                NextStep(
                    f"mailmigrate validate {_q(cfg_path)} --dir {_q(staging)}",
                    "All non-excluded messages are already committed; validate target mailbox",
                )
            ]
        else:
            dry_steps = [
                NextStep(
                    f"mailmigrate import {_q(cfg_path)} --dir {_q(staging)}{reset_cmd_suffix}",
                    "Execute target import" + (" with destructive mailbox reset" if reset else ""),
                )
            ]
        return CommandResult(
            ok=dry_ok,
            command="import",
            exit_code=ExitCode.OK if dry_ok else ExitCode.GATE_OR_VALIDATION,
            summary=(
                f"Import dry-run complete: {rem_total} message(s) remaining across {len(acct_previews)} account(s) (no remote changes made)"
                if dry_ok
                else f"Import dry-run found {len(dry_errors)} staged integrity error(s)"
            ),
            data=preview_data,
            warnings=dry_warnings,
            errors=dry_errors,
            next_steps=dry_steps,
        )

    if not layout.root.exists():
        raise ConfigError(
            f"Staging directory does not exist: {layout.root}",
            code=ErrorCode.PATH_NOT_FOUND,
            path=str(layout.root),
            fix_hint=f"Run `mailmigrate export {_q(cfg_path)} --dir {_q(staging)}` first or pass an existing staging directory.",
        )

    panel_cb = None
    if cfg.target.panel is not None:
        pclient = build_panel_client(cfg.target.panel)
        quota = cfg.target.panel.quota_mb

        def _prov(acct: AccountConfig) -> None:
            if reset:
                reset_accounts_panel(cfg, pclient, accounts=[acct], quota_mb=quota, stop_event=stop_event)
            else:
                provision_accounts_panel(cfg, pclient, accounts=[acct], quota_mb=quota, stop_event=stop_event)

        panel_cb = _prov

    # Hold workflow_lock across plan verification, pre-audit, Gmail setup, panel provisioning/reset, import, and Workspace aliases
    # so neither Gmail API, Workspace API, nor hosting panels EVER mutate before cross-account local staged integrity passes!
    needs_ws_aliases = cfg.target.workspace_aliases.enabled
    ws_plan: WorkspaceAliasPlan | None = None
    ws_prov_data: dict[str, Any] | None = None
    with workflow_lock(layout.root, stop_event=stop_event):
        routing_plan = (
            load_saved_routing_plan(layout, config=cfg)
            if cfg.migration.routing.enabled
            else None
        )
        needs_gmail_setup = routing_plan is not None and gmail_api_required(cfg, routing_plan)
        needs_cross_account_pre_audit = needs_gmail_setup or needs_ws_aliases or reset or cfg.target.panel is not None
        validate_existing_staging_bindings(cfg, layout, routing_plan=routing_plan)
        if reset:
            check_reset_gate_preconditions(cfg, layout)
        if needs_gmail_setup and routing_plan is not None:
            require_gmail_configuration_plan(layout, cfg, routing_plan)
        if needs_ws_aliases:
            ws_plan = load_and_verify_workspace_alias_plan(layout, cfg)
        if needs_cross_account_pre_audit:
            pre_audit = audit_all(
                cfg,
                staging,
                check_remote=False,
                routing_plan=routing_plan,
                max_workers=workers,
                stop_event=stop_event,
                imap_factory=imap_factory,
                hold_workflow_lock=False,
            )
            if not pre_audit.ok:
                diag_target_pre_imp = _diagnose_target_for_stage(staging, ns)
                pre_audit_steps = (
                    [NextStep(f"mailmigrate export {_q(cfg_path)} --dir {_q(staging)}", "Export source mailboxes into staging before importing")]
                    if not _has_diagnosable_staging_artifacts(staging)
                    else [NextStep(f"mailmigrate ai diagnose {_q(diag_target_pre_imp or staging)}", "Diagnose staged audit issues before importing")]
                )
                pre_audit_errors = (
                    list(pre_audit.structured_errors)
                    if pre_audit.structured_errors
                    else [
                        StructuredError(code=ErrorCode.AUDIT_FAILED.value, category="audit", message=m)
                        for m in pre_audit.issues
                    ]
                )
                pre_audit_exit = (
                    pre_audit.exit_code if pre_audit.exit_code != ExitCode.OK else ExitCode.GATE_OR_VALIDATION
                )
                return CommandResult(
                    ok=False,
                    command="import",
                    exit_code=pre_audit_exit,
                    summary=f"Refusing import: staged audit failed with {len(pre_audit.issues)} issue(s)",
                    data=pre_audit.to_dict(),
                    errors=pre_audit_errors,
                    next_steps=pre_audit_steps,
                )
        if needs_gmail_setup and routing_plan is not None:
            with global_target_lock(cfg, cfg.accounts[0], stop_event=stop_event):
                enforce_empty_target_before_mutations(
                    cfg, layout, imap_factory=imap_factory, routing_plan=routing_plan, stop_event=stop_event
                )
                for acct_inv in cfg.accounts:
                    invalidate_validation_report(layout, acct_inv.source_email)
                with build_gmail_api_client(cfg, stop_event=stop_event) as gclient:
                    provision_gmail_labels(routing_plan, gclient)
                    provision_gmail_filters(routing_plan, gclient)
                    ver = verify_gmail_configuration(routing_plan, gclient)
            if not ver.ok:
                return CommandResult(
                    ok=False,
                    command="import",
                    exit_code=ExitCode.GATE_OR_VALIDATION,
                    summary="Gmail label/filter verification failed before import",
                    errors=[
                        StructuredError(code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT.value, category="gmail", message=m)
                        for m in ver.issues
                    ],
                    next_steps=[
                        NextStep(
                            f"mailmigrate preflight {_q(cfg_path)} --dir {_q(staging)}",
                            "Re-verify Gmail labels/filters and reconcile conflicts before retrying import",
                        )
                    ],
                )

        ok_list, err_list = import_all(
            cfg,
            staging,
            routing_plan=routing_plan,
            max_workers=workers,
            ignore_errors=bool(getattr(ns, "ignore_errors", False)),
            stop_event=stop_event,
            imap_factory=imap_factory,
            panel_provision_cb=panel_cb,
            panel_reset=reset,
            hold_workflow_lock=False,
        )
        if not err_list and needs_ws_aliases and ws_plan is not None:
            with global_target_lock(cfg, cfg.accounts[0], stop_event=stop_event):
                if needs_gmail_setup and routing_plan is not None:
                    with build_gmail_api_client(cfg, stop_event=stop_event) as gclient:
                        pre_alias_ver = verify_gmail_configuration(routing_plan, gclient)
                    if not pre_alias_ver.ok:
                        for acct_inv in cfg.accounts:
                            invalidate_validation_report(layout, acct_inv.source_email)
                        return CommandResult(
                            ok=False,
                            command="import",
                            exit_code=ExitCode.GATE_OR_VALIDATION,
                            summary="Gmail filter verification failed before Workspace alias provisioning",
                            errors=[
                                StructuredError(
                                    code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT.value,
                                    category="gmail",
                                    message=m,
                                )
                                for m in pre_alias_ver.issues
                            ],
                            next_steps=[
                                NextStep(
                                    f"mailmigrate preflight {_q(cfg_path)} --dir {_q(staging)}",
                                    "Re-verify Gmail labels/filters before provisioning Workspace aliases",
                                )
                            ],
                        )
                for acct_inv in cfg.accounts:
                    invalidate_validation_report(layout, acct_inv.source_email)
                with build_workspace_directory_client(cfg, stop_event=stop_event) as ws_client:
                    ws_prov_data = provision_workspace_aliases(ws_client, ws_plan).to_dict()
    warnings = [w for s in ok_list for w in s.warnings]
    errors = [se for acct, exc in err_list for se in _tag_account_errors(acct, exc)]
    ok = not errors
    total_app = sum(s.appended for s in ok_list)
    total_reused = sum(s.reused_existing for s in ok_list)
    total_skip = sum(s.skipped_committed for s in ok_list)
    exit_code = ExitCode.OK if ok else _exit_code_for_failures(err_list, default=ExitCode.GATE_OR_VALIDATION)
    if ok:
        import_next_steps = [
            NextStep(f"mailmigrate validate {_q(cfg_path)} --dir {_q(staging)}", "Confirm target contains every staged message")
        ]
    elif not _has_diagnosable_staging_artifacts(staging):
        if any(e.code == ErrorCode.AUDIT_FAILED.value for e in errors):
            import_next_steps = [
                NextStep(f"mailmigrate export {_q(cfg_path)} --dir {_q(staging)}", "Export source mailboxes into staging before importing")
            ]
        else:
            import_next_steps = [
                NextStep(f"mailmigrate doctor {_q(cfg_path)} --online", "Verify config and remote connectivity before retrying import")
            ]
    else:
        diag_target_imp = _diagnose_target_for_stage(staging, ns) or staging
        import_next_steps = [
            NextStep(f"mailmigrate ai diagnose {_q(diag_target_imp)}", "Diagnose import failure and resume safely")
        ]
    import_data: dict[str, Any] = {"staging_dir": str(staging), "accounts": [s.to_dict() for s in ok_list]}
    if ws_prov_data is not None:
        import_data["workspace_aliases"] = ws_prov_data
    return CommandResult(
        ok=ok,
        command="import",
        exit_code=exit_code,
        summary=(
            f"Import completed: {total_app} appended, {total_reused} reused, {total_skip} already committed across {len(ok_list)} account(s)"
            if ok
            else f"Import finished with {len(errors)} error(s)"
        ),
        data=import_data,
        warnings=list(dict.fromkeys(warnings)),
        errors=errors,
        next_steps=import_next_steps,
    )


def _cmd_validate(ns: argparse.Namespace, *, imap_factory: ImapFactory, stop_event: object | None, as_json: bool) -> CommandResult:
    cfg, cfg_path = _load_effective_config(ns, enable_file_log=True, as_json=as_json)
    staging = Path(getattr(ns, "staging_dir", "./staging"))
    workers = int(getattr(ns, "max_workers", max(4, os.cpu_count() or 4)))
    layout = StagingLayout(staging)
    assert_no_symlink(layout.root, label="staging directory")
    if not layout.root.exists():
        raise ConfigError(
            f"Staging directory does not exist: {layout.root}",
            code=ErrorCode.PATH_NOT_FOUND,
            path=str(layout.root),
            fix_hint=f"Run `mailmigrate export {_q(cfg_path)} --dir {_q(staging)}` first or pass an existing staging directory.",
        )
    if not layout.root.is_dir():
        raise ConfigError(
            f"Staging path is not a directory: {layout.root}",
            code=ErrorCode.INVALID_ARGS,
            path=str(layout.root),
            fix_hint="Pass a staging directory path via --dir.",
        )
    if cfg.target.provider == "gmail":
        for acct in cfg.accounts:
            if not cfg.is_target_gmail_verified(acct):
                raise ConfigError(
                    f"Gmail target {acct.target_email}: target.verified_full_imap is false; confirm Gmail IMAP "
                    "visibility settings before validating, then set target.verified_full_imap: true",
                    code=ErrorCode.GMAIL_VISIBILITY_UNVERIFIED,
                    path="target.verified_full_imap",
                    fix_hint="Confirm target Gmail IMAP visibility settings, then set target.verified_full_imap: true.",
                )
    is_offline = bool(getattr(ns, "offline", False))

    with workflow_lock(layout.root, stop_event=stop_event):
        routing_plan = (
            load_saved_routing_plan(layout, config=cfg)
            if cfg.migration.routing.enabled
            else None
        )
        validate_existing_staging_bindings(cfg, layout, routing_plan=routing_plan)
        if routing_plan is not None and gmail_api_required(cfg, routing_plan):
            require_gmail_configuration_plan(layout, cfg, routing_plan)
        if cfg.target.workspace_aliases.enabled:
            load_and_verify_workspace_alias_plan(layout, cfg)
        needs_extra_live_checks = (not is_offline) and (
            (routing_plan is not None and gmail_api_required(cfg, routing_plan))
            or cfg.target.workspace_aliases.enabled
        )
        val = validate_all(
            cfg,
            staging,
            check_target=not is_offline,
            routing_plan=routing_plan,
            write_report=not needs_extra_live_checks,
            max_workers=workers,
            stop_event=stop_event,
            imap_factory=imap_factory,
            hold_workflow_lock=False,
        )
        val_warnings = list(dict.fromkeys(f"{a.source_email}: {w}" for a in val.accounts for w in a.warnings))
        val_errors = (
            list(val.structured_errors)
            if (not val.ok and val.structured_errors)
            else [
                StructuredError(code=ErrorCode.VALIDATION_FAILED.value, category="validation", message=m)
                for m in val.issues
            ]
        )
        val_data = val.to_dict()
        val_data["offline"] = is_offline
        overall_ok = val.ok
        extra_fail_msgs: list[str] = []

        # Live pre-decommission confirmation also verifies Gmail labels/filters & Workspace aliases (parity with `run`)!
        if not is_offline and val.ok:
            try:
                if routing_plan is not None and gmail_api_required(cfg, routing_plan):
                    with build_gmail_api_client(cfg, stop_event=stop_event) as gclient:
                        gver = verify_gmail_configuration(routing_plan, gclient)
                    val_data["gmail_verification"] = gver.to_dict()
                    if not gver.ok:
                        overall_ok = False
                        extra_fail_msgs.extend(gver.issues)
                        val_errors.extend(
                            StructuredError(
                                code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT.value,
                                category="gmail",
                                message=m,
                                fix_hint="Re-run `mailmigrate import` or `mailmigrate run` to reconcile Gmail labels and filters.",
                            )
                            for m in gver.issues
                        )
                if cfg.target.workspace_aliases.enabled:
                    target_user = cfg.target.workspace_aliases.target_user or cfg.accounts[0].target_email
                    with build_workspace_directory_client(cfg, stop_event=stop_event) as ws_client:
                        missing_aliases = verify_workspace_aliases(
                            ws_client, target_user, cfg.workspace_alias_candidates()
                        )
                    val_data["workspace_aliases_verification"] = {
                        "ok": not missing_aliases,
                        "target_user": target_user,
                        "missing_aliases": missing_aliases,
                    }
                    if missing_aliases:
                        overall_ok = False
                        ws_msg = f"Missing Workspace aliases on {target_user}: {', '.join(missing_aliases)}"
                        extra_fail_msgs.append(ws_msg)
                        val_errors.append(
                            StructuredError(
                                code=ErrorCode.ALIAS_CONFLICT.value,
                                category="workspace_aliases",
                                message=ws_msg,
                                fix_hint="Re-run `mailmigrate import` or `mailmigrate run` to provision missing Workspace aliases.",
                            )
                        )
            except OperationCancelledError:
                if needs_extra_live_checks:
                    if extra_fail_msgs:
                        persist_validation_reports(layout, val, extra_failures=extra_fail_msgs)
                    else:
                        for acct_val in val.accounts:
                            invalidate_validation_report(layout, acct_val.source_email)
                raise
            except Exception as exc:
                if needs_extra_live_checks:
                    extra_fail_msgs.append(f"post-IMAP verification error: {redact_text(str(exc))}")
                    persist_validation_reports(layout, val, extra_failures=extra_fail_msgs)
                raise
        if needs_extra_live_checks:
            persist_validation_reports(layout, val, extra_failures=extra_fail_msgs)
        if extra_fail_msgs:
            val_data["issues"] = [*list(val_data.get("issues") or []), *extra_fail_msgs]
            val_data["issue_count"] = len(val_data["issues"])
        val_data["ok"] = overall_ok
        total_issues = len(val_data.get("issues") or [])
    checked_total = sum(a.checked_messages for a in val.accounts)
    if overall_ok and is_offline:
        val_steps = [
            NextStep(
                f"mailmigrate validate {_q(cfg_path)} --dir {_q(staging)}",
                "Run live target validation before decommissioning source",
            ),
            NextStep(f"mailmigrate status {_q(staging)}", "Review current staging summary"),
        ]
        val_summary = (
            f"Offline validation passed (local staging/journal only; target not contacted): "
            f"checked {checked_total} message(s)"
        )
    elif overall_ok:
        val_steps = [
            NextStep(f"mailmigrate verify {_q(staging)}", "Confirm local staging archive integrity before decommissioning source"),
            NextStep(f"mailmigrate status {_q(staging)}", "Review final staging summary"),
        ]
        val_summary = f"Validation passed: verified {checked_total} message(s) on target"
    elif not _has_diagnosable_staging_artifacts(staging):
        val_steps = [NextStep(f"mailmigrate export {_q(cfg_path)} --dir {_q(staging)}", "Export and import source mailboxes before validating")]
        val_summary = f"{'Offline validation' if is_offline else 'Validation'} failed with {total_issues} issue(s)"
    else:
        diag_target_val = _diagnose_target_for_stage(staging, ns) or staging
        val_steps = [NextStep(f"mailmigrate ai diagnose {_q(diag_target_val)}", "Diagnose validation failures and get recovery steps")]
        val_summary = f"{'Offline validation' if is_offline else 'Validation'} failed with {total_issues} issue(s)"
    return CommandResult(
        ok=overall_ok,
        command="validate",
        exit_code=ExitCode.OK if overall_ok else (val.exit_code if val.exit_code != ExitCode.OK else ExitCode.GATE_OR_VALIDATION),
        summary=val_summary,
        data=val_data,
        warnings=val_warnings,
        errors=val_errors,
        next_steps=val_steps,
    )


def _cmd_run(
    ns: argparse.Namespace,
    *,
    imap_factory: ImapFactory,
    stop_event: object | None,
    as_json: bool,
    panel_override: dict[str, object] | None = None,
) -> CommandResult:
    cfg, cfg_path = _load_effective_config(ns, panel_override=panel_override, enable_file_log=True, as_json=as_json)
    staging = Path(getattr(ns, "staging_dir", "./staging"))
    dry_run = bool(getattr(ns, "dry_run", False))
    reset = bool(getattr(ns, "reset", False))
    _check_reset_confirmation(cfg, reset=reset, confirm=getattr(ns, "reset_confirm", None), dry_run=dry_run)
    check_free_space(staging, float(getattr(ns, "min_free_gb", 1.0)))

    try:
        report = run_migration_workflow(
            cfg,
            staging,
            dry_run=dry_run,
            max_workers=int(getattr(ns, "max_workers", max(4, os.cpu_count() or 4))),
            ignore_errors=bool(getattr(ns, "ignore_errors", False)),
            report_file=getattr(ns, "report_file", None),
            panel_reset=reset,
            stop_event=stop_event,
            imap_factory=imap_factory,
        )
    except Exception as exc:
        fail_report = getattr(exc, "workflow_report", None) or getattr(exc, "_mailmigrate_workflow_report", None)
        if not isinstance(fail_report, dict):
            raise
        if isinstance(exc, MailMigrateError):
            if exc.structured_errors:
                errs = list(exc.structured_errors)
            else:
                errs = [exc.to_structured()]
                for detail in exc.details:
                    if detail != str(exc):
                        errs.append(StructuredError(code=exc.code, category=exc.category, message=detail))
            exit_code = exc.exit_code
            summary = str(exc)
        else:
            se = error_to_structured(exc)
            errs = [se]
            exit_code = (
                ExitCode.CONNECTIVITY_OR_REMOTE
                if se.category in {"connectivity", "remote_api"}
                else ExitCode.INTERNAL_ERROR
            )
            summary = f"Unexpected error: {type(exc).__name__}"
            log_to_file(logging.ERROR, f"Traceback:\n{traceback.format_exc()}")

        fail_status = str(fail_report.get("status", "cancelled" if isinstance(exc, OperationCancelledError) else "failed"))
        only_gmail_vis = bool(errs) and all(e.code == ErrorCode.GMAIL_VISIBILITY_UNVERIFIED.value for e in errs)
        dry_flag = " --dry-run" if dry_run else ""
        if isinstance(exc, OperationCancelledError):
            fail_steps = [
                NextStep(f"mailmigrate status {_q(staging)}", "Inspect resumable staging progress before rerunning"),
                NextStep(
                    f"mailmigrate run {_q(cfg_path)} --dir {_q(staging)}{dry_flag}",
                    "Resume interrupted dry-run safely" if dry_run else "Resume interrupted migration safely",
                ),
            ]
        elif only_gmail_vis:
            fail_steps = [
                NextStep(
                    f"mailmigrate run {_q(cfg_path)} --dir {_q(staging)}{dry_flag}",
                    "Rerun after confirming Gmail IMAP visibility and setting verified_full_imap: true",
                )
            ]
        else:
            rep_file_raw = (fail_report.get("artifacts") or {}).get("report_file")
            diag_run_target: Path
            if isinstance(rep_file_raw, str) and rep_file_raw.strip() and Path(rep_file_raw).exists():
                rep_p = Path(rep_file_raw)
                default_rep_p = staging / MIGRATION_REPORT_FILENAME
                diag_run_target = (
                    rep_p
                    if rep_p.resolve(strict=False) != default_rep_p.resolve(strict=False)
                    else staging
                )
            else:
                diag_run_target = _diagnose_target_for_stage(staging, ns) or staging
            fail_steps = [
                NextStep(f"mailmigrate ai diagnose {_q(diag_run_target)}", "Diagnose migration failure and get recovery steps")
            ]
        return CommandResult(
            ok=False,
            command="run",
            exit_code=exit_code,
            summary=summary,
            data={
                "status": fail_status,
                "report_file": (fail_report.get("artifacts") or {}).get("report_file"),
                "report": fail_report,
            },
            warnings=list(fail_report.get("warnings") or []),
            errors=errs,
            next_steps=fail_steps,
        )
    status = str(report.get("status", "completed"))
    reset_cmd_suffix = f" --reset --reset-confirm {_q(cfg.target.host)}" if (dry_run and reset) else ""
    run_reason = (
        "Execute the planned migration with destructive target mailbox reset"
        if (dry_run and reset)
        else "Execute the planned migration"
    )
    next_steps = (
        [NextStep(f"mailmigrate run {_q(cfg_path)} --dir {_q(staging)}{reset_cmd_suffix}", run_reason)]
        if dry_run
        else [NextStep(f"mailmigrate status {_q(staging)}", "Review final migration summary")]
    )
    return CommandResult(
        ok=True,
        command="run",
        exit_code=ExitCode.OK,
        summary=f"Migration {status} ({len(cfg.accounts)} account(s))",
        data={
            "status": status,
            "report_file": (report.get("artifacts") or {}).get("report_file"),
            "report": report,
        },
        warnings=list(report.get("warnings") or []),
        next_steps=next_steps,
    )


def _cmd_verify(ns: argparse.Namespace) -> CommandResult:
    target = _resolve_single_dir_target(ns.target_dir, ns)
    layout = StagingLayout(target)
    assert_no_symlink(layout.root, label="staging directory")
    target_path = layout.root
    if not target_path.exists():
        return CommandResult(
            ok=False,
            command="verify",
            exit_code=ExitCode.USAGE_OR_CONFIG,
            summary=f"Staging directory does not exist: {target}",
            data={"staging_dir": str(layout.root), "ok": False, "accounts": [], "errors": [f"Staging directory does not exist: {target}"]},
            errors=[
                StructuredError(
                    code=ErrorCode.PATH_NOT_FOUND.value,
                    category="verify",
                    message=f"Staging directory does not exist: {target}",
                    path=str(target),
                    fix_hint="Pass an existing staging directory path.",
                )
            ],
        )
    if not target_path.is_dir():
        return CommandResult(
            ok=False,
            command="verify",
            exit_code=ExitCode.USAGE_OR_CONFIG,
            summary=f"Path is not a staging directory: {target}",
            data={"staging_dir": str(layout.root), "ok": False, "accounts": [], "errors": [f"Path is not a staging directory: {target}"]},
            errors=[
                StructuredError(
                    code=ErrorCode.INVALID_ARGS.value,
                    category="verify",
                    message=f"Expected a staging directory path, got file: {target}",
                    path=str(target),
                    fix_hint=f"Pass a staging directory (or inspect files with `mailmigrate ai diagnose {_q(target)}`).",
                )
            ],
        )
    res = verify_staging_dir(target)
    all_errs = list(res.errors)
    all_warnings: list[str] = []
    for a in res.accounts:
        all_errs.extend(f"{a.account}: {e}" for e in a.errors)
        all_warnings.extend(f"{a.account}: {w}" for w in a.warnings)
    verify_steps = (
        []
        if res.ok
        else [NextStep(f"mailmigrate ai diagnose {_q(target)}", "Diagnose staging archive integrity issues")]
    )
    return CommandResult(
        ok=res.ok,
        command="verify",
        exit_code=ExitCode.OK if res.ok else ExitCode.GATE_OR_VALIDATION,
        summary=(
            f"Verified {len(res.accounts)} account(s) in {target}: {sum(a.total_messages for a in res.accounts)} message(s), 0 errors"
            if res.ok
            else f"Verification found {len(all_errs)} error(s) in {target}"
        ),
        data=res.to_dict(),
        warnings=list(dict.fromkeys(all_warnings)),
        errors=[
            StructuredError(
                code=ErrorCode.AUDIT_FAILED.value,
                category="verify",
                message=e,
                fix_hint=f"Inspect staging details with `mailmigrate ai diagnose {_q(target)}` and do not decommission the source server.",
            )
            for e in all_errs
        ],
        next_steps=verify_steps,
    )


def _cmd_status(ns: argparse.Namespace) -> CommandResult:
    target = Path(_resolve_single_dir_target(ns.target_dir, ns))
    layout = StagingLayout(target)
    assert_no_symlink(layout.root, label="staging directory")
    if not layout.root.exists():
        return CommandResult(
            ok=False,
            command="status",
            exit_code=ExitCode.USAGE_OR_CONFIG,
            summary=f"Staging directory does not exist: {layout.root}",
            errors=[
                StructuredError(
                    code=ErrorCode.PATH_NOT_FOUND.value,
                    category="status",
                    message=f"Staging directory not found: {layout.root}",
                    path=str(layout.root),
                    fix_hint="Pass an existing staging directory path or run `mailmigrate run --dry-run` first.",
                )
            ],
        )
    if not layout.root.is_dir():
        return CommandResult(
            ok=False,
            command="status",
            exit_code=ExitCode.USAGE_OR_CONFIG,
            summary=f"Path is not a staging directory: {layout.root}",
            errors=[
                StructuredError(
                    code=ErrorCode.INVALID_ARGS.value,
                    category="status",
                    message=f"Expected a staging directory path, got file: {layout.root}",
                    path=str(layout.root),
                    fix_hint=f"Pass the staging directory (or inspect files with `mailmigrate ai diagnose {_q(layout.root)}`).",
                )
            ],
        )

    plan_paths = (
        ("routing_plan", layout.routing_plan_path()),
        ("gmail_plan", layout.gmail_plan_path()),
        ("workspace_alias_plan", layout.workspace_alias_plan_path()),
    )
    plans: dict[str, bool] = {}
    report_status = None
    report_dry_run = False
    report_terminal_committed: bool | None = None
    report_errors: list[StructuredError] = []
    expected_rp_digest: str | None = None
    loaded_rp_obj: RoutingPlan | None = None
    for plan_key, plan_path in plan_paths:
        if plan_path.is_symlink():
            plans[plan_key] = False
            report_errors.append(
                StructuredError(
                    code=ErrorCode.PATH_UNSAFE.value,
                    category="status",
                    message=f"Refusing symlinked plan file in staging directory: {plan_path.name}",
                    path=str(plan_path),
                    fix_hint=f"Remove the symlink or inspect staging with `mailmigrate ai diagnose {_q(layout.root)}`.",
                )
            )
            continue
        if not plan_path.exists():
            plans[plan_key] = False
            continue
        plans[plan_key] = True
        try:
            raw_plan_b = read_private_file_bytes(plan_path, label=plan_path.name, trusted_root=layout.root)
            plan_obj = json.loads(raw_plan_b.decode("utf-8"))
            if not isinstance(plan_obj, dict):
                raise ValueError("must contain a JSON object")
            if plan_key == "routing_plan":
                loaded_rp = RoutingPlan.from_dict(plan_obj)
                if loaded_rp.compute_mapping_digest() != loaded_rp.mapping_digest:
                    raise ValueError("mapping_digest mismatch (tampered or corrupt)")
                if not loaded_rp.ok or plan_obj.get("ok") is False:
                    raise ValueError("contains unresolved routing conflicts or ambiguities")
                expected_rp_digest = loaded_rp.mapping_digest
                loaded_rp_obj = loaded_rp
            elif plan_key == "gmail_plan":
                if not isinstance(plan_obj.get("spec"), dict):
                    raise ValueError("missing required 'spec' object")
                if plan_obj.get("spec_sha256") != canonical_json_sha256(plan_obj["spec"]):
                    raise ValueError("spec_sha256 mismatch (tampered or corrupt)")
                gp_rsha = plan_obj["spec"].get("routing_plan_sha256")
                if not isinstance(gp_rsha, str) or not gp_rsha:
                    raise ValueError("missing required spec.routing_plan_sha256")
                if not layout.routing_plan_path().exists() and not layout.routing_plan_path().is_symlink():
                    raise ValueError("requires routing-plan.json, which is missing")
                if expected_rp_digest is not None and gp_rsha != expected_rp_digest:
                    raise ValueError("routing_plan_sha256 does not match routing-plan.json")
                gp_conflicts = gmail_plan_conflict_issues(plan_obj)
                if gp_conflicts:
                    raise ValueError(f"contains unresolved Gmail reconciliation conflict(s): {'; '.join(gp_conflicts[:3])}")
            elif plan_key == "workspace_alias_plan":
                if (
                    not isinstance(plan_obj.get("target_user"), str)
                    or not plan_obj.get("target_user")
                    or not isinstance(plan_obj.get("requested_aliases"), list)
                    or not isinstance(plan_obj.get("entries"), list)
                    or not isinstance(plan_obj.get("conflicts"), list)
                ):
                    raise ValueError("missing required plan fields")
                exp_int = canonical_json_sha256(
                    {"target_user": plan_obj["target_user"], "aliases": plan_obj["requested_aliases"]}
                )
                exp_pl = canonical_json_sha256(
                    {
                        "target_user": plan_obj["target_user"],
                        "aliases": plan_obj["requested_aliases"],
                        "entries": plan_obj["entries"],
                        "conflicts": plan_obj["conflicts"],
                    }
                )
                if plan_obj.get("intent_sha256") != exp_int or plan_obj.get("plan_sha256") != exp_pl:
                    raise ValueError("intent_sha256/plan_sha256 mismatch (tampered or corrupt)")
                if plan_obj.get("ok") is False or plan_obj["conflicts"]:
                    raise ValueError("contains unresolved alias conflicts")
                validate_workspace_alias_plan_entries(plan_obj)
        except SecurityError as exc:
            report_errors.append(
                StructuredError(
                    code=ErrorCode.PATH_UNSAFE.value,
                    category="status",
                    message=f"Unsafe {plan_path.name} in staging directory: {exc}",
                    path=str(plan_path),
                    fix_hint=f"Inspect staging with `mailmigrate ai diagnose {_q(layout.root)}`.",
                )
            )
        except Exception as exc:
            plan_err_code = {
                "routing_plan": ErrorCode.ROUTING_CONFLICT.value,
                "gmail_plan": ErrorCode.GMAIL_RECONCILIATION_CONFLICT.value,
                "workspace_alias_plan": ErrorCode.ALIAS_CONFLICT.value,
            }.get(plan_key, ErrorCode.AUDIT_FAILED.value)
            report_errors.append(
                StructuredError(
                    code=plan_err_code,
                    category="status",
                    message=f"Corrupt or unresolved {plan_path.name}: {exc}",
                    path=str(plan_path),
                    fix_hint=f"Run `mailmigrate ai diagnose {_q(layout.root)}` to inspect staging artifacts.",
                )
            )
    report_path = layout.root / MIGRATION_REPORT_FILENAME
    if report_path.exists() or report_path.is_symlink():
        try:
            raw_rep = read_private_file_bytes(report_path, label="migration-report.json", trusted_root=layout.root)
            parsed = json.loads(raw_rep.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("migration-report.json is not a JSON object")
            report_status = parsed.get("status")
            report_dry_run = bool(parsed.get("dry_run"))
            tc_raw = parsed.get("terminal_committed")
            report_terminal_committed = tc_raw if isinstance(tc_raw, bool) else None
            if report_status == "failed":
                rep_errs = parsed.get("errors")
                first_err = rep_errs[0] if isinstance(rep_errs, list) and rep_errs else None
                if isinstance(first_err, dict):
                    err_code_str = str(first_err.get("code") or ErrorCode.AUDIT_FAILED.value)
                    err_detail = str(first_err.get("message") or "").strip()
                elif first_err is not None:
                    err_code_str = ErrorCode.AUDIT_FAILED.value
                    err_detail = str(first_err).strip()
                else:
                    err_code_str = ErrorCode.AUDIT_FAILED.value
                    err_detail = ""
                report_errors.append(
                    StructuredError(
                        code=err_code_str,
                        category="status",
                        message=f"Last migration run failed: {err_detail}" if err_detail else "Last migration run failed",
                        path=str(report_path),
                        fix_hint=f"Run `mailmigrate ai diagnose {_q(layout.root)}` to inspect the failure and resume safely.",
                    )
                )
        except SecurityError as exc:
            report_status = "corrupt"
            report_errors.append(
                StructuredError(
                    code=ErrorCode.PATH_UNSAFE.value,
                    category="status",
                    message=f"Unsafe or symlinked {MIGRATION_REPORT_FILENAME}: {exc}",
                    path=str(report_path),
                    fix_hint=f"Remove the symlink or inspect staging with `mailmigrate ai diagnose {_q(layout.root)}`.",
                )
            )
        except Exception as exc:
            report_status = "corrupt"
            report_errors.append(
                StructuredError(
                    code=ErrorCode.AUDIT_FAILED.value,
                    category="status",
                    message=f"Corrupt or unsafe {MIGRATION_REPORT_FILENAME}: {exc}",
                    path=str(report_path),
                    fix_hint=f"Run `mailmigrate ai diagnose {_q(layout.root)}` to inspect staging artifacts.",
                )
            )

    _checked_status_root_files = frozenset(
        {
            MIGRATION_REPORT_FILENAME,
            layout.routing_plan_path().name,
            layout.gmail_plan_path().name,
            layout.workspace_alias_plan_path().name,
        }
    )
    accounts_info: list[dict[str, Any]] = []
    for child in sorted(layout.root.iterdir()):
        if child.name in _checked_status_root_files:
            continue
        if child.is_symlink():
            report_errors.append(
                StructuredError(
                    code=ErrorCode.PATH_UNSAFE.value,
                    category="status",
                    message=f"Refusing symlinked entry in staging directory: {child.name}",
                    path=str(child),
                )
            )
            continue
        if child.name.startswith(".") or child.name == "reports":
            continue
        if not child.is_dir():
            continue
        has_artifacts = (
            (child / "manifest.jsonl").exists()
            or (child / "manifest.jsonl").is_symlink()
            or (child / "export-state.json").exists()
            or (child / "export-state.json").is_symlink()
            or (child / "import.journal.jsonl").exists()
            or (child / "import.journal.jsonl").is_symlink()
            or (child / "validation-report.json").exists()
            or (child / "validation-report.json").is_symlink()
            or (child / "messages").exists()
            or (child / "messages").is_symlink()
            or (child / "metadata").exists()
            or (child / "metadata").is_symlink()
            or any(child.glob("*/*.eml"))
        )
        if not has_artifacts:
            continue
        if not is_provider_account_dir(layout, child):
            leg_v = verify_legacy_account(layout, child)
            for le in leg_v.errors:
                report_errors.append(
                    StructuredError(
                        code=ErrorCode.PATH_UNSAFE.value if "symlink" in le.lower() else ErrorCode.AUDIT_FAILED.value,
                        category="status",
                        message=f"Account {child.name}: {le}",
                        path=str(child),
                        fix_hint=f"Run `mailmigrate verify {_q(layout.root)}` or `mailmigrate ai diagnose {_q(layout.root)}` to inspect legacy staging archive.",
                    )
                )
            accounts_info.append(
                {
                    "account": child.name,
                    "layout": "legacy",
                    "export_complete": not any("export-state" in e.lower() for e in leg_v.errors),
                    "exported_messages": leg_v.total_messages,
                    "imported_committed": 0,
                    "import_pending": 0,
                }
            )
            continue
        for unsafe_name in ("manifest.jsonl", "messages", "metadata"):
            unsafe_path = child / unsafe_name
            if unsafe_path.is_symlink():
                report_errors.append(
                    StructuredError(
                        code=ErrorCode.PATH_UNSAFE.value,
                        category="status",
                        message=f"Account {child.name}: refusing symlinked staging entry {unsafe_name}",
                        path=str(unsafe_path),
                        fix_hint=f"Run `mailmigrate ai diagnose {_q(layout.root)}` to inspect staging artifacts.",
                    )
                )
            elif unsafe_name in ("messages", "metadata") and unsafe_path.is_dir():
                with contextlib.suppress(OSError):
                    for sub_entry in sorted(unsafe_path.iterdir()):
                        if sub_entry.is_symlink():
                            report_errors.append(
                                StructuredError(
                                    code=ErrorCode.PATH_UNSAFE.value,
                                    category="status",
                                    message=f"Account {child.name}: refusing symlinked staging file {unsafe_name}/{sub_entry.name}",
                                    path=str(sub_entry),
                                    fix_hint=f"Run `mailmigrate ai diagnose {_q(layout.root)}` to inspect staging artifacts.",
                                )
                            )
        state = None
        try:
            state = load_export_state(layout, child.name)
        except SecurityError as exc:
            report_errors.append(
                StructuredError(
                    code=ErrorCode.PATH_UNSAFE.value,
                    category="status",
                    message=f"Account {child.name}: unsafe or symlinked export-state.json: {exc}",
                    path=str(child / "export-state.json"),
                    fix_hint=f"Run `mailmigrate ai diagnose {_q(layout.root)}` to inspect staging artifacts.",
                )
            )
        except Exception as exc:
            report_errors.append(
                StructuredError(
                    code=ErrorCode.AUDIT_FAILED.value,
                    category="status",
                    message=f"Account {child.name}: corrupt or unsafe export-state.json: {exc}",
                    path=str(child / "export-state.json"),
                    fix_hint=f"Run `mailmigrate ai diagnose {_q(layout.root)}` to inspect staging artifacts.",
                )
            )
        if state is not None:
            rplan_present = layout.routing_plan_path().exists() or layout.routing_plan_path().is_symlink()
            if state.routing_plan_sha256:
                if expected_rp_digest is None:
                    report_errors.append(
                        StructuredError(
                            code=ErrorCode.AUDIT_FAILED.value,
                            category="status",
                            message=(
                                f"Account {child.name}: cannot verify routing_plan_sha256 because routing-plan.json is invalid"
                                if rplan_present
                                else f"Account {child.name}: missing routing-plan.json for routed staged export"
                            ),
                            path=str(child / "export-state.json"),
                            fix_hint=f"Run `mailmigrate ai diagnose {_q(layout.root)}` to inspect staging artifacts.",
                        )
                    )
                elif state.routing_plan_sha256 != expected_rp_digest:
                    report_errors.append(
                        StructuredError(
                            code=ErrorCode.AUDIT_FAILED.value,
                            category="status",
                            message=f"Account {child.name}: export-state.json routing_plan_sha256 does not match routing-plan.json",
                            path=str(child / "export-state.json"),
                            fix_hint=f"Run `mailmigrate ai diagnose {_q(layout.root)}` to inspect staging artifacts.",
                        )
                    )
            elif expected_rp_digest is not None and state.complete:
                report_errors.append(
                    StructuredError(
                        code=ErrorCode.AUDIT_FAILED.value,
                        category="status",
                        message=f"Account {child.name}: export-state.json routing_plan_sha256 does not match routing-plan.json",
                        path=str(child / "export-state.json"),
                        fix_hint=f"Run `mailmigrate ai diagnose {_q(layout.root)}` to inspect staging artifacts.",
                    )
                )
        committed_cnt = 0
        pending_cnt = 0
        try:
            j_entries, _ = load_journal(layout, child.name)
            c, p = latest_journal_state(j_entries)
            committed_cnt, pending_cnt = len(c), len(p)
        except SecurityError as exc:
            report_errors.append(
                StructuredError(
                    code=ErrorCode.PATH_UNSAFE.value,
                    category="status",
                    message=f"Account {child.name}: unsafe or symlinked import.journal.jsonl: {exc}",
                    path=str(child / "import.journal.jsonl"),
                    fix_hint=f"Run `mailmigrate ai diagnose {_q(layout.root)}` to inspect staging artifacts.",
                )
            )
        except Exception as exc:
            report_errors.append(
                StructuredError(
                    code=ErrorCode.AUDIT_FAILED.value,
                    category="status",
                    message=f"Account {child.name}: corrupt or unsafe import.journal.jsonl: {exc}",
                    path=str(child / "import.journal.jsonl"),
                    fix_hint=f"Run `mailmigrate ai diagnose {_q(layout.root)}` to inspect staging artifacts.",
                )
            )
        validation_ok: bool | None = None
        excluded_cnt = 0
        vrep_path = layout.validation_report_path(child.name)
        if vrep_path.exists() or vrep_path.is_symlink():
            try:
                raw_vr = read_private_file_bytes(vrep_path, label="validation-report.json", trusted_root=layout.root)
                vr_obj = json.loads(raw_vr.decode("utf-8"))
                if not isinstance(vr_obj, dict):
                    raise ValueError("validation-report.json must contain a JSON object")
                if not isinstance(vr_obj.get("ok"), bool):
                    raise ValueError("validation-report.json 'ok' must be a boolean")
                validation_ok = vr_obj["ok"]
                raw_excl = vr_obj.get("excluded_messages")
                if type(raw_excl) is int and raw_excl >= 0:
                    excluded_cnt = raw_excl
                if validation_ok is True:
                    vr_msha = vr_obj.get("manifest_sha256")
                    vr_checked = vr_obj.get("checked_messages")
                    exp_checked = max(0, (state.canonical_messages if state else 0) - excluded_cnt)
                    is_stale_vr = (
                        state is None
                        or not state.complete
                        or pending_cnt > 0
                        or (isinstance(vr_msha, str) and bool(vr_msha) and bool(state.manifest_sha256) and vr_msha != state.manifest_sha256)
                        or (type(vr_checked) is int and vr_checked != exp_checked)
                    )
                    if is_stale_vr:
                        validation_ok = None
                        excluded_cnt = 0
                if validation_ok is False:
                    miss_cnt = len(vr_obj.get("missing") or []) if isinstance(vr_obj.get("missing"), list) else 0
                    fail_cnt = len(vr_obj.get("failed") or []) if isinstance(vr_obj.get("failed"), list) else 0
                    report_errors.append(
                        StructuredError(
                            code=ErrorCode.VALIDATION_FAILED.value,
                            category="status",
                            message=(
                                f"Account {child.name}: target validation failed "
                                f"({miss_cnt} missing, {fail_cnt} failed check(s))"
                            ),
                            path=str(vrep_path),
                            fix_hint=f"Run `mailmigrate ai diagnose {_q(layout.root)}` and do not decommission the source server.",
                        )
                    )
            except SecurityError as exc:
                report_errors.append(
                    StructuredError(
                        code=ErrorCode.PATH_UNSAFE.value,
                        category="status",
                        message=f"Account {child.name}: unsafe or symlinked validation-report.json: {exc}",
                        path=str(vrep_path),
                        fix_hint=f"Run `mailmigrate ai diagnose {_q(layout.root)}` to inspect staging artifacts.",
                    )
                )
            except Exception as exc:
                report_errors.append(
                    StructuredError(
                        code=ErrorCode.AUDIT_FAILED.value,
                        category="status",
                        message=f"Account {child.name}: corrupt or unsafe validation-report.json: {exc}",
                        path=str(vrep_path),
                        fix_hint=f"Run `mailmigrate ai diagnose {_q(layout.root)}` to inspect staging artifacts.",
                    )
                )
        if (
            excluded_cnt == 0
            and loaded_rp_obj is not None
            and state is not None
            and state.complete
            and state.routing_plan_sha256 == expected_rp_digest
        ):
            try:
                status_manifest_recs = load_manifest_records(layout, child.name)
                src_prov_hint = str((state.source_endpoint or {}).get("provider") or "imap")
                for mrec in status_manifest_recs:
                    src_flds = mrec.source_mailboxes or [mrec.primary_mailbox]
                    all_excl = True
                    for sf in src_flds:
                        rentry = loaded_rp_obj.entry_for(
                            mrec.source_account, sf, source_provider=src_prov_hint
                        )
                        if rentry is None or not rentry.excluded:
                            all_excl = False
                            break
                    if all_excl and src_flds:
                        excluded_cnt += 1
            except Exception:
                pass
        acct_row: dict[str, Any] = {
            "account": child.name,
            "export_complete": state.complete if state else False,
            "exported_messages": state.canonical_messages if state else 0,
            "imported_committed": committed_cnt,
            "import_pending": pending_cnt,
        }
        if validation_ok is not None:
            acct_row["validation_ok"] = validation_ok
        if excluded_cnt:
            acct_row["excluded_messages"] = excluded_cnt
        accounts_info.append(acct_row)

    ok = not report_errors
    has_incomplete_export_or_pending = any(
        (not a["export_complete"]) or int(a["import_pending"]) > 0 for a in accounts_info
    )
    has_unimported = has_incomplete_export_or_pending or any(
        int(a["imported_committed"]) < max(0, int(a["exported_messages"]) - int(a.get("excluded_messages", 0)))
        for a in accounts_info
    )
    all_legacy = bool(accounts_info) and all(a.get("layout") == "legacy" for a in accounts_info)
    all_accounts_validated = bool(accounts_info) and not has_unimported and all(
        a.get("validation_ok") is True for a in accounts_info
    )
    dry_flag = " --dry-run" if report_dry_run else ""
    status_steps: list[NextStep] = []
    if not ok or report_status == "failed":
        status_steps.append(NextStep(f"mailmigrate ai diagnose {_q(layout.root)}", "Diagnose staging or migration failure"))
    elif all_legacy and report_status in {None, "completed"}:
        status_steps.append(NextStep(f"mailmigrate verify {_q(layout.root)}", "Verify legacy local staging archive integrity"))
    elif report_status == "finalizing" or (
        report_status in {"planned", "completed"} and report_terminal_committed is False
    ):
        status_steps.append(
            NextStep(
                f"mailmigrate run --dir {_q(layout.root)}{dry_flag}",
                "Resume interrupted finalization safely from this staging directory",
            )
        )
    elif (report_status == "completed" and not has_unimported and (not accounts_info or all_accounts_validated)) or (
        report_status in {None, "planned"} and all_accounts_validated
    ):
        status_steps.append(NextStep(f"mailmigrate verify {_q(layout.root)}", "Verify local staging archive integrity"))
    elif report_status == "cancelled":
        status_steps.append(
            NextStep(
                f"mailmigrate run --dir {_q(layout.root)}{dry_flag}",
                "Resume cancelled dry-run safely from this staging directory"
                if report_dry_run
                else "Resume migration safely from this staging directory",
            )
        )
    elif report_status == "planned":
        if accounts_info and not has_unimported:
            status_steps.append(
                NextStep(
                    f"mailmigrate validate --dir {_q(layout.root)}",
                    "Validate imported messages on target before decommissioning source",
                )
            )
        else:
            status_steps.append(
                NextStep(
                    f"mailmigrate run --dir {_q(layout.root)}",
                    "Execute the planned migration using this staging directory",
                )
            )
    elif has_unimported:
        status_steps.append(NextStep(f"mailmigrate run --dir {_q(layout.root)}", "Resume migration safely from this staging directory"))
    elif accounts_info and not all_accounts_validated:
        status_steps.append(
            NextStep(
                f"mailmigrate validate --dir {_q(layout.root)}",
                "Validate imported messages on target before decommissioning source",
            )
        )
    return CommandResult(
        ok=ok,
        command="status",
        exit_code=ExitCode.OK if ok else ExitCode.GATE_OR_VALIDATION,
        summary=f"Staging {layout.root}: {len(accounts_info)} account(s), report={report_status or 'none'}",
        data={
            "staging_dir": str(layout.root),
            "report_status": report_status,
            "plans": plans,
            "accounts": accounts_info,
        },
        errors=report_errors,
        next_steps=status_steps,
    )


def _cmd_config(ns: argparse.Namespace) -> CommandResult:
    action = ns.config_action
    if not action:
        raise ConfigError(
            "Specify a config subcommand: validate, show, or upgrade",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Run `mailmigrate config validate <file>`, `mailmigrate config show <file>`, or `mailmigrate config upgrade <file> -o migration.yaml`.",
        )
    if action == "validate":
        cfg, cfg_path = _load_effective_config(ns)
        return CommandResult(
            ok=True,
            command="config.validate",
            exit_code=ExitCode.OK,
            summary=f"Config {cfg_path.name} is valid ({cfg.config_format}, {len(cfg.accounts)} account(s))",
            data={"config_path": str(cfg_path), "format": cfg.config_format, "account_count": len(cfg.accounts)},
        )
    if action == "show":
        cfg, cfg_path = _load_effective_config(ns)
        return CommandResult(
            ok=True,
            command="config.show",
            exit_code=ExitCode.OK,
            summary=f"Resolved redacted config for {cfg_path.name}",
            data={"config_path": str(cfg_path), "config": cfg.to_redacted_dict(), "yaml": dump_config_yaml(cfg)},
        )
    if action == "upgrade":
        src_cfg = discover_config_path(getattr(ns, "config", None))
        loaded_src = load_config(src_cfg)
        out_path = Path(ns.out) if ns.out else None
        upgraded = upgrade_config_to_v2_yaml(
            src_cfg,
            out_dir=out_path.parent if out_path is not None else None,
        )
        upgrade_warnings: list[str] = []
        if loaded_src.config_format == "legacy" and loaded_src.source.host == loaded_src.target.host:
            upgrade_warnings.append(
                f"Legacy config only had one server ({loaded_src.source.host}); update target.host to your new server and populate secrets/ files before running."
            )
        if out_path is not None:
            if out_path.exists() and not ns.force:
                raise ConfigError(
                    f"Refusing to overwrite {out_path} without --force",
                    path=str(out_path),
                    fix_hint="Pass --force to overwrite or choose another path with -o.",
                )
            atomic_write_bytes(out_path, upgraded.encode("utf-8"), label="upgraded config", private_parent=False)
            return CommandResult(
                ok=True,
                command="config.upgrade",
                exit_code=ExitCode.OK,
                summary=f"Upgraded {src_cfg} -> {out_path}",
                data={"source": str(src_cfg), "output_path": str(out_path)},
                warnings=upgrade_warnings,
                next_steps=[NextStep(f"mailmigrate doctor {_q(out_path)}", "Verify upgraded config and secret files")],
            )
        return CommandResult(
            ok=True,
            command="config.upgrade",
            exit_code=ExitCode.OK,
            summary=f"Upgraded {src_cfg} to v2 YAML",
            data={"source": str(src_cfg), "yaml": upgraded},
            warnings=upgrade_warnings,
        )
    raise ConfigError(f"Unknown config action: {action}", code=ErrorCode.INVALID_ARGS)


def _cmd_schema(ns: argparse.Namespace) -> CommandResult:
    schema = config_json_schema() if ns.target == "config" else cli_output_json_schema()
    if ns.out:
        out_path = Path(ns.out)
        if out_path.exists() and not getattr(ns, "force", False):
            raise ConfigError(
                f"Refusing to overwrite existing file: {out_path}",
                code=ErrorCode.CONFIG_INVALID,
                path=str(out_path),
                fix_hint="Pass --force to overwrite or choose another path with -o.",
            )
        atomic_write_json(out_path, schema, label="JSON schema", private_parent=False)
        return CommandResult(
            ok=True,
            command="schema",
            exit_code=ExitCode.OK,
            summary=f"Wrote {ns.target} JSON Schema to {out_path}",
            data={"target": ns.target, "output_path": str(out_path)},
        )
    return CommandResult(
        ok=True,
        command="schema",
        exit_code=ExitCode.OK,
        summary=f"Emitted {ns.target} Draft 2020-12 JSON Schema",
        data={"target": ns.target, "schema": schema},
    )


def _cmd_index(ns: argparse.Namespace, *, indexer_override: dict[str, Any] | None = None) -> CommandResult:
    panel_type = ns.panel_type
    if not panel_type:
        raise ConfigError(
            "Specify a panel to index: directadmin or cpanel",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Run `mailmigrate index directadmin --help` or `mailmigrate index cpanel --help`.",
        )
    ns.username = validate_panel_username(ns.username, label="--user")
    ov = indexer_override or {}
    if "literal_secret" in ov:
        use_token = bool(ov.get("use_token", False))
        resolved_secret = str(ov["literal_secret"])
    else:
        raw_token = getattr(ns, "token", None)
        raw_secret = getattr(ns, "secret", None)
        if raw_token is not None and raw_secret is not None:
            raise ConfigError(
                "Provide only one of --secret or --token, not both",
                code=ErrorCode.INVALID_ARGS,
                fix_hint="Pass either --secret file:<path>|env:<VAR> or --token file:<path>|env:<VAR>.",
            )
        use_token = raw_token is not None
        raw_secret_spec = raw_token if raw_token is not None else raw_secret
        if raw_secret_spec is None or not str(raw_secret_spec).strip():
            raise ConfigError(
                f"Provide --secret file:<path>|env:<VAR>{' or --token file:<path>|env:<VAR>' if panel_type == 'cpanel' else ''}",
                code=ErrorCode.INVALID_ARGS,
                fix_hint="Store your panel credential in a 0600 file or env var and pass --secret file:secrets/panel.pw or --secret env:PANEL_PASS.",
            )
        resolved_secret = parse_cli_secret_spec(raw_secret_spec, label=f"{panel_type} credential", require_ref=True)
    imap_host = canonical_hostname(ns.imap_host, context="--imap-host")
    known_prov = KNOWN_PROVIDER_HOSTS.get(imap_host)
    if known_prov is not None:
        raise ConfigError(
            f"--imap-host {imap_host!r} belongs to provider {known_prov!r}; hosting-panel indexing is only for generic IMAP servers",
            code=ErrorCode.INVALID_ARGS,
            fix_hint=f"Pass your DirectAdmin/cPanel server's own IMAP hostname, or use `mailmigrate init --preset` for {known_prov}.",
        )
    port = ns.imap_port if ns.imap_port is not None else (143 if ns.starttls else 993)
    if port < 1 or port > 65535:
        raise ConfigError(
            f"--imap-port must be between 1 and 65535 (got {port})",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Use 993 for IMAPS (default) or 143 with --starttls.",
        )

    if ns.select_all and ns.domains is not None:
        raise ConfigError(
            "Cannot combine --all with --domains",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Pass either --all or --domains <domain1,domain2>.",
        )
    domain_filter: list[str] | None = None
    if ns.domains is not None:
        domain_filter = [d.strip() for d in ns.domains.split(",") if d.strip()]
        if not domain_filter:
            raise ConfigError(
                "--domains must specify at least one non-empty domain name",
                code=ErrorCode.INVALID_ARGS,
                fix_hint="Pass comma-separated domain names (e.g. --domains example.com) or use --all.",
            )

    panel_cfg = PanelConfig(
        panel_type=panel_type,
        url=ns.url,
        username=ns.username.strip(),
        auth=AuthConfig(method="password", password=resolved_secret),
        use_token=use_token,
        verify_ssl=not bool(ns.no_verify_ssl),
    )
    client = build_panel_client(panel_cfg)
    domains, emails = index_panel_accounts(client, domains=domain_filter, select_all=bool(ns.select_all or not domain_filter))
    if not emails:
        return CommandResult(
            ok=False,
            command=f"index.{panel_type}",
            exit_code=ExitCode.USAGE_OR_CONFIG,
            summary=f"No mailboxes found on {panel_type} across {len(domains)} domain(s)",
            data={"domains": domains, "account_count": 0, "accounts": []},
            errors=[
                StructuredError(
                    code=ErrorCode.CONFIG_INVALID.value,
                    category="index",
                    message="No email accounts were discovered for the selected domain(s).",
                    fix_hint="Verify --domains or create mailboxes in the hosting panel first.",
                )
            ],
        )

    use_ssl = not bool(ns.starttls)
    default_out = "export.pass.config.json" if ns.out_format == "legacy" else "migration.yaml"
    out_path = Path(ns.out or default_out)
    if out_path.exists() and not ns.force:
        raise ConfigError(
            f"Refusing to overwrite {out_path} without --force",
            path=str(out_path),
            fix_hint="Pass --force to overwrite or choose another path with -o.",
        )

    idx_warnings: list[str] = []
    if ns.out_format == "legacy":
        default_pw = ""
        if "literal_default_password" in ov:
            default_pw = str(ov["literal_default_password"])
        elif getattr(ns, "default_password", None) is not None:
            default_pw = parse_cli_secret_spec(
                str(ns.default_password), label="default mailbox password", require_ref=True
            )
        payload = {
            "server": {"host": imap_host, "port": port, "ssl": use_ssl, "starttls": bool(ns.starttls)},
            "accounts": [{"email": em, "password": default_pw} for em in emails],
        }
        atomic_write_json(out_path, payload, label="legacy indexed config", private_parent=False)
        if default_pw == "":
            idx_warnings.append(
                "Generated legacy config has empty account passwords; upgrade to v2 YAML and populate secrets/ files before running."
            )
    else:
        ep = EndpointConfig(provider="imap", host=imap_host, port=port, ssl=use_ssl, starttls=bool(ns.starttls))
        accts = tuple(
            AccountConfig(
                source_email=em,
                target_email=em,
                source_auth=AuthConfig(method="password", password_file=f"secrets/{sanitize_for_path(em)}.source.password"),
                target_auth=AuthConfig(method="password", password_file=f"secrets/{sanitize_for_path(em)}.target.password"),
            )
            for em in emails
        )
        cfg = MigrationConfig(source=ep, target=ep, accounts=accts)
        atomic_write_bytes(
            out_path,
            dump_config_yaml(cfg, preserve_secret_refs=True).encode("utf-8"),
            label="indexed config",
            private_parent=False,
        )
        idx_warnings.append(
            f"Generated target.host currently matches source.host ({imap_host}); update target.host and populate secrets/ files before running."
        )

    idx_steps = (
        [
            NextStep(f"mailmigrate config upgrade {_q(out_path)} -o migration.yaml", "Upgrade legacy config to v2 YAML with external secret files"),
            NextStep(f"mailmigrate doctor {_q(out_path)}", "Validate generated config"),
        ]
        if ns.out_format == "legacy"
        else [NextStep(f"mailmigrate doctor {_q(out_path)}", "Validate generated config")]
    )
    return CommandResult(
        ok=True,
        command=f"index.{panel_type}",
        exit_code=ExitCode.OK,
        summary=f"Indexed {len(emails)} mailbox(es) across {len(domains)} domain(s) into {out_path}",
        data={"domains": domains, "account_count": len(emails), "accounts": emails, "output_path": str(out_path)},
        warnings=idx_warnings,
        next_steps=idx_steps,
    )


def _cmd_ai(ns: argparse.Namespace, *, imap_factory: ImapFactory, stop_event: object | None) -> CommandResult:
    action = ns.ai_action
    if not action:
        raise ConfigError(
            "Specify an ai subcommand: init, map, or diagnose",
            code=ErrorCode.INVALID_ARGS,
            fix_hint="Run `mailmigrate ai init \"<prompt>\"`, `mailmigrate ai map <config>`, or `mailmigrate ai diagnose <dir-or-log>`.",
        )
    offline = bool(getattr(ns, "offline", False))
    ai_client = _resolve_ai_client(ns)

    if action == "init":
        res = generate_config_from_prompt(ns.prompt, ai_client=ai_client, offline=offline)
        data = res.to_dict()
        if ns.out:
            out_path = Path(ns.out)
            if out_path.exists() and not ns.force:
                raise ConfigError(
                    f"Refusing to overwrite {out_path} without --force",
                    path=str(out_path),
                    fix_hint="Pass --force to overwrite or choose another path with -o.",
                )
            atomic_write_bytes(out_path, res.yaml_text.encode("utf-8"), label="AI-generated config", private_parent=False)
            data["output_path"] = str(out_path)
            steps = [NextStep(f"mailmigrate doctor {_q(out_path)}", "Verify secrets and config")]
        else:
            ai_flags: list[str] = []
            if offline:
                ai_flags.append("--offline")
            if getattr(ns, "ai_provider", None):
                ai_flags.extend(["--ai-provider", _q(ns.ai_provider)])
            if getattr(ns, "ai_model", None):
                ai_flags.extend(["--ai-model", _q(ns.ai_model)])
            if getattr(ns, "ai_base_url", None):
                ai_flags.extend(["--ai-base-url", _q(ns.ai_base_url)])
            flag_suffix = (" " + " ".join(ai_flags)) if ai_flags else ""
            steps = [
                NextStep(
                    f"mailmigrate ai init {_q(ns.prompt)}{flag_suffix} -o migration.yaml",
                    "Write generated YAML to migration.yaml",
                )
            ]
        return CommandResult(
            ok=True,
            command="ai.init",
            exit_code=ExitCode.OK,
            summary=f"Generated validated v2 config ({res.provider_used})",
            data=data,
            warnings=res.warnings,
            next_steps=steps,
        )

    if action == "map":
        cfg, cfg_path = _load_effective_config(ns)
        staging = Path(getattr(ns, "staging_dir", "./staging"))
        folders: list[SourceFolder] = []
        map_extra_warnings: list[str] = []
        used_generic_defaults = False
        if getattr(ns, "live", False):
            workers = int(getattr(ns, "max_workers", max(4, os.cpu_count() or 4)))

            def _discover_source_folders(acct: AccountConfig) -> list[SourceFolder]:
                discovered: list[SourceFolder] = []
                with imap_factory(cfg, acct, "source") as imap:
                    for mb in list_selectable_mailboxes(imap):
                        if cfg.source.provider == "icloud" and mb.name.casefold() == "vip":
                            continue
                        discovered.append(
                            SourceFolder(
                                source_account=acct.source_email,
                                name=mb.name,
                                delimiter=mb.delimiter,
                                attributes=mb.attributes,
                            )
                        )
                return discovered

            ok_batches, err_batches = run_parallel(
                "ai.map.live",
                cfg.accounts,
                _discover_source_folders,
                max_workers=workers,
                stop_on_error=False,
                stop_event=stop_event,
            )
            if err_batches:
                errs = [se for acct, exc in err_batches for se in _tag_account_errors(acct, exc)]
                fail_ec = _exit_code_for_failures(err_batches, default=ExitCode.CONNECTIVITY_OR_REMOTE)
                doc_cmd = (
                    f"mailmigrate doctor {_q(cfg_path)}"
                    if fail_ec == ExitCode.USAGE_OR_CONFIG
                    else f"mailmigrate doctor {_q(cfg_path)} --online"
                )
                doc_reason = (
                    "Check config and secret files before retrying live folder discovery"
                    if fail_ec == ExitCode.USAGE_OR_CONFIG
                    else "Verify IMAP connectivity and credentials before retrying live folder discovery"
                )
                return CommandResult(
                    ok=False,
                    command="ai.map",
                    exit_code=fail_ec,
                    summary=f"Live folder discovery failed with {len(errs)} error(s)",
                    warnings=map_extra_warnings,
                    errors=errs,
                    next_steps=[NextStep(doc_cmd, doc_reason)],
                )
            for _, batch in ok_batches:
                folders.extend(batch)
            if cfg.source.provider == "gmail" and any(not cfg.is_source_gmail_verified(a) for a in cfg.accounts):
                map_extra_warnings.append(
                    "Source Gmail has verified_full_imap=false; hidden Gmail labels will not appear until IMAP visibility is confirmed."
                )
        else:
            layout = StagingLayout(staging)
            assert_no_symlink(layout.root, label="staging directory")
            if layout.root.exists() and not layout.root.is_dir():
                raise ConfigError(
                    f"Staging path is not a directory: {layout.root}",
                    code=ErrorCode.INVALID_ARGS,
                    path=str(layout.root),
                    fix_hint="Pass a staging directory path via --dir (for example: --dir ./staging).",
                )
            covered_src_ids: set[str] = set()
            rplan_path = layout.routing_plan_path()
            if rplan_path.exists() or rplan_path.is_symlink():
                plan = load_saved_routing_plan(layout)
                cfg_src_ids = {provider_identity(cfg.source.provider, a.source_email) for a in cfg.accounts}
                if plan.target_provider != cfg.target.provider:
                    map_extra_warnings.append(
                        f"Ignored {rplan_path} because it targets provider {plan.target_provider!r} "
                        f"(config targets {cfg.target.provider!r}); falling back to staged manifests or defaults."
                    )
                else:
                    matched_plan_folders = [
                        e.source
                        for e in plan.entries
                        if provider_identity(cfg.source.provider, e.source.source_account) in cfg_src_ids
                    ]
                    if matched_plan_folders:
                        folders.extend(matched_plan_folders)
                        covered_src_ids.update(
                            provider_identity(cfg.source.provider, f.source_account) for f in matched_plan_folders
                        )
                    else:
                        map_extra_warnings.append(
                            f"Ignored {rplan_path} because none of its accounts match the current config; "
                            "falling back to staged manifests or defaults."
                        )
            # Inspect staged export-state / manifest records for any configured account not yet covered
            for acct in cfg.accounts:
                acct_src_id = provider_identity(cfg.source.provider, acct.source_email)
                if acct_src_id in covered_src_ids:
                    continue
                folder_attrs: dict[str, tuple[str, ...]] = {}
                folder_delims: dict[str, str] = {}
                try:
                    for rec in load_manifest_records(layout, acct.source_email):
                        for mb_name in rec.source_mailboxes:
                            attrs = tuple(rec.source_mailbox_attributes.get(mb_name, ()))
                            if mb_name not in folder_attrs or len(attrs) > len(folder_attrs[mb_name]):
                                folder_attrs[mb_name] = attrs
                            path_segs = rec.source_mailbox_paths.get(mb_name, ())
                            if mb_name not in folder_delims and len(path_segs) > 1:
                                seg0 = path_segs[0]
                                if mb_name.startswith(seg0) and len(mb_name) > len(seg0):
                                    folder_delims[mb_name] = mb_name[len(seg0)]
                except SecurityError:
                    raise
                except Exception:
                    pass
                try:
                    st = load_export_state(layout, acct.source_email)
                    if st is not None:
                        for mb_name in st.scanned_uidvalidity_by_mailbox:
                            folder_attrs.setdefault(mb_name, ())
                except SecurityError:
                    raise
                except Exception:
                    pass
                if folder_attrs:
                    covered_src_ids.add(acct_src_id)
                for fname, attrs in sorted(folder_attrs.items()):
                    delim = folder_delims.get(fname)
                    if not delim:
                        delim = "." if ("/" not in fname and fname.upper().startswith("INBOX.")) else "/"
                    folders.append(
                        SourceFolder(
                            source_account=acct.source_email,
                            name=fname,
                            delimiter=delim,
                            attributes=attrs,
                        )
                    )
            missing_accts = [
                a for a in cfg.accounts if provider_identity(cfg.source.provider, a.source_email) not in covered_src_ids
            ]
            if missing_accts:
                used_generic_defaults = True
                if cfg.source.provider == "gmail":
                    default_names = [
                        "INBOX",
                        "[Gmail]/Sent Mail",
                        "[Gmail]/Drafts",
                        "[Gmail]/Trash",
                        "[Gmail]/Spam",
                        "[Gmail]/All Mail",
                    ]
                elif cfg.source.provider == "icloud":
                    default_names = ["INBOX", "Sent Messages", "Drafts", "Deleted Messages", "Junk", "Archive"]
                else:
                    default_names = ["INBOX", "Sent", "Drafts", "Trash", "Junk", "Archive"]
                for acct in missing_accts:
                    for fname in default_names:
                        folders.append(SourceFolder(source_account=acct.source_email, name=fname))
                if len(missing_accts) == len(cfg.accounts):
                    map_extra_warnings.append(
                        f"No staged folders found in {staging}; recommendations use generic {cfg.source.provider} defaults. "
                        "Pass --live to inspect actual source IMAP folders."
                    )
                else:
                    missing_lbl = ", ".join(a.source_email for a in missing_accts)
                    map_extra_warnings.append(
                        f"No staged folders found in {staging} for {missing_lbl}; using generic {cfg.source.provider} defaults "
                        "for those account(s). Pass --live to inspect actual source IMAP folders."
                    )
        sugg = suggest_folder_mapping(cfg, folders, ai_client=ai_client, offline=offline)
        map_steps: list[NextStep] = []
        if not ns.live and used_generic_defaults:
            map_steps.append(
                NextStep(f"mailmigrate ai map {_q(cfg_path)} --live", "Inspect real source IMAP folders instead of generic defaults")
            )
        map_steps.append(
            NextStep(f"mailmigrate run {_q(cfg_path)} --dir {_q(staging)} --dry-run", "Preview migration plan with your config")
        )
        return CommandResult(
            ok=True,
            command="ai.map",
            exit_code=ExitCode.OK,
            summary=f"Generated folder mapping suggestions ({sugg.provider_used})",
            data=sugg.to_dict(),
            warnings=list(dict.fromkeys([*map_extra_warnings, *sugg.warnings])),
            next_steps=map_steps,
        )

    if action == "diagnose":
        target = _resolve_single_dir_target(ns.target, ns, allow_files=True)
        diag = diagnose_staging_or_log(target, ai_client=ai_client, offline=offline)
        diag_errors = [
            StructuredError(
                code=f.code,
                category="diagnose",
                message=f.summary,
                fix_hint=f.remediation,
            )
            for f in diag.findings
            if f.severity == "error"
        ]
        diag_warnings = [f"[{f.code}] {f.summary}" for f in diag.findings if f.severity == "warning"]
        diag_steps: list[NextStep] = []
        seen_cmds: set[str] = set()
        for f in diag.findings:
            if f.command and f.command not in seen_cmds:
                seen_cmds.add(f.command)
                diag_steps.append(NextStep(f.command, f.remediation))
        if diag.healthy:
            diag_exit = ExitCode.OK
        elif all(
            e.code in {ErrorCode.PATH_NOT_FOUND.value, ErrorCode.PATH_UNSAFE.value, "UNREADABLE_TARGET"}
            for e in diag_errors
        ):
            diag_exit = ExitCode.USAGE_OR_CONFIG
        else:
            diag_exit = ExitCode.GATE_OR_VALIDATION
        return CommandResult(
            ok=diag.healthy,
            command="ai.diagnose",
            exit_code=diag_exit,
            summary=(
                f"No critical issues found in {target} ({diag.provider_used})"
                if diag.healthy
                else f"Diagnosed {len(diag.findings)} finding(s) in {target} ({diag.provider_used})"
            ),
            data=diag.to_dict(),
            warnings=diag_warnings,
            errors=diag_errors,
            next_steps=diag_steps,
        )

    raise ConfigError(
        f"Unknown ai subcommand: {action}",
        code=ErrorCode.INVALID_ARGS,
        fix_hint="Use `mailmigrate ai init`, `mailmigrate ai map`, or `mailmigrate ai diagnose`.",
    )


def _cmd_capabilities() -> CommandResult:
    cap_warnings: list[str] = []
    try:
        ai_backend = detect_ai_backend()
        ai_info: dict[str, Any] = ai_backend.to_safe_dict() if ai_backend else {"configured": False, "offline_fallback": True}
    except ConfigError as exc:
        ai_info = {"configured": False, "offline_fallback": True, "error": str(exc)}
        cap_warnings.append(f"AI backend misconfigured ({exc}); offline fallback remains available.")
    return CommandResult(
        ok=True,
        command="capabilities",
        exit_code=ExitCode.OK,
        summary=f"mailmigrate {__version__} capabilities",
        data={
            "version": __version__,
            "schema_version": 2,
            "default_config_candidates": list(DEFAULT_CONFIG_CANDIDATES),
            "providers": ["gmail", "icloud", "imap"],
            "panels": ["directadmin", "cpanel"],
            "presets": list(PRESET_NAMES),
            "commands": [
                "init", "doctor", "preflight", "export", "audit", "import", "validate",
                "run", "verify", "status", "config", "schema", "index", "ai", "capabilities",
            ],
            "exit_codes": {e.name: int(e) for e in ExitCode},
            "ai_backend": ai_info,
        },
        warnings=cap_warnings,
    )


def _resolved_command_name(ns: argparse.Namespace) -> str:
    cmd = str(getattr(ns, "command", "") or "cli")
    if cmd == "config" and getattr(ns, "config_action", None):
        return f"config.{ns.config_action}"
    if cmd == "ai" and getattr(ns, "ai_action", None):
        return f"ai.{ns.ai_action}"
    if cmd == "index" and getattr(ns, "panel_type", None):
        return f"index.{ns.panel_type}"
    if cmd == "migrate":
        return "run"
    return cmd


def main(
    argv: Sequence[str] | None = None,
    *,
    imap_factory: ImapFactory = open_imap_connection,
    indexer_override: dict[str, Any] | None = None,
) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    as_json_env = os.environ.get("MAILMIGRATE_FORMAT", "").strip().lower() == "json"
    as_json_hint = as_json_env or ("--json" in raw_argv)
    panel_override: dict[str, object] | None = None
    current_command = "cli"
    staging_hint = "./staging"
    ns: argparse.Namespace | None = None

    try:
        if is_legacy_mode_argv(raw_argv):
            raw_argv, panel_override = translate_legacy_argv(raw_argv)

        # Infer subcommand early so argparse errors report `"command": "<subcmd>"` instead of `"cli"`
        _known_top_cmds = frozenset(
            {
                "init",
                "doctor",
                "preflight",
                "export",
                "audit",
                "import",
                "validate",
                "run",
                "migrate",
                "status",
                "verify",
                "config",
                "schema",
                "index",
                "ai",
                "capabilities",
            }
        )
        _nested_cmd_actions: dict[str, frozenset[str]] = {
            "config": frozenset({"validate", "show", "upgrade"}),
            "index": frozenset({"directadmin", "cpanel"}),
            "ai": frozenset({"init", "map", "diagnose"}),
        }
        _value_flags = frozenset(
            {
                "--ai-provider",
                "--ai-model",
                "--ai-base-url",
                "--dir",
                "--staging-dir",
                "--log-dir",
                "--report-file",
                "--max-workers",
                "--imap-timeout",
                "--min-free-gb",
                "--preset",
                "-o",
                "--out",
                "--format",
                "--target",
                "--reset-confirm",
                "--url",
                "--user",
                "--username",
                "--secret",
                "--token",
                "--domains",
                "--imap-host",
                "--imap-port",
                "--default-password",
            }
        )
        non_flags: list[str] = []
        idx_arg = 0
        while idx_arg < len(raw_argv):
            tok = raw_argv[idx_arg]
            if tok == "--":
                break
            if tok in _value_flags:
                idx_arg += 2
                continue
            if tok and not tok.startswith("-"):
                non_flags.append(tok)
            idx_arg += 1
        if non_flags and non_flags[0] in _known_top_cmds:
            current_command = "run" if non_flags[0] == "migrate" else non_flags[0]
            if (
                current_command in _nested_cmd_actions
                and len(non_flags) >= 2
                and non_flags[1] in _nested_cmd_actions[current_command]
            ):
                current_command = f"{current_command}.{non_flags[1]}"

        parser = _build_parser()
        ns = parser.parse_args(raw_argv)
        as_json = bool(getattr(ns, "as_json", False)) or as_json_env
        as_json_hint = as_json
        staging_hint = str(getattr(ns, "staging_dir", "./staging"))

        if getattr(ns, "show_version", False):
            if as_json:
                return emit_result(
                    CommandResult(
                        ok=True,
                        command="version",
                        exit_code=ExitCode.OK,
                        summary=f"mailmigrate {__version__}",
                        data={"version": __version__, "schema_version": 2},
                    ),
                    as_json=True,
                )
            print(f"mailmigrate {__version__}")
            return int(ExitCode.OK)

        if ns.command:
            current_command = _resolved_command_name(ns)

        _validate_common_args(ns)

        if not ns.command:
            if as_json:
                return emit_result(_cmd_capabilities(), as_json=True)
            parser.print_help()
            return int(ExitCode.OK)

        # Configure redacted stderr logging immediately; file logs open lazily ONLY after config loads!
        configure_logging(
            log_dir=None,
            enable_file_log=False,
            verbose=bool(getattr(ns, "verbose", False)),
            quiet=bool(getattr(ns, "quiet", False)) or as_json,
        )

        # Cooperative SIGINT/SIGTERM handling (restoring previous handlers on exit!)
        stop_event = threading.Event()
        prev_sigint = None
        prev_sigterm = None
        installed_signals = False
        if threading.current_thread() is threading.main_thread():
            def _handle_sig(_sig: int, _frame: Any) -> None:
                stop_event.set()

            prev_sigint = signal.getsignal(signal.SIGINT)
            prev_sigterm = signal.getsignal(signal.SIGTERM)
            signal.signal(signal.SIGINT, _handle_sig)
            signal.signal(signal.SIGTERM, _handle_sig)
            installed_signals = True

        try:
            cmd = ns.command
            if cmd == "init":
                result = _cmd_init(ns)
                if ns.stdout and not as_json:
                    print(result.data["yaml"], end="")
                    return int(ExitCode.OK)
            elif cmd == "doctor":
                result = _cmd_doctor(ns, imap_factory=imap_factory, stop_event=stop_event)
            elif cmd == "preflight":
                result = _cmd_preflight(ns, imap_factory=imap_factory, stop_event=stop_event, as_json=as_json)
            elif cmd == "export":
                result = _cmd_export(ns, imap_factory=imap_factory, stop_event=stop_event, as_json=as_json)
            elif cmd == "audit":
                result = _cmd_audit(ns, imap_factory=imap_factory, stop_event=stop_event, as_json=as_json)
            elif cmd == "import":
                result = _cmd_import(
                    ns,
                    imap_factory=imap_factory,
                    stop_event=stop_event,
                    as_json=as_json,
                    panel_override=panel_override,
                )
            elif cmd == "validate":
                result = _cmd_validate(ns, imap_factory=imap_factory, stop_event=stop_event, as_json=as_json)
            elif cmd in {"run", "migrate"}:
                result = _cmd_run(
                    ns,
                    imap_factory=imap_factory,
                    stop_event=stop_event,
                    as_json=as_json,
                    panel_override=panel_override,
                )
            elif cmd == "verify":
                result = _cmd_verify(ns)
            elif cmd == "status":
                result = _cmd_status(ns)
            elif cmd == "config":
                if ns.config_action == "upgrade" and not ns.out and not as_json:
                    src_cfg = discover_config_path(getattr(ns, "config", None))
                    loaded_src = load_config(src_cfg)
                    if loaded_src.config_format == "legacy" and loaded_src.source.host == loaded_src.target.host:
                        print(
                            f"Warning: Legacy config only had one server ({loaded_src.source.host}); "
                            "update target.host to your new server and populate secrets/ files before running.",
                            file=sys.stderr,
                        )
                    print(upgrade_config_to_v2_yaml(src_cfg), end="")
                    return int(ExitCode.OK)
                result = _cmd_config(ns)
            elif cmd == "schema":
                # Raw JSON Schema prints directly on stdout unless --json or MAILMIGRATE_FORMAT=json is set
                if not ns.out and not as_json:
                    schema = config_json_schema() if ns.target == "config" else cli_output_json_schema()
                    print(json.dumps(schema, ensure_ascii=False, indent=2))
                    return int(ExitCode.OK)
                result = _cmd_schema(ns)
            elif cmd == "index":
                result = _cmd_index(ns, indexer_override=indexer_override)
            elif cmd == "ai":
                result = _cmd_ai(ns, imap_factory=imap_factory, stop_event=stop_event)
            elif cmd == "capabilities":
                result = _cmd_capabilities()
            else:
                raise ConfigError(f"Unknown command: {cmd}", code=ErrorCode.INVALID_ARGS)

            active_log = getattr(ns, "_active_log_file", None)
            if isinstance(active_log, Path):
                result.data.setdefault("log_file", str(active_log))
            _log_command_result(result)
            return emit_result(result, as_json=as_json)
        finally:
            if installed_signals:
                signal.signal(signal.SIGINT, prev_sigint)
                signal.signal(signal.SIGTERM, prev_sigterm)

    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return int(code)
    except OperationCancelledError as exc:
        is_staging_cmd = current_command in {"preflight", "export", "audit", "import", "validate", "run"}
        cancel_steps = (
            [
                NextStep(
                    f"mailmigrate status {_q(staging_hint)}",
                    "Inspect resumable staging progress before rerunning",
                )
            ]
            if is_staging_cmd and Path(staging_hint).is_dir()
            else []
        )
        cancel_data: dict[str, Any] = {}
        if is_staging_cmd and staging_hint:
            cancel_data["staging_dir"] = staging_hint
        if ns is not None and bool(getattr(ns, "dry_run", False)):
            cancel_data["dry_run"] = True
        active_log = getattr(ns, "_active_log_file", None) if ns is not None else None
        if isinstance(active_log, Path):
            cancel_data["log_file"] = str(active_log)
        res_cancel = CommandResult(
            ok=False,
            command=current_command,
            exit_code=ExitCode.CANCELLED,
            summary=str(exc),
            data=cancel_data,
            errors=[exc.to_structured()],
            next_steps=cancel_steps,
        )
        _log_command_result(res_cancel)
        return emit_result(res_cancel, as_json=as_json_hint)
    except MailMigrateError as exc:
        if exc.structured_errors:
            errs = list(exc.structured_errors)
        else:
            errs = [exc.to_structured()]
            for detail in exc.details:
                if detail != str(exc):
                    errs.append(StructuredError(code=exc.code, category=exc.category, message=detail))
        err_data: dict[str, Any] = {}
        err_steps: list[NextStep] = []
        active_log = getattr(ns, "_active_log_file", None) if ns is not None else None
        if isinstance(active_log, Path):
            err_data["log_file"] = str(active_log)
            if exc.exit_code != ExitCode.USAGE_OR_CONFIG:
                err_steps.append(
                    NextStep(
                        f"mailmigrate ai diagnose {_q(active_log)}",
                        "Diagnose failure from stage run log",
                    )
                )
        res_err = CommandResult(
            ok=False,
            command=current_command,
            exit_code=exc.exit_code,
            summary=str(exc),
            data=err_data,
            errors=errs,
            next_steps=err_steps,
        )
        _log_command_result(res_err)
        return emit_result(res_err, as_json=as_json_hint)
    except Exception as exc:
        se = error_to_structured(exc)
        exit_c = (
            ExitCode.CONNECTIVITY_OR_REMOTE
            if se.category in {"connectivity", "remote_api"}
            else ExitCode.INTERNAL_ERROR
        )
        unexp_data: dict[str, Any] = {}
        unexp_steps: list[NextStep] = []
        active_log = getattr(ns, "_active_log_file", None) if ns is not None else None
        if isinstance(active_log, Path):
            unexp_data["log_file"] = str(active_log)
            unexp_steps.append(
                NextStep(
                    f"mailmigrate ai diagnose {_q(active_log)}",
                    "Diagnose unexpected failure from run log",
                )
            )
            se = dataclasses.replace(
                se,
                fix_hint=f"Inspect {active_log} and run `mailmigrate ai diagnose {_q(active_log)}` for recovery steps.",
            )
        res_unexp = CommandResult(
            ok=False,
            command=current_command,
            exit_code=exit_c,
            summary=f"Unexpected error: {type(exc).__name__}",
            data=unexp_data,
            errors=[se],
            next_steps=unexp_steps,
        )
        _log_command_result(res_unexp)
        log_to_file(logging.ERROR, f"Traceback:\n{traceback.format_exc()}")
        return emit_result(res_unexp, as_json=as_json_hint)
    finally:
        close_managed_logging()


def run_legacy_indexer(panel_type: str, argv: Sequence[str] | None = None) -> int:
    """Entry point for legacy `directadmin_indexer.py` and `cpanel_indexer.py` root shims."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    as_json = os.environ.get("MAILMIGRATE_FORMAT", "").strip().lower() == "json" or ("--json" in raw_argv)
    try:
        translated, overrides = translate_legacy_indexer_with_overrides(panel_type, raw_argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return int(code)
    except MailMigrateError as exc:
        return emit_result(
            CommandResult(
                ok=False,
                command=f"index.{panel_type}",
                exit_code=exc.exit_code,
                summary=str(exc),
                errors=[exc.to_structured()],
            ),
            as_json=as_json,
        )
    return main(translated, indexer_override=overrides)


def entrypoint() -> None:
    sys.exit(main())

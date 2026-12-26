"""End-to-end resumable migration orchestrator with atomic two-phase terminal reporting.

Fixes verified v1 bugs:
- Strictly gates Gmail planning/artifacts/stages on `target.provider == "gmail"` (no spurious Gmail
  stages on non-Gmail targets).
- Redacts ALL fields recursively (`redact_structure`) before writing `migration-report.json`.
- Zero reflection shims or reaching into private internals.
- Preserves two-phase atomic terminal report commit (`status=finalizing` -> linearization stop check ->
  `status=planned|completed`) with cooperative cancellation.
"""

from __future__ import annotations

import contextlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mailmigrate.config.models import AccountConfig, MigrationConfig
from mailmigrate.email_utils import provider_identity
from mailmigrate.engine.auditor import audit_all
from mailmigrate.engine.exporter import export_all
from mailmigrate.engine.importer import (
    check_reset_gate_preconditions,
    enforce_empty_target_before_mutations,
    import_all,
    validate_existing_staging_bindings,
)
from mailmigrate.engine.preflight import run_preflight
from mailmigrate.engine.validator import persist_validation_reports, validate_all
from mailmigrate.errors import (
    ConfigError,
    ConnectivityError,
    ErrorCode,
    ExitCode,
    MailMigrateError,
    OperationCancelledError,
    ReconciliationError,
    StructuredError,
    error_to_structured,
)
from mailmigrate.fs_safe import (
    assert_no_symlink,
    atomic_create_once_json,
    atomic_write_json,
    canonical_json_sha256,
    read_private_file_bytes,
)
from mailmigrate.imap.protocol import ImapFactory, open_imap_connection
from mailmigrate.integrations.gmail_api import GmailApiClient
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
    PanelClient,
    build_panel_client,
    provision_accounts_panel,
    reset_accounts_panel,
)
from mailmigrate.integrations.workspace_aliases import (
    WorkspaceAliasPlan,
    WorkspaceDirectoryClient,
    build_workspace_directory_client,
    discover_workspace_alias_plan,
    load_and_verify_workspace_alias_plan,
    provision_workspace_aliases,
    save_or_verify_workspace_alias_plan,
    verify_workspace_aliases,
)
from mailmigrate.redaction import redact_structure, redact_text
from mailmigrate.routing.models import RoutingPlan
from mailmigrate.routing.planner import resolve_routing_plan
from mailmigrate.storage.layout import (
    StagingLayout,
    global_target_lock,
    invalidate_validation_report,
    workflow_lock,
)


def _stop_requested(stop_event: object | None) -> bool:
    is_set = getattr(stop_event, "is_set", None)
    return bool(callable(is_set) and is_set())


def _select_primary_error(errors: list[StructuredError], exit_code: ExitCode) -> StructuredError | None:
    if not errors:
        return None
    if exit_code == ExitCode.CONNECTIVITY_OR_REMOTE:
        return next((se for se in errors if se.category in {"connectivity", "remote_api"}), errors[0])
    if exit_code == ExitCode.USAGE_OR_CONFIG:
        return next((se for se in errors if se.category in {"config", "secret", "security"}), errors[0])
    if exit_code == ExitCode.INTERNAL_ERROR:
        return next((se for se in errors if se.category == "internal"), errors[0])
    return errors[0]


def _tag_acct_structured_error(se: StructuredError, acct: AccountConfig) -> StructuredError:
    if acct.source_email in se.message or acct.label in se.message:
        return se
    return StructuredError(
        code=se.code,
        category=se.category,
        message=f"{acct.label}: {se.message}",
        path=se.path,
        fix_hint=se.fix_hint,
        retryable=se.retryable,
    )


def _raise_stage_errors(stage_name: str, err_list: list[tuple[AccountConfig, BaseException]]) -> None:
    """Raise single exception directly (tagged with account when missing), or aggregate all multi-account failures."""
    if len(err_list) == 1:
        acct0, exc0 = err_list[0]
        if isinstance(exc0, MailMigrateError) and (
            acct0.source_email in str(exc0) or acct0.label in str(exc0) or bool(exc0.structured_errors)
        ):
            raise exc0
        if isinstance(exc0, MailMigrateError):
            se0 = _tag_acct_structured_error(exc0.to_structured(), acct0)
            exc0.structured_errors = [se0]
            raise exc0
        se_raw = _tag_acct_structured_error(error_to_structured(exc0), acct0)
        if se_raw.category in {"connectivity", "remote_api"}:
            raise ConnectivityError(se_raw.message, code=se_raw.code, retryable=se_raw.retryable, structured_errors=[se_raw]) from exc0
        raise MailMigrateError(se_raw.message, code=se_raw.code, structured_errors=[se_raw]) from exc0
    all_struct: list[StructuredError] = []
    codes: list[ExitCode] = []
    for acct, exc in err_list:
        if isinstance(exc, MailMigrateError):
            codes.append(exc.exit_code)
            if exc.structured_errors:
                all_struct.extend(_tag_acct_structured_error(se, acct) for se in exc.structured_errors)
            else:
                se = _tag_acct_structured_error(exc.to_structured(), acct)
                all_struct.append(se)
                for detail in exc.details:
                    if detail != str(exc):
                        all_struct.append(
                            _tag_acct_structured_error(
                                StructuredError(code=exc.code, category=exc.category, message=detail), acct
                            )
                        )
        else:
            se = _tag_acct_structured_error(error_to_structured(exc), acct)
            codes.append(
                ExitCode.CONNECTIVITY_OR_REMOTE
                if se.category in {"connectivity", "remote_api"}
                else ExitCode.INTERNAL_ERROR
            )
            all_struct.append(se)
    if ExitCode.CONNECTIVITY_OR_REMOTE in codes:
        exit_c = ExitCode.CONNECTIVITY_OR_REMOTE
    elif all(c == ExitCode.USAGE_OR_CONFIG for c in codes):
        exit_c = ExitCode.USAGE_OR_CONFIG
    elif ExitCode.GATE_OR_VALIDATION in codes:
        exit_c = ExitCode.GATE_OR_VALIDATION
    elif ExitCode.INTERNAL_ERROR in codes:
        exit_c = ExitCode.INTERNAL_ERROR
    else:
        exit_c = codes[0]
    msg = f"{stage_name.capitalize()} failed for {len(err_list)} account(s)"
    primary_stage = _select_primary_error(all_struct, exit_c)
    first_code = primary_stage.code if primary_stage is not None else ErrorCode.INTERNAL_ERROR.value
    if exit_c == ExitCode.CONNECTIVITY_OR_REMOTE:
        raise ConnectivityError(
            msg,
            code=first_code,
            retryable=primary_stage.retryable if primary_stage is not None else True,
            structured_errors=all_struct,
        )
    if exit_c == ExitCode.USAGE_OR_CONFIG:
        raise ConfigError(msg, code=first_code, structured_errors=all_struct)
    if exit_c == ExitCode.GATE_OR_VALIDATION:
        raise ReconciliationError(msg, code=first_code, structured_errors=all_struct)
    raise MailMigrateError(msg, code=first_code, structured_errors=all_struct)


def _raise_if_stopped(stop_event: object | None, stage: str) -> None:
    if _stop_requested(stop_event):
        raise OperationCancelledError(f"Migration stopped during {stage}")


def save_or_verify_routing_plan(layout: StagingLayout, plan: RoutingPlan) -> RoutingPlan:
    """Persist `routing-plan.json` exclusively once and verify immutable digest on reruns."""
    if not plan.ok:
        raise ReconciliationError(
            "Routing plan has unresolved conflicts or ambiguities",
            code=ErrorCode.ROUTING_CONFLICT,
            details=[
                *plan.conflicts,
                *(f"{e.source.source_account}/{e.source.name}: {a}" for e in plan.entries for a in e.ambiguities),
            ],
        )
    path = layout.routing_plan_path()
    atomic_create_once_json(path, plan.to_dict(), label="routing-plan.json", trusted_root=layout.root)
    try:
        raw_obj = json.loads(read_private_file_bytes(path, label="routing-plan.json", trusted_root=layout.root))
        if not isinstance(raw_obj, dict):
            raise ValueError("routing-plan.json must contain a JSON object")
        loaded = RoutingPlan.from_dict(raw_obj)
    except (ValueError, KeyError, TypeError, AttributeError, ConfigError) as exc:
        raise ReconciliationError(
            f"Persisted routing-plan.json is corrupt or unreadable: {exc}",
            code=ErrorCode.ROUTING_CONFLICT,
            path=str(path),
            fix_hint="Inspect staging integrity with `mailmigrate ai diagnose` or start a fresh --dir.",
        ) from exc
    if loaded.compute_mapping_digest() != loaded.mapping_digest:
        raise ReconciliationError(
            "Persisted routing-plan.json is tampered or corrupt (mapping_digest does not match contents)",
            code=ErrorCode.ROUTING_CONFLICT,
            path=str(path),
        )
    if not loaded.ok or raw_obj.get("ok") is False:
        raise ReconciliationError(
            "Persisted routing-plan.json has unresolved conflicts or ambiguities; "
            "resolve routing conflicts and run preflight in a fresh staging directory",
            code=ErrorCode.ROUTING_CONFLICT,
            path=str(path),
        )
    if loaded.mapping_digest != plan.mapping_digest:
        raise ReconciliationError(
            "Existing routing-plan.json in staging directory belongs to a different routing configuration; "
            "use a fresh staging directory",
            code=ErrorCode.ROUTING_CONFLICT,
            path=str(path),
        )
    return loaded


def load_saved_routing_plan(
    layout: StagingLayout,
    *,
    config: MigrationConfig | None = None,
    expected_target_provider: str | None = None,
) -> RoutingPlan:
    assert_no_symlink(layout.root, label="staging directory")
    path = layout.routing_plan_path()
    assert_no_symlink(path, label="routing-plan.json", trusted_root=layout.root)
    if not path.exists():
        raise ReconciliationError(
            "Missing routing-plan.json; run `mailmigrate preflight` or `mailmigrate run --dry-run` first",
            code=ErrorCode.ROUTING_CONFLICT,
            path=str(path),
        )
    try:
        raw_obj = json.loads(read_private_file_bytes(path, label="routing-plan.json", trusted_root=layout.root))
        if not isinstance(raw_obj, dict):
            raise ValueError("routing-plan.json must contain a JSON object")
        loaded = RoutingPlan.from_dict(raw_obj)
    except (ValueError, KeyError, TypeError, AttributeError, ConfigError) as exc:
        raise ReconciliationError(
            f"Persisted routing-plan.json is corrupt or unreadable: {exc}",
            code=ErrorCode.ROUTING_CONFLICT,
            path=str(path),
            fix_hint="Inspect staging integrity with `mailmigrate ai diagnose` or start a fresh --dir.",
        ) from exc
    if loaded.compute_mapping_digest() != loaded.mapping_digest:
        raise ReconciliationError(
            "Persisted routing-plan.json is tampered or corrupt (mapping_digest does not match contents)",
            code=ErrorCode.ROUTING_CONFLICT,
            path=str(path),
        )
    if not loaded.ok or raw_obj.get("ok") is False:
        raise ReconciliationError(
            "Persisted routing-plan.json has unresolved conflicts or ambiguities; "
            "resolve routing conflicts and run preflight in a fresh staging directory",
            code=ErrorCode.ROUTING_CONFLICT,
            path=str(path),
        )
    effective_target_provider = (
        expected_target_provider
        if expected_target_provider is not None
        else (config.target.provider if config is not None else None)
    )
    if effective_target_provider is not None and loaded.target_provider != effective_target_provider:
        raise ReconciliationError(
            f"Persisted routing-plan.json targets provider {loaded.target_provider!r}, "
            f"which does not match config target.provider {effective_target_provider!r}; "
            "use a fresh staging directory",
            code=ErrorCode.ROUTING_CONFLICT,
            path=str(path),
            fix_hint="Use a fresh --dir when switching target providers.",
        )
    if config is not None:
        if loaded.entries:
            plan_src_ids = {
                provider_identity(config.source.provider, e.source.source_account) for e in loaded.entries
            }
            cfg_src_ids = {provider_identity(config.source.provider, a.source_email) for a in config.accounts}
            if plan_src_ids != cfg_src_ids:
                raise ReconciliationError(
                    "Existing routing-plan.json in staging directory covers a different set of accounts than the current config; "
                    "use a fresh staging directory",
                    code=ErrorCode.ROUTING_CONFLICT,
                    path=str(path),
                    fix_hint="Use a fresh --dir when changing accounts[] in a routed migration.",
                )
        rechecked = resolve_routing_plan(
            config.migration.routing,
            [e.source for e in loaded.entries],
            (),
            source_provider=config.source.provider,
            target_provider=config.target.provider,
        )
        if not rechecked.ok or rechecked.mapping_digest != loaded.mapping_digest:
            raise ReconciliationError(
                "Existing routing-plan.json in staging directory belongs to a different routing configuration; "
                "use a fresh staging directory",
                code=ErrorCode.ROUTING_CONFLICT,
                path=str(path),
                fix_hint="Use a fresh --dir when changing migration.routing rules.",
            )
    return loaded


def _commit_terminal_report(
    layout: StagingLayout,
    report_path: Path,
    payload: dict[str, Any],
    *,
    target_status: str,
    stop_event: object | None,
) -> dict[str, Any]:
    """Two-phase atomic report write with strict redaction & linearization stop-check."""
    sanitized = redact_structure(payload)
    commit_id = uuid.uuid4().hex
    spec_sha = canonical_json_sha256(sanitized)

    if target_status in {"planned", "completed"}:
        # Phase 1: write non-success finalizing marker
        finalizing = dict(sanitized)
        finalizing.update(
            {
                "status": "finalizing",
                "terminal_commit_id": commit_id,
                "terminal_commit_spec_sha256": spec_sha,
                "terminal_target_status": target_status,
                "terminal_committed": False,
            }
        )
        atomic_write_json(report_path, finalizing, label="migration report", trusted_root=layout.root)

        # Phase 2: linearization check immediately before atomic replacement
        final_payload = dict(sanitized)
        final_payload.update(
            {
                "status": target_status,
                "terminal_commit_id": commit_id,
                "terminal_commit_spec_sha256": spec_sha,
                "terminal_target_status": target_status,
                "terminal_committed": True,
                "report_persisted": True,
            }
        )

        def _linearization_check() -> None:
            if _stop_requested(stop_event):
                raise OperationCancelledError("Stop requested before terminal report commit")

        atomic_write_json(
            report_path,
            final_payload,
            label="migration report",
            trusted_root=layout.root,
            before_replace=_linearization_check,
        )
        return final_payload

    # Non-success terminal report (failed / cancelled)
    failed_payload = dict(sanitized)
    failed_payload["status"] = target_status
    failed_payload["terminal_committed"] = False
    failed_payload["report_persisted"] = True
    atomic_write_json(report_path, failed_payload, label="migration report", trusted_root=layout.root)
    return failed_payload


def run_migration_workflow(
    config: MigrationConfig,
    staging_dir: Path | str,
    *,
    dry_run: bool = False,
    max_workers: int = 4,
    ignore_errors: bool = False,
    report_file: Path | str | None = None,
    panel_reset: bool = False,
    stop_event: object | None = None,
    imap_factory: ImapFactory = open_imap_connection,
    gmail_client: GmailApiClient | None = None,
    workspace_client: WorkspaceDirectoryClient | None = None,
    panel_client: PanelClient | None = None,
) -> dict[str, Any]:
    """Execute the full resumable migration pipeline under the staging workflow lock."""
    layout = StagingLayout(staging_dir)
    report_path = layout.resolve_report_path(report_file, config=config)
    layout.ensure_root()

    stages: list[dict[str, Any]] = []
    warnings: list[str] = []
    errors: list[dict[str, Any]] = []
    artifacts: dict[str, str] = {"staging_dir": str(layout.root), "report_file": str(report_path)}
    started_at = datetime.now(timezone.utc).isoformat()

    owns_gmail = False
    owns_ws = False
    active_gmail = gmail_client
    active_ws = workspace_client
    active_panel = panel_client

    def record_stage(name: str, status: str, detail: dict[str, Any] | None = None) -> None:
        entry: dict[str, Any] = {"stage": name, "status": status}
        if detail is not None:
            entry["detail"] = detail
        stages.append(entry)

    try:
        with workflow_lock(layout.root, stop_event=stop_event):
            # Fail closed BEFORE overwriting migration-report.json or contacting remote servers
            # if staging artifacts or frozen plans belong to a different source, target, routing, or alias config!
            validate_existing_staging_bindings(
                config, layout, routing_plan=None, check_routing_digest=not config.migration.routing.enabled
            )
            # Enforce reset safety gate BEFORE any plan persistence, export, or panel/target mutation!
            if panel_reset:
                check_reset_gate_preconditions(config, layout)
            if config.migration.routing.enabled and (
                layout.routing_plan_path().exists() or layout.routing_plan_path().is_symlink()
            ):
                existing_rp = load_saved_routing_plan(layout, config=config)
                validate_existing_staging_bindings(config, layout, routing_plan=existing_rp, check_routing_digest=True)
                if gmail_api_required(config, existing_rp) and (
                    layout.gmail_plan_path().exists() or layout.gmail_plan_path().is_symlink()
                ):
                    require_gmail_configuration_plan(layout, config, existing_rp)
            elif config.migration.routing.enabled and (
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
            if config.target.workspace_aliases.enabled and (
                layout.workspace_alias_plan_path().exists() or layout.workspace_alias_plan_path().is_symlink()
            ):
                load_and_verify_workspace_alias_plan(layout, config)
            try:
                if config.target.panel is not None and active_panel is None:
                    active_panel = build_panel_client(config.target.panel)

                # 1. Preflight
                _raise_if_stopped(stop_event, "preflight")
                preflight = run_preflight(
                    config,
                    max_workers=max_workers,
                    stop_event=stop_event,
                    imap_factory=imap_factory,
                    panel_client=active_panel,
                    panel_reset=panel_reset,
                )
                warnings.extend(preflight.warnings)
                record_stage("preflight", "completed" if preflight.ok else "failed", preflight.to_dict())
                if not preflight.ok:
                    se_list = list(preflight.structured_errors) if preflight.structured_errors else []
                    primary_se = _select_primary_error(se_list, preflight.exit_code)
                    err_code = ErrorCode.PREFLIGHT_FAILED
                    if primary_se is not None:
                        with contextlib.suppress(ValueError):
                            err_code = ErrorCode(primary_se.code)
                    fix_hint = primary_se.fix_hint if primary_se is not None else None
                    retryable = primary_se.retryable if primary_se is not None else False
                    msg = (
                        f"Preflight failed: {preflight.issues[0]}"
                        if len(preflight.issues) == 1
                        else f"Preflight failed with {len(preflight.issues)} issue(s)"
                    )
                    if preflight.exit_code == ExitCode.CONNECTIVITY_OR_REMOTE:
                        raise ConnectivityError(
                            msg,
                            code=err_code,
                            fix_hint=fix_hint,
                            retryable=retryable,
                            structured_errors=se_list,
                        )
                    if preflight.exit_code == ExitCode.USAGE_OR_CONFIG:
                        raise ConfigError(
                            msg,
                            code=err_code,
                            fix_hint=fix_hint,
                            structured_errors=se_list,
                        )
                    if preflight.exit_code == ExitCode.INTERNAL_ERROR:
                        raise MailMigrateError(
                            msg,
                            code=err_code,
                            fix_hint=fix_hint,
                            structured_errors=se_list,
                        )
                    raise ReconciliationError(
                        msg,
                        code=err_code,
                        fix_hint=fix_hint,
                        structured_errors=se_list,
                    )

                # 2. Discover & validate ALL enabled plans in memory BEFORE freezing any plan files to disk
                routing_plan: RoutingPlan | None = None
                routing_plan_candidate: RoutingPlan | None = None
                gmail_cfg_plan: Any | None = None
                use_gmail_api = gmail_api_required(config)
                if config.migration.routing.enabled:
                    _raise_if_stopped(stop_event, "routing_plan")
                    if config.target.provider == "gmail":
                        if use_gmail_api and active_gmail is None:
                            active_gmail = build_gmail_api_client(config, stop_event=stop_event)
                            owns_gmail = True
                        gmail_cfg_plan = discover_gmail_configuration(
                            config,
                            preflight.all_source_folders(),
                            client=active_gmail,
                            stop_event=stop_event,
                        )
                        warnings.extend(gmail_cfg_plan.routing.warnings)
                        if not gmail_cfg_plan.ok:
                            record_stage("routing_plan", "failed", gmail_cfg_plan.to_dict())
                            raise ReconciliationError(
                                "Routing/Gmail configuration plan has conflicts",
                                code=ErrorCode.ROUTING_CONFLICT,
                                details=list(gmail_cfg_plan.conflicts),
                            )
                        routing_plan_candidate = gmail_cfg_plan.routing
                    else:
                        # Non-Gmail routing: strictly NO Gmail plans or Gmail API calls!
                        raw_plan = resolve_routing_plan(
                            config.migration.routing,
                            preflight.all_source_folders(),
                            preflight.target_labels_inventory(),
                            source_provider=config.source.provider,
                            target_provider=config.target.provider,
                        )
                        warnings.extend(raw_plan.warnings)
                        if not raw_plan.ok:
                            plan_errs = [
                                *raw_plan.conflicts,
                                *(
                                    f"{e.source.source_account}/{e.source.name}: {a}"
                                    for e in raw_plan.entries
                                    for a in e.ambiguities
                                ),
                            ]
                            record_stage("routing_plan", "failed", raw_plan.to_dict())
                            raise ReconciliationError(
                                "Routing plan has conflicts or uncovered folders",
                                code=ErrorCode.ROUTING_CONFLICT,
                                details=plan_errs,
                            )
                        routing_plan_candidate = raw_plan

                # 3. Optional Workspace alias discovery (in memory before persisting any plan!)
                ws_plan: WorkspaceAliasPlan | None = None
                if config.target.workspace_aliases.enabled:
                    _raise_if_stopped(stop_event, "workspace_aliases_plan")
                    if active_ws is None:
                        active_ws = build_workspace_directory_client(config, stop_event=stop_event)
                        owns_ws = True
                    target_user = config.target.workspace_aliases.target_user or config.accounts[0].target_email
                    ws_plan = discover_workspace_alias_plan(
                        active_ws, target_user, config.workspace_alias_candidates()
                    )
                    if not ws_plan.ok:
                        record_stage("workspace_aliases_plan", "failed", ws_plan.to_dict())
                        raise ReconciliationError(
                            "Workspace alias plan has conflicts",
                            code=ErrorCode.ALIAS_CONFLICT,
                            details=list(ws_plan.conflicts),
                        )

                # 3b. Validate existing staging bindings and freeze ALL validated plans together
                validate_existing_staging_bindings(config, layout, routing_plan=routing_plan_candidate)
                if routing_plan_candidate is not None:
                    routing_plan = save_or_verify_routing_plan(layout, routing_plan_candidate)
                    artifacts["routing_plan"] = str(layout.routing_plan_path())
                    if gmail_cfg_plan is not None and use_gmail_api:
                        gp_path = save_gmail_configuration_plan(layout, config, gmail_cfg_plan)
                        artifacts["gmail_configuration_plan"] = str(gp_path)
                    record_stage("routing_plan", "completed", {"mapping_digest": routing_plan.mapping_digest})
                if ws_plan is not None:
                    ws_plan_path = save_or_verify_workspace_alias_plan(layout, ws_plan)
                    artifacts["workspace_alias_plan"] = str(ws_plan_path)
                    record_stage("workspace_aliases_plan", "completed", ws_plan.to_dict())

                # 4. Dry-run exits cleanly right after planning (including panel preview if configured)!
                if dry_run:
                    if config.target.panel is not None and active_panel is not None:
                        _raise_if_stopped(stop_event, "panel_preview")
                        quota = config.target.panel.quota_mb
                        p_preview = (
                            reset_accounts_panel(
                                config, active_panel, quota_mb=quota, dry_run=True, stop_event=stop_event
                            )
                            if panel_reset
                            else provision_accounts_panel(
                                config, active_panel, quota_mb=quota, dry_run=True, stop_event=stop_event
                            )
                        )
                        record_stage("panel_preview", "completed", p_preview)
                    report = {
                        "schema_version": 2,
                        "dry_run": True,
                        "ok": True,
                        "staging_dir": str(layout.root),
                        "started_at": started_at,
                        "finished_at": datetime.now(timezone.utc).isoformat(),
                        "artifacts": artifacts,
                        "stages": stages,
                        "warnings": list(dict.fromkeys(warnings)),
                        "errors": [],
                    }
                    return _commit_terminal_report(
                        layout, report_path, report, target_status="planned", stop_event=stop_event
                    )

                # 5. Early Gmail label + filter provisioning before export (when filters are configured),
                # serialized under global_target_lock and gated by empty-target check BEFORE any Gmail API mutation!
                if use_gmail_api and routing_plan is not None and routing_plan.filters:
                    _raise_if_stopped(stop_event, "early_gmail_setup")
                    with global_target_lock(config, config.accounts[0], stop_event=stop_event):
                        enforce_empty_target_before_mutations(
                            config, layout, imap_factory=imap_factory, routing_plan=routing_plan, stop_event=stop_event
                        )
                        for acct_inv in config.accounts:
                            invalidate_validation_report(layout, acct_inv.source_email)
                        lbl_res = provision_gmail_labels(routing_plan, active_gmail)
                        flt_res = provision_gmail_filters(routing_plan, active_gmail)
                        ver = verify_gmail_configuration(routing_plan, active_gmail)
                    record_stage(
                        "gmail_setup",
                        "completed" if ver.ok else "failed",
                        {"labels": lbl_res.to_dict(), "filters": flt_res.to_dict(), "verify": ver.to_dict()},
                    )
                    if not ver.ok:
                        raise ReconciliationError(
                            "Early Gmail label/filter verification failed",
                            code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT,
                            details=list(ver.issues),
                        )

                # 6. Export
                _raise_if_stopped(stop_event, "export")
                exp_ok, exp_err = export_all(
                    config,
                    layout.root,
                    routing_plan=routing_plan,
                    max_workers=max_workers,
                    ignore_errors=ignore_errors,
                    stop_event=stop_event,
                    imap_factory=imap_factory,
                    hold_workflow_lock=False,
                )
                for s in exp_ok:
                    warnings.extend(s.warnings)
                record_stage(
                    "export",
                    "completed" if not exp_err else "failed",
                    {
                        "accounts": [s.to_dict() for s in exp_ok],
                        "failed_count": len(exp_err),
                        "failed_accounts": [acct.label for acct, _ in exp_err],
                    },
                )
                if exp_err:
                    _raise_stage_errors("export", exp_err)

                # 7. Audit (always mandatory in `run`)
                _raise_if_stopped(stop_event, "audit")
                audit_res = audit_all(
                    config,
                    layout.root,
                    check_remote=False,
                    routing_plan=routing_plan,
                    max_workers=max_workers,
                    stop_event=stop_event,
                    imap_factory=imap_factory,
                    hold_workflow_lock=False,
                )
                record_stage("audit", "completed" if audit_res.ok else "failed", audit_res.to_dict())
                if not audit_res.ok:
                    a_se_list = list(audit_res.structured_errors)
                    primary_a = _select_primary_error(a_se_list, audit_res.exit_code)
                    a_code = ErrorCode.AUDIT_FAILED
                    if primary_a is not None:
                        with contextlib.suppress(ValueError):
                            a_code = ErrorCode(primary_a.code)
                    if audit_res.exit_code == ExitCode.CONNECTIVITY_OR_REMOTE:
                        raise ConnectivityError(
                            "Staged export audit failed due to remote connectivity error",
                            code=a_code if primary_a is not None else ErrorCode.IMAP_OPERATION_FAILED,
                            details=audit_res.issues,
                            retryable=primary_a.retryable if primary_a is not None else True,
                            fix_hint=primary_a.fix_hint if primary_a is not None else None,
                            structured_errors=a_se_list,
                        )
                    if audit_res.exit_code == ExitCode.USAGE_OR_CONFIG:
                        raise ConfigError(
                            "Staged export audit failed due to configuration error",
                            code=a_code,
                            details=audit_res.issues,
                            fix_hint=primary_a.fix_hint if primary_a is not None else None,
                            structured_errors=a_se_list,
                        )
                    if audit_res.exit_code == ExitCode.INTERNAL_ERROR:
                        raise MailMigrateError(
                            "Staged export audit failed due to internal error",
                            code=a_code if primary_a is not None else ErrorCode.INTERNAL_ERROR,
                            details=audit_res.issues,
                            structured_errors=a_se_list,
                        )
                    raise ReconciliationError(
                        "Staged export audit failed",
                        code=a_code,
                        details=audit_res.issues,
                        fix_hint=primary_a.fix_hint if primary_a is not None else None,
                        structured_errors=a_se_list,
                    )

                # 8. Gmail custom labels (when routing uses labels without early filters)
                if use_gmail_api and routing_plan is not None and not routing_plan.filters:
                    _raise_if_stopped(stop_event, "gmail_labels")
                    with global_target_lock(config, config.accounts[0], stop_event=stop_event):
                        enforce_empty_target_before_mutations(
                            config, layout, imap_factory=imap_factory, routing_plan=routing_plan, stop_event=stop_event
                        )
                        for acct_inv in config.accounts:
                            invalidate_validation_report(layout, acct_inv.source_email)
                        lbl_res = provision_gmail_labels(routing_plan, active_gmail)
                    record_stage("gmail_labels", "completed", lbl_res.to_dict())

                # 9. Optional hosting panel provision/reset callback
                panel_cb = None
                if config.target.panel is not None:
                    if active_panel is None:
                        active_panel = build_panel_client(config.target.panel)
                    quota = config.target.panel.quota_mb

                    def _provision_one(acct: AccountConfig) -> None:
                        assert active_panel is not None
                        if panel_reset:
                            reset_accounts_panel(
                                config, active_panel, accounts=[acct], quota_mb=quota, stop_event=stop_event
                            )
                        else:
                            provision_accounts_panel(
                                config, active_panel, accounts=[acct], quota_mb=quota, stop_event=stop_event
                            )

                    panel_cb = _provision_one

                # 10. Import
                _raise_if_stopped(stop_event, "import")
                imp_ok, imp_err = import_all(
                    config,
                    layout.root,
                    routing_plan=routing_plan,
                    max_workers=max_workers,
                    ignore_errors=ignore_errors,
                    stop_event=stop_event,
                    imap_factory=imap_factory,
                    panel_provision_cb=panel_cb,
                    panel_reset=panel_reset,
                    hold_workflow_lock=False,
                )
                for imp_summary in imp_ok:
                    warnings.extend(imp_summary.warnings)
                record_stage(
                    "import",
                    "completed" if not imp_err else "failed",
                    {
                        "accounts": [s.to_dict() for s in imp_ok],
                        "failed_count": len(imp_err),
                        "failed_accounts": [acct.label for acct, _ in imp_err],
                    },
                )
                if imp_err:
                    _raise_stage_errors("import", imp_err)

                # 11. Workspace alias provisioning (ONLY after filters verified AND historical import succeeded!)
                if ws_plan is not None and active_ws is not None:
                    _raise_if_stopped(stop_event, "workspace_aliases")
                    with global_target_lock(config, config.accounts[0], stop_event=stop_event):
                        if use_gmail_api and routing_plan is not None:
                            pre_alias_ver = verify_gmail_configuration(routing_plan, active_gmail)
                            if not pre_alias_ver.ok:
                                for acct_inv in config.accounts:
                                    invalidate_validation_report(layout, acct_inv.source_email)
                                raise ReconciliationError(
                                    "Pre-alias Gmail filter verification gate failed",
                                    code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT,
                                    details=list(pre_alias_ver.issues),
                                )
                        for acct_inv in config.accounts:
                            invalidate_validation_report(layout, acct_inv.source_email)
                        ws_res = provision_workspace_aliases(active_ws, ws_plan)
                    record_stage("workspace_aliases", "completed", ws_res.to_dict())

                # 12. Validate target & settings
                _raise_if_stopped(stop_event, "validate")
                needs_extra_verify = (use_gmail_api and routing_plan is not None) or (
                    ws_plan is not None and active_ws is not None
                )
                val_res = validate_all(
                    config,
                    layout.root,
                    check_target=True,
                    routing_plan=routing_plan,
                    write_report=not needs_extra_verify,
                    max_workers=max_workers,
                    stop_event=stop_event,
                    imap_factory=imap_factory,
                    hold_workflow_lock=False,
                )
                record_stage("validate", "completed" if val_res.ok else "failed", val_res.to_dict())
                if not val_res.ok:
                    if needs_extra_verify:
                        persist_validation_reports(layout, val_res)
                    v_se_list = list(val_res.structured_errors)
                    primary_v = _select_primary_error(v_se_list, val_res.exit_code)
                    v_code = ErrorCode.VALIDATION_FAILED
                    if primary_v is not None:
                        with contextlib.suppress(ValueError):
                            v_code = ErrorCode(primary_v.code)
                    if val_res.exit_code == ExitCode.CONNECTIVITY_OR_REMOTE:
                        raise ConnectivityError(
                            "Target validation failed due to remote connectivity error",
                            code=v_code if primary_v is not None else ErrorCode.IMAP_OPERATION_FAILED,
                            details=val_res.issues,
                            retryable=primary_v.retryable if primary_v is not None else True,
                            fix_hint=primary_v.fix_hint if primary_v is not None else None,
                            structured_errors=v_se_list,
                        )
                    if val_res.exit_code == ExitCode.USAGE_OR_CONFIG:
                        raise ConfigError(
                            "Target validation failed due to configuration error",
                            code=v_code,
                            details=val_res.issues,
                            fix_hint=primary_v.fix_hint if primary_v is not None else None,
                            structured_errors=v_se_list,
                        )
                    if val_res.exit_code == ExitCode.INTERNAL_ERROR:
                        raise MailMigrateError(
                            "Target validation failed due to internal error",
                            code=v_code if primary_v is not None else ErrorCode.INTERNAL_ERROR,
                            details=val_res.issues,
                            structured_errors=v_se_list,
                        )
                    raise ReconciliationError(
                        "Target validation failed",
                        code=v_code,
                        details=val_res.issues,
                        fix_hint=primary_v.fix_hint if primary_v is not None else None,
                        structured_errors=v_se_list,
                    )

                extra_verify_fails: list[str] = []
                gmail_ver_exc: ReconciliationError | None = None
                ws_ver_exc: ReconciliationError | None = None
                try:
                    if use_gmail_api and routing_plan is not None:
                        final_gmail_ver = verify_gmail_configuration(routing_plan, active_gmail)
                        record_stage(
                            "verify_gmail",
                            "completed" if final_gmail_ver.ok else "failed",
                            final_gmail_ver.to_dict(),
                        )
                        if not final_gmail_ver.ok:
                            extra_verify_fails.extend(final_gmail_ver.issues)
                            gmail_ver_exc = ReconciliationError(
                                "Final Gmail verification failed",
                                code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT,
                                details=list(final_gmail_ver.issues),
                            )

                    if ws_plan is not None and active_ws is not None:
                        missing_aliases = verify_workspace_aliases(
                            active_ws, ws_plan.target_user, ws_plan.requested_aliases
                        )
                        record_stage(
                            "verify_workspace_aliases",
                            "completed" if not missing_aliases else "failed",
                            {"missing": missing_aliases},
                        )
                        if missing_aliases:
                            ws_msg = f"Final Workspace alias verification missing: {', '.join(missing_aliases)}"
                            extra_verify_fails.append(ws_msg)
                            ws_ver_exc = ReconciliationError(ws_msg, code=ErrorCode.ALIAS_CONFLICT)
                except OperationCancelledError:
                    if needs_extra_verify:
                        if extra_verify_fails:
                            persist_validation_reports(layout, val_res, extra_failures=extra_verify_fails)
                        else:
                            for acct_val in val_res.accounts:
                                invalidate_validation_report(layout, acct_val.source_email)
                    raise
                except Exception as exc:
                    if needs_extra_verify:
                        extra_verify_fails.append(f"post-IMAP verification error: {redact_text(str(exc))}")
                        persist_validation_reports(layout, val_res, extra_failures=extra_verify_fails)
                    raise

                if needs_extra_verify:
                    persist_validation_reports(layout, val_res, extra_failures=extra_verify_fails)
                if gmail_ver_exc is not None:
                    raise gmail_ver_exc
                if ws_ver_exc is not None:
                    raise ws_ver_exc

                report = {
                    "schema_version": 2,
                    "dry_run": False,
                    "ok": True,
                    "staging_dir": str(layout.root),
                    "started_at": started_at,
                    "finished_at": datetime.now(timezone.utc).isoformat(),
                    "artifacts": artifacts,
                    "stages": stages,
                    "warnings": list(dict.fromkeys(warnings)),
                    "errors": [],
                }
                return _commit_terminal_report(
                    layout, report_path, report, target_status="completed", stop_event=stop_event
                )

            except BaseException as exc:
                # Commit failure/cancellation report INSIDE workflow_lock so a competing waiter
                # cancelled before acquiring the lock NEVER clobbers the active run's report!
                is_cancel = isinstance(exc, OperationCancelledError) or _stop_requested(stop_event)
                if isinstance(exc, MailMigrateError) and exc.structured_errors:
                    for se in exc.structured_errors:
                        errors.append(se.to_dict())
                else:
                    err_struct = error_to_structured(exc).to_dict()
                    if isinstance(exc, MailMigrateError) and exc.details:
                        err_struct["details"] = list(exc.details)
                    errors.append(err_struct)
                target_status = "cancelled" if is_cancel else "failed"
                fail_report = {
                    "schema_version": 2,
                    "dry_run": dry_run,
                    "ok": False,
                    "status": target_status,
                    "staging_dir": str(layout.root),
                    "started_at": started_at,
                    "finished_at": datetime.now(timezone.utc).isoformat(),
                    "artifacts": artifacts,
                    "stages": stages,
                    "warnings": list(dict.fromkeys(warnings)),
                    "errors": errors,
                }
                persisted_report: dict[str, Any] = dict(fail_report)
                with contextlib.suppress(Exception):
                    persisted_report = _commit_terminal_report(
                        layout,
                        report_path,
                        fail_report,
                        target_status=target_status,
                        stop_event=None,
                    )
                if is_cancel and not isinstance(exc, (OperationCancelledError, KeyboardInterrupt, SystemExit)):
                    cancel_exc = OperationCancelledError(f"Migration cancelled: {exc}")
                    cancel_exc.workflow_report = persisted_report
                    raise cancel_exc from exc
                if isinstance(exc, MailMigrateError):
                    exc.workflow_report = persisted_report
                elif isinstance(exc, Exception):
                    with contextlib.suppress(Exception):
                        exc._mailmigrate_workflow_report = persisted_report  # type: ignore[attr-defined]
                raise
    finally:
        if owns_gmail and active_gmail is not None:
            active_gmail.close()
        if owns_ws and active_ws is not None:
            active_ws.close()

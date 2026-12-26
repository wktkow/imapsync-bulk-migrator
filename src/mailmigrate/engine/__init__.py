"""Decomposed migration engine stages and end-to-end workflow orchestrator."""

from __future__ import annotations

from mailmigrate.engine.auditor import AccountAuditResult, AuditSummary, audit_account, audit_all
from mailmigrate.engine.exporter import AccountExportSummary, export_account, export_all
from mailmigrate.engine.importer import (
    AccountImportSummary,
    TargetDestinationPlan,
    filter_flags_for_target,
    import_account,
    import_all,
    resolve_target_destination,
)
from mailmigrate.engine.preflight import (
    AccountPreflight,
    PreflightResult,
    run_preflight,
    test_connectivity,
)
from mailmigrate.engine.validator import (
    AccountValidationResult,
    ValidationSummary,
    validate_account,
    validate_all,
)
from mailmigrate.engine.workflow import (
    load_saved_routing_plan,
    run_migration_workflow,
    save_or_verify_routing_plan,
)

__all__ = [
    "AccountAuditResult",
    "AccountExportSummary",
    "AccountImportSummary",
    "AccountPreflight",
    "AccountValidationResult",
    "AuditSummary",
    "PreflightResult",
    "TargetDestinationPlan",
    "ValidationSummary",
    "audit_account",
    "audit_all",
    "export_account",
    "export_all",
    "filter_flags_for_target",
    "import_account",
    "import_all",
    "load_saved_routing_plan",
    "resolve_target_destination",
    "run_migration_workflow",
    "run_preflight",
    "save_or_verify_routing_plan",
    "test_connectivity",
    "validate_account",
    "validate_all",
]

"""Staging directory layout, streaming manifest/export-state, write-ahead journal, and verifier."""

from __future__ import annotations

from mailmigrate.storage.journal import (
    JournalEntry,
    append_journal_entry,
    journal_integrity_issues,
    load_journal,
    repair_journal_tail,
)
from mailmigrate.storage.layout import (
    GMAIL_PLAN_FILENAME,
    IMPORT_LOCKS_DIRNAME,
    MIGRATION_REPORT_FILENAME,
    ROUTING_PLAN_FILENAME,
    WORKSPACE_ALIAS_PLAN_FILENAME,
    StagingLayout,
    endpoint_state_dict,
    endpoint_state_digest,
    global_reset_state_path,
    global_target_lock,
    workflow_lock,
)
from mailmigrate.storage.manifest import (
    ExportState,
    ManifestRecord,
    compute_manifest_digest,
    load_export_state,
    load_manifest_records,
    save_export_state,
    save_manifest_records,
    validate_account_staged_integrity,
    write_staged_message,
)
from mailmigrate.storage.verifier import VerificationSummary, verify_staging_dir

__all__ = [
    "GMAIL_PLAN_FILENAME",
    "IMPORT_LOCKS_DIRNAME",
    "MIGRATION_REPORT_FILENAME",
    "ROUTING_PLAN_FILENAME",
    "WORKSPACE_ALIAS_PLAN_FILENAME",
    "ExportState",
    "JournalEntry",
    "ManifestRecord",
    "StagingLayout",
    "VerificationSummary",
    "append_journal_entry",
    "compute_manifest_digest",
    "endpoint_state_dict",
    "endpoint_state_digest",
    "global_reset_state_path",
    "global_target_lock",
    "journal_integrity_issues",
    "load_export_state",
    "load_journal",
    "load_manifest_records",
    "repair_journal_tail",
    "save_export_state",
    "save_manifest_records",
    "validate_account_staged_integrity",
    "verify_staging_dir",
    "workflow_lock",
    "write_staged_message",
]

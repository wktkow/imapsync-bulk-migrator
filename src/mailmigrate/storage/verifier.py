"""Unified offline export verifier (supports both v2/provider and legacy staged layouts).

Fixes verified v1 bugs:
- Skips `.import-locks/`, report files/dirs, and plan JSON files instead of crashing on every provider dir.
- Detects broken symlinks via `is_symlink()` before `.exists()`.
- Enforces consistent INTERNALDATE validation matching the migration engine.
- Avoids false-positive CRITICAL failures on plain-text bounce/DSN emails quoting headers.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from email.parser import BytesParser
from email.policy import default as default_policy
from pathlib import Path
from typing import Any

from mailmigrate.content_binding import verify_content_binding
from mailmigrate.fs_safe import assert_no_symlink, canonical_json_sha256, read_private_file_bytes
from mailmigrate.imap.codec import normalize_internaldate, parse_internaldate_utc
from mailmigrate.routing.models import RoutingPlan
from mailmigrate.storage.layout import (
    GMAIL_PLAN_FILENAME,
    IMPORT_LOCKS_DIRNAME,
    MIGRATION_REPORT_FILENAME,
    ROUTING_PLAN_FILENAME,
    WORKSPACE_ALIAS_PLAN_FILENAME,
    StagingLayout,
    gmail_plan_conflict_issues,
    validate_workspace_alias_plan_entries,
)
from mailmigrate.storage.manifest import validate_account_staged_integrity, validate_staged_rel_path

_SKIP_ROOT_ENTRIES = frozenset(
    {
        IMPORT_LOCKS_DIRNAME,
        ROUTING_PLAN_FILENAME,
        GMAIL_PLAN_FILENAME,
        WORKSPACE_ALIAS_PLAN_FILENAME,
        MIGRATION_REPORT_FILENAME,
        "reports",
        ".DS_Store",
    }
)


@dataclasses.dataclass
class AccountVerification:
    account: str
    layout_kind: str  # provider | legacy
    total_messages: int
    messages_with_attachments: int
    total_attachments: int
    folders: int
    errors: list[str]
    warnings: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "account": self.account,
            "layout": self.layout_kind,
            "total_messages": self.total_messages,
            "messages_with_attachments": self.messages_with_attachments,
            "total_attachments": self.total_attachments,
            "folders": self.folders,
            "error_count": len(self.errors),
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }


@dataclasses.dataclass
class VerificationSummary:
    staging_dir: str
    ok: bool
    accounts: list[AccountVerification]
    errors: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "staging_dir": self.staging_dir,
            "ok": self.ok,
            "account_count": len(self.accounts),
            "total_messages": sum(a.total_messages for a in self.accounts),
            "total_attachments": sum(a.total_attachments for a in self.accounts),
            "total_errors": len(self.errors) + sum(len(a.errors) for a in self.accounts),
            "accounts": [a.to_dict() for a in self.accounts],
            "errors": list(self.errors),
        }


def _inspect_eml_attachments(raw: bytes) -> tuple[int, str | None]:
    """Parse RFC822 message and return `(attachment_count, parse_warning_or_none)`."""
    if not raw:
        return 0, "empty 0-byte .eml payload"
    try:
        msg = BytesParser(policy=default_policy).parsebytes(raw)
    except Exception as exc:
        return 0, f"RFC822 parse error: {exc}"
    attachments = 0
    if msg.is_multipart():
        for part in msg.walk():
            disp = part.get_content_disposition()
            if disp == "attachment" or part.get_filename():
                attachments += 1
    return attachments, None


def _verify_provider_account(
    layout: StagingLayout,
    account_dir: Path,
    *,
    expected_routing_plan_sha256: str | None = None,
    routing_plan_present: bool = False,
) -> AccountVerification:
    name = account_dir.name
    records, _state, raw_issues = validate_account_staged_integrity(
        layout,
        name,
        expected_routing_plan_sha256=expected_routing_plan_sha256,
        require_complete=True,
    )
    issues = [
        (
            (
                "cannot verify account routing_plan_sha256 because routing-plan.json is invalid"
                if routing_plan_present
                else "missing routing-plan.json for routed staged export"
            )
            if expected_routing_plan_sha256 is None and "routing is disabled in config" in item
            else item
        )
        for item in raw_issues
    ]
    folders: set[str] = set()
    with_att = 0
    total_att = 0
    warnings: list[str] = []

    for rec in records:
        for mb in rec.source_mailboxes or [rec.primary_mailbox]:
            if mb:
                folders.add(mb)
        if rec.internaldate and parse_internaldate_utc(rec.internaldate) is None:
            issues.append(f"{rec.canonical_id}: invalid internaldate {rec.internaldate!r}")
        try:
            validate_staged_rel_path(rec.eml_path, "messages", acct_dir=account_dir)
        except ValueError as exc:
            issues.append(f"{rec.canonical_id}: {exc}")
            continue
        eml_path = account_dir / rec.eml_path
        if eml_path.exists() and not eml_path.is_symlink():
            try:
                raw = read_private_file_bytes(eml_path, label="message payload", trusted_root=layout.root)
                att, warn = _inspect_eml_attachments(raw)
                if att > 0:
                    with_att += 1
                    total_att += att
                if warn:
                    warnings.append(f"{rec.canonical_id}: {warn}")
            except Exception as exc:
                issues.append(f"{rec.canonical_id}: failed reading payload: {exc}")

    return AccountVerification(
        account=name,
        layout_kind="provider",
        total_messages=len(records),
        messages_with_attachments=with_att,
        total_attachments=total_att,
        folders=len(folders),
        errors=issues,
        warnings=warnings,
    )


def verify_legacy_account(layout: StagingLayout, account_dir: Path) -> AccountVerification:
    name = account_dir.name
    errors: list[str] = []
    warnings: list[str] = []
    total_msgs = 0
    with_att = 0
    total_att = 0
    folder_count = 0

    state_file = account_dir / "export-state.json"
    if state_file.is_symlink():
        errors.append("export-state.json is a symlink")
    elif not state_file.exists():
        errors.append("missing export-state.json")
    else:
        try:
            state = json.loads(read_private_file_bytes(state_file, label="export-state.json", trusted_root=layout.root))
            if not isinstance(state, dict) or not state.get("complete"):
                errors.append("export-state.json is incomplete")
        except Exception as exc:
            errors.append(f"invalid export-state.json: {exc}")

    for child in sorted(account_dir.iterdir()):
        if child.is_symlink():
            errors.append(f"symlinked entry in account dir: {child.name}")
            continue
        if not child.is_dir():
            continue
        folder_count += 1
        marker = child / ".mailbox.json"
        if marker.is_symlink():
            errors.append(f"{child.name}/.mailbox.json is a symlink")
        elif marker.exists():
            try:
                m_obj = json.loads(read_private_file_bytes(marker, label=".mailbox.json", trusted_root=layout.root))
                if not isinstance(m_obj, dict) or not m_obj.get("mailbox"):
                    errors.append(f"{child.name}/.mailbox.json missing mailbox field")
            except Exception as exc:
                errors.append(f"{child.name}/.mailbox.json corrupt: {exc}")

        for eml in sorted(child.glob("*.eml")):
            if eml.is_symlink():
                errors.append(f"{child.name}/{eml.name}: symlinked .eml file")
                continue
            total_msgs += 1
            try:
                raw = read_private_file_bytes(eml, label="legacy .eml", trusted_root=layout.root)
            except Exception as exc:
                errors.append(f"{child.name}/{eml.name}: {exc}")
                continue
            att, warn = _inspect_eml_attachments(raw)
            if att > 0:
                with_att += 1
                total_att += att
            if warn:
                warnings.append(f"{child.name}/{eml.name}: {warn}")

            sidecar = eml.with_suffix(".json")
            if sidecar.is_symlink():
                errors.append(f"{child.name}/{sidecar.name}: symlinked sidecar")
                continue
            if sidecar.exists():
                try:
                    meta = json.loads(read_private_file_bytes(sidecar, label="legacy sidecar", trusted_root=layout.root))
                    if not isinstance(meta, dict):
                        errors.append(f"{child.name}/{sidecar.name}: not a JSON object")
                        continue
                    if "rfc822_size" in meta and meta["rfc822_size"] != len(raw):
                        errors.append(f"{child.name}/{eml.name}: rfc822_size mismatch")
                    if "content_sha256" in meta and str(meta["content_sha256"]).lower() != hashlib.sha256(raw).hexdigest():
                        errors.append(f"{child.name}/{eml.name}: content_sha256 mismatch")
                    idate = meta.get("internaldate")
                    if idate not in (None, "") and (
                        not isinstance(idate, str)
                        or normalize_internaldate(idate) != idate
                        or parse_internaldate_utc(idate) is None
                    ):
                        errors.append(f"{child.name}/{sidecar.name}: invalid internaldate {idate!r}")
                    bind_err = verify_content_binding(meta, kind="legacy", required=False)
                    if bind_err:
                        errors.append(f"{child.name}/{sidecar.name}: {bind_err}")
                except Exception as exc:
                    errors.append(f"{child.name}/{sidecar.name}: invalid JSON: {exc}")

    return AccountVerification(
        account=name,
        layout_kind="legacy",
        total_messages=total_msgs,
        messages_with_attachments=with_att,
        total_attachments=total_att,
        folders=folder_count,
        errors=errors,
        warnings=warnings,
    )


def is_provider_account_dir(layout: StagingLayout, account_dir: Path) -> bool:
    """Return True if `account_dir` uses the v2 provider staging layout rather than legacy folder layout."""
    for name in ("manifest.jsonl", "messages", "metadata", "import.journal.jsonl", "validation-report.json"):
        p = account_dir / name
        if p.exists() or p.is_symlink():
            return True
    export_state = account_dir / "export-state.json"
    if _is_provider_export_state(layout, export_state):
        return True
    if any(account_dir.glob("*/*.eml")):
        return False
    if export_state.exists() and not export_state.is_symlink():
        try:
            obj = json.loads(read_private_file_bytes(export_state, label="export-state.json", trusted_root=layout.root))
            if isinstance(obj, dict):
                return False
        except Exception:
            return True
    return True


def _is_provider_export_state(layout: StagingLayout, state_file: Path) -> bool:
    if not state_file.exists() or state_file.is_symlink():
        return False
    try:
        obj = json.loads(read_private_file_bytes(state_file, label="export-state.json", trusted_root=layout.root))
    except Exception:
        return False
    if not isinstance(obj, dict):
        return False
    sv = obj.get("schema_version")
    return (
        (type(sv) is int and sv >= 2)
        or "manifest_sha256" in obj
        or "canonical_messages" in obj
    )


def verify_staging_dir(staging_dir: Path | str) -> VerificationSummary:
    """Verify all staged accounts inside `staging_dir`, safely skipping lock/report/plan paths."""
    layout = StagingLayout(staging_dir)
    root = layout.root
    top_errors: list[str] = []
    accounts: list[AccountVerification] = []

    try:
        assert_no_symlink(root, label="staging directory")
    except Exception as exc:
        return VerificationSummary(str(root), False, [], [str(exc)])

    if not root.exists():
        return VerificationSummary(str(root), False, [], [f"Staging directory does not exist: {root}"])
    if not root.is_dir():
        return VerificationSummary(str(root), False, [], [f"Staging path is not a directory: {root}"])

    expected_routing_digest: str | None = None
    rplan_path = layout.routing_plan_path()
    routing_plan_present = rplan_path.exists() or rplan_path.is_symlink()
    if rplan_path.is_symlink():
        top_errors.append("Refusing symlinked routing-plan.json in staging root")
    elif rplan_path.exists():
        try:
            raw_rp = read_private_file_bytes(rplan_path, label="routing-plan.json", trusted_root=root)
            rp_obj = json.loads(raw_rp.decode("utf-8"))
            if not isinstance(rp_obj, dict):
                raise ValueError("routing-plan.json must contain a JSON object")
            loaded_rp = RoutingPlan.from_dict(rp_obj)
            if loaded_rp.compute_mapping_digest() != loaded_rp.mapping_digest:
                top_errors.append("routing-plan.json mapping_digest mismatch (tampered or corrupt)")
            elif not loaded_rp.ok or rp_obj.get("ok") is False:
                top_errors.append("routing-plan.json contains unresolved routing conflicts or ambiguities")
            else:
                expected_routing_digest = loaded_rp.mapping_digest
        except Exception as exc:
            top_errors.append(f"Corrupt or unsafe routing-plan.json: {exc}")

    gplan_path = layout.gmail_plan_path()
    if gplan_path.is_symlink():
        top_errors.append(f"Refusing symlinked {GMAIL_PLAN_FILENAME} in staging root")
    elif gplan_path.exists():
        try:
            raw_gp = read_private_file_bytes(gplan_path, label=GMAIL_PLAN_FILENAME, trusted_root=root)
            gp_obj = json.loads(raw_gp.decode("utf-8"))
            if not isinstance(gp_obj, dict) or not isinstance(gp_obj.get("spec"), dict):
                raise ValueError("missing required 'spec' object")
            if gp_obj.get("spec_sha256") != canonical_json_sha256(gp_obj["spec"]):
                raise ValueError("spec_sha256 mismatch (tampered or corrupt)")
            gp_rsha = gp_obj["spec"].get("routing_plan_sha256")
            if not isinstance(gp_rsha, str) or not gp_rsha:
                raise ValueError("missing required spec.routing_plan_sha256")
            if not rplan_path.exists() and not rplan_path.is_symlink():
                raise ValueError("requires routing-plan.json, which is missing")
            if expected_routing_digest is not None and gp_rsha != expected_routing_digest:
                raise ValueError("routing_plan_sha256 does not match routing-plan.json")
            gp_conflicts = gmail_plan_conflict_issues(gp_obj)
            if gp_conflicts:
                raise ValueError(f"contains unresolved Gmail reconciliation conflict(s): {'; '.join(gp_conflicts[:3])}")
        except Exception as exc:
            top_errors.append(f"Corrupt or unsafe {GMAIL_PLAN_FILENAME}: {exc}")

    wsplan_path = layout.workspace_alias_plan_path()
    if wsplan_path.is_symlink():
        top_errors.append(f"Refusing symlinked {WORKSPACE_ALIAS_PLAN_FILENAME} in staging root")
    elif wsplan_path.exists():
        try:
            raw_wp = read_private_file_bytes(wsplan_path, label=WORKSPACE_ALIAS_PLAN_FILENAME, trusted_root=root)
            wp_obj = json.loads(raw_wp.decode("utf-8"))
            if (
                not isinstance(wp_obj, dict)
                or not isinstance(wp_obj.get("target_user"), str)
                or not wp_obj.get("target_user")
                or not isinstance(wp_obj.get("requested_aliases"), list)
                or not isinstance(wp_obj.get("entries"), list)
                or not isinstance(wp_obj.get("conflicts"), list)
            ):
                raise ValueError("missing required plan fields")
            expected_intent = canonical_json_sha256(
                {"target_user": wp_obj["target_user"], "aliases": wp_obj["requested_aliases"]}
            )
            expected_plan = canonical_json_sha256(
                {
                    "target_user": wp_obj["target_user"],
                    "aliases": wp_obj["requested_aliases"],
                    "entries": wp_obj["entries"],
                    "conflicts": wp_obj["conflicts"],
                }
            )
            if wp_obj.get("intent_sha256") != expected_intent or wp_obj.get("plan_sha256") != expected_plan:
                raise ValueError("intent_sha256/plan_sha256 mismatch (tampered or corrupt)")
            if wp_obj.get("ok") is False or wp_obj["conflicts"]:
                raise ValueError("contains unresolved alias conflicts")
            validate_workspace_alias_plan_entries(wp_obj)
        except Exception as exc:
            top_errors.append(f"Corrupt or unsafe {WORKSPACE_ALIAS_PLAN_FILENAME}: {exc}")

    report_path = root / MIGRATION_REPORT_FILENAME
    if report_path.is_symlink():
        top_errors.append(f"Refusing symlinked {MIGRATION_REPORT_FILENAME} in staging root")
    elif report_path.exists():
        try:
            raw_mr = read_private_file_bytes(report_path, label=MIGRATION_REPORT_FILENAME, trusted_root=root)
            mr_obj = json.loads(raw_mr.decode("utf-8"))
            if not isinstance(mr_obj, dict):
                raise ValueError("must contain a JSON object")
        except Exception as exc:
            top_errors.append(f"Corrupt or unsafe {MIGRATION_REPORT_FILENAME}: {exc}")

    _checked_root_files = frozenset(
        {
            ROUTING_PLAN_FILENAME,
            GMAIL_PLAN_FILENAME,
            WORKSPACE_ALIAS_PLAN_FILENAME,
            MIGRATION_REPORT_FILENAME,
        }
    )
    for child in sorted(root.iterdir()):
        if child.is_symlink():
            if child.name not in _checked_root_files:
                top_errors.append(f"Refusing symlinked entry in staging root: {child.name}")
            continue
        if child.name in _SKIP_ROOT_ENTRIES:
            continue
        if not child.is_dir():
            continue
        # Detect provider vs legacy layout (checking is_symlink BEFORE exists catches broken symlinks!)
        manifest = child / "manifest.jsonl"
        messages_dir = child / "messages"
        metadata_dir = child / "metadata"
        export_state = child / "export-state.json"
        if manifest.is_symlink():
            accounts.append(
                AccountVerification(child.name, "provider", 0, 0, 0, 0, ["manifest.jsonl is a symlink"], [])
            )
            continue
        if messages_dir.is_symlink():
            accounts.append(
                AccountVerification(child.name, "provider", 0, 0, 0, 0, ["messages/ is a symlink"], [])
            )
            continue
        if metadata_dir.is_symlink():
            accounts.append(
                AccountVerification(child.name, "provider", 0, 0, 0, 0, ["metadata/ is a symlink"], [])
            )
            continue
        if manifest.exists() or messages_dir.exists() or metadata_dir.exists() or _is_provider_export_state(layout, export_state):
            accounts.append(
                _verify_provider_account(
                    layout,
                    child,
                    expected_routing_plan_sha256=expected_routing_digest,
                    routing_plan_present=routing_plan_present,
                )
            )
        else:
            if export_state.is_symlink():
                accounts.append(
                    AccountVerification(child.name, "legacy", 0, 0, 0, 0, ["export-state.json is a symlink"], [])
                )
                continue
            # Skip non-account utility directories (e.g., custom report output dirs without export artifacts)
            has_export_artifacts = export_state.exists() or any(child.glob("*/*.eml"))
            if not has_export_artifacts:
                continue
            accounts.append(verify_legacy_account(layout, child))

    if not accounts and not top_errors:
        top_errors.append(f"No staged mailbox accounts found under {root}")

    ok = not top_errors and all(not a.errors for a in accounts)
    return VerificationSummary(str(root), ok, accounts, top_errors)

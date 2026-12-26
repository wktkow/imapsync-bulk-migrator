"""Streaming local + optional remote staged export auditor (constant RAM)."""

from __future__ import annotations

import dataclasses
from typing import Any

from mailmigrate.config.models import AccountConfig, MigrationConfig
from mailmigrate.email_utils import canonical_imap_mailbox_name
from mailmigrate.errors import (
    ErrorCode,
    ExitCode,
    OperationCancelledError,
    StructuredError,
    error_to_structured,
)
from mailmigrate.executor import run_parallel
from mailmigrate.imap.protocol import (
    ImapFactory,
    fetch_all_uids_and_uidvalidity,
    fetch_gmail_unique_msgids_and_bytes,
    get_capabilities,
    list_selectable_mailboxes,
    open_imap_connection,
)
from mailmigrate.imap.retry import with_retry
from mailmigrate.routing.models import RoutingPlan
from mailmigrate.storage.journal import journal_integrity_issues, load_journal
from mailmigrate.storage.layout import StagingLayout, endpoint_state_digest, workflow_lock
from mailmigrate.storage.manifest import validate_account_staged_integrity


@dataclasses.dataclass
class AccountAuditResult:
    source_email: str
    ok: bool
    message_count: int
    issues: list[str]
    warnings: list[str]
    structured_errors: list[StructuredError] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "from": self.source_email,
            "ok": self.ok,
            "message_count": self.message_count,
            "issues": list(self.issues),
            "warnings": list(self.warnings),
        }


@dataclasses.dataclass
class AuditSummary:
    ok: bool
    accounts: list[AccountAuditResult]
    issues: list[str]
    structured_errors: list[StructuredError] = dataclasses.field(default_factory=list)
    exit_code: ExitCode = ExitCode.OK

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "account_count": len(self.accounts),
            "total_messages": sum(a.message_count for a in self.accounts),
            "issue_count": len(self.issues),
            "accounts": [a.to_dict() for a in self.accounts],
            "issues": list(self.issues),
        }


def audit_account(
    config: MigrationConfig,
    account: AccountConfig,
    layout: StagingLayout,
    *,
    check_remote: bool = False,
    routing_plan: RoutingPlan | None = None,
    allow_unresolved_pending: bool = True,
    stop_event: object | None = None,
    imap_factory: ImapFactory = open_imap_connection,
) -> AccountAuditResult:
    """Verify staged payloads, metadata, content bindings, export-state, journal, and optional live source."""
    if config.source.provider == "gmail" and not config.is_source_gmail_verified(account):
        msg_gv = f"Gmail source {account.source_email} requires verified_full_imap: true"
        return AccountAuditResult(
            source_email=account.source_email,
            ok=False,
            message_count=0,
            issues=[msg_gv],
            warnings=[],
            structured_errors=[
                StructuredError(
                    code=ErrorCode.GMAIL_VISIBILITY_UNVERIFIED.value,
                    category="config",
                    message=msg_gv,
                    path="source.verified_full_imap",
                    fix_hint="Verify Gmail IMAP settings show all labels with no size limit, then set source.verified_full_imap: true.",
                )
            ],
        )

    src_user, _ = config.effective_auth(account, role="source")
    tgt_user, _ = config.effective_auth(account, role="target")
    expected_src_sha = endpoint_state_digest(config.source, username=src_user)
    expected_tgt_sha = endpoint_state_digest(config.target, username=tgt_user)
    routing_digest = routing_plan.mapping_digest if routing_plan is not None else None

    records, state, issues = validate_account_staged_integrity(
        layout,
        account.source_email,
        expected_source_endpoint_sha256=expected_src_sha,
        expected_target_endpoint_sha256=expected_tgt_sha,
        expected_routing_plan_sha256=routing_digest,
        require_complete=True,
    )
    warnings: list[str] = list(state.warnings) if state is not None else []
    struct_errs: list[StructuredError] = []

    # Validate import journal if present
    pinned_cids: set[str] = set()
    try:
        j_entries, has_tail = load_journal(layout, account.source_email)
        pinned_cids = {e.canonical_id for e in j_entries}
        if has_tail:
            warnings.append("import.journal.jsonl has an incomplete trailing line (will repair safely on import)")
        if j_entries:
            issues.extend(
                journal_integrity_issues(
                    j_entries,
                    records,
                    expected_target_endpoint_sha256=expected_tgt_sha,
                    target_provider=config.target.provider,
                    expected_routing_plan_sha256=routing_digest,
                    allow_unresolved_pending=allow_unresolved_pending,
                )
            )
    except Exception as exc:
        issues.append(f"import journal integrity check failed: {exc}")

    # Optional remote source sanity check
    if check_remote and not issues:
        is_set = getattr(stop_event, "is_set", None)

        def _check_remote_source() -> list[str]:
            remote_issues: list[str] = []
            with imap_factory(config, account, "source") as imap:
                if callable(is_set) and is_set():
                    raise OperationCancelledError(f"remote audit cancelled for {account.source_email}")
                mbs = list_selectable_mailboxes(imap)
                if config.source.provider == "gmail":
                    caps = get_capabilities(imap)
                    all_mb = next(
                        (m for m in mbs if any(a.casefold() in {"\\all", "\\allmail"} for a in m.attributes)),
                        None,
                    )
                    if "X-GM-EXT-1" not in caps:
                        remote_issues.append("remote Gmail source missing X-GM-EXT-1 capability")
                    elif all_mb is None:
                        remote_issues.append("remote Gmail source missing selectable \\All folder")
                    else:
                        _, remote_unique_count, _ = fetch_gmail_unique_msgids_and_bytes(
                            imap, mbs, stop_event=stop_event
                        )
                        if remote_unique_count != len(records):
                            remote_issues.append(
                                f"remote source physical message count ({remote_unique_count}) != staged count ({len(records)})"
                            )
                else:
                    # Verify each ordinary folder count matches staged membership count (both directions!)
                    staged_by_mb: dict[str, int] = {}
                    staged_ordinary_mbs: set[str] = set()
                    for rec in records:
                        for mb_name in rec.source_mailboxes:
                            canon_mb = canonical_imap_mailbox_name(mb_name)
                            staged_by_mb[canon_mb] = staged_by_mb.get(canon_mb, 0) + 1
                            attrs_l = {a.casefold() for a in rec.source_mailbox_attributes.get(mb_name, ())}
                            if not (attrs_l & {"\\all", "\\allmail", "\\flagged"}):
                                staged_ordinary_mbs.add(canon_mb)
                    remote_ordinary_names: set[str] = set()
                    for mb in mbs:
                        if callable(is_set) and is_set():
                            raise OperationCancelledError(f"remote audit cancelled for {account.source_email}")
                        attrs_l = {a.casefold() for a in mb.attributes}
                        if config.source.provider == "icloud" and mb.name.casefold() == "vip":
                            continue
                        canon_remote = canonical_imap_mailbox_name(mb.name)
                        if attrs_l & {"\\all", "\\allmail", "\\flagged"}:
                            v_uids, _ = fetch_all_uids_and_uidvalidity(imap, mb.name)
                            is_flagged_only = bool(attrs_l & {"\\flagged"}) and not bool(attrs_l & {"\\all", "\\allmail"})
                            unlisted_pinned = sum(
                                1
                                for rec in records
                                if rec.canonical_id in pinned_cids
                                and canon_remote not in {canonical_imap_mailbox_name(m) for m in rec.source_mailboxes}
                                and (not is_flagged_only or "\\flagged" in {f.casefold() for f in rec.flags.split()})
                            )
                            accounted = staged_by_mb.get(canon_remote, 0) + unlisted_pinned
                            if len(v_uids) > accounted:
                                remote_issues.append(
                                    f"remote virtual folder {canon_remote!r} has {len(v_uids)} message(s), "
                                    f"but only {accounted} accounted for in staging"
                                )
                            continue
                        remote_ordinary_names.add(canon_remote)
                        uids, _ = fetch_all_uids_and_uidvalidity(imap, mb.name)
                        staged_count = staged_by_mb.get(canon_remote, 0)
                        if len(uids) != staged_count:
                            remote_issues.append(
                                f"remote folder {canon_remote!r} has {len(uids)} message(s), staged has {staged_count}"
                            )
                    for deleted_mb in sorted(staged_ordinary_mbs - remote_ordinary_names):
                        remote_issues.append(
                            f"staged folder {deleted_mb!r} ({staged_by_mb.get(deleted_mb, 0)} message(s)) no longer exists on remote source"
                        )
            return remote_issues

        try:
            issues.extend(
                with_retry(
                    _check_remote_source,
                    attempts=config.limits.retry_max_attempts,
                    label=f"remote audit ({account.source_email})",
                    stop_event=stop_event,
                )
            )
        except OperationCancelledError:
            raise
        except Exception as exc:
            se = error_to_structured(exc)
            remote_err_msg = f"remote source audit failed: {exc}"
            issues.append(remote_err_msg)
            struct_errs.append(
                StructuredError(
                    code=se.code,
                    category=se.category,
                    message=f"{account.source_email}: {remote_err_msg}",
                    path=se.path,
                    retryable=se.retryable,
                    fix_hint=se.fix_hint,
                )
            )

    return AccountAuditResult(
        source_email=account.source_email,
        ok=not issues,
        message_count=len(records),
        issues=issues,
        warnings=warnings,
        structured_errors=struct_errs,
    )


def audit_all(
    config: MigrationConfig,
    staging_dir: str | Any,
    *,
    check_remote: bool = False,
    routing_plan: RoutingPlan | None = None,
    max_workers: int = 4,
    stop_event: object | None = None,
    imap_factory: ImapFactory = open_imap_connection,
    hold_workflow_lock: bool = True,
) -> AuditSummary:
    """Audit all configured accounts in `staging_dir`."""
    layout = StagingLayout(staging_dir)

    def _run() -> AuditSummary:
        ok_pairs, err_pairs = run_parallel(
            "audit",
            config.accounts,
            lambda acct: audit_account(
                config,
                acct,
                layout,
                check_remote=check_remote,
                routing_plan=routing_plan,
                stop_event=stop_event,
                imap_factory=imap_factory,
            ),
            max_workers=max_workers,
            stop_on_error=False,
            stop_event=stop_event,
        )
        results = [res for _, res in ok_pairs]
        all_issues: list[str] = []
        all_struct: list[StructuredError] = []
        for res in results:
            seen_se_msgs = {se.message for se in res.structured_errors}
            all_struct.extend(res.structured_errors)
            for item in res.issues:
                prefixed = f"{res.source_email}: {item}"
                all_issues.append(prefixed)
                if prefixed not in seen_se_msgs and item not in seen_se_msgs:
                    all_struct.append(
                        StructuredError(code=ErrorCode.AUDIT_FAILED.value, category="audit", message=prefixed)
                    )
        for acct, exc in err_pairs:
            msg = f"{acct.source_email}: {exc}"
            all_issues.append(msg)
            se = error_to_structured(exc)
            all_struct.append(se)
            results.append(
                AccountAuditResult(
                    acct.source_email, False, 0, [str(exc)], [], structured_errors=[se]
                )
            )
        struct_codes: list[ExitCode] = []
        for se in all_struct:
            if se.category in {"connectivity", "remote_api"}:
                struct_codes.append(ExitCode.CONNECTIVITY_OR_REMOTE)
            elif se.category in {"config", "secret", "security"}:
                struct_codes.append(ExitCode.USAGE_OR_CONFIG)
            elif se.category == "internal":
                struct_codes.append(ExitCode.INTERNAL_ERROR)
            else:
                struct_codes.append(ExitCode.GATE_OR_VALIDATION)
        if not all_issues:
            exit_code = ExitCode.OK
        elif ExitCode.CONNECTIVITY_OR_REMOTE in struct_codes:
            exit_code = ExitCode.CONNECTIVITY_OR_REMOTE
        elif struct_codes and all(c == ExitCode.USAGE_OR_CONFIG for c in struct_codes):
            exit_code = ExitCode.USAGE_OR_CONFIG
        elif ExitCode.GATE_OR_VALIDATION in struct_codes:
            exit_code = ExitCode.GATE_OR_VALIDATION
        elif ExitCode.INTERNAL_ERROR in struct_codes:
            exit_code = ExitCode.INTERNAL_ERROR
        else:
            exit_code = ExitCode.GATE_OR_VALIDATION
        return AuditSummary(
            ok=not all_issues,
            accounts=results,
            issues=all_issues,
            structured_errors=all_struct,
            exit_code=exit_code,
        )

    if hold_workflow_lock:
        with workflow_lock(layout.root, stop_event=stop_event):
            return _run()
    return _run()

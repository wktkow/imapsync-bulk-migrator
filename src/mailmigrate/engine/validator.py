"""Exact target migration validator.

Fixes verified v1 bugs:
- Uses shared `filter_flags_for_target` so Gmail custom keywords (like `$Forwarded`) validate cleanly.
- Never double-counts failed entries if an exception occurs after counting.
- Streams staged `.eml` files one by one instead of loading entire accounts into RAM.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from typing import Any

from mailmigrate.config.models import AccountConfig, MigrationConfig
from mailmigrate.email_utils import canonical_imap_mailbox_name
from mailmigrate.engine.importer import (
    TargetDestinationPlan,
    _search_target_matches,
    filter_flags_for_target,
    find_gmail_system_mailbox,
    resolve_target_destination,
)
from mailmigrate.errors import (
    ErrorCode,
    ExitCode,
    OperationCancelledError,
    StructuredError,
    error_to_structured,
)
from mailmigrate.executor import run_parallel
from mailmigrate.fs_safe import atomic_write_json, read_private_file_bytes
from mailmigrate.imap.codec import MailboxInfo, ParsedFetch, internaldates_equal
from mailmigrate.imap.matching import maximum_bipartite_matching
from mailmigrate.imap.protocol import (
    ImapFactory,
    fetch_writable_permanent_flags,
    get_permanent_flags,
    list_selectable_mailboxes,
    open_imap_connection,
)
from mailmigrate.imap.retry import with_retry
from mailmigrate.routing.models import RoutingPlan
from mailmigrate.storage.journal import (
    EXISTING_REUSE_PROVENANCE,
    journal_integrity_issues,
    latest_journal_state,
    load_journal,
)
from mailmigrate.storage.layout import StagingLayout, endpoint_state_digest, workflow_lock
from mailmigrate.storage.manifest import (
    ManifestRecord,
    validate_account_staged_integrity,
    validate_staged_rel_path,
)


@dataclasses.dataclass
class AccountValidationResult:
    source_email: str
    target_email: str
    ok: bool
    checked_messages: int
    excluded_messages: int
    missing: list[str]
    failed: list[str]
    warnings: list[str]
    manifest_sha256: str = ""
    structured_errors: list[StructuredError] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "from": self.source_email,
            "to": self.target_email,
            "ok": self.ok,
            "checked_messages": self.checked_messages,
            "excluded_messages": self.excluded_messages,
            "missing": list(self.missing),
            "failed": list(self.failed),
            "warnings": list(self.warnings),
        }
        if self.manifest_sha256:
            payload["manifest_sha256"] = self.manifest_sha256
        return payload


@dataclasses.dataclass
class ValidationSummary:
    ok: bool
    accounts: list[AccountValidationResult]
    issues: list[str]
    structured_errors: list[StructuredError] = dataclasses.field(default_factory=list)
    exit_code: ExitCode = ExitCode.OK

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "account_count": len(self.accounts),
            "total_checked": sum(a.checked_messages for a in self.accounts),
            "issue_count": len(self.issues),
            "accounts": [a.to_dict() for a in self.accounts],
            "issues": list(self.issues),
        }


def _missing_gmail_system_roles(
    dest: TargetDestinationPlan,
    candidate: ParsedFetch,
    target_mailboxes: Sequence[MailboxInfo],
) -> list[str]:
    """Return any required Gmail `dest.system_roles` missing on `candidate`."""
    if not dest.system_roles:
        return []
    actual_labels_fold = {lbl.casefold() for lbl in candidate.gmail_labels}
    actual_flags = {f.upper() for f in candidate.flags}
    missing: list[str] = []
    for role in dest.system_roles:
        r = role.lower()
        if r == "all":
            continue
        if r == "inbox":
            if dest.mailbox.upper() != "INBOX" and "\\inbox" not in actual_labels_fold:
                missing.append("inbox")
        elif r == "important":
            imp_mb = find_gmail_system_mailbox("important", target_mailboxes)
            if dest.mailbox != imp_mb and "\\important" not in actual_labels_fold:
                missing.append("important")
        elif r == "starred":
            if "\\FLAGGED" not in actual_flags and "\\starred" not in actual_labels_fold:
                missing.append("starred")
        elif r == "sent":
            sent_mb = find_gmail_system_mailbox("sent", target_mailboxes)
            if dest.mailbox != sent_mb and "\\sent" not in actual_labels_fold:
                missing.append("sent")
        elif r == "drafts":
            drafts_mb = find_gmail_system_mailbox("drafts", target_mailboxes)
            if dest.mailbox != drafts_mb and not (actual_labels_fold & {"\\draft", "\\drafts"}):
                missing.append("drafts")
        elif r == "trash":
            trash_mb = find_gmail_system_mailbox("trash", target_mailboxes)
            if dest.mailbox != trash_mb and "\\trash" not in actual_labels_fold:
                missing.append("trash")
        elif r == "spam":
            spam_mb = find_gmail_system_mailbox("spam", target_mailboxes)
            if dest.mailbox != spam_mb and not (actual_labels_fold & {"\\junk", "\\spam"}):
                missing.append("spam")
    return missing


def _candidate_mismatch_reasons(
    rec: ManifestRecord,
    dest: TargetDestinationPlan,
    expected_flags: set[str],
    candidate: ParsedFetch,
    *,
    gmail_target: bool,
    target_mailboxes: Sequence[MailboxInfo],
) -> list[str]:
    reasons: list[str] = []
    actual_flags = {f.upper() for f in candidate.flags}
    missing_flags = sorted(expected_flags - actual_flags)
    if missing_flags:
        reasons.append(f"{rec.canonical_id}: missing target flag(s) {', '.join(missing_flags)}")
    if gmail_target and dest.custom_labels:
        actual_labels_fold = {lbl.casefold() for lbl in candidate.gmail_labels}
        missing_labels = [lbl for lbl in dest.custom_labels if lbl.casefold() not in actual_labels_fold]
        if missing_labels:
            reasons.append(f"{rec.canonical_id}: missing Gmail label(s) {', '.join(missing_labels)}")
    if gmail_target and dest.system_roles:
        missing_roles = _missing_gmail_system_roles(dest, candidate, target_mailboxes)
        if missing_roles:
            reasons.append(f"{rec.canonical_id}: missing Gmail system role(s) {', '.join(missing_roles)}")
    return reasons


def validate_account(
    config: MigrationConfig,
    account: AccountConfig,
    layout: StagingLayout,
    *,
    check_target: bool = True,
    routing_plan: RoutingPlan | None = None,
    write_report: bool = True,
    stop_event: object | None = None,
    imap_factory: ImapFactory = open_imap_connection,
) -> AccountValidationResult:
    """Confirm every staged message is present in target with exact content, flags, dates, and Gmail labels."""
    src_user, _ = config.effective_auth(account, role="source")
    tgt_user, _ = config.effective_auth(account, role="target")
    expected_src_sha = endpoint_state_digest(config.source, username=src_user)
    expected_tgt_sha = endpoint_state_digest(config.target, username=tgt_user)
    routing_digest = routing_plan.mapping_digest if routing_plan is not None else None

    missing: list[str] = []
    failed: list[str] = []
    warnings: list[str] = []
    struct_errs: list[StructuredError] = []
    checked = 0
    excluded = 0

    target_gmail_unverified = config.target.provider == "gmail" and not config.is_target_gmail_verified(account)
    if target_gmail_unverified:
        msg_tgv = f"Gmail target {account.target_email} requires target.verified_full_imap: true"
        return AccountValidationResult(
            source_email=account.source_email,
            target_email=account.target_email,
            ok=False,
            checked_messages=0,
            excluded_messages=0,
            missing=[],
            failed=[msg_tgv],
            warnings=[],
            structured_errors=[
                StructuredError(
                    code=ErrorCode.GMAIL_VISIBILITY_UNVERIFIED.value,
                    category="config",
                    message=msg_tgv,
                    path="target.verified_full_imap",
                    fix_hint="Confirm target Gmail IMAP visibility settings, then set target.verified_full_imap: true.",
                )
            ],
        )

    records, state, staged_issues = validate_account_staged_integrity(
        layout,
        account.source_email,
        expected_source_endpoint_sha256=expected_src_sha,
        expected_target_endpoint_sha256=expected_tgt_sha,
        expected_routing_plan_sha256=routing_digest,
        require_complete=True,
    )
    failed.extend(staged_issues)

    # Journal must have zero unresolved pending rows!
    committed: dict[str, Any] = {}
    try:
        j_entries, has_tail = load_journal(layout, account.source_email)
        if has_tail:
            failed.append("import.journal.jsonl has an unrepaired truncated trailing line")
        j_issues = journal_integrity_issues(
            j_entries,
            records,
            expected_target_endpoint_sha256=expected_tgt_sha,
            target_provider=config.target.provider,
            expected_routing_plan_sha256=routing_digest,
            allow_unresolved_pending=False,
        )
        failed.extend(j_issues)
        committed, _ = latest_journal_state(j_entries)
    except Exception as exc:
        failed.append(f"journal load failed: {exc}")

    if not check_target and not failed:
        # Offline validation: verify every non-excluded staged manifest record is committed in import.journal.jsonl!
        for rec in records:
            is_set = getattr(stop_event, "is_set", None)
            if callable(is_set) and is_set():
                raise OperationCancelledError("offline validation stopped before completion")
            dest = resolve_target_destination(config, rec, (), routing_plan=routing_plan)
            if dest.excluded:
                excluded += 1
                continue
            checked += 1
            if rec.canonical_id not in committed:
                missing.append(f"{rec.canonical_id} not committed in import.journal.jsonl")

    if check_target and not failed:
        gmail_target = config.target.provider == "gmail"
        acct_dir = layout.account_dir(account.source_email)

        def _validate_against_target() -> tuple[int, int, list[str], list[str], list[str]]:
            local_checked = 0
            local_excluded = 0
            local_missing: list[str] = []
            local_failed: list[str] = []
            local_warnings: list[str] = []
            with imap_factory(config, account, "target") as imap:
                target_mailboxes = list_selectable_mailboxes(imap)
                claimed_uids: set[tuple[str, int]] = set()
                claimed_gmids: set[str] = set()
                perm_cache: dict[str, set[str] | None] = {}

                # Group non-excluded records by (target_mailbox, content_sha256, rfc822_size) so
                # duplicate-content records match target copies via exact Hopcroft-Karp bipartite matching!
                buckets: dict[tuple[str, str, int], list[tuple[ManifestRecord, TargetDestinationPlan]]] = {}
                for rec in records:
                    is_set = getattr(stop_event, "is_set", None)
                    if callable(is_set) and is_set():
                        raise OperationCancelledError("validation stopped before completion")
                    dest = resolve_target_destination(config, rec, target_mailboxes, routing_plan=routing_plan)
                    if dest.excluded:
                        local_excluded += 1
                        continue
                    local_checked += 1
                    validate_staged_rel_path(rec.eml_path, "messages", acct_dir=acct_dir)
                    canon_mb = canonical_imap_mailbox_name(dest.mailbox)
                    bkey = (canon_mb, rec.content_sha256, rec.rfc822_size)
                    buckets.setdefault(bkey, []).append((rec, dest))

                for (target_mb, _sha, _sz), bucket in buckets.items():
                    is_set = getattr(stop_event, "is_set", None)
                    if callable(is_set) and is_set():
                        raise OperationCancelledError("validation stopped before completion")

                    first_rec = bucket[0][0]
                    raw_bytes = read_private_file_bytes(
                        acct_dir / first_rec.eml_path, label="staged payload", trusted_root=layout.root
                    )
                    matches = _search_target_matches(
                        imap,
                        target_mb,
                        raw_bytes,
                        first_rec.message_id_header,
                        gmail_target=gmail_target,
                        allow_all_fallback=False,
                        stop_event=stop_event,
                    )

                    def _unclaimed_matches(cands: Sequence[ParsedFetch], mb: str = target_mb) -> list[ParsedFetch]:
                        return [
                            m
                            for m in cands
                            if (
                                (m.gmail_msgid and m.gmail_msgid not in claimed_gmids)
                                if gmail_target
                                else (m.uid is not None and (mb, m.uid) not in claimed_uids)
                            )
                        ]

                    avail_matches = _unclaimed_matches(matches)
                    need_val_fallback = len(avail_matches) < len(bucket)
                    if not need_val_fallback and gmail_target:
                        pinned_gmids = {
                            committed[r.canonical_id].target_gmail_msgid
                            for r, _ in bucket
                            if r.canonical_id in committed and committed[r.canonical_id].target_gmail_msgid
                        }
                        avail_gmids = {m.gmail_msgid for m in avail_matches if m.gmail_msgid}
                        need_val_fallback = bool(pinned_gmids - avail_gmids)
                    elif not need_val_fallback and not gmail_target:
                        pinned_uids = {
                            committed[r.canonical_id].target_uid
                            for r, _ in bucket
                            if r.canonical_id in committed and committed[r.canonical_id].target_uid is not None
                        }
                        avail_uids = {m.uid for m in avail_matches if m.uid is not None}
                        need_val_fallback = bool(pinned_uids - avail_uids)

                    if need_val_fallback and first_rec.message_id_header:
                        matches = _search_target_matches(
                            imap,
                            target_mb,
                            raw_bytes,
                            first_rec.message_id_header,
                            gmail_target=gmail_target,
                            allow_all_fallback=True,
                            stop_event=stop_event,
                        )
                        avail_matches = _unclaimed_matches(matches)
                    if target_mb not in perm_cache:
                        # Probe writable PERMANENTFLAGS via SELECT once per mailbox (falling back to EXAMINE only
                        # if read-only) so validator and importer ALWAYS evaluate identical PERMANENTFLAGS!
                        pf = fetch_writable_permanent_flags(imap, target_mb)
                        if pf is None:
                            pf = get_permanent_flags(imap, readonly_selected=True)
                        perm_cache[target_mb] = pf

                    expected_flags_by_idx: dict[int, set[str]] = {}
                    adjacency: dict[int, list[int]] = {}
                    for idx, (rec, dest) in enumerate(bucket):
                        exp_str, unsupported = filter_flags_for_target(
                            rec.flags,
                            target_provider=config.target.provider,
                            permanent_flags=perm_cache[target_mb],
                        )
                        if unsupported:
                            local_failed.append(f"{rec.canonical_id}: unsupported flags {', '.join(unsupported)}")
                        exp_flags = {f.upper() for f in exp_str.split() if f}
                        expected_flags_by_idx[idx] = exp_flags

                        j_entry = committed.get(rec.canonical_id)
                        pinned_gmid = j_entry.target_gmail_msgid if (gmail_target and j_entry) else None
                        pinned_uid = j_entry.target_uid if (not gmail_target and j_entry) else None

                        compat_edges: list[int] = []
                        fallback_edges: list[int] = []
                        for m_idx, cand in enumerate(avail_matches):
                            if pinned_gmid and cand.gmail_msgid != pinned_gmid:
                                continue
                            if _candidate_mismatch_reasons(
                                rec,
                                dest,
                                exp_flags,
                                cand,
                                gmail_target=gmail_target,
                                target_mailboxes=target_mailboxes,
                            ):
                                continue
                            if pinned_uid is not None and cand.uid == pinned_uid:
                                compat_edges.insert(0, m_idx)
                            else:
                                fallback_edges.append(m_idx)
                        adjacency[idx] = [*compat_edges, *fallback_edges]

                    matched_map = maximum_bipartite_matching(adjacency, stop_event=stop_event)
                    used_right: set[int] = set(matched_map.values())

                    for idx, m_idx in matched_map.items():
                        rec, _dest = bucket[idx]
                        chosen = avail_matches[m_idx]
                        if gmail_target and chosen.gmail_msgid:
                            claimed_gmids.add(chosen.gmail_msgid)
                        elif chosen.uid is not None:
                            claimed_uids.add((target_mb, chosen.uid))
                        j_entry = committed.get(rec.canonical_id)
                        if rec.internaldate and chosen.internaldate and not internaldates_equal(chosen.internaldate, rec.internaldate):
                            if j_entry and j_entry.internaldate_provenance == EXISTING_REUSE_PROVENANCE:
                                local_warnings.append(
                                    f"{rec.canonical_id}: accepted existing-content-reuse date drift "
                                    f"(source={rec.internaldate!r}, target={chosen.internaldate!r})"
                                )
                            else:
                                local_warnings.append(
                                    f"{rec.canonical_id}: target INTERNALDATE differs "
                                    f"(source={rec.internaldate!r}, target={chosen.internaldate!r})"
                                )

                    # Diagnose any unmatched records in this bucket
                    for idx, (rec, dest) in enumerate(bucket):
                        if idx in matched_map:
                            continue
                        j_entry = committed.get(rec.canonical_id)
                        pinned_gmid = j_entry.target_gmail_msgid if (gmail_target and j_entry) else None
                        remaining_idx = [
                            m_idx for m_idx, cand in enumerate(avail_matches)
                            if m_idx not in used_right and (not pinned_gmid or cand.gmail_msgid == pinned_gmid)
                        ]
                        if not remaining_idx:
                            local_missing.append(f"{rec.canonical_id} missing in target mailbox {target_mb!r}")
                            continue
                        diag_idx = remaining_idx[0]
                        used_right.add(diag_idx)
                        diag_cand = avail_matches[diag_idx]
                        if gmail_target and diag_cand.gmail_msgid:
                            claimed_gmids.add(diag_cand.gmail_msgid)
                        elif diag_cand.uid is not None:
                            claimed_uids.add((target_mb, diag_cand.uid))
                        reasons = _candidate_mismatch_reasons(
                            rec,
                            dest,
                            expected_flags_by_idx[idx],
                            diag_cand,
                            gmail_target=gmail_target,
                            target_mailboxes=target_mailboxes,
                        )
                        local_failed.extend(reasons or [f"{rec.canonical_id}: incompatible target copy in {target_mb!r}"])
            return local_checked, local_excluded, local_missing, local_failed, local_warnings

        try:
            checked, excluded, local_missing, local_failed, local_warnings = with_retry(
                _validate_against_target,
                attempts=config.limits.retry_max_attempts,
                label=f"validate ({account.target_email})",
                stop_event=stop_event,
            )
            missing.extend(local_missing)
            failed.extend(local_failed)
            warnings.extend(local_warnings)
        except OperationCancelledError:
            raise
        except Exception as exc:
            se = error_to_structured(exc)
            val_err_msg = f"target validation error: {exc}"
            failed.append(val_err_msg)
            struct_errs.append(
                StructuredError(
                    code=se.code,
                    category=se.category,
                    message=f"{account.source_email}: failed: {val_err_msg}",
                    path=se.path,
                    retryable=se.retryable,
                    fix_hint=se.fix_hint,
                )
            )

    result = AccountValidationResult(
        source_email=account.source_email,
        target_email=account.target_email,
        ok=not missing and not failed,
        checked_messages=checked,
        excluded_messages=excluded,
        missing=missing,
        failed=failed,
        warnings=warnings,
        manifest_sha256=state.manifest_sha256 if state is not None else "",
        structured_errors=struct_errs,
    )
    # Never overwrite live target validation-report.json during --offline local-only checks!
    if write_report and check_target and layout.account_dir(account.source_email).exists():
        atomic_write_json(
            layout.validation_report_path(account.source_email),
            result.to_dict(),
            label="validation-report.json",
            trusted_root=layout.root,
        )
    return result


def persist_validation_reports(
    layout: StagingLayout,
    summary: ValidationSummary,
    *,
    extra_failures: Sequence[str] = (),
) -> None:
    """Persist per-account `validation-report.json` atomically, incorporating any post-IMAP Gmail/Workspace failures."""
    extra = [str(f) for f in extra_failures if str(f).strip()]
    for res in summary.accounts:
        if not layout.account_dir(res.source_email).exists():
            continue
        payload = res.to_dict()
        if extra:
            existing_failed = list(payload.get("failed") or [])
            for msg in extra:
                if msg not in existing_failed:
                    existing_failed.append(msg)
            payload["failed"] = existing_failed
            payload["ok"] = False
        atomic_write_json(
            layout.validation_report_path(res.source_email),
            payload,
            label="validation-report.json",
            trusted_root=layout.root,
        )


def validate_all(
    config: MigrationConfig,
    staging_dir: str | Any,
    *,
    check_target: bool = True,
    routing_plan: RoutingPlan | None = None,
    write_report: bool = True,
    max_workers: int = 4,
    stop_event: object | None = None,
    imap_factory: ImapFactory = open_imap_connection,
    hold_workflow_lock: bool = True,
) -> ValidationSummary:
    """Validate all configured accounts against their staged manifests and target mailboxes."""
    layout = StagingLayout(staging_dir)

    def _run() -> ValidationSummary:
        ok_pairs, err_pairs = run_parallel(
            "validate",
            config.accounts,
            lambda acct: validate_account(
                config,
                acct,
                layout,
                check_target=check_target,
                routing_plan=routing_plan,
                write_report=write_report,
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
            for item in res.missing:
                prefixed = f"{res.source_email}: missing: {item}"
                all_issues.append(prefixed)
                all_struct.append(
                    StructuredError(code=ErrorCode.VALIDATION_FAILED.value, category="validation", message=prefixed)
                )
            for item in res.failed:
                prefixed = f"{res.source_email}: failed: {item}"
                all_issues.append(prefixed)
                if prefixed not in seen_se_msgs and item not in seen_se_msgs:
                    all_struct.append(
                        StructuredError(code=ErrorCode.VALIDATION_FAILED.value, category="validation", message=prefixed)
                    )
        for acct, exc in err_pairs:
            msg = f"{acct.source_email}: {exc}"
            all_issues.append(msg)
            se = error_to_structured(exc)
            all_struct.append(se)
            results.append(
                AccountValidationResult(
                    acct.source_email, acct.target_email, False, 0, 0, [], [str(exc)], [], structured_errors=[se]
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
        return ValidationSummary(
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

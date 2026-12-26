"""O(N) incremental, resumable IMAP export engine.

Fixes verified v1 bugs:
- O(N) disk writes: writes each `.eml` + `metadata/*.json` once and appends incrementally
  (instead of O(N^2) rewriting every metadata file + manifest after every single message).
- Interrupted exports resume cleanly by verifying & reusing already-staged payloads even when
  `export-state.json` has `complete: false`.
- Stores actual `len(msg_bytes)` as `rfc822_size` (never poisoned by mismatched server `RFC822.SIZE`).
- Preserves pinned snapshots for committed/pending journal rows and verifies UIDVALIDITY/UID stability.
"""

from __future__ import annotations

import dataclasses
import hashlib
from collections.abc import Mapping, Sequence
from typing import Any

from mailmigrate.config.models import AccountConfig, MigrationConfig
from mailmigrate.content_binding import verify_content_binding
from mailmigrate.engine.importer import validate_existing_staging_bindings
from mailmigrate.errors import (
    ConfigError,
    ConnectivityError,
    ErrorCode,
    IntegrityGateError,
    OperationCancelledError,
    tag_exception_account,
)
from mailmigrate.executor import run_parallel
from mailmigrate.fs_safe import atomic_write_json, read_private_file_bytes
from mailmigrate.imap.codec import (
    MailboxInfo,
    ParsedFetch,
    extract_message_id_header,
    internaldates_equal,
    parse_batch_fetch_responses,
    parse_internaldate_utc,
)
from mailmigrate.imap.protocol import (
    ImapFactory,
    fetch_all_uids_and_uidvalidity,
    get_capabilities,
    imap_response_text,
    list_selectable_mailboxes,
    open_imap_connection,
)
from mailmigrate.imap.retry import RateLimiter, is_transient_imap_error, with_retry
from mailmigrate.routing.models import RoutingPlan
from mailmigrate.storage.journal import latest_journal_state, load_journal
from mailmigrate.storage.layout import (
    StagingLayout,
    endpoint_state_dict,
    endpoint_state_digest,
    invalidate_validation_report,
    is_same_mailbox_endpoint,
    workflow_lock,
)
from mailmigrate.storage.manifest import (
    ExportState,
    ManifestRecord,
    load_export_state,
    load_manifest_records_with_tail,
    prune_orphan_staged_artifacts,
    repair_manifest_tail,
    save_export_state,
    save_manifest_records,
    write_staged_message,
)

EXPORT_BATCH_SIZE = 50
MAX_BODY_BATCH_BYTES = 16 * 1024 * 1024  # Cap each batched BODY.PEEK[] fetch to 16 MiB (prevents RAM spikes!)


@dataclasses.dataclass
class AccountExportSummary:
    source_email: str
    target_email: str
    total_messages: int
    newly_exported: int
    reused_staged: int
    pinned_kept: int
    folders_scanned: int
    warnings: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "from": self.source_email,
            "to": self.target_email,
            "total_messages": self.total_messages,
            "newly_exported": self.newly_exported,
            "reused_staged": self.reused_staged,
            "pinned_kept": self.pinned_kept,
            "folders_scanned": self.folders_scanned,
            "warnings": list(self.warnings),
        }


def _stop_requested(stop_event: object | None) -> bool:
    is_set = getattr(stop_event, "is_set", None)
    return bool(callable(is_set) and is_set())


def _is_virtual_all_mailbox(mb: MailboxInfo) -> bool:
    attrs_l = {a.casefold() for a in mb.attributes}
    return bool(attrs_l & {"\\all", "\\allmail"})


def _is_virtual_all_or_flagged(mb: MailboxInfo) -> bool:
    attrs_l = {a.casefold() for a in mb.attributes}
    return bool(attrs_l & {"\\all", "\\allmail", "\\flagged"})


def _split_mailbox_segments(mb: MailboxInfo) -> list[str]:
    if mb.delimiter and mb.delimiter in mb.name:
        segs = [s for s in mb.name.split(mb.delimiter) if s]
        if segs:
            return segs
    return [mb.name]


def _pick_primary_mailbox(
    mailboxes: Sequence[str],
    *,
    gmail_labels: Sequence[str] = (),
    mailbox_attributes: Mapping[str, Sequence[str]] | None = None,
    source_provider: str = "",
) -> str:
    if any(m.upper() == "INBOX" for m in mailboxes) or any(lbl.casefold() == "\\inbox" for lbl in gmail_labels):
        return "INBOX"
    attrs_map = mailbox_attributes or {}
    verified_system_candidates: list[tuple[int, str]] = []
    name_system_candidates: list[tuple[int, str]] = []
    concrete_candidates: list[str] = []
    all_mail_candidates: list[str] = []
    marker_candidates: list[str] = []
    _all_mail_names = frozenset(
        {
            "all mail",
            "[gmail]/all mail",
            "[google mail]/all mail",
            "[googlemail]/all mail",
        }
    )
    _virtual_marker_names = frozenset(
        {
            "[gmail]/important",
            "[gmail]/starred",
            "[google mail]/important",
            "[google mail]/starred",
            "[googlemail]/important",
            "[googlemail]/starred",
        }
    )
    _gmail_prefix_system_rank: dict[str, int] = {
        "[gmail]/drafts": 0,
        "[google mail]/drafts": 0,
        "[googlemail]/drafts": 0,
        "[gmail]/trash": 1,
        "[gmail]/bin": 1,
        "[google mail]/trash": 1,
        "[google mail]/bin": 1,
        "[googlemail]/trash": 1,
        "[googlemail]/bin": 1,
        "[gmail]/spam": 2,
        "[google mail]/spam": 2,
        "[googlemail]/spam": 2,
        "[gmail]/sent mail": 3,
        "[google mail]/sent mail": 3,
        "[googlemail]/sent mail": 3,
    }
    _bare_system_rank: dict[str, int] = {
        "drafts": 0,
        "trash": 1,
        "deleted messages": 1,
        "deleted items": 1,
        "spam": 2,
        "junk": 2,
        "sent": 3,
        "sent mail": 3,
        "sent messages": 3,
        "sent items": 3,
    }
    is_gmail_src = source_provider.casefold() == "gmail"
    for candidate in mailboxes:
        attrs_l = {a.casefold() for a in attrs_map.get(candidate, ())}
        low = candidate.casefold()
        if (attrs_l & {"\\all", "\\allmail"}) or low in _all_mail_names:
            all_mail_candidates.append(candidate)
            continue
        if (attrs_l & {"\\important", "\\flagged"}) or low in _virtual_marker_names:
            marker_candidates.append(candidate)
            continue
        if attrs_l & {"\\drafts", "\\draft"}:
            verified_system_candidates.append((0, candidate))
            continue
        if "\\trash" in attrs_l:
            verified_system_candidates.append((1, candidate))
            continue
        if attrs_l & {"\\junk", "\\spam"}:
            verified_system_candidates.append((2, candidate))
            continue
        if "\\sent" in attrs_l:
            verified_system_candidates.append((3, candidate))
            continue
        if low in _gmail_prefix_system_rank:
            verified_system_candidates.append((_gmail_prefix_system_rank[low], candidate))
            continue
        if not is_gmail_src and low in _bare_system_rank:
            name_system_candidates.append((_bare_system_rank[low], candidate))
            continue
        concrete_candidates.append(candidate)
    if verified_system_candidates:
        verified_system_candidates.sort(key=lambda item: item[0])
        return verified_system_candidates[0][1]
    if name_system_candidates:
        name_system_candidates.sort(key=lambda item: item[0])
        return name_system_candidates[0][1]
    if concrete_candidates:
        return concrete_candidates[0]
    if all_mail_candidates:
        return all_mail_candidates[0]
    if marker_candidates:
        return marker_candidates[0]
    return mailboxes[0] if mailboxes else "INBOX"


def _can_reuse_prior_record(
    prior: ManifestRecord,
    row: ParsedFetch,
    *,
    uidvalidity: str,
    gmail_src: bool,
) -> bool:
    """Only reuse staged payload when server identity & live metadata match prior snapshot."""
    if not gmail_src and not uidvalidity:
        return False
    if row.internaldate and prior.internaldate and not internaldates_equal(row.internaldate, prior.internaldate):
        return False
    if row.rfc822_size is not None:
        expected_server_size = prior.server_rfc822_size if prior.server_rfc822_size is not None else prior.rfc822_size
        if row.rfc822_size != expected_server_size:
            return False
    return True


def _chunk_uids_by_bytes(uids: Sequence[int], meta_by_uid: Mapping[int, ParsedFetch]) -> list[list[int]]:
    """Split UIDs into batches bounded by BOTH `EXPORT_BATCH_SIZE` and `MAX_BODY_BATCH_BYTES`."""
    batches: list[list[int]] = []
    cur: list[int] = []
    cur_bytes = 0
    for uid in uids:
        sz = max(0, int(meta_by_uid[uid].rfc822_size or 0))
        if cur and (len(cur) >= EXPORT_BATCH_SIZE or cur_bytes + sz > MAX_BODY_BATCH_BYTES):
            batches.append(cur)
            cur = []
            cur_bytes = 0
        cur.append(uid)
        cur_bytes += sz
    if cur:
        batches.append(cur)
    return batches


def _canonical_id_for_fetch(
    provider: str,
    mailbox: str,
    uidvalidity: str,
    uid: int,
    parsed: ParsedFetch,
) -> str:
    if provider == "gmail" and parsed.gmail_msgid:
        return f"gmail-{parsed.gmail_msgid}"
    uv = uidvalidity or "0"
    return f"physical-{hashlib.sha256(f'{mailbox}:{uv}:{uid}'.encode()).hexdigest()[:24]}"


def _verify_reusable_staged(
    layout: StagingLayout,
    acct_email: str,
    rec: ManifestRecord,
    *,
    expected_binding_sha256: str | None = None,
) -> bool:
    acct_dir = layout.account_dir(acct_email)
    eml = acct_dir / rec.eml_path
    meta = acct_dir / rec.metadata_path
    if not eml.exists() or not meta.exists() or eml.is_symlink() or meta.is_symlink():
        return False
    try:
        raw = read_private_file_bytes(eml, label="staged payload", trusted_root=layout.root)
        if len(raw) != rec.rfc822_size or hashlib.sha256(raw).hexdigest() != rec.content_sha256:
            return False
        if expected_binding_sha256 is not None:
            if verify_content_binding(rec.to_dict(), kind="provider", required=True) is not None:
                return False
            if rec.content_binding_sha256 != expected_binding_sha256:
                return False
        return True
    except Exception:
        return False


def _select_source_scan_order(provider: str, mailboxes: Sequence[MailboxInfo]) -> list[MailboxInfo]:
    """Scan Gmail via \\All first (single-copy canonical), generic IMAP ordinary folders before virtual views."""
    filtered = [m for m in mailboxes if not (provider == "icloud" and m.name.casefold() == "vip")]
    if provider == "gmail":
        all_mbs = [m for m in filtered if any(a.casefold() in {"\\all", "\\allmail"} for a in m.attributes)]
        others = [m for m in filtered if m not in all_mbs]
        return [*all_mbs, *others]
    ordinary = [m for m in filtered if not _is_virtual_all_or_flagged(m)]
    virtual_all = [m for m in filtered if _is_virtual_all_mailbox(m)]
    virtual_flagged = [m for m in filtered if _is_virtual_all_or_flagged(m) and m not in virtual_all]
    return [*ordinary, *virtual_all, *virtual_flagged]


def export_account(
    config: MigrationConfig,
    account: AccountConfig,
    layout: StagingLayout,
    *,
    routing_plan: RoutingPlan | None = None,
    stop_event: object | None = None,
    imap_factory: ImapFactory = open_imap_connection,
    limiter: RateLimiter | None = None,
) -> AccountExportSummary:
    """Export one source account into `layout.account_dir(account.source_email)` in O(N) writes."""
    if config.source.provider == "gmail" and not config.is_source_gmail_verified(account):
        raise ConfigError(
            f"Refusing to export Gmail account {account.source_email} while verified_full_imap is false",
            code=ErrorCode.GMAIL_VISIBILITY_UNVERIFIED,
            fix_hint="Verify Gmail IMAP settings expose all labels with no folder-size limit, then set verified_full_imap: true.",
        )

    src_user, _ = config.effective_auth(account, role="source")
    tgt_user, _ = config.effective_auth(account, role="target")
    if is_same_mailbox_endpoint(config.source, src_user, config.target, tgt_user):
        hint = (
            "Legacy single-server configs only contain one server; run `mailmigrate config upgrade <config> -o migration.yaml` "
            "and set target.host to your destination server before exporting."
            if config.config_format == "legacy"
            else "Set target.host and/or accounts[].to to a distinct destination mailbox before exporting."
        )
        raise IntegrityGateError(
            f"Refusing self-migration export for {account.source_email}: source and target resolve to the same mailbox "
            f"({config.source.host} / {src_user})",
            code=ErrorCode.INTEGRITY_GATE_BLOCKED,
            fix_hint=hint,
        )
    src_ep_state = endpoint_state_dict(config.source, username=src_user)
    src_ep_sha = endpoint_state_digest(config.source, username=src_user)
    tgt_ep_state = endpoint_state_dict(config.target, username=tgt_user)
    tgt_ep_sha = endpoint_state_digest(config.target, username=tgt_user)
    routing_digest = routing_plan.mapping_digest if routing_plan is not None else None

    # Load prior staged records & journal pins (for resume + immutability of journaled records!)
    try:
        prior_state = load_export_state(layout, account.source_email)
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise IntegrityGateError(
            f"Corrupt export-state.json for {account.source_email}: {exc}",
            code=ErrorCode.INTEGRITY_GATE_BLOCKED,
            path=str(layout.export_state_path(account.source_email)),
            fix_hint="Inspect staging artifacts with `mailmigrate ai diagnose` or re-export into a fresh --dir.",
        ) from exc
    # CRITICAL: Fail closed if staging dir belongs to a different source, target, or routing plan!
    if routing_plan is None and not config.migration.routing.enabled:
        for stale_plan in (layout.routing_plan_path(), layout.gmail_plan_path()):
            if stale_plan.exists() or stale_plan.is_symlink():
                raise IntegrityGateError(
                    f"Staging directory contains frozen {stale_plan.name} from a routed run while "
                    "migration.routing is disabled; refusing to reuse staging directory",
                    code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    path=str(stale_plan),
                    fix_hint="Use a fresh --dir when switching between routed and non-routed configs.",
                )
    if not config.target.workspace_aliases.enabled:
        ws_stale = layout.workspace_alias_plan_path()
        if ws_stale.exists() or ws_stale.is_symlink():
            raise IntegrityGateError(
                "Staging directory contains frozen workspace-alias-plan.json while "
                "target.workspace_aliases is disabled; refusing to reuse staging directory",
                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                path=str(ws_stale),
                fix_hint="Use a fresh --dir when switching target.workspace_aliases on or off.",
            )
    if prior_state is not None:
        if not prior_state.source_endpoint_sha256 or prior_state.source_endpoint_sha256 != src_ep_sha:
            raise IntegrityGateError(
                f"Staging directory for {account.source_email} is unbound or bound to a different source endpoint; "
                "refusing to reuse or overwrite staged payloads",
                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                fix_hint="Use a fresh --dir for a different source server or account.",
            )
        if not prior_state.target_endpoint_sha256 or prior_state.target_endpoint_sha256 != tgt_ep_sha:
            raise IntegrityGateError(
                f"Staging directory for {account.source_email} is unbound or bound to a different target endpoint; "
                "refusing to reuse or overwrite staged payloads",
                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                fix_hint="Use a fresh --dir for a different target server or account.",
            )
        if prior_state.routing_plan_sha256 != routing_digest:
            raise IntegrityGateError(
                f"Staging directory for {account.source_email} is bound to a different routing plan "
                f"({prior_state.routing_plan_sha256 or 'none'} vs {routing_digest or 'none'}); "
                "refusing to reuse or overwrite staged payloads",
                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                fix_hint="Use a fresh --dir when enabling, disabling, or changing migration.routing.",
            )

    try:
        journal_entries, _ = load_journal(layout, account.source_email)
    except (ValueError, KeyError, TypeError) as exc:
        raise IntegrityGateError(
            f"Corrupt import.journal.jsonl for {account.source_email}: {exc}",
            code=ErrorCode.INTEGRITY_GATE_BLOCKED,
            path=str(layout.journal_path(account.source_email)),
            fix_hint="Inspect staging artifacts with `mailmigrate ai diagnose`; do not decommission the source server.",
        ) from exc
    for je in journal_entries:
        if not je.target_endpoint_sha256 or je.target_endpoint_sha256 != tgt_ep_sha:
            raise IntegrityGateError(
                f"Staging journal for {account.source_email} is unbound or bound to a different target endpoint; "
                "refusing to reuse or overwrite staging directory",
                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                fix_hint="Use a fresh --dir for a different target server or account.",
            )
        if je.routing_plan_sha256 != routing_digest:
            raise IntegrityGateError(
                f"Staging journal for {account.source_email} is bound to a different routing plan; "
                "refusing to reuse or overwrite staging directory",
                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                fix_hint="Use a fresh --dir when enabling, disabling, or changing migration.routing.",
            )
    committed_j, pending_j = latest_journal_state(journal_entries)
    pinned_journal_by_id = {**pending_j, **committed_j}
    pinned_ids = set(pinned_journal_by_id)

    # Carry forward prior UIDVALIDITY across interrupted re-exports so UIDVALIDITY rotations cannot slip past!
    known_uidvalidity: dict[str, str] = (
        dict(prior_state.scanned_uidvalidity_by_mailbox) if prior_state is not None else {}
    )

    prior_records_by_id: dict[str, ManifestRecord] = {}
    try:
        prior_list, manifest_has_tail = load_manifest_records_with_tail(
            layout, account.source_email, tolerate_truncated_tail=True
        )
        if manifest_has_tail:
            # Atomically strip any crash-truncated trailing line BEFORE appending new JSONL lines!
            repair_manifest_tail(layout, account.source_email, prior_list)
        for rec in prior_list:
            prior_records_by_id[rec.canonical_id] = rec
    except (ValueError, KeyError, TypeError) as exc:
        if pinned_ids:
            raise IntegrityGateError(
                f"Cannot resume export for {account.source_email}: manifest.jsonl is corrupt while "
                f"{len(pinned_ids)} journaled record(s) are pinned: {exc}",
                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                fix_hint="Inspect staging integrity with `mailmigrate audit` or start in a fresh --dir.",
            ) from exc
        invalidate_validation_report(layout, account.source_email)
        repair_manifest_tail(layout, account.source_email, [])
        prior_records_by_id = {}

    # Per-attempt containers (explicitly reset inside `_run_scan` on every retry attempt!)
    warnings: list[str] = []
    scanned_uidvalidity: dict[str, str] = {}
    active_records: dict[str, ManifestRecord] = {}
    newly_exported = 0
    reused_staged = 0
    pinned_kept = 0

    def _try_fold_virtual_copy(
        mb: MailboxInfo,
        mb_segments: list[str],
        mb_attrs: list[str],
        size: int,
        sha: str,
        dt_key: str,
        copy_flags: Sequence[str],
        *,
        claimed_cids_for_mb: set[str],
        is_flagged_view: bool,
    ) -> bool:
        """Fold one virtual-folder copy 1-to-1 into an unclaimed eligible active record (preserving multiplicity & \\Flagged)."""
        copy_flag_set = {f.casefold() for f in copy_flags if f}
        require_flagged = is_flagged_view or ("\\flagged" in copy_flag_set)
        candidates: list[tuple[int, ManifestRecord]] = []
        for candidate in active_records.values():
            if candidate.canonical_id in claimed_cids_for_mb:
                continue
            if (
                candidate.rfc822_size != size
                or candidate.content_sha256 != sha
                or str(parse_internaldate_utc(candidate.internaldate) or "") != dt_key
            ):
                continue
            cand_flag_set = {f.casefold() for f in candidate.flags.split() if f}
            if is_flagged_view and "\\flagged" not in cand_flag_set:
                continue
            if not is_flagged_view and require_flagged and "\\flagged" not in cand_flag_set:
                continue
            # Prefer exact flag-set match first, then non-pinned records
            rank = (0 if cand_flag_set == copy_flag_set else 1) * 2 + (1 if candidate.canonical_id in pinned_ids else 0)
            candidates.append((rank, candidate))
        if not candidates:
            return False
        candidates.sort(key=lambda item: item[0])
        chosen = candidates[0][1]
        claimed_cids_for_mb.add(chosen.canonical_id)
        # NEVER mutate a journal-pinned record's content_binding_sha256!
        if chosen.canonical_id not in pinned_ids:
            if mb.name not in chosen.source_mailboxes:
                chosen.source_mailboxes.append(mb.name)
            chosen.source_mailbox_paths[mb.name] = mb_segments
            chosen.source_mailbox_attributes[mb.name] = mb_attrs
        return True

    rate_limiter = limiter or RateLimiter(config.limits.max_bytes_per_second)

    def _run_scan() -> int:
        nonlocal newly_exported, reused_staged, pinned_kept
        warnings.clear()
        scanned_uidvalidity.clear()
        active_records.clear()
        newly_exported = 0
        reused_staged = 0
        pinned_kept = 0
        with imap_factory(config, account, "source") as imap:
            caps = get_capabilities(imap)
            mailboxes = list_selectable_mailboxes(imap)
            gmail_src = config.source.provider == "gmail"
            if gmail_src:
                if "X-GM-EXT-1" not in caps:
                    raise IntegrityGateError(
                        f"Gmail source {account.source_email} missing X-GM-EXT-1 capability",
                        code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    )
                if not any(any(a.casefold() in {"\\all", "\\allmail"} for a in m.attributes) for m in mailboxes):
                    raise IntegrityGateError(
                        f"Gmail source {account.source_email} missing selectable \\All (All Mail) folder",
                        code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    )

            scan_order = _select_source_scan_order(config.source.provider, mailboxes)
            # Invalidate any stale validation-report.json before mutating export-state.json to complete=False!
            invalidate_validation_report(layout, account.source_email)
            # Mark in-progress state while PRESERVING known UIDVALIDITY map across interrupted re-exports!
            save_export_state(
                layout,
                account.source_email,
                ExportState(
                    complete=False,
                    source_account=account.source_email,
                    target_account=account.target_email,
                    source_endpoint=src_ep_state,
                    source_endpoint_sha256=src_ep_sha,
                    target_endpoint=tgt_ep_state,
                    target_endpoint_sha256=tgt_ep_sha,
                    manifest_sha256="",
                    canonical_messages=0,
                    scanned_uidvalidity_by_mailbox=dict(known_uidvalidity),
                    routing_plan_sha256=routing_digest,
                ),
            )

            for mb in scan_order:
                if _stop_requested(stop_event):
                    raise OperationCancelledError(f"export cancelled for {account.source_email}")
                uids_before, uv_before = fetch_all_uids_and_uidvalidity(imap, mb.name)
                prev_uv = known_uidvalidity.get(mb.name, "")
                if prev_uv and uv_before and prev_uv != uv_before:
                    raise IntegrityGateError(
                        f"{account.source_email}/{mb.name}: UIDVALIDITY changed "
                        f"({prev_uv} -> {uv_before}); "
                        "use a fresh staging directory to avoid inconsistent snapshots",
                        code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    )
                scanned_uidvalidity[mb.name] = uv_before
                if uv_before:
                    known_uidvalidity[mb.name] = uv_before
                is_virtual = (not gmail_src) and _is_virtual_all_or_flagged(mb)
                is_flagged_view = is_virtual and not _is_virtual_all_mailbox(mb)
                claimed_cids_for_mb: set[str] = set()
                mb_segments = _split_mailbox_segments(mb)
                mb_attrs = list(mb.attributes)

                meta_items = "(UID RFC822.SIZE FLAGS INTERNALDATE X-GM-MSGID X-GM-LABELS)" if gmail_src else "(UID RFC822.SIZE FLAGS INTERNALDATE)"
                body_items = "(UID RFC822.SIZE FLAGS INTERNALDATE X-GM-MSGID X-GM-LABELS BODY.PEEK[])" if gmail_src else "(UID RFC822.SIZE FLAGS INTERNALDATE BODY.PEEK[])"

                for start in range(0, len(uids_before), EXPORT_BATCH_SIZE):
                    if _stop_requested(stop_event):
                        raise OperationCancelledError(f"export cancelled for {account.source_email}")
                    chunk = uids_before[start : start + EXPORT_BATCH_SIZE]
                    uid_set = ",".join(str(u) for u in chunk)

                    # Fast metadata batch first to identify already-staged / pinned / already-seen Gmail IDs
                    status, meta_data = imap.uid("fetch", uid_set, meta_items)
                    if status != "OK":
                        detail = imap_response_text(meta_data)
                        msg_m = f"UID FETCH metadata failed in {mb.name!r}: {status} {detail}".strip()
                        raise ConnectivityError(
                            msg_m,
                            code=ErrorCode.IMAP_OPERATION_FAILED,
                            retryable=is_transient_imap_error(RuntimeError(msg_m)),
                        )
                    meta_rows = parse_batch_fetch_responses(meta_data or [])
                    meta_by_uid: dict[int, ParsedFetch] = {}
                    for row in meta_rows:
                        if row.uid is not None:
                            meta_by_uid[row.uid] = row
                    missing_meta_uids = [u for u in chunk if u not in meta_by_uid]
                    if missing_meta_uids:
                        raise ConnectivityError(
                            f"UID FETCH metadata in {mb.name!r} omitted UID(s): {missing_meta_uids[:10]}",
                            code=ErrorCode.IMAP_OPERATION_FAILED,
                            retryable=False,
                        )
                    uids_need_body: list[int] = []

                    for uid in chunk:
                        row = meta_by_uid[uid]
                        cid = _canonical_id_for_fetch(config.source.provider, mb.name, uv_before, uid, row)

                        # Gmail multi-folder membership folding (already exported from \All or earlier folder)
                        if cid in active_records:
                            existing_rec = active_records[cid]
                            if cid in pinned_ids:
                                continue
                            if mb.name not in existing_rec.source_mailboxes:
                                existing_rec.source_mailboxes.append(mb.name)
                            existing_rec.source_mailbox_paths[mb.name] = mb_segments
                            existing_rec.source_mailbox_attributes[mb.name] = mb_attrs
                            for lbl in row.gmail_labels:
                                if lbl not in existing_rec.gmail_labels:
                                    existing_rec.gmail_labels.append(lbl)
                            existing_rec.primary_mailbox = _pick_primary_mailbox(
                                existing_rec.source_mailboxes,
                                gmail_labels=existing_rec.gmail_labels,
                                mailbox_attributes=existing_rec.source_mailbox_attributes,
                                source_provider=config.source.provider,
                            )
                            continue

                        # Check if pinned by journal (immutable!) or reusable from prior/interrupted export
                        prior = prior_records_by_id.get(cid)
                        if cid in pinned_ids:
                            expected_bind = pinned_journal_by_id[cid].content_binding_sha256
                            if prior is None or not _verify_reusable_staged(
                                layout, account.source_email, prior, expected_binding_sha256=expected_bind
                            ):
                                raise IntegrityGateError(
                                    f"Refusing re-export for {account.source_email}: journal-pinned record {cid} "
                                    "is missing or corrupt on disk; restore the staging directory or start fresh "
                                    "with a new --dir",
                                    code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                                )
                            # Keep pinned snapshot immutable; record drift warning if flags changed
                            flag_str = " ".join(sorted(row.flags))
                            if flag_str != prior.flags:
                                kind = "committed-source-drift" if cid in committed_j else "pending-source-drift"
                                warnings.append(f"{kind}: {cid} flags changed on source; keeping pinned staged copy")
                            active_records[cid] = prior
                            claimed_cids_for_mb.add(cid)
                            pinned_kept += 1
                            continue

                        if (
                            prior is not None
                            and _verify_reusable_staged(layout, account.source_email, prior)
                            and _can_reuse_prior_record(prior, row, uidvalidity=uv_before, gmail_src=gmail_src)
                        ):
                            dt_key = str(parse_internaldate_utc(row.internaldate or prior.internaldate) or "")
                            # On non-Gmail virtual folders, fold 1-to-1 into an unclaimed eligible record!
                            if is_virtual and _try_fold_virtual_copy(
                                mb,
                                mb_segments,
                                mb_attrs,
                                prior.rfc822_size,
                                prior.content_sha256,
                                dt_key,
                                row.flags,
                                claimed_cids_for_mb=claimed_cids_for_mb,
                                is_flagged_view=is_flagged_view,
                            ):
                                continue
                            # Safe resume reuse: keep verified .eml payload, rebuild live metadata cleanly!
                            refreshed_attrs = {mb.name: mb_attrs}
                            refreshed = ManifestRecord(
                                canonical_id=prior.canonical_id,
                                source_provider=config.source.provider,
                                source_account=account.source_email,
                                target_account=account.target_email,
                                content_sha256=prior.content_sha256,
                                rfc822_size=prior.rfc822_size,
                                flags=" ".join(sorted(row.flags)),
                                internaldate=row.internaldate or prior.internaldate,
                                message_id_header=prior.message_id_header,
                                primary_mailbox=_pick_primary_mailbox(
                                    [mb.name],
                                    gmail_labels=row.gmail_labels,
                                    mailbox_attributes=refreshed_attrs,
                                    source_provider=config.source.provider,
                                ),
                                source_mailboxes=[mb.name],
                                gmail_labels=list(row.gmail_labels),
                                source_mailbox_paths={mb.name: mb_segments},
                                source_mailbox_attributes=refreshed_attrs,
                                eml_path=prior.eml_path,
                                metadata_path=prior.metadata_path,
                                source_gmail_msgid=row.gmail_msgid or prior.source_gmail_msgid,
                                server_rfc822_size=row.rfc822_size if row.rfc822_size is not None else prior.server_rfc822_size,
                            )
                            refreshed.recompute_binding()
                            active_records[cid] = refreshed
                            claimed_cids_for_mb.add(cid)
                            reused_staged += 1
                            continue

                        uids_need_body.append(uid)

                    if not uids_need_body:
                        continue

                    # Fetch missing message bodies in byte-bounded batches (respecting RAM cap, throttle & stop_event!)
                    for body_chunk in _chunk_uids_by_bytes(uids_need_body, meta_by_uid):
                        if _stop_requested(stop_event):
                            raise OperationCancelledError(f"export cancelled for {account.source_email}")
                        body_uid_set = ",".join(str(u) for u in body_chunk)
                        status, body_data = imap.uid("fetch", body_uid_set, body_items)
                        if status != "OK":
                            detail = imap_response_text(body_data)
                            msg_b = f"UID FETCH body failed in {mb.name!r}: {status} {detail}".strip()
                            raise ConnectivityError(
                                msg_b,
                                code=ErrorCode.IMAP_OPERATION_FAILED,
                                retryable=is_transient_imap_error(RuntimeError(msg_b)),
                            )
                        fetched_rows = parse_batch_fetch_responses(body_data or [])
                        fetched_by_uid: dict[int, ParsedFetch] = {}
                        for frow in fetched_rows:
                            if frow.uid is not None and frow.message_bytes is not None:
                                fetched_by_uid[frow.uid] = frow
                        missing_body_uids = [u for u in body_chunk if u not in fetched_by_uid]
                        if missing_body_uids:
                            raise ConnectivityError(
                                f"UID FETCH body in {mb.name!r} omitted payload for UID(s): {missing_body_uids[:10]}",
                                code=ErrorCode.IMAP_OPERATION_FAILED,
                                retryable=False,
                            )
                        for uid in body_chunk:
                            frow = fetched_by_uid[uid]
                            assert frow.message_bytes is not None
                            raw_bytes = frow.message_bytes
                            rate_limiter.wait_for(len(raw_bytes), stop_event=stop_event, label=f"export {account.source_email}")
                            actual_size = len(raw_bytes)
                            actual_sha = hashlib.sha256(raw_bytes).hexdigest()
                            dt_key = str(parse_internaldate_utc(frow.internaldate) or "")

                            # Non-Gmail virtual folder (\All / \Flagged): fold 1-to-1 into unclaimed eligible record!
                            if is_virtual and _try_fold_virtual_copy(
                                mb,
                                mb_segments,
                                mb_attrs,
                                actual_size,
                                actual_sha,
                                dt_key,
                                frow.flags,
                                claimed_cids_for_mb=claimed_cids_for_mb,
                                is_flagged_view=is_flagged_view,
                            ):
                                continue

                            cid = _canonical_id_for_fetch(config.source.provider, mb.name, uv_before, uid, frow)

                            rec_attrs = {mb.name: mb_attrs}
                            rec = ManifestRecord(
                                canonical_id=cid,
                                source_provider=config.source.provider,
                                source_account=account.source_email,
                                target_account=account.target_email,
                                content_sha256=actual_sha,
                                rfc822_size=actual_size,
                                flags=" ".join(sorted(frow.flags)),
                                internaldate=frow.internaldate,
                                message_id_header=extract_message_id_header(raw_bytes),
                                primary_mailbox=_pick_primary_mailbox(
                                    [mb.name],
                                    gmail_labels=frow.gmail_labels,
                                    mailbox_attributes=rec_attrs,
                                    source_provider=config.source.provider,
                                ),
                                source_mailboxes=[mb.name],
                                gmail_labels=list(frow.gmail_labels),
                                source_mailbox_paths={mb.name: mb_segments},
                                source_mailbox_attributes=rec_attrs,
                                eml_path="",
                                metadata_path="",
                                source_gmail_msgid=frow.gmail_msgid,
                                server_rfc822_size=frow.rfc822_size,
                            )
                            write_staged_message(layout, account.source_email, rec, raw_bytes, append_manifest=True)
                            active_records[cid] = rec
                            claimed_cids_for_mb.add(cid)
                            prior_records_by_id[cid] = rec
                            newly_exported += 1

                # Post-folder source-stability check
                uids_after, uv_after = fetch_all_uids_and_uidvalidity(imap, mb.name)
                if uv_before and uv_after and uv_before != uv_after:
                    raise IntegrityGateError(
                        f"{account.source_email}/{mb.name}: UIDVALIDITY changed mid-export ({uv_before} -> {uv_after})",
                        code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    )
                if set(uids_before) != set(uids_after):
                    raise IntegrityGateError(
                        f"{account.source_email}/{mb.name}: mailbox changed mid-export "
                        f"(UIDs before={len(uids_before)}, after={len(uids_after)}); rerun export",
                        code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    )

            return len(scan_order)

    folders_scanned = with_retry(
        _run_scan,
        attempts=config.limits.retry_max_attempts,
        label=f"export {account.source_email}",
        stop_event=stop_event,
    )

    # Keep any journal-pinned record even if it was deleted on the source server since the previous export,
    # and fail closed if ANY journal-pinned record is missing or corrupt before overwriting manifest / pruning orphans!
    for pid in sorted(pinned_ids):
        if pid not in active_records:
            prior = prior_records_by_id.get(pid)
            expected_bind = pinned_journal_by_id[pid].content_binding_sha256
            if prior is None or not _verify_reusable_staged(
                layout, account.source_email, prior, expected_binding_sha256=expected_bind
            ):
                raise IntegrityGateError(
                    f"Refusing export commit for {account.source_email}: journal-pinned record {pid} is missing "
                    "or corrupt in staging directory",
                    code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                )
            active_records[pid] = prior
            pinned_kept += 1
            warnings.append(f"pinned-source-deleted: {pid} no longer on source; preserved pinned staged copy")

    ordered_records = sorted(active_records.values(), key=lambda r: r.canonical_id)
    manifest_sha = save_manifest_records(layout, account.source_email, ordered_records)

    final_state = ExportState(
        complete=True,
        source_account=account.source_email,
        target_account=account.target_email,
        source_endpoint=src_ep_state,
        source_endpoint_sha256=src_ep_sha,
        target_endpoint=tgt_ep_state,
        target_endpoint_sha256=tgt_ep_sha,
        manifest_sha256=manifest_sha,
        canonical_messages=len(ordered_records),
        scanned_uidvalidity_by_mailbox=scanned_uidvalidity,
        routing_plan_sha256=routing_digest,
        warnings=warnings,
    )
    save_export_state(layout, account.source_email, final_state)
    if prior_state is None or prior_state.manifest_sha256 != manifest_sha:
        invalidate_validation_report(layout, account.source_email)
    prune_orphan_staged_artifacts(layout, account.source_email, ordered_records)

    summary = AccountExportSummary(
        source_email=account.source_email,
        target_email=account.target_email,
        total_messages=len(ordered_records),
        newly_exported=newly_exported,
        reused_staged=reused_staged,
        pinned_kept=pinned_kept,
        folders_scanned=folders_scanned,
        warnings=warnings,
    )
    atomic_write_json(
        layout.source_summary_path(account.source_email),
        summary.to_dict(),
        label="source-summary.json",
        trusted_root=layout.root,
    )
    return summary


def export_all(
    config: MigrationConfig,
    staging_dir: str | Any,
    *,
    routing_plan: RoutingPlan | None = None,
    max_workers: int = 4,
    ignore_errors: bool = False,
    stop_event: object | None = None,
    imap_factory: ImapFactory = open_imap_connection,
    hold_workflow_lock: bool = True,
) -> tuple[list[AccountExportSummary], list[tuple[AccountConfig, BaseException]]]:
    """Export all configured accounts concurrently into `staging_dir`."""
    layout = StagingLayout(staging_dir)
    shared_limiter = RateLimiter(config.limits.max_bytes_per_second)

    def _export_one(acct: AccountConfig) -> AccountExportSummary:
        try:
            return export_account(
                config,
                acct,
                layout,
                routing_plan=routing_plan,
                stop_event=stop_event,
                imap_factory=imap_factory,
                limiter=shared_limiter,
            )
        except BaseException as exc:
            tag_exception_account(exc, acct.label, acct.source_email)
            raise

    def _run() -> tuple[list[AccountExportSummary], list[tuple[AccountConfig, BaseException]]]:
        validate_existing_staging_bindings(config, layout, routing_plan=routing_plan)
        ok_pairs, err_pairs = run_parallel(
            "export",
            config.accounts,
            _export_one,
            max_workers=max_workers,
            stop_on_error=not ignore_errors,
            stop_event=stop_event,
        )
        return [res for _, res in ok_pairs], err_pairs

    if hold_workflow_lock:
        with workflow_lock(layout.root, stop_event=stop_event):
            return _run()
    return _run()

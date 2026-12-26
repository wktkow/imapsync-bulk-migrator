"""Crash-safe, streaming, journaled IMAP import engine.

Fixes verified v1 bugs:
- Streams `.eml` payloads from disk one message at a time (zero OOM RAM buffering!).
- Shared `filter_flags_for_target` used identically by import AND validate (fixes Gmail custom-keyword bug!).
- Consistent empty source `INTERNALDATE` handling across APPEND, confirmation, and pending recovery
  (fixes stranded-pending bug!).
- Uses special-use `\\Important` detection for Gmail instead of hardcoded English `[Gmail]/Important`.
- Acquires global per-target lock across staging directories AND serializes accounts in the same merge group.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import imaplib
import os
import re
import ssl
import time
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from typing import Any, TypeVar

from mailmigrate.config.models import AccountConfig, MigrationConfig
from mailmigrate.email_utils import canonical_imap_mailbox_name
from mailmigrate.errors import (
    ConfigError,
    ConnectivityError,
    ErrorCode,
    IntegrityGateError,
    OperationCancelledError,
    SecurityError,
    tag_exception_account,
)
from mailmigrate.executor import HasLabel, run_parallel
from mailmigrate.fs_safe import assert_no_symlink, read_private_file_bytes
from mailmigrate.imap.codec import (
    MailboxInfo,
    ParsedFetch,
    encode_imap_utf7,
    imap_wire_bytes,
    internaldate_for_append,
    internaldates_equal,
    is_valid_gmail_msgid,
    parse_batch_fetch_responses,
    parse_internaldate_utc,
    parse_uidvalidity,
    quote_imap_search_value,
    quote_mailbox_name,
)
from mailmigrate.imap.matching import _profiles_compatible, require_gmail_allocations_compatible
from mailmigrate.imap.protocol import (
    ImapFactory,
    ImapSession,
    ensure_mailbox_exists,
    fetch_all_uids_and_uidvalidity,
    fetch_gmail_unique_msgids_and_bytes,
    fetch_writable_permanent_flags,
    get_capabilities,
    list_selectable_mailboxes,
    open_imap_connection,
)
from mailmigrate.imap.protocol import (
    imap_response_text as _imap_resp_text,
)
from mailmigrate.imap.retry import RateLimiter, is_transient_imap_error, with_retry
from mailmigrate.integrations.gmail_provisioning import gmail_api_required
from mailmigrate.routing.models import (
    CUSTOM_LABEL,
    GMAIL_SYSTEM,
    RESERVED_GMAIL_NAMES,
    RoutingDestination,
    RoutingPlan,
    gmail_incompatible_system_roles,
)
from mailmigrate.storage.journal import (
    EXISTING_REUSE_PROVENANCE,
    JournalEntry,
    append_journal_entry,
    journal_integrity_issues,
    latest_journal_state,
    load_journal,
    repair_journal_tail,
)
from mailmigrate.storage.layout import (
    StagingLayout,
    clear_reset_state,
    endpoint_state_dict,
    endpoint_state_digest,
    global_reset_state_path,
    global_target_lock,
    invalidate_validation_report,
    is_same_mailbox_endpoint,
    load_reset_state,
    save_reset_state,
    target_coordination_id,
    workflow_lock,
)
from mailmigrate.storage.manifest import (
    ManifestRecord,
    load_export_state,
    load_manifest_records,
    validate_account_staged_integrity,
    validate_staged_rel_path,
)

_T = TypeVar("_T")
_STANDARD_IMAP_FLAGS = frozenset({"\\SEEN", "\\ANSWERED", "\\FLAGGED", "\\DELETED", "\\DRAFT"})
_GMAIL_SYSTEM_TO_ATTR: dict[str, str] = {
    "sent": "\\sent",
    "drafts": "\\drafts",
    "trash": "\\trash",
    "spam": "\\junk",
    "all": "\\all",
    "important": "\\important",
    "starred": "\\flagged",
}
_GMAIL_DEFAULT_SYSTEM_MAILBOX: dict[str, str] = {
    "inbox": "INBOX",
    "sent": "[Gmail]/Sent Mail",
    "drafts": "[Gmail]/Drafts",
    "trash": "[Gmail]/Trash",
    "spam": "[Gmail]/Spam",
    "all": "[Gmail]/All Mail",
    "important": "[Gmail]/Important",
    "starred": "[Gmail]/Starred",
}
_GMAIL_SYSTEM_LABEL_SKIP = frozenset(
    {
        "\\inbox",
        "\\sent",
        "\\draft",
        "\\drafts",
        "\\trash",
        "\\junk",
        "\\spam",
        "\\all",
        "\\allmail",
        "\\important",
        "\\starred",
        "\\flagged",
        "starred",
        "important",
        "[gmail]/sent mail",
        "[gmail]/drafts",
        "[gmail]/trash",
        "[gmail]/bin",
        "[gmail]/spam",
        "[gmail]/all mail",
        "[gmail]/important",
        "[gmail]/starred",
        "[google mail]/sent mail",
        "[google mail]/drafts",
        "[google mail]/trash",
        "[google mail]/bin",
        "[google mail]/spam",
        "[google mail]/all mail",
        "[google mail]/important",
        "[google mail]/starred",
        "[googlemail]/sent mail",
        "[googlemail]/drafts",
        "[googlemail]/trash",
        "[googlemail]/bin",
        "[googlemail]/spam",
        "[googlemail]/all mail",
        "[googlemail]/important",
        "[googlemail]/starred",
    }
)


@dataclasses.dataclass
class TargetDestinationPlan:
    mailbox: str
    custom_labels: tuple[str, ...]
    system_roles: tuple[str, ...]
    excluded: bool = False


@dataclasses.dataclass
class AccountImportSummary:
    source_email: str
    target_email: str
    appended: int
    reused_existing: int
    skipped_committed: int
    excluded: int
    recovered_pending: int
    warnings: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "from": self.source_email,
            "to": self.target_email,
            "appended": self.appended,
            "reused_existing": self.reused_existing,
            "skipped_committed": self.skipped_committed,
            "excluded": self.excluded,
            "recovered_pending": self.recovered_pending,
            "warnings": list(self.warnings),
        }


def _stop_requested(stop_event: object | None) -> bool:
    is_set = getattr(stop_event, "is_set", None)
    return bool(callable(is_set) and is_set())


def filter_flags_for_target(
    raw_flags: str,
    *,
    target_provider: str,
    permanent_flags: set[str] | None = None,
) -> tuple[str, list[str]]:
    """Return `(normalized_flag_string, unsupported_tokens)` consistently for BOTH import & validate!

    Fixes v1 bug where Gmail custom keywords like `$Forwarded` passed import (`\\*` in PERMANENTFLAGS)
    but always failed validation (`permanent_flags=None`).
    """
    tokens = [t.strip() for t in raw_flags.split() if t.strip()]
    kept: list[str] = []
    unsupported: list[str] = []
    perm_upper = {f.upper() for f in permanent_flags} if permanent_flags is not None else None
    allows_custom_kw = perm_upper is None or "\\*" in perm_upper

    for tok in tokens:
        up = tok.upper()
        if up == "\\RECENT":
            continue
        # Gmail never preserves \Deleted on APPEND
        if target_provider == "gmail" and up == "\\DELETED":
            continue
        if up in _STANDARD_IMAP_FLAGS:
            if perm_upper is None or up in perm_upper or "\\*" in perm_upper:
                kept.append(tok)
            continue
        # Custom IMAP keyword (e.g. $Forwarded, $MDNSent)
        if tok.startswith("\\"):
            # Unknown backslash system flag — drop safely if not advertised
            if perm_upper is not None and up in perm_upper:
                kept.append(tok)
            continue
        if allows_custom_kw or (perm_upper is not None and up in perm_upper):
            kept.append(tok)
        else:
            unsupported.append(tok)

    return " ".join(sorted(dict.fromkeys(kept))), unsupported


def find_gmail_system_mailbox(role: str, target_mailboxes: Sequence[MailboxInfo]) -> str:
    """Resolve Gmail system role (`sent`, `all`, `important`, etc.) using SPECIAL-USE attributes first."""
    role_l = role.lower()
    if role_l == "inbox":
        return "INBOX"
    attr = _GMAIL_SYSTEM_TO_ATTR.get(role_l)
    if attr:
        for mb in target_mailboxes:
            if any(a.casefold() == attr for a in mb.attributes):
                return mb.name
    return _GMAIL_DEFAULT_SYSTEM_MAILBOX.get(role_l, "INBOX")


def _gmail_system_role_for_mailbox(
    mailbox: str,
    target_mailboxes: Sequence[MailboxInfo],
) -> str | None:
    """Identify the Gmail system role (`inbox`, `sent`, `drafts`, `trash`, `spam`, `all`, `important`, `starred`) of a mailbox."""
    if mailbox.upper() == "INBOX":
        return "inbox"
    for mb in target_mailboxes:
        if mb.name == mailbox:
            attrs_l = {a.casefold() for a in mb.attributes}
            if "\\sent" in attrs_l:
                return "sent"
            if attrs_l & {"\\drafts", "\\draft"}:
                return "drafts"
            if "\\trash" in attrs_l:
                return "trash"
            if attrs_l & {"\\junk", "\\spam"}:
                return "spam"
            if attrs_l & {"\\all", "\\allmail"}:
                return "all"
            if "\\important" in attrs_l:
                return "important"
            if "\\flagged" in attrs_l:
                return "starred"
    low = mailbox.casefold()
    if low.startswith(("[gmail]/", "[google mail]/", "[googlemail]/")):
        suffix = low.split("/", 1)[1]
        return {
            "sent mail": "sent",
            "drafts": "drafts",
            "trash": "trash",
            "bin": "trash",
            "spam": "spam",
            "all mail": "all",
            "important": "important",
            "starred": "starred",
        }.get(suffix)
    return None


def resolve_target_destination(
    config: MigrationConfig,
    record: ManifestRecord,
    target_mailboxes: Sequence[MailboxInfo],
    *,
    routing_plan: RoutingPlan | None = None,
) -> TargetDestinationPlan:
    """Compute target IMAP mailbox, Gmail custom labels, and Gmail system roles for a staged record."""
    if routing_plan is not None:
        if routing_plan.target_provider != config.target.provider:
            raise IntegrityGateError(
                f"{record.source_account}/{record.canonical_id}: routing plan targets provider "
                f"{routing_plan.target_provider!r} but config target.provider is {config.target.provider!r}",
                code=ErrorCode.ROUTING_CONFLICT,
                fix_hint="Use a fresh --dir and re-run `mailmigrate preflight` for the current target provider.",
            )
        all_dests: list[RoutingDestination] = []
        non_excluded_entries: list[tuple[str, Any]] = []
        all_excluded = True
        src_folders = record.source_mailboxes or [record.primary_mailbox]
        for src_folder in src_folders:
            entry = routing_plan.entry_for(
                record.source_account,
                src_folder,
                source_provider=config.source.provider,
            )
            if entry is None:
                raise IntegrityGateError(
                    f"{record.source_account}/{record.canonical_id}: source folder {src_folder!r} is missing from "
                    "frozen routing-plan.json; re-run preflight in a fresh staging directory",
                    code=ErrorCode.ROUTING_CONFLICT,
                )
            if not entry.excluded:
                all_excluded = False
                all_dests.extend(entry.destinations)
                non_excluded_entries.append((src_folder, entry))
        if all_excluded:
            return TargetDestinationPlan(mailbox="", custom_labels=(), system_roles=(), excluded=True)
        custom_labels = tuple(
            sorted({d.name for d in all_dests if d.kind == CUSTOM_LABEL}, key=lambda s: (s.casefold(), s))
        )
        sys_roles = tuple(sorted({d.name for d in all_dests if d.kind == GMAIL_SYSTEM}))
        if config.target.provider == "gmail":
            if not custom_labels and not sys_roles:
                raise IntegrityGateError(
                    f"{record.source_account}/{record.canonical_id}: non-excluded Gmail routed message "
                    "resolved to zero Gmail custom labels or system roles",
                    code=ErrorCode.ROUTING_CONFLICT,
                    fix_hint="Update migration.routing rules to assign a Gmail custom label or system role, then re-run preflight in a fresh --dir.",
                )
            incompat = gmail_incompatible_system_roles(sys_roles)
            if incompat:
                raise IntegrityGateError(
                    f"{record.source_account}/{record.canonical_id}: combined multi-folder Gmail system roles "
                    f"are incompatible ({incompat})",
                    code=ErrorCode.ROUTING_CONFLICT,
                )
            primary_role = "all"
            for candidate in ("drafts", "trash", "spam", "sent", "inbox", "all"):
                if candidate in sys_roles:
                    primary_role = candidate
                    break
            mailbox = find_gmail_system_mailbox(primary_role, target_mailboxes)
            return TargetDestinationPlan(
                mailbox=mailbox,
                custom_labels=custom_labels,
                system_roles=sys_roles,
            )
        # Non-Gmail target holds a single physical mailbox per message:
        # prefer concrete source folders over virtual \All / [Gmail]/All Mail, and fail closed on conflicting targets!
        def _is_virtual_all_folder(folder_name: str) -> bool:
            attrs_l = {a.casefold() for a in record.source_mailbox_attributes.get(folder_name, ())}
            if attrs_l & {"\\all", "\\allmail"}:
                return True
            return config.source.provider == "gmail" and folder_name.casefold() in {
                "[gmail]/all mail",
                "[google mail]/all mail",
                "[googlemail]/all mail",
            }

        concrete_entries = [(sf, en) for sf, en in non_excluded_entries if not _is_virtual_all_folder(sf)]
        effective_entries = concrete_entries if concrete_entries else non_excluded_entries
        mb_dests = list(
            dict.fromkeys(
                canonical_imap_mailbox_name(d.name)
                for _, en in effective_entries
                for d in en.destinations
                if d.kind == "mailbox"
            )
        )
        if len(mb_dests) > 1:
            raise IntegrityGateError(
                f"{record.source_account}/{record.canonical_id}: non-Gmail routed message resolves to multiple "
                f"conflicting target mailboxes ({', '.join(mb_dests)}); exclude extra folders or map them to one target",
                code=ErrorCode.ROUTING_CONFLICT,
            )
        if not mb_dests:
            raise IntegrityGateError(
                f"{record.source_account}/{record.canonical_id}: non-excluded routed message for "
                f"{config.target.provider!r} resolved to zero target mailboxes",
                code=ErrorCode.ROUTING_CONFLICT,
                fix_hint="Update migration.routing rules to assign a type: mailbox destination, then re-run preflight in a fresh --dir.",
            )
        mb_dest = canonical_imap_mailbox_name(mb_dests[0])
        return TargetDestinationPlan(mailbox=mb_dest, custom_labels=(), system_roles=())

    # Standard folder_map translation (cross-provider presets + RFC 6154 SPECIAL-USE resolution +
    # hierarchy delimiter & INBOX-namespace translation; same-provider imap->imap and icloud->icloud
    # preserve names verbatim unless hierarchy delimiters or INBOX personal namespaces differ!)
    user_fmap = config.migration.folder_map
    fmap = config.effective_folder_map()
    source_mb = record.primary_mailbox or (record.source_mailboxes[0] if record.source_mailboxes else "INBOX")
    cross_provider = config.source.provider != config.target.provider
    gmail_to_gmail = config.source.provider == "gmail" and config.target.provider == "gmail"

    target_delim: str | None
    if config.target.provider in {"gmail", "icloud"}:
        target_delim = "/"
    else:
        inbox_delim = next(
            (
                mb.delimiter
                for mb in target_mailboxes
                if mb.name.upper() == "INBOX" and mb.delimiter and mb.delimiter.upper() != "NIL"
            ),
            None,
        )
        any_delim = next(
            (mb.delimiter for mb in target_mailboxes if mb.delimiter and mb.delimiter.upper() != "NIL"),
            None,
        )
        target_delim = inbox_delim or any_delim

    _sys_target_attrs = frozenset({"\\sent", "\\drafts", "\\draft", "\\trash", "\\junk", "\\spam", "\\archive"})
    _sys_target_names = frozenset(
        {
            "sent",
            "sent messages",
            "sent items",
            "drafts",
            "trash",
            "deleted messages",
            "deleted items",
            "junk",
            "spam",
            "archive",
        }
    )

    def _is_server_system_mailbox(mb: MailboxInfo, delim: str) -> bool:
        if {a.casefold() for a in mb.attributes} & _sys_target_attrs:
            return True
        name_l = mb.name.casefold()
        if name_l in _sys_target_names:
            return True
        inbox_pref = f"inbox{delim.casefold()}"
        if name_l.startswith(inbox_pref):
            tail = name_l[len(inbox_pref) :]
            if delim not in tail and tail in _sys_target_names:
                return True
        return False

    user_fmap_prefixes: set[str] = set()
    if target_delim:
        for val in user_fmap.values():
            parts = [p for p in val.split(target_delim) if p]
            for i in range(1, len(parts) + 1):
                user_fmap_prefixes.add(target_delim.join(parts[:i]))
    else:
        user_fmap_prefixes = set(user_fmap.values())

    inbox_prefix_u = f"INBOX{target_delim.upper()}" if target_delim else ""
    non_inbox_targets = [
        mb
        for mb in target_mailboxes
        if mb.name.upper() != "INBOX"
        and (
            mb.name not in user_fmap_prefixes
            or bool({a.casefold() for a in mb.attributes} & _sys_target_attrs)
            or (
                bool(inbox_prefix_u)
                and target_delim is not None
                and mb.name.upper().startswith(inbox_prefix_u)
                and _is_server_system_mailbox(mb, target_delim)
            )
        )
    ]
    target_uses_inbox_prefix = (
        config.target.provider == "imap"
        and target_delim is not None
        and bool(target_delim)
        and bool(non_inbox_targets)
        and any(_is_server_system_mailbox(mb, target_delim) for mb in non_inbox_targets)
        and all(mb.name.upper().startswith(f"INBOX{target_delim}") for mb in non_inbox_targets)
    )

    matched_existing_target = False
    if source_mb in user_fmap:
        target_mb = user_fmap[source_mb]
    elif config.migration.use_preset_folder_map and (cross_provider or gmail_to_gmail):
        attrs_l = {a.casefold() for a in record.source_mailbox_attributes.get(source_mb, ())}
        role_key: str | None = None
        if "\\sent" in attrs_l:
            role_key = "sent"
        elif attrs_l & {"\\drafts", "\\draft"}:
            role_key = "drafts"
        elif "\\trash" in attrs_l:
            role_key = "trash"
        elif attrs_l & {"\\junk", "\\spam"}:
            role_key = "spam"
        elif attrs_l & {"\\all", "\\allmail", "\\archive"}:
            role_key = "all"
        elif "\\important" in attrs_l:
            role_key = "important"
        elif "\\flagged" in attrs_l:
            role_key = "starred"
        low_src = source_mb.casefold()
        if role_key is None and low_src.startswith(("[gmail]/", "[google mail]/", "[googlemail]/")):
            suffix = source_mb.split("/", 1)[1].casefold()
            role_key = {
                "sent mail": "sent",
                "drafts": "drafts",
                "trash": "trash",
                "bin": "trash",
                "spam": "spam",
                "all mail": "all",
                "important": "important",
                "starred": "starred",
            }.get(suffix)
        _role_name_map = {
            "sent": "sent",
            "sent messages": "sent",
            "sent items": "sent",
            "drafts": "drafts",
            "trash": "trash",
            "deleted messages": "trash",
            "deleted items": "trash",
            "junk": "spam",
            "spam": "spam",
            "archive": "all",
        }
        if role_key is None and config.source.provider != "gmail":
            role_key = _role_name_map.get(low_src)
        if role_key is None and config.source.provider != "gmail":
            src_segs_role = record.source_mailbox_paths.get(source_mb)
            if src_segs_role and len(src_segs_role) == 2 and src_segs_role[0].upper() == "INBOX":
                role_key = _role_name_map.get(src_segs_role[1].casefold())

        if config.target.provider == "gmail":
            if source_mb in fmap:
                target_mb = fmap[source_mb]
            elif role_key is not None and (config.source.provider == "gmail" or role_key not in {"trash", "spam"}):
                target_mb = find_gmail_system_mailbox(role_key, target_mailboxes)
            else:
                target_mb = source_mb
        else:
            # Cross-provider -> iCloud or generic IMAP: prefer an existing target mailbox advertising
            # the matching RFC 6154 SPECIAL-USE attribute BEFORE falling back to static preset names!
            target_attr_sets: dict[str, set[str]] = {
                "sent": {"\\sent"},
                "drafts": {"\\drafts", "\\draft"},
                "trash": {"\\trash"},
                "spam": {"\\junk", "\\spam"},
                "all": {"\\archive"},
            }
            matched_target_mb: str | None = None
            if role_key is not None and role_key in target_attr_sets:
                matched_target_mb = next(
                    (
                        mb.name
                        for mb in target_mailboxes
                        if {a.casefold() for a in mb.attributes} & target_attr_sets[role_key]
                    ),
                    None,
                )
            if matched_target_mb is not None:
                target_mb = matched_target_mb
                matched_existing_target = True
            elif source_mb in fmap:
                target_mb = fmap[source_mb]
            elif role_key is not None:
                if config.target.provider == "icloud":
                    target_mb = {
                        "sent": "Sent Messages",
                        "drafts": "Drafts",
                        "trash": "Deleted Messages",
                        "spam": "Junk",
                        "all": "Archive",
                    }.get(role_key, source_mb)
                else:
                    target_mb = {
                        "sent": "Sent",
                        "drafts": "Drafts",
                        "trash": "Trash",
                        "spam": "Junk",
                        "all": "Archive",
                    }.get(role_key, source_mb)
            else:
                target_mb = source_mb
    elif source_mb in fmap:
        target_mb = fmap[source_mb]
    else:
        target_mb = source_mb

    # Translate hierarchy delimiters & INBOX personal namespaces when source/target conventions diverge
    if source_mb not in user_fmap and target_mb.upper() != "INBOX" and target_delim and len(target_delim) == 1:
        if target_mb == source_mb:
            segments = record.source_mailbox_paths.get(source_mb)
            if not segments and target_uses_inbox_prefix and not source_mb.upper().startswith(f"INBOX{target_delim}"):
                segments = [source_mb]
            if segments:
                source_delim: str | None = None
                if len(segments) > 1:
                    seg0 = segments[0]
                    if source_mb.startswith(seg0) and len(source_mb) > len(seg0):
                        source_delim = source_mb[len(seg0)]
                has_delim_mismatch = source_delim is not None and source_delim != target_delim
                has_literal_target_delim = any(target_delim in seg for seg in segments)
                source_has_inbox_prefix = len(segments) > 1 and segments[0].upper() == "INBOX"
                needs_namespace_fix = (
                    (source_has_inbox_prefix and not target_uses_inbox_prefix and (cross_provider or has_delim_mismatch))
                    or (target_uses_inbox_prefix and not source_has_inbox_prefix)
                )
                if has_delim_mismatch or has_literal_target_delim or needs_namespace_fix:
                    out_segs = list(segments)
                    if source_has_inbox_prefix and not target_uses_inbox_prefix and len(out_segs) > 1:
                        out_segs = out_segs[1:]
                    elif target_uses_inbox_prefix and not source_has_inbox_prefix:
                        out_segs = ["INBOX", *out_segs]
                    sanitized_segs: list[str] = []
                    for seg in out_segs:
                        if target_delim in seg:
                            cleaned_seg = re.sub(re.escape(target_delim) + r"+", "-", seg.strip()).strip("-")
                            sanitized_segs.append(cleaned_seg or "_")
                        else:
                            sanitized_segs.append(seg)
                    target_mb = target_delim.join(sanitized_segs)
        elif (
            not matched_existing_target
            and target_uses_inbox_prefix
            and not target_mb.upper().startswith(f"INBOX{target_delim}")
        ):
            target_mb = f"INBOX{target_delim}{target_mb}"

    custom_labels_list: list[str] = []
    non_routed_sys_roles: tuple[str, ...] = ()
    if config.target.provider == "gmail":
        # Preserve non-system source Gmail labels when migrating to Gmail (skip all `\`-prefixed system attrs like `\Muted`)
        for lbl in record.gmail_labels:
            if not lbl.startswith("\\") and lbl.casefold() not in _GMAIL_SYSTEM_LABEL_SKIP and lbl not in custom_labels_list:
                custom_labels_list.append(lbl)
        # Resolve localized/variant Gmail system paths ([Gmail]/..., [Google Mail]/..., [Googlemail]/..., Bin) to target mailbox
        sys_role = _gmail_system_role_for_mailbox(target_mb, target_mailboxes)
        if config.source.provider == "gmail" and source_mb not in user_fmap:
            _gm_lbl_role_map = {
                "\\inbox": "inbox",
                "\\sent": "sent",
                "\\draft": "drafts",
                "\\drafts": "drafts",
                "\\trash": "trash",
                "\\bin": "trash",
                "\\junk": "spam",
                "\\spam": "spam",
                "\\important": "important",
                "\\all": "all",
                "\\allmail": "all",
            }
            src_sys_roles: set[str] = set()
            if sys_role is not None:
                src_sys_roles.add(sys_role)
            for lbl in record.gmail_labels:
                mapped_r = _gm_lbl_role_map.get(lbl.casefold())
                if mapped_r is not None:
                    src_sys_roles.add(mapped_r)
            for mb_src in record.source_mailboxes:
                for attr_s in record.source_mailbox_attributes.get(mb_src, ()):
                    mapped_a = _gm_lbl_role_map.get(attr_s.casefold())
                    if mapped_a is not None:
                        src_sys_roles.add(mapped_a)
                mb_r = _gmail_system_role_for_mailbox(mb_src, ())
                if mb_r is not None:
                    src_sys_roles.add(mb_r)
            if src_sys_roles & {"drafts", "trash", "spam", "sent", "inbox"}:
                src_sys_roles.discard("all")
            chosen_primary: str | None = None
            for cand_role in ("drafts", "trash", "spam", "sent", "inbox"):
                if cand_role in src_sys_roles:
                    chosen_primary = cand_role
                    break
            if chosen_primary is not None:
                sys_role = chosen_primary
                target_mb = find_gmail_system_mailbox(chosen_primary, target_mailboxes)
            elif sys_role is not None:
                target_mb = find_gmail_system_mailbox(sys_role, target_mailboxes)
            # Keep only roles compatible with chosen primary role (preserving \Inbox + \Sent + \Important!)
            kept_roles: list[str] = []
            if sys_role is not None:
                kept_roles.append(sys_role)
            for extra_r in sorted(src_sys_roles):
                if extra_r in kept_roles:
                    continue
                if extra_r == "all" and sys_role is None:
                    continue
                if not gmail_incompatible_system_roles((*kept_roles, extra_r)):
                    kept_roles.append(extra_r)
            if kept_roles:
                non_routed_sys_roles = tuple(sorted(kept_roles))
        elif sys_role is not None:
            target_mb = find_gmail_system_mailbox(sys_role, target_mailboxes)
        if (
            sys_role is None
            and config.migration.use_preset_folder_map
            and source_mb not in user_fmap
            and target_mb.casefold() in (RESERVED_GMAIL_NAMES - {"inbox"})
        ):
            # Avoid reserved Gmail system label names (e.g. bare Trash/Spam/Sent/Important) that Gmail IMAP rejects on CREATE
            target_mb = f"Imported/{target_mb}"
        if sys_role is not None and not non_routed_sys_roles:
            non_routed_sys_roles = (sys_role,)
        elif sys_role is None and target_mb and target_mb not in custom_labels_list:
            # Non-system user folder on Gmail is represented as a custom label (needed for All Mail cross-reuse!)
            custom_labels_list.append(target_mb)

    target_mb = canonical_imap_mailbox_name(target_mb)
    return TargetDestinationPlan(
        mailbox=target_mb,
        custom_labels=tuple(sorted(custom_labels_list, key=lambda s: (s.casefold(), s))),
        system_roles=non_routed_sys_roles,
    )


def _content_identities(raw_bytes: bytes) -> set[tuple[int, str]]:
    wire = imap_wire_bytes(raw_bytes)
    return {
        (len(raw_bytes), hashlib.sha256(raw_bytes).hexdigest()),
        (len(wire), hashlib.sha256(wire).hexdigest()),
    }


_NONEXISTENT_MAILBOX_RE = re.compile(
    r"(?i)(?:\bnonexistent\b|\bdoes\s+not\s+exist\b|\bdoesn'?t\s+exist\b|\bno\s+such\s+mailbox\b|"
    r"\bunknown\s+mailbox\b|\bmailbox\s+not\s+found\b|\bnot\s+found\b|\btrycreate\b)"
)


def _search_target_matches(
    imap: ImapSession,
    mailbox: str,
    raw_bytes: bytes,
    message_id: str,
    *,
    gmail_target: bool,
    allow_all_fallback: bool = False,
    stop_event: object | None = None,
) -> list[ParsedFetch]:
    """Find messages in `mailbox` matching `raw_bytes` (O(1) via Message-ID HEADER search; size-prefiltered ALL fallback).

    Fails closed (`ConnectivityError`) on IMAP SELECT/FETCH errors so callers never mistake server errors for absence.
    """
    status, sel_data = imap.select(quote_mailbox_name(mailbox), readonly=True)
    if status != "OK":
        detail = _imap_resp_text(sel_data)
        if status == "NO" and _NONEXISTENT_MAILBOX_RE.search(detail):
            return []
        msg_sel = f"Failed to SELECT {mailbox!r}: {status} {detail}".strip()
        raise ConnectivityError(
            msg_sel,
            code=ErrorCode.IMAP_OPERATION_FAILED,
            retryable=is_transient_imap_error(RuntimeError(msg_sel)),
        )

    expected_ids = _content_identities(raw_bytes)
    expected_sizes = {sz for sz, _ in expected_ids}

    uids: list[int] = []
    need_all_scan = False
    safe_msgid = quote_imap_search_value(message_id) if message_id else None
    if allow_all_fallback or safe_msgid is None:
        # Either caller explicitly requested a full size-prefiltered ALL scan (e.g. stale HEADER index on duplicate
        # copies) OR Message-ID is missing/non-ASCII: bypass HEADER search and run size-prefiltered ALL scan!
        need_all_scan = True
    else:
        try:
            st, data = imap.uid("search", "HEADER", "Message-ID", safe_msgid)
        except imaplib.IMAP4.abort:
            raise
        except imaplib.IMAP4.error:
            need_all_scan = True
        else:
            if st == "OK":
                from mailmigrate.imap.codec import parse_uid_search_data

                uids = parse_uid_search_data(data, label=f"target search ({mailbox})")
            else:
                need_all_scan = True

    if need_all_scan:
        all_uids, _ = fetch_all_uids_and_uidvalidity(imap, mailbox)
        if not all_uids:
            return []
        # Fast metadata-only RFC822.SIZE pre-filter (with +/- 4 KiB tolerance for inaccurate server sizes)
        filtered_uids: list[int] = []
        for start in range(0, len(all_uids), 200):
            if _stop_requested(stop_event):
                raise OperationCancelledError(f"target search cancelled in {mailbox!r}")
            chunk = all_uids[start : start + 200]
            uid_set = ",".join(str(u) for u in chunk)
            st, mdata = imap.uid("fetch", uid_set, "(UID RFC822.SIZE)")
            if st != "OK":
                detail = _imap_resp_text(mdata)
                msg_mf = f"Target metadata search UID FETCH failed in {mailbox!r}: {st} {detail}".strip()
                raise ConnectivityError(
                    msg_mf,
                    code=ErrorCode.IMAP_OPERATION_FAILED,
                    retryable=is_transient_imap_error(RuntimeError(msg_mf)),
                )
            for row in parse_batch_fetch_responses(mdata or []):
                if row.uid is None:
                    continue
                if row.rfc822_size is None or any(abs(row.rfc822_size - sz) <= 4096 for sz in expected_sizes):
                    filtered_uids.append(row.uid)
        uids = filtered_uids

    if not uids:
        return []

    fetch_spec = "(UID RFC822.SIZE FLAGS INTERNALDATE X-GM-MSGID X-GM-LABELS BODY.PEEK[])" if gmail_target else "(UID RFC822.SIZE FLAGS INTERNALDATE BODY.PEEK[])"

    matches: list[ParsedFetch] = []
    for start in range(0, len(uids), 50):
        if _stop_requested(stop_event):
            raise OperationCancelledError(f"target body match cancelled in {mailbox!r}")
        chunk = uids[start : start + 50]
        uid_set = ",".join(str(u) for u in chunk)
        st, fdata = imap.uid("fetch", uid_set, fetch_spec)
        if st != "OK":
            detail = _imap_resp_text(fdata)
            msg_tf = f"Target UID FETCH failed in {mailbox!r}: {st} {detail}".strip()
            raise ConnectivityError(
                msg_tf,
                code=ErrorCode.IMAP_OPERATION_FAILED,
                retryable=is_transient_imap_error(RuntimeError(msg_tf)),
            )
        for parsed in parse_batch_fetch_responses(fdata or []):
            if parsed.message_bytes is None:
                continue
            body = parsed.message_bytes
            if len(body) not in expected_sizes:
                continue
            digest = hashlib.sha256(body).hexdigest()
            if (len(body), digest) in expected_ids:
                matches.append(parsed)
    return matches


def _apply_missing_flags(
    imap: ImapSession,
    mailbox: str,
    uid: int,
    expected_flags_str: str,
    current_flags: Sequence[str],
) -> None:
    """Ensure a reused target message carries all required IMAP flags from the source record."""
    if not expected_flags_str:
        return
    present_upper = {f.upper() for f in current_flags}
    missing = [tok for tok in expected_flags_str.split() if tok.upper() not in present_upper]
    if not missing:
        return
    status, sel_data = imap.select(quote_mailbox_name(mailbox), readonly=False)
    if status != "OK":
        msg_fl_sel = f"Failed to SELECT {mailbox!r} read-write to reconcile flags: {status} {_imap_resp_text(sel_data)}".strip()
        raise ConnectivityError(
            msg_fl_sel,
            code=ErrorCode.IMAP_OPERATION_FAILED,
            retryable=is_transient_imap_error(RuntimeError(msg_fl_sel)),
        )
    st, st_data = imap.uid("store", str(uid), "+FLAGS", f"({' '.join(missing)})")
    if st != "OK":
        msg_fl_st = f"Failed to apply missing flags {missing!r} to UID {uid} in {mailbox!r}: {st} {_imap_resp_text(st_data)}".strip()
        raise ConnectivityError(
            msg_fl_st,
            code=ErrorCode.IMAP_OPERATION_FAILED,
            retryable=is_transient_imap_error(RuntimeError(msg_fl_st)),
        )


def _gmail_copy_compatible_for_reuse(
    cand: ParsedFetch,
    dest: TargetDestinationPlan,
    peer_pinned_profiles: dict[str, list[tuple[frozenset[str], frozenset[str]]]],
) -> bool:
    """Verify reusing an existing Gmail physical copy does not violate Draft/Spam/Trash mutual exclusion."""
    dest_profile = (frozenset(dest.system_roles), frozenset(dest.custom_labels))
    cand_sys: set[str] = set()
    cand_custom: set[str] = set()
    for fl in cand.flags:
        if fl.casefold() == "\\draft":
            cand_sys.add("drafts")
    for lbl in cand.gmail_labels:
        low = lbl.casefold()
        if low in {"\\draft", "\\drafts"}:
            cand_sys.add("drafts")
        elif low == "\\trash":
            cand_sys.add("trash")
        elif low in {"\\junk", "\\spam"}:
            cand_sys.add("spam")
        elif low == "\\sent":
            cand_sys.add("sent")
        elif low == "\\inbox":
            cand_sys.add("inbox")
        elif low == "\\important":
            cand_sys.add("important")
        elif low == "\\starred":
            cand_sys.add("starred")
        elif low in {"\\all", "\\allmail"}:
            cand_sys.add("all")
        elif not lbl.startswith("\\"):
            cand_custom.add(lbl)
    if (cand_sys or cand_custom) and not _profiles_compatible(
        (frozenset(cand_sys), frozenset(cand_custom)), dest_profile
    ):
        return False
    if cand.gmail_msgid:
        for peer_prof in peer_pinned_profiles.get(cand.gmail_msgid, ()):
            if not _profiles_compatible(peer_prof, dest_profile):
                return False
    return True


def _apply_gmail_destination_attributes(
    imap: ImapSession,
    mailbox: str,
    uid: int,
    dest: TargetDestinationPlan,
    target_mailboxes: Sequence[MailboxInfo],
) -> None:
    """Restore Gmail custom labels AND non-primary system roles (`\\Inbox`, `\\Important`, `\\Flagged`)."""
    extra_sys_labels: list[str] = []
    need_flagged = False
    for role in dest.system_roles:
        role_l = role.lower()
        if role_l == "inbox" and mailbox.upper() != "INBOX":
            extra_sys_labels.append("\\Inbox")
        elif role_l == "important" and mailbox != find_gmail_system_mailbox("important", target_mailboxes):
            extra_sys_labels.append("\\Important")
        elif role_l == "starred":
            need_flagged = True

    if not dest.custom_labels and not extra_sys_labels and not need_flagged:
        return

    status, sel_data = imap.select(quote_mailbox_name(mailbox), readonly=False)
    if status != "OK":
        msg_gm_sel = f"Failed to SELECT {mailbox!r} read-write to apply Gmail labels/roles: {status} {_imap_resp_text(sel_data)}".strip()
        raise ConnectivityError(
            msg_gm_sel,
            code=ErrorCode.IMAP_OPERATION_FAILED,
            retryable=is_transient_imap_error(RuntimeError(msg_gm_sel)),
        )

    label_tokens: list[str] = []
    for lbl in dest.custom_labels:
        escaped = encode_imap_utf7(lbl).replace("\\", "\\\\").replace('"', r"\"")
        label_tokens.append(f'"{escaped}"')
    for sys_lbl in extra_sys_labels:
        label_tokens.append(sys_lbl)

    if label_tokens:
        st, st_data = imap.uid("store", str(uid), "+X-GM-LABELS", f"({' '.join(label_tokens)})")
        if st != "OK":
            msg_gm_lbl = f"Failed to apply Gmail labels/roles to UID {uid} in {mailbox!r}: {st} {_imap_resp_text(st_data)}".strip()
            raise ConnectivityError(
                msg_gm_lbl,
                code=ErrorCode.IMAP_OPERATION_FAILED,
                retryable=is_transient_imap_error(RuntimeError(msg_gm_lbl)),
            )

    if need_flagged:
        st, fl_data = imap.uid("store", str(uid), "+FLAGS", "(\\Flagged)")
        if st != "OK":
            msg_gm_fl = f"Failed to apply \\Flagged (starred) to UID {uid} in {mailbox!r}: {st} {_imap_resp_text(fl_data)}".strip()
            raise ConnectivityError(
                msg_gm_fl,
                code=ErrorCode.IMAP_OPERATION_FAILED,
                retryable=is_transient_imap_error(RuntimeError(msg_gm_fl)),
            )


def _enforce_empty_target_gate(
    imap: ImapSession,
    config: MigrationConfig,
    target_mailboxes: Sequence[MailboxInfo],
    accounted_count: int,
    *,
    stop_event: object | None = None,
) -> None:
    """In `target_mode=empty`, fail closed if target holds mail unaccounted for by journals."""
    if config.migration.target_mode != "empty":
        return
    total_remote = 0
    if config.target.provider == "gmail":
        caps = get_capabilities(imap)
        if "X-GM-EXT-1" not in caps:
            raise IntegrityGateError(
                "Gmail target is missing required X-GM-EXT-1 capability; refusing empty-target check",
                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
            )
        if not any(any(a.casefold() in {"\\all", "\\allmail"} for a in m.attributes) for m in target_mailboxes):
            raise IntegrityGateError(
                "Gmail target is missing selectable \\All folder ([Gmail]/All Mail); refusing empty-target check",
                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                fix_hint="Enable 'Show in IMAP' on All Mail in Gmail Settings -> Labels before running.",
            )
        _, total_remote, _ = fetch_gmail_unique_msgids_and_bytes(imap, target_mailboxes, stop_event=stop_event)
    else:
        for mb in target_mailboxes:
            if _stop_requested(stop_event):
                raise OperationCancelledError("empty-target gate cancelled")
            attrs_l = {a.casefold() for a in mb.attributes}
            if attrs_l & {"\\all", "\\allmail", "\\flagged"}:
                continue
            if config.target.provider == "icloud" and mb.name.casefold() == "vip":
                continue
            uids, _ = fetch_all_uids_and_uidvalidity(imap, mb.name)
            total_remote += len(uids)
    if total_remote > accounted_count:
        raise IntegrityGateError(
            f"Target mailbox is not empty ({total_remote} remote message(s), only {accounted_count} "
            "accounted for by migration journals) while migration.target_mode='empty'",
            code=ErrorCode.EMPTY_TARGET_BLOCKED,
            fix_hint="Use an empty target mailbox, or set migration.target_mode: merge to allow existing mail.",
        )


def validate_existing_staging_bindings(
    config: MigrationConfig,
    layout: StagingLayout,
    *,
    routing_plan: RoutingPlan | None = None,
    check_routing_digest: bool = True,
) -> None:
    """Fail closed before writing plan files or mutating remote targets if existing staging artifacts belong to a different endpoint or routing plan."""
    routing_digest = routing_plan.mapping_digest if routing_plan is not None else None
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
    if not gmail_api_required(config, routing_plan):
        gp_stale = layout.gmail_plan_path()
        if gp_stale.exists() or gp_stale.is_symlink():
            raise IntegrityGateError(
                "Staging directory contains frozen gmail-configuration-plan.json while Gmail API "
                "custom labels/filters are not required by config; refusing to reuse staging directory",
                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                path=str(gp_stale),
                fix_hint="Use a fresh --dir when switching to a target or routing config without Gmail custom labels/filters.",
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
    configured_acct_paths = [layout.account_dir(a.source_email) for a in config.accounts]
    configured_acct_dirs = {p.name for p in configured_acct_paths}
    existing_configured_paths = [p for p in configured_acct_paths if p.exists() and not p.is_symlink()]
    if layout.root.is_dir():
        for child in sorted(layout.root.iterdir()):
            if child.name.startswith(".") or child.name == "reports":
                continue
            if child.is_symlink():
                raise IntegrityGateError(
                    f"Staging directory contains symlinked entry {child.name!r}; refusing to reuse staging directory",
                    code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    path=str(child),
                )
            if not child.is_dir() or child.name in configured_acct_dirs:
                continue
            same_as_configured = False
            for cfg_p in existing_configured_paths:
                with contextlib.suppress(OSError):
                    if os.path.samefile(child, cfg_p):
                        same_as_configured = True
                        break
            if same_as_configured:
                continue
            if any(
                (child / marker).exists() or (child / marker).is_symlink()
                for marker in ("export-state.json", "manifest.jsonl", "import.journal.jsonl", "validation-report.json")
            ):
                raise IntegrityGateError(
                    f"Staging directory already contains staged account data for {child.name!r}, "
                    "which is not in the current config; refusing to reuse or overwrite staging directory",
                    code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    path=str(child),
                    fix_hint="Use a fresh --dir for a different set of accounts.",
                )
    for acct in config.accounts:
        src_user, _ = config.effective_auth(acct, role="source")
        tgt_user, _ = config.effective_auth(acct, role="target")
        expected_src_sha = endpoint_state_digest(config.source, username=src_user)
        expected_tgt_sha = endpoint_state_digest(config.target, username=tgt_user)
        try:
            st_obj = load_export_state(layout, acct.source_email)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise IntegrityGateError(
                f"Corrupt export-state.json for {acct.source_email}: {exc}",
                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                path=str(layout.export_state_path(acct.source_email)),
            ) from exc
        if st_obj is not None:
            if not st_obj.source_endpoint_sha256 or st_obj.source_endpoint_sha256 != expected_src_sha:
                raise IntegrityGateError(
                    f"Staging export-state.json for {acct.source_email} is unbound or bound to a different source endpoint; "
                    "refusing to reuse staging directory against a new source",
                    code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    fix_hint="Use a fresh --dir for a different source server or account.",
                )
            if not st_obj.target_endpoint_sha256 or st_obj.target_endpoint_sha256 != expected_tgt_sha:
                raise IntegrityGateError(
                    f"Staging export-state.json for {acct.source_email} is unbound or bound to a different target endpoint; "
                    "refusing to reuse staging directory against a new target",
                    code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    fix_hint="Use a fresh --dir for a different target server or account.",
                )
            if check_routing_digest and st_obj.routing_plan_sha256 != routing_digest:
                raise IntegrityGateError(
                    f"Staging export-state.json for {acct.source_email} is bound to a different routing plan "
                    f"({st_obj.routing_plan_sha256 or 'none'} vs {routing_digest or 'none'}); "
                    "refusing to reuse staging directory",
                    code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    fix_hint="Use a fresh --dir when enabling, disabling, or changing migration.routing.",
                )
            if not check_routing_digest and config.migration.routing.enabled and not st_obj.routing_plan_sha256:
                raise IntegrityGateError(
                    f"Staging export-state.json for {acct.source_email} came from a non-routed run while "
                    "migration.routing is enabled; refusing to reuse staging directory",
                    code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    fix_hint="Use a fresh --dir when enabling, disabling, or changing migration.routing.",
                )
        try:
            entries, _ = load_journal(layout, acct.source_email)
        except (ValueError, KeyError, TypeError) as exc:
            raise IntegrityGateError(
                f"Corrupt import.journal.jsonl for {acct.source_email}: {exc}",
                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                path=str(layout.journal_path(acct.source_email)),
                fix_hint="Inspect staging artifacts with `mailmigrate ai diagnose`.",
            ) from exc
        for je in entries:
            if not je.target_endpoint_sha256 or je.target_endpoint_sha256 != expected_tgt_sha:
                raise IntegrityGateError(
                    f"Journal for {acct.source_email} is unbound or bound to a different target endpoint; "
                    "refusing to reuse staging directory against a new target",
                    code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    fix_hint="Use a fresh --dir for a different target server or account.",
                )
            if check_routing_digest and je.routing_plan_sha256 != routing_digest:
                raise IntegrityGateError(
                    f"Journal for {acct.source_email} belongs to a different or non-routed plan; "
                    "use a fresh staging directory",
                    code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    fix_hint="Use a fresh --dir when enabling, disabling, or changing migration.routing.",
                )
            if not check_routing_digest and config.migration.routing.enabled and not je.routing_plan_sha256:
                raise IntegrityGateError(
                    f"Journal for {acct.source_email} came from a non-routed run while migration.routing is enabled; "
                    "use a fresh staging directory",
                    code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    fix_hint="Use a fresh --dir when enabling, disabling, or changing migration.routing.",
                )


def enforce_empty_target_before_mutations(
    config: MigrationConfig,
    layout: StagingLayout,
    *,
    imap_factory: ImapFactory = open_imap_connection,
    routing_plan: RoutingPlan | None = None,
    stop_event: object | None = None,
) -> None:
    """Verify staging bindings and (in empty mode) empty target mailbox BEFORE mutating Gmail REST API labels/filters."""
    if not config.accounts:
        return
    validate_existing_staging_bindings(config, layout, routing_plan=routing_plan)
    if config.migration.target_mode != "empty":
        return
    acct0 = config.accounts[0]
    accounted_gmids: set[str] = set()
    accounted_uids: set[tuple[str, str, int]] = set()
    legacy_unpinned = 0
    accounted_pending = 0
    for acct in config.accounts:
        entries, _ = load_journal(layout, acct.source_email)
        c_map, p_map = latest_journal_state(entries)
        for ce in c_map.values():
            if config.target.provider == "gmail":
                if ce.target_gmail_msgid:
                    accounted_gmids.add(ce.target_gmail_msgid)
                else:
                    legacy_unpinned += 1
            elif ce.target_uid is not None and ce.target_mailbox:
                accounted_uids.add((canonical_imap_mailbox_name(ce.target_mailbox), ce.target_uidvalidity or "", ce.target_uid))
            else:
                legacy_unpinned += 1
        accounted_pending += len(p_map)
    group_accounted = (
        (len(accounted_gmids) if config.target.provider == "gmail" else len(accounted_uids))
        + legacy_unpinned
        + accounted_pending
    )
    def _check_empty() -> None:
        try:
            with imap_factory(config, acct0, "target") as imap:
                target_mailboxes = list_selectable_mailboxes(imap)
                _enforce_empty_target_gate(imap, config, target_mailboxes, group_accounted, stop_event=stop_event)
        except (imaplib.IMAP4.error, TimeoutError, ConnectionError, ssl.SSLError) as exc:
            raise ConnectivityError(
                f"Empty-target check failed on {acct0.target_email}: {exc}",
                code=ErrorCode.IMAP_OPERATION_FAILED,
                retryable=is_transient_imap_error(exc),
                fix_hint="Check target IMAP connectivity and rerun with the same --dir to resume safely.",
            ) from exc

    with_retry(
        _check_empty,
        attempts=config.limits.retry_max_attempts,
        label=f"empty-target check ({acct0.target_email})",
        stop_event=stop_event,
    )


def _select_uidvalidity(imap: ImapSession, mailbox: str, cache: dict[str, str]) -> str:
    if mailbox in cache:
        return cache[mailbox]
    st, _ = imap.select(quote_mailbox_name(mailbox), readonly=True)
    uv = parse_uidvalidity(imap) if st == "OK" else ""
    if uv:
        cache[mailbox] = uv
    return uv


def _filter_fresh_target_candidates(
    rows: Sequence[ParsedFetch],
    *,
    gmail_target: bool,
    target_mb: str,
    baseline_gmail_ids: set[str],
    claimed_gmail_ids: set[str],
    pre_target_uids: set[int] | None,
    claimed_target_uids: set[tuple[str, str, int]],
    expected_uv: str,
    observed_uv: str,
    already_committed: int,
) -> list[ParsedFetch]:
    """Filter target FETCH matches down to fresh, unclaimed copies (handles UIDVALIDITY rotation safely)."""
    if gmail_target:
        return [
            m for m in rows
            if m.gmail_msgid and is_valid_gmail_msgid(m.gmail_msgid)
            and m.gmail_msgid not in baseline_gmail_ids
            and m.gmail_msgid not in claimed_gmail_ids
        ]
    obs_uv_key = observed_uv or ""
    uv_ok = (not expected_uv) or (not observed_uv) or (observed_uv == expected_uv)
    if pre_target_uids is not None and uv_ok:
        return [
            m for m in rows
            if m.uid is not None
            and m.uid not in pre_target_uids
            and (target_mb, obs_uv_key, m.uid) not in claimed_target_uids
        ]
    # UIDVALIDITY rotated (or legacy row without pre_target_uids): ONLY treat copies as fresh when total
    # physical copies on target strictly exceed the pre-APPEND baseline count!
    baseline_count = max(already_committed, len(pre_target_uids) if pre_target_uids is not None else 0)
    if len(rows) <= baseline_count:
        return []
    return [
        m for m in rows
        if m.uid is not None and (target_mb, obs_uv_key, m.uid) not in claimed_target_uids
    ]


def check_reset_gate_preconditions(config: MigrationConfig, layout: StagingLayout) -> None:
    """Read-only reset safety gate check shared by `--dry-run --reset` and live `--reset`."""
    for grp_accts in config.merge_groups().values():
        lead = grp_accts[0]
        tgt_user, _ = config.effective_auth(lead, role="target")
        expected_tgt_sha = endpoint_state_digest(config.target, username=tgt_user)
        coord_id = target_coordination_id(config, lead)
        local_reset_path = layout.target_reset_state_path(coord_id)
        global_reset_path = global_reset_state_path(config, lead)
        try:
            local_reset_state = load_reset_state(local_reset_path, trusted_root=layout.root)
            global_reset_state = load_reset_state(global_reset_path)
        except (ValueError, KeyError, TypeError, SecurityError) as exc:
            raise IntegrityGateError(
                f"Corrupt or unsafe reset state marker for {lead.target_email}: {exc}",
                code=ErrorCode.RESET_GATE_BLOCKED,
                fix_hint="Inspect reset markers before retrying import or --reset.",
            ) from exc
        if (
            global_reset_state is not None
            and global_reset_state.get("status") == "in_progress"
            and global_reset_state.get("staging_root") != str(layout.root)
        ):
            raise IntegrityGateError(
                f"Target {lead.target_email} has an incomplete panel reset recorded in another staging "
                f"directory ({global_reset_state.get('staging_root')}); finish or clean up that run first",
                code=ErrorCode.RESET_GATE_BLOCKED,
            )
        already_reset_here = (
            local_reset_state is not None
            and local_reset_state.get("status") == "completed"
            and local_reset_state.get("target_endpoint_sha256") == expected_tgt_sha
            and local_reset_state.get("staging_root") == str(layout.root)
        )
        if already_reset_here:
            continue
        group_journal_rows = 0
        for acct in grp_accts:
            try:
                j_entries, _ = load_journal(layout, acct.source_email)
            except SecurityError:
                raise
            except (ValueError, KeyError, TypeError) as exc:
                raise IntegrityGateError(
                    f"Corrupt import.journal.jsonl for {acct.source_email}: {exc}",
                    code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    path=str(layout.journal_path(acct.source_email)),
                ) from exc
            group_journal_rows += len(j_entries)
        if group_journal_rows > 0:
            raise IntegrityGateError(
                f"Refusing destructive --reset for {lead.target_email}: staging directory already has "
                f"{group_journal_rows} import journal row(s) without a completed reset marker",
                code=ErrorCode.RESET_GATE_BLOCKED,
                fix_hint="Omit --reset to resume safely, or use a fresh --dir for a clean reset.",
            )


def import_account(
    config: MigrationConfig,
    account: AccountConfig,
    layout: StagingLayout,
    *,
    routing_plan: RoutingPlan | None = None,
    stop_event: object | None = None,
    imap_factory: ImapFactory = open_imap_connection,
    limiter: RateLimiter | None = None,
    panel_provision_cb: Callable[[AccountConfig], None] | None = None,
    panel_reset: bool = False,
    hold_target_lock: bool = True,
) -> AccountImportSummary:
    """Import one staged account into its target mailbox safely and resumably."""
    if config.target.provider == "gmail" and not config.is_target_gmail_verified(account):
        raise ConfigError(
            f"Refusing to import into Gmail target {account.target_email} while verified_full_imap is false",
            code=ErrorCode.GMAIL_VISIBILITY_UNVERIFIED,
            fix_hint="Verify Gmail target IMAP visibility, then set target.verified_full_imap: true.",
        )

    def _run_locked() -> AccountImportSummary:
        src_user, _ = config.effective_auth(account, role="source")
        tgt_user, _ = config.effective_auth(account, role="target")
        if is_same_mailbox_endpoint(config.source, src_user, config.target, tgt_user):
            hint = (
                "Legacy single-server configs only contain one server; run `mailmigrate config upgrade <config> -o migration.yaml` "
                "and set target.host to your destination server before importing."
                if config.config_format == "legacy"
                else "Set target.host and/or accounts[].to to a distinct destination mailbox before importing."
            )
            raise IntegrityGateError(
                f"Refusing self-migration for {account.source_email}: source and target resolve to the same mailbox "
                f"({config.source.host} / {src_user})",
                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                fix_hint=hint,
            )
        expected_src_sha = endpoint_state_digest(config.source, username=src_user)
        tgt_ep_state = endpoint_state_dict(config.target, username=tgt_user)
        expected_tgt_sha = endpoint_state_digest(config.target, username=tgt_user)
        routing_digest = routing_plan.mapping_digest if routing_plan is not None else None

        # 1. Strict local staged integrity gate BEFORE any target mutation or panel reset!
        records, _state, staged_issues = validate_account_staged_integrity(
            layout,
            account.source_email,
            expected_source_endpoint_sha256=expected_src_sha,
            expected_target_endpoint_sha256=expected_tgt_sha,
            expected_routing_plan_sha256=routing_digest,
            require_complete=True,
        )
        if staged_issues:
            raise IntegrityGateError(
                f"Refusing import for {account.source_email}: staged audit found {len(staged_issues)} issue(s)",
                code=ErrorCode.AUDIT_FAILED,
                details=staged_issues,
                fix_hint="Fix the reported staged export issues or re-run `mailmigrate export`.",
            )

        # 2. Read journal without mutating first (deferred crash-tail repair after gates pass)
        try:
            journal_entries, has_tail = load_journal(layout, account.source_email)
        except (ValueError, KeyError, TypeError) as exc:
            raise IntegrityGateError(
                f"Corrupt import.journal.jsonl for {account.source_email}: {exc}",
                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                path=str(layout.journal_path(account.source_email)),
                fix_hint="Inspect staging artifacts with `mailmigrate ai diagnose`; do not decommission the source server.",
            ) from exc
        j_issues = journal_integrity_issues(
            journal_entries,
            records,
            expected_target_endpoint_sha256=expected_tgt_sha,
            target_provider=config.target.provider,
            expected_routing_plan_sha256=routing_digest,
            allow_unresolved_pending=True,
        )
        if j_issues:
            raise IntegrityGateError(
                f"Refusing import for {account.source_email}: journal integrity check failed",
                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                details=j_issues,
            )

        warnings: list[str] = []

        # Collect merge-group peers targeting the same physical mailbox
        group_peers: list[AccountConfig] = []
        for grp_accts in config.merge_groups().values():
            if any(a.source_email == account.source_email for a in grp_accts):
                group_peers = [p for p in grp_accts if p.source_email != account.source_email]
                break

        # 3. Unconditional cross-staging-dir panel reset gate (always enforced under global_target_lock!)
        coord_id = target_coordination_id(config, account)
        local_reset_path = layout.target_reset_state_path(coord_id)
        global_reset_path = global_reset_state_path(config, account)
        try:
            local_reset_state = load_reset_state(local_reset_path, trusted_root=layout.root)
            global_reset_state = load_reset_state(global_reset_path)
        except (ValueError, KeyError, TypeError, SecurityError) as exc:
            raise IntegrityGateError(
                f"Corrupt or unsafe reset state marker for {account.target_email}: {exc}",
                code=ErrorCode.RESET_GATE_BLOCKED,
                fix_hint="Inspect reset markers before retrying import or --reset.",
            ) from exc
        if (
            global_reset_state is not None
            and global_reset_state.get("status") == "in_progress"
            and global_reset_state.get("staging_root") != str(layout.root)
        ):
            raise IntegrityGateError(
                f"Target {account.target_email} has an incomplete panel reset recorded in another staging "
                f"directory ({global_reset_state.get('staging_root')}); finish or clean up that run first",
                code=ErrorCode.RESET_GATE_BLOCKED,
            )

        def _heal_same_dir_in_progress_reset_markers() -> None:
            completed_at = datetime.now(timezone.utc).isoformat()
            if (
                global_reset_state is not None
                and global_reset_state.get("status") == "in_progress"
                and global_reset_state.get("staging_root") == str(layout.root)
                and global_reset_state.get("target_endpoint_sha256") == expected_tgt_sha
            ):
                save_reset_state(
                    global_reset_path,
                    {**global_reset_state, "status": "completed", "completed_at": completed_at},
                )
            if (
                local_reset_state is not None
                and local_reset_state.get("status") == "in_progress"
                and local_reset_state.get("staging_root") == str(layout.root)
                and local_reset_state.get("target_endpoint_sha256") == expected_tgt_sha
            ):
                # Never forge local_reset_path to "completed" on a non-reset run; clear it so
                # already_reset_here stays False until a real --reset finishes (or journal rows block --reset).
                clear_reset_state(local_reset_path, trusted_root=layout.root)

        # Optional panel mailbox provisioning/reset (gated once-per-target under global_target_lock!)
        if panel_provision_cb is not None:
            if panel_reset:
                already_reset_here = (
                    local_reset_state is not None
                    and local_reset_state.get("status") == "completed"
                    and local_reset_state.get("target_endpoint_sha256") == expected_tgt_sha
                    and local_reset_state.get("staging_root") == str(layout.root)
                )
                if already_reset_here:
                    assert local_reset_state is not None
                    if (
                        global_reset_state is None
                        or (
                            global_reset_state.get("status") == "in_progress"
                            and global_reset_state.get("staging_root") == str(layout.root)
                            and global_reset_state.get("target_endpoint_sha256") == expected_tgt_sha
                        )
                    ):
                        save_reset_state(global_reset_path, local_reset_state)
                    warnings.append(
                        f"Target {account.target_email} was already reset for this staging directory; "
                        "skipping destructive reset and resuming import"
                    )
                else:
                    group_journal_rows = len(journal_entries)
                    for peer in group_peers:
                        try:
                            peer_entries, _ = load_journal(layout, peer.source_email)
                        except (ValueError, KeyError, TypeError) as exc:
                            raise IntegrityGateError(
                                f"Corrupt import.journal.jsonl for peer {peer.source_email}: {exc}",
                                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                                path=str(layout.journal_path(peer.source_email)),
                            ) from exc
                        group_journal_rows += len(peer_entries)
                    if group_journal_rows > 0:
                        raise IntegrityGateError(
                            f"Refusing destructive --reset for {account.target_email}: staging directory already has "
                            f"{group_journal_rows} import journal row(s) without a completed reset marker",
                            code=ErrorCode.RESET_GATE_BLOCKED,
                            fix_hint="Omit --reset to resume safely, or use a fresh --dir for a clean reset.",
                        )
                    marker_base = {
                        "coord_id": coord_id,
                        "target_email": account.target_email,
                        "target_endpoint_sha256": expected_tgt_sha,
                        "staging_root": str(layout.root),
                    }
                    save_reset_state(local_reset_path, {**marker_base, "status": "in_progress"}, trusted_root=layout.root)
                    save_reset_state(global_reset_path, {**marker_base, "status": "in_progress"})
                    for grp_acct in (account, *group_peers):
                        invalidate_validation_report(layout, grp_acct.source_email)
                    panel_provision_cb(account)
                    completed_marker = {
                        **marker_base,
                        "status": "completed",
                        "completed_at": datetime.now(timezone.utc).isoformat(),
                    }
                    save_reset_state(local_reset_path, completed_marker, trusted_root=layout.root)
                    save_reset_state(global_reset_path, completed_marker)
            else:
                panel_provision_cb(account)

        committed, pending = latest_journal_state(journal_entries)
        rate_limiter = limiter or RateLimiter(config.limits.max_bytes_per_second)
        gmail_target = config.target.provider == "gmail"
        acct_dir = layout.account_dir(account.source_email)
        appended = 0
        reused_existing = 0
        skipped_committed = 0
        excluded = 0
        recovered_pending = 0
        vrep_invalidated = False

        def _mark_target_mutated() -> None:
            nonlocal vrep_invalidated
            if not vrep_invalidated:
                invalidate_validation_report(layout, account.source_email)
                vrep_invalidated = True

        max_attempts = max(1, config.limits.retry_max_attempts)
        with contextlib.ExitStack() as stack:
            imap_session: ImapSession | None = None

            def _imap_op(label: str, fn: Callable[..., _T], *args: Any, **kwargs: Any) -> _T:
                nonlocal imap_session
                for op_attempt in range(1, max_attempts + 1):
                    if _stop_requested(stop_event):
                        raise OperationCancelledError(f"import cancelled ({account.source_email})")
                    try:
                        if imap_session is None:
                            stack.close()
                            imap_session = stack.enter_context(imap_factory(config, account, "target"))
                        return fn(imap_session, *args, **kwargs)
                    except BaseException as op_exc:
                        if isinstance(op_exc, OperationCancelledError) or _stop_requested(stop_event):
                            raise OperationCancelledError(f"import cancelled ({account.source_email})") from op_exc
                        is_raw_imap = isinstance(
                            op_exc, (imaplib.IMAP4.error, TimeoutError, ConnectionError, ssl.SSLError)
                        )
                        if op_attempt >= max_attempts or not is_transient_imap_error(op_exc):
                            if not isinstance(op_exc, ConnectivityError) and is_raw_imap:
                                raise ConnectivityError(
                                    f"{label}: {op_exc}",
                                    code=ErrorCode.IMAP_OPERATION_FAILED,
                                    retryable=is_transient_imap_error(op_exc),
                                    fix_hint="Check target IMAP connectivity and rerun with the same --dir to resume safely.",
                                ) from op_exc
                            raise
                        imap_session = None
                        delay = min(60.0, 1.0 * (2.0 ** (op_attempt - 1)))
                        wait_fn = getattr(stop_event, "wait", None)
                        if callable(wait_fn):
                            if wait_fn(delay):
                                raise OperationCancelledError(
                                    f"import cancelled during retry ({account.source_email})"
                                ) from None
                        else:
                            time.sleep(delay)
                raise AssertionError("unreachable")

            def _setup_target(s: ImapSession) -> tuple[set[str], list[MailboxInfo]]:
                return get_capabilities(s), list_selectable_mailboxes(s)

            def _perm_with_uv(s: ImapSession, mb: str) -> tuple[set[str] | None, str]:
                return fetch_writable_permanent_flags(s, mb), parse_uidvalidity(s)

            def _search_with_uv(
                s: ImapSession,
                mb: str,
                rb: bytes,
                mid: str,
                *,
                gm: bool,
                fallback: bool,
            ) -> tuple[list[ParsedFetch], str]:
                found = _search_target_matches(
                    s, mb, rb, mid, gmail_target=gm, allow_all_fallback=fallback, stop_event=stop_event
                )
                return found, ("" if gm else parse_uidvalidity(s))

            caps, target_mailboxes = _imap_op(f"target IMAP setup ({account.target_email})", _setup_target)
            if gmail_target:
                if "X-GM-EXT-1" not in caps:
                    raise IntegrityGateError(
                        f"Gmail target {account.target_email} missing X-GM-EXT-1 capability",
                        code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    )
                if not any(any(a.casefold() in {"\\all", "\\allmail"} for a in m.attributes) for m in target_mailboxes):
                    raise IntegrityGateError(
                        f"Gmail target {account.target_email} missing selectable \\All folder",
                        code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    )
                if group_peers:
                    _check_gmail_merge_group_allocations(
                        config,
                        layout,
                        [account, *group_peers],
                        target_mailboxes,
                        routing_plan=routing_plan,
                        stop_event=stop_event,
                    )

            # 4. Empty-target safety gate (read-only) before repairing tail or mutating target.
            # Deduplicate shared physical messages across merge-group peers for BOTH Gmail and generic IMAP!
            peer_pinned_profiles: dict[str, list[tuple[frozenset[str], frozenset[str]]]] = {}
            peer_accounted_gmids: set[str] = set()
            peer_gmids_by_content: dict[tuple[str, int], set[str]] = {}
            peer_gmids_by_msgid: dict[str, set[str]] = {}
            peer_uids_by_content: dict[tuple[str, str, int], set[int]] = {}
            if gmail_target:
                accounted_gmids = {e.target_gmail_msgid for e in committed.values() if e.target_gmail_msgid}
                accounted_pending = len(pending)
                for peer in group_peers:
                    try:
                        peer_entries, _ = load_journal(layout, peer.source_email)
                    except (ValueError, KeyError, TypeError) as exc:
                        raise IntegrityGateError(
                            f"Corrupt import.journal.jsonl for peer {peer.source_email}: {exc}",
                            code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                            path=str(layout.journal_path(peer.source_email)),
                        ) from exc
                    for pe in peer_entries:
                        if pe.target_endpoint_sha256 != expected_tgt_sha:
                            raise IntegrityGateError(
                                f"Peer journal for {peer.source_email} is bound to a different target endpoint; "
                                "refusing to share staging directory across different targets",
                                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                                fix_hint="Use a fresh --dir for a different target server or account.",
                            )
                        if routing_digest is not None and pe.routing_plan_sha256 != routing_digest:
                            raise IntegrityGateError(
                                f"Peer journal for {peer.source_email} belongs to a different routing plan",
                                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                            )
                        if routing_digest is None and pe.routing_plan_sha256 is not None:
                            raise IntegrityGateError(
                                f"Peer journal for {peer.source_email} belongs to a routed run while routing is disabled",
                                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                            )
                    peer_c, peer_p = latest_journal_state(peer_entries)
                    for p_entry in peer_c.values():
                        if p_entry.target_gmail_msgid:
                            accounted_gmids.add(p_entry.target_gmail_msgid)
                            peer_accounted_gmids.add(p_entry.target_gmail_msgid)
                            peer_gmids_by_content.setdefault(
                                (p_entry.content_sha256, p_entry.rfc822_size), set()
                            ).add(p_entry.target_gmail_msgid)
                    accounted_pending += len(peer_p)
                    if peer_c:
                        try:
                            peer_recs = {r.canonical_id: r for r in load_manifest_records(layout, peer.source_email)}
                        except (ValueError, KeyError, TypeError) as exc:
                            raise IntegrityGateError(
                                f"Corrupt manifest.jsonl for peer {peer.source_email}: {exc}",
                                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                                path=str(layout.manifest_path(peer.source_email)),
                            ) from exc
                        for p_cid, p_entry in peer_c.items():
                            if p_entry.target_gmail_msgid and p_cid in peer_recs:
                                p_rec = peer_recs[p_cid]
                                if p_rec.message_id_header:
                                    peer_gmids_by_msgid.setdefault(p_rec.message_id_header, set()).add(
                                        p_entry.target_gmail_msgid
                                    )
                                p_dest = resolve_target_destination(
                                    config, p_rec, target_mailboxes, routing_plan=routing_plan
                                )
                                peer_pinned_profiles.setdefault(p_entry.target_gmail_msgid, []).append(
                                    (frozenset(p_dest.system_roles), frozenset(p_dest.custom_labels))
                                )
                group_accounted = len(accounted_gmids) + accounted_pending
            else:
                accounted_uids: set[tuple[str, str, int]] = {
                    (canonical_imap_mailbox_name(e.target_mailbox), e.target_uidvalidity or "", e.target_uid)
                    for e in committed.values()
                    if e.target_uid is not None
                }
                legacy_unpinned = sum(1 for e in committed.values() if e.target_uid is None)
                accounted_pending = len(pending)
                for peer in group_peers:
                    try:
                        peer_entries, _ = load_journal(layout, peer.source_email)
                    except (ValueError, KeyError, TypeError) as exc:
                        raise IntegrityGateError(
                            f"Corrupt import.journal.jsonl for peer {peer.source_email}: {exc}",
                            code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                            path=str(layout.journal_path(peer.source_email)),
                        ) from exc
                    for pe in peer_entries:
                        if pe.target_endpoint_sha256 != expected_tgt_sha:
                            raise IntegrityGateError(
                                f"Peer journal for {peer.source_email} is bound to a different target endpoint; "
                                "refusing to share staging directory across different targets",
                                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                                fix_hint="Use a fresh --dir for a different target server or account.",
                            )
                        if routing_digest is not None and pe.routing_plan_sha256 != routing_digest:
                            raise IntegrityGateError(
                                f"Peer journal for {peer.source_email} belongs to a different routing plan",
                                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                            )
                        if routing_digest is None and pe.routing_plan_sha256 is not None:
                            raise IntegrityGateError(
                                f"Peer journal for {peer.source_email} belongs to a routed run while routing is disabled",
                                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                            )
                    peer_c, peer_p = latest_journal_state(peer_entries)
                    for p_entry in peer_c.values():
                        if p_entry.target_uid is not None:
                            p_mb = canonical_imap_mailbox_name(p_entry.target_mailbox)
                            accounted_uids.add((p_mb, p_entry.target_uidvalidity or "", p_entry.target_uid))
                            peer_uids_by_content.setdefault(
                                (p_mb, p_entry.content_sha256, p_entry.rfc822_size), set()
                            ).add(p_entry.target_uid)
                    legacy_unpinned += sum(1 for e in peer_c.values() if e.target_uid is None)
                    accounted_pending += len(peer_p)
                group_accounted = len(accounted_uids) + legacy_unpinned + accounted_pending
            _imap_op(
                f"empty-target check ({account.target_email})",
                _enforce_empty_target_gate,
                config,
                target_mailboxes,
                group_accounted,
                stop_event=stop_event,
            )

            # Only heal same-dir in_progress reset markers on non-reset recovery AFTER target IMAP setup,
            # capability checks, and empty-target gates all succeed!
            if not panel_reset:
                _heal_same_dir_in_progress_reset_markers()

            # Safe deferred crash-tail repair now that read-only gates passed
            if has_tail:
                repair_journal_tail(layout, account.source_email)
                warnings.append("repaired truncated trailing line in import.journal.jsonl")

            # Seed claimed physical target IDs/UIDs (keyed by mailbox + uidvalidity + uid!) AND per-content counts!
            mb_uidvalidity: dict[str, str] = {}
            perm_cache: dict[str, set[str] | None] = {}
            claimed_target_uids: set[tuple[str, str, int]] = set()
            committed_content_counts: dict[tuple[str, str, int], int] = {}
            for entry in committed.values():
                e_mb = canonical_imap_mailbox_name(entry.target_mailbox)
                ckey = (e_mb, entry.content_sha256, entry.rfc822_size)
                committed_content_counts[ckey] = committed_content_counts.get(ckey, 0) + 1
                if not gmail_target and entry.target_uid is not None and e_mb:
                    cur_uv = _imap_op(f"select uidvalidity {e_mb!r}", _select_uidvalidity, e_mb, mb_uidvalidity)
                    if not entry.target_uidvalidity or not cur_uv or entry.target_uidvalidity == cur_uv:
                        claimed_target_uids.add((e_mb, cur_uv or entry.target_uidvalidity or "", entry.target_uid))

            claimed_gmail_ids: set[str] = {
                e.target_gmail_msgid for e in committed.values() if e.target_gmail_msgid
            }
            ensured_mailboxes: set[str] = {canonical_imap_mailbox_name(m.name) for m in target_mailboxes}

            # 5. Recover any unresolved pending APPEND rows BEFORE normal work
            rec_by_id = {r.canonical_id: r for r in records}
            for cid, pend in sorted(pending.items()):
                if _stop_requested(stop_event):
                    raise OperationCancelledError(f"import cancelled during pending recovery ({account.source_email})")
                rec = rec_by_id[cid]
                validate_staged_rel_path(rec.eml_path, "messages", acct_dir=acct_dir)
                dest = resolve_target_destination(config, rec, target_mailboxes, routing_plan=routing_plan)
                raw_bytes = read_private_file_bytes(acct_dir / rec.eml_path, label="staged payload", trusted_root=layout.root)
                pend_mb = canonical_imap_mailbox_name(pend.target_mailbox or dest.mailbox)
                matches = _imap_op(
                    f"pending recovery search {pend_mb!r}",
                    _search_target_matches,
                    pend_mb,
                    raw_bytes,
                    rec.message_id_header,
                    gmail_target=gmail_target,
                    allow_all_fallback=False,
                    stop_event=stop_event,
                )
                # On Gmail, require a post-APPEND physical ID absent from pre_append_gmail_msgids (and peer commits)
                if gmail_target:
                    baseline = set(pend.pre_append_gmail_msgids or []) | peer_accounted_gmids
                    fresh = _filter_fresh_target_candidates(
                        matches,
                        gmail_target=True,
                        target_mb=pend_mb,
                        baseline_gmail_ids=baseline,
                        claimed_gmail_ids=claimed_gmail_ids,
                        pre_target_uids=None,
                        claimed_target_uids=claimed_target_uids,
                        expected_uv="",
                        observed_uv="",
                        already_committed=0,
                    )
                    if not fresh and rec.message_id_header:
                        matches = _imap_op(
                            f"pending recovery fallback search {pend_mb!r}",
                            _search_target_matches,
                            pend_mb,
                            raw_bytes,
                            rec.message_id_header,
                            gmail_target=True,
                            allow_all_fallback=True,
                            stop_event=stop_event,
                        )
                        fresh = _filter_fresh_target_candidates(
                            matches,
                            gmail_target=True,
                            target_mb=pend_mb,
                            baseline_gmail_ids=baseline,
                            claimed_gmail_ids=claimed_gmail_ids,
                            pre_target_uids=None,
                            claimed_target_uids=claimed_target_uids,
                            expected_uv="",
                            observed_uv="",
                            already_committed=0,
                        )
                    if len(fresh) == 1:
                        matched = fresh[0]
                        assert matched.gmail_msgid is not None
                        if matched.uid is not None:
                            matched_uid = matched.uid
                            if pend_mb not in perm_cache:
                                perm_cache[pend_mb] = _imap_op(
                                    f"fetch PERMANENTFLAGS {pend_mb!r}", fetch_writable_permanent_flags, pend_mb
                                )
                            pend_append_flags, _ = filter_flags_for_target(
                                rec.flags,
                                target_provider=config.target.provider,
                                permanent_flags=perm_cache[pend_mb],
                            )
                            _mark_target_mutated()
                            _imap_op(
                                f"apply pending flags {pend_mb!r}",
                                _apply_missing_flags,
                                pend_mb,
                                matched_uid,
                                pend_append_flags,
                                matched.flags,
                            )
                            _imap_op(
                                f"apply pending Gmail labels {pend_mb!r}",
                                _apply_gmail_destination_attributes,
                                pend_mb,
                                matched_uid,
                                dest,
                                target_mailboxes,
                            )
                        claimed_gmail_ids.add(matched.gmail_msgid)
                        ckey_gm = (pend_mb, rec.content_sha256, rec.rfc822_size)
                        committed_content_counts[ckey_gm] = committed_content_counts.get(ckey_gm, 0) + 1
                        done_entry = JournalEntry(
                            canonical_id=cid,
                            status="committed",
                            action="appended",
                            content_sha256=rec.content_sha256,
                            rfc822_size=rec.rfc822_size,
                            content_binding_sha256=rec.content_binding_sha256,
                            target_mailbox=pend_mb,
                            target_endpoint=tgt_ep_state,
                            target_endpoint_sha256=expected_tgt_sha,
                            target_gmail_msgid=matched.gmail_msgid,
                            source_internaldate=rec.internaldate,
                            target_internaldate=matched.internaldate,
                            routing_plan_sha256=routing_digest,
                            routed_labels=list(dest.custom_labels),
                        )
                        _mark_target_mutated()
                        append_journal_entry(layout, account.source_email, done_entry)
                        committed[cid] = done_entry
                        recovered_pending += 1
                    elif len(fresh) > 1:
                        raise IntegrityGateError(
                            f"Ambiguous post-APPEND Gmail recovery for {cid}: {len(fresh)} candidate physical IDs",
                            code=ErrorCode.PENDING_JOURNAL_BLOCKED,
                        )
                    else:
                        # Append never reached server — proceed to re-append in normal loop below
                        pending.pop(cid, None)
                else:
                    cur_uv = _imap_op(f"select uidvalidity {pend_mb!r}", _select_uidvalidity, pend_mb, mb_uidvalidity)
                    uv_key = cur_uv or ""
                    ckey = (pend_mb, rec.content_sha256, rec.rfc822_size)
                    already_committed = committed_content_counts.get(ckey, 0)
                    pend_pre_uids = set(pend.pre_append_target_uids) if pend.pre_append_target_uids is not None else None
                    candidates = _filter_fresh_target_candidates(
                        matches,
                        gmail_target=False,
                        target_mb=pend_mb,
                        baseline_gmail_ids=set(),
                        claimed_gmail_ids=claimed_gmail_ids,
                        pre_target_uids=pend_pre_uids,
                        claimed_target_uids=claimed_target_uids,
                        expected_uv=pend.target_uidvalidity or "",
                        observed_uv=cur_uv,
                        already_committed=already_committed,
                    )
                    if not candidates and rec.message_id_header:
                        matches, sel_uv_pend = _imap_op(
                            f"pending recovery fallback search {pend_mb!r}",
                            _search_with_uv,
                            pend_mb,
                            raw_bytes,
                            rec.message_id_header,
                            gm=False,
                            fallback=True,
                        )
                        if sel_uv_pend:
                            cur_uv = sel_uv_pend
                            uv_key = cur_uv
                            mb_uidvalidity[pend_mb] = cur_uv
                        candidates = _filter_fresh_target_candidates(
                            matches,
                            gmail_target=False,
                            target_mb=pend_mb,
                            baseline_gmail_ids=set(),
                            claimed_gmail_ids=claimed_gmail_ids,
                            pre_target_uids=pend_pre_uids,
                            claimed_target_uids=claimed_target_uids,
                            expected_uv=pend.target_uidvalidity or "",
                            observed_uv=cur_uv,
                            already_committed=already_committed,
                        )
                    if len(candidates) == 1:
                        # Unique unexplained fresh copy matching SHA-256 + size (tolerates server-adjusted INTERNALDATE!)
                        selected_candidates = candidates
                    else:
                        # Multiple candidates: try INTERNALDATE to disambiguate; fail closed if still ambiguous!
                        selected_candidates = [
                            m for m in candidates
                            if not rec.internaldate or internaldates_equal(m.internaldate, rec.internaldate)
                        ]
                    if len(selected_candidates) == 1:
                        matched = selected_candidates[0]
                        assert matched.uid is not None
                        if rec.internaldate and matched.internaldate and not internaldates_equal(matched.internaldate, rec.internaldate):
                            warnings.append(
                                f"target server adjusted INTERNALDATE on APPEND for {cid}: "
                                f"source={rec.internaldate!r}, target={matched.internaldate!r}"
                            )
                        claimed_target_uids.add((pend_mb, uv_key, matched.uid))
                        committed_content_counts[ckey] = committed_content_counts.get(ckey, 0) + 1
                        done_entry = JournalEntry(
                            canonical_id=cid,
                            status="committed",
                            action="appended",
                            content_sha256=rec.content_sha256,
                            rfc822_size=rec.rfc822_size,
                            content_binding_sha256=rec.content_binding_sha256,
                            target_mailbox=pend_mb,
                            target_endpoint=tgt_ep_state,
                            target_endpoint_sha256=expected_tgt_sha,
                            target_uid=matched.uid,
                            target_uidvalidity=cur_uv or None,
                            source_internaldate=rec.internaldate,
                            target_internaldate=matched.internaldate,
                            routing_plan_sha256=routing_digest,
                        )
                        _mark_target_mutated()
                        append_journal_entry(layout, account.source_email, done_entry)
                        committed[cid] = done_entry
                        recovered_pending += 1
                    elif len(candidates) > 1:
                        raise IntegrityGateError(
                            f"Ambiguous post-APPEND recovery for {cid} in {pend_mb!r}: "
                            f"{len(selected_candidates) or len(candidates)} fresh UIDs",
                            code=ErrorCode.PENDING_JOURNAL_BLOCKED,
                        )
                    else:
                        pending.pop(cid, None)

            # 6. Import each manifest record streaming ONE payload at a time (zero OOM!)
            for rec in records:
                if _stop_requested(stop_event):
                    raise OperationCancelledError(f"import cancelled ({account.source_email})")
                if rec.canonical_id in committed:
                    skipped_committed += 1
                    continue

                dest = resolve_target_destination(config, rec, target_mailboxes, routing_plan=routing_plan)
                if dest.excluded:
                    excluded += 1
                    continue

                target_mb = dest.mailbox
                if target_mb not in ensured_mailboxes:
                    _imap_op(f"ensure mailbox {target_mb!r}", ensure_mailbox_exists, target_mb)
                    ensured_mailboxes.add(target_mb)

                # Validate staged path & read single payload from disk (never buffering whole mailbox!)
                validate_staged_rel_path(rec.eml_path, "messages", acct_dir=acct_dir)
                raw_bytes = read_private_file_bytes(acct_dir / rec.eml_path, label="staged payload", trusted_root=layout.root)

                # Query writable PERMANENTFLAGS via read-write SELECT once per mailbox (RFC 3501 §6.3.2!)
                if target_mb not in perm_cache:
                    perm_vals, sel_uv = _imap_op(f"fetch PERMANENTFLAGS {target_mb!r}", _perm_with_uv, target_mb)
                    perm_cache[target_mb] = perm_vals
                    if sel_uv:
                        mb_uidvalidity[target_mb] = sel_uv
                perm_flags = perm_cache[target_mb]
                cur_uv = mb_uidvalidity.get(target_mb) or _imap_op(
                    f"select uidvalidity {target_mb!r}", _select_uidvalidity, target_mb, mb_uidvalidity
                )
                append_flags, unsupported_kw = filter_flags_for_target(
                    rec.flags,
                    target_provider=config.target.provider,
                    permanent_flags=perm_flags,
                )
                if unsupported_kw:
                    raise IntegrityGateError(
                        f"{account.source_email}/{rec.canonical_id}: target {target_mb!r} does not support "
                        f"IMAP keyword(s): {', '.join(unsupported_kw)}",
                        code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                    )

                # Check for existing reusable target copy (O(1) Message-ID search; fall back to size-filtered ALL
                # whenever HEADER Message-ID misses a known committed or merge-peer copy due to search index lag!)
                existing_matches, sel_uv_pre = _imap_op(
                    f"search existing target copy in {target_mb!r}",
                    _search_with_uv,
                    target_mb,
                    raw_bytes,
                    rec.message_id_header,
                    gm=gmail_target,
                    fallback=False,
                )
                if not gmail_target and sel_uv_pre:
                    cur_uv = sel_uv_pre
                    mb_uidvalidity[target_mb] = sel_uv_pre
                ckey = (target_mb, rec.content_sha256, rec.rfc822_size)
                already_committed = committed_content_counts.get(ckey, 0)
                if rec.message_id_header:
                    need_pre_fallback = len(existing_matches) < already_committed
                    if not need_pre_fallback and gmail_target:
                        expected_peer_gmids = set(
                            peer_gmids_by_content.get((rec.content_sha256, rec.rfc822_size), ())
                        )
                        expected_peer_gmids.update(peer_gmids_by_msgid.get(rec.message_id_header, ()))
                        observed_gmids = {m.gmail_msgid for m in existing_matches if m.gmail_msgid}
                        need_pre_fallback = bool(expected_peer_gmids - observed_gmids)
                    elif not need_pre_fallback and not gmail_target:
                        expected_peer_uids = peer_uids_by_content.get(ckey, set())
                        observed_uids = {m.uid for m in existing_matches if m.uid is not None}
                        need_pre_fallback = bool(expected_peer_uids - observed_uids)
                    if need_pre_fallback:
                        existing_matches, sel_uv_fb = _imap_op(
                            f"fallback search existing target copy in {target_mb!r}",
                            _search_with_uv,
                            target_mb,
                            raw_bytes,
                            rec.message_id_header,
                            gm=gmail_target,
                            fallback=True,
                        )
                        if not gmail_target and sel_uv_fb:
                            cur_uv = sel_uv_fb
                            mb_uidvalidity[target_mb] = sel_uv_fb
                if gmail_target:
                    unclaimed_existing = [
                        m for m in existing_matches
                        if m.gmail_msgid
                        and m.gmail_msgid not in claimed_gmail_ids
                        and _gmail_copy_compatible_for_reuse(m, dest, peer_pinned_profiles)
                    ]
                else:
                    # Multiplicity guard: only reuse when target has strictly more copies than already committed by this source
                    cur_uv_key = cur_uv or ""
                    unclaimed_existing = (
                        [
                            m for m in existing_matches
                            if m.uid is not None and (target_mb, cur_uv_key, m.uid) not in claimed_target_uids
                        ]
                        if len(existing_matches) > already_committed
                        else []
                    )

                reuse_mailbox = target_mb
                if (
                    not unclaimed_existing
                    and gmail_target
                    and (config.migration.target_mode == "merge" or config.migration.merge_mode == "many_to_one")
                    and not ({"sent", "drafts", "trash", "spam"} & set(dest.system_roles))
                ):
                    all_mail_mb = find_gmail_system_mailbox("all", target_mailboxes)
                    if all_mail_mb and all_mail_mb != target_mb:
                        all_matches = _imap_op(
                            f"search All Mail copy in {all_mail_mb!r}",
                            _search_target_matches,
                            all_mail_mb,
                            raw_bytes,
                            rec.message_id_header,
                            gmail_target=True,
                            allow_all_fallback=False,
                            stop_event=stop_event,
                        )
                        if rec.message_id_header:
                            expected_all_gmids = set(
                                peer_gmids_by_content.get((rec.content_sha256, rec.rfc822_size), ())
                            )
                            expected_all_gmids.update(peer_gmids_by_msgid.get(rec.message_id_header, ()))
                            observed_all_gmids = {m.gmail_msgid for m in all_matches if m.gmail_msgid}
                            if expected_all_gmids - observed_all_gmids:
                                all_matches = _imap_op(
                                    f"fallback search All Mail copy in {all_mail_mb!r}",
                                    _search_target_matches,
                                    all_mail_mb,
                                    raw_bytes,
                                    rec.message_id_header,
                                    gmail_target=True,
                                    allow_all_fallback=True,
                                    stop_event=stop_event,
                                )
                        all_unclaimed = [
                            m
                            for m in all_matches
                            if m.gmail_msgid
                            and m.gmail_msgid not in claimed_gmail_ids
                            and _gmail_copy_compatible_for_reuse(m, dest, peer_pinned_profiles)
                        ]
                        if all_unclaimed:
                            unclaimed_existing = all_unclaimed
                            reuse_mailbox = all_mail_mb

                if unclaimed_existing and (
                    config.migration.target_mode == "merge" or config.migration.merge_mode == "many_to_one"
                ):
                    reused = unclaimed_existing[0]
                    reused_uid = reused.uid
                    # Reconcile any missing IMAP flags BEFORE committing `existing` so validation never wedges!
                    if reused_uid is not None:
                        _mark_target_mutated()
                        _imap_op(
                            f"reconcile flags on existing {reuse_mailbox!r}",
                            _apply_missing_flags,
                            reuse_mailbox,
                            reused_uid,
                            append_flags,
                            reused.flags,
                        )
                    if gmail_target and reused.gmail_msgid:
                        claimed_gmail_ids.add(reused.gmail_msgid)
                        eff_dest = dest
                        if reuse_mailbox != target_mb:
                            extra_roles = list(dest.system_roles)
                            if target_mb.upper() == "INBOX" and "inbox" not in extra_roles:
                                extra_roles.append("inbox")
                            elif (
                                target_mb == find_gmail_system_mailbox("important", target_mailboxes)
                                and "important" not in extra_roles
                            ):
                                extra_roles.append("important")
                            eff_dest = dataclasses.replace(dest, system_roles=tuple(extra_roles))
                        if reused_uid is not None:
                            _mark_target_mutated()
                            _imap_op(
                                f"reconcile Gmail labels on existing {reuse_mailbox!r}",
                                _apply_gmail_destination_attributes,
                                reuse_mailbox,
                                reused_uid,
                                eff_dest,
                                target_mailboxes,
                            )
                    elif reused.uid is not None:
                        claimed_target_uids.add((target_mb, cur_uv or "", reused.uid))

                    date_differs = bool(rec.internaldate and not internaldates_equal(reused.internaldate, rec.internaldate))
                    if date_differs:
                        warnings.append(
                            f"existing-content-reuse date drift for {rec.canonical_id}: "
                            f"source={rec.internaldate!r}, target={reused.internaldate!r}"
                        )
                    entry = JournalEntry(
                        canonical_id=rec.canonical_id,
                        status="committed",
                        action="existing",
                        content_sha256=rec.content_sha256,
                        rfc822_size=rec.rfc822_size,
                        content_binding_sha256=rec.content_binding_sha256,
                        target_mailbox=target_mb,
                        target_endpoint=tgt_ep_state,
                        target_endpoint_sha256=expected_tgt_sha,
                        target_gmail_msgid=reused.gmail_msgid if gmail_target else None,
                        target_uid=reused.uid if not gmail_target else None,
                        target_uidvalidity=(cur_uv or None) if not gmail_target else None,
                        source_internaldate=rec.internaldate,
                        target_internaldate=reused.internaldate,
                        internaldate_provenance=EXISTING_REUSE_PROVENANCE if date_differs else "",
                        internaldate_origin_action="existing" if date_differs else "",
                        routing_plan_sha256=routing_digest,
                        routed_labels=list(dest.custom_labels),
                    )
                    _mark_target_mutated()
                    append_journal_entry(layout, account.source_email, entry)
                    committed[rec.canonical_id] = entry
                    committed_content_counts[ckey] = already_committed + 1
                    reused_existing += 1
                    continue

                # Record durable write-ahead pending row BEFORE IMAP APPEND!
                pre_gmail_ids = (
                    sorted({m.gmail_msgid for m in existing_matches if m.gmail_msgid})
                    if gmail_target
                    else None
                )
                pre_target_uids = (
                    sorted({m.uid for m in existing_matches if m.uid is not None})
                    if not gmail_target
                    else None
                )
                pend_entry = JournalEntry(
                    canonical_id=rec.canonical_id,
                    status="pending",
                    action="append-started",
                    content_sha256=rec.content_sha256,
                    rfc822_size=rec.rfc822_size,
                    content_binding_sha256=rec.content_binding_sha256,
                    target_mailbox=target_mb,
                    target_endpoint=tgt_ep_state,
                    target_endpoint_sha256=expected_tgt_sha,
                    pre_append_gmail_msgids=pre_gmail_ids,
                    target_uidvalidity=(cur_uv or None) if not gmail_target else None,
                    pre_append_target_uids=pre_target_uids,
                    source_internaldate=rec.internaldate,
                    routing_plan_sha256=routing_digest,
                    routed_labels=list(dest.custom_labels),
                )
                _mark_target_mutated()
                append_journal_entry(layout, account.source_email, pend_entry)

                # Throttle & non-idempotent APPEND: never blindly retry on a broken socket!
                # On transient disconnect, reconnect cleanly and check baseline before re-appending.
                wire_payload = imap_wire_bytes(raw_bytes)
                rate_limiter.wait_for(len(wire_payload), stop_event=stop_event, label=f"import {account.source_email}")
                date_arg = internaldate_for_append(rec.internaldate)
                flags_arg = f"({append_flags})" if append_flags else ""

                pre_uids_set = set(pre_target_uids or [])
                baseline_set = set(pre_gmail_ids or []) | peer_accounted_gmids
                confirmed: ParsedFetch | None = None

                for attempt in range(1, max_attempts + 1):
                    if _stop_requested(stop_event):
                        raise OperationCancelledError(f"import cancelled ({account.source_email})")
                    try:
                        if imap_session is None:
                            stack.close()
                            imap_session = stack.enter_context(imap_factory(config, account, "target"))
                        st, resp = imap_session.append(quote_mailbox_name(target_mb), flags_arg, date_arg, wire_payload)
                        if st != "OK":
                            msg_app = f"IMAP APPEND to {target_mb!r} failed: {st} {_imap_resp_text(resp)}".strip()
                            raise ConnectivityError(
                                msg_app,
                                code=ErrorCode.IMAP_OPERATION_FAILED,
                                retryable=is_transient_imap_error(RuntimeError(msg_app)),
                            )
                        break
                    except BaseException as exc:
                        if isinstance(exc, OperationCancelledError) or _stop_requested(stop_event):
                            raise OperationCancelledError(f"import cancelled ({account.source_email})") from exc
                        if attempt >= max_attempts or not is_transient_imap_error(exc):
                            if not isinstance(exc, ConnectivityError) and isinstance(
                                exc, (imaplib.IMAP4.error, TimeoutError, ConnectionError, ssl.SSLError)
                            ):
                                raise ConnectivityError(
                                    f"IMAP APPEND to {target_mb!r} failed: {exc}",
                                    code=ErrorCode.IMAP_OPERATION_FAILED,
                                    retryable=is_transient_imap_error(exc),
                                    fix_hint="Check network stability and target IMAP server health, then rerun to resume safely.",
                                ) from exc
                            raise
                        # Bounded reconnect + probe retry loop: NEVER blindly send another APPEND
                        # until we have verified whether the interrupted APPEND landed on the server!
                        imap_session = None
                        probe: list[ParsedFetch] | None = None
                        fresh_probe: list[ParsedFetch] = []
                        probe_uv = cur_uv
                        for probe_attempt in range(attempt, max_attempts + 1):
                            delay = min(60.0, 1.0 * (2.0 ** (probe_attempt - 1)))
                            wait = getattr(stop_event, "wait", None)
                            if callable(wait):
                                if wait(delay):
                                    raise OperationCancelledError(
                                        f"import cancelled during append retry ({account.source_email})"
                                    ) from None
                            else:
                                time.sleep(delay)
                            try:
                                stack.close()
                                imap_session = stack.enter_context(imap_factory(config, account, "target"))
                                probe = _search_target_matches(
                                    imap_session,
                                    target_mb,
                                    raw_bytes,
                                    rec.message_id_header,
                                    gmail_target=gmail_target,
                                    allow_all_fallback=False,
                                    stop_event=stop_event,
                                )
                                probe_uv = parse_uidvalidity(imap_session) or cur_uv
                                fresh_probe = _filter_fresh_target_candidates(
                                    probe,
                                    gmail_target=gmail_target,
                                    target_mb=target_mb,
                                    baseline_gmail_ids=baseline_set,
                                    claimed_gmail_ids=claimed_gmail_ids,
                                    pre_target_uids=pre_uids_set,
                                    claimed_target_uids=claimed_target_uids,
                                    expected_uv=cur_uv,
                                    observed_uv=probe_uv,
                                    already_committed=already_committed,
                                )
                                if not fresh_probe and rec.message_id_header:
                                    probe = _search_target_matches(
                                        imap_session,
                                        target_mb,
                                        raw_bytes,
                                        rec.message_id_header,
                                        gmail_target=gmail_target,
                                        allow_all_fallback=True,
                                        stop_event=stop_event,
                                    )
                                    probe_uv = parse_uidvalidity(imap_session) or cur_uv
                                    fresh_probe = _filter_fresh_target_candidates(
                                        probe,
                                        gmail_target=gmail_target,
                                        target_mb=target_mb,
                                        baseline_gmail_ids=baseline_set,
                                        claimed_gmail_ids=claimed_gmail_ids,
                                        pre_target_uids=pre_uids_set,
                                        claimed_target_uids=claimed_target_uids,
                                        expected_uv=cur_uv,
                                        observed_uv=probe_uv,
                                        already_committed=already_committed,
                                    )
                                break
                            except BaseException as probe_exc:
                                imap_session = None
                                if isinstance(probe_exc, OperationCancelledError) or _stop_requested(stop_event):
                                    raise OperationCancelledError(
                                        f"import cancelled during append reconnect ({account.source_email})"
                                    ) from probe_exc
                                if probe_attempt >= max_attempts or not is_transient_imap_error(probe_exc):
                                    if not isinstance(probe_exc, ConnectivityError) and isinstance(
                                        probe_exc, (imaplib.IMAP4.error, TimeoutError, ConnectionError, ssl.SSLError)
                                    ):
                                        raise ConnectivityError(
                                            f"IMAP APPEND recovery probe failed on {target_mb!r}: {probe_exc}",
                                            code=ErrorCode.IMAP_OPERATION_FAILED,
                                            retryable=is_transient_imap_error(probe_exc),
                                            fix_hint="Check network stability and target IMAP server health, then rerun to resume safely.",
                                        ) from probe_exc
                                    raise
                        assert probe is not None

                        if len(fresh_probe) == 1:
                            confirmed = fresh_probe[0]
                            if not gmail_target and probe_uv:
                                mb_uidvalidity[target_mb] = probe_uv
                                cur_uv = probe_uv
                            break
                        if len(fresh_probe) > 1:
                            kind_lbl = "Gmail" if gmail_target else "UID"
                            raise IntegrityGateError(
                                f"Ambiguous post-APPEND {kind_lbl} recovery for {rec.canonical_id}: "
                                f"{len(fresh_probe)} fresh candidates",
                                code=ErrorCode.PENDING_JOURNAL_BLOCKED,
                            ) from exc
                        # APPEND did not land; refresh baseline UV/UIDs/Gmail IDs before retrying APPEND!
                        if gmail_target:
                            baseline_set |= {m.gmail_msgid for m in probe if m.gmail_msgid}
                        elif probe_uv:
                            cur_uv = probe_uv
                            mb_uidvalidity[target_mb] = probe_uv
                            pre_uids_set = {m.uid for m in probe if m.uid is not None}

                # Confirm post-APPEND presence & bind target Gmail ID / UID
                post_uv = cur_uv
                if confirmed is None:
                    post_matches, post_uv_raw = _imap_op(
                        f"post-APPEND confirmation search in {target_mb!r}",
                        _search_with_uv,
                        target_mb,
                        raw_bytes,
                        rec.message_id_header,
                        gm=gmail_target,
                        fallback=False,
                    )
                    post_uv = post_uv_raw or cur_uv
                    fresh_post = _filter_fresh_target_candidates(
                        post_matches,
                        gmail_target=gmail_target,
                        target_mb=target_mb,
                        baseline_gmail_ids=baseline_set,
                        claimed_gmail_ids=claimed_gmail_ids,
                        pre_target_uids=pre_uids_set,
                        claimed_target_uids=claimed_target_uids,
                        expected_uv=cur_uv,
                        observed_uv=post_uv,
                        already_committed=already_committed,
                    )
                    if not fresh_post and rec.message_id_header:
                        post_matches, post_uv_fb = _imap_op(
                            f"post-APPEND fallback confirmation search in {target_mb!r}",
                            _search_with_uv,
                            target_mb,
                            raw_bytes,
                            rec.message_id_header,
                            gm=gmail_target,
                            fallback=True,
                        )
                        post_uv = post_uv_fb or cur_uv
                        fresh_post = _filter_fresh_target_candidates(
                            post_matches,
                            gmail_target=gmail_target,
                            target_mb=target_mb,
                            baseline_gmail_ids=baseline_set,
                            claimed_gmail_ids=claimed_gmail_ids,
                            pre_target_uids=pre_uids_set,
                            claimed_target_uids=claimed_target_uids,
                            expected_uv=cur_uv,
                            observed_uv=post_uv,
                            already_committed=already_committed,
                        )

                    if gmail_target:
                        if not fresh_post and peer_accounted_gmids:
                            # If Gmail deduplicated an APPEND (e.g. into [Gmail]/Sent Mail) onto a compatible peer physical copy,
                            # recognize and bind that unique peer copy instead of wedging with PENDING_JOURNAL_BLOCKED!
                            dedup_peer = [
                                m
                                for m in post_matches
                                if m.gmail_msgid
                                and m.gmail_msgid in peer_accounted_gmids
                                and m.gmail_msgid not in claimed_gmail_ids
                                and _gmail_copy_compatible_for_reuse(m, dest, peer_pinned_profiles)
                            ]
                            if len(dedup_peer) == 1:
                                fresh_post = dedup_peer
                        if len(fresh_post) != 1:
                            raise IntegrityGateError(
                                f"Post-APPEND confirmation for {rec.canonical_id} found {len(fresh_post)} fresh Gmail ID(s); expected 1",
                                code=ErrorCode.PENDING_JOURNAL_BLOCKED,
                            )
                        confirmed = fresh_post[0]
                    else:
                        if not fresh_post:
                            raise IntegrityGateError(
                                f"Post-APPEND confirmation failed for {rec.canonical_id} in {target_mb!r}",
                                code=ErrorCode.PENDING_JOURNAL_BLOCKED,
                            )
                        if len(fresh_post) == 1:
                            confirmed = fresh_post[0]
                        else:
                            narrowed = [
                                m
                                for m in fresh_post
                                if not rec.internaldate or internaldates_equal(m.internaldate, rec.internaldate)
                            ]
                            if len(narrowed) > 1 and append_flags:
                                exp_flags_u = {tok.upper() for tok in append_flags.split()}
                                flag_narrowed = [
                                    m for m in narrowed if exp_flags_u <= {fl.upper() for fl in m.flags}
                                ]
                                if flag_narrowed:
                                    narrowed = flag_narrowed
                            if len(narrowed) != 1:
                                raise IntegrityGateError(
                                    f"Ambiguous post-APPEND confirmation for {rec.canonical_id} in {target_mb!r}: "
                                    f"{len(narrowed) or len(fresh_post)} candidate UIDs",
                                    code=ErrorCode.PENDING_JOURNAL_BLOCKED,
                                )
                            confirmed = narrowed[0]

                if gmail_target:
                    assert confirmed.gmail_msgid is not None
                    claimed_gmail_ids.add(confirmed.gmail_msgid)
                    confirmed_uid = confirmed.uid
                    if confirmed_uid is not None:
                        confirmed_flags = confirmed.flags
                        _imap_op(
                            f"apply post-APPEND flags in {target_mb!r}",
                            _apply_missing_flags,
                            target_mb,
                            confirmed_uid,
                            append_flags,
                            confirmed_flags,
                        )
                        _imap_op(
                            f"apply post-APPEND Gmail labels in {target_mb!r}",
                            _apply_gmail_destination_attributes,
                            target_mb,
                            confirmed_uid,
                            dest,
                            target_mailboxes,
                        )
                else:
                    assert confirmed.uid is not None
                    if post_uv:
                        mb_uidvalidity[target_mb] = post_uv
                        cur_uv = post_uv
                    claimed_target_uids.add((target_mb, cur_uv or "", confirmed.uid))

                # Fix v1 bug: only fail date mismatch if source had a non-empty INTERNALDATE!
                if rec.internaldate and confirmed.internaldate and not internaldates_equal(confirmed.internaldate, rec.internaldate):
                    warnings.append(
                        f"target server adjusted INTERNALDATE on APPEND for {rec.canonical_id}: "
                        f"source={rec.internaldate!r}, target={confirmed.internaldate!r}"
                    )

                done = JournalEntry(
                    canonical_id=rec.canonical_id,
                    status="committed",
                    action="appended",
                    content_sha256=rec.content_sha256,
                    rfc822_size=rec.rfc822_size,
                    content_binding_sha256=rec.content_binding_sha256,
                    target_mailbox=target_mb,
                    target_endpoint=tgt_ep_state,
                    target_endpoint_sha256=expected_tgt_sha,
                    target_gmail_msgid=confirmed.gmail_msgid if gmail_target else None,
                    target_uid=confirmed.uid if not gmail_target else None,
                    target_uidvalidity=(cur_uv or None) if not gmail_target else None,
                    source_internaldate=rec.internaldate,
                    target_internaldate=confirmed.internaldate,
                    routing_plan_sha256=routing_digest,
                    routed_labels=list(dest.custom_labels),
                )
                _mark_target_mutated()
                append_journal_entry(layout, account.source_email, done)
                committed[rec.canonical_id] = done
                committed_content_counts[ckey] = already_committed + 1
                appended += 1

        return AccountImportSummary(
            source_email=account.source_email,
            target_email=account.target_email,
            appended=appended,
            reused_existing=reused_existing,
            skipped_committed=skipped_committed,
            excluded=excluded,
            recovered_pending=recovered_pending,
            warnings=warnings,
        )

    if hold_target_lock:
        with global_target_lock(config, account, stop_event=stop_event):
            return _run_locked()
    return _run_locked()


def _check_gmail_merge_group_allocations(
    config: MigrationConfig,
    layout: StagingLayout,
    group_accounts: Sequence[AccountConfig],
    target_mailboxes: Sequence[MailboxInfo],
    *,
    routing_plan: RoutingPlan | None = None,
    stop_event: object | None = None,
) -> None:
    """Verify cross-account Gmail merge-group allocations are compatible (supports localized SPECIAL-USE mailboxes)."""
    if config.target.provider != "gmail" or len(group_accounts) <= 1:
        return
    alloc_entries: list[dict[str, Any]] = []
    for acct in group_accounts:
        mpath = layout.manifest_path(acct.source_email)
        assert_no_symlink(mpath, label="manifest.jsonl", trusted_root=layout.root)
        if not mpath.exists():
            continue
        try:
            recs = load_manifest_records(layout, acct.source_email)
            j_entries, _ = load_journal(layout, acct.source_email)
        except (ValueError, KeyError, TypeError) as exc:
            raise IntegrityGateError(
                f"Corrupt staging artifact for {acct.source_email}: {exc}",
                code=ErrorCode.INTEGRITY_GATE_BLOCKED,
                fix_hint="Inspect staging artifacts with `mailmigrate ai diagnose`.",
            ) from exc
        committed_map, _ = latest_journal_state(j_entries)
        for rec in recs:
            dest = resolve_target_destination(config, rec, target_mailboxes, routing_plan=routing_plan)
            if dest.excluded:
                continue
            dt_key = str(parse_internaldate_utc(rec.internaldate) or "")
            j_row = committed_map.get(rec.canonical_id)
            alloc_entries.append(
                {
                    "source_account": acct.source_email,
                    "canonical_id": rec.canonical_id,
                    "content_key": (rec.rfc822_size, rec.content_sha256, dt_key),
                    "system_roles": frozenset(dest.system_roles),
                    "custom_labels": frozenset(dest.custom_labels),
                    "target_gmail_msgid": j_row.target_gmail_msgid if j_row else None,
                    "_eml_path": rec.eml_path,
                }
            )
    if not alloc_entries:
        return
    # Normalize LF vs CRLF wire identity ONLY for cross-source pins sharing a target_gmail_msgid
    # whose raw staged sizes/hashes differ (avoids disk I/O in common cases while preventing false rejects!)
    by_pin: dict[str, list[dict[str, Any]]] = {}
    for ae in alloc_entries:
        gmid = ae.get("target_gmail_msgid")
        if gmid:
            by_pin.setdefault(gmid, []).append(ae)
    for pinned_group in by_pin.values():
        if len(pinned_group) > 1 and len({e["content_key"][:2] for e in pinned_group}) > 1:
            for entry_item in pinned_group:
                eml_rel = entry_item.get("_eml_path")
                if not eml_rel:
                    continue
                with contextlib.suppress(Exception):
                    acct_dir = layout.account_dir(entry_item["source_account"])
                    validate_staged_rel_path(eml_rel, "messages", acct_dir=acct_dir)
                    wire = imap_wire_bytes(
                        read_private_file_bytes(
                            acct_dir / eml_rel, label="staged payload", trusted_root=layout.root
                        )
                    )
                    entry_item["content_key"] = (
                        len(wire),
                        hashlib.sha256(wire).hexdigest(),
                        entry_item["content_key"][2],
                    )
    require_gmail_allocations_compatible(alloc_entries, stop_event=stop_event)


check_gmail_merge_group_allocations = _check_gmail_merge_group_allocations


@dataclasses.dataclass(frozen=True)
class _MergeGroupWorkItem(HasLabel):
    group_key: str
    accounts: tuple[AccountConfig, ...]

    @property
    def label(self) -> str:
        return self.group_key


def import_all(
    config: MigrationConfig,
    staging_dir: str | Any,
    *,
    routing_plan: RoutingPlan | None = None,
    max_workers: int = 4,
    ignore_errors: bool = False,
    stop_event: object | None = None,
    imap_factory: ImapFactory = open_imap_connection,
    panel_provision_cb: Callable[[AccountConfig], None] | None = None,
    panel_reset: bool = False,
    hold_workflow_lock: bool = True,
) -> tuple[list[AccountImportSummary], list[tuple[AccountConfig, BaseException]]]:
    """Import all accounts: serial within each merge group, parallel across distinct targets."""
    layout = StagingLayout(staging_dir)
    shared_limiter = RateLimiter(config.limits.max_bytes_per_second)
    groups = [
        _MergeGroupWorkItem(group_key=k, accounts=tuple(accts))
        for k, accts in config.merge_groups().items()
    ]

    def run_group(group: _MergeGroupWorkItem) -> tuple[list[AccountImportSummary], list[tuple[AccountConfig, BaseException]]]:
        # Pre-check Gmail merge-group duplicate allocation compatibility before mutating target!
        _check_gmail_merge_group_allocations(
            config,
            layout,
            group.accounts,
            (),
            routing_plan=routing_plan,
            stop_event=stop_event,
        )

        ok_list: list[AccountImportSummary] = []
        err_list: list[tuple[AccountConfig, BaseException]] = []
        for acct in group.accounts:
            try:
                ok_list.append(
                    import_account(
                        config,
                        acct,
                        layout,
                        routing_plan=routing_plan,
                        stop_event=stop_event,
                        imap_factory=imap_factory,
                        limiter=shared_limiter,
                        panel_provision_cb=panel_provision_cb,
                        panel_reset=panel_reset,
                        hold_target_lock=True,
                    )
                )
            except BaseException as exc:
                tag_exception_account(exc, acct.label, acct.source_email)
                if isinstance(exc, OperationCancelledError) or not ignore_errors:
                    raise
                err_list.append((acct, exc))
        return ok_list, err_list

    def _run() -> tuple[list[AccountImportSummary], list[tuple[AccountConfig, BaseException]]]:
        group_ok, group_err = run_parallel(
            "import",
            groups,
            run_group,
            max_workers=max_workers,
            stop_on_error=not ignore_errors,
            stop_event=stop_event,
        )
        summaries: list[AccountImportSummary] = []
        failures: list[tuple[AccountConfig, BaseException]] = []
        for _, (oks, errs) in group_ok:
            summaries.extend(oks)
            failures.extend(errs)
        for grp, exc in group_err:
            failures.append((grp.accounts[0], exc))
        return summaries, failures

    if hold_workflow_lock:
        with workflow_lock(layout.root, stop_event=stop_event):
            return _run()
    return _run()

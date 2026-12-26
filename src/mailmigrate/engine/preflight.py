"""Fast connectivity tests and metadata-only preflight checks.

Fixes verified v1 bugs:
- Uses batched `UID FETCH` (200 UIDs/call) instead of 1 RTT per message.
- NEVER downloads full message bodies (`BODY.PEEK[]`) during preflight.
- Reports unverified Gmail IMAP visibility as a clear preflight issue instead of crashing config load.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from typing import Any

from mailmigrate.config.models import AccountConfig, MigrationConfig
from mailmigrate.errors import (
    ConnectivityError,
    ErrorCode,
    ExitCode,
    MailMigrateError,
    OperationCancelledError,
    StructuredError,
    error_to_structured,
)
from mailmigrate.executor import run_parallel
from mailmigrate.imap.codec import MailboxInfo, parse_batch_fetch_responses
from mailmigrate.imap.protocol import (
    ImapFactory,
    ImapSession,
    fetch_all_uids_and_uidvalidity,
    fetch_gmail_unique_msgids_and_bytes,
    get_capabilities,
    imap_response_text,
    list_selectable_mailboxes,
    open_imap_connection,
)
from mailmigrate.imap.retry import is_transient_imap_error, with_retry
from mailmigrate.integrations.panels import PanelClient, build_panel_client
from mailmigrate.routing.models import SourceFolder, TargetLabel
from mailmigrate.storage.layout import is_same_mailbox_endpoint

FETCH_BATCH_SIZE = 200


@dataclasses.dataclass
class AccountPreflight:
    source_email: str
    target_email: str
    ok: bool
    source_folders: list[SourceFolder]
    target_mailboxes: list[MailboxInfo]
    estimated_messages: int
    estimated_bytes: int
    source_capabilities: list[str]
    target_capabilities: list[str]
    issues: list[str]
    warnings: list[str]
    structured_errors: list[StructuredError] = dataclasses.field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "from": self.source_email,
            "to": self.target_email,
            "ok": self.ok,
            "source_folders": [f.to_dict() for f in self.source_folders],
            "target_mailbox_count": len(self.target_mailboxes),
            "estimated_messages": self.estimated_messages,
            "estimated_bytes": self.estimated_bytes,
            "issues": list(self.issues),
            "warnings": list(self.warnings),
        }


@dataclasses.dataclass
class PreflightResult:
    ok: bool
    accounts: list[AccountPreflight]
    total_estimated_messages: int
    total_estimated_bytes: int
    target_available_bytes: int | None
    issues: list[str]
    warnings: list[str]
    structured_errors: list[StructuredError] = dataclasses.field(default_factory=list)
    exit_code: ExitCode = ExitCode.OK

    def all_source_folders(self) -> list[SourceFolder]:
        folders: list[SourceFolder] = []
        for acct in self.accounts:
            folders.extend(acct.source_folders)
        return folders

    def target_labels_inventory(self) -> list[TargetLabel]:
        seen: set[tuple[str, str]] = set()
        labels: list[TargetLabel] = []
        for acct in self.accounts:
            for mb in acct.target_mailboxes:
                key = ("mailbox", mb.name)
                if key not in seen:
                    seen.add(key)
                    labels.append(TargetLabel(name=mb.name, kind="mailbox"))
        return labels

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "account_count": len(self.accounts),
            "total_estimated_messages": self.total_estimated_messages,
            "total_estimated_bytes": self.total_estimated_bytes,
            "target_available_bytes": self.target_available_bytes,
            "accounts": [a.to_dict() for a in self.accounts],
            "issues": list(self.issues),
            "warnings": list(self.warnings),
        }


def _has_all_mail_mailbox(mailboxes: Sequence[MailboxInfo]) -> bool:
    return any(any(a.casefold() in {"\\all", "\\allmail"} for a in m.attributes) for m in mailboxes)


def _should_skip_preflight_folder(provider: str, mb: MailboxInfo) -> bool:
    return provider == "icloud" and mb.name.casefold() == "vip"


def _estimate_mailbox_sizes_batched(
    imap: ImapSession,
    mailbox: str,
    *,
    gmail_extensions: bool,
    stop_event: object | None = None,
) -> tuple[int, int, set[str]]:
    """Estimate `(message_count, total_bytes, seen_gmail_msgids)` using batched metadata-only FETCH."""
    uids, _ = fetch_all_uids_and_uidvalidity(imap, mailbox)
    if not uids:
        return 0, 0, set()

    total_bytes = 0
    seen_gmids: set[str] = set()
    items = "(UID RFC822.SIZE X-GM-MSGID)" if gmail_extensions else "(UID RFC822.SIZE)"

    for start in range(0, len(uids), FETCH_BATCH_SIZE):
        is_set = getattr(stop_event, "is_set", None)
        if callable(is_set) and is_set():
            raise OperationCancelledError("preflight cancelled during size estimation")
        chunk = uids[start : start + FETCH_BATCH_SIZE]
        uid_set = ",".join(str(u) for u in chunk)
        status, data = imap.uid("fetch", uid_set, items)
        if status != "OK":
            detail = imap_response_text(data)
            msg_pf = f"Batched UID FETCH failed in {mailbox!r} ({uid_set[:32]}): {status} {detail}".strip()
            raise ConnectivityError(
                msg_pf,
                code=ErrorCode.IMAP_OPERATION_FAILED,
                retryable=is_transient_imap_error(RuntimeError(msg_pf)),
            )
        parsed = parse_batch_fetch_responses(data or [])
        for row in parsed:
            if gmail_extensions and row.gmail_msgid:
                if row.gmail_msgid in seen_gmids:
                    continue
                seen_gmids.add(row.gmail_msgid)
            total_bytes += int(row.rfc822_size or 0)
    return len(seen_gmids) if (gmail_extensions and seen_gmids) else len(uids), total_bytes, seen_gmids


def test_connectivity(
    config: MigrationConfig,
    *,
    roles: Sequence[str] = ("source", "target"),
    max_workers: int = 4,
    stop_event: object | None = None,
    imap_factory: ImapFactory = open_imap_connection,
    panel_client: PanelClient | None = None,
    stop_on_error: bool = True,
) -> list[dict[str, Any]]:
    """Verify IMAP login & LIST capability (and panel reachability for unprovisioned targets)."""
    panel_existing_by_domain: dict[str, set[str]] | None = None
    panel_name = config.target.panel.panel_type if config.target.panel is not None else ""
    if "target" in roles and config.target.panel is not None:
        active_panel = panel_client if panel_client is not None else build_panel_client(config.target.panel)
        panel_name = active_panel.panel_name
        panel_existing_by_domain = {}
        target_domains = sorted(
            {acct.target_email.rsplit("@", 1)[1].lower() for acct in config.accounts if "@" in acct.target_email}
        )
        for dom in target_domains:
            panel_existing_by_domain[dom] = {
                u.split("@", 1)[0].casefold() for u in active_panel.list_mailboxes(dom)
            }

    def check_one(acct: AccountConfig) -> dict[str, Any]:
        entry: dict[str, Any] = {"account": acct.label, "roles": {}}
        for role in roles:
            if role == "target" and panel_existing_by_domain is not None and "@" in acct.target_email:
                local_part, dom = acct.target_email.rsplit("@", 1)
                if local_part.casefold() not in panel_existing_by_domain.get(dom.lower(), set()):
                    entry["roles"]["target"] = {
                        "ok": True,
                        "status": "pending_panel_provisioning",
                        "panel": panel_name,
                        "message": (
                            f"Target mailbox {acct.target_email} does not exist yet; "
                            f"will be auto-created via {panel_name} during import/run."
                        ),
                    }
                    continue

            def _connect(r: str = role) -> dict[str, Any]:
                with imap_factory(config, acct, r) as imap:
                    caps = sorted(get_capabilities(imap))
                    mbs = list_selectable_mailboxes(imap)
                    return {"ok": True, "mailbox_count": len(mbs), "capabilities_count": len(caps)}

            if stop_on_error:
                entry["roles"][role] = with_retry(
                    _connect,
                    attempts=config.limits.retry_max_attempts,
                    label=f"connect {role} ({acct.label})",
                    stop_event=stop_event,
                )
            else:
                try:
                    entry["roles"][role] = with_retry(
                        _connect,
                        attempts=config.limits.retry_max_attempts,
                        label=f"connect {role} ({acct.label})",
                        stop_event=stop_event,
                    )
                except OperationCancelledError:
                    raise
                except Exception as exc:
                    se = error_to_structured(exc)
                    tagged_msg = (
                        se.message
                        if (acct.source_email in se.message or acct.label in se.message)
                        else f"{acct.label} ({role}): {se.message}"
                    )
                    tagged_se = dataclasses.replace(se, message=tagged_msg)
                    role_ec = (
                        exc.exit_code
                        if isinstance(exc, MailMigrateError)
                        else (
                            ExitCode.CONNECTIVITY_OR_REMOTE
                            if se.category in {"connectivity", "remote_api"}
                            else ExitCode.INTERNAL_ERROR
                        )
                    )
                    entry["roles"][role] = {
                        "ok": False,
                        "error": tagged_se.message,
                        "code": tagged_se.code,
                        "structured_error": tagged_se.to_dict(),
                        "exit_code": int(role_ec),
                    }
        return entry

    ok_pairs, _ = run_parallel(
        "connectivity",
        config.accounts,
        check_one,
        max_workers=max_workers,
        stop_on_error=stop_on_error,
        stop_event=stop_event,
    )
    return [res for _, res in ok_pairs]


def run_preflight(
    config: MigrationConfig,
    *,
    max_workers: int = 4,
    estimate_sizes: bool = True,
    stop_event: object | None = None,
    imap_factory: ImapFactory = open_imap_connection,
    panel_client: PanelClient | None = None,
    panel_reset: bool = False,
) -> PreflightResult:
    """Inspect source & target accounts, Gmail readiness, folder inventories, panel mailboxes, and capacity."""
    # When target.panel is configured, check which target mailboxes already exist so brand-new
    # unprovisioned mailboxes do not deadlock preflight before panel auto-provisioning runs!
    panel_existing_by_domain: dict[str, set[str]] | None = None
    panel_name = config.target.panel.panel_type if config.target.panel is not None else ""
    if config.target.panel is not None:
        active_panel = panel_client if panel_client is not None else build_panel_client(config.target.panel)
        panel_name = active_panel.panel_name
        panel_existing_by_domain = {}
        target_domains = sorted(
            {acct.target_email.rsplit("@", 1)[1].lower() for acct in config.accounts if "@" in acct.target_email}
        )
        for dom in target_domains:
            panel_existing_by_domain[dom] = {
                u.split("@", 1)[0].casefold() for u in active_panel.list_mailboxes(dom)
            }

    def inspect_one(acct: AccountConfig) -> AccountPreflight:
        issues: list[str] = []
        warnings: list[str] = []
        struct_errs: list[StructuredError] = []
        src_folders: list[SourceFolder] = []
        tgt_mailboxes: list[MailboxInfo] = []
        src_caps: set[str] = set()
        tgt_caps: set[str] = set()
        est_msgs = 0
        est_bytes = 0

        # Guard against self-migration (source and target resolving to the exact same mailbox)
        src_user, _ = config.effective_auth(acct, role="source")
        tgt_user, _ = config.effective_auth(acct, role="target")
        if is_same_mailbox_endpoint(config.source, src_user, config.target, tgt_user):
            msg = (
                f"Refusing self-migration for {acct.source_email}: source and target resolve to the same mailbox "
                f"({config.source.host} / {src_user})"
            )
            hint = (
                "Legacy single-server configs only contain one server; run `mailmigrate config upgrade <config> -o migration.yaml` "
                "and set target.host to your destination server before migrating."
                if config.config_format == "legacy"
                else "Set target.host and/or accounts[].to to a distinct destination mailbox before migrating."
            )
            issues.append(msg)
            struct_errs.append(
                StructuredError(
                    code=ErrorCode.INTEGRITY_GATE_BLOCKED.value,
                    category="integrity",
                    message=msg,
                    fix_hint=hint,
                )
            )
            return AccountPreflight(
                source_email=acct.source_email,
                target_email=acct.target_email,
                ok=False,
                source_folders=[],
                target_mailboxes=[],
                estimated_messages=0,
                estimated_bytes=0,
                source_capabilities=[],
                target_capabilities=[],
                issues=issues,
                warnings=[],
                structured_errors=struct_errs,
            )

        # Source checks
        if config.source.provider == "gmail" and not config.is_source_gmail_verified(acct):
            msg = (
                f"Gmail source {acct.source_email}: verified_full_imap is false; verify all Gmail labels are "
                "exposed in IMAP with no folder-size limit, then set verified_full_imap: true"
            )
            issues.append(msg)
            struct_errs.append(
                StructuredError(
                    code=ErrorCode.GMAIL_VISIBILITY_UNVERIFIED.value,
                    category="config",
                    message=msg,
                    fix_hint="Verify Gmail IMAP settings expose all labels with no folder-size limit, then set verified_full_imap: true.",
                )
            )

        def _inspect_source() -> tuple[set[str], list[SourceFolder], int, int, list[str]]:
            local_issues: list[str] = []
            local_folders: list[SourceFolder] = []
            local_msgs = 0
            local_bytes = 0
            with imap_factory(config, acct, "source") as src_imap:
                caps = get_capabilities(src_imap)
                mbs = list_selectable_mailboxes(src_imap)
                gmail_src = config.source.provider == "gmail"
                if gmail_src:
                    if "X-GM-EXT-1" not in caps:
                        local_issues.append(f"Gmail source {acct.source_email} is missing X-GM-EXT-1 capability")
                    if not _has_all_mail_mailbox(mbs):
                        local_issues.append(f"Gmail source {acct.source_email} has no selectable \\All (All Mail) folder")
                for mb in mbs:
                    if _should_skip_preflight_folder(config.source.provider, mb):
                        continue
                    local_folders.append(
                        SourceFolder(
                            source_account=acct.source_email,
                            name=mb.name,
                            delimiter=mb.delimiter or "/",
                            attributes=mb.attributes,
                        )
                    )
                if estimate_sizes:
                    if gmail_src:
                        if "X-GM-EXT-1" in caps and _has_all_mail_mailbox(mbs):
                            _, cnt, sz = fetch_gmail_unique_msgids_and_bytes(
                                src_imap,
                                mbs,
                                stop_event=stop_event,
                                batch_size=FETCH_BATCH_SIZE,
                            )
                            local_msgs += cnt
                            local_bytes += sz
                    else:
                        for mb in mbs:
                            if _should_skip_preflight_folder(config.source.provider, mb):
                                continue
                            attrs_l = {a.casefold() for a in mb.attributes}
                            if attrs_l & {"\\all", "\\allmail", "\\flagged"}:
                                continue
                            cnt, sz, _ = _estimate_mailbox_sizes_batched(
                                src_imap, mb.name, gmail_extensions=False, stop_event=stop_event
                            )
                            local_msgs += cnt
                            local_bytes += sz
            return caps, local_folders, local_msgs, local_bytes, local_issues

        src_caps, src_folders, est_msgs, est_bytes, src_issues = with_retry(
            _inspect_source,
            attempts=config.limits.retry_max_attempts,
            label=f"preflight source ({acct.source_email})",
            stop_event=stop_event,
        )
        for si in src_issues:
            issues.append(si)
            struct_errs.append(StructuredError(code=ErrorCode.PREFLIGHT_FAILED.value, category="preflight", message=si))

        # Target checks
        if config.target.provider == "gmail" and not config.is_target_gmail_verified(acct):
            msg = (
                f"Gmail target {acct.target_email}: verified_full_imap is false; confirm target Gmail IMAP "
                "visibility, then set target.verified_full_imap: true"
            )
            issues.append(msg)
            struct_errs.append(
                StructuredError(
                    code=ErrorCode.GMAIL_VISIBILITY_UNVERIFIED.value,
                    category="config",
                    message=msg,
                    fix_hint="Verify Gmail target IMAP visibility, then set target.verified_full_imap: true.",
                )
            )

        skip_target_imap = False
        if panel_existing_by_domain is not None and "@" in acct.target_email:
            t_local, t_dom = acct.target_email.rsplit("@", 1)
            if t_local.casefold() not in panel_existing_by_domain.get(t_dom.lower(), set()):
                skip_target_imap = True
                warnings.append(
                    f"Target mailbox {acct.target_email} does not exist yet on {panel_name}; "
                    "it will be auto-provisioned before import"
                )

        if not skip_target_imap:
            def _inspect_target() -> tuple[set[str], list[MailboxInfo], list[str]]:
                local_issues: list[str] = []
                with imap_factory(config, acct, "target") as tgt_imap:
                    caps = get_capabilities(tgt_imap)
                    mbs = list_selectable_mailboxes(tgt_imap)
                    if config.target.provider == "gmail":
                        if "X-GM-EXT-1" not in caps:
                            local_issues.append(f"Gmail target {acct.target_email} is missing X-GM-EXT-1 capability")
                        if not _has_all_mail_mailbox(mbs):
                            local_issues.append(f"Gmail target {acct.target_email} has no selectable \\All (All Mail) folder")
                    return caps, mbs, local_issues

            try:
                tgt_caps, tgt_mailboxes, tgt_issues = with_retry(
                    _inspect_target,
                    attempts=config.limits.retry_max_attempts,
                    label=f"preflight target ({acct.target_email})",
                    stop_event=stop_event,
                )
                for ti in tgt_issues:
                    issues.append(ti)
                    struct_errs.append(StructuredError(code=ErrorCode.PREFLIGHT_FAILED.value, category="preflight", message=ti))
            except ConnectivityError as exc:
                if config.target.panel is not None and panel_reset and exc.code == ErrorCode.IMAP_AUTH_FAILED.value:
                    warnings.append(
                        f"Target IMAP check for {acct.target_email} failed ({exc}); "
                        f"--reset will recreate the mailbox via {panel_name}"
                    )
                else:
                    raise

        return AccountPreflight(
            source_email=acct.source_email,
            target_email=acct.target_email,
            ok=not issues,
            source_folders=src_folders,
            target_mailboxes=tgt_mailboxes,
            estimated_messages=est_msgs,
            estimated_bytes=est_bytes,
            source_capabilities=sorted(src_caps),
            target_capabilities=sorted(tgt_caps),
            issues=issues,
            warnings=warnings,
            structured_errors=struct_errs,
        )

    ok_pairs, err_pairs = run_parallel(
        "preflight",
        config.accounts,
        inspect_one,
        max_workers=max_workers,
        stop_on_error=False,
        stop_event=stop_event,
    )

    acct_results: list[AccountPreflight] = [res for _, res in ok_pairs]
    top_issues: list[str] = []
    top_warnings: list[str] = []
    top_struct_errors: list[StructuredError] = []
    observed_exit_codes: list[ExitCode] = []

    for acct, exc in err_pairs:
        msg = f"{acct.label}: {exc}"
        top_issues.append(msg)
        se = error_to_structured(exc)
        if acct.source_email not in se.message and acct.label not in se.message:
            se = dataclasses.replace(se, message=f"{acct.label}: {se.message}")
        top_struct_errors.append(se)
        if isinstance(exc, MailMigrateError):
            observed_exit_codes.append(exc.exit_code)
        elif se.category in {"connectivity", "remote_api"}:
            observed_exit_codes.append(ExitCode.CONNECTIVITY_OR_REMOTE)
        elif se.category == "internal":
            observed_exit_codes.append(ExitCode.INTERNAL_ERROR)
        else:
            observed_exit_codes.append(ExitCode.GATE_OR_VALIDATION)
        acct_results.append(
            AccountPreflight(
                source_email=acct.source_email,
                target_email=acct.target_email,
                ok=False,
                source_folders=[],
                target_mailboxes=[],
                estimated_messages=0,
                estimated_bytes=0,
                source_capabilities=[],
                target_capabilities=[],
                issues=[msg],
                warnings=[],
                structured_errors=[se],
            )
        )

    for res in acct_results:
        if res.structured_errors:
            top_struct_errors.extend(res.structured_errors)
            for se in res.structured_errors:
                if se.code == ErrorCode.GMAIL_VISIBILITY_UNVERIFIED.value:
                    observed_exit_codes.append(ExitCode.USAGE_OR_CONFIG)
                elif se.category in {"connectivity", "remote_api"}:
                    observed_exit_codes.append(ExitCode.CONNECTIVITY_OR_REMOTE)
                elif se.category in {"config", "secret", "security"}:
                    observed_exit_codes.append(ExitCode.USAGE_OR_CONFIG)
                elif se.category == "internal":
                    observed_exit_codes.append(ExitCode.INTERNAL_ERROR)
                else:
                    observed_exit_codes.append(ExitCode.GATE_OR_VALIDATION)
        top_issues.extend(res.issues)
        top_warnings.extend(res.warnings)

    total_msgs = sum(r.estimated_messages for r in acct_results)
    total_bytes = sum(r.estimated_bytes for r in acct_results)
    avail = config.target.available_bytes
    if avail is not None:
        if total_bytes > avail:
            cap_msg = f"Estimated source size ({total_bytes} bytes) exceeds target.available_bytes ({avail} bytes)"
            top_issues.append(cap_msg)
            top_struct_errors.append(
                StructuredError(
                    code=ErrorCode.PREFLIGHT_FAILED.value,
                    category="preflight",
                    message=cap_msg,
                    fix_hint="Free target mailbox storage or update target.available_bytes.",
                )
            )
            observed_exit_codes.append(ExitCode.GATE_OR_VALIDATION)
    else:
        top_warnings.append("target.available_bytes is unset; storage capacity check skipped")

    dedup_issues = list(dict.fromkeys(top_issues))
    dedup_warnings = list(dict.fromkeys(top_warnings))
    # Deduplicate structured errors by (code, message)
    dedup_struct: list[StructuredError] = []
    seen_se: set[tuple[str, str]] = set()
    for se in top_struct_errors:
        key = (se.code, se.message)
        if key not in seen_se:
            seen_se.add(key)
            dedup_struct.append(se)

    if not dedup_issues:
        final_exit = ExitCode.OK
    elif ExitCode.CONNECTIVITY_OR_REMOTE in observed_exit_codes:
        final_exit = ExitCode.CONNECTIVITY_OR_REMOTE
    elif observed_exit_codes and all(ec == ExitCode.USAGE_OR_CONFIG for ec in observed_exit_codes):
        final_exit = ExitCode.USAGE_OR_CONFIG
    elif ExitCode.GATE_OR_VALIDATION in observed_exit_codes:
        final_exit = ExitCode.GATE_OR_VALIDATION
    elif ExitCode.INTERNAL_ERROR in observed_exit_codes:
        final_exit = ExitCode.INTERNAL_ERROR
    else:
        final_exit = ExitCode.GATE_OR_VALIDATION

    return PreflightResult(
        ok=not dedup_issues,
        accounts=acct_results,
        total_estimated_messages=total_msgs,
        total_estimated_bytes=total_bytes,
        target_available_bytes=avail,
        issues=dedup_issues,
        warnings=dedup_warnings,
        structured_errors=dedup_struct,
        exit_code=final_exit,
    )

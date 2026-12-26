"""Smart folder-mapping & routing recommender (deterministic role engine + optional LLM)."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Sequence
from typing import Any

from mailmigrate.ai.client import AiClient
from mailmigrate.config.models import MigrationConfig
from mailmigrate.config.presets import default_folder_map_for_pair
from mailmigrate.email_utils import provider_identity
from mailmigrate.routing.models import (
    ARCHIVE,
    DRAFTS,
    GMAIL_SYSTEM,
    INBOX,
    JUNK,
    RESERVED_GMAIL_NAMES,
    SENT,
    TRASH,
    UNSAFE_GMAIL_SYSTEM_ROLES,
    ResolvedRouteEntry,
    RoutingPlan,
    SourceFolder,
)
from mailmigrate.routing.planner import detect_special_use_roles, resolve_routing_plan

_ROLE_TARGETS_BY_PROVIDER: dict[str, dict[str, str]] = {
    "gmail": {
        INBOX: "INBOX",
        SENT: "[Gmail]/Sent Mail",
        DRAFTS: "[Gmail]/Drafts",
        TRASH: "[Gmail]/Trash",
        JUNK: "[Gmail]/Spam",
        ARCHIVE: "[Gmail]/All Mail",
    },
    "icloud": {
        INBOX: "INBOX",
        SENT: "Sent Messages",
        DRAFTS: "Drafts",
        TRASH: "Deleted Messages",
        JUNK: "Junk",
        ARCHIVE: "Archive",
    },
    "imap": {
        INBOX: "INBOX",
        SENT: "Sent",
        DRAFTS: "Drafts",
        TRASH: "Trash",
        JUNK: "Junk",
        ARCHIVE: "Archive",
    },
}


@dataclasses.dataclass
class FolderMappingSuggestion:
    folder_map: dict[str, str]
    routing_suggestions: list[dict[str, Any]]
    warnings: list[str]
    used_llm: bool
    provider_used: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "used_llm": self.used_llm,
            "provider_used": self.provider_used,
            "folder_map": dict(self.folder_map),
            "routing_suggestions": list(self.routing_suggestions),
            "warnings": list(self.warnings),
        }


def suggest_folder_mapping(
    config: MigrationConfig,
    source_folders: Sequence[SourceFolder],
    *,
    ai_client: AiClient | None = None,
    offline: bool = False,
) -> FolderMappingSuggestion:
    """Recommend clean folder_map or routing rules from discovered source folders (NEVER sends mail bodies)."""
    routing_enabled = config.migration.routing.enabled
    source_folder_names = {f.name for f in source_folders}
    warnings: list[str] = []

    _gmail_auto_delete_targets = frozenset(
        {
            "spam",
            "junk",
            "trash",
            "bin",
            "[gmail]/spam",
            "[gmail]/trash",
            "[gmail]/bin",
            "[google mail]/spam",
            "[google mail]/trash",
            "[google mail]/bin",
            "[googlemail]/spam",
            "[googlemail]/trash",
            "[googlemail]/bin",
        }
    )
    _gmail_auto_delete_prefixes = (
        "[gmail]/spam/",
        "[gmail]/trash/",
        "[gmail]/bin/",
        "[google mail]/spam/",
        "[google mail]/trash/",
        "[google mail]/bin/",
        "[googlemail]/spam/",
        "[googlemail]/trash/",
        "[googlemail]/bin/",
    )
    _gmail_sys_root_names = frozenset({"[gmail]", "[google mail]", "[googlemail]"})
    _safe_gmail_sys_paths = frozenset(
        {
            "[gmail]/sent mail",
            "[gmail]/drafts",
            "[gmail]/all mail",
            "[gmail]/starred",
            "[gmail]/important",
            "[google mail]/sent mail",
            "[google mail]/drafts",
            "[google mail]/all mail",
            "[google mail]/starred",
            "[google mail]/important",
            "[googlemail]/sent mail",
            "[googlemail]/drafts",
            "[googlemail]/all mail",
            "[googlemail]/starred",
            "[googlemail]/important",
        }
    )
    _gmail_reserved_non_inbox = RESERVED_GMAIL_NAMES - {"inbox"}

    def _gmail_target_block_reason(src_name: str, target_val: str) -> str | None:
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in target_val):
            return f"Blocked invalid folder mapping for {src_name!r} containing control characters."
        target_fold = target_val.casefold()
        if target_fold in _gmail_auto_delete_targets or target_fold.startswith(_gmail_auto_delete_prefixes):
            return (
                f"Blocked unsafe Gmail mapping {src_name!r} -> {target_val!r} (30-day auto-delete risk); "
                "use a routing exclude rule or custom label like Imported/Junk instead."
            )
        if target_fold in _gmail_reserved_non_inbox:
            return (
                f"Blocked reserved Gmail system label name {src_name!r} -> {target_val!r}; "
                "map to a [Gmail]/... system mailbox or a distinct custom label name instead."
            )
        is_gmail_sys_path = target_fold in _gmail_sys_root_names or target_fold.startswith(
            ("[gmail]/", "[google mail]/", "[googlemail]/")
        )
        if is_gmail_sys_path and target_fold not in _safe_gmail_sys_paths:
            return (
                f"Blocked invalid or unsafe Gmail system path {src_name!r} -> {target_val!r}; "
                "use a standard safe [Gmail]/... mailbox or a distinct custom label instead."
            )
        if not is_gmail_sys_path and (
            target_val.startswith("/")
            or target_val.endswith("/")
            or "//" in target_val
            or target_fold.startswith("category_")
            or len(target_val) > 225
        ):
            return (
                f"Blocked invalid Gmail custom label {src_name!r} -> {target_val!r}; "
                "labels cannot start/end with '/', contain '//', use 'CATEGORY_*', or exceed 225 characters."
            )
        return None

    if routing_enabled:
        fmap: dict[str, str] = {}
    else:
        preset_map = (
            default_folder_map_for_pair(config.source.provider, config.target.provider)
            if config.migration.use_preset_folder_map
            else {}
        )
        fmap = {k: v for k, v in preset_map.items() if k in source_folder_names and k != v}
        for src_k, dst_v in config.migration.folder_map.items():
            if config.target.provider == "gmail":
                block_reason = _gmail_target_block_reason(src_k, dst_v.strip())
                if block_reason is not None:
                    warnings.append(block_reason)
                    continue
            fmap[src_k] = dst_v

    rplan_check: RoutingPlan | None = None
    rplan_entry_by_key: dict[tuple[str, str], ResolvedRouteEntry] = {}
    if routing_enabled and source_folders:
        rplan_check = resolve_routing_plan(
            config.migration.routing,
            source_folders,
            (),
            source_provider=config.source.provider,
            target_provider=config.target.provider,
        )
        rplan_entry_by_key = {(e.source.source_account, e.source.name): e for e in rplan_check.entries}

    covered_routing_roles: set[str] = set()
    if routing_enabled:
        covered_routing_roles.update(
            r.match.role for r in config.migration.routing.global_rules if r.match.role
        )
        if config.accounts and config.migration.routing.accounts:
            routing_by_id = {
                provider_identity(config.source.provider, k): v
                for k, v in config.migration.routing.accounts.items()
            }
            per_acct_roles: list[set[str]] = []
            for acct in config.accounts:
                acct_cfg = routing_by_id.get(provider_identity(config.source.provider, acct.source_email))
                if acct_cfg is None:
                    per_acct_roles = []
                    break
                per_acct_roles.append({r.match.role for r in acct_cfg.rules if r.match.role})
            if per_acct_roles:
                covered_routing_roles.update(set.intersection(*per_acct_roles))

    role_targets = _ROLE_TARGETS_BY_PROVIDER.get(config.target.provider, _ROLE_TARGETS_BY_PROVIDER["imap"])
    single_shared_target = (
        len({provider_identity(config.target.provider, a.target_email) for a in config.accounts}) <= 1
    )
    routing_suggestions: list[dict[str, Any]] = []
    seen_routing_roles: set[str] = set()
    unmapped_custom: list[dict[str, Any]] = []

    for folder in source_folders:
        roles = detect_special_use_roles(folder, source_provider=config.source.provider)
        if len(roles) == 1:
            role = roles[0]
            suggested_target = role_targets.get(role)
            if (
                not routing_enabled
                and suggested_target
                and folder.name != suggested_target
                and folder.name not in fmap
                and not (config.target.provider == "gmail" and role in {JUNK, TRASH})
            ):
                fmap[folder.name] = suggested_target
            if config.target.provider == "gmail" and role in {JUNK, TRASH}:
                user_mapped_target = config.migration.folder_map.get(folder.name)
                if routing_enabled:
                    re_entry = rplan_entry_by_key.get((folder.source_account, folder.name))
                    already_safely_mapped = (
                        re_entry is not None
                        and not re_entry.ambiguities
                        and re_entry.assignment_source
                        in {"account_folder_rule", "account_role_rule", "global_folder_rule", "global_role_rule"}
                        and (
                            re_entry.excluded
                            or (
                                bool(re_entry.destinations)
                                and not any(
                                    d.kind == GMAIL_SYSTEM and d.name in UNSAFE_GMAIL_SYSTEM_ROLES
                                    for d in re_entry.destinations
                                )
                            )
                        )
                    )
                else:
                    already_safely_mapped = (
                        isinstance(user_mapped_target, str)
                        and bool(user_mapped_target.strip())
                        and _gmail_target_block_reason(folder.name, user_mapped_target.strip()) is None
                    )
                if not routing_enabled and role == JUNK and folder.name not in fmap:
                    fmap[folder.name] = "Imported/Junk"
                if not routing_enabled and role == TRASH and folder.name not in fmap:
                    fmap[folder.name] = "Imported/Trash"
                if not already_safely_mapped and role not in seen_routing_roles and role not in covered_routing_roles:
                    seen_routing_roles.add(role)
                    mapped_label = fmap.get(folder.name) if not routing_enabled else None
                    if single_shared_target:
                        if mapped_label:
                            alt_hint = (
                                "enable migration.routing to exclude trash completely"
                                if role == TRASH
                                else "enable migration.routing to exclude or customize junk handling"
                            )
                            warnings.append(
                                f"Gmail target ({role} folders): mapped to custom label {mapped_label!r} instead of "
                                f"Gmail system {role} (30-day auto-delete risk); alternatively {alt_hint}."
                            )
                        else:
                            warnings.append(
                                f"Gmail target ({role} folders): avoid mapping into Gmail system {role} (30-day auto-delete risk); "
                                f"use routing rule to {'exclude' if role == TRASH else 'route to custom label Imported/Junk'}."
                            )
                        routing_suggestions.append(
                            {
                                "match": {"role": role},
                                "recommended": "exclude" if role == TRASH else "custom_label:Imported/Junk",
                                "reason": f"Avoids Gmail automatic retention deletion on system {role}.",
                            }
                        )
                    else:
                        if mapped_label:
                            warnings.append(
                                f"Gmail target ({role} folders): mapped to custom label {mapped_label!r} instead of "
                                f"Gmail system {role} (30-day auto-delete risk); migration.routing requires a single "
                                "shared target mailbox, so keeping folder_map to a custom label avoids deletion."
                            )
                        else:
                            warnings.append(
                                f"Gmail target ({role} folders): avoid mapping into Gmail system {role} (30-day auto-delete risk); "
                                "migration.routing requires a single shared target mailbox, so map Junk/Trash via folder_map "
                                "to a custom label (e.g. Imported/Junk) or use separate per-account configs if routing rules are needed."
                            )
        elif not routing_enabled and folder.name not in fmap and folder.name.upper() != "INBOX":
            unmapped_custom.append(
                {
                    "account": folder.source_account,
                    "name": folder.name,
                    "delimiter": folder.delimiter,
                    "attributes": list(folder.attributes),
                }
            )

    if rplan_check is not None:
        for conflict in rplan_check.conflicts:
            warnings.append(f"Routing conflict: {conflict}")
            routing_suggestions.append(
                {
                    "match": {"routing": "conflict"},
                    "recommended": "resolve routing config conflict before preflight",
                    "reason": conflict,
                }
            )
        for rwarn in rplan_check.warnings:
            warnings.append(f"Routing warning: {rwarn}")
        for entry in rplan_check.entries:
            if entry.ambiguities:
                amb_msg = "; ".join(entry.ambiguities)
                warnings.append(
                    f"Uncovered routing folder {entry.source.source_account}/{entry.source.name!r}: {amb_msg}"
                )
                rec_rule = (
                    "add routing rule or account default_namespace"
                    if config.target.provider == "gmail"
                    else "add routing rule (type: mailbox)"
                )
                routing_suggestions.append(
                    {
                        "account": entry.source.source_account,
                        "match": {"folder": entry.source.name},
                        "recommended": rec_rule,
                        "reason": f"Uncovered folder will fail preflight ({amb_msg}).",
                    }
                )

    used_llm = False
    provider_used = "offline-deterministic"

    if not offline and ai_client is not None and unmapped_custom:
        system_prompt = (
            "You recommend IMAP folder mappings for email migrations. "
            "You ONLY receive folder metadata (names, delimiters, attributes), NEVER message contents.\n"
            f"Source provider: {config.source.provider}. Target provider: {config.target.provider}.\n"
            "Return JSON: {\"folder_map\": {\"SourceFolder\": \"TargetFolder\"}, \"warnings\": [\"...\"]}.\n"
            "Only map folders whose names look like localized/provider-specific special folders "
            "(e.g. Sent/Drafts/Trash/Junk/Archive in another language). Leave normal user folders unchanged."
        )
        user_prompt = json.dumps({"unmapped_folders": unmapped_custom}, ensure_ascii=False)
        resp = ai_client.complete_json(system_prompt=system_prompt, user_prompt=user_prompt)
        llm_map = resp.get("folder_map")
        if isinstance(llm_map, dict):
            valid_src_names = {f["name"] for f in unmapped_custom}
            for k, v in llm_map.items():
                if isinstance(k, str) and isinstance(v, str) and k in valid_src_names and v.strip():
                    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in v):
                        warnings.append(f"Blocked invalid folder mapping for {k!r} containing control characters.")
                        continue
                    target_val = v.strip()
                    if target_val == k:
                        continue
                    if config.target.provider == "gmail":
                        block_reason = _gmail_target_block_reason(k, target_val)
                        if block_reason is not None:
                            warnings.append(block_reason)
                            continue
                    fmap[k] = target_val
        raw_warns = resp.get("warnings")
        if isinstance(raw_warns, str) and raw_warns.strip():
            warnings.append(raw_warns.strip())
        elif isinstance(raw_warns, list):
            for w in raw_warns:
                if isinstance(w, str) and w.strip():
                    warnings.append(w.strip())
        used_llm = True
        provider_used = f"{ai_client.config.provider}:{ai_client.config.model}"

    return FolderMappingSuggestion(
        folder_map=fmap,
        routing_suggestions=routing_suggestions,
        warnings=list(dict.fromkeys(warnings)),
        used_llm=used_llm,
        provider_used=provider_used,
    )

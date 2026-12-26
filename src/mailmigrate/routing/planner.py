"""Pure, deterministic routing plan resolver.

Key fixes vs v1:
- Nested user folders like `Projects/Trash` or `Clients/Archive` (without IMAP SPECIAL-USE
  attributes) are NEVER misclassified as special-use roles.
- Account keys in `routing.accounts` use `provider_identity` (so Gmail dots/googlemail.com
  and case-insensitive iCloud addresses match accurately).
- Dot-delimited folders containing `/` are safely sanitized under `default_namespace`
  with clear folder-specific diagnostics instead of crashing cryptically.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from mailmigrate.email_utils import provider_identity
from mailmigrate.fs_safe import canonical_json_sha256
from mailmigrate.routing.models import (
    ARCHIVE,
    CUSTOM_LABEL,
    DRAFTS,
    GMAIL_SYSTEM,
    INBOX,
    JUNK,
    ROUTING_MAPPING_SEMANTICS,
    ROUTING_PLAN_VERSION,
    SENT,
    TRASH,
    UNSAFE_GMAIL_SYSTEM_ROLES,
    AccountRoutingConfig,
    ResolvedFilterEntry,
    ResolvedRouteEntry,
    RoutingConfig,
    RoutingDestination,
    RoutingPlan,
    RoutingRule,
    SourceFolder,
    TargetLabel,
    gmail_incompatible_system_roles,
    validate_custom_label_name,
)

_ATTRIBUTE_ROLES: dict[str, str] = {
    "\\inbox": INBOX,
    "\\sent": SENT,
    "\\drafts": DRAFTS,
    "\\trash": TRASH,
    "\\archive": ARCHIVE,
    "\\all": ARCHIVE,
    "\\allmail": ARCHIVE,
    "\\junk": JUNK,
    "\\spam": JUNK,
}

_COMMON_NAME_ROLES: dict[str, str] = {
    "inbox": INBOX,
    "sent": SENT,
    "sent mail": SENT,
    "sent message": SENT,
    "sent messages": SENT,
    "sent item": SENT,
    "sent items": SENT,
    "draft": DRAFTS,
    "drafts": DRAFTS,
    "trash": TRASH,
    "bin": TRASH,
    "deleted": TRASH,
    "deleted mail": TRASH,
    "deleted message": TRASH,
    "deleted messages": TRASH,
    "deleted item": TRASH,
    "deleted items": TRASH,
    "archive": ARCHIVE,
    "archives": ARCHIVE,
    "all mail": ARCHIVE,
    "junk": JUNK,
    "junk mail": JUNK,
    "junk email": JUNK,
    "junk e mail": JUNK,
    "spam": JUNK,
    "spam mail": JUNK,
    "bulk mail": JUNK,
}

_SYSTEM_PREFIXES = frozenset({"inbox", "[gmail]", "[google mail]", "[googlemail]"})
_ROLE_DISPLAY = {
    SENT: "Sent",
    DRAFTS: "Drafts",
    TRASH: "Trash",
    ARCHIVE: "Archive",
    JUNK: "Junk",
}


def _split_folder_segments(folder: SourceFolder) -> list[str]:
    if folder.delimiter and folder.delimiter in folder.name:
        return [seg for seg in folder.name.split(folder.delimiter) if seg]
    return [folder.name]


def _normalize_role_name(segment: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", segment.casefold()).strip()


def detect_special_use_roles(folder: SourceFolder, *, source_provider: str = "") -> tuple[str, ...]:
    """Detect IMAP special-use role(s) for a source folder.

    1. RFC 6154 SPECIAL-USE attributes take priority at any depth.
    2. Name-based fallback applies ONLY to top-level folders or direct children
       of INBOX / [Gmail] / [Google Mail] / [Googlemail] so user subfolders like
       `Projects/Trash` are never misclassified.
    3. For Gmail sources, top-level bare custom labels (e.g. `Deleted Messages`,
       `Junk`, `Sent Items`) are ordinary user labels — only `INBOX` or children
       under `[Gmail]` / `[Google Mail]` / `[Googlemail]` qualify for name fallback.
    """
    attr_roles = sorted(
        {_ATTRIBUTE_ROLES[a.casefold()] for a in folder.attributes if a.casefold() in _ATTRIBUTE_ROLES}
    )
    if attr_roles:
        return tuple(attr_roles)

    segments = _split_folder_segments(folder)
    if not segments:
        return ()
    if len(segments) == 1:
        candidate = _normalize_role_name(segments[0])
        if source_provider.casefold() == "gmail" and candidate != "inbox":
            return ()
    elif len(segments) == 2 and segments[0].casefold() in _SYSTEM_PREFIXES:
        candidate = _normalize_role_name(segments[1])
    else:
        return ()

    role = _COMMON_NAME_ROLES.get(candidate)
    return (role,) if role is not None else ()


def _rule_matches_folder(rule: RoutingRule, folder: SourceFolder, detected_roles: tuple[str, ...]) -> bool:
    if rule.match.folder is not None:
        if rule.match.folder.upper() == "INBOX" and folder.name.upper() == "INBOX":
            return True
        return rule.match.folder == folder.name
    if rule.match.role is not None:
        return rule.match.role in detected_roles
    return False


def _dedupe_destinations(dests: Sequence[RoutingDestination]) -> tuple[RoutingDestination, ...]:
    seen: set[tuple[str, str, bool]] = set()
    ordered: list[RoutingDestination] = []
    for d in dests:
        key = (d.kind, d.name, d.allow_unsafe)
        if key not in seen:
            seen.add(key)
            ordered.append(d)
    return tuple(ordered)


def _namespace_destination(
    namespace: str,
    folder: SourceFolder,
    detected_roles: tuple[str, ...],
) -> tuple[RoutingDestination | None, str | None]:
    if folder.name.upper() == "INBOX" or detected_roles == (INBOX,):
        return RoutingDestination(kind=CUSTOM_LABEL, name=namespace), None
    segments = _split_folder_segments(folder)
    if len(segments) > 1 and segments[0].casefold() in _SYSTEM_PREFIXES:
        segments = segments[1:]
    if len(segments) == 1 and len(detected_roles) == 1 and detected_roles[0] in _ROLE_DISPLAY:
        safe_segments = [_ROLE_DISPLAY[detected_roles[0]]]
    else:
        # Clean stray slashes inside non-slash-delimited IMAP folder names safely
        safe_segments = [re.sub(r"/+", "-", seg.strip()).strip("/") or "_" for seg in segments]
    label_name = "/".join([namespace, *safe_segments])
    try:
        validated = validate_custom_label_name(label_name, f"namespace({folder.source_account}/{folder.name})")
    except Exception as exc:
        return None, f"{folder.source_account}/{folder.name}: invalid default_namespace target {label_name!r}: {exc}"
    return RoutingDestination(kind=CUSTOM_LABEL, name=validated), None


def _default_destination(
    acct_cfg: AccountRoutingConfig | None,
    folder: SourceFolder,
    detected_roles: tuple[str, ...],
) -> tuple[RoutingDestination | None, str | None]:
    if acct_cfg is None:
        return None, None
    if acct_cfg.default_label is not None:
        return RoutingDestination(kind=CUSTOM_LABEL, name=acct_cfg.default_label), None
    if acct_cfg.default_namespace is not None:
        return _namespace_destination(acct_cfg.default_namespace, folder, detected_roles)
    return None, None


def _match_precedence_level(
    rules: Sequence[RoutingRule],
    folder: SourceFolder,
    detected_roles: tuple[str, ...],
    *,
    kind: str,  # "folder" | "role"
) -> list[RoutingRule]:
    matched: list[RoutingRule] = []
    for rule in rules:
        if kind == "folder" and rule.match.folder is None:
            continue
        if kind == "role" and rule.match.role is None:
            continue
        if _rule_matches_folder(rule, folder, detected_roles):
            matched.append(rule)
    return matched


def resolve_routing_plan(
    routing: RoutingConfig,
    source_folders: Sequence[SourceFolder],
    target_labels: Sequence[TargetLabel],
    *,
    source_provider: str = "imap",
    target_provider: str = "gmail",
) -> RoutingPlan:
    """Resolve every discovered source folder & filter against routing rules and target inventory."""
    conflicts: list[str] = []
    warnings: list[str] = []

    # Map routing.accounts via provider-aware identity (fixes Gmail dot/googlemail bug!)
    acct_map: dict[str, AccountRoutingConfig] = {}
    for acct_key, acct_cfg in routing.accounts.items():
        norm_key = provider_identity(source_provider, acct_key)
        if norm_key in acct_map:
            conflicts.append(
                f"duplicate routing.accounts entry after {source_provider} normalization: {acct_key!r}"
            )
        acct_map[norm_key] = acct_cfg

    # Index target inventory for case-collision and create/reuse checks
    existing_custom_by_fold: dict[str, list[str]] = {}
    for label in target_labels:
        if label.kind == CUSTOM_LABEL:
            existing_custom_by_fold.setdefault(label.name.casefold(), []).append(label.name)
    for folded, names in sorted(existing_custom_by_fold.items()):
        if len(set(names)) > 1:
            conflicts.append(f"target inventory has case-colliding labels for {folded!r}: {', '.join(sorted(names))}")

    sorted_folders = sorted(source_folders, key=lambda f: (f.source_account.casefold(), f.name))
    entries: list[ResolvedRouteEntry] = []
    requested_custom_by_fold: dict[str, set[str]] = {}

    for folder in sorted_folders:
        detected_roles = detect_special_use_roles(folder, source_provider=source_provider)
        route_acct_cfg = acct_map.get(provider_identity(source_provider, folder.source_account))
        ambiguities: list[str] = []
        entry_warnings: list[str] = []

        # Precedence: 1. account exact, 2. account role, 3. global exact, 4. global role, 5. account default
        levels: list[tuple[str, list[RoutingRule]]] = [
            ("account_folder_rule", _match_precedence_level(route_acct_cfg.rules if route_acct_cfg else (), folder, detected_roles, kind="folder")),
            ("account_role_rule", _match_precedence_level(route_acct_cfg.rules if route_acct_cfg else (), folder, detected_roles, kind="role")),
            ("global_folder_rule", _match_precedence_level(routing.global_rules, folder, detected_roles, kind="folder")),
            ("global_role_rule", _match_precedence_level(routing.global_rules, folder, detected_roles, kind="role")),
        ]

        chosen_source = "unassigned"
        chosen_rule: RoutingRule | None = None
        for level_name, matched_rules in levels:
            if not matched_rules:
                continue
            unique_effects = {(r.exclude, r.include_default, r.destinations) for r in matched_rules}
            if len(unique_effects) > 1:
                ambiguities.append(f"multiple conflicting rules matched at {level_name}")
            chosen_rule = matched_rules[0]
            chosen_source = level_name
            break

        if len(detected_roles) > 1 and chosen_source not in {"account_folder_rule", "global_folder_rule"}:
            ambiguities.append(
                f"conflicting special-use roles ({', '.join(detected_roles)}); add an exact folder rule"
            )

        resolved_dests: list[RoutingDestination] = []
        excluded = False
        if chosen_rule is not None:
            if chosen_rule.exclude:
                excluded = True
            else:
                resolved_dests.extend(chosen_rule.destinations)
                if chosen_rule.include_default:
                    default_dest, err = _default_destination(route_acct_cfg, folder, detected_roles)
                    if err:
                        ambiguities.append(err)
                    elif default_dest is not None:
                        resolved_dests.append(default_dest)
                    else:
                        ambiguities.append("rule set include_default: true but account has no default_label/default_namespace")
        else:
            default_dest, err = _default_destination(route_acct_cfg, folder, detected_roles)
            if err:
                ambiguities.append(err)
            elif default_dest is not None:
                resolved_dests.append(default_dest)
                chosen_source = "account_default"
            else:
                ambiguities.append("no routing rule or account default matched this folder")

        deduped = _dedupe_destinations(resolved_dests)
        sys_roles = [d.name for d in deduped if d.kind == GMAIL_SYSTEM]
        incompat = gmail_incompatible_system_roles(sys_roles)
        if incompat:
            ambiguities.append(f"incompatible Gmail system destinations: {', '.join(incompat)}")
        for dest in deduped:
            if dest.kind == GMAIL_SYSTEM and dest.name in UNSAFE_GMAIL_SYSTEM_ROLES:
                msg = f"{folder.source_account}/{folder.name} routes to Gmail system {dest.name!r} (auto-retention risk)"
                entry_warnings.append(msg)
                warnings.append(msg)
            if dest.kind == CUSTOM_LABEL:
                requested_custom_by_fold.setdefault(dest.name.casefold(), set()).add(dest.name)

        entries.append(
            ResolvedRouteEntry(
                source=folder,
                detected_roles=detected_roles,
                destinations=deduped,
                excluded=excluded,
                assignment_source=chosen_source,
                ambiguities=tuple(dict.fromkeys(ambiguities)),
                warnings=tuple(dict.fromkeys(entry_warnings)),
            )
        )

    # Filters contribute required custom labels too
    for flt in routing.filters:
        requested_custom_by_fold.setdefault(flt.label.casefold(), set()).add(flt.label)

    # Detect case-only conflicts among requested custom labels and existing target labels
    labels_to_create: list[str] = []
    labels_to_reuse: list[str] = []
    for folded, req_names in sorted(requested_custom_by_fold.items()):
        if len(req_names) > 1:
            conflicts.append(
                f"case-only custom label conflict in routing config: {', '.join(sorted(req_names))}"
            )
            continue
        req_name = next(iter(req_names))
        existing_names = existing_custom_by_fold.get(folded)
        if existing_names:
            if req_name in existing_names:
                labels_to_reuse.append(req_name)
            else:
                conflicts.append(
                    f"requested label {req_name!r} conflicts by case with existing target label {existing_names[0]!r}"
                )
        else:
            labels_to_create.append(req_name)

    labels_to_create.sort(key=lambda s: (s.casefold(), s))
    labels_to_reuse.sort(key=lambda s: (s.casefold(), s))
    create_set = set(labels_to_create)

    resolved_filters = tuple(
        ResolvedFilterEntry(
            rule=flt,
            label_action="create" if flt.label in create_set else "reuse",
        )
        for flt in sorted(routing.filters, key=lambda r: (r.delivered_to.casefold(), r.delivered_to))
    )

    digest_input = {
        "version": ROUTING_PLAN_VERSION,
        "semantics": ROUTING_MAPPING_SEMANTICS,
        "target_provider": target_provider,
        "entries": [
            {
                "source_account": e.source.source_account,
                "folder": e.source.name,
                "excluded": e.excluded,
                "destinations": [d.to_dict() for d in e.destinations],
            }
            for e in entries
        ],
        "filters": [f.rule.to_dict() for f in resolved_filters],
    }
    digest = canonical_json_sha256(digest_input)

    return RoutingPlan(
        version=ROUTING_PLAN_VERSION,
        semantics=ROUTING_MAPPING_SEMANTICS,
        target_provider=target_provider,
        entries=tuple(entries),
        filters=resolved_filters,
        labels_to_create=tuple(labels_to_create),
        labels_to_reuse=tuple(labels_to_reuse),
        conflicts=tuple(dict.fromkeys(conflicts)),
        warnings=tuple(dict.fromkeys(warnings)),
        mapping_digest=digest,
    )

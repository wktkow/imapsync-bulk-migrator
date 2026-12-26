"""Pure data models for opt-in folder routing and Gmail future-delivery filters."""

from __future__ import annotations

import dataclasses
import difflib
from collections.abc import Iterable, Mapping
from typing import Any

from mailmigrate.email_utils import canonical_email
from mailmigrate.errors import ConfigError

CUSTOM_LABEL = "custom_label"
GMAIL_SYSTEM = "gmail_system"
GENERIC_MAILBOX = "mailbox"
DESTINATION_KINDS = frozenset({CUSTOM_LABEL, GMAIL_SYSTEM, GENERIC_MAILBOX})

ROUTING_PLAN_VERSION = 2
ROUTING_MAPPING_SEMANTICS = "all-selectable-memberships-v2"
GMAIL_CUSTOM_LABEL_MAX_LENGTH = 225

INBOX = "inbox"
SENT = "sent"
DRAFTS = "drafts"
TRASH = "trash"
ARCHIVE = "archive"
JUNK = "junk"
SPECIAL_USE_ROLES = (INBOX, SENT, DRAFTS, TRASH, ARCHIVE, JUNK)

ROLE_ALIASES: dict[str, str] = {
    "inbox": INBOX,
    "sent": SENT,
    "draft": DRAFTS,
    "drafts": DRAFTS,
    "trash": TRASH,
    "deleted": TRASH,
    "deleted messages": TRASH,
    "archive": ARCHIVE,
    "archives": ARCHIVE,
    "all": ARCHIVE,
    "all mail": ARCHIVE,
    "junk": JUNK,
    "spam": JUNK,
}

GMAIL_SYSTEM_ALIASES: dict[str, str] = {
    "inbox": "inbox",
    "sent": "sent",
    "sent mail": "sent",
    "draft": "drafts",
    "drafts": "drafts",
    "trash": "trash",
    "bin": "trash",
    "deleted messages": "trash",
    "spam": "spam",
    "junk": "spam",
    "all": "all",
    "all mail": "all",
    "archive": "all",
    "important": "important",
    "starred": "starred",
}

UNSAFE_GMAIL_SYSTEM_ROLES = frozenset({"spam", "trash"})
GMAIL_EXCLUSIVE_PRIMARY_ROLES = frozenset({"sent", "drafts", "trash", "spam"})
GMAIL_INCOMPATIBLE_SYSTEM_ROLE_PAIRS = (
    frozenset({"all", "spam"}),
    frozenset({"all", "trash"}),
    frozenset({"inbox", "spam"}),
    frozenset({"inbox", "trash"}),
    frozenset({"drafts", "inbox"}),
    frozenset({"drafts", "all"}),
)
RESERVED_GMAIL_NAMES = frozenset(
    {
        "inbox",
        "sent",
        "sent mail",
        "drafts",
        "trash",
        "spam",
        "all mail",
        "important",
        "starred",
    }
)


def gmail_incompatible_system_roles(destinations: Iterable[str]) -> tuple[str, ...]:
    """Return Gmail system roles that cannot simultaneously represent one message."""
    roles = set(destinations)
    incompatible = roles & GMAIL_EXCLUSIVE_PRIMARY_ROLES
    result = set(incompatible) if len(incompatible) > 1 else set()
    for pair in GMAIL_INCOMPATIBLE_SYSTEM_ROLE_PAIRS:
        if pair <= roles:
            result.update(pair)
    return tuple(sorted(result))


def _strict_keys(raw: Mapping[str, Any], allowed: set[str], context: str) -> None:
    non_str = [k for k in raw if not isinstance(k, str)]
    if non_str:
        rendered = ", ".join(repr(k) for k in non_str)
        raise ConfigError(
            f"{context} has non-string key(s): {rendered}; allowed: {', '.join(sorted(allowed))}",
            path=context,
            fix_hint="Quote YAML 1.1 boolean/numeric keys (like 'on', 'off', 'yes', 'no') in quotes, or remove unknown fields.",
        )
    unknown = sorted(set(raw) - allowed)
    if unknown:
        allowed_sorted = sorted(allowed)
        hints = [
            f"{u!r} -> {m[0]!r}"
            for u in unknown
            if (m := difflib.get_close_matches(u, allowed_sorted, n=1, cutoff=0.6))
        ]
        fix_hint = f"Did you mean: {', '.join(hints)}?" if hints else None
        raise ConfigError(
            f"{context} has unknown field(s): {', '.join(unknown)}; allowed: {', '.join(allowed_sorted)}",
            path=context,
            fix_hint=fix_hint,
        )


def _nonempty_str(value: Any, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{context} must be a non-empty string", path=context)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ConfigError(f"{context} contains invalid control characters", path=context)
    return value.strip()


def _bool_field(value: Any, context: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{context} must be a boolean", path=context)
    return value


def validate_custom_label_name(name: str, context: str) -> str:
    """Validate Gmail custom label hierarchy & length."""
    cleaned = _nonempty_str(name, context)
    if len(cleaned) > GMAIL_CUSTOM_LABEL_MAX_LENGTH:
        raise ConfigError(
            f"{context} exceeds Gmail's {GMAIL_CUSTOM_LABEL_MAX_LENGTH}-character limit",
            path=context,
        )
    if cleaned.startswith("/") or cleaned.endswith("/") or "//" in cleaned:
        raise ConfigError(f"{context} has an invalid label hierarchy: {cleaned!r}", path=context)
    if cleaned.casefold() in RESERVED_GMAIL_NAMES:
        raise ConfigError(
            f"{context} {cleaned!r} collides with a reserved Gmail system label",
            path=context,
            fix_hint="Use type: gmail_system for Gmail system locations, or pick a distinct custom label name.",
        )
    return cleaned


@dataclasses.dataclass(frozen=True)
class RoutingDestination:
    kind: str
    name: str
    allow_unsafe: bool = False

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"type": self.kind, "name": self.name}
        if self.allow_unsafe:
            payload["allow_unsafe"] = True
        return payload

    @staticmethod
    def from_dict(raw: Any, *, context: str) -> RoutingDestination:
        # Concise string shorthand: "label:Sales", "gmail:inbox", "mailbox:Archive"
        if isinstance(raw, str):
            text = _nonempty_str(raw, context)
            if ":" in text:
                prefix, rest = text.split(":", 1)
                prefix_l = prefix.strip().lower()
                if prefix_l in {"label", "custom_label"}:
                    return RoutingDestination(kind=CUSTOM_LABEL, name=validate_custom_label_name(rest, context))
                if prefix_l in {"gmail", "gmail_system", "system"}:
                    return RoutingDestination.from_dict({"type": GMAIL_SYSTEM, "name": rest}, context=context)
                if prefix_l in {"mailbox", "folder"}:
                    return RoutingDestination(kind=GENERIC_MAILBOX, name=_nonempty_str(rest, context))
            return RoutingDestination(kind=CUSTOM_LABEL, name=validate_custom_label_name(text, context))

        if not isinstance(raw, Mapping):
            raise ConfigError(f"{context} must be an object or destination string", path=context)
        # Concise YAML mapping shorthand: {label: Sales}, {gmail: inbox}, {mailbox: Archive}
        if len(raw) == 1:
            only_key, only_val = next(iter(raw.items()))
            if only_key in {"label", "custom_label"}:
                return RoutingDestination(kind=CUSTOM_LABEL, name=validate_custom_label_name(_nonempty_str(only_val, context), context))
            if only_key in {"gmail", "gmail_system", "system"}:
                return RoutingDestination.from_dict({"type": GMAIL_SYSTEM, "name": only_val}, context=context)
            if only_key in {"mailbox", "folder"}:
                return RoutingDestination(kind=GENERIC_MAILBOX, name=_nonempty_str(only_val, context))
        _strict_keys(raw, {"type", "name", "allow_unsafe"}, context)
        kind = _nonempty_str(raw.get("type"), f"{context}.type").lower()
        if kind not in DESTINATION_KINDS:
            raise ConfigError(
                f"{context}.type must be one of: {', '.join(sorted(DESTINATION_KINDS))}",
                path=f"{context}.type",
            )
        allow_unsafe = _bool_field(raw.get("allow_unsafe", False), f"{context}.allow_unsafe")
        raw_name = _nonempty_str(raw.get("name"), f"{context}.name")
        if kind == CUSTOM_LABEL:
            if allow_unsafe:
                raise ConfigError(f"{context}.allow_unsafe is only valid for gmail_system spam/trash", path=context)
            return RoutingDestination(kind=kind, name=validate_custom_label_name(raw_name, f"{context}.name"))
        if kind == GMAIL_SYSTEM:
            canonical = GMAIL_SYSTEM_ALIASES.get(raw_name.casefold())
            if canonical is None:
                raise ConfigError(
                    f"{context}.name {raw_name!r} is not a known Gmail system location",
                    path=f"{context}.name",
                )
            if canonical in UNSAFE_GMAIL_SYSTEM_ROLES and not allow_unsafe:
                raise ConfigError(
                    f"{context} targets Gmail system {canonical!r} where messages may auto-delete; "
                    "set allow_unsafe: true on this destination to acknowledge",
                    path=context,
                    fix_hint="Route Junk/Trash to a custom label like 'Imported/Junk', or set allow_unsafe: true.",
                )
            if canonical not in UNSAFE_GMAIL_SYSTEM_ROLES and allow_unsafe:
                raise ConfigError(
                    f"{context}.allow_unsafe is only valid for gmail_system spam or trash",
                    path=context,
                )
            return RoutingDestination(kind=kind, name=canonical, allow_unsafe=allow_unsafe)
        if allow_unsafe:
            raise ConfigError(f"{context}.allow_unsafe is not valid for mailbox destinations", path=context)
        return RoutingDestination(kind=GENERIC_MAILBOX, name=raw_name)


@dataclasses.dataclass(frozen=True)
class RoutingMatch:
    folder: str | None = None
    role: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"folder": self.folder} if self.folder is not None else {"role": self.role}

    @staticmethod
    def from_dict(raw: Any, *, context: str) -> RoutingMatch:
        if not isinstance(raw, Mapping):
            raise ConfigError(f"{context} must be an object with 'folder' or 'role'", path=context)
        _strict_keys(raw, {"folder", "role"}, context)
        has_folder = "folder" in raw and raw["folder"] is not None
        has_role = "role" in raw and raw["role"] is not None
        if has_folder == has_role:
            raise ConfigError(f"{context} must specify exactly one of 'folder' or 'role'", path=context)
        if has_folder:
            return RoutingMatch(folder=_nonempty_str(raw["folder"], f"{context}.folder"))
        raw_role = _nonempty_str(raw["role"], f"{context}.role").casefold()
        canonical_role = ROLE_ALIASES.get(raw_role)
        if canonical_role is None:
            raise ConfigError(
                f"{context}.role must be one of: {', '.join(SPECIAL_USE_ROLES)}",
                path=f"{context}.role",
            )
        return RoutingMatch(role=canonical_role)


@dataclasses.dataclass(frozen=True)
class RoutingRule:
    match: RoutingMatch
    destinations: tuple[RoutingDestination, ...] = ()
    exclude: bool = False
    include_default: bool = False

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"match": self.match.to_dict()}
        if self.exclude:
            payload["exclude"] = True
        else:
            payload["destinations"] = [d.to_dict() for d in self.destinations]
            if self.include_default:
                payload["include_default"] = True
        return payload

    @staticmethod
    def from_dict(raw: Any, *, context: str) -> RoutingRule:
        if not isinstance(raw, Mapping):
            raise ConfigError(f"{context} must be an object", path=context)
        _strict_keys(raw, {"match", "destinations", "exclude", "include_default"}, context)
        match = RoutingMatch.from_dict(raw.get("match"), context=f"{context}.match")
        exclude = _bool_field(raw.get("exclude", False), f"{context}.exclude")
        include_default = _bool_field(raw.get("include_default", False), f"{context}.include_default")
        raw_dests = raw.get("destinations")
        if exclude:
            if "destinations" in raw and raw_dests is not None:
                raise ConfigError(f"{context} cannot combine exclude: true with destinations", path=context)
            if include_default:
                raise ConfigError(f"{context} cannot combine exclude: true with include_default: true", path=context)
            return RoutingRule(match=match, exclude=True)
        if not isinstance(raw_dests, list) or not raw_dests:
            raise ConfigError(f"{context}.destinations must be a non-empty list", path=f"{context}.destinations")
        destinations = tuple(
            RoutingDestination.from_dict(item, context=f"{context}.destinations[{idx}]")
            for idx, item in enumerate(raw_dests)
        )
        # Validate no incompatible Gmail system destinations in the same rule
        sys_roles = [d.name for d in destinations if d.kind == GMAIL_SYSTEM]
        incompat = gmail_incompatible_system_roles(sys_roles)
        if incompat:
            raise ConfigError(
                f"{context} combines incompatible Gmail system destinations: {', '.join(incompat)}",
                path=context,
            )
        return RoutingRule(
            match=match,
            destinations=destinations,
            exclude=False,
            include_default=include_default,
        )


@dataclasses.dataclass(frozen=True)
class FilterRule:
    delivered_to: str
    label: str
    inbox: str = "keep"  # keep | archive
    mark_read: bool = False
    conflict_policy: str = "error"  # error | replace

    def to_dict(self) -> dict[str, Any]:
        return {
            "delivered_to": self.delivered_to,
            "label": self.label,
            "inbox": self.inbox,
            "mark_read": self.mark_read,
            "conflict_policy": self.conflict_policy,
        }

    @staticmethod
    def from_dict(raw: Any, *, context: str) -> FilterRule:
        if not isinstance(raw, Mapping):
            raise ConfigError(f"{context} must be an object", path=context)
        _strict_keys(raw, {"delivered_to", "label", "inbox", "mark_read", "conflict_policy"}, context)
        delivered_to = canonical_email(raw.get("delivered_to"), context=f"{context}.delivered_to")
        label = validate_custom_label_name(
            _nonempty_str(raw.get("label"), f"{context}.label"),
            f"{context}.label",
        )
        inbox = _nonempty_str(raw.get("inbox", "keep"), f"{context}.inbox").lower()
        if inbox not in {"keep", "archive"}:
            raise ConfigError(f"{context}.inbox must be 'keep' or 'archive'", path=f"{context}.inbox")
        mark_read = _bool_field(raw.get("mark_read", False), f"{context}.mark_read")
        conflict_policy = _nonempty_str(raw.get("conflict_policy", "error"), f"{context}.conflict_policy").lower()
        if conflict_policy not in {"error", "replace"}:
            raise ConfigError(
                f"{context}.conflict_policy must be 'error' or 'replace'",
                path=f"{context}.conflict_policy",
            )
        return FilterRule(
            delivered_to=delivered_to,
            label=label,
            inbox=inbox,
            mark_read=mark_read,
            conflict_policy=conflict_policy,
        )


@dataclasses.dataclass(frozen=True)
class AccountRoutingConfig:
    default_label: str | None = None
    default_namespace: str | None = None
    rules: tuple[RoutingRule, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if self.default_label is not None:
            payload["default_label"] = self.default_label
        if self.default_namespace is not None:
            payload["default_namespace"] = self.default_namespace
        if self.rules:
            payload["rules"] = [r.to_dict() for r in self.rules]
        return payload

    @staticmethod
    def from_dict(raw: Any, *, context: str) -> AccountRoutingConfig:
        if not isinstance(raw, Mapping):
            raise ConfigError(f"{context} must be an object", path=context)
        _strict_keys(raw, {"default_label", "default_namespace", "rules"}, context)
        default_label = (
            validate_custom_label_name(raw["default_label"], f"{context}.default_label")
            if raw.get("default_label") is not None
            else None
        )
        default_namespace = (
            validate_custom_label_name(raw["default_namespace"], f"{context}.default_namespace")
            if raw.get("default_namespace") is not None
            else None
        )
        # Fix v1 bug: setting both silently produced split INBOX vs non-INBOX behavior.
        if default_label is not None and default_namespace is not None:
            raise ConfigError(
                f"{context} cannot specify both default_label and default_namespace",
                path=context,
                fix_hint="Use default_label to put all folders under one label, or default_namespace for nested labels.",
            )
        raw_rules = raw.get("rules", [])
        if not isinstance(raw_rules, list):
            raise ConfigError(f"{context}.rules must be a list", path=f"{context}.rules")
        rules = tuple(
            RoutingRule.from_dict(item, context=f"{context}.rules[{idx}]")
            for idx, item in enumerate(raw_rules)
        )
        return AccountRoutingConfig(
            default_label=default_label,
            default_namespace=default_namespace,
            rules=rules,
        )


@dataclasses.dataclass(frozen=True)
class RoutingConfig:
    enabled: bool = False
    accounts: dict[str, AccountRoutingConfig] = dataclasses.field(default_factory=dict)
    global_rules: tuple[RoutingRule, ...] = ()
    filters: tuple[FilterRule, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        if not self.enabled:
            return {"enabled": False}
        payload: dict[str, Any] = {"enabled": True}
        if self.accounts:
            payload["accounts"] = {k: v.to_dict() for k, v in self.accounts.items()}
        if self.global_rules:
            payload["global_rules"] = [r.to_dict() for r in self.global_rules]
        if self.filters:
            payload["filters"] = [f.to_dict() for f in self.filters]
        return payload

    @staticmethod
    def from_dict(raw: Any, *, context: str = "migration.routing") -> RoutingConfig:
        if raw is None:
            return RoutingConfig(enabled=False)
        if not isinstance(raw, Mapping):
            raise ConfigError(f"{context} must be an object", path=context)
        _strict_keys(raw, {"enabled", "accounts", "global_rules", "filters"}, context)
        # v2 UX: if `enabled` is omitted but routing settings are provided, default to enabled=True!
        if "enabled" in raw:
            enabled = _bool_field(raw["enabled"], f"{context}.enabled")
        else:
            enabled = any(k in raw for k in ("accounts", "global_rules", "filters"))
        if not enabled:
            if set(raw) - {"enabled"}:
                raise ConfigError(
                    f"{context} has routing rules while enabled is false; remove rules or set enabled: true",
                    path=context,
                )
            return RoutingConfig(enabled=False)
        raw_accounts = raw.get("accounts", {})
        if not isinstance(raw_accounts, Mapping):
            raise ConfigError(f"{context}.accounts must be an object", path=f"{context}.accounts")
        accounts = {
            _nonempty_str(acct_key, f"{context}.accounts"): AccountRoutingConfig.from_dict(
                acct_val, context=f"{context}.accounts.{acct_key}"
            )
            for acct_key, acct_val in raw_accounts.items()
        }
        raw_global = raw.get("global_rules", [])
        if not isinstance(raw_global, list):
            raise ConfigError(f"{context}.global_rules must be a list", path=f"{context}.global_rules")
        global_rules = tuple(
            RoutingRule.from_dict(item, context=f"{context}.global_rules[{idx}]")
            for idx, item in enumerate(raw_global)
        )
        raw_filters = raw.get("filters", [])
        if not isinstance(raw_filters, list):
            raise ConfigError(f"{context}.filters must be a list", path=f"{context}.filters")
        filters = tuple(
            FilterRule.from_dict(item, context=f"{context}.filters[{idx}]")
            for idx, item in enumerate(raw_filters)
        )
        return RoutingConfig(
            enabled=True,
            accounts=accounts,
            global_rules=global_rules,
            filters=filters,
        )


@dataclasses.dataclass(frozen=True)
class SourceFolder:
    source_account: str
    name: str
    delimiter: str = "/"
    attributes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_account": self.source_account,
            "name": self.name,
            "delimiter": self.delimiter,
            "attributes": list(self.attributes),
        }

    @staticmethod
    def from_dict(raw: Any) -> SourceFolder:
        if not isinstance(raw, Mapping):
            raise ValueError(f"SourceFolder entry must be an object (got {type(raw).__name__})")
        raw_attrs = raw.get("attributes", ())
        if not isinstance(raw_attrs, (list, tuple)):
            raise ValueError("SourceFolder.attributes must be a list")
        return SourceFolder(
            source_account=str(raw["source_account"]),
            name=str(raw["name"]),
            delimiter=str(raw.get("delimiter", "/")),
            attributes=tuple(str(a) for a in raw_attrs),
        )


@dataclasses.dataclass(frozen=True)
class TargetLabel:
    name: str
    kind: str = CUSTOM_LABEL  # custom_label | gmail_system | mailbox
    label_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"name": self.name, "type": self.kind}
        if self.label_id:
            payload["id"] = self.label_id
        return payload

    @staticmethod
    def from_dict(raw: Mapping[str, Any]) -> TargetLabel:
        return TargetLabel(
            name=str(raw["name"]),
            kind=str(raw.get("type", CUSTOM_LABEL)),
            label_id=str(raw["id"]) if raw.get("id") else None,
        )


@dataclasses.dataclass(frozen=True)
class ResolvedRouteEntry:
    source: SourceFolder
    detected_roles: tuple[str, ...]
    destinations: tuple[RoutingDestination, ...]
    excluded: bool
    assignment_source: str
    ambiguities: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    @property
    def includes_inbox(self) -> bool:
        return any(d.kind == GMAIL_SYSTEM and d.name == INBOX for d in self.destinations)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source.to_dict(),
            "detected_roles": list(self.detected_roles),
            "destinations": [d.to_dict() for d in self.destinations],
            "excluded": self.excluded,
            "includes_inbox": self.includes_inbox,
            "assignment_source": self.assignment_source,
            "ambiguities": list(self.ambiguities),
            "warnings": list(self.warnings),
        }

    @staticmethod
    def from_dict(raw: Any) -> ResolvedRouteEntry:
        if not isinstance(raw, Mapping) or "source" not in raw:
            raise ValueError("ResolvedRouteEntry must be an object containing 'source'")
        for list_field in ("detected_roles", "destinations", "ambiguities", "warnings"):
            val = raw.get(list_field, ())
            if not isinstance(val, (list, tuple)):
                raise ValueError(f"ResolvedRouteEntry.{list_field} must be a list")
        dests: list[RoutingDestination] = []
        for d in raw.get("destinations", ()):
            if not isinstance(d, Mapping) or "type" not in d or "name" not in d:
                raise ValueError("ResolvedRouteEntry destination must be an object with 'type' and 'name'")
            dests.append(
                RoutingDestination(
                    kind=str(d["type"]),
                    name=str(d["name"]),
                    allow_unsafe=bool(d.get("allow_unsafe", False)),
                )
            )
        return ResolvedRouteEntry(
            source=SourceFolder.from_dict(raw["source"]),
            detected_roles=tuple(str(r) for r in raw.get("detected_roles", ())),
            destinations=tuple(dests),
            excluded=bool(raw.get("excluded", False)),
            assignment_source=str(raw.get("assignment_source", "")),
            ambiguities=tuple(str(a) for a in raw.get("ambiguities", ())),
            warnings=tuple(str(w) for w in raw.get("warnings", ())),
        )


@dataclasses.dataclass(frozen=True)
class ResolvedFilterEntry:
    rule: FilterRule
    label_action: str  # create | reuse

    def to_dict(self) -> dict[str, Any]:
        return {"rule": self.rule.to_dict(), "label_action": self.label_action}

    @staticmethod
    def from_dict(raw: Any) -> ResolvedFilterEntry:
        if not isinstance(raw, Mapping) or "rule" not in raw:
            raise ValueError("ResolvedFilterEntry must be an object containing 'rule'")
        return ResolvedFilterEntry(
            rule=FilterRule.from_dict(raw["rule"], context="routing_plan.filters"),
            label_action=str(raw.get("label_action", "create")),
        )


@dataclasses.dataclass(frozen=True)
class RoutingPlan:
    version: int
    semantics: str
    target_provider: str
    entries: tuple[ResolvedRouteEntry, ...]
    filters: tuple[ResolvedFilterEntry, ...]
    labels_to_create: tuple[str, ...]
    labels_to_reuse: tuple[str, ...]
    conflicts: tuple[str, ...]
    warnings: tuple[str, ...]
    mapping_digest: str

    @property
    def ok(self) -> bool:
        return not self.conflicts and not any(entry.ambiguities for entry in self.entries)

    def compute_mapping_digest(self) -> str:
        from mailmigrate.fs_safe import canonical_json_sha256

        return canonical_json_sha256(
            {
                "version": self.version,
                "semantics": self.semantics,
                "target_provider": self.target_provider,
                "entries": [
                    {
                        "source_account": e.source.source_account,
                        "folder": e.source.name,
                        "excluded": e.excluded,
                        "destinations": [d.to_dict() for d in e.destinations],
                    }
                    for e in self.entries
                ],
                "filters": [f.rule.to_dict() for f in self.filters],
            }
        )

    def entry_for(self, source_account: str, folder_name: str, *, source_provider: str = "imap") -> ResolvedRouteEntry | None:
        from mailmigrate.email_utils import provider_identity

        acct_key = provider_identity(source_provider, source_account)
        is_inbox = folder_name.upper() == "INBOX"
        for entry in self.entries:
            if provider_identity(source_provider, entry.source.source_account) != acct_key:
                continue
            if is_inbox and entry.source.name.upper() == "INBOX":
                return entry
            if entry.source.name == folder_name:
                return entry
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "semantics": self.semantics,
            "target_provider": self.target_provider,
            "ok": self.ok,
            "mapping_digest": self.mapping_digest,
            "entries": [e.to_dict() for e in self.entries],
            "filters": [f.to_dict() for f in self.filters],
            "labels_to_create": list(self.labels_to_create),
            "labels_to_reuse": list(self.labels_to_reuse),
            "conflicts": list(self.conflicts),
            "warnings": list(self.warnings),
        }

    @staticmethod
    def from_dict(raw: Any) -> RoutingPlan:
        if not isinstance(raw, Mapping):
            raise ValueError(f"RoutingPlan must be a JSON object (got {type(raw).__name__})")
        for list_field in ("entries", "filters", "labels_to_create", "labels_to_reuse", "conflicts", "warnings"):
            val = raw.get(list_field, ())
            if not isinstance(val, (list, tuple)):
                raise ValueError(f"RoutingPlan.{list_field} must be a list")
        return RoutingPlan(
            version=int(raw.get("version", ROUTING_PLAN_VERSION)),
            semantics=str(raw.get("semantics", ROUTING_MAPPING_SEMANTICS)),
            target_provider=str(raw.get("target_provider", "gmail")),
            entries=tuple(ResolvedRouteEntry.from_dict(e) for e in raw.get("entries", ())),
            filters=tuple(ResolvedFilterEntry.from_dict(f) for f in raw.get("filters", ())),
            labels_to_create=tuple(str(x) for x in raw.get("labels_to_create", ())),
            labels_to_reuse=tuple(str(x) for x in raw.get("labels_to_reuse", ())),
            conflicts=tuple(str(x) for x in raw.get("conflicts", ())),
            warnings=tuple(str(x) for x in raw.get("warnings", ())),
            mapping_digest=str(raw.get("mapping_digest", "")),
        )

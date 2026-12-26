"""Draft 2020-12 JSON Schema generator and clean YAML serializer for v2 configs."""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml

from mailmigrate.config.models import AuthConfig, EndpointConfig, MigrationConfig, PanelConfig
from mailmigrate.config.presets import KNOWN_PROVIDER_HOSTS, PROVIDER_DEFAULT_HOSTS
from mailmigrate.email_utils import sanitize_for_path

_CONTROL_CHAR_PAT = r"[\x00-\x1f\x7f]"


_AUTH_SECRET_KEYS = ("password_file", "token_file", "env_var", "password", "token", "secret")


def _auth_at_most_one_secret_clauses() -> list[dict[str, Any]]:
    return [
        {
            "if": {"required": [k]},
            "then": {"not": {"anyOf": [{"required": [other]} for other in _AUTH_SECRET_KEYS if other != k]}},
        }
        for k in _AUTH_SECRET_KEYS
    ]


def _auth_xoauth2_method_guard() -> dict[str, Any]:
    return {
        "if": {"required": ["method"], "properties": {"method": {"const": "xoauth2"}}},
        "then": {"not": {"anyOf": [{"required": ["password_file"]}, {"required": ["password"]}]}},
    }


def _auth_pw_method_guard() -> dict[str, Any]:
    return {
        "if": {"required": ["method"], "properties": {"method": {"enum": ["password", "app_password"]}}},
        "then": {"not": {"anyOf": [{"required": ["token_file"]}, {"required": ["token"]}]}},
    }


def _auth_schema(
    *,
    allow_panel_token_file: bool = False,
    require_secret: bool = False,
    allowed_methods: Sequence[str] = ("password", "app_password", "xoauth2"),
    default_method: str | None = None,
    use_refs: bool = False,
    include_description: bool = True,
) -> dict[str, Any]:
    methods_list = list(allowed_methods)
    secret_keys = _AUTH_SECRET_KEYS
    allowed_secret_keys: tuple[str, ...]
    if methods_list == ["xoauth2"]:
        allowed_secret_keys = ("token_file", "env_var", "token", "secret")
    elif "xoauth2" not in methods_list and not allow_panel_token_file:
        allowed_secret_keys = ("password_file", "env_var", "password", "secret")
    elif allow_panel_token_file and "xoauth2" not in methods_list:
        allowed_secret_keys = ("password_file", "token_file", "env_var", "password", "token", "secret")
    else:
        allowed_secret_keys = secret_keys
    at_most_one_secret: list[dict[str, Any]] = (
        [{"$ref": "#/$defs/auth_at_most_one_secret"}] if use_refs else _auth_at_most_one_secret_clauses()
    )
    method_rules: list[dict[str, Any]] = (
        [{"$ref": "#/$defs/auth_xoauth2_guard"}] if use_refs else [_auth_xoauth2_method_guard()]
    )
    if default_method == "xoauth2":
        # When omitted method defaults to xoauth2, loader rejects password_file and inline password!
        method_rules.extend(
            [
                {
                    "if": {"not": {"required": ["method"]}},
                    "then": {"not": {"required": ["password_file"]}},
                },
                {
                    "if": {"not": {"required": ["method"]}},
                    "then": {"not": {"required": ["password"]}},
                },
            ]
        )
    elif default_method in {"password", "app_password"} and not allow_panel_token_file:
        # When omitted method defaults to password/app_password, loader rejects token_file and inline token!
        method_rules.extend(
            [
                {
                    "if": {"not": {"required": ["method"]}},
                    "then": {"not": {"required": ["token_file"]}},
                },
                {
                    "if": {"not": {"required": ["method"]}},
                    "then": {"not": {"required": ["token"]}},
                },
            ]
        )
    if not allow_panel_token_file:
        method_rules.append({"$ref": "#/$defs/auth_pw_guard"} if use_refs else _auth_pw_method_guard())
    obj_all_of = at_most_one_secret + method_rules
    if require_secret:
        obj_all_of.append({"anyOf": [{"required": [k]} for k in allowed_secret_keys]})
    obj_props: dict[str, Any] = {
        "method": {"type": "string", "enum": methods_list},
        "username": {"type": "string", "minLength": 1},
    }
    for k in allowed_secret_keys:
        obj_props[k] = {"type": "string", "minLength": 1}
    method_pat = "|".join(methods_list)
    out: dict[str, Any] = {
        "oneOf": [
            {
                "type": "string",
                "pattern": rf"^(?:({method_pat}):)?(file|env):\S.*$",
                "not": {"pattern": _CONTROL_CHAR_PAT},
            },
            {
                "type": "object",
                "additionalProperties": False,
                "allOf": obj_all_of,
                "properties": obj_props,
            },
        ],
    }
    if include_description:
        out["description"] = (
            "Compact secret shorthand ('xoauth2:file:secrets/tok', 'app_password:env:VAR', 'file:...', 'env:...') or structured auth object."
        )
    return out


_RESERVED_GMAIL_INNER = (
    r"(?:[Ii][Nn][Bb][Oo][Xx]|[Ss][Ee][Nn][Tt](?: [Mm][Aa][Ii][Ll])?|[Dd][Rr][Aa][Ff][Tt][Ss]"
    r"|[Tt][Rr][Aa][Ss][Hh]|[Ss][Pp][Aa][Mm]|[Aa][Ll][Ll] [Mm][Aa][Ii][Ll]"
    r"|[Ii][Mm][Pp][Oo][Rr][Tt][Aa][Nn][Tt]|[Ss][Tt][Aa][Rr][Rr][Ee][Dd])"
)
_BAD_LABEL_HIERARCHY_PAT = r"^\s*/|/\s*$|//"
_RESERVED_LABEL_PAT = rf"^\s*{_RESERVED_GMAIL_INNER}\s*$"


def _custom_label_val_schema() -> dict[str, Any]:
    return {
        "type": "string",
        "minLength": 1,
        "maxLength": 225,
        "pattern": r"\S",
        "not": {
            "anyOf": [
                {"pattern": _BAD_LABEL_HIERARCHY_PAT},
                {"pattern": _RESERVED_LABEL_PAT},
                {"pattern": _CONTROL_CHAR_PAT},
            ]
        },
    }


def _destination_schema(*, target_mode: str = "any", use_refs: bool = False) -> dict[str, Any]:
    # target_mode: "any" | "gmail" | "non_gmail"
    if target_mode == "non_gmail":
        return {
            "oneOf": [
                {
                    "type": "string",
                    "pattern": r"^\s*(?:[Mm][Aa][Ii][Ll][Bb][Oo][Xx]|[Ff][Oo][Ll][Dd][Ee][Rr]):\s*\S.*$",
                    "not": {"pattern": _CONTROL_CHAR_PAT},
                },
                {
                    "type": "object",
                    "additionalProperties": False,
                    "minProperties": 1,
                    "maxProperties": 1,
                    "properties": {
                        "mailbox": {"type": "string", "minLength": 1, "pattern": r"\S", "not": {"pattern": _CONTROL_CHAR_PAT}},
                        "folder": {"type": "string", "minLength": 1, "pattern": r"\S", "not": {"pattern": _CONTROL_CHAR_PAT}},
                    },
                },
                {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["type", "name"],
                    "properties": {
                        "type": {"const": "mailbox"},
                        "name": {"type": "string", "minLength": 1, "pattern": r"\S", "not": {"pattern": _CONTROL_CHAR_PAT}},
                        "allow_unsafe": {"const": False},
                    },
                },
            ]
        }
    _unsafe_gmail_inner = (
        r"(?:[Ss][Pp][Aa][Mm]|[Jj][Uu][Nn][Kk]|[Tt][Rr][Aa][Ss][Hh]|[Bb][Ii][Nn]"
        r"|[Dd][Ee][Ll][Ee][Tt][Ee][Dd] [Mm][Ee][Ss][Ss][Aa][Gg][Ee][Ss])"
    )
    _safe_gmail_inner = (
        r"(?:[Ii][Nn][Bb][Oo][Xx]|[Ss][Ee][Nn][Tt](?: [Mm][Aa][Ii][Ll])?|[Dd][Rr][Aa][Ff][Tt][Ss]?"
        r"|[Aa][Ll][Ll](?: [Mm][Aa][Ii][Ll])?|[Aa][Rr][Cc][Hh][Ii][Vv][Ee]|[Ii][Mm][Pp][Oo][Rr][Tt][Aa][Nn][Tt]"
        r"|[Ss][Tt][Aa][Rr][Rr][Ee][Dd])"
    )
    _unsafe_gmail_name_pat = rf"^\s*{_unsafe_gmail_inner}\s*$"
    _safe_gmail_name_pat = rf"^\s*{_safe_gmail_inner}\s*$"
    _reserved_gmail_inner = _RESERVED_GMAIL_INNER
    _bad_label_hierarchy_pat = _BAD_LABEL_HIERARCHY_PAT
    _reserved_label_pat = _RESERVED_LABEL_PAT
    custom_label_val_schema: dict[str, Any] = (
        {"$ref": "#/$defs/custom_label_value"} if use_refs else _custom_label_val_schema()
    )
    _gmail_prefix = r"(?:[Gg][Mm][Aa][Ii][Ll](?:_[Ss][Yy][Ss][Tt][Ee][Mm])?|[Ss][Yy][Ss][Tt][Ee][Mm])"
    _label_prefix = r"(?:[Ll][Aa][Bb][Ee][Ll]|[Cc][Uu][Ss][Tt][Oo][Mm]_[Ll][Aa][Bb][Ee][Ll])"
    _mailbox_prefix = r"(?:[Mm][Aa][Ii][Ll][Bb][Oo][Xx]|[Ff][Oo][Ll][Dd][Ee][Rr])"
    str_branches: list[dict[str, Any]] = [
        {
            "type": "string",
            "pattern": rf"^\s*{_gmail_prefix}:\s*{_safe_gmail_inner}\s*$",
        },
        {
            "type": "string",
            "pattern": rf"^\s*{_label_prefix}:\s*\S(?:.{{0,223}}\S)?\s*$",
            "not": {
                "anyOf": [
                    {"pattern": rf"^\s*{_label_prefix}:\s*/|/\s*$|//"},
                    {"pattern": rf"^\s*{_label_prefix}:\s*{_reserved_gmail_inner}\s*$"},
                    {"pattern": _CONTROL_CHAR_PAT},
                ]
            },
        },
        {
            "type": "string",
            "minLength": 1,
            "maxLength": 225,
            "pattern": r"\S",
            "not": {
                "anyOf": [
                    {"pattern": rf"^\s*(?:{_gmail_prefix}|{_label_prefix}|{_mailbox_prefix}):"},
                    {"pattern": _bad_label_hierarchy_pat},
                    {"pattern": _reserved_label_pat},
                    {"pattern": _CONTROL_CHAR_PAT},
                ]
            },
        },
    ]
    if target_mode != "gmail":
        str_branches.append(
            {
                "type": "string",
                "pattern": rf"^\s*{_mailbox_prefix}:\s*\S.*$",
                "not": {"pattern": _CONTROL_CHAR_PAT},
            }
        )
    str_schema: dict[str, Any] = {
        "type": "string",
        "oneOf": str_branches,
        "description": (
            "Shorthand: 'label:Sales', 'gmail:inbox', or custom label name."
            if target_mode == "gmail"
            else "Shorthand: 'label:Sales', 'gmail:inbox', 'mailbox:Archive', or custom label name."
        ),
    }
    shorthand_props: dict[str, Any] = {
        "label": custom_label_val_schema,
        "custom_label": custom_label_val_schema,
        "gmail": {"type": "string", "pattern": _safe_gmail_name_pat},
        "gmail_system": {"type": "string", "pattern": _safe_gmail_name_pat},
        "system": {"type": "string", "pattern": _safe_gmail_name_pat},
    }
    if target_mode != "gmail":
        shorthand_props["mailbox"] = {"type": "string", "minLength": 1}
        shorthand_props["folder"] = {"type": "string", "minLength": 1}
    allowed_types = ["custom_label", "gmail_system"] if target_mode == "gmail" else ["custom_label", "gmail_system", "mailbox"]
    return {
        "oneOf": [
            str_schema,
            {
                "type": "object",
                "additionalProperties": False,
                "minProperties": 1,
                "maxProperties": 1,
                "properties": shorthand_props,
            },
            {
                "type": "object",
                "additionalProperties": False,
                "required": ["type", "name"],
                "allOf": [
                    {
                        "if": {"properties": {"type": {"const": "custom_label"}}},
                        "then": {"properties": {"name": custom_label_val_schema}},
                    },
                    {
                        "if": {"properties": {"type": {"const": "gmail_system"}}},
                        "then": {
                            "properties": {
                                "name": {
                                    "anyOf": [
                                        {"pattern": _safe_gmail_name_pat},
                                        {"pattern": _unsafe_gmail_name_pat},
                                    ]
                                }
                            }
                        },
                    },
                    {
                        "if": {"required": ["allow_unsafe"], "properties": {"allow_unsafe": {"const": True}}},
                        "then": {
                            "properties": {
                                "type": {"const": "gmail_system"},
                                "name": {"pattern": _unsafe_gmail_name_pat},
                            }
                        },
                    },
                    {
                        "if": {
                            "properties": {
                                "type": {"const": "gmail_system"},
                                "name": {"pattern": _unsafe_gmail_name_pat},
                            }
                        },
                        "then": {
                            "required": ["allow_unsafe"],
                            "properties": {"allow_unsafe": {"const": True}},
                        },
                    },
                ],
                "properties": {
                    "type": {"type": "string", "enum": allowed_types},
                    "name": {"type": "string", "minLength": 1},
                    "allow_unsafe": {"type": "boolean", "default": False},
                },
            },
        ]
    }


_GMAIL_ROLE_SCHEMA_PATS: dict[str, str] = {
    "sent": r"[Ss][Ee][Nn][Tt](?: [Mm][Aa][Ii][Ll])?",
    "drafts": r"[Dd][Rr][Aa][Ff][Tt][Ss]?",
    "trash": r"(?:[Tt][Rr][Aa][Ss][Hh]|[Bb][Ii][Nn]|[Dd][Ee][Ll][Ee][Tt][Ee][Dd] [Mm][Ee][Ss][Ss][Aa][Gg][Ee][Ss])",
    "spam": r"(?:[Ss][Pp][Aa][Mm]|[Jj][Uu][Nn][Kk])",
    "inbox": r"[Ii][Nn][Bb][Oo][Xx]",
    "all": r"(?:[Aa][Ll][Ll](?: [Mm][Aa][Ii][Ll])?|[Aa][Rr][Cc][Hh][Ii][Vv][Ee])",
}
_GMAIL_SCHEMA_INCOMPATIBLE_PAIRS: tuple[tuple[str, str], ...] = (
    ("sent", "drafts"),
    ("sent", "trash"),
    ("sent", "spam"),
    ("drafts", "trash"),
    ("drafts", "spam"),
    ("trash", "spam"),
    ("all", "spam"),
    ("all", "trash"),
    ("inbox", "spam"),
    ("inbox", "trash"),
    ("drafts", "inbox"),
    ("drafts", "all"),
)


def _gmail_role_dest_schema(role: str) -> dict[str, Any]:
    pat = _GMAIL_ROLE_SCHEMA_PATS[role]
    gm_pref = r"(?:[Gg][Mm][Aa][Ii][Ll](?:_[Ss][Yy][Ss][Tt][Ee][Mm])?|[Ss][Yy][Ss][Tt][Ee][Mm])"
    exact = rf"^\s*{pat}\s*$"
    return {
        "anyOf": [
            {"type": "string", "pattern": rf"^\s*{gm_pref}:\s*{pat}\s*$"},
            {"type": "object", "required": ["gmail"], "properties": {"gmail": {"type": "string", "pattern": exact}}},
            {"type": "object", "required": ["gmail_system"], "properties": {"gmail_system": {"type": "string", "pattern": exact}}},
            {"type": "object", "required": ["system"], "properties": {"system": {"type": "string", "pattern": exact}}},
            {
                "type": "object",
                "required": ["type", "name"],
                "properties": {
                    "type": {"const": "gmail_system"},
                    "name": {"type": "string", "pattern": exact},
                },
            },
        ]
    }


def _routing_rule_schema(*, target_mode: str = "any", use_refs: bool = False) -> dict[str, Any]:
    dest_items: dict[str, Any] = (
        {"$ref": f"#/$defs/destination_{target_mode}"}
        if use_refs
        else _destination_schema(target_mode=target_mode)
    )
    dest_array: dict[str, Any] = {
        "type": "array",
        "minItems": 1,
        "items": dest_items,
    }
    if target_mode == "non_gmail":
        dest_array["maxItems"] = 1
    elif use_refs:
        dest_array["allOf"] = [{"$ref": "#/$defs/gmail_incompatible_roles"}]
    else:
        dest_array["allOf"] = [
            {
                "not": {
                    "allOf": [
                        {"contains": _gmail_role_dest_schema(a)},
                        {"contains": _gmail_role_dest_schema(b)},
                    ]
                }
            }
            for a, b in _GMAIL_SCHEMA_INCOMPATIBLE_PAIRS
        ]
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["match"],
        "oneOf": [
            {
                "required": ["exclude"],
                "properties": {
                    "exclude": {"const": True},
                    "include_default": {"const": False},
                },
                "not": {"required": ["destinations"]},
            },
            {
                "required": ["destinations"],
                "properties": {"exclude": {"const": False}},
            },
        ],
        "properties": {
            "match": {
                "type": "object",
                "additionalProperties": False,
                "minProperties": 1,
                "maxProperties": 1,
                "properties": {
                    "folder": {"type": "string", "minLength": 1, "pattern": r"\S", "not": {"pattern": _CONTROL_CHAR_PAT}},
                    "role": {"type": "string", "enum": ["inbox", "sent", "drafts", "trash", "archive", "junk"]},
                },
            },
            "destinations": dest_array,
            "exclude": {"type": "boolean", "default": False},
            "include_default": {"type": "boolean", "default": False},
        },
    }


def config_json_schema() -> dict[str, Any]:
    """Return Draft 2020-12 JSON Schema for mailmigrate v2 YAML/JSON config files."""
    def _ref(name: str) -> dict[str, str]:
        return {"$ref": f"#/$defs/{name}"}

    defs: dict[str, Any] = {
        "auth_at_most_one_secret": {"allOf": _auth_at_most_one_secret_clauses()},
        "auth_xoauth2_guard": _auth_xoauth2_method_guard(),
        "auth_pw_guard": _auth_pw_method_guard(),
        "auth_any": _auth_schema(use_refs=True),
        "auth_imap_ep": _auth_schema(default_method="password", use_refs=True, include_description=False),
        "auth_gmail_ep": _auth_schema(
            allowed_methods=("xoauth2", "app_password"),
            default_method="xoauth2",
            use_refs=True,
            include_description=False,
        ),
        "auth_icloud_ep": _auth_schema(
            allowed_methods=("app_password",),
            default_method="app_password",
            use_refs=True,
            include_description=False,
        ),
        "auth_secret_any": _auth_schema(require_secret=True, use_refs=True),
        "auth_secret_xoauth2": _auth_schema(
            require_secret=True, allowed_methods=("xoauth2",), use_refs=True, include_description=False
        ),
        "auth_secret_password": _auth_schema(
            require_secret=True,
            allowed_methods=("password",),
            default_method="password",
            use_refs=True,
            include_description=False,
        ),
        "auth_secret_panel_token": _auth_schema(
            allow_panel_token_file=True,
            require_secret=True,
            allowed_methods=("password",),
            default_method="password",
            use_refs=True,
            include_description=False,
        ),
        "auth_secret_imap_xoauth2": _auth_schema(
            require_secret=True, default_method="xoauth2", use_refs=True, include_description=False
        ),
        "auth_secret_imap_password": _auth_schema(
            require_secret=True, default_method="password", use_refs=True, include_description=False
        ),
        "auth_secret_gmail_app_password": _auth_schema(
            require_secret=True,
            allowed_methods=("xoauth2", "app_password"),
            default_method="app_password",
            use_refs=True,
            include_description=False,
        ),
        "auth_secret_gmail_xoauth2": _auth_schema(
            require_secret=True,
            allowed_methods=("xoauth2", "app_password"),
            default_method="xoauth2",
            use_refs=True,
            include_description=False,
        ),
        "auth_secret_icloud": _auth_schema(
            require_secret=True,
            allowed_methods=("app_password",),
            default_method="app_password",
            use_refs=True,
            include_description=False,
        ),
        "custom_label_value": _custom_label_val_schema(),
        "gmail_incompatible_roles": {
            "allOf": [
                {
                    "not": {
                        "allOf": [
                            {"contains": _ref(f"gmail_role_{a}")},
                            {"contains": _ref(f"gmail_role_{b}")},
                        ]
                    }
                }
                for a, b in _GMAIL_SCHEMA_INCOMPATIBLE_PAIRS
            ]
        },
    }
    for _role in _GMAIL_ROLE_SCHEMA_PATS:
        defs[f"gmail_role_{_role}"] = _gmail_role_dest_schema(_role)
    for _mode in ("any", "gmail", "non_gmail"):
        defs[f"destination_{_mode}"] = _destination_schema(target_mode=_mode, use_refs=True)
        defs[f"routing_rule_{_mode}"] = _routing_rule_schema(target_mode=_mode, use_refs=True)

    endpoint_props: dict[str, Any] = {
        "provider": {"type": "string", "enum": ["gmail", "icloud", "imap"]},
        "host": {"type": "string", "minLength": 1, "description": "Auto-filled for gmail and icloud; required for imap."},
        "port": {"type": "integer", "minimum": 1, "maximum": 65535, "default": 993},
        "ssl": {"type": "boolean", "default": True},
        "starttls": {"type": "boolean", "default": False},
        "auth": _ref("auth_any"),
        "available_bytes": {"type": "integer", "minimum": 0},
        "verified_full_imap": {"type": "boolean", "default": False},
    }
    target_props = dict(endpoint_props)
    target_props["gmail_api_auth"] = _ref("auth_secret_xoauth2")
    target_props["panel"] = {
        "type": "object",
        "additionalProperties": False,
        "required": ["type", "url", "username"],
        "oneOf": [
            {"required": ["auth"], "not": {"required": ["token"]}},
            {"required": ["token"], "properties": {"type": {"const": "cpanel"}}, "not": {"required": ["auth"]}},
        ],
        "properties": {
            "type": {"type": "string", "enum": ["directadmin", "cpanel"]},
            "url": {"type": "string", "format": "uri"},
            "username": {"type": "string", "minLength": 1},
            "auth": _ref("auth_secret_password"),
            "token": _ref("auth_secret_panel_token"),
            "quota_mb": {"type": "integer", "minimum": 0, "default": 0},
            "verify_ssl": {"type": "boolean", "default": True},
            "timeout_sec": {"type": "number", "minimum": 1, "default": 20},
        },
    }
    target_props["workspace_aliases"] = {
        "type": "object",
        "additionalProperties": False,
        "oneOf": [
            {
                "required": ["enabled"],
                "properties": {"enabled": {"const": False}},
                "maxProperties": 1,
            },
            {
                "required": ["admin_auth"],
                "properties": {"enabled": {"const": True}},
                "if": {
                    "required": ["from_source_accounts"],
                    "properties": {"from_source_accounts": {"const": False}},
                },
                "then": {
                    "required": ["aliases"],
                    "properties": {"aliases": {"minItems": 1}},
                },
            },
        ],
        "properties": {
            "enabled": {"type": "boolean", "default": True},
            "target_user": {"type": "string", "format": "email"},
            "from_source_accounts": {"type": "boolean", "default": True},
            "aliases": {"type": "array", "items": {"type": "string", "format": "email"}},
            "exclusions": {"type": "array", "items": {"type": "string", "format": "email"}},
            "conflict_policy": {"type": "string", "enum": ["create_only"], "default": "create_only"},
            "admin_auth": {
                "type": "object",
                "oneOf": [
                    {
                        "additionalProperties": False,
                        "required": ["method", "admin_email"],
                        "oneOf": [
                            {"required": ["token_file"], "not": {"required": ["env_var"]}},
                            {"required": ["env_var"], "not": {"required": ["token_file"]}},
                        ],
                        "properties": {
                            "method": {"const": "xoauth2"},
                            "admin_email": {"type": "string", "format": "email"},
                            "token_file": {"type": "string", "minLength": 1},
                            "env_var": {"type": "string", "minLength": 1},
                        },
                    },
                    {
                        "additionalProperties": False,
                        "required": ["method", "credentials_file", "delegated_admin"],
                        "properties": {
                            "method": {"const": "service_account"},
                            "credentials_file": {"type": "string", "minLength": 1},
                            "delegated_admin": {"type": "string", "format": "email"},
                        },
                    },
                ],
            },
        },
    }

    def _endpoint_auth_uses_method(method: str) -> dict[str, Any]:
        return {
            "required": ["auth"],
            "properties": {
                "auth": {
                    "oneOf": [
                        {"type": "string", "pattern": rf"^{method}:"},
                        {"type": "object", "required": ["method"], "properties": {"method": {"const": method}}},
                    ]
                }
            },
        }

    common_endpoint_rules: list[dict[str, Any]] = [
        {
            "if": {"properties": {"provider": {"const": "imap"}}},
            "then": {
                "required": ["host"],
                "properties": {
                    "host": {"not": {"enum": sorted(KNOWN_PROVIDER_HOSTS)}},
                    "auth": _ref("auth_imap_ep"),
                },
            },
        },
        {
            "if": {"properties": {"provider": {"const": "gmail"}}},
            "then": {
                "properties": {
                    "host": {"const": PROVIDER_DEFAULT_HOSTS["gmail"]},
                    "auth": _ref("auth_gmail_ep"),
                }
            },
        },
        {
            "if": {"properties": {"provider": {"const": "icloud"}}},
            "then": {
                "properties": {
                    "host": {"const": PROVIDER_DEFAULT_HOSTS["icloud"]},
                    "auth": _ref("auth_icloud_ep"),
                }
            },
        },
        {
            "if": {"properties": {"provider": {"enum": ["gmail", "icloud"]}}},
            "then": {
                "properties": {
                    "port": {"const": 993},
                    "ssl": {"const": True},
                    "starttls": {"const": False},
                }
            },
        },
        {
            "if": {"properties": {"provider": {"not": {"const": "gmail"}}}},
            "then": {"properties": {"verified_full_imap": {"const": False}}},
        },
        {
            "not": {
                "required": ["ssl", "starttls"],
                "properties": {"ssl": {"const": True}, "starttls": {"const": True}},
            }
        },
        {
            "if": {"required": ["ssl"], "properties": {"ssl": {"const": False}}},
            "then": {"required": ["starttls"], "properties": {"starttls": {"const": True}}},
        },
    ]
    target_endpoint_rules = common_endpoint_rules + [
        {
            "if": {"properties": {"provider": {"not": {"const": "imap"}}}},
            "then": {"not": {"required": ["panel"]}},
        },
        {
            "if": {"properties": {"provider": {"not": {"const": "gmail"}}}},
            "then": {
                "not": {"required": ["gmail_api_auth"]},
                "properties": {
                    "workspace_aliases": {
                        "required": ["enabled"],
                        "properties": {"enabled": {"const": False}},
                    }
                },
            },
        },
    ]

    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://mailmigrate.dev/schemas/migration.v2.schema.json",
        "title": "mailmigrate v2 configuration",
        "type": "object",
        "additionalProperties": False,
        "required": ["source", "target", "accounts"],
        "$defs": defs,
        "allOf": [
            {
                "if": {"properties": {"source": {"properties": {"provider": {"not": {"const": "gmail"}}}}}},
                "then": {
                    "properties": {
                        "accounts": {
                            "items": {
                                "properties": {"verified_full_imap": {"const": False}},
                            }
                        }
                    }
                },
            },
            {
                "if": {"properties": {"source": {"properties": {"provider": {"const": "imap"}}}}},
                "then": {
                    "if": {"properties": {"source": _endpoint_auth_uses_method("xoauth2")}},
                    "then": {
                        "properties": {
                            "accounts": {
                                "items": {"properties": {"source_auth": _ref("auth_secret_imap_xoauth2")}}
                            }
                        }
                    },
                    "else": {
                        "properties": {
                            "accounts": {
                                "items": {"properties": {"source_auth": _ref("auth_secret_imap_password")}}
                            }
                        }
                    },
                },
            },
            {
                "if": {"properties": {"source": {"properties": {"provider": {"const": "gmail"}}}}},
                "then": {
                    "if": {"properties": {"source": _endpoint_auth_uses_method("app_password")}},
                    "then": {
                        "properties": {
                            "accounts": {
                                "items": {"properties": {"source_auth": _ref("auth_secret_gmail_app_password")}}
                            }
                        }
                    },
                    "else": {
                        "properties": {
                            "accounts": {
                                "items": {"properties": {"source_auth": _ref("auth_secret_gmail_xoauth2")}}
                            }
                        }
                    },
                },
            },
            {
                "if": {"properties": {"source": {"properties": {"provider": {"const": "icloud"}}}}},
                "then": {
                    "properties": {
                        "accounts": {
                            "items": {"properties": {"source_auth": _ref("auth_secret_icloud")}}
                        }
                    }
                },
            },
            {
                "if": {"properties": {"target": {"properties": {"provider": {"const": "imap"}}}}},
                "then": {
                    "if": {"properties": {"target": _endpoint_auth_uses_method("xoauth2")}},
                    "then": {
                        "properties": {
                            "accounts": {
                                "items": {"properties": {"target_auth": _ref("auth_secret_imap_xoauth2")}}
                            }
                        }
                    },
                    "else": {
                        "properties": {
                            "accounts": {
                                "items": {"properties": {"target_auth": _ref("auth_secret_imap_password")}}
                            }
                        }
                    },
                },
            },
            {
                "if": {"properties": {"target": {"properties": {"provider": {"const": "gmail"}}}}},
                "then": {
                    "if": {"properties": {"target": _endpoint_auth_uses_method("app_password")}},
                    "then": {
                        "properties": {
                            "accounts": {
                                "items": {"properties": {"target_auth": _ref("auth_secret_gmail_app_password")}}
                            }
                        }
                    },
                    "else": {
                        "properties": {
                            "accounts": {
                                "items": {"properties": {"target_auth": _ref("auth_secret_gmail_xoauth2")}}
                            }
                        }
                    },
                    "properties": {
                        "migration": {
                            "properties": {
                                "routing": {
                                    "properties": {
                                        "accounts": {
                                            "additionalProperties": {
                                                "properties": {
                                                    "rules": {
                                                        "type": "array",
                                                        "items": _ref("routing_rule_gmail"),
                                                    }
                                                }
                                            }
                                        },
                                        "global_rules": {
                                            "type": "array",
                                            "items": _ref("routing_rule_gmail"),
                                        },
                                    }
                                }
                            }
                        },
                    },
                },
            },
            {
                "if": {"properties": {"target": {"properties": {"provider": {"const": "icloud"}}}}},
                "then": {
                    "properties": {
                        "accounts": {
                            "items": {"properties": {"target_auth": _ref("auth_secret_icloud")}}
                        }
                    }
                },
            },
            {
                "if": {"properties": {"target": {"properties": {"provider": {"not": {"const": "gmail"}}}}}},
                "then": {
                    "properties": {
                        "accounts": {
                            "items": {
                                "properties": {"target_verified_full_imap": {"const": False}},
                                "not": {"required": ["target_gmail_api_auth"]},
                            }
                        },
                        "migration": {
                            "properties": {
                                "routing": {
                                    "properties": {
                                        "filters": {"type": "array", "maxItems": 0},
                                        "accounts": {
                                            "additionalProperties": {
                                                "not": {
                                                    "anyOf": [
                                                        {"required": ["default_label"]},
                                                        {"required": ["default_namespace"]},
                                                    ]
                                                },
                                                "properties": {
                                                    "rules": {
                                                        "type": "array",
                                                        "items": _ref("routing_rule_non_gmail"),
                                                    }
                                                },
                                            }
                                        },
                                        "global_rules": {
                                            "type": "array",
                                            "items": _ref("routing_rule_non_gmail"),
                                        },
                                    },
                                }
                            }
                        },
                    }
                },
            },
            {
                "if": {
                    "properties": {
                        "target": {
                            "required": ["workspace_aliases"],
                            "properties": {
                                "workspace_aliases": {
                                    "not": {
                                        "required": ["enabled"],
                                        "properties": {"enabled": {"const": False}},
                                    }
                                }
                            },
                        }
                    }
                },
                "then": {
                    "required": ["migration"],
                    "properties": {
                        "migration": {
                            "required": ["routing"],
                            "properties": {
                                "routing": {
                                    "required": ["filters"],
                                    "not": {
                                        "required": ["enabled"],
                                        "properties": {"enabled": {"const": False}},
                                    },
                                    "properties": {
                                        "filters": {"type": "array", "minItems": 1},
                                    },
                                }
                            },
                        }
                    },
                },
            },
        ],
        "properties": {
            "version": {"type": "integer", "const": 2},
            "$schema": {"type": "string"},
            "source": {
                "type": "object",
                "additionalProperties": False,
                "required": ["provider"],
                "allOf": common_endpoint_rules,
                "properties": endpoint_props,
            },
            "target": {
                "type": "object",
                "additionalProperties": False,
                "required": ["provider"],
                "allOf": target_endpoint_rules,
                "properties": target_props,
            },
            "accounts": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "additionalProperties": False,
                    "anyOf": [
                        {"required": ["from", "to"]},
                        {"required": ["email"]},
                    ],
                    "properties": {
                        "from": {"type": "string", "minLength": 1},
                        "to": {"type": "string", "minLength": 1},
                        "email": {"type": "string", "minLength": 1},
                        "source_auth": _ref("auth_secret_any"),
                        "target_auth": _ref("auth_secret_any"),
                        "target_gmail_api_auth": _ref("auth_secret_xoauth2"),
                        "verified_full_imap": {"type": "boolean", "default": False},
                        "target_verified_full_imap": {"type": "boolean", "default": False},
                    },
                },
            },
            "migration": {
                "type": "object",
                "additionalProperties": False,
                "if": {
                    "properties": {
                        "routing": {
                            "type": "object",
                            "not": {"properties": {"enabled": {"const": False}}, "required": ["enabled"]},
                        }
                    },
                    "required": ["routing"],
                },
                "then": {"properties": {"folder_map": {"maxProperties": 0}}},
                "properties": {
                    "target_mode": {"type": "string", "enum": ["empty", "merge"], "default": "empty"},
                    "merge_mode": {"type": "string", "enum": ["auto", "one_to_one", "many_to_one"], "default": "auto"},
                    "use_preset_folder_map": {"type": "boolean", "default": True},
                    "folder_map": {
                        "type": "object",
                        "propertyNames": {
                            "type": "string",
                            "minLength": 1,
                            "pattern": r"\S",
                            "not": {"pattern": _CONTROL_CHAR_PAT},
                        },
                        "additionalProperties": {
                            "type": "string",
                            "minLength": 1,
                            "pattern": r"\S",
                            "not": {"pattern": _CONTROL_CHAR_PAT},
                        },
                    },
                    "routing": {
                        "type": "object",
                        "additionalProperties": False,
                        "if": {"properties": {"enabled": {"const": False}}, "required": ["enabled"]},
                        "then": {"maxProperties": 1},
                        "properties": {
                            "enabled": {"type": "boolean", "default": True},
                            "accounts": {
                                "type": "object",
                                "additionalProperties": {
                                    "type": "object",
                                    "additionalProperties": False,
                                    "not": {"required": ["default_label", "default_namespace"]},
                                    "properties": {
                                        "default_label": _ref("custom_label_value"),
                                        "default_namespace": _ref("custom_label_value"),
                                        "rules": {"type": "array", "items": _ref("routing_rule_any")},
                                    },
                                },
                            },
                            "global_rules": {"type": "array", "items": _ref("routing_rule_any")},
                            "filters": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "additionalProperties": False,
                                    "required": ["delivered_to", "label"],
                                    "properties": {
                                        "delivered_to": {"type": "string", "format": "email"},
                                        "label": _ref("custom_label_value"),
                                        "inbox": {"type": "string", "enum": ["keep", "archive"], "default": "keep"},
                                        "mark_read": {"type": "boolean", "default": False},
                                        "conflict_policy": {"type": "string", "enum": ["error", "replace"], "default": "error"},
                                    },
                                },
                            },
                        },
                    },
                },
            },
            "limits": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "max_bytes_per_second": {"type": "integer", "minimum": 0, "default": 0},
                    "retry_max_attempts": {"type": "integer", "minimum": 1, "maximum": 50, "default": 5},
                    "imap_timeout_sec": {"type": "number", "minimum": 1, "default": 60},
                    "http_timeout_sec": {"type": "number", "minimum": 1, "default": 20},
                },
            },
        },
    }


def cli_output_json_schema() -> dict[str, Any]:
    """Return Draft 2020-12 JSON Schema for the universal `mailmigrate --json` response envelope."""
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://mailmigrate.dev/schemas/cli-output.v2.schema.json",
        "title": "mailmigrate CLI JSON output envelope",
        "type": "object",
        "required": ["ok", "command", "schema_version", "exit_code", "summary", "data", "warnings", "errors", "next_steps"],
        "properties": {
            "ok": {"type": "boolean"},
            "command": {"type": "string"},
            "schema_version": {"type": "integer", "const": 2},
            "exit_code": {"type": "integer", "enum": [0, 1, 2, 3, 4, 130]},
            "summary": {"type": "string"},
            "data": {"type": "object"},
            "warnings": {"type": "array", "items": {"type": "string"}},
            "errors": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["code", "category", "message", "retryable"],
                    "properties": {
                        "code": {"type": "string"},
                        "category": {"type": "string"},
                        "message": {"type": "string"},
                        "path": {"type": "string"},
                        "retryable": {"type": "boolean"},
                        "fix_hint": {"type": "string"},
                        "docs_ref": {"type": "string"},
                    },
                },
            },
            "next_steps": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["command", "reason"],
                    "properties": {
                        "command": {"type": "string"},
                        "reason": {"type": "string"},
                    },
                },
            },
        },
    }


def _relativize_path(path_str: str, base_dir: Path | None) -> str:
    if base_dir is None:
        return path_str
    raw_p = Path(path_str)
    resolved_base = base_dir.resolve()
    try:
        resolved_p = raw_p.resolve()
        if raw_p.is_absolute():
            # Relativize paths inside base_dir, paths containing `..` (from absolute source-config rebasing),
            # or sibling paths under base_dir.parent; preserve explicit unrelated absolute paths (e.g. /etc/...).
            try:
                return resolved_p.relative_to(resolved_base).as_posix()
            except ValueError:
                pass
            if ".." in raw_p.parts:
                return Path(os.path.relpath(str(resolved_p), str(resolved_base))).as_posix()
            return path_str
        # Rebase relative paths cleanly across same-dir, subdir, parent-dir, and sibling-dir upgrades!
        return Path(os.path.relpath(str(resolved_p), str(resolved_base))).as_posix()
    except ValueError:
        return path_str


def _compact_auth(
    auth: AuthConfig,
    *,
    preserve_secret_refs: bool,
    base_dir: Path | None = None,
    placeholder_stem: str = "CHANGE_ME",
    omit_method_prefix: bool = False,
    placeholder_if_empty: bool = True,
) -> str | dict[str, Any]:
    tok_ref = _relativize_path(auth.token_file, base_dir) if auth.token_file else None
    pw_ref = _relativize_path(auth.password_file, base_dir) if auth.password_file else None
    prefix = "" if omit_method_prefix else f"{auth.method}:"
    placeholder_ext = "token" if auth.method == "xoauth2" else "password"
    placeholder_path = (
        f"secrets/{placeholder_stem}.{placeholder_ext}"
        if placeholder_stem != "CHANGE_ME"
        else "secrets/CHANGE_ME"
    )
    needs_placeholder = auth.password is not None or (placeholder_if_empty and auth.secret_source_count() == 0)
    if not auth.username:
        if tok_ref:
            return f"{prefix}file:{tok_ref}"
        if pw_ref:
            return f"{prefix}file:{pw_ref}"
        if auth.env_var:
            return f"{prefix}env:{auth.env_var}"
        if preserve_secret_refs and needs_placeholder:
            return f"{prefix}file:{placeholder_path}"
    if preserve_secret_refs and needs_placeholder:
        placeholder_key = "token_file" if auth.method == "xoauth2" else "password_file"
        obj: dict[str, Any] = {"method": auth.method, placeholder_key: placeholder_path}
        if auth.username:
            obj["username"] = auth.username
        return obj
    if auth.secret_source_count() == 0:
        meta_obj: dict[str, Any] = {"method": auth.method}
        if auth.username:
            meta_obj["username"] = auth.username
        return meta_obj
    redacted = auth.to_redacted_dict()
    if tok_ref and "token_file" in redacted:
        redacted["token_file"] = tok_ref
    if pw_ref and "password_file" in redacted:
        redacted["password_file"] = pw_ref
    return redacted


def _serialize_panel(panel: PanelConfig, *, preserve_secret_refs: bool, base_dir: Path | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "type": panel.panel_type,
        "url": panel.url,
        "username": panel.username,
    }
    secret_key = "token" if panel.use_token else "auth"
    out[secret_key] = _compact_auth(
        panel.auth,
        preserve_secret_refs=preserve_secret_refs,
        base_dir=base_dir,
        placeholder_stem=f"{panel.panel_type}.panel",
        omit_method_prefix=True,
    )
    if panel.quota_mb:
        out["quota_mb"] = panel.quota_mb
    if not panel.verify_ssl:
        out["verify_ssl"] = False
    if panel.timeout_sec != 20.0:
        out["timeout_sec"] = panel.timeout_sec
    return out


def _serialize_endpoint(
    ep: EndpointConfig,
    *,
    preserve_secret_refs: bool,
    base_dir: Path | None = None,
    side: str = "endpoint",
) -> dict[str, Any]:
    out: dict[str, Any] = {"provider": ep.provider}
    if ep.provider not in PROVIDER_DEFAULT_HOSTS:
        out["host"] = ep.host
        default_port = 143 if (ep.starttls and not ep.ssl) else 993
        if ep.port != default_port:
            out["port"] = ep.port
        if not ep.ssl:
            out["ssl"] = False
        if ep.starttls:
            out["starttls"] = True
    if ep.auth is not None:
        out["auth"] = _compact_auth(
            ep.auth,
            preserve_secret_refs=preserve_secret_refs,
            base_dir=base_dir,
            placeholder_if_empty=False,
            placeholder_stem=f"{side}.auth",
        )
    if ep.gmail_api_auth is not None:
        out["gmail_api_auth"] = _compact_auth(
            ep.gmail_api_auth,
            preserve_secret_refs=preserve_secret_refs,
            base_dir=base_dir,
            placeholder_stem=f"{side}.gmail-api",
        )
    if ep.available_bytes is not None:
        out["available_bytes"] = ep.available_bytes
    if ep.provider == "gmail":
        out["verified_full_imap"] = ep.verified_full_imap
    if ep.workspace_aliases.enabled:
        ws_dict = ep.workspace_aliases.to_redacted_dict()
        if isinstance(ws_dict.get("admin_auth"), dict):
            for k in ("token_file", "credentials_file"):
                if ws_dict["admin_auth"].get(k):
                    ws_dict["admin_auth"][k] = _relativize_path(ws_dict["admin_auth"][k], base_dir)
        out["workspace_aliases"] = ws_dict
    if ep.panel is not None:
        out["panel"] = _serialize_panel(ep.panel, preserve_secret_refs=preserve_secret_refs, base_dir=base_dir)
    return out


def dump_config_yaml(
    cfg: MigrationConfig,
    *,
    preserve_secret_refs: bool = False,
    base_dir: Path | None = None,
) -> str:
    """Serialize a MigrationConfig to crisp, reloadable v2 YAML (never leaks inline secrets)."""
    payload: dict[str, Any] = {
        "version": 2,
        "source": _serialize_endpoint(cfg.source, preserve_secret_refs=preserve_secret_refs, base_dir=base_dir, side="source"),
        "target": _serialize_endpoint(cfg.target, preserve_secret_refs=preserve_secret_refs, base_dir=base_dir, side="target"),
        "accounts": [],
    }
    for acct in cfg.accounts:
        row: dict[str, Any] = {"from": acct.source_email, "to": acct.target_email}
        src_stem = sanitize_for_path(acct.source_email)
        tgt_stem = sanitize_for_path(acct.target_email)
        if acct.source_auth is not None:
            row["source_auth"] = _compact_auth(
                acct.source_auth,
                preserve_secret_refs=preserve_secret_refs,
                base_dir=base_dir,
                placeholder_stem=f"{src_stem}.source",
            )
        if acct.target_auth is not None:
            row["target_auth"] = _compact_auth(
                acct.target_auth,
                preserve_secret_refs=preserve_secret_refs,
                base_dir=base_dir,
                placeholder_stem=f"{tgt_stem}.target",
            )
        if acct.target_gmail_api_auth is not None:
            row["target_gmail_api_auth"] = _compact_auth(
                acct.target_gmail_api_auth,
                preserve_secret_refs=preserve_secret_refs,
                base_dir=base_dir,
                placeholder_stem=f"{tgt_stem}.gmail-api",
            )
        if acct.verified_full_imap:
            row["verified_full_imap"] = True
        if acct.target_verified_full_imap:
            row["target_verified_full_imap"] = True
        payload["accounts"].append(row)

    mig: dict[str, Any] = {}
    if cfg.migration.target_mode != "empty":
        mig["target_mode"] = cfg.migration.target_mode
    if cfg.migration.merge_mode != "one_to_one":
        mig["merge_mode"] = cfg.migration.merge_mode
    if not cfg.migration.use_preset_folder_map:
        mig["use_preset_folder_map"] = False
    if cfg.migration.folder_map:
        mig["folder_map"] = dict(cfg.migration.folder_map)
    if cfg.migration.routing.enabled:
        mig["routing"] = cfg.migration.routing.to_dict()
    if mig:
        payload["migration"] = mig

    lim: dict[str, Any] = {}
    if cfg.limits.max_bytes_per_second:
        lim["max_bytes_per_second"] = cfg.limits.max_bytes_per_second
    if cfg.limits.retry_max_attempts != 5:
        lim["retry_max_attempts"] = cfg.limits.retry_max_attempts
    if cfg.limits.imap_timeout_sec != 60.0:
        lim["imap_timeout_sec"] = cfg.limits.imap_timeout_sec
    if cfg.limits.http_timeout_sec != 20.0:
        lim["http_timeout_sec"] = cfg.limits.http_timeout_sec
    if lim:
        payload["limits"] = lim

    header = "# mailmigrate v2 configuration (inline secrets redacted — use file: or env:)\n"
    return header + yaml.safe_dump(payload, sort_keys=False, allow_unicode=True, width=4096)

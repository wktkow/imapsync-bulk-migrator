"""Cryptographic SHA-256 content and delivery-metadata binding."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from mailmigrate.fs_safe import canonical_json_sha256

CONTENT_BINDING_FIELD = "content_binding_sha256"
_HEX_SHA256 = re.compile(r"[0-9a-fA-F]{64}")


def _required_content_fields(record: Mapping[str, Any]) -> dict[str, Any]:
    expected_hash = record.get("content_sha256")
    if not isinstance(expected_hash, str) or not _HEX_SHA256.fullmatch(expected_hash):
        raise ValueError("missing or invalid content_sha256")
    expected_size = record.get("rfc822_size")
    if type(expected_size) is not int or expected_size < 0:
        raise ValueError("missing or invalid rfc822_size")
    return {
        "content_sha256": expected_hash.lower(),
        "rfc822_size": expected_size,
    }


def _canonical_text_set(values: list[str]) -> list[str]:
    by_key: dict[str, set[str]] = {}
    for value in values:
        by_key.setdefault(value.casefold(), set()).add(value)
    return [sorted(by_key[key])[0] for key in sorted(by_key)]


def normalize_mailbox_attributes(value: Mapping[str, Any]) -> dict[str, list[str]]:
    normalized: dict[str, list[str]] = {}
    for raw_key, raw_value in value.items():
        if not isinstance(raw_key, str):
            raise ValueError("invalid source_mailbox_attributes key")
        if not isinstance(raw_value, list) or any(not isinstance(item, str) for item in raw_value):
            raise ValueError("invalid source_mailbox_attributes value")
        normalized[raw_key] = _canonical_text_set(raw_value)
    return normalized


def _binding_digest(kind: str, fields: Mapping[str, Any]) -> str:
    return canonical_json_sha256({"binding": "email-content-v1", "kind": kind, "fields": dict(fields)})


def provider_content_binding_sha256(row: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 binding for a staged provider manifest/metadata record."""
    fields = _required_content_fields(row)
    for key in (
        "canonical_id",
        "source_provider",
        "source_account",
        "target_account",
        "flags",
        "internaldate",
        "eml_path",
        "metadata_path",
        "primary_mailbox",
    ):
        value = row.get(key)
        if isinstance(value, str) and value:
            fields[key] = value
    msg_id = row.get("message_id_header")
    if msg_id not in (None, ""):
        if not isinstance(msg_id, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in msg_id):
            raise ValueError("invalid message_id_header")
        fields["message_id_header"] = msg_id
    for key in ("source_mailboxes", "gmail_labels"):
        if key in row and row[key] is not None:
            value = row[key]
            if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
                raise ValueError(f"invalid {key}")
            fields[key] = list(value)
    paths_val = row.get("source_mailbox_paths")
    if paths_val is not None:
        if not isinstance(paths_val, Mapping):
            raise ValueError("invalid source_mailbox_paths")
        norm_paths: dict[str, list[str]] = {}
        for k, v in paths_val.items():
            if not isinstance(k, str) or not isinstance(v, list) or any(not isinstance(i, str) for i in v):
                raise ValueError("invalid source_mailbox_paths")
            norm_paths[k] = list(v)
        fields["source_mailbox_paths"] = norm_paths
    attrs_val = row.get("source_mailbox_attributes")
    if attrs_val is not None:
        if not isinstance(attrs_val, Mapping):
            raise ValueError("invalid source_mailbox_attributes")
        fields["source_mailbox_attributes"] = normalize_mailbox_attributes(attrs_val)
    return _binding_digest("provider-manifest", fields)


def legacy_content_binding_sha256(meta: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 binding for a legacy staged sidecar file."""
    fields = _required_content_fields(meta)
    for key in (
        "account",
        "mailbox",
        "uidvalidity",
        "flags",
        "internaldate",
        "message_id_header",
        "source_delimiter",
    ):
        value = meta.get(key)
        if isinstance(value, str) and value:
            fields[key] = value
    uid = meta.get("uid")
    if type(uid) is int and uid >= 0:
        fields["uid"] = uid
    segments = meta.get("source_path_segments")
    if segments is not None:
        if not isinstance(segments, list) or any(not isinstance(item, str) for item in segments):
            raise ValueError("invalid source_path_segments")
        if segments:
            fields["source_path_segments"] = list(segments)
    return _binding_digest("legacy-sidecar", fields)


def verify_content_binding(
    record: Mapping[str, Any],
    *,
    kind: str = "provider",
    required: bool = True,
) -> str | None:
    """Return an error string if the record's content binding is missing/invalid/mismatched."""
    try:
        expected = (
            provider_content_binding_sha256(record)
            if kind == "provider"
            else legacy_content_binding_sha256(record)
        )
    except ValueError as exc:
        if required or CONTENT_BINDING_FIELD in record:
            return f"invalid {CONTENT_BINDING_FIELD} inputs: {exc}"
        return None
    actual = record.get(CONTENT_BINDING_FIELD)
    if actual is None:
        return f"missing {CONTENT_BINDING_FIELD}" if required else None
    if not isinstance(actual, str) or not _HEX_SHA256.fullmatch(actual):
        return f"invalid {CONTENT_BINDING_FIELD}"
    if actual.lower() != expected:
        return f"{CONTENT_BINDING_FIELD} mismatch"
    return None

"""O(N) streaming staged manifest, message/metadata persistence, and export-state management.

Fixes verified v1 bugs:
- Eliminates O(N^2) disk write storm: writes each `.eml` + `metadata/<id>.json` once and appends
  one JSONL record per message (`O(1)` per message).
- Stores actual `len(msg_bytes)` as `rfc822_size` (never trusting mismatched server `RFC822.SIZE`).
- Streams `.eml` files one by one during integrity validation (constant RAM, no OOM).
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from mailmigrate.content_binding import (
    CONTENT_BINDING_FIELD,
    normalize_mailbox_attributes,
    provider_content_binding_sha256,
    verify_content_binding,
)
from mailmigrate.fs_safe import (
    append_jsonl_line,
    assert_no_symlink,
    atomic_write_bytes,
    atomic_write_json,
    canonical_json_sha256,
    ensure_private_dir,
    read_private_file_bytes,
)
from mailmigrate.storage.layout import StagingLayout, short_message_filename

_STAGED_REL_PATH_RE = re.compile(r"^(messages|metadata)/([^/\\]+)$")


def validate_staged_rel_path(
    rel_path: object,
    expected_subdir: str,
    *,
    acct_dir: Path | None = None,
) -> str:
    """Strictly validate a manifest relative artifact path (`messages/<name>` or `metadata/<name>`)."""
    if not isinstance(rel_path, str):
        raise ValueError(f"Invalid staged {expected_subdir} path: {rel_path!r}")
    match = _STAGED_REL_PATH_RE.fullmatch(rel_path)
    if not match or match.group(1) != expected_subdir or match.group(2) in {".", ".."} or "\x00" in rel_path:
        raise ValueError(f"Unsafe staged {expected_subdir} path: {rel_path!r}")
    if acct_dir is not None:
        sub_root = (acct_dir / expected_subdir).resolve(strict=False)
        candidate = (acct_dir / rel_path).resolve(strict=False)
        try:
            candidate.relative_to(sub_root)
        except ValueError as exc:
            raise ValueError(f"Staged path escapes {expected_subdir}/ directory: {rel_path!r}") from exc
    return rel_path


@dataclasses.dataclass
class ManifestRecord:
    canonical_id: str
    source_provider: str
    source_account: str
    target_account: str
    content_sha256: str
    rfc822_size: int
    flags: str
    internaldate: str
    message_id_header: str
    primary_mailbox: str
    source_mailboxes: list[str]
    gmail_labels: list[str]
    source_mailbox_paths: dict[str, list[str]]
    source_mailbox_attributes: dict[str, list[str]]
    eml_path: str
    metadata_path: str
    content_binding_sha256: str = ""
    source_gmail_msgid: str | None = None
    server_rfc822_size: int | None = None

    def recompute_binding(self) -> str:
        self.source_mailbox_attributes = normalize_mailbox_attributes(self.source_mailbox_attributes)
        self.content_binding_sha256 = provider_content_binding_sha256(self.to_dict())
        return self.content_binding_sha256

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "canonical_id": self.canonical_id,
            "source_provider": self.source_provider,
            "source_account": self.source_account,
            "target_account": self.target_account,
            "content_sha256": self.content_sha256,
            "rfc822_size": self.rfc822_size,
            "flags": self.flags,
            "internaldate": self.internaldate,
            "message_id_header": self.message_id_header,
            "primary_mailbox": self.primary_mailbox,
            "source_mailboxes": list(self.source_mailboxes),
            "gmail_labels": list(self.gmail_labels),
            "source_mailbox_paths": {k: list(v) for k, v in self.source_mailbox_paths.items()},
            "source_mailbox_attributes": {k: list(v) for k, v in self.source_mailbox_attributes.items()},
            "eml_path": self.eml_path,
            "metadata_path": self.metadata_path,
        }
        if self.content_binding_sha256:
            payload[CONTENT_BINDING_FIELD] = self.content_binding_sha256
        if self.source_gmail_msgid:
            payload["source_gmail_msgid"] = self.source_gmail_msgid
        if self.server_rfc822_size is not None and self.server_rfc822_size != self.rfc822_size:
            payload["server_rfc822_size"] = self.server_rfc822_size
        return payload

    @staticmethod
    def from_dict(raw: Mapping[str, Any]) -> ManifestRecord:
        return ManifestRecord(
            canonical_id=str(raw["canonical_id"]),
            source_provider=str(raw.get("source_provider", "")),
            source_account=str(raw.get("source_account", "")),
            target_account=str(raw.get("target_account", "")),
            content_sha256=str(raw["content_sha256"]).lower(),
            rfc822_size=int(raw["rfc822_size"]),
            flags=str(raw.get("flags", "")),
            internaldate=str(raw.get("internaldate", "")),
            message_id_header=str(raw.get("message_id_header", "")),
            primary_mailbox=str(raw.get("primary_mailbox", "")),
            source_mailboxes=[str(x) for x in raw.get("source_mailboxes", [])],
            gmail_labels=[str(x) for x in raw.get("gmail_labels", [])],
            source_mailbox_paths={
                str(k): [str(i) for i in v]
                for k, v in (raw.get("source_mailbox_paths") or {}).items()
            },
            source_mailbox_attributes={
                str(k): [str(i) for i in v]
                for k, v in (raw.get("source_mailbox_attributes") or {}).items()
            },
            eml_path=validate_staged_rel_path(raw["eml_path"], "messages"),
            metadata_path=validate_staged_rel_path(raw["metadata_path"], "metadata"),
            content_binding_sha256=str(raw.get(CONTENT_BINDING_FIELD, "")),
            source_gmail_msgid=str(raw["source_gmail_msgid"]) if raw.get("source_gmail_msgid") else None,
            server_rfc822_size=int(raw["server_rfc822_size"]) if raw.get("server_rfc822_size") is not None else None,
        )


@dataclasses.dataclass
class ExportState:
    complete: bool
    source_account: str
    target_account: str
    source_endpoint: dict[str, Any]
    source_endpoint_sha256: str
    target_endpoint: dict[str, Any]
    target_endpoint_sha256: str
    manifest_sha256: str
    canonical_messages: int
    scanned_uidvalidity_by_mailbox: dict[str, str] = dataclasses.field(default_factory=dict)
    routing_plan_sha256: str | None = None
    warnings: list[str] = dataclasses.field(default_factory=list)
    schema_version: int = 2

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "complete": self.complete,
            "source_account": self.source_account,
            "target_account": self.target_account,
            "source_endpoint": dict(self.source_endpoint),
            "source_endpoint_sha256": self.source_endpoint_sha256,
            "target_endpoint": dict(self.target_endpoint),
            "target_endpoint_sha256": self.target_endpoint_sha256,
            "manifest_sha256": self.manifest_sha256,
            "canonical_messages": self.canonical_messages,
            "scanned_uidvalidity_by_mailbox": dict(self.scanned_uidvalidity_by_mailbox),
            "warnings": list(self.warnings),
        }
        if self.routing_plan_sha256:
            payload["routing_plan_sha256"] = self.routing_plan_sha256
        return payload

    @staticmethod
    def from_dict(raw: Any) -> ExportState:
        if not isinstance(raw, Mapping):
            raise ValueError(f"export-state.json must be a JSON object (got {type(raw).__name__})")
        src_ep = raw.get("source_endpoint")
        if src_ep is not None and not isinstance(src_ep, Mapping):
            raise ValueError("export-state.json source_endpoint must be an object")
        tgt_ep = raw.get("target_endpoint")
        if tgt_ep is not None and not isinstance(tgt_ep, Mapping):
            raise ValueError("export-state.json target_endpoint must be an object")
        scanned = raw.get("scanned_uidvalidity_by_mailbox")
        if scanned is not None and not isinstance(scanned, Mapping):
            raise ValueError("export-state.json scanned_uidvalidity_by_mailbox must be an object")
        warns = raw.get("warnings", [])
        if not isinstance(warns, list):
            raise ValueError("export-state.json warnings must be a list")
        return ExportState(
            complete=bool(raw.get("complete", False)),
            source_account=str(raw.get("source_account", "")),
            target_account=str(raw.get("target_account", "")),
            source_endpoint=dict(src_ep or {}),
            source_endpoint_sha256=str(raw.get("source_endpoint_sha256", "")),
            target_endpoint=dict(tgt_ep or {}),
            target_endpoint_sha256=str(raw.get("target_endpoint_sha256", "")),
            manifest_sha256=str(raw.get("manifest_sha256", "")),
            canonical_messages=int(raw.get("canonical_messages", 0)),
            scanned_uidvalidity_by_mailbox={str(k): str(v) for k, v in (scanned or {}).items()},
            routing_plan_sha256=str(raw["routing_plan_sha256"]) if raw.get("routing_plan_sha256") else None,
            warnings=[str(w) for w in warns],
            schema_version=int(raw.get("schema_version", 1)),
        )


def compute_manifest_digest(records: Sequence[ManifestRecord]) -> str:
    """Deterministic SHA-256 over all manifest records ordered by canonical_id."""
    ordered = sorted((r.to_dict() for r in records), key=lambda d: str(d.get("canonical_id", "")))
    return canonical_json_sha256(ordered)


def write_staged_message(
    layout: StagingLayout,
    source_email: str,
    record: ManifestRecord,
    raw_bytes: bytes,
    *,
    append_manifest: bool = True,
) -> ManifestRecord:
    """Write `.eml` + `metadata/*.json` once and optionally append one line to `manifest.jsonl` (O(1)!)."""
    acct_dir = ensure_private_dir(layout.account_dir(source_email), label="account staging dir", trusted_root=layout.root)
    stem = short_message_filename(record.canonical_id)
    record.eml_path = f"messages/{stem}.eml"
    record.metadata_path = f"metadata/{stem}.json"
    record.rfc822_size = len(raw_bytes)
    record.content_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    record.recompute_binding()

    atomic_write_bytes(acct_dir / record.eml_path, raw_bytes, label="message payload", trusted_root=layout.root)
    atomic_write_json(acct_dir / record.metadata_path, record.to_dict(), label="message metadata", trusted_root=layout.root)
    if append_manifest:
        append_jsonl_line(
            layout.manifest_path(source_email),
            record.to_dict(),
            label="manifest.jsonl",
            trusted_root=layout.root,
        )
    return record


def save_manifest_records(
    layout: StagingLayout,
    source_email: str,
    records: Sequence[ManifestRecord],
) -> str:
    """Atomically rewrite `manifest.jsonl` in deterministic canonical_id order and sync updated metadata."""
    acct_dir = ensure_private_dir(layout.account_dir(source_email), label="account staging dir", trusted_root=layout.root)
    ordered = sorted(records, key=lambda r: r.canonical_id)
    lines: list[bytes] = []
    for rec in ordered:
        validate_staged_rel_path(rec.eml_path, "messages", acct_dir=acct_dir)
        validate_staged_rel_path(rec.metadata_path, "metadata", acct_dir=acct_dir)
        rec.recompute_binding()
        meta_path = acct_dir / rec.metadata_path
        if not meta_path.exists():
            atomic_write_json(meta_path, rec.to_dict(), label="message metadata", trusted_root=layout.root)
        else:
            # Update metadata sidecar only if content binding changed (e.g. merged multi-label metadata)
            try:
                existing = json.loads(read_private_file_bytes(meta_path, label="message metadata", trusted_root=layout.root))
            except Exception:
                existing = None
            if not isinstance(existing, dict) or existing.get(CONTENT_BINDING_FIELD) != rec.content_binding_sha256:
                atomic_write_json(meta_path, rec.to_dict(), label="message metadata", trusted_root=layout.root)
        lines.append((json.dumps(rec.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"))
    atomic_write_bytes(
        layout.manifest_path(source_email),
        b"".join(lines),
        label="manifest.jsonl",
        trusted_root=layout.root,
    )
    return compute_manifest_digest(ordered)


def load_manifest_records_with_tail(
    layout: StagingLayout,
    source_email: str,
    *,
    tolerate_truncated_tail: bool = False,
) -> tuple[list[ManifestRecord], bool]:
    """Load `manifest.jsonl`, returning `(records, has_truncated_tail)` so callers can repair crash tails before appending."""
    path = layout.manifest_path(source_email)
    assert_no_symlink(path, label="manifest.jsonl", trusted_root=layout.root)
    if not path.exists():
        return [], False
    raw_bytes = read_private_file_bytes(path, label="manifest.jsonl", trusted_root=layout.root)
    if not raw_bytes:
        return [], False
    parts = raw_bytes.split(b"\n")
    has_trailing_newline = raw_bytes.endswith(b"\n")
    if has_trailing_newline:
        parts = parts[:-1]
    records: list[ManifestRecord] = []
    has_truncated_tail = False
    for line_no, raw_line in enumerate(parts, start=1):
        is_last = line_no == len(parts)
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped.decode("utf-8"))
            if not isinstance(obj, dict):
                raise ValueError("manifest line must be a JSON object")
            records.append(ManifestRecord.from_dict(obj))
        except Exception as exc:
            if tolerate_truncated_tail and is_last and not has_trailing_newline:
                has_truncated_tail = True
                break
            raise ValueError(f"{path}:{line_no}: corrupt manifest entry: {exc}") from exc
    if not has_trailing_newline and raw_bytes.strip():
        has_truncated_tail = True
    return records, has_truncated_tail


def repair_manifest_tail(layout: StagingLayout, source_email: str, records: Sequence[ManifestRecord]) -> None:
    """Atomically rewrite `manifest.jsonl` without an incomplete crash-truncated trailing line."""
    lines = [
        (json.dumps(rec.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        for rec in records
    ]
    atomic_write_bytes(
        layout.manifest_path(source_email),
        b"".join(lines),
        label="manifest.jsonl",
        trusted_root=layout.root,
    )


def load_manifest_records(
    layout: StagingLayout,
    source_email: str,
    *,
    tolerate_truncated_tail: bool = False,
) -> list[ManifestRecord]:
    """Load `manifest.jsonl`, splitting strictly on LF (`\\n`) bytes so U+2028/U+2029 and mid-UTF-8 crash tails stay safe."""
    records, _ = load_manifest_records_with_tail(
        layout, source_email, tolerate_truncated_tail=tolerate_truncated_tail
    )
    return records


def prune_orphan_staged_artifacts(
    layout: StagingLayout,
    source_email: str,
    records: Sequence[ManifestRecord],
) -> int:
    """Remove unmanifested regular files under `messages/` and `metadata/` after manifest commit."""
    acct_dir = layout.account_dir(source_email)
    if not acct_dir.exists() or acct_dir.is_symlink():
        return 0
    expected_emls = {validate_staged_rel_path(r.eml_path, "messages", acct_dir=acct_dir) for r in records}
    expected_metas = {validate_staged_rel_path(r.metadata_path, "metadata", acct_dir=acct_dir) for r in records}
    removed = 0
    for sub, expected_set in (("messages", expected_emls), ("metadata", expected_metas)):
        sub_dir = acct_dir / sub
        if not sub_dir.exists() or sub_dir.is_symlink() or not sub_dir.is_dir():
            continue
        for child in sorted(sub_dir.iterdir()):
            if child.is_symlink() or not child.is_file():
                continue
            rel = f"{sub}/{child.name}"
            if rel not in expected_set:
                child.unlink()
                removed += 1
    return removed


def save_export_state(layout: StagingLayout, source_email: str, state: ExportState) -> Path:
    return atomic_write_json(
        layout.export_state_path(source_email),
        state.to_dict(),
        label="export-state.json",
        trusted_root=layout.root,
    )


def load_export_state(layout: StagingLayout, source_email: str) -> ExportState | None:
    path = layout.export_state_path(source_email)
    assert_no_symlink(path, label="export-state.json", trusted_root=layout.root)
    if not path.exists():
        return None
    raw = read_private_file_bytes(path, label="export-state.json", trusted_root=layout.root)
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError(f"{path}: export-state.json must be a JSON object")
    return ExportState.from_dict(obj)


def validate_account_staged_integrity(
    layout: StagingLayout,
    source_email: str,
    *,
    expected_source_endpoint_sha256: str | None = None,
    expected_target_endpoint_sha256: str | None = None,
    expected_routing_plan_sha256: str | None = None,
    require_complete: bool = True,
) -> tuple[list[ManifestRecord], ExportState | None, list[str]]:
    """Streaming, constant-memory verification of staged manifest, payloads, metadata, state, and orphans."""
    issues: list[str] = []
    acct_dir = layout.account_dir(source_email)
    if not acct_dir.exists():
        return [], None, [f"staged account directory missing: {acct_dir}"]

    try:
        state = load_export_state(layout, source_email)
    except Exception as exc:
        return [], None, [f"invalid export-state.json: {exc}"]

    if state is None:
        issues.append("missing export-state.json")
    else:
        if require_complete and not state.complete:
            issues.append("export-state.json indicates export did not complete")
        if expected_source_endpoint_sha256 and state.source_endpoint_sha256 != expected_source_endpoint_sha256:
            issues.append("export-state.json source endpoint binding mismatch")
        if expected_target_endpoint_sha256 and state.target_endpoint_sha256 != expected_target_endpoint_sha256:
            issues.append("export-state.json target endpoint binding mismatch")
        if expected_routing_plan_sha256 is not None:
            if state.routing_plan_sha256 != expected_routing_plan_sha256:
                issues.append("export-state.json routing_plan_sha256 does not match active routing plan")
        elif state.routing_plan_sha256:
            issues.append("staged export is bound to a routing plan, but routing is disabled in config")

    if state is not None and state.complete and not layout.manifest_path(source_email).exists():
        issues.append("missing manifest.jsonl for completed export")

    try:
        records = load_manifest_records(layout, source_email)
    except Exception as exc:
        return [], state, [*issues, str(exc)]

    seen_ids: set[str] = set()
    expected_emls: set[str] = set()
    expected_metas: set[str] = set()

    for idx, rec in enumerate(records):
        if rec.canonical_id in seen_ids:
            issues.append(f"duplicate canonical_id in manifest: {rec.canonical_id}")
        seen_ids.add(rec.canonical_id)

        binding_err = verify_content_binding(rec.to_dict(), kind="provider", required=True)
        if binding_err:
            issues.append(f"manifest[{idx}] ({rec.canonical_id}): {binding_err}")

        # Verify payload on disk by streaming one file at a time
        try:
            validate_staged_rel_path(rec.eml_path, "messages", acct_dir=acct_dir)
            eml_file = acct_dir / rec.eml_path
            expected_emls.add(rec.eml_path)
            payload = read_private_file_bytes(eml_file, label="message payload", trusted_root=layout.root)
            if len(payload) != rec.rfc822_size:
                issues.append(f"{rec.canonical_id}: rfc822_size mismatch (manifest={rec.rfc822_size}, actual={len(payload)})")
            actual_hash = hashlib.sha256(payload).hexdigest()
            if actual_hash != rec.content_sha256:
                issues.append(f"{rec.canonical_id}: content_sha256 mismatch")
        except Exception as exc:
            issues.append(f"{rec.canonical_id}: payload check failed: {exc}")

        # Verify metadata sidecar matches manifest record
        try:
            validate_staged_rel_path(rec.metadata_path, "metadata", acct_dir=acct_dir)
            meta_file = acct_dir / rec.metadata_path
            expected_metas.add(rec.metadata_path)
            meta_raw = json.loads(read_private_file_bytes(meta_file, label="message metadata", trusted_root=layout.root))
            if not isinstance(meta_raw, dict):
                issues.append(f"{rec.canonical_id}: metadata file is not a JSON object")
            else:
                meta_err = verify_content_binding(meta_raw, kind="provider", required=True)
                if meta_err:
                    issues.append(f"{rec.canonical_id}: metadata {meta_err}")
                elif meta_raw.get(CONTENT_BINDING_FIELD) != rec.content_binding_sha256:
                    issues.append(f"{rec.canonical_id}: metadata content_binding_sha256 differs from manifest")
        except Exception as exc:
            issues.append(f"{rec.canonical_id}: metadata check failed: {exc}")

    # Check manifest digest & count against export-state.json
    if state is not None and state.complete:
        if state.canonical_messages != len(records):
            issues.append(
                f"export-state.json canonical_messages={state.canonical_messages} != manifest count {len(records)}"
            )
        actual_digest = compute_manifest_digest(records)
        if state.manifest_sha256 != actual_digest:
            issues.append("export-state.json manifest_sha256 mismatch")

    # Check for orphan files under messages/ or metadata/
    for sub, expected_set in (("messages", expected_emls), ("metadata", expected_metas)):
        sub_dir = acct_dir / sub
        if sub_dir.is_symlink():
            issues.append(f"staged {sub}/ directory is a symlink")
            continue
        if not sub_dir.exists():
            continue
        if not sub_dir.is_dir():
            issues.append(f"staged {sub}/ path is not a directory")
            continue
        for child in sorted(sub_dir.iterdir()):
            rel = f"{sub}/{child.name}"
            if child.is_symlink():
                issues.append(f"staged artifact is a symlink: {rel}")
            elif rel not in expected_set:
                issues.append(f"unmanifested orphan staged artifact: {rel}")

    return records, state, issues

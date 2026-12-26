"""Write-ahead import journal with pre-APPEND baselines, deferred tail repair, and provenance guards."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from mailmigrate.content_binding import CONTENT_BINDING_FIELD
from mailmigrate.email_utils import canonical_imap_mailbox_name
from mailmigrate.fs_safe import (
    append_jsonl_line,
    assert_no_symlink,
    atomic_write_bytes,
    read_private_file_bytes,
)
from mailmigrate.imap.codec import is_valid_gmail_msgid
from mailmigrate.storage.layout import StagingLayout
from mailmigrate.storage.manifest import ManifestRecord

EXISTING_REUSE_PROVENANCE = "existing-content-reuse"
_FOLLOWUP_ACTIONS = frozenset({"existing", "labels-reconciled", "route-verified", "verified"})


@dataclasses.dataclass
class JournalEntry:
    canonical_id: str
    status: str  # pending | committed
    action: str  # append-started | appended | existing | labels-reconciled | route-verified | verified
    content_sha256: str
    rfc822_size: int
    content_binding_sha256: str
    target_mailbox: str
    target_endpoint: dict[str, Any]
    target_endpoint_sha256: str
    target_gmail_msgid: str | None = None
    pre_append_gmail_msgids: list[str] | None = None
    target_uid: int | None = None
    target_uidvalidity: str | None = None
    pre_append_target_uids: list[int] | None = None
    source_internaldate: str = ""
    target_internaldate: str = ""
    internaldate_provenance: str = ""
    internaldate_origin_action: str = ""
    routing_plan_sha256: str | None = None
    routed_labels: list[str] = dataclasses.field(default_factory=list)
    timestamp: str = ""

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "canonical_id": self.canonical_id,
            "status": self.status,
            "action": self.action,
            "content_sha256": self.content_sha256,
            "rfc822_size": self.rfc822_size,
            CONTENT_BINDING_FIELD: self.content_binding_sha256,
            "target_mailbox": self.target_mailbox,
            "target_endpoint": dict(self.target_endpoint),
            "target_endpoint_sha256": self.target_endpoint_sha256,
            "timestamp": self.timestamp or datetime.now(timezone.utc).isoformat(),
        }
        if self.target_gmail_msgid is not None:
            payload["target_gmail_msgid"] = self.target_gmail_msgid
        if self.pre_append_gmail_msgids is not None:
            payload["pre_append_gmail_msgids"] = list(self.pre_append_gmail_msgids)
        if self.target_uid is not None:
            payload["target_uid"] = int(self.target_uid)
        if self.target_uidvalidity:
            payload["target_uidvalidity"] = self.target_uidvalidity
        if self.pre_append_target_uids is not None:
            payload["pre_append_target_uids"] = [int(u) for u in self.pre_append_target_uids]
        if self.source_internaldate:
            payload["source_internaldate"] = self.source_internaldate
        if self.target_internaldate:
            payload["target_internaldate"] = self.target_internaldate
        if self.internaldate_provenance:
            payload["internaldate_provenance"] = self.internaldate_provenance
        if self.internaldate_origin_action:
            payload["internaldate_origin_action"] = self.internaldate_origin_action
        if self.routing_plan_sha256:
            payload["routing_plan_sha256"] = self.routing_plan_sha256
        if self.routed_labels:
            payload["routed_labels"] = list(self.routed_labels)
        return payload

    @staticmethod
    def from_dict(raw: Mapping[str, Any]) -> JournalEntry:
        raw_pre = raw.get("pre_append_gmail_msgids")
        raw_pre_uids = raw.get("pre_append_target_uids")
        raw_tuid = raw.get("target_uid")
        target_uid: int | None = None
        if raw_tuid is not None:
            if isinstance(raw_tuid, bool) or not isinstance(raw_tuid, int) or raw_tuid < 1:
                raise ValueError(f"Invalid target_uid in journal: {raw_tuid!r}")
            target_uid = raw_tuid
        pre_uids: list[int] | None = None
        if isinstance(raw_pre_uids, list):
            pre_uids = []
            for item in raw_pre_uids:
                if isinstance(item, bool) or not isinstance(item, int) or item < 1:
                    raise ValueError(f"Invalid pre_append_target_uids item: {item!r}")
                pre_uids.append(item)
        return JournalEntry(
            canonical_id=str(raw["canonical_id"]),
            status=str(raw["status"]),
            action=str(raw["action"]),
            content_sha256=str(raw["content_sha256"]).lower(),
            rfc822_size=int(raw["rfc822_size"]),
            content_binding_sha256=str(raw.get(CONTENT_BINDING_FIELD, "")),
            target_mailbox=str(raw.get("target_mailbox", "")),
            target_endpoint=dict(raw.get("target_endpoint") or {}),
            target_endpoint_sha256=str(raw.get("target_endpoint_sha256", "")),
            target_gmail_msgid=str(raw["target_gmail_msgid"]) if raw.get("target_gmail_msgid") is not None else None,
            pre_append_gmail_msgids=[str(x) for x in raw_pre] if isinstance(raw_pre, list) else None,
            target_uid=target_uid,
            target_uidvalidity=str(raw["target_uidvalidity"]) if raw.get("target_uidvalidity") else None,
            pre_append_target_uids=pre_uids,
            source_internaldate=str(raw.get("source_internaldate", "")),
            target_internaldate=str(raw.get("target_internaldate", "")),
            internaldate_provenance=str(raw.get("internaldate_provenance", "")),
            internaldate_origin_action=str(raw.get("internaldate_origin_action", "")),
            routing_plan_sha256=str(raw["routing_plan_sha256"]) if raw.get("routing_plan_sha256") else None,
            routed_labels=[str(x) for x in raw.get("routed_labels", [])],
            timestamp=str(raw.get("timestamp", "")),
        )


def append_journal_entry(layout: StagingLayout, source_email: str, entry: JournalEntry) -> None:
    """Append one durable, fsynced row to `import.journal.jsonl`."""
    append_jsonl_line(
        layout.journal_path(source_email),
        entry.to_dict(),
        label="import.journal.jsonl",
        trusted_root=layout.root,
    )


def load_journal(
    layout: StagingLayout,
    source_email: str,
) -> tuple[list[JournalEntry], bool]:
    """Read `import.journal.jsonl` without mutating it.

    Returns `(entries, has_truncated_tail)`.
    Any mid-file corruption raises `ValueError`; an incomplete trailing line (crash during write)
    is reported via `has_truncated_tail=True` so callers can defer repair until read-only gates pass.
    """
    path = layout.journal_path(source_email)
    assert_no_symlink(path, label="import.journal.jsonl", trusted_root=layout.root)
    if not path.exists():
        return [], False
    raw_bytes = read_private_file_bytes(path, label="import.journal.jsonl", trusted_root=layout.root)
    if not raw_bytes:
        return [], False
    parts = raw_bytes.split(b"\n")
    has_trailing_nl = raw_bytes.endswith(b"\n")
    if has_trailing_nl:
        parts = parts[:-1]
    entries: list[JournalEntry] = []
    has_truncated_tail = False
    for idx, raw_line in enumerate(parts):
        is_last = idx == len(parts) - 1
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped.decode("utf-8"))
            if not isinstance(obj, dict):
                raise ValueError("journal line is not a JSON object")
            entries.append(JournalEntry.from_dict(obj))
        except Exception as exc:
            if is_last and not has_trailing_nl:
                has_truncated_tail = True
                break
            raise ValueError(f"{path}:{idx + 1}: corrupt journal entry: {exc}") from exc
    if not has_trailing_nl and raw_bytes:
        has_truncated_tail = True
    return entries, has_truncated_tail


def repair_journal_tail(layout: StagingLayout, source_email: str) -> bool:
    """Rewrite `import.journal.jsonl` stripping only an incomplete trailing line. Returns True if repaired."""
    entries, has_tail = load_journal(layout, source_email)
    if not has_tail:
        return False
    encoded = b"".join(
        (json.dumps(e.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        for e in entries
    )
    atomic_write_bytes(
        layout.journal_path(source_email),
        encoded,
        label="import.journal.jsonl",
        trusted_root=layout.root,
    )
    return True


def latest_journal_state(entries: Sequence[JournalEntry]) -> tuple[dict[str, JournalEntry], dict[str, JournalEntry]]:
    """Return `(committed_by_id, unresolved_pending_by_id)` from ordered journal entries."""
    committed: dict[str, JournalEntry] = {}
    pending: dict[str, JournalEntry] = {}
    for entry in entries:
        cid = entry.canonical_id
        if entry.status == "committed":
            committed[cid] = entry
            pending.pop(cid, None)
        elif entry.status == "pending":
            if cid not in committed:
                pending[cid] = entry
    return committed, pending


def journal_integrity_issues(
    entries: Sequence[JournalEntry],
    records: Sequence[ManifestRecord],
    *,
    expected_target_endpoint_sha256: str,
    target_provider: str,
    expected_routing_plan_sha256: str | None = None,
    allow_unresolved_pending: bool = False,
) -> list[str]:
    """Validate journal consistency, endpoint binding, Gmail ID uniqueness, and provenance anti-downgrade."""
    issues: list[str] = []
    rec_by_id = {r.canonical_id: r for r in records}
    reuse_established: set[str] = set()
    committed_cids: set[str] = set()
    gmail_id_to_cid: dict[str, str] = {}
    cid_to_gmail_id: dict[str, str] = {}
    non_gmail_uid_to_cid: dict[tuple[str, str, int], str] = {}

    for idx, entry in enumerate(entries):
        if entry.status not in {"pending", "committed"}:
            issues.append(f"journal[{idx}]: invalid status {entry.status!r}")
        elif entry.status == "pending" and entry.canonical_id in committed_cids:
            issues.append(f"journal[{idx}] ({entry.canonical_id}): pending row appears after committed row")
        elif entry.status == "committed":
            committed_cids.add(entry.canonical_id)
        if entry.target_endpoint_sha256 != expected_target_endpoint_sha256:
            issues.append(f"journal[{idx}] ({entry.canonical_id}): target endpoint binding mismatch")
        if expected_routing_plan_sha256 is not None:
            if entry.routing_plan_sha256 != expected_routing_plan_sha256:
                issues.append(f"journal[{idx}] ({entry.canonical_id}): routing_plan_sha256 mismatch")
        elif entry.routing_plan_sha256:
            issues.append(
                f"journal[{idx}] ({entry.canonical_id}): journal is bound to a routing plan, but routing is disabled"
            )

        rec = rec_by_id.get(entry.canonical_id)
        if rec is None:
            issues.append(f"journal[{idx}]: canonical_id {entry.canonical_id!r} not in manifest")
        else:
            if entry.content_sha256 != rec.content_sha256 or entry.rfc822_size != rec.rfc822_size:
                issues.append(f"journal[{idx}] ({entry.canonical_id}): content hash/size disagrees with manifest")
            if entry.content_binding_sha256 != rec.content_binding_sha256:
                issues.append(f"journal[{idx}] ({entry.canonical_id}): content_binding_sha256 disagrees with manifest")

        # Anti-downgrade guard for existing-content-reuse INTERNALDATE provenance
        if entry.internaldate_provenance == EXISTING_REUSE_PROVENANCE:
            if entry.action not in _FOLLOWUP_ACTIONS:
                issues.append(f"journal[{idx}] ({entry.canonical_id}): invalid reuse provenance on action {entry.action!r}")
            reuse_established.add(entry.canonical_id)
        elif entry.canonical_id in reuse_established and entry.status == "committed":
            issues.append(
                f"journal[{idx}] ({entry.canonical_id}): follow-up committed row dropped existing-content-reuse provenance"
            )

        # Gmail physical ID checks
        if target_provider == "gmail":
            if entry.target_gmail_msgid is not None:
                if not is_valid_gmail_msgid(entry.target_gmail_msgid):
                    issues.append(f"journal[{idx}] ({entry.canonical_id}): invalid Gmail message ID {entry.target_gmail_msgid!r}")
                else:
                    prev_cid = gmail_id_to_cid.get(entry.target_gmail_msgid)
                    if prev_cid is not None and prev_cid != entry.canonical_id:
                        issues.append(
                            f"journal[{idx}]: Gmail ID {entry.target_gmail_msgid} bound to multiple records "
                            f"({prev_cid} and {entry.canonical_id})"
                        )
                    gmail_id_to_cid[entry.target_gmail_msgid] = entry.canonical_id
                    prev_gid = cid_to_gmail_id.get(entry.canonical_id)
                    if prev_gid is not None and prev_gid != entry.target_gmail_msgid:
                        issues.append(
                            f"journal[{idx}] ({entry.canonical_id}): target_gmail_msgid changed across rows "
                            f"({prev_gid} -> {entry.target_gmail_msgid})"
                        )
                    cid_to_gmail_id[entry.canonical_id] = entry.target_gmail_msgid
            elif entry.status == "committed":
                issues.append(f"journal[{idx}] ({entry.canonical_id}): committed Gmail row missing target_gmail_msgid")
        elif entry.target_uid is not None and entry.target_mailbox:
            uid_key = (
                canonical_imap_mailbox_name(entry.target_mailbox),
                entry.target_uidvalidity or "",
                entry.target_uid,
            )
            prev_uid_cid = non_gmail_uid_to_cid.get(uid_key)
            if prev_uid_cid is not None and prev_uid_cid != entry.canonical_id:
                issues.append(
                    f"journal[{idx}]: target mailbox/UID {uid_key} bound to multiple records "
                    f"({prev_uid_cid} and {entry.canonical_id})"
                )
            non_gmail_uid_to_cid[uid_key] = entry.canonical_id

    _, unresolved_pending = latest_journal_state(entries)
    if unresolved_pending and not allow_unresolved_pending:
        issues.append(
            f"import journal has {len(unresolved_pending)} unresolved pending APPEND row(s); "
            "run import to recover before validating"
        )

    return issues

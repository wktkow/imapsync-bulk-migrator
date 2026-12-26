"""Single canonical bipartite matcher and Gmail duplicate-allocation compatibility proof.

Replaces 4 duplicate matching implementations from v1 (`imap_ops.py` + 3 in `provider_ops.py`).
"""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping, Sequence
from typing import Any

from mailmigrate.errors import ErrorCode, IntegrityGateError, OperationCancelledError
from mailmigrate.routing.models import gmail_incompatible_system_roles


def _stop_requested(stop_event: object | None) -> bool:
    is_set = getattr(stop_event, "is_set", None)
    return bool(callable(is_set) and is_set())


def maximum_bipartite_matching(
    adjacency: Mapping[int, Sequence[int]],
    *,
    stop_event: object | None = None,
) -> dict[int, int]:
    """Compute a deterministic maximum matching `{left_idx: right_idx}` via Hopcroft-Karp."""
    left_nodes = sorted(adjacency.keys())
    pair_u: dict[int, int | None] = {u: None for u in left_nodes}
    pair_v: dict[int, int | None] = {}
    for nbrs in adjacency.values():
        for v in nbrs:
            pair_v.setdefault(v, None)

    dist: dict[int, int] = {}
    inf = 10**9

    def bfs() -> bool:
        queue: deque[int] = deque()
        found_aug = False
        for u in left_nodes:
            if pair_u[u] is None:
                dist[u] = 0
                queue.append(u)
            else:
                dist[u] = inf
        while queue:
            u = queue.popleft()
            if _stop_requested(stop_event):
                raise OperationCancelledError("bipartite matching cancelled")
            for v in adjacency[u]:
                matched_u = pair_v.get(v)
                if matched_u is None:
                    found_aug = True
                elif dist[matched_u] == inf:
                    dist[matched_u] = dist[u] + 1
                    queue.append(matched_u)
        return found_aug

    def dfs(u: int) -> bool:
        if _stop_requested(stop_event):
            raise OperationCancelledError("bipartite matching cancelled")
        for v in adjacency[u]:
            matched_u = pair_v.get(v)
            if matched_u is None or (dist[matched_u] == dist[u] + 1 and dfs(matched_u)):
                pair_u[u] = v
                pair_v[v] = u
                return True
        dist[u] = inf
        return False

    while bfs():
        for u in left_nodes:
            if pair_u[u] is None:
                dfs(u)

    return {u: v for u, v in pair_u.items() if v is not None}


def capacitated_bipartite_matching(
    left_edges: Mapping[int, Sequence[int]],
    right_capacities: Mapping[int, int],
    *,
    stop_event: object | None = None,
) -> dict[int, int]:
    """Match left nodes to right slots where each right node `r` has capacity `right_capacities[r]`."""
    expanded_adj: dict[int, list[int]] = {}
    slot_to_right: dict[int, int] = {}
    slot_id = 0
    right_slots: dict[int, list[int]] = {}
    for r in sorted(right_capacities):
        cap = max(0, right_capacities[r])
        slots = list(range(slot_id, slot_id + cap))
        slot_id += cap
        right_slots[r] = slots
        for s in slots:
            slot_to_right[s] = r

    for u in sorted(left_edges):
        targets: list[int] = []
        for r in left_edges[u]:
            targets.extend(right_slots.get(r, ()))
        expanded_adj[u] = targets

    matched = maximum_bipartite_matching(expanded_adj, stop_event=stop_event)
    return {u: slot_to_right[s] for u, s in matched.items()}


def _gmail_profile_family(system_roles: frozenset[str], custom_labels: frozenset[str]) -> str:
    """Classify a Gmail destination set into its primary mutual-exclusion family."""
    if "drafts" in system_roles:
        return "draft"
    if "trash" in system_roles:
        return "trash"
    if "spam" in system_roles:
        return "spam"
    if "sent" in system_roles:
        return "sent"
    _ = custom_labels
    return "neutral"


def _profiles_compatible(
    profile_a: tuple[frozenset[str], frozenset[str]],
    profile_b: tuple[frozenset[str], frozenset[str]],
) -> bool:
    """Return True if two source rows can safely share one physical Gmail message."""
    sys_a, lbl_a = profile_a
    sys_b, lbl_b = profile_b
    fam_a = _gmail_profile_family(sys_a, lbl_a)
    fam_b = _gmail_profile_family(sys_b, lbl_b)
    if fam_a == "draft" or fam_b == "draft":
        # Gmail drafts cannot be merged with non-drafts or custom labels
        return fam_a == "draft" and fam_b == "draft" and not lbl_a and not lbl_b
    if fam_a in {"trash", "spam"} or fam_b in {"trash", "spam"}:
        # Trash/Spam auto-delete after 30 days and cannot share a physical copy with Sent/neutral/custom labels or each other
        return fam_a == fam_b and not gmail_incompatible_system_roles(sys_a | sys_b)
    combined_sys = sys_a | sys_b
    return not gmail_incompatible_system_roles(combined_sys)


def verify_gmail_duplicate_allocations(
    entries: Sequence[dict[str, Any]],
    *,
    stop_event: object | None = None,
) -> list[str]:
    """Prove that cross-source strong duplicates in a Gmail merge group can share physical slots safely.

    Each entry in `entries` contains:
    - `source_account`: str
    - `canonical_id`: str
    - `content_key`: tuple[int, str, str]  # (size, sha256, utc_date_key)
    - `system_roles`: frozenset[str]
    - `custom_labels`: frozenset[str]
    - `target_gmail_msgid`: str | None (pinned if already journaled)

    Returns a list of human-readable conflict issues (empty list means proven compatible).
    """
    issues: list[str] = []

    # 1. Global pinned-ID invariants across ALL entries (even when INTERNALDATE differs across sources!)
    global_by_pinned: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        msgid = entry.get("target_gmail_msgid")
        if msgid:
            global_by_pinned.setdefault(msgid, []).append(entry)

    for msgid, pinned_items in sorted(global_by_pinned.items()):
        if _stop_requested(stop_event):
            raise OperationCancelledError("Gmail allocation proof cancelled")
        # Within one source, two rows cannot share one physical Gmail ID
        seen_src: set[str] = set()
        for p in pinned_items:
            if p["source_account"] in seen_src:
                issues.append(
                    f"Source {p['source_account']} has multiple rows pinned to Gmail ID {msgid}"
                )
            seen_src.add(p["source_account"])
        # Across sources, all rows pinned to one Gmail ID must have matching content (size + sha256) and compatible roles
        for i in range(len(pinned_items)):
            for j in range(i + 1, len(pinned_items)):
                ka = pinned_items[i]["content_key"][:2]
                kb = pinned_items[j]["content_key"][:2]
                if ka != kb:
                    issues.append(
                        f"Distinct message contents pinned to the same Gmail ID {msgid}: "
                        f"{pinned_items[i]['source_account']}:{pinned_items[i]['canonical_id']} vs "
                        f"{pinned_items[j]['source_account']}:{pinned_items[j]['canonical_id']}"
                    )
                pa = (pinned_items[i]["system_roles"], pinned_items[i]["custom_labels"])
                pb = (pinned_items[j]["system_roles"], pinned_items[j]["custom_labels"])
                if not _profiles_compatible(pa, pb):
                    issues.append(
                        f"Incompatible Gmail destinations pinned to physical message {msgid}: "
                        f"{pinned_items[i]['source_account']}:{pinned_items[i]['canonical_id']} vs "
                        f"{pinned_items[j]['source_account']}:{pinned_items[j]['canonical_id']}"
                    )

    return issues


def require_gmail_allocations_compatible(
    entries: Sequence[dict[str, Any]],
    *,
    stop_event: object | None = None,
) -> None:
    issues = verify_gmail_duplicate_allocations(entries, stop_event=stop_event)
    if issues:
        raise IntegrityGateError(
            "Gmail merge-group duplicate allocation check failed: " + "; ".join(issues),
            code=ErrorCode.INTEGRITY_GATE_BLOCKED,
            details=issues,
            fix_hint="Resolve conflicting pinned Gmail message IDs or incompatible Draft/Spam/Trash routes.",
        )

"""Gmail REST v1 client and pure/idempotent label & filter reconciliation."""

from __future__ import annotations

import dataclasses
import re
import urllib.parse
from collections.abc import Mapping, Sequence
from typing import Any

from mailmigrate.email_utils import canonical_email
from mailmigrate.errors import ErrorCode, ReconciliationError, RemoteApiError
from mailmigrate.integrations.http_google import GoogleHttpClient

GMAIL_API_BASE_URL = "https://gmail.googleapis.com/gmail/v1"
GMAIL_LABELS_SCOPE = "https://www.googleapis.com/auth/gmail.labels"
GMAIL_SETTINGS_BASIC_SCOPE = "https://www.googleapis.com/auth/gmail.settings.basic"
LABEL_SCOPE_HINT = f"{GMAIL_LABELS_SCOPE} (or gmail.modify / mail.google.com)"
FILTER_SCOPE_HINT = GMAIL_SETTINGS_BASIC_SCOPE

_DELIVERED_TO_RE = re.compile(r'^\s*deliveredto:\s*(?:"([^"\s]+)"|([^\s"]+))\s*$', flags=re.IGNORECASE)


@dataclasses.dataclass(frozen=True)
class GmailLabelRecord:
    label_id: str
    name: str
    label_type: str  # user | system

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.label_id, "name": self.name, "type": self.label_type}


@dataclasses.dataclass(frozen=True)
class GmailFilterRecord:
    filter_id: str
    query: str
    add_label_ids: tuple[str, ...]
    remove_label_ids: tuple[str, ...]
    raw_criteria: dict[str, Any] = dataclasses.field(default_factory=dict)
    raw_action: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.filter_id,
            "query": self.query,
            "addLabelIds": list(self.add_label_ids),
            "removeLabelIds": list(self.remove_label_ids),
        }


@dataclasses.dataclass(frozen=True)
class GmailFilterSpec:
    delivered_to: str
    label: str
    inbox: str = "keep"  # keep | archive
    mark_read: bool = False
    conflict_policy: str = "error"  # error | replace

    @property
    def query(self) -> str:
        return f"deliveredto:{canonical_email(self.delivered_to, context='filter.delivered_to')}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "delivered_to": canonical_email(self.delivered_to, context="filter.delivered_to"),
            "query": self.query,
            "label": self.label,
            "inbox": self.inbox,
            "mark_read": self.mark_read,
            "conflict_policy": self.conflict_policy,
        }


@dataclasses.dataclass(frozen=True)
class PlannedLabelAction:
    name: str
    action: str  # create | reuse | conflict
    existing_id: str | None = None
    conflicts: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "action": self.action,
            "existing_id": self.existing_id,
            "conflicts": list(self.conflicts),
        }


@dataclasses.dataclass(frozen=True)
class PlannedFilterAction:
    spec: GmailFilterSpec
    action: str  # create | reuse | replace | conflict
    label_id: str | None = None
    existing_ids: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "spec": self.spec.to_dict(),
            "action": self.action,
            "label_id": self.label_id,
            "existing_ids": list(self.existing_ids),
            "conflicts": list(self.conflicts),
        }


@dataclasses.dataclass(frozen=True)
class GmailProvisionPlan:
    labels: tuple[PlannedLabelAction, ...]
    filters: tuple[PlannedFilterAction, ...]
    conflicts: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.conflicts

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "labels": [item.to_dict() for item in self.labels],
            "filters": [item.to_dict() for item in self.filters],
            "conflicts": list(self.conflicts),
        }


@dataclasses.dataclass(frozen=True)
class LabelReconciliationResult:
    created: tuple[str, ...]
    reused: tuple[str, ...]
    verified: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "created": list(self.created),
            "reused": list(self.reused),
            "verified": self.verified,
        }


@dataclasses.dataclass(frozen=True)
class FilterReconciliationResult:
    created: tuple[str, ...]
    replaced: tuple[str, ...]
    reused: tuple[str, ...]
    verified: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "created": list(self.created),
            "replaced": list(self.replaced),
            "reused": list(self.reused),
            "verified": self.verified,
        }


class GmailApiClient:
    """Thin Gmail REST v1 client bound to an explicit target user_id (never blindly `me`)."""

    def __init__(
        self,
        access_token: str,
        *,
        user_id: str,
        base_url: str = GMAIL_API_BASE_URL,
        timeout_sec: float = 20.0,
        retry_max_attempts: int = 5,
        session: Any | None = None,
        stop_event: object | None = None,
    ) -> None:
        self.user_id = user_id
        self._encoded_user = urllib.parse.quote(user_id, safe="")
        self._http = GoogleHttpClient(
            base_url=base_url,
            token_provider=lambda: access_token,
            api_name="Gmail API",
            error_code=ErrorCode.GMAIL_API_ERROR,
            scope_hint=f"{LABEL_SCOPE_HINT}; {FILTER_SCOPE_HINT}",
            timeout_sec=timeout_sec,
            retry_max_attempts=retry_max_attempts,
            session=session,
            stop_event=stop_event,
        )

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> GmailApiClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def list_labels(self) -> list[GmailLabelRecord]:
        data = self._http.request_json("GET", f"users/{self._encoded_user}/labels")
        if not isinstance(data, Mapping):
            raise RemoteApiError(
                f"Gmail API list_labels returned unexpected non-object response ({type(data).__name__})",
                code=ErrorCode.GMAIL_API_ERROR,
            )
        raw_items = data.get("labels")
        if raw_items is not None and not isinstance(raw_items, list):
            raise RemoteApiError(
                f"Gmail API list_labels returned unexpected 'labels' field ({type(raw_items).__name__})",
                code=ErrorCode.GMAIL_API_ERROR,
            )
        items = raw_items if isinstance(raw_items, list) else []
        records: list[GmailLabelRecord] = []
        for item in items:
            if not isinstance(item, Mapping):
                raise RemoteApiError(
                    f"Gmail API list_labels returned unexpected non-object label entry ({type(item).__name__})",
                    code=ErrorCode.GMAIL_API_ERROR,
                )
            lid = str(item.get("id") or "")
            name = str(item.get("name") or "")
            ltype = str(item.get("type") or "user").lower()
            if lid and name:
                records.append(GmailLabelRecord(label_id=lid, name=name, label_type=ltype))
        return records

    def create_label(self, name: str) -> GmailLabelRecord:
        payload = {
            "name": name,
            "labelListVisibility": "labelShow",
            "messageListVisibility": "show",
        }
        data = self._http.request_json("POST", f"users/{self._encoded_user}/labels", json_body=payload)
        if not isinstance(data, Mapping):
            raise RemoteApiError(
                f"Gmail API create_label returned unexpected non-object response ({type(data).__name__})",
                code=ErrorCode.GMAIL_API_ERROR,
            )
        return GmailLabelRecord(
            label_id=str(data.get("id") or ""),
            name=str(data.get("name") or name),
            label_type=str(data.get("type") or "user").lower(),
        )

    def list_filters(self) -> list[GmailFilterRecord]:
        data = self._http.request_json("GET", f"users/{self._encoded_user}/settings/filters")
        if not isinstance(data, Mapping):
            raise RemoteApiError(
                f"Gmail API list_filters returned unexpected non-object response ({type(data).__name__})",
                code=ErrorCode.GMAIL_API_ERROR,
            )
        raw_items = data.get("filter")
        if raw_items is not None and not isinstance(raw_items, list):
            raise RemoteApiError(
                f"Gmail API list_filters returned unexpected 'filter' field ({type(raw_items).__name__})",
                code=ErrorCode.GMAIL_API_ERROR,
            )
        items = raw_items if isinstance(raw_items, list) else []
        records: list[GmailFilterRecord] = []
        for item in items:
            if not isinstance(item, Mapping):
                raise RemoteApiError(
                    f"Gmail API list_filters returned unexpected non-object filter entry ({type(item).__name__})",
                    code=ErrorCode.GMAIL_API_ERROR,
                )
            fid = str(item.get("id") or "")
            criteria = dict(item.get("criteria") or {}) if isinstance(item.get("criteria"), Mapping) else {}
            raw_action = item.get("action")
            action: Mapping[str, Any] = raw_action if isinstance(raw_action, Mapping) else {}
            raw_add = action.get("addLabelIds")
            raw_rem = action.get("removeLabelIds")
            add_ids = tuple(str(x) for x in raw_add) if isinstance(raw_add, list) else ()
            rem_ids = tuple(str(x) for x in raw_rem) if isinstance(raw_rem, list) else ()
            records.append(
                GmailFilterRecord(
                    filter_id=fid,
                    query=str(criteria.get("query") or ""),
                    add_label_ids=add_ids,
                    remove_label_ids=rem_ids,
                    raw_criteria=criteria,
                    raw_action=dict(action),
                )
            )
        return records

    def create_filter(self, spec: GmailFilterSpec, *, label_id: str) -> GmailFilterRecord:
        remove_ids: list[str] = []
        if spec.inbox == "archive":
            remove_ids.append("INBOX")
        if spec.mark_read:
            remove_ids.append("UNREAD")
        payload = {
            "criteria": {"query": spec.query},
            "action": {"addLabelIds": [label_id], "removeLabelIds": remove_ids},
        }
        data = self._http.request_json("POST", f"users/{self._encoded_user}/settings/filters", json_body=payload)
        if not isinstance(data, Mapping):
            raise RemoteApiError(
                f"Gmail API create_filter returned unexpected non-object response ({type(data).__name__})",
                code=ErrorCode.GMAIL_API_ERROR,
            )
        return GmailFilterRecord(
            filter_id=str(data.get("id") or ""),
            query=spec.query,
            add_label_ids=(label_id,),
            remove_label_ids=tuple(remove_ids),
            raw_criteria={"query": spec.query},
            raw_action={"addLabelIds": [label_id], "removeLabelIds": list(remove_ids)},
        )

    def delete_filter(self, filter_id: str) -> None:
        enc_id = urllib.parse.quote(filter_id, safe="")
        self._http.request_json("DELETE", f"users/{self._encoded_user}/settings/filters/{enc_id}", allow_404=True)


def _filter_delivered_to_email(record: GmailFilterRecord) -> str | None:
    extra_criteria = {
        k for k, v in record.raw_criteria.items() if k != "query" and v not in (None, "", [], False)
    }
    if extra_criteria:
        return None
    m = _DELIVERED_TO_RE.fullmatch(record.query)
    if not m:
        return None
    raw = m.group(1) or m.group(2)
    try:
        return canonical_email(raw, context="gmail filter query")
    except Exception:
        return None


def _expected_remove_label_ids(spec: GmailFilterSpec) -> set[str]:
    rem: set[str] = set()
    if spec.inbox == "archive":
        rem.add("INBOX")
    if spec.mark_read:
        rem.add("UNREAD")
    return rem


def plan_gmail_configuration(
    required_labels: Sequence[str],
    filter_specs: Sequence[GmailFilterSpec],
    live_labels: Sequence[GmailLabelRecord],
    live_filters: Sequence[GmailFilterRecord],
) -> GmailProvisionPlan:
    """Pure planner computing create/reuse/replace/conflict actions for Gmail labels & filters."""
    conflicts: list[str] = []
    by_fold: dict[str, list[GmailLabelRecord]] = {}
    for lbl in live_labels:
        by_fold.setdefault(lbl.name.casefold(), []).append(lbl)

    label_actions: list[PlannedLabelAction] = []
    resolved_label_ids: dict[str, str] = {}

    for name in sorted(set(required_labels), key=lambda s: (s.casefold(), s)):
        matches = by_fold.get(name.casefold(), [])
        if not matches:
            label_actions.append(PlannedLabelAction(name=name, action="create"))
            continue
        exact_user = [m for m in matches if m.name == name and m.label_type == "user"]
        if len(exact_user) == 1:
            resolved_label_ids[name] = exact_user[0].label_id
            label_actions.append(PlannedLabelAction(name=name, action="reuse", existing_id=exact_user[0].label_id))
        else:
            msg = f"Gmail label {name!r} conflicts with existing label(s): {', '.join(m.name for m in matches)}"
            conflicts.append(msg)
            label_actions.append(PlannedLabelAction(name=name, action="conflict", conflicts=(msg,)))

    # Group live filters by canonical deliveredto: email
    filters_by_email: dict[str, list[GmailFilterRecord]] = {}
    for flt in live_filters:
        dt_email = _filter_delivered_to_email(flt)
        if dt_email is not None:
            filters_by_email.setdefault(dt_email, []).append(flt)

    filter_actions: list[PlannedFilterAction] = []
    for spec in sorted(filter_specs, key=lambda s: s.delivered_to.casefold()):
        addr = canonical_email(spec.delivered_to, context="filter.delivered_to")
        lid = resolved_label_ids.get(spec.label)
        existing = filters_by_email.get(addr, [])
        exp_rem = _expected_remove_label_ids(spec)

        if not existing:
            filter_actions.append(PlannedFilterAction(spec=spec, action="create", label_id=lid))
            continue

        extra_action_keys = (
            {k for k, v in existing[0].raw_action.items() if k not in {"addLabelIds", "removeLabelIds"} and v not in (None, "", [], False)}
            if existing
            else set()
        )
        if (
            len(existing) == 1
            and lid is not None
            and not extra_action_keys
            and set(existing[0].add_label_ids) == {lid}
            and set(existing[0].remove_label_ids) == exp_rem
        ):
            filter_actions.append(
                PlannedFilterAction(spec=spec, action="reuse", label_id=lid, existing_ids=(existing[0].filter_id,))
            )
            continue

        existing_ids = tuple(f.filter_id for f in existing)
        if spec.conflict_policy == "replace":
            filter_actions.append(
                PlannedFilterAction(spec=spec, action="replace", label_id=lid, existing_ids=existing_ids)
            )
        else:
            msg = (
                f"Existing Gmail filter(s) for {spec.query!r} differ from requested action "
                "(set conflict_policy: replace to update)"
            )
            conflicts.append(msg)
            filter_actions.append(
                PlannedFilterAction(
                    spec=spec,
                    action="conflict",
                    label_id=lid,
                    existing_ids=existing_ids,
                    conflicts=(msg,),
                )
            )

    return GmailProvisionPlan(
        labels=tuple(label_actions),
        filters=tuple(filter_actions),
        conflicts=tuple(dict.fromkeys(conflicts)),
    )


def reconcile_labels(client: GmailApiClient, required_labels: Sequence[str]) -> LabelReconciliationResult:
    """Idempotently create missing Gmail user labels and verify final live state."""
    if not required_labels:
        return LabelReconciliationResult(created=(), reused=(), verified=True)
    live = client.list_labels()
    plan = plan_gmail_configuration(required_labels, (), live, ())
    if not plan.ok:
        raise ReconciliationError(
            "Gmail label reconciliation blocked by conflicts",
            code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT,
            details=list(plan.conflicts),
        )
    created: list[str] = []
    reused: list[str] = []
    for entry in plan.labels:
        if entry.action == "reuse":
            reused.append(entry.name)
            continue
        try:
            client.create_label(entry.name)
            created.append(entry.name)
        except RemoteApiError as exc:
            # Rediscover on uncertain outcome or 409 already-exists race
            if exc.mutation_outcome_uncertain or exc.status_code in {400, 409}:
                refreshed = client.list_labels()
                if any(lbl.name == entry.name and lbl.label_type == "user" for lbl in refreshed):
                    reused.append(entry.name)
                    continue
            raise

    # Post-write live verification
    final_live = client.list_labels()
    final_plan = plan_gmail_configuration(required_labels, (), final_live, ())
    missing = [e.name for e in final_plan.labels if e.action != "reuse"]
    if not final_plan.ok or missing:
        raise ReconciliationError(
            f"Gmail label verification failed; missing/conflicting: {', '.join(missing or final_plan.conflicts)}",
            code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT,
            details=[*final_plan.conflicts, *(f"missing label: {m}" for m in missing)],
        )
    return LabelReconciliationResult(created=tuple(created), reused=tuple(reused), verified=True)


def reconcile_filters(client: GmailApiClient, specs: Sequence[GmailFilterSpec]) -> FilterReconciliationResult:
    """Idempotently reconcile Gmail `deliveredto:` filters and verify live state."""
    if not specs:
        return FilterReconciliationResult(created=(), replaced=(), reused=(), verified=True)
    live_labels = client.list_labels()
    live_filters = client.list_filters()
    req_labels = sorted({s.label for s in specs})
    plan = plan_gmail_configuration(req_labels, specs, live_labels, live_filters)
    if not plan.ok:
        raise ReconciliationError(
            "Gmail filter reconciliation blocked by conflicts",
            code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT,
            details=list(plan.conflicts),
        )

    created: list[str] = []
    replaced: list[str] = []
    reused: list[str] = []
    for entry in plan.filters:
        if entry.action == "reuse":
            reused.append(entry.spec.query)
            continue
        if entry.label_id is None:
            raise ReconciliationError(
                f"Cannot create Gmail filter for {entry.spec.query!r}: label {entry.spec.label!r} does not exist yet",
                code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT,
            )
        if entry.action == "replace":
            for old_id in entry.existing_ids:
                client.delete_filter(old_id)
        try:
            client.create_filter(entry.spec, label_id=entry.label_id)
            if entry.action == "replace":
                replaced.append(entry.spec.query)
            else:
                created.append(entry.spec.query)
        except RemoteApiError as exc:
            if exc.mutation_outcome_uncertain or exc.status_code in {400, 409}:
                refreshed = client.list_filters()
                check = plan_gmail_configuration(req_labels, [entry.spec], live_labels, refreshed)
                if check.ok and check.filters and check.filters[0].action == "reuse":
                    reused.append(entry.spec.query)
                    continue
            raise

    final_filters = client.list_filters()
    final_plan = plan_gmail_configuration(req_labels, specs, live_labels, final_filters)
    unverified = [e.spec.query for e in final_plan.filters if e.action != "reuse"]
    if not final_plan.ok or unverified:
        raise ReconciliationError(
            f"Gmail filter verification failed for: {', '.join(unverified or final_plan.conflicts)}",
            code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT,
            details=[*final_plan.conflicts, *(f"unverified filter: {q}" for q in unverified)],
        )
    return FilterReconciliationResult(
        created=tuple(created),
        replaced=tuple(replaced),
        reused=tuple(reused),
        verified=True,
    )

"""Gmail REST provisioning adapter bound to MigrationConfig and RoutingPlan.

Fixes verified v1 bugs:
- Strictly gated on `config.target.provider == "gmail"` (non-Gmail routed runs never write or require
  `gmail-configuration-plan.json`).
- Uses shared `fs_safe` directly (zero reaching into private engine internals).
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from mailmigrate.config.models import MigrationConfig
from mailmigrate.errors import ConfigError, ErrorCode, ReconciliationError
from mailmigrate.fs_safe import (
    assert_no_symlink,
    atomic_create_once_json,
    canonical_json_sha256,
    read_private_file_bytes,
)
from mailmigrate.integrations.gmail_api import (
    FilterReconciliationResult,
    GmailApiClient,
    GmailFilterSpec,
    GmailProvisionPlan,
    LabelReconciliationResult,
    plan_gmail_configuration,
    reconcile_filters,
    reconcile_labels,
)
from mailmigrate.routing.models import CUSTOM_LABEL, RoutingPlan, SourceFolder, TargetLabel
from mailmigrate.routing.planner import resolve_routing_plan
from mailmigrate.storage.layout import StagingLayout, endpoint_state_digest, gmail_plan_conflict_issues


def gmail_api_required(config: MigrationConfig, routing_plan: RoutingPlan | None = None) -> bool:
    """Return True when target is Gmail AND either the config or frozen routing plan needs custom labels or filters."""
    if config.target.provider != "gmail":
        return False
    if routing_plan is not None and (routing_plan.filters or required_custom_labels(routing_plan)):
        return True
    if not config.migration.routing.enabled:
        return False
    routing = config.migration.routing
    if routing.filters:
        return True
    for acct_r in routing.accounts.values():
        if acct_r.default_label or acct_r.default_namespace:
            return True
        if any(d.kind == CUSTOM_LABEL for r in acct_r.rules for d in r.destinations):
            return True
    return any(d.kind == CUSTOM_LABEL for r in routing.global_rules for d in r.destinations)


def required_custom_labels(plan: RoutingPlan) -> tuple[str, ...]:
    names = {
        d.name for entry in plan.entries for d in entry.destinations if d.kind == CUSTOM_LABEL
    }
    names.update(f.rule.label for f in plan.filters)
    return tuple(sorted(names, key=lambda s: (s.casefold(), s)))


def gmail_filter_specs(plan: RoutingPlan) -> tuple[GmailFilterSpec, ...]:
    return tuple(
        GmailFilterSpec(
            delivered_to=f.rule.delivered_to,
            label=f.rule.label,
            inbox=f.rule.inbox,
            mark_read=f.rule.mark_read,
            conflict_policy=f.rule.conflict_policy,
        )
        for f in sorted(plan.filters, key=lambda x: x.rule.delivered_to.casefold())
    )


def build_gmail_api_client(
    config: MigrationConfig,
    *,
    session: Any | None = None,
    stop_event: object | None = None,
) -> GmailApiClient:
    if config.target.provider != "gmail":
        raise ConfigError("Gmail API client requires target.provider='gmail'", path="target.provider")
    api_auth = config.effective_gmail_api_auth()
    if api_auth is None:
        raise ConfigError(
            "Gmail custom labels/filters require OAuth2 (xoauth2) token authorization",
            path="target.gmail_api_auth",
            fix_hint="Configure target.gmail_api_auth or target.auth with xoauth2:file:... or xoauth2:env:...",
        )
    token = api_auth.resolve_secret(label="Gmail API OAuth token")
    return GmailApiClient(
        token,
        user_id=config.accounts[0].target_email,
        timeout_sec=config.limits.http_timeout_sec,
        retry_max_attempts=config.limits.retry_max_attempts,
        session=session,
        stop_event=stop_event,
    )


@dataclasses.dataclass(frozen=True)
class GmailConfigurationPlan:
    target_account: str
    routing: RoutingPlan
    gmail: GmailProvisionPlan
    api_required: bool

    @property
    def conflicts(self) -> tuple[str, ...]:
        items = list(self.routing.conflicts)
        items.extend(
            f"{e.source.source_account}/{e.source.name}: {amb}"
            for e in self.routing.entries
            for amb in e.ambiguities
        )
        items.extend(self.gmail.conflicts)
        return tuple(dict.fromkeys(items))

    @property
    def ok(self) -> bool:
        return self.routing.ok and self.gmail.ok

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 2,
            "ok": self.ok,
            "target_account": self.target_account,
            "routing_plan_sha256": self.routing.mapping_digest,
            "gmail_api_required": self.api_required,
            "routing": self.routing.to_dict(),
            "gmail": self.gmail.to_dict(),
            "conflicts": list(self.conflicts),
        }


def discover_gmail_configuration(
    config: MigrationConfig,
    source_folders: list[SourceFolder],
    *,
    client: GmailApiClient | None = None,
    stop_event: object | None = None,
) -> GmailConfigurationPlan:
    """Resolve routing plan and Gmail label/filter reconciliation against live Gmail snapshots."""
    api_needed = gmail_api_required(config)
    owns_client = False
    if api_needed and client is None:
        client = build_gmail_api_client(config, stop_event=stop_event)
        owns_client = True
    try:
        live_labels = client.list_labels() if client is not None else []
        target_inventory = [
            TargetLabel(
                name=lbl.name,
                kind=CUSTOM_LABEL if lbl.label_type == "user" else "gmail_system",
                label_id=lbl.label_id,
            )
            for lbl in live_labels
        ]
        routing_plan = resolve_routing_plan(
            config.migration.routing,
            source_folders,
            target_inventory,
            source_provider=config.source.provider,
            target_provider=config.target.provider,
        )
        specs = gmail_filter_specs(routing_plan)
        live_filters = client.list_filters() if (client is not None and specs) else []
        gmail_plan = plan_gmail_configuration(required_custom_labels(routing_plan), specs, live_labels, live_filters)
        return GmailConfigurationPlan(
            target_account=config.accounts[0].target_email,
            routing=routing_plan,
            gmail=gmail_plan,
            api_required=api_needed,
        )
    finally:
        if owns_client and client is not None:
            client.close()


def _gmail_config_spec(config: MigrationConfig, plan: RoutingPlan) -> dict[str, Any]:
    acct = config.accounts[0]
    tgt_user, _ = config.effective_auth(acct, role="target")
    return {
        "version": 2,
        "target_account": acct.target_email,
        "target_endpoint_sha256": endpoint_state_digest(config.target, username=tgt_user),
        "routing_plan_sha256": plan.mapping_digest,
        "required_custom_labels": list(required_custom_labels(plan)),
        "filters": [s.to_dict() for s in gmail_filter_specs(plan)],
    }


def save_gmail_configuration_plan(
    layout: StagingLayout,
    config: MigrationConfig,
    discovered: GmailConfigurationPlan,
) -> Path:
    """Persist immutable `gmail-configuration-plan.json` (only for Gmail targets!)."""
    if not discovered.ok:
        raise ReconciliationError(
            "Refusing to persist unresolved Gmail configuration plan",
            code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT,
            details=list(discovered.conflicts),
        )
    spec = _gmail_config_spec(config, discovered.routing)
    spec_sha = canonical_json_sha256(spec)
    payload = {
        "version": 2,
        "spec_sha256": spec_sha,
        "spec": spec,
        "initial_dry_run": discovered.to_dict(),
    }
    path = layout.gmail_plan_path()
    atomic_create_once_json(path, payload, label="gmail-configuration-plan.json", trusted_root=layout.root)
    require_gmail_configuration_plan(layout, config, discovered.routing)
    return path


def require_gmail_configuration_plan(
    layout: StagingLayout,
    config: MigrationConfig,
    plan: RoutingPlan,
) -> Path | None:
    """Verify persisted `gmail-configuration-plan.json` for Gmail targets (no-op for non-Gmail!)."""
    if config.target.provider != "gmail" or not gmail_api_required(config, plan):
        return None
    path = layout.gmail_plan_path()
    assert_no_symlink(path, label="gmail-configuration-plan.json", trusted_root=layout.root)
    if not path.exists():
        raise ReconciliationError(
            "Missing gmail-configuration-plan.json; run `mailmigrate preflight` or `mailmigrate run --dry-run` first",
            code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT,
            path=str(path),
        )
    try:
        raw = json.loads(read_private_file_bytes(path, label="gmail-configuration-plan.json", trusted_root=layout.root))
    except (ValueError, KeyError, TypeError) as exc:
        raise ReconciliationError(
            f"Persisted gmail-configuration-plan.json is corrupt or unreadable: {exc}",
            code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT,
            path=str(path),
            fix_hint="Inspect staging integrity with `mailmigrate ai diagnose` or start a fresh --dir.",
        ) from exc
    spec = _gmail_config_spec(config, plan)
    expected_sha = canonical_json_sha256(spec)
    if (
        not isinstance(raw, Mapping)
        or raw.get("spec_sha256") != expected_sha
        or raw.get("spec") != spec
    ):
        raise ReconciliationError(
            "Persisted gmail-configuration-plan.json does not match current config/routing plan; use a fresh staging directory",
            code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT,
            path=str(path),
        )
    try:
        gp_conflicts = gmail_plan_conflict_issues(raw)
    except ValueError as exc:
        raise ReconciliationError(
            f"Persisted gmail-configuration-plan.json is corrupt: {exc}",
            code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT,
            path=str(path),
            fix_hint="Inspect staging integrity with `mailmigrate ai diagnose` or start a fresh --dir.",
        ) from exc
    if gp_conflicts:
        raise ReconciliationError(
            "Persisted gmail-configuration-plan.json contains unresolved Gmail reconciliation conflicts; "
            "use a fresh staging directory",
            code=ErrorCode.GMAIL_RECONCILIATION_CONFLICT,
            path=str(path),
            details=gp_conflicts,
        )
    return path


def provision_gmail_labels(plan: RoutingPlan, client: GmailApiClient | None) -> LabelReconciliationResult:
    labels = required_custom_labels(plan)
    if not labels:
        return LabelReconciliationResult(created=(), reused=(), verified=True)
    if client is None:
        raise ReconciliationError("Gmail API client required to provision custom labels")
    return reconcile_labels(client, labels)


def provision_gmail_filters(plan: RoutingPlan, client: GmailApiClient | None) -> FilterReconciliationResult:
    specs = gmail_filter_specs(plan)
    if not specs:
        return FilterReconciliationResult(created=(), replaced=(), reused=(), verified=True)
    if client is None:
        raise ReconciliationError("Gmail API client required to provision Gmail filters")
    return reconcile_filters(client, specs)


@dataclasses.dataclass(frozen=True)
class GmailVerificationResult:
    ok: bool
    issues: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "issues": list(self.issues)}


def verify_gmail_configuration(plan: RoutingPlan, client: GmailApiClient | None) -> GmailVerificationResult:
    labels = required_custom_labels(plan)
    specs = gmail_filter_specs(plan)
    if not labels and not specs:
        return GmailVerificationResult(ok=True, issues=())
    if client is None:
        return GmailVerificationResult(ok=False, issues=("Gmail API client unavailable for verification",))
    live_labels = client.list_labels()
    live_filters = client.list_filters() if specs else []
    check = plan_gmail_configuration(labels, specs, live_labels, live_filters)
    issues = list(check.conflicts)
    issues.extend(f"missing Gmail label: {e.name}" for e in check.labels if e.action != "reuse")
    issues.extend(f"unverified Gmail filter: {e.spec.query}" for e in check.filters if e.action != "reuse" and not e.conflicts)
    return GmailVerificationResult(ok=not issues, issues=tuple(dict.fromkeys(issues)))

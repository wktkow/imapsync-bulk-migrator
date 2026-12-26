"""Staging directory layout, endpoint bindings, global target locks, and report-path guards."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import stat
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from mailmigrate.config.models import AccountConfig, EndpointConfig, MigrationConfig
from mailmigrate.email_utils import canonical_email, provider_identity, sanitize_for_path
from mailmigrate.errors import ConfigError, ErrorCode, SecurityError
from mailmigrate.fs_safe import (
    advisory_file_lock,
    assert_no_symlink,
    atomic_write_json,
    canonical_json_sha256,
    ensure_private_dir,
    normalize_os_root_path,
    read_private_file_bytes,
)

IMPORT_LOCKS_DIRNAME = ".import-locks"
WORKFLOW_LOCK_FILENAME = "workflow.lock"
ROUTING_PLAN_FILENAME = "routing-plan.json"
GMAIL_PLAN_FILENAME = "gmail-configuration-plan.json"
WORKSPACE_ALIAS_PLAN_FILENAME = "workspace-alias-plan.json"
MIGRATION_REPORT_FILENAME = "migration-report.json"

RESERVED_ROOT_FILES = frozenset(
    {
        ROUTING_PLAN_FILENAME,
        GMAIL_PLAN_FILENAME,
        WORKSPACE_ALIAS_PLAN_FILENAME,
    }
)
RESERVED_ROOT_DIRS = frozenset({IMPORT_LOCKS_DIRNAME})


def endpoint_state_dict(endpoint: EndpointConfig, *, username: str | None = None) -> dict[str, Any]:
    """Canonical endpoint identity dict bound into export-state and journals."""
    payload: dict[str, Any] = {
        "provider": endpoint.provider,
        "host": endpoint.host.lower().rstrip("."),
        "port": endpoint.port,
        "ssl": endpoint.ssl,
        "starttls": endpoint.starttls,
    }
    if username is not None:
        payload["username"] = provider_identity(endpoint.provider, username)
    return payload


def endpoint_state_digest(endpoint: EndpointConfig, *, username: str | None = None) -> str:
    return canonical_json_sha256(endpoint_state_dict(endpoint, username=username))


def is_same_mailbox_endpoint(
    source: EndpointConfig,
    source_username: str,
    target: EndpointConfig,
    target_username: str,
) -> bool:
    """Return True when source and target resolve to the exact same physical mailbox."""
    if endpoint_state_digest(source, username=source_username) == endpoint_state_digest(target, username=target_username):
        return True
    src_host = source.host.lower().rstrip(".")
    tgt_host = target.host.lower().rstrip(".")
    if source.provider == target.provider and src_host == tgt_host:
        return provider_identity(source.provider, source_username) == provider_identity(target.provider, target_username)
    return False


def _global_state_root() -> Path:
    """Return per-user global state directory (overridable via MAILMIGRATE_STATE_DIR for tests)."""
    env_override = os.environ.get("MAILMIGRATE_STATE_DIR")
    if env_override:
        return normalize_os_root_path(Path(env_override))
    xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
    if xdg_state and Path(xdg_state).is_absolute():
        return normalize_os_root_path(Path(xdg_state) / "mailmigrate")
    return normalize_os_root_path(Path.home() / ".local" / "state" / "mailmigrate")


def target_coordination_id(config: MigrationConfig, account: AccountConfig) -> str:
    """Stable hash identifying one physical target mailbox across all staging directories (independent of port/TLS)."""
    username, _ = config.effective_auth(account, role="target")
    return canonical_json_sha256(
        {
            "provider": config.target.provider,
            "host": config.target.host.lower().rstrip("."),
            "username": provider_identity(config.target.provider, username),
        }
    )


def global_target_lock_path(config: MigrationConfig, account: AccountConfig) -> Path:
    coord_id = target_coordination_id(config, account)
    return _global_state_root() / "target-locks" / f"{coord_id}.lock"


def global_reset_state_path(config: MigrationConfig, account: AccountConfig) -> Path:
    coord_id = target_coordination_id(config, account)
    return _global_state_root() / "reset-state" / f"{coord_id}.json"


def load_reset_state(path: Path, *, trusted_root: Path | None = None) -> dict[str, Any] | None:
    """Load a persisted target reset state JSON file if present."""
    assert_no_symlink(path, label="reset state", trusted_root=trusted_root)
    if not path.exists():
        return None
    raw = read_private_file_bytes(path, label="reset state", trusted_root=trusted_root)
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError(f"{path}: reset state must be a JSON object")
    return obj


def save_reset_state(
    path: Path,
    payload: Mapping[str, Any],
    *,
    trusted_root: Path | None = None,
) -> Path:
    """Persist target reset state atomically with private permissions."""
    return atomic_write_json(path, dict(payload), label="reset state", trusted_root=trusted_root)


def _unlink_regular_file_safe(path: Path, *, label: str, trusted_root: Path | None = None) -> None:
    """Safely remove a regular file if present, failing closed on symlinks, directories, or other non-regular entries."""
    assert_no_symlink(path, label=label, trusted_root=trusted_root)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise SecurityError(
            f"Cannot inspect {label} ({exc.strerror or exc}): {path}",
            code=ErrorCode.PATH_UNSAFE,
            path=str(path),
        ) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SecurityError(
            f"Refusing to remove non-regular {label}: {path}",
            code=ErrorCode.PATH_UNSAFE,
            path=str(path),
        )
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        raise SecurityError(
            f"Could not safely remove {label} ({exc.strerror or exc}): {path}",
            code=ErrorCode.PATH_UNSAFE,
            path=str(path),
        ) from exc


def clear_reset_state(path: Path, *, trusted_root: Path | None = None) -> None:
    """Remove a reset state marker if present."""
    _unlink_regular_file_safe(path, label="reset state", trusted_root=trusted_root)


@contextlib.contextmanager
def global_target_lock(
    config: MigrationConfig,
    account: AccountConfig,
    *,
    stop_event: object | None = None,
) -> Iterator[None]:
    """Serialize all mutating operations on a given target mailbox across ALL staging directories."""
    lock_file = global_target_lock_path(config, account)
    with advisory_file_lock(
        lock_file,
        label=f"target lock ({account.target_email})",
        stop_event=stop_event,
    ):
        yield


@contextlib.contextmanager
def workflow_lock(staging_root: Path, *, stop_event: object | None = None) -> Iterator[None]:
    """Serialize workflow stages within a single staging directory."""
    root = ensure_private_dir(staging_root, label="staging directory")
    lock_file = root / IMPORT_LOCKS_DIRNAME / WORKFLOW_LOCK_FILENAME
    with advisory_file_lock(
        lock_file,
        label=f"workflow lock ({root})",
        stop_event=stop_event,
        trusted_root=root,
    ):
        yield


class StagingLayout:
    """Structured accessor for all files inside one staging directory."""

    def __init__(self, root: Path | str) -> None:
        self.root = normalize_os_root_path(Path(root))

    def ensure_root(self) -> Path:
        return ensure_private_dir(self.root, label="staging directory")

    def account_dir(self, source_email: str) -> Path:
        return self.root / sanitize_for_path(source_email)

    def messages_dir(self, source_email: str) -> Path:
        return self.account_dir(source_email) / "messages"

    def metadata_dir(self, source_email: str) -> Path:
        return self.account_dir(source_email) / "metadata"

    def manifest_path(self, source_email: str) -> Path:
        return self.account_dir(source_email) / "manifest.jsonl"

    def export_state_path(self, source_email: str) -> Path:
        return self.account_dir(source_email) / "export-state.json"

    def source_summary_path(self, source_email: str) -> Path:
        return self.account_dir(source_email) / "source-summary.json"

    def journal_path(self, source_email: str) -> Path:
        return self.account_dir(source_email) / "import.journal.jsonl"

    def reset_state_path(self, source_email: str) -> Path:
        return self.account_dir(source_email) / "reset-state.json"

    def target_reset_state_path(self, coord_id: str) -> Path:
        return self.root / IMPORT_LOCKS_DIRNAME / f"reset-{coord_id}.json"

    def validation_report_path(self, source_email: str) -> Path:
        return self.account_dir(source_email) / "validation-report.json"

    def routing_plan_path(self) -> Path:
        return self.root / ROUTING_PLAN_FILENAME

    def gmail_plan_path(self) -> Path:
        return self.root / GMAIL_PLAN_FILENAME

    def workspace_alias_plan_path(self) -> Path:
        return self.root / WORKSPACE_ALIAS_PLAN_FILENAME

    def resolve_report_path(
        self,
        report_file: Path | str | None = None,
        *,
        config: MigrationConfig | None = None,
    ) -> Path:
        """Validate that the migration report path stays safely inside staging root without collisions."""
        candidate = (
            self.root / MIGRATION_REPORT_FILENAME
            if report_file is None
            else normalize_os_root_path(Path(report_file))
        )
        assert_no_symlink(candidate, label="report file", trusted_root=self.root)
        try:
            rel = candidate.relative_to(self.root)
        except ValueError as exc:
            raise ConfigError(
                f"Report file {candidate} must be inside staging directory {self.root}",
                code=ErrorCode.CONFIG_INVALID,
                path=str(candidate),
                fix_hint=f"Use a path inside {self.root}, e.g. {self.root / 'reports' / 'migration.json'}",
            ) from exc

        if not rel.parts:
            raise ConfigError("Report file cannot be the staging directory itself", path=str(candidate))
        first = rel.parts[0]
        reserved_fold = {r.casefold() for r in RESERVED_ROOT_DIRS | RESERVED_ROOT_FILES}
        if first.casefold() in reserved_fold:
            raise ConfigError(
                f"Report file {candidate} collides with reserved staging path {first!r}",
                path=str(candidate),
            )
        if config is not None:
            account_dirs = {sanitize_for_path(a.source_email).casefold() for a in config.accounts}
            if first.casefold() in account_dirs:
                raise ConfigError(
                    f"Report file {candidate} overlaps configured account directory {first!r}",
                    path=str(candidate),
                )
        # Fail closed BEFORE any workflow mutations if an intermediate parent is a file blocker or candidate is non-regular/hard-linked
        cur = self.root
        for part in rel.parts[:-1]:
            cur = cur / part
            try:
                p_st = os.lstat(cur)
            except FileNotFoundError:
                break
            except OSError as exc:
                raise SecurityError(
                    f"Cannot inspect report parent path ({exc.strerror or exc}): {cur}",
                    code=ErrorCode.PATH_UNSAFE,
                    path=str(candidate),
                ) from exc
            if stat.S_ISLNK(p_st.st_mode) or not stat.S_ISDIR(p_st.st_mode):
                raise SecurityError(
                    f"Report file parent path is not a directory: {cur}",
                    code=ErrorCode.PATH_UNSAFE,
                    path=str(candidate),
                )
        try:
            c_st = os.lstat(candidate)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise SecurityError(
                f"Cannot inspect report file path ({exc.strerror or exc}): {candidate}",
                code=ErrorCode.PATH_UNSAFE,
                path=str(candidate),
            ) from exc
        else:
            if stat.S_ISLNK(c_st.st_mode) or not stat.S_ISREG(c_st.st_mode):
                raise SecurityError(
                    f"Report file path exists and is not a regular file: {candidate}",
                    code=ErrorCode.PATH_UNSAFE,
                    path=str(candidate),
                )
            if c_st.st_nlink > 1:
                raise SecurityError(
                    f"Refusing to overwrite hard-linked report file (nlink={c_st.st_nlink}): {candidate}",
                    code=ErrorCode.PATH_UNSAFE,
                    path=str(candidate),
                )
        return candidate


def invalidate_validation_report(layout: StagingLayout, source_email: str) -> None:
    """Safely remove any existing `validation-report.json` for `source_email`, failing closed on symlinks or directories."""
    vrep_path = layout.validation_report_path(source_email)
    _unlink_regular_file_safe(vrep_path, label="validation-report.json", trusted_root=layout.root)


def gmail_plan_conflict_issues(raw: Mapping[str, Any]) -> list[str]:
    """Return any unresolved Gmail configuration conflicts from top-level or `initial_dry_run`."""
    conflicts_out: list[str] = []
    top_conflicts = raw.get("conflicts")
    if top_conflicts is not None:
        if not isinstance(top_conflicts, list):
            raise ValueError("gmail-configuration-plan.json 'conflicts' must be a list")
        conflicts_out.extend(str(c) for c in top_conflicts if str(c).strip())
    if raw.get("ok") is False and not conflicts_out:
        conflicts_out.append("plan marked ok=false")
    if "initial_dry_run" in raw:
        idr = raw["initial_dry_run"]
        if not isinstance(idr, Mapping):
            raise ValueError("gmail-configuration-plan.json 'initial_dry_run' must be a JSON object")
        idr_conflicts = idr.get("conflicts")
        if idr_conflicts is not None:
            if not isinstance(idr_conflicts, list):
                raise ValueError("gmail-configuration-plan.json 'initial_dry_run.conflicts' must be a list")
            conflicts_out.extend(str(c) for c in idr_conflicts if str(c).strip())
        if idr.get("ok") is False and not (isinstance(idr_conflicts, list) and any(str(c).strip() for c in idr_conflicts)):
            conflicts_out.append("initial_dry_run marked ok=false")
    return list(dict.fromkeys(conflicts_out))


def validate_workspace_alias_plan_entries(raw: Mapping[str, Any]) -> None:
    """Validate `workspace-alias-plan.json` entries match `requested_aliases` and have valid actions."""
    req_raw = raw.get("requested_aliases")
    entries_raw = raw.get("entries")
    conflicts_raw = raw.get("conflicts")
    if not isinstance(req_raw, list) or not isinstance(entries_raw, list) or not isinstance(conflicts_raw, list):
        raise ValueError("workspace-alias-plan.json missing required list fields")
    req_aliases: list[str] = []
    seen_req: set[str] = set()
    for a in req_raw:
        if not isinstance(a, str) or not a.strip():
            raise ValueError("workspace-alias-plan.json contains invalid requested_aliases entry")
        try:
            canon = canonical_email(a, context="workspace-alias-plan.requested_aliases")
        except Exception as exc:
            raise ValueError(f"invalid requested alias {a!r}: {exc}") from exc
        if canon in seen_req:
            raise ValueError(f"duplicate alias in requested_aliases: {canon}")
        seen_req.add(canon)
        req_aliases.append(canon)
    is_clean = raw.get("ok") is not False and not conflicts_raw
    allowed_actions = {"create", "reuse"} if is_clean else {"create", "reuse", "conflict"}
    entry_aliases: set[str] = set()
    for idx, item in enumerate(entries_raw):
        if not isinstance(item, Mapping):
            raise ValueError(f"workspace-alias-plan.json entries[{idx}] must be an object")
        raw_alias = item.get("alias")
        raw_action = item.get("action")
        if not isinstance(raw_alias, str) or not raw_alias.strip():
            raise ValueError(f"workspace-alias-plan.json entries[{idx}] missing valid alias")
        if not isinstance(raw_action, str) or raw_action not in allowed_actions:
            raise ValueError(
                f"workspace-alias-plan.json entries[{idx}] ({raw_alias}) has invalid action {raw_action!r}"
            )
        try:
            canon_alias = canonical_email(raw_alias, context=f"workspace-alias-plan.entries[{idx}].alias")
        except Exception as exc:
            raise ValueError(f"entries[{idx}] invalid alias {raw_alias!r}: {exc}") from exc
        if canon_alias in entry_aliases:
            raise ValueError(f"duplicate alias in workspace-alias-plan.json entries: {canon_alias}")
        entry_aliases.add(canon_alias)
    if is_clean and (len(entries_raw) != len(req_aliases) or entry_aliases != seen_req):
        raise ValueError(
            "workspace-alias-plan.json entries do not match requested_aliases "
            f"(entries={sorted(entry_aliases)}, requested={sorted(seen_req)})"
        )


def short_message_filename(canonical_id: str) -> str:
    """Deterministic safe filename stem for a message payload/metadata pair."""
    safe = sanitize_for_path(canonical_id)
    if len(safe) <= 100 and safe == canonical_id:
        return safe
    digest = hashlib.sha256(canonical_id.encode("utf-8")).hexdigest()[:24]
    return f"{safe[:40]}-{digest}"

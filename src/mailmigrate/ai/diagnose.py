"""Deterministic + optional LLM failure diagnosis for migration reports, staging dirs, and logs."""

from __future__ import annotations

import contextlib
import dataclasses
import json
import math
import re
import shlex
from pathlib import Path
from typing import Any

from mailmigrate.ai.client import AiClient
from mailmigrate.errors import ErrorCode, SecurityError
from mailmigrate.fs_safe import (
    assert_no_symlink,
    canonical_json_sha256,
    read_file_head_safe,
    read_file_tail_safe,
    read_private_file_bytes,
)
from mailmigrate.redaction import redact_structure, redact_text
from mailmigrate.routing.models import RoutingPlan
from mailmigrate.storage.journal import (
    JournalEntry,
    journal_integrity_issues,
    latest_journal_state,
    load_journal,
)
from mailmigrate.storage.layout import (
    MIGRATION_REPORT_FILENAME,
    StagingLayout,
    gmail_plan_conflict_issues,
    validate_workspace_alias_plan_entries,
)
from mailmigrate.storage.manifest import (
    ExportState,
    ManifestRecord,
    load_export_state,
    load_manifest_records_with_tail,
    validate_account_staged_integrity,
)
from mailmigrate.storage.verifier import is_provider_account_dir, verify_legacy_account

MAX_DIAG_REPORT_BYTES = 4 * 1024 * 1024

_PANEL_AUTH_ERR_RE = re.compile(
    r"(?i)(?:"
    r"(?:\bpanel_api_error\b|\bdirectadmin\b|\bcpanel\b|\buapi\b|\bcmd_api_pop\b).{0,140}\b(?:(?:http|status(?:\s+code)?)\s*[:=]?\s*(?:401|403)|unauthorized|forbidden|authentication\s+failed|invalid\s+(?:login|token|credentials?))\b|"
    r"\b(?:(?:http|status(?:\s+code)?)\s*[:=]?\s*(?:401|403)|unauthorized|forbidden)\b.{0,140}(?:\bpanel_api_error\b|\bdirectadmin\b|\bcpanel\b|\buapi\b|\bcmd_api_pop\b)"
    r")"
)
_AI_PROVIDER_AUTH_ERR_RE = re.compile(
    r"(?i)(?:\bai_provider_error\b|\bai\s+provider\b).{0,160}\b(?:(?:http|status(?:\s+code)?)\s*[:=]?\s*(?:401|403)|unauthorized|forbidden|invalid\s+api\s+key|incorrect\s+api\s+key|api[ _-]?key\s+(?:not\s+valid|invalid)|api_key_invalid)\b"
)
_AI_PROVIDER_HTTP_ERR_RE = re.compile(
    r"(?i)(?:\bai_provider_error\b|\bai\s+provider\b).{0,140}\b(?:(?:http|status(?:\s+code)?)\s*[:=]?\s*(?:429|5\d\d)|resource_exhausted|rate[ _-]?limit)\b"
)
_NON_OAUTH_API_RE = re.compile(
    r"(?i)\b(?:panel_api_error|ai_provider_error|ai\s+provider|directadmin|cpanel|uapi|cmd_api_pop)\b"
)
_GOOGLE_API_MARKER = r"(?:\bgmail\s+api\b|\bworkspace\s+directory\s+api\b|\bgmail_api_error\b|\bworkspace_api_error\b)"
_GOOGLE_RATE_TOKEN = (
    r"(?:(?:http|status(?:\s+code)?)\s*[:=]?\s*429|"
    r"ratelimitexceeded|rate_limit_exceeded|userratelimitexceeded|user_rate_limit_exceeded|"
    r"quotaexceeded|quota_exceeded|resource_exhausted)"
)
_GOOGLE_RATE_LIMIT_RE = re.compile(
    r"(?i)\b(?:ratelimitexceeded|rate_limit_exceeded|userratelimitexceeded|user_rate_limit_exceeded|quotaexceeded|quota_exceeded|resource_exhausted)\b"
)
_GOOGLE_429_RE = re.compile(
    rf"(?i)(?:{_GOOGLE_API_MARKER}.{{0,160}}\b{_GOOGLE_RATE_TOKEN}\b|\b{_GOOGLE_RATE_TOKEN}\b.{{0,160}}{_GOOGLE_API_MARKER})"
)
_GOOGLE_API_AUTH_ERR_RE = re.compile(
    r"(?i)(?:"
    r"(?:\bgmail\s+api\b|\bworkspace\s+directory\s+api\b|\bgmail_api_error\b|\bworkspace_api_error\b).{0,160}\b(?:(?:http|status(?:\s+code)?)\s*[:=]?\s*(?:401|403)|invalidcredentials|insufficientpermissions|unauthenticated|unauthorized|forbidden|scope|oauth2?|token|permission\s+denied)\b|"
    r"\b(?:(?:http|status(?:\s+code)?)\s*[:=]?\s*(?:401|403)|invalidcredentials|insufficientpermissions|unauthenticated|unauthorized|forbidden|scope|oauth2?|token|permission\s+denied)\b.{0,160}(?:\bgmail\s+api\b|\bworkspace\s+directory\s+api\b|\bgmail_api_error\b|\bworkspace_api_error\b)"
    r")"
)
_XOAUTH2_ERR_RE = re.compile(
    r"(?i)\bxoauth2\b.{0,40}\b(?:fail(?:ed|ure)?|error|reject(?:ed)?|invalid|expired|denied)\b"
)
_OAUTH_SCOPE_ERR_RE = re.compile(
    r"(?i)(?:"
    r"\binvalidcredentials\b|"
    r"\binsufficientpermissions\b|"
    r"\bunauthenticated\b|"
    r"\b(?:http|status(?:\s+code)?)\s*[:=]?\s*(?:401|403)\b"
    r")"
)
_IMAP_AUTH_ERR_RE = re.compile(
    r"(?i)(?:"
    r"\bimap_auth_failed\b|"
    r"\bimap\s+authentication\s+failed\b|"
    r"\[authenticationfailed\]|"
    r"\bimap\b.{0,80}\blogin\s+failed\b|"
    r"\blogin\s+failed\b.{0,80}(?:\[authenticationfailed\]|\binvalid\s+credentials?\b|\bwrong\s+password\b)"
    r")"
)
_GMAIL_VIS_ERR_RE = re.compile(
    r"(?i)(?:"
    r"\bgmail_visibility_unverified\b|"
    r"\bverified_full_imap\b\s*(?:is|=|:)\s*false\b|"
    r"\bgmail_full_visibility_verified\b\s*(?:is|=|:)\s*false\b"
    r")"
)
_ROUTING_DRIFT_RE = re.compile(
    r"(?i)(?:"
    r"\bdifferent\s+routing\s+configuration\b|"
    r"\brouting_plan_sha256\b.{0,40}\b(?:mismatch|differ|does\s+not\s+match|conflict)\b"
    r")"
)
_IMAP_QUOTA_ERR_RE = re.compile(
    r"(?i)(?:\[overquota\]|\boverquota\b|\bmailbox\s+(?:storage\s+)?quota\s+exceeded\b|\bquota\s+exceeded\b)"
)
_TLS_ERR_RE = re.compile(
    r"(?i)(?:SSLCertVerificationError|CERTIFICATE_VERIFY_FAILED|certificate verify failed|TLSV1_ALERT|WRONG_VERSION_NUMBER|ssl\.SSLError)"
)
_NET_CONN_ERR_RE = re.compile(
    r"(?i)(?:ConnectionRefusedError|ConnectionResetError|BrokenPipeError|TimeoutError|socket\.timeout|gaierror|"
    r"ReadTimeout|ConnectTimeout|requests\.exceptions\.Timeout|"
    r"IMAP4\.abort|socket error:\s*EOF|EOF occurred in violation of protocol|"
    r"name or service not known|nodename nor servname provided|connection refused|connection reset by peer|"
    r"timed out connecting|operation timed out|read timed? out|connect timed? out)"
)
_STANDALONE_EXC_LINE_RE = re.compile(
    r"^(?:[A-Za-z_][A-Za-z0-9_]*\.)*(?:[A-Z][A-Za-z0-9_]*(?:Error|Exception|Failure)|IMAP4\.error|IMAP4\.abort|gaierror|herror):\s+\S"
)


@dataclasses.dataclass
class DiagnosisFinding:
    severity: str  # error | warning | info
    code: str
    summary: str
    remediation: str
    command: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "severity": self.severity,
            "code": self.code,
            "summary": self.summary,
            "remediation": self.remediation,
        }
        if self.command:
            payload["command"] = self.command
        return payload


@dataclasses.dataclass
class DiagnosisResult:
    target: str
    healthy: bool
    findings: list[DiagnosisFinding]
    llm_analysis: str | None
    used_llm: bool
    provider_used: str

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "target": self.target,
            "healthy": self.healthy,
            "used_llm": self.used_llm,
            "provider_used": self.provider_used,
            "findings": [f.to_dict() for f in self.findings],
        }
        if self.llm_analysis:
            payload["llm_analysis"] = self.llm_analysis
        return payload


def _match_text_rules(text: str, findings: list[DiagnosisFinding]) -> None:
    low = text.lower()
    if _GMAIL_VIS_ERR_RE.search(text):
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="GMAIL_VISIBILITY_UNVERIFIED",
                summary="Gmail IMAP full-visibility attestation is still false.",
                remediation="Verify Gmail IMAP settings show all folders with no size limit, then set verified_full_imap: true.",
            )
        )
    if "empty_target_blocked" in low or "target mailbox is not empty" in low:
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="EMPTY_TARGET_BLOCKED",
                summary="Target mailbox contains pre-existing mail while migration.target_mode is 'empty'.",
                remediation="Either start with an empty target mailbox or set migration.target_mode: merge in your config.",
            )
        )
    if _AI_PROVIDER_AUTH_ERR_RE.search(text):
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="AI_PROVIDER_ERROR",
                summary="AI provider authentication or API key failed.",
                remediation="Verify your AI API key (GEMINI_API_KEY / OPENAI_API_KEY / ANTHROPIC_API_KEY / AI_API_KEY) or rerun with --offline.",
            )
        )
    elif _AI_PROVIDER_HTTP_ERR_RE.search(text):
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="AI_PROVIDER_ERROR",
                summary="AI provider returned an HTTP 429/5xx error.",
                remediation="Wait briefly and retry, switch AI_MODEL/AI_PROVIDER, or pass --offline.",
            )
        )
    elif _GOOGLE_429_RE.search(text) or (not _NON_OAUTH_API_RE.search(text) and _GOOGLE_RATE_LIMIT_RE.search(text)):
        is_ws = "workspace" in low
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="WORKSPACE_API_ERROR" if is_ws else "GMAIL_API_ERROR",
                summary="Google API rate or quota limit reached.",
                remediation="Wait briefly and rerun with the same --dir to resume safely.",
            )
        )
    elif _GOOGLE_API_AUTH_ERR_RE.search(text):
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="AUTH_OR_SCOPE_FAILURE",
                summary="OAuth2 token or API authentication failed (expired token or missing scopes).",
                remediation="Refresh your OAuth2 token and verify required API scopes (gmail.labels / gmail.settings.basic / Workspace Directory).",
            )
        )
    elif _PANEL_AUTH_ERR_RE.search(text) and not _IMAP_AUTH_ERR_RE.search(text) and not _XOAUTH2_ERR_RE.search(text):
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="PANEL_AUTH_FAILED",
                summary="Hosting panel API authentication failed (DirectAdmin/cPanel HTTP 401/403).",
                remediation="Verify your panel username, password/login-key, or cPanel API token and permissions in target.panel.",
            )
        )
    elif _XOAUTH2_ERR_RE.search(text) and "imap_connect_failed" not in low and "transient imap" not in low:
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="AUTH_OR_SCOPE_FAILURE",
                summary="OAuth2 token or API authentication failed (expired token or missing scopes).",
                remediation="Refresh your OAuth2 token and verify required API scopes (gmail.labels / gmail.settings.basic / Workspace Directory).",
            )
        )
    elif _IMAP_AUTH_ERR_RE.search(text):
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="IMAP_AUTH_FAILED",
                summary="IMAP login authentication failed.",
                remediation="Verify username, mailbox/app password, or OAuth2 token freshness in your secret file or env var.",
            )
        )
    elif not _NON_OAUTH_API_RE.search(text) and _OAUTH_SCOPE_ERR_RE.search(text):
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="AUTH_OR_SCOPE_FAILURE",
                summary="OAuth2 token or API authentication failed (expired token or missing scopes).",
                remediation="Refresh your OAuth2 token and verify required API scopes (gmail.labels / gmail.settings.basic / Workspace Directory).",
            )
        )
    if "uidvalidity changed" in low:
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="UIDVALIDITY_CHANGED",
                summary="Source mailbox UIDVALIDITY changed since the previous export.",
                remediation="Start a fresh staging directory (`--dir ./staging-v2`) and run export cleanly.",
            )
        )
    if _ROUTING_DRIFT_RE.search(text):
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="ROUTING_PLAN_DRIFT",
                summary="Config routing changed after plans were frozen in this staging directory.",
                remediation="Point `--dir` to a new staging directory for the updated routing plan.",
            )
        )
    if _IMAP_QUOTA_ERR_RE.search(text):
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="IMAP_QUOTA_EXCEEDED",
                summary="Target mailbox quota exceeded on IMAP server.",
                remediation="Increase the target mailbox quota (or target.panel.quota_mb) and rerun with the same --dir to resume.",
            )
        )
    if _TLS_ERR_RE.search(text) and "imap_connect_failed" not in low:
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="TLS_ERROR",
                summary="TLS/SSL connection or certificate verification failed.",
                remediation="Verify server hostname, port/STARTTLS settings (993 SSL vs 143 STARTTLS), and TLS certificate chain with `mailmigrate doctor --online`.",
            )
        )
    elif _NET_CONN_ERR_RE.search(text) and "imap_connect_failed" not in low:
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="NETWORK_ERROR",
                summary="Network connection or timeout error contacting mail or API server.",
                remediation="Check hostname, port, DNS/firewall, and retry with the same --dir (transient network failures resume safely).",
            )
        )


_LOG_PREFIX_STRIP_RE = re.compile(
    r"^(?:"
    r"\s*x\s+\[[A-Z0-9_]+\](?:\s*\([^)]*\))?:?\s*|"
    r"\s*\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\s+(?:\[(?:ERROR|WARNING|INFO|DEBUG)\]|(?:ERROR|WARNING|INFO|DEBUG))\s*(?:\[[A-Za-z0-9_.@-]+\](?::\s*|\s+))*|"
    r"\s*\[(?:ERROR|WARNING|INFO|DEBUG)\]\s*(?:\[[A-Za-z0-9_.@-]+\](?::\s*|\s+))*"
    r")"
)


def _enrich_matched_findings(findings: list[DiagnosisFinding], start_idx: int, detail_text: str) -> None:
    """Append redacted per-line detail to rule-matched findings so distinct per-account errors do not collapse."""
    cleaned = _LOG_PREFIX_STRIP_RE.sub("", detail_text).strip()
    if not cleaned:
        return
    red_detail = redact_text(cleaned)
    for new_f in findings[start_idx:]:
        if red_detail.lower() not in new_f.summary.lower():
            new_f.summary = f"{new_f.summary} ({red_detail[:220]})"


def _is_cli_json_envelope(obj: dict[str, Any]) -> bool:
    return (
        "schema_version" in obj
        and isinstance(obj.get("command"), str)
        and isinstance(obj.get("errors"), list)
    )


_REPORT_STATUSES = frozenset({"planned", "completed", "failed", "cancelled", "finalizing"})


def _is_migration_report_obj(obj: dict[str, Any]) -> bool:
    if "schema_version" in obj and isinstance(obj.get("errors"), list):
        return True
    status = obj.get("status")
    if isinstance(status, str) and status in _REPORT_STATUSES:
        return any(
            k in obj
            for k in (
                "stages",
                "errors",
                "schema_version",
                "artifacts",
                "staging_dir",
                "terminal_committed",
                "dry_run",
                "ok",
                "warnings",
            )
        )
    return False


def _is_export_state_obj(obj: dict[str, Any]) -> bool:
    return isinstance(obj.get("complete"), bool) and any(
        k in obj for k in ("source_account", "account", "canonical_messages", "source_endpoint_sha256", "folders")
    )


def _is_recognized_json_artifact(obj: dict[str, Any]) -> bool:
    if _is_cli_json_envelope(obj):
        return True
    if _is_migration_report_obj(obj):
        return True
    if isinstance(obj.get("ok"), bool) and ("missing" in obj or "failed" in obj):
        return True
    if ("mapping_digest" in obj and "entries" in obj) or ("spec_sha256" in obj and "spec" in obj):
        return True
    return ("intent_sha256" in obj or "plan_sha256" in obj) and "target_user" in obj


def _extract_structured_json_from_log(raw_decoded: str) -> dict[str, Any] | None:
    """Extract a CLI --json envelope, migration report, validation report, or plan from a .log/.txt file."""
    decoder = json.JSONDecoder()
    starts = [m.start() for m in re.finditer(r"(?m)^\{", raw_decoded)]
    for pos in reversed(starts[-30:]):
        try:
            obj, _end_idx = decoder.raw_decode(raw_decoded, pos)
        except Exception:
            continue
        if isinstance(obj, dict) and _is_recognized_json_artifact(obj):
            return obj
    stripped = raw_decoded.strip()
    if stripped.startswith("{"):
        with contextlib.suppress(Exception):
            obj, _end_idx = decoder.raw_decode(stripped, 0)
            if isinstance(obj, dict) and _is_recognized_json_artifact(obj):
                return obj
    return None


def _detect_plan_kind(obj: dict[str, Any], filename: str) -> str | None:
    low_name = filename.lower()
    if low_name == "routing-plan.json" or ("mapping_digest" in obj and "entries" in obj):
        return "routing"
    if low_name == "gmail-configuration-plan.json" or ("spec_sha256" in obj and "spec" in obj):
        return "gmail"
    if low_name == "workspace-alias-plan.json" or (
        ("intent_sha256" in obj or "plan_sha256" in obj) and "target_user" in obj
    ):
        return "workspace"
    return None


def _inspect_plan_obj(
    obj: dict[str, Any],
    *,
    plan_kind: str,
    label: str,
    findings: list[DiagnosisFinding],
    expected_routing_digest: str | None = None,
    require_routing_plan_present: bool = False,
    rplan_exists: bool = False,
) -> str | None:
    """Validate frozen routing/gmail/workspace plan integrity, digests, and conflicts."""
    if plan_kind == "routing":
        rp_obj = RoutingPlan.from_dict(obj)
        if rp_obj.compute_mapping_digest() != rp_obj.mapping_digest:
            raise ValueError("mapping_digest mismatch (tampered or corrupt)")
        if not rp_obj.ok or obj.get("ok") is False:
            amb_list = [f"{e.source.source_account}/{e.source.name}: {a}" for e in rp_obj.entries for a in e.ambiguities]
            all_c = [*rp_obj.conflicts, *amb_list]
            c_detail = "; ".join(str(c) for c in all_c[:3]) or "plan marked ok=false"
            findings.append(
                DiagnosisFinding(
                    severity="error",
                    code="ROUTING_CONFLICT",
                    summary=f"{label} contains unresolved routing conflict(s): {redact_text(c_detail[:240])}",
                    remediation="Resolve routing label/filter conflicts in your config and rerun preflight in a fresh --dir.",
                )
            )
        return rp_obj.mapping_digest

    if plan_kind == "gmail":
        if not isinstance(obj.get("spec"), dict):
            raise ValueError("gmail-configuration-plan.json missing required 'spec' object")
        if obj.get("spec_sha256") != canonical_json_sha256(obj["spec"]):
            raise ValueError("spec_sha256 mismatch (tampered or corrupt)")
        gp_rsha = obj["spec"].get("routing_plan_sha256")
        if not isinstance(gp_rsha, str) or not gp_rsha:
            raise ValueError("gmail-configuration-plan.json missing required spec.routing_plan_sha256")
        if require_routing_plan_present and not rplan_exists:
            raise ValueError("gmail-configuration-plan.json requires routing-plan.json, which is missing")
        if expected_routing_digest is not None and gp_rsha != expected_routing_digest:
            raise ValueError("routing_plan_sha256 does not match routing-plan.json (stale or tampered)")
        gp_conflicts = gmail_plan_conflict_issues(obj)
        if gp_conflicts:
            c_detail = "; ".join(gp_conflicts[:3])
            findings.append(
                DiagnosisFinding(
                    severity="error",
                    code="GMAIL_RECONCILIATION_CONFLICT",
                    summary=f"{label} contains Gmail reconciliation conflict(s): {redact_text(c_detail[:240])}",
                    remediation="Reconcile conflicting Gmail labels/filters and rerun `mailmigrate preflight` in a fresh --dir.",
                )
            )
        return None

    # workspace alias plan
    if (
        not isinstance(obj.get("target_user"), str)
        or not obj.get("target_user")
        or not isinstance(obj.get("requested_aliases"), list)
        or not isinstance(obj.get("entries"), list)
        or not isinstance(obj.get("conflicts"), list)
        or not isinstance(obj.get("intent_sha256"), str)
        or not obj.get("intent_sha256")
        or not isinstance(obj.get("plan_sha256"), str)
        or not obj.get("plan_sha256")
    ):
        raise ValueError("workspace-alias-plan.json missing required plan metadata fields")
    expected_intent = canonical_json_sha256(
        {"target_user": obj["target_user"], "aliases": obj["requested_aliases"]}
    )
    expected_plan = canonical_json_sha256(
        {
            "target_user": obj["target_user"],
            "aliases": obj["requested_aliases"],
            "entries": obj["entries"],
            "conflicts": obj["conflicts"],
        }
    )
    if obj.get("intent_sha256") != expected_intent or obj.get("plan_sha256") != expected_plan:
        raise ValueError("intent_sha256/plan_sha256 mismatch (tampered or corrupt)")
    if obj.get("ok") is False or obj["conflicts"]:
        c_detail = "; ".join(str(c) for c in obj["conflicts"][:3]) or "plan marked ok=false"
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="ALIAS_CONFLICT",
                summary=f"{label} contains Workspace alias conflict(s): {redact_text(c_detail[:240])}",
                remediation="Resolve conflicting Google Workspace aliases and rerun `mailmigrate preflight` in a fresh --dir.",
            )
        )
    else:
        validate_workspace_alias_plan_entries(obj)
    return None


_UNSAFE_SHELL_TOKENS = ("&&", "||", ";", "|", "`", "$(", ">", "<", "&", "$", "~", "\n", "\r")
_SAFE_LLM_SUBCOMMANDS = frozenset(
    {
        "doctor",
        "preflight",
        "export",
        "audit",
        "import",
        "validate",
        "run",
        "status",
        "verify",
        "config",
        "ai",
        "capabilities",
    }
)
_SAFE_LLM_GLOBAL_FLAGS = frozenset({"--json", "-v", "--verbose", "-q", "--quiet"})
_COMMON_BOOL = _SAFE_LLM_GLOBAL_FLAGS
_SAFE_LLM_SUBCOMMAND_BOOL_FLAGS: dict[str, frozenset[str]] = {
    "doctor": _COMMON_BOOL | {"--online"},
    "preflight": _COMMON_BOOL | {"--no-sizes", "--no-log-file"},
    "export": _COMMON_BOOL | {"--no-audit", "--no-log-file"},
    "audit": _COMMON_BOOL | {"--remote", "--no-log-file"},
    "import": _COMMON_BOOL | {"--dry-run", "--no-log-file"},
    "validate": _COMMON_BOOL | {"--offline", "--no-log-file"},
    "run": _COMMON_BOOL | {"--dry-run", "--no-log-file"},
    "status": _COMMON_BOOL,
    "verify": _COMMON_BOOL,
    "config": _COMMON_BOOL,
    "ai": _COMMON_BOOL | {"--live", "--offline"},
    "capabilities": _COMMON_BOOL,
}
_SAFE_LLM_SUBCOMMAND_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "doctor": frozenset({"--dir", "--staging-dir", "--max-workers", "--min-free-gb", "--imap-timeout"}),
    "preflight": frozenset({"--dir", "--staging-dir", "--max-workers", "--min-free-gb", "--imap-timeout"}),
    "export": frozenset({"--dir", "--staging-dir", "--max-workers", "--min-free-gb", "--imap-timeout"}),
    "audit": frozenset({"--dir", "--staging-dir", "--max-workers", "--imap-timeout"}),
    "import": frozenset({"--dir", "--staging-dir", "--max-workers", "--imap-timeout"}),
    "validate": frozenset({"--dir", "--staging-dir", "--max-workers", "--imap-timeout"}),
    "run": frozenset({"--dir", "--staging-dir", "--max-workers", "--min-free-gb", "--imap-timeout"}),
    "status": frozenset({"--dir", "--staging-dir"}),
    "verify": frozenset({"--dir", "--staging-dir"}),
    "config": frozenset(),
    "ai": frozenset({"--dir", "--staging-dir", "--max-workers", "--imap-timeout"}),
    "capabilities": frozenset(),
}
_SAFE_LLM_NESTED_ACTIONS: dict[str, frozenset[str]] = {
    "config": frozenset({"validate", "show"}),
    "ai": frozenset({"map"}),
}
_SAFE_LLM_NESTED_PARENT_BOOL_FLAGS: dict[str, frozenset[str]] = {
    "config": _COMMON_BOOL,
    "ai": _COMMON_BOOL | {"--offline"},
}


_SAFE_LLM_MAX_POSITIONALS: dict[str, int] = {
    "capabilities": 0,
    "doctor": 1,
    "preflight": 1,
    "export": 1,
    "audit": 1,
    "import": 1,
    "validate": 1,
    "run": 1,
    "status": 1,
    "verify": 1,
    "config": 2,
    "ai": 2,
}


def _valid_flag_value(flag_name: str, raw_val: str) -> bool:
    if not raw_val or not raw_val.strip() or raw_val.startswith("-"):
        return False
    if flag_name == "--max-workers":
        try:
            return int(raw_val) >= 1
        except ValueError:
            return False
    if flag_name == "--min-free-gb":
        try:
            val = float(raw_val)
            return math.isfinite(val) and val >= 0.0
        except ValueError:
            return False
    if flag_name == "--imap-timeout":
        try:
            val = float(raw_val)
            return math.isfinite(val) and val >= 1.0
        except ValueError:
            return False
    return True


def _sanitize_llm_command(raw_cmd: str) -> str | None:
    """Only allow strictly allowlisted, parser-valid single-command `mailmigrate` CLI suggestions from LLM output."""
    cleaned = redact_text(raw_cmd).strip()
    if (
        not cleaned
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned)
        or any(tok in cleaned for tok in _UNSAFE_SHELL_TOKENS)
    ):
        return None
    try:
        parts = shlex.split(cleaned)
    except ValueError:
        return None
    if len(parts) < 2 or parts[0] != "mailmigrate":
        return None

    # Only allow exact-case safe global boolean flags BEFORE the subcommand
    idx = 1
    while idx < len(parts) and parts[idx].startswith("-"):
        if parts[idx] not in _SAFE_LLM_GLOBAL_FLAGS:
            return None
        idx += 1
    if idx >= len(parts):
        return None
    sub = parts[idx]
    if sub not in _SAFE_LLM_SUBCOMMANDS:
        return None

    allowed_bool = _SAFE_LLM_SUBCOMMAND_BOOL_FLAGS[sub]
    allowed_val = _SAFE_LLM_SUBCOMMAND_VALUE_FLAGS[sub]

    # Validate remaining args against strict case-sensitive per-subcommand allowlist & value types
    pos_args: list[str] = []
    seen_dir_values: list[str] = []
    i = idx + 1
    while i < len(parts):
        tok = parts[i]
        if tok == "--":
            return None
        if tok.startswith("-"):
            before_nested_action = sub in _SAFE_LLM_NESTED_ACTIONS and not pos_args
            eff_bool = _SAFE_LLM_NESTED_PARENT_BOOL_FLAGS[sub] if before_nested_action else allowed_bool
            eff_val = frozenset() if before_nested_action else allowed_val
            if "=" in tok:
                flag_name, raw_val = tok.split("=", 1)
                if flag_name not in eff_val or not _valid_flag_value(flag_name, raw_val):
                    return None
                if flag_name in {"--dir", "--staging-dir"}:
                    seen_dir_values.append(raw_val)
                i += 1
                continue
            if tok in eff_bool:
                i += 1
                continue
            if tok in eff_val:
                if i + 1 >= len(parts) or not _valid_flag_value(tok, parts[i + 1]):
                    return None
                if tok in {"--dir", "--staging-dir"}:
                    seen_dir_values.append(parts[i + 1])
                i += 2
                continue
            return None
        if not tok.strip():
            return None
        pos_args.append(tok)
        i += 1

    if sub in _SAFE_LLM_NESTED_ACTIONS and (not pos_args or pos_args[0] not in _SAFE_LLM_NESTED_ACTIONS[sub]):
        return None
    if len(pos_args) > _SAFE_LLM_MAX_POSITIONALS.get(sub, 1):
        return None
    if (
        sub in {"status", "verify"}
        and pos_args
        and seen_dir_values
        and any(Path(pos_args[0]) != Path(dv) for dv in seen_dir_values)
    ):
        return None

    return shlex.join(parts)


def _infer_report_staging_dir(report: dict[str, Any], report_file: Path) -> Path | None:
    """Recover the true staging directory for a report or account-level staging file without blindly trusting arbitrary parent directories."""
    recorded = report.get("staging_dir")
    if isinstance(recorded, str) and recorded.strip():
        return Path(recorded.strip())
    parent = report_file.parent
    if report_file.name == MIGRATION_REPORT_FILENAME and parent.is_dir():
        if any((parent / m).exists() for m in ("workflow.lock", ".import-locks", "routing-plan.json")):
            return parent
        with contextlib.suppress(OSError):
            for child in parent.iterdir():
                if child.is_dir() and not child.is_symlink() and (
                    (child / "export-state.json").exists() or (child / "manifest.jsonl").exists()
                ):
                    return parent
    if report_file.name.lower() in {"export-state.json", "import.journal.jsonl", "manifest.jsonl", "validation-report.json"}:
        grandparent = parent.parent
        if grandparent.is_dir() and grandparent != parent:
            has_root_marker = any(
                (grandparent / m).exists()
                for m in (".import-locks", "workflow.lock", "routing-plan.json", MIGRATION_REPORT_FILENAME)
            )
            has_acct_marker = any(
                (parent / m).exists()
                for m in ("export-state.json", "manifest.jsonl", "import.journal.jsonl", "messages", "metadata")
            )
            if has_root_marker or has_acct_marker:
                return grandparent
    return None


def _inspect_report_obj(
    report: dict[str, Any],
    staging_ref: Path | None,
    findings: list[DiagnosisFinding],
    evidence: dict[str, Any],
) -> None:
    evidence["report_status"] = report.get("status")
    evidence["report_errors"] = report.get("errors", [])
    evidence["report_warnings"] = report.get("warnings", [])
    status = str(report.get("status") or "")
    report_errors = report.get("errors") or []
    raw_report_data = report.get("data")
    is_dry_run = bool(report.get("dry_run")) or (
        isinstance(raw_report_data, dict) and bool(raw_report_data.get("dry_run"))
    )
    dry_flag = " --dry-run" if is_dry_run else ""
    run_label = "`mailmigrate run --dry-run`" if is_dry_run else "`mailmigrate run`"
    cmd_name = str(report.get("command") or "")
    is_readonly_non_migration_cmd = cmd_name in {
        "verify",
        "status",
        "doctor",
        "preflight",
        "audit",
        "validate",
        "schema",
        "capabilities",
        "init",
        "config",
        "ai",
        "index",
        "cli",
    } or cmd_name.startswith(("config.", "ai.", "index."))
    if cmd_name == "export":
        run_label = "`mailmigrate export`"
        resume_cmd = f"mailmigrate export --dir {shlex.quote(str(staging_ref))}" if staging_ref is not None else None
    elif cmd_name == "import":
        run_label = "`mailmigrate import --dry-run`" if is_dry_run else "`mailmigrate import`"
        resume_cmd = (
            f"mailmigrate import --dir {shlex.quote(str(staging_ref))}{dry_flag}"
            if staging_ref is not None
            else None
        )
    elif is_readonly_non_migration_cmd:
        cmd_display = cmd_name.replace(".", " ")
        run_label = f"`mailmigrate {cmd_display}`"
        resume_cmd = None
    else:
        resume_cmd = (
            f"mailmigrate run --dir {shlex.quote(str(staging_ref))}{dry_flag}"
            if staging_ref is not None
            else None
        )

    if status == "cancelled":
        findings.append(
            DiagnosisFinding(
                severity="warning",
                code="RUN_CANCELLED",
                summary=(
                    "Previous command was cooperatively cancelled before completion."
                    if is_readonly_non_migration_cmd
                    else "Previous migration run was cooperatively cancelled before completion."
                ),
                remediation=(
                    f"Safe to rerun {run_label}."
                    if is_readonly_non_migration_cmd
                    else f"Safe to resume: rerun {run_label} with the same staging directory."
                ),
                command=resume_cmd,
            )
        )
    elif status == "finalizing" or (
        status in {"planned", "completed"} and report.get("terminal_committed") is False
    ):
        findings.append(
            DiagnosisFinding(
                severity="warning",
                code="REPORT_FINALIZING_INTERRUPTED",
                summary="Previous migration run was interrupted before committing its final report.",
                remediation=f"Safe to resume: rerun {run_label} with the same staging directory to verify and finish.",
                command=resume_cmd,
            )
        )

    is_failed_report = status != "cancelled" and (
        status == "failed" or report.get("ok") is False or bool(report_errors)
    )
    if status != "cancelled" and isinstance(report_errors, list) and report_errors:
        for err in report_errors:
            err_before_len = len(findings)
            err_before = sum(1 for f in findings if f.severity == "error")
            _match_text_rules(json.dumps(err), findings)
            err_msg = (
                str(err.get("message") or "")
                if isinstance(err, dict)
                else str(err or "")
            ).strip()
            if isinstance(err, dict) and isinstance(err.get("details"), list) and err["details"]:
                detail_items = [str(d).strip() for d in err["details"][:3] if str(d).strip()]
                if detail_items and not all(d in err_msg for d in detail_items):
                    err_msg = f"{err_msg} ({'; '.join(detail_items)})" if err_msg else "; ".join(detail_items)
            if sum(1 for f in findings if f.severity == "error") > err_before:
                for new_f in findings[err_before_len:]:
                    if err_msg:
                        red_msg = redact_text(err_msg)
                        if red_msg.lower() not in new_f.summary.lower():
                            new_f.summary = f"{new_f.summary} ({red_msg[:220]})"
                    if new_f.command is None and new_f.code not in {
                        "UIDVALIDITY_CHANGED",
                        "ROUTING_PLAN_DRIFT",
                        "PATH_NOT_FOUND",
                        "INVALID_ARGS",
                    }:
                        new_f.command = resume_cmd
            else:
                err_code = str(err.get("code") or "MIGRATION_FAILED") if isinstance(err, dict) else "MIGRATION_FAILED"
                err_msg_final = err_msg or "Previous migration run failed."
                default_remediation = (
                    "Inspect the reported error and staging directory integrity before retrying the command."
                    if is_readonly_non_migration_cmd
                    else f"Inspect the reported error and rerun {run_label} with the same --dir after fixing the cause."
                )
                fix_hint = (
                    str(err.get("fix_hint") or "")
                    if isinstance(err, dict)
                    else ""
                ) or default_remediation
                err_cmd = None if err_code in {"PATH_NOT_FOUND", "INVALID_ARGS"} else resume_cmd
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code=err_code,
                        summary=redact_text(err_msg_final),
                        remediation=redact_text(fix_hint),
                        command=err_cmd,
                    )
                )
    elif is_failed_report and not any(f.severity == "error" for f in findings):
        default_fail_rem = (
            "Inspect the log output and staging directory integrity before retrying the command."
            if is_readonly_non_migration_cmd
            else f"Inspect the log file and rerun {run_label} with the same --dir after fixing the cause."
        )
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="MIGRATION_FAILED",
                summary="Previous command failed." if is_readonly_non_migration_cmd else "Previous migration run failed.",
                remediation=default_fail_rem,
                command=resume_cmd,
            )
        )


def _inspect_validation_report_obj(
    vrep: dict[str, Any],
    acct_label: str | None,
    staging_ref: Path | None,
    findings: list[DiagnosisFinding],
    evidence: dict[str, Any],
) -> None:
    if vrep.get("ok") is not False:
        return
    raw_missing = vrep.get("missing")
    missing: list[Any] = raw_missing if isinstance(raw_missing, list) else []
    raw_failed = vrep.get("failed")
    failed: list[Any] = raw_failed if isinstance(raw_failed, list) else []
    acct_name = acct_label or str(vrep.get("from") or "account")
    evidence.setdefault("validation_failures", []).append(
        {"account": acct_name, "missing_count": len(missing), "failed_count": len(failed)}
    )
    parts: list[str] = []
    if missing:
        parts.append(f"{len(missing)} missing message(s)")
    if failed:
        parts.append(f"{len(failed)} mismatched/failed check(s)")
    detail_str = ", ".join(parts) if parts else "validation marked ok=false"
    if failed:
        failed_blob = "\n".join(str(x) for x in failed if x)
        _match_text_rules(failed_blob, findings)
        first_fail = str(failed[0]).strip()
        if first_fail:
            detail_str = f"{detail_str} ({first_fail[:200]})"
    resume_cmd = f"mailmigrate run --dir {shlex.quote(str(staging_ref))}" if staging_ref is not None else None
    findings.append(
        DiagnosisFinding(
            severity="error",
            code="VALIDATION_FAILED",
            summary=redact_text(f"Validation failed for {acct_name}: {detail_str}."),
            remediation="Do not decommission source; inspect validation-report.json and rerun `mailmigrate import` then `mailmigrate validate` with the same --dir.",
            command=resume_cmd,
        )
    )


def diagnose_staging_or_log(
    target_path: Path | str,
    *,
    ai_client: AiClient | None = None,
    offline: bool = False,
) -> DiagnosisResult:
    """Analyze a staging directory, migration-report.json, or log file with deterministic rules + optional LLM."""
    p = Path(target_path)
    findings: list[DiagnosisFinding] = []
    evidence: dict[str, Any] = {"target": str(p)}

    if p.is_symlink():
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="PATH_UNSAFE",
                summary=f"Refusing to diagnose symlinked path: {p}",
                remediation="Pass a real staging directory, report file, or log file (not a symlink).",
            )
        )
        return DiagnosisResult(str(p), False, findings, None, False, "offline-deterministic")

    if not p.exists():
        findings.append(
            DiagnosisFinding(
                severity="error",
                code="PATH_NOT_FOUND",
                summary=f"Target path does not exist: {p}",
                remediation="Pass an existing staging directory, migration-report.json, or log file.",
            )
        )
        return DiagnosisResult(str(p), False, findings, None, False, "offline-deterministic")

    if p.is_dir():
        layout = StagingLayout(p)
        try:
            assert_no_symlink(layout.root, label="staging directory")
        except Exception as exc:
            findings.append(
                DiagnosisFinding(
                    severity="error",
                    code="PATH_UNSAFE",
                    summary=str(exc),
                    remediation="Pass a real staging directory without symlinked path components.",
                )
            )
            return DiagnosisResult(str(p), False, findings, None, False, "offline-deterministic")
        report_file = layout.root / MIGRATION_REPORT_FILENAME
        if report_file.exists() or report_file.is_symlink():
            try:
                raw_report = read_private_file_bytes(
                    report_file, label="migration-report.json", trusted_root=layout.root
                )
                report_obj = redact_structure(json.loads(raw_report.decode("utf-8")))
                if not isinstance(report_obj, dict):
                    raise ValueError("migration-report.json must contain a JSON object")
                _inspect_report_obj(report_obj, p, findings, evidence)
            except SecurityError as exc:
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code="PATH_UNSAFE",
                        summary=f"Staging {report_file.name} symlink/security error: {redact_text(str(exc))}",
                        remediation="Remove the symlinked report file and inspect staging directory integrity.",
                    )
                )
            except Exception as exc:
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code="CORRUPT_REPORT",
                        summary=f"Could not parse {report_file.name}: {exc}",
                        remediation=f"Inspect log files under ./logs/, verify staged files with `mailmigrate verify {shlex.quote(str(p))}`, and rerun `mailmigrate run --dir {shlex.quote(str(p))}` to regenerate the report.",
                    )
                )

        # Inspect frozen plan files if present (catches symlinked, corrupt, tampered, or conflicting plans)
        expected_routing_digest: str | None = None
        rplan_path = layout.routing_plan_path()
        if rplan_path.exists() or rplan_path.is_symlink():
            try:
                raw_rp = read_private_file_bytes(rplan_path, label="routing-plan.json", trusted_root=layout.root)
                rp_dict = json.loads(raw_rp.decode("utf-8"))
                if not isinstance(rp_dict, dict):
                    raise ValueError("routing-plan.json must contain a JSON object")
                expected_routing_digest = _inspect_plan_obj(
                    rp_dict, plan_kind="routing", label="Staging routing-plan.json", findings=findings
                )
            except SecurityError as exc:
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code="PATH_UNSAFE",
                        summary=f"Staging routing-plan.json symlink/security error: {redact_text(str(exc))}",
                        remediation="Remove the symlinked plan file and inspect staging directory integrity.",
                    )
                )
            except Exception as exc:
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code="CORRUPT_PLAN",
                        summary=f"Staging routing-plan.json error: {redact_text(str(exc))}",
                        remediation="Do not import into target; inspect staging integrity or start in a fresh --dir.",
                    )
                )

        gplan_path = layout.gmail_plan_path()
        if gplan_path.exists() or gplan_path.is_symlink():
            try:
                raw_gp = read_private_file_bytes(
                    gplan_path, label="gmail-configuration-plan.json", trusted_root=layout.root
                )
                gp_obj = json.loads(raw_gp.decode("utf-8"))
                if not isinstance(gp_obj, dict):
                    raise ValueError("gmail-configuration-plan.json must contain a JSON object")
                _inspect_plan_obj(
                    gp_obj,
                    plan_kind="gmail",
                    label="Staging gmail-configuration-plan.json",
                    findings=findings,
                    expected_routing_digest=expected_routing_digest,
                    require_routing_plan_present=True,
                    rplan_exists=rplan_path.exists() or rplan_path.is_symlink(),
                )
            except SecurityError as exc:
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code="PATH_UNSAFE",
                        summary=f"Staging gmail-configuration-plan.json symlink/security error: {redact_text(str(exc))}",
                        remediation="Remove the symlinked plan file and inspect staging directory integrity.",
                    )
                )
            except Exception as exc:
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code="CORRUPT_PLAN",
                        summary=f"Staging gmail-configuration-plan.json error: {redact_text(str(exc))}",
                        remediation="Do not import into target; inspect staging integrity or start in a fresh --dir.",
                    )
                )

        wsplan_path = layout.workspace_alias_plan_path()
        if wsplan_path.exists() or wsplan_path.is_symlink():
            try:
                raw_wp = read_private_file_bytes(
                    wsplan_path, label="workspace-alias-plan.json", trusted_root=layout.root
                )
                wp_obj = json.loads(raw_wp.decode("utf-8"))
                if not isinstance(wp_obj, dict):
                    raise ValueError("workspace-alias-plan.json must contain a JSON object")
                _inspect_plan_obj(
                    wp_obj,
                    plan_kind="workspace",
                    label="Staging workspace-alias-plan.json",
                    findings=findings,
                )
            except SecurityError as exc:
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code="PATH_UNSAFE",
                        summary=f"Staging workspace-alias-plan.json symlink/security error: {redact_text(str(exc))}",
                        remediation="Remove the symlinked plan file and inspect staging directory integrity.",
                    )
                )
            except Exception as exc:
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code="CORRUPT_PLAN",
                        summary=f"Staging workspace-alias-plan.json error: {redact_text(str(exc))}",
                        remediation="Do not import into target; inspect staging integrity or start in a fresh --dir.",
                    )
                )

        # Inspect per-account staging states, manifests, journals, & validation reports
        _checked_diag_root_files = frozenset(
            {
                MIGRATION_REPORT_FILENAME,
                rplan_path.name,
                gplan_path.name,
                wsplan_path.name,
            }
        )
        acct_evidence: list[dict[str, Any]] = []
        quoted_dir = shlex.quote(str(p))
        for child in sorted(layout.root.iterdir()):
            if child.name in _checked_diag_root_files:
                continue
            if child.is_symlink():
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code="PATH_UNSAFE",
                        summary=f"Staging entry {child.name!r} is a symlink.",
                        remediation="Remove symlinked staging entries and inspect staging directory integrity.",
                    )
                )
                continue
            if child.name.startswith(".") or child.name == "reports":
                continue
            if not child.is_dir():
                continue
            has_artifacts = (
                (child / "manifest.jsonl").exists()
                or (child / "manifest.jsonl").is_symlink()
                or (child / "export-state.json").exists()
                or (child / "export-state.json").is_symlink()
                or (child / "import.journal.jsonl").exists()
                or (child / "import.journal.jsonl").is_symlink()
                or (child / "validation-report.json").exists()
                or (child / "validation-report.json").is_symlink()
                or (child / "messages").exists()
                or (child / "messages").is_symlink()
                or (child / "metadata").exists()
                or (child / "metadata").is_symlink()
                or any(child.glob("*/*.eml"))
            )
            if not has_artifacts:
                continue
            if not is_provider_account_dir(layout, child):
                leg_v = verify_legacy_account(layout, child)
                for le in leg_v.errors:
                    findings.append(
                        DiagnosisFinding(
                            severity="error",
                            code="PATH_UNSAFE" if "symlink" in le.lower() else "AUDIT_FAILED",
                            summary=redact_text(f"Account {child.name}: {le}"),
                            remediation="Do not decommission source; inspect legacy staging archive with `mailmigrate verify` or re-export into a fresh --dir.",
                        )
                    )
                for lw in leg_v.warnings:
                    findings.append(
                        DiagnosisFinding(
                            severity="warning",
                            code="LEGACY_VERIFY_WARNING",
                            summary=redact_text(f"Account {child.name}: {lw}"),
                            remediation="Inspect legacy export archive with `mailmigrate verify`.",
                        )
                    )
                acct_evidence.append(
                    {
                        "account": child.name,
                        "layout": "legacy",
                        "export_complete": not any("export-state" in e.lower() for e in leg_v.errors),
                        "exported_messages": leg_v.total_messages,
                    }
                )
                continue
            for sub_name in ("messages", "metadata"):
                sub_path = child / sub_name
                if sub_path.is_symlink():
                    findings.append(
                        DiagnosisFinding(
                            severity="error",
                            code="PATH_UNSAFE",
                            summary=f"Account {child.name}: refusing symlinked staging entry {sub_name}.",
                            remediation=f"Remove the symlink at {child.name}/{sub_name} and inspect staging directory integrity.",
                        )
                    )
                elif sub_path.is_dir():
                    with contextlib.suppress(OSError):
                        for sub_entry in sorted(sub_path.iterdir()):
                            if sub_entry.is_symlink():
                                findings.append(
                                    DiagnosisFinding(
                                        severity="error",
                                        code="PATH_UNSAFE",
                                        summary=f"Account {child.name}: refusing symlinked staging file {sub_name}/{sub_entry.name}.",
                                        remediation=f"Remove the symlink at {child.name}/{sub_name}/{sub_entry.name} and inspect staging directory integrity.",
                                    )
                                )
            state = None
            state_load_failed = False
            try:
                state = load_export_state(layout, child.name)
            except SecurityError as exc:
                state_load_failed = True
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code="PATH_UNSAFE",
                        summary=f"Account {child.name} export-state.json symlink/security error: {redact_text(str(exc))}",
                        remediation=f"Remove the symlink or unsafe file at {child.name}/export-state.json and inspect staging directory integrity.",
                    )
                )
            except Exception as exc:
                state_load_failed = True
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code="CORRUPT_EXPORT_STATE",
                        summary=f"Account {child.name} export-state.json error: {redact_text(str(exc))}",
                        remediation="Do not decommission source; inspect backup or re-export into a fresh staging directory.",
                    )
                )
            if state is not None and not state.complete:
                findings.append(
                    DiagnosisFinding(
                        severity="warning",
                        code="INCOMPLETE_EXPORT",
                        summary=f"Account {child.name} export did not finish (complete=false).",
                        remediation="Rerun export; already-staged payloads will be verified and reused automatically.",
                        command=f"mailmigrate export --dir {quoted_dir}",
                    )
                )
            elif not state_load_failed and state is None:
                findings.append(
                    DiagnosisFinding(
                        severity="warning",
                        code="INCOMPLETE_EXPORT",
                        summary=f"Account {child.name} has staged export artifacts without export-state.json (interrupted initial export).",
                        remediation="Rerun export; already-staged payloads will be verified and reused automatically.",
                        command=f"mailmigrate export --dir {quoted_dir}",
                    )
                )
            manifest_path = child / "manifest.jsonl"
            staged_recs_for_diag: list[ManifestRecord] | None = None
            manifest_had_error = False
            if manifest_path.exists() or manifest_path.is_symlink():
                try:
                    _m_recs, m_tail = load_manifest_records_with_tail(
                        layout, child.name, tolerate_truncated_tail=True
                    )
                    staged_recs_for_diag = _m_recs
                    if m_tail:
                        findings.append(
                            DiagnosisFinding(
                                severity="warning",
                                code="TRUNCATED_MANIFEST_TAIL",
                                summary=f"Account {child.name} manifest.jsonl has a crash-truncated trailing line.",
                                remediation="Rerun export to safely repair the trailing line and finish staging.",
                                command=f"mailmigrate export --dir {quoted_dir}",
                            )
                        )
                except SecurityError as exc:
                    manifest_had_error = True
                    findings.append(
                        DiagnosisFinding(
                            severity="error",
                            code="PATH_UNSAFE",
                            summary=f"Account {child.name} manifest.jsonl symlink/security error: {redact_text(str(exc))}",
                            remediation=f"Remove the symlink or unsafe file at {child.name}/manifest.jsonl and inspect staging directory integrity.",
                        )
                    )
                except Exception as exc:
                    manifest_had_error = True
                    findings.append(
                        DiagnosisFinding(
                            severity="error",
                            code="CORRUPT_MANIFEST",
                            summary=f"Account {child.name} manifest.jsonl error: {redact_text(str(exc))}",
                            remediation="Do not decommission source; inspect staging integrity or re-export into a fresh --dir.",
                        )
                    )
            rplan_exists_diag = rplan_path.exists() or rplan_path.is_symlink()
            if state is not None:
                if state.routing_plan_sha256:
                    if expected_routing_digest is None:
                        findings.append(
                            DiagnosisFinding(
                                severity="error",
                                code="ROUTING_PLAN_DRIFT" if rplan_exists_diag else "MISSING_ROUTING_PLAN",
                                summary=(
                                    f"Account {child.name}: cannot verify routing_plan_sha256 because routing-plan.json is invalid."
                                    if rplan_exists_diag
                                    else f"Account {child.name}: missing routing-plan.json for routed staged export."
                                ),
                                remediation="Do not import into target; restore routing-plan.json or start fresh in a new --dir.",
                            )
                        )
                    elif state.routing_plan_sha256 != expected_routing_digest:
                        findings.append(
                            DiagnosisFinding(
                                severity="error",
                                code="ROUTING_PLAN_DRIFT",
                                summary=f"Account {child.name}: export-state.json routing_plan_sha256 does not match routing-plan.json.",
                                remediation="Do not import into target; use a fresh --dir matching the active routing configuration.",
                            )
                        )
                elif expected_routing_digest is not None and state.complete:
                    findings.append(
                        DiagnosisFinding(
                            severity="error",
                            code="ROUTING_PLAN_DRIFT",
                            summary=f"Account {child.name}: completed export-state.json is missing routing_plan_sha256 required by routing-plan.json.",
                            remediation="Do not import into target; use a fresh --dir matching the active routing configuration.",
                        )
                    )
                if state.complete and not manifest_had_error:
                    val_recs, _val_st, staged_issues = validate_account_staged_integrity(
                        layout,
                        child.name,
                        expected_routing_plan_sha256=expected_routing_digest,
                        require_complete=True,
                    )
                    if val_recs:
                        staged_recs_for_diag = val_recs
                    for s_issue in staged_issues:
                        if "routing_plan_sha256" in s_issue or "routing is disabled" in s_issue:
                            continue
                        s_code = "PATH_UNSAFE" if "symlink" in s_issue.lower() else "AUDIT_FAILED"
                        findings.append(
                            DiagnosisFinding(
                                severity="error",
                                code=s_code,
                                summary=f"Account {child.name}: {redact_text(s_issue)}",
                                remediation="Do not decommission source; inspect staging integrity with `mailmigrate verify` or re-export into a fresh --dir.",
                            )
                        )
            try:
                j_entries, has_tail = load_journal(layout, child.name)
                committed, pending = latest_journal_state(j_entries)
                if has_tail:
                    findings.append(
                        DiagnosisFinding(
                            severity="warning",
                            code="TRUNCATED_JOURNAL_TAIL",
                            summary=f"Account {child.name} journal has a crash-truncated trailing line.",
                            remediation="Rerun import; safe deferred tail repair runs automatically after integrity checks.",
                            command=f"mailmigrate import --dir {quoted_dir}",
                        )
                    )
                if pending:
                    findings.append(
                        DiagnosisFinding(
                            severity="warning",
                            code="PENDING_JOURNAL_ROWS",
                            summary=f"Account {child.name} has {len(pending)} unresolved pending APPEND row(s).",
                            remediation="Rerun import to reconcile pending appends against target before validating.",
                            command=f"mailmigrate import --dir {quoted_dir}",
                        )
                    )
                if j_entries and staged_recs_for_diag is not None:
                    tgt_prov_hint = str(((state.target_endpoint if state else None) or {}).get("provider") or "")
                    j_int_issues = journal_integrity_issues(
                        j_entries,
                        staged_recs_for_diag,
                        expected_target_endpoint_sha256=state.target_endpoint_sha256 if state else "",
                        target_provider=tgt_prov_hint,
                        expected_routing_plan_sha256=expected_routing_digest,
                        allow_unresolved_pending=True,
                    )
                    for ji in j_int_issues:
                        findings.append(
                            DiagnosisFinding(
                                severity="error",
                                code="CORRUPT_JOURNAL",
                                summary=f"Account {child.name}: {redact_text(ji)}",
                                remediation="Do not shut down source server; inspect backup and journal integrity.",
                            )
                        )
                acct_evidence.append(
                    {
                        "account": child.name,
                        "export_complete": state.complete if state else None,
                        "committed": len(committed),
                        "pending": len(pending),
                        "truncated_tail": has_tail,
                    }
                )
            except SecurityError as exc:
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code="PATH_UNSAFE",
                        summary=f"Account {child.name} import.journal.jsonl symlink/security error: {redact_text(str(exc))}",
                        remediation=f"Remove the symlink or unsafe file at {child.name}/import.journal.jsonl and inspect staging directory integrity.",
                    )
                )
            except Exception as exc:
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code="CORRUPT_JOURNAL",
                        summary=f"Account {child.name} journal error: {redact_text(str(exc))}",
                        remediation="Do not shut down source server; inspect backup and journal integrity.",
                    )
                )
            vrep_path = child / "validation-report.json"
            if vrep_path.exists() or vrep_path.is_symlink():
                try:
                    raw_vrep = read_private_file_bytes(
                        vrep_path, label="validation-report.json", trusted_root=layout.root
                    )
                    vrep_obj = redact_structure(json.loads(raw_vrep.decode("utf-8")))
                    if not isinstance(vrep_obj, dict):
                        raise ValueError("validation-report.json must contain a JSON object")
                    _inspect_validation_report_obj(vrep_obj, child.name, p, findings, evidence)
                except SecurityError as exc:
                    findings.append(
                        DiagnosisFinding(
                            severity="error",
                            code="PATH_UNSAFE",
                            summary=f"Account {child.name} validation-report.json symlink/security error: {redact_text(str(exc))}",
                            remediation=f"Remove the symlink or unsafe file at {child.name}/validation-report.json and inspect staging directory integrity.",
                        )
                    )
                except Exception as exc:
                    findings.append(
                        DiagnosisFinding(
                            severity="error",
                            code="CORRUPT_REPORT",
                            summary=f"Account {child.name} validation-report.json error: {redact_text(str(exc))}",
                            remediation=f"Inspect log files under ./logs/ and rerun `mailmigrate validate --dir {quoted_dir}`.",
                        )
                    )
        evidence["accounts"] = acct_evidence
        has_report = report_file.exists() or report_file.is_symlink()
        has_plans = any(
            (layout.root / name).exists() or (layout.root / name).is_symlink()
            for name in ("routing-plan.json", "gmail-configuration-plan.json", "workspace-alias-plan.json")
        )
        if not has_report and not acct_evidence and not has_plans and not findings:
            findings.append(
                DiagnosisFinding(
                    severity="warning",
                    code="NO_STAGING_ARTIFACTS",
                    summary=f"No migration report, plans, or staged account artifacts found in {p}.",
                    remediation=(
                        "Pass a staging directory created by `mailmigrate run`/`export`, a migration-report.json, "
                        "or a log file under ./logs/."
                    ),
                )
            )
    else:
        head_bytes = b""
        try:
            if p.suffix.lower() in {".json", ".jsonl"}:
                # Read full JSON reports / JSONL journals (up to 4 MiB) so large multi-account reports aren't truncated!
                raw_bytes = read_private_file_bytes(
                    p, label="diagnostic report", max_bytes=MAX_DIAG_REPORT_BYTES, reject_hard_links=False
                )
            else:
                raw_bytes = read_file_tail_safe(p, max_bytes=32769, label="diagnostic target")
                if len(raw_bytes) > 32768:
                    head_bytes = read_file_head_safe(p, max_bytes=4096, label="diagnostic target")
                    if len(head_bytes) >= 4096:
                        last_nl = head_bytes.rfind(b"\n")
                        if last_nl != -1:
                            head_bytes = head_bytes[:last_nl]
                    first_nl = raw_bytes.find(b"\n")
                    raw_bytes = raw_bytes[first_nl + 1 :] if first_nl != -1 else raw_bytes[-32768:]
        except SecurityError as exc:
            err_code = exc.code if exc.code == ErrorCode.PATH_NOT_FOUND.value else ErrorCode.PATH_UNSAFE.value
            findings.append(
                DiagnosisFinding(
                    severity="error",
                    code=err_code,
                    summary=f"Could not safely read {p}: {redact_text(str(exc))}",
                    remediation="Ensure the path and its parent directories contain no symlinks and point to a regular file.",
                )
            )
            return DiagnosisResult(str(p), False, findings, None, False, "offline-deterministic")
        except Exception as exc:
            findings.append(
                DiagnosisFinding(
                    severity="error",
                    code="UNREADABLE_TARGET",
                    summary=f"Could not safely read {p}: {exc}",
                    remediation="Ensure the path is a regular readable file (not a symlink or FIFO).",
                )
            )
            return DiagnosisResult(str(p), False, findings, None, False, "offline-deterministic")
        raw_decoded = raw_bytes.decode("utf-8", errors="replace")
        raw_text = redact_text(raw_decoded)
        evidence["excerpt"] = raw_text[-4000:]
        parsed_cli_envelope: dict[str, Any] | None = None
        parsed_report: dict[str, Any] | None = None
        parsed_validation_report: dict[str, Any] | None = None
        parsed_export_state: dict[str, Any] | None = None
        parsed_plan_obj: tuple[str, dict[str, Any]] | None = None
        handled_standalone_journal = False
        if p.suffix.lower() == ".json":
            obj: Any = None
            parse_exc: Exception | None = None
            try:
                obj = json.loads(raw_decoded)
            except Exception as exc:
                fallback_obj = _extract_structured_json_from_log(raw_decoded)
                if fallback_obj is not None:
                    obj = fallback_obj
                else:
                    parse_exc = exc
            if parse_exc is not None:
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code="CORRUPT_REPORT",
                        summary=f"Could not parse JSON file {p.name}: {parse_exc}",
                        remediation="Inspect the JSON file for truncation or corruption, check logs under ./logs/, and verify staged data with `mailmigrate verify`.",
                    )
                )
            else:
                if not isinstance(obj, dict):
                    findings.append(
                        DiagnosisFinding(
                            severity="error",
                            code="CORRUPT_REPORT",
                            summary=f"JSON report {p.name} must contain a JSON object (got {type(obj).__name__})",
                            remediation="Inspect the JSON file or pass the staging directory to `mailmigrate ai diagnose`.",
                        )
                    )
                elif _is_cli_json_envelope(obj):
                    parsed_cli_envelope = redact_structure(obj)
                elif (plan_kind := _detect_plan_kind(obj, p.name)) is not None:
                    parsed_plan_obj = (plan_kind, obj)
                elif p.name.lower() == "export-state.json" or _is_export_state_obj(obj):
                    if not isinstance(obj.get("complete"), bool):
                        findings.append(
                            DiagnosisFinding(
                                severity="error",
                                code="CORRUPT_EXPORT_STATE",
                                summary=f"Export state file {p.name} is corrupt: 'complete' must be a boolean.",
                                remediation="Do not decommission source; inspect backup or re-export into a fresh staging directory.",
                            )
                        )
                    else:
                        if any(
                            k in obj
                            for k in (
                                "source_account",
                                "source_endpoint_sha256",
                                "target_endpoint_sha256",
                                "manifest_sha256",
                            )
                        ):
                            try:
                                ExportState.from_dict(obj)
                            except (ValueError, KeyError, TypeError) as exc:
                                findings.append(
                                    DiagnosisFinding(
                                        severity="error",
                                        code="CORRUPT_EXPORT_STATE",
                                        summary=f"Export state file {p.name} error: {redact_text(str(exc))}",
                                        remediation="Do not decommission source; inspect backup or re-export into a fresh staging directory.",
                                    )
                                )
                            else:
                                parsed_export_state = redact_structure(obj)
                        else:
                            parsed_export_state = redact_structure(obj)
                elif _is_migration_report_obj(obj) or isinstance(obj.get("errors"), list):
                    parsed_report = redact_structure(obj)
                elif "ok" in obj and ("missing" in obj or "failed" in obj):
                    parsed_validation_report = redact_structure(obj)
        elif p.name.lower() in {"import.journal.jsonl", "manifest.jsonl"} or p.suffix.lower() == ".jsonl":
            raw_parts = raw_bytes.split(b"\n")
            has_trailing_nl = raw_bytes.endswith(b"\n")
            if has_trailing_nl:
                raw_parts = raw_parts[:-1]
            first_obj_row: dict[str, Any] | None = None
            for part_b in raw_parts:
                if part_b.strip():
                    with contextlib.suppress(Exception):
                        cand_row = json.loads(part_b.decode("utf-8"))
                        if isinstance(cand_row, dict):
                            first_obj_row = cand_row
                    break
            looks_like_journal = p.name.lower() == "import.journal.jsonl" or (
                first_obj_row is not None
                and "canonical_id" in first_obj_row
                and "target_endpoint_sha256" in first_obj_row
            )
            looks_like_manifest = (not looks_like_journal) and (
                p.name.lower() == "manifest.jsonl"
                or (
                    first_obj_row is not None
                    and "canonical_id" in first_obj_row
                    and any(k in first_obj_row for k in ("eml_path", "content_sha256", "primary_mailbox"))
                )
            )
            if looks_like_journal:
                handled_standalone_journal = True
                j_entries_single: list[JournalEntry] = []
                j_has_tail = False
                j_corrupt = False
                for line_no, raw_line_b in enumerate(raw_parts, start=1):
                    is_last = line_no == len(raw_parts)
                    stripped_b = raw_line_b.strip()
                    if not stripped_b:
                        continue
                    try:
                        parsed_jrow = json.loads(stripped_b.decode("utf-8"))
                        if not isinstance(parsed_jrow, dict):
                            raise ValueError("journal line must be a JSON object")
                        j_entries_single.append(JournalEntry.from_dict(parsed_jrow))
                    except Exception as exc:
                        if is_last and not has_trailing_nl:
                            j_has_tail = True
                            break
                        findings.append(
                            DiagnosisFinding(
                                severity="error",
                                code="CORRUPT_JOURNAL",
                                summary=f"Journal file {p.name} line {line_no} error: {redact_text(str(exc))}",
                                remediation="Do not shut down source server; inspect backup and journal integrity.",
                            )
                        )
                        j_corrupt = True
                        break
                if not j_corrupt:
                    if not has_trailing_nl and raw_bytes.strip():
                        j_has_tail = True
                    j_comm, j_pend = latest_journal_state(j_entries_single)
                    evidence["journal"] = {
                        "committed": len(j_comm),
                        "pending": len(j_pend),
                        "truncated_tail": j_has_tail,
                    }
                    inferred_j_dir = _infer_report_staging_dir({}, p)
                    j_cmd = (
                        f"mailmigrate import --dir {shlex.quote(str(inferred_j_dir))}"
                        if inferred_j_dir is not None
                        else None
                    )
                    if j_has_tail:
                        findings.append(
                            DiagnosisFinding(
                                severity="warning",
                                code="TRUNCATED_JOURNAL_TAIL",
                                summary=f"Journal {p.name} has a crash-truncated trailing line.",
                                remediation="Rerun import; safe deferred tail repair runs automatically after integrity checks.",
                                command=j_cmd,
                            )
                        )
                    if j_pend:
                        findings.append(
                            DiagnosisFinding(
                                severity="warning",
                                code="PENDING_JOURNAL_ROWS",
                                summary=f"Journal {p.name} has {len(j_pend)} unresolved pending APPEND row(s).",
                                remediation="Rerun import to reconcile pending appends against target before validating.",
                                command=j_cmd,
                            )
                        )
            elif looks_like_manifest:
                handled_standalone_journal = True
                m_records_single: list[ManifestRecord] = []
                m_has_tail = False
                m_corrupt = False
                for line_no, raw_line_b in enumerate(raw_parts, start=1):
                    is_last = line_no == len(raw_parts)
                    stripped_b = raw_line_b.strip()
                    if not stripped_b:
                        continue
                    try:
                        parsed_mrow = json.loads(stripped_b.decode("utf-8"))
                        if not isinstance(parsed_mrow, dict):
                            raise ValueError("manifest line must be a JSON object")
                        m_records_single.append(ManifestRecord.from_dict(parsed_mrow))
                    except Exception as exc:
                        if is_last and not has_trailing_nl:
                            m_has_tail = True
                            break
                        findings.append(
                            DiagnosisFinding(
                                severity="error",
                                code="CORRUPT_MANIFEST",
                                summary=f"Manifest file {p.name} line {line_no} error: {redact_text(str(exc))}",
                                remediation="Do not decommission source; inspect staging integrity or re-export into a fresh --dir.",
                            )
                        )
                        m_corrupt = True
                        break
                if not m_corrupt:
                    if not has_trailing_nl and raw_bytes.strip():
                        m_has_tail = True
                    evidence["manifest"] = {
                        "records": len(m_records_single),
                        "truncated_tail": m_has_tail,
                    }
                    inferred_m_dir = _infer_report_staging_dir({}, p)
                    m_cmd = (
                        f"mailmigrate export --dir {shlex.quote(str(inferred_m_dir))}"
                        if inferred_m_dir is not None
                        else None
                    )
                    if m_has_tail:
                        findings.append(
                            DiagnosisFinding(
                                severity="warning",
                                code="TRUNCATED_MANIFEST_TAIL",
                                summary=f"Manifest {p.name} has a crash-truncated trailing line.",
                                remediation="Rerun export to safely repair the trailing line and finish staging.",
                                command=m_cmd,
                            )
                        )
        else:
            log_json_obj = _extract_structured_json_from_log(raw_decoded)
            if log_json_obj is None and re.search(r"(?m)^\}", raw_decoded):
                with contextlib.suppress(OSError, SecurityError):
                    if p.stat().st_size > len(raw_bytes) and p.stat().st_size <= MAX_DIAG_REPORT_BYTES:
                        full_bytes = read_private_file_bytes(
                            p, label="diagnostic target", max_bytes=MAX_DIAG_REPORT_BYTES, reject_hard_links=False
                        )
                        log_json_obj = _extract_structured_json_from_log(full_bytes.decode("utf-8", errors="replace"))
            if isinstance(log_json_obj, dict):
                if _is_cli_json_envelope(log_json_obj):
                    parsed_cli_envelope = redact_structure(log_json_obj)
                elif (plan_kind := _detect_plan_kind(log_json_obj, p.name)) is not None:
                    parsed_plan_obj = (plan_kind, log_json_obj)
                elif _is_migration_report_obj(log_json_obj):
                    parsed_report = redact_structure(log_json_obj)
                elif "ok" in log_json_obj and ("missing" in log_json_obj or "failed" in log_json_obj):
                    parsed_validation_report = redact_structure(log_json_obj)

        if parsed_cli_envelope is not None:
            raw_env_data = parsed_cli_envelope.get("data")
            env_data: dict[str, Any] = raw_env_data if isinstance(raw_env_data, dict) else {}
            inferred_env_staging: Path | None = None
            raw_sd = env_data.get("staging_dir")
            if isinstance(raw_sd, str) and raw_sd.strip():
                inferred_env_staging = Path(raw_sd.strip())
            raw_nested_report = env_data.get("report")
            nested_report: dict[str, Any] | None = raw_nested_report if isinstance(raw_nested_report, dict) else None
            if nested_report is not None:
                if inferred_env_staging is None:
                    inferred_env_staging = _infer_report_staging_dir(nested_report, p)
                _inspect_report_obj(nested_report, inferred_env_staging, findings, evidence)
                if parsed_cli_envelope.get("exit_code") == 130:
                    if not any(f.code == "RUN_CANCELLED" for f in findings):
                        _inspect_report_obj(
                            {
                                "status": "cancelled",
                                "dry_run": bool(nested_report.get("dry_run") or env_data.get("dry_run")),
                                "warnings": parsed_cli_envelope.get("warnings", []),
                                "errors": [],
                            },
                            inferred_env_staging,
                            findings,
                            evidence,
                        )
                elif parsed_cli_envelope.get("ok") is False and not any(f.severity == "error" for f in findings):
                    _inspect_report_obj(parsed_cli_envelope, inferred_env_staging, findings, evidence)
            elif parsed_cli_envelope.get("exit_code") == 130:
                cancelled_env = dict(parsed_cli_envelope)
                cancelled_env["status"] = "cancelled"
                _inspect_report_obj(cancelled_env, inferred_env_staging, findings, evidence)
            else:
                _inspect_report_obj(parsed_cli_envelope, inferred_env_staging, findings, evidence)
        elif parsed_plan_obj is not None:
            p_kind, p_dict = parsed_plan_obj
            sibling_digest: str | None = None
            if p_kind == "gmail":
                sib_rp = p.parent / "routing-plan.json"
                if sib_rp.exists() and not sib_rp.is_symlink():
                    with contextlib.suppress(Exception):
                        sib_raw = read_private_file_bytes(
                            sib_rp, label="routing-plan.json", reject_hard_links=False
                        )
                        sib_obj = RoutingPlan.from_dict(json.loads(sib_raw.decode("utf-8")))
                        if sib_obj.compute_mapping_digest() == sib_obj.mapping_digest:
                            sibling_digest = sib_obj.mapping_digest
            try:
                _inspect_plan_obj(
                    p_dict,
                    plan_kind=p_kind,
                    label=p.name,
                    findings=findings,
                    expected_routing_digest=sibling_digest,
                )
            except Exception as exc:
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code="CORRUPT_PLAN",
                        summary=f"Plan file {p.name} error: {redact_text(str(exc))}",
                        remediation="Do not import into target; inspect staging integrity or start in a fresh --dir.",
                    )
                )
        elif parsed_export_state is not None:
            evidence["export_state"] = parsed_export_state
            if parsed_export_state.get("complete") is False:
                acct_lbl = str(
                    parsed_export_state.get("source_account")
                    or parsed_export_state.get("account")
                    or p.parent.name
                )
                inferred_es_dir = _infer_report_staging_dir({}, p)
                es_cmd = (
                    f"mailmigrate export --dir {shlex.quote(str(inferred_es_dir))}"
                    if inferred_es_dir is not None
                    else None
                )
                findings.append(
                    DiagnosisFinding(
                        severity="warning",
                        code="INCOMPLETE_EXPORT",
                        summary=f"Account {acct_lbl} export did not finish (complete=false).",
                        remediation="Rerun export; already-staged payloads will be verified and reused automatically.",
                        command=es_cmd,
                    )
                )
        elif handled_standalone_journal:
            pass
        elif parsed_report is not None:
            inferred_staging = _infer_report_staging_dir(parsed_report, p)
            _inspect_report_obj(parsed_report, inferred_staging, findings, evidence)
        elif parsed_validation_report is not None:
            inferred_val_dir = _infer_report_staging_dir({}, p)
            val_acct_lbl = p.parent.name if inferred_val_dir is not None else None
            _inspect_validation_report_obj(parsed_validation_report, val_acct_lbl, inferred_val_dir, findings, evidence)
        elif not any(f.code in {"CORRUPT_REPORT", "CORRUPT_EXPORT_STATE"} for f in findings):
            head_lines = redact_text(head_bytes.decode("utf-8", errors="replace")).splitlines() if head_bytes else []
            log_lines = raw_text.splitlines()
            _struct_level_re = re.compile(
                r"^\s*(?:\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\s+)?(?:\[(?:INFO|WARNING|ERROR|DEBUG)\]|(?:INFO|WARNING|ERROR|DEBUG)(?:\s|:))"
            )
            _struct_err_line_re = re.compile(
                r"^\s*(?:\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\s+)?(?:\[ERROR\]|ERROR(?:\s|:))"
            )
            _struct_non_err_line_re = re.compile(
                r"^\s*(?:\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\s+)?(?:\[(?:INFO|WARNING|DEBUG)\]|(?:INFO|WARNING|DEBUG)(?:\s|:))"
            )
            _struct_info_debug_re = re.compile(
                r"^\s*(?:\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\s+)?(?:\[(?:INFO|DEBUG)\]|(?:INFO|DEBUG)(?:\s|:))"
            )
            is_structured_log = any(_struct_level_re.match(ln) for ln in (*head_lines, *log_lines))
            clean_lines: list[str] = []
            tb_exc_lines: list[str] = []
            had_traceback = False
            in_tb = False
            _EXC_SUFFIX = r"(?:Error|Exception|Interrupt|Exit|Timeout|StopIteration|gaierror|herror|\.error|\.abort|\.readonly)"
            _flat_tb_frame_re = re.compile(r'^File\s+"[^"]*",\s*line\s+\d+(?:,\s*in\s+\S+)?\s*')
            _flat_tb_exc_re = re.compile(
                rf"(?:^|\s)([A-Za-z_][A-Za-z0-9_.]*{_EXC_SUFFIX}:.+)$"
            )
            _flat_tb_bare_exc_re = re.compile(
                rf"(?:^|\s)([A-Za-z_][A-Za-z0-9_.]*{_EXC_SUFFIX}):?\s*$"
            )
            for ln in log_lines:
                if not _struct_non_err_line_re.match(ln) and re.search(
                    r"\bTraceback\s*(?:\(most recent call last\))?:", ln
                ):
                    had_traceback = True
                    # Single-line flattened tracebacks emitted by _RedactingFormatter carry File "..." + ExcType[: msg] on one line!
                    if 'File "' in ln:
                        last_file_tail = ln[ln.rfind('File "') :]
                        m_fr = _flat_tb_frame_re.match(last_file_tail)
                        after_last_frame = last_file_tail[m_fr.end() :] if m_fr else last_file_tail
                        flat_m = _flat_tb_exc_re.search(after_last_frame) or _flat_tb_bare_exc_re.search(after_last_frame)
                        if flat_m:
                            tb_exc_lines.append(flat_m.group(1).strip())
                        in_tb = False
                        continue
                    in_tb = True
                    continue
                if in_tb:
                    if any(tag in ln for tag in ("[INFO]", "[WARNING]", "[ERROR]", "[DEBUG]")) or re.match(
                        r"^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+(?:INFO|WARNING|ERROR|DEBUG)\b", ln
                    ):
                        # Indented traceback source lines mentioning `[ERROR]` stay inside the traceback block!
                        if ln.startswith((" ", "\t")):
                            continue
                        in_tb = False
                    elif not ln.strip() or ln.startswith((" ", "\t")) or re.match(r"^\s*File\s+\"", ln):
                        continue
                    else:
                        in_tb = False
                        if re.match(
                            rf"^[A-Za-z_][A-Za-z0-9_.]*{_EXC_SUFFIX}\b",
                            ln.strip(),
                        ):
                            tb_exc_lines.append(ln.strip())
                            continue
                clean_lines.append(ln)

            known_codes = [ec.value for ec in ErrorCode]
            known_code_set = set(known_codes)
            err_lines = [ln.strip() for ln in clean_lines if ln.strip() and _struct_err_line_re.match(ln)]
            cli_x_lines: list[tuple[str, str]] = []
            for raw_ln in clean_lines:
                cli_m = re.match(r"^\s*x\s+\[([A-Z0-9_]+)\]", raw_ln)
                if cli_m and cli_m.group(1) in known_code_set:
                    cli_x_lines.append((raw_ln.strip(), cli_m.group(1)))
            has_clean_finish = any(
                re.search(r"Command\s+\S+\s+finished\s+\(ok=True,\s*exit_code=0\)", ln)
                for ln in clean_lines
                if "[INFO]" in ln
            )
            has_ok_cli_banner = (
                any(ln.lstrip().startswith("[OK] ") for ln in clean_lines)
                and not any(ln.lstrip().startswith(("[FAILED]", "Errors:")) for ln in clean_lines)
                and not cli_x_lines
                and not err_lines
                and not had_traceback
            )

            started_cmd = ""
            started_staging: str | None = None
            started_dry_run = False
            for ln in (*head_lines, *clean_lines):
                m_start = re.search(
                    r"Command\s+started:\s+(\S+)\s+\(config=.*?,\s*staging=(.+?)(?:,\s*dry_run=(True|False))?\)\s*$",
                    ln,
                )
                if m_start:
                    started_cmd = m_start.group(1).strip()
                    st_raw = m_start.group(2).strip()
                    if st_raw and st_raw != "None":
                        started_staging = st_raw
                    started_dry_run = m_start.group(3) == "True"
            finished_cancel_cmd = ""
            for ln in clean_lines:
                m_fin_c = re.search(r"Command\s+(\S+)\s+finished\s+\(ok=False,\s*exit_code=130\)", ln)
                if m_fin_c:
                    finished_cancel_cmd = m_fin_c.group(1).strip()
            if not started_cmd and finished_cancel_cmd:
                started_cmd = finished_cancel_cmd
            has_cancel_finish = any(
                re.search(r"Command\s+\S+\s+finished\s+\(ok=False,\s*exit_code=130\)", ln)
                or (not _struct_info_debug_re.match(ln) and bool(re.search(r"\[CANCELLED\]", ln)))
                for ln in clean_lines
            )
            _cancel_worker_re = re.compile(
                r"(?i)\b(?:stop\s+requested|cooperatively\s+cancelled|operation\s+cancelled|cancelled\s+before\s+completion|stopped\s+during)\b"
            )
            non_cancel_err_lines = [
                ln
                for ln in err_lines
                if not re.search(r"Command\s+\S+\s+finished\s+\(ok=False,\s*exit_code=130\)", ln)
                and not re.search(r"\[CANCELLED\]", ln)
                and not (has_cancel_finish and _cancel_worker_re.search(ln))
            ]
            non_cancel_x_lines = [(lt, ch) for lt, ch in cli_x_lines if ch != "CANCELLED"]
            cancel_x_lines = [(lt, ch) for lt, ch in cli_x_lines if ch == "CANCELLED"]

            def _remediation_for_code(code_str: str, text_str: str, *, fallback_code: str = "LOG_ERROR") -> str:
                if code_str == "IMAP_CONNECT_FAILED":
                    if _TLS_ERR_RE.search(text_str):
                        return (
                            "Verify server hostname, port/STARTTLS settings (993 SSL vs 143 STARTTLS), "
                            "and TLS certificate chain with `mailmigrate doctor --online`."
                        )
                    if _NET_CONN_ERR_RE.search(text_str):
                        return (
                            "Check hostname, port, DNS/firewall, and retry with the same --dir "
                            "(transient network failures resume safely)."
                        )
                if fallback_code == "INTERNAL_ERROR":
                    return "Inspect the full traceback in the log file, resolve the underlying failure, and rerun with the same --dir."
                return "Review the reported error in the log file, fix the underlying issue, and rerun with the same --dir."

            def _scan_error_line(line_str: str, *, fallback_code: str) -> None:
                before_idx = len(findings)
                before_line = sum(1 for f in findings if f.severity == "error")
                _match_text_rules(line_str, findings)
                if sum(1 for f in findings if f.severity == "error") > before_line:
                    _enrich_matched_findings(findings, before_idx, line_str)
                    return
                clean_summary = _LOG_PREFIX_STRIP_RE.sub("", line_str).strip() or line_str.strip()
                for ec_val in known_codes:
                    if re.search(rf"(?<![A-Za-z0-9_]){re.escape(ec_val)}(?![A-Za-z0-9_])", line_str):
                        findings.append(
                            DiagnosisFinding(
                                severity="error",
                                code=ec_val,
                                summary=redact_text(clean_summary[:300]),
                                remediation=_remediation_for_code(ec_val, line_str, fallback_code=fallback_code),
                            )
                        )
                        return
                findings.append(
                    DiagnosisFinding(
                        severity="error",
                        code=fallback_code,
                        summary=redact_text(clean_summary[:300]),
                        remediation=_remediation_for_code(fallback_code, line_str, fallback_code=fallback_code),
                    )
                )

            if (is_structured_log and has_clean_finish and not non_cancel_err_lines and not cli_x_lines and not had_traceback) or has_ok_cli_banner:
                pass
            elif non_cancel_x_lines:
                # Redirected CLI output (stdout or 2>&1): extract EVERY explicit `x [CODE]: ...` error
                # plus any uncovered secondary stderr `[ERROR]` lines or tracebacks!
                x_details: list[str] = []
                for line_text, code_hit in non_cancel_x_lines:
                    x_core = _LOG_PREFIX_STRIP_RE.sub("", line_text).strip().lower()
                    if x_core:
                        x_details.append(x_core)
                    before_x = len(findings)
                    _match_text_rules(line_text, findings)
                    matched_codes_here = {f.code for f in findings[before_x:] if f.severity == "error"}
                    if matched_codes_here:
                        _enrich_matched_findings(findings, before_x, line_text)
                    else:
                        clean_x_summary = _LOG_PREFIX_STRIP_RE.sub("", line_text).strip() or line_text
                        findings.append(
                            DiagnosisFinding(
                                severity="error",
                                code=code_hit,
                                summary=redact_text(clean_x_summary[:300]),
                                remediation=_remediation_for_code(code_hit, line_text),
                            )
                        )
                extra_stderr = [
                    ln
                    for ln in non_cancel_err_lines
                    if not re.search(r"Command\s+\S+\s+finished\s+\(ok=False,\s*exit_code=\d+\)", ln)
                ]
                for el in extra_stderr[:20]:
                    el_core = _LOG_PREFIX_STRIP_RE.sub("", el).strip().lower()
                    if el_core and any(xd and (xd in el_core or el_core in xd) for xd in x_details):
                        continue
                    _scan_error_line(el, fallback_code="LOG_ERROR")
                for tb_line in tb_exc_lines:
                    tb_core = tb_line.strip().lower()
                    if not any(xd and (xd in tb_core or tb_core in xd) for xd in x_details):
                        _scan_error_line(tb_line, fallback_code="INTERNAL_ERROR")
                if not tb_exc_lines and had_traceback and not any(f.code == "INTERNAL_ERROR" for f in findings):
                    findings.append(
                        DiagnosisFinding(
                            severity="error",
                            code="INTERNAL_ERROR",
                            summary="Unhandled Python exception traceback found in log",
                            remediation="Inspect the full traceback in the log file, resolve the underlying failure, and rerun with the same --dir.",
                        )
                    )
            elif cancel_x_lines and not non_cancel_err_lines and not tb_exc_lines and not had_traceback:
                cancel_x_detail = _LOG_PREFIX_STRIP_RE.sub("", cancel_x_lines[0][0]).strip()
                findings.append(
                    DiagnosisFinding(
                        severity="warning",
                        code="RUN_CANCELLED",
                        summary=(
                            f"Previous command was cooperatively cancelled before completion ({redact_text(cancel_x_detail[:220])})."
                            if cancel_x_detail
                            else "Previous command was cooperatively cancelled before completion."
                        ),
                        remediation="Safe to resume: rerun the previous command with the same staging directory.",
                    )
                )
            elif is_structured_log and (non_cancel_err_lines or tb_exc_lines or had_traceback):
                specific_err_lines = [
                    ln
                    for ln in non_cancel_err_lines
                    if not re.search(r"Command\s+\S+\s+finished\s+\(ok=False,\s*exit_code=\d+\)", ln)
                ]
                scan_lines = list(specific_err_lines or non_cancel_err_lines)
                known_code_set = set(known_codes)
                typed_lines: list[str] = []
                untyped_lines: list[str] = []
                for sl in scan_lines:
                    tags = re.findall(r"\[([A-Z][A-Z0-9_]+)\]", sl)
                    if any(t in known_code_set for t in tags):
                        if len(typed_lines) < 50:
                            typed_lines.append(sl)
                    elif len(untyped_lines) < 50:
                        untyped_lines.append(sl)
                _acct_token_re = re.compile(r"([A-Za-z0-9_.%+-]+@[A-Za-z0-9.-]+(?:->[A-Za-z0-9_.%+-]+@[A-Za-z0-9.-]+)?)")
                typed_records: list[tuple[str, int, set[str]]] = []
                before_log_findings = len(findings)
                for tl in typed_lines:
                    start_idx = len(findings)
                    _scan_error_line(tl, fallback_code="LOG_ERROR")
                    tl_core = _LOG_PREFIX_STRIP_RE.sub("", tl).strip().lower()
                    if tl_core and len(findings) > start_idx:
                        tl_accts = {m.group(1).lower() for m in _acct_token_re.finditer(tl_core)}
                        for part_tok in list(tl_accts):
                            if "->" in part_tok:
                                tl_accts.update(part_tok.split("->", 1))
                        typed_records.append((tl_core, start_idx, tl_accts))
                attributed_typed: set[int] = set()
                for ul in untyped_lines:
                    ul_stripped = _LOG_PREFIX_STRIP_RE.sub("", ul).strip()
                    acct_m = re.match(r"^([^:\s]+(?:->[^:\s]+)?)\s+failed:\s*", ul_stripped, flags=re.IGNORECASE)
                    acct_lbl = redact_text(acct_m.group(1)) if acct_m else ""
                    acct_lbl_low = acct_lbl.lower()
                    acct_parts = set(acct_lbl_low.split("->", 1)) if "->" in acct_lbl_low else ({acct_lbl_low} if acct_lbl_low else set())
                    ul_core = re.sub(r"^[^:\s]+(?:->[^:\s]+)?\s+failed:\s*", "", ul_stripped, flags=re.IGNORECASE).strip().lower()
                    # 1. Prefer an exact account-matched typed finding (prevents out-of-order parallel swaps!)
                    matched_tr: int | None = None
                    if acct_parts:
                        matched_tr = next(
                            (
                                idx_f
                                for td, idx_f, rec_accts in typed_records
                                if idx_f not in attributed_typed
                                and (rec_accts & acct_parts)
                                and ul_core
                                and td
                                and (td in ul_core or ul_core in td)
                            ),
                            None,
                        )
                    # 2. Otherwise match ONLY an unattributed typed finding that does NOT belong to another account
                    if matched_tr is None:
                        matched_tr = next(
                            (
                                idx_f
                                for td, idx_f, rec_accts in typed_records
                                if idx_f not in attributed_typed
                                and (not rec_accts or not acct_parts or bool(rec_accts & acct_parts))
                                and ul_core
                                and td
                                and (td in ul_core or ul_core in td)
                            ),
                            None,
                        )
                    if matched_tr is not None:
                        attributed_typed.add(matched_tr)
                        if acct_lbl and acct_lbl_low not in findings[matched_tr].summary.lower():
                            findings[matched_tr].summary = f"{acct_lbl}: {findings[matched_tr].summary}"
                        continue
                    # Skip duplicate untyped line if an already-attributed typed finding covers the same account & error
                    if acct_parts and any(
                        (rec_accts & acct_parts) and ul_core and td and (td in ul_core or ul_core in td)
                        for td, idx_f, rec_accts in typed_records
                        if idx_f in attributed_typed
                    ):
                        continue
                    _scan_error_line(ul, fallback_code="LOG_ERROR")
                for tb_line in tb_exc_lines:
                    if not any(tb_line in sl for sl in scan_lines):
                        _scan_error_line(tb_line, fallback_code="INTERNAL_ERROR")
                if had_traceback and not tb_exc_lines and not scan_lines:
                    findings.append(
                        DiagnosisFinding(
                            severity="error",
                            code="INTERNAL_ERROR",
                            summary="Unhandled Python exception traceback found in log",
                            remediation="Inspect the full traceback in the log file, resolve the underlying failure, and rerun with the same --dir.",
                        )
                    )
                # Attach resumable stage command to failed structured-log findings (parity with migration-report.json!)
                log_resume_cmd: str | None = None
                dry_suffix_log = " --dry-run" if started_dry_run else ""
                if started_staging and started_cmd in {"run", "export", "import", "preflight", "audit", "validate"}:
                    if started_cmd in {"run", "import"}:
                        log_resume_cmd = f"mailmigrate {started_cmd} --dir {shlex.quote(started_staging)}{dry_suffix_log}"
                    else:
                        log_resume_cmd = f"mailmigrate {started_cmd} --dir {shlex.quote(started_staging)}"
                _non_resumable_log_codes = {
                    "UIDVALIDITY_CHANGED",
                    "ROUTING_PLAN_DRIFT",
                    "PATH_NOT_FOUND",
                    "PATH_UNSAFE",
                    "INVALID_ARGS",
                    "CONFIG_INVALID",
                }
                if log_resume_cmd is not None:
                    for new_lf in findings[before_log_findings:]:
                        if new_lf.command is None and new_lf.code not in _non_resumable_log_codes:
                            new_lf.command = log_resume_cmd
            elif is_structured_log and has_cancel_finish:
                cancel_cmd: str | None = None
                dry_suffix = " --dry-run" if started_dry_run else ""
                is_started_readonly = started_cmd not in {"", "run", "export", "import"}
                if started_cmd == "export":
                    cancel_label = "`mailmigrate export`"
                    if started_staging:
                        cancel_cmd = f"mailmigrate export --dir {shlex.quote(started_staging)}"
                elif started_cmd == "import":
                    cancel_label = f"`mailmigrate import{dry_suffix}`"
                    if started_staging:
                        cancel_cmd = f"mailmigrate import --dir {shlex.quote(started_staging)}{dry_suffix}"
                elif started_cmd == "run":
                    cancel_label = f"`mailmigrate run{dry_suffix}`"
                    if started_staging:
                        cancel_cmd = f"mailmigrate run --dir {shlex.quote(started_staging)}{dry_suffix}"
                elif started_cmd:
                    cancel_label = f"`mailmigrate {started_cmd.replace('.', ' ')}`"
                else:
                    cancel_label = "the previous command"
                findings.append(
                    DiagnosisFinding(
                        severity="warning",
                        code="RUN_CANCELLED",
                        summary="Previous command was cooperatively cancelled before completion.",
                        remediation=(
                            f"Safe to rerun {cancel_label}."
                            if is_started_readonly
                            else f"Safe to resume: rerun {cancel_label} with the same staging directory."
                        ),
                        command=cancel_cmd,
                    )
                )
            elif is_structured_log:
                has_any_finish = any(re.search(r"Command\s+\S+\s+finished\b", ln) for ln in clean_lines)
                if started_cmd and not has_any_finish:
                    int_cmd: str | None = None
                    dry_suffix = " --dry-run" if started_dry_run else ""
                    is_int_readonly = started_cmd not in {"", "run", "export", "import"}
                    if started_cmd == "export":
                        int_label = "`mailmigrate export`"
                        if started_staging:
                            int_cmd = f"mailmigrate export --dir {shlex.quote(started_staging)}"
                    elif started_cmd == "import":
                        int_label = f"`mailmigrate import{dry_suffix}`"
                        if started_staging:
                            int_cmd = f"mailmigrate import --dir {shlex.quote(started_staging)}{dry_suffix}"
                    elif started_cmd == "run":
                        int_label = f"`mailmigrate run{dry_suffix}`"
                        if started_staging:
                            int_cmd = f"mailmigrate run --dir {shlex.quote(started_staging)}{dry_suffix}"
                    else:
                        int_label = f"`mailmigrate {started_cmd.replace('.', ' ')}`"
                    findings.append(
                        DiagnosisFinding(
                            severity="warning",
                            code="RUN_INTERRUPTED_ABRUPTLY",
                            summary=(
                                f"Command `mailmigrate {started_cmd.replace('.', ' ')}` started in this log "
                                "but never recorded a finish line (possible SIGKILL, OOM, or process crash)."
                            ),
                            remediation=(
                                f"Inspect staging state and safely rerun {int_label}."
                                if is_int_readonly
                                else f"Inspect staging state with `mailmigrate status` and safely resume with {int_label}."
                            ),
                            command=int_cmd,
                        )
                    )
            else:
                non_warn_lines = [
                    ln for ln in clean_lines if ln.strip() and not re.match(r"^\s*!\s+", ln)
                ]
                before_un = sum(1 for f in findings if f.severity == "error")
                # Evaluate rules AND explicit ErrorCode tokens per line so secondary multi-account errors are never dropped!
                for candidate_ln in non_warn_lines:
                    before_cand_idx = len(findings)
                    before_cand_err = sum(1 for f in findings if f.severity == "error")
                    _match_text_rules(candidate_ln, findings)
                    if sum(1 for f in findings if f.severity == "error") > before_cand_err:
                        _enrich_matched_findings(findings, before_cand_idx, candidate_ln)
                        continue
                    stripped_ln = candidate_ln.strip()
                    for ec_val in known_codes:
                        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(ec_val)}(?![A-Za-z0-9_])", stripped_ln):
                            findings.append(
                                DiagnosisFinding(
                                    severity="error",
                                    code=ec_val,
                                    summary=redact_text(stripped_ln[:300]),
                                    remediation="Review the reported error in the log file, fix the underlying issue, and rerun with the same --dir.",
                                )
                            )
                            break
                for tb_line in tb_exc_lines:
                    _scan_error_line(tb_line, fallback_code="INTERNAL_ERROR")
                if not tb_exc_lines and had_traceback:
                    findings.append(
                        DiagnosisFinding(
                            severity="error",
                            code="INTERNAL_ERROR",
                            summary="Unhandled Python exception traceback found in log",
                            remediation="Inspect the full traceback in the log file, resolve the underlying failure, and rerun with the same --dir.",
                        )
                    )
                if sum(1 for f in findings if f.severity == "error") == before_un:
                    failed_line = next(
                        (
                            ln.strip()
                            for ln in non_warn_lines
                            if ln.strip().startswith(("[FAILED]", "ERROR:", "Error:"))
                            or _STANDALONE_EXC_LINE_RE.match(ln.strip())
                        ),
                        None,
                    )
                    if failed_line is not None:
                        findings.append(
                            DiagnosisFinding(
                                severity="error",
                                code="LOG_ERROR",
                                summary=redact_text(failed_line[:300]),
                                remediation="Review the reported error in the log file, fix the underlying issue, and rerun with the same --dir.",
                            )
                        )

    # Deduplicate findings by (code, summary) and collapse same-code duplicates where one detail
    # is strictly subsumed by another (e.g. `[export] alice@ex failed: Bad cred` + `[IMAP_AUTH_FAILED] Bad cred`)
    dedup_exact: list[DiagnosisFinding] = []
    seen_keys: set[tuple[str, str]] = set()
    for f in findings:
        key = (f.code, f.summary)
        if key not in seen_keys:
            seen_keys.add(key)
            dedup_exact.append(f)

    def _extract_detail_tail(summary: str) -> str | None:
        marker = ". ("
        pos = summary.find(marker)
        if pos == -1 or not summary.endswith(")"):
            return None
        inner = summary[pos + len(marker) : -1].strip().lower()
        return inner if len(inner) >= 4 else None

    unique_findings: list[DiagnosisFinding] = []
    for idx_f, f in enumerate(dedup_exact):
        tail = _extract_detail_tail(f.summary)
        if tail and f.severity == "error":
            subsumed = False
            for idx_other, other in enumerate(dedup_exact):
                if idx_other == idx_f or other.code != f.code or other.severity != f.severity:
                    continue
                other_tail = _extract_detail_tail(other.summary)
                if other_tail and len(other_tail) > len(tail) and tail in other_tail:
                    subsumed = True
                    break
            if subsumed:
                continue
        unique_findings.append(f)

    llm_analysis: str | None = None
    used_llm = False
    provider_used = "offline-deterministic"

    if not offline and ai_client is not None:
        system_prompt = (
            "You are an expert email migration SRE diagnosing a mailmigrate staging directory or log.\n"
            "You ONLY receive redacted diagnostics (no secrets, no email bodies).\n"
            "Return JSON: {\"analysis\": \"concise 2-4 sentence root cause & recovery summary\", "
            "\"extra_steps\": [{\"summary\": \"...\", \"remediation\": \"...\", \"command\": \"optional cli cmd\"}]}"
        )
        llm_evidence = {
            **evidence,
            "findings": [f.to_dict() for f in unique_findings],
        }
        resp = ai_client.complete_json(
            system_prompt=system_prompt,
            user_prompt=json.dumps(redact_structure(llm_evidence), ensure_ascii=False),
        )
        if isinstance(resp.get("analysis"), str):
            llm_analysis = redact_text(resp["analysis"].strip())
        raw_steps = resp.get("extra_steps")
        if isinstance(raw_steps, list):
            for step in raw_steps:
                if isinstance(step, dict) and step.get("summary") and step.get("remediation"):
                    safe_cmd = _sanitize_llm_command(str(step["command"])) if step.get("command") else None
                    unique_findings.append(
                        DiagnosisFinding(
                            severity="info",
                            code="AI_RECOMMENDATION",
                            summary=redact_text(str(step["summary"])),
                            remediation=redact_text(str(step["remediation"])),
                            command=safe_cmd,
                        )
                    )
        used_llm = True
        provider_used = f"{ai_client.config.provider}:{ai_client.config.model}"

    healthy = not any(f.severity == "error" for f in unique_findings)
    return DiagnosisResult(
        target=str(p),
        healthy=healthy,
        findings=unique_findings,
        llm_analysis=llm_analysis,
        used_llm=used_llm,
        provider_used=provider_used,
    )

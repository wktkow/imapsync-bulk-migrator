"""Universal structured JSON & clean human CLI output renderer + lazy redacted logging."""

from __future__ import annotations

import contextlib
import dataclasses
import json
import logging
import os
import secrets
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mailmigrate.errors import ErrorCode, ExitCode, SecurityError, StructuredError
from mailmigrate.fs_safe import PRIVATE_FILE_MODE, ensure_private_dir
from mailmigrate.redaction import redact_structure, redact_text, sanitize_log_text


@dataclasses.dataclass
class NextStep:
    command: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {"command": self.command, "reason": self.reason}


@dataclasses.dataclass
class CommandResult:
    ok: bool
    command: str
    exit_code: ExitCode
    summary: str
    data: dict[str, Any] = dataclasses.field(default_factory=dict)
    warnings: list[str] = dataclasses.field(default_factory=list)
    errors: list[StructuredError] = dataclasses.field(default_factory=list)
    next_steps: list[NextStep] = dataclasses.field(default_factory=list)

    def to_envelope(self) -> dict[str, Any]:
        return redact_structure(
            {
                "ok": self.ok,
                "command": self.command,
                "schema_version": 2,
                "exit_code": int(self.exit_code),
                "summary": redact_text(self.summary),
                "data": self.data,
                "warnings": [redact_text(w) for w in self.warnings],
                "errors": [e.to_dict() for e in self.errors],
                "next_steps": [s.to_dict() for s in self.next_steps],
            }
        )


class _RedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return sanitize_log_text(super().format(record))


class _OwnedFileStreamHandler(logging.StreamHandler):
    """StreamHandler subclass that flushes and closes its owned file descriptor on close()."""

    def close(self) -> None:
        try:
            self.acquire()
            try:
                stream = self.stream
                if stream is not None:
                    with contextlib.suppress(Exception):
                        stream.flush()
                    with contextlib.suppress(Exception):
                        stream.close()
                    self.stream = None
            finally:
                self.release()
        finally:
            super().close()


def close_managed_logging() -> None:
    """Remove and close all mailmigrate-managed handlers (including owned file streams)."""
    root_logger = logging.getLogger()
    for handler in list(root_logger.handlers):
        if getattr(handler, "_mailmigrate_managed", False):
            root_logger.removeHandler(handler)
            if getattr(handler, "_mailmigrate_owns_stream", False):
                handler.close()


def log_to_file(level: int, message: str) -> None:
    """Emit a redacted log record strictly to active mailmigrate-owned file log handlers (no stderr duplication)."""
    root_logger = logging.getLogger()
    file_handlers = [h for h in root_logger.handlers if getattr(h, "_mailmigrate_owns_stream", False)]
    if not file_handlers:
        return
    record = root_logger.makeRecord("mailmigrate", level, "(cli)", 0, message, (), None)
    for handler in file_handlers:
        if record.levelno >= handler.level:
            handler.handle(record)


def configure_logging(
    *,
    log_dir: Path | None = None,
    enable_file_log: bool = False,
    verbose: bool = False,
    quiet: bool = False,
) -> Path | None:
    """Configure redacted stderr logging and (lazily, only when requested) private 0600 file logs."""
    root_logger = logging.getLogger()
    close_managed_logging()

    level = logging.DEBUG if verbose else (logging.ERROR if quiet else logging.INFO)
    # Keep root_logger at DEBUG whenever a private file log is enabled so --json (quiet=True)
    # suppresses stderr without dropping INFO/WARNING/DEBUG entries from logs/run-*.log!
    root_logger.setLevel(logging.DEBUG if (enable_file_log and log_dir is not None) else level)
    fmt = _RedactingFormatter("%(asctime)s [%(levelname)s] %(message)s")

    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setLevel(level)
    stderr_handler.setFormatter(fmt)
    stderr_handler._mailmigrate_managed = True  # type: ignore[attr-defined]
    stderr_handler._mailmigrate_owns_stream = False  # type: ignore[attr-defined]
    root_logger.addHandler(stderr_handler)

    if not enable_file_log or log_dir is None:
        return None

    target_dir = ensure_private_dir(log_dir, label="log directory")
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    log_path = target_dir / f"run-{ts}-{os.getpid()}-{secrets.token_hex(4)}.log"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    fd = os.open(str(log_path), flags, PRIVATE_FILE_MODE)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise SecurityError(
                f"Refusing non-regular or hard-linked log file: {log_path}",
                code=ErrorCode.PATH_UNSAFE,
                path=str(log_path),
            )
        if hasattr(os, "fchmod"):
            os.fchmod(fd, PRIVATE_FILE_MODE)
        stream = os.fdopen(fd, "a", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise
    file_handler = _OwnedFileStreamHandler(stream)
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(fmt)
    file_handler._mailmigrate_managed = True  # type: ignore[attr-defined]
    file_handler._mailmigrate_owns_stream = True  # type: ignore[attr-defined]
    root_logger.addHandler(file_handler)
    return log_path


def format_bytes_human(num_bytes: int) -> str:
    """Format byte counts cleanly for human operators (e.g. `12.4 MiB`)."""
    val = float(max(0, int(num_bytes)))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{int(val)} B" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{val:.1f} TiB"


def _print_panel_preview(preview: dict[str, Any]) -> None:
    if not isinstance(preview, dict):
        return
    if preview.get("reset"):
        print("\nPanel reset preview (WILL DELETE & RECREATE):")
        for em in preview["reset"]:
            print(f"  ! RESET {em}")
    if preview.get("created"):
        print("\nPanel provisioning preview (will create):")
        for em in preview["created"]:
            print(f"  + CREATE {em}")
    if preview.get("existing"):
        print(f"  Already exists on panel: {len(preview['existing'])} mailbox(es)")


def emit_result(result: CommandResult, *, as_json: bool) -> int:
    """Print structured JSON envelope OR crisp plain-English summary to stdout."""
    envelope = result.to_envelope()
    if as_json:
        print(json.dumps(envelope, ensure_ascii=False, indent=2))
        return int(result.exit_code)

    status_tag = "OK" if result.ok else "FAILED"
    print(f"[{status_tag}] {envelope['summary']}")

    data = envelope.get("data") or {}
    # For ai.diagnose, findings already contain full severity/code/summary/remediation — avoid printing them twice!
    suppress_dup_err_warn = result.command == "ai.diagnose" and bool(data.get("findings"))

    if envelope["warnings"] and not suppress_dup_err_warn:
        print("\nWarnings:")
        for w in envelope["warnings"]:
            print(f"  ! {w}")

    if envelope["errors"] and not suppress_dup_err_warn:
        print("\nErrors:")
        for err in envelope["errors"]:
            code = err.get("code", "ERROR")
            path = f" ({err['path']})" if err.get("path") else ""
            print(f"  x [{code}]{path}: {err['message']}")
            if err.get("fix_hint"):
                print(f"    -> Fix: {err['fix_hint']}")

    printed_diag_section = bool((envelope["warnings"] or envelope["errors"]) and not suppress_dup_err_warn)
    need_summary_gap = printed_diag_section

    def _emit_summary_line(line: str) -> None:
        nonlocal need_summary_gap
        if need_summary_gap:
            print()
            need_summary_gap = False
        print(line)

    # Print key high-signal data lines cleanly for human operators
    if data.get("output_path"):
        _emit_summary_line(f"  File: {data['output_path']}")
    if data.get("report_file"):
        _emit_summary_line(f"  Report: {data['report_file']}")
    if data.get("log_file") and not result.ok:
        _emit_summary_line(f"  Log: {data['log_file']}")
    if "yaml" in data and not data.get("output_path"):
        need_summary_gap = False
        print()
        print(data["yaml"])

    if result.command == "doctor" and data:
        online = data.get("online_connectivity")
        if isinstance(online, list) and online:
            need_summary_gap = False
            print("\nOnline IMAP connectivity:")
            for row in online:
                roles = row.get("roles") or {}
                role_parts = []
                for r, info in roles.items():
                    if isinstance(info, dict):
                        if info.get("ok") is False:
                            err_txt = str(info.get("error") or info.get("code") or "error")
                            role_parts.append(f"{r}=FAILED ({err_txt})")
                        elif info.get("status") == "pending_panel_provisioning":
                            panel_lbl = str(info.get("panel") or "panel")
                            role_parts.append(f"{r}=PENDING (auto-create via {panel_lbl})")
                        else:
                            cnt = int(info.get("mailbox_count", 0))
                            unit = "folder" if cnt == 1 else "folders"
                            role_parts.append(f"{r}=OK ({cnt} {unit})")
                print(f"  - {row.get('account')}: {', '.join(role_parts)}")
            need_summary_gap = True
        ai_info = data.get("ai_backend")
        if isinstance(ai_info, dict):
            if ai_info.get("configured"):
                _emit_summary_line(f"  AI backend: {ai_info.get('provider')}:{ai_info.get('model')}")
            elif ai_info.get("error"):
                _emit_summary_line(f"  AI backend: misconfigured ({ai_info['error']}) — offline fallback available")
            else:
                _emit_summary_line("  AI backend: offline fallback (set GEMINI_API_KEY, OPENAI_API_KEY, or ANTHROPIC_API_KEY for LLM)")

    if result.command == "preflight":
        accts = data.get("accounts") or []
        if accts:
            need_summary_gap = False
            print("\nAccounts:")
            for a in accts:
                sz = format_bytes_human(int(a.get("estimated_bytes") or 0))
                f_cnt = len(a.get("source_folders") or [])
                print(
                    f"  - {a.get('from')} -> {a.get('to')}: "
                    f"{a.get('estimated_messages', 0)} msg(s) ({sz}), {f_cnt} folder(s)"
                )
        if data.get("routing_plan"):
            _emit_summary_line(f"  Routing plan: {data['routing_plan']}")
        if data.get("gmail_configuration_plan"):
            _emit_summary_line(f"  Gmail plan: {data['gmail_configuration_plan']}")
        if data.get("workspace_alias_plan"):
            _emit_summary_line(f"  Workspace alias plan: {data['workspace_alias_plan']}")

    if result.command == "import" and data.get("dry_run"):
        if isinstance(data.get("panel_preview"), dict):
            need_summary_gap = False
            _print_panel_preview(data["panel_preview"])
        accts = data.get("accounts") or []
        if accts:
            need_summary_gap = False
            print("\nStaged import preview:")
            for a in accts:
                exp_state = "complete" if a.get("export_complete") else "INCOMPLETE"
                excl_part = f", excluded={a['excluded_messages']}" if a.get("excluded_messages") else ""
                print(
                    f"  - {a.get('from')} -> {a.get('to')}: export={exp_state}, "
                    f"staged={a.get('staged_messages', 0)}, committed={a.get('already_committed', 0)}, "
                    f"pending={a.get('pending_recovery', 0)}{excl_part}, remaining={a.get('remaining_to_import', 0)}"
                )

    if result.command == "run":
        report = data.get("report") or {}
        for stage in report.get("stages") or []:
            sname = stage.get("stage")
            detail = stage.get("detail") or {}
            if sname == "preflight" and isinstance(detail, dict):
                sz = format_bytes_human(int(detail.get("total_estimated_bytes") or 0))
                _emit_summary_line(f"  Preflight: {detail.get('total_estimated_messages', 0)} msg(s) ({sz})")
            elif sname == "panel_preview" and isinstance(detail, dict):
                need_summary_gap = False
                _print_panel_preview(detail)
            elif sname == "export" and isinstance(detail, dict):
                tot = sum(int(a.get("total_messages") or 0) for a in (detail.get("accounts") or []))
                fail_cnt = int(detail.get("failed_count") or 0)
                fail_part = f" (failed on {fail_cnt} account(s))" if stage.get("status") != "completed" and fail_cnt else ""
                _emit_summary_line(f"  Exported: {tot} msg(s){fail_part}")
            elif sname == "import" and isinstance(detail, dict):
                accts = detail.get("accounts") or []
                app = sum(int(a.get("appended") or 0) for a in accts)
                reused = sum(int(a.get("reused_existing") or 0) for a in accts)
                skip = sum(int(a.get("skipped_committed") or 0) for a in accts)
                fail_cnt = int(detail.get("failed_count") or 0)
                fail_part = f" (failed on {fail_cnt} account(s))" if stage.get("status") != "completed" and fail_cnt else ""
                _emit_summary_line(f"  Imported: {app} appended, {reused} reused, {skip} already committed{fail_part}")
            elif sname == "validate" and isinstance(detail, dict):
                if stage.get("status") == "completed":
                    _emit_summary_line(f"  Validated: {detail.get('total_checked', 0)} msg(s) verified on target")
                else:
                    _emit_summary_line(
                        f"  Validate failed: {detail.get('issue_count', 0)} issue(s) across {detail.get('total_checked', 0)} checked msg(s)"
                    )

    if result.command == "status":
        plans = data.get("plans") or {}
        if plans:
            frozen = [k for k, v in plans.items() if v]
            _emit_summary_line(f"  Plans: {', '.join(frozen) if frozen else 'none'}")
        accts = data.get("accounts") or []
        if accts:
            print("\nAccounts:")
            for a in accts:
                exp_state = "complete" if a.get("export_complete") else "incomplete"
                exp_cnt = int(a.get("exported_messages", 0))
                exp_unit = "msg" if exp_cnt == 1 else "msgs"
                excl_cnt = int(a.get("excluded_messages") or 0)
                excl_part = f", excluded={excl_cnt}" if excl_cnt > 0 else ""
                val_ok = a.get("validation_ok")
                val_part = (
                    f", validated={'ok' if val_ok else 'FAILED'}"
                    if isinstance(val_ok, bool)
                    else ""
                )
                print(
                    f"  - {a['account']}: export={exp_state} ({exp_cnt} {exp_unit}), "
                    f"imported={a.get('imported_committed', 0)}, pending={a.get('import_pending', 0)}{excl_part}{val_part}"
                )

    if result.command == "ai.map" and result.ok:
        fmap = data.get("folder_map") or {}
        if fmap:
            print("\nSuggested folder_map:")
            for src, dst in fmap.items():
                print(f"  {src} -> {dst}")
        rsugg = data.get("routing_suggestions") or []
        if rsugg:
            print("\nRouting suggestions:")
            for item in rsugg:
                if isinstance(item, dict):
                    acct_tag = f"[{item['account']}] " if item.get("account") else ""
                    match = item.get("match") or {}
                    match_str = ", ".join(f"{k}={v}" for k, v in match.items()) if isinstance(match, dict) else str(match)
                    rec = item.get("recommended", "")
                    reason = item.get("reason", "")
                    print(f"  - {acct_tag}match({match_str}) -> {rec}" + (f" ({reason})" if reason else ""))
                else:
                    print(f"  - {item}")
        if not fmap and not rsugg:
            print("\nAll inspected folders are already covered by your current config (no extra folder_map or routing changes needed).")

    if result.command == "capabilities" and data:
        _emit_summary_line(f"  Version: {data.get('version')}")
        print(f"  Providers: {', '.join(data.get('providers') or [])}")
        print(f"  Panels: {', '.join(data.get('panels') or [])}")
        print(f"  Presets: {', '.join(data.get('presets') or [])}")
        print(f"  Commands: {', '.join(data.get('commands') or [])}")
        ai_info = data.get("ai_backend")
        if isinstance(ai_info, dict):
            if ai_info.get("configured"):
                print(f"  AI backend: {ai_info.get('provider')}:{ai_info.get('model')}")
            elif ai_info.get("error"):
                print(f"  AI backend: misconfigured ({ai_info['error']}) — offline fallback available")
            else:
                print("  AI backend: offline fallback (set GEMINI_API_KEY, OPENAI_API_KEY, or ANTHROPIC_API_KEY for LLM)")

    if data.get("notes"):
        print("\nNotes:")
        for note in data["notes"]:
            print(f"  * {note}")
    if "findings" in data and data["findings"]:
        print("\nFindings:")
        for f in data["findings"]:
            print(f"  - [{f['severity'].upper()}] {f['code']}: {f['summary']}")
            print(f"    -> {f['remediation']}")
            if f.get("command") and result.command != "ai.diagnose":
                print(f"    $ {f['command']}")
    if data.get("llm_analysis"):
        print(f"\nAI Analysis:\n  {data['llm_analysis']}")

    if envelope["next_steps"]:
        print("\nNext steps:")
        for step in envelope["next_steps"]:
            print(f"  $ {step['command']}   # {step['reason']}")

    return int(result.exit_code)

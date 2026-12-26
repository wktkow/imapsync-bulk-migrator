"""Single canonical secret redactor used across logs, reports, CLI output, and AI prompts."""

from __future__ import annotations

import re
from typing import Any

# Match full OR truncated PEM private key blocks across raw newlines or JSON/repr-escaped \n (including encrypted PEM headers)
_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r"(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
    r"|(?:(?:[\r\n]+|(?:\\r)?\\n)+[ \t]*(?:[A-Za-z-]+:[ \t]*[A-Za-z0-9,._+/=-]+|[A-Za-z0-9+/=]+)?)*)",
    flags=re.DOTALL,
)
# Match URL userinfo for http, https, imap, imaps (handles email usernames, empty usernames, and `@` in passwords)
_URL_USERINFO_RE = re.compile(r"((?:https?|imaps?)://[^/\s:]*:)([^/\s]+)(@[^/\s@]+)", flags=re.IGNORECASE)
# Match raw IMAP XOAUTH2 SASL payload and base64 AUTHENTICATE XOAUTH2 wire command
_XOAUTH2_RE = re.compile(r"(?i)(user=[^\x01\s]+\x01auth=Bearer\s+)[^\x01\s]+")
_AUTH_XOAUTH2_B64_RE = re.compile(r"(?i)(\bAUTHENTICATE\s+XOAUTH2\s+)[A-Za-z0-9+/=]{12,}")
# Match IMAP LOGIN wire commands (tagged `A001 LOGIN user pass`, uppercase wire tag `TAG LOGIN user pass`, OR LOGIN with quoted/email username, avoiding English prose)
_IMAP_LOGIN_RE = re.compile(
    r'((?:(?:^|[\s\'"])[A-Za-z][A-Za-z0-9]{1,8}[ \t]+)?\b(?i:LOGIN)[ \t]+(?:"(?:\\.|[^"\\\r\n])*"|[^\s\'"\r\n]*@[^\s\'"\r\n]+)[ \t]+)'
    r'(?:"(?:\\.|[^"\\\r\n])*(?:"|(?=\r|\n|$))|[^\s\r\n]+)'
    r'|((?:^|[\s\'"])[A-Za-z]{1,4}\d{1,6}[ \t]+(?i:LOGIN)[ \t]+[^\s\r\n]+[ \t]+)'
    r'(?:"(?:\\.|[^"\\\r\n])*(?:"|(?=\r|\n|$))|[^\s\r\n]+)'
    r'|((?:^|[\r\n])(?!(?:IMAP|SMTP|POP3?|AUTH|USER|PASS|HTTP|ERROR|FAIL)\b)[A-Z][A-Z0-9]{0,7}[ \t]+(?i:LOGIN)[ \t]+(?!(?i:failed|error|rejected|denied|timed)\b)[^\s\r\n]+[ \t]+)'
    r'(?:"(?:\\.|[^"\\\r\n])*(?:"|(?=\r|\n|$))|[^\s\r\n]+)'
)
# Match well-known bare API key / OAuth token prefixes echoed in provider error messages
_BARE_API_TOKEN_RE = re.compile(
    r"\b(?:"
    r"sk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|ya29\.[0-9A-Za-z._-]{16,}"
    r")\b"
)
# Match Authorization header value (including Basic/Bearer/cpanel; handles unclosed/truncated quotes and YAML '' escapes)
_AUTH_HEADER_RE = re.compile(
    r"(?i)([\"']?\bauthorization\b[\"']?\s*(?::|=|%3d)[ \t]*)"
    r"(?:\"(?:\\.|[^\"\\\r\n])*(?:\"|(?=\r|\n|$))|'(?:''|\\.|[^'\\\r\n])*(?:'|(?=\r|\n|$))|(?:bearer|basic|cpanel)[ \t]+[^\s,;\"']+|[^\s,;\"']+)"
)
_BEARER_RE = re.compile(r"(?i)(\bbearer\b(?:\s+|%20))(?!tokens?[.!?:;)\]}]*(?:$|[\s,;&\"']))[^\s,;&\"']+")
# Only match explicit Basic base64 credentials (case-insensitive 'basic', case-sensitive base64 lookahead while skipping plain CamelCase error identifiers like 'Basic AuthFailed')
_BASIC_B64_RE = re.compile(
    r"((?i:\bbasic)(?:\s+|%20))(?!(?:[A-Z][a-z]+){2,}\b)(?=(?:[A-Za-z0-9+/=%_-]*[0-9+/=]|.[A-Za-z0-9+/=%_-]*[A-Z]))[A-Za-z0-9+/=%_-]{8,}"
)
_CPANEL_AUTH_RE = re.compile(r"(?i)(\bcpanel\b(?:\s+|%20))[^\s,;\"']+:[^\s,;\"']+")
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:password|passwd|passwd2|token|access_token|api_key|key|secret|login_key)=)([^&#\s]+)"
)
_SECRET_KEY_ALT = (
    r"app[-_ ]?password|password|passwd|passwd2|pass|token|secret|private[-_ ]?key|"
    r"(?:access|refresh|auth|authorization|oauth|id|api|bearer)[-_ ]?token|"
    r"(?:source|target|panel|admin|gmail[-_ ]?api|target[-_ ]?gmail[-_ ]?api)[-_ ]?auth|auth|"
    r"client[-_ ]?secret|api[-_ ]?key|login[-_ ]?key|"
    r"(?<!\binvalid )(?<!\bmissing )(?<!\bexpired )(?<!\bbad )credential(?:s)?|xoauth2"
)
# Optional YAML tags/anchors (`!!str`, `&anchor`) before a scalar value
_YAML_NODE_PROPS = r"(?:(?:![^\s,}\]]*|&[^\s,}\]]+)[ \t]+)*"
# Match unquoted or YAML-tagged/anchored secrets inside YAML/JSON-like flow mappings (including unclosed/truncated flow mappings)
_YAML_FLOW_SECRET_RE = re.compile(
    rf"(?i)((?:\{{|,|\.\.\.)[ \t]*[\"']?\b(?:[A-Za-z0-9_-]*[-_])?(?:{_SECRET_KEY_ALT})\b[\"']?[ \t]*:[ \t]*)"
    r"(?!['\"]?(?:(?:password|app_password|xoauth2):)?(?:file|env):|"
    r"['\"]?\[REDACTED\]['\"]?(?:[\s,}\]]|$)|"
    r"(?:bearer|basic|cpanel)[ \t]+\[REDACTED\]|"
    r"expected\s+(?:one|\d+|at\s+least)\s+argument)"
    rf"{_YAML_NODE_PROPS}"
    r"(?:\"(?:\\.|[^\"\\\r\n])*(?:\"|(?=[ \t]*[,}\]\r\n]|$))|'(?:''|\\.|[^'\\\r\n])*(?:'|(?=[ \t]*[,}\]\r\n]|$))|[^'\"{}\[\],\r\n]+)(?=[ \t]*[,}\]\r\n]|$)"
)
# Match key=value or key: value assignments (including underscore/hyphen-prefixed keys like
# source_password=, source_auth:, OPENAI_API_KEY=, x-goog-api-key:, login_key:, xoauth2:, YAML tags/anchors, and unclosed quotes)
# while EXEMPTING compact/quoted file:/env: refs, flow mappings `{...}`, and already-redacted [REDACTED] placeholders!
_NAMED_SECRET_RE = re.compile(
    rf"(?i)([\"']?\b(?:[A-Za-z0-9_-]*[-_])?(?:{_SECRET_KEY_ALT})\b[\"']?\s*(?::|=|%3d)[ \t]*)"
    r"(?!['\"]?(?:(?:password|app_password|xoauth2):)?(?:file|env):|"
    r"['\"]?\[REDACTED\]['\"]?(?:[\s,;}\]]|$)|"
    r"(?:bearer|basic|cpanel)[ \t]+\[REDACTED\]|"
    r"\{|"
    r"expected\s+(?:one|\d+|at\s+least)\s+argument)"
    rf"{_YAML_NODE_PROPS}"
    r"(?:\"(?:\\.|[^\"\\\r\n])*(?:\"|(?=\r|\n|$))|'(?:''|\\.|[^'\\\r\n])*(?:'|(?=\r|\n|$))|\[[^\r\n\]]*(?:\]|(?=\r|\n|$))|(?:[A-Za-z0-9]{4}[ -]){3}[A-Za-z0-9]{4}\b|[^\s,;&\"'{}]+)"
)
# YAML plain unquoted scalar secret on its own mapping line (captures space-separated app passwords & passphrases to EOL)
_YAML_PLAIN_SECRET_LINE_RE = re.compile(
    rf"(?i)^([ \t]*(?:(?:\.\.\.[ \t]+)|(?:-[ \t]+))?)(?P<key>[\"']?(?:[A-Za-z0-9_-]*[-_])?(?:{_SECRET_KEY_ALT})[\"']?[ \t]*:[ \t]+)"
    r"(?P<val>[^\s'\"|>{}\[\r\n].*)$"
)
_ARGPARSE_HINT_RE = re.compile(r"(?i)^expected\s+(?:one|\d+|at\s+least)\s+argument")
# YAML block scalar (`password: |`, `password: !!str |`, `password: &pw >-`), empty value (`token:\n  scalar`), or inline multiline quote
_YAML_BLOCK_SECRET_HEADER_RE = re.compile(
    rf"(?i)^([ \t]*(?:(?:\.\.\.[ \t]+)|(?:-[ \t]+))?)(?P<key>[\"']?(?:[A-Za-z0-9_-]*[-_])?(?:{_SECRET_KEY_ALT})[\"']?[ \t]*:[ \t]*)"
    rf"{_YAML_NODE_PROPS}(?P<indicator>[|>][+-]?\d*[+-]?)[ \t]*(?:#.*)?$"
)
_YAML_EMPTY_SECRET_HEADER_RE = re.compile(
    rf"(?i)^([ \t]*(?:(?:\.\.\.[ \t]+)|(?:-[ \t]+))?)(?P<key>[\"']?(?:[A-Za-z0-9_-]*[-_])?(?:{_SECRET_KEY_ALT})[\"']?[ \t]*:)"
    r"(?:[ \t]+(?:![^\s,}\]]*|&[^\s,}\]]+))*[ \t]*(?:#.*)?$"
)
_YAML_INLINE_UNCLOSED_QUOTE_RE = re.compile(
    rf"(?i)^([ \t]*(?:(?:\.\.\.[ \t]+)|(?:-[ \t]+))?)(?P<key>[\"']?(?:[A-Za-z0-9_-]*[-_])?(?:{_SECRET_KEY_ALT})[\"']?[ \t]*:[ \t]*)"
    rf"{_YAML_NODE_PROPS}(?P<q>[\"'])(?P<rest>.*)$"
)
# Require symmetric quotes on YAML mapping keys so `"abc: secret"` is NEVER mistaken for a mapping!
_YAML_MAPPING_LINE_RE = re.compile(
    r"^[ \t]*(?:-[ \t]+)?(?:\"[A-Za-z0-9_.-]+\"|'[A-Za-z0-9_.-]+'|[A-Za-z0-9_.-]+)[ \t]*:(?:[ \t]|$)"
)

_SENSITIVE_KEY_TOKENS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "login_key",
    "authorization",
    "credential",
    "xoauth2",
)


def _line_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _has_closing_quote(rest: str, quote: str) -> bool:
    i = 0
    n = len(rest)
    while i < n:
        ch = rest[i]
        if quote == '"' and ch == "\\":
            i += 2
            continue
        if quote == "'" and ch == "'" and i + 1 < n and rest[i + 1] == "'":
            i += 2
            continue
        if ch == quote:
            return True
        i += 1
    return False


def _redact_multiline_yaml_secrets(text: str) -> str:
    """Redact YAML block scalars, next-line scalar secrets, multiline quoted secrets, and unquoted YAML secret scalars."""
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    idx = 0
    total = len(lines)
    while idx < total:
        raw_line = lines[idx]
        line_body = raw_line.rstrip("\r\n")
        eol = raw_line[len(line_body) :]

        m_block = _YAML_BLOCK_SECRET_HEADER_RE.match(line_body)
        if m_block:
            base_indent = _line_indent(line_body)
            out.append(f"{m_block.group(1)}{m_block.group('key')}[REDACTED]{eol}")
            idx += 1
            while idx < total:
                nxt_body = lines[idx].rstrip("\r\n")
                if not nxt_body.strip():
                    look = idx + 1
                    while look < total and not lines[look].strip():
                        look += 1
                    if look < total and _line_indent(lines[look]) > base_indent:
                        idx += 1
                        continue
                    break
                if _line_indent(nxt_body) > base_indent:
                    idx += 1
                    continue
                break
            continue

        m_empty = _YAML_EMPTY_SECRET_HEADER_RE.match(line_body)
        if m_empty:
            base_indent = _line_indent(line_body)
            out.append(raw_line)
            idx += 1
            # Look ahead past blank lines for the first non-blank indented child line
            first_idx = idx
            while first_idx < total and not lines[first_idx].strip():
                first_idx += 1
            if first_idx < total:
                nxt_body = lines[first_idx].rstrip("\r\n")
                nxt_stripped = nxt_body.strip()
                open_q: str | None = None
                if nxt_stripped and nxt_stripped[0] in {"'", '"'} and not _has_closing_quote(nxt_stripped[1:], nxt_stripped[0]):
                    open_q = nxt_stripped[0]
                if (
                    nxt_stripped
                    and _line_indent(nxt_body) > base_indent
                    and not _YAML_MAPPING_LINE_RE.match(nxt_body)
                    and (open_q is not None or not _is_safe_secret_ref(nxt_stripped.strip("'\"")))
                ):
                    nxt_indent = nxt_body[: _line_indent(nxt_body)]
                    nxt_eol = lines[first_idx][len(nxt_body) :]
                    out.append(f"{nxt_indent}[REDACTED]{nxt_eol}")
                    idx = first_idx + 1
                    while idx < total:
                        cont_body = lines[idx].rstrip("\r\n")
                        if not cont_body.strip():
                            look = idx + 1
                            while look < total and not lines[look].strip():
                                look += 1
                            if look < total and (
                                (open_q is not None and _line_indent(lines[look]) >= base_indent)
                                or (_line_indent(lines[look]) > base_indent and not _YAML_MAPPING_LINE_RE.match(lines[look]))
                            ):
                                idx += 1
                                continue
                            break
                        if open_q is not None:
                            if _line_indent(cont_body) < base_indent:
                                break
                            idx += 1
                            if _has_closing_quote(cont_body, open_q):
                                break
                            continue
                        if _line_indent(cont_body) > base_indent and not _YAML_MAPPING_LINE_RE.match(cont_body):
                            idx += 1
                            continue
                        break
            continue

        m_inline_q = _YAML_INLINE_UNCLOSED_QUOTE_RE.match(line_body)
        if m_inline_q:
            q = m_inline_q.group("q")
            rest = m_inline_q.group("rest")
            if not _has_closing_quote(rest, q):
                base_indent = _line_indent(line_body)
                out.append(f"{m_inline_q.group(1)}{m_inline_q.group('key')}[REDACTED]{eol}")
                idx += 1
                # Determine whether the multiline quoted scalar actually closes on a subsequent line
                has_later_close = False
                for probe in range(idx, total):
                    p_body = lines[probe].rstrip("\r\n")
                    if p_body.strip() and _line_indent(p_body) < base_indent:
                        break
                    if _has_closing_quote(p_body, q):
                        has_later_close = True
                        break
                while idx < total:
                    cont_body = lines[idx].rstrip("\r\n")
                    if not cont_body.strip():
                        look = idx + 1
                        while look < total and not lines[look].strip():
                            look += 1
                        if look < total and _line_indent(lines[look]) >= base_indent:
                            idx += 1
                            continue
                        break
                    cont_indent = _line_indent(cont_body)
                    if cont_indent < base_indent:
                        break
                    if not has_later_close and cont_indent <= base_indent and _YAML_MAPPING_LINE_RE.match(cont_body):
                        break
                    idx += 1
                    if _has_closing_quote(cont_body, q):
                        break
                continue

        m_plain = _YAML_PLAIN_SECRET_LINE_RE.match(line_body)
        if m_plain:
            val_stripped = m_plain.group("val").strip()
            if (
                val_stripped
                and val_stripped != "[REDACTED]"
                and not _is_safe_secret_ref(val_stripped)
                and not _ARGPARSE_HINT_RE.match(val_stripped)
            ):
                base_indent = _line_indent(line_body)
                out.append(f"{m_plain.group(1)}{m_plain.group('key')}[REDACTED]{eol}")
                idx += 1
                while idx < total:
                    cont_body = lines[idx].rstrip("\r\n")
                    if not cont_body.strip():
                        look = idx + 1
                        while look < total and not lines[look].strip():
                            look += 1
                        if (
                            look < total
                            and _line_indent(lines[look]) > base_indent
                            and not _YAML_MAPPING_LINE_RE.match(lines[look])
                        ):
                            idx += 1
                            continue
                        break
                    if _line_indent(cont_body) > base_indent and not _YAML_MAPPING_LINE_RE.match(cont_body):
                        idx += 1
                        continue
                    break
                continue

        out.append(raw_line)
        idx += 1
    return "".join(out)


def redact_text(value: str) -> str:
    """Scrub all known credential formats (plain, quoted, unclosed quotes, multiline PEM/YAML, URL-encoded) without mangling file:/env: refs."""
    if not value:
        return value
    text = _PEM_KEY_RE.sub("[REDACTED PRIVATE KEY]", value)
    text = _redact_multiline_yaml_secrets(text)
    text = _URL_USERINFO_RE.sub(r"\1[REDACTED]\3", text)
    text = _XOAUTH2_RE.sub(r"\1[REDACTED]", text)
    text = _AUTH_XOAUTH2_B64_RE.sub(r"\1[REDACTED]", text)
    text = _IMAP_LOGIN_RE.sub(lambda m: f"{m.group(1) or m.group(2) or m.group(3)}[REDACTED]", text)
    text = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", text)
    text = _BEARER_RE.sub(r"\1[REDACTED]", text)
    text = _BASIC_B64_RE.sub(r"\1[REDACTED]", text)
    text = _CPANEL_AUTH_RE.sub(r"\1[REDACTED]", text)
    text = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", text)
    text = _YAML_FLOW_SECRET_RE.sub(r"\1[REDACTED]", text)
    text = _NAMED_SECRET_RE.sub(r"\1[REDACTED]", text)
    text = _BARE_API_TOKEN_RE.sub("[REDACTED]", text)
    return text


def sanitize_log_text(value: str) -> str:
    """Redact secrets and strip ALL control characters (including CR/LF) to prevent log injection."""
    redacted = redact_text(value)
    return re.sub(r"[\x00-\x1f\x7f]", " ", redacted)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower().replace("-", "_")
    if lowered.endswith(("_file", "_path", "_env", "_var", "_method", "_type", "_count", "_refs")):
        return False
    if lowered in {"pass", "auth"} or lowered.endswith(("_pass", "_auth")):
        return True
    return any(tok in lowered for tok in _SENSITIVE_KEY_TOKENS)


def _is_safe_secret_ref(value: str) -> bool:
    stripped = value.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in stripped):
        return False
    return bool(
        re.match(r"^(?:(?:password|app_password|xoauth2):)?file:\S.*$", stripped)
        or re.match(r"^(?:(?:password|app_password|xoauth2):)?env:\S+$", stripped)
    )


def _redact_sensitive_value(val: Any) -> Any:
    if isinstance(val, str):
        if not val or _is_safe_secret_ref(val) or val == "[REDACTED]":
            return val
        return "[REDACTED]"
    if isinstance(val, (list, tuple)):
        return [_redact_sensitive_value(item) for item in val]
    if isinstance(val, dict):
        return redact_structure(val)
    if val is None or isinstance(val, bool):
        return val
    return "[REDACTED]"


def redact_structure(obj: Any) -> Any:
    """Recursively redact secrets from JSON-serializable structures while preserving safe `file:`/`env:` references."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_structure(item) for item in obj]
    if isinstance(obj, tuple):
        return [redact_structure(item) for item in obj]
    if isinstance(obj, dict):
        result: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if _is_sensitive_key(key_str):
                result[key_str] = _redact_sensitive_value(v)
            else:
                result[key_str] = redact_structure(v)
        return result
    return obj

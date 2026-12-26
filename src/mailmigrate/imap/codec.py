"""RFC 3501 / Gmail IMAP codecs and response parsers.

Fixes verified v1 defects:
- No reliance on undocumented imaplib.MapCRLF / imaplib.CRLF.
- Paren-aware FLAGS parser handles multiple spaces (`FLAGS  (\\Seen)`).
- Gmail literal labels decoded as UTF-8 instead of ASCII-dropping non-ASCII characters.
- Control characters in Message-ID headers sanitized cleanly; non-ASCII search detection supported.
- Batched UID FETCH parser supports multi-message responses (`UID FETCH 1:200 ...`).
"""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import re
from datetime import datetime, timedelta, timezone
from email.parser import BytesHeaderParser
from email.policy import default as default_policy
from typing import Any

IMAP_UID_MAX = 0xFFFFFFFF
UINT64_MAX = (1 << 64) - 1

_UID_TOKEN_RE = re.compile(r"[1-9][0-9]*")
_GMAIL_MSGID_RE = re.compile(r"[1-9][0-9]{0,19}")
_IMAP_ATOM_SPECIALS = set('(){ %*"\\[]')
_CRLF_NORMALIZE_RE = re.compile(rb"\r\n|\r|\n")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

_MONTHS: dict[str, int] = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}
_MONTH_NAMES = ("", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

_INTERNALDATE_RE = re.compile(
    r"^\s*(?P<day>[ 0-3]?\d)-(?P<mon>[A-Za-z]{3})-(?P<year>\d{4})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+"
    r"(?P<sign>[+-])(?P<tz_hour>\d{2})(?P<tz_min>\d{2})\s*$"
)
_UID_FIELD_RE = re.compile(r"\bUID\s+([1-9][0-9]*)\b", flags=re.IGNORECASE)
_SIZE_FIELD_RE = re.compile(r"\bRFC822\.SIZE\s+([0-9]+)\b", flags=re.IGNORECASE)
_GMAIL_MSGID_FIELD_RE = re.compile(r"\bX-GM-MSGID\s+([1-9][0-9]*)\b", flags=re.IGNORECASE)
_GMAIL_THRID_FIELD_RE = re.compile(r"\bX-GM-THRID\s+([1-9][0-9]*)\b", flags=re.IGNORECASE)
_INTERNALDATE_FIELD_RE = re.compile(r'\bINTERNALDATE\s+"([^"]+)"', flags=re.IGNORECASE)
_UIDVALIDITY_RE = re.compile(rb"UIDVALIDITY\s+([1-9][0-9]*)", flags=re.IGNORECASE)


@dataclasses.dataclass(frozen=True)
class MailboxInfo:
    name: str
    delimiter: str
    attributes: tuple[str, ...]

    @property
    def is_noselect(self) -> bool:
        return any(a.casefold() == "\\noselect" for a in self.attributes)


@dataclasses.dataclass(frozen=True)
class ParsedFetch:
    uid: int | None
    rfc822_size: int | None = None
    flags: tuple[str, ...] = ()
    internaldate: str = ""
    gmail_msgid: str | None = None
    gmail_thrid: str | None = None
    gmail_labels: tuple[str, ...] = ()
    message_bytes: bytes | None = None


def imap_wire_bytes(data: bytes) -> bytes:
    """Normalize line endings to CRLF matching RFC 3501 IMAP APPEND wire bytes."""
    return _CRLF_NORMALIZE_RE.sub(b"\r\n", data)


def encode_imap_utf7(value: str) -> str:
    """Encode a mailbox name using RFC 3501 modified UTF-7."""
    result: list[str] = []
    pending: list[str] = []

    def flush() -> None:
        if not pending:
            return
        raw = "".join(pending).encode("utf-16-be")
        b64 = base64.b64encode(raw).decode("ascii").rstrip("=").replace("/", ",")
        result.append(f"&{b64}-")
        pending.clear()

    for ch in value:
        cp = ord(ch)
        if 0x20 <= cp <= 0x7E and ch != "&":
            flush()
            result.append(ch)
        elif ch == "&":
            flush()
            result.append("&-")
        else:
            pending.append(ch)
    flush()
    return "".join(result)


def decode_imap_utf7(value: str) -> str:
    """Decode an IMAP modified UTF-7 mailbox name."""
    result: list[str] = []
    idx = 0
    while idx < len(value):
        if value[idx] != "&":
            result.append(value[idx])
            idx += 1
            continue
        end = value.find("-", idx + 1)
        if end < 0:
            result.append("&")
            idx += 1
            continue
        token = value[idx + 1 : end]
        if token == "":
            result.append("&")
        elif "/" in token:
            result.append(f"&{token}-")
        else:
            padded = token.replace(",", "/")
            padded += "=" * ((4 - len(padded) % 4) % 4)
            try:
                result.append(base64.b64decode(padded, validate=True).decode("utf-16-be"))
            except Exception:
                result.append(f"&{token}-")
        idx = end + 1
    return "".join(result)


def quote_mailbox_name(mailbox: str) -> str:
    """Encode mailbox name as IMAP modified UTF-7 and quote it safely."""
    encoded = encode_imap_utf7(mailbox)
    escaped = encoded.replace("\\", "\\\\").replace('"', r"\"")
    return f'"{escaped}"'


def quote_imap_search_value(value: str) -> str | None:
    """Return an ASCII-safe IMAP SEARCH string, or None if non-ASCII/control chars require fallback."""
    if not value or _CONTROL_CHAR_RE.search(value):
        return None
    try:
        value.encode("ascii")
    except UnicodeEncodeError:
        return None
    if not any(ch in _IMAP_ATOM_SPECIALS for ch in value):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', r"\"")
    return f'"{escaped}"'


def extract_message_id_header(data: bytes) -> str:
    """Extract and sanitize Message-ID header (strips control characters so binding never crashes)."""
    with contextlib.suppress(Exception):
        msg = BytesHeaderParser(policy=default_policy).parsebytes(data)
        raw = str(msg.get("Message-ID") or msg.get("Message-Id") or "")
        cleaned = _CONTROL_CHAR_RE.sub("", raw).strip()
        return cleaned
    return ""


def parse_uid_token(token: object, *, label: str = "UID") -> int:
    try:
        text = token.decode("ascii") if isinstance(token, (bytes, bytearray)) else str(token)
    except UnicodeDecodeError as exc:
        raise ValueError(f"Invalid {label}: {token!r}") from exc
    if not _UID_TOKEN_RE.fullmatch(text):
        raise ValueError(f"Invalid {label}: {token!r}")
    uid = int(text)
    if uid > IMAP_UID_MAX:
        raise ValueError(f"{label} out of uint32 range: {token!r}")
    return uid


def parse_uid_search_data(data: Any, *, label: str = "UID SEARCH") -> list[int]:
    if not data:
        return []
    items = [data] if isinstance(data, (bytes, bytearray, str)) else list(data)
    uids: set[int] = set()
    for raw in items:
        if not raw:
            continue
        if isinstance(raw, (bytes, bytearray, str)):
            for tok in raw.split():
                uids.add(parse_uid_token(tok, label=label))
    return sorted(uids)


def parse_uidvalidity(imap_obj: Any) -> str:
    """Extract UIDVALIDITY from imaplib untagged responses after SELECT."""
    untagged = getattr(imap_obj, "untagged_responses", None)
    if isinstance(untagged, dict):
        for key in ("UIDVALIDITY", "OK"):
            entries = untagged.get(key) or []
            for entry in entries:
                raw = entry if isinstance(entry, bytes) else str(entry).encode("ascii", errors="ignore")
                if key == "UIDVALIDITY":
                    tok = raw.strip().decode("ascii", errors="ignore")
                    if _UID_TOKEN_RE.fullmatch(tok) and int(tok) <= IMAP_UID_MAX:
                        return tok
                match = _UIDVALIDITY_RE.search(raw)
                if match:
                    tok = match.group(1).decode("ascii")
                    if int(tok) <= IMAP_UID_MAX:
                        return tok
    return ""


def is_valid_gmail_msgid(value: object) -> bool:
    """Canonical positive unsigned 64-bit decimal ASCII string check."""
    if type(value) is not str:
        return False
    if not _GMAIL_MSGID_RE.fullmatch(value):
        return False
    return 1 <= int(value) <= UINT64_MAX


def normalize_internaldate(value: object) -> str:
    if not isinstance(value, str):
        return ""
    stripped = value.strip()
    if len(stripped) >= 2 and stripped.startswith('"') and stripped.endswith('"'):
        return stripped[1:-1].strip()
    return stripped


def parse_internaldate_utc(value: object) -> datetime | None:
    """Locale-independent RFC 3501 INTERNALDATE parser returning UTC datetime."""
    norm = normalize_internaldate(value)
    if not norm:
        return None
    m = _INTERNALDATE_RE.fullmatch(norm)
    if not m:
        return None
    month = _MONTHS.get(m.group("mon").lower())
    if month is None:
        return None
    tz_h = int(m.group("tz_hour"))
    tz_m = int(m.group("tz_min"))
    if tz_h > 23 or tz_m > 59:
        return None
    offset = timedelta(hours=tz_h, minutes=tz_m)
    if m.group("sign") == "-":
        offset = -offset
    try:
        dt = datetime(
            int(m.group("year")),
            month,
            int(m.group("day").strip()),
            int(m.group("hour")),
            int(m.group("minute")),
            int(m.group("second")),
            tzinfo=timezone(offset),
        )
    except ValueError:
        return None
    return dt.astimezone(timezone.utc)


def internaldates_equal(a: object, b: object) -> bool:
    """Compare two INTERNALDATE values in UTC. If either is empty, returns False."""
    dt_a = parse_internaldate_utc(a)
    dt_b = parse_internaldate_utc(b)
    if dt_a is None or dt_b is None:
        return False
    return dt_a == dt_b


def internaldate_for_append(value: object) -> str:
    """Format an INTERNALDATE for imaplib.IMAP4.append (uses current UTC time if missing/invalid)."""
    dt = parse_internaldate_utc(value)
    if dt is None:
        dt = datetime.now(timezone.utc)
    day_str = f"{dt.day:2d}"
    mon_str = _MONTH_NAMES[dt.month]
    return f'"{day_str}-{mon_str}-{dt.year:04d} {dt.hour:02d}:{dt.minute:02d}:{dt.second:02d} +0000"'


def _read_imap_token(text: str, start: int) -> tuple[str | None, int]:
    idx = start
    n = len(text)
    while idx < n and text[idx].isspace():
        idx += 1
    if idx >= n:
        return None, idx
    if text[idx] == '"':
        idx += 1
        chars: list[str] = []
        escaped = False
        while idx < n:
            ch = text[idx]
            idx += 1
            if escaped:
                if ch in {'"', "\\"}:
                    chars.append(ch)
                else:
                    chars.append("\\")
                    chars.append(ch)
                escaped = False
                continue
            if ch == "\\":
                escaped = True
                continue
            if ch == '"':
                return "".join(chars), idx
            chars.append(ch)
        return None, idx
    end = idx
    while end < n and not text[end].isspace() and text[end] not in "()":
        end += 1
    if end == idx:
        return None, idx + 1
    return text[idx:end], end


def _extract_paren_block(text: str, keyword: str) -> str | None:
    """Find `<KEYWORD> (...)` tolerating arbitrary whitespace & quoted strings inside parens."""
    pattern = re.compile(rf"\b{re.escape(keyword)}\s*\(", flags=re.IGNORECASE)
    m = pattern.search(text)
    if not m:
        return None
    idx = m.end()
    depth = 1
    in_quotes = False
    escaped = False
    start = idx
    while idx < len(text) and depth > 0:
        ch = text[idx]
        if in_quotes:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quotes = False
        else:
            if ch == '"':
                in_quotes = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return text[start:idx]
        idx += 1
    return None


def parse_flags_tokens(text: str) -> tuple[str, ...]:
    """Parse IMAP FLAGS (...) block into clean flag tokens (tolerates multi-space)."""
    block = _extract_paren_block(text, "FLAGS")
    if block is None:
        return ()
    return tuple(tok for tok in block.split() if tok)


def parse_gmail_labels_tokens(text: str) -> tuple[str, ...]:
    """Parse Gmail X-GM-LABELS (...) block into decoded label names."""
    block = _extract_paren_block(text, "X-GM-LABELS")
    if block is None:
        return ()
    labels: list[str] = []
    idx = 0
    while idx < len(block):
        prev_idx = idx
        tok, idx = _read_imap_token(block, idx)
        if idx <= prev_idx:
            idx = prev_idx + 1
        if tok is None:
            continue
        if tok:
            labels.append(decode_imap_utf7(tok))
    return tuple(labels)


def parse_list_line(raw: bytes | tuple[bytes, bytes]) -> MailboxInfo | None:
    """Parse an IMAP LIST response line (supports quoted, unquoted, and literal names)."""
    literal_name: str | None = None
    if isinstance(raw, tuple):
        head = raw[0].decode("utf-8", errors="replace").strip()
        if len(raw) > 1 and isinstance(raw[1], (bytes, bytearray)):
            literal_name = decode_imap_utf7(bytes(raw[1]).decode("utf-8", errors="replace"))
    else:
        head = raw.decode("utf-8", errors="replace").strip()

    if not head.startswith("("):
        return None
    attrs_end = head.find(")")
    if attrs_end < 0:
        return None
    attrs = tuple(tok for tok in head[1:attrs_end].split() if tok)
    delim_tok, pos = _read_imap_token(head, attrs_end + 1)
    if delim_tok is None:
        return None
    delimiter = "" if delim_tok.upper() == "NIL" else delim_tok
    if literal_name is not None:
        name = literal_name
    else:
        rest = head[pos:].strip()
        if not rest:
            return None
        if rest.startswith('"'):
            parsed_name, _ = _read_imap_token(rest, 0)
            if parsed_name is None:
                return None
            name = decode_imap_utf7(parsed_name)
        else:
            name = decode_imap_utf7(rest)
    return MailboxInfo(name=name, delimiter=delimiter, attributes=attrs)


def _strip_paren_keyword(meta_text: str, keyword: str) -> str:
    block = _extract_paren_block(meta_text, keyword)
    if block is None:
        return meta_text
    pattern = re.compile(rf"\b{re.escape(keyword)}\s*\(", flags=re.IGNORECASE)
    m = pattern.search(meta_text)
    if not m:
        return meta_text
    end_idx = m.end() + len(block) + 1
    return meta_text[: m.start()] + " " + meta_text[end_idx:]


def _parse_single_fetch_chunks(meta_chunks: list[str], body: bytes | None, literal_labels: list[str]) -> ParsedFetch:
    full_meta = " ".join(meta_chunks)
    labels = list(parse_gmail_labels_tokens(full_meta))
    for lbl in literal_labels:
        decoded = decode_imap_utf7(lbl)
        if decoded and decoded not in labels:
            labels.append(decoded)
    without_labels = _strip_paren_keyword(full_meta, "X-GM-LABELS")
    flags = parse_flags_tokens(without_labels)
    safe_meta = _strip_paren_keyword(without_labels, "FLAGS")

    uid_m = _UID_FIELD_RE.search(safe_meta)
    uid = parse_uid_token(uid_m.group(1), label="FETCH UID") if uid_m else None

    size_m = _SIZE_FIELD_RE.search(safe_meta)
    rfc822_size = int(size_m.group(1)) if size_m else None

    date_m = _INTERNALDATE_FIELD_RE.search(safe_meta)
    internaldate = normalize_internaldate(date_m.group(1)) if date_m else ""

    gm_id_m = _GMAIL_MSGID_FIELD_RE.search(safe_meta)
    gmail_msgid = gm_id_m.group(1) if (gm_id_m and is_valid_gmail_msgid(gm_id_m.group(1))) else None

    gm_thr_m = _GMAIL_THRID_FIELD_RE.search(safe_meta)
    gmail_thrid = gm_thr_m.group(1) if gm_thr_m else None

    if body is None and _EMPTY_BODY_QUOTED_RE.search(safe_meta):
        body = b""

    return ParsedFetch(
        uid=uid,
        rfc822_size=rfc822_size,
        flags=flags,
        internaldate=internaldate,
        gmail_msgid=gmail_msgid,
        gmail_thrid=gmail_thrid,
        gmail_labels=tuple(labels),
        message_bytes=body,
    )


_TRAILING_LITERAL_RE = re.compile(r"\{[0-9]+\+?\}\s*$")
_BODY_LITERAL_TAIL_RE = re.compile(
    r"(?:^|[\s(])(?:BODY(?:\.PEEK)?\[[^\]]*\](?:<\d+>)?|RFC822)\s*$",
    flags=re.IGNORECASE,
)
_EMPTY_BODY_QUOTED_RE = re.compile(
    r'(?:^|[\s(])(?:BODY(?:\.PEEK)?\[[^\]]*\](?:<\d+>)?|RFC822)\s+""(?=$|[\s)])',
    flags=re.IGNORECASE,
)
_INTERNALDATE_LITERAL_TAIL_RE = re.compile(
    r"(?:^|[\s(])INTERNALDATE\s*$",
    flags=re.IGNORECASE,
)


def _scan_fetch_depths(chunk: str, outer_depth: int, gm_labels_depth: int) -> tuple[int, int]:
    """Update outer FETCH paren depth and X-GM-LABELS (...) paren depth across a chunk."""
    idx = 0
    n = len(chunk)
    in_quotes = False
    escaped = False
    upper = chunk.upper()
    while idx < n:
        ch = chunk[idx]
        if in_quotes:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quotes = False
            idx += 1
            continue
        if ch == '"':
            in_quotes = True
            idx += 1
            continue
        if (
            gm_labels_depth == 0
            and upper.startswith("X-GM-LABELS", idx)
            and (idx == 0 or chunk[idx - 1] in " \t(")
        ):
            look = idx + len("X-GM-LABELS")
            while look < n and chunk[look].isspace():
                look += 1
            if look < n and chunk[look] == "(":
                outer_depth += 1
                gm_labels_depth = 1
                idx = look + 1
                continue
        if ch == "(":
            outer_depth += 1
            if gm_labels_depth > 0:
                gm_labels_depth += 1
        elif ch == ")":
            if outer_depth > 0:
                outer_depth -= 1
            if gm_labels_depth > 0:
                gm_labels_depth -= 1
        idx += 1
    return outer_depth, gm_labels_depth


def _merge_parsed_fetch(existing: ParsedFetch, incoming: ParsedFetch) -> ParsedFetch:
    """Coalesce split or interleaved RFC 3501 FETCH responses sharing the same UID."""
    merged_flags = list(existing.flags)
    seen_flags = {f.upper() for f in merged_flags}
    for fl in incoming.flags:
        if fl.upper() not in seen_flags:
            seen_flags.add(fl.upper())
            merged_flags.append(fl)
    merged_labels = list(existing.gmail_labels)
    seen_labels = set(merged_labels)
    for lbl in incoming.gmail_labels:
        if lbl not in seen_labels:
            seen_labels.add(lbl)
            merged_labels.append(lbl)
    return ParsedFetch(
        uid=existing.uid if existing.uid is not None else incoming.uid,
        rfc822_size=existing.rfc822_size if existing.rfc822_size is not None else incoming.rfc822_size,
        flags=tuple(merged_flags),
        internaldate=existing.internaldate or incoming.internaldate,
        gmail_msgid=existing.gmail_msgid or incoming.gmail_msgid,
        gmail_thrid=existing.gmail_thrid or incoming.gmail_thrid,
        gmail_labels=tuple(merged_labels),
        message_bytes=incoming.message_bytes if incoming.message_bytes is not None else existing.message_bytes,
    )


def parse_batch_fetch_responses(data: list[Any]) -> list[ParsedFetch]:
    """Parse one or more FETCH responses returned by imaplib (`UID FETCH 1:200 ...`)."""
    results: list[ParsedFetch] = []
    uid_index: dict[int, int] = {}
    cur_meta: list[str] = []
    cur_body: bytes | None = None
    cur_lit_labels: list[str] = []
    outer_depth = 0
    gm_labels_depth = 0

    def flush() -> None:
        nonlocal cur_meta, cur_body, cur_lit_labels, outer_depth, gm_labels_depth
        if cur_meta or cur_body is not None:
            parsed = _parse_single_fetch_chunks(cur_meta, cur_body, cur_lit_labels)
            if parsed.uid is not None or parsed.message_bytes is not None or parsed.rfc822_size is not None:
                if parsed.uid is not None and parsed.uid in uid_index:
                    pos = uid_index[parsed.uid]
                    results[pos] = _merge_parsed_fetch(results[pos], parsed)
                else:
                    if parsed.uid is not None:
                        uid_index[parsed.uid] = len(results)
                    results.append(parsed)
        cur_meta = []
        cur_body = None
        cur_lit_labels = []
        outer_depth = 0
        gm_labels_depth = 0

    fetch_start_re = re.compile(r"^\s*\d+\s+\(", flags=re.ASCII)
    for item in data or []:
        if isinstance(item, tuple) and len(item) >= 2:
            head_raw = item[0]
            lit_raw = item[1]
            head = head_raw.decode("utf-8", errors="replace") if isinstance(head_raw, (bytes, bytearray)) else str(head_raw)
            lit = bytes(lit_raw) if isinstance(lit_raw, (bytes, bytearray)) else str(lit_raw).encode("utf-8")
            # New FETCH item starts if head begins with `<seq> (` and we already have buffered data
            if fetch_start_re.match(head) and (cur_meta or cur_body is not None):
                flush()
            head_no_lit = _TRAILING_LITERAL_RE.sub("", head)
            outer_depth, gm_labels_depth = _scan_fetch_depths(head_no_lit, outer_depth, gm_labels_depth)
            cur_meta.append(head_no_lit)
            if gm_labels_depth > 0:
                cur_lit_labels.append(lit.decode("utf-8", errors="replace"))
            elif _BODY_LITERAL_TAIL_RE.search(head_no_lit):
                cur_body = lit
            elif _INTERNALDATE_LITERAL_TAIL_RE.search(head_no_lit):
                decoded = lit.decode("utf-8", errors="replace").replace("\\", "\\\\").replace('"', r"\"")
                cur_meta.append(f'"{decoded}"')
            elif cur_body is None:
                cur_body = lit
        elif isinstance(item, (bytes, bytearray)):
            text = bytes(item).decode("utf-8", errors="replace").strip()
            if not text:
                continue
            if fetch_start_re.match(text) and (cur_meta or cur_body is not None):
                flush()
            outer_depth, gm_labels_depth = _scan_fetch_depths(text, outer_depth, gm_labels_depth)
            cur_meta.append(text)
            if outer_depth == 0:
                flush()
    flush()
    return results


def parse_fetch_response(data: list[Any], *, expected_uid: int | None = None) -> ParsedFetch:
    """Parse a single-UID FETCH response and verify expected_uid if supplied."""
    parsed_list = parse_batch_fetch_responses(data)
    if expected_uid is not None:
        for item in parsed_list:
            if item.uid == expected_uid:
                return item
        if len(parsed_list) == 1 and parsed_list[0].uid is None:
            return dataclasses.replace(parsed_list[0], uid=expected_uid)
        raise ValueError(f"FETCH response did not contain expected UID {expected_uid}")
    if not parsed_list:
        raise ValueError("Empty or unparseable IMAP FETCH response")
    return parsed_list[0]

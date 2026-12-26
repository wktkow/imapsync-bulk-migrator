"""Single canonical email, domain/IDNA, path-sanitization, and URL validator."""

from __future__ import annotations

import ipaddress
import os
import re
import urllib.parse

import idna

from mailmigrate.errors import ConfigError, ErrorCode

SANITIZE_PATTERN = re.compile(r"[^A-Za-z0-9_.@+-]+")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_WORKSPACE_ALIAS_LOCAL_RE = re.compile(r"^[a-z0-9._'-]+$", flags=re.ASCII)
_WORKSPACE_RESERVED_LOCALS = frozenset({"abuse", "postmaster"})
_ICLOUD_DOMAINS = frozenset({"icloud.com", "me.com", "mac.com"})
_GMAIL_DOMAINS = frozenset({"gmail.com", "googlemail.com"})


def canonical_hostname(host: str, *, context: str = "host") -> str:
    """Normalize an IMAP/API hostname using lowercase IDNA UTS-46 or canonical IP."""
    raw = host.strip().rstrip(".")
    if not raw or _CONTROL_CHAR_RE.search(raw) or any(ch.isspace() for ch in raw):
        raise ConfigError(f"{context} must be a valid hostname or IP address", path=context)
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        pass
    try:
        encoded = idna.encode(raw, uts46=True, transitional=False, std3_rules=True).decode("ascii").lower()
    except (idna.IDNAError, UnicodeError, ValueError) as exc:
        raise ConfigError(f"{context} is not a valid hostname: {host!r}", path=context) from exc
    if not encoded or len(encoded) > 253:
        raise ConfigError(f"{context} is not a valid hostname: {host!r}", path=context)
    return encoded


def canonical_email(value: object, *, context: str = "email") -> str:
    """Validate and canonicalize an ASCII-local email address with IDNA domain."""
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{context} must be a non-empty email address", path=context)
    if _CONTROL_CHAR_RE.search(value):
        raise ConfigError(f"{context} contains invalid control characters", path=context)
    address = value.strip()
    if address.count("@") != 1 or any(ch.isspace() for ch in address):
        raise ConfigError(f"{context} must be a valid email address: {value!r}", path=context)
    local, domain = address.split("@", 1)
    if (
        not local
        or len(local) > 64
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
        or not domain
    ):
        raise ConfigError(f"{context} must be a valid email address: {value!r}", path=context)
    try:
        ascii_domain = (
            idna.encode(domain, uts46=True, transitional=False, std3_rules=True).decode("ascii").casefold()
        )
    except (idna.IDNAError, UnicodeError, ValueError) as exc:
        raise ConfigError(f"{context} has an invalid domain: {value!r}", path=context) from exc
    if len(ascii_domain) > 253 or "." not in ascii_domain:
        raise ConfigError(f"{context} has an invalid domain: {value!r}", path=context)
    for label in ascii_domain.split("."):
        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(ch.isalnum() or ch == "-" for ch in label)
        ):
            raise ConfigError(f"{context} has an invalid domain: {value!r}", path=context)
    canonical = f"{local.casefold()}@{ascii_domain}"
    try:
        octets = canonical.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ConfigError(f"{context} local part must contain only ASCII characters", path=context) from exc
    if len(octets) > 254:
        raise ConfigError(f"{context} exceeds 254 ASCII bytes", path=context)
    return canonical


def canonical_workspace_alias(value: object, *, context: str = "alias") -> str:
    """Validate and canonicalize a Google Workspace user alias address."""
    address = canonical_email(value, context=context)
    local = address.rsplit("@", 1)[0]
    if _WORKSPACE_ALIAS_LOCAL_RE.fullmatch(local) is None:
        raise ConfigError(
            f"{context} local part may contain only ASCII letters, digits, '.', '-', '_', and \"'\"",
            path=context,
        )
    if local in _WORKSPACE_RESERVED_LOCALS:
        raise ConfigError(
            f"{context} uses reserved Workspace alias local part {local!r}",
            path=context,
        )
    return address


def provider_identity(provider: str, username: str) -> str:
    """Normalize a mailbox/login identity according to provider equivalence rules.

    - Gmail: case-insensitive; dotted gmail.com / googlemail.com variants unify.
    - iCloud: case-insensitive; local part matches @icloud.com / @me.com / @mac.com.
    - Generic IMAP: case-folded consistently.
    """
    cleaned = username.strip()
    prov = provider.strip().lower()
    if prov == "gmail":
        lowered = cleaned.lower()
        local, sep, domain = lowered.partition("@")
        if sep and domain in _GMAIL_DOMAINS:
            return f"{local.replace('.', '')}@gmail.com"
        return lowered
    if prov == "icloud":
        lowered = cleaned.lower()
        local, sep, domain = lowered.partition("@")
        if sep and domain in _ICLOUD_DOMAINS:
            return local
        return lowered
    return cleaned.casefold()


def sanitize_for_path(name: str) -> str:
    """Convert an email or folder name into a safe single path segment."""
    cleaned = name.strip().replace(os.sep, "_").replace("/", "_")
    cleaned = SANITIZE_PATTERN.sub("_", cleaned)
    if len(cleaned) > 200:
        cleaned = cleaned[:200]
    if cleaned in {"", ".", ".."}:
        return "_"
    return cleaned


def sanitized_path_key(name: str) -> str:
    return sanitize_for_path(name).casefold()


def canonical_imap_mailbox_name(name: str) -> str:
    return "INBOX" if name.upper() == "INBOX" else name


def canonical_mailbox_path_key(name: str) -> str:
    return sanitize_for_path(canonical_imap_mailbox_name(name))


def reject_sanitized_path_collisions(values: list[str], *, context: str) -> None:
    """Fail closed when two distinct identifiers collapse on case-insensitive filesystems."""
    seen: dict[str, tuple[str, str]] = {}
    for value in values:
        path_name = sanitize_for_path(value)
        key = path_name.casefold()
        previous = seen.get(key)
        if previous is not None and previous[0] != value:
            raise ConfigError(
                f"{context} path collision after sanitizing: {previous[0]!r} and {value!r} "
                f"both map to {path_name!r} on case-insensitive filesystems",
                path=context,
            )
        seen[key] = (value, path_name)


def validate_panel_username(value: str, *, label: str = "panel username") -> str:
    """Reject empty/whitespace-only panel usernames and CR/LF/NUL/control characters."""
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(
            f"{label} cannot be empty or whitespace",
            code=ErrorCode.INVALID_ARGS,
            fix_hint=f"Provide a valid {label}.",
        )
    if _CONTROL_CHAR_RE.search(value):
        raise ConfigError(
            f"{label} contains invalid control characters",
            code=ErrorCode.INVALID_ARGS,
            fix_hint=f"Remove control characters (CR/LF/NUL) from {label}.",
        )
    return value.strip()


def validate_panel_base_url(value: str, *, label: str) -> str:
    """Require HTTPS for remote panels; allow plain HTTP only on literal loopback IPs."""
    if _CONTROL_CHAR_RE.search(value):
        raise ConfigError(
            f"{label} URL contains invalid control characters",
            code=ErrorCode.CONFIG_INVALID,
        )
    base_url = value.strip()
    if any(ch.isspace() for ch in base_url):
        raise ConfigError(
            f"{label} URL must not contain whitespace",
            code=ErrorCode.CONFIG_INVALID,
            fix_hint=f"Remove whitespace from {label} URL.",
        )
    try:
        parsed = urllib.parse.urlsplit(base_url)
        host = parsed.hostname
        port = parsed.port
        valid_port = port is None or 1 <= port <= 65535
        valid_shape = (
            "?" not in base_url
            and "#" not in base_url
            and not parsed.query
            and not parsed.fragment
            and parsed.username is None
            and parsed.password is None
        )
        loopback = False
        valid_host = False
        if host:
            try:
                ip_obj = ipaddress.ip_address(host)
                loopback = ip_obj.is_loopback
                valid_host = True
            except ValueError:
                loopback = False
                try:
                    canonical_hostname(host, context=f"{label} URL host")
                    valid_host = True
                except ConfigError:
                    valid_host = False
        scheme = parsed.scheme.lower()
        allowed = scheme == "https" or (scheme == "http" and loopback)
    except (ValueError, TypeError):
        host = None
        valid_host = False
        valid_port = False
        valid_shape = False
        allowed = False
    if not host or not valid_host or not valid_port or not valid_shape or not allowed:
        raise ConfigError(
            f"{label} URL must use https:// with a valid host and port "
            "(http:// is allowed only for a literal loopback IP like http://127.0.0.1:2222)",
            code=ErrorCode.CONFIG_INVALID,
            fix_hint=f"Use an https:// URL for {label}, without embedded credentials or query strings.",
        )
    return base_url.rstrip("/")

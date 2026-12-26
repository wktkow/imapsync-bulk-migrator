"""Single canonical safe POSIX filesystem, atomic JSON/JSONL persistence, and locking layer.

Fixes all verified v1 filesystem bugs:
- Eliminates 6 duplicate dir_fd/atomic-write implementations across the codebase.
- Safely handles OS-managed ancestor symlinks (e.g., macOS /tmp -> /private/tmp, /var -> /private/var)
  while still enforcing strict O_NOFOLLOW + no-hardlink + regular-file checks on secret/staging paths.
- Never unlinks an existing destination file if post-rename directory fsync fails.
- Uses PID + thread ID + random token in temp file names to avoid concurrent collisions.
- Provides cooperative stop_event-aware fcntl.flock locking.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import json
import os
import secrets as _secrets
import shutil
import stat
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

from mailmigrate.errors import ErrorCode, IntegrityGateError, OperationCancelledError, SecurityError

PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600
MAX_SECRET_FILE_BYTES = 1024 * 1024

_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

# macOS and some Linux distros symlink top-level system roots (/tmp -> /private/tmp, /var -> /private/var).
_OS_ROOT_PREFIXES = (Path("/tmp"), Path("/var"), Path("/etc"))


def _stop_requested(stop_event: object | None) -> bool:
    is_set = getattr(stop_event, "is_set", None)
    return bool(callable(is_set) and is_set())


def canonical_json_bytes(payload: Any) -> bytes:
    """Deterministic UTF-8 canonical JSON encoding for cryptographic digests."""
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def canonical_json_sha256(payload: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def normalize_os_root_path(path: Path) -> Path:
    """Resolve only well-known OS root symlinks (/tmp, /var) without hiding user symlinks."""
    expanded = path.expanduser()
    if not expanded.is_absolute():
        expanded = Path.cwd() / expanded
    # Clean `.` and `..` lexically without resolving symlinks first.
    lexical = Path(os.path.normpath(str(expanded)))
    for prefix in _OS_ROOT_PREFIXES:
        try:
            rel = lexical.relative_to(prefix)
        except ValueError:
            continue
        if prefix.is_symlink():
            return prefix.resolve() / rel
    return lexical


def find_symlink_component(path: Path, *, trusted_root: Path | None = None) -> Path | None:
    """Return the first symlink component along `path` (after `trusted_root` if given)."""
    normalized = normalize_os_root_path(path)
    if trusted_root is not None:
        base = normalize_os_root_path(trusted_root)
        try:
            rel = normalized.relative_to(base)
        except ValueError:
            rel = None
        if rel is not None:
            if base.is_symlink():
                return base
            current = base
            for part in rel.parts:
                current = current / part
                if current.is_symlink():
                    return current
            return None
    current = Path(normalized.anchor) if normalized.is_absolute() else Path()
    parts = normalized.parts[1:] if normalized.is_absolute() else normalized.parts
    for part in parts:
        current = current / part
        if current.is_symlink():
            return current
    return None


def assert_no_symlink(path: Path, *, label: str = "path", trusted_root: Path | None = None) -> Path:
    """Raise SecurityError if any path component is a symlink."""
    normalized = normalize_os_root_path(path)
    sym = find_symlink_component(normalized, trusted_root=trusted_root)
    if sym is not None:
        raise SecurityError(
            f"Refusing to access symlinked {label}: {sym}",
            code=ErrorCode.PATH_UNSAFE,
            path=str(path),
            fix_hint=f"Replace the symlink at {sym} with a real regular file or directory.",
        )
    return normalized


def fsync_dir(directory: Path) -> None:
    """Best-effort durable directory metadata sync."""
    flags = os.O_RDONLY | _O_CLOEXEC | _O_DIRECTORY | _O_NOFOLLOW
    try:
        dir_fd = os.open(str(directory), flags)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in {errno.EINVAL, errno.EBADF, errno.EROFS, errno.EPERM}:
            raise
    finally:
        os.close(dir_fd)


def ensure_private_dir(path: Path, *, label: str = "directory", trusted_root: Path | None = None) -> Path:
    """Create a private (0700) directory without following symlinks."""
    normalized = assert_no_symlink(path, label=label, trusted_root=trusted_root)
    parts_to_create: list[Path] = []
    probe = normalized
    while not probe.exists():
        if probe.is_symlink():
            raise SecurityError(f"Refusing to create {label} over symlink: {probe}", path=str(probe))
        parts_to_create.append(probe)
        parent = probe.parent
        if parent == probe:
            break
        probe = parent
    for directory in reversed(parts_to_create):
        try:
            os.mkdir(directory, PRIVATE_DIR_MODE)
        except FileExistsError:
            pass
        except OSError as exc:
            raise SecurityError(
                f"Cannot create {label} ({exc.strerror or exc}): {directory}",
                code=ErrorCode.PATH_UNSAFE,
                path=str(directory),
            ) from exc
        fsync_dir(directory.parent)
    try:
        st = os.lstat(normalized)
    except OSError as exc:
        raise SecurityError(
            f"Cannot inspect {label} ({exc.strerror or exc}): {normalized}",
            code=ErrorCode.PATH_UNSAFE,
            path=str(normalized),
        ) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise SecurityError(f"{label} is not a real directory: {normalized}", path=str(normalized))
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise SecurityError(
            f"Refusing to use {label} owned by uid {st.st_uid} (expected {os.geteuid()}): {normalized}",
            code=ErrorCode.PATH_UNSAFE,
            path=str(normalized),
        )
    try:
        os.chmod(normalized, PRIVATE_DIR_MODE)
    except OSError as exc:
        raise SecurityError(
            f"Cannot enforce private 0700 permissions on {label} ({exc.strerror or exc}): {normalized}",
            code=ErrorCode.PATH_UNSAFE,
            path=str(normalized),
        ) from exc
    return normalized


def read_private_file_bytes(
    path: Path | str,
    *,
    label: str = "file",
    max_bytes: int | None = None,
    reject_hard_links: bool = True,
    trusted_root: Path | None = None,
) -> bytes:
    """Read a regular file safely via O_NOFOLLOW|O_NONBLOCK, rejecting symlinks, FIFOs, and hard links."""
    raw_path = Path(path)
    normalized = assert_no_symlink(raw_path, label=label, trusted_root=trusted_root)
    flags = os.O_RDONLY | _O_CLOEXEC | _O_NOFOLLOW | _O_NONBLOCK
    try:
        fd = os.open(str(normalized), flags)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            label_low = label.lower()
            is_secret_lbl = any(tok in label_low for tok in ("secret", "token", "password", "credential"))
            raise SecurityError(
                f"{label} not found: {raw_path}",
                code=ErrorCode.SECRET_UNAVAILABLE if is_secret_lbl else ErrorCode.PATH_NOT_FOUND,
                path=str(raw_path),
                fix_hint=f"Verify that {raw_path} exists and is readable.",
            ) from exc
        if exc.errno in {errno.ELOOP, errno.EMLINK}:
            raise SecurityError(
                f"Refusing to read symlinked {label}: {raw_path}",
                code=ErrorCode.PATH_UNSAFE,
                path=str(raw_path),
                fix_hint=f"Replace the symlink at {raw_path} with a regular file (mode 0600).",
            ) from exc
        raise SecurityError(
            f"Cannot open {label} ({exc.strerror or exc}): {raw_path}",
            code=ErrorCode.PATH_UNSAFE,
            path=str(raw_path),
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecurityError(
                f"Refusing to read non-regular {label}: {raw_path}",
                code=ErrorCode.PATH_UNSAFE,
                path=str(raw_path),
                fix_hint=f"{raw_path} must be a regular file, not a FIFO, socket, or directory.",
            )
        if reject_hard_links and st.st_nlink > 1:
            raise SecurityError(
                f"Refusing to read hard-linked {label} (nlink={st.st_nlink}): {raw_path}",
                code=ErrorCode.PATH_UNSAFE,
                path=str(raw_path),
                fix_hint=f"Copy {raw_path} to a standalone file with a single link.",
            )
        if max_bytes is not None and st.st_size > max_bytes:
            raise SecurityError(
                f"{label} exceeds maximum allowed size ({max_bytes} bytes): {raw_path}",
                code=ErrorCode.PATH_UNSAFE,
                path=str(raw_path),
            )
        chunks: list[bytes] = []
        total = 0
        limit = (max_bytes + 1) if max_bytes is not None else None
        while True:
            read_size = 65536 if limit is None else min(65536, limit - total)
            if read_size <= 0:
                break
            chunk = os.read(fd, read_size)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if max_bytes is not None and total > max_bytes:
            raise SecurityError(
                f"{label} exceeds maximum allowed size ({max_bytes} bytes): {raw_path}",
                code=ErrorCode.PATH_UNSAFE,
                path=str(raw_path),
            )
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_secret_file(
    path: Path | str,
    *,
    label: str = "secret file",
    max_bytes: int = MAX_SECRET_FILE_BYTES,
) -> str:
    """Read a UTF-8 secret file safely and strip trailing CR/LF only (preserving intentional spaces)."""
    data = read_private_file_bytes(
        path,
        label=label,
        max_bytes=max_bytes,
        reject_hard_links=True,
    )
    try:
        return data.decode("utf-8").rstrip("\r\n")
    except UnicodeDecodeError as exc:
        raise SecurityError(
            f"{label} is not valid UTF-8: {path}",
            code=ErrorCode.SECRET_UNSAFE,
            path=str(path),
        ) from exc


def atomic_write_bytes(
    path: Path,
    data: bytes,
    *,
    label: str = "file",
    mode: int = PRIVATE_FILE_MODE,
    trusted_root: Path | None = None,
    private_parent: bool = True,
    before_replace: Callable[[], None] | None = None,
) -> Path:
    """Atomically write a private regular file with fsync + safe rename.

    Crucially, once os.replace succeeds, any post-rename fsync error will NEVER unlink `path`.
    When `private_parent=False` (for user-chosen `-o` paths like `/tmp/out.yaml` or `$HOME/migration.yaml`),
    existing parent directories are NOT chmod'd to 0700 and ancestor workspace symlinks are allowed,
    while the target file itself still rejects symlinks, non-regular files, and hard links.
    """
    if private_parent:
        normalized = assert_no_symlink(path, label=label, trusted_root=trusted_root)
        parent = ensure_private_dir(normalized.parent, label=f"{label} parent", trusted_root=trusted_root)
    else:
        normalized = normalize_os_root_path(path)
        if normalized.is_symlink():
            raise SecurityError(
                f"Refusing to overwrite symlinked {label}: {normalized}",
                code=ErrorCode.PATH_UNSAFE,
                path=str(path),
                fix_hint=f"Remove the symlink at {path} or choose a different output path.",
            )
        parent = normalized.parent
        try:
            parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise SecurityError(
                f"Cannot create parent directory for {label} ({exc.strerror or exc}): {parent}",
                code=ErrorCode.PATH_UNSAFE,
                path=str(path),
            ) from exc
    if normalized.exists():
        st = os.lstat(normalized)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise SecurityError(f"Refusing to overwrite non-regular {label}: {normalized}", path=str(normalized))
        if st.st_nlink > 1:
            raise SecurityError(f"Refusing to overwrite hard-linked {label}: {normalized}", path=str(normalized))

    tmp_name = f".{normalized.name}.{os.getpid()}.{threading.get_ident()}.{_secrets.token_hex(6)}.tmp"
    tmp_path = parent / tmp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_CLOEXEC | _O_NOFOLLOW
    try:
        fd = os.open(str(tmp_path), flags, mode)
    except OSError as exc:
        raise SecurityError(
            f"Cannot write {label} ({exc.strerror or exc}): {normalized}",
            code=ErrorCode.PATH_UNSAFE,
            path=str(path),
        ) from exc
    replaced = False
    try:
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        with contextlib.suppress(OSError):
            os.chmod(tmp_path, mode)
        if before_replace is not None:
            before_replace()
        os.replace(str(tmp_path), str(normalized))
        replaced = True
        fsync_dir(parent)
        return normalized
    except BaseException:
        if fd >= 0:
            os.close(fd)
        if not replaced:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
        raise


def atomic_write_json(
    path: Path,
    payload: Mapping[str, Any],
    *,
    label: str = "JSON file",
    trusted_root: Path | None = None,
    private_parent: bool = True,
    before_replace: Callable[[], None] | None = None,
) -> Path:
    encoded = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return atomic_write_bytes(
        path,
        encoded,
        label=label,
        trusted_root=trusted_root,
        private_parent=private_parent,
        before_replace=before_replace,
    )


def atomic_create_once_json(
    path: Path,
    payload: Mapping[str, Any],
    *,
    label: str = "immutable JSON artifact",
    trusted_root: Path | None = None,
) -> bool:
    """Atomically create a private JSON file exclusively (never half-written, never overwrites existing).

    Writes + fsyncs a private temp file first, then publishes via `os.link` (atomic no-replace).
    Returns True if created by this call, False if the file already existed.
    """
    normalized = assert_no_symlink(path, label=label, trusted_root=trusted_root)
    parent = ensure_private_dir(normalized.parent, label=f"{label} parent", trusted_root=trusted_root)
    if normalized.exists():
        return False
    encoded = (json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    tmp_path = parent / f".{normalized.name}.{os.getpid()}.{threading.get_ident()}.{_secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_CLOEXEC | _O_NOFOLLOW
    try:
        fd = os.open(str(tmp_path), flags, PRIVATE_FILE_MODE)
    except OSError as exc:
        raise SecurityError(
            f"Cannot write {label} ({exc.strerror or exc}): {normalized}",
            code=ErrorCode.PATH_UNSAFE,
            path=str(path),
        ) from exc
    created = False
    try:
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(str(tmp_path), str(normalized))
            created = True
        except FileExistsError:
            created = False
        except OSError as exc:
            # Fallback on filesystems without hard-link support (e.g. FAT/exFAT): O_CREAT|O_EXCL direct write
            if exc.errno not in {errno.EPERM, errno.EOPNOTSUPP, errno.EXDEV, errno.ENOTSUP}:
                raise
            try:
                excl_fd = os.open(str(normalized), flags, PRIVATE_FILE_MODE)
            except FileExistsError:
                created = False
            else:
                with os.fdopen(excl_fd, "wb") as handle2:
                    handle2.write(encoded)
                    handle2.flush()
                    os.fsync(handle2.fileno())
                created = True
    finally:
        if fd >= 0:
            os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
    if created:
        fsync_dir(parent)
    return created


def append_jsonl_line(
    path: Path,
    record: Mapping[str, Any],
    *,
    label: str = "JSONL file",
    trusted_root: Path | None = None,
) -> None:
    """Append one compact JSON record durably with full-write loop, fstat check, and fsync (O(1))."""
    normalized = assert_no_symlink(path, label=label, trusted_root=trusted_root)
    parent = ensure_private_dir(normalized.parent, label=f"{label} parent", trusted_root=trusted_root)
    existed = normalized.exists()
    line = (json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_CLOEXEC | _O_NOFOLLOW | _O_NONBLOCK
    try:
        fd = os.open(str(normalized), flags, PRIVATE_FILE_MODE)
    except OSError as exc:
        raise SecurityError(
            f"Cannot safely open {label} for append ({exc.strerror or exc}): {normalized}",
            code=ErrorCode.PATH_UNSAFE,
            path=str(normalized),
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
            raise SecurityError(f"Refusing to append to unsafe {label}: {normalized}", path=str(normalized))
        view = memoryview(line)
        written = 0
        while written < len(line):
            chunk_len = os.write(fd, view[written:])
            if chunk_len <= 0:
                raise OSError(f"Short write appending to {label}: {normalized}")
            written += chunk_len
        os.fsync(fd)
    finally:
        os.close(fd)
    if not existed:
        fsync_dir(parent)


def read_file_head_safe(path: Path | str, *, max_bytes: int = 4096, label: str = "file") -> bytes:
    """Safely read at most the first `max_bytes` of a regular file (O_NOFOLLOW|O_NONBLOCK, no OOM)."""
    raw_path = Path(path)
    normalized = assert_no_symlink(raw_path, label=label)
    flags = os.O_RDONLY | _O_CLOEXEC | _O_NOFOLLOW | _O_NONBLOCK
    try:
        fd = os.open(str(normalized), flags)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise SecurityError(f"{label} not found: {raw_path}", code=ErrorCode.PATH_NOT_FOUND, path=str(raw_path)) from exc
        raise SecurityError(f"Cannot open {label} ({exc.strerror or exc}): {raw_path}", path=str(raw_path)) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecurityError(f"Refusing to read non-regular {label}: {raw_path}", path=str(raw_path))
        if st.st_nlink > 1:
            raise SecurityError(f"Refusing to read hard-linked {label}: {raw_path}", path=str(raw_path))
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            data = os.read(fd, min(65536, remaining))
            if not data:
                break
            chunks.append(data)
            remaining -= len(data)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_file_tail_safe(path: Path | str, *, max_bytes: int = 32768, label: str = "file") -> bytes:
    """Safely read at most the last `max_bytes` of a regular file (O_NOFOLLOW|O_NONBLOCK, no OOM)."""
    raw_path = Path(path)
    normalized = assert_no_symlink(raw_path, label=label)
    flags = os.O_RDONLY | _O_CLOEXEC | _O_NOFOLLOW | _O_NONBLOCK
    try:
        fd = os.open(str(normalized), flags)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise SecurityError(f"{label} not found: {raw_path}", code=ErrorCode.PATH_NOT_FOUND, path=str(raw_path)) from exc
        raise SecurityError(f"Cannot open {label} ({exc.strerror or exc}): {raw_path}", path=str(raw_path)) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecurityError(f"Refusing to read non-regular {label}: {raw_path}", path=str(raw_path))
        if st.st_nlink > 1:
            raise SecurityError(f"Refusing to read hard-linked {label}: {raw_path}", path=str(raw_path))
        if st.st_size > max_bytes:
            os.lseek(fd, st.st_size - max_bytes, os.SEEK_SET)
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            data = os.read(fd, min(65536, remaining))
            if not data:
                break
            chunks.append(data)
            remaining -= len(data)
        return b"".join(chunks)
    finally:
        os.close(fd)


def check_free_space(path: Path, min_free_gb: float) -> float:
    """Verify free disk space in GiB at `path` (or nearest existing ancestor). Returns free GiB."""
    probe = normalize_os_root_path(path)
    while not probe.exists():
        parent = probe.parent
        if parent == probe:
            probe = Path.cwd()
            break
        probe = parent
    _, _, free = shutil.disk_usage(probe)
    free_gb = free / (1024**3)
    if free_gb < min_free_gb:
        raise SecurityError(
            f"Insufficient free disk space at {probe}: {free_gb:.2f} GiB free, need >= {min_free_gb:.2f} GiB",
            code=ErrorCode.DISK_SPACE_LOW,
            path=str(probe),
            fix_hint=f"Free up disk space on {probe} or lower --min-free-gb.",
        )
    return free_gb


@contextlib.contextmanager
def advisory_file_lock(
    lock_path: Path,
    *,
    label: str = "lock",
    stop_event: object | None = None,
    poll_interval: float = 0.05,
    timeout_sec: float | None = None,
    trusted_root: Path | None = None,
) -> Iterator[None]:
    """Acquire an exclusive, crash-releasing fcntl.flock with cooperative cancellation."""
    normalized = assert_no_symlink(lock_path, label=label, trusted_root=trusted_root)
    ensure_private_dir(normalized.parent, label=f"{label} dir", trusted_root=trusted_root)
    flags = os.O_RDWR | os.O_CREAT | _O_CLOEXEC | _O_NOFOLLOW | _O_NONBLOCK
    try:
        fd = os.open(str(normalized), flags, PRIVATE_FILE_MODE)
    except OSError as exc:
        raise SecurityError(
            f"Cannot safely open {label} file ({exc.strerror or exc}): {normalized}",
            code=ErrorCode.PATH_UNSAFE,
            path=str(normalized),
        ) from exc
    deadline = (time.monotonic() + timeout_sec) if timeout_sec is not None else None
    acquired = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
            raise SecurityError(f"Unsafe lock file: {normalized}", path=str(normalized))
        while True:
            if _stop_requested(stop_event):
                raise OperationCancelledError(f"{label}: stop requested while waiting for lock")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
                break
            except BlockingIOError:
                if deadline is not None and time.monotonic() >= deadline:
                    raise IntegrityGateError(
                        f"Timed out waiting for {label}: {normalized}",
                        code=ErrorCode.LOCK_BUSY,
                        path=str(normalized),
                        fix_hint="Wait for the other mailmigrate process to finish before retrying.",
                    ) from None
                wait = getattr(stop_event, "wait", None)
                if callable(wait):
                    if wait(poll_interval):
                        raise OperationCancelledError(f"{label}: stop requested while waiting for lock") from None
                else:
                    time.sleep(poll_interval)
        yield
    finally:
        if acquired:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)

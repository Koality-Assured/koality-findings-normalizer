"""Safe, single-descriptor, size-capped UTF-8 file and stdin readers.

Hardening guarantees:
- Rejects control characters (including NUL, CR, LF, U+2028, U+2029) in input paths
  before any stripping or filesystem probing.
- Walks every non-collapsed ancestor component and the target leaf via ``os.lstat``
  to reject symlinks and Windows junctions/reparse points.
- Opens the target exactly once with ``os.open`` (``O_RDONLY``, plus ``O_NOFOLLOW``,
  ``O_BINARY``, and ``O_NONBLOCK`` when supported by the platform).
- Validates the opened descriptor with ``os.fstat`` (regular file, no Windows
  reparse point attribute, ``st_dev``/``st_ino`` match against ``os.lstat``, and
  initial size check).
- Reads strictly from that single descriptor in fixed-size chunks with a hard
  byte cap so oversized or growing files never exhaust memory.
- Decodes strictly as UTF-8 (no BOM stripping, no replacement characters).
"""

from __future__ import annotations

import errno
import os
import re
import stat
import sys
from pathlib import Path

DEFAULT_MAX_FILE_BYTES = 64 * 1024 * 1024  # 64 MiB
READ_CHUNK_BYTES = 65536  # 64 KiB

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]")
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


class UnsafeInputError(OSError):
    """Base error for unsafe input paths or files (mapped to exit code 3)."""


class SymlinkOrReparsePointError(UnsafeInputError):
    """Raised when an input path or any ancestor is a symlink, junction, or reparse point."""


class NonRegularFileError(UnsafeInputError):
    """Raised when an input path does not refer to a regular file."""


class FileTooLargeError(UnsafeInputError):
    """Raised when an input file or stdin stream exceeds the configured byte cap."""


def _is_reparse_point(st: os.stat_result) -> bool:
    """Return True if stat_result marks a POSIX symlink or Windows reparse point."""
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    if file_attrs and (file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
        return True
    return False


def _validate_path_string(path_arg: str) -> None:
    """Reject control characters before stripping or touching the filesystem."""
    if not isinstance(path_arg, str):
        raise UnsafeInputError("Input path must be a string")
    if _CONTROL_CHAR_RE.search(path_arg):
        raise UnsafeInputError(f"Input path contains control character: {path_arg!r}")
    if not path_arg or not path_arg.strip():
        raise FileNotFoundError(f"Input file not found: {path_arg!r}")


def _iter_non_collapsed_prefixes(path_arg: str) -> list[Path]:
    """Return every prefix from root to leaf without collapsing internal '..' segments."""
    raw_path = Path(path_arg)
    if raw_path.is_absolute():
        parts = raw_path.parts
        current = Path(parts[0])
        prefixes = [current]
        for part in parts[1:]:
            if not part or part == ".":
                continue
            current = current / part
            prefixes.append(current)
        return prefixes

    cwd_path = Path(os.getcwd())
    cwd_parts = cwd_path.parts
    current = Path(cwd_parts[0])
    prefixes = [current]
    for part in cwd_parts[1:]:
        if not part or part == ".":
            continue
        current = current / part
        prefixes.append(current)
    for part in raw_path.parts:
        if not part or part == ".":
            continue
        current = current / part
        prefixes.append(current)
    return prefixes


def _check_ancestors_and_leaf(path_arg: str) -> tuple[Path, os.stat_result]:
    """Verify no ancestor or target component is a symlink/junction/reparse point."""
    prefixes = _iter_non_collapsed_prefixes(path_arg)
    if not prefixes:
        raise FileNotFoundError(f"Input file not found: {path_arg!r}")

    last_idx = len(prefixes) - 1
    leaf_stat: os.stat_result | None = None
    for idx, prefix in enumerate(prefixes):
        try:
            st = os.lstat(prefix)
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"Input file not found: {path_arg}") from exc
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR):
                raise FileNotFoundError(f"Input file not found: {path_arg}") from exc
            raise UnsafeInputError(
                f"Failed to inspect input path {str(prefix)!r}: {exc}"
            ) from exc

        if _is_reparse_point(st):
            kind = "target" if idx == last_idx else "ancestor directory"
            raise SymlinkOrReparsePointError(
                f"Refusing symlink or reparse point in {kind}: {prefix}"
            )

        if idx == last_idx:
            leaf_stat = st

    assert leaf_stat is not None
    if not stat.S_ISREG(leaf_stat.st_mode):
        raise NonRegularFileError(f"Input path is not a regular file: {path_arg}")

    return prefixes[last_idx], leaf_stat


def read_regular_file_bytes(
    path_arg: str,
    *,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> bytes:
    """Safely read raw bytes from a regular file using a single file descriptor."""
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    _validate_path_string(path_arg)
    leaf_path, leaf_stat = _check_ancestors_and_leaf(path_arg)

    flags = os.O_RDONLY
    flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)

    try:
        fd = os.open(os.fspath(leaf_path), flags)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Input file not found: {path_arg}") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SymlinkOrReparsePointError(
                f"Refusing symlink or reparse point target: {path_arg}"
            ) from exc
        if exc.errno == errno.ENOENT:
            raise FileNotFoundError(f"Input file not found: {path_arg}") from exc
        if exc.errno == errno.EISDIR:
            raise NonRegularFileError(
                f"Input path is not a regular file: {path_arg}"
            ) from exc
        raise UnsafeInputError(
            f"Failed to open input file {path_arg!r}: {exc}"
        ) from exc

    try:
        fd_stat = os.fstat(fd)
        if _is_reparse_point(fd_stat):
            raise SymlinkOrReparsePointError(
                f"Refusing symlink or reparse point target: {path_arg}"
            )
        if not stat.S_ISREG(fd_stat.st_mode):
            raise NonRegularFileError(f"Input path is not a regular file: {path_arg}")
        if (
            leaf_stat.st_ino != 0
            and fd_stat.st_ino != 0
            and (
                leaf_stat.st_ino != fd_stat.st_ino or leaf_stat.st_dev != fd_stat.st_dev
            )
        ):
            raise UnsafeInputError(
                f"Input file changed while opening (TOCTOU detected): {path_arg}"
            )
        if fd_stat.st_size > max_bytes:
            raise FileTooLargeError(
                f"Input file exceeds maximum allowed size ({max_bytes} bytes): {path_arg}"
            )

        chunks = bytearray()
        total = 0
        while True:
            remaining = max_bytes - total
            to_read = min(READ_CHUNK_BYTES, remaining + 1)
            chunk = os.read(fd, to_read)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise FileTooLargeError(
                    f"Input file exceeds maximum allowed size ({max_bytes} bytes): {path_arg}"
                )
            chunks.extend(chunk)
        return bytes(chunks)
    finally:
        os.close(fd)


def read_regular_file_utf8(
    path_arg: str,
    *,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> str:
    """Safely read a regular file as strict UTF-8 text."""
    return read_regular_file_bytes(path_arg, max_bytes=max_bytes).decode("utf-8")


def read_stdin_utf8(*, max_bytes: int = DEFAULT_MAX_FILE_BYTES) -> str:
    """Read UTF-8 text from binary stdin (falling back to text stdin for StringIO)."""
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    buf = getattr(sys.stdin, "buffer", None)
    if buf is not None:
        chunks = bytearray()
        total = 0
        while True:
            remaining = max_bytes - total
            to_read = min(READ_CHUNK_BYTES, remaining + 1)
            chunk = buf.read(to_read)
            if not chunk:
                break
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8")
            total += len(chunk)
            if total > max_bytes:
                raise FileTooLargeError(
                    f"stdin exceeds maximum allowed size ({max_bytes} bytes)"
                )
            chunks.extend(chunk)
        return bytes(chunks).decode("utf-8")

    # Fallback for test doubles such as io.StringIO without a .buffer attribute.
    parts: list[str] = []
    total_bytes = 0
    while True:
        chunk_text = sys.stdin.read(READ_CHUNK_BYTES)
        if not chunk_text:
            break
        total_bytes += len(chunk_text.encode("utf-8"))
        if total_bytes > max_bytes:
            raise FileTooLargeError(
                f"stdin exceeds maximum allowed size ({max_bytes} bytes)"
            )
        parts.append(chunk_text)
    return "".join(parts)

"""Filesystem read/write helpers for the CLI.

Apply writes are anchored to an explicitly trusted project root.  The
destination and every parent component are opened without following symlinks,
junctions, or other reparse points.  The replacement is performed relative to an
open parent-directory handle, so substituting the path after it has been opened
cannot redirect the write to another directory.

On Windows this uses Win32/NT handle-relative operations through ``cffi`` (the
project forbids importing ``ctypes``, ``subprocess``, or ``multiprocessing`` in
core modules).  On POSIX it uses ``dir_fd``-relative operations.  Platforms
without either primitive fail closed.

Atomic replacement is preserved: the new content is fully written and fsynced
to a temporary file in the destination directory before the directory entry is
atomically replaced.  A failure before replacement leaves the original
untouched and removes the temporary file.  UTF-8 BOMs and permissions are
preserved on a best-effort basis, as before.

Residual limitations:

* A hostile process can change the *content* of the destination after the
  expected-source comparison and before the atomic rename.  Neither Windows nor
  POSIX exposes a compare-and-swap rename primitive here; the final rename always
  replaces the current directory entry.  That is a lost-update race, not a
  path-substitution escape.  The writer still refuses to follow a substituted
  symlink, junction, or reparse point.

* On POSIX, descriptor-relative operations follow the originally opened
  directory inode.  If another process moves that directory outside the trusted
  root, a portable race-free prevention is unavailable.  This implementation
  reopens and identity-checks the expected parent path immediately before the
  final rename and fails closed when the directory is no longer reachable there.
  A move that happens after that final check remains possible.  Callers must
  therefore treat the trusted root, every directory on the destination path, and
  the root's ancestry as not attacker-writable or attacker-renamable for the
  duration of the write.  Protecting only the trusted root and its ancestors is
  not sufficient.  ``dir_fd`` alone is not a claim of race-free containment.
"""

from __future__ import annotations

import codecs
import os
import secrets
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast


@dataclass(frozen=True)
class FileContent:
    """Decoded file text plus preservation metadata."""

    text: str
    encoding: str
    bom: bytes
    newline: str
    final_newline: bool
    mode: int


@dataclass(frozen=True)
class SecuritySnapshot:
    """Captured security metadata from an existing destination file.

    All data is owned (copied) and does not depend on the source handle
    or any allocated Windows security descriptor memory.
    """

    owner_sid: bytes
    """Owner SID as binary SID data."""

    dacl_state: str
    """DACL state: 'absent', 'null', 'empty', or 'populated'."""

    dacl_control: int
    """DACL control flags (SE_DACL_* bits from SECURITY_DESCRIPTOR.Control)."""

    dacl_raw: bytes | None
    """Raw ACL bytes including header and ACEs. None for absent or NULL DACL."""

    label_sid: bytes | None
    """Mandatory integrity label SID as binary SID data. None if no label."""

    label_ace_raw: bytes | None
    """Raw mandatory label ACE bytes including ACE header. None if no label."""

    sacl_control: int | None
    """SACL control flags, or None when access was unavailable."""


def read_text_file(path: Path) -> FileContent:
    """Read a UTF-8 Python source file without normalizing newlines."""
    data = path.read_bytes()
    bom = codecs.BOM_UTF8 if data.startswith(codecs.BOM_UTF8) else b""
    payload = data[len(bom):] if bom else data
    text = payload.decode("utf-8")
    if "\r\n" in text:
        newline = "\r\n"
    elif "\n" in text:
        newline = "\n"
    elif "\r" in text:
        newline = "\r"
    else:
        newline = "\n"
    return FileContent(
        text=text,
        encoding="utf-8",
        bom=bom,
        newline=newline,
        final_newline=text.endswith(("\n", "\r")),
        mode=path.stat().st_mode & 0o7777,
    )


def write_atomic_text(
    path: Path,
    text: str,
    metadata: FileContent | None = None,
    *,
    trusted_root: Path,
    expected_text: str | None = None,
) -> None:
    """Atomically replace ``path`` with UTF-8 text.

    ``trusted_root`` is the explicit project boundary.  The destination must be
    a descendant of it, and every path component from the filesystem root to the
    destination must be a real directory rather than a symlink, junction, or
    other reparse point.

    ``expected_text``, when supplied, is compared byte-for-byte with the current
    destination before any temporary file is created.  This closes the gap
    between the caller's reviewed read and the write, except for the documented
    concurrent-content lost-update race that begins after the expected-content
    comparison and continues until the atomic replacement completes.

    Containment assumes the trusted root, every directory on the destination
    path, and the root's ancestry are not writable or renamable by a hostile
    process during the write.  On POSIX the parent path is re-verified
    immediately before replacement, but a move after that check is not prevented
    by ``dir_fd`` alone.
    """
    root = _absolute_lexical(trusted_root, "trusted root")
    destination = _absolute_lexical(path, "destination")

    # Fast-path symlink check for tests and non-Windows platforms that rely on
    # Path.is_symlink().  The platform-specific implementations below perform
    # more thorough reparse-point checks using handle-based operations.
    if destination.is_symlink():
        raise OSError(f"Refusing to write through symlink: {destination}")

    relative = _trusted_relative(root, destination)
    # Use the root-relative spelling for platform writes so a short-name
    # input keeps working with the handle-relative traversal, while the
    # unresolved tail still exposes any reparse components under the root.
    destination = root / relative

    encoding = metadata.encoding if metadata is not None else "utf-8"
    if encoding not in ("utf-8", "utf-8-sig"):
        raise OSError(f"Unsupported destination encoding: {encoding}")

    encoded = _encode_text(text, metadata)
    expected_raw = (
        _encode_text(expected_text, metadata) if expected_text is not None else None
    )

    if os.name == "nt":
        _get_windows_writer().write(
            root=root,
            destination=destination,
            relative=relative,
            encoded=encoded,
            expected_raw=expected_raw,
            metadata=metadata,
        )
        return
    if os.name == "posix":
        _write_posix(
            root=root,
            destination=destination,
            relative=relative,
            encoded=encoded,
            expected_raw=expected_raw,
            metadata=metadata,
        )
        return
    raise OSError(
        "Secure atomic replacement is unavailable on this platform; refusing to write"
    )


def ensure_directory(path: Path, *, trusted_root: Path) -> None:
    """Create ``path`` and its parents inside ``trusted_root`` safely.

    Every component is opened or created without following symlinks, junctions,
    or other reparse points.  Existing non-directory entries and unsafe links
    fail closed.  The trusted root itself must already exist.
    """
    root = _absolute_lexical(trusted_root, "trusted root")
    destination = _absolute_lexical(path, "directory")
    relative = _trusted_relative(root, destination)
    if os.name == "nt":
        _get_windows_writer().ensure_directory(root, relative)
        return
    if os.name == "posix":
        _ensure_posix_directory(root, relative)
        return
    raise OSError(
        "Secure directory creation is unavailable on this platform; "
        "refusing to create"
    )


def create_new_text_file(
    path: Path,
    text: str,
    metadata: FileContent | None = None,
    *,
    trusted_root: Path,
    mode: int = 0o600,
) -> None:
    """Create a new UTF-8 text file without replacing an existing entry.

    The final component is reserved with an exclusive-create operation, so an
    existing file, symlink, junction, or reparse point is never replaced.  A
    collision raises :class:`FileExistsError`.  The file is written and fsynced
    before this function returns; a failure removes the newly created file on a
    best-effort basis.
    """
    root = _absolute_lexical(trusted_root, "trusted root")
    destination = _absolute_lexical(path, "destination")
    if destination.is_symlink():
        raise OSError(f"Refusing to create through symlink: {destination}")
    relative = _trusted_relative(root, destination)
    # See write_atomic_text: normalize short-name ancestor spelling to the
    # trusted-root form while retaining the unresolved destination tail.
    destination = root / relative
    encoded = _encode_text(text, metadata)
    if os.name == "nt":
        _get_windows_writer().write_new(
            root=root,
            destination=destination,
            relative=relative,
            encoded=encoded,
            mode=mode,
        )
        return
    if os.name == "posix":
        _write_new_posix(
            root=root,
            destination=destination,
            relative=relative,
            encoded=encoded,
            mode=mode,
        )
        return
    raise OSError(
        "Secure exclusive file creation is unavailable on this platform; "
        "refusing to create"
    )


def _absolute_lexical(value: Path, label: str) -> Path:
    """Return an absolute path without accepting traversal components."""
    raw = os.fspath(value)
    if not raw:
        raise OSError(f"The {label} path is empty")
    if ".." in Path(raw).parts:
        raise OSError(f"The {label} path contains a traversal component")
    return Path(os.path.abspath(raw))


def _trusted_relative(root: Path, destination: Path) -> Path:
    """Return the destination path relative to the trusted root.

    Containment is normally determined lexically.  Windows 8.3 short names can
    spell the same ancestor directory differently (``MYLAPY~1`` versus
    ``MY LAPY``), so when the lexical check fails the destination's ancestor
    prefix up to the root depth is compared in resolved form.  Only that prefix
    is resolved; the destination's own unresolved tail below the root is
    retained so symlink, junction, and other reparse components stay visible to
    the handle-relative platform writer, which rejects them while traversing.
    A destination that is not actually below the root still fails closed.
    """
    root_key = os.path.normcase(os.path.normpath(os.fspath(root)))
    destination_key = os.path.normcase(os.path.normpath(os.fspath(destination)))
    try:
        common = os.path.commonpath([root_key, destination_key])
    except ValueError as exc:
        raise OSError(
            f"Destination is outside the trusted root: {destination}"
        ) from exc
    if common == root_key:
        try:
            relative = destination.relative_to(root)
        except ValueError:
            relative = Path(os.path.relpath(destination, root))
    else:
        relative = _short_name_relative(root, destination)
    if not relative.parts or relative == Path("."):
        raise OSError("Destination must not be the trusted root itself")
    if any(part in ("", ".", "..") for part in relative.parts):
        raise OSError("Destination contains an unsafe path component")
    return relative


def _short_name_relative(root: Path, destination: Path) -> Path:
    """Return the destination tail below ``root`` despite short-name ancestors.

    The destination's prefix at the root's depth is resolved and compared with
    the resolved root.  If they name the same location, the destination's
    unresolved components below that depth are returned.  Resolving only the
    prefix keeps any short names used *inside* the root in the returned tail so
    the platform writer still traverses and rechecks them by name.
    """
    root_parts = root.parts
    destination_parts = destination.parts
    if len(destination_parts) <= len(root_parts):
        raise OSError(f"Destination is outside the trusted root: {destination}")

    destination_prefix = Path(*destination_parts[: len(root_parts)])
    try:
        same_location = os.path.normcase(
            os.path.normpath(os.fspath(destination_prefix.resolve(strict=False)))
        ) == os.path.normcase(
            os.path.normpath(os.fspath(root.resolve(strict=False)))
        )
    except OSError:
        same_location = False
    if not same_location:
        raise OSError(f"Destination is outside the trusted root: {destination}")

    return Path(*destination_parts[len(root_parts):])


def trusted_relative_path(root: Path, destination: Path) -> Path:
    """Return a containment-checked path relative to ``root``.

    Public counterpart of :func:`_trusted_relative` for callers that need the
    same trusted-root containment rules (for example, backup placement).
    """
    return _trusted_relative(
        _absolute_lexical(root, "trusted root"),
        _absolute_lexical(destination, "destination"),
    )


def _encode_text(text: str, metadata: FileContent | None) -> bytes:
    """Encode UTF-8 text while preserving the source BOM policy."""
    encoded = text.encode("utf-8")
    bom = metadata.bom if metadata is not None else b""
    if bom:
        if not encoded.startswith(bom):
            encoded = bom + encoded
    elif encoded.startswith(codecs.BOM_UTF8):
        # A source file read as utf-8 without BOM must not silently acquire one.
        encoded = encoded[len(codecs.BOM_UTF8):]
    return encoded


def _decode_file_bytes(data: bytes) -> str:
    bom = codecs.BOM_UTF8 if data.startswith(codecs.BOM_UTF8) else b""
    payload = data[len(bom):] if bom else data
    return payload.decode("utf-8")


def _read_all_fd(fd: int) -> bytes:
    chunks: list[bytes] = []
    while True:
        chunk = os.read(fd, 1024 * 1024)
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("Short write while creating temporary file")
        view = view[written:]


def _write_posix(
    *,
    root: Path,
    destination: Path,
    relative: Path,
    encoded: bytes,
    expected_raw: bytes | None,
    metadata: FileContent | None,
) -> None:
    """Write using descriptor-relative POSIX operations."""
    # os.replace() is the operation used below, but the registered
    # descriptor-relative capability for rename/replace is os.rename.
    required = (os.open, os.rename, os.stat, os.unlink)
    if not all(function in os.supports_dir_fd for function in required):
        raise OSError(
            "Descriptor-relative filesystem operations are unavailable; "
            "refusing to write"
        )

    o_nofollow = getattr(os, "O_NOFOLLOW", None)
    o_directory = getattr(os, "O_DIRECTORY", None)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", None)
    if o_nofollow is None or o_directory is None:
        raise OSError(
            "No-follow directory operations are unavailable; refusing to write"
        )
    if expected_raw is not None and o_nonblock is None:
        raise OSError(
            "Nonblocking destination verification is unavailable; refusing to write"
        )

    directory_flags = os.O_RDONLY | int(o_directory) | int(o_nofollow) | int(o_cloexec)
    read_flags = os.O_RDONLY | int(o_nofollow) | int(o_cloexec)
    if o_nonblock is not None:
        read_flags |= int(o_nonblock)
    create_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | int(o_nofollow)
        | int(o_cloexec)
    )

    handles: list[int] = []
    parent_fd = -1
    temporary_name: str | None = None
    temporary_fd = -1
    try:
        anchor_fd = os.open(os.fspath(root.anchor), directory_flags)
        handles.append(anchor_fd)
        current_fd = anchor_fd
        for part in root.parts[1:]:
            current_fd = os.open(part, directory_flags, dir_fd=current_fd)
            handles.append(current_fd)
        root_fd = current_fd

        parent_parts = relative.parts[:-1]
        for part in parent_parts:
            current_fd = os.open(part, directory_flags, dir_fd=current_fd)
            handles.append(current_fd)
        parent_fd = current_fd
        destination_name = relative.parts[-1]

        destination_stat: os.stat_result | None
        try:
            destination_stat = os.stat(
                destination_name, dir_fd=parent_fd, follow_symlinks=False
            )
        except FileNotFoundError:
            destination_stat = None

        if destination_stat is not None:
            if stat.S_ISLNK(destination_stat.st_mode):
                raise OSError(
                    f"Refusing to write through symlink: {destination}"
                )
            if not stat.S_ISREG(destination_stat.st_mode):
                raise OSError(
                    f"Refusing to replace a non-regular file: {destination}"
                )

        if expected_raw is not None:
            if destination_stat is None:
                raise OSError(
                    f"Destination disappeared after review: {destination}"
                )
            read_fd = os.open(
                destination_name, read_flags, dir_fd=parent_fd
            )
            try:
                opened_stat = os.fstat(read_fd)
                if not stat.S_ISREG(opened_stat.st_mode):
                    raise OSError(
                        f"Refusing to read a non-regular file: {destination}"
                    )
                if not os.path.samestat(destination_stat, opened_stat):
                    raise OSError(
                        f"Destination identity changed after review: {destination}"
                    )
                actual_raw = _read_all_fd(read_fd)
            finally:
                os.close(read_fd)
            if actual_raw != expected_raw:
                raise OSError(
                    f"Destination changed after review: {destination}"
                )

        mode = (
            metadata.mode
            if metadata is not None
            else (
                destination_stat.st_mode & 0o7777
                if destination_stat is not None
                else 0o666
            )
        )

        is_new_destination = metadata is None and destination_stat is None
        final_mode = mode
        if is_new_destination:
            # Learn the umask-applied mode from a throwaway probe in the
            # same directory.  This avoids process-global umask changes and
            # lets the real temporary file stay 0o600 until replacement.
            probe_fd = -1
            probe_name: str | None = None
            try:
                for _ in range(16):
                    probe_candidate = (
                        f".{destination_name}."
                        f"{secrets.token_hex(8)}.kimiko.tmp"
                    )
                    try:
                        probe_fd = os.open(
                            probe_candidate,
                            create_flags,
                            0o666,
                            dir_fd=parent_fd,
                        )
                    except FileExistsError:
                        continue
                    probe_name = probe_candidate
                    break
                if probe_name is None:
                    raise OSError("Could not create a unique probe file")
                final_mode = os.fstat(probe_fd).st_mode & 0o7777
            finally:
                if probe_fd != -1:
                    try:
                        os.close(probe_fd)
                    except OSError:
                        pass
                if probe_name is not None:
                    try:
                        os.unlink(probe_name, dir_fd=parent_fd)
                    except OSError:
                        pass

        for _ in range(16):
            candidate = (
                f".{destination_name}.{secrets.token_hex(8)}.kimiko.tmp"
            )
            try:
                temporary_fd = os.open(
                    candidate,
                    create_flags,
                    0o600,
                    dir_fd=parent_fd,
                )
            except FileExistsError:
                continue
            temporary_name = candidate
            break
        if temporary_name is None:
            raise OSError("Could not create a unique temporary file")

        _write_all(temporary_fd, encoded)
        os.fsync(temporary_fd)

        _verify_posix_parent(
            root_fd, parent_parts, parent_fd, directory_flags
        )
        os.replace(
            temporary_name,
            destination_name,
            src_dir_fd=parent_fd,
            dst_dir_fd=parent_fd,
        )
        # The destination is installed; never unlink it from cleanup.
        temporary_name = None
        try:
            getattr(os, "fchmod")(temporary_fd, final_mode)
        except OSError:
            pass
        os.close(temporary_fd)
        temporary_fd = -1
    finally:
        if temporary_fd != -1:
            try:
                os.close(temporary_fd)
            except OSError:
                pass
        if temporary_name is not None:
            try:
                os.unlink(temporary_name, dir_fd=parent_fd)
            except OSError:
                pass
        for fd in reversed(handles):
            try:
                os.close(fd)
            except OSError:
                pass


def _ensure_posix_directory(root: Path, relative: Path) -> None:
    """Create a descriptor-relative directory chain without following links."""
    required = (os.open, os.mkdir)
    if not all(function in os.supports_dir_fd for function in required):
        raise OSError(
            "Descriptor-relative directory operations are unavailable; "
            "refusing to create"
        )

    o_nofollow = getattr(os, "O_NOFOLLOW", None)
    o_directory = getattr(os, "O_DIRECTORY", None)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    if o_nofollow is None or o_directory is None:
        raise OSError(
            "No-follow directory operations are unavailable; refusing to create"
        )

    directory_flags = (
        os.O_RDONLY | int(o_directory) | int(o_nofollow) | int(o_cloexec)
    )
    handles: list[int] = []
    try:
        anchor_fd = os.open(os.fspath(root.anchor), directory_flags)
        handles.append(anchor_fd)
        current_fd = anchor_fd
        for part in root.parts[1:]:
            current_fd = os.open(part, directory_flags, dir_fd=current_fd)
            handles.append(current_fd)
        for part in relative.parts:
            try:
                next_fd = os.open(part, directory_flags, dir_fd=current_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o700, dir_fd=current_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(part, directory_flags, dir_fd=current_fd)
            handles.append(next_fd)
            current_fd = next_fd
    finally:
        for fd in reversed(handles):
            try:
                os.close(fd)
            except OSError:
                pass


def _write_new_posix(
    *,
    root: Path,
    destination: Path,
    relative: Path,
    encoded: bytes,
    mode: int,
) -> None:
    """Create a new file using descriptor-relative POSIX operations."""
    required = (os.open, os.stat, os.unlink)
    if not all(function in os.supports_dir_fd for function in required):
        raise OSError(
            "Descriptor-relative filesystem operations are unavailable; "
            "refusing to create"
        )

    o_nofollow = getattr(os, "O_NOFOLLOW", None)
    o_directory = getattr(os, "O_DIRECTORY", None)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    if o_nofollow is None or o_directory is None:
        raise OSError(
            "No-follow directory operations are unavailable; refusing to create"
        )

    directory_flags = (
        os.O_RDONLY | int(o_directory) | int(o_nofollow) | int(o_cloexec)
    )
    create_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | int(o_nofollow)
        | int(o_cloexec)
    )

    handles: list[int] = []
    parent_fd = -1
    created_fd = -1
    created_stat: os.stat_result | None = None
    destination_name: str | None = None
    try:
        anchor_fd = os.open(os.fspath(root.anchor), directory_flags)
        handles.append(anchor_fd)
        current_fd = anchor_fd
        for part in root.parts[1:]:
            current_fd = os.open(part, directory_flags, dir_fd=current_fd)
            handles.append(current_fd)
        root_fd = current_fd

        parent_parts = relative.parts[:-1]
        for part in parent_parts:
            current_fd = os.open(part, directory_flags, dir_fd=current_fd)
            handles.append(current_fd)
        parent_fd = current_fd
        destination_name = relative.parts[-1]

        _verify_posix_parent(
            root_fd, parent_parts, parent_fd, directory_flags
        )
        created_fd = os.open(
            destination_name,
            create_flags,
            mode,
            dir_fd=parent_fd,
        )
        created_stat = os.fstat(created_fd)
        _write_all(created_fd, encoded)
        os.fsync(created_fd)
        try:
            getattr(os, "fchmod")(created_fd, mode)
        except OSError:
            pass
        os.close(created_fd)
        created_fd = -1
        created_stat = None
    finally:
        if created_fd != -1:
            try:
                os.close(created_fd)
            except OSError:
                pass
        if (
            created_stat is not None
            and destination_name is not None
            and parent_fd != -1
        ):
            try:
                current = os.stat(
                    destination_name,
                    dir_fd=parent_fd,
                    follow_symlinks=False,
                )
                if os.path.samestat(created_stat, current):
                    os.unlink(destination_name, dir_fd=parent_fd)
            except OSError:
                pass
        for fd in reversed(handles):
            try:
                os.close(fd)
            except OSError:
                pass


def _verify_posix_parent(
    root_fd: int,
    parent_parts: tuple[str, ...],
    parent_fd: int,
    directory_flags: int,
) -> None:
    """Fail closed if the opened parent is no longer reachable at its path.

    This re-walks the expected parent path from the trusted-root descriptor and
    compares the resulting directory identity with the already opened parent.
    It detects a directory that was moved or replaced before this check.  A move
    after the check remains a documented limitation; POSIX offers no portable
    primitive that makes this check and the subsequent rename atomic.
    """
    extra_fds: list[int] = []
    try:
        current_fd = root_fd
        try:
            for part in parent_parts:
                current_fd = os.open(part, directory_flags, dir_fd=current_fd)
                extra_fds.append(current_fd)
            parent_stat = os.fstat(parent_fd)
            current_stat = os.fstat(current_fd)
        except OSError as exc:
            raise OSError(
                "Destination parent moved or was substituted during the write"
            ) from exc
        if not os.path.samestat(parent_stat, current_stat):
            raise OSError(
                "Destination parent moved or was substituted during the write"
            )
    finally:
        for fd in reversed(extra_fds):
            try:
                os.close(fd)
            except OSError:
                pass


_WINDOWS_CDEF = """
typedef int BOOL;
typedef unsigned char BOOLEAN;
typedef unsigned char BYTE;
typedef unsigned short USHORT;
typedef unsigned long ULONG;
typedef unsigned long DWORD;
typedef long LONG;
typedef long NTSTATUS;
typedef void *HANDLE;
typedef void *PVOID;
typedef void *PSID;
typedef void *PACL;
typedef void *PSECURITY_DESCRIPTOR;
typedef unsigned long ACCESS_MASK;
typedef unsigned long long uint64_t;
typedef long long intptr_t;
typedef unsigned long long ULONG_PTR;

// Missing Windows-compatible typedefs
typedef unsigned short WORD;
typedef WORD *PWORD;
typedef DWORD *LPDWORD;
typedef void *LPVOID;
typedef const wchar_t *LPCWSTR;
typedef wchar_t *LPWSTR;

typedef union {
    struct {
        DWORD LowPart;
        LONG HighPart;
    } u;
    long long QuadPart;
} LARGE_INTEGER;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    wchar_t *Buffer;
} UNICODE_STRING;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES;

typedef struct {
    union {
        NTSTATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} IO_STATUS_BLOCK;

typedef struct {
    DWORD FileAttributes;
    DWORD ReparseTag;
} FILE_ATTRIBUTE_TAG_INFO;

typedef struct {
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    LARGE_INTEGER ChangeTime;
    DWORD FileAttributes;
} FILE_BASIC_INFO;

typedef struct {
    union {
        BOOLEAN ReplaceIfExists;
        DWORD Flags;
    };
    HANDLE RootDirectory;
    DWORD FileNameLength;
    wchar_t FileName[1];
} FILE_RENAME_INFORMATION;

typedef struct {
    BOOLEAN DeleteFile;
} FILE_DISPOSITION_INFO;

typedef struct {
    DWORD FileAttributes;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER LastWriteTime;
    DWORD VolumeSerialNumber;
    DWORD FileSizeHigh;
    DWORD FileSizeLow;
    DWORD NumberOfLinks;
    DWORD FileIndexHigh;
    DWORD FileIndexLow;
} BY_HANDLE_FILE_INFORMATION;

// Security descriptor structures
typedef struct {
    BYTE Revision;
    BYTE Sbz1;
    WORD Control;
    PSID Owner;
    PSID Group;
    PACL Sacl;
    PACL Dacl;
} SECURITY_DESCRIPTOR;

typedef struct {
    BYTE Revision;
    BYTE Sbz1;
    WORD Control;
    DWORD Owner;
    DWORD Group;
    DWORD Sacl;
    DWORD Dacl;
} SECURITY_DESCRIPTOR_RELATIVE;

// ACE structures
typedef struct {
    BYTE AceType;
    BYTE AceFlags;
    WORD AceSize;
} ACE_HEADER;

typedef struct {
    ACE_HEADER Header;
    DWORD Mask;
    // SID follows
} ACCESS_ALLOWED_ACE;

typedef struct {
    ACE_HEADER Header;
    DWORD Mask;
    // SID follows
} ACCESS_DENIED_ACE;

typedef struct {
    ACE_HEADER Header;
    DWORD Mask;
    // SID follows
} SYSTEM_MANDATORY_LABEL_ACE;

// ACL structures
typedef struct {
    BYTE AclRevision;
    BYTE Sbz1;
    WORD AclSize;
    WORD AceCount;
    WORD Sbz2;
} ACL_HEADER;

typedef struct {
    DWORD AceCount;
    DWORD AclBytesInUse;
    DWORD AclBytesFree;
} ACL_SIZE_INFORMATION;

// LocalFree
typedef HANDLE HLOCAL;
HLOCAL LocalFree(
    HLOCAL hMem
);

NTSTATUS NtOpenFile(
    HANDLE *FileHandle,
    ACCESS_MASK DesiredAccess,
    OBJECT_ATTRIBUTES *ObjectAttributes,
    IO_STATUS_BLOCK *IoStatusBlock,
    ULONG ShareAccess,
    ULONG OpenOptions
);
NTSTATUS NtCreateFile(
    HANDLE *FileHandle,
    ACCESS_MASK DesiredAccess,
    OBJECT_ATTRIBUTES *ObjectAttributes,
    IO_STATUS_BLOCK *IoStatusBlock,
    void *AllocationSize,
    ULONG FileAttributes,
    ULONG ShareAccess,
    ULONG CreateDisposition,
    ULONG CreateOptions,
    PVOID EaBuffer,
    ULONG EaLength
);
NTSTATUS NtSetInformationFile(
    HANDLE FileHandle,
    IO_STATUS_BLOCK *IoStatusBlock,
    PVOID FileInformation,
    ULONG Length,
    int FileInformationClass
);
NTSTATUS NtQueryInformationFile(
    HANDLE FileHandle,
    IO_STATUS_BLOCK *IoStatusBlock,
    PVOID FileInformation,
    ULONG Length,
    int FileInformationClass
);
HANDLE CreateFileW(
    const wchar_t *lpFileName,
    DWORD dwDesiredAccess,
    DWORD dwShareMode,
    PVOID lpSecurityAttributes,
    DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes,
    HANDLE hTemplateFile
);
BOOL CloseHandle(HANDLE hObject);
DWORD GetLastError(void);
BOOL GetFileInformationByHandleEx(
    HANDLE hFile,
    int FileInformationClass,
    PVOID lpFileInformation,
    DWORD dwBufferSize
);
BOOL SetFileInformationByHandle(
    HANDLE hFile,
    int FileInformationClass,
    PVOID lpFileInformation,
    DWORD dwBufferSize
);
DWORD GetFinalPathNameByHandleW(
    HANDLE hFile,
    wchar_t *lpszFilePath,
    DWORD cchFilePath,
    DWORD dwFlags
);
BOOL GetFileInformationByHandle(
    HANDLE hFile,
    BY_HANDLE_FILE_INFORMATION *lpFileInformation
);

// Security descriptor APIs
BOOL InitializeSecurityDescriptor(
    PSECURITY_DESCRIPTOR pSecurityDescriptor,
    DWORD dwRevision
);
BOOL SetSecurityDescriptorOwner(
    PSECURITY_DESCRIPTOR pSecurityDescriptor,
    PSID pOwner,
    BOOL bDefaulted
);
BOOL SetSecurityDescriptorGroup(
    PSECURITY_DESCRIPTOR pSecurityDescriptor,
    PSID pGroup,
    BOOL bDefaulted
);
BOOL SetSecurityDescriptorDacl(
    PSECURITY_DESCRIPTOR pSecurityDescriptor,
    BOOL bDaclPresent,
    PACL pDacl,
    BOOL bDaclDefaulted
);
BOOL SetSecurityDescriptorSacl(
    PSECURITY_DESCRIPTOR pSecurityDescriptor,
    BOOL bSaclPresent,
    PACL pSacl,
    BOOL bSaclDefaulted
);
BOOL SetSecurityDescriptorControl(
    PSECURITY_DESCRIPTOR pSecurityDescriptor,
    WORD ControlBitsOfInterest,
    WORD ControlBitsToSet
);
BOOL IsValidSecurityDescriptor(
    PSECURITY_DESCRIPTOR pSecurityDescriptor
);
DWORD GetSecurityDescriptorLength(
    PSECURITY_DESCRIPTOR pSecurityDescriptor
);
BOOL GetSecurityDescriptorControl(
    PSECURITY_DESCRIPTOR pSecurityDescriptor,
    PWORD pControl,
    PWORD pRevision
);
BOOL MakeSelfRelativeSD(
    PSECURITY_DESCRIPTOR pAbsoluteSecurityDescriptor,
    PSECURITY_DESCRIPTOR pRelativeSecurityDescriptor,
    LPDWORD lpdwBufferLength
);

// ACL APIs
BOOL InitializeAcl(
    PACL pAcl,
    DWORD dwAclLength,
    DWORD dwAclRevision
);
BOOL AddAccessAllowedAce(
    PACL pAcl,
    DWORD dwAclRevision,
    DWORD AccessMask,
    PSID pSid
);
BOOL AddAccessDeniedAce(
    PACL pAcl,
    DWORD dwAclRevision,
    DWORD AccessMask,
    PSID pSid
);
BOOL AddAce(
    PACL pAcl,
    DWORD dwAclRevision,
    DWORD dwStartingAceIndex,
    LPVOID pAceList,
    DWORD nAceListLength
);
BOOL GetAce(
    PACL pAcl,
    DWORD dwAceIndex,
    LPVOID *pAce
);
BOOL GetAclInformation(
    PACL pAcl,
    LPVOID pAclInformation,
    DWORD nAclInformationLength,
    DWORD dwAclInformationClass
);

// SID APIs
BOOL ConvertStringSidToSidW(
    LPCWSTR StringSid,
    PSID *Sid
);
BOOL ConvertSidToStringSidW(
    PSID Sid,
    LPWSTR *StringSid
);
DWORD GetLengthSid(
    PSID pSid
);
BOOL CopySid(
    DWORD nDestinationSidLength,
    PSID pDestinationSid,
    PSID pSourceSid
);

// Security info APIs
DWORD GetSecurityInfo(
    HANDLE hObject,
    DWORD ObjectType,
    DWORD SecurityInfo,
    PSID *ppsidOwner,
    PSID *ppsidGroup,
    PACL *ppDacl,
    PACL *ppSacl,
    PSECURITY_DESCRIPTOR *ppSecurityDescriptor
);
"""


class _WindowsWriter:
    """Handle-relative Windows replacement with no path-based final rename."""

    _FILE_TRAVERSE = 0x20
    _FILE_READ_ATTRIBUTES = 0x80
    _FILE_ADD_FILE = 0x2
    _FILE_ADD_SUBDIRECTORY = 0x4
    _FILE_READ_DATA = 0x1
    _FILE_WRITE_DATA = 0x2
    _FILE_WRITE_ATTRIBUTES = 0x100
    _DELETE = 0x00010000
    _READ_CONTROL = 0x00020000
    _SYNCHRONIZE = 0x00100000
    _FILE_SHARE_READ = 0x1
    _FILE_SHARE_WRITE = 0x2
    _FILE_SHARE_DELETE = 0x4
    _OPEN_EXISTING = 3
    _FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    _FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    _OBJ_CASE_INSENSITIVE = 0x40
    _FILE_DIRECTORY_FILE = 0x00000001
    _FILE_NON_DIRECTORY_FILE = 0x00000040
    _FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020
    _FILE_OPEN_REPARSE_POINT = 0x00200000
    _FILE_CREATE = 2
    _FILE_ATTRIBUTE_NORMAL = 0x80
    _FILE_ATTRIBUTE_REPARSE_POINT = 0x400
    _FILE_ATTRIBUTE_READONLY = 0x1
    _FILE_ATTRIBUTE_TAG_INFO = 9
    _FILE_BASIC_INFO_CLASS = 0
    _FILE_RENAME_INFORMATION_CLASS = 10
    _FILE_DISPOSITION_INFORMATION_CLASS = 4

    # Security information flags
    _OWNER_SECURITY_INFORMATION = 0x00000001
    _GROUP_SECURITY_INFORMATION = 0x00000002
    _DACL_SECURITY_INFORMATION = 0x00000004
    _SACL_SECURITY_INFORMATION = 0x00000008
    _LABEL_SECURITY_INFORMATION = 0x00000010
    _PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000

    # SE_OBJECT_TYPE
    _SE_FILE_OBJECT = 1

    # ACE types
    _ACCESS_ALLOWED_ACE_TYPE = 0x0
    _ACCESS_DENIED_ACE_TYPE = 0x1
    _SYSTEM_MANDATORY_LABEL_ACE_TYPE = 0x11

    # Control flags
    _SE_DACL_PRESENT = 0x0004
    _SE_DACL_DEFAULTED = 0x0008
    _SE_DACL_AUTO_INHERIT_REQ = 0x0100
    _SE_DACL_AUTO_INHERITED = 0x0200
    _SE_DACL_PROTECTED = 0x1000
    _SE_SACL_PRESENT = 0x0010
    _SE_SACL_DEFAULTED = 0x0020
    _SE_SACL_AUTO_INHERIT_REQ = 0x0400
    _SE_SACL_AUTO_INHERITED = 0x0800
    _SE_SACL_PROTECTED = 0x2000
    _SE_SELF_RELATIVE = 0x8000
    _INHERITED_ACE_FLAG = 0x10
    _DACL_CONTROL_MASK = (
        _SE_DACL_PRESENT
        | _SE_DACL_DEFAULTED
        | _SE_DACL_AUTO_INHERIT_REQ
        | _SE_DACL_AUTO_INHERITED
        | _SE_DACL_PROTECTED
    )

    # Reparse tags
    _IO_REPARSE_TAG_SYMLINK = 0xA000000C
    _IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003

    # ACL revisions
    _ACL_REVISION = 2
    _ACL_REVISION_DS = 4
    _ERROR_INSUFFICIENT_BUFFER = 122
    _SECURITY_DESCRIPTOR_REVISION = 1

    _STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034
    _STATUS_OBJECT_NAME_COLLISION = 0xC0000035

    def _get_file_id(self, handle: Any) -> tuple[int, int, int] | None:
        """Return (volume_serial, file_index_high, file_index_low) for a handle.

        Returns None if the file ID cannot be determined.
        """
        info = self.ffi.new("BY_HANDLE_FILE_INFORMATION *")
        if not self.kernel32.GetFileInformationByHandle(handle, info):
            return None
        return (
            int(info.VolumeSerialNumber),
            int(info.FileIndexHigh),
            int(info.FileIndexLow),
        )

    def __init__(self) -> None:
        try:
            from cffi import FFI  # type: ignore[import-untyped]
        except Exception as exc:  # pragma: no cover - missing dependency
            raise OSError(
                "Windows secure writes require the cffi runtime; refusing to write"
            ) from exc

        self.ffi: Any = FFI()
        self.ffi.cdef(_WINDOWS_CDEF)
        if self.ffi.sizeof("intptr_t") != self.ffi.sizeof("void *"):
            raise OSError(
                "Secure Windows writes require a 64-bit process; refusing to write"
            )
        try:
            self.ntdll: Any = self.ffi.dlopen("ntdll.dll")
            self.kernel32: Any = self.ffi.dlopen("kernel32.dll")
            self.advapi32: Any = self.ffi.dlopen("advapi32.dll")
        except Exception as exc:  # pragma: no cover - unusual host failure
            raise OSError(
                "Windows secure-write primitives are unavailable; refusing to write"
            ) from exc
        self.invalid_handle: Any = self.ffi.cast(
            "HANDLE", self.ffi.cast("intptr_t", -1)
        )

    def _sid_bytes_from_string(self, sid_string: str) -> bytes:
        """Convert a string SID to raw bytes."""
        sid_ptr = self.ffi.new("PSID *")
        if not self.advapi32.ConvertStringSidToSidW(sid_string, self.ffi.byref(sid_ptr)):
            raise OSError(f"ConvertStringSidToSidW failed: {self._last_error()}")
        try:
            length = int(self.advapi32.GetLengthSid(sid_ptr[0]))
            if length <= 0:
                raise OSError(f"GetLengthSid returned {length} for {sid_string!r}")
            buffer = self.ffi.new("char[]", length)
            if not self.advapi32.CopySid(
                length,
                self.ffi.cast("PSID", buffer),
                sid_ptr[0],
            ):
                raise OSError(f"CopySid failed: {self._last_error()}")
            return bytes(buffer)
        finally:
            self.kernel32.LocalFree(sid_ptr[0])

    def _build_self_relative_sd(
        self,
        owner_sid_bytes: bytes,
        dacl_entries: tuple[tuple[int, int, str, bytes], ...] | None = None,
        label_sid_bytes: bytes | None = None,
        label_mask: int = 0,
        label_ace_flags: int = 0,
        dacl_control: int = 0,
        sacl_control: int = 0,
        label_ace_raw: bytes | None = None,
        dacl_is_null: bool = False,
    ) -> tuple[Any, Any, Any, Any | None, Any | None, Any | None]:
        """
        Build a self-relative security descriptor with owner, DACL, and optional label.

        Args:
            owner_sid_bytes: Owner SID as bytes.
            dacl_entries: Tuple of (ace_type, mask, sid_string, ace_raw_bytes) for each ACE.
                          ace_raw_bytes must contain the full raw ACE bytes to preserve
                          unknown ACE types and exact byte layout. None represents an
                          absent DACL unless dacl_is_null is True. An empty tuple creates
                          a present, empty DACL.
            label_sid_bytes: Optional label SID bytes for mandatory integrity label.
            label_mask: Mandatory label mask (default 0).
            label_ace_flags: Label ACE flags (default 0).
            dacl_control: DACL control flags to preserve (e.g., SE_DACL_PROTECTED).
            sacl_control: SACL control flags to preserve (e.g., SE_SACL_PROTECTED).
            label_ace_raw: Optional raw bytes of the label ACE to preserve exactly.

        Returns:
            A tuple of (relative_ptr, relative_buffer, absolute_buffer, dacl_buffer,
                        sacl_buffer, label_ace_buffer) where the pointer is the
                        self-relative SD and the buffers must be kept alive.
                        dacl_buffer is None for an absent or NULL DACL.
        """
        owner_buffer = self.ffi.new("char[]", owner_sid_bytes)
        owner_ptr = self.ffi.cast("PSID", owner_buffer)

        # Build DACL - preserve raw ACE bytes using AddAce
        dacl_ptr = self.ffi.NULL
        dacl_buffer = None
        if dacl_is_null and dacl_entries is not None:
            raise ValueError("dacl_is_null cannot be combined with DACL ACE entries")
        # Windows distinguishes absent (False, NULL) from NULL (True, NULL).
        # An empty tuple builds a present ACL with zero ACEs.
        dacl_present = dacl_entries is not None or dacl_is_null

        if dacl_entries is not None:
            acl_size = self.ffi.sizeof("ACL_HEADER") + sum(
                len(ace_raw) for _ace_type, _mask, _sid_string, ace_raw in dacl_entries
            )
            object_ace_types = {0x05, 0x06, 0x07, 0x08, 0x0B, 0x0C, 0x0F, 0x10}
            acl_revision = (
                self._ACL_REVISION_DS
                if any(ace_raw and ace_raw[0] in object_ace_types
                       for _ace_type, _mask, _sid_string, ace_raw in dacl_entries)
                else self._ACL_REVISION
            )

            dacl_buffer = self.ffi.new("char[]", acl_size)
            dacl_ptr = self.ffi.cast("PACL", dacl_buffer)
            if not self.advapi32.InitializeAcl(dacl_ptr, acl_size, acl_revision):
                raise OSError(f"InitializeAcl failed: {self._last_error()}")

            for _ace_type, _mask, _sid_string, ace_raw in dacl_entries:
                # Add the captured ACE bytes directly; do not reinterpret their SIDs.
                if not self.advapi32.AddAce(
                    dacl_ptr,
                    acl_revision,
                    0xFFFFFFFF,  # append at end
                    self.ffi.cast("LPVOID", self.ffi.new("char[]", ace_raw)),
                    len(ace_raw),
                ):
                    raise OSError(f"AddAce failed: {self._last_error()}")

        # Build absolute security descriptor
        absolute_buffer = self.ffi.new("char[]", 1024)
        absolute_ptr = self.ffi.cast("PSECURITY_DESCRIPTOR", absolute_buffer)
        if not self.advapi32.InitializeSecurityDescriptor(
            absolute_ptr, self._SECURITY_DESCRIPTOR_REVISION
        ):
            raise OSError(f"InitializeSecurityDescriptor failed: {self._last_error()}")

        if not self.advapi32.SetSecurityDescriptorOwner(
            absolute_ptr, owner_ptr, False
        ):
            raise OSError(f"SetSecurityDescriptorOwner failed: {self._last_error()}")

        if not self.advapi32.SetSecurityDescriptorDacl(
            absolute_ptr, dacl_present, dacl_ptr, False
        ):
            raise OSError(f"SetSecurityDescriptorDacl failed: {self._last_error()}")

        # Preserve original DACL control flags (don't force SE_DACL_PROTECTED)
        dacl_control_preserved = dacl_control & (
            self._SE_DACL_PROTECTED | self._SE_DACL_DEFAULTED |
            self._SE_DACL_AUTO_INHERIT_REQ | self._SE_DACL_AUTO_INHERITED
        )
        if dacl_control_preserved != 0:
            if not self.advapi32.SetSecurityDescriptorControl(
                absolute_ptr,
                dacl_control_preserved,
                dacl_control_preserved,
            ):
                raise OSError(f"SetSecurityDescriptorControl failed: {self._last_error()}")

        sacl_buffer: Any = None
        sacl_ptr = self.ffi.NULL
        label_ace_buffer: Any = None
        if label_sid_bytes is not None:
            if label_ace_raw is not None:
                # Preserve raw label ACE bytes
                label_ace_raw_bytes = label_ace_raw
            else:
                # Fallback: construct label ACE (legacy behavior)
                label_ace_size = (
                    self.ffi.sizeof("SYSTEM_MANDATORY_LABEL_ACE") + len(label_sid_bytes)
                )
                mutable_label_ace = bytearray(label_ace_size)
                label_ace_view = memoryview(mutable_label_ace)
                label_ace_view[0] = self._SYSTEM_MANDATORY_LABEL_ACE_TYPE  # AceType
                label_ace_view[1] = label_ace_flags  # AceFlags
                # ACE_HEADER is 4 bytes; the access mask occupies bytes 4 through 7.
                label_ace_view[2:4] = len(mutable_label_ace).to_bytes(2, "little")
                label_ace_view[4:8] = label_mask.to_bytes(4, "little")
                # label_sid_bytes is already a binary SID; preserve it directly.
                if (
                    len(label_sid_bytes) < 8
                    or len(label_sid_bytes) != 8 + 4 * label_sid_bytes[1]
                ):
                    raise ValueError("label_sid_bytes is not a valid binary SID")
                mutable_label_ace[self.ffi.sizeof("SYSTEM_MANDATORY_LABEL_ACE"):] = (
                    label_sid_bytes
                )
                label_ace_raw_bytes = bytes(mutable_label_ace)

            # Use raw label ACE bytes if provided, otherwise use constructed ones
            final_label_ace_raw = (
                label_ace_raw
                if label_ace_raw is not None
                else label_ace_raw_bytes
            )
            sacl_size = self.ffi.sizeof("ACL_HEADER") + len(final_label_ace_raw)
            sacl_buffer = self.ffi.new("char[]", sacl_size)
            sacl_ptr = self.ffi.cast("PACL", sacl_buffer)
            if not self.advapi32.InitializeAcl(sacl_ptr, sacl_size, self._ACL_REVISION):
                raise OSError(f"InitializeAcl (SACL) failed: {self._last_error()}")

            if not self.advapi32.AddAce(
                sacl_ptr,
                self._ACL_REVISION,
                0xFFFFFFFF,
                self.ffi.cast("LPVOID", self.ffi.new("char[]", final_label_ace_raw)),
                len(final_label_ace_raw),
            ):
                raise OSError(f"AddAce (label) failed: {self._last_error()}")

            if not self.advapi32.SetSecurityDescriptorSacl(
                absolute_ptr, True, sacl_ptr, False
            ):
                raise OSError(f"SetSecurityDescriptorSacl failed: {self._last_error()}")

        # Preserve original SACL control flags (don't force SE_SACL_PROTECTED)
        # Apply SACL control flags independently of label presence
        sacl_control_preserved = sacl_control & (
            self._SE_SACL_PROTECTED | self._SE_SACL_DEFAULTED |
            self._SE_SACL_AUTO_INHERIT_REQ | self._SE_SACL_AUTO_INHERITED
        )
        if sacl_control_preserved != 0:
            if not self.advapi32.SetSecurityDescriptorControl(
                absolute_ptr,
                sacl_control_preserved,
                sacl_control_preserved,
            ):
                raise OSError(
                    f"SetSecurityDescriptorControl (SACL) failed: {self._last_error()}"
                )

        if not self.advapi32.IsValidSecurityDescriptor(absolute_ptr):
            raise OSError("Constructed absolute security descriptor is invalid")

        # Query the required size, then allocate exactly the space Windows reports.
        relative_size = self.ffi.new("DWORD *", 0)
        if self.advapi32.MakeSelfRelativeSD(
            absolute_ptr, self.ffi.NULL, relative_size
        ):
            raise OSError("MakeSelfRelativeSD unexpectedly succeeded without an output buffer")
        size_error = self._last_error()
        if size_error != self._ERROR_INSUFFICIENT_BUFFER or relative_size[0] == 0:
            raise OSError(
                f"MakeSelfRelativeSD size query failed: {size_error}"
            )

        relative_buffer = self.ffi.new("char[]", int(relative_size[0]))
        relative_ptr = self.ffi.cast("PSECURITY_DESCRIPTOR", relative_buffer)
        if not self.advapi32.MakeSelfRelativeSD(
            absolute_ptr, relative_ptr, relative_size
        ):
            raise OSError(f"MakeSelfRelativeSD failed: {self._last_error()}")

        if not self.advapi32.IsValidSecurityDescriptor(relative_ptr):
            raise OSError("Constructed self-relative security descriptor is invalid")

        # Return pointer and all buffers that must be kept alive
        return (
            relative_ptr,
            relative_buffer,
            absolute_buffer,
            dacl_buffer,
            sacl_buffer,
            label_ace_buffer,
        )

    def _capture_security_snapshot(self, handle: Any) -> SecuritySnapshot:
        """Capture security metadata from a verified destination handle.

        Uses GetSecurityInfo to retrieve the security descriptor directly from
        the handle, then extracts and copies all required metadata. The returned
        snapshot owns all its data and does not reference any Windows-allocated
        memory that will be freed.

        Fails closed if required owner or DACL information cannot be captured.
        The mandatory integrity label is optional: a valid security descriptor
        may have no SACL label, and that absence is preserved rather than
        treated as a retrieval failure. SACL control flags are best-effort.
        """
        # First, get required info: owner, group, dacl, label (no SACL - requires privilege)
        required_info = (
            self._OWNER_SECURITY_INFORMATION
            | self._GROUP_SECURITY_INFORMATION
            | self._DACL_SECURITY_INFORMATION
            | self._LABEL_SECURITY_INFORMATION
        )

        p_sid_owner = self.ffi.new("PSID *")
        p_sid_group = self.ffi.new("PSID *")
        p_dacl = self.ffi.new("PACL *")
        p_sacl = self.ffi.new("PACL *")  # Will be NULL since we don't request SACL
        pp_security_descriptor = self.ffi.new("PSECURITY_DESCRIPTOR *")

        try:
            result = self.advapi32.GetSecurityInfo(
                handle,
                self._SE_FILE_OBJECT,
                required_info,
                p_sid_owner,
                p_sid_group,
                p_dacl,
                p_sacl,
                pp_security_descriptor,
            )
            if result != 0:
                raise OSError(f"GetSecurityInfo failed: {result}")

            # Capture owner SID
            owner_sid = p_sid_owner[0]
            if owner_sid == self.ffi.NULL:
                raise OSError("GetSecurityInfo returned NULL owner SID")
            owner_sid_len = int(self.advapi32.GetLengthSid(owner_sid))
            if owner_sid_len <= 0:
                raise OSError(f"GetLengthSid returned {owner_sid_len} for owner SID")
            owner_buffer = self.ffi.new("char[]", owner_sid_len)
            if not self.advapi32.CopySid(
                owner_sid_len,
                self.ffi.cast("PSID", owner_buffer),
                owner_sid,
            ):
                raise OSError(f"CopySid failed for owner SID: {self._last_error()}")
            owner_sid_bytes = bytes(self.ffi.buffer(owner_buffer, owner_sid_len))

            # Get security descriptor control flags
            control = self.ffi.new("WORD *")
            revision = self.ffi.new("WORD *")
            if not self.advapi32.GetSecurityDescriptorControl(
                pp_security_descriptor[0], control, revision
            ):
                raise OSError(f"GetSecurityDescriptorControl failed: {self._last_error()}")
            sd_control = int(control[0])

            # Extract DACL information
            dacl_present = (sd_control & self._SE_DACL_PRESENT) != 0
            dacl_control = sd_control & (
                self._SE_DACL_PRESENT
                | self._SE_DACL_DEFAULTED
                | self._SE_DACL_AUTO_INHERIT_REQ
                | self._SE_DACL_AUTO_INHERITED
                | self._SE_DACL_PROTECTED
            )

            dacl_raw: bytes | None = None
            dacl_state: str

            if not dacl_present:
                # DACL is absent (not present in security descriptor)
                dacl_state = "absent"
                dacl_raw = None
            else:
                dacl_ptr = p_dacl[0]
                if dacl_ptr == self.ffi.NULL:
                    # DACL is present but NULL (allows all access)
                    dacl_state = "null"
                    dacl_raw = None
                else:
                    # DACL is present and has a pointer - get its size and copy
                    acl_size_info = self.ffi.new("ACL_SIZE_INFORMATION *")
                    if not self.advapi32.GetAclInformation(
                        dacl_ptr,
                        acl_size_info,
                        self.ffi.sizeof("ACL_SIZE_INFORMATION"),
                        2,  # AclSizeInformation
                    ):
                        raise OSError(f"GetAclInformation failed: {self._last_error()}")

                    acl_bytes_in_use = int(acl_size_info.AclBytesInUse)
                    ace_count = int(acl_size_info.AceCount)
                    if ace_count == 0:
                        dacl_state = "empty"
                    else:
                        dacl_state = "populated"
                    if acl_bytes_in_use < self.ffi.sizeof("ACL_HEADER"):
                        raise OSError(
                            "GetAclInformation returned an invalid DACL byte count"
                        )
                    # Keep the ACL header as well as every used ACE byte. An
                    # empty ACL still has an ACL header and is not represented
                    # by AclBytesInUse == 0.
                    dacl_raw = bytes(
                        self.ffi.buffer(dacl_ptr, acl_bytes_in_use)
                    )

            # Extract mandatory integrity label from the label ACE in SACL
            # (LABEL_SECURITY_INFORMATION puts the label ACE in the returned SACL)
            label_sid: bytes | None = None
            label_ace_raw: bytes | None = None

            sacl_ptr = p_sacl[0]
            if sacl_ptr != self.ffi.NULL:
                acl_size_info = self.ffi.new("ACL_SIZE_INFORMATION *")
                if self.advapi32.GetAclInformation(
                    sacl_ptr,
                    acl_size_info,
                    self.ffi.sizeof("ACL_SIZE_INFORMATION"),
                    2,  # AclSizeInformation
                ):
                    ace_count = int(acl_size_info.AceCount)
                    for i in range(ace_count):
                        ace_ptr = self.ffi.new("LPVOID *")
                        if self.advapi32.GetAce(sacl_ptr, i, ace_ptr):
                            ace = self.ffi.cast("ACE_HEADER *", ace_ptr[0])
                            if ace.AceType == self._SYSTEM_MANDATORY_LABEL_ACE_TYPE:
                                # Found mandatory label ACE
                                ace_size = int(ace.AceSize)
                                label_ace_raw = bytes(self.ffi.buffer(ace_ptr[0], ace_size))
                                # Extract SID from the ACE (after ACE_HEADER + ACCESS_MASK)
                                # SYSTEM_MANDATORY_LABEL_ACE: Header(4) + Mask(4),
                                # then SID.
                                sid_ptr = self.ffi.cast(
                                    "PSID",
                                    self.ffi.cast("char *", ace_ptr[0]) + 8,
                                )
                                sid_len = int(self.advapi32.GetLengthSid(sid_ptr))
                                if sid_len > 0:
                                    label_buffer = self.ffi.new("char[]", sid_len)
                                    if self.advapi32.CopySid(
                                        sid_len,
                                        self.ffi.cast("PSID", label_buffer),
                                        sid_ptr,
                                    ):
                                        label_sid = bytes(self.ffi.buffer(label_buffer, sid_len))
                                break

            # A mandatory integrity label is optional.  An ordinary file may
            # legitimately have no SACL label; preserve that absence instead of
            # treating it as a failure to retrieve required metadata.

            # SACL control flags are best-effort. The supplied handle must have
            # ACCESS_SYSTEM_SECURITY and the caller must hold SeSecurityPrivilege.
            # Do not report zero flags when access was denied: None means the
            # SACL control flags could not be observed.
            sacl_control: int | None = None
            p_sacl2 = self.ffi.new("PACL *")
            pp_sd2 = self.ffi.new("PSECURITY_DESCRIPTOR *")
            try:
                result_sacl = self.advapi32.GetSecurityInfo(
                    handle,
                    self._SE_FILE_OBJECT,
                    self._SACL_SECURITY_INFORMATION,
                    self.ffi.NULL,  # owner
                    self.ffi.NULL,  # group
                    self.ffi.NULL,  # dacl
                    p_sacl2,
                    pp_sd2,
                )
                if result_sacl == 0:
                    control2 = self.ffi.new("WORD *")
                    revision2 = self.ffi.new("WORD *")
                    if self.advapi32.GetSecurityDescriptorControl(
                        pp_sd2[0], control2, revision2
                    ):
                        sd_control2 = int(control2[0])
                        sacl_control = sd_control2 & (
                            self._SE_SACL_PRESENT
                            | self._SE_SACL_DEFAULTED
                            | self._SE_SACL_AUTO_INHERIT_REQ
                            | self._SE_SACL_AUTO_INHERITED
                            | self._SE_SACL_PROTECTED
                        )
                    # A failed control query leaves sacl_control as None: the
                    # optional SACL flags remain unobserved rather than fatal.
                # ERROR_ACCESS_DENIED and other retrieval errors leave this
                # explicitly unavailable; SACL capture is not required here.
            finally:
                if pp_sd2[0] != self.ffi.NULL:
                    self.kernel32.LocalFree(pp_sd2[0])

            return SecuritySnapshot(
                owner_sid=owner_sid_bytes,
                dacl_state=dacl_state,
                dacl_control=dacl_control,
                dacl_raw=dacl_raw,
                label_sid=label_sid,
                label_ace_raw=label_ace_raw,
                sacl_control=sacl_control,
            )
        finally:
            # Always free the security descriptor returned by GetSecurityInfo
            if pp_security_descriptor[0] != self.ffi.NULL:
                self.kernel32.LocalFree(pp_security_descriptor[0])

    def _verify_temp_dacl(
        self, handle: Any, expected: SecuritySnapshot
    ) -> None:
        """Verify that a file's owner, integrity label, and DACL match.

        The file is inspected through its existing ``handle`` using the same
        ``GetSecurityInfo`` path as destination capture.  Verification fails
        closed with ``OSError`` when required metadata cannot be retrieved,
        when the expected snapshot is malformed, or when the actual security
        metadata does not meet the comparison baseline.

        Comparison baseline:

        * The owner SID must match exactly.
        * The mandatory integrity label SID and raw label ACE must match
          exactly.  An expected absent label requires the actual label to be
          absent too; unexpected presence or absence is a failure.
        * A protected DACL must match exactly: same state, same DACL control
          flags, and the same raw ACE bytes in the same order.
        * An unprotected DACL must preserve every expected explicit
          (non-inherited) ACE exactly and in order.  Additional inherited ACEs
          added by Windows are allowed, and expected inherited ACEs are not
          required to reappear because Windows may recompute inheritance.
        * An absent or NULL DACL must be reproduced exactly; a different state
          is never accepted as an equivalent replacement.
        """
        if not isinstance(expected, SecuritySnapshot):
            raise OSError("Expected DACL snapshot has an invalid type")
        if expected.dacl_state not in ("absent", "null", "empty", "populated"):
            raise OSError(
                f"Expected DACL has unknown state {expected.dacl_state!r}"
            )
        if expected.dacl_control & ~self._DACL_CONTROL_MASK:
            raise OSError("Expected DACL control flags contain unsupported bits")
        expected_present = bool(
            expected.dacl_control & self._SE_DACL_PRESENT
        )
        if expected.dacl_state == "absent" and expected_present:
            raise OSError("Expected absent DACL reports SE_DACL_PRESENT")
        if expected.dacl_state != "absent" and not expected_present:
            raise OSError(
                f"Expected DACL state {expected.dacl_state!r} lacks "
                "SE_DACL_PRESENT"
            )
        if expected.dacl_state in ("absent", "null"):
            if expected.dacl_raw is not None:
                raise OSError(
                    f"Expected DACL state {expected.dacl_state!r} has raw bytes"
                )
        elif expected.dacl_raw is None:
            raise OSError(
                f"Expected DACL state {expected.dacl_state!r} has no raw bytes"
            )

        expected_aces = self._dacl_aces_for_verification(expected, "Expected")
        actual = self._capture_security_snapshot(handle)

        if actual.owner_sid != expected.owner_sid:
            raise OSError(
                "Temporary file owner SID mismatch: "
                f"expected {expected.owner_sid.hex()}, "
                f"got {actual.owner_sid.hex()}"
            )
        if actual.label_sid != expected.label_sid:
            raise OSError(
                "Temporary file mandatory integrity label SID mismatch: "
                f"expected {expected.label_sid!r}, "
                f"got {actual.label_sid!r}"
            )
        if actual.label_ace_raw != expected.label_ace_raw:
            raise OSError(
                "Temporary file mandatory integrity label ACE mismatch"
            )

        actual_aces = self._dacl_aces_for_verification(actual, "Actual")

        expected_protected = bool(
            expected.dacl_control & self._SE_DACL_PROTECTED
        )
        actual_protected = bool(actual.dacl_control & self._SE_DACL_PROTECTED)
        if expected_protected != actual_protected:
            raise OSError(
                "Temporary file DACL protection mismatch: "
                f"expected protected={expected_protected}, "
                f"got protected={actual_protected}"
            )

        if expected_protected:
            if actual.dacl_state != expected.dacl_state:
                raise OSError(
                    "Temporary file DACL state mismatch: "
                    f"expected {expected.dacl_state!r}, "
                    f"got {actual.dacl_state!r}"
                )
            expected_control = expected.dacl_control & self._DACL_CONTROL_MASK
            actual_control = actual.dacl_control & self._DACL_CONTROL_MASK
            if actual_control != expected_control:
                raise OSError(
                    "Temporary file DACL control mismatch: "
                    f"expected 0x{expected_control:04X}, "
                    f"got 0x{actual_control:04X}"
                )
            if actual_aces != expected_aces:
                raise OSError(
                    "Temporary file protected DACL ACEs differ from the "
                    "expected snapshot"
                )
            return

        # Unprotected DACLs may receive inherited ACEs from the parent
        # directory.  Absent and NULL DACLs cannot be changed by inheritance,
        # so they must still be reproduced exactly.
        if expected.dacl_state in ("absent", "null"):
            if actual.dacl_state != expected.dacl_state:
                raise OSError(
                    "Temporary file DACL state mismatch: "
                    f"expected {expected.dacl_state!r}, "
                    f"got {actual.dacl_state!r}"
                )
            return

        if actual.dacl_state not in ("empty", "populated"):
            raise OSError(
                "Temporary file DACL state mismatch: expected a present "
                f"DACL, got {actual.dacl_state!r}"
            )
        expected_explicit = tuple(
            ace for ace in expected_aces if not self._is_inherited_ace(ace)
        )
        actual_explicit = tuple(
            ace for ace in actual_aces if not self._is_inherited_ace(ace)
        )
        if actual_explicit != expected_explicit:
            raise OSError(
                "Temporary file DACL explicit ACEs differ from the expected "
                "snapshot"
            )

    def _dacl_aces_for_verification(
        self, snapshot: SecuritySnapshot, label: str
    ) -> tuple[bytes, ...]:
        """Return raw ACEs from a snapshot, validating state consistency."""
        if snapshot.dacl_state in ("absent", "null"):
            if snapshot.dacl_raw is not None:
                raise OSError(
                    f"{label} DACL state {snapshot.dacl_state!r} has raw bytes"
                )
            return ()
        if snapshot.dacl_state not in ("empty", "populated"):
            raise OSError(
                f"{label} DACL has unknown state {snapshot.dacl_state!r}"
            )
        if snapshot.dacl_raw is None:
            raise OSError(
                f"{label} DACL state {snapshot.dacl_state!r} has no raw bytes"
            )
        try:
            aces = _parse_raw_dacl_aces(snapshot.dacl_raw)
        except ValueError as exc:
            raise OSError(f"{label} DACL is malformed: {exc}") from exc
        if snapshot.dacl_state == "empty" and aces:
            raise OSError(
                f"{label} DACL state 'empty' contains {len(aces)} ACE(s)"
            )
        if snapshot.dacl_state == "populated" and not aces:
            raise OSError(f"{label} DACL state 'populated' contains no ACEs")
        return aces

    def _is_inherited_ace(self, ace: bytes) -> bool:
        """Return True when an ACE carries the inherited ACE flag."""
        return len(ace) >= 2 and bool(ace[1] & self._INHERITED_ACE_FLAG)

    def write(
        self,
        *,
        root: Path,
        destination: Path,
        relative: Path,
        encoded: bytes,
        expected_raw: bytes | None,
        metadata: FileContent | None,
    ) -> None:
        handles: list[Any] = []
        temporary_fd = -1
        temporary_name: str | None = None
        replaced = False
        try:
            parent = self._open_chain(root, destination.parent, handles)
            self._verify_final_path(parent, destination.parent)

            destination_mode, expected_snapshot = self._check_destination(
                parent, relative.parts[-1], destination, expected_raw
            )
            mode = (
                metadata.mode
                if metadata is not None
                else (destination_mode if destination_mode is not None else 0o666)
            )

            # For an existing destination, reconstruct its security descriptor
            # from the owned snapshot and create the temporary file with it.
            # The returned buffers must stay alive until NtCreateFile has
            # consumed the descriptor.
            security_descriptor: Any = None
            security_descriptor_result: tuple[Any, ...] | None = None
            if expected_snapshot is not None:
                dacl_entries: (
                    tuple[tuple[int, int, str, bytes], ...] | None
                ) = None
                dacl_is_null = False
                if expected_snapshot.dacl_state in ("absent", "null"):
                    dacl_is_null = expected_snapshot.dacl_state == "null"
                else:
                    dacl_aces = self._dacl_aces_for_verification(
                        expected_snapshot, "Expected"
                    )
                    dacl_entries = tuple(
                        (ace[0], 0, "", ace) for ace in dacl_aces
                    )
                security_descriptor_result = self._build_self_relative_sd(
                    expected_snapshot.owner_sid,
                    dacl_entries=dacl_entries,
                    label_sid_bytes=expected_snapshot.label_sid,
                    dacl_control=expected_snapshot.dacl_control,
                    sacl_control=expected_snapshot.sacl_control or 0,
                    label_ace_raw=expected_snapshot.label_ace_raw,
                    dacl_is_null=dacl_is_null,
                )
                security_descriptor = security_descriptor_result[0]

            temporary_name, temporary_fd = self._create_temp(
                parent,
                relative.parts[-1],
                security_descriptor=security_descriptor,
            )
            # The descriptor is only consumed by NtCreateFile.
            security_descriptor_result = None
            security_descriptor = None

            temporary_handle = self._handle_from_fd(temporary_fd)
            if expected_snapshot is not None:
                # Verify the temporary file's DACL before replacing anything.
                self._verify_temp_dacl(temporary_handle, expected_snapshot)
            else:
                # New destination: its actual security metadata is the
                # baseline for post-rename verification.
                expected_snapshot = self._capture_security_snapshot(
                    temporary_handle
                )
            _write_all(temporary_fd, encoded)
            os.fsync(temporary_fd)
            self._set_mode(temporary_fd, mode)

            # Capture the temporary file's identity before rename.
            # This allows us to distinguish the original temp file from any
            # file that might be created at the same path after a successful rename.
            temp_file_id = self._get_file_id(self._handle_from_fd(temporary_fd))

            # Recheck after writing the temporary file.  The parent handles are
            # held with a share mode that excludes delete/rename, but this also
            # detects movement by a process that already held a delete handle.
            self._verify_final_path(parent, destination.parent)
            try:
                self._rename_relative(
                    self._handle_from_fd(temporary_fd),
                    parent,
                    relative.parts[-1],
                )
            except BaseException:
                # Assume rename succeeded (fail-safe default). The handle we hold
                # may now refer to the destination file. Mark as replaced so the
                # finally block does not attempt to delete it.
                replaced = True

                # Try to verify whether the original temporary file still exists
                # at its original path. Only if we positively identify the
                # original temp file do we allow cleanup.
                if temp_file_id is not None:
                    try:
                        check_handle = self._open_relative_file(
                            parent,
                            temporary_name,
                            access=self._FILE_READ_ATTRIBUTES
                            | self._SYNCHRONIZE,
                            share=self._FILE_SHARE_READ
                            | self._FILE_SHARE_WRITE
                            | self._FILE_SHARE_DELETE,
                        )
                        if check_handle is not None:
                            try:
                                check_id = self._get_file_id(check_handle)
                                if check_id == temp_file_id:
                                    # Same file identity -> original temp file
                                    # still exists at temp path -> rename failed.
                                    # Allow cleanup via the handle we hold and
                                    # by name.
                                    replaced = False
                            finally:
                                self.kernel32.CloseHandle(check_handle)
                    except BaseException:
                        # Inspection failed or interrupted; keep replaced = True
                        # (fail-safe: assume rename succeeded).
                        pass

                # Preserve the original exception.
                raise
            else:
                replaced = True
                temporary_name = None
                # Verify the replaced destination through a fresh handle.  The
                # temporary handle now refers to the destination, but it must
                # not be treated as proof that the directory entry points at
                # the file we wrote.
                destination_handle = self._open_relative_file(
                    parent,
                    relative.parts[-1],
                    access=self._FILE_READ_ATTRIBUTES
                    | self._READ_CONTROL
                    | self._SYNCHRONIZE,
                    share=self._FILE_SHARE_READ
                    | self._FILE_SHARE_WRITE
                    | self._FILE_SHARE_DELETE,
                )
                if destination_handle is None:
                    raise OSError(
                        f"Replaced destination disappeared: {destination}"
                    )
                try:
                    if temp_file_id is None:
                        raise OSError(
                            "Cannot verify replaced destination identity"
                        )
                    if self._get_file_id(destination_handle) != temp_file_id:
                        raise OSError(
                            "Replaced destination identity does not match the "
                            "temporary file"
                        )
                    if expected_snapshot is None:
                        raise OSError(
                            "Missing expected security snapshot for replaced "
                            "destination"
                        )
                    self._verify_temp_dacl(
                        destination_handle, expected_snapshot
                    )
                finally:
                    self.kernel32.CloseHandle(destination_handle)
        finally:
            if temporary_fd != -1:
                if not replaced:
                    try:
                        self._mark_delete(self._handle_from_fd(temporary_fd))
                    except Exception:
                        pass
                try:
                    os.close(temporary_fd)
                except OSError:
                    pass
                # Handle-based deletion is primary; do NOT reopen by name.
                # If the handle was invalid, the file is already gone or
                # will be cleaned up by the OS on handle close.
            elif not replaced and temporary_name is not None:
                # No valid handle available. Only attempt name-based cleanup
                # if we can positively identify the original temporary file.
                # This requires a handle to the file, which we don't have.
                # Safety priority: leave unverified file untouched.
                pass
            for handle in reversed(handles):
                try:
                    self.kernel32.CloseHandle(handle)
                except Exception:
                    pass

    def write_new(
        self,
        *,
        root: Path,
        destination: Path,
        relative: Path,
        encoded: bytes,
        mode: int,
    ) -> None:
        """Create ``destination`` exclusively and write ``encoded``."""
        handles: list[Any] = []
        fd = -1
        try:
            parent = self._open_chain(root, destination.parent, handles)
            self._verify_final_path(parent, destination.parent)
            name = relative.parts[-1]
            _, object_name, attributes, io_status = self._object_attributes(
                parent, name
            )
            handle = self.ffi.new("HANDLE *")
            status = int(
                self.ntdll.NtCreateFile(
                    handle,
                    self._FILE_WRITE_DATA
                    | self._FILE_READ_ATTRIBUTES
                    | self._FILE_WRITE_ATTRIBUTES
                    | self._DELETE
                    | self._SYNCHRONIZE,
                    attributes,
                    io_status,
                    self.ffi.NULL,
                    self._FILE_ATTRIBUTE_NORMAL,
                    self._FILE_SHARE_READ,
                    self._FILE_CREATE,
                    self._FILE_NON_DIRECTORY_FILE
                    | self._FILE_OPEN_REPARSE_POINT
                    | self._FILE_SYNCHRONOUS_IO_NONALERT,
                    self.ffi.NULL,
                    0,
                )
            ) & 0xFFFFFFFF
            if status == self._STATUS_OBJECT_NAME_COLLISION:
                raise FileExistsError(
                    f"Refusing to overwrite existing entry: {destination}"
                )
            if status != 0:
                raise OSError(
                    f"Cannot create file {destination}: {_ntstatus(status)}"
                )
            created_handle = handle[0]
            try:
                fd = self._fd_from_handle(created_handle, read_only=False)
            except Exception:
                try:
                    self._mark_delete(created_handle)
                except Exception:
                    pass
                self.kernel32.CloseHandle(created_handle)
                raise
            _write_all(fd, encoded)
            os.fsync(fd)
            self._set_mode(fd, mode)
            os.close(fd)
            fd = -1
        finally:
            if fd != -1:
                try:
                    self._mark_delete(self._handle_from_fd(fd))
                except Exception:
                    pass
                try:
                    os.close(fd)
                except OSError:
                    pass
            for handle in reversed(handles):
                try:
                    self.kernel32.CloseHandle(handle)
                except Exception:
                    pass

    def _open_chain(
        self, root: Path, destination_parent: Path, handles: list[Any]
    ) -> Any:
        anchor = Path(root.anchor)
        if not os.fspath(anchor):
            raise OSError(f"Cannot determine the filesystem root for {root}")

        root_parts = root.parts[1:]
        add_to_root = destination_parent == root
        anchor_access = (
            self._FILE_TRAVERSE
            | self._FILE_READ_ATTRIBUTES
            | self._SYNCHRONIZE
        )
        if add_to_root and not root_parts:
            anchor_access |= self._FILE_ADD_FILE | self._FILE_ADD_SUBDIRECTORY
        anchor_handle = self.kernel32.CreateFileW(
            os.fspath(anchor),
            anchor_access,
            self._FILE_SHARE_READ | self._FILE_SHARE_WRITE,
            self.ffi.NULL,
            self._OPEN_EXISTING,
            self._FILE_FLAG_BACKUP_SEMANTICS
            | self._FILE_FLAG_OPEN_REPARSE_POINT,
            self.ffi.NULL,
        )
        if anchor_handle == self.invalid_handle:
            raise OSError(
                self._last_error(),
                f"Cannot open trusted-root anchor {anchor}",
            )
        handles.append(anchor_handle)
        self._check_directory(anchor_handle, anchor)

        current = anchor_handle
        for index, part in enumerate(root_parts):
            final_root = index == len(root_parts) - 1
            current = self._open_relative_directory(
                current, part, add_file=final_root and add_to_root
            )
            handles.append(current)
            self._check_directory(current, root / Path(*root_parts[: index + 1]))

        if destination_parent != root:
            parent_relative = _relative_parts(root, destination_parent)
            for index, part in enumerate(parent_relative):
                final = index == len(parent_relative) - 1
                current = self._open_relative_directory(
                    current, part, add_file=final
                )
                handles.append(current)
                self._check_directory(current, part)

        return current

    def _open_relative_directory(
        self, parent: Any, name: str, *, add_file: bool
    ) -> Any:
        name_buffer, object_name, attributes, io_status = self._object_attributes(
            parent, name
        )
        access = self._FILE_TRAVERSE | self._FILE_READ_ATTRIBUTES | self._SYNCHRONIZE
        if add_file:
            access |= self._FILE_ADD_FILE | self._FILE_ADD_SUBDIRECTORY
        handle = self.ffi.new("HANDLE *")
        status = int(
            self.ntdll.NtOpenFile(
                handle,
                access,
                attributes,
                io_status,
                self._FILE_SHARE_READ | self._FILE_SHARE_WRITE,
                self._FILE_DIRECTORY_FILE
                | self._FILE_OPEN_REPARSE_POINT
                | self._FILE_SYNCHRONOUS_IO_NONALERT,
            )
        )
        status = status & 0xFFFFFFFF
        if status != 0:
            raise OSError(
                f"Cannot open directory component {name}: {_ntstatus(status)}"
            )
        return handle[0]

    def ensure_directory(self, root: Path, relative: Path) -> None:
        """Create a directory chain relative to ``root`` without following links."""
        handles: list[Any] = []
        try:
            anchor = Path(root.anchor)
            if not os.fspath(anchor):
                raise OSError(f"Cannot determine the filesystem root for {root}")
            root_parts = root.parts[1:]
            anchor_access = (
                self._FILE_TRAVERSE
                | self._FILE_READ_ATTRIBUTES
                | self._SYNCHRONIZE
            )
            if not root_parts:
                anchor_access |= (
                    self._FILE_ADD_FILE | self._FILE_ADD_SUBDIRECTORY
                )
            anchor_handle = self.kernel32.CreateFileW(
                os.fspath(anchor),
                anchor_access,
                self._FILE_SHARE_READ | self._FILE_SHARE_WRITE,
                self.ffi.NULL,
                self._OPEN_EXISTING,
                self._FILE_FLAG_BACKUP_SEMANTICS
                | self._FILE_FLAG_OPEN_REPARSE_POINT,
                self.ffi.NULL,
            )
            if anchor_handle == self.invalid_handle:
                raise OSError(
                    self._last_error(),
                    f"Cannot open trusted-root anchor {anchor}",
                )
            handles.append(anchor_handle)
            self._check_directory(anchor_handle, anchor)

            current = anchor_handle
            for index, part in enumerate(root_parts):
                final_root = index == len(root_parts) - 1
                current = self._open_relative_directory(
                    current, part, add_file=final_root
                )
                handles.append(current)
                self._check_directory(
                    current, root / Path(*root_parts[: index + 1])
                )

            for part in relative.parts:
                current = self._ensure_relative_directory(current, part)
                handles.append(current)
                self._check_directory(current, part)
        finally:
            for handle in reversed(handles):
                try:
                    self.kernel32.CloseHandle(handle)
                except Exception:
                    pass

    def _ensure_relative_directory(self, parent: Any, name: str) -> Any:
        """Open or create a directory component relative to ``parent``."""
        _, object_name, attributes, io_status = self._object_attributes(
            parent, name
        )
        access = (
            self._FILE_TRAVERSE
            | self._FILE_READ_ATTRIBUTES
            | self._FILE_ADD_FILE
            | self._FILE_ADD_SUBDIRECTORY
            | self._SYNCHRONIZE
        )
        share = self._FILE_SHARE_READ | self._FILE_SHARE_WRITE
        options = (
            self._FILE_DIRECTORY_FILE
            | self._FILE_OPEN_REPARSE_POINT
            | self._FILE_SYNCHRONOUS_IO_NONALERT
        )
        handle = self.ffi.new("HANDLE *")
        status = int(
            self.ntdll.NtOpenFile(
                handle,
                access,
                attributes,
                io_status,
                share,
                options,
            )
        ) & 0xFFFFFFFF
        if status == self._STATUS_OBJECT_NAME_NOT_FOUND:
            handle = self.ffi.new("HANDLE *")
            status = int(
                self.ntdll.NtCreateFile(
                    handle,
                    access,
                    attributes,
                    io_status,
                    self.ffi.NULL,
                    self._FILE_ATTRIBUTE_NORMAL,
                    share,
                    self._FILE_CREATE,
                    options,
                    self.ffi.NULL,
                    0,
                )
            ) & 0xFFFFFFFF
            if status == self._STATUS_OBJECT_NAME_COLLISION:
                handle = self.ffi.new("HANDLE *")
                status = int(
                    self.ntdll.NtOpenFile(
                        handle,
                        access,
                        attributes,
                        io_status,
                        share,
                        options,
                    )
                ) & 0xFFFFFFFF
        if status != 0:
            raise OSError(
                f"Cannot create directory component {name}: "
                f"{_ntstatus(status)}"
            )
        return handle[0]

    def _object_attributes(
        self, parent: Any, name: str, security_descriptor: Any | None = None
    ) -> tuple[Any, Any, Any, Any]:
        component = str(name)
        if not component or component in (".", ".."):
            raise OSError("Unsafe empty or traversal path component")
        if "\\" in component or "/" in component:
            raise OSError("Path component contains a separator")
        name_buffer = self.ffi.new("wchar_t[]", component)
        component_utf16 = component.encode("utf-16-le")
        object_name = self.ffi.new(
            "UNICODE_STRING *",
            {
                "Length": len(component_utf16),
                "MaximumLength": len(component_utf16) + 2,
                "Buffer": name_buffer,
            },
        )
        sd_value = security_descriptor if security_descriptor is not None else self.ffi.NULL
        attributes = self.ffi.new(
            "OBJECT_ATTRIBUTES *",
            {
                "Length": self.ffi.sizeof("OBJECT_ATTRIBUTES"),
                "RootDirectory": parent,
                "ObjectName": object_name,
                "Attributes": self._OBJ_CASE_INSENSITIVE,
                "SecurityDescriptor": sd_value,
                "SecurityQualityOfService": self.ffi.NULL,
            },
        )
        io_status = self.ffi.new("IO_STATUS_BLOCK *")
        return name_buffer, object_name, attributes, io_status

    def _open_relative_file(
        self, parent: Any, name: str, *, access: int, share: int
    ) -> Any | None:
        name_buffer, object_name, attributes, io_status = self._object_attributes(
            parent, name
        )
        handle = self.ffi.new("HANDLE *")
        status = int(
            self.ntdll.NtOpenFile(
                handle,
                access,
                attributes,
                io_status,
                share,
                self._FILE_NON_DIRECTORY_FILE
                | self._FILE_OPEN_REPARSE_POINT
                | self._FILE_SYNCHRONOUS_IO_NONALERT,
            )
        )
        status = status & 0xFFFFFFFF
        if status == self._STATUS_OBJECT_NAME_NOT_FOUND:
            return None
        if status != 0:
            raise OSError(f"Cannot inspect destination entry: {_ntstatus(status)}")
        return handle[0]

    def _check_destination(
        self,
        parent: Any,
        name: str,
        destination: Path,
        expected_raw: bytes | None,
    ) -> tuple[int | None, SecuritySnapshot | None]:
        handle = self._open_relative_file(
            parent,
            name,
            access=self._FILE_READ_DATA
            | self._FILE_READ_ATTRIBUTES
            | self._READ_CONTROL
            | self._SYNCHRONIZE,
            share=self._FILE_SHARE_READ
            | self._FILE_SHARE_WRITE
            | self._FILE_SHARE_DELETE,
        )
        if handle is None:
            if expected_raw is not None:
                raise OSError(f"Destination disappeared after review: {destination}")
            return None, None

        try:
            if self._attributes(handle) & self._FILE_ATTRIBUTE_REPARSE_POINT:
                raise OSError(
                    f"Refusing to write through a reparse point: {destination}"
                )
            fd = self._fd_from_handle(handle, read_only=True)
        except Exception:
            self.kernel32.CloseHandle(handle)
            raise
        try:
            destination_stat = os.fstat(fd)
            if not stat.S_ISREG(destination_stat.st_mode):
                raise OSError(
                    f"Refusing to replace a non-regular file: {destination}"
                )
            if expected_raw is not None:
                actual_raw = _read_all_fd(fd)
                if actual_raw != expected_raw:
                    raise OSError(f"Destination changed after review: {destination}")
            # Capture security metadata from the same verified handle before
            # it is closed.  The snapshot owns all of its byte data.
            snapshot = self._capture_security_snapshot(handle)
            return destination_stat.st_mode & 0o7777, snapshot
        finally:
            os.close(fd)

    def _create_temp(
        self, parent: Any, destination_name: str, security_descriptor: Any | None = None
    ) -> tuple[str, int]:
        prefix = destination_name[:60]
        for _ in range(16):
            candidate = f".{prefix}.{secrets.token_hex(8)}.kimiko.tmp"
            name_buffer, object_name, attributes, io_status = (
                self._object_attributes(parent, candidate, security_descriptor)
            )
            handle = self.ffi.new("HANDLE *")
            status = int(
                self.ntdll.NtCreateFile(
                    handle,
                    self._FILE_READ_DATA
                    | self._FILE_WRITE_DATA
                    | self._FILE_READ_ATTRIBUTES
                    | self._FILE_WRITE_ATTRIBUTES
                    | self._READ_CONTROL
                    | self._DELETE
                    | self._SYNCHRONIZE,
                    attributes,
                    io_status,
                    self.ffi.NULL,
                    self._FILE_ATTRIBUTE_NORMAL,
                    self._FILE_SHARE_READ,
                    self._FILE_CREATE,
                    self._FILE_SYNCHRONOUS_IO_NONALERT
                    | self._FILE_NON_DIRECTORY_FILE,
                    self.ffi.NULL,
                    0,
                )
            )
            status = status & 0xFFFFFFFF
            if status == self._STATUS_OBJECT_NAME_COLLISION:
                continue
            if status != 0:
                raise OSError(f"Cannot create temporary file: {_ntstatus(status)}")
            temporary_handle = handle[0]
            try:
                fd = self._fd_from_handle(temporary_handle, read_only=False)
            except Exception:
                self.kernel32.CloseHandle(temporary_handle)
                raise
            return candidate, fd
        raise OSError("Could not create a unique temporary file")

    def _set_mode(self, fd: int, mode: int) -> None:
        handle = self._handle_from_fd(fd)
        size = self.ffi.sizeof("FILE_BASIC_INFO")
        current = self.ffi.new("FILE_BASIC_INFO *")
        if not self.kernel32.GetFileInformationByHandleEx(
            handle,
            self._FILE_BASIC_INFO_CLASS,
            current,
            size,
        ):
            raise OSError(
                self._last_error(), "Cannot inspect temporary file attributes"
            )
        attributes = int(current.FileAttributes)
        if mode & stat.S_IWRITE:
            attributes &= ~self._FILE_ATTRIBUTE_READONLY
        else:
            attributes |= self._FILE_ATTRIBUTE_READONLY
        updated = self.ffi.new("FILE_BASIC_INFO *")
        updated.FileAttributes = attributes
        if not self.kernel32.SetFileInformationByHandle(
            handle,
            self._FILE_BASIC_INFO_CLASS,
            updated,
            size,
        ):
            raise OSError(
                self._last_error(), "Cannot preserve temporary file permissions"
            )

    def _rename_relative(self, source: Any, parent: Any, name: str) -> None:
        base = int(self.ffi.offsetof("FILE_RENAME_INFORMATION", "FileName"))
        name_utf16 = name.encode("utf-16-le")
        name_utf16_len = len(name_utf16)
        name_utf16_with_null_len = name_utf16_len + 2
        size = base + name_utf16_with_null_len
        buffer = self.ffi.new("uint64_t[]", (size + 7) // 8)
        raw = self.ffi.cast("char *", buffer)
        info = self.ffi.cast("FILE_RENAME_INFORMATION *", raw)
        info.ReplaceIfExists = 1
        info.RootDirectory = parent
        info.FileNameLength = name_utf16_len
        wide_name = self.ffi.new("wchar_t[]", name + "\0")
        self.ffi.memmove(raw + base, wide_name, name_utf16_with_null_len)
        io_status = self.ffi.new("IO_STATUS_BLOCK *")
        status = int(
            self.ntdll.NtSetInformationFile(
                source,
                io_status,
                raw,
                size,
                self._FILE_RENAME_INFORMATION_CLASS,
            )
        )
        status = status & 0xFFFFFFFF
        if status != 0:
            raise OSError(f"Atomic replacement failed: {_ntstatus(status)}")

    def _mark_delete(self, handle: Any) -> None:
        info = self.ffi.new("FILE_DISPOSITION_INFO *", {"DeleteFile": 1})
        if not self.kernel32.SetFileInformationByHandle(
            handle,
            self._FILE_DISPOSITION_INFORMATION_CLASS,
            info,
            self.ffi.sizeof("FILE_DISPOSITION_INFO"),
        ):
            raise OSError(
                self._last_error(), "Cannot mark temporary file for deletion"
            )

    def _delete_relative(self, parent: Any, name: str) -> None:
        handle = self._open_relative_file(
            parent,
            name,
            access=self._DELETE | self._FILE_READ_ATTRIBUTES | self._SYNCHRONIZE,
            share=self._FILE_SHARE_READ
            | self._FILE_SHARE_WRITE
            | self._FILE_SHARE_DELETE,
        )
        if handle is None:
            return
        try:
            self._mark_delete(handle)
        finally:
            self.kernel32.CloseHandle(handle)

    def _attributes(self, handle: Any) -> int:
        info = self.ffi.new("FILE_ATTRIBUTE_TAG_INFO *")
        if not self.kernel32.GetFileInformationByHandleEx(
            handle,
            self._FILE_ATTRIBUTE_TAG_INFO,
            info,
            self.ffi.sizeof("FILE_ATTRIBUTE_TAG_INFO"),
        ):
            raise OSError(
                self._last_error(), "Cannot inspect file attributes"
            )
        return int(info.FileAttributes)

    def _check_directory(self, handle: Any, label: Path | str) -> None:
        if self._attributes(handle) & self._FILE_ATTRIBUTE_REPARSE_POINT:
            raise OSError(f"Refusing to traverse a reparse point: {label}")

    def _verify_final_path(self, handle: Any, expected: Path) -> None:
        size = 32768
        while True:
            buffer = self.ffi.new("wchar_t[]", size)
            length = int(
                self.kernel32.GetFinalPathNameByHandleW(
                    handle, buffer, size, 0
                )
            )
            if length == 0:
                raise OSError(
                    self._last_error(), "Cannot resolve the parent directory handle"
                )
            if length < size:
                actual = _wide_chars_to_str(self.ffi, buffer, length)
                break
            size = length + 1
        actual_normalized = _normalize_windows_final_path(actual)
        expected_normalized = _normalize_windows_final_path(
            os.fspath(expected)
        )
        if actual_normalized != expected_normalized:
            raise OSError(
                "Parent directory moved or was substituted during the write"
            )

    def _fd_from_handle(self, handle: Any, *, read_only: bool) -> int:
        import msvcrt

        flags = os.O_RDONLY if read_only else os.O_WRONLY
        flags |= getattr(os, "O_BINARY", 0)
        open_osfhandle = cast(
            Callable[[int, int], int],
            getattr(msvcrt, "open_osfhandle"),
        )
        return int(
            open_osfhandle(int(self.ffi.cast("intptr_t", handle)), flags)
        )

    def _handle_from_fd(self, fd: int) -> Any:
        import msvcrt

        get_osfhandle = cast(
            Callable[[int], int],
            getattr(msvcrt, "get_osfhandle"),
        )
        return self.ffi.cast("HANDLE", get_osfhandle(fd))

    def _last_error(self) -> int:
        return int(self.kernel32.GetLastError())


def _relative_parts(root: Path, child: Path) -> tuple[str, ...]:
    try:
        relative = child.relative_to(root)
    except ValueError:
        relative = Path(os.path.relpath(child, root))
    if any(part in ("", ".", "..") for part in relative.parts):
        raise OSError("Destination parent contains an unsafe path component")
    return relative.parts


def _wide_chars_to_str(ffi: Any, buffer: Any, char_count: int) -> str:
    """Decode a wide-character buffer explicitly instead of using ffi.string."""
    char_size = int(ffi.sizeof("wchar_t"))
    raw = bytes(ffi.buffer(buffer, char_count * char_size))
    if char_size == 2:
        return raw.decode("utf-16-le").rstrip("\x00")
    if char_size == 4:
        return raw.decode("utf-32-le").rstrip("\x00")
    raise OSError(f"Unsupported wchar_t size: {char_size}")


def _normalize_windows_final_path(path: str) -> str:
    if path.startswith("\\\\?\\UNC\\"):
        path = "\\\\" + path[len("\\\\?\\UNC\\"):]
    elif path.startswith("\\\\?\\"):
        path = path[len("\\\\?\\"):]
    return os.path.normcase(os.path.normpath(path))


def _ntstatus(status: int) -> str:
    return f"NTSTATUS 0x{status & 0xFFFFFFFF:08X}"


def _parse_raw_dacl_aces(dacl_raw: bytes) -> tuple[bytes, ...]:
    """Split captured raw ACL bytes into individual raw ACE byte strings.

    The returned bytes are exact slices of ``dacl_raw``.  ACEs are not decoded,
    reinterpreted, or reordered, so unknown and object-specific ACE types are
    preserved for ``_build_self_relative_sd``.  Malformed or inconsistent ACL
    bytes raise ``ValueError`` instead of being partially accepted.
    """
    acl_header_size = 8
    ace_header_size = 4
    if len(dacl_raw) < acl_header_size:
        raise ValueError("Raw DACL is shorter than an ACL header")
    acl_size = int.from_bytes(dacl_raw[2:4], "little")
    ace_count = int.from_bytes(dacl_raw[4:6], "little")
    # Captured snapshots contain AclBytesInUse, so the header's allocated
    # AclSize may legitimately be larger when the ACL has free space.
    if acl_size < acl_header_size or acl_size < len(dacl_raw):
        raise ValueError(
            f"Raw DACL size mismatch: header says {acl_size}, "
            f"got {len(dacl_raw)} bytes"
        )
    aces: list[bytes] = []
    offset = acl_header_size
    for index in range(ace_count):
        if offset + ace_header_size > len(dacl_raw):
            raise ValueError(f"Raw DACL ACE {index} is truncated")
        ace_size = int.from_bytes(dacl_raw[offset + 2:offset + 4], "little")
        if ace_size < ace_header_size or offset + ace_size > len(dacl_raw):
            raise ValueError(f"Raw DACL ACE {index} has invalid size {ace_size}")
        aces.append(dacl_raw[offset:offset + ace_size])
        offset += ace_size
    if offset != len(dacl_raw):
        raise ValueError(
            f"Raw DACL has {len(dacl_raw) - offset} trailing byte(s) "
            f"after {ace_count} ACE(s)"
        )
    return tuple(aces)


_WINDOWS_WRITER: _WindowsWriter | None = None


def _get_windows_writer() -> _WindowsWriter:
    global _WINDOWS_WRITER
    if _WINDOWS_WRITER is None:
        _WINDOWS_WRITER = _WindowsWriter()
    return _WINDOWS_WRITER

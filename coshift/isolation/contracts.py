"""Immutable, validated contracts for future isolated verification.

M1.1 defines data shapes and validation only.  It does not implement a runner,
start a process, invoke a shell, or execute analyzed source.  The contracts are
independent of CoShift's analyzer, safety, transformer, verifier, policy, and CLI
modules so that the normal analysis pipeline cannot depend on the isolation
layer.

Input file contents are carried by value rather than by host path.  This avoids
implicit host-path inheritance.  ``validate_host_source_path`` is provided for
future input acquisition code that must prove a host path is a regular file
inside an allowed root and is neither a symlink nor a reparse point.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import stat as stat_module
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Protocol

from coshift.isolation.errors import (
    ContractValidationError,
    HostInputError,
    HostInputUnsupportedError,
)

_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_BACKEND_ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_BACKEND_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# Hard upper bounds.  These are part of the security contract, not tuning
# knobs.  Future backends may impose tighter limits but never loosen these.
MIN_WALL_SECONDS = 1.0
MAX_WALL_SECONDS = 60.0
MIN_CPU_SECONDS = 1
MAX_CPU_SECONDS = 30
MIN_MEMORY_BYTES = 16 * 1024 * 1024
MAX_MEMORY_BYTES = 512 * 1024 * 1024
MIN_PROCESS_COUNT = 1
MAX_PROCESS_COUNT = 64
MIN_FILE_SIZE_BYTES = 1024
MAX_FILE_SIZE_BYTES = 64 * 1024 * 1024
MIN_OUTPUT_BYTES = 1024
MAX_OUTPUT_BYTES = 4 * 1024 * 1024
MIN_OPEN_FILES = 8
MAX_OPEN_FILES = 256
MIN_STACK_BYTES = 256 * 1024
MAX_STACK_BYTES = 16 * 1024 * 1024

MAX_STDIN_BYTES = 1024 * 1024
MAX_INPUT_FILE_COUNT = 32
MAX_INPUT_FILE_BYTES = 4 * 1024 * 1024
MAX_TOTAL_INPUT_BYTES = 8 * 1024 * 1024
MAX_ARG_COUNT = 32
MAX_ARG_LENGTH = 1024
MAX_ENV_ENTRIES = 32
MAX_ENV_NAME_LENGTH = 128
MAX_ENV_VALUE_LENGTH = 1024
MAX_ERROR_LENGTH = 2048
MAX_FILE_OBSERVATIONS = 256
MAX_RESULT_STREAM_BYTES = 4 * 1024 * 1024
MAX_RESULT_TOTAL_BYTES = 8 * 1024 * 1024
MAX_FILE_OBSERVATION_BYTES = 1024 * 1024 * 1024
MAX_HOST_INPUT_BYTES = MAX_INPUT_FILE_BYTES

# The guest workspace is fixed by policy, not selected by the caller.  Every
# writable, input, and observed guest path must be contained in it.
FIXED_GUEST_WORKSPACE = "work"

# Only variables that cannot carry host credentials or host-specific search
# paths are permitted.  PATH, HOME, TEMP, TMP, and TMPDIR are deliberately
# excluded: a guest must receive a fixed backend-generated environment instead
# of inheriting host locations.
ALLOWED_ENVIRONMENT_NAMES = frozenset(
    {
        "LANG",
        "LC_ALL",
        "PYTHONDONTWRITEBYTECODE",
        "PYTHONHASHSEED",
        "PYTHONIOENCODING",
        "PYTHONNOUSERSITE",
        "PYTHONUNBUFFERED",
        "PYTHONUTF8",
        "TZ",
    }
)

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{number}" for number in range(1, 10)),
        *(f"LPT{number}" for number in range(1, 10)),
    }
)
_UNSUPPORTED_PATH_CHARACTERS = frozenset('<>:"|?*')


class BackendKind(Enum):
    """High-level isolation class of a backend."""

    NONE = "none"
    PROCESS = "process"
    CONTAINER = "container"
    USERSPACE_KERNEL = "userspace_kernel"
    VM = "vm"


class ThreatModel(Enum):
    """Threat model for which a backend is being requested.

    M1.2 has no caller-controlled path to ``TRUSTED``.  Signed approvals may
    only authorize untrusted analyzed source, and a future source classifier
    would have to be an independent trusted component.
    """

    UNTRUSTED = "untrusted"
    TRUSTED = "trusted"


class ExecutionStatus(Enum):
    """Raw outcome of one sandboxed execution attempt."""

    COMPLETED = "completed"
    TIMEOUT = "timeout"
    OOM = "oom"
    OUTPUT_LIMIT = "output_limit"
    FILE_LIMIT = "file_limit"
    PROCESS_LIMIT = "process_limit"
    SETUP_FAILED = "setup_failed"
    EXECUTION_FAILED = "execution_failed"
    CLEANUP_FAILED = "cleanup_failed"
    INTERNAL_ERROR = "internal_error"


def _require_exact_type(
    value: object, expected: type[object], field_name: str
) -> None:
    """Reject subclasses at a trust boundary.

    Python subclasses can override validation methods.  Security boundaries
    therefore accept only the exact contract class and normalize accepted
    values into fresh immutable snapshots before making a decision.
    """
    if type(value) is not expected:
        raise ContractValidationError(
            f"{field_name} must be an exact {expected.__name__}; "
            "subclasses are not accepted at trust boundaries"
        )


def _require_str(value: object, field_name: str, *, maximum: int) -> str:
    if not isinstance(value, str):
        raise ContractValidationError(f"{field_name} must be a string")
    if "\x00" in value:
        raise ContractValidationError(f"{field_name} must not contain NUL")
    if len(value) > maximum:
        raise ContractValidationError(
            f"{field_name} exceeds the maximum length of {maximum}"
        )
    return value


def _require_bool(value: object, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ContractValidationError(f"{field_name} must be a boolean")
    return value


def _require_int(
    value: object, field_name: str, *, minimum: int, maximum: int
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ContractValidationError(f"{field_name} must be an integer")
    if not minimum <= value <= maximum:
        raise ContractValidationError(
            f"{field_name} must be between {minimum} and {maximum}"
        )
    return value


def _require_float(
    value: object, field_name: str, *, minimum: float, maximum: float
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ContractValidationError(f"{field_name} must be a number")
    normalized = float(value)
    if not math.isfinite(normalized):
        raise ContractValidationError(f"{field_name} must be finite")
    if not minimum <= normalized <= maximum:
        raise ContractValidationError(
            f"{field_name} must be between {minimum} and {maximum}"
        )
    return normalized


def _require_bytes(value: object, field_name: str, *, maximum: int) -> bytes:
    if not isinstance(value, bytes):
        raise ContractValidationError(f"{field_name} must be bytes")
    if len(value) > maximum:
        raise ContractValidationError(
            f"{field_name} exceeds the maximum size of {maximum} bytes"
        )
    return value


def _require_tuple(value: object, field_name: str) -> tuple[object, ...]:
    if not isinstance(value, tuple):
        raise ContractValidationError(f"{field_name} must be a tuple")
    return value


def validate_sha256_digest(value: object, field_name: str = "digest") -> str:
    """Validate a lowercase SHA-256 hex digest."""
    if not isinstance(value, str) or _DIGEST_RE.fullmatch(value) is None:
        raise ContractValidationError(
            f"{field_name} must be a lowercase 64-character SHA-256 digest"
        )
    return value


def validate_backend_identifier(value: object, field_name: str = "backend_id") -> str:
    """Validate a backend identifier used by the trusted registry."""
    if not isinstance(value, str) or _BACKEND_ID_RE.fullmatch(value) is None:
        raise ContractValidationError(
            f"{field_name} must match [a-z][a-z0-9_.-]{{0,63}}"
        )
    return value


def validate_backend_version(value: object, field_name: str = "backend_version") -> str:
    """Validate an exact backend version string."""
    if not isinstance(value, str) or _BACKEND_VERSION_RE.fullmatch(value) is None:
        raise ContractValidationError(
            f"{field_name} must match [A-Za-z0-9][A-Za-z0-9._+-]{{0,63}}"
        )
    return value


def _validate_run_id(value: object) -> str:
    if not isinstance(value, str) or _RUN_ID_RE.fullmatch(value) is None:
        raise ContractValidationError(
            "run_id must match [A-Za-z0-9][A-Za-z0-9_.-]{0,63}"
        )
    return value


def _validate_user(value: object) -> str:
    if not isinstance(value, str) or _USER_RE.fullmatch(value) is None:
        raise ContractValidationError(
            "user must match [a-z_][a-z0-9_-]{0,31}"
        )
    return value


def validate_guest_relative_path(value: object, field_name: str = "path") -> str:
    """Validate a guest-relative POSIX-style path.

    Absolute paths, drive/UNC paths, traversal, backslashes, empty components,
    Windows device names, unsupported characters, and trailing dots/spaces are
    rejected.  Guest paths are always relative to the configured workspace
    root.
    """
    path = _require_str(value, field_name, maximum=255)
    if not path:
        raise ContractValidationError(f"{field_name} must not be empty")
    if path.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", path):
        raise ContractValidationError(f"{field_name} must not be absolute")
    if "\\" in path:
        raise ContractValidationError(f"{field_name} must use '/' separators")
    if path.endswith("/"):
        raise ContractValidationError(f"{field_name} must not end with '/'")
    for segment in path.split("/"):
        if segment in {"", ".", ".."}:
            raise ContractValidationError(
                f"{field_name} must not contain empty, '.' or '..' components"
            )
        if len(segment) > 255:
            raise ContractValidationError(f"{field_name} contains an oversized component")
        if segment.endswith((" ", ".")):
            raise ContractValidationError(
                f"{field_name} components must not end with space or dot"
            )
        if any(ord(character) < 32 or ord(character) == 127 for character in segment):
            raise ContractValidationError(
                f"{field_name} contains a control character"
            )
        if any(character in _UNSUPPORTED_PATH_CHARACTERS for character in segment):
            raise ContractValidationError(
                f"{field_name} contains an unsupported path character"
            )
        if segment.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
            raise ContractValidationError(
                f"{field_name} contains a reserved Windows device name"
            )
    return path


def _is_reparse_point(stat_result: os.stat_result) -> bool:
    attributes = getattr(stat_result, "st_file_attributes", 0)
    reparse_flag = getattr(stat_module, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(attributes & reparse_flag)


def is_reparse_point(stat_result: os.stat_result) -> bool:
    """Public helper for manifest loaders and host input acquisition."""
    return _is_reparse_point(stat_result)


def _canonical_guest_path(path: str) -> str:
    """Normalize a guest-relative POSIX path for containment checks.

    This is a pure string check; it does not access the filesystem and is
    intended for containment logic only, not as a substitute for openat-based
    acquisition.
    """
    if path.endswith("/"):
        return path[:-1]
    return path


def _require_workspace_containment(
    path: str, field_name: str, *, allow_workspace_root: bool = False
) -> str:
    """Ensure a guest path is inside the fixed workspace.

    Rejects traversal, absolute paths, backslashes, and paths that escape the
    workspace.  All guest paths must be descendants of FIXED_GUEST_WORKSPACE.
    """
    validated = validate_guest_relative_path(path, field_name)
    # Path must be inside the fixed workspace
    if validated == FIXED_GUEST_WORKSPACE:
        if not allow_workspace_root:
            raise ContractValidationError(
                f"{field_name} must be a descendant of the workspace, not the workspace root"
            )
        return validated
    if not validated.startswith(FIXED_GUEST_WORKSPACE + "/"):
        raise ContractValidationError(
            f"{field_name} must be inside the fixed workspace '{FIXED_GUEST_WORKSPACE}'"
        )
    return validated


def _read_regular_file(
    path: Path,
    *,
    max_bytes: int,
    check_components: bool = True,
) -> bytes:
    """Read a regular file atomically with no symlink/reparse following.

    On POSIX, this validates each path component with lstat and opens the final
    file with O_NOFOLLOW.  On Windows, O_NOFOLLOW is unavailable, so this
    raises HostInputUnsupportedError.

    This function is the security boundary for reading manifest or host input
    files.  It does not fall back to ordinary open().
    """
    if os.name != "posix":
        raise HostInputUnsupportedError(
            "atomic no-follow file read is unavailable on this platform"
        )

    # Get absolute path without resolving symlinks
    try:
        abs_path = path.absolute()
    except OSError as exc:
        raise HostInputError(f"cannot get absolute path: {exc}") from exc

    # Check every component from root for symlinks/reparse
    if check_components:
        current = Path(abs_path.anchor)
        for part in abs_path.parts[1:]:
            current = current / part
            try:
                st = os.lstat(current)
            except OSError as exc:
                raise HostInputError(f"cannot stat component: {part}") from exc
            if stat_module.S_ISLNK(st.st_mode) or _is_reparse_point(st):
                raise HostInputError("path contains a symlink or reparse point")

    # Final open with O_NOFOLLOW and bounded read
    try:
        # O_NOFOLLOW is only available on POSIX
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(abs_path, flags)
    except OSError as exc:
        raise HostInputError(f"cannot open file: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat_module.S_ISREG(st.st_mode):
            raise HostInputError("path is not a regular file")
        if st.st_size > max_bytes:
            raise HostInputError(f"file size {st.st_size} exceeds maximum {max_bytes}")
        data = b""
        remaining = max_bytes
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            data += chunk
            remaining -= len(chunk)
            if len(data) > max_bytes:
                raise HostInputError("file grew beyond maximum during read")
        if remaining == 0:
            extra = os.read(fd, 1)
            if extra:
                raise HostInputError("file exceeds maximum size")
    finally:
        os.close(fd)
    return data


def validate_host_source_path(
    path: str | os.PathLike[str],
    *,
    root: str | os.PathLike[str],
) -> Path:
    """Validate a host input path without executing anything.

    The path must be a regular file under ``root`` and none of its path
    components may be a symlink or a Windows reparse point.  The returned path
    is the resolved, validated path.  This helper is intended for future input
    acquisition; M1.1 contracts carry input bytes by value instead.
    """
    root_path = Path(os.path.abspath(os.fspath(root)))
    try:
        root_stat = os.lstat(root_path)
    except OSError as exc:
        raise ContractValidationError("root must be an existing directory") from exc
    if stat_module.S_ISLNK(root_stat.st_mode) or _is_reparse_point(root_stat):
        raise ContractValidationError("root must not be a symlink or reparse point")
    if not stat_module.S_ISDIR(root_stat.st_mode):
        raise ContractValidationError("root must be an existing directory")

    candidate = Path(os.fspath(path))
    if ".." in candidate.parts:
        raise ContractValidationError("path traversal is not allowed")
    if not candidate.is_absolute():
        candidate = root_path / candidate
    candidate_abs = Path(os.path.abspath(candidate))

    try:
        root_key = os.path.normcase(str(root_path))
        candidate_key = os.path.normcase(str(candidate_abs))
        if os.path.commonpath([root_key, candidate_key]) != root_key:
            raise ContractValidationError("path escapes the allowed root")
    except ValueError as exc:
        raise ContractValidationError("path is not on the same volume as root") from exc

    try:
        relative = candidate_abs.relative_to(root_path)
    except ValueError as exc:
        raise ContractValidationError("path escapes the allowed root") from exc

    current = root_path
    for part in relative.parts:
        current = current / part
        try:
            component_stat = os.lstat(current)
        except OSError as exc:
            raise ContractValidationError(f"cannot inspect path component: {part}") from exc
        if stat_module.S_ISLNK(component_stat.st_mode) or _is_reparse_point(component_stat):
            raise ContractValidationError("symlink or reparse point is not allowed")

    try:
        resolved = candidate_abs.resolve(strict=True)
    except OSError as exc:
        raise ContractValidationError("path does not resolve to an existing file") from exc

    try:
        resolved.relative_to(root_path.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise ContractValidationError("resolved path escapes the allowed root") from exc

    try:
        final_stat = os.lstat(resolved)
    except OSError as exc:
        raise ContractValidationError("cannot inspect resolved path") from exc
    if not stat_module.S_ISREG(final_stat.st_mode):
        raise ContractValidationError("path must be a regular file")
    return resolved


@dataclass(frozen=True)
class ExecutionLimits:
    """Resource limits applied before and during one sandboxed execution."""

    wall_seconds: float = 10.0
    cpu_seconds: int = 5
    memory_bytes: int = 128 * 1024 * 1024
    process_count: int = 8
    file_size_bytes: int = 8 * 1024 * 1024
    output_bytes: int = 1024 * 1024
    open_files: int = 32
    stack_bytes: int = 8 * 1024 * 1024

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "wall_seconds",
            _require_float(
                self.wall_seconds,
                "wall_seconds",
                minimum=MIN_WALL_SECONDS,
                maximum=MAX_WALL_SECONDS,
            ),
        )
        object.__setattr__(
            self,
            "cpu_seconds",
            _require_int(
                self.cpu_seconds,
                "cpu_seconds",
                minimum=MIN_CPU_SECONDS,
                maximum=MAX_CPU_SECONDS,
            ),
        )
        object.__setattr__(
            self,
            "memory_bytes",
            _require_int(
                self.memory_bytes,
                "memory_bytes",
                minimum=MIN_MEMORY_BYTES,
                maximum=MAX_MEMORY_BYTES,
            ),
        )
        object.__setattr__(
            self,
            "process_count",
            _require_int(
                self.process_count,
                "process_count",
                minimum=MIN_PROCESS_COUNT,
                maximum=MAX_PROCESS_COUNT,
            ),
        )
        object.__setattr__(
            self,
            "file_size_bytes",
            _require_int(
                self.file_size_bytes,
                "file_size_bytes",
                minimum=MIN_FILE_SIZE_BYTES,
                maximum=MAX_FILE_SIZE_BYTES,
            ),
        )
        object.__setattr__(
            self,
            "output_bytes",
            _require_int(
                self.output_bytes,
                "output_bytes",
                minimum=MIN_OUTPUT_BYTES,
                maximum=MAX_OUTPUT_BYTES,
            ),
        )
        object.__setattr__(
            self,
            "open_files",
            _require_int(
                self.open_files,
                "open_files",
                minimum=MIN_OPEN_FILES,
                maximum=MAX_OPEN_FILES,
            ),
        )
        object.__setattr__(
            self,
            "stack_bytes",
            _require_int(
                self.stack_bytes,
                "stack_bytes",
                minimum=MIN_STACK_BYTES,
                maximum=MAX_STACK_BYTES,
            ),
        )

    def validate(self) -> None:
        """Re-run validation for defense in depth at a trust boundary."""
        self.__post_init__()


@dataclass(frozen=True)
class SandboxInputFile:
    """One guest input file supplied by content, never by host path.

    The path must be a descendant of the fixed guest workspace.
    """

    path: str
    content: bytes = b""
    mode: int = 0o644

    def __post_init__(self) -> None:
        _require_workspace_containment(self.path, "input file path")
        _require_bytes(self.content, "input file content", maximum=MAX_INPUT_FILE_BYTES)
        if isinstance(self.mode, bool) or not isinstance(self.mode, int):
            raise ContractValidationError("input file mode must be an integer")
        if not 0 <= self.mode <= 0o777:
            raise ContractValidationError("input file mode must be between 0o000 and 0o777")
        if self.mode & 0o7000:
            raise ContractValidationError("input file mode must not contain special bits")


@dataclass(frozen=True)
class SandboxConfig:
    """Validated description of one future sandboxed execution.

    ``env`` is an explicit tuple of name/value pairs.  The host environment is
    never consulted by this contract.  M1.2 permits no network access, no
    additional capabilities, and requires ``no_new_privs``.  The workspace is
    fixed to ``FIXED_GUEST_WORKSPACE``; all writable, input, and observed paths
    must be contained within it.
    """

    backend_id: str
    backend_version: str
    image_digest: str
    runtime_digest: str
    argv: tuple[str, ...]
    run_id: str
    limits: ExecutionLimits = field(default_factory=ExecutionLimits)
    stdin: bytes = b""
    env: tuple[tuple[str, str], ...] = ()
    input_files: tuple[SandboxInputFile, ...] = ()
    network: bool = False
    read_only_root: bool = True
    writable_paths: tuple[str, ...] = (FIXED_GUEST_WORKSPACE,)
    seccomp_profile_digest: str = ""
    no_new_privs: bool = True
    capabilities: frozenset[str] = frozenset()
    user: str = "sandbox"
    workspace: str = FIXED_GUEST_WORKSPACE

    def __post_init__(self) -> None:
        _require_exact_type(self, SandboxConfig, "SandboxConfig")
        _require_exact_type(self.limits, ExecutionLimits, "limits")

        validate_backend_identifier(self.backend_id)
        validate_backend_version(self.backend_version)
        validate_sha256_digest(self.image_digest, "image_digest")
        validate_sha256_digest(self.runtime_digest, "runtime_digest")

        argv = _require_tuple(self.argv, "argv")
        if not argv:
            raise ContractValidationError("argv must not be empty")
        if len(argv) > MAX_ARG_COUNT:
            raise ContractValidationError(f"argv exceeds {MAX_ARG_COUNT} entries")
        for argument in argv:
            argument_text = _require_str(argument, "argv entry", maximum=MAX_ARG_LENGTH)
            if not argument_text:
                raise ContractValidationError("argv entries must not be empty")
            if "\x00" in argument_text:
                raise ContractValidationError("argv entries must not contain NUL")

        _validate_run_id(self.run_id)

        self.limits.validate()

        _require_bytes(self.stdin, "stdin", maximum=MAX_STDIN_BYTES)

        env = _require_tuple(self.env, "env")
        if len(env) > MAX_ENV_ENTRIES:
            raise ContractValidationError(f"env exceeds {MAX_ENV_ENTRIES} entries")
        seen_env_names: set[str] = set()
        for entry in env:
            if not isinstance(entry, tuple) or len(entry) != 2:
                raise ContractValidationError("env entries must be (name, value) tuples")
            name, value = entry
            name_text = _require_str(name, "environment name", maximum=MAX_ENV_NAME_LENGTH)
            value_text = _require_str(
                value, "environment value", maximum=MAX_ENV_VALUE_LENGTH
            )
            if _ENV_NAME_RE.fullmatch(name_text) is None:
                raise ContractValidationError("environment name is not valid")
            if name_text not in ALLOWED_ENVIRONMENT_NAMES:
                raise ContractValidationError(
                    f"environment variable is not allowed: {name_text}"
                )
            if name_text in seen_env_names:
                raise ContractValidationError(
                    f"duplicate environment variable: {name_text}"
                )
            # Reject control characters and newlines in values
            if any(ord(c) < 32 or ord(c) == 127 for c in value_text):
                raise ContractValidationError("environment value contains control characters")
            if "=" in value_text or "\x00" in value_text:
                raise ContractValidationError("environment value is not valid")
            seen_env_names.add(name_text)

        input_files = _require_tuple(self.input_files, "input_files")
        if len(input_files) > MAX_INPUT_FILE_COUNT:
            raise ContractValidationError(
                f"input_files exceeds {MAX_INPUT_FILE_COUNT} entries"
            )
        seen_input_paths: set[str] = set()
        total_input_bytes = 0
        for input_file in input_files:
            _require_exact_type(input_file, SandboxInputFile, "input_files element")
            if input_file.path in seen_input_paths:  # type: ignore[attr-defined]
                raise ContractValidationError(
                    f"duplicate input file path: {input_file.path}"  # type: ignore[attr-defined]
                )
            seen_input_paths.add(input_file.path)  # type: ignore[attr-defined]
            total_input_bytes += len(input_file.content)  # type: ignore[attr-defined]
        if total_input_bytes > MAX_TOTAL_INPUT_BYTES:
            raise ContractValidationError(
                f"total input bytes exceed {MAX_TOTAL_INPUT_BYTES}"
            )

        object.__setattr__(self, "network", _require_bool(self.network, "network"))
        if self.network:
            raise ContractValidationError("network access is not permitted")

        object.__setattr__(
            self,
            "read_only_root",
            _require_bool(self.read_only_root, "read_only_root"),
        )
        object.__setattr__(
            self,
            "no_new_privs",
            _require_bool(self.no_new_privs, "no_new_privs"),
        )
        if not self.no_new_privs:
            raise ContractValidationError("no_new_privs must be true")

        if not isinstance(self.capabilities, frozenset):
            raise ContractValidationError("capabilities must be a frozenset")
        if self.capabilities:
            raise ContractValidationError(
                "additional capabilities are not permitted in M1.2"
            )

        writable_paths = _require_tuple(self.writable_paths, "writable_paths")
        if not writable_paths:
            raise ContractValidationError("writable_paths must not be empty")
        seen_writable: set[str] = set()
        for writable_path in writable_paths:
            validated_writable = _require_workspace_containment(
                writable_path, "writable path", allow_workspace_root=True  # type: ignore[arg-type]
            )
            if validated_writable in seen_writable:
                raise ContractValidationError(
                    f"duplicate writable path: {validated_writable}"
                )
            seen_writable.add(validated_writable)

        # Workspace must be the fixed workspace and must be writable
        if self.workspace != FIXED_GUEST_WORKSPACE:
            raise ContractValidationError(
                f"workspace must be '{FIXED_GUEST_WORKSPACE}', not '{self.workspace}'"
            )
        if self.workspace not in seen_writable:
            raise ContractValidationError("workspace must be a writable path")

        if self.seccomp_profile_digest:
            validate_sha256_digest(self.seccomp_profile_digest, "seccomp_profile_digest")

        _validate_user(self.user)

    def validate(self) -> None:
        """Re-run validation for defense in depth at a trust boundary."""
        self.__post_init__()

    def fingerprint(self) -> str:
        """Compute a SHA-256 fingerprint of the canonical configuration.

        The fingerprint binds all configuration fields deterministically.
        """
        payload = self._canonical_payload()
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    def _canonical_payload(self) -> dict[str, object]:
        """Return a deterministic dictionary for fingerprinting."""
        return {
            "backend_id": self.backend_id,
            "backend_version": self.backend_version,
            "image_digest": self.image_digest,
            "runtime_digest": self.runtime_digest,
            "argv": list(self.argv),
            "run_id": self.run_id,
            "limits": {
                "wall_seconds": self.limits.wall_seconds,
                "cpu_seconds": self.limits.cpu_seconds,
                "memory_bytes": self.limits.memory_bytes,
                "process_count": self.limits.process_count,
                "file_size_bytes": self.limits.file_size_bytes,
                "output_bytes": self.limits.output_bytes,
                "open_files": self.limits.open_files,
                "stack_bytes": self.limits.stack_bytes,
            },
            "stdin": base64.b64encode(self.stdin).decode("ascii"),
            "env": [list(e) for e in self.env],
            "input_files": [
                {
                    "path": f.path,
                    "content": base64.b64encode(f.content).decode("ascii"),
                    "mode": f.mode,
                }
                for f in self.input_files
            ],
            "network": self.network,
            "read_only_root": self.read_only_root,
            "writable_paths": list(self.writable_paths),
            "seccomp_profile_digest": self.seccomp_profile_digest,
            "no_new_privs": self.no_new_privs,
            "capabilities": sorted(self.capabilities),
            "user": self.user,
            "workspace": self.workspace,
        }


@dataclass(frozen=True)
class BackendCapabilities:
    """A backend's self-reported capabilities.

    This object is **not authorization**.  The deny gate requires a separate,
    independently loaded approval record and a trusted registry entry.  A
    backend that reports ``available=True`` is still denied when it lacks an
    approval.
    """

    backend_id: str
    backend_version: str
    kind: BackendKind
    available: bool
    unavailable_reason: str = ""
    filesystem_isolation: bool = False
    network_isolation: bool = False
    process_isolation: bool = False
    resource_limits: bool = False
    kernel_isolation: bool = False
    supports_attestation: bool = False
    attestation_digest: str = ""
    probe_report_digest: str = ""
    capability_profile_digest: str = ""

    def __post_init__(self) -> None:
        validate_backend_identifier(self.backend_id)
        validate_backend_version(self.backend_version)
        if not isinstance(self.kind, BackendKind):
            raise ContractValidationError("kind must be a BackendKind")
        object.__setattr__(self, "available", _require_bool(self.available, "available"))
        object.__setattr__(
            self,
            "supports_attestation",
            _require_bool(self.supports_attestation, "supports_attestation"),
        )
        for field_name in (
            "filesystem_isolation",
            "network_isolation",
            "process_isolation",
            "resource_limits",
            "kernel_isolation",
        ):
            object.__setattr__(
                self, field_name, _require_bool(getattr(self, field_name), field_name)
            )

        unavailable_reason = _require_str(
            self.unavailable_reason, "unavailable_reason", maximum=MAX_ERROR_LENGTH
        )
        if self.available:
            if self.kind is BackendKind.NONE:
                raise ContractValidationError("an available backend must have a kind")
            if unavailable_reason:
                raise ContractValidationError(
                    "available backend must not have an unavailable_reason"
                )
            if not (
                self.filesystem_isolation
                and self.network_isolation
                and self.process_isolation
                and self.resource_limits
            ):
                raise ContractValidationError(
                    "available backend must enforce filesystem, network, process, "
                    "and resource isolation"
                )
            validate_sha256_digest(
                self.capability_profile_digest, "capability_profile_digest"
            )
            validate_sha256_digest(self.probe_report_digest, "probe_report_digest")
            if self.supports_attestation:
                validate_sha256_digest(self.attestation_digest, "attestation_digest")
            elif self.attestation_digest:
                raise ContractValidationError(
                    "attestation_digest requires supports_attestation"
                )
        else:
            if not unavailable_reason:
                raise ContractValidationError(
                    "unavailable backend must provide an unavailable_reason"
                )
            if self.attestation_digest:
                validate_sha256_digest(self.attestation_digest, "attestation_digest")
            if self.probe_report_digest:
                validate_sha256_digest(self.probe_report_digest, "probe_report_digest")
            if self.capability_profile_digest:
                validate_sha256_digest(
                    self.capability_profile_digest, "capability_profile_digest"
                )


@dataclass(frozen=True)
class SandboxFileObservation:
    """One regular file observed under the sandbox work directory.

    The path must be a descendant of the fixed guest workspace.
    """

    path: str
    size_bytes: int
    digest: str

    def __post_init__(self) -> None:
        _require_workspace_containment(self.path, "file observation path")
        object.__setattr__(
            self,
            "size_bytes",
            _require_int(
                self.size_bytes,
                "file observation size",
                minimum=0,
                maximum=MAX_FILE_OBSERVATION_BYTES,
            ),
        )
        validate_sha256_digest(self.digest, "file observation digest")


@dataclass(frozen=True)
class SandboxResult:
    """Raw, validated result of one sandboxed execution attempt.

    A result is not evidence and is not authorization.  It can only be
    consumed by a future runner/comparator after the gate has approved the
    backend and configuration.
    """

    status: ExecutionStatus
    exit_code: int | None
    signal: int | None
    stdout: bytes
    stderr: bytes
    stdout_digest: str
    stderr_digest: str
    truncated: bool
    timed_out: bool
    oom: bool
    cleanup_ok: bool
    backend_fingerprint: str
    config_digest: str
    attestation_digest: str = ""
    files: tuple[SandboxFileObservation, ...] = ()
    error: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.status, ExecutionStatus):
            raise ContractValidationError("status must be an ExecutionStatus")

        if self.exit_code is not None:
            object.__setattr__(
                self,
                "exit_code",
                _require_int(
                    self.exit_code,
                    "exit_code",
                    minimum=0,
                    maximum=2**31 - 1,
                ),
            )
        if self.signal is not None:
            object.__setattr__(
                self,
                "signal",
                _require_int(self.signal, "signal", minimum=1, maximum=255),
            )
        if self.exit_code is not None and self.signal is not None:
            raise ContractValidationError(
                "result must not report both an exit code and a signal"
            )

        stdout = _require_bytes(self.stdout, "stdout", maximum=MAX_RESULT_STREAM_BYTES)
        stderr = _require_bytes(self.stderr, "stderr", maximum=MAX_RESULT_STREAM_BYTES)
        if len(stdout) + len(stderr) > MAX_RESULT_TOTAL_BYTES:
            raise ContractValidationError(
                f"combined output exceeds {MAX_RESULT_TOTAL_BYTES} bytes"
            )
        stdout_digest = validate_sha256_digest(self.stdout_digest, "stdout_digest")
        stderr_digest = validate_sha256_digest(self.stderr_digest, "stderr_digest")
        if stdout_digest != hashlib.sha256(stdout).hexdigest():
            raise ContractValidationError("stdout_digest does not match stdout")
        if stderr_digest != hashlib.sha256(stderr).hexdigest():
            raise ContractValidationError("stderr_digest does not match stderr")

        for field_name in ("truncated", "timed_out", "oom", "cleanup_ok"):
            object.__setattr__(
                self, field_name, _require_bool(getattr(self, field_name), field_name)
            )

        validate_sha256_digest(self.backend_fingerprint, "backend_fingerprint")
        validate_sha256_digest(self.config_digest, "config_digest")
        if self.attestation_digest:
            validate_sha256_digest(self.attestation_digest, "attestation_digest")

        files = _require_tuple(self.files, "files")
        if len(files) > MAX_FILE_OBSERVATIONS:
            raise ContractValidationError(
                f"file observations exceed {MAX_FILE_OBSERVATIONS} entries"
            )
        seen_file_paths: set[str] = set()
        for observation in files:
            if not isinstance(observation, SandboxFileObservation):
                raise ContractValidationError(
                    "files must contain SandboxFileObservation instances"
                )
            if observation.path in seen_file_paths:
                raise ContractValidationError(
                    f"duplicate file observation: {observation.path}"
                )
            seen_file_paths.add(observation.path)

        error = _require_str(self.error, "error", maximum=MAX_ERROR_LENGTH)
        if self.status is ExecutionStatus.COMPLETED:
            if self.exit_code is None and self.signal is None:
                raise ContractValidationError(
                    "completed execution must report an exit code or signal"
                )
            if self.exit_code is not None and self.signal is not None:
                raise ContractValidationError(
                    "completed execution must not report both exit code and signal"
                )
            if self.truncated or self.timed_out or self.oom:
                raise ContractValidationError(
                    "completed execution must not set failure flags"
                )
            if not self.cleanup_ok:
                raise ContractValidationError(
                    "completed execution must have successful cleanup"
                )
            if error:
                raise ContractValidationError(
                    "completed execution must not contain an error"
                )
        else:
            if not error:
                raise ContractValidationError(
                    "failed execution must contain an error description"
                )
            if self.status is ExecutionStatus.TIMEOUT and not self.timed_out:
                raise ContractValidationError("TIMEOUT result must set timed_out")
            if self.status is ExecutionStatus.OOM and not self.oom:
                raise ContractValidationError("OOM result must set oom")
            if (
                self.status is ExecutionStatus.OUTPUT_LIMIT
                and not self.truncated
            ):
                raise ContractValidationError(
                    "OUTPUT_LIMIT result must set truncated"
                )
            if (
                self.status is ExecutionStatus.CLEANUP_FAILED
                and self.cleanup_ok
            ):
                raise ContractValidationError(
                    "CLEANUP_FAILED result must set cleanup_ok=False"
                )
            if not self.cleanup_ok and self.status is not ExecutionStatus.CLEANUP_FAILED:
                raise ContractValidationError(
                    "cleanup failure must use the CLEANUP_FAILED status"
                )

        if self.truncated and self.status is not ExecutionStatus.OUTPUT_LIMIT:
            raise ContractValidationError(
                "truncated output must use the OUTPUT_LIMIT status"
            )
        if self.timed_out and self.status is not ExecutionStatus.TIMEOUT:
            raise ContractValidationError(
                "timed_out must use the TIMEOUT status"
            )
        if self.oom and self.status is not ExecutionStatus.OOM:
            raise ContractValidationError("oom must use the OOM status")


@dataclass(frozen=True, slots=True)
class AcquiredHostSource:
    """Result of atomic no-follow host source acquisition.

    The content is carried by value; no host path is returned to the caller.
    """

    relative_path: str
    content: bytes
    digest: str


def acquire_host_source_file(
    path: str | os.PathLike[str],
    *,
    root: str | os.PathLike[str],
    max_bytes: int = MAX_HOST_INPUT_BYTES,
) -> AcquiredHostSource:
    """Acquire a host source file atomically without following symlinks.

    This is the security boundary for host input acquisition.  It rejects
    symlinks, reparse points, and special files at every path component.
    On platforms where atomic no-follow acquisition is unavailable (e.g.,
    Windows without O_NOFOLLOW), it raises HostInputUnsupportedError and
    callers must deny rather than fall back to ordinary open().

    Args:
        path: Relative path from root to the source file.
        root: Trusted root directory.  Must not be a symlink/reparse point.
        max_bytes: Maximum file size to read.

    Returns:
        AcquiredHostSource with the file content and digest.

    Raises:
        HostInputUnsupportedError: Platform cannot provide atomic no-follow read.
        HostInputError: Path validation failure or read failure.
    """
    if max_bytes <= 0 or max_bytes > MAX_HOST_INPUT_BYTES:
        raise HostInputError("max_bytes out of range")

    if os.name != "posix":
        raise HostInputUnsupportedError(
            "atomic no-follow host input acquisition is unavailable on this platform"
        )

    root_path = Path(os.fspath(root))
    rel_path = os.fspath(path)
    if not rel_path or os.path.isabs(rel_path):
        raise HostInputError("path must be relative and non-empty")
    if "\x00" in rel_path:
        raise HostInputError("path must not contain NUL")

    # Validate each component from root
    try:
        root_stat = os.lstat(root_path)
    except OSError as exc:
        raise HostInputError(f"cannot stat root: {exc}") from exc
    if stat_module.S_ISLNK(root_stat.st_mode) or _is_reparse_point(root_stat):
        raise HostInputError("root must not be a symlink or reparse point")
    if not stat_module.S_ISDIR(root_stat.st_mode):
        raise HostInputError("root must be a directory")

    current = root_path
    for part in Path(rel_path).parts:
        current = current / part
        try:
            comp_stat = os.lstat(current)
        except OSError as exc:
            raise HostInputError(f"cannot stat component: {part}") from exc
        if stat_module.S_ISLNK(comp_stat.st_mode) or _is_reparse_point(comp_stat):
            raise HostInputError("path contains a symlink or reparse point")

    # Final atomic open with O_NOFOLLOW
    try:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(current, flags)
    except OSError as exc:
        raise HostInputError(f"cannot open file: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat_module.S_ISREG(st.st_mode):
            raise HostInputError("path is not a regular file")
        if st.st_size > max_bytes:
            raise HostInputError(f"file size {st.st_size} exceeds maximum {max_bytes}")
        data = b""
        remaining = max_bytes
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65536))
            if not chunk:
                break
            data += chunk
            remaining -= len(chunk)
            if len(data) > max_bytes:
                raise HostInputError("file grew beyond maximum during read")
        if remaining == 0:
            extra = os.read(fd, 1)
            if extra:
                raise HostInputError("file exceeds maximum size")
    finally:
        os.close(fd)

    digest = hashlib.sha256(data).hexdigest()
    return AcquiredHostSource(relative_path=rel_path, content=data, digest=digest)


class SandboxLease(Protocol):
    """Lease over a prepared sandbox.

    M1.1 defines this interface but provides no implementation.  The gate never
    calls ``execute``.  A future runner may do so only after the gate approves
    the backend and configuration.
    """

    sandbox_id: str

    def execute(
        self, argv: tuple[str, ...], stdin: bytes
    ) -> SandboxResult:
        """Execute inside the prepared sandbox (not implemented in M1.1)."""
        ...

    def release(self) -> bool:
        """Release the sandbox and report whether cleanup succeeded."""
        ...


@dataclass(frozen=True)
class TrustedBackend:
    """A backend entry supplied by trusted configuration, never by a request.

    Includes image/runtime digests and conformance report digest for
    fingerprint matching against signed approvals.
    """

    backend_id: str
    backend_version: str
    kind: BackendKind
    capability_profile_digest: str
    image_digest: str
    runtime_digest: str
    conformance_report_digest: str
    backend: IsolationBackend

    def __post_init__(self) -> None:
        _require_exact_type(self, TrustedBackend, "TrustedBackend")
        validate_backend_identifier(self.backend_id)
        validate_backend_version(self.backend_version)
        if not isinstance(self.kind, BackendKind):
            raise ContractValidationError("kind must be a BackendKind")
        validate_sha256_digest(self.capability_profile_digest, "capability_profile_digest")
        validate_sha256_digest(self.image_digest, "image_digest")
        validate_sha256_digest(self.runtime_digest, "runtime_digest")
        validate_sha256_digest(self.conformance_report_digest, "conformance_report_digest")
        try:
            bid = self.backend.backend_id
            bver = self.backend.backend_version
            probe_fn = self.backend.probe
            prepare_fn = self.backend.prepare
        except Exception as exc:
            raise ContractValidationError(
                "backend must implement the IsolationBackend protocol"
            ) from exc
        if not callable(probe_fn) or not callable(prepare_fn):
            raise ContractValidationError(
                "backend must implement the IsolationBackend protocol"
            )
        if bid != self.backend_id:
            raise ContractValidationError(
                "trusted backend identifier does not match its implementation"
            )
        if bver != self.backend_version:
            raise ContractValidationError(
                "trusted backend version does not match its implementation"
            )


@dataclass(frozen=True)
class TrustedBackendRegistry:
    """Immutable registry of backends trusted by the gate's configuration."""

    backends: tuple[TrustedBackend, ...] = ()

    def __post_init__(self) -> None:
        _require_exact_type(self, TrustedBackendRegistry, "TrustedBackendRegistry")
        if not isinstance(self.backends, tuple):
            raise ContractValidationError("backends must be a tuple")
        seen: set[str] = set()
        for backend in self.backends:
            _require_exact_type(backend, TrustedBackend, "TrustedBackend")
            if backend.backend_id in seen:
                raise ContractValidationError(
                    f"duplicate trusted backend: {backend.backend_id}"
                )
            seen.add(backend.backend_id)

    @classmethod
    def empty(cls) -> TrustedBackendRegistry:
        """Return an explicitly empty, deny-all registry."""
        return cls()

    def get(self, backend_id: str) -> TrustedBackend | None:
        """Find an exact backend ID in the trusted registry."""
        for backend in self.backends:
            if backend.backend_id == backend_id:
                return backend
        return None

    def __len__(self) -> int:
        return len(self.backends)


class IsolationBackend(Protocol):
    """Interface implemented by future isolation backends."""

    backend_id: str
    backend_version: str

    def probe(self) -> BackendCapabilities:
        """Report capabilities without executing analyzed source."""
        ...

    def prepare(self, config: SandboxConfig) -> SandboxLease:
        """Prepare a sandbox; M1.2 has no implementation that executes."""
        ...

"""Safe, deterministic discovery of Python source files inside a project root.

Discovery is deliberately a filesystem-listing operation.  It does not read,
parse, import, or execute source files.  The selected root is the security
boundary: ordinary directories are traversed recursively, while symlinks,
Windows junctions, and every other reparse point are reported and skipped
without being followed.

The implementation uses ``os.scandir`` with ``follow_symlinks=False`` and
checks the Windows reparse attribute from ``lstat`` results.  This works on the
project's supported Python versions (>=3.10), including versions that predate
``pathlib.Path.is_junction()``.  A canonical containment check is applied as a
second boundary check, but it is not treated as a substitute for refusing to
follow unsafe filesystem objects.

Known limitation: this is not race-free.  A hostile process could replace a
directory between classification and ``os.scandir``.  The code rechecks
objects immediately before descending and rejects canonical paths outside the
root, but descriptor-relative traversal is not available on all supported
platforms.  Discovery is therefore a best-effort safety boundary, not a
sandbox.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

DEFAULT_EXCLUDED_DIRECTORY_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        "build",
        "dist",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".kimiko",
        ".coshift",
    }
)

_FILE_ATTRIBUTE_REPARSE_POINT = int(
    getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
)
_IO_REPARSE_TAG_MOUNT_POINT = int(
    getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
)
_IO_REPARSE_TAG_SYMLINK = int(getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C))
_IO_REPARSE_TAG_APPEXECLINK = int(
    getattr(stat, "IO_REPARSE_TAG_APPEXECLINK", 0x8000001B)
)


class DiscoveryIssueKind(str, Enum):
    """Category of a path that was excluded, skipped, or could not be read."""

    INVALID_ROOT = "invalid_root"
    EXCLUDED = "excluded"
    UNSAFE = "unsafe"
    INACCESSIBLE = "inaccessible"
    UNEXPECTED = "unexpected"


@dataclass(frozen=True)
class DiscoveryIssue:
    """One non-file discovery outcome with a path and human-readable reason."""

    path: Path
    kind: DiscoveryIssueKind
    reason: str


@dataclass(frozen=True)
class ExclusionPolicy:
    """Central directory-name exclusion policy.

    Exclusions intentionally match directory *names*, never substrings of a
    complete path.  The explicit project root is never excluded, even when its
    own name happens to appear in this set.
    """

    directory_names: frozenset[str] = DEFAULT_EXCLUDED_DIRECTORY_NAMES

    def is_excluded(self, directory_name: str) -> bool:
        """Return whether a directory name should be skipped by default."""
        normalized_name = os.path.normcase(directory_name)
        return any(
            normalized_name == os.path.normcase(excluded)
            for excluded in self.directory_names
        )


DEFAULT_EXCLUSION_POLICY = ExclusionPolicy()


@dataclass
class DiscoveryResult:
    """Structured outcome of safe project discovery.

    ``files`` contains only regular, non-reparse ``.py`` files whose canonical
    paths remain inside ``root``.  The result lists exclusions, unsafe objects,
    and errors separately so a caller never has to treat an incomplete scan as
    a successful empty project.
    """

    root: Path
    files: list[Path] = field(default_factory=list)
    skipped: list[DiscoveryIssue] = field(default_factory=list)
    errors: list[DiscoveryIssue] = field(default_factory=list)
    excluded: list[DiscoveryIssue] = field(default_factory=list)
    requested_root: Path | None = None

    @property
    def ok(self) -> bool:
        """Return whether discovery completed without filesystem errors."""
        return not self.errors

    @property
    def complete(self) -> bool:
        """Return whether discovery had no errors and skipped no unsafe path."""
        return not self.errors and not self.skipped

    @property
    def excluded_paths(self) -> list[Path]:
        """Return the intentionally excluded directory paths."""
        return [issue.path for issue in self.excluded]

    @property
    def skipped_paths(self) -> list[Path]:
        """Return the unsafe paths that were skipped."""
        return [issue.path for issue in self.skipped]

    @property
    def error_paths(self) -> list[Path]:
        """Return the paths associated with discovery errors."""
        return [issue.path for issue in self.errors]

    @property
    def relative_files(self) -> list[str]:
        """Return display-ready file paths relative to the selected root."""
        display_paths: list[str] = []
        for file_path in self.files:
            try:
                display_paths.append(str(file_path.relative_to(self.root)))
            except ValueError:
                display_paths.append(file_path.name)
        return display_paths


def _absolute_lexical(path: Path) -> Path:
    """Return an absolute path without resolving symlinks or ``..`` components.

    In particular, ``..`` after a symlink must be interpreted by the operating
    system rather than normalized textually before the filesystem is inspected.
    """
    if path.is_absolute():
        return path
    if path.drive and not path.root:
        # Drive-relative Windows paths need the operating system's current
        # directory for that drive, not the current working directory's drive.
        return Path(os.path.abspath(os.fspath(path)))
    return Path.cwd() / path


# ---------------------------------------------------------------------------
# Reusable filesystem safety helpers
# ---------------------------------------------------------------------------
# These functions are used by both discovery and analysis revalidation.
# They must not be modified without updating both call sites.


def is_reparse_stat(stat_result: os.stat_result) -> bool:
    """Return whether an lstat result carries a Windows reparse attribute.

    On Windows, a junction is a directory reparse point and is not reported by
    ``Path.is_symlink()``.  Every reparse point, including unknown tags, is
    treated as unsafe.  On non-Windows platforms the reparse attribute is not
    present and symbolic links are covered by ``S_ISLNK`` separately.
    """
    attributes = getattr(stat_result, "st_file_attributes", None)
    if attributes is not None:
        return bool(int(attributes) & _FILE_ATTRIBUTE_REPARSE_POINT)
    # If a Windows stat result cannot expose its attributes, fail closed for
    # this object rather than assuming it is an ordinary directory or file.
    return os.name == "nt"


def is_symlink_stat(stat_result: os.stat_result) -> bool:
    """Return whether an lstat result is a symbolic link."""
    return stat.S_ISLNK(stat_result.st_mode)


def is_unsafe_stat(stat_result: os.stat_result) -> bool:
    """Return whether an object must never be followed or included."""
    return is_symlink_stat(stat_result) or is_reparse_stat(stat_result)


def _describe_reparse(stat_result: os.stat_result) -> str:
    """Build a reason for refusing to follow a reparse-point object."""
    reparse_tag = getattr(stat_result, "st_reparse_tag", None)
    if reparse_tag == _IO_REPARSE_TAG_MOUNT_POINT:
        return "Windows junction (directory reparse point)"
    if reparse_tag == _IO_REPARSE_TAG_SYMLINK:
        return "symbolic link reparse point"
    if reparse_tag == _IO_REPARSE_TAG_APPEXECLINK:
        return "app execution alias reparse point"
    if reparse_tag is not None and int(reparse_tag) != 0:
        return f"unknown reparse point (tag 0x{int(reparse_tag):08X})"
    if is_symlink_stat(stat_result):
        return "symbolic link"
    return "unknown reparse point"


def is_within(root: Path, candidate: Path) -> bool:
    """Return whether a canonical candidate is the root or below it.

    Windows path comparison is case-insensitive, so both paths are normalized
    with ``os.path.normcase`` before ``commonpath``.  Different drives and
    malformed paths are rejected rather than treated as contained.
    """
    try:
        normalized_root = os.path.normcase(os.path.abspath(os.fspath(root)))
        normalized_candidate = os.path.normcase(
            os.path.abspath(os.fspath(candidate))
        )
        common = os.path.normcase(
            os.path.commonpath([normalized_root, normalized_candidate])
        )
    except (OSError, ValueError):
        return False
    return common == normalized_root


def _is_python_file_name(name: str) -> bool:
    """Return whether a name has the Python extension for this filesystem.

    Windows paths are case-insensitive, so an existing ``.PY`` file is a
    Python source file there.  POSIX matching remains case-sensitive.
    """
    if os.name == "nt":
        return name.casefold().endswith(".py")
    return name.endswith(".py")


def _issue_for_os_error(
    path: Path, exc: OSError, context: str
) -> DiscoveryIssue:
    """Classify an ordinary traversal failure without hiding it."""
    if isinstance(exc, PermissionError):
        kind = DiscoveryIssueKind.INACCESSIBLE
        detail = "permission denied"
    elif isinstance(exc, FileNotFoundError):
        kind = DiscoveryIssueKind.INACCESSIBLE
        detail = "path disappeared during traversal"
    else:
        kind = DiscoveryIssueKind.UNEXPECTED
        detail = f"{type(exc).__name__}: {exc}"
    return DiscoveryIssue(path=path, kind=kind, reason=f"{context}: {detail}")


def _invalid_result(
    path: Path,
    reason: str,
    *,
    kind: DiscoveryIssueKind = DiscoveryIssueKind.INVALID_ROOT,
) -> DiscoveryResult:
    """Return a structured failure for an unusable project root."""
    return DiscoveryResult(
        root=path,
        requested_root=path,
        errors=[DiscoveryIssue(path=path, kind=kind, reason=reason)],
    )


def _scan_directory(
    root: Path,
    directory: Path,
    policy: ExclusionPolicy,
    result: DiscoveryResult,
    visited_directories: set[str],
    pending_directories: list[Path],
) -> None:
    """Scan one ordinary directory and queue safe child directories."""
    try:
        canonical_directory = directory.resolve(strict=True)
    except OSError as exc:
        result.errors.append(_issue_for_os_error(directory, exc, "cannot resolve"))
        return

    if not is_within(root, canonical_directory):
        result.skipped.append(
            DiscoveryIssue(
                path=directory,
                kind=DiscoveryIssueKind.UNSAFE,
                reason="directory resolves outside the selected project root",
            )
        )
        return

    visited_key = os.path.normcase(str(canonical_directory))
    if visited_key in visited_directories:
        return
    visited_directories.add(visited_key)

    # Recheck immediately before opening the directory.  A queued directory
    # may have been replaced since it was classified.
    try:
        current_stat = directory.lstat()
    except OSError as exc:
        result.errors.append(
            _issue_for_os_error(directory, exc, "cannot recheck directory")
        )
        return
    if is_unsafe_stat(current_stat):
        result.skipped.append(
            DiscoveryIssue(
                path=directory,
                kind=DiscoveryIssueKind.UNSAFE,
                reason=(
                    "directory changed to an unsafe filesystem object "
                    "before traversal"
                ),
            )
        )
        return
    if not stat.S_ISDIR(current_stat.st_mode):
        result.skipped.append(
            DiscoveryIssue(
                path=directory,
                kind=DiscoveryIssueKind.UNSAFE,
                reason="directory changed type before traversal",
            )
        )
        return

    try:
        with os.scandir(directory) as iterator:
            entries = sorted(iterator, key=lambda entry: entry.name)
    except OSError as exc:
        result.errors.append(
            _issue_for_os_error(directory, exc, "cannot list directory")
        )
        return

    for entry in entries:
        entry_path = Path(entry.path)
        try:
            entry_stat = entry.stat(follow_symlinks=False)
        except OSError as exc:
            result.errors.append(
                _issue_for_os_error(entry_path, exc, "cannot inspect entry")
            )
            continue

        if policy.is_excluded(entry.name) and (
            stat.S_ISDIR(entry_stat.st_mode) or is_unsafe_stat(entry_stat)
        ):
            # Excluded names are intentionally not inspected further.  This
            # also keeps a junction or symlink named like a generated
            # directory from being reported as an unsafe traversal candidate.
            result.excluded.append(
                DiscoveryIssue(
                    path=entry_path,
                    kind=DiscoveryIssueKind.EXCLUDED,
                    reason=f"excluded directory name: {entry.name}",
                )
            )
            continue

        if is_unsafe_stat(entry_stat):
            result.skipped.append(
                DiscoveryIssue(
                    path=entry_path,
                    kind=DiscoveryIssueKind.UNSAFE,
                    reason=_describe_reparse(entry_stat),
                )
            )
            continue

        if stat.S_ISDIR(entry_stat.st_mode):
            try:
                resolved_entry = entry_path.resolve(strict=True)
            except OSError as exc:
                result.errors.append(
                    _issue_for_os_error(
                        entry_path, exc, "cannot resolve directory"
                    )
                )
                continue
            if not is_within(root, resolved_entry):
                result.skipped.append(
                    DiscoveryIssue(
                        path=entry_path,
                        kind=DiscoveryIssueKind.UNSAFE,
                        reason=(
                            "directory resolves outside the selected project root"
                        ),
                    )
                )
                continue

            # Recheck immediately before descending.  This narrows, but does
            # not eliminate, the race between classification and traversal.
            try:
                recheck_stat = entry_path.lstat()
            except OSError as exc:
                result.errors.append(
                    _issue_for_os_error(
                        entry_path, exc, "cannot recheck directory"
                    )
                )
                continue
            if is_unsafe_stat(recheck_stat):
                result.skipped.append(
                    DiscoveryIssue(
                        path=entry_path,
                        kind=DiscoveryIssueKind.UNSAFE,
                        reason=(
                            "directory changed to an unsafe filesystem object "
                            "during traversal"
                        ),
                    )
                )
                continue
            if not stat.S_ISDIR(recheck_stat.st_mode):
                result.skipped.append(
                    DiscoveryIssue(
                        path=entry_path,
                        kind=DiscoveryIssueKind.UNSAFE,
                        reason="directory changed type during traversal",
                    )
                )
                continue

            pending_directories.append(entry_path)
            continue

        if stat.S_ISREG(entry_stat.st_mode):
            if not _is_python_file_name(entry.name):
                continue

            try:
                resolved_file = entry_path.resolve(strict=True)
            except OSError as exc:
                result.errors.append(
                    _issue_for_os_error(entry_path, exc, "cannot resolve file")
                )
                continue
            if not is_within(root, resolved_file):
                result.skipped.append(
                    DiscoveryIssue(
                        path=entry_path,
                        kind=DiscoveryIssueKind.UNSAFE,
                        reason="file resolves outside the selected project root",
                    )
                )
                continue

            # The file must still be an ordinary regular file.  This catches a
            # symlink or reparse-point swap after the first classification.
            try:
                recheck_stat = entry_path.lstat()
            except OSError as exc:
                result.errors.append(
                    _issue_for_os_error(entry_path, exc, "cannot recheck file")
                )
                continue
            if is_unsafe_stat(recheck_stat):
                result.skipped.append(
                    DiscoveryIssue(
                        path=entry_path,
                        kind=DiscoveryIssueKind.UNSAFE,
                        reason=(
                            "file changed to an unsafe filesystem object "
                            "during traversal"
                        ),
                    )
                )
                continue
            if not stat.S_ISREG(recheck_stat.st_mode):
                result.skipped.append(
                    DiscoveryIssue(
                        path=entry_path,
                        kind=DiscoveryIssueKind.UNSAFE,
                        reason="file changed type during traversal",
                    )
                )
                continue

            result.files.append(entry_path)
            continue

        result.skipped.append(
            DiscoveryIssue(
                path=entry_path,
                kind=DiscoveryIssueKind.UNSAFE,
                reason="not a regular file or directory",
            )
        )


def _sort_result(result: DiscoveryResult) -> None:
    """Apply deterministic ordering to every result collection."""
    result.files.sort(key=lambda path: str(path))
    result.excluded.sort(key=lambda issue: str(issue.path))
    result.skipped.sort(key=lambda issue: str(issue.path))
    result.errors.sort(key=lambda issue: str(issue.path))


def discover_python_files(
    root: Path | str | None = None,
    *,
    exclusions: ExclusionPolicy | None = None,
) -> DiscoveryResult:
    """Discover safe Python files below a project directory.

    ``root`` defaults to the current working directory.  It is never expanded
    to a parent directory automatically.  An explicitly supplied root is
    respected as the selected project boundary, including when that root is
    outside the current working directory.
    """
    policy = exclusions if exclusions is not None else DEFAULT_EXCLUSION_POLICY
    if root is None:
        try:
            requested_root = Path.cwd()
        except OSError as exc:
            return _invalid_result(
                Path("."),
                f"cannot determine current working directory: {exc}",
                kind=DiscoveryIssueKind.INACCESSIBLE,
            )
    else:
        requested_root = Path(root)

    try:
        absolute_root = _absolute_lexical(requested_root)
    except (OSError, ValueError) as exc:
        return _invalid_result(
            requested_root,
            f"invalid project root: {type(exc).__name__}: {exc}",
        )
    try:
        root_stat = os.lstat(absolute_root)
    except FileNotFoundError:
        return _invalid_result(absolute_root, "project root does not exist")
    except ValueError as exc:
        return _invalid_result(
            absolute_root,
            f"invalid project root: {type(exc).__name__}: {exc}",
        )
    except PermissionError as exc:
        return _invalid_result(
            absolute_root,
            f"cannot inspect project root: {exc}",
            kind=DiscoveryIssueKind.INACCESSIBLE,
        )
    except OSError as exc:
        return _invalid_result(
            absolute_root,
            f"cannot inspect project root: {type(exc).__name__}: {exc}",
            kind=DiscoveryIssueKind.UNEXPECTED,
        )

    if is_unsafe_stat(root_stat):
        return _invalid_result(
            absolute_root,
            "project root is a symlink, junction, or reparse point",
        )
    if not stat.S_ISDIR(root_stat.st_mode):
        return _invalid_result(absolute_root, "project root is not a directory")

    try:
        canonical_root = absolute_root.resolve(strict=True)
    except OSError as exc:
        return _invalid_result(
            absolute_root,
            f"cannot resolve project root: {exc}",
            kind=DiscoveryIssueKind.INACCESSIBLE,
        )

    # The root may have been replaced while it was being resolved.  Recheck
    # the selected path before starting traversal.
    try:
        root_recheck = absolute_root.lstat()
    except OSError as exc:
        return _invalid_result(
            absolute_root,
            f"cannot recheck project root: {exc}",
            kind=DiscoveryIssueKind.INACCESSIBLE,
        )
    if is_unsafe_stat(root_recheck):
        return _invalid_result(
            absolute_root,
            "project root changed to a symlink, junction, or reparse point",
        )
    if not stat.S_ISDIR(root_recheck.st_mode):
        return _invalid_result(
            absolute_root,
            "project root changed type during inspection",
        )

    result = DiscoveryResult(
        root=canonical_root,
        requested_root=absolute_root,
    )
    visited_directories: set[str] = set()
    pending_directories = [canonical_root]
    while pending_directories:
        current_directory = pending_directories.pop()
        _scan_directory(
            canonical_root,
            current_directory,
            policy,
            result,
            visited_directories,
            pending_directories,
        )
    _sort_result(result)
    return result


def discover_python_path(
    path: Path | str,
    *,
    exclusions: ExclusionPolicy | None = None,
) -> DiscoveryResult:
    """Discover a single Python file or a project directory for CLI use.

    A directory follows the same rules as :func:`discover_python_files`.  A
    regular, non-reparse ``.py`` file is returned as a one-file result whose
    root is its canonical parent directory.  Symlinks, junctions, and other
    reparse points are rejected rather than followed.
    """
    requested_path = Path(path)
    try:
        absolute_path = _absolute_lexical(requested_path)
    except (OSError, ValueError) as exc:
        return _invalid_result(
            requested_path,
            f"invalid path: {type(exc).__name__}: {exc}",
        )
    try:
        path_stat = os.lstat(absolute_path)
    except FileNotFoundError:
        return _invalid_result(absolute_path, "path does not exist")
    except ValueError as exc:
        return _invalid_result(
            absolute_path,
            f"invalid path: {type(exc).__name__}: {exc}",
        )
    except PermissionError as exc:
        return _invalid_result(
            absolute_path,
            f"cannot inspect path: {exc}",
            kind=DiscoveryIssueKind.INACCESSIBLE,
        )
    except OSError as exc:
        return _invalid_result(
            absolute_path,
            f"cannot inspect path: {type(exc).__name__}: {exc}",
            kind=DiscoveryIssueKind.UNEXPECTED,
        )

    if is_unsafe_stat(path_stat):
        return _invalid_result(
            absolute_path,
            "path is a symlink, junction, or reparse point",
        )
    if stat.S_ISDIR(path_stat.st_mode):
        return discover_python_files(absolute_path, exclusions=exclusions)

    if stat.S_ISREG(path_stat.st_mode):
        try:
            canonical_file = absolute_path.resolve(strict=True)
        except OSError as exc:
            return _invalid_result(
                absolute_path,
                f"cannot resolve path: {exc}",
                kind=DiscoveryIssueKind.INACCESSIBLE,
            )
        result = DiscoveryResult(
            root=canonical_file.parent,
            requested_root=absolute_path,
        )
        if not _is_python_file_name(canonical_file.name):
            return result

        try:
            recheck_stat = canonical_file.lstat()
        except OSError as exc:
            result.errors.append(
                _issue_for_os_error(canonical_file, exc, "cannot recheck file")
            )
            return result
        if is_unsafe_stat(recheck_stat) or not stat.S_ISREG(recheck_stat.st_mode):
            result.skipped.append(
                DiscoveryIssue(
                    path=canonical_file,
                    kind=DiscoveryIssueKind.UNSAFE,
                    reason="file changed type during inspection",
                )
            )
            return result
        result.files.append(canonical_file)
        return result

    return _invalid_result(
        absolute_path,
        "path is not a regular file or directory",
    )

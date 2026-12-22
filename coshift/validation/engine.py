"""Validation engine coordinating Ruff, MyPy, and Pytest.

The engine is deliberately independent of the optimization pipeline.  It
validates and discovers a single directory or Python file with the shared
discovery helpers, chooses the working directory and Pytest invocation mode,
and runs each explicitly selected tool exactly once through
``coshift.validation.runner.run_tool``.

This module does not import ``subprocess`` and does not import the runner at
module import time; the runner is loaded only when a tool is executed.

Filesystem safety note: discovery and target checks provide best-effort
filesystem safety and are not race-free. Filesystem changes can occur between
discovery and external tool execution. Directory targets are passed to external
tools, which may traverse their own filesystem view. The engine does not
guarantee race-free traversal or process-wide filesystem isolation.
"""

from __future__ import annotations

import math
import os
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from coshift.discovery import (
    DiscoveryIssue,
    discover_python_path,
    is_unsafe_stat,
)
from coshift.validation.models import ToolName, ToolResult, ToolStatus
from coshift.validation.tools import (
    DEFAULT_TIMEOUT_SECONDS,
    parse_tools,
)

EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE_ERROR = 2
EXIT_INTERRUPTED = 130


class ValidationTargetKind(str, Enum):
    """Kind of validated validation target."""

    DIRECTORY = "directory"
    FILE = "file"


@dataclass(frozen=True)
class ValidationTarget:
    """Canonical target information produced by safe discovery."""

    requested_path: Path
    path: Path
    kind: ValidationTargetKind
    cwd: Path
    files: tuple[Path, ...]
    is_project_root: bool = False


@dataclass(frozen=True)
class ValidationResult:
    """Combined outcome of one validation engine invocation."""

    selected_tools: tuple[ToolName, ...]
    tool_results: tuple[ToolResult, ...]
    requested_target: Path | None
    target: ValidationTarget | None
    error: str | None
    exit_code: int
    interrupted: bool = False
    discovery_errors: tuple[DiscoveryIssue, ...] = ()
    discovery_skipped: tuple[DiscoveryIssue, ...] = ()
    discovery_excluded: tuple[DiscoveryIssue, ...] = ()

    @property
    def success(self) -> bool:
        """Return whether all selected tools passed."""
        return self.exit_code == EXIT_SUCCESS

    @property
    def passed(self) -> bool:
        """Return whether validation completed successfully."""
        return self.exit_code == EXIT_SUCCESS

    @property
    def ok(self) -> bool:
        """Compatibility alias for successful validation."""
        return self.exit_code == EXIT_SUCCESS


@dataclass(frozen=True)
class _TargetResolution:
    """Internal target-resolution outcome, including failure metadata."""

    target: ValidationTarget | None
    requested_target: Path | None
    error: str | None = None
    discovery_errors: tuple[DiscoveryIssue, ...] = ()
    discovery_skipped: tuple[DiscoveryIssue, ...] = ()
    discovery_excluded: tuple[DiscoveryIssue, ...] = ()


def _validate_timeout(timeout_seconds: float) -> None:
    """Reject invalid timeout values before discovery or tool execution."""
    if isinstance(timeout_seconds, bool) or not isinstance(
        timeout_seconds, (int, float)
    ):
        raise ValueError("timeout_seconds must be a positive finite number.")
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be a positive finite number.")


def _coerce_tools(
    tools: str | Sequence[ToolName | str],
) -> tuple[ToolName, ...]:
    """Validate and normalize an explicit tool selection."""
    if isinstance(tools, str):
        return parse_tools(tools)
    if isinstance(tools, (bytes, bytearray)) or not isinstance(tools, Sequence):
        raise ValueError(
            "Validation tools must be a comma-separated string or a sequence "
            "of tool names."
        )

    selected: list[ToolName] = []
    seen: set[ToolName] = set()
    for item in tools:
        if isinstance(item, ToolName):
            tool = item
        elif isinstance(item, str):
            token = item.strip()
            if not token:
                raise ValueError("Empty tool name in validation tool selection.")
            try:
                tool = ToolName(token)
            except ValueError as exc:
                allowed = ", ".join(name.value for name in ToolName)
                raise ValueError(
                    f"Unknown validation tool '{token}'. Allowed tools: {allowed}"
                ) from exc
        else:
            raise ValueError(
                "Validation tool names must be ToolName values or strings."
            )
        if tool not in seen:
            seen.add(tool)
            selected.append(tool)

    if not selected:
        raise ValueError(
            "No validation tools selected. Allowed tools: "
            + ", ".join(name.value for name in ToolName)
        )
    return tuple(selected)


def _resolve_project_root(project_root: Path | str | None) -> Path:
    """Return a validated canonical project root directory.

    ``None`` defaults to the resolved current working directory. An explicitly
    supplied value must resolve strictly to an existing directory; invalid
    values raise ``ValueError`` rather than silently falling back.
    """
    if project_root is None:
        label = "current working directory"
        try:
            candidate = Path.cwd()
        except OSError as exc:
            raise ValueError(
                f"cannot determine {label}: {type(exc).__name__}: {exc}"
            ) from exc
    else:
        if isinstance(project_root, str) and not project_root.strip():
            raise ValueError("project_root must be a non-empty path.")
        label = f"project_root '{project_root}'"
        try:
            candidate = Path(project_root)
        except (OSError, TypeError, ValueError) as exc:
            raise ValueError(
                f"{label} is invalid: {type(exc).__name__}: {exc}"
            ) from exc
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, TypeError, ValueError) as exc:
        raise ValueError(
            f"{label} cannot be resolved: {type(exc).__name__}: {exc}"
        ) from exc
    try:
        root_stat = os.lstat(resolved)
    except (OSError, TypeError, ValueError) as exc:
        raise ValueError(
            f"{label} cannot be inspected: {type(exc).__name__}: {exc}"
        ) from exc
    # ``resolve(strict=True)`` follows ordinary symlink/junction roots, so the
    # resolved candidate is normally the real directory.  Recheck the resolved
    # path to narrow the race where it is replaced by an unsafe object after
    # resolution; this is a race recheck, not a rejection of static symlinks.
    if is_unsafe_stat(root_stat):
        raise ValueError(
            f"{label} changed to a symlink, junction, or reparse point "
            "during resolution."
        )
    if not stat.S_ISDIR(root_stat.st_mode):
        raise ValueError(f"{label} is not an existing directory.")
    if not os.access(resolved, os.R_OK | os.X_OK):
        raise ValueError(f"{label} is not accessible.")
    return resolved


def _paths_equal(first: Path, second: Path) -> bool:
    """Compare canonical paths using platform path normalization."""
    return os.path.normcase(os.fspath(first)) == os.path.normcase(
        os.fspath(second)
    )


def _format_issues(issues: Sequence[DiscoveryIssue]) -> str:
    """Render discovery issues into a concise error detail string."""
    return "; ".join(f"{issue.path}: {issue.reason}" for issue in issues)


def _resolve_validation_target(
    requested_target: Path,
    *,
    project_root: Path,
) -> _TargetResolution:
    """Run safe discovery and resolve canonical target/cwd semantics."""
    try:
        discovery = discover_python_path(requested_target)
    except (OSError, ValueError) as exc:
        return _TargetResolution(
            target=None,
            requested_target=requested_target,
            error=(
                f"Target discovery failed: {type(exc).__name__}: {exc}"
            ),
        )

    errors = tuple(discovery.errors)
    skipped = tuple(discovery.skipped)
    excluded = tuple(discovery.excluded)
    requested_root = discovery.requested_root or requested_target

    if errors:
        return _TargetResolution(
            target=None,
            requested_target=requested_root,
            error=f"Target discovery failed: {_format_issues(errors)}",
            discovery_errors=errors,
            discovery_skipped=skipped,
            discovery_excluded=excluded,
        )
    if skipped:
        return _TargetResolution(
            target=None,
            requested_target=requested_root,
            error=(
                "Target discovery was incomplete because unsafe paths were "
                f"skipped: {_format_issues(skipped)}"
            ),
            discovery_errors=errors,
            discovery_skipped=skipped,
            discovery_excluded=excluded,
        )

    try:
        requested_stat = os.lstat(requested_root)
    except (OSError, ValueError) as exc:
        return _TargetResolution(
            target=None,
            requested_target=requested_root,
            error=(
                f"Cannot inspect target '{requested_root}': "
                f"{type(exc).__name__}: {exc}"
            ),
            discovery_errors=errors,
            discovery_skipped=skipped,
            discovery_excluded=excluded,
        )

    if is_unsafe_stat(requested_stat):
        return _TargetResolution(
            target=None,
            requested_target=requested_root,
            error=(
                f"Target '{requested_root}' is a symlink, junction, or "
                "reparse point."
            ),
            discovery_errors=errors,
            discovery_skipped=skipped,
            discovery_excluded=excluded,
        )

    if stat.S_ISDIR(requested_stat.st_mode):
        canonical_directory = discovery.root
        try:
            canonical_stat = os.lstat(canonical_directory)
        except (OSError, ValueError) as exc:
            return _TargetResolution(
                target=None,
                requested_target=requested_root,
                error=(
                    f"Cannot verify canonical target directory "
                    f"'{canonical_directory}': {type(exc).__name__}: {exc}"
                ),
                discovery_errors=errors,
                discovery_skipped=skipped,
                discovery_excluded=excluded,
            )
        if is_unsafe_stat(canonical_stat) or not stat.S_ISDIR(
            canonical_stat.st_mode
        ):
            return _TargetResolution(
                target=None,
                requested_target=requested_root,
                error=(
                    f"Target directory '{requested_root}' changed type or "
                    "became unsafe during validation."
                ),
                discovery_errors=errors,
                discovery_skipped=skipped,
                discovery_excluded=excluded,
            )
        is_project_root = _paths_equal(canonical_directory, project_root)
        target = ValidationTarget(
            requested_path=requested_root,
            path=canonical_directory,
            kind=ValidationTargetKind.DIRECTORY,
            cwd=canonical_directory,
            files=tuple(discovery.files),
            is_project_root=is_project_root,
        )
        return _TargetResolution(
            target=target,
            requested_target=requested_root,
            discovery_errors=errors,
            discovery_skipped=skipped,
            discovery_excluded=excluded,
        )

    if stat.S_ISREG(requested_stat.st_mode):
        if not discovery.files:
            return _TargetResolution(
                target=None,
                requested_target=requested_root,
                error=(
                    f"Target file is not a Python (.py) file: {requested_root}"
                ),
                discovery_errors=errors,
                discovery_skipped=skipped,
                discovery_excluded=excluded,
            )
        if len(discovery.files) != 1:
            return _TargetResolution(
                target=None,
                requested_target=requested_root,
                error=(
                    "Target file discovery returned an unexpected number of "
                    "files."
                ),
                discovery_errors=errors,
                discovery_skipped=skipped,
                discovery_excluded=excluded,
            )
        canonical_file = discovery.files[0]
        try:
            canonical_file_stat = os.lstat(canonical_file)
        except (OSError, ValueError) as exc:
            return _TargetResolution(
                target=None,
                requested_target=requested_root,
                error=(
                    f"Cannot verify canonical target file '{canonical_file}': "
                    f"{type(exc).__name__}: {exc}"
                ),
                discovery_errors=errors,
                discovery_skipped=skipped,
                discovery_excluded=excluded,
            )
        if is_unsafe_stat(canonical_file_stat) or not stat.S_ISREG(
            canonical_file_stat.st_mode
        ):
            return _TargetResolution(
                target=None,
                requested_target=requested_root,
                error=(
                    f"Target file '{requested_root}' changed type or became "
                    "unsafe during validation."
                ),
                discovery_errors=errors,
                discovery_skipped=skipped,
                discovery_excluded=excluded,
            )
        target = ValidationTarget(
            requested_path=requested_root,
            path=canonical_file,
            kind=ValidationTargetKind.FILE,
            cwd=canonical_file.parent,
            files=(canonical_file,),
            is_project_root=False,
        )
        return _TargetResolution(
            target=target,
            requested_target=requested_root,
            discovery_errors=errors,
            discovery_skipped=skipped,
            discovery_excluded=excluded,
        )

    return _TargetResolution(
        target=None,
        requested_target=requested_root,
        error=f"Target is not a regular file or directory: {requested_root}",
        discovery_errors=errors,
        discovery_skipped=skipped,
        discovery_excluded=excluded,
    )


def _execute_tool(
    tool: ToolName,
    *,
    target: Path,
    cwd: Path,
    timeout_seconds: float,
    pytest_use_project_config: bool,
) -> ToolResult:
    """Invoke the Phase 1 runner lazily so importing this module stays clean."""
    from coshift.validation.runner import run_tool

    return run_tool(
        tool,
        target,
        cwd=cwd,
        timeout_seconds=timeout_seconds,
        pytest_use_project_config=pytest_use_project_config,
    )


def run_validation(
    target: Path | str,
    *,
    tools: str | Sequence[ToolName | str],
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    project_root: Path | str | None = None,
) -> ValidationResult:
    """Validate one directory or Python file with explicitly selected tools.

    Usage errors (invalid tool selection, invalid timeout, invalid
    ``project_root``, invalid target argument type) return exit code ``2``
    without discovery or tool execution. Target/discovery failures and tool
    failures return exit code ``1``. ``KeyboardInterrupt`` is converted into an
    interrupted result with exit code ``130``.

    ``project_root`` defaults to the resolved current working directory. When
    explicitly supplied, it must resolve strictly to an existing directory and
    is compared canonically with directory targets to decide whether Pytest
    should omit an explicit target and honor configured project settings.

    Filesystem discovery and target checks are best-effort and not race-free.
    Filesystem changes can occur between discovery and external tool execution,
    and directory targets are traversed by the external tools themselves. The
    engine does not guarantee race-free traversal or process-wide filesystem
    isolation.
    """
    selected_tools: tuple[ToolName, ...] = ()
    tool_results: list[ToolResult] = []
    resolution: _TargetResolution | None = None
    validated_target: ValidationTarget | None = None
    try:
        try:
            selected_tools = _coerce_tools(tools)
        except ValueError as exc:
            return ValidationResult(
                selected_tools=(),
                tool_results=(),
                requested_target=_safe_requested_target(target),
                target=None,
                error=f"Invalid tool selection: {exc}",
                exit_code=EXIT_USAGE_ERROR,
            )

        try:
            _validate_timeout(timeout_seconds)
        except ValueError as exc:
            return ValidationResult(
                selected_tools=selected_tools,
                tool_results=(),
                requested_target=_safe_requested_target(target),
                target=None,
                error=f"Invalid timeout: {exc}",
                exit_code=EXIT_USAGE_ERROR,
            )

        if project_root is not None and not isinstance(project_root, (Path, str)):
            return ValidationResult(
                selected_tools=selected_tools,
                tool_results=(),
                requested_target=_safe_requested_target(target),
                target=None,
                error="Invalid project_root: expected a Path or string.",
                exit_code=EXIT_USAGE_ERROR,
            )

        if isinstance(target, Path):
            requested_path = target
        elif isinstance(target, str) and target.strip():
            try:
                requested_path = Path(target)
            except (OSError, ValueError) as exc:
                return ValidationResult(
                    selected_tools=selected_tools,
                    tool_results=(),
                    requested_target=None,
                    target=None,
                    error=(
                        "Invalid validation target path: "
                        f"{type(exc).__name__}: {exc}"
                    ),
                    exit_code=EXIT_USAGE_ERROR,
                )
        else:
            return ValidationResult(
                selected_tools=selected_tools,
                tool_results=(),
                requested_target=None,
                target=None,
                error="Validation target must be a Path or non-empty string.",
                exit_code=EXIT_USAGE_ERROR,
            )

        try:
            resolved_project_root = _resolve_project_root(project_root)
        except ValueError as exc:
            if project_root is None:
                root_error = f"Project root resolution failed: {exc}"
                root_exit_code = EXIT_FAILURE
            else:
                root_error = f"Invalid project_root: {exc}"
                root_exit_code = EXIT_USAGE_ERROR
            return ValidationResult(
                selected_tools=selected_tools,
                tool_results=(),
                requested_target=_safe_requested_target(target),
                target=None,
                error=root_error,
                exit_code=root_exit_code,
            )
        except Exception as exc:
            return ValidationResult(
                selected_tools=selected_tools,
                tool_results=(),
                requested_target=_safe_requested_target(target),
                target=None,
                error=(
                    "Project root resolution failed: "
                    f"{type(exc).__name__}: {exc}"
                ),
                exit_code=EXIT_FAILURE,
            )

        try:
            resolution = _resolve_validation_target(
                requested_path,
                project_root=resolved_project_root,
            )
        except Exception as exc:
            return ValidationResult(
                selected_tools=selected_tools,
                tool_results=(),
                requested_target=_safe_requested_target(target),
                target=None,
                error=(
                    "Target discovery failed: "
                    f"{type(exc).__name__}: {exc}"
                ),
                exit_code=EXIT_FAILURE,
            )

        if resolution.target is None:
            return ValidationResult(
                selected_tools=selected_tools,
                tool_results=(),
                requested_target=resolution.requested_target,
                target=None,
                error=resolution.error or "Target validation failed.",
                exit_code=EXIT_FAILURE,
                discovery_errors=resolution.discovery_errors,
                discovery_skipped=resolution.discovery_skipped,
                discovery_excluded=resolution.discovery_excluded,
            )

        validated_target = resolution.target
        for tool in selected_tools:
            try:
                result = _execute_tool(
                    tool,
                    target=validated_target.path,
                    cwd=validated_target.cwd,
                    timeout_seconds=timeout_seconds,
                    pytest_use_project_config=(
                        tool is ToolName.TESTER
                        and validated_target.is_project_root
                    ),
                )
            except Exception as exc:
                result = ToolResult(
                    tool=tool,
                    executable=None,
                    argv=(),
                    cwd=validated_target.cwd,
                    status=ToolStatus.ERROR,
                    exit_code=None,
                    stdout="",
                    stderr="",
                    duration_ms=0,
                    message=(
                        "Validation tool invocation failed: "
                        f"{type(exc).__name__}: {exc}"
                    ),
                )
            tool_results.append(result)
    except KeyboardInterrupt:
        interrupted_requested = (
            resolution.requested_target
            if resolution is not None
            else _safe_requested_target(target)
        )
        return ValidationResult(
            selected_tools=selected_tools,
            tool_results=tuple(tool_results),
            requested_target=interrupted_requested,
            target=validated_target,
            error="Validation interrupted by user.",
            exit_code=EXIT_INTERRUPTED,
            interrupted=True,
            discovery_errors=(
                resolution.discovery_errors if resolution is not None else ()
            ),
            discovery_skipped=(
                resolution.discovery_skipped if resolution is not None else ()
            ),
            discovery_excluded=(
                resolution.discovery_excluded if resolution is not None else ()
            ),
        )

    assert resolution is not None
    assert validated_target is not None
    exit_code = (
        EXIT_SUCCESS
        if all(result.passed for result in tool_results)
        else EXIT_FAILURE
    )
    return ValidationResult(
        selected_tools=selected_tools,
        tool_results=tuple(tool_results),
        requested_target=resolution.requested_target,
        target=validated_target,
        error=None,
        exit_code=exit_code,
        discovery_errors=resolution.discovery_errors,
        discovery_skipped=resolution.discovery_skipped,
        discovery_excluded=resolution.discovery_excluded,
    )


def _safe_requested_target(target: object) -> Path | None:
    """Best-effort target path extraction for usage-error results."""
    if isinstance(target, Path):
        return target
    if isinstance(target, str) and target.strip():
        try:
            return Path(target)
        except (OSError, ValueError):
            return None
    return None

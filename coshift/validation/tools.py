"""Tool registry, safe argv construction, and executable discovery.

Arguments are always constructed as tuples for ``subprocess`` execution with
``shell=False``.  No tool is ever installed automatically, and the lint tool
is never invoked with fix flags.  Resolved executables and validation targets
are required to be absolute paths so changing the working directory cannot
alter which executable or target a tool receives.
"""

from __future__ import annotations

import ntpath
import os
import posixpath
import shutil
from dataclasses import dataclass
from pathlib import Path

from coshift.validation.models import ToolName

DEFAULT_TIMEOUT_SECONDS = 300.0

_WINDOWS_SUPPORTED_EXECUTABLE_SUFFIXES = frozenset({".exe"})
_WINDOWS_SHELL_WRAPPER_SUFFIXES = frozenset(
    {".bat", ".cmd", ".com", ".js", ".ps1", ".vbs"}
)


@dataclass(frozen=True)
class ToolSpec:
    """Static description of one supported validation tool."""

    name: ToolName
    executable: str
    display_name: str


TOOL_SPECS: dict[ToolName, ToolSpec] = {
    ToolName.LINT: ToolSpec(ToolName.LINT, "ruff", "Ruff lint"),
    ToolName.TYPECHECK: ToolSpec(ToolName.TYPECHECK, "mypy", "MyPy typecheck"),
    ToolName.TESTER: ToolSpec(ToolName.TESTER, "pytest", "Pytest tester"),
}


def get_tool_spec(tool: ToolName) -> ToolSpec:
    """Return the canonical specification for a supported tool."""
    try:
        return TOOL_SPECS[tool]
    except KeyError as exc:
        raise ValueError(f"Unsupported validation tool: {tool!r}") from exc


def parse_tools(raw_tools: str) -> tuple[ToolName, ...]:
    """Parse a comma-separated tool selection into unique tool names.

    Tokens are stripped of surrounding whitespace.  Duplicate tokens are
    removed while preserving first-seen order.  Empty selections, empty
    tokens, and unknown tool names fail closed with ``ValueError``.
    """
    if not isinstance(raw_tools, str) or not raw_tools.strip():
        raise ValueError(
            "No validation tools selected. Allowed tools: "
            + ", ".join(tool.value for tool in ToolName)
        )

    selected: list[ToolName] = []
    seen: set[ToolName] = set()
    for raw_token in raw_tools.split(","):
        token = raw_token.strip()
        if not token:
            raise ValueError("Empty tool name in validation tool selection.")
        try:
            tool = ToolName(token)
        except ValueError as exc:
            allowed = ", ".join(item.value for item in ToolName)
            raise ValueError(
                f"Unknown validation tool '{token}'. Allowed tools: {allowed}"
            ) from exc
        if tool not in seen:
            seen.add(tool)
            selected.append(tool)

    if not selected:
        raise ValueError(
            "No validation tools selected. Allowed tools: "
            + ", ".join(tool.value for tool in ToolName)
        )
    return tuple(selected)


def is_supported_executable(path: Path, *, platform_name: str | None = None) -> bool:
    """Return whether a resolved executable may be launched with ``shell=False``.

    On Windows only real ``.exe`` files are accepted.  Shell wrappers such as
    ``.cmd`` and ``.bat`` are rejected instead of falling back to ``shell=True``.
    On POSIX systems the result of ``shutil.which`` is accepted as-is.
    """
    effective_platform = os.name if platform_name is None else platform_name
    if effective_platform == "nt":
        return path.suffix.lower() in _WINDOWS_SUPPORTED_EXECUTABLE_SUFFIXES
    return True


def _absolute_executable(candidate: str, platform_name: str) -> str | None:
    """Normalize a discovered executable candidate to an absolute path.

    ``shutil.which`` can return a relative path when ``PATH`` contains a
    relative entry.  Anchoring the candidate at resolution time prevents a
    later ``cwd`` change in the subprocess runner from selecting a different
    executable.  Returns ``None`` when normalization fails.
    """
    try:
        if platform_name == "nt":
            if ntpath.isabs(candidate):
                normalized = ntpath.normpath(candidate)
            else:
                normalized = os.path.abspath(candidate)
            is_absolute = ntpath.isabs(normalized) or os.path.isabs(normalized)
        else:
            if posixpath.isabs(candidate):
                normalized = posixpath.normpath(candidate)
            else:
                normalized = os.path.abspath(candidate)
            is_absolute = posixpath.isabs(normalized) or os.path.isabs(normalized)
    except (OSError, TypeError, ValueError):
        return None
    if not is_absolute:
        return None
    return normalized


def resolve_executable(
    executable_name: str, *, platform_name: str | None = None
) -> str | None:
    """Resolve a tool executable on PATH without installing anything.

    Returns ``None`` when no supported executable is found.  Every accepted
    result is an absolute path.  On Windows, if ``shutil.which`` selects a
    shell wrapper, a real ``.exe`` lookup is tried before failing closed.
    """
    if not isinstance(executable_name, str) or not executable_name.strip():
        return None
    if "\x00" in executable_name:
        return None

    effective_platform = os.name if platform_name is None else platform_name
    candidate = shutil.which(executable_name)
    if candidate is None:
        return None

    normalized = _absolute_executable(candidate, effective_platform)
    if normalized is None:
        return None
    candidate_path = Path(normalized)
    if is_supported_executable(candidate_path, platform_name=effective_platform):
        return normalized

    if (
        effective_platform == "nt"
        and candidate_path.suffix.lower() in _WINDOWS_SHELL_WRAPPER_SUFFIXES
    ):
        exe_candidate = shutil.which(f"{executable_name}.exe")
        if exe_candidate is None:
            return None
        normalized_exe = _absolute_executable(exe_candidate, effective_platform)
        if normalized_exe is not None and is_supported_executable(
            Path(normalized_exe), platform_name=effective_platform
        ):
            return normalized_exe
    return None


def _validated_target_text(target: Path) -> str:
    """Return the argument text for an absolute, option-safe target path."""
    if not isinstance(target, Path):
        raise ValueError("Target must be a pathlib.Path.")
    target_text = str(target)
    if not target_text or "\x00" in target_text:
        raise ValueError("Target path must be a non-empty path without NUL bytes.")
    if not target.is_absolute():
        raise ValueError(
            "Target path must be absolute so it cannot be interpreted as a tool option."
        )
    if ".." in target.parts:
        raise ValueError("Target path must not contain '..' components.")
    if target_text.startswith("-"):
        raise ValueError("Target path must not begin with '-'.")
    return target_text


def build_tool_argv(
    tool: ToolName,
    target: Path,
    *,
    executable: str,
    pytest_use_project_config: bool = False,
) -> tuple[str, ...]:
    """Build a shell-free argument tuple for one validation tool.

    ``target`` must be an absolute path so it can never be interpreted as a
    command-line option (for example Ruff's ``--fix``).  Paths containing
    spaces are preserved as a single argument.

    ``pytest_use_project_config`` omits the explicit target for Pytest so a
    project-root invocation can honor configured ``testpaths`` instead of
    overriding them.  It is valid only for the tester tool.
    """
    if not isinstance(executable, str) or not executable or "\x00" in executable:
        raise ValueError("Executable must be a non-empty string without NUL bytes.")
    if pytest_use_project_config and tool is not ToolName.TESTER:
        raise ValueError("pytest_use_project_config is only valid for the tester tool.")

    target_text = _validated_target_text(target)

    if tool is ToolName.LINT:
        return (executable, "check", target_text)
    if tool is ToolName.TYPECHECK:
        return (executable, target_text)
    if tool is ToolName.TESTER:
        if pytest_use_project_config:
            return (executable,)
        return (executable, target_text)
    raise ValueError(f"Unsupported validation tool: {tool!r}")

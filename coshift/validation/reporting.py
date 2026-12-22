"""Pure reporting helpers for the CoShift validation subsystem.

This module converts ``ValidationResult`` objects into the versioned validation
JSON document and into deterministic terminal-report lines.  It performs no
filesystem access, no process execution, and no CLI or optimization-pipeline
work.  Tool ``stdout`` and ``stderr`` strings are serialized verbatim without
truncation; the only size bound is the runner's existing in-memory capture.

Terminal diagnostics are derived only from CoShift-owned result metadata, never
by parsing external tool output.  Optional styling uses a structural protocol
implemented by the presentation theme; when no styler is supplied, all
formatting helpers return plain text.
"""

from __future__ import annotations

import json
from typing import Any, Protocol

from coshift.discovery import DiscoveryIssue
from coshift.validation.engine import ValidationResult
from coshift.validation.models import ToolName, ToolResult, ToolStatus
from coshift.validation.tools import get_tool_spec

SCHEMA_VERSION = "1.0"
MODE = "validation"

# Descriptive aliases for callers that prefer the longer names.
VALIDATION_SCHEMA_VERSION = SCHEMA_VERSION
VALIDATION_MODE = MODE

_OVERALL_LABELS: dict[int, str] = {
    0: "SUCCEEDED",
    1: "FAILED",
    2: "USAGE ERROR",
    130: "INTERRUPTED",
}

_TOOL_PACKAGE_NAMES: dict[ToolName, str] = {
    ToolName.LINT: "Ruff",
    ToolName.TYPECHECK: "MyPy",
    ToolName.TESTER: "Pytest",
}


class ValidationStyler(Protocol):
    """Minimal styling interface required by terminal validation helpers."""

    def accent(self, text: str, *, bold: bool = False) -> str:
        """Apply the primary accent role."""

    def ok(self, text: str, *, bold: bool = False) -> str:
        """Apply the success role."""

    def warn(self, text: str, *, bold: bool = False) -> str:
        """Apply the warning role."""

    def error(self, text: str, *, bold: bool = False) -> str:
        """Apply the failure role."""

    def muted(self, text: str) -> str:
        """Apply the secondary-text role."""


__all__ = [
    "MODE",
    "SCHEMA_VERSION",
    "VALIDATION_MODE",
    "VALIDATION_SCHEMA_VERSION",
    "ValidationStyler",
    "discovery_issue_to_payload",
    "format_selected_tools_line",
    "format_tool_diagnostic_line",
    "format_tool_status_line",
    "format_validation_context_lines",
    "format_validation_diagnostic_lines",
    "format_validation_overall_line",
    "format_validation_summary_lines",
    "format_validation_target_line",
    "tool_result_to_payload",
    "validation_result_to_json",
    "validation_result_to_payload",
]


def _accent(
    theme: ValidationStyler | None, text: str, *, bold: bool = False
) -> str:
    return text if theme is None else theme.accent(text, bold=bold)


def _warn(theme: ValidationStyler | None, text: str, *, bold: bool = False) -> str:
    return text if theme is None else theme.warn(text, bold=bold)


def _error(theme: ValidationStyler | None, text: str, *, bold: bool = False) -> str:
    return text if theme is None else theme.error(text, bold=bold)


def _muted(theme: ValidationStyler | None, text: str) -> str:
    return text if theme is None else theme.muted(text)


def _serialized_duration_ms(result: ToolResult) -> int | None:
    """Return the schema duration value for one tool result.

    The existing integer duration (including zero) is preserved whenever an
    executable is available.  It is represented as ``None`` only when the
    executable is unavailable or the tool was missing.
    """
    if result.status is ToolStatus.MISSING_TOOL or result.executable is None:
        return None
    return result.duration_ms


def discovery_issue_to_payload(issue: DiscoveryIssue) -> dict[str, Any]:
    """Serialize one discovery issue without losing path or reason text."""
    return {
        "path": str(issue.path),
        "kind": issue.kind.value,
        "reason": issue.reason,
    }


def tool_result_to_payload(result: ToolResult) -> dict[str, Any]:
    """Serialize one tool result using the fixed schema field order."""
    return {
        "tool": result.tool.value,
        "status": result.status.value,
        "exit_code": result.exit_code,
        "duration_ms": _serialized_duration_ms(result),
        "executable": result.executable,
        "argv": list(result.argv),
        "stdout": result.stdout,
        "stderr": result.stderr,
        "message": result.message,
    }


def _target_to_payload(result: ValidationResult) -> dict[str, Any]:
    """Serialize target metadata; unresolved fields are explicit nulls."""
    target = result.target
    if target is None:
        requested = result.requested_target
        return {
            "requested_path": str(requested) if requested is not None else None,
            "path": None,
            "kind": None,
            "cwd": None,
            "is_project_root": None,
        }
    return {
        "requested_path": str(target.requested_path),
        "path": str(target.path),
        "kind": target.kind.value,
        "cwd": str(target.cwd),
        "is_project_root": bool(target.is_project_root),
    }


def validation_result_to_payload(result: ValidationResult) -> dict[str, Any]:
    """Convert a complete validation result into the schema v1.0 payload."""
    return {
        "schema_version": SCHEMA_VERSION,
        "mode": MODE,
        "target": _target_to_payload(result),
        "selected_tools": [tool.value for tool in result.selected_tools],
        "results": [
            tool_result_to_payload(tool_result)
            for tool_result in result.tool_results
        ],
        "success": bool(result.success),
        "exit_code": result.exit_code,
        "error": result.error,
        "interrupted": bool(result.interrupted),
        "discovery": {
            "errors": [
                discovery_issue_to_payload(issue)
                for issue in result.discovery_errors
            ],
            "skipped": [
                discovery_issue_to_payload(issue)
                for issue in result.discovery_skipped
            ],
            "excluded": [
                discovery_issue_to_payload(issue)
                for issue in result.discovery_excluded
            ],
        },
    }


def validation_result_to_json(result: ValidationResult) -> str:
    """Render the schema v1.0 document with deterministic formatting.

    The returned text has no trailing newline; callers writing to stdout add
    exactly one terminating newline after the complete document is built.
    """
    return json.dumps(
        validation_result_to_payload(result),
        indent=2,
        ensure_ascii=True,
    )


def format_validation_target_line(
    result: ValidationResult, *, theme: ValidationStyler | None = None
) -> str:
    """Format the report's target line for terminal output."""
    label = _accent(theme, "Validation target:", bold=True)
    target = result.target
    if target is not None:
        return f"{label} {target.path} ({target.kind.value})"
    if result.requested_target is not None:
        return f"{label} {result.requested_target} (unresolved)"
    return f"{label} (unknown) (unresolved)"


def format_validation_context_lines(
    result: ValidationResult, *, theme: ValidationStyler | None = None
) -> tuple[str, ...]:
    """Format requested-target and resolved-project context lines."""
    requested_label = _accent(theme, "Requested target:", bold=True)
    context_label = _accent(theme, "Project context:", bold=True)
    target = result.target
    if target is not None:
        project_root = "yes" if target.is_project_root else "no"
        return (
            f"{requested_label} {target.requested_path}",
            f"{context_label} working directory {target.cwd}; "
            f"project root: {project_root}",
        )
    requested = result.requested_target
    requested_text = str(requested) if requested is not None else "(unknown)"
    return (
        f"{requested_label} {requested_text}",
        f"{context_label} unresolved",
    )


def format_selected_tools_line(
    result: ValidationResult, *, theme: ValidationStyler | None = None
) -> str:
    """Format the report's normalized tool-selection line."""
    selected = ", ".join(tool.value for tool in result.selected_tools)
    label = _accent(theme, "Selected tools:", bold=True)
    return f"{label} {selected or '(none)'}"


def format_tool_status_line(
    result: ToolResult, *, theme: ValidationStyler | None = None
) -> str:
    """Format one tool's summary line, including status, timing, and message."""
    details: list[str] = []
    if result.exit_code is not None:
        details.append(f"exit code {result.exit_code}")
    duration_ms = _serialized_duration_ms(result)
    if duration_ms is not None:
        details.append(f"{duration_ms} ms")

    line = f"  {result.tool.value}: {result.status.value}"
    if details:
        line = f"{line} ({', '.join(details)})"
    if result.message:
        line = f"{line} - {result.message}"

    if theme is None:
        return line
    if result.status is ToolStatus.PASSED:
        return theme.ok(line)
    if result.status in (
        ToolStatus.FAILED,
        ToolStatus.ERROR,
        ToolStatus.MISSING_TOOL,
    ):
        return theme.error(line)
    if result.status in (ToolStatus.NO_TESTS, ToolStatus.TIMEOUT):
        return theme.warn(line)
    return line


def format_tool_diagnostic_line(
    result: ToolResult, *, theme: ValidationStyler | None = None
) -> str | None:
    """Format one deterministic CoShift-owned diagnostic for a tool status.

    The diagnostic explains actionable CoShift metadata (missing executable,
    timeout limit, Pytest exit code 5, execution failure) without parsing or
    interpreting the tool's raw stdout or stderr.
    """
    tool = result.tool.value
    status = result.status
    if status is ToolStatus.PASSED:
        return None

    if status is ToolStatus.MISSING_TOOL:
        executable = get_tool_spec(result.tool).executable
        package = _TOOL_PACKAGE_NAMES[result.tool]
        label = _error(theme, "missing executable")
        return (
            f"  {tool}: {label} - '{executable}' was not found as a supported "
            f"executable on PATH. Install {package} or add a real "
            f"'{executable}' executable directory to PATH, then rerun. "
            "CoShift does not install tools automatically."
        )

    if status is ToolStatus.TIMEOUT:
        label = _warn(theme, "timeout")
        message = result.message or "The tool exceeded the configured timeout."
        hint = (
            "Re-run with --timeout SECONDS to adjust the configured "
            "per-tool limit."
        )
        detail = message if "--timeout" in message else f"{message.rstrip()} {hint}"
        return f"  {tool}: {label} - {detail}"

    if status is ToolStatus.NO_TESTS:
        label = _warn(theme, "no tests collected")
        return (
            f"  {tool}: {label} - Pytest exited with exit code 5 because no "
            "tests were collected. Ensure the target contains discoverable test "
            "files or configure Pytest testpaths for the project; CoShift does "
            "not modify test configuration."
        )

    if status is ToolStatus.ERROR:
        label = _error(theme, "execution error")
        detail = result.message or "No error detail was reported."
        return (
            f"  {tool}: {label} - {detail} Check the executable, permissions, "
            "and project configuration, then rerun."
        )

    if status is ToolStatus.FAILED:
        label = _error(theme, "failed")
        exit_suffix = (
            f" with exit code {result.exit_code}"
            if result.exit_code is not None
            else ""
        )
        return (
            f"  {tool}: {label}{exit_suffix}. Review the captured "
            f"{tool} stdout/stderr sections above for tool-reported details; "
            "CoShift does not reinterpret tool output."
        )

    return None


def _format_discovery_issue_line(
    issue: DiscoveryIssue,
    *,
    label: str,
) -> str:
    return f"  {label} {issue.path} ({issue.kind.value}) - {issue.reason}"


def format_validation_diagnostic_lines(
    result: ValidationResult, *, theme: ValidationStyler | None = None
) -> tuple[str, ...]:
    """Return deterministic CoShift-owned diagnostics in stable order."""
    lines: list[str] = []
    for issue in result.discovery_errors:
        lines.append(
            _format_discovery_issue_line(
                issue,
                label=_error(theme, "Discovery error:"),
            )
        )
    for issue in result.discovery_skipped:
        lines.append(
            _format_discovery_issue_line(
                issue,
                label=_warn(theme, "Skipped path:"),
            )
        )
    for issue in result.discovery_excluded:
        lines.append(
            _format_discovery_issue_line(
                issue,
                label=_muted(theme, "Excluded path:"),
            )
        )

    for tool_result in result.tool_results:
        diagnostic = format_tool_diagnostic_line(tool_result, theme=theme)
        if diagnostic is not None:
            lines.append(diagnostic)

    completed = {tool_result.tool for tool_result in result.tool_results}
    unfinished = [
        tool.value for tool in result.selected_tools if tool not in completed
    ]
    if unfinished:
        joined = ", ".join(unfinished)
        if result.interrupted:
            detail = f"validation was interrupted before {joined} completed"
        elif result.error is not None:
            detail = f"validation stopped before {joined} completed"
        else:
            detail = f"selected tools did not produce results: {joined}"
        label = _warn(theme, "Incomplete results:")
        lines.append(f"  {label} {detail}.")

    if not lines:
        return ()
    heading = _accent(theme, "Validation diagnostics:", bold=True)
    return (heading, *lines)


def format_validation_overall_line(
    result: ValidationResult, *, theme: ValidationStyler | None = None
) -> str:
    """Format the overall validation outcome and exit code."""
    label = _OVERALL_LABELS.get(result.exit_code, "UNKNOWN")
    line = f"Overall: {label} (exit code {result.exit_code})"
    if theme is None:
        return line
    if result.exit_code == 0:
        return theme.ok(line, bold=True)
    if result.exit_code in (2, 130):
        return theme.warn(line, bold=True)
    return theme.error(line, bold=True)


def format_validation_summary_lines(
    result: ValidationResult, *, theme: ValidationStyler | None = None
) -> tuple[str, ...]:
    """Return the terminal summary lines in stable order."""
    lines = [_accent(theme, "Validation summary:", bold=True)]
    if result.tool_results:
        lines.extend(
            format_tool_status_line(tool_result, theme=theme)
            for tool_result in result.tool_results
        )
    else:
        lines.append(_muted(theme, "  (no tool results)"))

    completed = {tool_result.tool for tool_result in result.tool_results}
    unfinished = [
        tool.value for tool in result.selected_tools if tool not in completed
    ]
    if unfinished:
        line = f"  Not completed: {', '.join(unfinished)}"
        lines.append(_warn(theme, line))

    lines.append(format_validation_overall_line(result, theme=theme))
    return tuple(lines)

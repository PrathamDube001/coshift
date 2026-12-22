"""CoShift v0.2.0 validation subsystem foundation.

The validation package is intentionally separate from the optimization engine.
It wraps external tools (Ruff, MyPy, Pytest) using a single shell-free
subprocess runner.  It must not import the analyzer, policy, safety,
transformer, verifier, preview, CLI, or isolation modules.

Importing model/tool modules must not eagerly import the subprocess runner or
the ``subprocess`` module.  Use explicit imports from
``coshift.validation.runner`` for runner APIs, or lazily access ``run_tool``.
"""

from __future__ import annotations

from collections.abc import Callable

from coshift.validation.models import (
    ProcessResult,
    ToolName,
    ToolResult,
    ToolStatus,
)
from coshift.validation.tools import (
    DEFAULT_TIMEOUT_SECONDS,
    TOOL_SPECS,
    ToolSpec,
    build_tool_argv,
    get_tool_spec,
    is_supported_executable,
    parse_tools,
    resolve_executable,
)

__all__ = [
    "DEFAULT_TIMEOUT_SECONDS",
    "TOOL_SPECS",
    "ProcessResult",
    "ToolName",
    "ToolResult",
    "ToolSpec",
    "ToolStatus",
    "build_tool_argv",
    "get_tool_spec",
    "is_supported_executable",
    "parse_tools",
    "resolve_executable",
    "run_tool",
]


def __getattr__(name: str) -> Callable[..., ToolResult]:
    """Lazily resolve runner-facing API without importing ``subprocess``."""
    if name == "run_tool":
        from coshift.validation.runner import run_tool

        return run_tool
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

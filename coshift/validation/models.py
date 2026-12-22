"""Immutable result models for the CoShift validation subsystem.

Validation is kept separate from the optimization engine.  These models
describe external tool executions (Ruff, MyPy, Pytest) and contain no
discovery, policy, transformation, or filesystem-mutation logic.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class ToolName(str, Enum):
    """Supported validation tool tokens accepted by the CLI."""

    LINT = "lint"
    TYPECHECK = "typecheck"
    TESTER = "tester"


class ToolStatus(str, Enum):
    """Outcome category for one validation tool invocation."""

    PASSED = "passed"
    FAILED = "failed"
    NO_TESTS = "no_tests"
    ERROR = "error"
    TIMEOUT = "timeout"
    MISSING_TOOL = "missing_tool"


@dataclass(frozen=True)
class ProcessResult:
    """Raw captured outcome of one subprocess execution."""

    returncode: int | None
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    error: str | None = None


@dataclass(frozen=True)
class ToolResult:
    """Complete result for one requested validation tool."""

    tool: ToolName
    executable: str | None
    argv: tuple[str, ...]
    cwd: Path
    status: ToolStatus
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    message: str | None = None

    @property
    def passed(self) -> bool:
        """Return whether the tool completed successfully."""
        return self.status is ToolStatus.PASSED

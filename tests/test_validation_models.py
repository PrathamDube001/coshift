"""Tests for validation subsystem data models."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from coshift.validation.models import ProcessResult, ToolName, ToolResult, ToolStatus


class TestToolContracts:
    def test_tool_names_and_statuses_have_stable_string_values(self) -> None:
        assert [tool.value for tool in ToolName] == ["lint", "typecheck", "tester"]
        assert [status.value for status in ToolStatus] == [
            "passed",
            "failed",
            "no_tests",
            "error",
            "timeout",
            "missing_tool",
        ]

    def test_unknown_tool_name_is_rejected(self) -> None:
        with pytest.raises(ValueError):
            ToolName("ruff")

    def test_process_result_defaults_are_safe(self) -> None:
        result = ProcessResult(
            returncode=0,
            stdout="out",
            stderr="err",
            duration_ms=12,
        )

        assert result.returncode == 0
        assert result.timed_out is False
        assert result.error is None

    def test_tool_result_passed_only_for_passed_status(self) -> None:
        for status in ToolStatus:
            result = ToolResult(
                tool=ToolName.LINT,
                executable="ruff",
                argv=("ruff", "check", "."),
                cwd=Path("."),
                status=status,
                exit_code=0 if status is ToolStatus.PASSED else 1,
                stdout="",
                stderr="",
                duration_ms=1,
            )
            assert result.passed is (status is ToolStatus.PASSED)

    def test_tool_result_is_frozen(self) -> None:
        result = ToolResult(
            tool=ToolName.TESTER,
            executable="pytest",
            argv=("pytest", "."),
            cwd=Path("."),
            status=ToolStatus.PASSED,
            exit_code=0,
            stdout="",
            stderr="",
            duration_ms=1,
        )

        with pytest.raises(FrozenInstanceError):
            setattr(result, "status", ToolStatus.FAILED)

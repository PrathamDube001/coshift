"""Focused tests for the Phase 2 validation engine.

External tools are never required: most tests replace
``coshift.validation.runner.run_tool`` with a deterministic fake, and the
integration tests replace only the runner's executable-resolution and process
seams so the real Phase 1 argument builders are exercised.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from coshift.discovery import (
    DiscoveryIssue,
    DiscoveryIssueKind,
    DiscoveryResult,
)
from coshift.validation import engine as engine_module
from coshift.validation import runner
from coshift.validation.engine import (
    EXIT_FAILURE,
    EXIT_INTERRUPTED,
    EXIT_SUCCESS,
    EXIT_USAGE_ERROR,
    ValidationTargetKind,
    run_validation,
)
from coshift.validation.models import (
    ProcessResult,
    ToolName,
    ToolResult,
    ToolStatus,
)
from coshift.validation.tools import DEFAULT_TIMEOUT_SECONDS


@dataclass(frozen=True)
class RecordedCall:
    """One recorded invocation of the fake tool runner."""

    tool: ToolName
    target: Path
    cwd: Path
    timeout_seconds: float
    pytest_use_project_config: bool


class FakeToolRunner:
    """Deterministic stand-in for ``coshift.validation.runner.run_tool``."""

    def __init__(
        self,
        statuses: dict[ToolName, ToolStatus] | None = None,
        raises: dict[ToolName, BaseException] | None = None,
    ) -> None:
        self.calls: list[RecordedCall] = []
        self.statuses = dict(statuses or {})
        self.raises = dict(raises or {})

    def __call__(
        self,
        tool: ToolName,
        target: Path,
        *,
        cwd: Path,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        pytest_use_project_config: bool = False,
    ) -> ToolResult:
        self.calls.append(
            RecordedCall(
                tool=tool,
                target=target,
                cwd=cwd,
                timeout_seconds=timeout_seconds,
                pytest_use_project_config=pytest_use_project_config,
            )
        )
        if tool in self.raises:
            raise self.raises[tool]

        status = self.statuses.get(tool, ToolStatus.PASSED)
        if status is ToolStatus.PASSED:
            exit_code: int | None = 0
            message: str | None = None
        elif status is ToolStatus.NO_TESTS:
            exit_code = 5
            message = "Pytest collected no tests."
        elif status is ToolStatus.FAILED:
            exit_code = 1
            message = None
        elif status is ToolStatus.TIMEOUT:
            exit_code = None
            message = "Tool timed out after 300 seconds."
        elif status is ToolStatus.MISSING_TOOL:
            exit_code = None
            message = f"Required tool for {tool.value} was not found."
        else:
            exit_code = None
            message = f"{tool.value} execution error."

        executable = (
            None
            if status is ToolStatus.MISSING_TOOL
            else str(Path("/fake-bin") / f"{tool.value}.exe")
        )
        return ToolResult(
            tool=tool,
            executable=executable,
            argv=(executable or tool.value, str(target)),
            cwd=cwd,
            status=status,
            exit_code=exit_code,
            stdout=f"{tool.value} stdout",
            stderr=f"{tool.value} stderr",
            duration_ms=12,
            message=message,
        )


class FakeRunnerSeams:
    """Replace runner executable discovery and process execution seams."""

    def __init__(self) -> None:
        self.process_calls: list[tuple[tuple[str, ...], Path, float]] = []

    def executable_path(self, executable_name: str) -> str:
        return str(Path("/fake-bin") / f"{executable_name}.exe")

    def resolve_executable(
        self, executable_name: str, *, platform_name: str | None = None
    ) -> str | None:
        del platform_name
        return self.executable_path(executable_name)

    def run_process(
        self,
        argv: Sequence[str],
        *,
        cwd: Path,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> ProcessResult:
        self.process_calls.append((tuple(argv), cwd, timeout_seconds))
        return ProcessResult(
            returncode=0,
            stdout="fake stdout",
            stderr="fake stderr",
            duration_ms=5,
        )

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(runner, "resolve_executable", self.resolve_executable)
        monkeypatch.setattr(runner, "run_process", self.run_process)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """Create a small project tree with Python, non-Python, and excluded files."""
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text("value = 1\n", encoding="utf-8")
    package = root / "package"
    package.mkdir()
    (package / "module.py").write_text("other = 2\n", encoding="utf-8")
    (root / "README.txt").write_text("not python\n", encoding="utf-8")
    excluded = root / ".venv"
    excluded.mkdir()
    (excluded / "hidden.py").write_text("hidden = 3\n", encoding="utf-8")
    return root


def _install_fake(
    monkeypatch: pytest.MonkeyPatch, fake: FakeToolRunner
) -> FakeToolRunner:
    monkeypatch.setattr(runner, "run_tool", fake)
    return fake


def _expected_project_files(root: Path) -> tuple[Path, ...]:
    canonical = root.resolve()
    return tuple(
        sorted(
            (
                canonical / "app.py",
                canonical / "package" / "module.py",
            ),
            key=str,
        )
    )


class TestToolSelectionAndExecution:
    def test_all_three_tools_are_selected_and_executed_once(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="lint,typecheck,tester",
            project_root=root,
        )

        expected_tools = (ToolName.LINT, ToolName.TYPECHECK, ToolName.TESTER)
        assert result.exit_code == EXIT_SUCCESS
        assert result.success is True
        assert result.passed is True
        assert result.ok is True
        assert result.error is None
        assert result.selected_tools == expected_tools
        assert [item.tool for item in result.tool_results] == list(expected_tools)
        assert all(item.status is ToolStatus.PASSED for item in result.tool_results)
        assert [item.stdout for item in result.tool_results] == [
            "lint stdout",
            "typecheck stdout",
            "tester stdout",
        ]
        assert [item.stderr for item in result.tool_results] == [
            "lint stderr",
            "typecheck stderr",
            "tester stderr",
        ]

        assert len(fake.calls) == 3
        assert [call.tool for call in fake.calls] == list(expected_tools)
        assert [call.target for call in fake.calls] == [root, root, root]
        assert [call.cwd for call in fake.calls] == [root, root, root]
        assert [call.timeout_seconds for call in fake.calls] == [
            DEFAULT_TIMEOUT_SECONDS,
            DEFAULT_TIMEOUT_SECONDS,
            DEFAULT_TIMEOUT_SECONDS,
        ]
        assert [call.pytest_use_project_config for call in fake.calls] == [
            False,
            False,
            True,
        ]
        assert result.target is not None
        assert result.target.kind is ValidationTargetKind.DIRECTORY
        assert result.target.path == root
        assert result.target.is_project_root is True

    @pytest.mark.parametrize(
        ("tool", "token"),
        [
            (ToolName.LINT, "lint"),
            (ToolName.TYPECHECK, "typecheck"),
            (ToolName.TESTER, "tester"),
        ],
    )
    def test_each_tool_can_be_selected_independently(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        tool: ToolName,
        token: str,
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(root, tools=token, project_root=root)

        assert result.exit_code == EXIT_SUCCESS
        assert result.selected_tools == (tool,)
        assert len(result.tool_results) == 1
        assert result.tool_results[0].tool is tool
        assert len(fake.calls) == 1
        assert fake.calls[0].tool is tool

    def test_only_explicitly_selected_tools_execute(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools=("lint", "typecheck"),
            project_root=root,
        )

        assert result.exit_code == EXIT_SUCCESS
        assert result.selected_tools == (ToolName.LINT, ToolName.TYPECHECK)
        assert [call.tool for call in fake.calls] == [
            ToolName.LINT,
            ToolName.TYPECHECK,
        ]

    def test_duplicate_string_tool_selection_executes_each_tool_once(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="lint,lint,typecheck,lint",
            project_root=root,
        )

        assert result.exit_code == EXIT_SUCCESS
        assert result.selected_tools == (ToolName.LINT, ToolName.TYPECHECK)
        assert [call.tool for call in fake.calls] == [
            ToolName.LINT,
            ToolName.TYPECHECK,
        ]
        assert len(fake.calls) == len(result.selected_tools) == 2
        assert [item.tool for item in result.tool_results] == [
            ToolName.LINT,
            ToolName.TYPECHECK,
        ]

    @pytest.mark.parametrize(
        ("tools", "expected"),
        [
            (
                ["lint", ToolName.LINT, " lint ", "typecheck"],
                (ToolName.LINT, ToolName.TYPECHECK),
            ),
            (
                ["typecheck", ToolName.LINT, " typecheck ", "lint"],
                (ToolName.TYPECHECK, ToolName.LINT),
            ),
        ],
    )
    def test_sequence_tool_selection_normalizes_duplicates_and_order(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        tools: list[ToolName | str],
        expected: tuple[ToolName, ...],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(root, tools=tools, project_root=root)

        assert result.exit_code == EXIT_SUCCESS
        assert result.selected_tools == expected
        assert [call.tool for call in fake.calls] == list(expected)
        assert len(fake.calls) == len(expected)
        assert [item.tool for item in result.tool_results] == list(expected)
        assert all(
            call.target == root and call.cwd == root for call in fake.calls
        )

    def test_pytest_is_never_invoked_when_not_selected(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="lint,typecheck",
            project_root=root,
        )

        assert result.exit_code == EXIT_SUCCESS
        assert ToolName.TESTER not in result.selected_tools
        assert all(call.tool is not ToolName.TESTER for call in fake.calls)
        assert [item.tool for item in result.tool_results] == [
            ToolName.LINT,
            ToolName.TYPECHECK,
        ]

    def test_non_tester_tools_receive_explicit_target_without_fix_flags(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        seams = FakeRunnerSeams()
        seams.install(monkeypatch)

        result = run_validation(
            root,
            tools="lint,typecheck",
            project_root=root,
        )

        assert result.exit_code == EXIT_SUCCESS
        assert seams.process_calls == [
            (
                (seams.executable_path("ruff"), "check", str(root)),
                root,
                DEFAULT_TIMEOUT_SECONDS,
            ),
            (
                (seams.executable_path("mypy"), str(root)),
                root,
                DEFAULT_TIMEOUT_SECONDS,
            ),
        ]
        for argv, _, _ in seams.process_calls:
            assert "--fix" not in argv
            assert all(not arg.startswith("--fix") for arg in argv)


class TestResultAggregationAndExitCodes:
    def test_failure_does_not_stop_remaining_selected_tools(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(
            monkeypatch,
            FakeToolRunner({ToolName.LINT: ToolStatus.FAILED}),
        )

        result = run_validation(
            root,
            tools="lint,typecheck,tester",
            project_root=root,
        )

        assert result.exit_code == EXIT_FAILURE
        assert result.success is False
        assert result.error is None
        assert [call.tool for call in fake.calls] == [
            ToolName.LINT,
            ToolName.TYPECHECK,
            ToolName.TESTER,
        ]
        assert [item.status for item in result.tool_results] == [
            ToolStatus.FAILED,
            ToolStatus.PASSED,
            ToolStatus.PASSED,
        ]
        assert [item.tool for item in result.tool_results] == [
            ToolName.LINT,
            ToolName.TYPECHECK,
            ToolName.TESTER,
        ]

    def test_missing_tool_result_aggregation(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(
            monkeypatch,
            FakeToolRunner({ToolName.TYPECHECK: ToolStatus.MISSING_TOOL}),
        )

        result = run_validation(
            root,
            tools="lint,typecheck,tester",
            project_root=root,
        )

        assert result.exit_code == EXIT_FAILURE
        assert result.success is False
        assert result.error is None
        assert len(fake.calls) == 3
        assert [item.status for item in result.tool_results] == [
            ToolStatus.PASSED,
            ToolStatus.MISSING_TOOL,
            ToolStatus.PASSED,
        ]
        missing = result.tool_results[1]
        assert missing.exit_code is None
        assert missing.message is not None
        assert "was not found" in missing.message

    def test_timeout_result_aggregation(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(
            monkeypatch,
            FakeToolRunner({ToolName.LINT: ToolStatus.TIMEOUT}),
        )

        result = run_validation(
            root,
            tools="lint,tester",
            project_root=root,
        )

        assert result.exit_code == EXIT_FAILURE
        assert result.success is False
        assert len(fake.calls) == 2
        assert [item.status for item in result.tool_results] == [
            ToolStatus.TIMEOUT,
            ToolStatus.PASSED,
        ]
        assert result.tool_results[0].exit_code is None
        assert result.tool_results[0].message == "Tool timed out after 300 seconds."

    def test_pytest_no_tests_is_failure_not_success(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        _install_fake(
            monkeypatch,
            FakeToolRunner({ToolName.TESTER: ToolStatus.NO_TESTS}),
        )

        result = run_validation(root, tools="tester", project_root=root)

        assert result.exit_code == EXIT_FAILURE
        assert result.success is False
        assert len(result.tool_results) == 1
        no_tests = result.tool_results[0]
        assert no_tests.tool is ToolName.TESTER
        assert no_tests.status is ToolStatus.NO_TESTS
        assert no_tests.exit_code == 5
        assert no_tests.message == "Pytest collected no tests."

    def test_all_tools_success_exit_code_is_zero(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        _install_fake(
            monkeypatch,
            FakeToolRunner(
                {
                    ToolName.LINT: ToolStatus.PASSED,
                    ToolName.TYPECHECK: ToolStatus.PASSED,
                    ToolName.TESTER: ToolStatus.PASSED,
                }
            ),
        )

        result = run_validation(
            root,
            tools="lint,typecheck,tester",
            project_root=root,
        )

        assert result.exit_code == EXIT_SUCCESS
        assert result.success is True
        assert all(item.passed for item in result.tool_results)

    @pytest.mark.parametrize(
        ("tool", "status"),
        [
            (ToolName.LINT, ToolStatus.FAILED),
            (ToolName.LINT, ToolStatus.ERROR),
            (ToolName.LINT, ToolStatus.TIMEOUT),
            (ToolName.LINT, ToolStatus.MISSING_TOOL),
            (ToolName.TYPECHECK, ToolStatus.TIMEOUT),
            (ToolName.TYPECHECK, ToolStatus.MISSING_TOOL),
            (ToolName.TESTER, ToolStatus.NO_TESTS),
        ],
    )
    def test_mixed_results_return_exit_code_one(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        tool: ToolName,
        status: ToolStatus,
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner({tool: status}))
        expected_tools = (
            ToolName.LINT,
            ToolName.TYPECHECK,
            ToolName.TESTER,
        )

        result = run_validation(
            root,
            tools="lint,typecheck,tester",
            project_root=root,
        )

        expected_statuses = [
            status if expected_tool is tool else ToolStatus.PASSED
            for expected_tool in expected_tools
        ]
        assert result.exit_code == EXIT_FAILURE
        assert result.success is False
        assert len(fake.calls) == len(result.selected_tools) == 3
        assert [call.tool for call in fake.calls] == list(expected_tools)
        assert len(result.tool_results) == len(result.selected_tools)
        assert [item.tool for item in result.tool_results] == list(expected_tools)
        assert [item.status for item in result.tool_results] == expected_statuses
        failed_index = expected_tools.index(tool)
        for later_tool in expected_tools[failed_index + 1 :]:
            assert any(call.tool is later_tool for call in fake.calls)

    def test_unexpected_runner_exception_becomes_error_and_continues(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(
            monkeypatch,
            FakeToolRunner(raises={ToolName.LINT: RuntimeError("boom")}),
        )

        result = run_validation(
            root,
            tools="lint,typecheck,tester",
            project_root=root,
        )

        assert result.exit_code == EXIT_FAILURE
        assert [call.tool for call in fake.calls] == [
            ToolName.LINT,
            ToolName.TYPECHECK,
            ToolName.TESTER,
        ]
        assert [item.status for item in result.tool_results] == [
            ToolStatus.ERROR,
            ToolStatus.PASSED,
            ToolStatus.PASSED,
        ]
        error_result = result.tool_results[0]
        assert error_result.exit_code is None
        assert error_result.message is not None
        assert "Validation tool invocation failed" in error_result.message
        assert "RuntimeError: boom" in error_result.message

    def test_keyboard_interrupt_returns_130_with_partial_results(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(
            monkeypatch,
            FakeToolRunner(raises={ToolName.TYPECHECK: KeyboardInterrupt()}),
        )

        result = run_validation(
            root,
            tools="lint,typecheck,tester",
            project_root=root,
        )

        assert result.exit_code == EXIT_INTERRUPTED
        assert result.exit_code == 130
        assert result.interrupted is True
        assert result.success is False
        assert result.error == "Validation interrupted by user."
        assert [call.tool for call in fake.calls] == [
            ToolName.LINT,
            ToolName.TYPECHECK,
        ]
        assert [item.tool for item in result.tool_results] == [ToolName.LINT]
        assert result.tool_results[0].status is ToolStatus.PASSED
        assert result.target is not None
        assert result.target.path == root
        assert result.requested_target == root
        assert result.discovery_errors == ()
        assert result.discovery_skipped == ()
        assert any(
            issue.path == root / ".venv"
            for issue in result.discovery_excluded
        )

    def test_keyboard_interrupt_during_tool_selection_returns_130(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        def interrupt_selection(
            _tools: str | Sequence[ToolName | str],
        ) -> tuple[ToolName, ...]:
            raise KeyboardInterrupt()

        monkeypatch.setattr(engine_module, "_coerce_tools", interrupt_selection)

        result = run_validation(
            root,
            tools="lint,typecheck,tester",
            project_root=root,
        )

        assert result.exit_code == EXIT_INTERRUPTED
        assert result.exit_code == 130
        assert result.interrupted is True
        assert result.success is False
        assert result.error == "Validation interrupted by user."
        assert result.selected_tools == ()
        assert result.tool_results == ()
        assert result.target is None
        assert result.requested_target == root
        assert result.discovery_errors == ()
        assert result.discovery_skipped == ()
        assert result.discovery_excluded == ()
        assert fake.calls == []

    def test_keyboard_interrupt_during_timeout_validation_preserves_tools(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        def interrupt_timeout(_timeout_seconds: float) -> None:
            raise KeyboardInterrupt()

        monkeypatch.setattr(engine_module, "_validate_timeout", interrupt_timeout)

        result = run_validation(
            root,
            tools="lint,typecheck",
            project_root=root,
        )

        assert result.exit_code == EXIT_INTERRUPTED
        assert result.interrupted is True
        assert result.selected_tools == (ToolName.LINT, ToolName.TYPECHECK)
        assert result.tool_results == ()
        assert result.target is None
        assert result.requested_target == root
        assert result.discovery_errors == ()
        assert result.discovery_skipped == ()
        assert result.discovery_excluded == ()
        assert fake.calls == []

    def test_keyboard_interrupt_during_discovery_returns_130(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        def interrupt_discovery(_path: Path) -> DiscoveryResult:
            raise KeyboardInterrupt()

        monkeypatch.setattr(
            engine_module, "discover_python_path", interrupt_discovery
        )

        result = run_validation(
            root,
            tools="lint,typecheck,tester",
            project_root=root,
        )

        assert result.exit_code == EXIT_INTERRUPTED
        assert result.interrupted is True
        assert result.selected_tools == (
            ToolName.LINT,
            ToolName.TYPECHECK,
            ToolName.TESTER,
        )
        assert result.tool_results == ()
        assert result.target is None
        assert result.requested_target == root
        assert result.discovery_errors == ()
        assert result.discovery_skipped == ()
        assert result.discovery_excluded == ()
        assert fake.calls == []

    def test_keyboard_interrupt_during_target_resolution_returns_130(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        def interrupt_resolution(
            _requested_target: Path, *, project_root: Path
        ) -> object:
            raise KeyboardInterrupt()

        monkeypatch.setattr(
            engine_module, "_resolve_validation_target", interrupt_resolution
        )

        result = run_validation(
            root,
            tools="lint,tester",
            project_root=root,
        )

        assert result.exit_code == EXIT_INTERRUPTED
        assert result.interrupted is True
        assert result.selected_tools == (ToolName.LINT, ToolName.TESTER)
        assert result.tool_results == ()
        assert result.target is None
        assert result.requested_target == root
        assert result.discovery_errors == ()
        assert result.discovery_skipped == ()
        assert result.discovery_excluded == ()
        assert fake.calls == []


class TestTargetDiscoveryAndWorkingDirectory:
    def test_directory_target_discovers_python_files_and_passes_directory_once(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(str(root), tools="lint", project_root=root)

        expected_files = _expected_project_files(root)
        assert result.exit_code == EXIT_SUCCESS
        assert result.target is not None
        assert result.target.kind is ValidationTargetKind.DIRECTORY
        assert result.target.requested_path == root
        assert result.target.path == root
        assert result.target.cwd == root
        assert result.target.files == expected_files
        assert all(path.suffix == ".py" for path in result.target.files)
        assert root / ".venv" / "hidden.py" not in result.target.files
        assert any(
            issue.path == root / ".venv"
            for issue in result.discovery_excluded
        )
        assert result.discovery_errors == ()
        assert result.discovery_skipped == ()

        assert len(fake.calls) == 1
        assert fake.calls[0].tool is ToolName.LINT
        assert fake.calls[0].target == root
        assert fake.calls[0].cwd == root

    def test_individual_python_file_target_uses_file_and_parent_cwd(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        source = (project / "package" / "module.py").resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            source,
            tools="lint,typecheck,tester",
            project_root=root,
        )

        assert result.exit_code == EXIT_SUCCESS
        assert result.target is not None
        assert result.target.kind is ValidationTargetKind.FILE
        assert result.target.requested_path == source
        assert result.target.path == source
        assert result.target.cwd == source.parent
        assert result.target.files == (source,)
        assert result.target.is_project_root is False

        assert len(fake.calls) == 3
        assert [call.target for call in fake.calls] == [source, source, source]
        assert [call.cwd for call in fake.calls] == [
            source.parent,
            source.parent,
            source.parent,
        ]
        assert [call.pytest_use_project_config for call in fake.calls] == [
            False,
            False,
            False,
        ]

    def test_working_directory_is_directory_or_file_parent(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        source = (root / "package" / "module.py").resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        directory_result = run_validation(
            root, tools="lint", project_root=root
        )
        file_result = run_validation(
            source, tools="lint", project_root=root
        )

        assert directory_result.exit_code == EXIT_SUCCESS
        assert file_result.exit_code == EXIT_SUCCESS
        assert [call.cwd for call in fake.calls] == [
            root,
            source.parent,
        ]

    def test_non_python_regular_file_is_rejected_without_tool_execution(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        text_file = (project / "README.txt").resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(text_file, tools="lint", project_root=root)

        assert result.exit_code == EXIT_FAILURE
        assert result.success is False
        assert result.target is None
        assert result.tool_results == ()
        assert result.error is not None
        assert "Python (.py) file" in result.error
        assert fake.calls == []

    def test_invalid_target_is_rejected_without_tool_execution(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        missing = root / "does_not_exist.py"
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(missing, tools="lint,tester", project_root=root)

        assert result.exit_code == EXIT_FAILURE
        assert result.success is False
        assert result.target is None
        assert result.tool_results == ()
        assert result.error is not None
        assert "Target discovery failed" in result.error
        assert "does not exist" in result.error
        assert result.discovery_errors
        assert fake.calls == []

    def test_discovery_error_prevents_all_tool_execution(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        issue = DiscoveryIssue(
            path=root / "secret.py",
            kind=DiscoveryIssueKind.INACCESSIBLE,
            reason="cannot inspect entry: permission denied",
        )
        fake_discovery = DiscoveryResult(
            root=root,
            files=[root / "app.py"],
            errors=[issue],
            requested_root=root,
        )
        monkeypatch.setattr(
            engine_module,
            "discover_python_path",
            lambda _path: fake_discovery,
        )
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="lint,typecheck,tester",
            project_root=root,
        )

        assert result.exit_code == EXIT_FAILURE
        assert result.success is False
        assert result.target is None
        assert result.tool_results == ()
        assert result.error is not None
        assert "Target discovery failed" in result.error
        assert "permission denied" in result.error
        assert result.discovery_errors == (issue,)
        assert result.discovery_skipped == ()
        assert result.discovery_excluded == ()
        assert fake.calls == []

    def test_unexpected_discovery_exception_prevents_tool_execution(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()

        def exploding_discovery(_path: Path) -> DiscoveryResult:
            raise RuntimeError("discovery exploded")

        monkeypatch.setattr(
            engine_module, "discover_python_path", exploding_discovery
        )
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="lint,typecheck,tester",
            project_root=root,
        )

        assert result.exit_code == EXIT_FAILURE
        assert result.success is False
        assert result.target is None
        assert result.tool_results == ()
        assert result.requested_target == root
        assert result.error is not None
        assert result.error.startswith("Target discovery failed:")
        assert "RuntimeError: discovery exploded" in result.error
        assert result.discovery_errors == ()
        assert result.discovery_skipped == ()
        assert result.discovery_excluded == ()
        assert fake.calls == []

    def test_unexpected_resolution_exception_prevents_tool_execution(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()

        def exploding_resolution(
            _requested_target: Path, *, project_root: Path
        ) -> object:
            raise RuntimeError("resolution exploded")

        monkeypatch.setattr(
            engine_module, "_resolve_validation_target", exploding_resolution
        )
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="lint,tester",
            project_root=root,
        )

        assert result.exit_code == EXIT_FAILURE
        assert result.success is False
        assert result.target is None
        assert result.tool_results == ()
        assert result.requested_target == root
        assert result.error is not None
        assert result.error.startswith("Target discovery failed:")
        assert "RuntimeError: resolution exploded" in result.error
        assert result.discovery_errors == ()
        assert result.discovery_skipped == ()
        assert result.discovery_excluded == ()
        assert fake.calls == []

    def test_unsafe_skipped_path_prevents_all_tool_execution(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        issue = DiscoveryIssue(
            path=root / "linked.py",
            kind=DiscoveryIssueKind.UNSAFE,
            reason="symbolic link",
        )
        fake_discovery = DiscoveryResult(
            root=root,
            files=[root / "app.py"],
            skipped=[issue],
            requested_root=root,
        )
        monkeypatch.setattr(
            engine_module,
            "discover_python_path",
            lambda _path: fake_discovery,
        )
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="lint,tester",
            project_root=root,
        )

        assert result.exit_code == EXIT_FAILURE
        assert result.success is False
        assert result.target is None
        assert result.tool_results == ()
        assert result.error is not None
        assert "incomplete" in result.error
        assert "symbolic link" in result.error
        assert result.discovery_skipped == (issue,)
        assert fake.calls == []


class TestPytestProjectRootBehavior:
    def test_project_root_pytest_flag_uses_project_config(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(root, tools="tester", project_root=root)

        assert result.exit_code == EXIT_SUCCESS
        assert len(fake.calls) == 1
        assert fake.calls[0].tool is ToolName.TESTER
        assert fake.calls[0].target == root
        assert fake.calls[0].cwd == root
        assert fake.calls[0].pytest_use_project_config is True

    def test_project_root_pytest_argv_omits_target_for_testpaths(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        seams = FakeRunnerSeams()
        seams.install(monkeypatch)

        result = run_validation(root, tools="tester", project_root=root)

        assert result.exit_code == EXIT_SUCCESS
        assert seams.process_calls == [
            (
                (seams.executable_path("pytest"),),
                root,
                DEFAULT_TIMEOUT_SECONDS,
            )
        ]
        assert result.tool_results[0].stdout == "fake stdout"
        assert result.tool_results[0].stderr == "fake stderr"

    def test_project_root_defaults_to_current_working_directory(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        monkeypatch.chdir(root)
        seams = FakeRunnerSeams()
        seams.install(monkeypatch)

        result = run_validation(root, tools="tester", project_root=None)

        assert result.exit_code == EXIT_SUCCESS
        assert result.target is not None
        assert result.target.is_project_root is True
        assert seams.process_calls == [
            (
                (seams.executable_path("pytest"),),
                root,
                DEFAULT_TIMEOUT_SECONDS,
            )
        ]

    def test_non_root_directory_pytest_passes_explicit_target(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        target = (root / "package").resolve()
        seams = FakeRunnerSeams()
        seams.install(monkeypatch)

        result = run_validation(target, tools="tester", project_root=root)

        assert result.exit_code == EXIT_SUCCESS
        assert result.target is not None
        assert result.target.is_project_root is False
        assert seams.process_calls == [
            (
                (seams.executable_path("pytest"), str(target)),
                target,
                DEFAULT_TIMEOUT_SECONDS,
            )
        ]

    def test_individual_file_pytest_passes_explicit_file(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        source = (root / "package" / "module.py").resolve()
        seams = FakeRunnerSeams()
        seams.install(monkeypatch)

        result = run_validation(source, tools="tester", project_root=root)

        assert result.exit_code == EXIT_SUCCESS
        assert result.target is not None
        assert result.target.is_project_root is False
        assert seams.process_calls == [
            (
                (seams.executable_path("pytest"), str(source)),
                source.parent,
                DEFAULT_TIMEOUT_SECONDS,
            )
        ]


class TestUsageValidationAndTimeout:
    @pytest.mark.parametrize(
        "tools",
        [
            "",
            "   ",
            ",",
            "lint,",
            ",lint",
            "lint,,typecheck",
            "ruff",
            "LINT",
            [],
            (),
            ("lint", ""),
            ("lint", 123),
            None,
            b"lint",
        ],
    )
    def test_invalid_tool_selection_returns_usage_error_before_discovery(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        tools: Any,
    ) -> None:
        root = project.resolve()

        def fail_if_called(_path: Path) -> DiscoveryResult:
            raise AssertionError("discovery must not run for invalid selection")

        monkeypatch.setattr(
            engine_module, "discover_python_path", fail_if_called
        )
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(root, tools=tools, project_root=root)

        assert result.exit_code == EXIT_USAGE_ERROR
        assert result.exit_code == 2
        assert result.selected_tools == ()
        assert result.tool_results == ()
        assert result.target is None
        assert result.error is not None
        assert result.error.startswith("Invalid tool selection:")
        assert fake.calls == []

    @pytest.mark.parametrize(
        "timeout",
        [0, -1, 0.0, float("inf"), float("nan"), True, False, "5", None],
    )
    def test_invalid_timeout_returns_usage_error_before_discovery(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        timeout: Any,
    ) -> None:
        root = project.resolve()

        def fail_if_called(_path: Path) -> DiscoveryResult:
            raise AssertionError("discovery must not run for invalid timeout")

        monkeypatch.setattr(
            engine_module, "discover_python_path", fail_if_called
        )
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="lint",
            timeout_seconds=timeout,
            project_root=root,
        )

        assert result.exit_code == EXIT_USAGE_ERROR
        assert result.selected_tools == (ToolName.LINT,)
        assert result.tool_results == ()
        assert result.target is None
        assert result.error is not None
        assert result.error.startswith("Invalid timeout:")
        assert fake.calls == []

    def test_invalid_project_root_returns_usage_error_before_discovery(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()

        def fail_if_called(_path: Path) -> DiscoveryResult:
            raise AssertionError("discovery must not run for invalid project_root")

        monkeypatch.setattr(
            engine_module, "discover_python_path", fail_if_called
        )
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="lint",
            project_root=123,  # type: ignore[arg-type]
        )

        assert result.exit_code == EXIT_USAGE_ERROR
        assert result.selected_tools == (ToolName.LINT,)
        assert result.tool_results == ()
        assert result.target is None
        assert result.error is not None
        assert "Invalid project_root" in result.error
        assert fake.calls == []

    @pytest.mark.parametrize("project_root", ["", "   "])
    def test_empty_explicit_project_root_returns_usage_error_before_discovery(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        project_root: str,
    ) -> None:
        root = project.resolve()

        def fail_if_called(_path: Path) -> DiscoveryResult:
            raise AssertionError("discovery must not run for invalid project_root")

        monkeypatch.setattr(
            engine_module, "discover_python_path", fail_if_called
        )
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="lint",
            project_root=project_root,
        )

        assert result.exit_code == EXIT_USAGE_ERROR
        assert result.exit_code == 2
        assert result.selected_tools == (ToolName.LINT,)
        assert result.tool_results == ()
        assert result.target is None
        assert result.error is not None
        assert result.error.startswith("Invalid project_root:")
        assert fake.calls == []

    def test_nonexistent_explicit_project_root_returns_usage_error(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        missing_root = root / "missing-project-root"

        def fail_if_called(_path: Path) -> DiscoveryResult:
            raise AssertionError("discovery must not run for invalid project_root")

        monkeypatch.setattr(
            engine_module, "discover_python_path", fail_if_called
        )
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="lint",
            project_root=missing_root,
        )

        assert result.exit_code == EXIT_USAGE_ERROR
        assert result.selected_tools == (ToolName.LINT,)
        assert result.tool_results == ()
        assert result.target is None
        assert result.error is not None
        assert result.error.startswith("Invalid project_root:")
        assert "missing-project-root" in result.error
        assert fake.calls == []

    def test_inaccessible_explicit_project_root_returns_usage_error(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()

        def fail_if_called(_path: Path) -> DiscoveryResult:
            raise AssertionError("discovery must not run for invalid project_root")

        monkeypatch.setattr(
            engine_module, "discover_python_path", fail_if_called
        )
        monkeypatch.setattr(engine_module.os, "access", lambda *_args: False)
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="lint",
            project_root=root,
        )

        assert result.exit_code == EXIT_USAGE_ERROR
        assert result.selected_tools == (ToolName.LINT,)
        assert result.tool_results == ()
        assert result.target is None
        assert result.error is not None
        assert result.error.startswith("Invalid project_root:")
        assert "not accessible" in result.error
        assert fake.calls == []

    def test_regular_file_explicit_project_root_returns_usage_error(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        project_file = (root / "app.py").resolve()

        def fail_if_called(_path: Path) -> DiscoveryResult:
            raise AssertionError("discovery must not run for invalid project_root")

        monkeypatch.setattr(
            engine_module, "discover_python_path", fail_if_called
        )
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="lint",
            project_root=project_file,
        )

        assert result.exit_code == EXIT_USAGE_ERROR
        assert result.selected_tools == (ToolName.LINT,)
        assert result.tool_results == ()
        assert result.target is None
        assert result.error is not None
        assert result.error.startswith("Invalid project_root:")
        assert "not an existing directory" in result.error
        assert fake.calls == []

    def test_malformed_nul_explicit_project_root_returns_usage_error(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()

        def fail_if_called(_path: Path) -> DiscoveryResult:
            raise AssertionError("discovery must not run for invalid project_root")

        monkeypatch.setattr(
            engine_module, "discover_python_path", fail_if_called
        )
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="lint",
            project_root="bad\x00project-root",
        )

        assert result.exit_code == EXIT_USAGE_ERROR
        assert result.selected_tools == (ToolName.LINT,)
        assert result.tool_results == ()
        assert result.target is None
        assert result.error is not None
        assert result.error.startswith("Invalid project_root:")
        assert fake.calls == []

    def test_valid_explicit_project_root_is_accepted(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="tester",
            project_root=str(root),
        )

        assert result.exit_code == EXIT_SUCCESS
        assert result.target is not None
        assert result.target.is_project_root is True
        assert len(fake.calls) == 1
        assert fake.calls[0].pytest_use_project_config is True

    def test_omitted_project_root_cwd_failure_returns_exit_code_one(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()

        def fail_if_called(_path: Path) -> DiscoveryResult:
            raise AssertionError("discovery must not run when cwd resolution fails")

        def fail_cwd(_cls: type[Path]) -> Path:
            raise OSError("working directory unavailable")

        monkeypatch.setattr(
            engine_module, "discover_python_path", fail_if_called
        )
        monkeypatch.setattr(engine_module.Path, "cwd", classmethod(fail_cwd))
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(root, tools="lint")

        assert result.exit_code == EXIT_FAILURE
        assert result.exit_code == 1
        assert result.success is False
        assert result.selected_tools == (ToolName.LINT,)
        assert result.tool_results == ()
        assert result.target is None
        assert result.requested_target == root
        assert result.error is not None
        assert result.error.startswith("Project root resolution failed:")
        assert "Invalid project_root" not in result.error
        assert "working directory unavailable" in result.error
        assert result.discovery_errors == ()
        assert result.discovery_skipped == ()
        assert result.discovery_excluded == ()
        assert fake.calls == []

    def test_unexpected_project_root_resolution_exception_returns_exit_code_one(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()

        def fail_if_called(_path: Path) -> DiscoveryResult:
            raise AssertionError("discovery must not run when root resolution fails")

        def exploding_root(_project_root: Path | str | None) -> Path:
            raise RuntimeError("root resolution exploded")

        monkeypatch.setattr(
            engine_module, "discover_python_path", fail_if_called
        )
        monkeypatch.setattr(
            engine_module, "_resolve_project_root", exploding_root
        )
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="lint,typecheck",
            project_root=root,
        )

        assert result.exit_code == EXIT_FAILURE
        assert result.exit_code == 1
        assert result.success is False
        assert result.selected_tools == (ToolName.LINT, ToolName.TYPECHECK)
        assert result.tool_results == ()
        assert result.target is None
        assert result.requested_target == root
        assert result.error is not None
        assert result.error.startswith("Project root resolution failed:")
        assert "Invalid project_root" not in result.error
        assert "RuntimeError: root resolution exploded" in result.error
        assert result.discovery_errors == ()
        assert result.discovery_skipped == ()
        assert result.discovery_excluded == ()
        assert fake.calls == []

    @pytest.mark.parametrize("target", [None, 123, "", "   "])
    def test_invalid_target_argument_returns_usage_error(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        target: Any,
    ) -> None:
        root = project.resolve()

        def fail_if_called(_path: Path) -> DiscoveryResult:
            raise AssertionError("discovery must not run for invalid target")

        monkeypatch.setattr(
            engine_module, "discover_python_path", fail_if_called
        )
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(target, tools="lint", project_root=root)

        assert result.exit_code == EXIT_USAGE_ERROR
        assert result.selected_tools == (ToolName.LINT,)
        assert result.tool_results == ()
        assert result.target is None
        assert result.requested_target is None
        assert result.error is not None
        assert "Validation target must be a Path or non-empty string." in result.error
        assert fake.calls == []

    def test_invalid_timeout_is_usage_error_even_for_missing_target(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        missing = root / "missing.py"
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            missing,
            tools="lint",
            timeout_seconds=0,
            project_root=root,
        )

        assert result.exit_code == EXIT_USAGE_ERROR
        assert result.error is not None
        assert "Invalid timeout" in result.error
        assert fake.calls == []

    def test_explicit_timeout_is_forwarded_to_each_tool(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        result = run_validation(
            root,
            tools="lint,typecheck",
            timeout_seconds=17.5,
            project_root=root,
        )

        assert result.exit_code == EXIT_SUCCESS
        assert [call.timeout_seconds for call in fake.calls] == [17.5, 17.5]
        assert DEFAULT_TIMEOUT_SECONDS == 300.0


class TestPathsWithSpaces:
    def test_windows_style_paths_with_spaces_are_preserved(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        root = tmp_path / "project with spaces"
        nested = root / "nested package"
        nested.mkdir(parents=True)
        source = nested / "module with spaces.py"
        source.write_text("value = 1\n", encoding="utf-8")
        canonical_root = root.resolve()
        canonical_source = source.resolve()

        fake = _install_fake(monkeypatch, FakeToolRunner())

        directory_result = run_validation(
            root,
            tools="lint,typecheck,tester",
            project_root=root,
        )
        file_result = run_validation(
            source,
            tools="lint,typecheck,tester",
            project_root=root,
        )

        assert directory_result.exit_code == EXIT_SUCCESS
        assert directory_result.target is not None
        assert directory_result.target.path == canonical_root
        assert " " in str(directory_result.target.path)
        assert [call.target for call in fake.calls[:3]] == [
            canonical_root,
            canonical_root,
            canonical_root,
        ]
        assert [call.cwd for call in fake.calls[:3]] == [
            canonical_root,
            canonical_root,
            canonical_root,
        ]
        assert file_result.exit_code == EXIT_SUCCESS
        assert file_result.target is not None
        assert file_result.target.path == canonical_source
        assert " " in str(file_result.target.path)
        assert [call.target for call in fake.calls[3:]] == [
            canonical_source,
            canonical_source,
            canonical_source,
        ]
        assert [call.cwd for call in fake.calls[3:]] == [
            canonical_source.parent,
            canonical_source.parent,
            canonical_source.parent,
        ]

    def test_paths_with_spaces_are_single_argv_elements(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        root = tmp_path / "project with spaces"
        nested = root / "nested package"
        nested.mkdir(parents=True)
        source = nested / "module with spaces.py"
        source.write_text("value = 1\n", encoding="utf-8")
        canonical_root = root.resolve()
        canonical_source = source.resolve()

        seams = FakeRunnerSeams()
        seams.install(monkeypatch)

        directory_result = run_validation(
            root,
            tools="lint",
            project_root=root,
        )
        file_result = run_validation(
            source,
            tools="tester",
            project_root=root,
        )

        assert directory_result.exit_code == EXIT_SUCCESS
        assert file_result.exit_code == EXIT_SUCCESS
        assert seams.process_calls == [
            (
                (
                    seams.executable_path("ruff"),
                    "check",
                    str(canonical_root),
                ),
                canonical_root,
                DEFAULT_TIMEOUT_SECONDS,
            ),
            (
                (seams.executable_path("pytest"), str(canonical_source)),
                canonical_source.parent,
                DEFAULT_TIMEOUT_SECONDS,
            ),
        ]
        assert isinstance(seams.process_calls[0][0][2], str)
        assert " " in seams.process_calls[0][0][2]
        assert isinstance(seams.process_calls[1][0][1], str)
        assert " " in seams.process_calls[1][0][1]

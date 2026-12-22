"""Focused unit tests for the pure validation reporting module."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from coshift.discovery import DiscoveryIssue, DiscoveryIssueKind
from coshift.validation.engine import (
    ValidationResult,
    ValidationTarget,
    ValidationTargetKind,
)
from coshift.validation.models import ToolName, ToolResult, ToolStatus
from coshift.validation.reporting import (
    MODE,
    SCHEMA_VERSION,
    VALIDATION_MODE,
    VALIDATION_SCHEMA_VERSION,
    discovery_issue_to_payload,
    format_selected_tools_line,
    format_tool_diagnostic_line,
    format_tool_status_line,
    format_validation_context_lines,
    format_validation_diagnostic_lines,
    format_validation_overall_line,
    format_validation_summary_lines,
    format_validation_target_line,
    tool_result_to_payload,
    validation_result_to_json,
    validation_result_to_payload,
)

TOP_LEVEL_KEYS = [
    "schema_version",
    "mode",
    "target",
    "selected_tools",
    "results",
    "success",
    "exit_code",
    "error",
    "interrupted",
    "discovery",
]
TARGET_KEYS = ["requested_path", "path", "kind", "cwd", "is_project_root"]
RESULT_KEYS = [
    "tool",
    "status",
    "exit_code",
    "duration_ms",
    "executable",
    "argv",
    "stdout",
    "stderr",
    "message",
]
DISCOVERY_KEYS = ["errors", "skipped", "excluded"]
ISSUE_KEYS = ["path", "kind", "reason"]


def _tool_result(
    tool: ToolName = ToolName.LINT,
    status: ToolStatus = ToolStatus.PASSED,
    *,
    executable: str | None = "C:\\tools\\ruff.exe",
    argv: tuple[str, ...] = ("C:\\tools\\ruff.exe", "check", "C:\\work\\project"),
    cwd: Path = Path("C:/work/project"),
    exit_code: int | None = 0,
    stdout: str = "All checks passed!\n",
    stderr: str = "",
    duration_ms: int = 148,
    message: str | None = None,
) -> ToolResult:
    return ToolResult(
        tool=tool,
        executable=executable,
        argv=argv,
        cwd=cwd,
        status=status,
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        duration_ms=duration_ms,
        message=message,
    )


def _target(
    *,
    directory: bool = True,
    is_project_root: bool = True,
) -> ValidationTarget:
    if directory:
        path = Path("C:/work/project")
        return ValidationTarget(
            requested_path=path,
            path=path,
            kind=ValidationTargetKind.DIRECTORY,
            cwd=path,
            files=(path / "app.py", path / "package" / "module.py"),
            is_project_root=is_project_root,
        )
    file_path = Path("C:/work/project/app.py")
    return ValidationTarget(
        requested_path=file_path,
        path=file_path,
        kind=ValidationTargetKind.FILE,
        cwd=file_path.parent,
        files=(file_path,),
        is_project_root=is_project_root,
    )


def _result(
    *,
    tools: tuple[ToolName, ...] = (ToolName.LINT,),
    results: tuple[ToolResult, ...] = (),
    error: str | None = None,
    exit_code: int = 0,
    interrupted: bool = False,
    target: ValidationTarget | None = None,
    requested_target: Path | None = Path("C:/work/project"),
    discovery_errors: tuple[DiscoveryIssue, ...] = (),
    discovery_skipped: tuple[DiscoveryIssue, ...] = (),
    discovery_excluded: tuple[DiscoveryIssue, ...] = (),
) -> ValidationResult:
    return ValidationResult(
        selected_tools=tools,
        tool_results=results,
        requested_target=requested_target,
        target=target,
        error=error,
        exit_code=exit_code,
        interrupted=interrupted,
        discovery_errors=discovery_errors,
        discovery_skipped=discovery_skipped,
        discovery_excluded=discovery_excluded,
    )


class TestSchemaConstants:
    def test_schema_version_and_mode_constants(self) -> None:
        assert SCHEMA_VERSION == "1.0"
        assert MODE == "validation"
        assert VALIDATION_SCHEMA_VERSION == "1.0"
        assert VALIDATION_MODE == "validation"

    def test_successful_document_has_exact_key_order_and_types(self) -> None:
        tool_result = _tool_result()
        result = _result(
            target=_target(),
            results=(tool_result,),
            exit_code=0,
        )

        payload = validation_result_to_payload(result)

        assert list(payload) == TOP_LEVEL_KEYS
        assert payload["schema_version"] == "1.0"
        assert payload["mode"] == "validation"
        assert list(payload["target"]) == TARGET_KEYS
        assert payload["selected_tools"] == ["lint"]
        assert len(payload["results"]) == 1
        assert list(payload["results"][0]) == RESULT_KEYS
        assert payload["success"] is True
        assert payload["exit_code"] == 0
        assert payload["error"] is None
        assert payload["interrupted"] is False
        assert list(payload["discovery"]) == DISCOVERY_KEYS
        assert payload["discovery"] == {
            "errors": [],
            "skipped": [],
            "excluded": [],
        }

    def test_target_serialization_resolved_directory_and_file(self) -> None:
        directory_payload = validation_result_to_payload(
            _result(target=_target(directory=True))
        )["target"]
        assert directory_payload == {
            "requested_path": "C:\\work\\project",
            "path": "C:\\work\\project",
            "kind": "directory",
            "cwd": "C:\\work\\project",
            "is_project_root": True,
        }
        assert "files" not in directory_payload

        file_payload = validation_result_to_payload(
            _result(target=_target(directory=False, is_project_root=False))
        )["target"]
        assert file_payload == {
            "requested_path": "C:\\work\\project\\app.py",
            "path": "C:\\work\\project\\app.py",
            "kind": "file",
            "cwd": "C:\\work\\project",
            "is_project_root": False,
        }

    def test_unresolved_target_keeps_requested_path_and_nulls_others(self) -> None:
        payload = validation_result_to_payload(
            _result(
                target=None,
                requested_target=Path("C:/work/project/missing.py"),
                exit_code=1,
                error="Target discovery failed",
            )
        )

        assert payload["target"] == {
            "requested_path": "C:\\work\\project\\missing.py",
            "path": None,
            "kind": None,
            "cwd": None,
            "is_project_root": None,
        }

    def test_unresolved_target_without_requested_path_uses_null(self) -> None:
        payload = validation_result_to_payload(
            _result(target=None, requested_target=None, exit_code=2, error="bad")
        )
        assert payload["target"] == {
            "requested_path": None,
            "path": None,
            "kind": None,
            "cwd": None,
            "is_project_root": None,
        }


class TestToolResultSerialization:
    @pytest.mark.parametrize("status", list(ToolStatus))
    def test_all_status_values_serialize_with_exact_fields(
        self, status: ToolStatus
    ) -> None:
        tool_result = _tool_result(status=status)
        payload = tool_result_to_payload(tool_result)

        assert list(payload) == RESULT_KEYS
        assert payload["tool"] == "lint"
        assert payload["status"] == status.value
        assert isinstance(payload["argv"], list)
        assert payload["stdout"] == tool_result.stdout
        assert payload["stderr"] == tool_result.stderr

    def test_missing_tool_uses_nulls_and_preserves_message(self) -> None:
        tool_result = _tool_result(
            ToolName.LINT,
            ToolStatus.MISSING_TOOL,
            executable=None,
            argv=("ruff", "check", "C:\\work\\project"),
            exit_code=None,
            stdout="",
            stderr="",
            duration_ms=0,
            message="Required tool 'ruff' was not found.",
        )

        payload = tool_result_to_payload(tool_result)

        assert payload["status"] == "missing_tool"
        assert payload["exit_code"] is None
        assert payload["duration_ms"] is None
        assert payload["executable"] is None
        assert payload["argv"] == ["ruff", "check", "C:\\work\\project"]
        assert payload["message"] == "Required tool 'ruff' was not found."

    def test_duration_preserved_including_zero_when_executable_available(
        self,
    ) -> None:
        zero_duration = tool_result_to_payload(
            _tool_result(duration_ms=0, executable="C:\\tools\\ruff.exe")
        )
        error_zero = tool_result_to_payload(
            _tool_result(
                status=ToolStatus.ERROR,
                duration_ms=0,
                executable="C:\\tools\\ruff.exe",
                exit_code=None,
                message="invocation failed",
            )
        )
        error_positive = tool_result_to_payload(
            _tool_result(
                status=ToolStatus.ERROR,
                duration_ms=17,
                executable="C:\\tools\\ruff.exe",
                exit_code=None,
                message="invocation failed",
            )
        )

        assert zero_duration["duration_ms"] == 0
        assert error_zero["duration_ms"] == 0
        assert error_positive["duration_ms"] == 17

    def test_duration_null_when_executable_missing_or_tool_missing(self) -> None:
        unavailable = tool_result_to_payload(
            _tool_result(
                status=ToolStatus.ERROR,
                executable=None,
                argv=(),
                exit_code=None,
                duration_ms=0,
                stdout="",
                stderr="",
                message="Validation tool invocation failed",
            )
        )
        missing_with_executable = tool_result_to_payload(
            _tool_result(
                status=ToolStatus.MISSING_TOOL,
                executable="C:\\tools\\ruff.exe",
                exit_code=None,
                duration_ms=9,
                message="missing",
            )
        )

        assert unavailable["duration_ms"] is None
        assert missing_with_executable["duration_ms"] is None

    def test_no_tests_and_timeout_statuses_preserve_meaningful_values(self) -> None:
        no_tests = tool_result_to_payload(
            _tool_result(
                ToolName.TESTER,
                ToolStatus.NO_TESTS,
                executable="C:\\tools\\pytest.exe",
                argv=("C:\\tools\\pytest.exe",),
                exit_code=5,
                duration_ms=320,
                stdout="no tests ran\n",
                message="Pytest collected no tests.",
            )
        )
        timed_out = tool_result_to_payload(
            _tool_result(
                status=ToolStatus.TIMEOUT,
                executable="C:\\tools\\ruff.exe",
                exit_code=None,
                duration_ms=300012,
                stdout="partial out\n",
                stderr="partial err\n",
                message="Tool timed out after 300 seconds.",
            )
        )

        assert no_tests["status"] == "no_tests"
        assert no_tests["exit_code"] == 5
        assert no_tests["duration_ms"] == 320
        assert no_tests["message"] == "Pytest collected no tests."
        assert timed_out["status"] == "timeout"
        assert timed_out["exit_code"] is None
        assert timed_out["duration_ms"] == 300012
        assert timed_out["stdout"] == "partial out\n"
        assert timed_out["stderr"] == "partial err\n"

    def test_stdout_and_stderr_strings_are_preserved_verbatim(self) -> None:
        stdout = 'quote " backslash \\ newline\nunicode: caf\u00e9 \u2603\n'
        stderr = "tab\there\r\nnul\x00bell\x07ansi\x1b[31mred\x1b[0m"
        tool_result = _tool_result(stdout=stdout, stderr=stderr)

        payload = tool_result_to_payload(tool_result)

        assert payload["stdout"] == stdout
        assert payload["stderr"] == stderr

    def test_json_escapes_unicode_and_restores_it_exactly(self) -> None:
        result = _result(
            target=_target(),
            results=(
                _tool_result(
                    stdout='caf\u00e9 \u2603 "quoted" \\ path\n',
                    stderr="\x00\x1b[31m",
                ),
            ),
        )

        rendered = validation_result_to_json(result)

        assert "caf\u00e9" not in rendered
        assert "\\u00e9" in rendered
        assert "\\u2603" in rendered
        assert not rendered.endswith("\n")
        parsed = json.loads(rendered)
        assert parsed["results"][0]["stdout"] == 'caf\u00e9 \u2603 "quoted" \\ path\n'
        assert parsed["results"][0]["stderr"] == "\x00\x1b[31m"


class TestDiscoveryAndStatusCases:
    @pytest.mark.parametrize("kind", list(DiscoveryIssueKind))
    def test_discovery_issue_kinds_serialize(
        self, kind: DiscoveryIssueKind
    ) -> None:
        issue = DiscoveryIssue(
            path=Path("C:/work/project/secret.py"),
            kind=kind,
            reason="reason text",
        )
        payload = discovery_issue_to_payload(issue)

        assert list(payload) == ISSUE_KEYS
        assert payload == {
            "path": "C:\\work\\project\\secret.py",
            "kind": kind.value,
            "reason": "reason text",
        }

    def test_discovery_buckets_preserve_issue_order(self) -> None:
        error = DiscoveryIssue(
            Path("C:/work/a.py"), DiscoveryIssueKind.INVALID_ROOT, "root"
        )
        skipped = DiscoveryIssue(
            Path("C:/work/b.py"), DiscoveryIssueKind.UNSAFE, "unsafe"
        )
        excluded = DiscoveryIssue(
            Path("C:/work/.venv"), DiscoveryIssueKind.EXCLUDED, "excluded"
        )
        result = _result(
            target=_target(),
            discovery_errors=(error,),
            discovery_skipped=(skipped,),
            discovery_excluded=(excluded,),
        )

        payload = validation_result_to_payload(result)

        assert payload["discovery"]["errors"] == [
            {"path": "C:\\work\\a.py", "kind": "invalid_root", "reason": "root"}
        ]
        assert payload["discovery"]["skipped"] == [
            {"path": "C:\\work\\b.py", "kind": "unsafe", "reason": "unsafe"}
        ]
        assert payload["discovery"]["excluded"] == [
            {
                "path": "C:\\work\\.venv",
                "kind": "excluded",
                "reason": "excluded",
            }
        ]

    def test_discovery_failure_document(self) -> None:
        issue = DiscoveryIssue(
            Path("C:/work/project/missing.py"),
            DiscoveryIssueKind.INVALID_ROOT,
            "path does not exist",
        )
        result = _result(
            tools=(ToolName.LINT,),
            target=None,
            requested_target=Path("C:/work/project/missing.py"),
            error=(
                "Target discovery failed: C:\\work\\project\\missing.py: "
                "path does not exist"
            ),
            exit_code=1,
            discovery_errors=(issue,),
        )

        payload = validation_result_to_payload(result)

        assert payload["success"] is False
        assert payload["exit_code"] == 1
        assert payload["results"] == []
        assert payload["selected_tools"] == ["lint"]
        assert payload["target"]["requested_path"] == "C:\\work\\project\\missing.py"
        assert payload["target"]["path"] is None
        assert payload["discovery"]["errors"][0]["kind"] == "invalid_root"

    def test_interrupted_result_with_partial_results(self) -> None:
        completed = _tool_result()
        result = _result(
            tools=(ToolName.LINT, ToolName.TYPECHECK, ToolName.TESTER),
            results=(completed,),
            target=_target(),
            error="Validation interrupted by user.",
            exit_code=130,
            interrupted=True,
        )

        payload = validation_result_to_payload(result)

        assert payload["success"] is False
        assert payload["exit_code"] == 130
        assert payload["interrupted"] is True
        assert payload["error"] == "Validation interrupted by user."
        assert payload["selected_tools"] == ["lint", "typecheck", "tester"]
        assert [item["tool"] for item in payload["results"]] == ["lint"]

    def test_invalid_tool_selection_document(self) -> None:
        result = _result(
            tools=(),
            target=None,
            requested_target=Path("C:/work/project"),
            error=(
                "Invalid tool selection: Unknown validation tool 'ruff'. "
                "Allowed tools: lint, typecheck, tester"
            ),
            exit_code=2,
        )

        payload = validation_result_to_payload(result)

        assert payload["selected_tools"] == []
        assert payload["results"] == []
        assert payload["success"] is False
        assert payload["exit_code"] == 2
        assert payload["error"].startswith("Invalid tool selection:")
        assert payload["discovery"] == {
            "errors": [],
            "skipped": [],
            "excluded": [],
        }

    def test_repeated_serialization_is_deterministic(self) -> None:
        result = _result(
            target=_target(),
            tools=(ToolName.LINT, ToolName.TYPECHECK),
            results=(
                _tool_result(),
                _tool_result(
                    ToolName.TYPECHECK,
                    ToolStatus.FAILED,
                    executable="C:\\tools\\mypy.exe",
                    argv=("C:\\tools\\mypy.exe", "C:\\work\\project"),
                    exit_code=2,
                    duration_ms=804,
                    stdout="error: incompatible type\n",
                    message=None,
                ),
            ),
            exit_code=1,
        )

        first = validation_result_to_json(result)
        second = validation_result_to_json(result)

        assert first == second
        assert json.loads(first) == validation_result_to_payload(result)
        assert list(json.loads(first)) == TOP_LEVEL_KEYS


class TestTerminalFormatting:
    def test_target_lines_resolved_and_unresolved(self) -> None:
        resolved = _result(target=_target(directory=True))
        file_target = _result(target=_target(directory=False))
        unresolved = _result(
            target=None, requested_target=Path("C:/work/missing.py")
        )
        unknown = _result(target=None, requested_target=None)

        assert (
            format_validation_target_line(resolved)
            == "Validation target: C:\\work\\project (directory)"
        )
        assert (
            format_validation_target_line(file_target)
            == "Validation target: C:\\work\\project\\app.py (file)"
        )
        assert (
            format_validation_target_line(unresolved)
            == "Validation target: C:\\work\\missing.py (unresolved)"
        )
        assert (
            format_validation_target_line(unknown)
            == "Validation target: (unknown) (unresolved)"
        )

    def test_selected_tools_line_lists_normalized_names(self) -> None:
        result = _result(tools=(ToolName.LINT, ToolName.TESTER))
        none_result = _result(tools=())

        assert format_selected_tools_line(result) == "Selected tools: lint, tester"
        assert format_selected_tools_line(none_result) == "Selected tools: (none)"

    @pytest.mark.parametrize(
        ("tool_result", "expected"),
        [
            (
                _tool_result(),
                "  lint: passed (exit code 0, 148 ms)",
            ),
            (
                _tool_result(
                    ToolName.TYPECHECK,
                    ToolStatus.FAILED,
                    executable="C:\\tools\\mypy.exe",
                    exit_code=2,
                    duration_ms=912,
                    message=None,
                ),
                "  typecheck: failed (exit code 2, 912 ms)",
            ),
            (
                _tool_result(
                    ToolName.TESTER,
                    ToolStatus.NO_TESTS,
                    executable="C:\\tools\\pytest.exe",
                    exit_code=5,
                    duration_ms=320,
                    message="Pytest collected no tests.",
                ),
                "  tester: no_tests (exit code 5, 320 ms) - "
                "Pytest collected no tests.",
            ),
            (
                _tool_result(
                    ToolName.LINT,
                    ToolStatus.TIMEOUT,
                    exit_code=None,
                    duration_ms=300012,
                    message="Tool timed out after 300 seconds.",
                ),
                "  lint: timeout (300012 ms) - "
                "Tool timed out after 300 seconds.",
            ),
            (
                _tool_result(
                    ToolName.LINT,
                    ToolStatus.MISSING_TOOL,
                    executable=None,
                    exit_code=None,
                    duration_ms=0,
                    message="Required tool 'ruff' was not found.",
                ),
                "  lint: missing_tool - Required tool 'ruff' was not found.",
            ),
            (
                _tool_result(
                    ToolName.LINT,
                    ToolStatus.ERROR,
                    executable="C:\\tools\\ruff.exe",
                    exit_code=None,
                    duration_ms=0,
                    message="PermissionError: denied",
                ),
                "  lint: error (0 ms) - PermissionError: denied",
            ),
            (
                _tool_result(
                    ToolName.LINT,
                    ToolStatus.ERROR,
                    executable=None,
                    exit_code=None,
                    duration_ms=0,
                    message="Validation tool invocation failed",
                ),
                "  lint: error - Validation tool invocation failed",
            ),
        ],
    )
    def test_tool_status_lines(
        self, tool_result: ToolResult, expected: str
    ) -> None:
        assert format_tool_status_line(tool_result) == expected

    @pytest.mark.parametrize(
        ("exit_code", "expected"),
        [
            (0, "Overall: SUCCEEDED (exit code 0)"),
            (1, "Overall: FAILED (exit code 1)"),
            (2, "Overall: USAGE ERROR (exit code 2)"),
            (130, "Overall: INTERRUPTED (exit code 130)"),
            (7, "Overall: UNKNOWN (exit code 7)"),
        ],
    )
    def test_overall_labels(self, exit_code: int, expected: str) -> None:
        result = _result(exit_code=exit_code)
        assert format_validation_overall_line(result) == expected

    def test_summary_lines_with_results_and_messages(self) -> None:
        result = _result(
            target=_target(),
            tools=(ToolName.LINT, ToolName.TYPECHECK),
            results=(
                _tool_result(),
                _tool_result(
                    ToolName.TYPECHECK,
                    ToolStatus.FAILED,
                    executable="C:\\tools\\mypy.exe",
                    exit_code=1,
                    duration_ms=9,
                    message="type mismatch",
                ),
            ),
            exit_code=1,
        )

        assert format_validation_summary_lines(result) == (
            "Validation summary:",
            "  lint: passed (exit code 0, 148 ms)",
            "  typecheck: failed (exit code 1, 9 ms) - type mismatch",
            "Overall: FAILED (exit code 1)",
        )

    def test_summary_without_results_and_with_unfinished_tools(self) -> None:
        result = _result(
            tools=(ToolName.LINT, ToolName.TYPECHECK),
            results=(),
            exit_code=130,
            interrupted=True,
            error="Validation interrupted by user.",
        )

        assert format_validation_summary_lines(result) == (
            "Validation summary:",
            "  (no tool results)",
            "  Not completed: lint, typecheck",
            "Overall: INTERRUPTED (exit code 130)",
        )

    def test_summary_lists_only_missing_tools_as_not_completed(self) -> None:
        result = _result(
            tools=(ToolName.LINT, ToolName.TYPECHECK, ToolName.TESTER),
            results=(_tool_result(),),
            exit_code=130,
            interrupted=True,
        )

        lines = format_validation_summary_lines(result)

        assert lines[1] == "  lint: passed (exit code 0, 148 ms)"
        assert lines[2] == "  Not completed: typecheck, tester"
        assert lines[3] == "Overall: INTERRUPTED (exit code 130)"


class TestTerminalDiagnostics:
    def test_context_lines_for_resolved_and_unresolved_targets(self) -> None:
        resolved = _result(target=_target(directory=True))
        file_target = _result(
            target=_target(directory=False, is_project_root=False)
        )
        unresolved = _result(
            target=None, requested_target=Path("C:/work/missing.py")
        )
        unknown = _result(target=None, requested_target=None)

        assert format_validation_context_lines(resolved) == (
            "Requested target: C:\\work\\project",
            "Project context: working directory C:\\work\\project; "
            "project root: yes",
        )
        assert format_validation_context_lines(file_target) == (
            "Requested target: C:\\work\\project\\app.py",
            "Project context: working directory C:\\work\\project; "
            "project root: no",
        )
        assert format_validation_context_lines(unresolved) == (
            "Requested target: C:\\work\\missing.py",
            "Project context: unresolved",
        )
        assert format_validation_context_lines(unknown) == (
            "Requested target: (unknown)",
            "Project context: unresolved",
        )

    def test_discovery_diagnostics_include_errors_skipped_and_excluded(
        self,
    ) -> None:
        error = DiscoveryIssue(
            Path("C:/work/project/missing.py"),
            DiscoveryIssueKind.INVALID_ROOT,
            "path does not exist",
        )
        skipped = DiscoveryIssue(
            Path("C:/work/project/link"),
            DiscoveryIssueKind.UNSAFE,
            "symbolic link skipped",
        )
        excluded = DiscoveryIssue(
            Path("C:/work/project/.venv"),
            DiscoveryIssueKind.EXCLUDED,
            "excluded directory name",
        )
        result = _result(
            target=_target(),
            results=(_tool_result(),),
            discovery_errors=(error,),
            discovery_skipped=(skipped,),
            discovery_excluded=(excluded,),
        )

        lines = format_validation_diagnostic_lines(result)

        assert lines == (
            "Validation diagnostics:",
            "  Discovery error: C:\\work\\project\\missing.py "
            "(invalid_root) - path does not exist",
            "  Skipped path: C:\\work\\project\\link "
            "(unsafe) - symbolic link skipped",
            "  Excluded path: C:\\work\\project\\.venv "
            "(excluded) - excluded directory name",
        )
        assert format_validation_diagnostic_lines(result) == lines

    def test_no_diagnostics_for_clean_passing_result(self) -> None:
        result = _result(
            target=_target(), results=(_tool_result(),), exit_code=0
        )

        assert format_validation_diagnostic_lines(result) == ()

    def test_missing_tool_diagnostic_has_install_configuration_hint(
        self,
    ) -> None:
        result = _tool_result(
            ToolName.TYPECHECK,
            ToolStatus.MISSING_TOOL,
            executable=None,
            exit_code=None,
            duration_ms=0,
            message="Required tool 'mypy' was not found.",
        )

        line = format_tool_diagnostic_line(result)

        assert line is not None
        assert line.startswith("  typecheck: missing executable - ")
        assert "'mypy' was not found" in line
        assert "Install MyPy" in line
        assert "PATH" in line
        assert "does not install tools automatically" in line

    def test_timeout_diagnostic_includes_limit_and_adjustment_hint(self) -> None:
        with_message = _tool_result(
            status=ToolStatus.TIMEOUT,
            exit_code=None,
            duration_ms=1250,
            stdout="partial stdout\n",
            stderr="partial stderr\n",
            message=(
                "Tool timed out after 42.5 seconds. "
                "Use --timeout to adjust the limit."
            ),
        )
        legacy_message = _tool_result(
            status=ToolStatus.TIMEOUT,
            exit_code=None,
            duration_ms=300012,
            message="Tool timed out after 300 seconds.",
        )
        no_message = _tool_result(
            status=ToolStatus.TIMEOUT,
            exit_code=None,
            duration_ms=10,
            message=None,
        )

        first = format_tool_diagnostic_line(with_message)
        second = format_tool_diagnostic_line(legacy_message)
        third = format_tool_diagnostic_line(no_message)

        assert first is not None
        assert first.startswith("  lint: timeout - ")
        assert "after 42.5 seconds" in first
        assert "--timeout" in first
        assert second is not None
        assert "after 300 seconds" in second
        assert "Re-run with --timeout SECONDS" in second
        assert third is not None
        assert "exceeded the configured timeout" in third
        assert "--timeout SECONDS" in third

    def test_pytest_no_tests_diagnostic_explains_exit_code_five(self) -> None:
        result = _tool_result(
            ToolName.TESTER,
            ToolStatus.NO_TESTS,
            executable="C:\\tools\\pytest.exe",
            argv=("C:\\tools\\pytest.exe",),
            exit_code=5,
            duration_ms=320,
            stdout="no tests ran\n",
            message="Pytest collected no tests.",
        )

        line = format_tool_diagnostic_line(result)

        assert line is not None
        assert line.startswith("  tester: no tests collected - ")
        assert "exit code 5" in line
        assert "discoverable test files" in line
        assert "testpaths" in line
        assert "does not modify test configuration" in line

    def test_failed_and_error_diagnostics_do_not_reinterpret_raw_output(
        self,
    ) -> None:
        opaque_output = "arbitrary tool text that must not become a diagnosis"
        failed = _tool_result(
            status=ToolStatus.FAILED,
            exit_code=2,
            stdout=opaque_output,
            stderr=opaque_output,
            message=None,
        )
        errored = _tool_result(
            status=ToolStatus.ERROR,
            exit_code=None,
            duration_ms=0,
            stdout="",
            stderr="",
            message="PermissionError: denied",
        )
        passed = _tool_result()

        failed_line = format_tool_diagnostic_line(failed)
        error_line = format_tool_diagnostic_line(errored)

        assert format_tool_diagnostic_line(passed) is None
        assert failed_line is not None
        assert failed_line.startswith("  lint: failed with exit code 2.")
        assert "captured lint stdout/stderr sections" in failed_line
        assert "does not reinterpret tool output" in failed_line
        assert opaque_output not in failed_line
        assert error_line is not None
        assert error_line.startswith("  lint: execution error - ")
        assert "PermissionError: denied" in error_line
        assert "executable, permissions, and project configuration" in error_line

    def test_incomplete_results_are_reported_deterministically(self) -> None:
        interrupted = _result(
            tools=(ToolName.LINT, ToolName.TYPECHECK, ToolName.TESTER),
            results=(_tool_result(),),
            exit_code=130,
            interrupted=True,
            error="Validation interrupted by user.",
        )
        stopped = _result(
            tools=(ToolName.LINT, ToolName.TYPECHECK),
            results=(),
            exit_code=1,
            error="Target discovery failed",
        )

        interrupted_lines = format_validation_diagnostic_lines(interrupted)
        stopped_lines = format_validation_diagnostic_lines(stopped)

        assert interrupted_lines == (
            "Validation diagnostics:",
            "  Incomplete results: validation was interrupted before "
            "typecheck, tester completed.",
        )
        assert stopped_lines == (
            "Validation diagnostics:",
            "  Incomplete results: validation stopped before lint, "
            "typecheck completed.",
        )


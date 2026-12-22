"""Focused CLI tests for validation integration and reporting.

These tests exercise the real CLI parser and validation engine while replacing
only ``coshift.validation.runner.run_tool`` so no external tools are required.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

import coshift.cli as cli
from coshift.discovery import DiscoveryIssue, DiscoveryIssueKind
from coshift.validation import runner
from coshift.validation.engine import ValidationResult
from coshift.validation.models import ToolName, ToolResult, ToolStatus
from coshift.validation.tools import DEFAULT_TIMEOUT_SECONDS

LOOP_SOURCE = "result = []\nfor x in [1, 2, 3]:\n    result.append(x * 2)"

_EXECUTABLE_NAMES = {
    ToolName.LINT: "ruff",
    ToolName.TYPECHECK: "mypy",
    ToolName.TESTER: "pytest",
}


class FakeToolRunner:
    """Deterministic stand-in for ``coshift.validation.runner.run_tool``."""

    def __init__(
        self,
        statuses: dict[ToolName, ToolStatus] | None = None,
        raises: dict[ToolName, BaseException] | None = None,
        results: dict[ToolName, ToolResult] | None = None,
    ) -> None:
        self.calls: list[tuple[ToolName, Path, Path, bool]] = []
        self.timeouts: list[float] = []
        self.statuses = dict(statuses or {})
        self.raises = dict(raises or {})
        self.results = dict(results or {})

    def __call__(
        self,
        tool: ToolName,
        target: Path,
        *,
        cwd: Path,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        pytest_use_project_config: bool = False,
    ) -> ToolResult:
        self.timeouts.append(timeout_seconds)
        self.calls.append((tool, target, cwd, pytest_use_project_config))
        if tool in self.raises:
            raise self.raises[tool]
        if tool in self.results:
            return self.results[tool]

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
            message = (
                f"Tool timed out after {timeout_seconds:g} seconds. "
                "Use --timeout to adjust the limit."
            )
        elif status is ToolStatus.MISSING_TOOL:
            exit_code = None
            executable_name = _EXECUTABLE_NAMES[tool]
            message = (
                f"Required tool '{executable_name}' was not found as a "
                "supported executable on PATH."
            )
        else:
            exit_code = None
            message = f"{tool.value} execution error."

        executable = (
            None
            if status is ToolStatus.MISSING_TOOL
            else f"{tool.value}.exe"
        )
        return ToolResult(
            tool=tool,
            executable=executable,
            argv=(
                executable or _EXECUTABLE_NAMES[tool],
                str(target),
            ),
            cwd=cwd,
            status=status,
            exit_code=exit_code,
            stdout=f"{tool.value} stdout\n",
            stderr="",
            duration_ms=0 if status is ToolStatus.MISSING_TOOL else 5,
            message=message,
        )


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text("value = 1\n", encoding="utf-8")
    return root


def _install_fake(
    monkeypatch: pytest.MonkeyPatch, fake: FakeToolRunner
) -> FakeToolRunner:
    monkeypatch.setattr(runner, "run_tool", fake)
    return fake


_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")


def _strip_ansi(text: str) -> str:
    """Remove SGR color sequences for structural output comparisons."""
    return _ANSI_ESCAPE_RE.sub("", text)


def _parse_validation_json(stdout: str) -> dict[str, Any]:
    """Assert exact canonical JSON stdout and return the parsed document."""
    assert stdout.endswith("\n")
    data = json.loads(stdout)
    assert isinstance(data, dict)
    assert stdout == json.dumps(data, indent=2, ensure_ascii=True) + "\n"
    return data


def _assert_validation_shape(data: dict[str, Any]) -> None:
    assert list(data) == [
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
    assert data["schema_version"] == "1.0"
    assert data["mode"] == "validation"
    assert list(data["target"]) == [
        "requested_path",
        "path",
        "kind",
        "cwd",
        "is_project_root",
    ]
    assert list(data["discovery"]) == ["errors", "skipped", "excluded"]
    for item in data["results"]:
        assert list(item) == [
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
    for bucket in ("errors", "skipped", "excluded"):
        for issue in data["discovery"][bucket]:
            assert list(issue) == ["path", "kind", "reason"]


class TestValidationCommands:
    @pytest.mark.parametrize(
        ("command", "tool"),
        [
            ("lint", ToolName.LINT),
            ("typecheck", ToolName.TYPECHECK),
            ("tester", ToolName.TESTER),
        ],
    )
    def test_individual_command_selects_exactly_one_tool(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
        command: str,
        tool: ToolName,
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main([command, str(root)])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert [call[0] for call in fake.calls] == [tool]
        assert f"{tool.value}: passed" in captured.out
        if tool is not ToolName.TESTER:
            assert all(call[0] is not ToolName.TESTER for call in fake.calls)

    @pytest.mark.parametrize(
        ("selection", "expected"),
        [
            ("lint,typecheck", (ToolName.LINT, ToolName.TYPECHECK)),
            (
                "lint,typecheck,tester",
                (ToolName.LINT, ToolName.TYPECHECK, ToolName.TESTER),
            ),
        ],
    )
    def test_check_tools_selects_exactly_requested_tools(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        selection: str,
        expected: tuple[ToolName, ...],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(["check", str(root), "--tools", selection])

        assert exit_code == 0
        assert tuple(call[0] for call in fake.calls) == expected

    def test_pytest_never_runs_unless_tester_is_selected(
        self, monkeypatch: pytest.MonkeyPatch, project: Path
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(["check", str(root), "--tools", "lint,typecheck"])

        assert exit_code == 0
        assert [call[0] for call in fake.calls] == [
            ToolName.LINT,
            ToolName.TYPECHECK,
        ]
        assert all(call[0] is not ToolName.TESTER for call in fake.calls)


class TestValidationJsonOutput:
    @pytest.mark.parametrize(
        ("command", "tool"),
        [
            ("lint", ToolName.LINT),
            ("typecheck", ToolName.TYPECHECK),
            ("tester", ToolName.TESTER),
        ],
    )
    def test_individual_commands_emit_validation_json(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
        command: str,
        tool: ToolName,
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main([command, str(root), "--json"])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert captured.err == ""
        data = _parse_validation_json(captured.out)
        _assert_validation_shape(data)
        assert data["schema_version"] == "1.0"
        assert data["mode"] == "validation"
        assert data["selected_tools"] == [tool.value]
        assert [item["tool"] for item in data["results"]] == [tool.value]
        assert data["results"][0]["status"] == "passed"
        assert data["success"] is True
        assert data["exit_code"] == 0
        assert data["error"] is None
        assert data["interrupted"] is False
        assert data["target"]["kind"] == "directory"
        assert data["target"]["is_project_root"] is False
        assert data["discovery"] == {
            "errors": [],
            "skipped": [],
            "excluded": [],
        }
        assert [call[0] for call in fake.calls] == [tool]

    def test_combined_command_emits_validation_json_in_order(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(
            ["check", str(root), "--tools", "lint,typecheck", "--json"]
        )

        captured = capsys.readouterr()
        assert exit_code == 0
        assert captured.err == ""
        data = _parse_validation_json(captured.out)
        _assert_validation_shape(data)
        assert data["selected_tools"] == ["lint", "typecheck"]
        assert [item["tool"] for item in data["results"]] == [
            "lint",
            "typecheck",
        ]
        assert [call[0] for call in fake.calls] == [
            ToolName.LINT,
            ToolName.TYPECHECK,
        ]
        assert all(call[0] is not ToolName.TESTER for call in fake.calls)

    @pytest.mark.parametrize(
        "argv_template",
        [
            ["--json", "lint", "{root}"],
            ["lint", "{root}", "--json"],
            ["lint", "--json", "{root}"],
            ["--json", "check", "{root}", "--tools", "lint"],
            ["check", "{root}", "--tools", "lint", "--json"],
            ["check", "{root}", "--json", "--tools", "lint"],
        ],
    )
    def test_global_and_subcommand_json_placement(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
        argv_template: list[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())
        argv = [part.replace("{root}", str(root)) for part in argv_template]

        exit_code = cli.main(argv)

        captured = capsys.readouterr()
        assert exit_code == 0
        assert captured.err == ""
        data = _parse_validation_json(captured.out)
        assert data["mode"] == "validation"
        assert data["selected_tools"] == ["lint"]
        assert [call[0] for call in fake.calls] == [ToolName.LINT]

    def test_exact_stdout_has_no_decorative_text_or_color(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(["lint", str(root), "--json", "--color"])

        captured = capsys.readouterr()
        assert exit_code == 0
        data = _parse_validation_json(captured.out)
        assert captured.out.startswith("{")
        assert captured.out.rstrip("\n").endswith("}")
        assert "Validation target:" not in captured.out
        assert "Validation summary:" not in captured.out
        assert "Overall:" not in captured.out
        assert "\x1b[" not in captured.out
        assert data["selected_tools"] == ["lint"]

    def test_failed_tool_and_successful_tool_together(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(
            monkeypatch,
            FakeToolRunner({ToolName.LINT: ToolStatus.FAILED}),
        )

        exit_code = cli.main(
            ["check", str(root), "--tools", "lint,typecheck", "--json"]
        )

        captured = capsys.readouterr()
        assert exit_code == 1
        assert captured.err == ""
        data = _parse_validation_json(captured.out)
        _assert_validation_shape(data)
        assert data["success"] is False
        assert data["exit_code"] == 1
        assert [item["status"] for item in data["results"]] == [
            "failed",
            "passed",
        ]
        assert data["results"][0]["exit_code"] == 1
        assert data["results"][1]["exit_code"] == 0
        assert [call[0] for call in fake.calls] == [
            ToolName.LINT,
            ToolName.TYPECHECK,
        ]

    def test_missing_executable_serialization(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        _install_fake(
            monkeypatch,
            FakeToolRunner({ToolName.LINT: ToolStatus.MISSING_TOOL}),
        )

        exit_code = cli.main(["lint", str(root), "--json"])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert captured.err == ""
        data = _parse_validation_json(captured.out)
        assert data["success"] is False
        assert data["exit_code"] == 1
        result = data["results"][0]
        assert result["status"] == "missing_tool"
        assert result["exit_code"] is None
        assert result["duration_ms"] is None
        assert result["executable"] is None
        assert result["argv"][0] == "ruff"
        assert "was not found" in result["message"]

    def test_pytest_no_tests_serialization(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        _install_fake(
            monkeypatch,
            FakeToolRunner({ToolName.TESTER: ToolStatus.NO_TESTS}),
        )

        exit_code = cli.main(["tester", str(root), "--json"])

        captured = capsys.readouterr()
        assert exit_code == 1
        data = _parse_validation_json(captured.out)
        assert data["success"] is False
        assert data["exit_code"] == 1
        result = data["results"][0]
        assert result["status"] == "no_tests"
        assert result["exit_code"] == 5
        assert result["duration_ms"] == 5
        assert result["message"] == "Pytest collected no tests."

    def test_timeout_serialization(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        _install_fake(
            monkeypatch,
            FakeToolRunner({ToolName.LINT: ToolStatus.TIMEOUT}),
        )

        exit_code = cli.main(
            ["check", str(root), "--tools", "lint,typecheck", "--json"]
        )

        captured = capsys.readouterr()
        assert exit_code == 1
        data = _parse_validation_json(captured.out)
        result = data["results"][0]
        assert result["status"] == "timeout"
        assert result["exit_code"] is None
        assert result["duration_ms"] == 5
        assert result["executable"] == "lint.exe"
        assert result["message"] == (
            "Tool timed out after 300 seconds. "
            "Use --timeout to adjust the limit."
        )
        assert data["results"][1]["status"] == "passed"

    def test_invocation_error_from_engine_and_runner_duration_rules(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(
            monkeypatch,
            FakeToolRunner(raises={ToolName.LINT: RuntimeError("boom")}),
        )

        exit_code = cli.main(
            ["check", str(root), "--tools", "lint", "--json"]
        )

        captured = capsys.readouterr()
        assert exit_code == 1
        data = _parse_validation_json(captured.out)
        result = data["results"][0]
        assert result["status"] == "error"
        assert result["exit_code"] is None
        assert result["duration_ms"] is None
        assert result["executable"] is None
        assert result["argv"] == []
        assert "Validation tool invocation failed" in result["message"]
        assert "RuntimeError: boom" in result["message"]
        assert [call[0] for call in fake.calls] == [ToolName.LINT]

        error_result = ToolResult(
            tool=ToolName.TYPECHECK,
            executable="mypy.exe",
            argv=("mypy.exe", str(root)),
            cwd=root,
            status=ToolStatus.ERROR,
            exit_code=None,
            stdout="",
            stderr="stderr detail",
            duration_ms=0,
            message="PermissionError: denied",
        )
        _install_fake(
            monkeypatch,
            FakeToolRunner(results={ToolName.TYPECHECK: error_result}),
        )

        exit_code = cli.main(["typecheck", str(root), "--json"])

        captured = capsys.readouterr()
        assert exit_code == 1
        data = _parse_validation_json(captured.out)
        result = data["results"][0]
        assert result["status"] == "error"
        assert result["duration_ms"] == 0
        assert result["executable"] == "mypy.exe"
        assert result["message"] == "PermissionError: denied"
        assert result["stderr"] == "stderr detail"

    def test_interrupted_execution_with_partial_results(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(
            monkeypatch,
            FakeToolRunner(raises={ToolName.TYPECHECK: KeyboardInterrupt()}),
        )

        exit_code = cli.main(
            [
                "check",
                str(root),
                "--tools",
                "lint,typecheck,tester",
                "--json",
            ]
        )

        captured = capsys.readouterr()
        assert exit_code == 130
        assert "Validation interrupted by user" in captured.err
        data = _parse_validation_json(captured.out)
        assert data["success"] is False
        assert data["exit_code"] == 130
        assert data["interrupted"] is True
        assert data["error"] == "Validation interrupted by user."
        assert data["selected_tools"] == ["lint", "typecheck", "tester"]
        assert [item["tool"] for item in data["results"]] == ["lint"]
        assert data["results"][0]["status"] == "passed"
        assert [call[0] for call in fake.calls] == [
            ToolName.LINT,
            ToolName.TYPECHECK,
        ]

    def test_discovery_failure_produces_valid_json(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        missing = root / "missing.py"
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(["lint", str(missing), "--json"])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert "Error:" in captured.err
        data = _parse_validation_json(captured.out)
        _assert_validation_shape(data)
        assert data["success"] is False
        assert data["exit_code"] == 1
        assert data["results"] == []
        assert data["selected_tools"] == ["lint"]
        assert data["target"] == {
            "requested_path": str(missing),
            "path": None,
            "kind": None,
            "cwd": None,
            "is_project_root": None,
        }
        assert "Target discovery failed" in data["error"]
        assert data["discovery"]["errors"]
        assert data["discovery"]["errors"][0]["kind"] == "invalid_root"
        assert data["discovery"]["errors"][0]["reason"]
        assert fake.calls == []

    def test_invalid_non_python_target_produces_valid_json(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        text_file = root / "README.txt"
        text_file.write_text("not python\n", encoding="utf-8")
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(["check", str(text_file), "--tools", "lint", "--json"])

        captured = capsys.readouterr()
        assert exit_code == 1
        data = _parse_validation_json(captured.out)
        assert data["success"] is False
        assert data["exit_code"] == 1
        assert data["selected_tools"] == ["lint"]
        assert data["results"] == []
        assert data["target"]["requested_path"] == str(text_file)
        assert data["target"]["path"] is None
        assert "Python (.py) file" in data["error"]
        assert fake.calls == []

    def test_invalid_tool_selection_produces_valid_json(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(["check", str(root), "--tools", "ruff", "--json"])

        captured = capsys.readouterr()
        assert exit_code == 2
        assert "Invalid tool selection" in captured.err
        data = _parse_validation_json(captured.out)
        _assert_validation_shape(data)
        assert data["selected_tools"] == []
        assert data["results"] == []
        assert data["success"] is False
        assert data["exit_code"] == 2
        assert data["error"].startswith("Invalid tool selection:")
        assert "ruff" in data["error"]
        assert data["discovery"] == {
            "errors": [],
            "skipped": [],
            "excluded": [],
        }
        assert fake.calls == []

    def test_empty_tool_selection_produces_valid_json(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(["check", str(root), "--tools", "", "--json"])

        captured = capsys.readouterr()
        assert exit_code == 2
        data = _parse_validation_json(captured.out)
        assert data["selected_tools"] == []
        assert data["results"] == []
        assert data["exit_code"] == 2
        assert "No validation tools selected" in data["error"]
        assert fake.calls == []

    def test_tool_stdout_and_stderr_preserved_inside_json_only(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        stdout = (
            'multi-line "quoted" \\ path\n'
            '{"looks": "like json"}\n'
            "caf\u00e9 \u2603\n"
            "control\x00\x07\x1b[31mred\x1b[0m\n"
        )
        stderr = "diagnostic\nsecond line\ttabbed\r\n"
        tool_result = ToolResult(
            tool=ToolName.LINT,
            executable="C:\\tools\\ruff.exe",
            argv=("C:\\tools\\ruff.exe", "check", str(root)),
            cwd=root,
            status=ToolStatus.PASSED,
            exit_code=0,
            stdout=stdout,
            stderr=stderr,
            duration_ms=12,
        )
        _install_fake(
            monkeypatch,
            FakeToolRunner(results={ToolName.LINT: tool_result}),
        )

        exit_code = cli.main(["lint", str(root), "--json"])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert captured.err == ""
        data = _parse_validation_json(captured.out)
        assert data["results"][0]["stdout"] == stdout
        assert data["results"][0]["stderr"] == stderr
        assert "\x1b" not in captured.out
        assert "\x00" not in captured.out
        assert all(ord(char) < 128 for char in captured.out)
        assert "caf\u00e9" not in captured.out
        assert "\\u00e9" in captured.out

    def test_paths_with_spaces_and_unicode_and_excluded_discovery(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project with spaces caf\u00e9"
        root.mkdir()
        root = root.resolve()
        source = root / "app file.py"
        source.write_text("value = 1\n", encoding="utf-8")
        excluded = root / ".venv"
        excluded.mkdir()
        (excluded / "hidden.py").write_text("hidden = 1\n", encoding="utf-8")
        tool_result = ToolResult(
            tool=ToolName.LINT,
            executable="C:\\tools dir\\ruff.exe",
            argv=(
                "C:\\tools dir\\ruff.exe",
                "check",
                str(root),
            ),
            cwd=root,
            status=ToolStatus.PASSED,
            exit_code=0,
            stdout="ok\n",
            stderr="",
            duration_ms=3,
        )
        fake = _install_fake(
            monkeypatch,
            FakeToolRunner(results={ToolName.LINT: tool_result}),
        )

        exit_code = cli.main(["lint", str(root), "--json"])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert all(ord(char) < 128 for char in captured.out)
        data = _parse_validation_json(captured.out)
        resolved = root.resolve()
        assert data["target"]["requested_path"] == str(resolved)
        assert data["target"]["path"] == str(resolved)
        assert data["target"]["kind"] == "directory"
        assert data["target"]["cwd"] == str(resolved)
        assert data["selected_tools"] == ["lint"]
        assert data["results"][0]["argv"][2] == str(resolved)
        assert data["results"][0]["executable"] == "C:\\tools dir\\ruff.exe"
        assert data["discovery"]["excluded"]
        issue = data["discovery"]["excluded"][0]
        assert issue["path"] == str(excluded.resolve())
        assert issue["kind"] == "excluded"
        assert issue["reason"]
        assert [call[0] for call in fake.calls] == [ToolName.LINT]

    def test_repeated_json_output_is_deterministic(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        _install_fake(monkeypatch, FakeToolRunner())

        first_code = cli.main(
            ["check", str(root), "--tools", "lint,typecheck", "--json"]
        )
        first_out = capsys.readouterr().out
        second_code = cli.main(
            ["check", str(root), "--tools", "lint,typecheck", "--json"]
        )
        second_out = capsys.readouterr().out

        assert first_code == second_code == 0
        assert first_out == second_out
        _assert_validation_shape(_parse_validation_json(first_out))

    def test_serialization_failure_emits_no_partial_json(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        _install_fake(monkeypatch, FakeToolRunner())

        def fail_serialization(_result: object) -> str:
            raise RuntimeError("serialization boom")

        monkeypatch.setattr(
            cli, "validation_result_to_json", fail_serialization
        )

        exit_code = cli.main(["lint", str(root), "--json"])

        captured = capsys.readouterr()
        assert exit_code != 0
        assert captured.out == ""
        assert "Failed to serialize validation report" in captured.err
        assert "RuntimeError: serialization boom" in captured.err


class TestValidationCliUsageErrors:
    def test_rejected_option_json_preserves_tool_selection_and_requested_path(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.chdir(project.resolve())

        def fail_if_called(*_args: object, **_kwargs: object) -> object:
            raise AssertionError("validation engine must not run")

        monkeypatch.setattr(cli, "run_validation", fail_if_called)
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(
            [
                "check",
                ".",
                "--tools",
                "lint",
                "--json",
                "--enable-rule",
                "SOME_RULE",
            ]
        )

        captured = capsys.readouterr()
        assert exit_code == 2
        assert "--enable-rule" in captured.err
        assert "not supported in validation mode" in captured.err
        data = _parse_validation_json(captured.out)
        _assert_validation_shape(data)
        assert data["selected_tools"] == ["lint"]
        assert data["results"] == []
        assert data["success"] is False
        assert data["exit_code"] == 2
        assert data["error"] == "--enable-rule is not supported in validation mode."
        assert data["target"] == {
            "requested_path": ".",
            "path": None,
            "kind": None,
            "cwd": None,
            "is_project_root": None,
        }
        assert data["discovery"] == {
            "errors": [],
            "skipped": [],
            "excluded": [],
        }
        assert fake.calls == []

    @pytest.mark.parametrize(
        ("argv_template", "expected_tools", "rejected_flag"),
        [
            (
                [
                    "check",
                    "{root}",
                    "--tools",
                    " lint , typecheck , lint ",
                    "--json",
                    "--no-blocked",
                ],
                ["lint", "typecheck"],
                "--no-blocked",
            ),
            (
                ["check", "{root}", "--tools", "lint", "--json", "--no-diff"],
                ["lint"],
                "--no-diff",
            ),
            (
                ["lint", "{root}", "--json", "--no-blocked"],
                ["lint"],
                "--no-blocked",
            ),
            (
                ["typecheck", "{root}", "--json", "--no-diff"],
                ["typecheck"],
                "--no-diff",
            ),
            (
                ["tester", "{root}", "--json", "--enable-rule", "SOME_RULE"],
                ["tester"],
                "--enable-rule",
            ),
            (
                [
                    "--enable-rule",
                    "SOME_RULE",
                    "--json",
                    "lint",
                    "{root}",
                ],
                ["lint"],
                "--enable-rule",
            ),
            (
                [
                    "check",
                    "{root}",
                    "--tools",
                    "ruff",
                    "--json",
                    "--no-blocked",
                ],
                [],
                "--no-blocked",
            ),
        ],
    )
    def test_rejected_options_emit_json_without_running_engine(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
        argv_template: list[str],
        expected_tools: list[str],
        rejected_flag: str,
    ) -> None:
        root = project.resolve()

        def fail_if_called(*_args: object, **_kwargs: object) -> object:
            raise AssertionError("validation engine must not run")

        monkeypatch.setattr(cli, "run_validation", fail_if_called)
        fake = _install_fake(monkeypatch, FakeToolRunner())
        argv = [part.replace("{root}", str(root)) for part in argv_template]

        exit_code = cli.main(argv)

        captured = capsys.readouterr()
        assert exit_code == 2
        assert rejected_flag in captured.err
        data = _parse_validation_json(captured.out)
        _assert_validation_shape(data)
        assert data["selected_tools"] == expected_tools
        assert data["results"] == []
        assert data["success"] is False
        assert data["exit_code"] == 2
        assert rejected_flag in data["error"]
        assert data["target"]["requested_path"] == str(root)
        assert data["target"]["path"] is None
        assert data["discovery"] == {
            "errors": [],
            "skipped": [],
            "excluded": [],
        }
        assert fake.calls == []

    def test_abbreviated_enable_rule_emits_structured_usage_error(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()

        def fail_if_called(*_args: object, **_kwargs: object) -> object:
            raise AssertionError("validation engine must not run")

        monkeypatch.setattr(cli, "run_validation", fail_if_called)
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(
            ["--enable-rul", "SOME_RULE", "lint", str(root), "--json"]
        )

        captured = capsys.readouterr()
        assert exit_code == 2
        assert "--enable-rule" in captured.err
        assert "not supported in validation mode" in captured.err
        data = _parse_validation_json(captured.out)
        _assert_validation_shape(data)
        assert data["selected_tools"] == ["lint"]
        assert data["results"] == []
        assert data["success"] is False
        assert data["exit_code"] == 2
        assert data["error"] == (
            "--enable-rule is not supported in validation mode."
        )
        assert data["target"]["requested_path"] == str(root)
        assert data["target"]["path"] is None
        assert fake.calls == []

    @pytest.mark.parametrize(
        ("argv_template", "expected_tools", "rejected_flag"),
        [
            (
                [
                    "check",
                    "{root}",
                    "--tool",
                    "lint",
                    "--json",
                    "--no-diff",
                ],
                ["lint"],
                "--no-diff",
            ),
            (
                [
                    "check",
                    "{root}",
                    "--tool",
                    "lint",
                    "--json",
                    "--enable-rul",
                    "SOME_RULE",
                ],
                ["lint"],
                "--enable-rule",
            ),
        ],
    )
    def test_abbreviated_tools_with_rejected_option_emits_usage_error(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
        argv_template: list[str],
        expected_tools: list[str],
        rejected_flag: str,
    ) -> None:
        root = project.resolve()

        def fail_if_called(*_args: object, **_kwargs: object) -> object:
            raise AssertionError("validation engine must not run")

        monkeypatch.setattr(cli, "run_validation", fail_if_called)
        fake = _install_fake(monkeypatch, FakeToolRunner())
        argv = [part.replace("{root}", str(root)) for part in argv_template]

        exit_code = cli.main(argv)

        captured = capsys.readouterr()
        assert exit_code == 2
        assert rejected_flag in captured.err
        data = _parse_validation_json(captured.out)
        _assert_validation_shape(data)
        assert data["selected_tools"] == expected_tools
        assert data["results"] == []
        assert data["success"] is False
        assert data["exit_code"] == 2
        assert rejected_flag in data["error"]
        assert data["target"]["requested_path"] == str(root)
        assert data["target"]["path"] is None
        assert fake.calls == []


class TestValidationTimeoutOption:
    @pytest.mark.parametrize(
        ("argv_template", "expected_tools"),
        [
            (["lint", "{root}"], [ToolName.LINT]),
            (["typecheck", "{root}"], [ToolName.TYPECHECK]),
            (["tester", "{root}"], [ToolName.TESTER]),
            (
                ["check", "{root}", "--tools", "lint,typecheck,tester"],
                [ToolName.LINT, ToolName.TYPECHECK, ToolName.TESTER],
            ),
        ],
    )
    def test_default_timeout_remains_300_seconds(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
        argv_template: list[str],
        expected_tools: list[ToolName],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())
        argv = [part.replace("{root}", str(root)) for part in argv_template]

        exit_code = cli.main(argv)

        captured = capsys.readouterr()
        assert exit_code == 0
        assert [call[0] for call in fake.calls] == expected_tools
        assert fake.timeouts == [DEFAULT_TIMEOUT_SECONDS] * len(expected_tools)
        assert DEFAULT_TIMEOUT_SECONDS == 300.0
        assert "passed" in captured.out

    @pytest.mark.parametrize(
        ("argv_template", "expected_tools", "expected_timeout"),
        [
            (["lint", "{root}", "--timeout", "600"], [ToolName.LINT], 600.0),
            (
                ["typecheck", "{root}", "--timeout", "60"],
                [ToolName.TYPECHECK],
                60.0,
            ),
            (["tester", "{root}", "--timeout", "900"], [ToolName.TESTER], 900.0),
            (
                [
                    "check",
                    "{root}",
                    "--tools",
                    "lint,typecheck",
                    "--timeout",
                    "600",
                ],
                [ToolName.LINT, ToolName.TYPECHECK],
                600.0,
            ),
            (
                [
                    "check",
                    "{root}",
                    "--tools",
                    "lint,typecheck,tester",
                    "--timeout",
                    "1200",
                ],
                [ToolName.LINT, ToolName.TYPECHECK, ToolName.TESTER],
                1200.0,
            ),
            (["lint", "{root}", "--timeout", "1.5"], [ToolName.LINT], 1.5),
            (["tester", "{root}", "--timeout", "0.25"], [ToolName.TESTER], 0.25),
            (
                ["--timeout", "45", "lint", "{root}"],
                [ToolName.LINT],
                45.0,
            ),
            (
                ["--timeout", "45", "check", "{root}", "--tools", "lint"],
                [ToolName.LINT],
                45.0,
            ),
            (
                ["check", "{root}", "--timeout", "45", "--tools", "lint"],
                [ToolName.LINT],
                45.0,
            ),
            (
                ["lint", "{root}", "--timeout=45.5"],
                [ToolName.LINT],
                45.5,
            ),
        ],
    )
    def test_valid_timeout_is_forwarded_to_selected_tools(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
        argv_template: list[str],
        expected_tools: list[ToolName],
        expected_timeout: float,
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())
        argv = [part.replace("{root}", str(root)) for part in argv_template]

        exit_code = cli.main(argv)

        captured = capsys.readouterr()
        assert exit_code == 0
        assert [call[0] for call in fake.calls] == expected_tools
        assert fake.timeouts == [expected_timeout] * len(expected_tools)
        assert "passed" in captured.out

    @pytest.mark.parametrize(
        "invalid_timeout",
        [
            "0",
            "-1",
            "-0.5",
            "0.0",
            "-0",
            "abc",
            "",
            "   ",
            "10s",
            "nan",
            "NaN",
            "inf",
            "+inf",
            "-inf",
            "-nan",
            "Infinity",
            "-Infinity",
            "1e309",
        ],
    )
    @pytest.mark.parametrize(
        "argv_template",
        [
            ["lint", "{root}", "--timeout", "{timeout}"],
            [
                "check",
                "{root}",
                "--tools",
                "lint,typecheck",
                "--timeout",
                "{timeout}",
            ],
        ],
    )
    def test_invalid_timeout_is_terminal_usage_error_without_tools(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
        invalid_timeout: str,
        argv_template: list[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())
        argv = [
            part.replace("{root}", str(root)).replace(
                "{timeout}", invalid_timeout
            )
            for part in argv_template
        ]

        exit_code = cli.main(argv)

        captured = capsys.readouterr()
        assert exit_code == 2
        assert f"Validation target: {root} (unresolved)" in captured.out
        if "lint" in argv_template[0]:
            assert "Selected tools: lint" in captured.out
        else:
            assert "Selected tools: lint, typecheck" in captured.out
        assert "Validation summary:" in captured.out
        assert "(no tool results)" in captured.out
        assert "Overall: USAGE ERROR (exit code 2)" in captured.out
        assert "Invalid timeout" in captured.err
        assert fake.calls == []
        assert fake.timeouts == []

    @pytest.mark.parametrize(
        ("argv_template", "expected_tools"),
        [
            (
                ["lint", "{root}", "--timeout", "invalid", "--json"],
                ["lint"],
            ),
            (
                ["typecheck", "{root}", "--timeout", "0", "--json"],
                ["typecheck"],
            ),
            (
                ["tester", "{root}", "--timeout", "nan", "--json"],
                ["tester"],
            ),
            (
                [
                    "check",
                    "{root}",
                    "--tools",
                    "lint,typecheck",
                    "--timeout",
                    "inf",
                    "--json",
                ],
                ["lint", "typecheck"],
            ),
            (
                [
                    "check",
                    "{root}",
                    "--json",
                    "--tools",
                    "lint",
                    "--timeout",
                    "-inf",
                ],
                ["lint"],
            ),
            (
                ["--timeout", "abc", "lint", "{root}", "--json"],
                ["lint"],
            ),
        ],
    )
    def test_invalid_timeout_json_document(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
        argv_template: list[str],
        expected_tools: list[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())
        argv = [part.replace("{root}", str(root)) for part in argv_template]

        exit_code = cli.main(argv)

        captured = capsys.readouterr()
        assert exit_code == 2
        data = _parse_validation_json(captured.out)
        _assert_validation_shape(data)
        assert data["schema_version"] == "1.0"
        assert data["mode"] == "validation"
        assert data["selected_tools"] == expected_tools
        assert data["results"] == []
        assert data["success"] is False
        assert data["exit_code"] == 2
        assert data["error"] is not None
        assert data["error"].startswith("Invalid timeout:")
        assert "timeout" in data["error"].lower()
        assert data["target"] == {
            "requested_path": str(root),
            "path": None,
            "kind": None,
            "cwd": None,
            "is_project_root": None,
        }
        assert data["discovery"] == {
            "errors": [],
            "skipped": [],
            "excluded": [],
        }
        assert "Invalid timeout" in captured.err
        assert fake.calls == []
        assert fake.timeouts == []

    def test_invalid_tool_selection_precedes_non_numeric_timeout(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(
            [
                "check",
                str(root),
                "--tools",
                "ruff",
                "--timeout",
                "invalid",
                "--json",
            ]
        )

        captured = capsys.readouterr()
        assert exit_code == 2
        data = _parse_validation_json(captured.out)
        _assert_validation_shape(data)
        assert data["selected_tools"] == []
        assert data["error"] is not None
        assert data["error"].startswith("Invalid tool selection:")
        assert fake.calls == []
        assert fake.timeouts == []

    def test_rejected_optimization_flag_precedes_invalid_timeout(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(
            [
                "lint",
                str(root),
                "--timeout",
                "invalid",
                "--no-diff",
                "--json",
            ]
        )

        captured = capsys.readouterr()
        assert exit_code == 2
        data = _parse_validation_json(captured.out)
        _assert_validation_shape(data)
        assert data["selected_tools"] == ["lint"]
        assert data["error"] == "--no-diff is not supported in validation mode."
        assert fake.calls == []
        assert fake.timeouts == []

    def test_timeout_result_reports_configured_limit_and_continues(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(
            monkeypatch,
            FakeToolRunner({ToolName.LINT: ToolStatus.TIMEOUT}),
        )

        exit_code = cli.main(
            [
                "check",
                str(root),
                "--tools",
                "lint,typecheck,tester",
                "--timeout",
                "42.5",
            ]
        )

        captured = capsys.readouterr()
        assert exit_code == 1
        assert [call[0] for call in fake.calls] == [
            ToolName.LINT,
            ToolName.TYPECHECK,
            ToolName.TESTER,
        ]
        assert fake.timeouts == [42.5, 42.5, 42.5]
        assert "lint: timeout" in captured.out
        expected_message = (
            "Tool timed out after 42.5 seconds. "
            "Use --timeout to adjust the limit."
        )
        assert expected_message in captured.out
        assert "lint stdout" in captured.out
        assert "typecheck: passed" in captured.out
        assert "tester: passed" in captured.out

    @pytest.mark.parametrize(
        "argv_template",
        [
            ["check", "{source}", "--timeout", "600"],
            ["--timeout", "600", "check", "{source}"],
        ],
    )
    def test_legacy_check_rejects_timeout_without_tools(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
        argv_template: list[str],
    ) -> None:
        root = project.resolve()
        source = root / "sample.py"
        source.write_text(LOOP_SOURCE, encoding="utf-8")

        def fail_if_called(*_args: object, **_kwargs: object) -> object:
            raise AssertionError("optimization analysis must not run")

        monkeypatch.setattr(cli, "CodeTransformer", fail_if_called)
        fake = _install_fake(monkeypatch, FakeToolRunner())
        argv = [part.replace("{source}", str(source)) for part in argv_template]

        exit_code = cli.main(argv)

        captured = capsys.readouterr()
        assert exit_code == 2
        assert captured.out == ""
        assert "--timeout" in captured.err
        assert "only supported in validation mode with --tools" in captured.err
        assert fake.calls == []
        assert fake.timeouts == []
        assert source.read_text(encoding="utf-8") == LOOP_SOURCE

    @pytest.mark.parametrize(
        "argv_template",
        [
            ["check", "{source}", "--json", "--timeout", "600"],
            ["--timeout", "600", "--json", "check", "{source}"],
        ],
    )
    def test_legacy_check_json_rejects_timeout_without_tools(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
        argv_template: list[str],
    ) -> None:
        root = project.resolve()
        source = root / "sample.py"
        source.write_text(LOOP_SOURCE, encoding="utf-8")

        def fail_if_called(*_args: object, **_kwargs: object) -> object:
            raise AssertionError("optimization analysis must not run")

        monkeypatch.setattr(cli, "CodeTransformer", fail_if_called)
        fake = _install_fake(monkeypatch, FakeToolRunner())
        argv = [part.replace("{source}", str(source)) for part in argv_template]

        exit_code = cli.main(argv)

        captured = capsys.readouterr()
        assert exit_code == 2
        assert "--timeout" in captured.err
        data = json.loads(captured.out)
        assert isinstance(data, dict)
        assert data["file_path"] == str(source)
        assert "--timeout" in data["error"]
        assert data["error_type"] == "usage_error"
        assert "schema_version" not in data
        assert "mode" not in data
        assert "selected_tools" not in data
        assert "results" not in data
        assert fake.calls == []
        assert fake.timeouts == []
        assert source.read_text(encoding="utf-8") == LOOP_SOURCE

    def test_global_timeout_is_rejected_for_non_validation_command(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        def fail_if_called(*_args: object, **_kwargs: object) -> object:
            raise AssertionError("no command may execute")

        monkeypatch.setattr(cli, "cmd_tree", fail_if_called)
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(["--timeout", "60", "tree"])

        captured = capsys.readouterr()
        assert exit_code == 2
        assert captured.out == ""
        assert "--timeout" in captured.err
        assert "only supported for validation commands" in captured.err
        assert fake.calls == []

    def test_abbreviated_timeout_option_is_accepted(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(["lint", str(root), "--time", "75"])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert fake.timeouts == [75.0]
        assert "lint: passed" in captured.out

        exit_code = cli.main(
            ["check", str(root), "--tool", "lint", "--timeo", "80"]
        )

        captured = capsys.readouterr()
        assert exit_code == 0
        assert fake.timeouts == [75.0, 80.0]
        assert [call[0] for call in fake.calls] == [
            ToolName.LINT,
            ToolName.LINT,
        ]
        assert "lint: passed" in captured.out

    def test_ambiguous_timeout_abbreviation_is_rejected(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        with pytest.raises(SystemExit) as exc_info:
            cli.main(["check", str(root), "--t", "lint"])

        captured = capsys.readouterr()
        assert exc_info.value.code == 2
        assert "ambiguous option" in captured.err.lower()
        assert "--timeout" in captured.err
        assert "--tools" in captured.err
        assert fake.calls == []
        assert fake.timeouts == []


class TestValidationTerminalReport:
    def test_terminal_report_streams_and_summary(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        lint_result = ToolResult(
            tool=ToolName.LINT,
            executable="ruff.exe",
            argv=("ruff.exe", "check", str(root)),
            cwd=root,
            status=ToolStatus.PASSED,
            exit_code=0,
            stdout="lint stdout detail\n",
            stderr="lint stderr detail\n",
            duration_ms=12,
        )
        typecheck_result = ToolResult(
            tool=ToolName.TYPECHECK,
            executable="mypy.exe",
            argv=("mypy.exe", str(root)),
            cwd=root,
            status=ToolStatus.FAILED,
            exit_code=2,
            stdout="",
            stderr="typecheck stderr detail",
            duration_ms=25,
            message=None,
        )
        fake = _install_fake(
            monkeypatch,
            FakeToolRunner(
                results={
                    ToolName.LINT: lint_result,
                    ToolName.TYPECHECK: typecheck_result,
                }
            ),
        )

        exit_code = cli.main(
            ["check", str(root), "--tools", "lint,typecheck"]
        )

        captured = capsys.readouterr()
        assert exit_code == 1
        assert [call[0] for call in fake.calls] == [
            ToolName.LINT,
            ToolName.TYPECHECK,
        ]
        assert (
            f"Validation target: {root} (directory)" in captured.out
        )
        assert "Selected tools: lint, typecheck" in captured.out
        assert "--- lint stdout ---" in captured.out
        assert "lint stdout detail" in captured.out
        assert "lint stderr detail" not in captured.out
        assert "--- lint stderr ---" in captured.err
        assert "lint stderr detail" in captured.err
        assert "lint stdout detail" not in captured.err
        assert "--- typecheck stderr ---" in captured.err
        assert "typecheck stderr detail" in captured.err
        assert "Validation summary:" in captured.out
        assert "  lint: passed (exit code 0, 12 ms)" in captured.out
        assert "  typecheck: failed (exit code 2, 25 ms)" in captured.out
        assert "Overall: FAILED (exit code 1)" in captured.out
        assert "\x1b[" not in captured.out
        assert "\x1b[" not in captured.err

    def test_terminal_report_statuses_messages_and_color_enabled(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.delenv("NO_COLOR", raising=False)
        root = project.resolve()
        _install_fake(
            monkeypatch,
            FakeToolRunner(
                statuses={
                    ToolName.LINT: ToolStatus.TIMEOUT,
                    ToolName.TYPECHECK: ToolStatus.MISSING_TOOL,
                    ToolName.TESTER: ToolStatus.NO_TESTS,
                }
            ),
        )

        exit_code = cli.main(
            [
                "--color",
                "check",
                str(root),
                "--tools",
                "lint,typecheck,tester",
            ]
        )

        captured = capsys.readouterr()
        plain = _strip_ansi(captured.out)
        assert exit_code == 1
        assert "\x1b[" in captured.out
        assert "\x1b[" not in captured.err
        assert "Validation diagnostics:" in plain
        assert "Selected tools: lint, typecheck, tester" in plain
        assert "lint: timeout" in plain
        assert (
            "Tool timed out after 300 seconds. "
            "Use --timeout to adjust the limit."
        ) in plain
        assert "missing executable" in plain
        assert "Install MyPy" in plain
        assert "typecheck: missing_tool" in plain
        assert "was not found" in plain
        assert "tester: no_tests" in plain
        assert "Pytest collected no tests." in plain
        assert "no tests collected - Pytest exited with exit code 5" in plain
        assert "Overall: FAILED (exit code 1)" in plain
        output_lines = captured.out.splitlines()
        assert "lint stdout" in output_lines
        assert "typecheck stdout" in output_lines
        assert "tester stdout" in output_lines

    def test_terminal_report_invocation_error_message(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        _install_fake(
            monkeypatch,
            FakeToolRunner(raises={ToolName.LINT: RuntimeError("boom")}),
        )

        exit_code = cli.main(["lint", str(root)])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert "  lint: error - Validation tool invocation failed" in captured.out
        assert "RuntimeError: boom" in captured.out
        assert "Validation diagnostics:" in captured.out
        assert "lint: execution error - Validation tool invocation failed" in (
            captured.out
        )
        assert (
            "Check the executable, permissions, and project configuration"
            in captured.out
        )
        assert "Overall: FAILED (exit code 1)" in captured.out
        assert captured.err == ""

    def test_terminal_report_interruption_and_usage_error(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        _install_fake(
            monkeypatch,
            FakeToolRunner(raises={ToolName.TYPECHECK: KeyboardInterrupt()}),
        )

        exit_code = cli.main(
            ["check", str(root), "--tools", "lint,typecheck,tester"]
        )

        captured = capsys.readouterr()
        assert exit_code == 130
        assert "lint: passed" in captured.out
        assert "Not completed: typecheck, tester" in captured.out
        assert "Validation diagnostics:" in captured.out
        assert (
            "Incomplete results: validation was interrupted before "
            "typecheck, tester completed."
        ) in captured.out
        assert "Overall: INTERRUPTED (exit code 130)" in captured.out
        assert "Validation interrupted by user" in captured.err

        exit_code = cli.main(
            ["check", str(root), "--tools", "lint", "--no-blocked"]
        )

        captured = capsys.readouterr()
        assert exit_code == 2
        assert captured.out == ""
        assert "--no-blocked is not supported in validation mode" in captured.err

    def test_terminal_usage_error_uses_usage_label(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(["lint", str(root)])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "Validation target: " in captured.out
        assert "Overall: SUCCEEDED (exit code 0)" in captured.out

        # Engine usage errors use the USAGE ERROR overall label.
        exit_code = cli.main(["check", str(root), "--tools", "ruff"])

        captured = capsys.readouterr()
        assert exit_code == 2
        assert "Overall: USAGE ERROR (exit code 2)" in captured.out
        assert "Invalid tool selection" in captured.err

        # Invalid target exit code 1 continues to use the FAILED label.
        missing = root / "missing.py"
        exit_code = cli.main(["lint", str(missing)])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert f"Validation target: {missing} (unresolved)" in captured.out
        assert "  (no tool results)" in captured.out
        assert "Overall: FAILED (exit code 1)" in captured.out
        assert "Target discovery failed" in captured.err

    def test_terminal_diagnostics_for_missing_tool(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        _install_fake(
            monkeypatch,
            FakeToolRunner({ToolName.TYPECHECK: ToolStatus.MISSING_TOOL}),
        )

        exit_code = cli.main(["typecheck", str(root)])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert captured.err == ""
        assert "Validation diagnostics:" in captured.out
        assert "typecheck: missing executable - " in captured.out
        assert "'mypy' was not found as a supported executable on PATH" in (
            captured.out
        )
        assert "Install MyPy" in captured.out
        assert "PATH" in captured.out
        assert "CoShift does not install tools automatically." in captured.out
        assert "typecheck stdout" in captured.out.splitlines()

    def test_terminal_timeout_diagnostic_clarity(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        _install_fake(
            monkeypatch,
            FakeToolRunner({ToolName.LINT: ToolStatus.TIMEOUT}),
        )

        exit_code = cli.main(
            ["lint", str(root), "--timeout", "17.5"]
        )

        captured = capsys.readouterr()
        assert exit_code == 1
        assert "Validation diagnostics:" in captured.out
        assert (
            "lint: timeout - Tool timed out after 17.5 seconds. "
            "Use --timeout to adjust the limit."
        ) in captured.out
        assert "lint stdout" in captured.out.splitlines()

    def test_terminal_discovery_diagnostics_show_all_issue_buckets(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        error_issue = DiscoveryIssue(
            Path("C:/work/project/missing.py"),
            DiscoveryIssueKind.INVALID_ROOT,
            "path does not exist",
        )
        skipped_issue = DiscoveryIssue(
            Path("C:/work/project/link"),
            DiscoveryIssueKind.UNSAFE,
            "symbolic link skipped",
        )
        excluded_issue = DiscoveryIssue(
            Path("C:/work/project/.venv"),
            DiscoveryIssueKind.EXCLUDED,
            "excluded directory name",
        )
        result = ValidationResult(
            selected_tools=(ToolName.LINT,),
            tool_results=(),
            requested_target=root,
            target=None,
            error=(
                "Target discovery was incomplete because unsafe paths were "
                "skipped."
            ),
            exit_code=1,
            discovery_errors=(error_issue,),
            discovery_skipped=(skipped_issue,),
            discovery_excluded=(excluded_issue,),
        )
        monkeypatch.setattr(
            cli, "run_validation", lambda *_args, **_kwargs: result
        )

        exit_code = cli.main(["lint", str(root)])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert "Validation diagnostics:" in captured.out
        assert (
            f"Discovery error: {error_issue.path} (invalid_root) - "
            "path does not exist"
        ) in captured.out
        assert (
            f"Skipped path: {skipped_issue.path} (unsafe) - "
            "symbolic link skipped"
        ) in captured.out
        assert (
            f"Excluded path: {excluded_issue.path} (excluded) - "
            "excluded directory name"
        ) in captured.out
        assert "Incomplete results: validation stopped before lint completed." in (
            captured.out
        )
        assert "Target discovery was incomplete" in captured.err

    def test_terminal_pytest_no_tests_diagnostic(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        _install_fake(
            monkeypatch,
            FakeToolRunner({ToolName.TESTER: ToolStatus.NO_TESTS}),
        )

        exit_code = cli.main(["tester", str(root)])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert "tester: no_tests" in captured.out
        assert "Pytest collected no tests." in captured.out
        assert (
            "tester: no tests collected - Pytest exited with exit code 5 "
            "because no tests were collected."
        ) in captured.out
        assert "discoverable test files" in captured.out
        assert "testpaths" in captured.out
        assert "CoShift does not modify test configuration." in captured.out
        assert "tester stdout" in captured.out.splitlines()

    def test_color_enabled_output_only_adds_ansi_to_coshift_lines(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.delenv("NO_COLOR", raising=False)
        root = project.resolve()
        raw_stdout = "RAW-OUTPUT-LINE\nsecond raw line\n"
        raw_stderr = "RAW-ERROR-LINE\n"
        lint_result = ToolResult(
            tool=ToolName.LINT,
            executable="ruff.exe",
            argv=("ruff.exe", "check", str(root)),
            cwd=root,
            status=ToolStatus.FAILED,
            exit_code=2,
            stdout=raw_stdout,
            stderr=raw_stderr,
            duration_ms=12,
        )
        _install_fake(
            monkeypatch,
            FakeToolRunner(results={ToolName.LINT: lint_result}),
        )

        plain_code = cli.main(["lint", str(root)])
        plain = capsys.readouterr()

        assert plain_code == 1
        assert "\x1b[" not in plain.out
        assert "\x1b[" not in plain.err

        colored_code = cli.main(["lint", str(root), "--color"])
        colored = capsys.readouterr()

        assert colored_code == 1
        assert "\x1b[" in colored.out
        assert "\x1b[" in colored.err
        assert _strip_ansi(colored.out) == plain.out
        assert _strip_ansi(colored.err) == plain.err
        assert "RAW-OUTPUT-LINE" in colored.out.splitlines()
        assert "second raw line" in colored.out.splitlines()
        assert "RAW-ERROR-LINE" in colored.err.splitlines()

    def test_color_enabled_does_not_modify_embedded_ansi_in_raw_tool_output(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.delenv("NO_COLOR", raising=False)
        root = project.resolve()
        raw_stdout = "tool output \x1b[31mred\x1b[0m\n"
        raw_stderr = "tool error \x1b[33myellow\x1b[0m\n"
        lint_result = ToolResult(
            tool=ToolName.LINT,
            executable="ruff.exe",
            argv=("ruff.exe", "check", str(root)),
            cwd=root,
            status=ToolStatus.FAILED,
            exit_code=1,
            stdout=raw_stdout,
            stderr=raw_stderr,
            duration_ms=4,
        )
        _install_fake(
            monkeypatch,
            FakeToolRunner(results={ToolName.LINT: lint_result}),
        )

        exit_code = cli.main(["lint", str(root), "--color"])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert raw_stdout in captured.out
        assert raw_stderr in captured.err
        assert raw_stdout.rstrip("\n") in captured.out.splitlines()
        assert raw_stderr.rstrip("\n") in captured.err.splitlines()

    def test_json_with_color_and_diagnostics_contains_no_ansi(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.delenv("NO_COLOR", raising=False)
        root = project.resolve()
        _install_fake(
            monkeypatch,
            FakeToolRunner({ToolName.LINT: ToolStatus.MISSING_TOOL}),
        )

        exit_code = cli.main(["lint", str(root), "--json", "--color"])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert captured.err == ""
        data = _parse_validation_json(captured.out)
        _assert_validation_shape(data)
        assert "\x1b" not in captured.out
        assert "Validation diagnostics:" not in captured.out
        assert data["results"][0]["status"] == "missing_tool"


class TestBackwardCompatibility:
    def test_legacy_check_without_tools_uses_optimization_analysis(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        source = root / "sample.py"
        source.write_text(LOOP_SOURCE, encoding="utf-8")
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(["check", str(source)])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "SAFE & VERIFIED" in captured.out
        assert "loop_to_comprehension" in captured.out
        assert fake.calls == []

    def test_legacy_check_json_remains_optimization_json(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        source = root / "sample.py"
        source.write_text(LOOP_SOURCE, encoding="utf-8")
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(["check", str(source), "--json"])

        captured = capsys.readouterr()
        assert exit_code == 0
        data = json.loads(captured.out)
        assert isinstance(data, dict)
        assert data["file_path"] == str(source)
        assert data["has_changes"] is True
        assert data["summary"]["safe_verified_count"] == 1
        assert data["proposals"][0]["rule_id"] == "loop_to_comprehension"
        assert "schema_version" not in data
        assert "mode" not in data
        assert "selected_tools" not in data
        assert "results" not in data
        assert fake.calls == []

    @pytest.mark.parametrize(
        "argv_template",
        [
            ["lint", "{root}", "--json"],
            ["check", "{root}", "--tools", "lint", "--json"],
        ],
    )
    def test_validation_json_never_invokes_optimization_analysis(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
        argv_template: list[str],
    ) -> None:
        root = project.resolve()

        def fail_if_called(*_args: object, **_kwargs: object) -> object:
            raise AssertionError("optimization analysis must not run")

        monkeypatch.setattr(cli, "discover_python_path", fail_if_called)
        monkeypatch.setattr(cli, "CodeTransformer", fail_if_called)
        monkeypatch.setattr(cli, "_build_policy", fail_if_called)
        fake = _install_fake(monkeypatch, FakeToolRunner())
        argv = [part.replace("{root}", str(root)) for part in argv_template]

        exit_code = cli.main(argv)

        captured = capsys.readouterr()
        assert exit_code == 0
        data = _parse_validation_json(captured.out)
        assert data["mode"] == "validation"
        assert [call[0] for call in fake.calls] == [ToolName.LINT]


class TestValidationRestrictions:
    @pytest.mark.parametrize(
        "argv_template",
        [
            [
                "check",
                "{root}",
                "--tools",
                "lint",
                "--enable-rule",
                "identity_compare",
            ],
            ["check", "{root}", "--tools", "lint", "--no-blocked"],
            ["check", "{root}", "--tools", "lint", "--no-diff"],
            ["--no-blocked", "check", "{root}", "--tools", "lint"],
            ["--no-diff", "check", "{root}", "--tools", "lint"],
            [
                "--enable-rule",
                "identity_compare",
                "check",
                "{root}",
                "--tools",
                "lint",
            ],
            ["--no-blocked", "lint", "{root}"],
            ["--enable-rule", "identity_compare", "lint", "{root}"],
            ["lint", "{root}", "--no-blocked"],
            ["lint", "{root}", "--no-diff"],
            ["lint", "{root}", "--enable-rule", "identity_compare"],
        ],
    )
    def test_optimization_only_flags_rejected_in_validation_mode(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
        argv_template: list[str],
    ) -> None:
        root = project.resolve()

        def fail_if_called(*_args: object, **_kwargs: object) -> object:
            raise AssertionError("validation engine must not run")

        monkeypatch.setattr(cli, "run_validation", fail_if_called)
        fake = _install_fake(monkeypatch, FakeToolRunner())
        argv = [part.replace("{root}", str(root)) for part in argv_template]

        exit_code = cli.main(argv)

        captured = capsys.readouterr()
        assert exit_code == 2
        assert "not supported in validation mode" in captured.err
        assert captured.out == ""
        assert fake.calls == []

    @pytest.mark.parametrize(
        "argv",
        [
            ["tree", "--tools", "lint"],
            ["scan", "--tools", "lint"],
            ["review", "sample.py", "--tools", "lint"],
            ["diff", "sample.py", "--tools", "lint"],
            ["apply", "--tools", "lint"],
            ["rules", "--tools", "lint"],
            ["interactive", "--tools", "lint"],
            ["lint", "sample.py", "--tools", "lint"],
            ["typecheck", "sample.py", "--tools", "lint"],
            ["tester", "sample.py", "--tools", "lint"],
        ],
    )
    def test_tools_is_rejected_on_unrelated_commands(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        argv: list[str],
    ) -> None:
        def fail_if_called(*_args: object, **_kwargs: object) -> object:
            raise AssertionError("no command may execute")

        monkeypatch.setattr(cli, "run_validation", fail_if_called)
        fake = _install_fake(monkeypatch, FakeToolRunner())

        with pytest.raises(SystemExit) as exc_info:
            cli.main(argv)

        captured = capsys.readouterr()
        assert exc_info.value.code == 2
        assert "unrecognized arguments" in captured.err
        assert "--tools" in captured.err
        assert fake.calls == []

    def test_invalid_tool_selection_uses_engine_usage_exit_code(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(["check", str(root), "--tools", "ruff"])

        captured = capsys.readouterr()
        assert exit_code == 2
        assert "Invalid tool selection" in captured.err
        assert "Unknown validation tool 'ruff'" in captured.err
        assert fake.calls == []

    def test_empty_tool_selection_uses_engine_usage_exit_code(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(["check", str(root), "--tools", ""])

        captured = capsys.readouterr()
        assert exit_code == 2
        assert "Invalid tool selection" in captured.err
        assert fake.calls == []

    def test_duplicate_and_whitespace_tools_normalize_once(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(
            ["check", str(root), "--tools", " lint , typecheck , lint "]
        )

        captured = capsys.readouterr()
        assert exit_code == 0
        assert [call[0] for call in fake.calls] == [
            ToolName.LINT,
            ToolName.TYPECHECK,
        ]
        assert "lint: passed" in captured.out
        assert "typecheck: passed" in captured.out

    @pytest.mark.parametrize(
        ("argv_template", "expected"),
        [
            (["--color", "lint", "{root}"], ToolName.LINT),
            (
                ["check", "{root}", "--tools", "lint", "--color"],
                ToolName.LINT,
            ),
            (["lint", "{root}", "--color"], ToolName.LINT),
            (["typecheck", "{root}", "--color"], ToolName.TYPECHECK),
            (["tester", "{root}", "--color"], ToolName.TESTER),
        ],
    )
    def test_color_is_accepted_in_validation_mode(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
        argv_template: list[str],
        expected: ToolName,
    ) -> None:
        monkeypatch.delenv("NO_COLOR", raising=False)
        root = project.resolve()
        fake = _install_fake(monkeypatch, FakeToolRunner())
        argv = [part.replace("{root}", str(root)) for part in argv_template]

        exit_code = cli.main(argv)

        captured = capsys.readouterr()
        plain = _strip_ansi(captured.out)
        assert exit_code == 0
        assert [call[0] for call in fake.calls] == [expected]
        assert "\x1b[" in captured.out
        assert "\x1b[" not in captured.err
        assert f"Selected tools: {expected.value}" in plain
        assert f"{expected.value}: passed" in plain
        assert f"{expected.value} stdout" in captured.out.splitlines()


class TestValidationTargetsAndExitCodes:
    @pytest.mark.parametrize("target_kind", ["directory", "file"])
    def test_directory_and_python_file_targets(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        target_kind: str,
    ) -> None:
        root = project.resolve()
        target = root if target_kind == "directory" else (root / "app.py").resolve()
        expected_cwd = root if target_kind == "directory" else target.parent
        fake = _install_fake(monkeypatch, FakeToolRunner())

        exit_code = cli.main(["lint", str(target)])

        assert exit_code == 0
        assert len(fake.calls) == 1
        tool, recorded_target, recorded_cwd, _use_config = fake.calls[0]
        assert tool is ToolName.LINT
        assert recorded_target == target
        assert recorded_cwd == expected_cwd

    @pytest.mark.parametrize(
        "argv_template",
        [
            ["lint", "{target}"],
            ["check", "{target}", "--tools", "lint"],
        ],
    )
    def test_non_python_file_is_rejected_without_tool_execution(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
        argv_template: list[str],
    ) -> None:
        root = project.resolve()
        text_file = root / "README.txt"
        text_file.write_text("not python\n", encoding="utf-8")
        fake = _install_fake(monkeypatch, FakeToolRunner())
        argv = [part.replace("{target}", str(text_file)) for part in argv_template]

        exit_code = cli.main(argv)

        captured = capsys.readouterr()
        assert exit_code == 1
        assert "Python (.py) file" in captured.err
        assert fake.calls == []

    def test_failing_tool_propagates_exit_code_one_and_continues(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(
            monkeypatch,
            FakeToolRunner({ToolName.LINT: ToolStatus.FAILED}),
        )

        exit_code = cli.main(
            ["check", str(root), "--tools", "lint,typecheck"]
        )

        captured = capsys.readouterr()
        assert exit_code == 1
        assert [call[0] for call in fake.calls] == [
            ToolName.LINT,
            ToolName.TYPECHECK,
        ]
        assert "lint: failed" in captured.out
        assert "typecheck: passed" in captured.out

    def test_missing_tool_propagates_exit_code_one(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(
            monkeypatch,
            FakeToolRunner({ToolName.TYPECHECK: ToolStatus.MISSING_TOOL}),
        )

        exit_code = cli.main(["typecheck", str(root)])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert len(fake.calls) == 1
        assert "typecheck: missing_tool" in captured.out

    def test_keyboard_interrupt_propagates_exit_code_130(
        self,
        monkeypatch: pytest.MonkeyPatch,
        project: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = project.resolve()
        fake = _install_fake(
            monkeypatch,
            FakeToolRunner(raises={ToolName.LINT: KeyboardInterrupt()}),
        )
        exit_code = cli.main(
            ["check", str(root), "--tools", "lint,typecheck"]
        )

        captured = capsys.readouterr()
        assert exit_code == 130
        assert len(fake.calls) == 1
        assert "Validation interrupted by user" in captured.err

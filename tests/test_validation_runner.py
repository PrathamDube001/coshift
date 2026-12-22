"""Tests for the shared validation subprocess runner."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, cast

import pytest

from coshift.validation import runner
from coshift.validation.models import ProcessResult, ToolName, ToolStatus


def _write_script(path: Path, source: str) -> Path:
    path.write_text(source, encoding="utf-8")
    return path


class TestRunProcess:
    def test_captures_stdout_stderr_and_zero_exit(self, tmp_path: Path) -> None:
        script = _write_script(
            tmp_path / "emit.py",
            (
                "import sys\n"
                "sys.stdout.write('hello stdout\\n')\n"
                "sys.stderr.write('hello stderr\\n')\n"
            ),
        )

        result = runner.run_process(
            [sys.executable, str(script)], cwd=tmp_path, timeout_seconds=10
        )

        assert result.returncode == 0
        assert result.stdout == "hello stdout\n"
        assert result.stderr == "hello stderr\n"
        assert result.duration_ms >= 0
        assert result.timed_out is False
        assert result.error is None

    def test_returns_nonzero_exit_code_and_captures_output(self, tmp_path: Path) -> None:
        script = _write_script(
            tmp_path / "fail.py",
            (
                "import sys\n"
                "sys.stdout.write('out\\n')\n"
                "sys.stderr.write('err\\n')\n"
                "raise SystemExit(3)\n"
            ),
        )

        result = runner.run_process(
            [sys.executable, str(script)], cwd=tmp_path, timeout_seconds=10
        )

        assert result.returncode == 3
        assert result.stdout == "out\n"
        assert result.stderr == "err\n"
        assert result.timed_out is False
        assert result.error is None

    def test_handles_missing_executable(self, tmp_path: Path) -> None:
        result = runner.run_process(
            ["coshift-validation-definitely-missing-executable"],
            cwd=tmp_path,
            timeout_seconds=10,
        )

        assert result.returncode is None
        assert result.stdout == ""
        assert result.stderr == ""
        assert result.timed_out is False
        assert result.error is not None
        assert "FileNotFoundError" in result.error

    def test_handles_invalid_working_directory(self, tmp_path: Path) -> None:
        missing_dir = tmp_path / "does-not-exist"

        result = runner.run_process(
            [sys.executable, "-c", "pass"],
            cwd=missing_dir,
            timeout_seconds=10,
        )

        assert result.returncode is None
        assert result.error is not None

    def test_rejects_empty_and_nul_arguments(self, tmp_path: Path) -> None:
        empty = runner.run_process([], cwd=tmp_path, timeout_seconds=10)
        nul = runner.run_process(
            [sys.executable, "bad\x00arg"], cwd=tmp_path, timeout_seconds=10
        )

        assert empty.error is not None
        assert empty.returncode is None
        assert nul.error is not None
        assert nul.returncode is None

    @pytest.mark.parametrize("argv", ["python", b"python", bytearray(b"python")])
    def test_rejects_bare_string_or_bytes_argv(
        self, tmp_path: Path, argv: str | bytes | bytearray
    ) -> None:
        result = runner.run_process(
            argv,  # type: ignore[arg-type]
            cwd=tmp_path,
            timeout_seconds=10,
        )

        assert result.error is not None
        assert "sequence of strings" in result.error
        assert result.returncode is None
        assert result.stdout == ""
        assert result.stderr == ""

    def test_rejects_non_string_argument_entry(self, tmp_path: Path) -> None:
        result = runner.run_process(
            [sys.executable, 123],  # type: ignore[list-item]
            cwd=tmp_path,
            timeout_seconds=10,
        )

        assert result.error is not None
        assert result.returncode is None

    @pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan"), True])
    def test_rejects_invalid_timeout(self, tmp_path: Path, timeout: float) -> None:
        with pytest.raises(ValueError):
            runner.run_process(
                [sys.executable, "-c", "pass"],
                cwd=tmp_path,
                timeout_seconds=timeout,
            )

    def test_timeout_kills_and_reaps_child(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        real_popen = subprocess.Popen
        created: list[subprocess.Popen[str]] = []
        ready_file = tmp_path / "sleep-ready"

        def tracking_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[str]:
            process = cast("subprocess.Popen[str]", real_popen(*args, **kwargs))
            created.append(process)
            deadline = time.monotonic() + 5.0
            try:
                while not ready_file.exists():
                    if process.poll() is not None:
                        raise AssertionError(
                            "child exited before signalling readiness"
                        )
                    if time.monotonic() >= deadline:
                        raise AssertionError(
                            "child did not signal readiness before deadline"
                        )
                    time.sleep(0.01)
            except BaseException:
                process.kill()
                process.wait(timeout=5)
                raise
            return process

        monkeypatch.setattr(runner.subprocess, "Popen", tracking_popen)
        script = _write_script(
            tmp_path / "sleep.py",
            (
                "import pathlib\n"
                "import sys\n"
                "import time\n"
                "print('started', flush=True)\n"
                "pathlib.Path(sys.argv[1]).write_text('ready', encoding='utf-8')\n"
                "time.sleep(30)\n"
            ),
        )

        result = runner.run_process(
            [sys.executable, str(script), str(ready_file)],
            cwd=tmp_path,
            timeout_seconds=0.3,
        )

        assert result.timed_out is True
        assert result.returncode is None
        assert result.error is None
        assert result.duration_ms < 10000
        assert "started" in result.stdout
        assert created
        assert created[0].poll() is not None

    def test_timeout_preserves_partial_stdout_and_stderr(self, tmp_path: Path) -> None:
        script = _write_script(
            tmp_path / "partial_then_sleep.py",
            (
                "import sys\n"
                "import time\n"
                "sys.stdout.write('partial-out\\n')\n"
                "sys.stdout.flush()\n"
                "sys.stderr.write('partial-err\\n')\n"
                "sys.stderr.flush()\n"
                "time.sleep(30)\n"
            ),
        )

        result = runner.run_process(
            [sys.executable, str(script)], cwd=tmp_path, timeout_seconds=0.5
        )

        assert result.timed_out is True
        assert result.returncode is None
        assert "partial-out" in result.stdout
        assert "partial-err" in result.stderr

    def test_keyboard_interrupt_cleans_up_child_and_propagates(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        real_popen = subprocess.Popen
        created: list[subprocess.Popen[str]] = []

        def tracking_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[str]:
            process = cast("subprocess.Popen[str]", real_popen(*args, **kwargs))
            created.append(process)
            return process

        original_communicate = real_popen.communicate
        calls = {"count": 0}

        def interrupting_communicate(
            self: subprocess.Popen[str],
            input: str | None = None,
            timeout: float | None = None,
        ) -> tuple[str, str]:
            calls["count"] += 1
            if calls["count"] == 1:
                raise KeyboardInterrupt
            return cast(
                tuple[str, str],
                original_communicate(self, input=input, timeout=timeout),
            )

        monkeypatch.setattr(real_popen, "communicate", interrupting_communicate)
        monkeypatch.setattr(runner.subprocess, "Popen", tracking_popen)

        with pytest.raises(KeyboardInterrupt):
            runner.run_process(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                cwd=tmp_path,
                timeout_seconds=30,
            )

        assert created
        assert created[0].poll() is not None
        assert calls["count"] >= 2

    def test_windows_style_paths_with_spaces_and_shell_metacharacters(
        self, tmp_path: Path
    ) -> None:
        spaced_dir = tmp_path / "project with spaces & symbols"
        spaced_dir.mkdir()
        script = _write_script(
            spaced_dir / "echo args.py",
            (
                "import os\n"
                "import sys\n"
                "print('CWD=' + os.getcwd())\n"
                "print('ARGV=' + repr(sys.argv[1:]))\n"
            ),
        )

        result = runner.run_process(
            [
                sys.executable,
                str(script),
                "file with spaces.py",
                "a&b|c;d",
                "--flag",
            ],
            cwd=spaced_dir,
            timeout_seconds=10,
        )

        assert result.returncode == 0
        assert result.error is None
        lines = result.stdout.splitlines()
        assert lines[0].startswith("CWD=")
        reported_cwd = Path(lines[0].removeprefix("CWD="))
        assert os.path.samefile(reported_cwd, spaced_dir)
        assert lines[1] == "ARGV=['file with spaces.py', 'a&b|c;d', '--flag']"

    def test_decodes_invalid_utf8_with_replacement(self, tmp_path: Path) -> None:
        script = _write_script(
            tmp_path / "invalid_utf8.py",
            (
                "import sys\n"
                "sys.stdout.buffer.write(b'ok\\xff\\xfe\\n')\n"
                "sys.stdout.buffer.flush()\n"
                "sys.stderr.buffer.write(b'err\\x80\\n')\n"
                "sys.stderr.buffer.flush()\n"
            ),
        )

        result = runner.run_process(
            [sys.executable, str(script)], cwd=tmp_path, timeout_seconds=10
        )

        assert result.returncode == 0
        assert "ok" in result.stdout
        assert "\ufffd" in result.stdout
        assert "err" in result.stderr
        assert "\ufffd" in result.stderr


class TestRunTool:
    def test_missing_tool_returns_missing_status_without_launching(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(runner, "resolve_executable", lambda _name: None)

        result = runner.run_tool(ToolName.LINT, tmp_path, cwd=tmp_path)

        assert result.status is ToolStatus.MISSING_TOOL
        assert result.passed is False
        assert result.executable is None
        assert result.argv == ("ruff", "check", str(tmp_path))
        assert result.exit_code is None
        assert result.message is not None
        assert "ruff" in result.message
        assert "does not install" in result.message

    @pytest.mark.parametrize(
        ("tool", "returncode", "expected_status"),
        [
            (ToolName.LINT, 0, ToolStatus.PASSED),
            (ToolName.LINT, 1, ToolStatus.FAILED),
            (ToolName.TYPECHECK, 0, ToolStatus.PASSED),
            (ToolName.TYPECHECK, 2, ToolStatus.FAILED),
            (ToolName.TESTER, 0, ToolStatus.PASSED),
            (ToolName.TESTER, 5, ToolStatus.NO_TESTS),
            (ToolName.TESTER, 1, ToolStatus.FAILED),
        ],
    )
    def test_maps_exit_codes_to_statuses(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        tool: ToolName,
        returncode: int,
        expected_status: ToolStatus,
    ) -> None:
        resolved = str(tmp_path / "resolved-tool.exe")
        observed: dict[str, object] = {}

        def fake_run_process(
            argv: tuple[str, ...],
            *,
            cwd: Path,
            timeout_seconds: float = 300.0,
        ) -> ProcessResult:
            observed["argv"] = argv
            observed["cwd"] = cwd
            observed["timeout_seconds"] = timeout_seconds
            return ProcessResult(
                returncode=returncode,
                stdout="out",
                stderr="err",
                duration_ms=7,
            )

        monkeypatch.setattr(runner, "resolve_executable", lambda _name: resolved)
        monkeypatch.setattr(runner, "run_process", fake_run_process)

        result = runner.run_tool(tool, tmp_path, cwd=tmp_path, timeout_seconds=45)

        assert result.status is expected_status
        assert result.passed is (expected_status is ToolStatus.PASSED)
        assert result.executable == resolved
        assert result.exit_code == returncode
        assert result.stdout == "out"
        assert result.stderr == "err"
        assert result.duration_ms == 7
        assert result.argv[0] == resolved
        assert observed["argv"] == result.argv
        assert observed["cwd"] == tmp_path
        assert observed["timeout_seconds"] == 45
        if expected_status is ToolStatus.NO_TESTS:
            assert result.message is not None
            assert "no tests" in result.message.lower()
        else:
            assert result.message is None

    def test_maps_timeout_result(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(
            runner, "resolve_executable", lambda _name: "ruff.exe"
        )
        monkeypatch.setattr(
            runner,
            "run_process",
            lambda *_args, **_kwargs: ProcessResult(
                returncode=None,
                stdout="partial",
                stderr="",
                duration_ms=10,
                timed_out=True,
            ),
        )

        result = runner.run_tool(
            ToolName.LINT, tmp_path, cwd=tmp_path, timeout_seconds=30
        )

        assert result.status is ToolStatus.TIMEOUT
        assert result.exit_code is None
        assert result.stdout == "partial"
        assert result.message is not None
        assert "30" in result.message
        assert "--timeout" in result.message

    def test_maps_launch_error_result(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(
            runner, "resolve_executable", lambda _name: "mypy.exe"
        )
        monkeypatch.setattr(
            runner,
            "run_process",
            lambda *_args, **_kwargs: ProcessResult(
                returncode=None,
                stdout="",
                stderr="",
                duration_ms=1,
                error="PermissionError: denied",
            ),
        )

        result = runner.run_tool(ToolName.TYPECHECK, tmp_path, cwd=tmp_path)

        assert result.status is ToolStatus.ERROR
        assert result.exit_code is None
        assert result.message == "PermissionError: denied"

    def test_tester_project_config_omits_target_argument(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        resolved = str(tmp_path / "pytest.exe")
        observed: list[tuple[str, ...]] = []

        def fake_run_process(
            argv: tuple[str, ...],
            *,
            cwd: Path,
            timeout_seconds: float = 300.0,
        ) -> ProcessResult:
            del cwd
            del timeout_seconds
            observed.append(argv)
            return ProcessResult(
                returncode=0,
                stdout="",
                stderr="",
                duration_ms=1,
            )

        monkeypatch.setattr(runner, "resolve_executable", lambda _name: resolved)
        monkeypatch.setattr(runner, "run_process", fake_run_process)

        result = runner.run_tool(
            ToolName.TESTER,
            tmp_path,
            cwd=tmp_path,
            pytest_use_project_config=True,
        )

        assert result.status is ToolStatus.PASSED
        assert observed == [(resolved,)]

    def test_default_timeout_is_300_seconds(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        observed: list[float] = []

        def fake_run_process(
            argv: tuple[str, ...],
            *,
            cwd: Path,
            timeout_seconds: float = 300.0,
        ) -> ProcessResult:
            del argv
            del cwd
            observed.append(timeout_seconds)
            return ProcessResult(
                returncode=0,
                stdout="",
                stderr="",
                duration_ms=1,
            )

        monkeypatch.setattr(
            runner, "resolve_executable", lambda _name: "ruff.exe"
        )
        monkeypatch.setattr(runner, "run_process", fake_run_process)

        runner.run_tool(ToolName.LINT, tmp_path, cwd=tmp_path)

        assert observed == [300.0]

    def test_run_tool_never_adds_ruff_fix_flags(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        observed: list[tuple[str, ...]] = []

        def fake_run_process(
            argv: tuple[str, ...],
            *,
            cwd: Path,
            timeout_seconds: float = 300.0,
        ) -> ProcessResult:
            del cwd
            del timeout_seconds
            observed.append(argv)
            return ProcessResult(
                returncode=0,
                stdout="",
                stderr="",
                duration_ms=1,
            )

        monkeypatch.setattr(
            runner, "resolve_executable", lambda _name: "ruff.exe"
        )
        monkeypatch.setattr(runner, "run_process", fake_run_process)

        runner.run_tool(ToolName.LINT, tmp_path, cwd=tmp_path)

        assert observed == [("ruff.exe", "check", str(tmp_path))]
        assert "--fix" not in observed[0]
        assert "--unsafe-fixes" not in observed[0]

    @pytest.mark.parametrize("raw_target", ["--fix", "--unsafe-fixes", "-target.py"])
    def test_run_tool_rejects_option_like_targets_before_launching(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        raw_target: str,
    ) -> None:
        calls = {"resolve": 0, "run": 0}

        def fake_resolve(_name: str) -> str:
            calls["resolve"] += 1
            return "ruff.exe"

        def fake_run_process(*_args: object, **_kwargs: object) -> ProcessResult:
            calls["run"] += 1
            raise AssertionError("run_process must not be called")

        monkeypatch.setattr(runner, "resolve_executable", fake_resolve)
        monkeypatch.setattr(runner, "run_process", fake_run_process)

        with pytest.raises(ValueError):
            runner.run_tool(ToolName.LINT, Path(raw_target), cwd=tmp_path)

        assert calls == {"resolve": 0, "run": 0}

    def test_run_tool_absolute_option_like_basename_stays_a_path_argument(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        observed: list[tuple[str, ...]] = []
        target = tmp_path / "--fix"

        def fake_run_process(
            argv: tuple[str, ...],
            *,
            cwd: Path,
            timeout_seconds: float = 300.0,
        ) -> ProcessResult:
            del cwd
            del timeout_seconds
            observed.append(argv)
            return ProcessResult(
                returncode=0,
                stdout="",
                stderr="",
                duration_ms=1,
            )

        monkeypatch.setattr(
            runner, "resolve_executable", lambda _name: "ruff.exe"
        )
        monkeypatch.setattr(runner, "run_process", fake_run_process)

        runner.run_tool(ToolName.LINT, target, cwd=tmp_path)

        assert observed == [("ruff.exe", "check", str(target))]
        assert all(arg not in {"--fix", "--unsafe-fixes"} for arg in observed[0])

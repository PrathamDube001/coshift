"""Shared shell-free subprocess runner for the validation subsystem.

This is the only CoShift module permitted to import ``subprocess``.  Commands
are passed as argument lists with ``shell=False``; stdout and stderr are
captured as UTF-8 with replacement for invalid bytes.

Timeout and ``KeyboardInterrupt`` cleanup terminates and reaps the direct
child process only.  Descendant processes spawned by a child are not tracked
or terminated.
"""

from __future__ import annotations

import math
import subprocess
import time
from collections.abc import Sequence
from pathlib import Path

from coshift.validation.models import (
    ProcessResult,
    ToolName,
    ToolResult,
    ToolStatus,
)
from coshift.validation.tools import (
    DEFAULT_TIMEOUT_SECONDS,
    build_tool_argv,
    get_tool_spec,
    resolve_executable,
)

_CLEANUP_TIMEOUT_SECONDS = 5.0
_PYTEST_NO_TESTS_EXIT_CODE = 5


def _elapsed_ms(started: float) -> int:
    """Return non-negative elapsed milliseconds since ``started``."""
    return max(0, int((time.monotonic() - started) * 1000))


def _validate_timeout(timeout_seconds: float) -> None:
    """Reject invalid timeout values before launching a process."""
    if isinstance(timeout_seconds, bool) or not isinstance(
        timeout_seconds, (int, float)
    ):
        raise ValueError("timeout_seconds must be a positive finite number.")
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be a positive finite number.")


def _normalize_stream(value: str | bytes | None) -> str:
    """Coerce captured stream data into a replacement-decoded string."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _close_streams(process: subprocess.Popen[str]) -> None:
    """Best-effort close of a child process's stdout/stderr pipes."""
    for stream in (process.stdout, process.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _kill_and_reap(process: subprocess.Popen[str]) -> tuple[str, str]:
    """Kill the direct child, reap it boundedly, and return captured output.

    Cleanup does not terminate descendant processes spawned by the child.
    """
    try:
        process.kill()
    except OSError:
        pass
    try:
        stdout, stderr = process.communicate(timeout=_CLEANUP_TIMEOUT_SECONDS)
        return _normalize_stream(stdout), _normalize_stream(stderr)
    except (subprocess.TimeoutExpired, OSError):
        _close_streams(process)
        try:
            process.kill()
        except OSError:
            pass
        try:
            process.wait(timeout=_CLEANUP_TIMEOUT_SECONDS)
        except (subprocess.TimeoutExpired, OSError):
            pass
        return "", ""


def _terminate_after_timeout(
    process: subprocess.Popen[str], exc: subprocess.TimeoutExpired
) -> tuple[str, str]:
    """Terminate a timed-out child and preserve any partial stream output."""
    fallback_stdout = _normalize_stream(exc.stdout)
    fallback_stderr = _normalize_stream(exc.stderr)
    stdout, stderr = _kill_and_reap(process)
    if not stdout and fallback_stdout:
        stdout = fallback_stdout
    if not stderr and fallback_stderr:
        stderr = fallback_stderr
    return stdout, stderr


def run_process(
    argv: Sequence[str],
    *,
    cwd: Path,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
) -> ProcessResult:
    """Execute one command with ``shell=False`` and capture its output.

    Raises ``ValueError`` for invalid timeout values.  Empty argument lists,
    non-string/NUL argument entries, and bare ``str``/``bytes`` inputs return
    an error ``ProcessResult`` instead of raising.  ``KeyboardInterrupt`` is
    re-raised after terminating and reaping the direct child process.
    """
    _validate_timeout(timeout_seconds)

    started = time.monotonic()
    if isinstance(argv, (str, bytes, bytearray)):
        return ProcessResult(
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=0,
            error="Command arguments must be a sequence of strings, not str or bytes.",
        )
    if not argv:
        return ProcessResult(
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=0,
            error="Command argument list must not be empty.",
        )

    args = list(argv)
    if (
        not all(isinstance(arg, str) and "\x00" not in arg for arg in args)
        or not args[0]
    ):
        return ProcessResult(
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=_elapsed_ms(started),
            error="Command arguments must be non-empty strings without NUL bytes.",
        )

    try:
        process = subprocess.Popen(
            args,
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, ValueError) as exc:
        return ProcessResult(
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=_elapsed_ms(started),
            error=f"{type(exc).__name__}: {exc}",
        )

    try:
        stdout, stderr = process.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        captured_stdout, captured_stderr = _terminate_after_timeout(process, exc)
        return ProcessResult(
            returncode=None,
            stdout=captured_stdout,
            stderr=captured_stderr,
            duration_ms=_elapsed_ms(started),
            timed_out=True,
            error=None,
        )
    except KeyboardInterrupt:
        _kill_and_reap(process)
        raise
    except OSError as exc:
        _kill_and_reap(process)
        return ProcessResult(
            returncode=None,
            stdout="",
            stderr="",
            duration_ms=_elapsed_ms(started),
            error=f"{type(exc).__name__}: {exc}",
        )

    return ProcessResult(
        returncode=process.returncode,
        stdout=_normalize_stream(stdout),
        stderr=_normalize_stream(stderr),
        duration_ms=_elapsed_ms(started),
        timed_out=False,
        error=None,
    )


def run_tool(
    tool: ToolName,
    target: Path,
    *,
    cwd: Path,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    pytest_use_project_config: bool = False,
) -> ToolResult:
    """Resolve and execute one validation tool and map its exit status."""
    _validate_timeout(timeout_seconds)
    spec = get_tool_spec(tool)

    unresolved_argv = build_tool_argv(
        tool,
        target,
        executable=spec.executable,
        pytest_use_project_config=pytest_use_project_config,
    )
    resolved_executable = resolve_executable(spec.executable)
    if resolved_executable is None:
        return ToolResult(
            tool=tool,
            executable=None,
            argv=unresolved_argv,
            cwd=cwd,
            status=ToolStatus.MISSING_TOOL,
            exit_code=None,
            stdout="",
            stderr="",
            duration_ms=0,
            message=(
                f"Required tool '{spec.executable}' was not found as a supported "
                "executable on PATH. Install it separately or add a real executable "
                "to PATH; CoShift does not install tools automatically."
            ),
        )

    argv = build_tool_argv(
        tool,
        target,
        executable=resolved_executable,
        pytest_use_project_config=pytest_use_project_config,
    )
    process = run_process(argv, cwd=cwd, timeout_seconds=timeout_seconds)

    if process.error is not None:
        return ToolResult(
            tool=tool,
            executable=resolved_executable,
            argv=argv,
            cwd=cwd,
            status=ToolStatus.ERROR,
            exit_code=None,
            stdout=process.stdout,
            stderr=process.stderr,
            duration_ms=process.duration_ms,
            message=process.error,
        )
    if process.timed_out:
        return ToolResult(
            tool=tool,
            executable=resolved_executable,
            argv=argv,
            cwd=cwd,
            status=ToolStatus.TIMEOUT,
            exit_code=None,
            stdout=process.stdout,
            stderr=process.stderr,
            duration_ms=process.duration_ms,
            message=(
                f"Tool timed out after {timeout_seconds:g} seconds. "
                "Use --timeout to adjust the limit."
            ),
        )

    exit_code = process.returncode
    if exit_code == 0:
        status = ToolStatus.PASSED
        message = None
    elif tool is ToolName.TESTER and exit_code == _PYTEST_NO_TESTS_EXIT_CODE:
        status = ToolStatus.NO_TESTS
        message = "Pytest collected no tests."
    else:
        status = ToolStatus.FAILED
        message = None

    return ToolResult(
        tool=tool,
        executable=resolved_executable,
        argv=argv,
        cwd=cwd,
        status=status,
        exit_code=exit_code,
        stdout=process.stdout,
        stderr=process.stderr,
        duration_ms=process.duration_ms,
        message=message,
    )

"""Tests for validation tool registry, parsing, and safe argv construction."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from coshift.validation import tools as tools_module
from coshift.validation.models import ToolName
from coshift.validation.tools import (
    DEFAULT_TIMEOUT_SECONDS,
    TOOL_SPECS,
    build_tool_argv,
    get_tool_spec,
    is_supported_executable,
    parse_tools,
    resolve_executable,
)


class TestToolRegistryAndParsing:
    def test_tool_mapping_matches_approved_design(self) -> None:
        assert TOOL_SPECS[ToolName.LINT].executable == "ruff"
        assert TOOL_SPECS[ToolName.TYPECHECK].executable == "mypy"
        assert TOOL_SPECS[ToolName.TESTER].executable == "pytest"
        assert DEFAULT_TIMEOUT_SECONDS == 300.0

    def test_parse_tools_accepts_comma_separated_selection(self) -> None:
        assert parse_tools("lint,typecheck,tester") == (
            ToolName.LINT,
            ToolName.TYPECHECK,
            ToolName.TESTER,
        )

    def test_parse_tools_strips_whitespace_and_deduplicates_in_order(self) -> None:
        assert parse_tools(" lint , typecheck , lint ") == (
            ToolName.LINT,
            ToolName.TYPECHECK,
        )

    @pytest.mark.parametrize(
        "raw_tools",
        [
            "",
            "   ",
            ",",
            "lint,",
            ",lint",
            "lint,,typecheck",
            "ruff",
            "LINT",
        ],
    )
    def test_parse_tools_rejects_invalid_selections(self, raw_tools: str) -> None:
        with pytest.raises(ValueError):
            parse_tools(raw_tools)

    def test_get_tool_spec_rejects_unknown_runtime_value(self) -> None:
        with pytest.raises(ValueError):
            get_tool_spec("ruff")  # type: ignore[arg-type]


class TestExecutableResolution:
    @pytest.mark.parametrize(
        ("path", "platform_name", "expected"),
        [
            (Path("ruff.exe"), "nt", True),
            (Path("RUFF.EXE"), "nt", True),
            (Path("ruff.cmd"), "nt", False),
            (Path("ruff.bat"), "nt", False),
            (Path("ruff.ps1"), "nt", False),
            (Path("ruff"), "nt", False),
            (Path("ruff.cmd"), "posix", True),
        ],
    )
    def test_executable_support_is_platform_specific(
        self, path: Path, platform_name: str, expected: bool
    ) -> None:
        assert (
            is_supported_executable(path, platform_name=platform_name) is expected
        )

    def test_resolve_executable_returns_none_when_missing(self, monkeypatch) -> None:
        monkeypatch.setattr(tools_module.shutil, "which", lambda _name: None)

        assert resolve_executable("ruff", platform_name="nt") is None

    def test_resolve_executable_accepts_real_windows_exe(self, monkeypatch) -> None:
        exe_path = r"C:\Tools\ruff.exe"
        monkeypatch.setattr(
            tools_module.shutil,
            "which",
            lambda name: exe_path if name == "ruff" else None,
        )

        assert resolve_executable("ruff", platform_name="nt") == exe_path

    @pytest.mark.parametrize("suffix", [".CMD", ".bat", ".ps1"])
    def test_resolve_executable_rejects_windows_shell_wrapper(
        self, monkeypatch, suffix: str
    ) -> None:
        def fake_which(name: str) -> str | None:
            if name == "ruff":
                return rf"C:\Tools\ruff{suffix}"
            return None

        monkeypatch.setattr(tools_module.shutil, "which", fake_which)

        assert resolve_executable("ruff", platform_name="nt") is None

    def test_resolve_executable_prefers_real_exe_over_windows_wrapper(
        self, monkeypatch
    ) -> None:
        calls: list[str] = []

        def fake_which(name: str) -> str | None:
            calls.append(name)
            mapping = {
                "ruff": r"C:\Tools\ruff.CMD",
                "ruff.exe": r"C:\Tools\ruff.exe",
            }
            return mapping.get(name)

        monkeypatch.setattr(tools_module.shutil, "which", fake_which)

        assert resolve_executable("ruff", platform_name="nt") == r"C:\Tools\ruff.exe"
        assert calls == ["ruff", "ruff.exe"]

    def test_resolve_executable_accepts_posix_lookup_result(self, monkeypatch) -> None:
        monkeypatch.setattr(
            tools_module.shutil,
            "which",
            lambda name: "/usr/bin/ruff" if name == "ruff" else None,
        )

        assert resolve_executable("ruff", platform_name="posix") == "/usr/bin/ruff"

    def test_resolve_executable_normalizes_relative_candidate_to_absolute(
        self, monkeypatch, tmp_path: Path
    ) -> None:
        platform_name = os.name
        relative_candidate = os.path.join(
            "tools", "ruff.exe" if platform_name == "nt" else "ruff"
        )
        monkeypatch.chdir(tmp_path)
        expected = os.path.abspath(relative_candidate)
        monkeypatch.setattr(
            tools_module.shutil,
            "which",
            lambda name: relative_candidate if name == "ruff" else None,
        )

        resolved = resolve_executable("ruff", platform_name=platform_name)

        assert resolved is not None
        assert Path(resolved).is_absolute()
        assert resolved == expected

        other_directory = tmp_path / "other"
        other_directory.mkdir()
        monkeypatch.chdir(other_directory)
        expected_after_chdir = os.path.abspath(relative_candidate)
        assert expected_after_chdir != expected
        assert resolved == expected
        assert Path(resolved).is_absolute()

    def test_resolve_executable_normalizes_relative_wrapper_fallback(
        self, monkeypatch, tmp_path: Path
    ) -> None:
        relative_wrapper = os.path.join("tools", "ruff.CMD")
        relative_exe = os.path.join("tools", "ruff.exe")
        monkeypatch.chdir(tmp_path)

        def fake_which(name: str) -> str | None:
            mapping = {"ruff": relative_wrapper, "ruff.exe": relative_exe}
            return mapping.get(name)

        monkeypatch.setattr(tools_module.shutil, "which", fake_which)

        resolved = resolve_executable("ruff", platform_name="nt")

        assert resolved is not None
        assert Path(resolved).is_absolute()
        assert resolved == os.path.abspath(relative_exe)

    @pytest.mark.parametrize("name", ["", "   ", "ruff\x00"])
    def test_resolve_executable_rejects_empty_or_nul_names(
        self, name: str, monkeypatch
    ) -> None:
        def fail_which(_name: str) -> str | None:
            raise AssertionError("which must not be called for invalid names")

        monkeypatch.setattr(tools_module.shutil, "which", fail_which)

        assert resolve_executable(name, platform_name="posix") is None


class TestSafeArgvConstruction:
    def test_lint_uses_ruff_check_and_never_fix(self, tmp_path: Path) -> None:
        target = tmp_path / "project with spaces"
        argv = build_tool_argv(
            ToolName.LINT,
            target,
            executable=r"C:\Program Files\ruff.exe",
        )

        assert argv == (
            r"C:\Program Files\ruff.exe",
            "check",
            str(target),
        )
        assert "--fix" not in argv
        assert "--unsafe-fixes" not in argv

    def test_typecheck_and_tester_pass_target_as_single_argument(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "target with spaces & symbols"

        assert build_tool_argv(
            ToolName.TYPECHECK, target, executable="mypy"
        ) == ("mypy", str(target))
        assert build_tool_argv(
            ToolName.TESTER, target, executable="pytest"
        ) == ("pytest", str(target))

    def test_tester_can_omit_target_to_preserve_project_testpaths(
        self, tmp_path: Path
    ) -> None:
        argv = build_tool_argv(
            ToolName.TESTER,
            tmp_path,
            executable="pytest",
            pytest_use_project_config=True,
        )

        assert argv == ("pytest",)

    def test_project_config_flag_is_invalid_for_non_tester_tools(
        self, tmp_path: Path
    ) -> None:
        with pytest.raises(ValueError):
            build_tool_argv(
                ToolName.LINT,
                tmp_path,
                executable="ruff",
                pytest_use_project_config=True,
            )

    @pytest.mark.parametrize("executable", ["", "bad\x00exe"])
    def test_build_argv_rejects_invalid_executable(
        self, tmp_path: Path, executable: str
    ) -> None:
        with pytest.raises(ValueError):
            build_tool_argv(ToolName.LINT, tmp_path, executable=executable)

    def test_build_argv_rejects_nul_target(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError):
            build_tool_argv(
                ToolName.TYPECHECK,
                Path(str(tmp_path) + "\x00target"),
                executable="mypy",
            )

    @pytest.mark.parametrize("tool", list(ToolName))
    @pytest.mark.parametrize(
        "raw_target",
        [
            "-target.py",
            "--fix",
            "--unsafe-fixes",
            "project",
            "./--fix",
        ],
    )
    def test_build_argv_rejects_relative_and_option_like_targets(
        self, tool: ToolName, raw_target: str
    ) -> None:
        with pytest.raises(ValueError):
            build_tool_argv(tool, Path(raw_target), executable="tool.exe")

    def test_build_argv_rejects_dotdot_target_components(
        self, tmp_path: Path
    ) -> None:
        target = Path(str(tmp_path)) / ".." / "outside"

        with pytest.raises(ValueError):
            build_tool_argv(ToolName.LINT, target, executable="ruff.exe")

    def test_absolute_option_like_basename_is_not_a_tool_option(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "--fix"

        argv = build_tool_argv(ToolName.LINT, target, executable="ruff.exe")

        assert argv == ("ruff.exe", "check", str(target))
        assert argv[2].startswith(str(tmp_path))
        assert all(arg not in {"--fix", "--unsafe-fixes"} for arg in argv)

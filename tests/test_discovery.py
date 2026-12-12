"""Tests for safe, deterministic project discovery.

The junction regression test uses a real Windows junction when the host allows
creating one.  Symlink tests skip with a clear reason when link creation is not
permitted; they never substitute a plain directory for a link.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from coshift.cli import cmd_apply
from coshift.discovery import (
    DEFAULT_EXCLUDED_DIRECTORY_NAMES,
    DiscoveryIssueKind,
    ExclusionPolicy,
    discover_python_files,
    discover_python_path,
)


def _make_project(root: Path) -> None:
    """Create a small tree with root, nested, and non-Python files."""
    root.mkdir()
    (root / "root.py").write_text("x = 1\n", encoding="utf-8")
    package = root / "package"
    package.mkdir()
    (package / "module.py").write_text("y = 2\n", encoding="utf-8")
    nested = package / "nested"
    nested.mkdir()
    (nested / "deep.py").write_text("z = 3\n", encoding="utf-8")
    (root / "notes.txt").write_text("not Python\n", encoding="utf-8")


def _try_symlink(link: Path, target: Path, *, directory: bool) -> None:
    """Create a real symlink or skip when the host does not permit it."""
    try:
        link.symlink_to(target, target_is_directory=directory)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlink creation is not permitted on this host: {exc}")


def _try_junction(link: Path, target: Path) -> None:
    """Create a real Windows junction or skip when it is unavailable."""
    if os.name != "nt":
        pytest.skip("Windows junction test is only applicable on Windows")
    completed = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        pytest.skip(f"Windows junction creation is unavailable: {detail}")
    if not link.exists():
        pytest.skip("Windows junction creation did not produce a junction")


def _remove_junction(path: Path) -> None:
    """Remove a junction link without traversing its target."""
    try:
        path.rmdir()
    except OSError:
        pass


class _FakeDirEntry:
    """Small DirEntry stand-in for controlled traversal tests."""

    def __init__(self, path: Path, fake_stat: Any) -> None:
        self.path = str(path)
        self.name = path.name
        self._fake_stat = fake_stat

    def stat(self, *, follow_symlinks: bool = True) -> Any:
        del follow_symlinks
        return self._fake_stat


class _FakeScandir:
    """Context manager returned by the fake ``os.scandir`` function."""

    def __init__(self, entries: list[_FakeDirEntry]) -> None:
        self._entries = entries

    def __enter__(self) -> list[_FakeDirEntry]:
        return self._entries

    def __exit__(self, *args: object) -> None:
        del args


class TestBasicDiscovery:
    def test_finds_root_nested_and_non_python(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        _make_project(root)

        result = discover_python_files(root)

        assert result.ok is True
        assert result.complete is True
        assert set(result.files) == {
            root / "root.py",
            root / "package" / "module.py",
            root / "package" / "nested" / "deep.py",
        }
        assert root / "notes.txt" not in result.files

    def test_empty_project_is_successful(self, tmp_path: Path) -> None:
        root = tmp_path / "empty"
        root.mkdir()

        result = discover_python_files(root)

        assert result.files == []
        assert result.errors == []
        assert result.skipped == []
        assert result.ok is True

    def test_ordering_is_deterministic(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        _make_project(root)

        first = discover_python_files(root)
        second = discover_python_files(root)

        assert [str(path) for path in first.files] == [
            str(path) for path in second.files
        ]
        assert first.files == sorted(first.files, key=str)

    def test_python_extension_matches_filesystem_case_rules(self, tmp_path: Path) -> None:
        if os.name != "nt":
            pytest.skip("Windows case-insensitive extension matching is Windows-only")
        root = tmp_path / "project"
        root.mkdir()
        upper = root / "upper.PY"
        upper.write_text("upper = True\n", encoding="utf-8")

        result = discover_python_files(root)

        assert result.files == [upper]

    def test_relative_display_paths(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        _make_project(root)

        result = discover_python_files(root)

        assert set(result.relative_files) == {
            "root.py",
            str(Path("package") / "module.py"),
            str(Path("package") / "nested" / "deep.py"),
        }

    def test_default_root_is_cwd_and_does_not_climb(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        project = tmp_path / "project"
        _make_project(project)
        child = project / "only_child"
        child.mkdir()
        (child / "local.py").write_text("local = True\n", encoding="utf-8")
        monkeypatch.chdir(child)

        result = discover_python_files()

        assert result.files == [child / "local.py"]
        assert project / "root.py" not in result.files

    def test_relative_root_is_respected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "project"
        _make_project(root)
        monkeypatch.chdir(tmp_path)

        result = discover_python_files("project")

        assert root / "root.py" in result.files
        assert result.root == root.resolve()

    def test_explicit_root_outside_cwd_is_respected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cwd_project = tmp_path / "cwd_project"
        cwd_project.mkdir()
        (cwd_project / "inside.py").write_text("inside = True\n", encoding="utf-8")
        outside = tmp_path / "outside_project"
        outside.mkdir()
        (outside / "outside.py").write_text("outside = True\n", encoding="utf-8")
        monkeypatch.chdir(cwd_project)

        result = discover_python_files(outside)

        assert result.files == [outside / "outside.py"]
        assert cwd_project / "inside.py" not in result.files

    def test_parent_directory_components_are_normalized(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        _make_project(root)

        result = discover_python_files(root / ".." / "project")

        assert result.root == root.resolve()
        assert root / "root.py" in result.files

    def test_nonexistent_root_is_an_error_not_an_empty_project(self, tmp_path: Path) -> None:
        result = discover_python_files(tmp_path / "missing")

        assert result.files == []
        assert result.ok is False
        assert len(result.errors) == 1
        assert result.errors[0].kind == DiscoveryIssueKind.INVALID_ROOT

    def test_regular_file_root_is_invalid(self, tmp_path: Path) -> None:
        source = tmp_path / "sample.py"
        source.write_text("x = 1\n", encoding="utf-8")

        result = discover_python_files(source)

        assert result.files == []
        assert result.ok is False
        assert result.errors[0].kind == DiscoveryIssueKind.INVALID_ROOT

    def test_symlink_root_is_rejected(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        _make_project(root)
        link = tmp_path / "project_link"
        _try_symlink(link, root, directory=True)

        result = discover_python_files(link)

        assert result.files == []
        assert result.errors
        reason = result.errors[0].reason.lower()
        assert "symlink" in reason or "reparse" in reason

    def test_junction_root_is_rejected(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        _make_project(root)
        junction = tmp_path / "project_junction"
        _try_junction(junction, root)

        try:
            result = discover_python_files(junction)
        finally:
            _remove_junction(junction)

        assert result.files == []
        assert result.errors


class TestExclusions:
    def test_default_excluded_directories_are_not_traversed(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        root.mkdir()
        for name in DEFAULT_EXCLUDED_DIRECTORY_NAMES:
            excluded = root / name
            excluded.mkdir()
            (excluded / "ignored.py").write_text("ignored = True\n", encoding="utf-8")
        source = root / "src"
        source.mkdir()
        (source / "keep.py").write_text("keep = True\n", encoding="utf-8")

        result = discover_python_files(root)

        assert result.files == [source / "keep.py"]
        assert {issue.path.name for issue in result.excluded} == set(
            DEFAULT_EXCLUDED_DIRECTORY_NAMES
        )
        assert all(issue.kind == DiscoveryIssueKind.EXCLUDED for issue in result.excluded)

    @pytest.mark.parametrize("backup_directory_name", [".kimiko", ".coshift"])
    def test_backup_directories_are_not_discovered(
        self, tmp_path: Path, backup_directory_name: str
    ) -> None:
        root = tmp_path / "project"
        backups = root / backup_directory_name / "backups" / "src"
        backups.mkdir(parents=True)
        (backups / "models.py.bak").write_text(
            "backup = True\n", encoding="utf-8"
        )
        (backups / "leak.py").write_text("leak = True\n", encoding="utf-8")
        source = root / "src"
        source.mkdir()
        (source / "models.py").write_text("keep = True\n", encoding="utf-8")

        result = discover_python_files(root)

        assert result.files == [source / "models.py"]
        assert any(
            issue.path == root / backup_directory_name for issue in result.excluded
        )

    def test_exclusion_matches_directory_names_not_path_substrings(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        root.mkdir()
        for name in ("build_tools", "builder", "distribution", "src"):
            directory = root / name
            directory.mkdir()
            (directory / "keep.py").write_text("keep = True\n", encoding="utf-8")
        actual_build = root / "src" / "build"
        actual_build.mkdir()
        (actual_build / "ignored.py").write_text(
            "ignored = True\n", encoding="utf-8"
        )

        result = discover_python_files(root)

        assert result.files == [
            root / "build_tools" / "keep.py",
            root / "builder" / "keep.py",
            root / "distribution" / "keep.py",
            root / "src" / "keep.py",
        ]
        assert [issue.path for issue in result.excluded] == [actual_build]

    def test_explicit_exclusion_policy_can_be_supplied(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        generated = root / "generated"
        generated.mkdir(parents=True)
        (generated / "ignored.py").write_text("ignored = True\n", encoding="utf-8")
        build = root / "build"
        build.mkdir()
        (build / "keep.py").write_text("keep = True\n", encoding="utf-8")

        result = discover_python_files(
            root,
            exclusions=ExclusionPolicy(directory_names=frozenset({"generated"})),
        )

        assert result.files == [build / "keep.py"]
        assert [issue.path for issue in result.excluded] == [generated]


class TestFilesystemSafety:
    def test_file_symlink_is_not_included(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        root.mkdir()
        outside = tmp_path / "outside.py"
        outside.write_text("outside = True\n", encoding="utf-8")
        link = root / "link.py"
        _try_symlink(link, outside, directory=False)

        result = discover_python_files(root)

        assert result.files == []
        assert outside not in result.files
        assert any(issue.path == link for issue in result.skipped)
        assert all(issue.kind == DiscoveryIssueKind.UNSAFE for issue in result.skipped)

    def test_directory_symlink_is_not_traversed(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        root.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        escaped = outside / "escaped.py"
        escaped.write_text("escaped = True\n", encoding="utf-8")
        link = root / "linked"
        _try_symlink(link, outside, directory=True)

        result = discover_python_files(root)

        assert result.files == []
        assert escaped not in result.files
        assert any(issue.path == link for issue in result.skipped)

    def test_junction_does_not_escape_project_root(self, tmp_path: Path) -> None:
        project = tmp_path / "project"
        project.mkdir()
        (project / "safe.py").write_text("safe = True\n", encoding="utf-8")
        outside = tmp_path / "outside"
        outside.mkdir()
        escaped = outside / "escaped.py"
        escaped.write_text("escaped = True\n", encoding="utf-8")
        junction = project / "junction"
        _try_junction(junction, outside)

        try:
            result = discover_python_files(project)
        finally:
            _remove_junction(junction)

        assert result.files == [project / "safe.py"]
        assert escaped not in result.files
        assert any(issue.path == junction for issue in result.skipped)
        assert any("junction" in issue.reason.lower() for issue in result.skipped)

    def test_unknown_reparse_point_fails_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        mystery = root / "mystery"
        fake_stat = SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o755,
            st_file_attributes=0x400,
            st_reparse_tag=0xFFFFFFFF,
        )
        entry = _FakeDirEntry(mystery, fake_stat)

        def fake_scandir(path: Any) -> Any:
            del path
            return _FakeScandir([entry])

        monkeypatch.setattr("coshift.discovery.os.scandir", fake_scandir)

        result = discover_python_files(root)

        assert result.files == []
        assert result.skipped
        assert result.skipped[0].kind == DiscoveryIssueKind.UNSAFE
        assert "reparse" in result.skipped[0].reason.lower()

    def test_non_regular_object_is_skipped(self, tmp_path: Path) -> None:
        if not hasattr(os, "mkfifo"):
            pytest.skip("FIFO creation is not available on this platform")
        root = tmp_path / "project"
        root.mkdir()
        fifo = root / "pipe"
        os.mkfifo(fifo)

        result = discover_python_files(root)

        assert result.files == []
        assert any(issue.path == fifo for issue in result.skipped)

    def test_discovery_does_not_modify_source_files(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        _make_project(root)
        before = {path: path.read_bytes() for path in root.rglob("*.py")}

        discover_python_files(root)

        after = {path: path.read_bytes() for path in root.rglob("*.py")}
        assert after == before


class TestErrorReporting:
    def test_permission_denied_directory_is_reported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        good = root / "good.py"
        good.write_text("good = True\n", encoding="utf-8")
        denied = root / "denied"
        denied.mkdir()
        (denied / "secret.py").write_text("secret = True\n", encoding="utf-8")
        real_scandir = os.scandir

        def fake_scandir(path: Any) -> Any:
            if Path(path) == denied:
                raise PermissionError(13, "permission denied", str(path))
            return real_scandir(path)

        monkeypatch.setattr("coshift.discovery.os.scandir", fake_scandir)

        result = discover_python_files(root)

        assert result.files == [good]
        assert result.ok is False
        assert any(
            issue.path == denied and issue.kind == DiscoveryIssueKind.INACCESSIBLE
            for issue in result.errors
        )
        assert any("permission" in issue.reason.lower() for issue in result.errors)

    def test_unexpected_traversal_error_is_reported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        broken = root / "broken"
        broken.mkdir()
        real_scandir = os.scandir

        def fake_scandir(path: Any) -> Any:
            if Path(path) == broken:
                raise OSError("simulated traversal failure")
            return real_scandir(path)

        monkeypatch.setattr("coshift.discovery.os.scandir", fake_scandir)

        result = discover_python_files(root)

        assert result.errors
        assert result.errors[0].kind == DiscoveryIssueKind.UNEXPECTED
        assert "simulated traversal failure" in result.errors[0].reason

    def test_entry_disappearing_during_traversal_is_reported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        vanished = root / "vanished.py"

        class VanishingEntry(_FakeDirEntry):
            def stat(self, *, follow_symlinks: bool = True) -> Any:
                del follow_symlinks
                raise FileNotFoundError(2, "file disappeared", str(vanished))

        entry = VanishingEntry(vanished, None)

        def fake_scandir(path: Any) -> Any:
            del path
            return _FakeScandir([entry])

        monkeypatch.setattr("coshift.discovery.os.scandir", fake_scandir)

        result = discover_python_files(root)

        assert result.files == []
        assert result.errors
        assert result.errors[0].kind == DiscoveryIssueKind.INACCESSIBLE
        assert "disappeared" in result.errors[0].reason


class TestDiscoveryPath:
    def test_regular_python_file_is_returned(self, tmp_path: Path) -> None:
        source = tmp_path / "sample.py"
        source.write_text("x = 1\n", encoding="utf-8")

        result = discover_python_path(source)

        assert result.files == [source]
        assert result.root == tmp_path.resolve()
        assert result.ok is True

    def test_non_python_file_is_not_returned(self, tmp_path: Path) -> None:
        source = tmp_path / "sample.txt"
        source.write_text("x = 1\n", encoding="utf-8")

        result = discover_python_path(source)

        assert result.files == []
        assert result.errors == []

    def test_file_symlink_is_rejected_by_path_discovery(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside.py"
        outside.write_text("outside = True\n", encoding="utf-8")
        link = tmp_path / "link.py"
        _try_symlink(link, outside, directory=False)

        result = discover_python_path(link)

        assert result.files == []
        assert result.errors

    def test_directory_is_delegated_to_safe_discovery(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        _make_project(root)

        result = discover_python_path(root)

        assert root / "root.py" in result.files
        assert result.root == root.resolve()


class TestCLIIntegration:
    def test_cli_does_not_report_junction_escape(self, tmp_path: Path) -> None:
        project = tmp_path / "project"
        project.mkdir()
        (project / "safe.py").write_text("safe = True\n", encoding="utf-8")
        outside = tmp_path / "outside"
        outside.mkdir()
        escaped = outside / "escaped.py"
        escaped.write_text("escaped = True\n", encoding="utf-8")
        junction = project / "junction"
        _try_junction(junction, outside)

        try:
            completed = subprocess.run(
                [sys.executable, "-m", "coshift", "check", str(project), "--json"],
                capture_output=True,
                text=True,
                cwd=str(Path(__file__).resolve().parents[1]),
                check=False,
            )
        finally:
            _remove_junction(junction)

        assert "escaped.py" not in completed.stdout
        assert "safe.py" in completed.stdout
        assert completed.returncode != 0
        assert "junction" in completed.stderr.lower()

        reports = json.loads(completed.stdout)
        assert isinstance(reports, list)
        skipped = [
            report
            for report in reports
            if report.get("error_type") == "unsafe_path_skipped"
        ]
        assert len(skipped) == 1
        assert Path(skipped[0]["file_path"]) == junction
        assert "junction" in skipped[0]["error"].lower()
        assert any(
            report.get("file_path", "").endswith("safe.py")
            and "error_type" not in report
            for report in reports
        )

    def test_cli_json_success_output_remains_compatible(
        self, tmp_path: Path
    ) -> None:
        project = tmp_path / "project"
        project.mkdir()
        (project / "safe.py").write_text("safe = True\n", encoding="utf-8")
        excluded = project / ".venv"
        excluded.mkdir()
        (excluded / "ignored.py").write_text("ignored = True\n", encoding="utf-8")

        completed = subprocess.run(
            [sys.executable, "-m", "coshift", "check", str(project), "--json"],
            capture_output=True,
            text=True,
            cwd=str(Path(__file__).resolve().parents[1]),
            check=False,
        )

        assert completed.returncode == 0
        reports = json.loads(completed.stdout)
        assert isinstance(reports, list)
        assert len(reports) == 1
        assert "ignored.py" not in completed.stdout
        report = reports[0]
        assert report["file_path"].endswith("safe.py")
        assert report["has_changes"] is False
        assert report["proposals"] == []
        assert report["unified_diff"] == ""
        assert "error_type" not in report
        assert "summary" in report

    def test_apply_refuses_when_junction_is_skipped(self, tmp_path: Path) -> None:
        project = tmp_path / "project"
        project.mkdir()
        safe = project / "safe.py"
        safe_source = "safe = True\n"
        safe.write_text(safe_source, encoding="utf-8")
        outside = tmp_path / "outside"
        outside.mkdir()
        escaped = outside / "escaped.py"
        escaped_source = "escaped = True\n"
        escaped.write_text(escaped_source, encoding="utf-8")
        junction = project / "junction"
        _try_junction(junction, outside)

        try:
            completed = subprocess.run(
                [sys.executable, "-m", "coshift", "apply", str(project)],
                capture_output=True,
                text=True,
                cwd=str(Path(__file__).resolve().parents[1]),
                check=False,
            )
        finally:
            _remove_junction(junction)

        assert completed.returncode != 0
        assert "Refusing to apply" in completed.stderr
        assert safe.read_text(encoding="utf-8") == safe_source
        assert escaped.read_text(encoding="utf-8") == escaped_source

    def test_apply_refuses_when_discovery_has_error(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        project = tmp_path / "project"
        project.mkdir()
        safe = project / "safe.py"
        safe_source = "safe = True\n"
        safe.write_text(safe_source, encoding="utf-8")
        denied = project / "denied"
        denied.mkdir()
        secret = denied / "secret.py"
        secret_source = "secret = True\n"
        secret.write_text(secret_source, encoding="utf-8")
        real_scandir = os.scandir

        def fake_scandir(path: Any) -> Any:
            if Path(path) == denied:
                raise PermissionError(13, "permission denied", str(path))
            return real_scandir(path)

        monkeypatch.setattr("coshift.discovery.os.scandir", fake_scandir)

        result = cmd_apply(argparse.Namespace(path=str(project)))

        assert result == 1
        assert "Refusing to apply" in capsys.readouterr().err
        assert safe.read_text(encoding="utf-8") == safe_source
        assert secret.read_text(encoding="utf-8") == secret_source

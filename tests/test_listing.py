"""Tests for deterministic, read-only project file listing."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from coshift.discovery import (
    DiscoveryIssue,
    DiscoveryIssueKind,
    DiscoveryResult,
    discover_python_files,
)
from coshift.listing import (
    ProjectListing,
    build_listing,
    render_listing,
)


def _write_source(path: Path, source: str = "value = 1\n") -> None:
    """Create a source file and its parent directories."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")


def _make_project(tmp_path: Path) -> Path:
    """Create a small project with root, nested, and non-Python files."""
    root = tmp_path / "project"
    root.mkdir()
    _write_source(root / "config.py", "config = True\n")
    _write_source(root / "main.py", "main = True\n")
    _write_source(root / "src" / "app.py", "app = True\n")
    _write_source(root / "src" / "services" / "auth.py", "auth = True\n")
    _write_source(root / "tests" / "test_app.py", "test_app = True\n")
    (root / "README.txt").write_text("not Python\n", encoding="utf-8")
    return root


def _listing_for(root: Path) -> ProjectListing:
    """Build a listing from safe discovery of one real project directory."""
    return build_listing(discover_python_files(root))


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


class TestListingBuild:
    def test_relative_paths_counts_and_identifiers(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)

        listing = _listing_for(root)

        assert listing.total_files == 5
        assert listing.relative_paths == (
            "config.py",
            "main.py",
            "src/app.py",
            "src/services/auth.py",
            "tests/test_app.py",
        )
        assert [file.identifier for file in listing.files] == [1, 2, 3, 4, 5]
        assert listing.files[0].path == root / "config.py"
        assert listing.files[3].path == root / "src" / "services" / "auth.py"
        assert listing.project_name == "project"
        assert listing.complete is True

    def test_nested_directory_grouping(self, tmp_path: Path) -> None:
        root = _make_project(tmp_path)

        listing = _listing_for(root)

        src = listing.find_directory("src")
        assert src is not None
        assert [file.relative_path for file in src.direct_files] == ["src/app.py"]
        assert [file.relative_path for file in src.all_files] == [
            "src/app.py",
            "src/services/auth.py",
        ]
        assert [child.name for child in src.children] == ["services"]

        services = listing.find_directory("src/services")
        assert services is not None
        assert [file.relative_path for file in services.all_files] == [
            "src/services/auth.py"
        ]
        assert listing.root_directory.total_files == 5

    def test_ordering_is_deterministic_for_unsorted_discovery(
        self, tmp_path: Path
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        paths = [
            root / "tests" / "test_app.py",
            root / "main.py",
            root / "src" / "services" / "auth.py",
            root / "config.py",
            root / "src" / "app.py",
        ]
        discovery = DiscoveryResult(root=root, files=list(reversed(paths)))

        first = build_listing(discovery)
        second = build_listing(discovery)

        assert first.relative_paths == (
            "config.py",
            "main.py",
            "src/app.py",
            "src/services/auth.py",
            "tests/test_app.py",
        )
        assert first.relative_paths == second.relative_paths
        assert first.files == second.files
        assert render_listing(first) == render_listing(second)

    def test_empty_discovery_result(self, tmp_path: Path) -> None:
        root = tmp_path / "empty"
        root.mkdir()

        listing = _listing_for(root)

        assert listing.total_files == 0
        assert listing.relative_paths == ()
        assert listing.root_directory.children == ()
        assert listing.complete is True
        rendered = render_listing(listing)
        assert "Discovered: 0 Python files" in rendered
        assert "No Python files were discovered." in rendered
        assert str(root) not in rendered

    def test_unicode_and_space_filenames(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        root.mkdir()
        _write_source(root / "café.py")
        _write_source(root / "my file.py")
        _write_source(root / "src" / "días" / "naïve file.py")

        listing = _listing_for(root)

        assert listing.relative_paths == (
            "café.py",
            "my file.py",
            "src/días/naïve file.py",
        )
        rendered = render_listing(listing)
        assert "café.py" in rendered
        assert "my file.py" in rendered
        assert "src/días/naïve file.py" in rendered

    def test_render_uses_relative_paths_and_marks_folders(
        self, tmp_path: Path
    ) -> None:
        root = _make_project(tmp_path)

        rendered = render_listing(_listing_for(root))

        assert "Project: project" in rendered
        assert "Discovered: 5 Python files" in rendered
        assert "[1] config.py" in rendered
        assert "src/" in rendered
        assert "src/services/" in rendered
        assert str(root) not in rendered

    def test_incomplete_discovery_is_not_reported_as_complete(
        self, tmp_path: Path
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        safe = root / "safe.py"
        safe.write_text("safe = True\n", encoding="utf-8")
        discovery = DiscoveryResult(
            root=root,
            files=[safe],
            skipped=[
                DiscoveryIssue(
                    path=root / "junction",
                    kind=DiscoveryIssueKind.UNSAFE,
                    reason="Windows junction (directory reparse point)",
                )
            ],
            errors=[
                DiscoveryIssue(
                    path=root / "locked",
                    kind=DiscoveryIssueKind.INACCESSIBLE,
                    reason="cannot list directory: permission denied",
                )
            ],
        )

        listing = build_listing(discovery)

        assert listing.complete is False
        assert listing.total_files == 1
        assert [issue.relative_path for issue in listing.skipped] == ["junction"]
        assert [issue.relative_path for issue in listing.errors] == ["locked"]
        rendered = render_listing(listing)
        assert "Discovery status: INCOMPLETE" in rendered
        assert "1 unsafe path skipped" in rendered
        assert "1 error" in rendered
        assert "Windows junction" in rendered
        assert str(root) not in rendered

    def test_excluded_directories_are_not_errors(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        root.mkdir()
        safe = root / "safe.py"
        safe.write_text("safe = True\n", encoding="utf-8")
        discovery = DiscoveryResult(
            root=root,
            files=[safe],
            excluded=[
                DiscoveryIssue(
                    path=root / ".venv",
                    kind=DiscoveryIssueKind.EXCLUDED,
                    reason="excluded directory name: .venv",
                )
            ],
        )

        listing = build_listing(discovery)

        assert listing.complete is True
        assert listing.total_files == 1
        assert [issue.relative_path for issue in listing.excluded] == [".venv"]
        rendered = render_listing(listing)
        assert "Discovery status: complete" in rendered
        assert "Excluded directories: 1" in rendered
        assert "not selectable, not errors" in rendered
        assert "INCOMPLETE" not in rendered

    def test_file_outside_root_is_not_listed(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        root.mkdir()
        safe = root / "safe.py"
        safe.write_text("safe = True\n", encoding="utf-8")
        outside = tmp_path / "outside.py"
        outside.write_text("outside = True\n", encoding="utf-8")
        discovery = DiscoveryResult(root=root, files=[safe, outside])

        listing = build_listing(discovery)

        assert listing.relative_paths == ("safe.py",)
        assert listing.complete is False
        assert any(
            issue.relative_path == "outside.py"
            and "outside the listing root" in issue.reason
            for issue in listing.errors
        )
        assert "outside.py" in render_listing(listing)

    def test_inconsistent_files_under_skipped_or_excluded_paths_are_rejected(
        self, tmp_path: Path
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        safe = root / "safe.py"
        excluded_file = root / ".venv" / "secret.py"
        skipped_file = root / "junction" / "escaped.py"
        discovery = DiscoveryResult(
            root=root,
            files=[safe, excluded_file, skipped_file],
            skipped=[
                DiscoveryIssue(
                    path=root / "junction",
                    kind=DiscoveryIssueKind.UNSAFE,
                    reason="junction",
                )
            ],
            excluded=[
                DiscoveryIssue(
                    path=root / ".venv",
                    kind=DiscoveryIssueKind.EXCLUDED,
                    reason="excluded directory name: .venv",
                )
            ],
        )

        listing = build_listing(discovery)

        assert listing.relative_paths == ("safe.py",)
        assert listing.complete is False
        assert {issue.relative_path for issue in listing.errors} == {
            ".venv/secret.py",
            "junction/escaped.py",
        }
        rendered = render_listing(listing)
        assert "secret.py" in rendered
        assert "escaped.py" in rendered
        assert "[1] safe.py" in rendered

    def test_real_junction_is_not_listed(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        root.mkdir()
        _write_source(root / "safe.py")
        outside = tmp_path / "outside"
        outside.mkdir()
        _write_source(outside / "escaped.py")
        junction = root / "junction"
        _try_junction(junction, outside)

        try:
            listing = _listing_for(root)
        finally:
            _remove_junction(junction)

        assert listing.relative_paths == ("safe.py",)
        assert listing.complete is False
        assert [issue.relative_path for issue in listing.skipped] == ["junction"]
        assert "junction/escaped.py" not in render_listing(listing)

    def test_build_listing_does_not_traverse_or_open_files(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        root = tmp_path / "project"
        discovery = DiscoveryResult(
            root=root,
            files=[root / "b.py", root / "a.py"],
        )

        def fail_io(*args: object, **kwargs: object) -> object:
            del args, kwargs
            raise AssertionError("listing must not access the filesystem")

        monkeypatch.setattr("os.scandir", fail_io)
        monkeypatch.setattr("pathlib.Path.open", fail_io)
        monkeypatch.setattr("pathlib.Path.stat", fail_io)

        listing = build_listing(discovery)

        assert listing.relative_paths == ("a.py", "b.py")

"""Tests for in-memory file selection over a safe project listing."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from coshift.discovery import (
    DiscoveryIssue,
    DiscoveryIssueKind,
    DiscoveryResult,
    discover_python_files,
)
from coshift.listing import ProjectListing, build_listing
from coshift.selection import (
    Selection,
    SelectionIssueKind,
    normalize_selection_path,
    parse_selection,
    resolve_selection,
    select_files,
)


def _write_source(path: Path, source: str = "value = 1\n") -> None:
    """Create a source file and its parent directories."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")


def _make_project(tmp_path: Path) -> tuple[Path, ProjectListing]:
    """Create a real project tree and a listing from safe discovery."""
    root = tmp_path / "project"
    root.mkdir()
    _write_source(root / "config.py", "config = True\n")
    _write_source(root / "main.py", "main = True\n")
    _write_source(root / "src" / "app.py", "app = True\n")
    _write_source(root / "src" / "services" / "auth.py", "auth = True\n")
    _write_source(root / "src_backup" / "escape.py", "escape = True\n")
    _write_source(root / "tests" / "test_app.py", "test_app = True\n")
    _write_source(root / "tests" / "test_other.py", "test_other = True\n")
    _write_source(root / ".venv" / "secret.py", "secret = True\n")
    empty = root / "empty"
    empty.mkdir()
    (empty / "keep.txt").write_text("not Python\n", encoding="utf-8")
    return root, build_listing(discover_python_files(root))


def _identifier(listing: ProjectListing, relative_path: str) -> int:
    """Return the display identifier for one listed file."""
    listed_file = listing.find_file(relative_path)
    assert listed_file is not None
    return listed_file.identifier


class TestIndividualSelection:
    def test_select_one_file_by_identifier_forms(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)
        identifier = _identifier(listing, "src/app.py")

        for expression in (str(identifier), f"[{identifier}]", f"#{identifier}"):
            result = select_files(listing, expression)
            assert result.ok is True
            assert result.relative_paths == ("src/app.py",)

    def test_select_multiple_files_by_identifier(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)
        first = _identifier(listing, "config.py")
        second = _identifier(listing, "tests/test_app.py")

        result = select_files(listing, f"{first}, {second}")

        assert result.ok is True
        assert result.relative_paths == ("config.py", "tests/test_app.py")

    def test_select_file_by_relative_path(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = select_files(listing, "src/services/auth.py")

        assert result.ok is True
        assert result.relative_paths == ("src/services/auth.py",)

    def test_explicit_file_path_and_windows_separators(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = select_files(listing, r"file:src\services\auth.py")

        assert result.ok is True
        assert result.relative_paths == ("src/services/auth.py",)

    def test_invalid_identifier_is_reported(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = select_files(listing, "[999]")

        assert result.files == ()
        assert result.ok is False
        assert result.issues[0].kind is SelectionIssueKind.UNKNOWN_IDENTIFIER

    def test_invalid_relative_path_is_reported(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = select_files(listing, "missing/file.py")

        assert result.files == ()
        assert result.ok is False
        assert result.issues[0].kind is SelectionIssueKind.UNKNOWN_PATH

    def test_file_path_that_is_a_folder_is_rejected(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = select_files(listing, "file:src")

        assert result.files == ()
        assert result.issues[0].kind is SelectionIssueKind.NOT_A_FILE

    def test_unicode_and_space_filenames_are_selectable(
        self, tmp_path: Path
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        _write_source(root / "café.py")
        _write_source(root / "space name.py")
        _write_source(root / "días" / "naïve file.py")
        listing = build_listing(discover_python_files(root))

        result = select_files(
            listing,
            "café.py, space name.py, días/naïve file.py",
        )

        assert result.ok is True
        assert result.relative_paths == (
            "café.py",
            "space name.py",
            "días/naïve file.py",
        )


class TestFolderSelection:
    def test_select_folder_with_direct_files(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = select_files(listing, "tests")

        assert result.ok is True
        assert result.relative_paths == (
            "tests/test_app.py",
            "tests/test_other.py",
        )

    def test_select_folder_with_nested_files(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = select_files(listing, "src")

        assert result.ok is True
        assert result.relative_paths == (
            "src/app.py",
            "src/services/auth.py",
        )

    def test_select_nested_folder(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = select_files(listing, "folder:src/services")

        assert result.ok is True
        assert result.relative_paths == ("src/services/auth.py",)

    def test_folder_with_only_nested_files_is_selectable(
        self, tmp_path: Path
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        _write_source(root / "package" / "nested" / "deep.py")
        listing = build_listing(discover_python_files(root))

        result = select_files(listing, "package")

        assert result.ok is True
        assert result.relative_paths == ("package/nested/deep.py",)

    def test_empty_folder_is_not_selectable(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)
        assert listing.find_directory("empty") is None

        result = select_files(listing, "empty")

        assert result.files == ()
        assert result.ok is False
        assert result.issues[0].kind is SelectionIssueKind.UNKNOWN_PATH

    def test_invalid_folder_is_rejected(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = select_files(listing, "folder:does-not-exist")

        assert result.files == ()
        assert result.issues[0].kind is SelectionIssueKind.UNKNOWN_FOLDER

    def test_folder_path_that_is_a_file_is_rejected(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = select_files(listing, "folder:src/app.py")

        assert result.files == ()
        assert result.issues[0].kind is SelectionIssueKind.NOT_A_FOLDER

    def test_prefix_collision_does_not_select_neighbor(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = select_files(listing, "src")

        assert "src_backup/escape.py" not in result.relative_paths
        assert "src/app.py" in result.relative_paths
        assert "src/services/auth.py" in result.relative_paths

    def test_root_folder_is_explicit_and_selects_all(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = select_files(listing, "folder:.")

        assert result.ok is True
        assert result.relative_paths == listing.relative_paths


class TestAllAndCombinedSelection:
    def test_select_all_files(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = select_files(listing, "all")

        assert result.ok is True
        assert result.relative_paths == listing.relative_paths
        assert len(result.files) == listing.total_files

    def test_all_files_on_empty_discovery_is_empty(self, tmp_path: Path) -> None:
        root = tmp_path / "empty"
        root.mkdir()
        listing = build_listing(discover_python_files(root))

        result = select_files(listing, "all")

        assert result.files == ()
        assert result.ok is True

    def test_file_plus_folder_selection(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)
        main = _identifier(listing, "main.py")

        result = select_files(listing, f"{main}, src, tests")

        assert result.ok is True
        assert result.relative_paths == (
            "main.py",
            "src/app.py",
            "src/services/auth.py",
            "tests/test_app.py",
            "tests/test_other.py",
        )

    def test_multiple_folders_are_combined(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = select_files(listing, "src, tests")

        assert result.ok is True
        assert result.relative_paths == (
            "src/app.py",
            "src/services/auth.py",
            "tests/test_app.py",
            "tests/test_other.py",
        )

    def test_duplicate_selections_are_deduplicated(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)
        app_id = _identifier(listing, "src/app.py")

        result = select_files(
            listing,
            f"src, folder:src, src/app.py, {app_id}, {app_id}",
        )

        assert result.ok is True
        assert result.relative_paths == (
            "src/app.py",
            "src/services/auth.py",
        )
        assert len(result.files) == len(set(file.identifier for file in result.files))

    def test_selection_order_is_deterministic(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        first = select_files(listing, "tests, src, main.py")
        second = select_files(listing, "main.py, src, tests")

        assert first.relative_paths == second.relative_paths
        assert first.relative_paths == (
            "main.py",
            "src/app.py",
            "src/services/auth.py",
            "tests/test_app.py",
            "tests/test_other.py",
        )


class TestEmptyAndInvalidInput:
    def test_empty_expression_remains_empty(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        for expression in ("", "   ", "\n\t"):
            selection = parse_selection(expression)
            result = resolve_selection(listing, selection)
            assert selection.is_empty is True
            assert result.files == ()
            assert result.ok is True

    def test_empty_terms_are_reported_but_do_not_select_all(
        self, tmp_path: Path
    ) -> None:
        _, listing = _make_project(tmp_path)
        config = _identifier(listing, "config.py")
        main = _identifier(listing, "main.py")

        result = select_files(listing, f"{config},,{main}")

        assert result.ok is False
        assert result.issues[0].kind is SelectionIssueKind.EMPTY_TERM
        assert result.relative_paths == ("config.py", "main.py")

    def test_malformed_identifiers_are_rejected(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        for expression in ("[2", "2]", "[]", "#x"):
            result = select_files(listing, expression)
            assert result.files == ()
            assert result.ok is False
            assert result.issues[0].kind is SelectionIssueKind.MALFORMED_IDENTIFIER

    def test_non_positive_identifiers_are_rejected(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        for expression in ("0", "-1", "[0]"):
            result = select_files(listing, expression)
            assert result.files == ()
            assert result.ok is False
            assert result.issues[0].kind is SelectionIssueKind.INVALID_IDENTIFIER

    @pytest.mark.parametrize(
        "expression",
        [
            "../outside.py",
            "src/../../outside.py",
            "/absolute.py",
            r"C:\outside.py",
            r"\\server\share\outside.py",
            "folder:../outside",
            "file:../outside.py",
        ],
    )
    def test_escaping_or_absolute_paths_are_rejected(
        self, tmp_path: Path, expression: str
    ) -> None:
        _, listing = _make_project(tmp_path)

        result = select_files(listing, expression)

        assert result.files == ()
        assert result.ok is False
        assert all(
            issue.kind is SelectionIssueKind.INVALID_PATH
            for issue in result.issues
        )

    def test_normalize_selection_path_boundaries(self) -> None:
        assert normalize_selection_path("src\\app.py") == "src/app.py"
        assert normalize_selection_path("./src/app.py") == "src/app.py"
        assert normalize_selection_path(".") == "."
        assert normalize_selection_path("") is None
        assert normalize_selection_path("../app.py") is None
        assert normalize_selection_path("/app.py") is None
        assert normalize_selection_path(r"C:\app.py") is None


class TestSelectionSafety:
    def test_late_file_is_not_selectable(self, tmp_path: Path) -> None:
        root, listing = _make_project(tmp_path)
        late = root / "late.py"
        late.write_text("late = True\n", encoding="utf-8")

        result = select_files(listing, "late.py")

        assert result.files == ()
        assert result.ok is False
        assert result.issues[0].kind is SelectionIssueKind.UNKNOWN_PATH
        assert late.read_text(encoding="utf-8") == "late = True\n"

    def test_excluded_directory_is_not_selectable(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        assert listing.find_file(".venv/secret.py") is None
        file_result = select_files(listing, ".venv/secret.py")
        folder_result = select_files(listing, "folder:.venv")

        assert file_result.files == ()
        assert file_result.issues[0].kind is SelectionIssueKind.UNKNOWN_PATH
        assert folder_result.files == ()
        assert folder_result.issues[0].kind is SelectionIssueKind.UNKNOWN_FOLDER

    def test_unsafe_skipped_path_is_not_selectable(self, tmp_path: Path) -> None:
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
        )
        listing = build_listing(discovery)

        for expression in ("junction", "junction/escaped.py", "folder:junction"):
            result = select_files(listing, expression)
            assert result.files == ()
            assert result.ok is False

    def test_selection_does_not_modify_source_files(self, tmp_path: Path) -> None:
        root, listing = _make_project(tmp_path)
        sources = [path for path in root.rglob("*.py") if path.is_file()]
        before = {path: path.read_bytes() for path in sources}

        result = select_files(listing, "all")

        assert result.ok is True
        after = {path: path.read_bytes() for path in sources}
        assert after == before

    def test_selection_does_not_traverse_read_or_stat(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _, listing = _make_project(tmp_path)

        def fail_io(*args: object, **kwargs: object) -> object:
            del args, kwargs
            raise AssertionError("selection must not access the filesystem")

        monkeypatch.setattr("os.scandir", fail_io)
        monkeypatch.setattr("os.stat", fail_io)
        monkeypatch.setattr("pathlib.Path.open", fail_io)
        monkeypatch.setattr("pathlib.Path.stat", fail_io)

        result = select_files(listing, "all, src, 2")

        assert result.ok is True
        assert result.relative_paths == listing.relative_paths

    def test_all_files_classmethod_selects_listed_files(
        self, tmp_path: Path
    ) -> None:
        _, listing = _make_project(tmp_path)

        result = resolve_selection(listing, Selection.all_files())

        assert result.ok is True
        assert result.relative_paths == listing.relative_paths

    def test_windows_paths_are_case_insensitive_on_windows(
        self, tmp_path: Path
    ) -> None:
        if os.name != "nt":
            pytest.skip("Windows path case-insensitivity is Windows-only")
        _, listing = _make_project(tmp_path)

        result = select_files(listing, "SRC/APP.PY, folder:SRC")

        assert result.ok is True
        assert result.relative_paths == (
            "src/app.py",
            "src/services/auth.py",
        )

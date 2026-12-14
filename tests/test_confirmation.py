"""Tests for the pure explicit-confirmation decision layer."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from coshift.confirmation import (
    ConfirmationNotApprovedError,
    ConfirmationResult,
    ConfirmationStatus,
    evaluate_confirmation,
)
from coshift.discovery import (
    DiscoveryIssue,
    DiscoveryIssueKind,
    DiscoveryResult,
    discover_python_files,
)
from coshift.listing import ListedFile, ProjectListing, build_listing
from coshift.selection import SelectionResult, select_files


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
    _write_source(root / "tests" / "test_app.py", "test_app = True\n")
    (root / "README.txt").write_text("not Python\n", encoding="utf-8")
    return root, build_listing(discover_python_files(root))


def _make_incomplete_project(tmp_path: Path) -> tuple[Path, ProjectListing]:
    """Create a listing with one safe file plus an error and an unsafe skip."""
    root = tmp_path / "project"
    root.mkdir()
    safe = root / "safe.py"
    _write_source(safe, "safe = True\n")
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
    return root, build_listing(discovery)


def _confirm(
    listing: ProjectListing,
    expression: str,
    response: str,
    *,
    incomplete_discovery_acknowledged: bool = False,
) -> ConfirmationResult:
    """Select files and evaluate confirmation in one call."""
    selection = select_files(listing, expression)
    return evaluate_confirmation(
        listing,
        selection,
        response,
        incomplete_discovery_acknowledged=incomplete_discovery_acknowledged,
    )


def _assert_not_approved(result: ConfirmationResult) -> None:
    """Assert that a result cannot be used for analysis and fails closed."""
    assert result.is_confirmed is False
    assert result.can_proceed is False
    with pytest.raises(ConfirmationNotApprovedError):
        result.approved_files()


class TestAffirmativeResponses:
    @pytest.mark.parametrize(
        "response",
        ["y", "Y", "yes", "YeS", "YES", " y ", "\tyes\n"],
    )
    def test_affirmative_responses_confirm(
        self,
        tmp_path: Path,
        response: str,
    ) -> None:
        _, listing = _make_project(tmp_path)
        selection = select_files(listing, "config.py")

        result = evaluate_confirmation(listing, selection, response)

        assert result.status is ConfirmationStatus.CONFIRMED
        assert result.is_confirmed is True
        assert result.can_proceed is True
        assert result.selected_relative_paths == ("config.py",)
        assert result.selected_count == 1
        assert result.project_name == "project"
        assert result.discovery_complete is True
        assert result.incomplete_discovery_acknowledged is False
        assert result.requires_incomplete_discovery_acknowledgment is False
        assert result.reason == result.explanation
        assert "Confirmed analysis of 1 selected file." in result.explanation
        assert result.approved_files() == selection.files

    def test_confirmation_scope_is_analysis_only(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = _confirm(listing, "all", "yes")

        assert result.can_proceed is True
        assert "analysis only" in result.explanation
        assert "applying transformations" in result.explanation
        assert "writing files" in result.explanation
        assert "executing source code" in result.explanation
        assert "Discovery was complete." in result.explanation


class TestNegativeAndInvalidResponses:
    @pytest.mark.parametrize("response", ["n", "N", "no", "NO", "  no  "])
    def test_negative_responses_decline(
        self,
        tmp_path: Path,
        response: str,
    ) -> None:
        _, listing = _make_project(tmp_path)

        result = _confirm(listing, "config.py", response)

        assert result.status is ConfirmationStatus.DECLINED
        assert result.selected_relative_paths == ("config.py",)
        assert result.selected_count == 1
        assert "declined" in result.explanation
        _assert_not_approved(result)

    @pytest.mark.parametrize("response", ["", "   ", "\t\n", "\u00a0"])
    def test_empty_or_whitespace_responses_are_awaiting(
        self,
        tmp_path: Path,
        response: str,
    ) -> None:
        _, listing = _make_project(tmp_path)

        result = _confirm(listing, "config.py", response)

        assert result.status is ConfirmationStatus.AWAITING_CONFIRMATION
        assert result.selected_relative_paths == ("config.py",)
        assert "No explicit confirmation response" in result.explanation
        _assert_not_approved(result)

    @pytest.mark.parametrize(
        "response",
        ["maybe", "true", "1", "yes!", "nope", "y e s", "approve"],
    )
    def test_unrecognized_responses_are_invalid(
        self,
        tmp_path: Path,
        response: str,
    ) -> None:
        _, listing = _make_project(tmp_path)

        result = _confirm(listing, "config.py", response)

        assert result.status is ConfirmationStatus.INVALID_RESPONSE
        assert "not recognized" in result.explanation
        assert "No analysis is authorized" in result.explanation
        _assert_not_approved(result)


class TestSelectionValidation:
    def test_valid_individual_file_selection(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = _confirm(listing, "main.py", "yes")

        assert result.status is ConfirmationStatus.CONFIRMED
        assert result.selected_relative_paths == ("main.py",)
        assert result.selected_count == 1
        assert result.selection_issue_count == 0
        assert result.can_proceed is True

    def test_valid_folder_selection(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = _confirm(listing, "src", "yes")

        assert result.status is ConfirmationStatus.CONFIRMED
        assert result.selected_relative_paths == (
            "src/app.py",
            "src/services/auth.py",
        )
        assert result.selected_count == 2

    def test_valid_all_files_selection(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = _confirm(listing, "all", "yes")

        assert result.status is ConfirmationStatus.CONFIRMED
        assert result.selected_relative_paths == listing.relative_paths
        assert result.selected_count == listing.total_files
        assert result.approved_files() == listing.files

    def test_invalid_term_blocks_valid_partial_selection(
        self,
        tmp_path: Path,
    ) -> None:
        _, listing = _make_project(tmp_path)

        result = _confirm(listing, "config.py, missing.py", "yes")

        assert result.status is ConfirmationStatus.INVALID_SELECTION
        assert result.selected_relative_paths == ("config.py",)
        assert result.selected_count == 1
        assert result.selection_issue_count == 1
        assert "selection terms were invalid" in result.explanation
        _assert_not_approved(result)

    def test_only_invalid_terms_is_not_empty_selection(
        self,
        tmp_path: Path,
    ) -> None:
        _, listing = _make_project(tmp_path)

        result = _confirm(listing, "missing.py", "yes")

        assert result.status is ConfirmationStatus.INVALID_SELECTION
        assert result.selected_relative_paths == ()
        assert result.selected_count == 0
        assert result.selection_issue_count == 1
        _assert_not_approved(result)

    def test_empty_selection_is_rejected(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = _confirm(listing, "", "yes")

        assert result.status is ConfirmationStatus.EMPTY_SELECTION
        assert result.selected_relative_paths == ()
        assert result.selected_count == 0
        assert "selection is empty" in result.explanation
        _assert_not_approved(result)

    def test_selected_file_outside_listing_is_rejected(
        self,
        tmp_path: Path,
    ) -> None:
        root, listing = _make_project(tmp_path)
        outside = root.parent / "outside.py"
        selection = SelectionResult(
            files=(
                listing.files[0],
                ListedFile(
                    identifier=999,
                    relative_path="outside.py",
                    path=outside,
                ),
            )
        )

        result = evaluate_confirmation(listing, selection, "yes")

        assert result.status is ConfirmationStatus.INVALID_SELECTION
        assert result.selected_relative_paths == ("config.py",)
        assert result.selected_count == 1
        assert result.selection_issue_count == 0
        assert "not part of the supplied listing" in result.explanation
        assert str(outside) not in result.explanation
        _assert_not_approved(result)

    def test_spoofed_identifier_with_outside_path_is_rejected(
        self,
        tmp_path: Path,
    ) -> None:
        root, listing = _make_project(tmp_path)
        outside = root.parent / "outside.py"
        selection = SelectionResult(
            files=(
                ListedFile(
                    identifier=listing.files[0].identifier,
                    relative_path=listing.files[0].relative_path,
                    path=outside,
                ),
            )
        )

        result = evaluate_confirmation(listing, selection, "yes")

        assert result.status is ConfirmationStatus.INVALID_SELECTION
        assert result.selected_relative_paths == ()
        assert "not part of the supplied listing" in result.explanation
        _assert_not_approved(result)

    def test_duplicate_selection_is_collapsed_and_ordered(
        self,
        tmp_path: Path,
    ) -> None:
        _, listing = _make_project(tmp_path)
        selection = SelectionResult(
            files=(
                listing.files[2],
                listing.files[0],
                listing.files[2],
                listing.files[1],
            )
        )

        result = evaluate_confirmation(listing, selection, "yes")

        assert result.status is ConfirmationStatus.CONFIRMED
        assert result.selected_relative_paths == (
            "config.py",
            "main.py",
            "src/app.py",
        )
        assert result.selected_count == 3
        assert result.approved_files() == (
            listing.files[0],
            listing.files[1],
            listing.files[2],
        )

    def test_selection_api_duplicate_terms_remain_deduplicated(
        self,
        tmp_path: Path,
    ) -> None:
        _, listing = _make_project(tmp_path)
        selection = select_files(listing, "src, src/app.py, [3]")

        result = evaluate_confirmation(listing, selection, "yes")

        assert result.status is ConfirmationStatus.CONFIRMED
        assert result.selected_relative_paths == (
            "src/app.py",
            "src/services/auth.py",
        )


class TestIncompleteDiscovery:
    def test_complete_discovery_is_confirmed(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)

        result = _confirm(listing, "all", "yes")

        assert result.status is ConfirmationStatus.CONFIRMED
        assert result.discovery_complete is True
        assert result.incomplete_discovery_acknowledged is False
        assert result.requires_incomplete_discovery_acknowledgment is False
        assert result.discovery_error_count == 0
        assert result.discovery_skipped_count == 0
        assert "Discovery was complete." in result.explanation

    def test_excluded_directories_do_not_require_acknowledgment(
        self,
        tmp_path: Path,
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        safe = root / "safe.py"
        _write_source(safe)
        listing = build_listing(
            DiscoveryResult(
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
        )

        result = _confirm(listing, "all", "yes")

        assert listing.complete is True
        assert result.status is ConfirmationStatus.CONFIRMED
        assert result.discovery_complete is True
        assert result.requires_incomplete_discovery_acknowledgment is False

    def test_incomplete_discovery_without_acknowledgment_fails(
        self,
        tmp_path: Path,
    ) -> None:
        _, listing = _make_incomplete_project(tmp_path)

        result = _confirm(listing, "safe.py", "yes")

        assert (
            result.status
            is ConfirmationStatus.INCOMPLETE_DISCOVERY_REQUIRING_ACKNOWLEDGMENT
        )
        assert result.discovery_complete is False
        assert result.incomplete_discovery_acknowledged is False
        assert result.requires_incomplete_discovery_acknowledgment is True
        assert result.discovery_error_count == 1
        assert result.discovery_skipped_count == 1
        assert result.selected_relative_paths == ("safe.py",)
        assert "Discovery is incomplete" in result.explanation
        assert "no acknowledgment" in result.explanation
        assert "could not be inspected" in result.explanation
        _assert_not_approved(result)

    def test_incomplete_discovery_with_acknowledgment_is_confirmed(
        self,
        tmp_path: Path,
    ) -> None:
        _, listing = _make_incomplete_project(tmp_path)
        selection = select_files(listing, "safe.py")

        result = evaluate_confirmation(
            listing,
            selection,
            "YES",
            incomplete_discovery_acknowledged=True,
        )

        assert result.status is ConfirmationStatus.CONFIRMED
        assert result.can_proceed is True
        assert result.discovery_complete is False
        assert result.incomplete_discovery_acknowledged is True
        assert result.requires_incomplete_discovery_acknowledgment is False
        assert result.discovery_error_count == 1
        assert result.discovery_skipped_count == 1
        assert result.selected_relative_paths == ("safe.py",)
        assert "explicitly acknowledged" in result.explanation
        assert "could not be inspected" in result.explanation
        assert "not presented as the entire project" in result.explanation
        assert result.approved_files() == selection.files

    @pytest.mark.parametrize(
        ("response", "expected_status"),
        [
            ("", ConfirmationStatus.AWAITING_CONFIRMATION),
            ("n", ConfirmationStatus.DECLINED),
            ("maybe", ConfirmationStatus.INVALID_RESPONSE),
        ],
    )
    def test_acknowledgment_without_affirmative_response_fails(
        self,
        tmp_path: Path,
        response: str,
        expected_status: ConfirmationStatus,
    ) -> None:
        _, listing = _make_incomplete_project(tmp_path)
        selection = select_files(listing, "safe.py")

        result = evaluate_confirmation(
            listing,
            selection,
            response,
            incomplete_discovery_acknowledged=True,
        )

        assert result.status is expected_status
        assert result.incomplete_discovery_acknowledged is True
        assert result.discovery_complete is False
        _assert_not_approved(result)

    def test_incomplete_discovery_does_not_mask_invalid_selection(
        self,
        tmp_path: Path,
    ) -> None:
        _, listing = _make_incomplete_project(tmp_path)
        selection = select_files(listing, "missing.py")

        result = evaluate_confirmation(
            listing,
            selection,
            "yes",
            incomplete_discovery_acknowledged=True,
        )

        assert result.status is ConfirmationStatus.INVALID_SELECTION
        assert result.discovery_complete is False
        assert result.incomplete_discovery_acknowledged is True
        _assert_not_approved(result)

    def test_incomplete_discovery_does_not_mask_empty_selection(
        self,
        tmp_path: Path,
    ) -> None:
        _, listing = _make_incomplete_project(tmp_path)
        selection = select_files(listing, "")

        result = evaluate_confirmation(
            listing,
            selection,
            "yes",
            incomplete_discovery_acknowledged=True,
        )

        assert result.status is ConfirmationStatus.EMPTY_SELECTION
        assert result.discovery_complete is False
        _assert_not_approved(result)

    def test_non_listed_file_under_skipped_path_is_rejected(
        self,
        tmp_path: Path,
    ) -> None:
        root, listing = _make_incomplete_project(tmp_path)
        smuggled = ListedFile(
            identifier=999,
            relative_path="junction/escaped.py",
            path=root / "junction" / "escaped.py",
        )
        selection = SelectionResult(files=(smuggled,))

        result = evaluate_confirmation(
            listing,
            selection,
            "yes",
            incomplete_discovery_acknowledged=True,
        )

        assert result.status is ConfirmationStatus.INVALID_SELECTION
        assert result.selected_relative_paths == ()
        assert "not part of the supplied listing" in result.explanation
        _assert_not_approved(result)

    def test_acknowledgment_for_complete_discovery_is_not_retained(
        self,
        tmp_path: Path,
    ) -> None:
        _, listing = _make_project(tmp_path)

        result = _confirm(
            listing,
            "all",
            "yes",
            incomplete_discovery_acknowledged=True,
        )

        assert result.status is ConfirmationStatus.CONFIRMED
        assert result.discovery_complete is True
        assert result.incomplete_discovery_acknowledged is False


class TestSafety:
    def test_confirmation_does_not_traverse_read_or_stat(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _, listing = _make_project(tmp_path)
        selection = select_files(listing, "all")

        def fail_io(*args: object, **kwargs: object) -> object:
            del args, kwargs
            raise AssertionError("confirmation must not access the filesystem")

        for target in (
            "os.scandir",
            "os.walk",
            "os.stat",
            "os.lstat",
            "pathlib.Path.open",
            "pathlib.Path.stat",
            "pathlib.Path.read_text",
            "pathlib.Path.read_bytes",
        ):
            monkeypatch.setattr(target, fail_io)

        result = evaluate_confirmation(listing, selection, "yes")

        assert result.status is ConfirmationStatus.CONFIRMED
        assert result.can_proceed is True

    def test_confirmation_does_not_write_or_modify_sources(
        self,
        tmp_path: Path,
    ) -> None:
        root, listing = _make_project(tmp_path)
        selection = select_files(listing, "all")
        sources = tuple(
            path for path in root.rglob("*.py") if path.is_file()
        )
        before = {path: path.read_bytes() for path in sources}

        result = evaluate_confirmation(listing, selection, "yes")

        after = {path: path.read_bytes() for path in sources}
        assert result.status is ConfirmationStatus.CONFIRMED
        assert after == before
        assert not (root / "executed.txt").exists()

    def test_confirmation_does_not_execute_source_or_launch_processes(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        sentinel = root / "executed.txt"
        malicious_source = (
            "from pathlib import Path\n"
            f"Path({str(sentinel)!r}).write_text('executed', encoding='utf-8')\n"
        )
        _write_source(root / "malicious.py", malicious_source)
        listing = build_listing(discover_python_files(root))
        selection = select_files(listing, "malicious.py")

        def fail_execution(*args: object, **kwargs: object) -> object:
            del args, kwargs
            raise AssertionError("confirmation must not execute or launch code")

        for target in (
            "builtins.compile",
            "builtins.exec",
            "builtins.eval",
            "subprocess.run",
            "subprocess.Popen",
            "os.system",
            "os.popen",
        ):
            monkeypatch.setattr(target, fail_execution)

        result = evaluate_confirmation(listing, selection, "yes")

        assert result.status is ConfirmationStatus.CONFIRMED
        assert not sentinel.exists()

    def test_confirmation_does_not_modify_source_after_evaluation(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        root, listing = _make_project(tmp_path)
        source = root / "config.py"
        before = source.read_bytes()

        def fail_write(*args: object, **kwargs: object) -> object:
            del args, kwargs
            raise AssertionError("confirmation must not write or remove files")

        for target in (
            "pathlib.Path.write_text",
            "pathlib.Path.write_bytes",
            "pathlib.Path.unlink",
            "os.remove",
            "os.replace",
            "os.rename",
            "os.unlink",
        ):
            monkeypatch.setattr(target, fail_write)

        result = _confirm(listing, "config.py", "yes")

        assert result.status is ConfirmationStatus.CONFIRMED
        assert source.read_bytes() == before


class TestSnapshotBehavior:
    def test_snapshot_retains_paths_count_and_status(self, tmp_path: Path) -> None:
        root, listing = _make_project(tmp_path)

        result = _confirm(listing, "src, tests", "yes")

        assert result.status is ConfirmationStatus.CONFIRMED
        assert result.selected_relative_paths == (
            "src/app.py",
            "src/services/auth.py",
            "tests/test_app.py",
        )
        assert result.selected_count == 3
        assert result.project_name == "project"
        assert "Confirmed analysis of 3 selected files." in result.explanation
        assert result.reason == result.explanation
        assert str(root) not in str(result)

    def test_snapshot_does_not_expose_absolute_paths(self, tmp_path: Path) -> None:
        root, listing = _make_project(tmp_path)

        result = _confirm(listing, "all", "yes")

        assert all(
            not Path(relative_path).is_absolute()
            for relative_path in result.selected_relative_paths
        )
        assert str(root) not in result.explanation
        assert str(root) not in repr(result)
        assert str(root) not in result.project_name

    def test_snapshot_order_is_deterministic_for_reversed_selection(
        self,
        tmp_path: Path,
    ) -> None:
        _, listing = _make_project(tmp_path)
        selection = SelectionResult(files=tuple(reversed(listing.files)))

        result = evaluate_confirmation(listing, selection, "yes")

        assert result.selected_relative_paths == listing.relative_paths
        assert result.selected_count == listing.total_files
        assert result.approved_files() == listing.files

    def test_snapshot_counts_incomplete_discovery_issues(self, tmp_path: Path) -> None:
        root, listing = _make_incomplete_project(tmp_path)

        result = _confirm(listing, "safe.py", "yes")

        assert result.discovery_error_count == 1
        assert result.discovery_skipped_count == 1
        assert result.selected_count == 1
        assert result.selected_relative_paths == ("safe.py",)
        assert str(root) not in repr(result)


class TestResultModel:
    def test_confirmation_result_is_immutable(self, tmp_path: Path) -> None:
        _, listing = _make_project(tmp_path)
        result = _confirm(listing, "config.py", "yes")

        with pytest.raises(FrozenInstanceError):
            setattr(result, "explanation", "changed")
        assert result.status is ConfirmationStatus.CONFIRMED

    def test_required_statuses_are_distinct(self) -> None:
        values = {status.value for status in ConfirmationStatus}

        assert {
            "confirmed",
            "declined",
            "awaiting_confirmation",
            "invalid_selection",
            "empty_selection",
            "incomplete_discovery_requiring_acknowledgment",
        } <= values

    def test_can_proceed_is_false_for_incomplete_unacknowledged_result(
        self,
        tmp_path: Path,
    ) -> None:
        _, listing = _make_incomplete_project(tmp_path)

        result = _confirm(listing, "safe.py", "yes")

        assert result.can_proceed is False
        assert result.requires_incomplete_discovery_acknowledgment is True
        with pytest.raises(ConfirmationNotApprovedError):
            result.approved_files()

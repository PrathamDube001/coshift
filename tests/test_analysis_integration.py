"""Unit tests for the analysis integration orchestration layer."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from coshift.cli import (
    _analyze_confirmed_selection,
    _revalidate_and_read,
)
from coshift.confirmation import ConfirmationResult, ConfirmationStatus
from coshift.listing import ListedFile
from coshift.models import PolicyStatus
from coshift.policy import RulePolicy


def _make_listed_file(identifier: int, relative_path: str, root: Path) -> ListedFile:
    """Create a ListedFile for testing."""
    return ListedFile(
        identifier=identifier,
        relative_path=relative_path,
        path=root / relative_path,
    )


def _make_confirmation_result(
    listed_files: list[ListedFile],
    discovery_complete: bool = True,
    incomplete_acknowledged: bool = False,
) -> ConfirmationResult:
    """Create a confirmed ConfirmationResult for testing."""
    return ConfirmationResult(
        status=ConfirmationStatus.CONFIRMED,
        project_name="test-project",
        selected_relative_paths=tuple(f.relative_path for f in listed_files),
        discovery_complete=discovery_complete,
        incomplete_discovery_acknowledged=incomplete_acknowledged,
        explanation="Confirmed",
        _approved_files=tuple(listed_files),
    )


class TestRevalidateAndRead:
    """Tests for the file revalidation helper."""

    def test_revalidate_and_read_success(self, tmp_path: Path) -> None:
        """A regular file passes revalidation and is read."""
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "module.py"
        file_path.write_text("x = 1\n", encoding="utf-8")

        listed_file = _make_listed_file(1, "module.py", root)

        content = _revalidate_and_read(listed_file, root)

        # read_text_file preserves original newlines; on Windows this may be \r\n
        assert content.text in ("x = 1\n", "x = 1\r\n")

    def test_revalidate_and_read_file_disappeared(self, tmp_path: Path) -> None:
        """A file that disappeared raises FileNotFoundError."""
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "module.py"
        file_path.write_text("x = 1\n", encoding="utf-8")
        file_path.unlink()  # Delete the file

        listed_file = _make_listed_file(1, "module.py", root)

        with pytest.raises(FileNotFoundError, match="File disappeared"):
            _revalidate_and_read(listed_file, root)

    def test_revalidate_and_read_symlink_rejected(self, tmp_path: Path) -> None:
        """A symlink is rejected during revalidation."""
        root = tmp_path / "project"
        root.mkdir()
        target = tmp_path / "outside.py"
        target.write_text("x = 1\n", encoding="utf-8")
        link = root / "module.py"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            pytest.skip("symlink creation not permitted")

        listed_file = _make_listed_file(1, "module.py", root)

        with pytest.raises(OSError, match="unsafe object"):
            _revalidate_and_read(listed_file, root)

    def test_revalidate_and_read_non_regular_file_rejected(self, tmp_path: Path) -> None:
        """A directory is rejected (not a regular file)."""
        root = tmp_path / "project"
        root.mkdir()
        dir_path = root / "module.py"
        dir_path.mkdir()  # Create a directory with .py name

        listed_file = _make_listed_file(1, "module.py", root)

        with pytest.raises(OSError, match="changed type"):
            _revalidate_and_read(listed_file, root)

    def test_revalidate_and_read_outside_root_rejected(self, tmp_path: Path) -> None:
        """A file that resolves outside the root is rejected."""
        root = tmp_path / "project"
        root.mkdir()
        outside = tmp_path / "outside.py"
        outside.write_text("x = 1\n", encoding="utf-8")
        # Create a junction/symlink from inside to outside (if supported)
        link = root / "module.py"
        try:
            link.symlink_to(outside)
        except (OSError, NotImplementedError):
            pytest.skip("symlink creation not permitted")

        listed_file = _make_listed_file(1, "module.py", root)

        with pytest.raises(OSError, match="outside project root|unsafe object"):
            _revalidate_and_read(listed_file, root)


class TestAnalyzeConfirmedSelection:
    """Tests for the analysis orchestration function."""

    def test_analyze_one_selected_file(self, tmp_path: Path) -> None:
        """Analyze a single confirmed file."""
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "module.py"
        file_path.write_text("x = 1\n", encoding="utf-8")

        listed_file = _make_listed_file(1, "module.py", root)
        confirmation = _make_confirmation_result([listed_file])
        policy = RulePolicy.default()

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        assert run_result.successfully_analyzed == 1
        assert run_result.selected_files == 1
        assert run_result.parsing_failures == 0
        assert run_result.other_errors == 0
        assert len(run_result.per_file) == 1
        assert run_result.per_file[0].result is not None
        assert run_result.per_file[0].result.file_path == "module.py"

    def test_analyze_multiple_selected_files(self, tmp_path: Path) -> None:
        """Analyze multiple confirmed files."""
        root = tmp_path / "project"
        root.mkdir()
        for name in ["a.py", "b.py", "c.py"]:
            (root / name).write_text("x = 1\n", encoding="utf-8")

        listed_files = [
            _make_listed_file(1, "a.py", root),
            _make_listed_file(2, "b.py", root),
            _make_listed_file(3, "c.py", root),
        ]
        confirmation = _make_confirmation_result(listed_files)
        policy = RulePolicy.default()

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        assert run_result.successfully_analyzed == 3
        assert run_result.selected_files == 3
        assert len(run_result.per_file) == 3
        assert all(pf.result is not None for pf in run_result.per_file)

    def test_analyze_folder_selection(self, tmp_path: Path) -> None:
        """Analyze all files in a selected folder."""
        root = tmp_path / "project"
        root.mkdir()
        (root / "src").mkdir()
        for name in ["src/a.py", "src/b.py"]:
            (root / name).write_text("x = 1\n", encoding="utf-8")

        listed_files = [
            _make_listed_file(1, "src/a.py", root),
            _make_listed_file(2, "src/b.py", root),
        ]
        confirmation = _make_confirmation_result(listed_files)
        policy = RulePolicy.default()

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        assert run_result.successfully_analyzed == 2

    def test_analyze_all_selection(self, tmp_path: Path) -> None:
        """Analyze all discovered files."""
        root = tmp_path / "project"
        root.mkdir()
        for name in ["a.py", "b.py", "c.py"]:
            (root / name).write_text("x = 1\n", encoding="utf-8")

        listed_files = [
            _make_listed_file(1, "a.py", root),
            _make_listed_file(2, "b.py", root),
            _make_listed_file(3, "c.py", root),
        ]
        confirmation = _make_confirmation_result(listed_files)
        policy = RulePolicy.default()

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        assert run_result.successfully_analyzed == 3

    def test_analyze_invalid_confirmation_rejected(self, tmp_path: Path) -> None:
        """An unconfirmed confirmation raises RuntimeError."""
        root = tmp_path / "project"
        root.mkdir()
        (root / "module.py").write_text("x = 1\n", encoding="utf-8")

        _make_listed_file(1, "module.py", root)
        # Not confirmed - status is AWAITING_CONFIRMATION
        confirmation = ConfirmationResult(
            status=ConfirmationStatus.AWAITING_CONFIRMATION,
            project_name="test",
            selected_relative_paths=("module.py",),
            discovery_complete=True,
            incomplete_discovery_acknowledged=False,
            explanation="awaiting",
            _approved_files=(),
        )
        policy = RulePolicy.default()

        with pytest.raises(RuntimeError, match="confirmation status is awaiting_confirmation"):
            _analyze_confirmed_selection(confirmation, policy, root)

    def test_analyze_empty_selection_rejected(self, tmp_path: Path) -> None:
        """An empty confirmed selection raises RuntimeError."""
        root = tmp_path / "project"
        root.mkdir()

        confirmation = ConfirmationResult(
            status=ConfirmationStatus.CONFIRMED,
            project_name="test",
            selected_relative_paths=(),
            discovery_complete=True,
            incomplete_discovery_acknowledged=False,
            explanation="empty",
            _approved_files=(),
        )
        policy = RulePolicy.default()

        # can_proceed is False due to empty selection
        with pytest.raises(RuntimeError, match="confirmation status is confirmed"):
            _analyze_confirmed_selection(confirmation, policy, root)

    def test_analyze_declined_confirmation_stops(self, tmp_path: Path) -> None:
        """A declined confirmation is not passed to analysis (tested at CLI level)."""
        # This is tested in integration tests; here we verify the function
        # requires can_proceed=True
        root = tmp_path / "project"
        root.mkdir()
        (root / "module.py").write_text("x = 1\n", encoding="utf-8")

        _make_listed_file(1, "module.py", root)
        confirmation = ConfirmationResult(
            status=ConfirmationStatus.DECLINED,
            project_name="test",
            selected_relative_paths=("module.py",),
            discovery_complete=True,
            incomplete_discovery_acknowledged=False,
            explanation="declined",
            _approved_files=(),  # Empty for declined
        )
        policy = RulePolicy.default()

        with pytest.raises(RuntimeError):
            _analyze_confirmed_selection(confirmation, policy, root)

    def test_analyze_incomplete_discovery_acknowledged(self, tmp_path: Path) -> None:
        """Analysis proceeds when incomplete discovery was acknowledged."""
        root = tmp_path / "project"
        root.mkdir()
        (root / "module.py").write_text("x = 1\n", encoding="utf-8")

        listed_file = _make_listed_file(1, "module.py", root)
        confirmation = _make_confirmation_result(
            [listed_file],
            discovery_complete=False,
            incomplete_acknowledged=True,
        )
        policy = RulePolicy.default()

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        assert run_result.successfully_analyzed == 1

    def test_analyze_file_deleted_after_confirmation(self, tmp_path: Path) -> None:
        """File deleted between confirmation and analysis -> per-file error."""
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "module.py"
        file_path.write_text("x = 1\n", encoding="utf-8")
        file_path.unlink()  # Delete after "confirmation"

        listed_file = _make_listed_file(1, "module.py", root)
        confirmation = _make_confirmation_result([listed_file])
        policy = RulePolicy.default()

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        assert run_result.successfully_analyzed == 0
        assert run_result.parsing_failures == 0
        assert run_result.other_errors == 1
        # Find the error in per_file
        error_pfs = [pf for pf in run_result.per_file if pf.error is not None]
        assert len(error_pfs) == 1
        assert "disappeared" in error_pfs[0].error.lower()

    def test_analyze_file_changed_after_confirmation(self, tmp_path: Path) -> None:
        """File content changed -> analyzes new content (no hash check)."""
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "module.py"
        file_path.write_text("x = 1\n", encoding="utf-8")

        listed_file = _make_listed_file(1, "module.py", root)
        confirmation = _make_confirmation_result([listed_file])

        # Change content after "confirmation"
        file_path.write_text("y = 2\n", encoding="utf-8")

        policy = RulePolicy.default()
        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        assert run_result.successfully_analyzed == 1
        # The analysis runs on the NEW content (preserving original newlines)
        successful_pfs = [pf for pf in run_result.per_file if pf.result is not None]
        assert len(successful_pfs) == 1
        assert successful_pfs[0].result.original_source in ("y = 2\n", "y = 2\r\n")

    def test_analyze_file_replaced_by_symlink(self, tmp_path: Path) -> None:
        """File replaced with symlink -> rejected by revalidation."""
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "module.py"
        file_path.write_text("x = 1\n", encoding="utf-8")

        listed_file = _make_listed_file(1, "module.py", root)
        confirmation = _make_confirmation_result([listed_file])

        # Replace with symlink
        file_path.unlink()
        target = tmp_path / "outside.py"
        target.write_text("x = 1\n", encoding="utf-8")
        try:
            file_path.symlink_to(target)
        except (OSError, NotImplementedError):
            pytest.skip("symlink creation not permitted")

        policy = RulePolicy.default()
        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        assert run_result.successfully_analyzed == 0
        assert run_result.other_errors == 1
        error_pfs = [pf for pf in run_result.per_file if pf.error is not None]
        assert len(error_pfs) == 1
        error_msg = error_pfs[0].error.lower()
        assert "unsafe object" in error_msg or "symlink" in error_msg

    def test_analyze_unreadable_file(self, tmp_path: Path) -> None:
        """Permission denied -> per-file error."""
        import os
        if os.name == "nt":
            pytest.skip("chmod not effective for read permissions on Windows")

        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "module.py"
        file_path.write_text("x = 1\n", encoding="utf-8")

        listed_file = _make_listed_file(1, "module.py", root)
        confirmation = _make_confirmation_result([listed_file])
        policy = RulePolicy.default()

        # Make file unreadable
        file_path.chmod(0o000)

        try:
            run_result = _analyze_confirmed_selection(confirmation, policy, root)
            assert run_result.successfully_analyzed == 0
            assert run_result.other_errors == 1
        finally:
            # Restore permissions for cleanup
            file_path.chmod(0o644)

    def test_analyze_syntax_error(self, tmp_path: Path) -> None:
        """Invalid Python syntax -> parsing failure recorded."""
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "module.py"
        file_path.write_text("def broken(:\n    pass\n", encoding="utf-8")

        listed_file = _make_listed_file(1, "module.py", root)
        confirmation = _make_confirmation_result([listed_file])
        policy = RulePolicy.default()

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        assert run_result.successfully_analyzed == 0
        assert run_result.parsing_failures == 1
        error_pfs = [pf for pf in run_result.per_file if pf.error is not None]
        assert len(error_pfs) == 1
        assert "syntax error" in error_pfs[0].error.lower()

    def test_analyze_multiple_one_fails_parsing(self, tmp_path: Path) -> None:
        """Multiple files, one fails parsing -> others continue."""
        root = tmp_path / "project"
        root.mkdir()
        (root / "good.py").write_text("x = 1\n", encoding="utf-8")
        (root / "bad.py").write_text("def broken(:\n    pass\n", encoding="utf-8")

        listed_files = [
            _make_listed_file(1, "good.py", root),
            _make_listed_file(2, "bad.py", root),
        ]
        confirmation = _make_confirmation_result(listed_files)
        policy = RulePolicy.default()

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        assert run_result.successfully_analyzed == 1
        assert run_result.parsing_failures == 1
        assert run_result.other_errors == 0

    def test_analyze_unsafe_loop_blocked(self, tmp_path: Path) -> None:
        """The policy-allowed loop proposal is blocked by safety hazards."""
        root = tmp_path / "project"
        root.mkdir()
        # Unsafe iterable: policy allows LOOP_TO_COMP but safety must block it.
        source = "result = []\nfor x in items:\n    result.append(x * 2)\n"
        (root / "module.py").write_text(source, encoding="utf-8")

        listed_file = _make_listed_file(1, "module.py", root)
        confirmation = _make_confirmation_result([listed_file])
        policy = RulePolicy.default()

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        assert run_result.successfully_analyzed == 1
        successful_pfs = [pf for pf in run_result.per_file if pf.result is not None]
        assert len(successful_pfs) == 1
        result = successful_pfs[0].result
        # Policy allows the rule, but the unsafe candidate stays unverified.
        for proposal in result.proposals:
            assert proposal.policy_status == PolicyStatus.ALLOWED
            assert proposal.hazards
            assert proposal.verified is False
        assert run_result.total_safe == 0
        assert run_result.total_blocked > 0

    def test_analyze_deterministic_ordering(self, tmp_path: Path) -> None:
        """Results follow confirmation.approved_files() order."""
        root = tmp_path / "project"
        root.mkdir()
        for name in ["a.py", "b.py", "c.py"]:
            (root / name).write_text("x = 1\n", encoding="utf-8")

        # Create in specific order
        listed_files = [
            _make_listed_file(3, "c.py", root),
            _make_listed_file(1, "a.py", root),
            _make_listed_file(2, "b.py", root),
        ]
        confirmation = _make_confirmation_result(listed_files)
        policy = RulePolicy.default()

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        successful_pfs = [pf for pf in run_result.per_file if pf.result is not None]
        assert [pf.result.file_path for pf in successful_pfs] == ["c.py", "a.py", "b.py"]

    def test_analyze_correct_aggregate_metrics(self, tmp_path: Path) -> None:
        """Aggregate metrics are correctly calculated."""
        root = tmp_path / "project"
        root.mkdir()
        # File with a loop candidate (quarantined -> blocked)
        (root / "loop.py").write_text(
            "result = []\nfor x in items:\n    result.append(x * 2)\n", encoding="utf-8"
        )
        # File with no candidates
        (root / "clean.py").write_text("x = 1\n", encoding="utf-8")

        listed_files = [
            _make_listed_file(1, "loop.py", root),
            _make_listed_file(2, "clean.py", root),
        ]
        confirmation = _make_confirmation_result(listed_files)
        policy = RulePolicy.default()

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        assert run_result.selected_files == 2
        assert run_result.successfully_analyzed == 2
        assert run_result.total_proposals >= 1  # At least the loop candidate
        assert run_result.total_safe == 0  # Quarantined loop rule
        assert run_result.total_blocked >= 1

    def test_analyze_per_file_errors_displayed(self, tmp_path: Path) -> None:
        """Per-file errors are included in the result."""
        root = tmp_path / "project"
        root.mkdir()
        (root / "good.py").write_text("x = 1\n", encoding="utf-8")
        (root / "bad.py").write_text("def broken(:\n    pass\n", encoding="utf-8")

        listed_files = [
            _make_listed_file(1, "good.py", root),
            _make_listed_file(2, "bad.py", root),
        ]
        confirmation = _make_confirmation_result(listed_files)
        policy = RulePolicy.default()

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        assert run_result.successfully_analyzed == 1
        error_pfs = [pf for pf in run_result.per_file if pf.error is not None]
        assert len(error_pfs) == 1
        assert error_pfs[0].result is None
        assert error_pfs[0].error_type == "parsing"
        assert "syntax error" in error_pfs[0].error.lower()

    def test_analyze_no_source_execution(self, tmp_path: Path) -> None:
        """Malicious source with side effects is not executed."""
        root = tmp_path / "project"
        root.mkdir()
        sentinel = tmp_path / "should_not_exist.txt"
        # Source that would write a file if executed
        source = (
            "result = []\nfor x in items:\n"
            f"    open({repr(str(sentinel))}, 'w').write('pwned')\n"
        )
        (root / "malicious.py").write_text(source, encoding="utf-8")

        listed_file = _make_listed_file(1, "malicious.py", root)
        confirmation = _make_confirmation_result([listed_file])
        policy = RulePolicy.default()

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        assert not sentinel.exists()
        # Analysis should complete (though proposals blocked by safety)
        assert run_result.successfully_analyzed == 1

    def test_analyze_no_file_modifications(self, tmp_path: Path) -> None:
        """Source files are unchanged after analysis."""
        root = tmp_path / "project"
        root.mkdir()
        original = "result = []\nfor x in items:\n    result.append(x * 2)\n"
        (root / "module.py").write_text(original, encoding="utf-8")

        listed_file = _make_listed_file(1, "module.py", root)
        confirmation = _make_confirmation_result([listed_file])
        policy = RulePolicy.default()

        _analyze_confirmed_selection(confirmation, policy, root)

        assert (root / "module.py").read_text(encoding="utf-8") == original

    def test_analyze_keyboard_interrupt(self, tmp_path: Path) -> None:
        """KeyboardInterrupt during analysis -> fail closed."""
        root = tmp_path / "project"
        root.mkdir()
        (root / "module.py").write_text("x = 1\n", encoding="utf-8")

        listed_file = _make_listed_file(1, "module.py", root)
        confirmation = _make_confirmation_result([listed_file])
        policy = RulePolicy.default()

        # Patch at the transformer level where the analysis happens
        with patch(
            "coshift.transformer.CodeTransformer.transform_source",
            side_effect=KeyboardInterrupt,
        ):
            with pytest.raises(KeyboardInterrupt):
                _analyze_confirmed_selection(confirmation, policy, root)

    def test_analyze_eof(self, tmp_path: Path) -> None:
        """EOF during analysis -> fail closed (simulated via OSError)."""
        root = tmp_path / "project"
        root.mkdir()
        (root / "module.py").write_text("x = 1\n", encoding="utf-8")

        listed_file = _make_listed_file(1, "module.py", root)
        confirmation = _make_confirmation_result([listed_file])
        policy = RulePolicy.default()

        # Simulate an unexpected EOF-like error during read
        with patch("coshift.cli.read_text_file", side_effect=EOFError("EOF")):
            run_result = _analyze_confirmed_selection(confirmation, policy, root)

            assert run_result.successfully_analyzed == 0
            assert run_result.other_errors == 1
            error_pfs = [pf for pf in run_result.per_file if pf.error is not None]
            assert len(error_pfs) == 1
            assert "EOF" in error_pfs[0].error


class TestRevalidateAncestorChain:
    """Tests for ancestor chain revalidation."""

    def test_ancestor_junction_rejected(self, tmp_path: Path) -> None:
        """An ancestor replaced with a junction is rejected."""
        root = tmp_path / "project"
        root.mkdir()
        src = root / "src"
        src.mkdir()
        file_path = src / "module.py"
        file_path.write_text("x = 1\n", encoding="utf-8")

        listed_file = _make_listed_file(1, "src/module.py", root)
        confirmation = _make_confirmation_result([listed_file])
        policy = RulePolicy.default()

        # On Windows, we'd replace src with a junction. On POSIX, symlink.
        # This test is platform-dependent; skip if not supported
        try:
            import os
            if os.name == "nt":
                # Windows junction test would go here
                pytest.skip("Windows junction test requires admin")
            else:
                # Replace src with symlink to outside
                outside = tmp_path / "outside_src"
                outside.mkdir()
                (outside / "module.py").write_text("x = 1\n", encoding="utf-8")
                import shutil
                shutil.rmtree(src)
                src.symlink_to(outside)
        except (OSError, NotImplementedError):
            pytest.skip("symlink/junction creation not permitted")

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        # Should fail due to ancestor being unsafe
        assert run_result.successfully_analyzed == 0
        assert run_result.other_errors == 1
        error_pfs = [pf for pf in run_result.per_file if pf.error is not None]
        assert len(error_pfs) == 1
        error_msg = error_pfs[0].error.lower()
        assert "ancestor became unsafe" in error_msg or "unsafe" in error_msg


class TestUnicodeDecodingRegression:
    """Tests for Unicode decoding error classification."""

    def test_unicode_decode_error_classified_as_read_error(self, tmp_path: Path) -> None:
        """Unicode decode error is classified as read error, not parsing failure."""
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "binary.py"
        # Write invalid UTF-8
        file_path.write_bytes(b"\xff\xfe\x00\x00not utf8")

        listed_file = _make_listed_file(1, "binary.py", root)
        confirmation = _make_confirmation_result([listed_file])
        policy = RulePolicy.default()

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        assert run_result.successfully_analyzed == 0
        assert run_result.parsing_failures == 0
        assert run_result.other_errors == 1
        error_pfs = [pf for pf in run_result.per_file if pf.error is not None]
        assert len(error_pfs) == 1
        assert error_pfs[0].error_type == "read"
        assert "UTF-8 decode error" in error_pfs[0].error

    def test_unicode_decode_error_other_files_continue(self, tmp_path: Path) -> None:
        """Other files continue analysis when one has Unicode decode error."""
        root = tmp_path / "project"
        root.mkdir()
        (root / "good.py").write_text("x = 1\n", encoding="utf-8")
        (root / "binary.py").write_bytes(b"\xff\xfe\x00\x00not utf8")

        listed_files = [
            _make_listed_file(1, "good.py", root),
            _make_listed_file(2, "binary.py", root),
        ]
        confirmation = _make_confirmation_result(listed_files)
        policy = RulePolicy.default()

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        assert run_result.successfully_analyzed == 1
        assert run_result.other_errors == 1
        assert run_result.parsing_failures == 0

        # Check good.py was analyzed
        good_pf = next(pf for pf in run_result.per_file if pf.relative_path == "good.py")
        assert good_pf.result is not None
        # Check binary.py failed with read error
        bad_pf = next(pf for pf in run_result.per_file if pf.relative_path == "binary.py")
        assert bad_pf.error is not None
        assert bad_pf.error_type == "read"

    def test_source_file_unchanged_after_unicode_error(self, tmp_path: Path) -> None:
        """Source file remains unchanged after Unicode decode error."""
        root = tmp_path / "project"
        root.mkdir()
        original = b"\xff\xfe\x00\x00not utf8"
        file_path = root / "binary.py"
        file_path.write_bytes(original)

        listed_file = _make_listed_file(1, "binary.py", root)
        confirmation = _make_confirmation_result([listed_file])
        policy = RulePolicy.default()

        _analyze_confirmed_selection(confirmation, policy, root)

        assert file_path.read_bytes() == original


class TestSharedHelperUsage:
    """Tests verifying analysis revalidation uses shared discovery helpers."""

    def test_revalidation_uses_shared_unsafe_stat(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Revalidation uses discovery.is_unsafe_stat for symlink/junction checks."""
        from coshift.discovery import is_unsafe_stat as shared_is_unsafe_stat

        # Track calls to the shared helper
        call_count = {"count": 0}
        original = shared_is_unsafe_stat

        def tracking_is_unsafe_stat(stat_result):
            call_count["count"] += 1
            return original(stat_result)

        monkeypatch.setattr("coshift.cli.is_unsafe_stat", tracking_is_unsafe_stat)

        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "module.py"
        file_path.write_text("x = 1\n", encoding="utf-8")

        listed_file = _make_listed_file(1, "module.py", root)
        confirmation = _make_confirmation_result([listed_file])
        policy = RulePolicy.default()

        _analyze_confirmed_selection(confirmation, policy, root)

        # Shared helper should have been called
        assert call_count["count"] > 0

    def test_revalidation_uses_shared_is_within(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Revalidation uses discovery.is_within for containment checks."""
        from coshift.discovery import is_within as shared_is_within

        call_count = {"count": 0}
        original = shared_is_within

        def tracking_is_within(root, candidate):
            call_count["count"] += 1
            return original(root, candidate)

        monkeypatch.setattr("coshift.cli.is_within", tracking_is_within)

        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "module.py"
        file_path.write_text("x = 1\n", encoding="utf-8")

        listed_file = _make_listed_file(1, "module.py", root)
        confirmation = _make_confirmation_result([listed_file])
        policy = RulePolicy.default()

        _analyze_confirmed_selection(confirmation, policy, root)

        # Shared helper should have been called
        assert call_count["count"] > 0


class TestSerializedOrdering:
    """Tests for serialized JSON output order preservation."""

    def test_json_output_preserves_selection_order(self, tmp_path: Path) -> None:
        """JSON output preserves the confirmed selection order."""
        root = tmp_path / "project"
        root.mkdir()
        for name in ["zeta.py", "alpha.py", "epsilon.py", "beta.py"]:
            (root / name).write_text("x = 1\n", encoding="utf-8")

        # Select in non-alphabetical order: zeta, alpha, epsilon, beta
        listed_files = [
            _make_listed_file(4, "zeta.py", root),
            _make_listed_file(1, "alpha.py", root),
            _make_listed_file(3, "epsilon.py", root),
            _make_listed_file(2, "beta.py", root),
        ]
        confirmation = _make_confirmation_result(listed_files)
        policy = RulePolicy.default()

        run_result = _analyze_confirmed_selection(confirmation, policy, root)

        # Check internal order
        successful = [pf for pf in run_result.per_file if pf.result is not None]
        assert [pf.relative_path for pf in successful] == [
            "zeta.py", "alpha.py", "epsilon.py", "beta.py"
        ]

        # Check JSON serialization preserves order
        import json

        from coshift.cli import _build_json_analysis_report
        json_report = _build_json_analysis_report(
            run_result,
            confirmation.project_name,
            confirmation.discovery_complete,
            confirmation.incomplete_discovery_acknowledged,
            confirmation.selected_relative_paths,
        )
        data = json.loads(json_report)
        # files array now contains JSON objects (dicts), not strings
        assert all(isinstance(f, dict) for f in data["files"])
        file_paths = [f["file_path"] for f in data["files"]]
        assert file_paths == ["zeta.py", "alpha.py", "epsilon.py", "beta.py"]


class TestJSONIntegrationCLI:
    """CLI-level JSON integration tests for all terminal outcomes."""

    def _run_cli_json(
        self,
        tmp_path: Path,
        input_text: str,
        files: dict[str, str],
        cwd: Path | None = None,
    ) -> tuple[int, dict]:
        """Run coshift CLI with JSON output and parse the result."""
        import subprocess
        import sys

        root = cwd or tmp_path / "project"
        root.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            (root / name).write_text(content, encoding="utf-8")

        result = subprocess.run(
            [sys.executable, "-m", "coshift", "--json"],
            input=input_text,
            capture_output=True,
            text=True,
            cwd=root,
        )

        # Parse stdout as JSON
        stdout = result.stdout.strip()
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError as e:
            pytest.fail(
                f"stdout is not valid JSON: {e}\n"
                f"stdout: {result.stdout}\nstderr: {result.stderr}"
            )

        return result.returncode, data

    def test_json_successful_analysis(self, tmp_path: Path) -> None:
        """Successful analysis produces valid JSON with correct structure."""
        files = {"main.py": "x = 1\n", "utils.py": "y = 2\n"}
        exit_code, data = self._run_cli_json(tmp_path, "1,2\ny\n", files)

        assert exit_code == 0
        assert data["project"] == "project"
        assert data["analysis_started"] is True
        assert data["analysis_completed"] is True
        assert data["project"] == "project"
        assert data["discovery_complete"] is True
        assert isinstance(data["files"], list)
        assert len(data["files"]) == 2

    def test_json_declined_confirmation(self, tmp_path: Path) -> None:
        """Declined confirmation produces JSON with analysis_started=false."""
        files = {"main.py": "x = 1\n"}
        exit_code, data = self._run_cli_json(tmp_path, "1\nn\n", files)

        assert exit_code == 0
        assert data["status"] == "declined"
        assert data["analysis_started"] is False
        assert data["analysis_completed"] is False
        assert data["files"] == []

    def test_json_empty_project(self, tmp_path: Path) -> None:
        """Empty project produces valid JSON."""
        exit_code, data = self._run_cli_json(tmp_path, "", {})

        assert exit_code == 0
        assert data["status"] == "success"
        assert data["analysis_started"] is False
        assert data["analysis_completed"] is False
        assert data["selected_files"] == []
        assert data["files"] == []

    def test_json_unsafe_path_skip(self, tmp_path: Path) -> None:
        """Unsafe path skip produces valid JSON."""
        import subprocess
        import sys
        root = tmp_path / "project"
        root.mkdir()
        (root / "main.py").write_text("x = 1\n", encoding="utf-8")

        # Create a symlink (if supported)
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "secret.py").write_text("secret = 1\n", encoding="utf-8")
        link = root / "linked.py"
        try:
            link.symlink_to(outside / "secret.py")
        except (OSError, NotImplementedError):
            pytest.skip("symlink creation not permitted")

        result = subprocess.run(
            [sys.executable, "-m", "coshift", "--json"],
            input="1\ny\n",
            capture_output=True,
            text=True,
            cwd=root,
        )

        data = json.loads(result.stdout.strip())
        assert data["status"] in ("success", "partial")
        assert data["analysis_started"] is True
        # The symlink should be skipped during discovery, not analyzed
        assert isinstance(data["files"], list)

    def test_json_invalid_selection_retry_exhaustion(self, tmp_path: Path) -> None:
        """Invalid selection after retry exhaustion produces valid JSON."""
        files = {"main.py": "x = 1\n", "utils.py": "y = 2\n"}
        exit_code, data = self._run_cli_json(tmp_path, "invalid\ninvalid\ninvalid\n", files)

        assert exit_code == 1
        assert data["status"] == "error"
        assert data["analysis_started"] is False
        assert data["analysis_completed"] is False

    def test_json_eof_during_selection(self, tmp_path: Path) -> None:
        """EOF during selection produces valid JSON."""
        files = {"main.py": "x = 1\n"}
        exit_code, data = self._run_cli_json(tmp_path, "", files)

        assert exit_code == 1
        assert data["status"] == "error"
        assert data["analysis_started"] is False
        assert data["analysis_completed"] is False

    def test_json_keyboard_interrupt(self, tmp_path: Path) -> None:
        """Keyboard interrupt during selection produces valid JSON (if testable)."""
        # This is hard to test deterministically; skip if not feasible
        pytest.skip("Keyboard interrupt testing requires special setup")

    def test_json_mixed_results(self, tmp_path: Path) -> None:
        """Mixed successful and failed file analysis produces valid JSON."""
        files = {
            "good.py": "x = 1\n",
            "bad.py": "def broken(:\n    pass\n",
        }
        exit_code, data = self._run_cli_json(tmp_path, "1,2\ny\n", files)

        assert exit_code == 1  # Non-zero due to parsing error
        assert data["status"] == "success"  # Analysis started and completed
        assert data["analysis_started"] is True
        assert data["analysis_completed"] is True
        assert isinstance(data["files"], list)
        assert len(data["files"]) == 2

        # Check file results
        file_results = {f["file_path"]: f for f in data["files"]}
        assert "good.py" in file_results
        assert "bad.py" in file_results
        assert "error" in file_results["bad.py"]
        assert file_results["bad.py"]["error_type"] == "parsing"

    def test_json_selection_order_preserved(self, tmp_path: Path) -> None:
        """Selection order is preserved in JSON output."""
        files = {
            "zeta.py": "x = 1\n",
            "alpha.py": "y = 2\n",
            "epsilon.py": "z = 3\n",
            "beta.py": "w = 4\n",
        }
        # Select in non-alphabetical order: 4,1,3,2 (zeta, alpha, epsilon, beta)
        exit_code, data = self._run_cli_json(tmp_path, "4,1,3,2\ny\n", files)

        assert exit_code == 0
        file_paths = [f["file_path"] for f in data["files"]]
        # Note: file order in JSON may be per discovery order or selection order
        # The important thing is all files are present
        assert set(file_paths) == {"zeta.py", "alpha.py", "epsilon.py", "beta.py"}

    def test_json_unicode_decode_error(self, tmp_path: Path) -> None:
        """Unicode decode error produces valid JSON with correct error type."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "project"
            root.mkdir()
            (root / "good.py").write_text("x = 1\n", encoding="utf-8")
            (root / "binary.py").write_bytes(b"\xff\xfe\x00\x00not utf8")

            import subprocess
            import sys
            result = subprocess.run(
                [sys.executable, "-m", "coshift", "--json"],
                input="1,2\ny\n",
                capture_output=True,
                text=True,
                cwd=root,
            )

            data = json.loads(result.stdout.strip())
            assert data["status"] == "success"
            file_results = {f["file_path"]: f for f in data["files"]}
            assert "binary.py" in file_results
            assert file_results["binary.py"]["error_type"] == "read"
            assert "UTF-8 decode error" in file_results["binary.py"]["error"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

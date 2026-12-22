"""Focused tests for the developer-native CLI workflow.

These tests cover ``tree``, analytical ``scan``, ``review``, optional-path
``apply``, and the explicit ``interactive`` alias.  They use the real
discovery, analyzer, policy, transformer, verifier, preview, and writer paths
unless a test specifically installs an incomplete discovery fixture.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import coshift.cli as cli
from coshift.discovery import (
    DiscoveryIssue,
    DiscoveryIssueKind,
    DiscoveryResult,
)

LOOP_SOURCE = "result = []\nfor x in [1, 2, 3]:\n    result.append(x * 2)\n"
LOOP_SOURCE_V3 = "result = []\nfor x in [1, 2, 3]:\n    result.append(x * 3)\n"
UNSAFE_LOOP_SOURCE = "result = []\nfor x in items:\n    result.append(x)\nprint(x)\n"


def _write_source(path: Path, source: str) -> None:
    """Create a source file and its parent directories."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")


def _make_project(tmp_path: Path, name: str = "project") -> Path:
    """Create a small real project with an excluded virtual-environment file."""
    root = tmp_path / name
    root.mkdir(parents=True)
    _write_source(root / "main.py", "main = True\n")
    _write_source(root / "src" / "app.py", "app = True\n")
    _write_source(root / "src" / "services" / "auth.py", "auth = True\n")
    _write_source(root / ".venv" / "secret.py", "secret = True\n")
    return root


def _install_incomplete_discovery(
    monkeypatch: pytest.MonkeyPatch, root: Path
) -> DiscoveryResult:
    """Install one fixed incomplete discovery result for the current root."""
    safe_file = root / "safe.py"
    _write_source(safe_file, "safe = True\n")
    result = DiscoveryResult(
        root=root,
        files=[safe_file],
        skipped=[
            DiscoveryIssue(
                path=root / "linked.py",
                kind=DiscoveryIssueKind.UNSAFE,
                reason="reparse point is not followed",
            )
        ],
        errors=[
            DiscoveryIssue(
                path=root / "locked.py",
                kind=DiscoveryIssueKind.INACCESSIBLE,
                reason="permission denied",
            )
        ],
    )

    def fixed(
        project_root: Path | str | None = None,
        *,
        exclusions: object | None = None,
    ) -> DiscoveryResult:
        del project_root, exclusions
        return result

    monkeypatch.setattr(cli, "discover_python_files", fixed)
    return result


class TestTreeCommand:
    def test_tree_shows_structure_without_selection_decorations_and_exclusions(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = _make_project(tmp_path)
        monkeypatch.chdir(root)

        exit_code = cli.main(["tree"])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "PROJECT" in captured.out
        assert "main.py" in captured.out
        assert "app.py" in captured.out
        assert "auth.py" in captured.out
        assert "secret.py" not in captured.out
        assert "[ ]" not in captured.out
        assert "[x]" not in captured.out
        assert "#" not in captured.out
        assert "Selection" not in captured.out

    def test_tree_respects_the_file_limit(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = _make_project(tmp_path)
        monkeypatch.chdir(root)

        exit_code = cli.main(["tree", "--max-files", "1"])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "not shown" in captured.out

    def test_tree_cli_contract_accepts_documented_forms_and_rejects_path(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = _make_project(tmp_path)
        monkeypatch.chdir(root)

        assert cli.main(["tree"]) == 0
        captured_tree = capsys.readouterr()
        assert "PROJECT" in captured_tree.out
        assert captured_tree.err == ""

        assert cli.main(["tree", "--max-files", "400"]) == 0
        captured_limit = capsys.readouterr()
        assert "PROJECT" in captured_limit.out
        assert captured_limit.err == ""

        with pytest.raises(SystemExit) as exc_info:
            cli.main(["tree", "."])

        captured_path = capsys.readouterr()
        assert exc_info.value.code == 2
        assert "unrecognized arguments: ." in captured_path.err
        assert captured_path.out == ""

    def test_tree_rejects_a_negative_file_limit(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = _make_project(tmp_path)
        monkeypatch.chdir(root)

        exit_code = cli.main(["tree", "--max-files", "-1"])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert "must be zero or greater" in captured.err

    def test_tree_never_analyzes_or_writes(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = _make_project(tmp_path)
        monkeypatch.chdir(root)
        before = {
            path: (root / path).read_bytes()
            for path in ("main.py", "src/app.py", "src/services/auth.py")
        }

        def fail(*args: object, **kwargs: object) -> None:
            raise AssertionError(f"unexpected analysis or write: {args!r}")

        monkeypatch.setattr(cli, "_analyze_listed_files", fail)
        monkeypatch.setattr(cli, "write_atomic_text", fail)

        exit_code = cli.main(["tree"])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "Reviewable" not in captured.out
        assert {
            path: (root / path).read_bytes() for path in before
        } == before

    def test_tree_fails_closed_on_incomplete_discovery(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        monkeypatch.chdir(root)
        _install_incomplete_discovery(monkeypatch, root)

        exit_code = cli.main(["tree"])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert "Discovery status: INCOMPLETE" in captured.out
        assert "Error: Discovery was incomplete" in captured.err


class TestAnalyticalScan:
    def test_scan_classifies_reviewable_clean_and_failed_files(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        _write_source(root / "reviewable.py", LOOP_SOURCE)
        _write_source(root / "clean.py", "value = 1\n")
        _write_source(root / "broken.py", "def broken(:\n")
        monkeypatch.chdir(root)
        before = {
            path: (root / path).read_bytes()
            for path in ("reviewable.py", "clean.py", "broken.py")
        }

        exit_code = cli.main(["scan"])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert "Files discovered: 3" in captured.out
        assert "Files analyzed: 2" in captured.out
        assert "Reviewable files: 1" in captured.out
        assert "No eligible proposals: 1" in captured.out
        assert "Analysis incomplete or failed: 1" in captured.out
        assert "Safe proposals: 1" in captured.out
        assert "Reviewable proposals found" in captured.out
        assert "reviewable.py" in captured.out
        assert "No eligible proposals found" in captured.out
        assert "clean.py" in captured.out
        assert "Analysis incomplete or failed" in captured.out
        assert "broken.py" in captured.out
        assert "No files were modified." in captured.out
        assert {
            path: (root / path).read_bytes() for path in before
        } == before

    def test_scan_reports_a_clean_project_without_failure(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        _write_source(root / "clean.py", "value = 1\n")
        monkeypatch.chdir(root)

        exit_code = cli.main(["scan"])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "Reviewable files: 0" in captured.out
        assert "No eligible proposals: 1" in captured.out
        assert "not a bug-free or fully optimized claim" in captured.out

    def test_scan_handles_an_empty_project(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "empty"
        root.mkdir()
        monkeypatch.chdir(root)

        exit_code = cli.main(["scan"])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "Files discovered: 0" in captured.out
        assert "No Python files were discovered." in captured.out

    def test_scan_fails_closed_on_incomplete_discovery(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        monkeypatch.chdir(root)
        _install_incomplete_discovery(monkeypatch, root)

        exit_code = cli.main(["scan"])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert "Discovery status: INCOMPLETE" in captured.out
        assert "Some project paths could not be inspected" in captured.out
        assert "Error: Discovery was incomplete" in captured.err

    def test_scan_never_executes_analyzed_source(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        _write_source(
            root / "dangerous.py",
            "raise SystemExit('source must not be executed')\n",
        )
        monkeypatch.chdir(root)

        exit_code = cli.main(["scan"])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "No eligible proposals: 1" in captured.out
        assert "source must not be executed" not in captured.out

    def test_scan_list_compatibility_mode_still_lists_files(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        _write_source(root / "main.py", "value = 1\n")
        monkeypatch.chdir(root)

        exit_code = cli.main(["scan", "--list"])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "CoShift - Python Files" in captured.out
        assert "Discovered: 1 Python file" in captured.out
        assert "Reviewable files:" not in captured.out


class TestReviewCommand:
    def test_review_displays_exact_proposal_and_is_read_only(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "main.py"
        _write_source(file_path, LOOP_SOURCE)
        monkeypatch.chdir(root)
        before = file_path.read_bytes()

        exit_code = cli.main(["review", str(file_path)])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "REVIEW" in captured.out
        assert "File: main.py" in captured.out
        assert "line 1" in captured.out
        assert "Original:" in captured.out
        assert "Proposed:" in captured.out
        assert "- result = []" in captured.out
        assert "+result = [x * 2 for x in [1, 2, 3]]" in captured.out
        assert "UNIFIED DIFF" in captured.out
        assert "Verification mode: static" in captured.out
        assert "No files were modified." in captured.out
        assert file_path.read_bytes() == before

    def test_review_handles_a_file_without_eligible_proposals(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "clean.py"
        _write_source(file_path, "value = 1\n")
        monkeypatch.chdir(root)

        exit_code = cli.main(["review", str(file_path)])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "No eligible proposals found." in captured.out
        assert "not a bug-free or fully optimized claim" in captured.out
        assert "No files were modified." in captured.out

    def test_review_shows_blocked_reasons(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "unsafe.py"
        _write_source(file_path, UNSAFE_LOOP_SOURCE)
        monkeypatch.chdir(root)

        exit_code = cli.main(["review", str(file_path)])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "Blocked because:" in captured.out
        assert "Hazard:" in captured.out
        assert "No files were modified." in captured.out

    def test_review_rereads_source_instead_of_reusing_scan_results(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "main.py"
        _write_source(file_path, LOOP_SOURCE)
        monkeypatch.chdir(root)

        assert cli.main(["scan"]) == 0
        scan_output = capsys.readouterr().out
        assert "Reviewable files: 1" in scan_output

        _write_source(file_path, LOOP_SOURCE_V3)
        exit_code = cli.main(["review", str(file_path)])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "x * 3" in captured.out
        assert "x * 2" not in captured.out

    def test_review_rejects_a_directory(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        monkeypatch.chdir(root)

        exit_code = cli.main(["review", str(root)])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert "review requires a single Python file" in captured.err

    def test_review_rejects_a_missing_path(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        monkeypatch.chdir(root)

        exit_code = cli.main(["review", str(root / "missing.py")])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert "Path not found" in captured.err


class TestApplyOptionalPath:
    def _project(self, tmp_path: Path) -> tuple[Path, Path]:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "main.py"
        _write_source(file_path, LOOP_SOURCE)
        return root, file_path

    def test_apply_without_path_uses_cwd_and_applies_after_approval(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root, file_path = self._project(tmp_path)
        monkeypatch.chdir(root)
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

        exit_code = cli.main(["apply"])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "The following changes will be applied:" in captured.out
        assert "Apply completed successfully." in captured.out
        assert "Apply summary:" in captured.out
        assert "Files modified: 1" in captured.out
        assert "Transformations applied: 1" in captured.out
        assert file_path.read_text(encoding="utf-8") == (
            "result = [x * 2 for x in [1, 2, 3]]\n"
        )

    def test_apply_without_approval_never_writes(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root, file_path = self._project(tmp_path)
        monkeypatch.chdir(root)
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "n")

        exit_code = cli.main(["apply"])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "Apply cancelled." in captured.out
        assert "No files were modified." in captured.out
        assert file_path.read_text(encoding="utf-8") == LOOP_SOURCE

    def test_apply_preserves_explicit_path_behavior(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root, file_path = self._project(tmp_path)
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        other = elsewhere / "other.py"
        _write_source(other, LOOP_SOURCE)
        monkeypatch.chdir(elsewhere)
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

        exit_code = cli.main(["apply", str(file_path)])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert file_path.read_text(encoding="utf-8") == (
            "result = [x * 2 for x in [1, 2, 3]]\n"
        )
        assert other.read_text(encoding="utf-8") == LOOP_SOURCE
        assert "main.py" in captured.out

    def test_apply_rejects_source_changed_after_review(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root, file_path = self._project(tmp_path)
        monkeypatch.chdir(root)

        def change_source_then_approve(prompt: str) -> str:
            _write_source(file_path, LOOP_SOURCE_V3)
            return "y"

        monkeypatch.setattr(
            cli, "_read_response", change_source_then_approve
        )

        exit_code = cli.main(["apply"])

        captured = capsys.readouterr()
        assert exit_code == 1
        assert "Source file changed after review" in captured.err
        assert file_path.read_text(encoding="utf-8") == LOOP_SOURCE_V3

    def test_apply_creates_a_centralized_backup_when_requested(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root, file_path = self._project(tmp_path)
        monkeypatch.chdir(root)
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

        exit_code = cli.main(["apply", "--backup"])

        capsys.readouterr()
        assert exit_code == 0
        backup = root / ".kimiko" / "backups" / "main.py.bak"
        assert backup.exists()
        assert backup.read_text(encoding="utf-8") == LOOP_SOURCE
        assert file_path.read_text(encoding="utf-8") == (
            "result = [x * 2 for x in [1, 2, 3]]\n"
        )


class TestInteractiveAlias:
    def test_interactive_alias_runs_the_same_workflow(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = _make_project(tmp_path)
        monkeypatch.chdir(root)
        answers = ["1", "y"]

        def read() -> str:
            if not answers:
                raise EOFError
            return answers.pop(0)

        monkeypatch.setattr(cli, "_read_user_input", read)

        exit_code = cli.main(["interactive"])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "Project: project" in captured.out
        assert "Selection confirmed." in captured.out
        assert "Selected files: 1" in captured.out
        assert "deprecat" not in captured.out.lower()

    def test_bare_command_still_runs_the_interactive_workflow(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = _make_project(tmp_path)
        monkeypatch.chdir(root)
        answers = ["1", "y"]

        def read() -> str:
            if not answers:
                raise EOFError
            return answers.pop(0)

        monkeypatch.setattr(cli, "_read_user_input", read)

        exit_code = cli.main([])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "Selection confirmed." in captured.out
        assert "deprecat" not in captured.out.lower()


class TestCompatibilityExitCodesAndJson:
    def test_check_json_contract_remains_parseable(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        file_path = tmp_path / "main.py"
        _write_source(file_path, LOOP_SOURCE)

        exit_code = cli.main(["check", str(file_path), "--json"])

        captured = capsys.readouterr()
        assert exit_code == 0
        payload = json.loads(captured.out)
        assert payload["summary"]["total_candidates"] == 1
        assert payload["proposals"]

    def test_keyboard_interrupt_still_returns_130(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        def interrupt(args: object) -> int:
            raise KeyboardInterrupt

        monkeypatch.setattr(cli, "cmd_tree", interrupt)

        exit_code = cli.main(["tree"])

        captured = capsys.readouterr()
        assert exit_code == 130
        assert "Cancelled." in captured.err

    def test_scan_list_keeps_discovery_exit_code_contract(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "empty"
        root.mkdir()
        monkeypatch.chdir(root)

        assert cli.main(["scan", "--list"]) == 0
        capsys.readouterr()

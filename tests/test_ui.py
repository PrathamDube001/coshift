"""Focused tests for the presentation-only CoShift UI package."""

from __future__ import annotations

import io
import re
from pathlib import Path

import pytest

import coshift.cli as cli
from coshift.discovery import (
    DiscoveryIssue,
    DiscoveryIssueKind,
    DiscoveryResult,
)
from coshift.listing import ProjectListing, build_listing
from coshift.selection import select_files
from coshift.ui import (
    AnalysisSummaryData,
    ReviewCandidate,
    Theme,
    detect_color,
    render_analysis_screen,
    render_apply_summary,
    render_completion,
    render_diff,
    render_discovery_screen,
    render_header,
    render_project_tree,
    render_review_screen,
)

PLAIN = Theme(enabled=False, width=80)
NARROW = Theme(enabled=False, width=40)


def _listing(root: Path, relative_paths: tuple[str, ...]) -> ProjectListing:
    """Build a listing from paths without touching the filesystem."""
    return build_listing(
        DiscoveryResult(
            root=root,
            files=[root.joinpath(*relative.split("/")) for relative in relative_paths],
        )
    )


def _project_listing(root: Path) -> ProjectListing:
    """Return a nested listing with root, source, and test files."""
    return _listing(
        root,
        (
            "main.py",
            "config.py",
            "src/calculator.py",
            "src/services/auth.py",
            "tests/test_main.py",
        ),
    )


def _install_answers(
    monkeypatch: pytest.MonkeyPatch,
    answers: list[str],
) -> None:
    """Supply answers to the interactive prompt, then raise EOF."""
    pending = list(answers)

    def read() -> str:
        if not pending:
            raise EOFError
        return pending.pop(0)

    monkeypatch.setattr(cli, "_read_user_input", read)


class TestTheme:
    def test_disabled_theme_never_emits_ansi(self) -> None:
        assert PLAIN.accent("COSHIFT") == "COSHIFT"
        assert PLAIN.ok("ok") == "ok"
        assert PLAIN.warn("warn") == "warn"
        assert PLAIN.error("error") == "error"
        assert PLAIN.muted("muted") == "muted"

    def test_enabled_theme_emits_palette_roles(self) -> None:
        theme = Theme(enabled=True, width=80)

        assert "\033[95m" in theme.accent("COSHIFT")
        assert "\033[92m" in theme.ok("ok")
        assert "\033[93m" in theme.warn("warn")
        assert "\033[91m" in theme.error("error")
        assert "\033[90m" in theme.muted("muted")

    def test_no_color_environment_wins_over_force(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("NO_COLOR", "1")

        assert detect_color(force=True) is False

    def test_redirected_stream_disables_color(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("NO_COLOR", raising=False)

        assert detect_color(force=False, stream=io.StringIO()) is False

    def test_explicit_force_enables_color(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("NO_COLOR", raising=False)

        assert detect_color(force=True, stream=io.StringIO()) is True


class TestHeader:
    def test_header_uses_real_registry_counts(self) -> None:
        rendered = render_header(
            version="0.1.0",
            platform_name="Windows",
            stable_count=5,
            quarantined_count=2,
            theme=PLAIN,
        )

        assert "COSHIFT" in rendered
        assert "Deterministic Code Optimization. Zero Regressions." in rendered
        assert "Version 0.1.0 | Windows | Static Verification" in rendered
        assert "5 Stable Rules | 2 Quarantined" in rendered


class TestProjectTree:
    def test_nested_directories_keep_their_structure(self, tmp_path: Path) -> None:
        listing = _project_listing(tmp_path / "project")

        tree = render_project_tree(listing, theme=PLAIN)

        lines = list(tree.lines)
        assert "  [ ] config.py  #1" in lines
        assert "  [ ] main.py  #2" in lines
        assert "  src/" in lines
        assert "    [ ] calculator.py  #3" in lines
        assert "    services/" in lines
        assert "      [ ] auth.py  #4" in lines
        assert "  tests/" in lines
        assert "    [ ] test_main.py  #5" in lines
        assert lines.index("  src/") < lines.index("    [ ] calculator.py  #3")
        assert lines.index("    services/") < lines.index("      [ ] auth.py  #4")
        assert tree.shown_files == 5
        assert tree.hidden_files == 0

    def test_selection_state_is_rendered_per_file(self, tmp_path: Path) -> None:
        listing = _project_listing(tmp_path / "project")
        selection = select_files(listing, "1, src")

        rendered = render_discovery_screen(listing, selection=selection, theme=PLAIN)

        assert "  Discovered: 5 Python files | 3 selected" in rendered
        assert "  [x] config.py  #1" in rendered
        assert "  [ ] main.py  #2" in rendered
        assert "    [x] calculator.py  #3" in rendered
        assert "      [x] auth.py  #4" in rendered
        assert "    [ ] test_main.py  #5" in rendered

    def test_large_projects_are_truncated_with_a_real_count(self, tmp_path: Path) -> None:
        relative_paths = tuple(f"src/module_{index}.py" for index in range(10))
        listing = _listing(tmp_path / "project", relative_paths)

        tree = render_project_tree(listing, theme=PLAIN, max_files=3)
        rendered = render_discovery_screen(listing, theme=PLAIN, max_files=3)

        assert tree.shown_files == 3
        assert tree.hidden_files == 7
        assert sum(1 for line in tree.lines if "[ ]" in line) == 3
        assert "... 7 more files not shown" in rendered

    def test_narrow_width_truncates_long_names_without_ansi(self, tmp_path: Path) -> None:
        listing = _listing(tmp_path / "project", ("a" * 120 + ".py",))

        tree = render_project_tree(listing, theme=NARROW)

        assert tree.lines
        assert "..." in tree.lines[0]
        assert "\033[" not in tree.lines[0]
        assert len(tree.lines[0]) <= NARROW.width


class TestDiscoveryScreen:
    def test_empty_project_is_reported_without_a_tree(self, tmp_path: Path) -> None:
        listing = _listing(tmp_path / "project", ())

        rendered = render_discovery_screen(listing, theme=PLAIN)

        assert "  Project: project" in rendered
        assert "  Discovered: 0 Python files | 0 selected" in rendered
        assert "  No Python files were discovered." in rendered
        assert "  Discovery status: complete" in rendered

    def test_incomplete_discovery_uses_relative_paths(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        discovery = DiscoveryResult(
            root=root,
            files=[root / "main.py"],
            skipped=[
                DiscoveryIssue(
                    path=root / "linked.py",
                    kind=DiscoveryIssueKind.UNSAFE,
                    reason="reparse point is not followed",
                )
            ],
            errors=[
                DiscoveryIssue(
                    path=root / "src" / "broken.py",
                    kind=DiscoveryIssueKind.INACCESSIBLE,
                    reason="permission denied",
                )
            ],
        )
        listing = build_listing(discovery)

        rendered = render_discovery_screen(listing, theme=PLAIN)

        assert "  Discovery status: INCOMPLETE (1 unsafe path skipped, 1 error)" in rendered
        assert "linked.py: reparse point is not followed" in rendered
        assert "src/broken.py: permission denied" in rendered
        assert str(root) not in rendered


class TestAnalysisScreen:
    def test_values_come_from_the_supplied_analysis_result(self) -> None:
        data = AnalysisSummaryData(
            project_name="project",
            files_analyzed=6,
            candidates=8,
            safe_proposals=3,
            rejected=5,
            selected_files=6,
        )

        rendered = render_analysis_screen(data, theme=PLAIN)

        assert "  Analysis completed successfully." in rendered
        assert "  Project: project" in rendered
        assert "  Selected files: 6" in rendered
        assert "  Files analyzed: 6" in rendered
        assert "  Candidates: 8" in rendered
        assert "  Safe proposals: 3" in rendered
        assert "  Rejected: 5" in rendered
        assert "performance" not in rendered.lower()

    def test_optional_counts_only_appear_when_nonzero(self) -> None:
        rendered = render_analysis_screen(
            AnalysisSummaryData(
                project_name="project",
                files_analyzed=2,
                candidates=2,
                safe_proposals=1,
                rejected=1,
                parsing_failures=1,
                other_errors=2,
                policy_blocked=3,
            ),
            theme=PLAIN,
        )

        assert "  Parsing failures: 1" in rendered
        assert "  Other errors: 2" in rendered
        assert "  Policy blocked: 3" in rendered

    def test_incomplete_discovery_warning_is_visible(self) -> None:
        rendered = render_analysis_screen(
            AnalysisSummaryData(
                project_name="project",
                files_analyzed=1,
                candidates=0,
                safe_proposals=0,
                rejected=0,
                discovery_complete=False,
                incomplete_acknowledged=True,
            ),
            theme=PLAIN,
        )

        assert "  Discovery was incomplete; some project paths could not be inspected." in rendered
        assert "  Incomplete discovery was acknowledged." in rendered


class TestReviewScreen:
    def test_candidate_file_rule_and_checks_are_shown(self) -> None:
        candidate = ReviewCandidate(
            file_path="src/calculator.py",
            rule_label="loop_to_comprehension",
            lineno=12,
            ast_verified=True,
            safety_passed=True,
        )

        rendered = render_review_screen([candidate], theme=PLAIN)

        assert "REVIEW" in rendered
        assert "  src/calculator.py" in rendered
        assert "PASS  loop_to_comprehension  line 12" in rendered
        assert "AST verification: [PASSED]" in rendered
        assert "Safety checks: [PASSED]" in rendered

    def test_rejected_candidate_stays_rejected(self) -> None:
        candidate = ReviewCandidate(
            file_path="main.py",
            rule_label="loop_to_comprehension",
            lineno=3,
            ast_verified=False,
            safety_passed=False,
            applicable=False,
            hazards=("mutation: loop body mutates outer state (line 3)",),
        )

        rendered = render_review_screen([candidate], theme=PLAIN)

        assert "FAIL  loop_to_comprehension  line 3" in rendered
        assert "AST verification: [FAILED]" in rendered
        assert "Safety checks: [FAILED]" in rendered
        assert "mutation: loop body mutates outer state (line 3)" in rendered

    def test_policy_blocked_candidate_is_marked_skip(self) -> None:
        candidate = ReviewCandidate(
            file_path="main.py",
            rule_label="dict_get",
            lineno=1,
            ast_verified=True,
            safety_passed=True,
            applicable=False,
            policy_blocked=True,
        )

        rendered = render_review_screen([candidate], theme=PLAIN)

        assert "SKIP  dict_get  line 1" in rendered
        assert "Policy: disabled or quarantined" in rendered

    def test_empty_review_is_explicit(self) -> None:
        assert "  No candidates." in render_review_screen([], theme=PLAIN)


class TestDiffFormatter:
    def test_disabled_color_returns_the_exact_diff(self) -> None:
        diff = "--- a/main.py\n+++ b/main.py\n@@ -1 +1 @@\n-old\n+new\n"

        assert render_diff(diff, theme=PLAIN) == diff

    def test_enabled_color_preserves_diff_text_and_trailing_newline(self) -> None:
        diff = "--- a/main.py\n+++ b/main.py\n@@ -1 +1 @@\n-old\n+new\n"
        theme = Theme(enabled=True, width=80)

        rendered = render_diff(diff, theme=theme)

        assert "\033[90m--- a/main.py\033[0m" in rendered
        assert "\033[95m@@ -1 +1 @@\033[0m" in rendered
        assert "\033[91m-old\033[0m" in rendered
        assert "\033[92m+new\033[0m" in rendered
        assert rendered.endswith("\n")
        assert re.sub(r"\033\[[0-9;]*m", "", rendered) == diff

    def test_empty_diff_is_returned_unchanged(self) -> None:
        assert render_diff("", theme=Theme(enabled=True, width=80)) == ""


class TestApplyAndCompletionScreens:
    def test_apply_summary_uses_real_counts(self) -> None:
        rendered = render_apply_summary(files=2, transformations=3, theme=PLAIN)

        assert "APPLY CHANGES" in rendered
        assert "  Files:            2" in rendered
        assert "  Transformations:  3" in rendered

    def test_completion_reports_real_writer_outcome(self) -> None:
        rendered = render_completion(files_modified=1, files_skipped=5, theme=PLAIN)

        assert "CoShift completed successfully." in rendered
        assert "  Files modified: 1" in rendered
        assert "  Files skipped:  5" in rendered


class TestInteractiveIntegration:
    def test_declining_apply_keeps_the_file_unchanged(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        source = "result = []\nfor x in [1, 2, 3]:\n    result.append(x * 2)\n"
        target = root / "main.py"
        target.write_text(source, encoding="utf-8")
        before = target.read_bytes()
        monkeypatch.chdir(root)
        _install_answers(monkeypatch, ["1", "y", "a", "n", "q"])

        exit_code = cli.main([])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "APPLY CHANGES" in captured.out
        assert "Apply these exact changes? [y/N]: " in captured.out
        assert "CoShift completed successfully." not in captured.out
        assert target.read_bytes() == before

    def test_approved_apply_reports_completion_after_writing(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        source = "result = []\nfor x in [1, 2, 3]:\n    result.append(x * 2)\n"
        target = root / "main.py"
        target.write_text(source, encoding="utf-8")
        monkeypatch.chdir(root)
        _install_answers(monkeypatch, ["1", "y", "a", "y", "", "q"])

        exit_code = cli.main([])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert target.read_text(encoding="utf-8") == (
            "result = [x * 2 for x in [1, 2, 3]]\n"
        )
        assert "CoShift completed successfully." in captured.out
        assert "  Files modified: 1" in captured.out

    def test_scan_list_keeps_listing_output_and_adds_the_header(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        (root / "main.py").write_text("x = 1\n", encoding="utf-8")
        (root / "src").mkdir()
        (root / "src" / "app.py").write_text("y = 2\n", encoding="utf-8")
        monkeypatch.chdir(root)

        exit_code = cli.main(["scan", "--list"])

        captured = capsys.readouterr()
        assert exit_code == 0
        assert "COSHIFT" in captured.out
        assert "5 Stable Rules | 2 Quarantined" in captured.out
        assert "Project: project" in captured.out
        assert "Discovered: 2 Python files" in captured.out
        assert "Selection: " not in captured.out

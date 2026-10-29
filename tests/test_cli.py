"""Tests for kimiko CLI."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from kimiko import analyze_code


def run_cli(args: list[str], cwd: Path | None = None) -> tuple[int, str, str]:
    """Run kimiko CLI and return (exit_code, stdout, stderr)."""
    cmd = [sys.executable, "-m", "kimiko"] + args
    result = subprocess.run(
        cmd, capture_output=True, text=True, cwd=cwd
    )
    return result.returncode, result.stdout, result.stderr


class TestCLICheck:
    """Tests for `kimiko check` command."""

    def test_check_safe_file(self, tmp_path: Path):
        """Test check on file with safe optimizations."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        file_path = tmp_path / "safe.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["check", str(file_path)])

        assert exit_code == 0
        assert "SAFE + STATIC CHECKS" in stdout
        assert "loop_to_comprehension" in stdout
        assert "result = [x * 2 for x in items]" in stdout
        # File should not be modified
        assert file_path.read_text() == source

    def test_check_unsafe_file(self, tmp_path: Path):
        """Test check on file with unsafe optimizations."""
        source = "result = []\nfor x in items:\n    result.append(x)\nprint(x)"
        file_path = tmp_path / "unsafe.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["check", str(file_path)])

        assert exit_code == 0
        assert "BLOCKED (UNSAFE)" in stdout
        assert "SCOPE_LEAK" in stdout
        assert file_path.read_text() == source

    def test_check_mixed_file(self, tmp_path: Path):
        """Test check on file with both safe and unsafe."""
        source = (
            "result = []\nfor x in items:\n    result.append(x * 2)\n"
            "result2 = []\nfor y in items:\n    result2.append(y)\nprint(y)"
        )
        file_path = tmp_path / "mixed.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["check", str(file_path)])

        assert exit_code == 0
        assert "SAFE + STATIC CHECKS" in stdout
        assert "BLOCKED (UNSAFE)" in stdout
        assert file_path.read_text() == source

    def test_check_json_output(self, tmp_path: Path):
        """Test check with --json flag."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        file_path = tmp_path / "safe.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["check", str(file_path), "--json"])

        assert exit_code == 0
        data = json.loads(stdout)
        assert data["file_path"] == str(file_path)
        assert data["has_changes"] is True
        assert data["summary"]["safe_verified_count"] == 1
        assert data["proposals"][0]["rule_id"] == "loop_to_comprehension"

    def test_check_no_blocked_flag(self, tmp_path: Path):
        """Test check with --no-blocked flag."""
        source = "result = []\nfor x in items:\n    result.append(x)\nprint(x)"
        file_path = tmp_path / "unsafe.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["check", str(file_path), "--no-blocked"])

        assert exit_code == 0
        assert "BLOCKED" not in stdout
        assert "Blocked / Not Statically Verified Proposals" not in stdout

    def test_check_no_diff_flag(self, tmp_path: Path):
        """Test check with --no-diff flag."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        file_path = tmp_path / "safe.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["check", str(file_path), "--no-diff"])

        assert exit_code == 0
        assert "Unified Diff" not in stdout
        assert "--- a/" not in stdout

    def test_check_directory(self, tmp_path: Path):
        """Test check on directory with multiple files."""
        (tmp_path / "safe.py").write_text("result = []\nfor x in items:\n    result.append(x * 2)")
        (tmp_path / "unsafe.py").write_text("result = []\nfor x in items:\n    result.append(x)\nprint(x)")

        exit_code, stdout, stderr = run_cli(["check", str(tmp_path)])

        assert exit_code == 0
        assert "safe.py" in stdout or "SAFE + STATIC CHECKS" in stdout
        assert "unsafe.py" in stdout or "BLOCKED" in stdout

    def test_check_nonexistent_path(self, tmp_path: Path):
        """Test check on non-existent path."""
        exit_code, stdout, stderr = run_cli(["check", str(tmp_path / "nonexistent.py")])

        assert exit_code == 1
        assert "Path not found" in stderr

    def test_check_syntax_error(self, tmp_path: Path):
        """Test check on file with syntax error."""
        source = "def foo(\n    pass"
        file_path = tmp_path / "syntax_error.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["check", str(file_path)])

        assert exit_code == 1
        assert "Syntax error" in stderr


class TestCLIDiff:
    """Tests for `kimiko diff` command."""

    def test_diff_safe_file(self, tmp_path: Path):
        """Test diff on file with safe optimizations."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        file_path = tmp_path / "safe.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["diff", str(file_path)])

        assert exit_code == 0
        assert "--- a/" in stdout
        assert "+++ b/" in stdout
        assert "-result = []" in stdout
        assert "+result = [x * 2 for x in items]" in stdout

    def test_diff_unsafe_file(self, tmp_path: Path):
        """Test diff on file with only unsafe candidates."""
        source = "result = []\nfor x in items:\n    result.append(x)\nprint(x)"
        file_path = tmp_path / "unsafe.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["diff", str(file_path)])

        assert exit_code == 0
        assert "No safety-gated optimizations found." in stdout

    def test_diff_directory(self, tmp_path: Path):
        """Test diff on directory."""
        (tmp_path / "safe.py").write_text("result = []\nfor x in items:\n    result.append(x * 2)")
        (tmp_path / "unsafe.py").write_text("result = []\nfor x in items:\n    result.append(x)\nprint(x)")

        exit_code, stdout, stderr = run_cli(["diff", str(tmp_path)])

        assert exit_code == 0
        assert "--- a/" in stdout
        assert "result = [x * 2 for x in items]" in stdout

    def test_diff_color_accepts_end_kwarg(self, tmp_path: Path):
        """Test diff --color exercises safe_print(line, end='') without TypeError."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        file_path = tmp_path / "safe.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["diff", str(file_path), "--color"])

        assert exit_code == 0
        assert "TypeError" not in stderr
        # Context lines are printed with end="" and must be present.
        assert "for x in items:" in stdout


class TestCLIApply:
    """Tests for `kimiko apply` command."""

    def test_apply_safe_file(self, tmp_path: Path):
        """Test apply on file with safe optimizations."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        file_path = tmp_path / "safe.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["apply", str(file_path)])

        assert exit_code == 0
        assert "Applied 1 optimization(s)" in stdout
        # File should be modified
        new_content = file_path.read_text()
        assert "result = [x * 2 for x in items]" in new_content
        assert "for x in items:" not in new_content

    def test_apply_unsafe_file(self, tmp_path: Path):
        """Test apply on file with only unsafe candidates."""
        source = "result = []\nfor x in items:\n    result.append(x)\nprint(x)"
        file_path = tmp_path / "unsafe.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["apply", str(file_path)])

        assert exit_code == 0
        assert "0 changes applied" in stdout
        # File should NOT be modified
        assert file_path.read_text() == source

    def test_apply_mixed_file(self, tmp_path: Path):
        """Test apply on file with both safe and unsafe."""
        source = (
            "result = []\nfor x in items:\n    result.append(x * 2)\n"
            "result2 = []\nfor y in items:\n    result2.append(y)\nprint(y)"
        )
        file_path = tmp_path / "mixed.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["apply", str(file_path)])

        assert exit_code == 0
        assert "Applied 1 optimization(s)" in stdout
        assert "Skipped 1 blocked/not statically verified candidate(s)" in stdout

        new_content = file_path.read_text()
        # Safe one transformed
        assert "result = [x * 2 for x in items]" in new_content
        # Unsafe one unchanged
        assert "for y in items:" in new_content
        assert "print(y)" in new_content

    def test_apply_runtime_equivalence(self, tmp_path: Path):
        """Test that applied code has same runtime behavior."""
        source = (
            "items = [1, 2, 3, 4, 5]\n"
            "result = []\nfor x in items:\n    result.append(x * 2)\n"
            "print(result)"
        )
        file_path = tmp_path / "runtime.py"
        file_path.write_text(source)

        # Run original
        orig_out = subprocess.run(
            [sys.executable, str(file_path)], capture_output=True, text=True
        )

        # Apply optimizations
        exit_code, _, _ = run_cli(["apply", str(file_path)])
        assert exit_code == 0

        # Run transformed
        trans_out = subprocess.run(
            [sys.executable, str(file_path)], capture_output=True, text=True
        )

        # Results should match (ignore leaked loop variable)
        assert orig_out.stdout == trans_out.stdout

    def test_apply_with_backup(self, tmp_path: Path):
        """Test apply with --backup flag."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        file_path = tmp_path / "safe.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["apply", str(file_path), "--backup"])

        assert exit_code == 0
        backup_path = tmp_path / "safe.py.bak"
        assert backup_path.exists()
        assert backup_path.read_text() == source

    def test_apply_dry_run(self, tmp_path: Path):
        """Test apply with --dry-run flag."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        file_path = tmp_path / "safe.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["apply", str(file_path), "--dry-run"])

        assert exit_code == 0
        assert "Would apply 1 optimization(s)" in stdout
        assert "[DRY RUN]" in stdout
        # File should NOT be modified
        assert file_path.read_text() == source

    def test_apply_directory(self, tmp_path: Path):
        """Test apply on directory."""
        (tmp_path / "safe.py").write_text("result = []\nfor x in items:\n    result.append(x * 2)")
        (tmp_path / "unsafe.py").write_text("result = []\nfor x in items:\n    result.append(x)\nprint(x)")

        exit_code, stdout, stderr = run_cli(["apply", str(tmp_path)])

        assert exit_code == 0
        assert "Applied 1 optimization(s)" in stdout
        # Safe file modified, unsafe unchanged


class TestCLIRules:
    """Tests for `kimiko rules` command."""

    def test_rules_output(self):
        """Test rules command prints all rules and hazards."""
        exit_code, stdout, stderr = run_cli(["rules"])

        assert exit_code == 0
        assert "loop_to_comprehension" in stdout
        assert "dict_get_default" in stdout
        assert "list_to_set_in" in stdout
        assert "SCOPE_LEAK" in stdout
        assert "SELF_REFERENCE" in stdout
        assert "SIDE_EFFECT_HAZARD" in stdout
        assert "EAGER_EVALUATION_HAZARD" in stdout
        assert "EXPRESSION_REEVALUATION_HAZARD" in stdout
        assert "UNHASHABLE_ELEMENT" in stdout
        assert "Correctness first, optimization second" in stdout


class TestCLIErrorHandling:
    """Tests for CLI error handling."""

    def test_invalid_syntax_file(self, tmp_path: Path):
        """Test check on file with invalid Python syntax."""
        source = "def broken(:\n    pass"
        file_path = tmp_path / "bad.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["check", str(file_path)])

        assert exit_code == 1
        assert "Syntax error" in stderr

    def test_nonexistent_path(self, tmp_path: Path):
        """Test any command on non-existent path."""
        for cmd in ["check", "diff", "apply"]:
            exit_code, _, stderr = run_cli([cmd, str(tmp_path / "nonexistent.py")])
            assert exit_code == 1
            assert "Path not found" in stderr


class TestPublicAPI:
    """Tests for the public Python API."""

    def test_analyze_code_function(self):
        """Test analyze_code convenience function."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        result = analyze_code(source, "test.py")

        assert isinstance(result, AnalysisResult)
        assert len(result.proposals) == 1
        assert result.proposals[0].rule_id.value == "loop_to_comprehension"
        assert result.proposals[0].is_safe is True
        assert result.proposals[0].verified is True

    def test_analyze_code_unsafe(self):
        """Test analyze_code with unsafe code."""
        source = "result = []\nfor x in items:\n    result.append(x)\nprint(x)"
        result = analyze_code(source, "test.py")

        assert len(result.proposals) == 1
        assert result.proposals[0].is_safe is False
        assert result.proposals[0].verified is False
        assert "SCOPE_LEAK" in result.proposals[0].hazards[0].hazard_type

    def test_analyze_code_mixed(self):
        """Test analyze_code with mixed safe/unsafe."""
        source = (
            "result = []\nfor x in items:\n    result.append(x * 2)\n"
            "result2 = []\nfor y in items:\n    result2.append(y)\nprint(y)"
        )
        result = analyze_code(source, "test.py")

        assert len(result.proposals) == 2
        assert result.safe_proposals[0].is_safe is True
        assert result.safe_proposals[0].verified is True
        assert result.blocked_proposals[0].is_safe is False

    def test_imports(self):
        """Test all public imports work."""
        from kimiko import (
            RuleID,
            SafetyHazard,
            CandidatePattern,
            OptimizationProposal,
            AnalysisResult,
            CodeAnalyzer,
            SafetyAnalyzer,
            CodeTransformer,
            EquivalenceVerifier,
            PreviewGenerator,
            analyze_code,
        )

        assert RuleID.LOOP_TO_COMP
        assert SafetyHazard
        assert CandidatePattern
        assert OptimizationProposal
        assert AnalysisResult
        assert CodeAnalyzer
        assert SafetyAnalyzer
        assert CodeTransformer
        assert EquivalenceVerifier
        assert PreviewGenerator
        assert analyze_code


class TestCLIEndToEnd:
    """End-to-end CLI tests."""

    def test_check_then_apply(self, tmp_path: Path):
        """Test check then apply workflow."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        file_path = tmp_path / "test.py"
        file_path.write_text(source)

        # Check first
        exit_code, stdout, _ = run_cli(["check", str(file_path)])
        assert exit_code == 0
        assert "SAFE + STATIC CHECKS" in stdout

        # Then apply
        exit_code, stdout, _ = run_cli(["apply", str(file_path)])
        assert exit_code == 0
        assert "Applied 1 optimization(s)" in stdout

        # Verify file changed
        new_content = file_path.read_text()
        assert "result = [x * 2 for x in items]" in new_content

    def test_all_three_rules(self, tmp_path: Path):
        """Test file with all three rule types."""
        source = (
            "result = []\nfor x in items:\n    result.append(x * 2)\n"
            "d = {'a': 1}\n"
            "key = 'a'\n"
            "if key in d:\n    val = d[key]\nelse:\n    val = 0\n"
            "if 3 in [1, 2, 3]:\n    pass"
        )
        file_path = tmp_path / "all_rules.py"
        file_path.write_text(source)

        exit_code, stdout, _ = run_cli(["check", str(file_path)])

        assert exit_code == 0
        assert "loop_to_comprehension" in stdout
        assert "dict_get_default" in stdout
        assert "list_to_set_in" in stdout
        assert "Safe + Static Checks: 3" in stdout

    def test_apply_all_three_rules(self, tmp_path: Path):
        """Test applying all three rules."""
        source = (
            "result = []\nfor x in items:\n    result.append(x * 2)\n"
            "d = {'a': 1}\n"
            "key = 'a'\n"
            "if key in d:\n    val = d[key]\nelse:\n    val = 0\n"
            "if 3 in [1, 2, 3]:\n    pass"
        )
        file_path = tmp_path / "all_rules.py"
        file_path.write_text(source)

        exit_code, stdout, _ = run_cli(["apply", str(file_path)])

        assert exit_code == 0
        assert "Applied 3 optimization(s)" in stdout

        new_content = file_path.read_text()
        assert "result = [x * 2 for x in items]" in new_content
        assert "val = d.get(key, 0)" in new_content
        assert "3 in {1, 2, 3}" in new_content

    def test_apply_preserves_unsafe(self, tmp_path: Path):
        """Test that unsafe patterns are preserved when applying."""
        source = (
            "result = []\nfor x in items:\n    result.append(x * 2)\n"
            "result2 = []\nfor y in items:\n    result2.append(y)\nprint(y)"
        )
        file_path = tmp_path / "preserve.py"
        file_path.write_text(source)

        run_cli(["apply", str(file_path)])

        new_content = file_path.read_text()
        # Safe one transformed
        assert "result = [x * 2 for x in items]" in new_content
        # Unsafe one completely preserved
        assert "result2 = []" in new_content
        assert "for y in items:" in new_content
        assert "result2.append(y)" in new_content
        assert "print(y)" in new_content


class TestCLIDirectoryScanning:
    """Tests for directory scanning, headers and aggregate error reporting."""

    def test_directory_prints_file_headers(self, tmp_path: Path):
        """Each file in a directory run gets a clean header."""
        (tmp_path / "a.py").write_text(
            "result = []\nfor x in items:\n    result.append(x * 2)"
        )

        exit_code, stdout, stderr = run_cli(["check", str(tmp_path)])

        assert exit_code == 0
        assert "\n=== Scanning: a.py ===" in stdout

    def test_directory_summary_totals(self, tmp_path: Path):
        """A directory run ends with aggregated totals."""
        (tmp_path / "safe.py").write_text(
            "result = []\nfor x in items:\n    result.append(x * 2)"
        )
        (tmp_path / "unsafe.py").write_text(
            "result = []\nfor x in items:\n    result.append(x)\nprint(x)"
        )

        exit_code, stdout, stderr = run_cli(["check", str(tmp_path)])

        assert exit_code == 0
        assert "Directory Scan Summary" in stdout
        assert "Files scanned: 2" in stdout
        assert "Total safety-gated optimizations found: 1" in stdout
        assert "Total hazards blocked: 1" in stdout
        assert "Bug Report:" in stdout
        assert "No errors" in stdout

    def test_directory_continues_after_syntax_error(self, tmp_path: Path):
        """A crashing file is reported without aborting the whole run."""
        (tmp_path / "broken.py").write_text("def foo(\n    pass")
        (tmp_path / "safe.py").write_text(
            "result = []\nfor x in items:\n    result.append(x * 2)"
        )

        exit_code, stdout, stderr = run_cli(["check", str(tmp_path)])

        assert exit_code == 1
        # Warning on stderr mentioning the syntax error and the file.
        assert "Syntax error" in stderr
        assert "broken.py" in stderr
        # The healthy file is still processed.
        assert "SAFE + STATIC CHECKS" in stdout
        # Bug report lists the failed file.
        assert "Bug Report:" in stdout
        assert "broken.py" in stdout

    def test_directory_continues_after_unicode_error(self, tmp_path: Path):
        """Non-UTF-8 files are reported and skipped, not fatal."""
        (tmp_path / "binary.py").write_bytes(b"\xff\xfe\x00\x00not utf8")
        (tmp_path / "safe.py").write_text(
            "result = []\nfor x in items:\n    result.append(x * 2)"
        )

        exit_code, stdout, stderr = run_cli(["check", str(tmp_path)])

        assert exit_code == 1
        assert "binary.py" in stderr
        assert "binary.py" in stdout
        assert "Bug Report:" in stdout
        # Healthy file still processed.
        assert "SAFE + STATIC CHECKS" in stdout

    def test_diff_directory_prints_summary(self, tmp_path: Path):
        """The diff command also emits the directory summary."""
        (tmp_path / "safe.py").write_text(
            "result = []\nfor x in items:\n    result.append(x * 2)"
        )

        exit_code, stdout, stderr = run_cli(["diff", str(tmp_path)])

        assert exit_code == 0
        assert "=== Scanning: safe.py ===" in stdout
        assert "Directory Scan Summary" in stdout
        assert "Total safety-gated optimizations found: 1" in stdout

    def test_apply_directory_prints_summary(self, tmp_path: Path):
        """The apply command reports total optimizations applied."""
        (tmp_path / "safe.py").write_text(
            "result = []\nfor x in items:\n    result.append(x * 2)"
        )

        exit_code, stdout, stderr = run_cli(["apply", str(tmp_path)])

        assert exit_code == 0
        assert "Applied 1 optimization(s)" in stdout
        assert "Directory Scan Summary" in stdout
        assert "Total optimizations applied: 1" in stdout


# Import AnalysisResult for type hints
from kimiko.models import AnalysisResult
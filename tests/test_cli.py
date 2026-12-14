"""CLI tests for the policy-era fail-closed behavior and JSON contract."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from coshift import analyze_code
from tests.helpers import make_test_policy

QUARANTINED = ["--enable-rule", "dict_get_default"]
LOOP_SOURCE = "result = []\nfor x in [1, 2, 3]:\n    result.append(x * 2)"
UNSAFE_SOURCE = "result = []\nfor x in items:\n    result.append(x)\nprint(x)"


def run_cli(args: list[str], cwd: Path | None = None) -> tuple[int, str, str]:
    cmd = [sys.executable, "-m", "coshift"] + args
    result = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd)
    return result.returncode, result.stdout, result.stderr


class TestCLICheck:
    def test_check_reports_promoted_rule_and_does_not_modify(self, tmp_path: Path):
        file_path = tmp_path / "sample.py"
        file_path.write_text(LOOP_SOURCE)

        exit_code, stdout, stderr = run_cli(["check", str(file_path)])

        assert exit_code == 0
        assert "SAFE & VERIFIED" in stdout
        assert "loop_to_comprehension" in stdout
        assert "Safe & Verified: 1" in stdout
        assert file_path.read_text() == LOOP_SOURCE
        assert stderr == ""

    def test_check_unsafe_reports_hazard(self, tmp_path: Path):
        file_path = tmp_path / "unsafe.py"
        file_path.write_text(UNSAFE_SOURCE)

        exit_code, stdout, stderr = run_cli(["check", str(file_path)])

        assert exit_code == 0
        assert "BLOCKED (UNSAFE)" in stdout
        assert "SCOPE_LEAK" in stdout
        assert file_path.read_text() == UNSAFE_SOURCE

    def test_check_accepts_safe_dict_comp_by_default(self, tmp_path: Path):
        source = "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v"
        file_path = tmp_path / "dict_comp.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["check", str(file_path)])

        assert exit_code == 0
        assert "dict_comprehension" in stdout
        assert "Safe & Verified: 1" in stdout
        assert "d = {k: v for k, v in [(1, 2)]}" in stdout
        assert file_path.read_text() == source

    def test_check_blocks_unsafe_dict_comp(self, tmp_path: Path):
        source = "d = {}\nfor k, v in items:\n    d[k] = v"
        file_path = tmp_path / "dict_comp.py"
        file_path.write_text(source)

        exit_code, stdout, stderr = run_cli(["check", str(file_path)])

        assert exit_code == 0
        assert "BLOCKED (UNSAFE)" in stdout
        assert "EXCEPTION_VISIBILITY" in stdout
        assert file_path.read_text() == source

    def test_explicit_quarantined_enable_fails_closed(self, tmp_path: Path):
        file_path = tmp_path / "sample.py"
        file_path.write_text(LOOP_SOURCE)

        exit_code, stdout, stderr = run_cli(["check", str(file_path), *QUARANTINED])

        assert exit_code == 1
        assert "quarantined" in stderr.lower()
        assert file_path.read_text() == LOOP_SOURCE

    def test_explicit_quarantined_enable_json_is_parseable(self, tmp_path: Path):
        file_path = tmp_path / "sample.py"
        file_path.write_text(LOOP_SOURCE)

        exit_code, stdout, stderr = run_cli(
            ["check", str(file_path), "--json", *QUARANTINED]
        )

        assert exit_code == 1
        data = json.loads(stdout)
        assert "error" in data
        assert "quarantined" in stderr.lower()

    def test_check_json_single_file(self, tmp_path: Path):
        file_path = tmp_path / "sample.py"
        file_path.write_text(LOOP_SOURCE)

        exit_code, stdout, stderr = run_cli(
            ["check", str(file_path), "--json"]
        )

        assert exit_code == 0
        data = json.loads(stdout)
        assert data["file_path"] == str(file_path)
        assert data["has_changes"] is True
        assert data["summary"]["safe_verified_count"] == 1
        assert data["summary"]["blocked_count"] == 0
        assert data["proposals"][0]["rule_id"] == "loop_to_comprehension"
        assert data["proposals"][0]["policy_status"] == "allowed"
        assert data["proposals"][0]["verified"] is True
        assert data["proposals"][0]["applicable"] is True

    def test_check_json_single_file_syntax_error_is_parseable(self, tmp_path: Path):
        file_path = tmp_path / "broken.py"
        file_path.write_text("def broken(:\n    pass")

        exit_code, stdout, stderr = run_cli(["check", str(file_path), "--json"])

        assert exit_code == 1
        data = json.loads(stdout)
        assert data["file_path"] == str(file_path)
        assert "error" in data
        assert "Syntax error" in data["error"]
        assert "Syntax error" in stderr

    def test_check_json_nonexistent_path_is_parseable(self, tmp_path: Path):
        missing = tmp_path / "missing.py"
        exit_code, stdout, stderr = run_cli(["check", str(missing), "--json"])
        assert exit_code == 1
        data = json.loads(stdout)
        assert "error" in data
        assert "Path not found" in data["error"]
        assert "Path not found" in stderr

    def test_check_json_directory_includes_error_entries(self, tmp_path: Path):
        (tmp_path / "good.py").write_text(LOOP_SOURCE)
        (tmp_path / "broken.py").write_text("def broken(:\n    pass")

        exit_code, stdout, stderr = run_cli(["check", str(tmp_path), "--json"])

        assert exit_code == 1
        data = json.loads(stdout)
        assert isinstance(data, list)
        assert len(data) == 2
        error_entries = [entry for entry in data if "error" in entry]
        assert len(error_entries) == 1
        assert error_entries[0]["file_path"].endswith("broken.py")
        assert "Syntax error" in error_entries[0]["error"]
        good_entries = [entry for entry in data if "summary" in entry]
        assert len(good_entries) == 1
        assert good_entries[0]["file_path"].endswith("good.py")

    def test_check_no_blocked_flag(self, tmp_path: Path):
        file_path = tmp_path / "unsafe.py"
        file_path.write_text(UNSAFE_SOURCE)
        exit_code, stdout, stderr = run_cli(
            ["check", str(file_path), "--no-blocked"]
        )
        assert exit_code == 0
        assert "BLOCKED" not in stdout
        assert "Blocked / Unverified Proposals" not in stdout

    def test_check_no_diff_flag(self, tmp_path: Path):
        file_path = tmp_path / "sample.py"
        file_path.write_text(LOOP_SOURCE)
        exit_code, stdout, stderr = run_cli(
            ["check", str(file_path), "--no-diff"]
        )
        assert exit_code == 0
        assert "Unified Diff" not in stdout
        assert "--- a/" not in stdout

    def test_check_directory(self, tmp_path: Path):
        (tmp_path / "one.py").write_text(LOOP_SOURCE)
        (tmp_path / "two.py").write_text(UNSAFE_SOURCE)
        exit_code, stdout, stderr = run_cli(["check", str(tmp_path)])
        assert exit_code == 0
        assert "Directory Scan Summary" in stdout
        assert "Files scanned: 2" in stdout
        assert "one.py" in stdout
        assert "two.py" in stdout

    def test_check_nonexistent_path(self, tmp_path: Path):
        exit_code, stdout, stderr = run_cli(
            ["check", str(tmp_path / "nonexistent.py")]
        )
        assert exit_code == 1
        assert "Path not found" in stderr


class TestCLIDiff:
    def test_diff_reports_safe_changes(self, tmp_path: Path):
        file_path = tmp_path / "sample.py"
        file_path.write_text(LOOP_SOURCE)
        exit_code, stdout, stderr = run_cli(["diff", str(file_path)])
        assert exit_code == 0
        assert "No safe optimizations found." not in stdout
        assert "+result = [x * 2 for x in [1, 2, 3]]" in stdout
        assert file_path.read_text() == LOOP_SOURCE

    def test_diff_color_does_not_crash(self, tmp_path: Path):
        file_path = tmp_path / "sample.py"
        file_path.write_text(LOOP_SOURCE)
        exit_code, stdout, stderr = run_cli(
            ["diff", str(file_path), "--color"]
        )
        assert exit_code == 0
        assert "TypeError" not in stderr

    def test_diff_directory_prints_summary(self, tmp_path: Path):
        (tmp_path / "one.py").write_text(LOOP_SOURCE)
        exit_code, stdout, stderr = run_cli(["diff", str(tmp_path)])
        assert exit_code == 0
        assert "=== Scanning: one.py ===" in stdout
        assert "Directory Scan Summary" in stdout
        assert "Total safe optimizations found: 1" in stdout


class TestCLIApply:
    def test_apply_promoted_file_requires_approval_and_leaves_source_unchanged(
        self, tmp_path: Path
    ):
        file_path = tmp_path / "sample.py"
        file_path.write_text(LOOP_SOURCE)
        exit_code, stdout, stderr = run_cli(["apply", str(file_path)])
        assert exit_code == 0
        assert "No files were modified." in stdout
        assert file_path.read_text() == LOOP_SOURCE
        assert not (tmp_path / "sample.py.bak").exists()

    def test_apply_with_backup_does_not_write_when_blocked(self, tmp_path: Path):
        file_path = tmp_path / "sample.py"
        file_path.write_text(LOOP_SOURCE)
        exit_code, stdout, stderr = run_cli(
            ["apply", str(file_path), "--backup"]
        )
        assert exit_code == 0
        assert file_path.read_text() == LOOP_SOURCE
        assert not (tmp_path / "sample.py.bak").exists()
        assert not (tmp_path / ".kimiko").exists()

    def test_apply_dry_run_does_not_write(self, tmp_path: Path):
        file_path = tmp_path / "sample.py"
        file_path.write_text(LOOP_SOURCE)
        exit_code, stdout, stderr = run_cli(
            ["apply", str(file_path), "--dry-run"]
        )
        assert exit_code == 0
        assert "The following changes would be applied:" in stdout
        assert "No files were modified." in stdout
        assert file_path.read_text() == LOOP_SOURCE

    def test_apply_explicit_quarantined_enable_fails_closed(self, tmp_path: Path):
        file_path = tmp_path / "sample.py"
        file_path.write_text(LOOP_SOURCE)
        exit_code, stdout, stderr = run_cli(
            ["apply", str(file_path), *QUARANTINED]
        )
        assert exit_code == 1
        assert "quarantined" in stderr.lower()
        assert file_path.read_text() == LOOP_SOURCE

    def test_apply_directory_prints_summary(self, tmp_path: Path):
        (tmp_path / "sample.py").write_text(LOOP_SOURCE)
        exit_code, stdout, stderr = run_cli(["apply", str(tmp_path)])
        assert exit_code == 0
        assert "Directory Scan Summary" in stdout
        assert "Total optimizations applied: 0" in stdout


class TestCLIRules:
    def test_rules_output_reflects_qualification(self):
        exit_code, stdout, stderr = run_cli(["rules"])
        assert exit_code == 0
        for value in [
            "loop_to_comprehension",
            "dict_get_default",
            "list_to_set_in",
            "set_comprehension",
            "dict_comprehension",
            "any_all_loop",
            "identity_compare",
        ]:
            assert value in stdout
        assert stdout.count("Maturity: quarantined") == 2
        assert stdout.count("Maturity: stable") == 5
        assert stdout.count("Default: enabled") == 5
        assert stdout.count("Default: disabled") == 2
        assert "SCOPE_LEAK" in stdout
        assert "EAGER_EVALUATION_HAZARD" in stdout
        assert "UNHASHABLE_ELEMENT" in stdout
        assert "Correctness first, optimization second" in stdout


class TestPublicAPI:
    def test_analyze_code_function_reports_promoted_rule(self):
        result = analyze_code(LOOP_SOURCE, "test.py", policy=make_test_policy())
        assert len(result.proposals) == 1
        assert result.proposals[0].rule_id.value == "loop_to_comprehension"
        assert result.proposals[0].is_safe is True
        assert result.proposals[0].verified is True
        assert result.proposals[0].evidence is not None
        assert result.safe_proposals == [result.proposals[0]]

    def test_analyze_code_unsafe(self):
        result = analyze_code(UNSAFE_SOURCE, "test.py")
        assert len(result.proposals) == 1
        assert result.proposals[0].is_safe is False
        assert result.proposals[0].verified is False
        assert "SCOPE_LEAK" in result.proposals[0].hazards[0].hazard_type

    def test_analyze_code_mixed_all_blocked(self):
        source = LOOP_SOURCE + "\n" + UNSAFE_SOURCE
        result = analyze_code(source, "test.py", policy=make_test_policy())
        assert len(result.proposals) == 2
        assert result.safe_proposals == []
        assert len(result.blocked_proposals) == 2

    def test_imports(self):
        from coshift import (
            RULE_SPECS,
            AnalysisResult,
            CandidatePattern,
            CodeAnalyzer,
            CodeTransformer,
            EquivalenceVerifier,
            OptimizationProposal,
            PolicyDecision,
            PolicyStatus,
            PolicyViolation,
            PreviewGenerator,
            RuleID,
            RuleMaturity,
            RulePolicy,
            RuleSpec,
            SafetyAnalyzer,
            SafetyHazard,
            VerificationEvidence,
            VerificationMode,
            VerificationResult,
            analyze_code,
            get_rule_spec,
            iter_rule_specs,
        )

        assert RuleID.LOOP_TO_COMP
        assert RuleMaturity.QUARANTINED
        assert VerificationMode.STATIC
        assert PolicyStatus.ALLOWED
        assert VerificationEvidence
        assert VerificationResult
        assert SafetyHazard
        assert CandidatePattern
        assert OptimizationProposal
        assert AnalysisResult
        assert RULE_SPECS
        assert RuleSpec
        assert RulePolicy
        assert PolicyDecision
        assert PolicyViolation
        assert get_rule_spec("loop_to_comprehension")
        assert iter_rule_specs()
        assert CodeAnalyzer
        assert SafetyAnalyzer
        assert CodeTransformer
        assert EquivalenceVerifier
        assert PreviewGenerator
        assert analyze_code


class TestCLIEndToEnd:
    def test_check_then_apply_requires_approval_and_preserves_source(
        self, tmp_path: Path
    ):
        file_path = tmp_path / "test.py"
        file_path.write_text(LOOP_SOURCE)

        exit_code, stdout, _ = run_cli(["check", str(file_path)])
        assert exit_code == 0
        assert "Safe & Verified: 1" in stdout

        exit_code, stdout, _ = run_cli(["apply", str(file_path)])
        assert exit_code == 0
        assert "No files were modified." in stdout
        assert file_path.read_text() == LOOP_SOURCE

    def test_promoted_and_quarantined_rules_report_correctly(
        self, tmp_path: Path
    ):
        source = (
            LOOP_SOURCE
            + "\nif key in d:\n    val = d[key]\nelse:\n    val = 0\n"
            + "if z in [1, 2, 3]:\n    pass\n"
            + "found = False\nfor y in [1, 2, 3]:\n"
            + "    if y > 0:\n        found = True\n        break\n"
        )
        file_path = tmp_path / "all_rules.py"
        file_path.write_text(source)

        exit_code, stdout, _ = run_cli(
            ["check", str(file_path), "--json"]
        )
        assert exit_code == 0
        data = json.loads(stdout)
        assert data["summary"]["safe_verified_count"] == 2
        assert len(data["proposals"]) == 4
        by_rule = {p["rule_id"]: p for p in data["proposals"]}
        assert by_rule["loop_to_comprehension"]["policy_status"] == "allowed"
        assert by_rule["loop_to_comprehension"]["applicable"] is True
        assert (
            by_rule["dict_get_default"]["policy_status"]
            == "rule_quarantined"
        )
        assert by_rule["list_to_set_in"]["policy_status"] == "allowed"
        assert by_rule["list_to_set_in"]["verified"] is False
        assert by_rule["any_all_loop"]["policy_status"] == "allowed"
        assert by_rule["any_all_loop"]["verified"] is True
        assert by_rule["any_all_loop"]["applicable"] is True


class TestCLIDirectoryScanning:
    def test_directory_prints_file_headers(self, tmp_path: Path):
        (tmp_path / "a.py").write_text(LOOP_SOURCE)
        exit_code, stdout, stderr = run_cli(["check", str(tmp_path)])
        assert exit_code == 0
        assert "\n=== Scanning: a.py ===" in stdout

    def test_directory_summary_totals(self, tmp_path: Path):
        (tmp_path / "one.py").write_text(LOOP_SOURCE)
        (tmp_path / "two.py").write_text(UNSAFE_SOURCE)
        exit_code, stdout, stderr = run_cli(["check", str(tmp_path)])
        assert exit_code == 0
        assert "Directory Scan Summary" in stdout
        assert "Files scanned: 2" in stdout
        assert "Total safe optimizations found: 1" in stdout
        assert "Total blocked / unverified: 1" in stdout
        assert "Bug Report:" in stdout
        assert "No errors" in stdout

    def test_directory_continues_after_syntax_error(self, tmp_path: Path):
        (tmp_path / "broken.py").write_text("def foo(\n    pass")
        (tmp_path / "good.py").write_text(LOOP_SOURCE)
        exit_code, stdout, stderr = run_cli(["check", str(tmp_path)])
        assert exit_code == 1
        assert "Syntax error" in stderr
        assert "broken.py" in stderr
        assert "good.py" in stdout
        assert "Bug Report:" in stdout
        assert "broken.py" in stdout

    def test_directory_continues_after_unicode_error(self, tmp_path: Path):
        (tmp_path / "binary.py").write_bytes(b"\xff\xfe\x00\x00not utf8")
        (tmp_path / "good.py").write_text(LOOP_SOURCE)
        exit_code, stdout, stderr = run_cli(["check", str(tmp_path)])
        assert exit_code == 1
        assert "binary.py" in stderr
        assert "binary.py" in stdout
        assert "Bug Report:" in stdout
        assert "good.py" in stdout



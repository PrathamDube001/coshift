"""Security regression tests for M0.

These tests use sentinel files and mocks to prove that normal analysis and
static verification do not execute supplied source. The malicious snippets are
never intentionally run by the test suite.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from coshift import analyze_code
from coshift.analyzer import CodeAnalyzer
from coshift.models import OptimizationProposal, VerificationMode
from coshift.transformer import CodeTransformer
from coshift.verifier import EquivalenceVerifier
from tests.helpers import make_test_policy, make_test_transformer


def _run_cli(args: list[str], cwd: Path | None = None) -> tuple[int, str, str]:
    result = subprocess.run(
        [sys.executable, "-m", "coshift", *args],
        capture_output=True,
        text=True,
        cwd=cwd,
        timeout=60,
    )
    return result.returncode, result.stdout, result.stderr


def _proposal_for(source: str) -> OptimizationProposal:
    """Build a structurally valid proposal without applying it."""
    candidate = CodeAnalyzer(source).find_candidates()[0]
    transformed = make_test_transformer()._render_candidate(candidate)
    return OptimizationProposal(
        rule_id=candidate.rule_id,
        description="security test",
        lineno=candidate.lineno,
        original_code=candidate.original_code,
        transformed_code=transformed,
        is_safe=True,
        verified=False,
        target_variable=candidate.target_variable,
        metadata=candidate.metadata,
    )


def _loop_with_body(body: str) -> str:
    return f"result = []\nfor x in [1]:\n    result.append({body})"


class TestNoSourceExecution:
    """Static verification must never execute file/process/network actions."""

    def test_static_verifier_does_not_create_files(self, tmp_path: Path):
        sentinel = tmp_path / "created.txt"
        source = _loop_with_body(
            f"open({str(sentinel)!r}, 'w').write('pwned')"
        )
        proposal = _proposal_for(source)

        verifier = EquivalenceVerifier(policy=make_test_policy())
        verified, _ = verifier.verify_proposal(proposal, source_code=source)

        assert verified is False
        assert not sentinel.exists()

    def test_static_verifier_does_not_modify_existing_files(self, tmp_path: Path):
        sentinel = tmp_path / "existing.txt"
        sentinel.write_text("original", encoding="utf-8")
        source = _loop_with_body(
            f"open({str(sentinel)!r}, 'a').write('pwned')"
        )
        proposal = _proposal_for(source)

        verifier = EquivalenceVerifier(policy=make_test_policy())
        verified, _ = verifier.verify_proposal(proposal, source_code=source)

        assert verified is False
        assert sentinel.read_text(encoding="utf-8") == "original"

    def test_static_verifier_does_not_launch_subprocess(self, tmp_path: Path):
        sentinel = tmp_path / "subprocess.txt"
        command = [
            sys.executable,
            "-c",
            f"open({str(sentinel)!r}, 'w').write('pwned')",
        ]
        source = _loop_with_body(
            f"__import__('subprocess').run({command!r})"
        )
        proposal = _proposal_for(source)

        verifier = EquivalenceVerifier(policy=make_test_policy())
        verified, _ = verifier.verify_proposal(proposal, source_code=source)

        assert verified is False
        assert not sentinel.exists()

    def test_static_verifier_does_not_attempt_network_access(self):
        source = _loop_with_body(
            "__import__('socket').create_connection(('127.0.0.1', 9), timeout=0.01)"
        )
        proposal = _proposal_for(source)

        with patch("socket.create_connection") as create_connection:
            verifier = EquivalenceVerifier(policy=make_test_policy())
            verified, _ = verifier.verify_proposal(proposal, source_code=source)

        assert verified is False
        create_connection.assert_not_called()

    def test_default_analysis_does_not_execute_source(self, tmp_path: Path):
        sentinel = tmp_path / "analysis.txt"
        source = _loop_with_body(
            f"open({str(sentinel)!r}, 'w').write('pwned')"
        )

        result = analyze_code(source, "malicious.py")

        assert not sentinel.exists()
        assert result.transformed_source == source
        assert result.safe_proposals == []
        assert result.proposals[0].hazards
        assert result.proposals[0].verified is False

    def test_dynamic_snippet_verification_is_rejected_without_execution(
        self, tmp_path: Path
    ):
        sentinel = tmp_path / "snippet.txt"
        snippet = f"open({str(sentinel)!r}, 'w').write('pwned')"
        verifier = EquivalenceVerifier(policy=make_test_policy())

        verified, notes = verifier.verify_snippet_equivalence(
            snippet, snippet, [{}], target_vars=[]
        )

        assert verified is False
        assert "dynamic" in notes.lower()
        assert not sentinel.exists()


class TestCliSafety:
    """CLI analysis and preview paths must remain read-only and static."""

    def test_check_does_not_execute_or_modify(self, tmp_path: Path):
        sentinel = tmp_path / "cli.txt"
        source = _loop_with_body(
            f"open({str(sentinel)!r}, 'w').write('pwned')"
        )
        file_path = tmp_path / "malicious.py"
        file_path.write_text(source, encoding="utf-8")

        exit_code, _stdout, _stderr = _run_cli(["check", str(file_path)])

        assert exit_code == 0
        assert not sentinel.exists()
        assert file_path.read_text(encoding="utf-8") == source

    def test_check_with_explicit_rule_does_not_execute(self, tmp_path: Path):
        sentinel = tmp_path / "cli-static.txt"
        source = _loop_with_body(
            f"open({str(sentinel)!r}, 'w').write('pwned')"
        )
        file_path = tmp_path / "malicious.py"
        file_path.write_text(source, encoding="utf-8")

        exit_code, stdout, stderr = _run_cli(
            [
                "check",
                str(file_path),
                "--enable-rule",
                "loop_to_comprehension",
            ]
        )

        assert exit_code == 0
        assert "BLOCKED (UNSAFE)" in stdout
        assert "SAFE & VERIFIED" not in stdout
        assert not sentinel.exists()
        assert file_path.read_text(encoding="utf-8") == source

    def test_check_default_reports_promoted_rule(self, tmp_path: Path):
        source = "result = []\nfor x in [1, 2, 3]:\n    result.append(x * 2)"
        file_path = tmp_path / "safe.py"
        file_path.write_text(source, encoding="utf-8")

        exit_code, stdout, _stderr = _run_cli(["check", str(file_path)])

        assert exit_code == 0
        assert "SAFE & VERIFIED" in stdout
        assert "DISABLED (POLICY)" not in stdout
        assert file_path.read_text(encoding="utf-8") == source

    def test_apply_without_enable_flag_does_not_write(self, tmp_path: Path):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        file_path = tmp_path / "safe.py"
        file_path.write_text(source, encoding="utf-8")

        exit_code, stdout, _stderr = _run_cli(["apply", str(file_path)])

        assert exit_code == 0
        assert "0 changes applied" in stdout
        assert file_path.read_text(encoding="utf-8") == source

    def test_diff_preview_does_not_modify_file(self, tmp_path: Path):
        source = "result = []\nfor x in [1, 2, 3]:\n    result.append(x * 2)"
        file_path = tmp_path / "safe.py"
        file_path.write_text(source, encoding="utf-8")

        exit_code, stdout, stderr = _run_cli(
            ["diff", str(file_path), "--enable-rule", "loop_to_comprehension"]
        )

        assert exit_code == 0
        assert "+++ b/" in stdout
        assert file_path.read_text(encoding="utf-8") == source

    def test_quarantined_rule_is_rejected_with_useful_error(self, tmp_path: Path):
        source = "if key in d:\n    val = d[key]\nelse:\n    val = 0"
        file_path = tmp_path / "dict_get.py"
        file_path.write_text(source, encoding="utf-8")

        exit_code, _stdout, stderr = _run_cli(
            ["check", str(file_path), "--enable-rule", "dict_get_default"]
        )

        assert exit_code == 1
        assert "quarantined" in stderr.lower()
        assert file_path.read_text(encoding="utf-8") == source

    def test_unknown_rule_is_rejected_by_cli(self, tmp_path: Path):
        file_path = tmp_path / "safe.py"
        file_path.write_text("x = 1", encoding="utf-8")

        exit_code, _stdout, stderr = _run_cli(
            ["check", str(file_path), "--enable-rule", "not_a_rule"]
        )

        assert exit_code == 2
        assert "invalid choice" in stderr.lower()

    def test_directory_json_output_is_a_single_valid_document(self, tmp_path: Path):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        (tmp_path / "a.py").write_text(source, encoding="utf-8")
        (tmp_path / "b.py").write_text(source, encoding="utf-8")

        exit_code, stdout, _stderr = _run_cli(
            ["check", str(tmp_path), "--json"]
        )

        assert exit_code == 0
        data = json.loads(stdout)
        assert isinstance(data, list)
        assert len(data) == 2
        assert data[0]["summary"]["disabled_by_policy_count"] == 0
        assert data[0]["summary"]["blocked_count"] == 1

    def test_json_output_is_valid_and_reports_safe_promotion(self, tmp_path: Path):
        source = "result = []\nfor x in [1, 2, 3]:\n    result.append(x * 2)"
        file_path = tmp_path / "safe.py"
        file_path.write_text(source, encoding="utf-8")

        exit_code, stdout, _stderr = _run_cli(
            ["check", str(file_path), "--json"]
        )

        assert exit_code == 0
        data = json.loads(stdout)
        assert data["has_changes"] is True
        assert data["proposals"][0]["policy_status"] == "allowed"
        assert data["proposals"][0]["verified"] is True
        assert data["proposals"][0]["applicable"] is True
        assert data["summary"]["disabled_by_policy_count"] == 0
        assert data["summary"]["blocked_count"] == 0


class TestVerifierFailClosed:
    """Malformed or unsupported evidence must not become verified."""

    def test_missing_metadata_fails_closed(self):
        source = "if key in d:\n    val = d[key]\nelse:\n    val = 0"
        candidate = CodeAnalyzer(source).find_candidates()[0]
        candidate.metadata = {}

        verifier = EquivalenceVerifier(policy=make_test_policy())
        verified, notes = verifier._verify_dict_get_structure(
            ast.parse(source),
            ast.parse("val = d.get(key, 0)"),
            candidate,
        )

        assert verified is False
        assert "metadata" in notes.lower()

    def test_syntax_error_is_handled_safely(self, tmp_path: Path):
        sentinel = tmp_path / "syntax.txt"
        source = f"def broken(:\n    open({str(sentinel)!r}, 'w').write('pwned')"

        with pytest.raises(SyntaxError):
            analyze_code(source, "broken.py")

        assert not sentinel.exists()

    def test_dynamic_mode_request_is_rejected(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        proposal = _proposal_for(source)
        verifier = EquivalenceVerifier(policy=make_test_policy())

        verified, notes = verifier.verify_proposal(
            proposal, verification_mode=VerificationMode.DYNAMIC
        )

        assert verified is False
        assert "dynamic" in notes.lower()
        assert verifier.supports_dynamic_verification is False

    def test_dynamic_proposal_mode_is_rejected_even_with_static_argument(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        proposal = _proposal_for(source)
        proposal.verification_mode = VerificationMode.DYNAMIC
        verifier = EquivalenceVerifier(policy=make_test_policy())

        verified, notes = verifier.verify_proposal(proposal)

        assert verified is False
        assert "dynamic" in notes.lower()

    def test_transformer_default_policy_leaves_source_untouched(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        result = CodeTransformer().transform_source(source)

        assert result.transformed_source == source
        assert result.safe_proposals == []

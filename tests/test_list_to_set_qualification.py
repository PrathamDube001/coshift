"""LIST_TO_SET_IN qualification evidence tests.

These tests do not qualify the rule for production.  They exercise the
existing rule through a test-only policy so the transformer, verifier, sealed
evidence, source-preservation, and final application boundaries can be
evaluated without changing the production registry or policy.
"""

from __future__ import annotations

import argparse
import ast
import codecs
import subprocess
import sys
from pathlib import Path

import pytest

import kimiko.cli as cli
from kimiko.models import (
    OptimizationProposal,
    PolicyStatus,
    RuleID,
    SafetyHazard,
    VerificationEvidence,
    VerificationMode,
)
from kimiko.policy import RulePolicy
from kimiko.rules import RULE_SPECS
from kimiko.safety import SafetyAnalyzer
from kimiko.writer import read_text_file, write_atomic_text
from tests.helpers import (
    candidate_for,
    make_list_to_set_in_policy,
    make_list_to_set_in_transformer,
    make_list_to_set_in_verifier,
    make_test_transformer,
)

MEMBERSHIP_SOURCE = "if 1 in [1, 2, 3]:\n    pass\n"
EXPECTED_MEMBERSHIP = "if 1 in {1, 2, 3}:\n    pass\n"

LITERAL_MATRIX = [
    pytest.param("1", ["1", "2", "3"], id="int"),
    pytest.param("1.5", ["1.5", "2.5", "3.5"], id="float"),
    pytest.param("1j", ["1j", "2j", "3j"], id="complex"),
    pytest.param("True", ["True", "False", "None"], id="bool"),
    pytest.param("'a'", ["'a'", "'b'", "'c'"], id="str"),
    pytest.param("b'a'", ["b'a'", "b'b'", "b'c'"], id="bytes"),
    pytest.param("None", ["None", "1", "2"], id="none"),
    pytest.param("...", ["...", "1", "2"], id="ellipsis"),
    pytest.param("1", ["(1, 2)", "(3, 4)", "(5, 6)"], id="tuple-elements"),
    pytest.param("1", ["()", "(1,)", "(2,)"], id="empty-and-single-tuples"),
    pytest.param(
        "1",
        ["((1, 2), 3)", "((4, 5), 6)", "((7, 8), 9)"],
        id="nested-tuples",
    ),
    pytest.param("1", ["1", "True", "2"], id="int-bool-equality"),
    pytest.param("True", ["1", "2", "3"], id="bool-int-equality"),
    pytest.param("0", ["False", "2", "3"], id="zero-false-equality"),
    pytest.param("1.0", ["1", "2", "3"], id="float-int-equality"),
    pytest.param("1", ["1.0", "2", "3"], id="int-float-equality"),
    pytest.param("1", ["1", "1", "2", "3"], id="duplicate-int"),
    pytest.param("1", ["1", "1.0", "2"], id="duplicate-equal-numbers"),
    pytest.param("1", ["(1, 2)", "(1, 2)", "(3, 4)"], id="duplicate-tuples"),
    pytest.param("'a'", ["'a'", "'a'", "'b'"], id="duplicate-str"),
]


def _membership_source(left: str, elements: list[str]) -> str:
    """Return an ``if`` statement containing a literal membership test."""
    return f"if {left} in [{', '.join(elements)}]:\n    pass\n"


def _membership_values(source: str) -> tuple[object, list[object]]:
    """Evaluate literal operands without executing the analyzed source."""
    tree = ast.parse(source)
    statement = tree.body[0]
    assert isinstance(statement, ast.If)
    compare = statement.test
    assert isinstance(compare, ast.Compare)
    assert len(compare.comparators) == 1
    left_value = ast.literal_eval(compare.left)
    values = ast.literal_eval(compare.comparators[0])
    assert isinstance(values, list)
    return left_value, values


def _transformed_set_values(source: str) -> set[object]:
    """Evaluate the transformed set literal without executing the source."""
    tree = ast.parse(source)
    statement = tree.body[0]
    assert isinstance(statement, ast.If)
    compare = statement.test
    assert isinstance(compare, ast.Compare)
    assert len(compare.comparators) == 1
    comparator = compare.comparators[0]
    assert isinstance(comparator, ast.Set)
    values = ast.literal_eval(comparator)
    assert isinstance(values, set)
    return values


def _safe_result(source: str):
    """Return a transform result with exactly one applicable proposal."""
    result = make_list_to_set_in_transformer().transform_source(source)
    assert len(result.safe_proposals) == 1
    return result


def _issue_evidence(
    proposal: OptimizationProposal,
    source: str,
    transformed_source: str,
    *,
    hazards: tuple[SafetyHazard, ...] = (),
    policy_reason: str = "",
    verification_mode: VerificationMode = VerificationMode.STATIC,
) -> VerificationEvidence:
    """Issue test evidence with deliberately altered trust fields."""
    candidate = candidate_for(source, proposal.rule_id)
    return VerificationEvidence._issue(
        rule_id=proposal.rule_id,
        original_source=source,
        transformed_source=transformed_source,
        lineno=proposal.lineno,
        end_lineno=candidate.end_lineno,
        original_code=proposal.original_code,
        transformed_code=proposal.transformed_code,
        target_variable=proposal.target_variable,
        hazards=hazards,
        policy_status=PolicyStatus.ALLOWED,
        policy_reason=policy_reason,
        verification_mode=verification_mode,
        notes="test-only evidence",
    )


def _run_cli(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    """Run the CLI in a subprocess so production policy is exercised."""
    return subprocess.run(
        [sys.executable, "-m", "kimiko", *args],
        capture_output=True,
        text=True,
        cwd=cwd,
        timeout=60,
    )


def _cli_namespace(path: Path, **overrides: object) -> argparse.Namespace:
    """Build the namespace needed by check, diff, and apply in-process."""
    values: dict[str, object] = {
        "path": str(path),
        "json": False,
        "no_diff": False,
        "no_blocked": False,
        "color": False,
        "context": 3,
        "dry_run": False,
        "backup": False,
        "enable_rule": [],
    }
    values.update(overrides)
    return argparse.Namespace(**values)


class TestLiteralMembershipSemanticMatrix:
    """The set rewrite must preserve literal membership semantics."""

    @pytest.mark.parametrize(("left_literal", "element_literals"), LITERAL_MATRIX)
    def test_allowed_literal_membership_preserves_semantics(
        self, left_literal: str, element_literals: list[str]
    ) -> None:
        source = _membership_source(left_literal, element_literals)
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        assert SafetyAnalyzer().check_candidate(candidate) == []

        result = make_list_to_set_in_transformer().transform_source(source)
        assert result.transformed_source != source
        proposal = result.safe_proposals[0]
        assert proposal.rule_id is RuleID.LIST_TO_SET_IN
        assert proposal.policy_status is PolicyStatus.ALLOWED
        assert proposal.verified is True
        assert proposal.is_applicable is True
        assert proposal.evidence is not None
        assert proposal.evidence.validates(
            proposal, source, result.transformed_source
        )

        left_value, original_values = _membership_values(source)
        transformed_values = _transformed_set_values(result.transformed_source)
        assert transformed_values == set(original_values)
        assert (left_value in original_values) == (left_value in transformed_values)
        assert (left_value not in original_values) == (
            left_value not in transformed_values
        )

    def test_tuple_left_operand_is_blocked(self) -> None:
        source = _membership_source("(1, 2)", ["(1, 2)", "(3, 4)", "(5, 6)"])
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        hazards = SafetyAnalyzer().check_candidate(candidate)
        hazard_types = {hazard.hazard_type for hazard in hazards}
        assert "UNHASHABLE_LEFT_OPERAND" in hazard_types
        assert "CUSTOM_EQUALITY_OR_HASH" in hazard_types

        result = make_list_to_set_in_transformer().transform_source(source)
        assert result.transformed_source == source
        assert result.safe_proposals == []
        assert result.blocked_proposals[0].evidence is None

    def test_name_left_operand_is_blocked(self) -> None:
        source = _membership_source("x", ["1", "2", "3"])
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        hazards = SafetyAnalyzer().check_candidate(candidate)
        hazard_types = {hazard.hazard_type for hazard in hazards}
        assert "UNHASHABLE_LEFT_OPERAND" in hazard_types
        assert "CUSTOM_EQUALITY_OR_HASH" in hazard_types

        result = make_list_to_set_in_transformer().transform_source(source)
        assert result.transformed_source == source
        assert result.safe_proposals == []

    def test_unhashable_element_is_blocked(self) -> None:
        source = _membership_source("1", ["1", "[2]", "3"])
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        hazards = SafetyAnalyzer().check_candidate(candidate)
        assert any(
            hazard.hazard_type == "UNHASHABLE_ELEMENT" for hazard in hazards
        )

        result = make_list_to_set_in_transformer().transform_source(source)
        assert result.transformed_source == source
        assert result.safe_proposals == []

    def test_negative_numeric_literal_is_conservatively_blocked(self) -> None:
        # ``-1`` is an ast.UnaryOp, not an ast.Constant, so the current safety
        # model rejects it even though the runtime value is hashable.
        source = _membership_source("1", ["-1", "2", "3"])
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        hazards = SafetyAnalyzer().check_candidate(candidate)
        assert any(
            hazard.hazard_type == "UNHASHABLE_ELEMENT" for hazard in hazards
        )

        result = make_list_to_set_in_transformer().transform_source(source)
        assert result.transformed_source == source
        assert result.safe_proposals == []

    def test_comment_in_list_range_blocks_without_source_change(self) -> None:
        source = "if 1 in [1, # keep\n    2, 3]:\n    pass\n"
        result = make_list_to_set_in_transformer().transform_source(source)
        assert result.transformed_source == source
        assert result.safe_proposals == []
        assert "comment" in result.blocked_proposals[0].verification_notes.lower()

    def test_multiple_adjacent_candidates_apply(self) -> None:
        source = "if 1 in [1, 2, 3] and 2 in [4, 5, 6]:\n    pass\n"
        result = make_list_to_set_in_transformer().transform_source(source)
        assert result.transformed_source == (
            "if 1 in {1, 2, 3} and 2 in {4, 5, 6}:\n    pass\n"
        )
        assert len(result.safe_proposals) == 2
        for proposal in result.safe_proposals:
            assert proposal.is_applicable is True
            assert proposal.evidence is not None
            assert proposal.evidence.validates(
                proposal, source, result.transformed_source
            )


class TestExperimentalPolicyEndToEnd:
    """Exercise the full pipeline through a test-only LIST_TO_SET_IN policy."""

    def test_transform_source_issues_applicable_evidence(self) -> None:
        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]

        assert result.transformed_source == EXPECTED_MEMBERSHIP
        assert proposal.evidence is not None
        decision = make_list_to_set_in_policy().evaluate_application(
            proposal,
            evidence=proposal.evidence,
            original_source=MEMBERSHIP_SOURCE,
            transformed_source=result.transformed_source,
        )
        assert decision.allowed is True
        assert decision.status is PolicyStatus.ALLOWED

    def test_not_in_operator_is_preserved(self) -> None:
        source = "if 1 not in [1, 2, 3]:\n    pass\n"
        result = _safe_result(source)
        assert result.transformed_source == "if 1 not in {1, 2, 3}:\n    pass\n"
        assert result.safe_proposals[0].is_applicable is True

    def test_application_boundary_rejects_missing_evidence(self) -> None:
        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        proposal.evidence = None

        assert proposal.is_applicable is False
        decision = make_list_to_set_in_policy().evaluate_application(
            proposal,
            evidence=None,
            original_source=MEMBERSHIP_SOURCE,
            transformed_source=result.transformed_source,
        )
        assert decision.allowed is False
        assert decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE

    def test_application_boundary_rejects_stale_original_source(self) -> None:
        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        assert proposal.evidence is not None

        decision = make_list_to_set_in_policy().evaluate_application(
            proposal,
            evidence=proposal.evidence,
            original_source=MEMBERSHIP_SOURCE + "\n",
            transformed_source=result.transformed_source,
        )
        assert decision.allowed is False
        assert decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE

    def test_application_boundary_rejects_stale_transformed_source(self) -> None:
        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        assert proposal.evidence is not None

        decision = make_list_to_set_in_policy().evaluate_application(
            proposal,
            evidence=proposal.evidence,
            original_source=MEMBERSHIP_SOURCE,
            transformed_source=result.transformed_source + "\n",
        )
        assert decision.allowed is False
        assert decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE

    def test_verify_proposal_does_not_attach_evidence(self) -> None:
        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        proposal.evidence = None
        proposal.verified = False

        verified, _notes = make_list_to_set_in_verifier().verify_proposal(
            proposal, source_code=MEMBERSHIP_SOURCE
        )
        assert verified is True
        assert proposal.evidence is None

        decision = make_list_to_set_in_policy().evaluate_application(
            proposal,
            evidence=proposal.evidence,
            original_source=MEMBERSHIP_SOURCE,
            transformed_source=result.transformed_source,
        )
        assert decision.allowed is False
        assert decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE

    def test_dynamic_verification_is_rejected_even_with_test_policy(self) -> None:
        candidate = candidate_for(MEMBERSHIP_SOURCE, RuleID.LIST_TO_SET_IN)
        verification = make_list_to_set_in_verifier().verify_candidate(
            candidate,
            MEMBERSHIP_SOURCE,
            EXPECTED_MEMBERSHIP,
            verification_mode=VerificationMode.DYNAMIC,
        )
        assert verification.verified is False
        assert verification.evidence is None
        assert "unavailable" in verification.notes.lower()


class TestWindowsSourcePreservation:
    """Source bytes and layout must survive the Windows write path."""

    def test_crlf_is_preserved(self) -> None:
        source = "if 1 in [1, 2, 3]:\r\n    pass\r\n"
        result = _safe_result(source)
        assert result.transformed_source == "if 1 in {1, 2, 3}:\r\n    pass\r\n"
        assert result.transformed_source.replace("\r\n", "").find("\n") == -1
        assert result.transformed_source.replace("\r\n", "").find("\r") == -1

    def test_utf8_bom_and_crlf_survive_atomic_write(self, tmp_path: Path) -> None:
        file_path = tmp_path / "bom_sample.py"
        source = "if 1 in [1, 2, 3]:\r\n    pass\r\n"
        file_path.write_bytes(codecs.BOM_UTF8 + source.encode("utf-8"))

        content = read_text_file(file_path)
        assert content.bom == codecs.BOM_UTF8
        assert content.newline == "\r\n"
        assert content.final_newline is True

        result = _safe_result(content.text)
        assert result.transformed_source == "if 1 in {1, 2, 3}:\r\n    pass\r\n"
        write_atomic_text(
            file_path,
            result.transformed_source,
            metadata=content,
            trusted_root=tmp_path,
            expected_text=content.text,
        )

        raw = file_path.read_bytes()
        assert raw.startswith(codecs.BOM_UTF8)
        assert raw[len(codecs.BOM_UTF8):].decode("utf-8") == result.transformed_source

    def test_multiline_literal_collapses_without_touching_surrounding_lines(
        self,
    ) -> None:
        source = (
            "def f():\n"
            "    if 1 in [\n"
            "        1,\n"
            "        2,\n"
            "        3,\n"
            "    ]:\n"
            "        return True\n"
            "    return False\n"
        )
        expected = (
            "def f():\n"
            "    if 1 in {1, 2, 3}:\n"
            "        return True\n"
            "    return False\n"
        )
        result = _safe_result(source)
        assert result.transformed_source == expected
        assert result.transformed_source.count("\n") == source.count("\n") - 4

    def test_multiline_crlf_literal_is_preserved(self) -> None:
        source = "if 1 in [\r\n    1,\r\n    2,\r\n    3,\r\n]:\r\n    pass\r\n"
        result = _safe_result(source)
        assert result.transformed_source == "if 1 in {1, 2, 3}:\r\n    pass\r\n"

    def test_missing_trailing_newline_is_preserved(self) -> None:
        source = "if 1 in [1, 2, 3]:\n    pass"
        result = _safe_result(source)
        assert result.transformed_source == "if 1 in {1, 2, 3}:\n    pass"
        assert result.transformed_source.endswith("\n") is False


class TestRendererAndVerifierNegatives:
    """Renderer and verifier must fail closed on malformed or mismatched input."""

    def test_renderer_rejects_invalid_metadata(self) -> None:
        candidate = candidate_for(MEMBERSHIP_SOURCE, RuleID.LIST_TO_SET_IN)
        candidate.metadata["list_node"] = ast.Constant(value=1)
        with pytest.raises(ValueError, match="Invalid LIST_TO_SET_IN metadata"):
            make_test_transformer()._render_candidate(candidate)

    def test_renderer_deduplicates_exact_duplicates(self) -> None:
        source = "if 1 in [1, 1, 2, 3]:\n    pass\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        rendered = make_test_transformer()._render_candidate(candidate)
        assert rendered == "1 in {1, 2, 3}"

    def test_renderer_preserves_not_in(self) -> None:
        source = "if 1 not in [1, 2, 3]:\n    pass\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        rendered = make_test_transformer()._render_candidate(candidate)
        assert rendered == "1 not in {1, 2, 3}"

    def test_renderer_preserves_left_operand_even_when_safety_blocks(self) -> None:
        source = "if x in [1, 2, 3]:\n    pass\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        rendered = make_test_transformer()._render_candidate(candidate)
        assert rendered == "x in {1, 2, 3}"

    def test_verifier_accepts_exact_structure(self) -> None:
        candidate = candidate_for(MEMBERSHIP_SOURCE, RuleID.LIST_TO_SET_IN)
        verified, notes = make_list_to_set_in_verifier()._verify_list_to_set_in_structure(
            ast.parse("1 in [1, 2, 3]"),
            ast.parse("1 in {1, 2, 3}"),
            candidate,
        )
        assert verified is True
        assert "structure verified" in notes

    def test_verifier_rejects_transformed_list(self) -> None:
        candidate = candidate_for(MEMBERSHIP_SOURCE, RuleID.LIST_TO_SET_IN)
        verified, notes = make_list_to_set_in_verifier()._verify_list_to_set_in_structure(
            ast.parse("1 in [1, 2, 3]"),
            ast.parse("1 in [1, 2, 3]"),
            candidate,
        )
        assert verified is False
        assert "transformed must be a set" in notes.lower()

    def test_verifier_rejects_changed_left_operand(self) -> None:
        candidate = candidate_for(MEMBERSHIP_SOURCE, RuleID.LIST_TO_SET_IN)
        verified, notes = make_list_to_set_in_verifier()._verify_list_to_set_in_structure(
            ast.parse("1 in [1, 2, 3]"),
            ast.parse("2 in {1, 2, 3}"),
            candidate,
        )
        assert verified is False
        assert "left operand" in notes.lower()

    def test_verifier_rejects_changed_operator(self) -> None:
        candidate = candidate_for(MEMBERSHIP_SOURCE, RuleID.LIST_TO_SET_IN)
        verified, notes = make_list_to_set_in_verifier()._verify_list_to_set_in_structure(
            ast.parse("1 in [1, 2, 3]"),
            ast.parse("1 not in {1, 2, 3}"),
            candidate,
        )
        assert verified is False
        assert "operators" in notes.lower()

    def test_verifier_rejects_changed_set_contents(self) -> None:
        candidate = candidate_for(MEMBERSHIP_SOURCE, RuleID.LIST_TO_SET_IN)
        verified, notes = make_list_to_set_in_verifier()._verify_list_to_set_in_structure(
            ast.parse("1 in [1, 2, 3]"),
            ast.parse("1 in {1, 2}"),
            candidate,
        )
        assert verified is False
        assert "set contents" in notes.lower()

    def test_verifier_rejects_non_list_original(self) -> None:
        candidate = candidate_for(MEMBERSHIP_SOURCE, RuleID.LIST_TO_SET_IN)
        verified, notes = make_list_to_set_in_verifier()._verify_list_to_set_in_structure(
            ast.parse("1 in (1, 2, 3)"),
            ast.parse("1 in {1, 2, 3}"),
            candidate,
        )
        assert verified is False
        assert "original must be a list" in notes.lower()

    def test_verifier_rejects_multiple_statements(self) -> None:
        candidate = candidate_for(MEMBERSHIP_SOURCE, RuleID.LIST_TO_SET_IN)
        verified, notes = make_list_to_set_in_verifier()._verify_list_to_set_in_structure(
            ast.parse("1 in [1, 2, 3]"),
            ast.parse("1 in {1, 2, 3}\n2 in {1, 2, 3}"),
            candidate,
        )
        assert verified is False
        assert "single expression" in notes.lower()

    def test_verifier_rejects_non_literal_transformed_set(self) -> None:
        candidate = candidate_for(MEMBERSHIP_SOURCE, RuleID.LIST_TO_SET_IN)
        verified, notes = make_list_to_set_in_verifier()._verify_list_to_set_in_structure(
            ast.parse("1 in [1, 2, 3]"),
            ast.parse("1 in {x, 2, 3}"),
            candidate,
        )
        assert verified is False
        assert "failed to evaluate literals" in notes.lower()

    def test_verifier_rejects_missing_list_metadata(self) -> None:
        candidate = candidate_for(MEMBERSHIP_SOURCE, RuleID.LIST_TO_SET_IN)
        candidate.metadata["list_node"] = None
        verified, notes = make_list_to_set_in_verifier()._verify_list_to_set_in_structure(
            ast.parse("1 in [1, 2, 3]"),
            ast.parse("1 in {1, 2, 3}"),
            candidate,
        )
        assert verified is False
        assert "not backed by a list literal" in notes.lower()

    def test_verify_candidate_rejects_wrong_transformation(self) -> None:
        candidate = candidate_for(MEMBERSHIP_SOURCE, RuleID.LIST_TO_SET_IN)
        verification = make_list_to_set_in_verifier().verify_candidate(
            candidate,
            MEMBERSHIP_SOURCE,
            "1 in {1, 2}",
        )
        assert verification.verified is False
        assert verification.evidence is None
        assert "set contents" in verification.notes.lower()

    def test_verify_candidate_rejects_candidate_from_other_source(self) -> None:
        source = MEMBERSHIP_SOURCE
        other_source = "if 1 in [1, 2, 4]:\n    pass\n"
        candidate = candidate_for(other_source, RuleID.LIST_TO_SET_IN)
        verification = make_list_to_set_in_verifier().verify_candidate(
            candidate,
            source,
            "1 in {1, 2, 3}",
        )
        assert verification.verified is False
        assert verification.evidence is None
        assert "does not match" in verification.notes.lower()

    def test_verify_candidate_rejects_digest_mismatch(self) -> None:
        candidate = candidate_for(MEMBERSHIP_SOURCE, RuleID.LIST_TO_SET_IN)
        candidate.source_digest = "0" * 64
        verification = make_list_to_set_in_verifier().verify_candidate(
            candidate,
            MEMBERSHIP_SOURCE,
            "1 in {1, 2, 3}",
        )
        assert verification.verified is False
        assert verification.evidence is None
        assert "digest" in verification.notes.lower()

    def test_verify_candidate_rejects_unsafe_left_operand(self) -> None:
        source = "if x in [1, 2, 3]:\n    pass\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        verification = make_list_to_set_in_verifier().verify_candidate(
            candidate,
            source,
            "x in {1, 2, 3}",
        )
        assert verification.verified is False
        assert verification.evidence is None
        assert "safety" in verification.notes.lower()


class TestEvidenceNegatives:
    """Sealed evidence must not authorize stale, mutated, or forged proposals."""

    def test_missing_evidence_is_denied(self) -> None:
        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        proposal.evidence = None
        decision = make_list_to_set_in_policy().evaluate_application(
            proposal,
            evidence=None,
            original_source=MEMBERSHIP_SOURCE,
            transformed_source=result.transformed_source,
        )
        assert decision.allowed is False
        assert decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE

    def test_evidence_bound_to_different_original_source_is_denied(self) -> None:
        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        assert proposal.evidence is not None
        assert (
            proposal.evidence.validates(
                proposal, MEMBERSHIP_SOURCE + "\n", result.transformed_source
            )
            is False
        )
        decision = make_list_to_set_in_policy().evaluate_application(
            proposal,
            evidence=proposal.evidence,
            original_source=MEMBERSHIP_SOURCE + "\n",
            transformed_source=result.transformed_source,
        )
        assert decision.allowed is False
        assert decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE

    def test_evidence_bound_to_different_transformed_source_is_denied(self) -> None:
        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        assert proposal.evidence is not None
        assert (
            proposal.evidence.validates(
                proposal, MEMBERSHIP_SOURCE, result.transformed_source + "\n"
            )
            is False
        )
        decision = make_list_to_set_in_policy().evaluate_application(
            proposal,
            evidence=proposal.evidence,
            original_source=MEMBERSHIP_SOURCE,
            transformed_source=result.transformed_source + "\n",
        )
        assert decision.allowed is False
        assert decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE

    def test_evidence_is_rejected_after_proposal_mutation(self) -> None:
        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        assert proposal.evidence is not None
        proposal.transformed_code = "if 1 in {1, 2}:\n    pass\n"
        assert (
            proposal.evidence.validates(
                proposal, MEMBERSHIP_SOURCE, result.transformed_source
            )
            is False
        )
        decision = make_list_to_set_in_policy().evaluate_application(
            proposal,
            evidence=proposal.evidence,
            original_source=MEMBERSHIP_SOURCE,
            transformed_source=result.transformed_source,
        )
        assert decision.allowed is False
        assert decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE

    def test_evidence_with_hazards_is_rejected(self) -> None:
        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        evidence = _issue_evidence(
            proposal,
            MEMBERSHIP_SOURCE,
            result.transformed_source,
            hazards=(SafetyHazard("TEST_HAZARD", "test hazard", 1),),
        )
        proposal.evidence = evidence
        assert (
            evidence.validates(proposal, MEMBERSHIP_SOURCE, result.transformed_source)
            is False
        )
        decision = make_list_to_set_in_policy().evaluate_application(
            proposal,
            evidence=evidence,
            original_source=MEMBERSHIP_SOURCE,
            transformed_source=result.transformed_source,
        )
        assert decision.allowed is False
        assert decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE

    def test_evidence_with_policy_reason_is_rejected(self) -> None:
        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        evidence = _issue_evidence(
            proposal,
            MEMBERSHIP_SOURCE,
            result.transformed_source,
            policy_reason="forged policy reason",
        )
        proposal.evidence = evidence
        assert (
            evidence.validates(proposal, MEMBERSHIP_SOURCE, result.transformed_source)
            is False
        )

    def test_evidence_with_dynamic_mode_is_rejected(self) -> None:
        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        evidence = _issue_evidence(
            proposal,
            MEMBERSHIP_SOURCE,
            result.transformed_source,
            verification_mode=VerificationMode.DYNAMIC,
        )
        proposal.evidence = evidence
        assert (
            evidence.validates(proposal, MEMBERSHIP_SOURCE, result.transformed_source)
            is False
        )

    def test_evidence_from_another_proposal_is_rejected(self) -> None:
        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        other_source = "if 2 in [2, 3, 4]:\n    pass\n"
        other_result = _safe_result(other_source)
        other_evidence = other_result.safe_proposals[0].evidence
        assert other_evidence is not None

        proposal.evidence = other_evidence
        assert (
            other_evidence.validates(
                proposal, MEMBERSHIP_SOURCE, result.transformed_source
            )
            is False
        )
        decision = make_list_to_set_in_policy().evaluate_application(
            proposal,
            evidence=other_evidence,
            original_source=MEMBERSHIP_SOURCE,
            transformed_source=result.transformed_source,
        )
        assert decision.allowed is False
        assert decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE


class TestProductionQuarantine:
    """Production policy and the registry must remain deny-by-default."""

    def test_default_policy_denies_list_to_set_in(self) -> None:
        decision = RulePolicy.default().evaluate_rule(RuleID.LIST_TO_SET_IN)
        assert decision.allowed is False
        assert decision.status is PolicyStatus.RULE_QUARANTINED

        result = make_test_transformer().transform_source(MEMBERSHIP_SOURCE)
        assert result.transformed_source == MEMBERSHIP_SOURCE
        assert result.safe_proposals == []
        assert result.proposals
        assert all(
            proposal.policy_status is PolicyStatus.RULE_QUARANTINED
            for proposal in result.proposals
        )
        assert all(proposal.evidence is None for proposal in result.proposals)

    def test_explicit_enable_does_not_override_quarantine(self) -> None:
        policy = RulePolicy.from_values([RuleID.LIST_TO_SET_IN.value])
        decision = policy.evaluate_rule(RuleID.LIST_TO_SET_IN)
        assert decision.allowed is False
        assert decision.status is PolicyStatus.RULE_QUARANTINED

    def test_test_only_policy_enables_list_to_set_in_only(self) -> None:
        decision = make_list_to_set_in_policy().evaluate_rule(
            RuleID.LIST_TO_SET_IN
        )
        assert decision.allowed is True
        assert decision.status is PolicyStatus.ALLOWED

    @pytest.mark.parametrize(
        "rule_id",
        [rule for rule in RuleID if rule is not RuleID.LIST_TO_SET_IN],
        ids=[
            rule.value for rule in RuleID if rule is not RuleID.LIST_TO_SET_IN
        ],
    )
    def test_test_only_policy_does_not_enable_other_rules(
        self, rule_id: RuleID
    ) -> None:
        decision = make_list_to_set_in_policy().evaluate_rule(rule_id)
        assert decision.allowed is False
        assert decision.status is PolicyStatus.RULE_QUARANTINED

    @pytest.mark.parametrize(
        "rule_id", list(RuleID), ids=[rule.value for rule in RuleID]
    )
    def test_every_rule_remains_quarantined(self, rule_id: RuleID) -> None:
        spec = RULE_SPECS[rule_id]
        assert spec.maturity.value == "quarantined"
        assert spec.default_enabled is False

        decision = RulePolicy.from_values([rule_id.value]).evaluate_rule(rule_id)
        assert decision.allowed is False
        assert decision.status is PolicyStatus.RULE_QUARANTINED

    @pytest.mark.parametrize(
        "rule_id", list(RuleID), ids=[rule.value for rule in RuleID]
    )
    def test_cli_rejects_explicit_enable_for_every_rule(
        self, rule_id: RuleID, tmp_path: Path
    ) -> None:
        file_path = tmp_path / "sample.py"
        source = "if 1 in [1, 2, 3]:\n    pass\n"
        file_path.write_text(source, encoding="utf-8")

        result = _run_cli(
            ["check", "--enable-rule", rule_id.value, str(file_path)]
        )

        assert result.returncode == 1
        output = result.stdout + result.stderr
        assert "quarantined" in output.lower()
        assert file_path.read_text(encoding="utf-8") == source


class TestReadOnlyCliPaths:
    """Check, diff, and dry-run must never write source files."""

    def test_check_reports_policy_block_without_modifying(
        self, tmp_path: Path
    ) -> None:
        file_path = tmp_path / "sample.py"
        source = "if 1 in [1, 2, 3]:\n    pass\n"
        file_path.write_text(source, encoding="utf-8")
        original = file_path.read_bytes()

        result = _run_cli(["check", str(file_path)])

        assert result.returncode == 0
        assert "DISABLED (POLICY)" in result.stdout
        assert "list_to_set_in" in result.stdout
        assert file_path.read_bytes() == original

    def test_diff_reports_no_safe_changes_without_modifying(
        self, tmp_path: Path
    ) -> None:
        file_path = tmp_path / "sample.py"
        source = "if 1 in [1, 2, 3]:\n    pass\n"
        file_path.write_text(source, encoding="utf-8")
        original = file_path.read_bytes()

        result = _run_cli(["diff", str(file_path)])

        assert result.returncode == 0
        assert "No safe optimizations found." in result.stdout
        assert file_path.read_bytes() == original

    def test_apply_dry_run_with_production_policy_does_not_modify(
        self, tmp_path: Path
    ) -> None:
        file_path = tmp_path / "sample.py"
        source = "if 1 in [1, 2, 3]:\n    pass\n"
        file_path.write_text(source, encoding="utf-8")
        original = file_path.read_bytes()

        result = _run_cli(["apply", "--dry-run", str(file_path)])

        assert result.returncode == 0
        assert file_path.read_bytes() == original

    def test_check_diff_and_dry_run_do_not_write_when_policy_allows(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        file_path = tmp_path / "sample.py"
        source = "if 1 in [1, 2, 3]:\n    pass\n"
        file_path.write_text(source, encoding="utf-8")
        original = file_path.read_bytes()

        monkeypatch.setattr(
            cli, "_build_policy", lambda args: make_list_to_set_in_policy()
        )

        check_args = _cli_namespace(file_path)
        assert cli.cmd_check(check_args) == 0
        assert file_path.read_bytes() == original

        diff_args = _cli_namespace(file_path)
        assert cli.cmd_diff(diff_args) == 0
        assert file_path.read_bytes() == original

        apply_args = _cli_namespace(file_path, dry_run=True)
        assert cli.cmd_apply(apply_args) == 0
        assert file_path.read_bytes() == original

        output = capsys.readouterr().out
        assert "The following changes would be applied:" in output
        assert "No files were modified." in output


class TestNoExecution:
    """Analysis, verification, and preview must never execute analyzed source."""

    def test_transform_does_not_execute_source(self, tmp_path: Path) -> None:
        marker = tmp_path / "executed.txt"
        source = (
            "from pathlib import Path\n"
            f"Path({str(marker)!r}).write_text('executed')\n"
            "if 1 in [1, 2, 3]:\n"
            "    pass\n"
        )
        result = make_list_to_set_in_transformer().transform_source(source)
        assert len(result.safe_proposals) == 1
        assert marker.exists() is False

    def test_verifier_does_not_execute_source(self, tmp_path: Path) -> None:
        marker = tmp_path / "executed.txt"
        source = (
            "from pathlib import Path\n"
            f"Path({str(marker)!r}).write_text('executed')\n"
            "if 1 in [1, 2, 3]:\n"
            "    pass\n"
        )
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        verification = make_list_to_set_in_verifier().verify_candidate(
            candidate,
            source,
            "1 in {1, 2, 3}",
        )
        assert verification.verified is True
        assert marker.exists() is False

    def test_cli_paths_do_not_execute_source(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        marker = tmp_path / "executed.txt"
        source = (
            "from pathlib import Path\n"
            f"Path({str(marker)!r}).write_text('executed')\n"
            "if 1 in [1, 2, 3]:\n"
            "    pass\n"
        )
        file_path = tmp_path / "sample.py"
        file_path.write_text(source, encoding="utf-8")
        original = file_path.read_bytes()

        monkeypatch.setattr(
            cli, "_build_policy", lambda args: make_list_to_set_in_policy()
        )
        assert cli.cmd_check(_cli_namespace(file_path)) == 0
        assert cli.cmd_diff(_cli_namespace(file_path)) == 0
        assert cli.cmd_apply(_cli_namespace(file_path, dry_run=True)) == 0

        assert marker.exists() is False
        assert file_path.read_bytes() == original

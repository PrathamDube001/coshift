"""LIST_TO_SET_IN qualification evidence tests.

``LIST_TO_SET_IN`` is production-qualified and enabled by default.  These tests
exercise the production default policy and a test-only policy so the
transformer, verifier, sealed evidence, source-preservation, and final
application boundaries remain covered independently of future registry changes.
"""

from __future__ import annotations

import argparse
import ast
import codecs
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

import coshift.cli as cli
from coshift.models import (
    CandidatePattern,
    OptimizationProposal,
    PolicyStatus,
    RuleID,
    SafetyHazard,
    VerificationEvidence,
    VerificationMode,
)
from coshift.policy import RulePolicy
from coshift.rules import RULE_SPECS
from coshift.safety import SafetyAnalyzer
from coshift.writer import read_text_file, write_atomic_text
from tests.helpers import (
    candidate_for,
    issue_test_evidence,
    make_list_to_set_in_policy,
    make_list_to_set_in_transformer,
    make_list_to_set_in_verifier,
    make_test_transformer,
)

_QUALIFIED_RULES = frozenset(
    {
        RuleID.LOOP_TO_COMP,
        RuleID.LIST_TO_SET_IN,
        RuleID.SET_COMP,
        RuleID.DICT_COMP,
        RuleID.ANY_ALL_LOOP,
    }
)
_QUARANTINED_RULES = tuple(
    rule for rule in RuleID if rule not in _QUALIFIED_RULES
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


def _literal_membership_results(source: str) -> list[bool]:
    """Evaluate literal membership comparisons without executing the source."""
    found: list[tuple[int, int, bool]] = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Compare) or len(node.ops) != 1:
            continue
        op = node.ops[0]
        if not isinstance(op, (ast.In, ast.NotIn)):
            continue
        left_value = ast.literal_eval(node.left)
        container = ast.literal_eval(node.comparators[0])
        if isinstance(op, ast.In):
            present = left_value in container
        else:
            present = left_value not in container
        found.append((node.lineno, node.col_offset, present))
    found.sort(key=lambda item: (item[0], item[1]))
    return [present for _, _, present in found]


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
    return issue_test_evidence(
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


@dataclass(frozen=True)
class _CallerEdit:
    """Minimal caller-supplied edit shape accepted by the verifier boundary."""

    start: int
    end: int
    replacement: str
    rule_id: RuleID
    lineno: int
    end_lineno: int


def _pre_final_list_evidence(
    source: str,
    transformed_code: str = "1 in {1, 2, 3}",
) -> tuple[CandidatePattern, VerificationEvidence]:
    """Return the safe candidate and pre-finalization evidence for a source."""
    candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
    verification = make_list_to_set_in_verifier().verify_candidate(
        candidate, source, transformed_code
    )
    assert verification.verified is True
    assert verification.evidence is not None
    return candidate, verification.evidence


def _run_cli(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    """Run the CLI in a subprocess so production policy is exercised."""
    return subprocess.run(
        [sys.executable, "-m", "coshift", *args],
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


class TestLiteralSemanticEdgeCases:
    """Regression coverage for the audit's literal-only edge cases."""

    def test_inf_literal_normalization_preserves_membership(self) -> None:
        source = "if 1e400 in [1e400, 2, 3]:\n    pass\n"
        result = _safe_result(source)
        transformed = result.transformed_source
        assert transformed != source
        assert result.safe_proposals[0].is_applicable is True

        left_value, original_values = _membership_values(source)
        transformed_values = _transformed_set_values(transformed)
        assert left_value == float("inf")
        assert transformed_values == set(original_values)
        assert _literal_membership_results(source) == [True]
        assert _literal_membership_results(transformed) == [True]

    def test_complex_zero_matches_cross_type_numeric_elements(self) -> None:
        source = "if 0j in [0, 0.0, False, 1]:\n    pass\n"
        result = _safe_result(source)
        transformed = result.transformed_source
        assert transformed != source

        left_value, original_values = _membership_values(source)
        transformed_values = _transformed_set_values(transformed)
        assert left_value == 0
        assert transformed_values == set(original_values)
        assert _literal_membership_results(source) == [True]
        assert _literal_membership_results(transformed) == [True]

    def test_bool_int_and_float_collisions_preserve_membership(self) -> None:
        source = "if 1 in [True, 1, 1.0, 0, False, 2]:\n    pass\n"
        result = _safe_result(source)
        transformed = result.transformed_source
        assert transformed != source

        left_value, original_values = _membership_values(source)
        transformed_values = _transformed_set_values(transformed)
        assert left_value == 1
        assert transformed_values == set(original_values)
        assert _literal_membership_results(source) == [True]
        assert _literal_membership_results(transformed) == [True]

    def test_tuple_left_equality_is_conservatively_blocked(self) -> None:
        source = "if (1,) in [(1.0,), (2,), (3,)]:\n    pass\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        hazards = {
            hazard.hazard_type
            for hazard in SafetyAnalyzer().check_candidate(candidate)
        }
        assert "UNHASHABLE_LEFT_OPERAND" in hazards
        assert "CUSTOM_EQUALITY_OR_HASH" in hazards

        result = make_list_to_set_in_transformer().transform_source(source)
        assert result.transformed_source == source
        assert result.safe_proposals == []
        assert result.blocked_proposals[0].evidence is None

        # The block is conservative: these values are equal and hash-equal.
        assert (1,) == (1.0,)
        assert hash((1,)) == hash((1.0,))
        assert ((1,) in [(1.0,)]) is True
        assert ((1,) in {(1.0,)}) is True

    def test_nested_tuple_elements_preserve_membership(self) -> None:
        source = "if 1 in [1, ((1,), 2), ((3,), 4)]:\n    pass\n"
        result = _safe_result(source)
        transformed = result.transformed_source
        assert transformed != source

        left_value, original_values = _membership_values(source)
        transformed_values = _transformed_set_values(transformed)
        assert transformed_values == set(original_values)
        assert _literal_membership_results(source) == [True]
        assert _literal_membership_results(transformed) == [True]

    def test_none_and_ellipsis_inside_tuples_are_accepted(self) -> None:
        source = "if 1 in [1, (None, ...), ((None,), ...)]:\n    pass\n"
        result = _safe_result(source)
        transformed = result.transformed_source
        assert transformed != source

        left_value, original_values = _membership_values(source)
        transformed_values = _transformed_set_values(transformed)
        assert transformed_values == set(original_values)
        assert (None, ...) in transformed_values
        assert ((None,), ...) in transformed_values
        assert _literal_membership_results(source) == [True]
        assert _literal_membership_results(transformed) == [True]

    def test_membership_inside_f_string_transforms(self) -> None:
        source = 'x = f"{1 in [1, 2, 3]}"\n'
        result = _safe_result(source)
        transformed = result.transformed_source
        assert transformed == 'x = f"{1 in {1, 2, 3}}"\n'
        assert _literal_membership_results(source) == [True]
        assert _literal_membership_results(transformed) == [True]

    def test_f_string_element_is_rejected(self) -> None:
        source = 'if 1 in [1, f"{2}", 3]:\n    pass\n'
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        hazards = {
            hazard.hazard_type
            for hazard in SafetyAnalyzer().check_candidate(candidate)
        }
        assert "UNHASHABLE_ELEMENT" in hazards

        result = make_list_to_set_in_transformer().transform_source(source)
        assert result.transformed_source == source
        assert result.safe_proposals == []

    def test_comment_with_lone_cr_blocks_transformation(self) -> None:
        source = "if 1 in [1, # keep\r    2, 3]:\r    pass\r"
        result = make_list_to_set_in_transformer().transform_source(source)
        assert result.transformed_source == source
        assert result.safe_proposals == []
        assert "comment" in result.blocked_proposals[0].verification_notes.lower()

    def test_same_line_identical_expressions_transform_first_only(self) -> None:
        # The analyzer deduplicates by line range and original text, so the
        # second identical expression on the same line is intentionally left
        # unchanged. This is partial optimization, not a semantic defect.
        source = "if 1 in [1, 2, 3] and 1 in [1, 2, 3]:\n    pass\n"
        result = make_list_to_set_in_transformer().transform_source(source)
        transformed = result.transformed_source
        assert transformed == (
            "if 1 in {1, 2, 3} and 1 in [1, 2, 3]:\n    pass\n"
        )
        assert len(result.safe_proposals) == 1
        assert result.blocked_proposals == []
        assert transformed.count("1 in [1, 2, 3]") == 1
        assert transformed.count("1 in {1, 2, 3}") == 1
        assert _literal_membership_results(source) == [True, True]
        assert _literal_membership_results(transformed) == [True, True]

    def test_literal_left_in_comprehension_condition_transforms(self) -> None:
        source = "y = [i for i in range(5) if 1 in [1, 2, 3]]\n"
        result = _safe_result(source)
        transformed = result.transformed_source
        assert transformed == "y = [i for i in range(5) if 1 in {1, 2, 3}]\n"
        assert _literal_membership_results(source) == [True]
        assert _literal_membership_results(transformed) == [True]

    def test_name_left_in_comprehension_condition_is_rejected(self) -> None:
        source = "y = [i for i in range(5) if i in [1, 2, 3]]\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        hazards = {
            hazard.hazard_type
            for hazard in SafetyAnalyzer().check_candidate(candidate)
        }
        assert "UNHASHABLE_LEFT_OPERAND" in hazards

        result = make_list_to_set_in_transformer().transform_source(source)
        assert result.transformed_source == source
        assert result.safe_proposals == []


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


class TestEvidenceIntegrity:
    """Audit regressions: evidence must remain bound to the verified edit."""

    def test_public_issuance_and_rebinding_helpers_are_removed(self) -> None:
        assert not hasattr(VerificationEvidence, "_issue")
        assert not hasattr(VerificationEvidence, "_with_transformed_source")

    def test_private_issuance_requires_the_verifier_capability(self) -> None:
        from coshift.models import _issue_evidence

        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        with pytest.raises(TypeError, match="only be issued"):
            _issue_evidence(
                token=object(),
                rule_id=proposal.rule_id,
                original_source=MEMBERSHIP_SOURCE,
                transformed_source=result.transformed_source,
                lineno=proposal.lineno,
                end_lineno=proposal.lineno,
                original_code=proposal.original_code,
                transformed_code=proposal.transformed_code,
                target_variable=proposal.target_variable,
                hazards=(),
                policy_status=PolicyStatus.ALLOWED,
                policy_reason="",
                verification_mode=VerificationMode.STATIC,
                notes="forged",
                finalized=False,
            )

    def test_finalize_rejects_rebinding_to_unverified_source(self) -> None:
        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        evidence = proposal.evidence
        assert evidence is not None
        candidate = candidate_for(MEMBERSHIP_SOURCE, RuleID.LIST_TO_SET_IN)
        transformer = make_list_to_set_in_transformer()
        edit = transformer._edit_for_candidate(
            candidate, proposal.transformed_code, MEMBERSHIP_SOURCE
        )
        assert edit is not None

        with pytest.raises(ValueError, match="does not match the verified source"):
            make_list_to_set_in_verifier().finalize_evidence(
                evidence,
                candidate,
                MEMBERSHIP_SOURCE,
                "if 1 in {2, 3}:\n    pass\n",
                edit=edit,
            )

    def test_finalize_rejects_edit_with_unverified_replacement(self) -> None:
        from dataclasses import replace

        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        evidence = proposal.evidence
        assert evidence is not None
        candidate = candidate_for(MEMBERSHIP_SOURCE, RuleID.LIST_TO_SET_IN)
        transformer = make_list_to_set_in_transformer()
        edit = transformer._edit_for_candidate(
            candidate, proposal.transformed_code, MEMBERSHIP_SOURCE
        )
        assert edit is not None
        forged_edit = replace(edit, replacement="{2, 3}")

        with pytest.raises(ValueError, match="verified set literal"):
            make_list_to_set_in_verifier().finalize_evidence(
                evidence,
                candidate,
                MEMBERSHIP_SOURCE,
                "if 1 in {2, 3}:\n    pass\n",
                edit=forged_edit,
            )

    def test_mutated_evidence_is_rejected(self) -> None:
        from dataclasses import replace

        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        evidence = proposal.evidence
        assert evidence is not None

        with pytest.raises(ValueError, match="integrity"):
            replace(evidence, transformed_code="1 in {2, 3}")
        with pytest.raises(ValueError, match="integrity"):
            replace(evidence, transformed_source_digest="0" * 64)

        object.__setattr__(evidence, "transformed_code", "1 in {2, 3}")
        assert evidence.validates(
            proposal, MEMBERSHIP_SOURCE, result.transformed_source
        ) is False
        assert proposal.is_applicable is False
        decision = make_list_to_set_in_policy().evaluate_application(
            proposal,
            evidence=evidence,
            original_source=MEMBERSHIP_SOURCE,
            transformed_source=result.transformed_source,
        )
        assert decision.allowed is False
        assert decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE


class TestEvidenceLocationBinding:
    """Finalization must bind edits to the verified candidate's exact location."""

    def test_same_line_relocation_to_unsafe_occurrence_is_rejected(self) -> None:
        source = "if 1 in [1, 2, 3] and x in [1, 2, 3]:\n    pass\n"
        candidate, evidence = _pre_final_list_evidence(source)
        result = make_list_to_set_in_transformer().transform_source(source)
        assert result.transformed_source == (
            "if 1 in {1, 2, 3} and x in [1, 2, 3]:\n    pass\n"
        )
        assert len(result.safe_proposals) == 1
        assert len(result.blocked_proposals) == 1
        assert {
            hazard.hazard_type for hazard in result.blocked_proposals[0].hazards
        } == {"UNHASHABLE_LEFT_OPERAND", "CUSTOM_EQUALITY_OR_HASH"}

        second_start = source.rfind("[1, 2, 3]")
        second_end = second_start + len("[1, 2, 3]")
        forged_source = source[:second_start] + "{1, 2, 3}" + source[second_end:]
        forged_edit = _CallerEdit(
            start=second_start,
            end=second_end,
            replacement="{1, 2, 3}",
            rule_id=RuleID.LIST_TO_SET_IN,
            lineno=1,
            end_lineno=1,
        )
        with pytest.raises(ValueError, match="verified candidate location"):
            make_list_to_set_in_verifier().finalize_evidence(
                evidence, candidate, source, forged_source, edit=forged_edit
            )

    def test_different_line_relocation_to_unsafe_occurrence_is_rejected(self) -> None:
        source = (
            "if 1 in [1, 2, 3]:\n"
            "    pass\n"
            "if x in [1, 2, 3]:\n"
            "    pass\n"
        )
        candidate, evidence = _pre_final_list_evidence(source)
        result = make_list_to_set_in_transformer().transform_source(source)
        assert result.transformed_source == (
            "if 1 in {1, 2, 3}:\n"
            "    pass\n"
            "if x in [1, 2, 3]:\n"
            "    pass\n"
        )
        assert len(result.safe_proposals) == 1
        assert len(result.blocked_proposals) == 1
        assert "UNHASHABLE_LEFT_OPERAND" in {
            hazard.hazard_type for hazard in result.blocked_proposals[0].hazards
        }

        second_start = source.rfind("[1, 2, 3]")
        second_end = second_start + len("[1, 2, 3]")
        forged_source = source[:second_start] + "{1, 2, 3}" + source[second_end:]
        forged_edit = _CallerEdit(
            start=second_start,
            end=second_end,
            replacement="{1, 2, 3}",
            rule_id=RuleID.LIST_TO_SET_IN,
            lineno=1,
            end_lineno=1,
        )
        with pytest.raises(ValueError, match="verified candidate location"):
            make_list_to_set_in_verifier().finalize_evidence(
                evidence, candidate, source, forged_source, edit=forged_edit
            )

    def test_string_literal_substitution_is_rejected(self) -> None:
        source = (
            "if 1 in [1, 2, 3]:\n"
            "    pass\n"
            'message = "[1, 2, 3]"\n'
        )
        candidate, evidence = _pre_final_list_evidence(source)
        result = make_list_to_set_in_transformer().transform_source(source)
        assert result.transformed_source == (
            "if 1 in {1, 2, 3}:\n"
            "    pass\n"
            'message = "[1, 2, 3]"\n'
        )

        string_start = source.rfind('"[1, 2, 3]"') + 1
        string_end = string_start + len("[1, 2, 3]")
        forged_source = source[:string_start] + "{1, 2, 3}" + source[string_end:]
        forged_edit = _CallerEdit(
            start=string_start,
            end=string_end,
            replacement="{1, 2, 3}",
            rule_id=RuleID.LIST_TO_SET_IN,
            lineno=1,
            end_lineno=1,
        )
        with pytest.raises(ValueError, match="verified candidate location"):
            make_list_to_set_in_verifier().finalize_evidence(
                evidence, candidate, source, forged_source, edit=forged_edit
            )

    def test_incorrect_offsets_with_caller_line_metadata_are_rejected(self) -> None:
        from dataclasses import replace

        candidate, evidence = _pre_final_list_evidence(MEMBERSHIP_SOURCE)
        transformer = make_list_to_set_in_transformer()
        edit = transformer._edit_for_candidate(
            candidate, "1 in {1, 2, 3}", MEMBERSHIP_SOURCE
        )
        assert edit is not None
        forged_edit = replace(edit, start=edit.start + 1)
        with pytest.raises(ValueError, match="verified candidate location"):
            make_list_to_set_in_verifier().finalize_evidence(
                evidence,
                candidate,
                MEMBERSHIP_SOURCE,
                EXPECTED_MEMBERSHIP,
                edit=forged_edit,
            )

    def test_finalize_rejects_set_equivalent_but_different_transformed_code(
        self,
    ) -> None:
        candidate, evidence = _pre_final_list_evidence(
            MEMBERSHIP_SOURCE, "1 in {3, 2, 1}"
        )
        transformer = make_list_to_set_in_transformer()
        edit = transformer._edit_for_candidate(
            candidate, "1 in {3, 2, 1}", MEMBERSHIP_SOURCE
        )
        assert edit is not None
        with pytest.raises(
            ValueError, match="does not match the source edit replacement"
        ):
            make_list_to_set_in_verifier().finalize_evidence(
                evidence,
                candidate,
                MEMBERSHIP_SOURCE,
                EXPECTED_MEMBERSHIP,
                edit=edit,
            )

    def test_finalize_rejects_reordered_edit_replacement(self) -> None:
        from dataclasses import replace

        candidate, evidence = _pre_final_list_evidence(MEMBERSHIP_SOURCE)
        transformer = make_list_to_set_in_transformer()
        edit = transformer._edit_for_candidate(
            candidate, "1 in {1, 2, 3}", MEMBERSHIP_SOURCE
        )
        assert edit is not None
        forged_edit = replace(edit, replacement="{3, 2, 1}")
        with pytest.raises(ValueError, match="verified set literal"):
            make_list_to_set_in_verifier().finalize_evidence(
                evidence,
                candidate,
                MEMBERSHIP_SOURCE,
                "if 1 in {3, 2, 1}:\n    pass\n",
                edit=forged_edit,
            )

    def test_finalize_evidence_set_rejects_relocated_edit(self) -> None:
        source = "if 1 in [1, 2, 3] and x in [1, 2, 3]:\n    pass\n"
        candidate, evidence = _pre_final_list_evidence(source)
        second_start = source.rfind("[1, 2, 3]")
        second_end = second_start + len("[1, 2, 3]")
        forged_source = source[:second_start] + "{1, 2, 3}" + source[second_end:]
        forged_edit = _CallerEdit(
            start=second_start,
            end=second_end,
            replacement="{1, 2, 3}",
            rule_id=RuleID.LIST_TO_SET_IN,
            lineno=1,
            end_lineno=1,
        )
        with pytest.raises(ValueError, match="verified candidate location"):
            make_list_to_set_in_verifier().finalize_evidence_set(
                [(evidence, candidate, forged_edit)], source, forged_source
            )

    def test_legitimate_finalize_still_succeeds(self) -> None:
        candidate, evidence = _pre_final_list_evidence(MEMBERSHIP_SOURCE)
        transformer = make_list_to_set_in_transformer()
        edit = transformer._edit_for_candidate(
            candidate, "1 in {1, 2, 3}", MEMBERSHIP_SOURCE
        )
        assert edit is not None
        final = make_list_to_set_in_verifier().finalize_evidence(
            evidence, candidate, MEMBERSHIP_SOURCE, EXPECTED_MEMBERSHIP, edit=edit
        )
        proposal = OptimizationProposal(
            rule_id=RuleID.LIST_TO_SET_IN,
            description="test",
            lineno=candidate.lineno,
            original_code=candidate.original_code,
            transformed_code="1 in {1, 2, 3}",
            target_variable=candidate.target_variable,
            evidence=final,
        )
        assert final._integrity_ok() is True
        assert final.is_finalized is True
        assert (
            final.validates(proposal, MEMBERSHIP_SOURCE, EXPECTED_MEMBERSHIP) is True
        )

    def test_multiple_legitimate_non_overlapping_edits_still_succeed(self) -> None:
        from coshift.analyzer import CodeAnalyzer

        source = "if 1 in [1, 2, 3] and 2 in [4, 5, 6]:\n    pass\n"
        expected = "if 1 in {1, 2, 3} and 2 in {4, 5, 6}:\n    pass\n"
        transformer = make_list_to_set_in_transformer()
        candidates = CodeAnalyzer(source).find_candidates()
        plans = [transformer._prepare_candidate(c, source) for c in candidates]
        entries = [(plan.evidence, plan.candidate, plan.edit) for plan in plans]
        assert all(entry[0] is not None for entry in entries)
        assert all(entry[2] is not None for entry in entries)

        finals = make_list_to_set_in_verifier().finalize_evidence_set(
            entries, source, expected
        )
        assert len(finals) == 2
        assert all(item._integrity_ok() for item in finals)
        assert {item.original_source_digest for item in finals} == {
            finals[0].original_source_digest
        }
        assert {item.transformed_source_digest for item in finals} == {
            finals[0].transformed_source_digest
        }


class TestFinalizedEvidenceApplicationBoundary:
    """Provisional snippet evidence must never authorize application."""

    def test_exact_f2_reproduction_is_rejected(self) -> None:
        full = "if 1 in [1, 2, 3]:\n    pass\n"
        snippet = "1 in {1, 2, 3}"
        real_full = "if 1 in {1, 2, 3}:\n    pass\n"

        candidate = candidate_for(full, RuleID.LIST_TO_SET_IN)
        verification = make_list_to_set_in_verifier().verify_candidate(
            candidate, full, snippet
        )
        assert verification.verified is True
        evidence = verification.evidence
        assert evidence is not None
        assert evidence.is_finalized is False

        proposal = OptimizationProposal(
            rule_id=RuleID.LIST_TO_SET_IN,
            description="F2 reproduction",
            lineno=candidate.lineno,
            original_code=candidate.original_code,
            transformed_code=snippet,
            target_variable=candidate.target_variable,
            evidence=evidence,
        )

        assert evidence.validates(proposal, full, snippet) is False
        assert evidence.validates(proposal, full, real_full) is False
        assert proposal.is_applicable is False

        policy = make_list_to_set_in_policy()
        for transformed in (snippet, real_full):
            decision = policy.evaluate_application(
                proposal,
                evidence=evidence,
                original_source=full,
                transformed_source=transformed,
            )
            assert decision.allowed is False
            assert decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE
            assert "finalized" in decision.reason

    def test_provisional_evidence_is_rejected_even_when_digest_matches(self) -> None:
        full = "if 1 in [1, 2, 3]:\n    pass\n"
        snippet = "1 in {1, 2, 3}"
        real_full = "if 1 in {1, 2, 3}:\n    pass\n"
        candidate = candidate_for(full, RuleID.LIST_TO_SET_IN)

        evidence = issue_test_evidence(
            rule_id=RuleID.LIST_TO_SET_IN,
            original_source=full,
            transformed_source=real_full,
            lineno=candidate.lineno,
            end_lineno=candidate.end_lineno,
            original_code=candidate.original_code,
            transformed_code=snippet,
            target_variable=candidate.target_variable,
            hazards=(),
            policy_status=PolicyStatus.ALLOWED,
            policy_reason="",
            verification_mode=VerificationMode.STATIC,
            notes="provisional but full-file digest",
            finalized=False,
        )
        proposal = OptimizationProposal(
            rule_id=RuleID.LIST_TO_SET_IN,
            description="provisional digest match",
            lineno=candidate.lineno,
            original_code=candidate.original_code,
            transformed_code=snippet,
            target_variable=candidate.target_variable,
            evidence=evidence,
        )

        # The digest matches the supplied full source, but provisional status
        # alone must still block application.
        assert evidence.transformed_source_digest == __import__("hashlib").sha256(
            real_full.encode("utf-8")
        ).hexdigest()
        assert evidence.validates(proposal, full, real_full) is False

        decision = make_list_to_set_in_policy().evaluate_application(
            proposal,
            evidence=evidence,
            original_source=full,
            transformed_source=real_full,
        )
        assert decision.allowed is False
        assert decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE
        assert "finalized" in decision.reason

    def test_finalized_single_edit_evidence_is_accepted(self) -> None:
        result = _safe_result(MEMBERSHIP_SOURCE)
        proposal = result.safe_proposals[0]
        evidence = proposal.evidence
        assert evidence is not None
        assert evidence.is_finalized is True
        assert proposal.is_applicable is True
        assert (
            evidence.validates(proposal, MEMBERSHIP_SOURCE, EXPECTED_MEMBERSHIP)
            is True
        )

        decision = make_list_to_set_in_policy().evaluate_application(
            proposal,
            evidence=evidence,
            original_source=MEMBERSHIP_SOURCE,
            transformed_source=EXPECTED_MEMBERSHIP,
        )
        assert decision.allowed is True

    def test_finalized_multi_edit_evidence_is_accepted(self) -> None:
        from coshift.analyzer import CodeAnalyzer

        source = "if 1 in [1, 2, 3] and 2 in [4, 5, 6]:\n    pass\n"
        expected = "if 1 in {1, 2, 3} and 2 in {4, 5, 6}:\n    pass\n"
        transformer = make_list_to_set_in_transformer()
        candidates = CodeAnalyzer(source).find_candidates()
        plans = [transformer._prepare_candidate(candidate, source) for candidate in candidates]
        entries = [(plan.evidence, plan.candidate, plan.edit) for plan in plans]
        assert all(entry[0] is not None for entry in entries)
        assert all(entry[2] is not None for entry in entries)
        assert all(entry[0].is_finalized is False for entry in entries if entry[0] is not None)

        finals = make_list_to_set_in_verifier().finalize_evidence_set(
            entries, source, expected
        )
        assert len(finals) == 2
        assert all(evidence.is_finalized is True for evidence in finals)

        policy = make_list_to_set_in_policy()
        for plan, evidence in zip(plans, finals, strict=True):
            plan.proposal.evidence = evidence
            assert evidence.validates(plan.proposal, source, expected) is True
            assert plan.proposal.is_applicable is True
            decision = policy.evaluate_application(
                plan.proposal,
                evidence=evidence,
                original_source=source,
                transformed_source=expected,
            )
            assert decision.allowed is True

    def test_provisional_evidence_cannot_be_reconstructed_as_finalized(self) -> None:
        from dataclasses import replace

        candidate, provisional = _pre_final_list_evidence(MEMBERSHIP_SOURCE)
        proposal = OptimizationProposal(
            rule_id=RuleID.LIST_TO_SET_IN,
            description="provisional",
            lineno=candidate.lineno,
            original_code=candidate.original_code,
            transformed_code="1 in {1, 2, 3}",
            target_variable=candidate.target_variable,
            evidence=provisional,
        )
        assert provisional.is_finalized is False

        with pytest.raises(ValueError, match="integrity"):
            replace(provisional, _finalized=True)

        clone = replace(provisional)
        assert clone.is_finalized is False
        proposal.evidence = clone
        assert (
            clone.validates(proposal, MEMBERSHIP_SOURCE, "1 in {1, 2, 3}") is False
        )

        object.__setattr__(provisional, "_finalized", True)
        assert provisional._integrity_ok() is False
        assert provisional.is_finalized is False
        proposal.evidence = provisional
        assert (
            provisional.validates(proposal, MEMBERSHIP_SOURCE, "1 in {1, 2, 3}")
            is False
        )


def _assert_safe_rewrite_blocks_unsafe(source: str, expected: str):
    """Run the normal pipeline and assert only the safe sibling is rewritten."""
    result = make_list_to_set_in_transformer().transform_source(source)
    assert result.transformed_source == expected
    assert len(result.safe_proposals) == 1
    assert len(result.blocked_proposals) == 1
    assert "1 in {1, 2, 3}" in result.transformed_source
    assert "x in [1, 2, 3]" in result.transformed_source
    assert result.safe_proposals[0].evidence is not None
    assert result.safe_proposals[0].evidence._integrity_ok() is True
    return result


class TestMixedNewlineSourceOffsets:
    """Source offsets must match CPython line numbering for every newline form."""

    def test_exact_f1_reproduction(self) -> None:
        source = "a = 1\rif 1 in [1, 2, 3]: pass\nif x in [1, 2, 3]: pass\n"
        expected = "a = 1\rif 1 in {1, 2, 3}: pass\nif x in [1, 2, 3]: pass\n"
        result = _assert_safe_rewrite_blocks_unsafe(source, expected)

        assert {
            hazard.hazard_type for hazard in result.blocked_proposals[0].hazards
        } == {"UNHASHABLE_LEFT_OPERAND", "CUSTOM_EQUALITY_OR_HASH"}

        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        safe_start = source.index("[1, 2, 3]")
        safe_end = safe_start + len("[1, 2, 3]")
        plan = make_list_to_set_in_transformer()._prepare_candidate(candidate, source)
        assert plan.edit is not None
        assert (plan.edit.start, plan.edit.end) == (safe_start, safe_end)
        assert source[plan.edit.start:plan.edit.end] == "[1, 2, 3]"

    def test_safe_evidence_cannot_authorize_unsafe_occurrence(self) -> None:
        source = "a = 1\rif 1 in [1, 2, 3]: pass\nif x in [1, 2, 3]: pass\n"
        candidate, evidence = _pre_final_list_evidence(source)

        unsafe_start = source.rfind("[1, 2, 3]")
        unsafe_end = unsafe_start + len("[1, 2, 3]")
        forged_source = source[:unsafe_start] + "{1, 2, 3}" + source[unsafe_end:]
        forged_edit = _CallerEdit(
            start=unsafe_start,
            end=unsafe_end,
            replacement="{1, 2, 3}",
            rule_id=RuleID.LIST_TO_SET_IN,
            lineno=candidate.lineno,
            end_lineno=candidate.end_lineno,
        )

        verifier = make_list_to_set_in_verifier()
        with pytest.raises(ValueError, match="verified candidate location"):
            verifier.finalize_evidence(
                evidence, candidate, source, forged_source, edit=forged_edit
            )
        with pytest.raises(ValueError, match="verified candidate location"):
            verifier.finalize_evidence_set(
                [(evidence, candidate, forged_edit)], source, forged_source
            )

        result = make_list_to_set_in_transformer().transform_source(source)
        proposal = result.safe_proposals[0]
        final = proposal.evidence
        assert final is not None
        assert final._integrity_ok() is True
        assert final.validates(proposal, source, result.transformed_source) is True

        policy = make_list_to_set_in_policy()
        assert policy.evaluate_application(
            proposal,
            evidence=final,
            original_source=source,
            transformed_source=result.transformed_source,
        ).allowed is True
        assert policy.evaluate_application(
            proposal,
            evidence=final,
            original_source=source,
            transformed_source=forged_source,
        ).allowed is False

    def test_mixed_crlf_lone_cr_and_lf(self) -> None:
        source = (
            "a = 1\r\nb = 2\rc = 3\n"
            "if 1 in [1, 2, 3]: pass\n"
            "if x in [1, 2, 3]: pass\n"
        )
        expected = (
            "a = 1\r\nb = 2\rc = 3\n"
            "if 1 in {1, 2, 3}: pass\n"
            "if x in [1, 2, 3]: pass\n"
        )
        _assert_safe_rewrite_blocks_unsafe(source, expected)

    def test_multiple_lone_cr_before_candidate(self) -> None:
        source = (
            "a = 1\rb = 2\rc = 3\r"
            "if 1 in [1, 2, 3]: pass\n"
            "if x in [1, 2, 3]: pass\n"
        )
        expected = (
            "a = 1\rb = 2\rc = 3\r"
            "if 1 in {1, 2, 3}: pass\n"
            "if x in [1, 2, 3]: pass\n"
        )
        _assert_safe_rewrite_blocks_unsafe(source, expected)

    def test_multiple_lone_cr_shift_cannot_reach_later_unsafe_line(self) -> None:
        source = (
            "a = 1\rb = 2\r"
            "if 1 in [1, 2, 3]: pass\n"
            "if y in [1, 2, 3]: pass\n"
            "if x in [1, 2, 3]: pass\n"
        )
        expected = (
            "a = 1\rb = 2\r"
            "if 1 in {1, 2, 3}: pass\n"
            "if y in [1, 2, 3]: pass\n"
            "if x in [1, 2, 3]: pass\n"
        )
        result = make_list_to_set_in_transformer().transform_source(source)
        assert result.transformed_source == expected
        assert len(result.safe_proposals) == 1
        assert len(result.blocked_proposals) == 2
        assert "1 in {1, 2, 3}" in result.transformed_source
        assert "y in [1, 2, 3]" in result.transformed_source
        assert "x in [1, 2, 3]" in result.transformed_source

    @pytest.mark.parametrize(
        "char", ["\u00e9", "\U0001F600"], ids=["two-byte", "four-byte"]
    )
    def test_unicode_before_candidate(self, char: str) -> None:
        source = (
            f'a = 1\rif "{char}" != "x" and 1 in [1, 2, 3]: pass\n'
            "if x in [1, 2, 3]: pass\n"
        )
        expected = (
            f'a = 1\rif "{char}" != "x" and 1 in {{1, 2, 3}}: pass\n'
            "if x in [1, 2, 3]: pass\n"
        )
        _assert_safe_rewrite_blocks_unsafe(source, expected)

    def test_multiline_list_with_mixed_newlines(self) -> None:
        source = (
            "a = 1\rif 1 in [\n"
            "    1,\n"
            "    2,\n"
            "    3,\n"
            "]: pass\n"
            "if x in [1, 2, 3]: pass\n"
        )
        expected = (
            "a = 1\rif 1 in {1, 2, 3}: pass\n"
            "if x in [1, 2, 3]: pass\n"
        )
        _assert_safe_rewrite_blocks_unsafe(source, expected)

    @pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["lf", "crlf"])
    def test_lf_and_crlf_controls(self, newline: str) -> None:
        source = (
            f"a = 1{newline}"
            f"if 1 in [1, 2, 3]: pass{newline}"
            f"if x in [1, 2, 3]: pass{newline}"
        )
        expected = (
            f"a = 1{newline}"
            f"if 1 in {{1, 2, 3}}: pass{newline}"
            f"if x in [1, 2, 3]: pass{newline}"
        )
        _assert_safe_rewrite_blocks_unsafe(source, expected)

    def test_pure_lone_cr_legitimate_transformation(self) -> None:
        source = "if 1 in [1, 2, 3]:\r    pass\r"
        expected = "if 1 in {1, 2, 3}:\r    pass\r"
        result = make_list_to_set_in_transformer().transform_source(source)
        assert result.transformed_source == expected
        assert len(result.safe_proposals) == 1
        assert result.blocked_proposals == []

        proposal = result.safe_proposals[0]
        final = proposal.evidence
        assert final is not None
        assert final._integrity_ok() is True
        assert final.validates(proposal, source, expected) is True
        assert make_list_to_set_in_policy().evaluate_application(
            proposal,
            evidence=final,
            original_source=source,
            transformed_source=expected,
        ).allowed is True

    def test_transformer_reuses_verifier_line_table(self) -> None:
        from coshift import transformer, verifier

        assert transformer._line_starts is verifier._line_starts
        assert transformer._line_content_end is verifier._line_content_end
        assert transformer._node_offsets is verifier._node_offsets


class TestProductionQualification:
    """Production policy promotes the qualified rules."""

    def test_default_policy_allows_list_to_set_in(self) -> None:
        decision = RulePolicy.default().evaluate_rule(RuleID.LIST_TO_SET_IN)
        assert decision.allowed is True
        assert decision.status is PolicyStatus.ALLOWED

        result = make_test_transformer().transform_source(MEMBERSHIP_SOURCE)
        assert result.transformed_source == EXPECTED_MEMBERSHIP
        assert len(result.safe_proposals) == 1
        proposal = result.safe_proposals[0]
        assert proposal.rule_id is RuleID.LIST_TO_SET_IN
        assert proposal.policy_status is PolicyStatus.ALLOWED
        assert proposal.evidence is not None
        assert proposal.evidence.is_finalized is True
        assert proposal.evidence.validates(
            proposal, MEMBERSHIP_SOURCE, EXPECTED_MEMBERSHIP
        )

    def test_explicit_enable_of_qualified_rule_is_allowed(self) -> None:
        policy = RulePolicy.from_values([RuleID.LIST_TO_SET_IN.value])
        decision = policy.evaluate_rule(RuleID.LIST_TO_SET_IN)
        assert decision.allowed is True
        assert decision.status is PolicyStatus.ALLOWED

    def test_test_only_policy_enables_list_to_set_in_only(self) -> None:
        decision = make_list_to_set_in_policy().evaluate_rule(
            RuleID.LIST_TO_SET_IN
        )
        assert decision.allowed is True
        assert decision.status is PolicyStatus.ALLOWED

    @pytest.mark.parametrize(
        "rule_id",
        _QUARANTINED_RULES,
        ids=[rule.value for rule in _QUARANTINED_RULES],
    )
    def test_test_only_policy_does_not_enable_quarantined_rules(
        self, rule_id: RuleID
    ) -> None:
        decision = make_list_to_set_in_policy().evaluate_rule(rule_id)
        assert decision.allowed is False
        assert decision.status is PolicyStatus.RULE_QUARANTINED

    @pytest.mark.parametrize(
        "rule_id",
        _QUARANTINED_RULES,
        ids=[rule.value for rule in _QUARANTINED_RULES],
    )
    def test_other_rules_remain_quarantined_and_disabled(
        self, rule_id: RuleID
    ) -> None:
        spec = RULE_SPECS[rule_id]
        assert spec.maturity.value == "quarantined"
        assert spec.default_enabled is False

        decision = RulePolicy.from_values([rule_id.value]).evaluate_rule(rule_id)
        assert decision.allowed is False
        assert decision.status is PolicyStatus.RULE_QUARANTINED

    def test_list_to_set_in_is_stable_and_default_enabled(self) -> None:
        spec = RULE_SPECS[RuleID.LIST_TO_SET_IN]
        assert spec.maturity.value == "stable"
        assert spec.default_enabled is True

    @pytest.mark.parametrize(
        "rule_id",
        _QUARANTINED_RULES,
        ids=[rule.value for rule in _QUARANTINED_RULES],
    )
    def test_cli_rejects_explicit_enable_for_quarantined_rules(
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

    def test_cli_accepts_explicit_enable_for_qualified_rule(
        self, tmp_path: Path
    ) -> None:
        file_path = tmp_path / "sample.py"
        source = "if 1 in [1, 2, 3]:\n    pass\n"
        file_path.write_text(source, encoding="utf-8")

        result = _run_cli(
            [
                "check",
                "--enable-rule",
                RuleID.LIST_TO_SET_IN.value,
                str(file_path),
            ]
        )

        assert result.returncode == 0
        assert "Safe & Verified: 1" in result.stdout
        assert "1 in {1, 2, 3}" in result.stdout
        assert file_path.read_text(encoding="utf-8") == source


class TestReadOnlyCliPaths:
    """Check, diff, and dry-run must never write source files."""

    def test_check_reports_safe_optimization_without_modifying(
        self, tmp_path: Path
    ) -> None:
        file_path = tmp_path / "sample.py"
        source = "if 1 in [1, 2, 3]:\n    pass\n"
        file_path.write_text(source, encoding="utf-8")
        original = file_path.read_bytes()

        result = _run_cli(["check", str(file_path)])

        assert result.returncode == 0
        assert "Safe & Verified: 1" in result.stdout
        assert "list_to_set_in" in result.stdout
        assert "1 in {1, 2, 3}" in result.stdout
        assert file_path.read_bytes() == original

    def test_diff_reports_safe_change_without_modifying(
        self, tmp_path: Path
    ) -> None:
        file_path = tmp_path / "sample.py"
        source = "if 1 in [1, 2, 3]:\n    pass\n"
        file_path.write_text(source, encoding="utf-8")
        original = file_path.read_bytes()

        result = _run_cli(["diff", str(file_path)])

        assert result.returncode == 0
        assert "--- a/" in result.stdout
        assert "+if 1 in {1, 2, 3}:" in result.stdout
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
        assert "The following changes would be applied:" in result.stdout
        assert "No files were modified." in result.stdout
        assert file_path.read_bytes() == original

    def test_check_diff_and_dry_run_do_not_write(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        file_path = tmp_path / "sample.py"
        source = "if 1 in [1, 2, 3]:\n    pass\n"
        file_path.write_text(source, encoding="utf-8")
        original = file_path.read_bytes()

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


class TestApplyIntegration:
    """Non-dry-run apply must write only exact reviewed evidence-bound changes."""

    def test_apply_with_backup_replaces_source_under_production_policy(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        file_path = tmp_path / "sample.py"
        source = "if 1 in [1, 2, 3]:\n    pass\n"
        file_path.write_text(source, encoding="utf-8")

        monkeypatch.setattr(cli, "_confirm_apply_review", lambda: True)

        assert cli.cmd_apply(_cli_namespace(file_path, backup=True)) == 0

        assert file_path.read_text(encoding="utf-8") == EXPECTED_MEMBERSHIP
        backup = tmp_path / ".kimiko" / "backups" / "sample.py.bak"
        assert backup.read_text(encoding="utf-8") == source

        output = capsys.readouterr().out
        assert "Apply completed successfully." in output
        assert "Applied 1 optimization(s)" in output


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

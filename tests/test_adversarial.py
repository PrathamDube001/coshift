"""Adversarial M0.1-M0.5 regression tests.

The tests are deliberately conservative: they only assert that dangerous or
unproven inputs are blocked.  They never execute the analyzed source.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

from coshift.analyzer import CodeAnalyzer
from coshift.models import (
    OptimizationProposal,
    PolicyStatus,
    RuleID,
    VerificationEvidence,
    VerificationMode,
)
from coshift.policy import PolicyViolation
from coshift.rules import RULE_SPECS
from coshift.safety import SafetyAnalyzer
from coshift.transformer import (
    OverlappingSourceEditsError,
    _apply_source_edits,
    _has_comment_in_range,
    _SourceEdit,
)
from coshift.verifier import EquivalenceVerifier
from tests.helpers import (
    candidate_for,
    issue_test_evidence,
    make_test_transformer,
    make_test_verifier,
)


def _proposal_for(source: str, rule_id: RuleID) -> OptimizationProposal:
    candidate = candidate_for(source, rule_id)
    rendered = make_test_transformer()._render_candidate(candidate)
    return OptimizationProposal(
        rule_id=candidate.rule_id,
        description="adversarial test",
        lineno=candidate.lineno,
        original_code=candidate.original_code,
        transformed_code=rendered,
        is_safe=True,
        hazards=[],
        verified=True,
        target_variable=candidate.target_variable,
        metadata=candidate.metadata,
    )


def _run_cli(args: list[str]) -> tuple[int, str, str]:
    result = subprocess.run(
        [sys.executable, "-m", "coshift", *args],
        capture_output=True,
        text=True,
        timeout=60,
    )
    return result.returncode, result.stdout, result.stderr


class TestForgedTrustInputs:
    """H1-H4: caller booleans and unrelated source never establish trust."""

    def test_forged_flags_do_not_verify_unsafe_source(self):
        source = "result = []\nfor x in items:\n    result.append(x)\nprint(x)"
        proposal = _proposal_for(source, RuleID.LOOP_TO_COMP)
        proposal.is_safe = True
        proposal.hazards = []
        proposal.verified = True

        verified, notes = make_test_verifier().verify_proposal(
            proposal, source_code=source
        )

        assert verified is False
        assert "SCOPE_LEAK" in notes
        assert proposal.evidence is None

    def test_unrelated_source_is_rejected(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        other = "result = []\nfor x in other_items:\n    result.append(x * 2)"
        candidate = candidate_for(source, RuleID.LOOP_TO_COMP)

        with pytest.raises(PolicyViolation) as exc_info:
            make_test_transformer().transform_candidate(
                candidate, source_code=other
            )

        assert exc_info.value.decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE
        assert "does not belong" in exc_info.value.decision.reason.lower()

    def test_mutated_candidate_is_rejected(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        candidate = candidate_for(source, RuleID.LOOP_TO_COMP)
        candidate.original_code = "for x in items:\n    result.append(x * 3)"

        with pytest.raises(PolicyViolation):
            make_test_transformer().transform_candidate(candidate)

    def test_candidate_bound_to_other_source_is_rejected(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        other_source = source + "\n# unrelated trailing comment\n"
        candidate = candidate_for(source, RuleID.LOOP_TO_COMP)

        with pytest.raises(PolicyViolation) as exc_info:
            make_test_transformer().transform_candidate(
                candidate, source_code=other_source
            )

        assert exc_info.value.decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE
        assert "does not belong" in exc_info.value.decision.reason.lower()

    def test_direct_evidence_construction_is_sealed(self):
        proposal = _proposal_for(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        with pytest.raises(TypeError, match="only be issued"):
            VerificationEvidence(
                rule_id=proposal.rule_id,
                original_source_digest="a",
                transformed_source_digest="b",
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
            )

    def test_evidence_does_not_validate_for_a_mutated_proposal(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        proposal = _proposal_for(source, RuleID.LOOP_TO_COMP)
        evidence = issue_test_evidence(
            rule_id=proposal.rule_id,
            original_source=source,
            transformed_source=proposal.transformed_code,
            lineno=proposal.lineno,
            end_lineno=proposal.lineno + 2,
            original_code=proposal.original_code,
            transformed_code=proposal.transformed_code,
            target_variable=proposal.target_variable,
            hazards=(),
            policy_status=PolicyStatus.ALLOWED,
            policy_reason="",
            verification_mode=VerificationMode.STATIC,
            notes="test only",
        )
        proposal.evidence = evidence

        assert evidence.validates(proposal, source, proposal.transformed_code)
        proposal.transformed_code = "result = [x * 3 for x in items]"
        assert not evidence.validates(proposal, source, proposal.transformed_code)
        assert not evidence.validates(proposal, source + "\n", proposal.transformed_code)

    def test_mismatched_transformation_is_rejected_by_structure_check(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        candidate = candidate_for(source, RuleID.LOOP_TO_COMP)
        verifier = EquivalenceVerifier()
        verified, notes = verifier._verify_loop_to_comp_structure(
            ast.parse(candidate.original_code),
            ast.parse("result = [x * 3 for x in items]"),
            candidate,
        )
        assert verified is False
        assert "element" in notes.lower()

    def test_only_qualified_rules_are_promoted(self):
        qualified = {
            RuleID.LOOP_TO_COMP,
            RuleID.LIST_TO_SET_IN,
            RuleID.SET_COMP,
            RuleID.DICT_COMP,
            RuleID.ANY_ALL_LOOP,
        }
        assert len(RULE_SPECS) == len(RuleID)
        for rule_id in RuleID:
            spec = RULE_SPECS[rule_id]
            if rule_id in qualified:
                assert spec.maturity.value == "stable"
                assert spec.default_enabled is True
            else:
                assert spec.maturity.value == "quarantined"
                assert spec.default_enabled is False


class TestLoopHazards:
    """H5: mutation, exception, aliasing, and closure hazards are blocked."""

    @pytest.mark.parametrize(
        "source, expected",
        [
            (
                "result = []\nfor x in items:\n    result.append(x)\nprint(x)",
                "SCOPE_LEAK",
            ),
            (
                "result = []\nfor x in items:\n    result.append(items.pop())",
                "SIDE_EFFECT_HAZARD",
            ),
            (
                "result = []\nfor x in items:\n    result.append(d[x])",
                "EXCEPTION_VISIBILITY",
            ),
            (
                "result = []\nfor x in items:\n    result.append(result)",
                "ALIASING",
            ),
            (
                "result = []\nfor x in items:\n    result.append(lambda: x)",
                "CLOSURE_CAPTURE",
            ),
            (
                "result = []\nfor x in result:\n    result.append(x)",
                "SELF_REFERENCE",
            ),
        ],
    )
    def test_loop_candidate_is_blocked(self, source, expected):
        candidate = candidate_for(source, RuleID.LOOP_TO_COMP)
        hazards = SafetyAnalyzer().check_candidate(candidate)
        assert any(hazard.hazard_type == expected for hazard in hazards)

    def test_partial_mutation_hazard_for_raising_expression(self):
        source = "result = []\nfor x in items:\n    result.append(1 / x)"
        hazards = SafetyAnalyzer().check_candidate(
            candidate_for(source, RuleID.LOOP_TO_COMP)
        )
        assert any(hazard.hazard_type == "PARTIAL_MUTATION" for hazard in hazards)


class TestDictGetHazards:
    """H6: eager defaults and custom mapping semantics are rejected."""

    def test_name_default_is_eager(self):
        source = "if key in d:\n    val = d[key]\nelse:\n    val = fallback"
        hazards = SafetyAnalyzer().check_candidate(
            candidate_for(source, RuleID.DICT_GET)
        )
        assert any(h.hazard_type == "EAGER_EVALUATION_HAZARD" for h in hazards)

    def test_call_default_is_eager(self):
        source = "if key in d:\n    val = d[key]\nelse:\n    val = expensive()"
        hazards = SafetyAnalyzer().check_candidate(
            candidate_for(source, RuleID.DICT_GET)
        )
        assert any(h.hazard_type == "EAGER_EVALUATION_HAZARD" for h in hazards)

    def test_custom_mapping_is_rejected(self):
        source = "if key in d:\n    val = d[key]\nelse:\n    val = 0"
        hazards = SafetyAnalyzer().check_candidate(
            candidate_for(source, RuleID.DICT_GET)
        )
        assert any(h.hazard_type == "CUSTOM_MAPPING_SEMANTICS" for h in hazards)

    def test_dict_literal_default_does_not_crash(self):
        source = "if key in d:\n    val = d[key]\nelse:\n    val = {'a': 1}"
        hazards = SafetyAnalyzer().check_candidate(
            candidate_for(source, RuleID.DICT_GET)
        )
        assert all(h.hazard_type != "EAGER_EVALUATION_HAZARD" for h in hazards)

    def test_non_simple_key_is_reevaluated(self):
        source = "if f() in d:\n    val = d[f()]\nelse:\n    val = 0"
        candidates = CodeAnalyzer(source).find_candidates()
        if not candidates:
            pytest.skip("analyzer does not detect this call-key shape")
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            h.hazard_type == "EXPRESSION_REEVALUATION_HAZARD" for h in hazards
        )


class TestListToSetHazards:
    """H7: unhashable and custom operands are rejected."""

    def test_unhashable_element_is_rejected(self):
        source = "if x in [[1], [2], [3]]:\n    pass"
        hazards = SafetyAnalyzer().check_candidate(
            candidate_for(source, RuleID.LIST_TO_SET_IN)
        )
        assert any(h.hazard_type == "UNHASHABLE_ELEMENT" for h in hazards)

    def test_name_left_operand_is_rejected(self):
        source = "if x in [1, 2, 3]:\n    pass"
        hazards = SafetyAnalyzer().check_candidate(
            candidate_for(source, RuleID.LIST_TO_SET_IN)
        )
        assert any(h.hazard_type == "UNHASHABLE_LEFT_OPERAND" for h in hazards)
        assert any(h.hazard_type == "CUSTOM_EQUALITY_OR_HASH" for h in hazards)

    def test_literal_left_operand_can_be_analyzed_without_hazards(self):
        source = "if 1 in [1, 2, 3]:\n    pass"
        hazards = SafetyAnalyzer().check_candidate(
            candidate_for(source, RuleID.LIST_TO_SET_IN)
        )
        assert hazards == []

    def test_verifier_requires_in_or_notin(self):
        candidate = candidate_for("x in [1, 2, 3]", RuleID.LIST_TO_SET_IN)
        verified, notes = EquivalenceVerifier()._verify_list_to_set_in_structure(
            ast.parse("x < [1, 2, 3]"),
            ast.parse("x < {1, 2, 3}"),
            candidate,
        )
        assert verified is False
        assert "in or notin" in notes.lower()


class TestSourceEditAdversarial:
    """M0.3: exact ranges, comments, overlaps, Unicode, and newlines."""

    def test_unicode_byte_offsets_are_converted(self):
        source = "if 'é' in ['é', 'ë', 'ê']:\n    pass\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        transformer = make_test_transformer()
        rendered = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, rendered, source)
        assert edit is not None
        result = _apply_source_edits(source, [edit])
        assert "if 'é' in {'é', 'ë', 'ê'}:" in result
        ast.parse(result)

    def test_multiline_literal_and_braces_are_not_regex_replaced(self):
        source = "if x in [\n    '{not-a-brace}',\n    2,\n    3,\n]:\n    pass\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        transformer = make_test_transformer()
        edit = transformer._edit_for_candidate(
            candidate, transformer._render_candidate(candidate), source
        )
        assert edit is not None
        result = _apply_source_edits(source, [edit])
        assert "'{not-a-brace}'" in result
        ast.parse(result)

    def test_comment_in_edit_range_is_rejected(self):
        source = "if x in [1, # keep\n    2, 3]:\n    pass\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        transformer = make_test_transformer()
        edit = transformer._edit_for_candidate(
            candidate, transformer._render_candidate(candidate), source
        )
        assert edit is not None
        assert _has_comment_in_range(source, edit.start, edit.end)
        result = make_test_transformer().transform_source(source)
        assert result.transformed_source == source

    def test_adjacent_edits_are_allowed(self):
        source = "if x in [1, 2, 3] and y in [4, 5, 6]:\n    pass\n"
        candidates = [
            c
            for c in CodeAnalyzer(source).find_candidates()
            if c.rule_id is RuleID.LIST_TO_SET_IN
        ]
        assert len(candidates) == 2
        transformer = make_test_transformer()
        edits = []
        for candidate in candidates:
            edit = transformer._edit_for_candidate(
                candidate, transformer._render_candidate(candidate), source
            )
            assert edit is not None
            edits.append(edit)
        result = _apply_source_edits(source, edits)
        assert "x in {1, 2, 3}" in result
        assert "y in {4, 5, 6}" in result

    def test_duplicate_edits_are_ambiguous(self):
        source = "if x in [1, 2, 3]:\n    pass\n"
        edit = _SourceEdit(3, 12, "{1, 2, 3}", RuleID.LIST_TO_SET_IN, 1, 1)
        with pytest.raises(OverlappingSourceEditsError):
            _apply_source_edits(source, [edit, edit])

    def test_empty_edit_is_rejected(self):
        source = "if x in [1, 2, 3]:\n    pass\n"
        edit = _SourceEdit(3, 3, "", RuleID.LIST_TO_SET_IN, 1, 1)
        with pytest.raises(OverlappingSourceEditsError, match="empty"):
            _apply_source_edits(source, [edit])

    def test_public_pipeline_preserves_comments_and_final_newline(self):
        source = "# comment\nif x in [1, 2, 3]:\n    pass\n"
        result = make_test_transformer().transform_source(source)
        assert result.transformed_source == source
        assert result.transformed_source.endswith("\n")


class TestCliJsonAdversarial:
    """M0.4: every check --json path emits one parseable document."""

    def test_non_python_single_file_is_parseable_json(self, tmp_path: Path):
        path = tmp_path / "notes.txt"
        path.write_text("not python", encoding="utf-8")
        exit_code, stdout, stderr = _run_cli(["check", str(path), "--json"])
        assert exit_code == 1
        data = json.loads(stdout)
        assert data["file_path"] == str(path)
        assert "No Python files" in data["error"]

    def test_directory_policy_error_is_parseable_json(self, tmp_path: Path):
        (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
        exit_code, stdout, stderr = _run_cli(
            [
                "check",
                str(tmp_path),
                "--json",
                "--enable-rule",
                "dict_get_default",
            ]
        )
        assert exit_code == 1
        data = json.loads(stdout)
        assert isinstance(data, list)
        assert data and "Invalid policy" in data[0]["error"]
        assert "quarantined" in stderr.lower()

    def test_syntax_error_single_file_is_parseable_json(self, tmp_path: Path):
        path = tmp_path / "broken.py"
        path.write_bytes(b"def broken(:\n")
        exit_code, stdout, stderr = _run_cli(["check", str(path), "--json"])
        assert exit_code == 1
        data = json.loads(stdout)
        assert data["file_path"] == str(path)
        assert "Syntax error" in data["error"]
        assert "Syntax error" in stderr


class TestPublicBlocking:
    """M0.5: the public pipeline never reports H5-H7 as safe and verified."""

    @pytest.mark.parametrize(
        "source, rule_id, expected_policy_status",
        [
            (
                "result = []\nfor x in items:\n    result.append(x * 2)",
                RuleID.LOOP_TO_COMP,
                PolicyStatus.ALLOWED,
            ),
            (
                "if key in d:\n    val = d[key]\nelse:\n    val = 0",
                RuleID.DICT_GET,
                PolicyStatus.RULE_QUARANTINED,
            ),
            (
                "if x in [1, 2, 3]:\n    pass",
                RuleID.LIST_TO_SET_IN,
                PolicyStatus.ALLOWED,
            ),
        ],
    )
    def test_default_pipeline_blocks_each_rule(
        self, source, rule_id, expected_policy_status
    ):
        result = make_test_transformer().transform_source(source)
        assert result.transformed_source == source
        assert result.safe_proposals == []
        proposal = next(p for p in result.proposals if p.rule_id is rule_id)
        assert proposal.policy_status is expected_policy_status
        assert proposal.verified is False
        assert proposal.evidence is None
        assert proposal.is_applicable is False

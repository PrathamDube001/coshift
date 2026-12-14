"""Tests for the conservative transformer boundary and source editing.

``LOOP_TO_COMP``, ``LIST_TO_SET_IN``, ``SET_COMP``, ``DICT_COMP``, and
``ANY_ALL_LOOP`` are production-qualified and enabled by default; the other two
production rules remain quarantined and blocked under the production default
policy.  Tests use a
narrowly scoped
test-only policy where necessary to exercise evidence attachment; private pure
renderers and the exact source-edit utility are tested directly so
implementation regressions are still visible.
"""

from __future__ import annotations

import ast

import pytest

from coshift.analyzer import CodeAnalyzer
from coshift.models import (
    OptimizationProposal,
    PolicyStatus,
    RuleID,
    VerificationEvidence,
    VerificationMode,
)
from coshift.policy import PolicyDecision, PolicyViolation, RulePolicy
from coshift.transformer import (
    CodeTransformer,
    OverlappingSourceEditsError,
    _apply_source_edits,
    _has_comment_in_range,
    _SourceEdit,
)
from tests.helpers import candidate_for, make_test_transformer


class _AllowLoopToCompPolicy(RulePolicy):
    """Test-only policy that permits exactly LOOP_TO_COMP."""

    def evaluate_rule(self, rule_id: RuleID | str) -> PolicyDecision:
        if rule_id is RuleID.LOOP_TO_COMP:
            return PolicyDecision(
                allowed=True,
                status=PolicyStatus.ALLOWED,
                reason="Test-only policy permits LOOP_TO_COMP",
                rule_id=RuleID.LOOP_TO_COMP,
            )
        return super().evaluate_rule(rule_id)


class _RejectAfterEvidenceValidationPolicy(_AllowLoopToCompPolicy):
    """Test-only policy that validates evidence, then denies application."""

    application_checks: list[tuple[bool, bool]]
    reject_at: int

    def __init__(self, reject_at: int = 1) -> None:
        super().__init__()
        object.__setattr__(self, "reject_at", reject_at)
        object.__setattr__(self, "application_checks", [])

    def evaluate_application(
        self,
        proposal: OptimizationProposal,
        *,
        evidence: VerificationEvidence | None = None,
        original_source: str | None = None,
        transformed_source: str | None = None,
    ) -> PolicyDecision:
        decision = super().evaluate_application(
            proposal,
            evidence=evidence,
            original_source=original_source,
            transformed_source=transformed_source,
        )
        self.application_checks.append(
            (proposal.evidence is evidence, decision.allowed)
        )
        if len(self.application_checks) == self.reject_at and decision.allowed:
            return PolicyDecision(
                allowed=False,
                status=PolicyStatus.INSUFFICIENT_EVIDENCE,
                reason=(
                    "Test-only application rejection after evidence validation"
                ),
                rule_id=proposal.rule_id,
            )
        return decision

PRIVATE_RENDER_CASES = [
    (
        RuleID.LOOP_TO_COMP,
        "result = []\nfor x in items:\n    result.append(x * 2)",
        "result = [x * 2 for x in items]",
    ),
    (
        RuleID.LOOP_TO_COMP,
        "result = []\nfor x in items:\n    if x > 0:\n        result.append(x * 2)",
        "result = [x * 2 for x in items if x > 0]",
    ),
    (
        RuleID.DICT_GET,
        "if key in d:\n    val = d[key]\nelse:\n    val = 0",
        "val = d.get(key, 0)",
    ),
    (
        RuleID.LIST_TO_SET_IN,
        "if x in [1, 2, 3]:\n    pass",
        "x in {1, 2, 3}",
    ),
    (
        RuleID.LIST_TO_SET_IN,
        "if x not in [1, 2, 3]:\n    pass",
        "x not in {1, 2, 3}",
    ),
    (
        RuleID.LIST_TO_SET_IN,
        "if x in [1, 2, 2, 3]:\n    pass",
        "x in {1, 2, 3}",
    ),
    (
        RuleID.SET_COMP,
        "s = set()\nfor x in items:\n    s.add(x)",
        "s = {x for x in items}",
    ),
    (
        RuleID.DICT_COMP,
        "d = {}\nfor k, v in items:\n    d[k] = v",
        "d = {k: v for k, v in items}",
    ),
    (
        RuleID.DICT_COMP,
        "d = {}\nfor k, v in items:\n    d[k] = v * 2",
        "d = {k: v * 2 for k, v in items}",
    ),
    (
        RuleID.ANY_ALL_LOOP,
        "found = False\nfor x in items:\n    if x > 0:\n        found = True\n        break",
        "found = False\nfound = any((True for x in items if x > 0))",
    ),
    (
        RuleID.IDENTITY_COMPARE,
        "if x == None:\n    pass",
        "x is None",
    ),
]


class TestPublicTransformationBoundary:
    """No public transformation may bypass quarantine or evidence."""

    @pytest.mark.parametrize(
        "rule_id, source, expected_status",
        [
            (
                RuleID.DICT_GET,
                "if key in d:\n    val = d[key]\nelse:\n    val = 0",
                PolicyStatus.RULE_QUARANTINED,
            ),
            (
                RuleID.LIST_TO_SET_IN,
                "if x in [1, 2, 3]:\n    pass",
                PolicyStatus.ALLOWED,
            ),
            (
                RuleID.SET_COMP,
                "s = set()\nfor x in items:\n    s.add(x)",
                PolicyStatus.ALLOWED,
            ),
        ],
    )
    def test_transform_candidate_is_blocked_for_every_rule(
        self, rule_id, source, expected_status
    ):
        candidate = candidate_for(source, rule_id)
        transformer = make_test_transformer()
        with pytest.raises(PolicyViolation) as exc_info:
            transformer.transform_candidate(candidate)
        assert exc_info.value.decision.allowed is False
        assert exc_info.value.decision.status is expected_status

    def test_transform_candidate_allows_safe_set_comp_by_default(self):
        source = "s = set()\nfor x in [1, 2, 3]:\n    s.add(1)"
        candidate = candidate_for(source, RuleID.SET_COMP)
        transformed = make_test_transformer().transform_candidate(candidate)
        assert transformed == "s = {1 for x in [1, 2, 3]}"

    def test_transform_candidate_allows_safe_dict_comp_by_default(self):
        source = "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v"
        candidate = candidate_for(source, RuleID.DICT_COMP)
        transformed = make_test_transformer().transform_candidate(candidate)
        assert transformed == "d = {k: v for k, v in [(1, 2)]}"

    def test_transform_candidate_blocks_unsafe_dict_comp(self):
        source = "d = {}\nfor k, v in items:\n    d[k] = v"
        candidate = candidate_for(source, RuleID.DICT_COMP)
        with pytest.raises(PolicyViolation) as exc_info:
            make_test_transformer().transform_candidate(candidate)
        assert exc_info.value.decision.allowed is False
        assert exc_info.value.decision.status is PolicyStatus.ALLOWED
        assert "safety" in exc_info.value.decision.reason.lower()

    def test_transform_candidate_requires_exact_source(self):
        candidate = candidate_for(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        candidate.source_code = ""
        with pytest.raises(PolicyViolation) as exc_info:
            make_test_transformer().transform_candidate(candidate)
        assert exc_info.value.decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE

    def test_transform_candidate_blocks_unsafe_loop_candidate(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        candidate = candidate_for(source, RuleID.LOOP_TO_COMP)
        with pytest.raises(PolicyViolation) as exc_info:
            make_test_transformer().transform_candidate(candidate)
        assert exc_info.value.decision.allowed is False
        assert exc_info.value.decision.status is PolicyStatus.ALLOWED
        assert "safety" in exc_info.value.decision.reason.lower()

    def test_transform_candidate_allows_safe_loop_by_default(self):
        source = "result = []\nfor x in [1, 2, 3]:\n    result.append(x + 1)"
        candidate = candidate_for(source, RuleID.LOOP_TO_COMP)
        transformed = make_test_transformer().transform_candidate(candidate)
        assert transformed == "result = [x + 1 for x in [1, 2, 3]]"

    def test_transform_source_preserves_comments_and_final_newline(self):
        source = "# heading\nresult = []\nfor x in items:\n    result.append(x * 2)\n"
        result = make_test_transformer().transform_source(source)
        assert result.transformed_source == source
        assert result.transformed_source.endswith("\n")


class TestPrivateRenderers:
    """Pure renderers remain tested without creating an application bypass."""

    @pytest.mark.parametrize("rule_id, source, expected", PRIVATE_RENDER_CASES)
    def test_render_candidate(self, rule_id, source, expected):
        candidate = candidate_for(source, rule_id)
        rendered = make_test_transformer()._render_candidate(candidate)
        assert expected in rendered

    def test_render_unknown_rule_fails_closed(self):
        candidate = candidate_for(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        candidate.rule_id = "unknown"  # type: ignore[assignment]
        with pytest.raises(ValueError, match="No transformer implementation"):
            make_test_transformer()._render_candidate(candidate)


class TestSourceEdits:
    """Exact source edit behavior for M0.3 findings."""

    def test_multiline_list_replacement_uses_ast_offsets(self):
        source = "if x in [\n    1,\n    2,\n    3,\n]:\n    pass\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        transformer = make_test_transformer()
        transformed = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, transformed, source)
        assert edit is not None
        result = _apply_source_edits(source, [edit])
        assert "if x in {1, 2, 3}:" in result
        assert result.endswith("\n")
        ast.parse(result)

    def test_braces_inside_strings_are_not_special(self):
        source = "if x in ['a}b', '{c', 'd']:\n    pass\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        transformer = make_test_transformer()
        rendered = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, rendered, source)
        assert edit is not None
        result = _apply_source_edits(source, [edit])
        assert "{'a}b', '{c', 'd'}" in result
        ast.parse(result)

    def test_same_line_non_overlapping_edits(self):
        source = "if x in [1, 2, 3] and y in [4, 5, 6]:\n    pass\n"
        candidates = [
            candidate
            for candidate in CodeAnalyzer(source).find_candidates()
            if candidate.rule_id is RuleID.LIST_TO_SET_IN
        ]
        assert len(candidates) == 2
        transformer = make_test_transformer()
        edits = []
        for candidate in candidates:
            rendered = transformer._render_candidate(candidate)
            edit = transformer._edit_for_candidate(candidate, rendered, source)
            assert edit is not None
            edits.append(edit)
        result = _apply_source_edits(source, edits)
        assert "x in {1, 2, 3}" in result
        assert "y in {4, 5, 6}" in result
        ast.parse(result)

    def test_overlapping_edits_are_rejected(self):
        source = "abcdef\n"
        edits = [
            _SourceEdit(0, 4, "x", RuleID.LIST_TO_SET_IN, 1, 1),
            _SourceEdit(2, 6, "y", RuleID.LIST_TO_SET_IN, 1, 1),
        ]
        with pytest.raises(OverlappingSourceEditsError, match="overlap"):
            _apply_source_edits(source, edits)

    def test_duplicate_identical_edits_are_rejected(self):
        source = "abcdef\n"
        edits = [
            _SourceEdit(1, 3, "x", RuleID.LIST_TO_SET_IN, 1, 1),
            _SourceEdit(1, 3, "y", RuleID.LIST_TO_SET_IN, 1, 1),
        ]
        with pytest.raises(OverlappingSourceEditsError):
            _apply_source_edits(source, edits)

    def test_edit_outside_source_is_rejected(self):
        with pytest.raises(OverlappingSourceEditsError, match="outside"):
            _apply_source_edits(
                "abc",
                [_SourceEdit(2, 10, "x", RuleID.LIST_TO_SET_IN, 1, 1)],
            )

    def test_comment_inside_edit_range_is_detected(self):
        source = "if x in [1, # comment\n    2, 3]:\n    pass\n"
        candidates = CodeAnalyzer(source).find_candidates()
        candidate = candidates[0]
        transformer = make_test_transformer()
        rendered = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, rendered, source)
        assert edit is not None
        assert _has_comment_in_range(source, edit.start, edit.end) is True

    def test_comment_outside_edit_range_is_allowed(self):
        source = "if x in [1, 2, 3]:  # preserve me\n    pass\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        transformer = make_test_transformer()
        rendered = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, rendered, source)
        assert edit is not None
        # The expression edit does not cover the trailing comment.
        assert _has_comment_in_range(source, edit.start, edit.end) is False
        result = _apply_source_edits(source, [edit])
        assert "# preserve me" in result

    def test_whole_statement_comment_rejection_is_conservative(self):
        source = "result = []  # keep\nfor x in items:\n    result.append(x)\n"
        candidate = candidate_for(source, RuleID.LOOP_TO_COMP)
        transformer = make_test_transformer()
        rendered = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, rendered, source)
        assert edit is not None
        assert _has_comment_in_range(source, edit.start, edit.end) is True

    def test_crlf_and_final_newline_are_preserved(self):
        source = "if x in [1, 2, 3]:\r\n    pass\r\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        transformer = make_test_transformer()
        rendered = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, rendered, source)
        assert edit is not None
        result = _apply_source_edits(source, [edit])
        assert "\r\n" in result
        assert result.endswith("\r\n")
        ast.parse(result)

    def test_source_without_final_newline_is_not_given_one(self):
        source = "if x in [1, 2, 3]:\n    pass"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        transformer = make_test_transformer()
        rendered = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, rendered, source)
        assert edit is not None
        result = _apply_source_edits(source, [edit])
        assert result.endswith("pass")
        assert not result.endswith("\n")


class TestBlockedProposalFields:
    """Blocked proposals remain explicit and never look safe-and-verified."""

    def test_blocked_loop_proposal_fields(self):
        source = "result = []\nfor x in items:\n    result.append(x)\nprint(x)"
        result = make_test_transformer().transform_source(source)
        proposal = result.proposals[0]
        assert proposal.is_safe is False
        assert proposal.hazards
        assert proposal.transformed_code == proposal.original_code
        assert proposal.verified is False
        assert proposal.evidence is None

    def test_handle_missing_during_safety_is_blocked(self):
        source = "result = []\nfor x in items:\n    result.append(danger(x))"
        result = make_test_transformer().transform_source(source)
        proposal = result.proposals[0]
        assert proposal.is_safe is False
        assert any(
            hazard.hazard_type == "EXCEPTION_VISIBILITY"
            for hazard in proposal.hazards
        )
        assert result.transformed_source == source


class TestAnalysisResultProperties:
    def test_no_safe_proposals_under_quarantine(self):
        source = (
            "# Safe-looking\nresult = []\nfor x in items:\n"
            "    result.append(x)\n"
        )
        result = make_test_transformer().transform_source(source)
        assert result.safe_proposals == []
        assert len(result.blocked_proposals) == 1


class TestTransformSourceEvidenceAttachment:
    """Real transform_source evidence attachment and rollback behavior."""

    def test_transform_source_attaches_finalized_evidence(self):
        source = "result = []\nfor x in [1, 2, 3]:\n    result.append(x * 2)\n"
        policy = _AllowLoopToCompPolicy()
        result = CodeTransformer(policy=policy).transform_source(
            source, "sample.py"
        )

        assert result.transformed_source == "result = [x * 2 for x in [1, 2, 3]]\n"
        assert len(result.proposals) == 1
        proposal = result.proposals[0]
        assert proposal.rule_id is RuleID.LOOP_TO_COMP
        assert proposal.verified is True
        assert proposal.evidence is not None
        assert proposal.is_applicable is True
        assert result.safe_proposals == [proposal]
        assert proposal.evidence.validates(
            proposal, result.original_source, result.transformed_source
        )
        assert proposal.evidence.verification_mode is VerificationMode.STATIC

    def test_test_policy_is_narrow_and_default_policy_now_allows_loop(self):
        default_decision = RulePolicy.default().evaluate_rule(
            RuleID.LOOP_TO_COMP
        )
        assert default_decision.allowed is True
        assert default_decision.status is PolicyStatus.ALLOWED

        policy = _AllowLoopToCompPolicy()
        assert policy.evaluate_rule(RuleID.LOOP_TO_COMP).allowed is True
        assert (
            policy.evaluate_rule(RuleID.DICT_GET).status
            is PolicyStatus.RULE_QUARANTINED
        )

    def test_dynamic_verification_remains_unavailable(self):
        decision = _AllowLoopToCompPolicy().evaluate_verification(
            RuleID.LOOP_TO_COMP, VerificationMode.DYNAMIC
        )
        assert decision.allowed is False
        assert decision.status is PolicyStatus.VERIFICATION_UNAVAILABLE

    def test_application_rejection_rolls_back_evidence_and_state(self):
        source = "result = []\nfor x in [1, 2, 3]:\n    result.append(x * 2)\n"
        policy = _RejectAfterEvidenceValidationPolicy()
        result = CodeTransformer(policy=policy).transform_source(
            source, "sample.py"
        )

        assert policy.application_checks == [(True, True)]
        assert result.original_source == source
        assert result.transformed_source == source
        assert result.safe_proposals == []
        assert len(result.proposals) == 1
        proposal = result.proposals[0]
        assert proposal.evidence is None
        assert proposal.verified is False
        assert proposal.is_applicable is False
        assert proposal.transformed_code == proposal.original_code
        assert proposal.policy_status is PolicyStatus.INSUFFICIENT_EVIDENCE
        assert proposal.policy_reason == (
            "Test-only application rejection after evidence validation"
        )
        assert (
            "Final evidence/application policy validation failed closed"
            in proposal.verification_notes
        )

    def test_late_application_rejection_rolls_back_all_proposals(self):
        source = (
            "result = []\n"
            "for x in [1, 2, 3]:\n"
            "    result.append(x * 2)\n"
            "other = []\n"
            "for y in [4, 5, 6]:\n"
            "    other.append(y + 1)\n"
        )
        policy = _RejectAfterEvidenceValidationPolicy(reject_at=2)
        result = CodeTransformer(policy=policy).transform_source(
            source, "sample.py"
        )

        assert policy.application_checks == [(True, True), (True, True)]
        assert result.original_source == source
        assert result.transformed_source == source
        assert result.safe_proposals == []
        assert len(result.proposals) == 2
        for proposal in result.proposals:
            assert proposal.evidence is None
            assert proposal.verified is False
            assert proposal.is_applicable is False
            assert proposal.transformed_code == proposal.original_code
            assert proposal.policy_status is PolicyStatus.INSUFFICIENT_EVIDENCE
            assert proposal.policy_reason == (
                "Test-only application rejection after evidence validation"
            )


class TestLoopToCompRemediationTransform:
    """Unsafe LOOP_TO_COMP candidates never reach the transformed source."""

    def test_bare_name_iterable_is_not_transformed(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)\n"
        result = CodeTransformer(policy=_AllowLoopToCompPolicy()).transform_source(
            source, "sample.py"
        )
        assert result.transformed_source == source
        assert result.safe_proposals == []
        assert result.proposals[0].verified is False
        assert any(
            hazard.hazard_type == "EXCEPTION_VISIBILITY"
            for hazard in result.proposals[0].hazards
        )

    def test_shadowing_loop_variable_is_not_transformed(self):
        source = (
            'x = "before"\n'
            "result = []\n"
            "for x in [1, 2, 3]:\n"
            "    result.append(x)\n"
        )
        result = CodeTransformer(policy=_AllowLoopToCompPolicy()).transform_source(
            source, "sample.py"
        )
        assert result.transformed_source == source
        assert result.safe_proposals == []
        assert any(
            hazard.hazard_type == "SCOPE_LEAK"
            for hazard in result.proposals[0].hazards
        )

    def test_module_level_async_is_not_transformed(self):
        source = (
            "result = []\n"
            "async for x in [1, 2, 3]:\n"
            "    result.append(x * 2)\n"
        )
        result = CodeTransformer(policy=_AllowLoopToCompPolicy()).transform_source(
            source, "sample.py"
        )
        assert result.transformed_source == source
        assert result.safe_proposals == []
        assert any(
            hazard.hazard_type == "ASYNC_CONTEXT_INVALID"
            for hazard in result.proposals[0].hazards
        )

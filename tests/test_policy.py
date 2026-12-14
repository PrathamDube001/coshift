"""Tests for the central deny-by-default policy gate.

``LOOP_TO_COMP``, ``LIST_TO_SET_IN``, ``SET_COMP``, ``DICT_COMP``, and
``ANY_ALL_LOOP`` are production-qualified and enabled by default; the other two
registered rules remain quarantined. These tests prove
that mutable proposal fields cannot authorize application and that direct
library entry points cannot bypass the gate.
"""

from __future__ import annotations

import ast

import pytest

from coshift.analyzer import CodeAnalyzer
from coshift.models import (
    CandidatePattern,
    OptimizationProposal,
    PolicyStatus,
    RuleID,
    RuleMaturity,
    SafetyHazard,
    VerificationEvidence,
    VerificationMode,
)
from coshift.policy import PolicyViolation, RulePolicy
from coshift.rules import RULE_SPECS
from coshift.transformer import CodeTransformer
from coshift.verifier import EquivalenceVerifier
from tests.helpers import issue_test_evidence, make_test_policy

SAFE_LOOP = "result = []\nfor x in items:\n    result.append(x * 2)"


def _proposal(source: str = SAFE_LOOP) -> OptimizationProposal:
    candidate = CodeAnalyzer(source).find_candidates()[0]
    return OptimizationProposal(
        rule_id=candidate.rule_id,
        description="test",
        lineno=candidate.lineno,
        original_code=candidate.original_code,
        transformed_code="result = [x * 2 for x in items]",
        is_safe=True,
        hazards=[],
        verified=True,
        target_variable=candidate.target_variable,
        metadata=candidate.metadata,
    )


def _sealed_evidence(proposal: OptimizationProposal, source: str) -> VerificationEvidence:
    """Test-only access to the verifier-issued evidence constructor."""
    return issue_test_evidence(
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
        notes="test evidence",
    )


class TestRulePolicy:
    """Rule enablement and verification-mode decisions."""

    def test_default_policy_enables_only_qualified_rules(self):
        qualified = {
            RuleID.LOOP_TO_COMP,
            RuleID.LIST_TO_SET_IN,
            RuleID.SET_COMP,
            RuleID.DICT_COMP,
            RuleID.ANY_ALL_LOOP,
        }
        policy = RulePolicy.default()
        for rule_id in RuleID:
            decision = policy.evaluate_rule(rule_id)
            if rule_id in qualified:
                assert decision.allowed is True
                assert decision.status is PolicyStatus.ALLOWED
            else:
                assert decision.allowed is False
                assert RULE_SPECS[rule_id].maturity is RuleMaturity.QUARANTINED
                assert decision.status is PolicyStatus.RULE_QUARANTINED

    def test_only_qualified_rules_are_stable(self):
        qualified = {
            RuleID.LOOP_TO_COMP,
            RuleID.LIST_TO_SET_IN,
            RuleID.SET_COMP,
            RuleID.DICT_COMP,
            RuleID.ANY_ALL_LOOP,
        }
        for rule_id in RuleID:
            spec = RULE_SPECS[rule_id]
            if rule_id in qualified:
                assert spec.maturity is RuleMaturity.STABLE
                assert spec.default_enabled is True
            else:
                assert spec.maturity is RuleMaturity.QUARANTINED
                assert spec.default_enabled is False

    def test_explicitly_requesting_a_stable_rule_is_allowed(self):
        policy = RulePolicy.from_values([RuleID.ANY_ALL_LOOP.value])
        decision = policy.evaluate_rule(RuleID.ANY_ALL_LOOP)
        assert decision.allowed is True
        assert decision.status is PolicyStatus.ALLOWED

    def test_explicitly_requesting_a_quarantined_rule_is_rejected(self):
        policy = RulePolicy(enabled_rules=frozenset({RuleID.DICT_GET}))
        decision = policy.evaluate_rule(RuleID.DICT_GET)
        assert decision.allowed is False
        assert decision.status is PolicyStatus.RULE_QUARANTINED
        assert "quarantined" in decision.reason.lower()

    def test_unknown_rule_is_rejected(self):
        policy = make_test_policy()
        decision = policy.evaluate_rule("unknown_rule")
        assert decision.allowed is False
        assert decision.status is PolicyStatus.UNKNOWN_RULE

    def test_unknown_rule_value_is_rejected_when_building_policy(self):
        with pytest.raises(ValueError, match="Unknown rule"):
            RulePolicy.from_values(["unknown_rule"])

    def test_enabled_rules_must_be_rule_ids(self):
        with pytest.raises(ValueError, match="RuleID"):
            RulePolicy(enabled_rules=frozenset({"loop_to_comprehension"}))  # type: ignore[arg-type]

    def test_quarantined_rule_prevents_verification_before_mode_checks(self):
        decision = RulePolicy.default().evaluate_verification(
            RuleID.DICT_GET, VerificationMode.DYNAMIC
        )
        assert decision.allowed is False
        assert decision.status is PolicyStatus.RULE_QUARANTINED

    def test_dynamic_verification_is_unavailable_for_a_non_quarantined_request(self):
        verifier = EquivalenceVerifier()
        verified, notes = verifier.verify_snippet_equivalence("x = 1", "x = 1", [])
        assert verified is False
        assert "dynamic" in notes.lower()
        assert "isolated" in notes.lower()


class TestApplicationPolicy:
    """Application requires sealed evidence; proposal flags are not evidence."""

    def test_unverified_proposal_cannot_be_applied(self):
        proposal = _proposal()
        proposal.verified = False
        decision = RulePolicy.default().evaluate_application(proposal)
        assert decision.allowed is False
        assert decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE

    def test_mutable_flags_do_not_authorize_application(self):
        proposal = _proposal()
        proposal.is_safe = True
        proposal.hazards = []
        proposal.verified = True
        proposal.policy_status = PolicyStatus.ALLOWED
        decision = RulePolicy.default().evaluate_application(
            proposal,
            original_source=SAFE_LOOP,
            transformed_source=proposal.transformed_code,
        )
        assert decision.allowed is False
        assert decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE

    def test_sealed_evidence_cannot_override_quarantine(self):
        source = "if key in d:\n    val = d[key]\nelse:\n    val = 0"
        candidate = CodeAnalyzer(source).find_candidates()[0]
        proposal = OptimizationProposal(
            rule_id=candidate.rule_id,
            description="test",
            lineno=candidate.lineno,
            original_code=candidate.original_code,
            transformed_code="val = d.get(key, 0)",
            is_safe=True,
            hazards=[],
            verified=True,
            target_variable=candidate.target_variable,
            metadata=candidate.metadata,
        )
        proposal.evidence = _sealed_evidence(proposal, source)
        decision = RulePolicy.default().evaluate_application(
            proposal,
            evidence=proposal.evidence,
            original_source=source,
            transformed_source=proposal.transformed_code,
        )
        assert decision.allowed is False
        assert decision.status is PolicyStatus.RULE_QUARANTINED

    def test_policy_reason_does_not_make_a_blocked_proposal_applicable(self):
        proposal = _proposal()
        proposal.policy_reason = "manually blocked"
        assert proposal.is_applicable is False

    def test_hazards_do_not_make_a_proposal_applicable(self):
        proposal = _proposal()
        proposal.hazards = [
            SafetyHazard("TEST_HAZARD", "synthetic hazard", proposal.lineno)
        ]
        assert proposal.is_applicable is False

    def test_dynamic_mode_does_not_make_a_proposal_applicable(self):
        proposal = _proposal()
        proposal.verification_mode = VerificationMode.DYNAMIC
        assert proposal.is_applicable is False

    def test_unknown_verification_mode_does_not_make_a_proposal_applicable(self):
        proposal = _proposal()
        proposal.verification_mode = "dynamic"  # type: ignore[assignment]
        assert proposal.is_applicable is False


class TestPolicyEnforcementBoundaries:
    """Direct library calls cannot bypass the central gate."""

    def test_default_transformer_cannot_transform_quarantined_candidate(self):
        source = "if key in d:\n    val = d[key]\nelse:\n    val = 0"
        candidate = CodeAnalyzer(source).find_candidates()[0]
        transformer = CodeTransformer()
        with pytest.raises(PolicyViolation) as exc_info:
            transformer.transform_candidate(candidate)
        assert exc_info.value.decision.status is PolicyStatus.RULE_QUARANTINED

    def test_quarantined_transformer_cannot_transform_candidate(self):
        source = "if key in d:\n    val = d[key]\nelse:\n    val = 0"
        candidate = CodeAnalyzer(source).find_candidates()[0]
        policy = RulePolicy(enabled_rules=frozenset({RuleID.DICT_GET}))
        transformer = CodeTransformer(policy=policy)
        with pytest.raises(PolicyViolation) as exc_info:
            transformer.transform_candidate(candidate)
        assert exc_info.value.decision.status is PolicyStatus.RULE_QUARANTINED

    def test_unknown_rule_cannot_be_transformed(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        node = ast.parse(source).body[1]
        candidate = CandidatePattern(
            rule_id="not_a_rule",  # type: ignore[arg-type]
            lineno=2,
            end_lineno=3,
            original_code="for x in items:\n    result.append(x * 2)",
            target_variable="result",
            node=node,
        )
        with pytest.raises(PolicyViolation) as exc_info:
            CodeTransformer().transform_candidate(candidate)
        assert exc_info.value.decision.status is PolicyStatus.UNKNOWN_RULE

    def test_default_transform_source_blocks_unsafe_loop(self):
        transformer = CodeTransformer()
        result = transformer.transform_source(SAFE_LOOP, "test.py")
        assert result.transformed_source == SAFE_LOOP
        assert result.safe_proposals == []
        assert result.proposals[0].is_safe is False
        assert result.proposals[0].hazards
        assert result.proposals[0].policy_status is PolicyStatus.ALLOWED
        assert result.proposals[0].verified is False
        assert result.proposals[0].evidence is None

    def test_direct_transform_candidate_requires_source(self):
        candidate = CodeAnalyzer(SAFE_LOOP).find_candidates()[0]
        candidate.source_code = ""
        with pytest.raises(PolicyViolation) as exc_info:
            CodeTransformer().transform_candidate(candidate)
        assert exc_info.value.decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE

    def test_verifier_rejects_forged_safety_flags_without_source(self):
        proposal = _proposal()
        verified, notes = EquivalenceVerifier().verify_proposal(proposal)
        assert verified is False
        assert "exact original source" in notes.lower()

    def test_verifier_rejects_dynamic_mode(self):
        proposal = _proposal()
        verified, notes = EquivalenceVerifier().verify_proposal(
            proposal,
            source_code=SAFE_LOOP,
            verification_mode=VerificationMode.DYNAMIC,
        )
        assert verified is False
        assert "dynamic" in notes.lower()

    def test_verifier_rejects_dynamic_proposal_mode(self):
        proposal = _proposal()
        proposal.verification_mode = VerificationMode.DYNAMIC
        verified, notes = EquivalenceVerifier().verify_proposal(
            proposal, source_code=SAFE_LOOP
        )
        assert verified is False
        assert "dynamic" in notes.lower()

    def test_verifier_rejects_mismatched_source(self):
        proposal = _proposal()
        verified, notes = EquivalenceVerifier().verify_proposal(
            proposal, source_code="x = 1\n"
        )
        assert verified is False
        assert "does not belong" in notes.lower() or "candidate" in notes.lower()

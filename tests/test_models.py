"""Tests for coshift.models module."""

import pytest

from coshift.models import (
    AnalysisResult,
    CandidatePattern,
    OptimizationProposal,
    PolicyStatus,
    RuleID,
    SafetyHazard,
    VerificationEvidence,
    VerificationMode,
)
from tests.helpers import issue_test_evidence


def _sealed_evidence(
    proposal: OptimizationProposal,
    original_source: str,
    transformed_source: str,
) -> VerificationEvidence:
    """Create test-only sealed evidence for model behavior tests."""
    return issue_test_evidence(
        rule_id=proposal.rule_id,
        original_source=original_source,
        transformed_source=transformed_source,
        lineno=proposal.lineno,
        end_lineno=proposal.lineno,
        original_code=proposal.original_code,
        transformed_code=proposal.transformed_code,
        target_variable=proposal.target_variable,
        hazards=(),
        policy_status=PolicyStatus.ALLOWED,
        policy_reason="",
        verification_mode=VerificationMode.STATIC,
        notes="test evidence",
    )


class TestSafetyHazard:
    """Tests for SafetyHazard dataclass."""

    def test_safety_hazard_creation(self):
        """Test that SafetyHazard can be instantiated with all fields."""
        hazard = SafetyHazard(
            hazard_type="side_effect",
            description="Loop contains print statement",
            lineno=10,
        )
        assert hazard.hazard_type == "side_effect"
        assert hazard.description == "Loop contains print statement"
        assert hazard.lineno == 10

    def test_safety_hazard_immutable(self):
        """Test that SafetyHazard is immutable (frozen)."""
        hazard = SafetyHazard("mutation", "Variable modified", 5)
        with pytest.raises(AttributeError):
            hazard.hazard_type = "other"


class TestOptimizationProposal:
    """Tests for OptimizationProposal dataclass."""

    def test_proposal_creation_minimal(self):
        """Test creating a proposal with minimal required fields."""
        proposal = OptimizationProposal(
            rule_id=RuleID.LOOP_TO_COMP,
            description="Convert loop to list comprehension",
            lineno=5,
            original_code="result = []\nfor x in items:\n    result.append(x * 2)",
            transformed_code="result = [x * 2 for x in items]",
        )
        assert proposal.rule_id == RuleID.LOOP_TO_COMP
        assert proposal.is_safe is False
        assert proposal.hazards == []
        assert proposal.verified is False
        assert proposal.verification_notes == ""

    def test_proposal_creation_full(self):
        """Test creating a proposal with all fields."""
        hazard = SafetyHazard("side_effect", "Print in loop", 7)
        proposal = OptimizationProposal(
            rule_id=RuleID.DICT_GET,
            description="Use dict.get() instead of dict[key]",
            lineno=3,
            original_code="value = d[key]",
            transformed_code="value = d.get(key, default)",
            is_safe=True,
            hazards=[hazard],
            verified=True,
            verification_notes="Verified via static analysis",
        )
        assert proposal.is_safe is True
        assert len(proposal.hazards) == 1
        assert proposal.verified is True
        assert "static analysis" in proposal.verification_notes
        assert proposal.is_applicable is False

    def test_is_applicable_requires_sealed_evidence(self):
        proposal = OptimizationProposal(
            rule_id=RuleID.LOOP_TO_COMP,
            description="Applicable candidate",
            lineno=1,
            original_code="for x in y: pass",
            transformed_code="[x for x in y]",
            is_safe=True,
            verified=True,
        )
        # Mutable display flags are not authorization.
        assert proposal.is_applicable is False

        source = "for x in y: pass"
        evidence = _sealed_evidence(proposal, source, proposal.transformed_code)
        proposal.evidence = evidence
        assert proposal.is_applicable is True

        # Evidence remains authoritative even if display flags are changed.
        proposal.is_safe = False
        proposal.verified = False
        assert proposal.is_applicable is True

        proposal.evidence = None
        assert proposal.is_applicable is False


class TestAnalysisResult:
    """Tests for AnalysisResult dataclass and properties."""

    def test_analysis_result_creation(self):
        """Test creating an AnalysisResult."""
        result = AnalysisResult(
            file_path="test.py",
            original_source="x = 1",
            transformed_source="x = 1",
        )
        assert result.file_path == "test.py"
        assert result.original_source == "x = 1"
        assert result.transformed_source == "x = 1"
        assert result.proposals == []

    def test_safe_proposals_property(self):
        """Test safe_proposals property filters correctly."""
        safe_proposal = OptimizationProposal(
            rule_id=RuleID.LOOP_TO_COMP,
            description="Safe loop",
            lineno=1,
            original_code="for x in y: pass",
            transformed_code="[x for x in y]",
            is_safe=True,
            verified=True,
        )
        safe_proposal.evidence = _sealed_evidence(
            safe_proposal, "", safe_proposal.transformed_code
        )
        unsafe_proposal = OptimizationProposal(
            rule_id=RuleID.DICT_GET,
            description="Unsafe dict",
            lineno=2,
            original_code="d[key]",
            transformed_code="d.get(key)",
            is_safe=False,
            verified=False,
        )
        verified_but_unsafe = OptimizationProposal(
            rule_id=RuleID.LIST_TO_SET_IN,
            description="Verified but unsafe",
            lineno=3,
            original_code="x in lst",
            transformed_code="x in set(lst)",
            is_safe=False,
            verified=True,
        )
        safe_not_verified = OptimizationProposal(
            rule_id=RuleID.LOOP_TO_COMP,
            description="Safe but not verified",
            lineno=4,
            original_code="for x in y: pass",
            transformed_code="[x for x in y]",
            is_safe=True,
            verified=False,
        )

        result = AnalysisResult(
            file_path="test.py",
            original_source="",
            transformed_source="",
            proposals=[safe_proposal, unsafe_proposal, verified_but_unsafe, safe_not_verified],
        )

        safe = result.safe_proposals
        blocked = result.blocked_proposals

        assert len(safe) == 1
        assert safe[0] is safe_proposal

        assert len(blocked) == 3
        assert unsafe_proposal in blocked
        assert verified_but_unsafe in blocked
        assert safe_not_verified in blocked

    def test_safe_proposals_empty(self):
        """Test safe_proposals returns empty list when none are safe."""
        result = AnalysisResult(
            file_path="test.py",
            original_source="",
            transformed_source="",
            proposals=[
                OptimizationProposal(
                    rule_id=RuleID.LOOP_TO_COMP,
                    description="Unsafe",
                    lineno=1,
                    original_code="x",
                    transformed_code="y",
                    is_safe=False,
                    verified=False,
                )
            ],
        )
        assert result.safe_proposals == []

    def test_blocked_proposals_empty(self):
        """Test blocked_proposals returns empty list when all have evidence."""
        proposal = OptimizationProposal(
            rule_id=RuleID.LOOP_TO_COMP,
            description="Safe",
            lineno=1,
            original_code="x",
            transformed_code="y",
            is_safe=True,
            verified=True,
        )
        proposal.evidence = _sealed_evidence(proposal, "", proposal.transformed_code)
        result = AnalysisResult(
            file_path="test.py",
            original_source="",
            transformed_source="",
            proposals=[proposal],
        )
        assert result.blocked_proposals == []


class TestRuleID:
    """Tests for RuleID enum."""

    def test_rule_ids_exist(self):
        """Test that all required RuleID values exist."""
        assert RuleID.LOOP_TO_COMP.value == "loop_to_comprehension"
        assert RuleID.DICT_GET.value == "dict_get_default"
        assert RuleID.LIST_TO_SET_IN.value == "list_to_set_in"

    def test_rule_id_enum_behavior(self):
        """Test RuleID behaves as an enum."""
        assert RuleID.LOOP_TO_COMP == RuleID.LOOP_TO_COMP
        assert RuleID.LOOP_TO_COMP != RuleID.DICT_GET
        assert list(RuleID) == [
            RuleID.LOOP_TO_COMP,
            RuleID.DICT_GET,
            RuleID.LIST_TO_SET_IN,
            RuleID.SET_COMP,
            RuleID.DICT_COMP,
            RuleID.ANY_ALL_LOOP,
            RuleID.IDENTITY_COMPARE,
        ]


class TestCandidatePattern:
    """Tests for CandidatePattern dataclass."""

    def test_candidate_pattern_creation(self):
        """Test creating a CandidatePattern."""
        import ast
        node = ast.parse("x = 1").body[0]
        candidate = CandidatePattern(
            rule_id=RuleID.LOOP_TO_COMP,
            lineno=1,
            end_lineno=3,
            original_code="for x in y:\n    pass",
            target_variable="result",
            node=node,
        )
        assert candidate.rule_id == RuleID.LOOP_TO_COMP
        assert candidate.lineno == 1
        assert candidate.end_lineno == 3
        assert candidate.target_variable == "result"
        assert candidate.parent is None

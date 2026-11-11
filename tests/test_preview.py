"""Tests for preview rendering, including evidence-bound safe display."""

from __future__ import annotations

import json

from kimiko.models import (
    AnalysisResult,
    OptimizationProposal,
    PolicyStatus,
    RuleID,
    SafetyHazard,
    VerificationEvidence,
    VerificationMode,
)
from kimiko.preview import PreviewGenerator
from tests.helpers import issue_test_evidence, make_test_transformer

ORIGINAL_LOOP = "result = []\nfor x in items:\n    result.append(x * 2)"
TRANSFORMED_LOOP = "result = [x * 2 for x in items]"


def _sealed_evidence(
    proposal: OptimizationProposal,
    original_source: str,
    transformed_source: str,
) -> VerificationEvidence:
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
        notes="Verified: static checks passed",
    )


def _safe_proposal(original_source: str, transformed_source: str) -> OptimizationProposal:
    proposal = OptimizationProposal(
        rule_id=RuleID.LOOP_TO_COMP,
        description="Optimize loop_to_comprehension",
        lineno=1,
        original_code=original_source,
        transformed_code=transformed_source,
        is_safe=True,
        verified=True,
        verification_notes="Verified: static checks passed",
        target_variable="result",
    )
    proposal.evidence = _sealed_evidence(
        proposal, original_source, transformed_source
    )
    return proposal


def _safe_result() -> AnalysisResult:
    proposal = _safe_proposal(ORIGINAL_LOOP, TRANSFORMED_LOOP)
    return AnalysisResult(
        file_path="test.py",
        original_source=ORIGINAL_LOOP,
        transformed_source=TRANSFORMED_LOOP,
        proposals=[proposal],
    )


class TestGenerateUnifiedDiff:
    def test_diff_on_evidence_bound_change(self):
        diff = PreviewGenerator().generate_unified_diff(_safe_result())
        assert "--- a/test.py" in diff
        assert "+++ b/test.py" in diff
        assert "-result = []" in diff
        assert "-for x in items:" in diff
        assert "+result = [x * 2 for x in items]" in diff

    def test_diff_returns_empty_on_unchanged(self):
        source = "x = 1\ny = 2"
        result = make_test_transformer().transform_source(source, "test.py")
        assert PreviewGenerator().generate_unified_diff(result) == ""

    def test_diff_returns_empty_on_quarantined_proposal(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        result = make_test_transformer().transform_source(source, "test.py")
        assert PreviewGenerator().generate_unified_diff(result) == ""

    def test_diff_returns_empty_no_proposals(self):
        source = "x = 1"
        result = AnalysisResult(
            file_path="test.py",
            original_source=source,
            transformed_source=source,
            proposals=[],
        )
        assert PreviewGenerator().generate_unified_diff(result) == ""


class TestFormatProposalPreview:
    def setup_method(self):
        self.preview = PreviewGenerator()

    def test_safe_verified_proposal(self):
        proposal = _safe_proposal(ORIGINAL_LOOP, TRANSFORMED_LOOP)
        output = self.preview.format_proposal_preview(proposal)
        assert "SAFE & VERIFIED" in output
        assert "Line 1 [loop_to_comprehension]" in output
        assert "- Original:" in output
        assert "+ Transformed:" in output
        assert "result = []" in output
        assert "result = [x * 2 for x in items]" in output
        assert "Verified: static checks passed" in output

    def test_safe_verified_proposal_with_color(self):
        proposal = _safe_proposal(ORIGINAL_LOOP, TRANSFORMED_LOOP)
        output = self.preview.format_proposal_preview(proposal, color=True)
        assert "\033[32m" in output
        assert "\033[31m" in output
        assert "\033[0m" in output

    def test_quarantined_proposal_is_not_safe_and_verified(self):
        source = ORIGINAL_LOOP
        result = make_test_transformer().transform_source(source)
        output = self.preview.format_proposal_preview(result.proposals[0])
        assert "SAFE & VERIFIED" not in output
        assert "DISABLED (POLICY)" in output
        assert "quarantined" in output.lower()

    def test_blocked_unsafe_proposal(self):
        proposal = OptimizationProposal(
            rule_id=RuleID.LOOP_TO_COMP,
            description="Optimize loop_to_comprehension",
            lineno=1,
            original_code="result = []\nfor x in items:\n    result.append(x)\nprint(x)",
            transformed_code="result = []\nfor x in items:\n    result.append(x)\nprint(x)",
            is_safe=False,
            verified=False,
            verification_notes="Blocked by SafetyAnalyzer",
            hazards=[
                SafetyHazard(
                    hazard_type="SCOPE_LEAK",
                    description="Loop variable 'x' is used after the loop",
                    lineno=1,
                )
            ],
        )
        output = self.preview.format_proposal_preview(proposal)
        assert "BLOCKED (UNSAFE)" in output
        assert "Original:" in output
        assert "Hazards:" in output
        assert "SCOPE_LEAK" in output
        assert "Loop variable 'x' is used after the loop" in output
        assert "(line 1)" in output

    def test_blocked_unsafe_proposal_with_color(self):
        proposal = OptimizationProposal(
            rule_id=RuleID.LOOP_TO_COMP,
            description="Optimize loop_to_comprehension",
            lineno=1,
            original_code="result = []\nfor x in items:\n    result.append(x)",
            transformed_code="result = []\nfor x in items:\n    result.append(x)",
            is_safe=False,
            verified=False,
            hazards=[SafetyHazard("SCOPE_LEAK", "Loop variable leaks", 1)],
        )
        output = self.preview.format_proposal_preview(proposal, color=True)
        assert "\033[31m" in output
        assert "\033[0m" in output

    def test_rolled_back_unverified_proposal(self):
        proposal = OptimizationProposal(
            rule_id=RuleID.LOOP_TO_COMP,
            description="Optimize loop_to_comprehension",
            lineno=1,
            original_code=ORIGINAL_LOOP,
            transformed_code=ORIGINAL_LOOP,
            is_safe=True,
            verified=False,
            verification_notes="Verification failed: some reason",
        )
        output = self.preview.format_proposal_preview(proposal)
        assert "ROLLED BACK (UNVERIFIED)" in output
        assert "Rollback Reason: Verification failed: some reason" in output

    def test_rolled_back_unverified_proposal_with_color(self):
        proposal = OptimizationProposal(
            rule_id=RuleID.LOOP_TO_COMP,
            description="Optimize loop_to_comprehension",
            lineno=1,
            original_code=ORIGINAL_LOOP,
            transformed_code=ORIGINAL_LOOP,
            is_safe=True,
            verified=False,
            verification_notes="Verification failed",
        )
        output = self.preview.format_proposal_preview(proposal, color=True)
        assert "\033[33m" in output
        assert "\033[0m" in output


class TestFormatAnalysisReport:
    def setup_method(self):
        self.preview = PreviewGenerator()

    def test_report_with_safe_verified(self):
        report = self.preview.format_analysis_report(_safe_result())
        assert "File: test.py" in report
        assert "Total candidates: 1" in report
        assert "Safe & Verified: 1" in report
        assert "Safe & Verified Proposals" in report
        assert "Unified Diff" in report
        assert "--- a/test.py" in report

    def test_report_show_diff_false(self):
        report = self.preview.format_analysis_report(_safe_result(), show_diff=False)
        assert "Unified Diff" not in report
        assert "--- a/test.py" not in report

    def test_report_show_blocked_false(self):
        source = "result = []\nfor x in items:\n    result.append(x)\nprint(x)"
        result = make_test_transformer().transform_source(source, "test.py")
        report = self.preview.format_analysis_report(result, show_blocked=False)
        assert "Blocked / Unverified Proposals" not in report

    def test_report_quarantined_candidate(self):
        report = self.preview.format_analysis_report(
            make_test_transformer().transform_source(ORIGINAL_LOOP, "test.py")
        )
        assert "Safe & Verified: 0" in report
        assert "Blocked/Unverified: 1" in report
        assert "Blocked / Unverified Proposals" in report
        assert "DISABLED (POLICY)" in report

    def test_report_zero_candidates(self):
        source = "x = 1\ny = 2"
        result = AnalysisResult(
            file_path="test.py",
            original_source=source,
            transformed_source=source,
            proposals=[],
        )
        report = self.preview.format_analysis_report(result)
        assert "File: test.py" in report
        assert "Total candidates: 0" in report
        assert "Safe & Verified: 0" in report
        assert "No changes proposed" in report

    def test_report_no_changes_message(self):
        source = "result = []\nfor x in items:\n    result.append(x)\nprint(x)"
        result = make_test_transformer().transform_source(source, "test.py")
        report = self.preview.format_analysis_report(result)
        assert "No changes proposed (original behavior and source preserved)" in report


class TestFormatJsonReport:
    def setup_method(self):
        self.preview = PreviewGenerator()

    def test_json_report_structure(self):
        data = json.loads(self.preview.format_json_report(_safe_result()))
        assert data["file_path"] == "test.py"
        assert data["has_changes"] is True
        assert data["summary"]["total_candidates"] == 1
        assert data["summary"]["safe_verified_count"] == 1
        assert data["summary"]["blocked_count"] == 0
        assert len(data["proposals"]) == 1
        assert "unified_diff" in data

    def test_json_report_proposal_fields(self):
        data = json.loads(self.preview.format_json_report(_safe_result()))
        prop = data["proposals"][0]
        assert prop["rule_id"] == "loop_to_comprehension"
        assert "description" in prop
        assert prop["lineno"] == 1
        assert "original_code" in prop
        assert "transformed_code" in prop
        assert prop["is_safe"] is True
        assert prop["verified"] is True
        assert "verification_notes" in prop
        assert prop["hazards"] == []
        assert prop["applicable"] is True

    def test_json_report_hazards_serialization(self):
        proposal = OptimizationProposal(
            rule_id=RuleID.LOOP_TO_COMP,
            description="Optimize loop",
            lineno=1,
            original_code="code",
            transformed_code="code",
            is_safe=False,
            verified=False,
            hazards=[
                SafetyHazard("SCOPE_LEAK", "Variable leaks", 5),
                SafetyHazard("SIDE_EFFECT_HAZARD", "Mutation", 3),
            ],
        )
        result = AnalysisResult(
            file_path="test.py",
            original_source="code",
            transformed_source="code",
            proposals=[proposal],
        )
        data = json.loads(self.preview.format_json_report(result))
        hazards = data["proposals"][0]["hazards"]
        assert len(hazards) == 2
        assert hazards[0]["hazard_type"] == "SCOPE_LEAK"
        assert hazards[0]["description"] == "Variable leaks"
        assert hazards[0]["lineno"] == 5
        assert hazards[1]["hazard_type"] == "SIDE_EFFECT_HAZARD"

    def test_json_report_no_candidates(self):
        source = "x = 1"
        result = AnalysisResult(
            file_path="test.py",
            original_source=source,
            transformed_source=source,
            proposals=[],
        )
        data = json.loads(self.preview.format_json_report(result))
        assert data["file_path"] == "test.py"
        assert data["has_changes"] is False
        assert data["summary"]["total_candidates"] == 0
        assert data["proposals"] == []
        assert data["unified_diff"] == ""

    def test_json_report_unified_diff_inclusion(self):
        data = json.loads(self.preview.format_json_report(_safe_result()))
        assert "--- a/test.py" in data["unified_diff"]
        assert "+++ b/test.py" in data["unified_diff"]

    def test_json_report_quarantined_proposal_is_not_verified(self):
        result = make_test_transformer().transform_source(ORIGINAL_LOOP, "test.py")
        data = json.loads(self.preview.format_json_report(result))
        prop = data["proposals"][0]
        assert data["has_changes"] is False
        assert prop["verified"] is False
        assert prop["applicable"] is False
        assert prop["policy_status"] == "rule_quarantined"


class TestEndToEndIntegration:
    def test_public_pipeline_reports_blocked(self):
        source = ORIGINAL_LOOP
        result = make_test_transformer().transform_source(source, "test.py")
        report = PreviewGenerator().format_analysis_report(result)
        assert "Safe & Verified: 0" in report
        assert "Blocked/Unverified: 1" in report
        assert "No changes proposed" in report
        assert "--- a/test.py" not in report

    def test_json_then_validate(self):
        result = make_test_transformer().transform_source(ORIGINAL_LOOP, "test.py")
        data = json.loads(PreviewGenerator().format_json_report(result))
        assert isinstance(data["summary"], dict)
        assert isinstance(data["proposals"], list)
        assert isinstance(data["unified_diff"], str)
        assert data["summary"]["total_candidates"] == len(data["proposals"])
        assert data["summary"]["safe_verified_count"] == sum(
            1 for p in data["proposals"] if p["applicable"]
        )

    def test_preview_all_three_rules_blocked(self):
        source = (
            "result = []\nfor x in items:\n    result.append(x * 2)\n"
            "if key in d:\n    val = d[key]\nelse:\n    val = 0\n"
            "if z in [1, 2, 3]:\n    pass"
        )
        result = make_test_transformer().transform_source(source, "test.py")
        report = PreviewGenerator().format_analysis_report(result)
        assert "loop_to_comprehension" in report
        assert "dict_get_default" in report
        assert "list_to_set_in" in report
        assert "Safe & Verified: 0" in report

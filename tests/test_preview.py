"""Tests for kimiko.preview module."""

import json
import pytest
from kimiko.preview import PreviewGenerator
from kimiko.models import (
    AnalysisResult,
    OptimizationProposal,
    RuleID,
    SafetyHazard,
)
from kimiko.transformer import CodeTransformer


class TestGenerateUnifiedDiff:
    """Tests for generate_unified_diff()."""

    def test_diff_on_transformed_code(self):
        """Test unified diff is generated for transformed code."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source, "test.py")

        preview = PreviewGenerator()
        diff = preview.generate_unified_diff(result)

        assert "--- a/test.py" in diff
        assert "+++ b/test.py" in diff
        assert "-result = []" in diff
        assert "-for x in items:" in diff
        assert "+result = [x * 2 for x in items]" in diff

    def test_diff_returns_empty_on_unchanged(self):
        """Test unified diff returns empty string when no changes."""
        source = "x = 1\ny = 2"
        transformer = CodeTransformer()
        result = transformer.transform_source(source, "test.py")

        preview = PreviewGenerator()
        diff = preview.generate_unified_diff(result)

        assert diff == ""

    def test_diff_returns_empty_on_unsafe(self):
        """Test unified diff returns empty string when only unsafe proposals."""
        source = "result = []\nfor x in items:\n    result.append(x)\nprint(x)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source, "test.py")

        preview = PreviewGenerator()
        diff = preview.generate_unified_diff(result)

        assert diff == ""

    def test_diff_returns_empty_no_proposals(self):
        """Test unified diff returns empty string when no proposals."""
        source = "x = 1"
        result = AnalysisResult(
            file_path="test.py",
            original_source=source,
            transformed_source=source,
            proposals=[],
        )

        preview = PreviewGenerator()
        diff = preview.generate_unified_diff(result)

        assert diff == ""


class TestFormatProposalPreview:
    """Tests for format_proposal_preview()."""

    def setup_method(self):
        self.preview = PreviewGenerator()

    def test_safe_verified_proposal(self):
        """Test formatting safe & verified proposal."""
        proposal = OptimizationProposal(
            rule_id=RuleID.LOOP_TO_COMP,
            description="Optimize loop_to_comprehension",
            lineno=1,
            original_code="result = []\nfor x in items:\n    result.append(x * 2)",
            transformed_code="result = [x * 2 for x in items]",
            is_safe=True,
            verified=True,
            verification_notes="Verified: all checks passed",
        )

        output = self.preview.format_proposal_preview(proposal)

        assert "SAFE + STATIC CHECKS" in output
        assert "Line 1 [loop_to_comprehension]" in output
        assert "- Original:" in output
        assert "+ Transformed:" in output
        assert "result = []" in output
        assert "result = [x * 2 for x in items]" in output
        assert "Verified: all checks passed" in output

    def test_safe_verified_proposal_with_color(self):
        """Test formatting safe & verified proposal with ANSI colors."""
        proposal = OptimizationProposal(
            rule_id=RuleID.LOOP_TO_COMP,
            description="Optimize loop_to_comprehension",
            lineno=1,
            original_code="result = []\nfor x in items:\n    result.append(x * 2)",
            transformed_code="result = [x * 2 for x in items]",
            is_safe=True,
            verified=True,
            verification_notes="Verified: all checks passed",
        )

        output = self.preview.format_proposal_preview(proposal, color=True)

        assert "\033[32m" in output  # Green for SAFE + STATIC CHECKS
        assert "\033[31m" in output  # Red for - Original
        assert "\033[32m" in output  # Green for + Transformed
        assert "\033[0m" in output  # Reset

    def test_blocked_unsafe_proposal(self):
        """Test formatting blocked unsafe proposal."""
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
        """Test formatting blocked unsafe proposal with ANSI colors."""
        proposal = OptimizationProposal(
            rule_id=RuleID.LOOP_TO_COMP,
            description="Optimize loop_to_comprehension",
            lineno=1,
            original_code="result = []\nfor x in items:\n    result.append(x)",
            transformed_code="result = []\nfor x in items:\n    result.append(x)",
            is_safe=False,
            verified=False,
            hazards=[
                SafetyHazard("SCOPE_LEAK", "Loop variable leaks", 1),
            ],
        )

        output = self.preview.format_proposal_preview(proposal, color=True)

        assert "\033[31m" in output  # Red for BLOCKED
        assert "\033[0m" in output  # Reset

    def test_rolled_back_unverified_proposal(self):
        """Test formatting rolled back unverified proposal."""
        proposal = OptimizationProposal(
            rule_id=RuleID.LOOP_TO_COMP,
            description="Optimize loop_to_comprehension",
            lineno=1,
            original_code="result = []\nfor x in items:\n    result.append(x * 2)",
            transformed_code="result = []\nfor x in items:\n    result.append(x * 2)",
            is_safe=True,
            verified=False,
            verification_notes="Verification failed: some reason",
        )

        output = self.preview.format_proposal_preview(proposal)

        assert "ROLLED BACK (STATIC CHECK FAILED)" in output
        assert "Rollback Reason: Verification failed: some reason" in output

    def test_rolled_back_unverified_proposal_with_color(self):
        """Test formatting rolled back unverified proposal with ANSI colors."""
        proposal = OptimizationProposal(
            rule_id=RuleID.LOOP_TO_COMP,
            description="Optimize loop_to_comprehension",
            lineno=1,
            original_code="result = []\nfor x in items:\n    result.append(x * 2)",
            transformed_code="result = []\nfor x in items:\n    result.append(x * 2)",
            is_safe=True,
            verified=False,
            verification_notes="Verification failed",
        )

        output = self.preview.format_proposal_preview(proposal, color=True)

        assert "\033[33m" in output  # Yellow for ROLLED BACK
        assert "\033[0m" in output  # Reset


class TestFormatAnalysisReport:
    """Tests for format_analysis_report()."""

    def setup_method(self):
        self.preview = PreviewGenerator()

    def test_report_with_safe_verified(self):
        """Test report with safe & verified proposals."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source, "test.py")

        report = self.preview.format_analysis_report(result)

        assert "File: test.py" in report
        assert "Total candidates: 1" in report
        assert "Safe + Static Checks: 1" in report
        assert "Safe + Static-Check Proposals" in report
        assert "Unified Diff" in report
        assert "--- a/test.py" in report

    def test_report_show_diff_false(self):
        """Test report with show_diff=False omits diff section."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source, "test.py")

        report = self.preview.format_analysis_report(result, show_diff=False)

        assert "Unified Diff" not in report
        assert "--- a/test.py" not in report

    def test_report_show_blocked_false(self):
        """Test report with show_blocked=False omits blocked section."""
        source = "result = []\nfor x in items:\n    result.append(x)\nprint(x)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source, "test.py")

        report = self.preview.format_analysis_report(result, show_blocked=False)

        assert "Blocked / Not Statically Verified Proposals" not in report

    def test_report_mixed_safe_and_unsafe(self):
        """Test report with both safe and unsafe proposals."""
        source = (
            "result = []\nfor x in items:\n    result.append(x * 2)\n"
            "result2 = []\nfor y in items:\n    result2.append(y)\nprint(y)"
        )
        transformer = CodeTransformer()
        result = transformer.transform_source(source, "test.py")

        report = self.preview.format_analysis_report(result)

        assert "Safe + Static Checks: 1" in report
        assert "Blocked/Not Statically Verified: 1" in report
        assert "Safe + Static-Check Proposals" in report
        assert "Blocked / Not Statically Verified Proposals" in report

    def test_report_zero_candidates(self):
        """Test report with zero candidates."""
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
        assert "Safe + Static Checks: 0" in report
        assert "No changes proposed" in report

    def test_report_no_changes_message(self):
        """Test 'No changes proposed' message when no safe changes."""
        source = "result = []\nfor x in items:\n    result.append(x)\nprint(x)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source, "test.py")

        report = self.preview.format_analysis_report(result)

        assert "No changes proposed (original behavior and source preserved)" in report


class TestFormatJsonReport:
    """Tests for format_json_report()."""

    def setup_method(self):
        self.preview = PreviewGenerator()

    def test_json_report_structure(self):
        """Test JSON report has correct structure."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source, "test.py")

        json_str = self.preview.format_json_report(result)
        data = json.loads(json_str)

        assert data["file_path"] == "test.py"
        assert data["verification_scope"] == "static-structural-only"
        assert data["has_changes"] is True
        assert data["summary"]["total_candidates"] == 1
        assert data["summary"]["safe_verified_count"] == 1
        assert data["summary"]["blocked_count"] == 0
        assert len(data["proposals"]) == 1
        assert "unified_diff" in data

    def test_json_report_proposal_fields(self):
        """Test JSON proposal contains all required fields."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source, "test.py")

        json_str = self.preview.format_json_report(result)
        data = json.loads(json_str)

        prop = data["proposals"][0]
        assert prop["rule_id"] == "loop_to_comprehension"
        assert "description" in prop
        assert prop["lineno"] == 1
        assert "original_code" in prop
        assert "transformed_code" in prop
        assert prop["is_safe"] is True
        assert prop["verified"] is True
        assert prop["verification_scope"] == "static-structural-only"
        assert "runtime equivalence was not evaluated" in prop["verification_notes"]
        assert prop["hazards"] == []

    def test_json_report_hazards_serialization(self):
        """Test JSON serializes hazards correctly."""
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

        json_str = self.preview.format_json_report(result)
        data = json.loads(json_str)

        hazards = data["proposals"][0]["hazards"]
        assert len(hazards) == 2
        assert hazards[0]["hazard_type"] == "SCOPE_LEAK"
        assert hazards[0]["description"] == "Variable leaks"
        assert hazards[0]["lineno"] == 5
        assert hazards[1]["hazard_type"] == "SIDE_EFFECT_HAZARD"

    def test_json_report_no_candidates(self):
        """Test JSON report with no candidates."""
        source = "x = 1"
        result = AnalysisResult(
            file_path="test.py",
            original_source=source,
            transformed_source=source,
            proposals=[],
        )

        json_str = self.preview.format_json_report(result)
        data = json.loads(json_str)

        assert data["file_path"] == "test.py"
        assert data["has_changes"] is False
        assert data["summary"]["total_candidates"] == 0
        assert data["proposals"] == []
        assert data["unified_diff"] == ""

    def test_json_report_unified_diff_inclusion(self):
        """Test JSON report includes unified diff."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source, "test.py")

        json_str = self.preview.format_json_report(result)
        data = json.loads(json_str)

        assert "unified_diff" in data
        assert "--- a/test.py" in data["unified_diff"]
        assert "+++ b/test.py" in data["unified_diff"]


class TestEndToEndIntegration:
    """End-to-end integration tests."""

    def test_transform_then_preview(self):
        """Test full pipeline: transform then preview."""
        source = (
            "result = []\nfor x in items:\n    result.append(x * 2)\n"
            "result2 = []\nfor y in items:\n    result2.append(y)\nprint(y)"
        )
        transformer = CodeTransformer()
        result = transformer.transform_source(source, "test.py")

        preview = PreviewGenerator()
        report = preview.format_analysis_report(result)

        # Should have one safe, one unsafe
        assert "Safe + Static Checks: 1" in report
        assert "Blocked/Not Statically Verified: 1" in report
        assert "Unified Diff" in report
        assert "--- a/test.py" in report

    def test_json_then_validate(self):
        """Test JSON report can be parsed and validated."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source, "test.py")

        preview = PreviewGenerator()
        json_str = preview.format_json_report(result)
        data = json.loads(json_str)

        # Validate structure
        assert isinstance(data["summary"], dict)
        assert isinstance(data["proposals"], list)
        assert isinstance(data["unified_diff"], str)

        # Verify counts match
        assert data["summary"]["total_candidates"] == len(data["proposals"])
        assert data["summary"]["safe_verified_count"] == sum(
            1 for p in data["proposals"] if p["is_safe"] and p["verified"]
        )

    def test_preview_all_three_rules(self):
        """Test preview with all three rule types."""
        source = (
            "result = []\nfor x in items:\n    result.append(x * 2)\n"
            "d = {'a': 1}\n"
            "key = 'a'\n"
            "if key in d:\n    val = d[key]\nelse:\n    val = 0\n"
            "if 3 in [1, 2, 3]:\n    pass"
        )
        transformer = CodeTransformer()
        result = transformer.transform_source(source, "test.py")

        preview = PreviewGenerator()
        report = preview.format_analysis_report(result)

        assert "loop_to_comprehension" in report
        assert "dict_get_default" in report
        assert "list_to_set_in" in report
        assert "Safe + Static Checks: 3" in report
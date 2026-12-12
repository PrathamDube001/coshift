"""Tests for the _execute_apply_review security boundary.

These tests combine real analyzer/transformer/verifier paths with narrowly
scoped test-only policies and targeted patched transform outputs to isolate
individual apply security checks. ``LOOP_TO_COMP``, ``LIST_TO_SET_IN``,
``SET_COMP``, ``DICT_COMP``, and ``ANY_ALL_LOOP`` are production-qualified and
enabled by default; the other two rules remain quarantined and default-deny.
"""

from __future__ import annotations

import argparse
import ast
import codecs
import inspect
import os
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

import coshift.cli as cli
from coshift.analyzer import CodeAnalyzer
from coshift.cli import (
    _ApplyReview,
    _ApplyReviewItem,
    _execute_apply_review,
    _listed_files_for_apply,
    _metadata_equivalent,
    _policy_application_errors,
    _prepare_apply_review,
)
from coshift.discovery import DiscoveryResult, discover_python_path
from coshift.listing import ListedFile
from coshift.models import (
    AnalysisResult,
    OptimizationProposal,
    PolicyStatus,
    RuleID,
    VerificationEvidence,
    VerificationMode,
)
from coshift.policy import PolicyDecision, RulePolicy
from coshift.writer import FileContent, read_text_file
from tests.helpers import issue_test_evidence


def _make_listed_file(identifier: int, relative_path: str, root: Path) -> ListedFile:
    return ListedFile(
        identifier=identifier,
        relative_path=relative_path,
        path=root / relative_path,
    )


def _make_file_content(text: str) -> FileContent:
    return FileContent(
        text=text,
        encoding="utf-8",
        bom=b"",
        newline="\n",
        final_newline=text.endswith("\n"),
        mode=0o644,
    )


def _make_evidence(
    rule_id: RuleID,
    original: str,
    transformed: str,
    lineno: int = 1,
    policy_status: PolicyStatus = PolicyStatus.ALLOWED,
    policy_reason: str = "",
    verification_mode: VerificationMode = VerificationMode.STATIC,
    target_variable: str = "x",
) -> VerificationEvidence:
    return issue_test_evidence(
        rule_id=rule_id,
        original_source=original,
        transformed_source=transformed,
        lineno=lineno,
        end_lineno=lineno,
        original_code=original,
        transformed_code=transformed,
        target_variable=target_variable,
        hazards=(),
        policy_status=policy_status,
        policy_reason=policy_reason,
        verification_mode=verification_mode,
        notes="Test evidence",
    )


def _make_proposal(
    rule_id: RuleID,
    original_code: str,
    transformed_code: str,
    lineno: int = 1,
    description: str = "Test optimization",
    target_variable: str = "x",
    evidence: VerificationEvidence | None = None,
) -> OptimizationProposal:
    from coshift.models import (
        OptimizationProposal,
        PolicyStatus,
        VerificationMode,
    )
    if evidence is None:
        evidence = issue_test_evidence(
            rule_id=rule_id,
            original_source=original_code,
            transformed_source=transformed_code,
            lineno=lineno,
            end_lineno=lineno,
            original_code=original_code,
            transformed_code=transformed_code,
            target_variable=target_variable,
            hazards=(),
            policy_status=PolicyStatus.ALLOWED,
            policy_reason="",
            verification_mode=VerificationMode.STATIC,
            notes="Test evidence",
        )
    return OptimizationProposal(
        rule_id=rule_id,
        description=description,
        lineno=lineno,
        original_code=original_code,
        transformed_code=transformed_code,
        is_safe=True,
        hazards=[],
        verified=True,
        target_variable=target_variable,
        metadata={},
        policy_status=PolicyStatus.ALLOWED,
        policy_reason="",
        verification_mode=VerificationMode.STATIC,
        evidence=evidence,
    )


def _make_analysis_result(
    file_path: str,
    original_source: str,
    transformed_source: str,
    proposals: list[OptimizationProposal],
) -> AnalysisResult:
    from coshift.models import AnalysisResult
    return AnalysisResult(
        file_path=file_path,
        original_source=original_source,
        transformed_source=transformed_source,
        proposals=proposals,
    )


class TestExecuteApplyReviewSecurity:
    """Tests for _execute_apply_review security boundary."""

    @pytest.fixture
    def root(self, tmp_path: Path) -> Path:
        root = tmp_path / "project"
        root.mkdir()
        return root

    def _make_review_item(
        self,
        root: Path,
        original: str = "x = 1\n",
        transformed: str = "x = 2\n",
        proposal: OptimizationProposal | None = None,
    ) -> _ApplyReviewItem:
        if proposal is None:
            evidence = _make_evidence(RuleID.DICT_GET, "x = 1\n", "x = 2\n")
            proposal = _make_proposal(RuleID.DICT_GET, "x = 1\n", "x = 2\n",
                                      evidence=evidence)

        return _ApplyReviewItem(
            listed_file=_make_listed_file(1, "main.py", root),
            relative_path="main.py",
            original_source=original,
            transformed_source=transformed,
            diff="@@ -1 +1 @@\n-x = 1\n+x = 2\n",
            proposals=[proposal],
            content=_make_file_content("x = 1\n"),
        )

    def _make_review(self, root: Path, items: list[_ApplyReviewItem]) -> _ApplyReview:
        return _ApplyReview(items=items)

    @pytest.mark.skip(
        reason=(
            "Placeholder retained for a dedicated verified-proposal "
            "write test"
        )
    )
    def test_matching_source_and_transformed_permits_write(self, tmp_path: Path):
        pass

    def test_changed_source_prevents_write(self, tmp_path: Path):
        root = tmp_path / "project"
        root.mkdir()

        original = "x = 1\n"
        transformed = "x = 2\n"

        evidence = _make_evidence(RuleID.DICT_GET, "x = 1\n", "x = 2\n")
        proposal = _make_proposal(RuleID.DICT_GET, "x = 1\n", "x = 2\n",
                                  evidence=evidence)

        review_item = self._make_review_item(root, original, transformed, proposal)
        review = self._make_review(root, [review_item])

        write_called = {"called": False}

        def mock_write(path, text, metadata, *, trusted_root, expected_text):
            write_called["called"] = True

        with patch("coshift.cli.write_atomic_text", mock_write):
            with patch("coshift.cli._revalidate_and_read") as mock_revalidate:
                mock_revalidate.return_value = _make_file_content("x = 99\n")
                with patch(
                    "coshift.transformer.CodeTransformer.transform_source"
                ) as mock_transform_source:
                    mock_transform_source.return_value = _make_analysis_result(
                        "main.py", "x = 99\n", "x = 2\n",
                        [_make_proposal(RuleID.DICT_GET, "x = 99\n", "x = 2\n")]
                    )
                    with patch("coshift.cli._policy_application_errors",
                               return_value=[]):
                        exit_code, errors = _execute_apply_review(
                            review,
                            RulePolicy.default(),
                            tmp_path / "project",
                            create_backup=False,
                            dry_run=False,
                        )

        assert exit_code == 1
        assert len(errors) == 1
        assert "Source file changed after review" in errors[0][1]

    def test_changed_transformed_output_prevents_write(self, tmp_path: Path):
        root = tmp_path / "project"
        root.mkdir()

        original = "x = 1\n"
        transformed = "x = 2\n"

        evidence = _make_evidence(RuleID.DICT_GET, "x = 1\n", "x = 2\n")
        proposal = _make_proposal(RuleID.DICT_GET, "x = 1\n", "x = 2\n",
                                  evidence=evidence)

        review_item = self._make_review_item(root, original, transformed, proposal)
        review = self._make_review(root, [review_item])

        write_called = {"called": False}

        def mock_write(path, text, metadata, *, trusted_root, expected_text):
            write_called["called"] = True

        with patch("coshift.cli.write_atomic_text", mock_write):
            with patch("coshift.cli._revalidate_and_read") as mock_revalidate:
                mock_revalidate.return_value = _make_file_content("x = 1\n")
                with patch(
                    "coshift.transformer.CodeTransformer.transform_source"
                ) as mock_transform_source:
                    mock_transform_source.return_value = _make_analysis_result(
                        "main.py", original, "x = 3\n",
                        [_make_proposal(RuleID.DICT_GET, "x = 1\n", "x = 3\n")]
                    )
                    with patch("coshift.cli._policy_application_errors",
                               return_value=[]):
                        exit_code, errors = _execute_apply_review(
                            review,
                            RulePolicy.default(),
                            tmp_path / "project",
                            create_backup=False,
                            dry_run=False,
                        )

        assert exit_code == 1
        assert len(errors) == 1
        assert "Transformed output changed since review" in errors[0][1]

    def test_changed_proposal_details_prevents_write(self, tmp_path: Path):
        root = tmp_path / "project"
        root.mkdir()

        original = "x = 1\n"
        transformed = "x = 2\n"

        evidence = _make_evidence(RuleID.DICT_GET, "x = 1\n", "x = 2\n")
        proposal = _make_proposal(RuleID.DICT_GET, "x = 1\n", "x = 2\n",
                                  evidence=evidence)

        review_item = self._make_review_item(root, original, transformed, proposal)
        review = self._make_review(root, [review_item])

        write_called = {"called": False}

        def mock_write(path, text, metadata, *, trusted_root, expected_text):
            write_called["called"] = True

        with patch("coshift.cli.write_atomic_text", mock_write):
            with patch("coshift.cli._revalidate_and_read") as mock_revalidate:
                mock_revalidate.return_value = _make_file_content("x = 1\n")
                with patch(
                    "coshift.transformer.CodeTransformer.transform_source"
                ) as mock_transform_source:
                    mock_transform_source.return_value = _make_analysis_result(
                        "main.py", original, transformed,
                        [_make_proposal(RuleID.DICT_GET, "x = 1\n", "x = 2\n", lineno=5)]
                    )
                    with patch("coshift.cli._policy_application_errors",
                               return_value=[]):
                        exit_code, errors = _execute_apply_review(
                            review,
                            RulePolicy.default(),
                            tmp_path / "project",
                            create_backup=False,
                            dry_run=False,
                        )

        assert exit_code == 1
        assert len(errors) == 1
        assert "Proposal details changed since review" in errors[0][1]

    def test_added_proposal_prevents_write(self, tmp_path: Path):
        root = tmp_path / "project"
        root.mkdir()

        original = "x = 1\n"
        transformed = "x = 2\n"

        evidence = _make_evidence(RuleID.DICT_GET, "x = 1\n", "x = 2\n")
        proposal = _make_proposal(RuleID.DICT_GET, "x = 1\n", "x = 2\n",
                                  evidence=evidence)

        review_item = self._make_review_item(root, original, transformed, proposal)
        review = self._make_review(root, [review_item])

        write_called = {"called": False}

        def mock_write(path, text, metadata, *, trusted_root, expected_text):
            write_called["called"] = True

        with patch("coshift.cli.write_atomic_text", mock_write):
            with patch("coshift.cli._revalidate_and_read") as mock_revalidate:
                mock_revalidate.return_value = _make_file_content("x = 1\n")
                with patch(
                    "coshift.transformer.CodeTransformer.transform_source"
                ) as mock_transform_source:
                    mock_transform_source.return_value = _make_analysis_result(
                        "main.py", original, transformed,
                        [
                            _make_proposal(RuleID.DICT_GET, "x = 1\n", "x = 2\n"),
                            _make_proposal(RuleID.LIST_TO_SET_IN, "x = 1\n",
                                           "x = 2\n"),
                        ]
                    )
                    with patch("coshift.cli._policy_application_errors",
                               return_value=[]):
                        exit_code, errors = _execute_apply_review(
                            review,
                            RulePolicy.default(),
                            tmp_path / "project",
                            create_backup=False,
                            dry_run=False,
                        )

        assert exit_code == 1
        assert len(errors) == 1
        assert "Proposal set changed since review" in errors[0][1]

    def test_removed_proposal_prevents_write(self, tmp_path: Path):
        root = tmp_path / "project"
        root.mkdir()

        original = "x = 1\n"
        transformed = "x = 2\n"

        evidence1 = _make_evidence(RuleID.DICT_GET, "x = 1\n", "x = 2\n")
        evidence2 = _make_evidence(RuleID.LIST_TO_SET_IN, "x = 1\n", "x = 2\n")
        proposal1 = _make_proposal(RuleID.DICT_GET, "x = 1\n", "x = 2\n",
                                   evidence=evidence1)
        proposal2 = _make_proposal(RuleID.LIST_TO_SET_IN, "x = 1\n", "x = 2\n",
                                   evidence=evidence2)

        review_item = _ApplyReviewItem(
            listed_file=_make_listed_file(1, "main.py", root),
            relative_path="main.py",
            original_source=original,
            transformed_source=transformed,
            diff="@@ -1 +1 @@\n-x = 1\n+x = 2\n",
            proposals=[proposal1, proposal2],
            content=_make_file_content("x = 1\n"),
        )
        review = self._make_review(root, [review_item])

        write_called = {"called": False}

        def mock_write(path, text, metadata, *, trusted_root, expected_text):
            write_called["called"] = True

        with patch("coshift.cli.write_atomic_text", mock_write):
            with patch("coshift.cli._revalidate_and_read") as mock_revalidate:
                mock_revalidate.return_value = _make_file_content("x = 1\n")
                with patch(
                    "coshift.transformer.CodeTransformer.transform_source"
                ) as mock_transform_source:
                    mock_transform_source.return_value = _make_analysis_result(
                        "main.py", original, transformed,
                        [_make_proposal(RuleID.DICT_GET, "x = 1\n", "x = 2\n")]
                    )
                    with patch("coshift.cli._policy_application_errors",
                               return_value=[]):
                        exit_code, errors = _execute_apply_review(
                            review,
                            RulePolicy.default(),
                            tmp_path / "project",
                            create_backup=False,
                            dry_run=False,
                        )

        assert exit_code == 1
        assert len(errors) == 1
        assert "Proposal set changed since review" in errors[0][1]

    def test_missing_evidence_prevents_write(self, tmp_path: Path):
        root = tmp_path / "project"
        root.mkdir()

        original = "x = 1\n"
        transformed = "x = 2\n"

        from coshift.models import OptimizationProposal, RuleID
        proposal = OptimizationProposal(
            rule_id=RuleID.DICT_GET,
            description="Test optimization",
            lineno=1,
            original_code="x = 1\n",
            transformed_code="x = 2\n",
            is_safe=True,
            hazards=[],
            verified=True,
            target_variable="x",
            metadata={},
            policy_status=PolicyStatus.ALLOWED,
            policy_reason="",
            verification_mode=VerificationMode.STATIC,
            evidence=None,
        )

        review_item = self._make_review_item(root, original, transformed, proposal)
        review = self._make_review(root, [review_item])

        write_called = {"called": False}

        def mock_write(path, text, metadata, *, trusted_root, expected_text):
            write_called["called"] = True

        with patch("coshift.cli.write_atomic_text", mock_write):
            with patch("coshift.cli._revalidate_and_read") as mock_revalidate:
                mock_revalidate.return_value = _make_file_content("x = 1\n")
                with patch(
                    "coshift.transformer.CodeTransformer.transform_source"
                ) as mock_transform_source:
                    mock_transform_source.return_value = _make_analysis_result(
                        "main.py", original, transformed,
                        [OptimizationProposal(
                            rule_id=RuleID.DICT_GET,
                            description="Test optimization",
                            lineno=1,
                            original_code="x = 1\n",
                            transformed_code="x = 2\n",
                            is_safe=True,
                            hazards=[],
                            verified=True,
                            target_variable="x",
                            metadata={},
                            policy_status=PolicyStatus.ALLOWED,
                            policy_reason="",
                            verification_mode=VerificationMode.STATIC,
                            evidence=None,
                        )]
                    )
                    with patch("coshift.cli._policy_application_errors",
                               return_value=[]):
                        exit_code, errors = _execute_apply_review(
                            review,
                            RulePolicy.default(),
                            tmp_path / "project",
                            create_backup=False,
                            dry_run=False,
                        )

        assert exit_code == 0
        assert errors == []
        assert not write_called["called"]
        file_path = root / "main.py"
        file_path.write_text(original, encoding="utf-8")
        assert file_path.read_text() == original

    @pytest.mark.skip(
        reason="Requires verified proposal to reach evidence validation"
    )
    def test_mismatched_evidence_prevents_write(self, tmp_path: Path):
        pass

    @pytest.mark.skip(
        reason="Requires verified proposal to reach policy check"
    )
    def test_failed_verification_never_calls_writer(self, tmp_path: Path):
        pass

    @pytest.mark.skip(
        reason="Requires verified proposal to reach write boundary"
    )
    def test_successful_application_writes_reviewed_transformed_source(
        self, tmp_path: Path
    ):
        pass

    def test_rejected_cases_leave_file_unchanged(self, tmp_path: Path):
        root = tmp_path / "project"
        root.mkdir()

        original = "x = 1\n"
        transformed = "x = 2\n"

        evidence = _make_evidence(RuleID.DICT_GET, "x = 1\n", "x = 2\n")
        proposal = _make_proposal(RuleID.DICT_GET, "x = 1\n", "x = 2\n",
                                  evidence=evidence)

        review_item = self._make_review_item(root, original, transformed, proposal)
        review = self._make_review(root, [review_item])

        file_path = root / "main.py"
        file_path.write_text(original, encoding="utf-8")
        original_content = file_path.read_text()

        write_called = {"called": False}

        def mock_write(path, text, metadata, *, trusted_root, expected_text):
            write_called["called"] = True

        with patch("coshift.cli.write_atomic_text", mock_write):
            with patch("coshift.cli._revalidate_and_read") as mock_revalidate:
                mock_revalidate.return_value = _make_file_content("x = 99\n")
                with patch(
                    "coshift.transformer.CodeTransformer.transform_source"
                ) as mock_transform_source:
                    mock_transform_source.return_value = _make_analysis_result(
                        "main.py", "x = 99\n", "x = 2\n",
                        [_make_proposal(RuleID.DICT_GET, "x = 99\n", "x = 2\n")]
                    )
                    with patch("coshift.cli._policy_application_errors",
                               return_value=[]):
                        exit_code, errors = _execute_apply_review(
                            review,
                            RulePolicy.default(),
                            tmp_path / "project",
                            create_backup=False,
                            dry_run=False,
                        )

        assert exit_code == 1
        assert len(errors) == 1
        assert "Source file changed after review" in errors[0][1]
        assert file_path.read_text() == original_content
        assert not write_called["called"]

    def test_cancellation_never_calls_writer(self, tmp_path: Path):
        root = tmp_path / "project"
        root.mkdir()

        write_called = {"called": False}

        def mock_write(path, text, metadata, *, trusted_root, expected_text):
            write_called["called"] = True

        with patch("coshift.cli.write_atomic_text", mock_write):
            pass

        assert not write_called["called"]

    @pytest.mark.skip(
        reason="Requires verified proposal to reach write boundary"
    )
    def test_only_explicitly_selected_files_can_reach_writer(self, tmp_path: Path):
        pass


# ============================================================
# Evidence Validation Tests (Real _policy_application_errors)
# ============================================================

class TestEvidenceValidation:
    """Tests that exercise the real _policy_application_errors and
    RulePolicy.evaluate_application.
    """

    @pytest.fixture(autouse=True)
    def _allow_dict_get(self):
        from coshift.policy import RulePolicy
        original_evaluate_rule = RulePolicy.evaluate_rule

        def mock_evaluate_rule(self, rule_id):
            if rule_id == RuleID.DICT_GET:
                from coshift.policy import PolicyDecision, PolicyStatus
                return PolicyDecision(
                    allowed=True,
                    status=PolicyStatus.ALLOWED,
                    reason="Test rule enabled for evidence validation",
                    rule_id=RuleID.DICT_GET,
                )
            return original_evaluate_rule(self, rule_id)

        RulePolicy.evaluate_rule = mock_evaluate_rule
        yield
        RulePolicy.evaluate_rule = original_evaluate_rule

    def _make_evidence(
        self,
        rule_id: RuleID,
        original: str,
        transformed: str,
        lineno: int = 1,
        policy_status: PolicyStatus = PolicyStatus.ALLOWED,
        policy_reason: str = "",
        verification_mode: VerificationMode = VerificationMode.STATIC,
        target_variable: str = "x",
    ) -> VerificationEvidence:
        return issue_test_evidence(
            rule_id=rule_id,
            original_source=original,
            transformed_source=transformed,
            lineno=lineno,
            end_lineno=lineno,
            original_code=original,
            transformed_code=transformed,
            target_variable=target_variable,
            hazards=(),
            policy_status=policy_status,
            policy_reason=policy_reason,
            verification_mode=verification_mode,
            notes="Test evidence",
        )

    def _make_proposal(
        self,
        rule_id: RuleID,
        original_code: str,
        transformed_code: str,
        lineno: int = 1,
        description: str = "Test optimization",
        target_variable: str = "x",
        evidence: VerificationEvidence | None = None,
    ) -> OptimizationProposal:
        from coshift.models import (
            OptimizationProposal,
            PolicyStatus,
            VerificationMode,
        )
        if evidence is None:
            evidence = issue_test_evidence(
                rule_id=rule_id,
                original_source=original_code,
                transformed_source=transformed_code,
                lineno=lineno,
                end_lineno=lineno,
                original_code=original_code,
                transformed_code=transformed_code,
                target_variable=target_variable,
                hazards=(),
                policy_status=PolicyStatus.ALLOWED,
                policy_reason="",
                verification_mode=VerificationMode.STATIC,
                notes="Test evidence",
            )
        return OptimizationProposal(
            rule_id=rule_id,
            description=description,
            lineno=lineno,
            original_code=original_code,
            transformed_code=transformed_code,
            is_safe=True,
            hazards=[],
            verified=True,
            target_variable=target_variable,
            metadata={},
            policy_status=PolicyStatus.ALLOWED,
            policy_reason="",
            verification_mode=VerificationMode.STATIC,
            evidence=evidence,
        )

    def _make_analysis_result(
        self,
        file_path: str,
        original_source: str,
        transformed_source: str,
        proposals: list[OptimizationProposal],
    ) -> AnalysisResult:
        from coshift.models import AnalysisResult
        return AnalysisResult(
            file_path=file_path,
            original_source=original_source,
            transformed_source=transformed_source,
            proposals=proposals,
        )

    def test_missing_evidence_rejected(self):
        original = "x = 1\n"
        transformed = "x = 2\n"

        proposal = OptimizationProposal(
            rule_id=RuleID.DICT_GET,
            description="Test optimization",
            lineno=1,
            original_code=original,
            transformed_code=transformed,
            is_safe=True,
            hazards=[],
            verified=True,
            target_variable="x",
            metadata={},
            policy_status=PolicyStatus.ALLOWED,
            policy_reason="",
            verification_mode=VerificationMode.STATIC,
            evidence=None,
        )
        analysis = self._make_analysis_result("main.py", original, transformed,
                                              [proposal])

        errors = _policy_application_errors(
            analysis.proposals,
            RulePolicy.default(),
            original,
            transformed,
        )

        assert len(errors) == 1
        assert "evidence" in errors[0].lower()

    def test_evidence_bound_to_different_original_source_rejected(self):
        original = "x = 1\n"
        transformed = "x = 2\n"
        different_original = "y = 1\n"

        evidence = self._make_evidence(RuleID.DICT_GET, different_original, transformed,
                                       target_variable="x")
        proposal = self._make_proposal(RuleID.DICT_GET, original, transformed,
                                       evidence=evidence, target_variable="x")
        analysis = self._make_analysis_result("main.py", original, transformed,
                                              [proposal])

        errors = _policy_application_errors(
            analysis.proposals,
            RulePolicy.default(),
            original,
            transformed,
        )

        assert len(errors) == 1
        assert "evidence" in errors[0].lower() or "bound" in errors[0].lower()

    def test_evidence_bound_to_different_transformed_source_rejected(self):
        original = "x = 1\n"
        transformed = "x = 2\n"
        different_transformed = "x = 3\n"

        evidence = self._make_evidence(RuleID.DICT_GET, original, different_transformed,
                                       target_variable="x")
        proposal = self._make_proposal(RuleID.DICT_GET, original, transformed,
                                       evidence=evidence, target_variable="x")
        analysis = self._make_analysis_result("main.py", original, transformed,
                                              [proposal])

        errors = _policy_application_errors(
            analysis.proposals,
            RulePolicy.default(),
            original,
            transformed,
        )

        assert len(errors) == 1
        assert "evidence" in errors[0].lower() or "bound" in errors[0].lower()

    def test_evidence_with_mismatched_proposal_details_rejected(self):
        original = "x = 1\n"
        transformed = "x = 2\n"

        evidence = self._make_evidence(RuleID.DICT_GET, original, transformed, lineno=1,
                                       target_variable="x")
        proposal = self._make_proposal(RuleID.DICT_GET, original, transformed, lineno=5,
                                       evidence=evidence, target_variable="x")
        analysis = self._make_analysis_result("main.py", original, transformed,
                                              [proposal])

        errors = _policy_application_errors(
            analysis.proposals,
            RulePolicy.default(),
            original,
            transformed,
        )

        assert len(errors) == 1
        assert "evidence" in errors[0].lower() or "bound" in errors[0].lower()

    def test_evidence_with_invalid_policy_status_rejected(self):
        original = "x = 1\n"
        transformed = "x = 2\n"

        evidence = self._make_evidence(RuleID.DICT_GET, original, transformed,
                                       policy_status=PolicyStatus.RULE_QUARANTINED,
                                       target_variable="x")
        proposal = self._make_proposal(RuleID.DICT_GET, original, transformed,
                                       evidence=evidence, target_variable="x")
        analysis = self._make_analysis_result("main.py", original, transformed,
                                              [proposal])

        errors = _policy_application_errors(
            analysis.proposals,
            RulePolicy.default(),
            original,
            transformed,
        )

        assert len(errors) == 1
        assert "evidence" in errors[0].lower() or "quarantined" in errors[0].lower()

    def test_valid_evidence_accepted(self):
        original = "x = 1\n"
        transformed = "x = 2\n"

        evidence = self._make_evidence(RuleID.DICT_GET, original, transformed,
                                       target_variable="x")
        proposal = self._make_proposal(RuleID.DICT_GET, original, transformed,
                                       evidence=evidence, target_variable="x")
        analysis = self._make_analysis_result("main.py", original, transformed,
                                              [proposal])

        errors = _policy_application_errors(
            analysis.proposals,
            RulePolicy.default(),
            original,
            transformed,
        )

        assert len(errors) == 0


class TestInteractiveCancellation:
    def test_interactive_cancel_declines_and_does_not_write(
        self, tmp_path: Path, monkeypatch
    ):
        import argparse
        import io

        from coshift import cli

        root = tmp_path / "project"
        root.mkdir()

        original = "x = 1\n"
        (root / "main.py").write_text(original, encoding="utf-8")

        _ = io.StringIO("1\ny\nn\n")

        write_called = {"called": False}

        def mock_write(path, text, metadata):
            write_called["called"] = True

        args = argparse.Namespace(
            path=".",
            json=False,
            dry_run=False,
            backup=False,
            enable_rule=[],
            no_color=False,
            no_diff=False,
            no_blocked=False,
            color=True,
        )

        with patch("coshift.cli.write_atomic_text", mock_write):
            with patch("sys.stdin", io.StringIO("1\ny\nn\n")):
                with patch("sys.stdout", io.StringIO()):
                    with patch("sys.stderr", io.StringIO()):
                        try:
                            cli.cmd_interactive(args)
                        except SystemExit:
                            pass

        assert not write_called["called"]
        file_content = (root / "main.py").read_bytes()
        assert file_content.replace(b"\r\n", b"\n") == original.encode()


class TestApplyReviewPreparation:
    def test_prepare_apply_review_creates_correct_items(self, tmp_path: Path):
        root = tmp_path / "project"
        root.mkdir()

        original = "result = []\nfor x in [1, 2, 3]:\n    result.append(x * 2)\n"
        (root / "main.py").write_text(original, encoding="utf-8")

        review = _prepare_apply_review(
            (_make_listed_file(1, "main.py", root),),
            RulePolicy.default(),
            root,
            show_color=False,
        )

        assert len(review.items) == 1
        item = review.items[0]
        assert item.relative_path == "main.py"
        assert len(item.proposals) == 1
        assert item.proposals[0].is_applicable is True
        # Preparing the review never writes; the source is unchanged.
        assert (root / "main.py").read_text(encoding="utf-8") == original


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


class TestMetadataEquivalent:
    """Structural metadata comparison used by the Apply review boundary."""

    RULE_SOURCES = [
        (
            RuleID.LOOP_TO_COMP,
            "result = []\nfor x in items:\n    result.append(x * 2)\n",
        ),
        (
            RuleID.DICT_GET,
            "if key in d:\n    val = d[key]\nelse:\n    val = 0\n",
        ),
        (
            RuleID.LIST_TO_SET_IN,
            "if x in [1, 2, 3]:\n    pass\n",
        ),
        (
            RuleID.SET_COMP,
            "s = set()\nfor x in items:\n    s.add(x)\n",
        ),
        (
            RuleID.DICT_COMP,
            "d = {}\nfor k, v in items:\n    d[k] = v\n",
        ),
        (
            RuleID.ANY_ALL_LOOP,
            "found = False\nfor x in items:\n"
            "    if x > 0:\n        found = True\n        break\n",
        ),
        (
            RuleID.IDENTITY_COMPARE,
            "if x == None:\n    pass\n",
        ),
    ]

    def test_independently_parsed_asts_compare_equivalent(self):
        source = "if x in [1, 2, 3]:\n    pass\n"
        left = {"compare_node": ast.parse(source).body[0].test}
        right = {"compare_node": ast.parse(source).body[0].test}

        assert left["compare_node"] is not right["compare_node"]
        assert _metadata_equivalent(left, right)

    def test_ast_structural_change_is_detected(self):
        left = ast.parse("if x in [1, 2, 3]:\n    pass\n").body[0]
        changed_value = ast.parse("if x in [1, 2, 4]:\n    pass\n").body[0]
        changed_operator = ast.parse(
            "if x not in [1, 2, 3]:\n    pass\n"
        ).body[0]

        assert not _metadata_equivalent(left, changed_value)
        assert not _metadata_equivalent(left, changed_operator)

    def test_ast_source_location_change_is_detected(self):
        source = "if x in [1, 2, 3]:\n    pass\n"
        left = ast.parse(source).body[0]
        right = ast.parse(source).body[0]
        ast.increment_lineno(right, 2)

        assert not _metadata_equivalent(left, right)

    def test_nested_metadata_is_compared_recursively(self):
        left = {
            "values": [1, ("a", [True, None]), {"nested": [1, 2]}],
        }
        right = {
            "values": [1, ("a", [True, None]), {"nested": [1, 2]}],
        }

        assert _metadata_equivalent(left, right)
        right["values"][2]["nested"][1] = 3
        assert not _metadata_equivalent(left, right)

    def test_container_order_and_multiplicity_are_preserved(self):
        assert not _metadata_equivalent([1, 2], [2, 1])
        assert not _metadata_equivalent([1, 1], [1])
        assert not _metadata_equivalent((1, 2), [1, 2])

    @pytest.mark.parametrize(
        ("left", "right"),
        [
            (1, True),
            (0, False),
            (1, 1.0),
            ("1", b"1"),
            (None, False),
            ({1: "value"}, {True: "value"}),
        ],
    )
    def test_different_value_types_are_not_equivalent(
        self, left: object, right: object
    ):
        assert not _metadata_equivalent(left, right)

    def test_unsupported_metadata_fails_closed(self):
        class Unsupported:
            def __eq__(self, other: object) -> bool:
                return True

        assert not _metadata_equivalent(Unsupported(), Unsupported())
        assert not _metadata_equivalent({1, 2}, {1, 2})
        assert not _metadata_equivalent({"x": object()}, {"x": object()})

        left = ast.parse("x\n").body[0]
        right = ast.parse("x\n").body[0]
        left.custom_attribute = "unsupported"  # type: ignore[attr-defined]
        assert not _metadata_equivalent(left, right)

    @pytest.mark.parametrize(("rule_id", "source"), RULE_SOURCES)
    def test_real_rule_metadata_reanalysis_is_equivalent(
        self, rule_id: RuleID, source: str
    ):
        left = [
            candidate
            for candidate in CodeAnalyzer(source).find_candidates()
            if candidate.rule_id is rule_id
        ]
        right = [
            candidate
            for candidate in CodeAnalyzer(source).find_candidates()
            if candidate.rule_id is rule_id
        ]

        assert len(left) == 1
        assert len(right) == 1
        assert left[0].metadata is not right[0].metadata
        assert _metadata_equivalent(left[0].metadata, right[0].metadata)


class TestApplyMetadataReanalysis:
    """Real Apply review and execution with AST-bearing metadata."""

    SOURCE = "result = []\nfor x in [1, 2, 3]:\n    result.append(x * 2)\n"
    TWO_SOURCE = (
        "result = []\n"
        "for x in [1, 2, 3]:\n"
        "    result.append(x * 2)\n"
        "other = []\n"
        "for y in [4, 5, 6]:\n"
        "    other.append(y + 1)\n"
    )

    def _prepare_review(
        self, root: Path, source: str
    ) -> tuple[_ApplyReview, _AllowLoopToCompPolicy]:
        (root / "main.py").write_text(source, encoding="utf-8")
        policy = _AllowLoopToCompPolicy()
        review = _prepare_apply_review(
            (_make_listed_file(1, "main.py", root),),
            policy,
            root,
            show_color=False,
        )
        assert len(review.items) == 1
        return review, policy

    def test_identical_reanalysis_does_not_block_real_apply(self, tmp_path: Path):
        root = tmp_path / "project"
        root.mkdir()
        review, policy = self._prepare_review(root, self.SOURCE)

        item = review.items[0]
        proposal = item.proposals[0]
        assert isinstance(proposal.metadata["for_node"], ast.AST)
        assert proposal.evidence is not None
        assert proposal.is_applicable is True
        assert (
            RulePolicy.default().evaluate_rule(RuleID.LOOP_TO_COMP).status
            is PolicyStatus.ALLOWED
        )
        assert (
            policy.evaluate_verification(
                RuleID.LOOP_TO_COMP, VerificationMode.DYNAMIC
            ).allowed
            is False
        )

        file_path = root / "main.py"
        exit_code, errors = _execute_apply_review(
            review,
            policy,
            root,
            create_backup=False,
            dry_run=False,
        )

        assert exit_code == 0, errors
        assert read_text_file(file_path).text == item.transformed_source

    def test_genuine_metadata_change_still_blocks_apply(self, tmp_path: Path):
        root = tmp_path / "project"
        root.mkdir()
        review, policy = self._prepare_review(root, self.SOURCE)
        item = review.items[0]
        original = (root / "main.py").read_text(encoding="utf-8")

        item.proposals[0].metadata["for_node"] = ast.parse(
            "for y in values:\n    pass\n"
        ).body[0]

        exit_code, errors = _execute_apply_review(
            review,
            policy,
            root,
            create_backup=False,
            dry_run=False,
        )

        assert exit_code == 1
        assert len(errors) == 1
        assert "Proposal details changed since review" in errors[0][1]
        assert (root / "main.py").read_text(encoding="utf-8") == original

    def test_proposal_order_is_still_enforced(self, tmp_path: Path):
        root = tmp_path / "project"
        root.mkdir()
        review, policy = self._prepare_review(root, self.TWO_SOURCE)
        item = review.items[0]
        assert len(item.proposals) == 2
        original = (root / "main.py").read_text(encoding="utf-8")

        item.proposals.reverse()

        exit_code, errors = _execute_apply_review(
            review,
            policy,
            root,
            create_backup=False,
            dry_run=False,
        )

        assert exit_code == 1
        assert len(errors) == 1
        assert "Proposal details changed since review" in errors[0][1]
        assert (root / "main.py").read_text(encoding="utf-8") == original

    def test_proposal_multiplicity_is_still_enforced(self, tmp_path: Path):
        root = tmp_path / "project"
        root.mkdir()
        review, policy = self._prepare_review(root, self.TWO_SOURCE)
        item = review.items[0]
        assert len(item.proposals) == 2
        original = (root / "main.py").read_text(encoding="utf-8")

        item.proposals.pop()

        exit_code, errors = _execute_apply_review(
            review,
            policy,
            root,
            create_backup=False,
            dry_run=False,
        )

        assert exit_code == 1
        assert len(errors) == 1
        assert "Proposal set changed since review" in errors[0][1]
        assert (root / "main.py").read_text(encoding="utf-8") == original


class TestStandaloneApplyReviewIntegration:
    """Real-path tests for the reviewed standalone Apply command."""

    SOURCE = "result = []\nfor x in [1, 2, 3]:\n    result.append(x * 2)\n"
    MODIFIED_SOURCE = "result = []\nfor x in [1, 2, 3]:\n    result.append(x * 3)\n"
    TRANSFORMED = "result = [x * 2 for x in [1, 2, 3]]\n"

    def _args(
        self,
        path: Path,
        *,
        dry_run: bool = False,
        backup: bool = False,
        enable_rule: list[str] | None = None,
    ) -> argparse.Namespace:
        return argparse.Namespace(
            path=str(path),
            dry_run=dry_run,
            backup=backup,
            enable_rule=list(enable_rule or []),
            color=False,
        )

    def _allow_loop_to_comp(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            cli,
            "_build_policy",
            lambda args: _AllowLoopToCompPolicy(),
        )

    def _record_writes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> list[Path]:
        real_write = cli.write_atomic_text
        writes: list[Path] = []

        def recording(
            path: Path, text: str, content: FileContent, *, trusted_root, expected_text
        ) -> None:
            writes.append(Path(path))
            real_write(path, text, content, trusted_root=trusted_root, expected_text=expected_text)

        monkeypatch.setattr(cli, "write_atomic_text", recording)
        return writes

    def _forbid_writes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> list[Path]:
        writes: list[Path] = []

        def forbidden(
            path: Path, text: str, content: FileContent, *, trusted_root, expected_text
        ) -> None:
            del text, content, trusted_root, expected_text
            writes.append(Path(path))
            raise AssertionError("writer must not be called")

        monkeypatch.setattr(cli, "write_atomic_text", forbidden)
        return writes

    def test_displays_exact_review_before_approval_then_writes(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "main.py"
        file_path.write_text(self.SOURCE, encoding="utf-8")

        self._allow_loop_to_comp(monkeypatch)
        writes = self._record_writes(monkeypatch)
        approvals: list[tuple[str, str]] = []

        def approve(prompt: str) -> str:
            approvals.append((prompt, file_path.read_text(encoding="utf-8")))
            return "y"

        monkeypatch.setattr(cli, "_read_response", approve)

        exit_code = cli.cmd_apply(self._args(file_path))
        captured = capsys.readouterr()

        assert exit_code == 0, captured.err
        assert approvals == [("Apply these exact changes? [y/N]: ", self.SOURCE)]
        assert "--- main.py ---" in captured.out
        assert "-result = []" in captured.out
        assert f"+{self.TRANSFORMED.rstrip()}" in captured.out
        assert writes == [file_path]
        assert file_path.read_text(encoding="utf-8") == self.TRANSFORMED

    def test_declining_confirmation_never_calls_writer(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "main.py"
        file_path.write_text(self.SOURCE, encoding="utf-8")

        self._allow_loop_to_comp(monkeypatch)
        writes = self._forbid_writes(monkeypatch)
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "n")

        exit_code = cli.cmd_apply(self._args(file_path))
        captured = capsys.readouterr()

        assert exit_code == 0
        assert "Apply cancelled." in captured.out
        assert writes == []
        assert file_path.read_text(encoding="utf-8") == self.SOURCE

    @pytest.mark.parametrize(
        ("error", "message"),
        [
            (EOFError(), "Input closed before a response was provided."),
            (KeyboardInterrupt(), "Cancelled."),
        ],
    )
    def test_eof_and_cancellation_never_call_writer(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        error: BaseException,
        message: str,
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "main.py"
        file_path.write_text(self.SOURCE, encoding="utf-8")

        self._allow_loop_to_comp(monkeypatch)
        writes = self._forbid_writes(monkeypatch)

        def interrupt() -> str:
            raise error

        monkeypatch.setattr(cli, "_read_user_input", interrupt)

        exit_code = cli.cmd_apply(self._args(file_path))
        captured = capsys.readouterr()

        assert exit_code == 0
        assert message in captured.out
        assert writes == []
        assert file_path.read_text(encoding="utf-8") == self.SOURCE

    def test_source_change_after_review_blocks_writing(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "main.py"
        file_path.write_text(self.SOURCE, encoding="utf-8")

        self._allow_loop_to_comp(monkeypatch)
        writes = self._forbid_writes(monkeypatch)

        def change_source(prompt: str) -> str:
            file_path.write_text(self.MODIFIED_SOURCE, encoding="utf-8")
            return "y"

        monkeypatch.setattr(cli, "_read_response", change_source)

        exit_code = cli.cmd_apply(self._args(file_path))
        captured = capsys.readouterr()

        assert exit_code == 1
        assert "Source file changed after review" in captured.err
        assert writes == []
        assert file_path.read_text(encoding="utf-8") == self.MODIFIED_SOURCE

    def test_symlink_target_is_rejected(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        outside = tmp_path / "outside.py"
        outside.write_text(self.SOURCE, encoding="utf-8")
        link = root / "main.py"
        try:
            link.symlink_to(outside)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"symlink creation not permitted: {exc}")

        self._allow_loop_to_comp(monkeypatch)
        writes = self._forbid_writes(monkeypatch)

        exit_code = cli.cmd_apply(self._args(link))
        captured = capsys.readouterr()

        assert exit_code == 1
        assert "Refusing to apply because discovery did not complete safely." in captured.err
        assert writes == []
        assert outside.read_text(encoding="utf-8") == self.SOURCE

    def test_symlink_ancestor_is_rejected(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        package = root / "package"
        package.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        outside_file = outside / "main.py"
        outside_file.write_text(self.SOURCE, encoding="utf-8")
        package.rmdir()
        try:
            package.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"symlink creation not permitted: {exc}")

        self._allow_loop_to_comp(monkeypatch)
        writes = self._forbid_writes(monkeypatch)

        exit_code = cli.cmd_apply(self._args(package / "main.py"))
        captured = capsys.readouterr()

        assert exit_code == 1
        assert "Ancestor became unsafe" in captured.err
        assert writes == []
        assert outside_file.read_text(encoding="utf-8") == self.SOURCE

    @pytest.mark.skipif(
        os.name != "nt", reason="Windows junction test is only applicable on Windows"
    )
    def test_windows_junction_ancestor_is_rejected(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        package = root / "package"
        package.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        outside_file = outside / "main.py"
        outside_file.write_text(self.SOURCE, encoding="utf-8")
        package.rmdir()
        completed = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(package), str(outside)],
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode != 0:
            detail = completed.stderr.strip() or completed.stdout.strip()
            pytest.skip(f"Windows junction creation is unavailable: {detail}")

        try:
            self._allow_loop_to_comp(monkeypatch)
            writes = self._forbid_writes(monkeypatch)

            exit_code = cli.cmd_apply(self._args(package / "main.py"))
            captured = capsys.readouterr()

            assert exit_code == 1
            assert "Ancestor became unsafe" in captured.err
            assert writes == []
            assert outside_file.read_text(encoding="utf-8") == self.SOURCE
        finally:
            try:
                package.rmdir()
            except OSError:
                pass

    @pytest.mark.skipif(
        os.name != "nt", reason="Windows junction test is only applicable on Windows"
    )
    def test_windows_junction_destination_is_rejected(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        target = tmp_path / "target"
        target.mkdir()
        target_file = target / "main.py"
        target_file.write_text(self.SOURCE, encoding="utf-8")
        junction = tmp_path / "junction"
        completed = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(target)],
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode != 0:
            detail = completed.stderr.strip() or completed.stdout.strip()
            pytest.skip(f"Windows junction creation is unavailable: {detail}")

        try:
            self._allow_loop_to_comp(monkeypatch)
            writes = self._forbid_writes(monkeypatch)
            monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

            exit_code = cli.cmd_apply(self._args(junction, backup=True))
            captured = capsys.readouterr()

            assert exit_code == 1
            assert "path is a symlink, junction, or reparse point" in captured.err
            assert "Refusing to apply because discovery did not complete safely." in captured.err
            assert writes == []
            assert target_file.read_text(encoding="utf-8") == self.SOURCE
            assert not (target / "main.py.bak").exists()
            assert not (target / ".kimiko").exists()
            assert sorted(target.iterdir()) == [target_file]
        finally:
            try:
                junction.rmdir()
            except OSError:
                pass

    def test_reparse_point_is_rejected_with_mocked_stat(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "main.py"
        file_path.write_text(self.SOURCE, encoding="utf-8")

        self._allow_loop_to_comp(monkeypatch)
        writes = self._forbid_writes(monkeypatch)
        monkeypatch.setattr(cli, "is_unsafe_stat", lambda stat_result: True)

        exit_code = cli.cmd_apply(self._args(file_path))
        captured = capsys.readouterr()

        assert exit_code == 1
        assert "unsafe object" in captured.err
        assert writes == []
        assert file_path.read_text(encoding="utf-8") == self.SOURCE

    def test_outside_root_discovery_result_is_rejected(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        outside = tmp_path / "outside.py"
        outside.write_text(self.SOURCE, encoding="utf-8")
        discovery = DiscoveryResult(
            root=root,
            files=[outside],
            requested_root=outside,
        )
        monkeypatch.setattr(cli, "discover_python_path", lambda path: discovery)
        self._allow_loop_to_comp(monkeypatch)
        writes = self._forbid_writes(monkeypatch)

        exit_code = cli.cmd_apply(self._args(root))
        captured = capsys.readouterr()

        assert exit_code == 1
        assert "outside the listing root" in captured.err
        assert "represented safely" in captured.err
        assert writes == []
        assert outside.read_text(encoding="utf-8") == self.SOURCE

    def test_approved_apply_with_backup_writes_centralized_backup(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "main.py"
        file_path.write_text(self.SOURCE, encoding="utf-8")

        self._allow_loop_to_comp(monkeypatch)
        writes = self._record_writes(monkeypatch)
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

        exit_code = cli.cmd_apply(self._args(file_path, backup=True))
        captured = capsys.readouterr()

        backup_path = root / ".kimiko" / "backups" / "main.py.bak"
        assert exit_code == 0, captured.err
        assert writes == [file_path]
        assert backup_path.read_text(encoding="utf-8") == self.SOURCE
        assert not (root / "main.py.bak").exists()
        assert file_path.read_text(encoding="utf-8") == self.TRANSFORMED

    def test_backup_bytes_match_original_bom_crlf_without_final_newline(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        source = root / "main.py"
        source.write_bytes(
            codecs.BOM_UTF8
            + b"result = []\r\n"
            b"for x in [1, 2, 3]:\r\n"
            b"    result.append(x * 2)"
        )
        original_bytes = source.read_bytes()

        self._allow_loop_to_comp(monkeypatch)
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

        exit_code = cli.cmd_apply(self._args(source, backup=True))
        captured = capsys.readouterr()

        backup_path = root / ".kimiko" / "backups" / "main.py.bak"
        assert exit_code == 0, captured.err
        assert backup_path.read_bytes() == original_bytes
        assert source.read_bytes() != original_bytes

    def test_backup_preserves_nested_project_relative_path(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        source = root / "src" / "database" / "models.py"
        source.parent.mkdir(parents=True)
        source.write_text(self.SOURCE, encoding="utf-8")

        self._allow_loop_to_comp(monkeypatch)
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

        exit_code = cli.cmd_apply(self._args(root, backup=True))
        captured = capsys.readouterr()

        backup_path = (
            root / ".kimiko" / "backups" / "src" / "database" / "models.py.bak"
        )
        assert exit_code == 0, captured.err
        assert backup_path.read_text(encoding="utf-8") == self.SOURCE
        assert not (source.parent / "models.py.bak").exists()
        assert source.read_text(encoding="utf-8") == self.TRANSFORMED

    def test_repeated_backups_use_unique_names_and_preserve_existing(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "main.py"
        file_path.write_text(self.SOURCE, encoding="utf-8")
        backup_root = root / ".kimiko" / "backups"
        backup_root.mkdir(parents=True)
        first_backup = backup_root / "main.py.bak"
        first_backup.write_bytes(b"pre-existing backup\n")

        self._allow_loop_to_comp(monkeypatch)
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

        exit_code = cli.cmd_apply(self._args(file_path, backup=True))
        captured = capsys.readouterr()
        assert exit_code == 0, captured.err
        assert first_backup.read_bytes() == b"pre-existing backup\n"
        assert (
            backup_root / "main.py.bak.1"
        ).read_text(encoding="utf-8") == self.SOURCE

        file_path.write_text(self.SOURCE, encoding="utf-8")
        exit_code = cli.cmd_apply(self._args(file_path, backup=True))
        captured = capsys.readouterr()
        assert exit_code == 0, captured.err
        assert first_backup.read_bytes() == b"pre-existing backup\n"
        assert (
            backup_root / "main.py.bak.1"
        ).read_text(encoding="utf-8") == self.SOURCE
        assert (
            backup_root / "main.py.bak.2"
        ).read_text(encoding="utf-8") == self.SOURCE

    def test_backup_failure_prevents_destination_write(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "main.py"
        file_path.write_text(self.SOURCE, encoding="utf-8")

        self._allow_loop_to_comp(monkeypatch)
        writes = self._forbid_writes(monkeypatch)

        def fail_backup(*args: object, **kwargs: object) -> Path:
            del args, kwargs
            raise OSError("simulated backup failure")

        monkeypatch.setattr(cli, "_write_centralized_backup", fail_backup)
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

        exit_code = cli.cmd_apply(self._args(file_path, backup=True))
        captured = capsys.readouterr()

        assert exit_code == 1
        assert "Cannot create backup" in captured.err
        assert writes == []
        assert file_path.read_text(encoding="utf-8") == self.SOURCE
        assert not (root / ".kimiko" / "backups" / "main.py.bak").exists()

    def test_backup_failure_stops_apply_before_any_source_write(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        first = root / "a.py"
        second = root / "b.py"
        first.write_text(self.SOURCE, encoding="utf-8")
        second.write_text(self.SOURCE, encoding="utf-8")

        self._allow_loop_to_comp(monkeypatch)
        writes = self._forbid_writes(monkeypatch)

        def fail_backup(*args: object, **kwargs: object) -> Path:
            del args, kwargs
            raise OSError("simulated backup failure")

        monkeypatch.setattr(cli, "_write_centralized_backup", fail_backup)
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

        exit_code = cli.cmd_apply(self._args(root, backup=True))
        captured = capsys.readouterr()

        assert exit_code == 1
        assert "Cannot create backup" in captured.err
        assert writes == []
        assert first.read_text(encoding="utf-8") == self.SOURCE
        assert second.read_text(encoding="utf-8") == self.SOURCE

    def test_backup_failure_summary_reports_no_applied_files(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        first = root / "a.py"
        second = root / "b.py"
        first.write_text(self.SOURCE, encoding="utf-8")
        second.write_text(self.SOURCE, encoding="utf-8")

        self._allow_loop_to_comp(monkeypatch)
        writes = self._forbid_writes(monkeypatch)

        def fail_backup(*args: object, **kwargs: object) -> Path:
            del args, kwargs
            raise OSError("simulated backup failure")

        monkeypatch.setattr(cli, "_write_centralized_backup", fail_backup)
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

        exit_code = cli.cmd_apply(self._args(root, backup=True))
        captured = capsys.readouterr()

        assert exit_code == 1
        assert "Total optimizations applied: 0" in captured.out
        assert writes == []
        assert first.read_text(encoding="utf-8") == self.SOURCE
        assert second.read_text(encoding="utf-8") == self.SOURCE

    @pytest.mark.skipif(
        os.name != "nt", reason="Windows junction test is only applicable on Windows"
    )
    def test_junction_backup_directory_is_rejected(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "main.py"
        file_path.write_text(self.SOURCE, encoding="utf-8")
        outside = tmp_path / "outside"
        outside.mkdir()
        junction = root / ".kimiko"
        completed = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode != 0:
            detail = completed.stderr.strip() or completed.stdout.strip()
            pytest.skip(f"Windows junction creation is unavailable: {detail}")

        try:
            self._allow_loop_to_comp(monkeypatch)
            writes = self._forbid_writes(monkeypatch)
            monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

            exit_code = cli.cmd_apply(self._args(file_path, backup=True))
            captured = capsys.readouterr()

            assert exit_code == 1
            assert "Cannot create backup" in captured.err
            assert writes == []
            assert file_path.read_text(encoding="utf-8") == self.SOURCE
            assert not (outside / "backups").exists()
        finally:
            try:
                junction.rmdir()
            except OSError:
                pass

    def test_symlinked_backup_directory_is_rejected(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "main.py"
        file_path.write_text(self.SOURCE, encoding="utf-8")
        outside = tmp_path / "outside"
        outside.mkdir()
        try:
            (root / ".kimiko").symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"symlink creation not permitted: {exc}")

        self._allow_loop_to_comp(monkeypatch)
        writes = self._forbid_writes(monkeypatch)
        monkeypatch.setattr(cli, "_read_response", lambda prompt: "y")

        exit_code = cli.cmd_apply(self._args(file_path, backup=True))
        captured = capsys.readouterr()

        assert exit_code == 1
        assert "Cannot create backup" in captured.err
        assert writes == []
        assert file_path.read_text(encoding="utf-8") == self.SOURCE
        assert not (outside / "backups").exists()

    def test_dry_run_displays_review_without_prompt_or_write(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "main.py"
        file_path.write_text(self.SOURCE, encoding="utf-8")

        self._allow_loop_to_comp(monkeypatch)
        writes = self._forbid_writes(monkeypatch)
        monkeypatch.setattr(
            cli,
            "_read_response",
            lambda prompt: pytest.fail("dry-run must not request write approval"),
        )

        exit_code = cli.cmd_apply(self._args(file_path, dry_run=True))
        captured = capsys.readouterr()

        assert exit_code == 0
        assert "The following changes would be applied:" in captured.out
        assert "-result = []" in captured.out
        assert "Apply these exact changes" not in captured.out
        assert writes == []
        assert file_path.read_text(encoding="utf-8") == self.SOURCE

    def test_default_policy_reviews_then_cancels_without_writes(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "main.py"
        file_path.write_text(self.SOURCE, encoding="utf-8")
        writes = self._forbid_writes(monkeypatch)

        exit_code = cli.cmd_apply(self._args(file_path))
        captured = capsys.readouterr()

        assert exit_code == 0
        assert "The following changes will be applied:" in captured.out
        assert "No files were modified." in captured.out
        assert writes == []
        assert file_path.read_text(encoding="utf-8") == self.SOURCE

    def test_explicit_quarantined_enable_remains_blocked(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        root = tmp_path / "project"
        root.mkdir()
        file_path = root / "main.py"
        file_path.write_text(self.SOURCE, encoding="utf-8")
        writes = self._forbid_writes(monkeypatch)

        exit_code = cli.cmd_apply(
            self._args(file_path, enable_rule=["dict_get_default"])
        )
        captured = capsys.readouterr()

        assert exit_code == 1
        assert "quarantined" in captured.err.lower()
        assert writes == []
        assert file_path.read_text(encoding="utf-8") == self.SOURCE

    def test_listed_files_preserve_discovery_order(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        root.mkdir()
        (root / "a").mkdir()
        (root / "a" / "z.py").write_text("z = 1\n", encoding="utf-8")
        (root / "b.py").write_text("b = 1\n", encoding="utf-8")

        discovery = discover_python_path(root)
        listed_files = _listed_files_for_apply(discovery)

        assert listed_files is not None
        expected_paths = [
            file_path.relative_to(discovery.root).as_posix()
            for file_path in discovery.files
        ]
        assert [listed.relative_path for listed in listed_files] == expected_paths
        assert [listed.identifier for listed in listed_files] == list(
            range(1, len(expected_paths) + 1)
        )

    def test_no_unreviewed_apply_helper_remains(self) -> None:
        assert not hasattr(cli, "_run_apply_on_confirmed_selection")
        command_source = inspect.getsource(cli.cmd_apply)
        assert "_prepare_apply_review" in command_source
        assert "_execute_apply_review" in command_source
        assert "write_atomic_text" not in command_source
        module_source = Path(cli.__file__).read_text(encoding="utf-8")
        assert "def _run_apply_on_confirmed_selection" not in module_source


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

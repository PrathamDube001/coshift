"""Adversarial tests for evidence and suite-result integrity."""

from __future__ import annotations

import copy
import hashlib
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone

import pytest

from coshift.isolation.errors import ContractValidationError
from coshift.isolation.evidence import (
    ConformanceOutcome,
    EscapeResistanceEvidence,
    ResourceEnforcementTest,
    SuiteEvidenceReport,
)
from coshift.isolation.evidence import (
    TestResult as Result,
)
from coshift.isolation.evidence import (
    TestResultEntry as ResultEntry,
)
from coshift.isolation.evidence import (
    TestSuiteCategory as SuiteCategory,
)
from coshift.isolation.evidence import (
    TestSuiteResult as SuiteResult,
)

_NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
_START = _NOW - timedelta(seconds=10)


def _entry(
    test_id: str = "test.one",
    result: Result = Result.PASSED,
    *,
    evidence: bytes = b"proof",
    details: str = "observed",
    severity: str = "critical",
) -> ResultEntry:
    return ResultEntry(
        test_id=test_id,
        result=result,
        duration_ms=5,
        details=details,
        evidence=evidence,
        severity=severity,
        recorded_at=_NOW,
    )


def _suite(
    results: tuple[ResultEntry, ...],
    *,
    suite_id: str = "suite.one",
) -> SuiteResult:
    return SuiteResult(
        suite_id=suite_id,
        suite_name="Suite One",
        platform="windows",
        category=SuiteCategory.CONFORMANCE,
        version="1.0.0",
        started_at=_START,
        completed_at=_NOW,
        results=results,
    )


def test_valid_suite_derives_counts_and_digest() -> None:
    suite = _suite((_entry("test.one"), _entry("test.two")))
    assert suite.passed == 2
    assert suite.failed == 0
    assert suite.skipped == 0
    assert suite.errors == 0
    assert suite.not_run == 0
    assert suite.total == 2
    assert suite.pass_rate() == 1.0
    assert suite.outcome() is ConformanceOutcome.PASSED
    assert len(suite.summary_digest) == 64


def test_one_failed_test_contributes_to_failed_count() -> None:
    suite = _suite(
        (
            _entry("test.one"),
            _entry(
                "test.two",
                Result.FAILED,
                evidence=b"failure log",
            ),
        )
    )
    assert suite.passed == 1
    assert suite.failed == 1
    assert suite.outcome() is ConformanceOutcome.FAILED
    assert suite.pass_rate() == 0.5
    assert suite.has_critical_failures() is True


def test_multiple_failed_tests_never_report_success() -> None:
    suite = _suite(
        (
            _entry("test.one", Result.FAILED, evidence=b"a"),
            _entry("test.two", Result.FAILED, evidence=b"b"),
            _entry("test.three"),
        )
    )
    assert suite.failed == 2
    assert suite.outcome() is ConformanceOutcome.FAILED
    assert suite.pass_rate() == pytest.approx(1 / 3)


def test_all_skipped_suite_has_zero_pass_rate() -> None:
    suite = _suite(
        (
            _entry("test.one", Result.SKIPPED, evidence=b""),
            _entry("test.two", Result.SKIPPED, evidence=b""),
        )
    )
    assert suite.skipped == 2
    assert suite.passed == 0
    assert suite.pass_rate() == 0.0
    assert suite.execution_rate() == 0.0
    assert suite.outcome() is ConformanceOutcome.INSUFFICIENT
    assert suite.has_critical_failures() is True


def test_mixed_passed_and_skipped_uses_total_denominator() -> None:
    suite = _suite(
        (
            _entry("test.one"),
            _entry("test.two", Result.SKIPPED, evidence=b""),
        )
    )
    assert suite.pass_rate() == 0.5
    assert suite.execution_rate() == 0.5
    assert suite.outcome() is ConformanceOutcome.INSUFFICIENT


def test_mixed_passed_failed_and_skipped_is_failed() -> None:
    suite = _suite(
        (
            _entry("test.one"),
            _entry("test.two", Result.FAILED, evidence=b"failed"),
            _entry("test.three", Result.SKIPPED, evidence=b""),
        )
    )
    assert (suite.passed, suite.failed, suite.skipped) == (1, 1, 1)
    assert suite.pass_rate() == pytest.approx(1 / 3)
    assert suite.outcome() is ConformanceOutcome.FAILED


def test_empty_suite_does_not_report_success() -> None:
    suite = _suite(())
    assert suite.total == 0
    assert suite.pass_rate() == 0.0
    assert suite.outcome() is ConformanceOutcome.INSUFFICIENT


def test_duplicate_test_ids_are_rejected() -> None:
    with pytest.raises(ContractValidationError, match="duplicate test ID"):
        _suite((_entry("test.one"), _entry("test.one")))


def test_caller_supplied_counts_are_not_accepted() -> None:
    with pytest.raises(TypeError):
        SuiteResult(  # type: ignore[call-arg]
            suite_id="suite.one",
            category=SuiteCategory.CONFORMANCE,
            version="1.0.0",
            started_at=_START,
            completed_at=_NOW,
            results=(),
            passed=99,
        )


def test_forged_serialized_counts_are_rejected() -> None:
    data = _suite((_entry("test.one"),)).to_dict()
    data["passed"] = 99
    with pytest.raises(ContractValidationError, match="derived result counts"):
        SuiteResult.from_dict(data)


def test_tampered_result_detail_is_detected() -> None:
    data = _suite((_entry("test.one"),)).to_dict()
    data["results"][0]["details"] = "forged detail"
    with pytest.raises(ContractValidationError, match="summary_digest"):
        SuiteResult.from_dict(data)


def test_tampered_result_timestamp_is_detected() -> None:
    data = _suite((_entry("test.one"),)).to_dict()
    data["results"][0]["recorded_at"] = (_NOW - timedelta(seconds=1)).isoformat()
    with pytest.raises(ContractValidationError, match="summary_digest"):
        SuiteResult.from_dict(data)


def test_tampered_suite_platform_is_detected() -> None:
    data = _suite((_entry("test.one"),)).to_dict()
    data["platform"] = "linux"
    with pytest.raises(ContractValidationError, match="summary_digest"):
        SuiteResult.from_dict(data)


def test_tampered_suite_digest_is_rejected() -> None:
    data = _suite((_entry("test.one"),)).to_dict()
    data["summary_digest"] = "f" * 64
    with pytest.raises(ContractValidationError, match="summary_digest"):
        SuiteResult.from_dict(data)


def test_invalid_result_status_is_rejected() -> None:
    with pytest.raises(ContractValidationError, match="Result"):
        ResultEntry(
            test_id="test.one",
            result="passed",  # type: ignore[arg-type]
            duration_ms=1,
        )
    data = _suite((_entry("test.one"),)).to_dict()
    data["results"][0]["result"] = "not-a-status"
    with pytest.raises(ContractValidationError, match="invalid test result"):
        SuiteResult.from_dict(data)


def test_passed_requires_evidence() -> None:
    with pytest.raises(ContractValidationError, match="PASSED requires"):
        _entry("test.one", evidence=b"")


def test_evidence_digest_is_recomputed_and_mismatch_rejected() -> None:
    expected = hashlib.sha256(b"proof").hexdigest()
    entry = ResultEntry(
        test_id="test.one",
        result=Result.PASSED,
        duration_ms=1,
        evidence=b"proof",
        evidence_digest=expected,
    )
    assert entry.evidence_digest == expected
    with pytest.raises(ContractValidationError, match="evidence_digest"):
        ResultEntry(
            test_id="test.one",
            result=Result.PASSED,
            duration_ms=1,
            evidence=b"proof",
            evidence_digest="f" * 64,
        )


def test_not_run_is_distinct_from_passed_and_skipped() -> None:
    entry = _entry("test.one", Result.NOT_RUN, evidence=b"")
    assert entry.result is not Result.PASSED
    assert entry.result is not Result.SKIPPED
    suite = _suite((entry,))
    assert suite.passed == 0
    assert suite.not_run == 1
    assert suite.outcome() is ConformanceOutcome.INSUFFICIENT


def test_suite_is_immutable() -> None:
    suite = _suite((_entry("test.one"),))
    with pytest.raises(FrozenInstanceError):
        suite.passed = 10  # type: ignore[misc]
    with pytest.raises(AttributeError):
        suite.results.append(_entry("test.two"))  # type: ignore[attr-defined]


def test_result_round_trip_recomputes_all_values() -> None:
    suite = _suite((_entry("test.one"), _entry("test.two")))
    loaded = SuiteResult.from_dict(copy.deepcopy(suite.to_dict()))
    assert loaded.summary_digest == suite.summary_digest
    assert loaded.passed == suite.passed
    assert loaded.pass_rate() == suite.pass_rate()


def test_unknown_and_missing_suite_fields_are_rejected() -> None:
    data = _suite(()).to_dict()
    data["unknown"] = True
    with pytest.raises(ContractValidationError, match="unknown key"):
        SuiteResult.from_dict(data)
    data = _suite(()).to_dict()
    del data["summary_digest"]
    with pytest.raises(ContractValidationError, match="missing required key"):
        SuiteResult.from_dict(data)


def test_resource_enforcement_pass_requires_observed_limit_and_evidence() -> None:
    with pytest.raises(ContractValidationError, match="observed_limit"):
        ResourceEnforcementTest(
            test_suite="suite.one",
            limit_type="memory",
            limit_value=1024,
            test_method="attempt allocation",
            result=Result.PASSED,
            evidence=b"proof",
        )
    with pytest.raises(ContractValidationError, match="non-empty evidence"):
        ResourceEnforcementTest(
            test_suite="suite.one",
            limit_type="memory",
            limit_value=1024,
            test_method="attempt allocation",
            result=Result.PASSED,
            observed_limit=1024,
        )
    record = ResourceEnforcementTest(
        test_suite="suite.one",
        limit_type="memory",
        limit_value=1024,
        test_method="attempt allocation",
        result=Result.PASSED,
        observed_limit=1024,
        evidence=b"proof",
        tested_at=_NOW,
    )
    assert record.evidence_digest == hashlib.sha256(b"proof").hexdigest()
    assert len(record.fingerprint()) == 64


def test_suite_evidence_report_binds_results_and_is_unauthenticated() -> None:
    suite = _suite((_entry("test.one"),))
    report = SuiteEvidenceReport(
        suite_id=suite.suite_id,
        version=suite.version,
        category=suite.category,
        suite_digest=suite.summary_digest,
        results=suite,
        issued_at=_NOW,
        issued_by="self-report",
    )
    assert report.is_authenticated() is False
    assert report.outcome() is ConformanceOutcome.PASSED
    assert len(report.fingerprint()) == 64

    with pytest.raises(ContractValidationError, match="suite_digest"):
        SuiteEvidenceReport(
            suite_id=suite.suite_id,
            version=suite.version,
            category=suite.category,
            suite_digest="f" * 64,
            results=suite,
            issued_at=_NOW,
        )


def test_escape_evidence_fingerprint_binds_attack_details() -> None:
    first = EscapeResistanceEvidence(
        test_id="escape.one",
        attack_vector="filesystem",
        attack_description="try traversal",
        mitigation_observed="denied",
        result=Result.PASSED,
        attack_details="first detail",
        evidence=b"proof",
        tested_at=_NOW,
    )
    second = EscapeResistanceEvidence(
        test_id="escape.one",
        attack_vector="filesystem",
        attack_description="try traversal",
        mitigation_observed="denied",
        result=Result.PASSED,
        attack_details="different detail",
        evidence=b"proof",
        tested_at=_NOW,
    )
    assert first.fingerprint() != second.fingerprint()

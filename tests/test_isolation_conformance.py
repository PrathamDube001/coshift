"""Adversarial tests for non-executing conformance aggregation."""

from __future__ import annotations

import copy
import json
import sys
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

import coshift.isolation.conformance as conformance_module
from coshift.isolation.conformance import (
    STANDARD_SUITES,
    STANDARD_SUITES_BY_ID,
    STANDARD_TESTS_BY_ID,
    ConformanceReport,
    ConformanceSuiteSpec,
    ConformanceTestSpec,
    build_conformance_report,
    evaluate_conformance_suite,
    load_conformance_report,
    normalize_platform,
    platform_matches,
)
from coshift.isolation.contracts import BackendKind
from coshift.isolation.errors import ContractValidationError
from coshift.isolation.evidence import (
    ConformanceOutcome,
)
from coshift.isolation.evidence import (
    TestResult as Result,
)
from coshift.isolation.evidence import (
    TestResultEntry as ResultEntry,
)
from coshift.isolation.evidence import (
    TestSuiteResult as SuiteResult,
)

_NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
_START = _NOW - timedelta(seconds=30)
_GENERATED = _NOW + timedelta(minutes=1)
_SUITE = STANDARD_SUITES_BY_ID["process_isolation"]


def _results(
    spec: ConformanceSuiteSpec,
    platform: str,
    outcomes: dict[str, Result] | None = None,
) -> tuple[ResultEntry, ...]:
    selected = outcomes or {}
    entries: list[ResultEntry] = []
    for test_id in spec.applicable_test_ids(platform):
        result = selected.get(test_id, Result.PASSED)
        if result is Result.PASSED:
            evidence = b"proof"
        elif result in {Result.FAILED, Result.ERROR}:
            evidence = b"failure"
        else:
            evidence = b""
        test_spec = STANDARD_TESTS_BY_ID[test_id]
        entries.append(
            ResultEntry(
                test_id=test_id,
                result=result,
                duration_ms=2,
                details=f"outcome={result.value}",
                evidence=evidence,
                severity=test_spec.severity,
                recorded_at=_NOW,
            )
        )
    return tuple(entries)


def _evaluate(
    spec: ConformanceSuiteSpec = _SUITE,
    *,
    platform: str = "win32",
    outcomes: dict[str, Result] | None = None,
) -> SuiteResult:
    return evaluate_conformance_suite(
        spec,
        _results(spec, platform, outcomes),
        started_at=_START,
        completed_at=_NOW,
        platform=platform,
    )


def _report(*suites: SuiteResult, platform: str = "windows") -> ConformanceReport:
    return build_conformance_report(
        backend_id="test-backend",
        backend_version="1.0.0",
        backend_kind=BackendKind.VM,
        suite_results=suites,
        platform=platform,
        generated_at=_GENERATED,
    )


def test_platform_normalization_and_fail_closed_unknown() -> None:
    assert normalize_platform("win32") == "windows"
    assert normalize_platform("windows") == "windows"
    assert normalize_platform("linux2") == "linux"
    assert normalize_platform("darwin") == "unsupported"
    assert platform_matches("windows", "windows") is True
    assert platform_matches("linux", "windows") is False
    assert platform_matches("any", "unsupported") is False


def test_windows_platform_matching_includes_windows_tests() -> None:
    applicable = _SUITE.applicable_test_ids("win32")
    assert "windows.job_object_isolation" in applicable
    assert "windows.restricted_token" in applicable
    assert "escape.proc_namespace" not in applicable
    assert len(applicable) == 6


def test_linux_platform_matching_excludes_windows_tests() -> None:
    applicable = _SUITE.applicable_test_ids("linux")
    assert "windows.job_object_isolation" not in applicable
    assert "escape.proc_namespace" not in applicable
    assert len(applicable) == 3


def test_all_passed_suite_is_passed() -> None:
    suite = _evaluate()
    assert suite.total == 6
    assert suite.passed == 6
    assert suite.failed == 0
    assert suite.pass_rate() == 1.0
    assert suite.outcome() is ConformanceOutcome.PASSED


def test_one_failed_test_blocks_success() -> None:
    first = _SUITE.applicable_test_ids("win32")[0]
    suite = _evaluate(outcomes={first: Result.FAILED})
    assert suite.failed == 1
    assert suite.passed == 5
    assert suite.outcome() is ConformanceOutcome.FAILED
    assert suite.pass_rate() == pytest.approx(5 / 6)


def test_multiple_failed_tests_are_all_counted() -> None:
    first, second, third = _SUITE.applicable_test_ids("win32")[:3]
    suite = _evaluate(
        outcomes={
            first: Result.FAILED,
            second: Result.FAILED,
            third: Result.FAILED,
        }
    )
    assert suite.failed == 3
    assert suite.outcome() is ConformanceOutcome.FAILED


def test_all_skipped_suite_is_insufficient_and_zero_pass_rate() -> None:
    entries = tuple(
        ResultEntry(
            test_id=test_id,
            result=Result.SKIPPED,
            duration_ms=0,
            details="skipped",
            evidence=b"",
            severity=STANDARD_TESTS_BY_ID[test_id].severity,
            recorded_at=_NOW,
        )
        for test_id in _SUITE.applicable_test_ids("win32")
    )
    suite = evaluate_conformance_suite(
        _SUITE,
        entries,
        started_at=_START,
        completed_at=_NOW,
        platform="win32",
    )
    assert suite.skipped == suite.total
    assert suite.passed == 0
    assert suite.pass_rate() == 0.0
    assert suite.outcome() is ConformanceOutcome.INSUFFICIENT
    assert suite.has_critical_failures() is True


def test_mixed_passed_and_skipped_is_insufficient() -> None:
    first = _SUITE.applicable_test_ids("win32")[0]
    suite = _evaluate(outcomes={first: Result.SKIPPED})
    assert suite.passed == 5
    assert suite.skipped == 1
    assert suite.pass_rate() == pytest.approx(5 / 6)
    assert suite.outcome() is ConformanceOutcome.INSUFFICIENT


def test_mixed_passed_failed_skipped_is_failed() -> None:
    first, second = _SUITE.applicable_test_ids("win32")[:2]
    suite = _evaluate(
        outcomes={
            first: Result.FAILED,
            second: Result.SKIPPED,
        }
    )
    assert (suite.passed, suite.failed, suite.skipped) == (4, 1, 1)
    assert suite.outcome() is ConformanceOutcome.FAILED


def test_missing_results_become_not_run_and_never_pass() -> None:
    entries = _results(_SUITE, "win32", {})[:2]
    suite = evaluate_conformance_suite(
        _SUITE,
        entries,
        started_at=_START,
        completed_at=_NOW,
        platform="win32",
    )
    assert suite.passed == 2
    assert suite.not_run == 4
    assert suite.outcome() is ConformanceOutcome.INSUFFICIENT
    assert suite.pass_rate() == pytest.approx(2 / 6)


def test_empty_or_unsupported_platform_is_insufficient() -> None:
    suite = evaluate_conformance_suite(
        _SUITE,
        (),
        started_at=_START,
        completed_at=_NOW,
        platform="darwin",
    )
    assert suite.total == 0
    assert suite.pass_rate() == 0.0
    assert suite.outcome() is ConformanceOutcome.INSUFFICIENT


def test_duplicate_result_ids_are_rejected() -> None:
    entries = _results(_SUITE, "win32")
    with pytest.raises(Exception, match="duplicate test ID"):
        evaluate_conformance_suite(
            _SUITE,
            (entries[0], entries[0]),
            started_at=_START,
            completed_at=_NOW,
            platform="win32",
        )


def test_non_applicable_result_is_rejected() -> None:
    wrong = ResultEntry(
        test_id="windows.job_object_isolation",
        result=Result.SKIPPED,
        duration_ms=0,
        evidence=b"",
        severity="critical",
        recorded_at=_NOW,
    )
    with pytest.raises(Exception, match="not applicable"):
        evaluate_conformance_suite(
            _SUITE,
            (wrong,),
            started_at=_START,
            completed_at=_NOW,
            platform="linux",
        )


def test_report_all_passed_is_not_qualified() -> None:
    report = _report(_evaluate())
    assert report.total == 6
    assert report.passed == 6
    assert report.outcome() is ConformanceOutcome.PASSED
    assert report.is_qualified() is False
    assert report.is_authenticated() is False


def test_report_with_failure_is_failed() -> None:
    first = _SUITE.applicable_test_ids("win32")[0]
    report = _report(_evaluate(outcomes={first: Result.FAILED}))
    assert report.outcome() is ConformanceOutcome.FAILED
    assert report.has_critical_failures() is True


def test_report_with_skips_is_insufficient() -> None:
    first = _SUITE.applicable_test_ids("win32")[0]
    report = _report(_evaluate(outcomes={first: Result.SKIPPED}))
    assert report.outcome() is ConformanceOutcome.INSUFFICIENT
    assert report.overall_pass_rate() == pytest.approx(5 / 6)


def test_empty_report_is_insufficient() -> None:
    report = _report(platform="windows")
    assert report.total == 0
    assert report.overall_pass_rate() == 0.0
    assert report.outcome() is ConformanceOutcome.INSUFFICIENT


def test_report_round_trip_and_tamper_detection() -> None:
    report = _report(_evaluate())
    data = report.to_dict()
    loaded = load_conformance_report(data)
    assert loaded.report_digest == report.report_digest
    assert loaded.total == report.total

    tampered_detail = copy.deepcopy(data)
    tampered_detail["suite_results"][0]["results"][0]["details"] = "forged"
    with pytest.raises(Exception, match="summary_digest"):
        load_conformance_report(tampered_detail)

    tampered_timestamp = copy.deepcopy(data)
    tampered_timestamp["suite_results"][0]["results"][0]["recorded_at"] = (
        _NOW - timedelta(seconds=1)
    ).isoformat()
    with pytest.raises(Exception, match="summary_digest"):
        load_conformance_report(tampered_timestamp)

    tampered_platform = copy.deepcopy(data)
    tampered_platform["platform"] = "linux"
    with pytest.raises(Exception, match="platform"):
        load_conformance_report(tampered_platform)

    tampered_digest = copy.deepcopy(data)
    tampered_digest["report_digest"] = "f" * 64
    with pytest.raises(Exception, match="report_digest"):
        load_conformance_report(tampered_digest)

    invalid_status = copy.deepcopy(data)
    invalid_status["suite_results"][0]["results"][0]["result"] = "not-a-status"
    with pytest.raises(Exception, match="invalid test result"):
        load_conformance_report(invalid_status)


def test_forged_report_counts_are_rejected() -> None:
    data = _report(_evaluate()).to_dict()
    data["passed"] = 99
    with pytest.raises(Exception, match="derived report counts"):
        load_conformance_report(data)


def test_report_unknown_missing_and_duplicate_json_fields_are_rejected() -> None:
    data = _report(_evaluate()).to_dict()
    data["unknown"] = True
    with pytest.raises(Exception, match="unknown key"):
        load_conformance_report(data)

    data = _report(_evaluate()).to_dict()
    del data["report_digest"]
    with pytest.raises(Exception, match="missing required key"):
        load_conformance_report(data)

    data = _report(_evaluate()).to_dict()
    text = json.dumps(data)
    text = text[:-1] + ',"backend_id":"duplicate"}'
    with pytest.raises(Exception, match="duplicate JSON key"):
        load_conformance_report(text)


def test_malformed_report_json_is_rejected() -> None:
    with pytest.raises(Exception, match="malformed JSON"):
        load_conformance_report("{not json")


def test_conformance_report_digest_binds_platform_and_results() -> None:
    first = _report(_evaluate())
    first_id = _SUITE.applicable_test_ids("win32")[0]
    second = _report(_evaluate(outcomes={first_id: Result.FAILED}))
    assert first.report_digest != second.report_digest


def test_conformance_specs_and_catalog_are_immutable() -> None:
    assert isinstance(STANDARD_SUITES, tuple)
    assert isinstance(STANDARD_TESTS_BY_ID["resource.memory_limit"], ConformanceTestSpec)
    with pytest.raises(FrozenInstanceError):
        _SUITE.version = "9.9.9"  # type: ignore[misc]
    with pytest.raises(TypeError):
        STANDARD_TESTS_BY_ID["forged"] = STANDARD_TESTS_BY_ID["resource.memory_limit"]  # type: ignore[index]


def test_no_conformance_runner_is_exposed() -> None:
    assert not hasattr(conformance_module, "ConformanceTestRunner")
    assert not hasattr(conformance_module, "run_all_conformance_suites")


def test_aggregation_triggers_no_process_or_native_audit_events() -> None:
    observed: list[str] = []
    active = [True]

    def hook(event: str, args: tuple[object, ...]) -> None:
        if active[0] and event.startswith(
            (
                "subprocess.",
                "ctypes.",
                "os.system",
                "os.exec",
                "os.spawn",
                "os.posix_spawn",
            )
        ):
            observed.append(event)

    sys.addaudithook(hook)
    try:
        _evaluate()
    finally:
        active[0] = False
    assert observed == []


def test_suite_result_platform_mismatch_is_rejected_by_report() -> None:
    suite = _evaluate(platform="win32")
    with pytest.raises(Exception, match="platform"):
        ConformanceReport(
            backend_id="test-backend",
            backend_version="1.0.0",
            backend_kind=BackendKind.VM,
            suite_results=(suite,),
            platform="linux",
            generated_at=_GENERATED,
        )


def test_report_serialization_has_no_runner_side_effects() -> None:
    report = _report(_evaluate())
    serialized: dict[str, Any] = report.to_dict()
    assert serialized["report_digest"] == report.report_digest
    assert serialized["not_run"] == 0


def test_unknown_suite_test_id_fails_closed() -> None:
    suite = ConformanceSuiteSpec(
        suite_id="custom",
        name="Custom",
        description="No execution.",
        version="1.0.0",
        category="conformance",
        tests=("unknown.test",),
        platform="windows",
    )
    with pytest.raises(ContractValidationError, match="unknown test ID"):
        suite.applicable_test_ids("windows")

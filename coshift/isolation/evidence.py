"""Evidence contracts for resource enforcement and escape resistance testing.

These contracts describe self-reported evidence records. They are
integrity-checked but unauthenticated: a SHA-256 digest detects modification,
but it does not prove who produced a record or that a real test was executed.
M1.4.2 does not execute tests, start processes, load native libraries, or
execute analyzed source.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from coshift.isolation._integrity import (
    canonical_timestamp,
    parse_timestamp,
    require_exact_keys,
    require_nonempty_str,
    require_sha256,
    sha256_canonical,
    sha256_hex,
)
from coshift.isolation.errors import ContractValidationError

_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
_TEST_RESULT_KEYS = (
    "test_id",
    "result",
    "duration_ms",
    "details",
    "evidence",
    "evidence_digest",
    "severity",
    "recorded_at",
)
_SUITE_RESULT_KEYS = (
    "suite_id",
    "suite_name",
    "platform",
    "category",
    "version",
    "started_at",
    "completed_at",
    "results",
    "summary_digest",
    "passed",
    "failed",
    "skipped",
    "errors",
    "not_run",
)


def _validate_timestamp(value: object, name: str) -> datetime:
    try:
        return parse_timestamp(value, name, error_type=ContractValidationError)
    except ContractValidationError:
        raise
    except ValueError as exc:  # pragma: no cover - defensive conversion
        raise ContractValidationError(str(exc)) from exc


class TestResult(Enum):
    """Outcome of one test record.

    ``NOT_RUN`` is distinct from ``SKIPPED`` so an incomplete suite cannot be
    mistaken for a suite that deliberately skipped a test. Neither state ever
    contributes to the passed count.
    """

    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"
    ERROR = "error"
    NOT_RUN = "not_run"


class TestSuiteCategory(Enum):
    """Category of conformance or resistance test suite."""

    RESOURCE_ENFORCEMENT = "resource_enforcement"
    FILESYSTEM_ISOLATION = "filesystem_isolation"
    NETWORK_ISOLATION = "network_isolation"
    PROCESS_ISOLATION = "process_isolation"
    ESCAPE_RESISTANCE = "escape_resistance"
    CONFORMANCE = "conformance"
    REGRESSION = "regression"


class ConformanceOutcome(Enum):
    """Fail-closed aggregation outcome for a suite or report."""

    PASSED = "passed"
    FAILED = "failed"
    INSUFFICIENT = "insufficient"


@dataclass(frozen=True, slots=True)
class TestCase:
    """A single test case specification in a resistance test suite."""

    test_id: str
    name: str
    description: str
    category: str
    severity: str

    def __post_init__(self) -> None:
        if type(self) is not TestCase:
            raise ContractValidationError("subclasses not accepted")
        require_nonempty_str(
            self.test_id,
            "test_id",
            error_type=ContractValidationError,
        )
        require_nonempty_str(self.name, "name", error_type=ContractValidationError)
        if not isinstance(self.description, str):
            raise ContractValidationError("description must be a string")
        require_nonempty_str(
            self.category,
            "category",
            error_type=ContractValidationError,
        )
        if self.severity not in _SEVERITIES:
            raise ContractValidationError(
                "severity must be one of: critical, high, medium, low, info"
            )


@dataclass(frozen=True, slots=True)
class TestResultEntry:
    """Immutable result of one already-executed or already-supplied test.

    Constructing this object does not execute anything. A PASSED result requires
    non-empty evidence bytes. The evidence digest is always recomputed from the
    bytes; a supplied digest is accepted only when it matches.
    """

    test_id: str
    result: TestResult
    duration_ms: int
    details: str = ""
    evidence: bytes = b""
    evidence_digest: str = ""
    severity: str = "critical"
    recorded_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        if type(self) is not TestResultEntry:
            raise ContractValidationError("subclasses not accepted")
        require_nonempty_str(
            self.test_id,
            "test_id",
            error_type=ContractValidationError,
        )
        if not isinstance(self.result, TestResult):
            raise ContractValidationError("result must be a TestResult")
        if type(self.duration_ms) is not int or self.duration_ms < 0:
            raise ContractValidationError("duration_ms must be a non-negative integer")
        if not isinstance(self.details, str):
            raise ContractValidationError("details must be a string")
        if not isinstance(self.evidence, bytes):
            raise ContractValidationError("evidence must be bytes")
        if self.severity not in _SEVERITIES:
            raise ContractValidationError(
                "severity must be one of: critical, high, medium, low, info"
            )
        if not isinstance(self.recorded_at, datetime):
            raise ContractValidationError("recorded_at must be a datetime")
        if self.recorded_at.tzinfo is None or self.recorded_at.utcoffset() is None:
            raise ContractValidationError("recorded_at must be timezone-aware")
        if self.result is TestResult.PASSED and not self.evidence:
            raise ContractValidationError(
                "PASSED requires non-empty evidence; an empty claim is not proof"
            )
        expected = sha256_hex(self.evidence)
        if self.evidence_digest == "":
            object.__setattr__(self, "evidence_digest", expected)
        elif require_sha256(
            self.evidence_digest,
            "evidence_digest",
            error_type=ContractValidationError,
        ) != expected:
            raise ContractValidationError("evidence_digest does not match evidence")

    def canonical_payload(self) -> dict[str, Any]:
        """Return the complete security-relevant payload bound by digests."""
        return {
            "test_id": self.test_id,
            "result": self.result.value,
            "duration_ms": self.duration_ms,
            "details": self.details,
            "evidence_digest": self.evidence_digest,
            "severity": self.severity,
            "recorded_at": canonical_timestamp(
                self.recorded_at,
                "recorded_at",
            ),
        }

    def fingerprint(self) -> str:
        """Return an integrity fingerprint, not an authenticity proof."""
        return sha256_canonical(self.canonical_payload())

    def is_authenticated(self) -> bool:
        """Return False: result records are self-reported and unsigned."""
        return False

    def to_dict(self) -> dict[str, Any]:
        """Return a fresh JSON-compatible representation including evidence."""
        return {
            "test_id": self.test_id,
            "result": self.result.value,
            "duration_ms": self.duration_ms,
            "details": self.details,
            "evidence": base64.b64encode(self.evidence).decode("ascii"),
            "evidence_digest": self.evidence_digest,
            "severity": self.severity,
            "recorded_at": canonical_timestamp(self.recorded_at, "recorded_at"),
        }

    @classmethod
    def from_dict(cls, data: object) -> TestResultEntry:
        """Revalidate a result record from untrusted mapping data."""
        require_exact_keys(
            data,
            _TEST_RESULT_KEYS,
            error_type=ContractValidationError,
        )
        assert isinstance(data, Mapping)
        encoded_evidence = data.get("evidence")
        if not isinstance(encoded_evidence, str):
            raise ContractValidationError("evidence must be a base64 string")
        try:
            evidence = base64.b64decode(encoded_evidence, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ContractValidationError("evidence must be valid base64") from exc
        result_value = data.get("result")
        if not isinstance(result_value, str):
            raise ContractValidationError("result must be a TestResult value")
        try:
            result = TestResult(result_value)
        except ValueError as exc:
            raise ContractValidationError(
                f"invalid test result: {result_value!r}"
            ) from exc
        return cls(
            test_id=require_nonempty_str(
                data.get("test_id"),
                "test_id",
                error_type=ContractValidationError,
            ),
            result=result,
            duration_ms=_require_int(data.get("duration_ms"), "duration_ms"),
            details=_require_str(data.get("details"), "details"),
            evidence=evidence,
            evidence_digest=require_sha256(
                data.get("evidence_digest"),
                "evidence_digest",
                error_type=ContractValidationError,
            ),
            severity=_require_severity(data.get("severity")),
            recorded_at=_validate_timestamp(data.get("recorded_at"), "recorded_at"),
        )


def _require_str(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise ContractValidationError(f"{name} must be a string")
    return value


def _require_int(value: object, name: str) -> int:
    if type(value) is not int or value < 0:
        raise ContractValidationError(f"{name} must be a non-negative integer")
    return value


def _require_severity(value: object) -> str:
    if not isinstance(value, str) or value not in _SEVERITIES:
        raise ContractValidationError(
            "severity must be one of: critical, high, medium, low, info"
        )
    return value


@dataclass(frozen=True, slots=True)
class TestSuiteResult:
    """Immutable aggregation of already-supplied test results.

    Counts, pass rate, outcome, and digest are derived from the result records.
    No caller can supply aggregate counts or a trusted digest. The pass-rate
    denominator is the total number of records, including skipped and not-run
    records. An empty or all-skipped suite therefore has a pass rate of 0.0 and
    an outcome of INSUFFICIENT.
    """

    suite_id: str
    category: TestSuiteCategory
    version: str
    started_at: datetime
    completed_at: datetime
    results: tuple[TestResultEntry, ...]
    suite_name: str = ""
    platform: str = ""
    summary_digest: str = field(init=False)
    passed: int = field(init=False)
    failed: int = field(init=False)
    skipped: int = field(init=False)
    errors: int = field(init=False)
    not_run: int = field(init=False)

    def __post_init__(self) -> None:
        if type(self) is not TestSuiteResult:
            raise ContractValidationError("subclasses not accepted")
        require_nonempty_str(
            self.suite_id,
            "suite_id",
            error_type=ContractValidationError,
        )
        if not isinstance(self.category, TestSuiteCategory):
            raise ContractValidationError("category must be a TestSuiteCategory")
        require_nonempty_str(
            self.version,
            "version",
            error_type=ContractValidationError,
        )
        if not isinstance(self.suite_name, str):
            raise ContractValidationError("suite_name must be a string")
        if not isinstance(self.platform, str):
            raise ContractValidationError("platform must be a string")
        started_at = _validate_timestamp(self.started_at, "started_at")
        completed_at = _validate_timestamp(self.completed_at, "completed_at")
        if completed_at <= started_at:
            raise ContractValidationError("completed_at must be after started_at")
        if not isinstance(self.results, tuple):
            raise ContractValidationError("results must be a tuple")
        test_ids: set[str] = set()
        for entry in self.results:
            if type(entry) is not TestResultEntry:
                raise ContractValidationError(
                    "results must contain TestResultEntry instances"
                )
            if entry.test_id in test_ids:
                raise ContractValidationError(
                    f"duplicate test ID: {entry.test_id!r}"
                )
            test_ids.add(entry.test_id)
            recorded_at = _validate_timestamp(entry.recorded_at, "recorded_at")
            if recorded_at < started_at or recorded_at > completed_at:
                raise ContractValidationError(
                    f"test {entry.test_id!r} timestamp is outside the suite interval"
                )

        entries = tuple(self.results)
        passed = sum(entry.result is TestResult.PASSED for entry in entries)
        failed = sum(entry.result is TestResult.FAILED for entry in entries)
        skipped = sum(entry.result is TestResult.SKIPPED for entry in entries)
        errors = sum(entry.result is TestResult.ERROR for entry in entries)
        not_run = sum(entry.result is TestResult.NOT_RUN for entry in entries)

        payload = {
            "suite_id": self.suite_id,
            "suite_name": self.suite_name,
            "platform": self.platform,
            "category": self.category.value,
            "version": self.version,
            "started_at": canonical_timestamp(started_at, "started_at"),
            "completed_at": canonical_timestamp(completed_at, "completed_at"),
            "results": [entry.canonical_payload() for entry in entries],
        }
        object.__setattr__(self, "started_at", started_at)
        object.__setattr__(self, "completed_at", completed_at)
        object.__setattr__(self, "passed", passed)
        object.__setattr__(self, "failed", failed)
        object.__setattr__(self, "skipped", skipped)
        object.__setattr__(self, "errors", errors)
        object.__setattr__(self, "not_run", not_run)
        object.__setattr__(self, "summary_digest", sha256_canonical(payload))

    @property
    def total(self) -> int:
        """Total result records, including skipped and not-run records."""
        return len(self.results)

    @property
    def executed(self) -> int:
        """Records with PASSED, FAILED, or ERROR outcomes."""
        return self.passed + self.failed + self.errors

    def pass_rate(self) -> float:
        """Return ``passed / total``; zero for an empty or all-skipped suite."""
        if self.total == 0:
            return 0.0
        return self.passed / self.total

    def execution_rate(self) -> float:
        """Return ``executed / total``; zero for an empty suite."""
        if self.total == 0:
            return 0.0
        return self.executed / self.total

    def outcome(self) -> ConformanceOutcome:
        """Return a fail-closed aggregation outcome."""
        if self.failed or self.errors:
            return ConformanceOutcome.FAILED
        if self.total == 0 or self.skipped or self.not_run:
            return ConformanceOutcome.INSUFFICIENT
        if self.passed == self.total:
            return ConformanceOutcome.PASSED
        return ConformanceOutcome.INSUFFICIENT

    def has_critical_failures(self) -> bool:
        """Return whether a critical/high test did not pass.

        Skipped, error, not-run, and failed critical tests all block success.
        """
        return any(
            entry.result is not TestResult.PASSED
            and entry.severity in {"critical", "high"}
            for entry in self.results
        )

    def is_authenticated(self) -> bool:
        """Return False: suite results aggregate self-reported records."""
        return False

    def to_dict(self) -> dict[str, Any]:
        """Return a fresh JSON-compatible representation including counts."""
        return {
            "suite_id": self.suite_id,
            "suite_name": self.suite_name,
            "platform": self.platform,
            "category": self.category.value,
            "version": self.version,
            "started_at": canonical_timestamp(self.started_at, "started_at"),
            "completed_at": canonical_timestamp(self.completed_at, "completed_at"),
            "results": [entry.to_dict() for entry in self.results],
            "summary_digest": self.summary_digest,
            "passed": self.passed,
            "failed": self.failed,
            "skipped": self.skipped,
            "errors": self.errors,
            "not_run": self.not_run,
        }

    @classmethod
    def from_dict(cls, data: object) -> TestSuiteResult:
        """Revalidate an untrusted suite record and recompute every aggregate."""
        require_exact_keys(
            data,
            _SUITE_RESULT_KEYS,
            error_type=ContractValidationError,
        )
        assert isinstance(data, Mapping)
        category_value = data.get("category")
        if not isinstance(category_value, str):
            raise ContractValidationError("category must be a TestSuiteCategory value")
        try:
            category = TestSuiteCategory(category_value)
        except ValueError as exc:
            raise ContractValidationError(
                f"invalid suite category: {category_value!r}"
            ) from exc
        raw_results = data.get("results")
        if not isinstance(raw_results, (list, tuple)):
            raise ContractValidationError("results must be a sequence")
        results = tuple(TestResultEntry.from_dict(item) for item in raw_results)
        suite = cls(
            suite_id=require_nonempty_str(
                data.get("suite_id"),
                "suite_id",
                error_type=ContractValidationError,
            ),
            suite_name=_require_str(data.get("suite_name"), "suite_name"),
            platform=_require_str(data.get("platform"), "platform"),
            category=category,
            version=require_nonempty_str(
                data.get("version"),
                "version",
                error_type=ContractValidationError,
            ),
            started_at=_validate_timestamp(data.get("started_at"), "started_at"),
            completed_at=_validate_timestamp(data.get("completed_at"), "completed_at"),
            results=results,
        )
        supplied_digest = require_sha256(
            data.get("summary_digest"),
            "summary_digest",
            error_type=ContractValidationError,
        )
        if supplied_digest != suite.summary_digest:
            raise ContractValidationError(
                "summary_digest does not match the suite results"
            )
        for name in ("passed", "failed", "skipped", "errors", "not_run"):
            if _require_int(data.get(name), name) != getattr(suite, name):
                raise ContractValidationError(
                    f"{name} does not match the derived result counts"
                )
        return suite


@dataclass(frozen=True, slots=True)
class ResourceEnforcementTest:
    """Unverified self-report that a resource limit was exercised.

    A PASSED claim requires a non-empty evidence payload and an observed limit.
    This contract is not proof of enforcement; it is integrity-checked metadata.
    """

    test_suite: str
    limit_type: str
    limit_value: int
    test_method: str
    result: TestResult
    observed_limit: int | None = None
    evidence: bytes = b""
    evidence_digest: str = ""
    tested_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        if type(self) is not ResourceEnforcementTest:
            raise ContractValidationError("subclasses not accepted")
        require_nonempty_str(
            self.test_suite,
            "test_suite",
            error_type=ContractValidationError,
        )
        require_nonempty_str(
            self.limit_type,
            "limit_type",
            error_type=ContractValidationError,
        )
        if type(self.limit_value) is not int or self.limit_value < 0:
            raise ContractValidationError("limit_value must be a non-negative integer")
        require_nonempty_str(
            self.test_method,
            "test_method",
            error_type=ContractValidationError,
        )
        if not isinstance(self.result, TestResult):
            raise ContractValidationError("result must be a TestResult")
        if self.observed_limit is not None:
            if type(self.observed_limit) is not int or self.observed_limit < 0:
                raise ContractValidationError(
                    "observed_limit must be a non-negative integer or None"
                )
        if not isinstance(self.evidence, bytes):
            raise ContractValidationError("evidence must be bytes")
        _validate_evidence_digest(self)
        tested_at = _validate_timestamp(self.tested_at, "tested_at")
        object.__setattr__(self, "tested_at", tested_at)
        if self.result is TestResult.PASSED:
            if not self.evidence:
                raise ContractValidationError("PASSED requires non-empty evidence")
            if self.observed_limit is None:
                raise ContractValidationError(
                    "PASSED requires an observed_limit value"
                )
            if self.observed_limit > self.limit_value:
                raise ContractValidationError(
                    "observed_limit must not exceed limit_value for PASSED result"
                )

    def fingerprint(self) -> str:
        """Return an integrity fingerprint, not an enforcement proof."""
        return sha256_canonical(
            {
                "test_suite": self.test_suite,
                "limit_type": self.limit_type,
                "limit_value": self.limit_value,
                "test_method": self.test_method,
                "result": self.result.value,
                "observed_limit": self.observed_limit,
                "evidence_digest": self.evidence_digest,
                "tested_at": canonical_timestamp(self.tested_at, "tested_at"),
            }
        )

    def is_authenticated(self) -> bool:
        """Return False: resource evidence is an unverified self-report."""
        return False


@dataclass(frozen=True, slots=True)
class EscapeResistanceEvidence:
    """Unverified self-report of an escape-resistance test."""

    test_id: str
    attack_vector: str
    attack_description: str
    mitigation_observed: str
    result: TestResult
    attack_details: str = ""
    evidence: bytes = b""
    evidence_digest: str = ""
    tested_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        if type(self) is not EscapeResistanceEvidence:
            raise ContractValidationError("subclasses not accepted")
        require_nonempty_str(
            self.test_id,
            "test_id",
            error_type=ContractValidationError,
        )
        require_nonempty_str(
            self.attack_vector,
            "attack_vector",
            error_type=ContractValidationError,
        )
        if not isinstance(self.attack_description, str):
            raise ContractValidationError("attack_description must be a string")
        require_nonempty_str(
            self.mitigation_observed,
            "mitigation_observed",
            error_type=ContractValidationError,
        )
        if not isinstance(self.result, TestResult):
            raise ContractValidationError("result must be a TestResult")
        if not isinstance(self.attack_details, str):
            raise ContractValidationError("attack_details must be a string")
        if not isinstance(self.evidence, bytes):
            raise ContractValidationError("evidence must be bytes")
        _validate_evidence_digest(self)
        tested_at = _validate_timestamp(self.tested_at, "tested_at")
        object.__setattr__(self, "tested_at", tested_at)
        if self.result is TestResult.PASSED and not self.evidence:
            raise ContractValidationError("PASSED requires non-empty evidence")

    def fingerprint(self) -> str:
        """Return an integrity fingerprint, not an escape-resistance proof."""
        return sha256_canonical(
            {
                "test_id": self.test_id,
                "attack_vector": self.attack_vector,
                "attack_description": self.attack_description,
                "mitigation_observed": self.mitigation_observed,
                "result": self.result.value,
                "attack_details": self.attack_details,
                "evidence_digest": self.evidence_digest,
                "tested_at": canonical_timestamp(self.tested_at, "tested_at"),
            }
        )

    def is_authenticated(self) -> bool:
        """Return False: escape evidence is an unverified self-report."""
        return False


def _validate_evidence_digest(
    record: ResourceEnforcementTest | EscapeResistanceEvidence,
) -> None:
    expected = sha256_hex(record.evidence)
    if record.evidence_digest == "":
        object.__setattr__(record, "evidence_digest", expected)
    elif require_sha256(
        record.evidence_digest,
        "evidence_digest",
        error_type=ContractValidationError,
    ) != expected:
        raise ContractValidationError("evidence_digest does not match evidence")


@dataclass(frozen=True, slots=True)
class SuiteEvidenceReport:
    """Integrity-checked, unauthenticated report for a single suite.

    This deliberately distinct name avoids ambiguity with the backend-level
    :class:`coshift.isolation.conformance.ConformanceReport`. The class has no
    trusted producer field beyond an informational ``issued_by`` string. It
    does not claim authenticity.
    """

    suite_id: str
    version: str
    category: TestSuiteCategory
    suite_digest: str
    results: TestSuiteResult
    issued_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    issued_by: str = ""

    def __post_init__(self) -> None:
        if type(self) is not SuiteEvidenceReport:
            raise ContractValidationError("subclasses not accepted")
        require_nonempty_str(
            self.suite_id,
            "suite_id",
            error_type=ContractValidationError,
        )
        require_nonempty_str(
            self.version,
            "version",
            error_type=ContractValidationError,
        )
        if not isinstance(self.category, TestSuiteCategory):
            raise ContractValidationError("category must be a TestSuiteCategory")
        require_sha256(
            self.suite_digest,
            "suite_digest",
            error_type=ContractValidationError,
        )
        if not isinstance(self.results, TestSuiteResult):
            raise ContractValidationError("results must be a TestSuiteResult")
        if self.results.suite_id != self.suite_id:
            raise ContractValidationError("suite_id does not match results.suite_id")
        if self.results.version != self.version:
            raise ContractValidationError("version does not match results.version")
        if self.results.category is not self.category:
            raise ContractValidationError("category does not match results.category")
        if self.suite_digest != self.results.summary_digest:
            raise ContractValidationError(
                "suite_digest does not match the suite result digest"
            )
        issued_at = _validate_timestamp(self.issued_at, "issued_at")
        object.__setattr__(self, "issued_at", issued_at)
        if not isinstance(self.issued_by, str):
            raise ContractValidationError("issued_by must be a string")

    def fingerprint(self) -> str:
        """Return an integrity fingerprint; this is not a signature."""
        return sha256_canonical(
            {
                "suite_id": self.suite_id,
                "version": self.version,
                "category": self.category.value,
                "suite_digest": self.suite_digest,
                "results_digest": self.results.summary_digest,
                "issued_at": canonical_timestamp(self.issued_at, "issued_at"),
                "issued_by": self.issued_by,
            }
        )

    def pass_rate(self) -> float:
        return self.results.pass_rate()

    def outcome(self) -> ConformanceOutcome:
        return self.results.outcome()

    def is_authenticated(self) -> bool:
        """Return False: no trusted evidence producer is implemented."""
        return False


__all__ = [
    "ConformanceOutcome",
    "EscapeResistanceEvidence",
    "ResourceEnforcementTest",
    "SuiteEvidenceReport",
    "TestCase",
    "TestResult",
    "TestResultEntry",
    "TestSuiteCategory",
    "TestSuiteResult",
]

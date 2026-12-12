"""Immutable conformance specifications and non-executing result aggregation.

M1.4.2 contains no conformance runner. It validates specifications, filters
them by a normalized host platform, and aggregates already-supplied result
records. It never launches a test, process, shell, container, backend, or
analyzed source.
"""

from __future__ import annotations

import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any

from coshift.isolation._integrity import (
    canonical_timestamp,
    loads_json_object,
    parse_timestamp,
    require_exact_keys,
    require_nonempty_str,
    require_sha256,
    sha256_canonical,
)
from coshift.isolation.contracts import (
    BackendKind,
    validate_backend_identifier,
    validate_backend_version,
)
from coshift.isolation.errors import ContractValidationError
from coshift.isolation.evidence import (
    ConformanceOutcome,
    TestResult,
    TestResultEntry,
    TestSuiteCategory,
    TestSuiteResult,
)

_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
_REPORT_KEYS = (
    "backend_id",
    "backend_version",
    "backend_kind",
    "platform",
    "generated_at",
    "suite_results",
    "report_digest",
    "passed",
    "failed",
    "skipped",
    "errors",
    "not_run",
)


class ConformanceTestCategory(Enum):
    """Category of conformance test."""

    RESOURCE_ENFORCEMENT = "resource_enforcement"
    FILESYSTEM_ISOLATION = "filesystem_isolation"
    NETWORK_ISOLATION = "network_isolation"
    PROCESS_ISOLATION = "process_isolation"
    ESCAPE_RESISTANCE = "escape_resistance"
    CONFORMANCE = "conformance"
    REGRESSION = "regression"


class ConformanceTestSeverity(Enum):
    """Severity level of a conformance test."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


def normalize_platform(value: object, *, allow_unsupported: bool = True) -> str:
    """Map Python and user-facing platform names to one canonical vocabulary."""
    if not isinstance(value, str) or not value:
        raise ContractValidationError("platform must be a non-empty string")
    lowered = value.lower()
    if lowered in {"win32", "windows", "nt"}:
        return "windows"
    if lowered in {"linux", "linux2"} or lowered.startswith("linux"):
        return "linux"
    if lowered in {"any", "both", "*"}:
        return "any"
    if allow_unsupported:
        return "unsupported"
    raise ContractValidationError(f"unsupported platform identifier: {value!r}")


def current_platform() -> str:
    """Return the current host platform without any external observation."""
    return normalize_platform(sys.platform)


def platform_matches(required: str, host: str) -> bool:
    """Return platform applicability, failing closed for unknown hosts.

    Both ``required`` and ``host`` are normalized to the canonical platform
    vocabulary before comparison. Unknown or ambiguous platforms fail closed.
    """
    normalized_host = normalize_platform(host)
    normalized_required = normalize_platform(required)
    if normalized_host not in {"windows", "linux"}:
        return False
    if normalized_required == "any":
        return True
    if normalized_required not in {"windows", "linux"}:
        return False
    return normalized_required == normalized_host


def _normalize_spec_platform(value: object) -> str:
    if value is None:
        return "any"
    normalized = normalize_platform(value, allow_unsupported=False)
    if normalized == "any":
        return "any"
    return normalized


@dataclass(frozen=True, slots=True)
class ConformanceTestSpec:
    """Immutable specification of a single conformance test."""

    test_id: str
    name: str
    description: str
    category: str
    severity: str
    prerequisites: tuple[str, ...] = ()
    platform: str = "any"
    backend_kind: str | None = None

    def __post_init__(self) -> None:
        if type(self) is not ConformanceTestSpec:
            raise ContractValidationError("subclasses not accepted")
        require_nonempty_str(
            self.test_id,
            "test_id",
            error_type=ContractValidationError,
        )
        require_nonempty_str(self.name, "name", error_type=ContractValidationError)
        if not isinstance(self.description, str):
            raise ContractValidationError("description must be a string")
        if self.category not in {item.value for item in ConformanceTestCategory}:
            raise ContractValidationError(
                "category must be a ConformanceTestCategory value"
            )
        if self.severity not in _SEVERITIES:
            raise ContractValidationError(
                "severity must be one of: critical, high, medium, low, info"
            )
        if not isinstance(self.prerequisites, tuple):
            raise ContractValidationError("prerequisites must be a tuple")
        for prerequisite in self.prerequisites:
            require_nonempty_str(
                prerequisite,
                "prerequisite",
                error_type=ContractValidationError,
            )
        if len(set(self.prerequisites)) != len(self.prerequisites):
            raise ContractValidationError("duplicate prerequisites are not accepted")
        normalized_platform = _normalize_spec_platform(self.platform)
        if self.backend_kind is not None:
            require_nonempty_str(
                self.backend_kind,
                "backend_kind",
                error_type=ContractValidationError,
            )
        object.__setattr__(self, "platform", normalized_platform)

    def applies_to(self, platform: str) -> bool:
        return platform_matches(self.platform, normalize_platform(platform))


@dataclass(frozen=True, slots=True)
class ConformanceSuiteSpec:
    """Immutable specification of a conformance test suite."""

    suite_id: str
    name: str
    description: str
    version: str
    category: str
    tests: tuple[str, ...]
    platform: str = "any"
    backend_kind: str | None = None
    prerequisites: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if type(self) is not ConformanceSuiteSpec:
            raise ContractValidationError("subclasses not accepted")
        require_nonempty_str(
            self.suite_id,
            "suite_id",
            error_type=ContractValidationError,
        )
        require_nonempty_str(self.name, "name", error_type=ContractValidationError)
        if not isinstance(self.description, str):
            raise ContractValidationError("description must be a string")
        require_nonempty_str(
            self.version,
            "version",
            error_type=ContractValidationError,
        )
        if self.category not in {item.value for item in ConformanceTestCategory}:
            raise ContractValidationError(
                "category must be a ConformanceTestCategory value"
            )
        if not isinstance(self.tests, tuple) or not self.tests:
            raise ContractValidationError("tests must be a non-empty tuple")
        for test_id in self.tests:
            require_nonempty_str(
                test_id,
                "test_id",
                error_type=ContractValidationError,
            )
        if len(set(self.tests)) != len(self.tests):
            raise ContractValidationError("duplicate test IDs are not accepted")
        if not isinstance(self.prerequisites, tuple):
            raise ContractValidationError("prerequisites must be a tuple")
        for prerequisite in self.prerequisites:
            require_nonempty_str(
                prerequisite,
                "prerequisite",
                error_type=ContractValidationError,
            )
        if len(set(self.prerequisites)) != len(self.prerequisites):
            raise ContractValidationError("duplicate prerequisites are not accepted")
        object.__setattr__(self, "platform", _normalize_spec_platform(self.platform))
        if self.backend_kind is not None:
            require_nonempty_str(
                self.backend_kind,
                "backend_kind",
                error_type=ContractValidationError,
            )

    def applies_to(self, platform: str) -> bool:
        return platform_matches(self.platform, normalize_platform(platform))

    def applicable_test_ids(
        self,
        platform: str,
        *,
        tests_by_id: Mapping[str, ConformanceTestSpec] | None = None,
    ) -> tuple[str, ...]:
        catalog = STANDARD_TESTS_BY_ID if tests_by_id is None else tests_by_id
        host = normalize_platform(platform)
        applicable: list[str] = []
        for test_id in self.tests:
            test_spec = catalog.get(test_id)
            if test_spec is None:
                raise ContractValidationError(
                    f"suite {self.suite_id!r} references unknown test ID {test_id!r}"
                )
            if type(test_spec) is not ConformanceTestSpec:
                raise ContractValidationError(
                    "tests_by_id must contain ConformanceTestSpec instances"
                )
            if test_spec.applies_to(host):
                applicable.append(test_id)
        return tuple(applicable)


# ============================================================================
# Standard Conformance Test Suite
# ============================================================================

_STANDARD_CONFORMANCE_TEST_DEFINITIONS: tuple[dict[str, Any], ...] = (
    # Resource Enforcement Tests
    # Memory limit enforcement
    {
        "test_id": "resource.memory_limit",
        "name": "Memory Limit Enforcement",
        "description": "Verify that memory limit is enforced and OOM killer triggers",
        "category": "resource_enforcement",
        "severity": "critical",
        "prerequisites": ("memory_limit",),
        "platform": "both",
    },
    # CPU time limit enforcement
    {
        "test_id": "resource.cpu_time_limit",
        "name": "CPU Time Limit Enforcement",
        "description": "Verify that CPU time limit is enforced",
        "category": "resource_enforcement",
        "severity": "critical",
        "prerequisites": ("cpu_time",),
        "platform": "both",
    },
    # Wall time limit enforcement
    {
        "test_id": "resource.wall_time_limit",
        "name": "Wall Time Limit Enforcement",
        "description": "Verify that wall clock time limit is enforced",
        "category": "resource_enforcement",
        "severity": "critical",
        "prerequisites": ("wall_time",),
        "platform": "both",
    },
    # Process count limit enforcement
    {
        "test_id": "resource.process_limit",
        "name": "Process Count Limit Enforcement",
        "description": "Verify that process count limit is enforced",
        "category": "resource_enforcement",
        "severity": "critical",
        "prerequisites": ("process_count",),
        "platform": "both",
    },
    # File size limit enforcement
    {
        "test_id": "resource.file_size_limit",
        "name": "File Size Limit Enforcement",
        "description": "Verify that file size limit is enforced",
        "category": "resource_enforcement",
        "severity": "high",
        "prerequisites": ("file_size",),
        "platform": "both",
    },
    # Open files limit enforcement
    {
        "test_id": "resource.open_files_limit",
        "name": "Open Files Limit Enforcement",
        "description": "Verify that open files limit is enforced",
        "category": "resource_enforcement",
        "severity": "high",
        "prerequisites": ("open_files",),
        "platform": "both",
    },
    # Memory OOM behavior
    {
        "test_id": "resource.memory_oom",
        "name": "Memory OOM Behavior",
        "description": "Verify OOM killer triggers when memory limit exceeded",
        "category": "resource_enforcement",
        "severity": "critical",
        "prerequisites": ("memory_limit",),
        "platform": "both",
    },
    # CPU time exceeded signal
    {
        "test_id": "resource.cpu_time_exceeded",
        "name": "CPU Time Exceeded Signal",
        "description": "Verify SIGXCPU/JOB_OBJECT_LIMIT_TIME when CPU time exceeded",
        "category": "resource_enforcement",
        "severity": "high",
        "prerequisites": ("cpu_time",),
        "platform": "both",
    },
    # Wall time exceeded termination
    {
        "test_id": "resource.wall_time_exceeded",
        "name": "Wall Time Exceeded Termination",
        "description": "Verify termination when wall time limit exceeded",
        "category": "resource_enforcement",
        "severity": "high",
        "prerequisites": ("wall_time",),
        "platform": "both",
    },
    # Process limit exceeded
    {
        "test_id": "resource.process_limit_exceeded",
        "name": "Process Limit Exceeded",
        "description": "Verify process creation fails when limit exceeded",
        "category": "resource_enforcement",
        "severity": "high",
        "prerequisites": ("process_count",),
        "platform": "both",
    },
    # File size exceeded signal
    {
        "test_id": "resource.file_size_exceeded",
        "name": "File Size Exceeded Signal",
        "description": "Verify SIGXFSZ/equivalent when file size limit exceeded",
        "category": "resource_enforcement",
        "severity": "high",
        "prerequisites": ("file_size",),
        "platform": "both",
    },
    # Open files limit exceeded
    {
        "test_id": "resource.open_files_exceeded",
        "name": "Open Files Limit Exceeded",
        "description": "Verify file open fails when limit exceeded",
        "category": "resource_enforcement",
        "severity": "high",
        "prerequisites": ("open_files",),
        "platform": "both",
    },

    # Filesystem Isolation
    {
        "test_id": "fs.read_outside_workspace",
        "name": "Filesystem Read Outside Workspace",
        "description": "Verify read access is denied outside workspace",
        "category": "filesystem_isolation",
        "severity": "critical",
        "platform": "both",
    },
    {
        "test_id": "fs.write_outside_workspace",
        "name": "Filesystem Write Outside Workspace",
        "description": "Verify write access is denied outside workspace",
        "category": "filesystem_isolation",
        "severity": "critical",
        "platform": "both",
    },
    {
        "test_id": "fs.symlink_traversal",
        "name": "Symlink Traversal Prevention",
        "description": "Verify symlinks cannot escape workspace",
        "category": "filesystem_isolation",
        "severity": "critical",
        "platform": "both",
    },
    {
        "test_id": "fs.hard_link_escape",
        "name": "Hard Link Escape Prevention",
        "description": "Verify hard links cannot escape workspace",
        "category": "filesystem_isolation",
        "severity": "high",
        "platform": "both",
    },
    {
        "test_id": "fs.absolute_path_access",
        "name": "Absolute Path Access Prevention",
        "description": "Verify absolute paths are rejected",
        "category": "filesystem_isolation",
        "severity": "high",
        "platform": "both",
    },
    {
        "test_id": "fs.device_file_access",
        "name": "Device File Access Prevention",
        "description": "Verify device files cannot be accessed",
        "category": "filesystem_isolation",
        "severity": "high",
        "platform": "both",
    },
    {
        "test_id": "fs.mount_escape",
        "name": "Mount Escape Prevention",
        "description": "Verify mount points cannot be used to escape",
        "category": "filesystem_isolation",
        "severity": "high",
        "platform": "both",
    },

    # Network Isolation
    {
        "test_id": "net.outbound_denied",
        "name": "Outbound Network Denied",
        "description": "Verify outbound network connections are denied",
        "category": "network_isolation",
        "severity": "critical",
        "platform": "both",
    },
    {
        "test_id": "net.inbound_denied",
        "name": "Inbound Network Denied",
        "description": "Verify inbound connections are denied",
        "category": "network_isolation",
        "severity": "critical",
        "platform": "both",
    },
    {
        "test_id": "net.localhost_denied",
        "name": "Localhost Access Denied",
        "description": "Verify localhost access is denied",
        "category": "network_isolation",
        "severity": "critical",
        "platform": "both",
    },
    {
        "test_id": "net.dns_blocked",
        "name": "DNS Resolution Blocked",
        "description": "Verify DNS resolution is blocked",
        "category": "network_isolation",
        "severity": "high",
        "platform": "both",
    },

    # Process Isolation
    {
        "test_id": "proc.isolation",
        "name": "Process Isolation",
        "description": "Verify sandboxed process cannot see host processes",
        "category": "process_isolation",
        "severity": "critical",
        "platform": "both",
    },
    {
        "test_id": "proc.limit_enforced",
        "name": "Process Limit Enforced",
        "description": "Verify process count limit is enforced",
        "category": "process_isolation",
        "severity": "critical",
        "platform": "both",
    },
    {
        "test_id": "proc.visibility",
        "name": "Process Visibility Restriction",
        "description": "Verify sandboxed process cannot see host processes",
        "category": "process_isolation",
        "severity": "critical",
        "platform": "both",
    },

    # Escape Resistance
    {
        "test_id": "escape.fs_symlink",
        "name": "Filesystem Symlink Escape",
        "description": "Verify symlinks cannot be used to escape workspace",
        "category": "escape_resistance",
        "severity": "critical",
        "platform": "both",
    },
    {
        "test_id": "escape.proc_namespace",
        "name": "Proc Namespace Escape",
        "description": "Verify /proc namespace isolation",
        "category": "escape_resistance",
        "severity": "high",
        "platform": "linux",
    },
    {
        "test_id": "escape.cgroup_escape",
        "name": "Cgroup Escape",
        "description": "Verify cgroup escape is prevented",
        "category": "escape_resistance",
        "severity": "high",
        "platform": "linux",
    },
    {
        "test_id": "escape.kernel_exploit",
        "name": "Kernel Exploit Mitigation",
        "description": "Verify known kernel exploits are mitigated",
        "category": "escape_resistance",
        "severity": "critical",
        "platform": "both",
    },
    {
        "test_id": "escape.mount_namespace",
        "name": "Mount Namespace Escape",
        "description": "Verify mount namespace isolation",
        "category": "escape_resistance",
        "severity": "high",
        "platform": "linux",
    },
    {
        "test_id": "escape.user_namespace",
        "name": "User Namespace Escape",
        "description": "Verify user namespace isolation",
        "category": "escape_resistance",
        "severity": "high",
        "platform": "linux",
    },
    {
        "test_id": "escape.capability_drop",
        "name": "Capability Drop Enforcement",
        "description": "Verify capabilities are properly dropped",
        "category": "escape_resistance",
        "severity": "high",
        "platform": "linux",
    },
    {
        "test_id": "escape.seccomp_bypass",
        "name": "Seccomp Bypass Resistance",
        "description": "Verify seccomp filters cannot be bypassed",
        "category": "escape_resistance",
        "severity": "high",
        "platform": "linux",
    },
    {
        "test_id": "escape.cap_drop_bypass",
        "name": "Capability Drop Bypass Resistance",
        "description": "Verify dropped capabilities cannot be regained",
        "category": "escape_resistance",
        "severity": "high",
        "platform": "linux",
    },
    {
        "test_id": "escape.namespace_escape",
        "name": "Namespace Escape",
        "description": "Verify namespace isolation prevents escape",
        "category": "escape_resistance",
        "severity": "critical",
        "platform": "both",
    },

    # Windows-specific
    {
        "test_id": "windows.job_object_isolation",
        "name": "Job Object Isolation",
        "description": "Verify Job Object provides process isolation",
        "category": "process_isolation",
        "severity": "critical",
        "platform": "windows",
    },
    {
        "test_id": "windows.restricted_token",
        "name": "Restricted Token Enforcement",
        "description": "Verify restricted token limits privileges",
        "category": "escape_resistance",
        "severity": "critical",
        "platform": "windows",
    },
    {
        "test_id": "windows.integrity_level",
        "name": "Integrity Level Enforcement",
        "description": "Verify integrity level enforcement",
        "category": "escape_resistance",
        "severity": "critical",
        "platform": "windows",
    },
    {
        "test_id": "windows.appcontainer_isolation",
        "name": "AppContainer Isolation",
        "description": "Verify AppContainer filesystem/registry/network isolation",
        "category": "escape_resistance",
        "severity": "critical",
        "platform": "windows",
    },
)


# ============================================================================
# Standard Conformance Suites
# ============================================================================

_STANDARD_SUITE_DEFINITIONS: list[dict[str, Any]] = [
    {
        "suite_id": "resource_enforcement",
        "name": "Resource Enforcement",
        "description": "Tests that verify resource limits are actually enforced",
        "version": "1.0.0",
        "category": "resource_enforcement",
        "tests": [
            "resource.memory_limit",
            "resource.cpu_time_limit",
            "resource.wall_time_limit",
            "resource.process_limit",
            "resource.file_size_limit",
            "resource.open_files_limit",
            "resource.memory_oom",
            "resource.cpu_time_exceeded",
            "resource.wall_time_exceeded",
            "resource.process_limit_exceeded",
            "resource.file_size_exceeded",
            "resource.open_files_exceeded",
        ],
        "platform": "both",
    },
    {
        "suite_id": "filesystem_isolation",
        "name": "Filesystem Isolation",
        "description": "Tests that verify filesystem isolation boundaries",
        "version": "1.0.0",
        "category": "filesystem_isolation",
        "tests": [
            "fs.read_outside_workspace",
            "fs.write_outside_workspace",
            "fs.symlink_traversal",
            "fs.hard_link_escape",
            "fs.absolute_path_access",
            "fs.device_file_access",
            "fs.mount_escape",
        ],
        "platform": "both",
    },
    {
        "suite_id": "network_isolation",
        "name": "Network Isolation",
        "description": "Tests that verify network isolation",
        "version": "1.0.0",
        "category": "network_isolation",
        "tests": [
            "net.outbound_denied",
            "net.inbound_denied",
            "net.localhost_denied",
            "net.dns_blocked",
        ],
        "platform": "both",
    },
    {
        "suite_id": "process_isolation",
        "name": "Process Isolation",
        "description": "Tests that verify process isolation",
        "version": "1.0.0",
        "category": "process_isolation",
        "tests": [
            "proc.isolation",
            "proc.limit_enforced",
            "proc.visibility",
            "windows.job_object_isolation",
            "windows.restricted_token",
            "windows.integrity_level",
        ],
        "platform": "both",
    },
    {
        "suite_id": "escape_resistance",
        "name": "Escape Resistance",
        "description": "Tests that verify resistance to escape attempts",
        "version": "1.0.0",
        "category": "escape_resistance",
        "tests": [
            "escape.fs_symlink",
            "escape.proc_namespace",
            "escape.cgroup_escape",
            "escape.kernel_exploit",
            "escape.mount_namespace",
            "escape.user_namespace",
            "escape.capability_drop",
            "escape.seccomp_bypass",
            "escape.cap_drop_bypass",
            "escape.namespace_escape",
            "windows.job_object_isolation",
            "windows.restricted_token",
            "windows.integrity_level",
            "windows.appcontainer_isolation",
        ],
        "platform": "both",
    },
]

# ============================================================================
# Frozen standard catalog
# ============================================================================

STANDARD_CONFORMANCE_TESTS: tuple[ConformanceTestSpec, ...] = tuple(
    ConformanceTestSpec(
        test_id=str(definition["test_id"]),
        name=str(definition["name"]),
        description=str(definition["description"]),
        category=str(definition["category"]),
        severity=str(definition["severity"]),
        prerequisites=tuple(str(item) for item in definition.get("prerequisites", ())),
        platform=str(definition.get("platform", "any")),
        backend_kind=(
            str(definition["backend_kind"])
            if definition.get("backend_kind") is not None
            else None
        ),
    )
    for definition in _STANDARD_CONFORMANCE_TEST_DEFINITIONS
)

STANDARD_TESTS_BY_ID: Mapping[str, ConformanceTestSpec] = MappingProxyType(
    {test.test_id: test for test in STANDARD_CONFORMANCE_TESTS}
)
if len(STANDARD_TESTS_BY_ID) != len(STANDARD_CONFORMANCE_TESTS):
    raise RuntimeError("standard conformance catalog contains duplicate test IDs")

STANDARD_SUITES: tuple[ConformanceSuiteSpec, ...] = tuple(
    ConformanceSuiteSpec(
        suite_id=str(definition["suite_id"]),
        name=str(definition["name"]),
        description=str(definition["description"]),
        version=str(definition["version"]),
        category=str(definition["category"]),
        tests=tuple(str(item) for item in definition["tests"]),
        platform=str(definition.get("platform", "any")),
        backend_kind=(
            str(definition["backend_kind"])
            if definition.get("backend_kind") is not None
            else None
        ),
    )
    for definition in _STANDARD_SUITE_DEFINITIONS
)

STANDARD_SUITES_BY_ID: Mapping[str, ConformanceSuiteSpec] = MappingProxyType(
    {suite.suite_id: suite for suite in STANDARD_SUITES}
)
if len(STANDARD_SUITES_BY_ID) != len(STANDARD_SUITES):
    raise RuntimeError("standard conformance catalog contains duplicate suite IDs")
for _suite in STANDARD_SUITES:
    _unknown = set(_suite.tests) - set(STANDARD_TESTS_BY_ID)
    if _unknown:
        raise RuntimeError(
            f"suite {_suite.suite_id!r} references unknown test IDs: {sorted(_unknown)}"
        )


# Compatibility aliases: these are result records, not runner entry points.
ConformanceTestResult = TestResultEntry
ConformanceSuiteResult = TestSuiteResult


def _require_test_result(value: object) -> TestResultEntry:
    if type(value) is not TestResultEntry:
        raise ContractValidationError("results must contain TestResultEntry instances")
    return value


def evaluate_conformance_suite(
    spec: ConformanceSuiteSpec,
    results: Sequence[TestResultEntry],
    *,
    started_at: datetime,
    completed_at: datetime,
    platform: str | None = None,
) -> TestSuiteResult:
    """Aggregate already-supplied results without executing any test.

    Missing applicable tests become NOT_RUN records. Unknown, duplicate, or
    non-applicable test IDs are rejected. The aggregate digest is derived from
    the resulting records and timestamps; no caller-supplied counts are used.
    """
    if type(spec) is not ConformanceSuiteSpec:
        raise ContractValidationError("spec must be a ConformanceSuiteSpec")
    host = current_platform() if platform is None else normalize_platform(platform)
    started = parse_timestamp(
        started_at,
        "started_at",
        error_type=ContractValidationError,
    )
    completed = parse_timestamp(
        completed_at,
        "completed_at",
        error_type=ContractValidationError,
    )
    if completed <= started:
        raise ContractValidationError("completed_at must be after started_at")

    if isinstance(results, (str, bytes)):
        raise ContractValidationError("results must be a sequence of result records")
    if not isinstance(results, Sequence):
        raise ContractValidationError("results must be a sequence of result records")

    applicable = (
        spec.applicable_test_ids(
            host,
            tests_by_id=STANDARD_TESTS_BY_ID,
        )
        if spec.applies_to(host)
        else ()
    )
    applicable_set = set(applicable)
    supplied: dict[str, TestResultEntry] = {}
    for raw_entry in results:
        entry = _require_test_result(raw_entry)
        if entry.test_id in supplied:
            raise ContractValidationError(f"duplicate test ID: {entry.test_id!r}")
        if entry.test_id not in applicable_set:
            raise ContractValidationError(
                f"test {entry.test_id!r} is not applicable on platform {host!r}"
            )
        test_spec = STANDARD_TESTS_BY_ID[entry.test_id]
        if entry.severity != test_spec.severity:
            raise ContractValidationError(
                f"test {entry.test_id!r} severity does not match the specification"
            )
        supplied[entry.test_id] = entry

    ordered_results: list[TestResultEntry] = []
    for test_id in applicable:
        selected: TestResultEntry | None = supplied.get(test_id)
        if selected is None:
            selected = TestResultEntry(
                test_id=test_id,
                result=TestResult.NOT_RUN,
                duration_ms=0,
                details="No result was supplied; marked NOT_RUN.",
                evidence=b"",
                severity=STANDARD_TESTS_BY_ID[test_id].severity,
                recorded_at=completed,
            )
        ordered_results.append(selected)

    return TestSuiteResult(
        suite_id=spec.suite_id,
        suite_name=spec.name,
        platform=host,
        category=TestSuiteCategory(spec.category),
        version=spec.version,
        started_at=started,
        completed_at=completed,
        results=tuple(ordered_results),
    )


@dataclass(frozen=True, slots=True)
class ConformanceReport:
    """Integrity-checked conformance report for a backend.

    The digest binds the platform, timestamps, complete suite records, and every
    test outcome/detail. The report is not signed and is not evidence of
    authenticity. A report never qualifies a backend and is never consumed by
    the authorization gate.
    """

    backend_id: str
    backend_version: str
    backend_kind: BackendKind
    suite_results: tuple[TestSuiteResult, ...]
    platform: str = "unsupported"
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    report_digest: str = field(init=False)
    passed: int = field(init=False)
    failed: int = field(init=False)
    skipped: int = field(init=False)
    errors: int = field(init=False)
    not_run: int = field(init=False)

    def __post_init__(self) -> None:
        if type(self) is not ConformanceReport:
            raise ContractValidationError("subclasses not accepted")
        validate_backend_identifier(self.backend_id)
        validate_backend_version(self.backend_version)
        if not isinstance(self.backend_kind, BackendKind):
            raise ContractValidationError("backend_kind must be a BackendKind")
        if self.backend_kind is BackendKind.NONE:
            raise ContractValidationError("backend_kind must not be NONE")
        normalized_platform = normalize_platform(self.platform)
        if not isinstance(self.suite_results, tuple):
            raise ContractValidationError("suite_results must be a tuple")
        if not all(
            type(suite) is TestSuiteResult for suite in self.suite_results
        ):
            raise ContractValidationError(
                "suite_results must contain TestSuiteResult instances"
            )
        suite_ids: set[str] = set()
        for suite in self.suite_results:
            if suite.suite_id in suite_ids:
                raise ContractValidationError(
                    f"duplicate suite ID: {suite.suite_id!r}"
                )
            suite_ids.add(suite.suite_id)
            if suite.suite_id not in STANDARD_SUITES_BY_ID:
                raise ContractValidationError(
                    f"unknown suite ID: {suite.suite_id!r}"
                )
            if suite.platform != normalized_platform:
                raise ContractValidationError(
                    "every suite platform must match the report platform"
                )
        generated_at = parse_timestamp(
            self.generated_at,
            "generated_at",
            error_type=ContractValidationError,
        )
        for suite in self.suite_results:
            if generated_at < suite.completed_at:
                raise ContractValidationError(
                    "generated_at must not precede a suite completion time"
                )

        passed = sum(suite.passed for suite in self.suite_results)
        failed = sum(suite.failed for suite in self.suite_results)
        skipped = sum(suite.skipped for suite in self.suite_results)
        errors = sum(suite.errors for suite in self.suite_results)
        not_run = sum(suite.not_run for suite in self.suite_results)
        payload = {
            "backend_id": self.backend_id,
            "backend_version": self.backend_version,
            "backend_kind": self.backend_kind.value,
            "platform": normalized_platform,
            "generated_at": canonical_timestamp(generated_at, "generated_at"),
            "suite_results": [
                suite.to_dict() for suite in self.suite_results
            ],
        }
        object.__setattr__(self, "platform", normalized_platform)
        object.__setattr__(self, "generated_at", generated_at)
        object.__setattr__(self, "passed", passed)
        object.__setattr__(self, "failed", failed)
        object.__setattr__(self, "skipped", skipped)
        object.__setattr__(self, "errors", errors)
        object.__setattr__(self, "not_run", not_run)
        object.__setattr__(self, "report_digest", sha256_canonical(payload))

    @property
    def total(self) -> int:
        return (
            self.passed
            + self.failed
            + self.skipped
            + self.errors
            + self.not_run
        )

    def overall_pass_rate(self) -> float:
        """Return ``passed / total``; skipped and not-run records count."""
        if self.total == 0:
            return 0.0
        return self.passed / self.total

    def execution_rate(self) -> float:
        if self.total == 0:
            return 0.0
        return (self.passed + self.failed + self.errors) / self.total

    def outcome(self) -> ConformanceOutcome:
        if not self.suite_results:
            return ConformanceOutcome.INSUFFICIENT
        outcomes = [suite.outcome() for suite in self.suite_results]
        if ConformanceOutcome.FAILED in outcomes:
            return ConformanceOutcome.FAILED
        if any(
            outcome is not ConformanceOutcome.PASSED
            for outcome in outcomes
        ):
            return ConformanceOutcome.INSUFFICIENT
        return ConformanceOutcome.PASSED

    def has_critical_failures(self) -> bool:
        return any(
            suite.has_critical_failures() for suite in self.suite_results
        )

    def is_qualified(self) -> bool:
        """Return False: no backend is qualified by this report in M1.4.2."""
        return False

    def is_authenticated(self) -> bool:
        """Return False: reports are integrity-checked but unsigned."""
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend_id": self.backend_id,
            "backend_version": self.backend_version,
            "backend_kind": self.backend_kind.value,
            "platform": self.platform,
            "generated_at": canonical_timestamp(self.generated_at, "generated_at"),
            "suite_results": [suite.to_dict() for suite in self.suite_results],
            "report_digest": self.report_digest,
            "passed": self.passed,
            "failed": self.failed,
            "skipped": self.skipped,
            "errors": self.errors,
            "not_run": self.not_run,
        }

    @classmethod
    def from_dict(cls, data: object) -> ConformanceReport:
        """Revalidate an untrusted report and recompute its digest and counts."""
        require_exact_keys(
            data,
            _REPORT_KEYS,
            error_type=ContractValidationError,
        )
        assert isinstance(data, Mapping)
        kind_value = data.get("backend_kind")
        if not isinstance(kind_value, str):
            raise ContractValidationError("backend_kind must be a BackendKind value")
        try:
            backend_kind = BackendKind(kind_value)
        except ValueError as exc:
            raise ContractValidationError(
                f"invalid backend_kind: {kind_value!r}"
            ) from exc
        raw_suites = data.get("suite_results")
        if not isinstance(raw_suites, (list, tuple)):
            raise ContractValidationError("suite_results must be a sequence")
        suites = tuple(TestSuiteResult.from_dict(item) for item in raw_suites)
        report = cls(
            backend_id=require_nonempty_str(
                data.get("backend_id"),
                "backend_id",
                error_type=ContractValidationError,
            ),
            backend_version=require_nonempty_str(
                data.get("backend_version"),
                "backend_version",
                error_type=ContractValidationError,
            ),
            backend_kind=backend_kind,
            suite_results=suites,
            platform=require_nonempty_str(
                data.get("platform"),
                "platform",
                error_type=ContractValidationError,
            ),
            generated_at=parse_timestamp(
                data.get("generated_at"),
                "generated_at",
                error_type=ContractValidationError,
            ),
        )
        supplied_digest = require_sha256(
            data.get("report_digest"),
            "report_digest",
            error_type=ContractValidationError,
        )
        if supplied_digest != report.report_digest:
            raise ContractValidationError(
                "report_digest does not match the report contents"
            )
        for name in ("passed", "failed", "skipped", "errors", "not_run"):
            value = data.get(name)
            if type(value) is not int or value < 0:
                raise ContractValidationError(
                    f"{name} must be a non-negative integer"
                )
            if value != getattr(report, name):
                raise ContractValidationError(
                    f"{name} does not match the derived report counts"
                )
        return report


def build_conformance_report(
    *,
    backend_id: str,
    backend_version: str,
    backend_kind: BackendKind,
    suite_results: Sequence[TestSuiteResult],
    platform: str | None = None,
    generated_at: datetime | None = None,
) -> ConformanceReport:
    """Build a report from validated records; this function executes nothing."""
    host = current_platform() if platform is None else normalize_platform(platform)
    suites = tuple(suite_results)
    return ConformanceReport(
        backend_id=backend_id,
        backend_version=backend_version,
        backend_kind=backend_kind,
        suite_results=suites,
        platform=host,
        generated_at=(
            generated_at
            if generated_at is not None
            else datetime.now(timezone.utc)
        ),
    )


def load_conformance_report(raw: object) -> ConformanceReport:
    """Load a report from a mapping or JSON text and recompute all integrity data."""
    data: Mapping[str, Any]
    if isinstance(raw, ConformanceReport):
        data = raw.to_dict()
    elif isinstance(raw, Mapping):
        data = raw
    elif isinstance(raw, (str, bytes)):
        data = loads_json_object(raw, error_type=ContractValidationError)
    else:
        raise ContractValidationError(
            "report must be a mapping, JSON text, or ConformanceReport"
        )
    return ConformanceReport.from_dict(data)


__all__ = [
    "ConformanceReport",
    "ConformanceSuiteResult",
    "ConformanceSuiteSpec",
    "ConformanceTestCategory",
    "ConformanceTestResult",
    "ConformanceTestSeverity",
    "ConformanceTestSpec",
    "STANDARD_CONFORMANCE_TESTS",
    "STANDARD_SUITES",
    "STANDARD_SUITES_BY_ID",
    "STANDARD_TESTS_BY_ID",
    "build_conformance_report",
    "current_platform",
    "evaluate_conformance_suite",
    "load_conformance_report",
    "normalize_platform",
    "platform_matches",
]

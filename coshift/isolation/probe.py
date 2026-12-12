"""Read-only capability observation for M1.4.2+.

This module deliberately does not load native libraries, start external
processes, invoke shells, discover executables on ``PATH``, or modify host
state. Capability detection that would require any of those actions is
downgraded to UNKNOWN or UNAVAILABLE with an explicit reason.

Probe output is host observation only. It is not qualification evidence and it
cannot authorize execution. The M1.2 approval gate remains the sole
authorization path.
"""

from __future__ import annotations

import os
import struct
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any

from coshift.isolation._integrity import (
    canonical_timestamp,
    freeze_metadata,
    loads_json_object,
    parse_timestamp,
    require_exact_keys,
    require_nonempty_str,
    require_sha256,
    sha256_canonical,
    thaw_value,
)

PROBE_VERSION = "1.4.2"
SNAPSHOT_SCHEMA_VERSION = "1.4.2"
MAX_SNAPSHOT_AGE = timedelta(hours=24)
SNAPSHOT_FUTURE_TOLERANCE = timedelta(minutes=5)
_PLATFORM_METADATA_KEYS = (
    "system",
    "release",
    "version",
    "machine",
    "architecture",
    "python_version",
    "python_implementation",
    "byteorder",
)


def _require_str(value: object, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    return value


class ProbeState(Enum):
    """The only states a capability probe may report."""

    PRESENT = "present"
    ABSENT = "absent"
    UNKNOWN = "unknown"
    UNAVAILABLE = "unavailable"
    UNQUALIFIED = "unqualified"


@dataclass(frozen=True, slots=True)
class ProbeDefinition:
    """Static documentation for one capability probe identifier."""

    capability_id: str
    capability_name: str
    limitation: str

    def __post_init__(self) -> None:
        if type(self) is not ProbeDefinition:
            raise ValueError("subclasses not accepted")
        _require_str(self.capability_id, "capability_id")
        _require_str(self.capability_name, "capability_name")
        _require_str(self.limitation, "limitation")


_WINDOWS_PROBE_DEFINITIONS: tuple[ProbeDefinition, ...] = (
    ProbeDefinition(
        "windows.job_objects",
        "Windows Job Objects",
        "Requires native Job Object APIs. M1.4.2 does not load native APIs, "
        "so availability and behavior are not established.",
    ),
    ProbeDefinition(
        "windows.restricted_tokens",
        "Restricted Tokens",
        "Requires native token APIs. M1.4.2 does not open, create, or inspect "
        "tokens, so availability and behavior are not established.",
    ),
    ProbeDefinition(
        "windows.integrity_levels",
        "Integrity Levels",
        "Requires native token APIs. M1.4.2 does not inspect token integrity "
        "levels, so availability and behavior are not established.",
    ),
    ProbeDefinition(
        "windows.appcontainer",
        "AppContainer",
        "Requires native AppContainer APIs. API presence would not establish a "
        "usable or qualified sandbox, and profile creation is prohibited.",
    ),
    ProbeDefinition(
        "windows.hyper_v",
        "Hyper-V",
        "Requires privileged feature, firmware, or hypervisor inspection that "
        "M1.4.2 does not perform.",
    ),
    ProbeDefinition(
        "windows.sandbox",
        "Windows Sandbox",
        "Requires privileged feature inspection that M1.4.2 does not perform.",
    ),
    ProbeDefinition(
        "windows.wsl",
        "WSL/WSL2",
        "Requires invoking WSL or inspecting its runtime configuration. "
        "External command execution is prohibited.",
    ),
    ProbeDefinition(
        "container.docker",
        "Docker",
        "Requires invoking the Docker CLI or contacting a daemon. External "
        "command execution and network access are prohibited.",
    ),
    ProbeDefinition(
        "container.runtimes",
        "Container Runtimes",
        "Requires executable discovery or invocation on PATH. Neither is "
        "performed by M1.4.2.",
    ),
)

_LINUX_PROBE_DEFINITIONS: tuple[ProbeDefinition, ...] = (
    ProbeDefinition(
        "linux.namespaces",
        "Linux Namespaces",
        "No safe read-only namespace probe is implemented in M1.4.2.",
    ),
    ProbeDefinition(
        "linux.seccomp",
        "seccomp",
        "No safe read-only seccomp probe is implemented in M1.4.2.",
    ),
    ProbeDefinition(
        "linux.cgroups_v2",
        "cgroups v2",
        "No safe read-only cgroups v2 probe is implemented in M1.4.2.",
    ),
    ProbeDefinition(
        "linux.landlock",
        "Landlock",
        "No safe read-only Landlock probe is implemented in M1.4.2.",
    ),
    ProbeDefinition(
        "linux.gvisor",
        "gVisor (runsc)",
        "Requires runtime invocation. External command execution is prohibited.",
    ),
    ProbeDefinition(
        "linux.firecracker",
        "Firecracker",
        "Requires runtime invocation. External command execution is prohibited.",
    ),
    ProbeDefinition(
        "container.runtimes",
        "Container Runtimes",
        "Requires executable discovery or invocation on PATH. Neither is "
        "performed by M1.4.2.",
    ),
)

WINDOWS_PROBE_CATALOG = _WINDOWS_PROBE_DEFINITIONS
LINUX_PROBE_CATALOG = _LINUX_PROBE_DEFINITIONS
_PROBE_DEFINITION_BY_ID: dict[str, ProbeDefinition] = {
    definition.capability_id: definition
    for definition in (*_WINDOWS_PROBE_DEFINITIONS, *_LINUX_PROBE_DEFINITIONS)
}


def _is_supported_platform(platform: str) -> bool:
    return platform == "win32" or platform.startswith("linux")


def _platform_family(platform: str) -> str:
    if platform == "win32":
        return "windows"
    if platform.startswith("linux"):
        return "linux"
    return "unsupported"


def _validate_snapshot_metadata(
    platform: str,
    metadata: object,
    architecture: str,
) -> Mapping[str, Any]:
    if not isinstance(metadata, Mapping):
        raise ValueError("platform_metadata must be a mapping")
    try:
        require_exact_keys(metadata, _PLATFORM_METADATA_KEYS)
        frozen = freeze_metadata(metadata, "platform_metadata")
    except ValueError:
        raise
    for key in _PLATFORM_METADATA_KEYS:
        require_nonempty_str(frozen.get(key), f"platform_metadata.{key}")
    if frozen.get("architecture") != architecture:
        raise ValueError("architecture must match platform_metadata.architecture")
    system = str(frozen.get("system", "")).lower()
    family = _platform_family(platform)
    if family == "windows" and "windows" not in system:
        raise ValueError("platform_metadata.system is inconsistent with win32")
    if family == "linux" and "linux" not in system:
        raise ValueError("platform_metadata.system is inconsistent with linux")
    if family == "unsupported" and (
        "windows" in system or "linux" in system
    ):
        raise ValueError("platform_metadata.system is inconsistent with the platform")
    return frozen


def _validate_snapshot_freshness(
    probed_at: datetime,
    *,
    now: datetime | None,
    max_age: timedelta | None,
) -> None:
    current = datetime.now(timezone.utc) if now is None else now
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    current = current.astimezone(timezone.utc)
    if probed_at > current + SNAPSHOT_FUTURE_TOLERANCE:
        raise ValueError("snapshot timestamp is too far in the future")
    if max_age is not None:
        if not isinstance(max_age, timedelta) or max_age <= timedelta(0):
            raise ValueError("max_age must be a positive timedelta or None")
        if current - probed_at > max_age:
            raise ValueError("snapshot has expired")


def _validate_snapshot_capabilities(
    platform: str,
    capabilities: tuple[ProbeResult, ...],
    *,
    snapshot_probed_at: datetime | None = None,
) -> None:
    capability_ids = [capability.capability_id for capability in capabilities]
    if len(capability_ids) != len(set(capability_ids)):
        raise ValueError("duplicate capability IDs are not accepted")
    if not capabilities:
        raise ValueError("a capability snapshot must contain at least one result")
    if not _is_supported_platform(platform):
        actual_ids = set(capability_ids)
        if actual_ids != {"platform.unsupported"}:
            raise ValueError(
                "unsupported-platform snapshots may contain only platform.unsupported"
            )

    for capability in capabilities:
        if capability.probe_version != PROBE_VERSION:
            raise ValueError(
                "every capability result must use the current probe version"
            )
        if capability.platform != platform:
            raise ValueError("capability platform must match the snapshot platform")
        if snapshot_probed_at is not None and capability.probed_at > snapshot_probed_at:
            raise ValueError(
                "capability timestamp must not be later than the snapshot timestamp"
            )
        if capability.capability_id == "platform.unsupported":
            if _is_supported_platform(platform):
                raise ValueError(
                    "platform.unsupported is valid only on unsupported platforms"
                )
            if capability.state is not ProbeState.UNAVAILABLE:
                raise ValueError("platform.unsupported must be UNAVAILABLE")
            continue
        definition = _PROBE_DEFINITION_BY_ID.get(capability.capability_id)
        if definition is None:
            raise ValueError(
                f"unknown capability ID: {capability.capability_id!r}"
            )
        if capability.capability_name != definition.capability_name:
            raise ValueError(
                "capability_name does not match the registered probe definition"
            )
        family = _platform_family(platform)
        if capability.capability_id.startswith("windows.") and family != "windows":
            raise ValueError(
                "capability platform is inconsistent: Windows probe on a "
                "non-Windows snapshot"
            )
        if capability.capability_id.startswith("linux.") and family != "linux":
            raise ValueError(
                "capability platform is inconsistent: Linux probe on a "
                "non-Linux snapshot"
            )
        if family not in {"windows", "linux"}:
            raise ValueError("only platform.unsupported is valid on this platform")


def _validate_probe_result_state(
    platform: str,
    state: ProbeState,
    error: str | None,
    evidence: Mapping[str, Any],
) -> None:
    supported = platform == "win32" or platform.startswith("linux")
    if not supported and state is not ProbeState.UNAVAILABLE:
        raise ValueError(
            "unsupported platforms must report UNAVAILABLE for capability probes"
        )
    if state is not ProbeState.ABSENT:
        return
    if error is not None:
        raise ValueError("ABSENT must not be inferred from a probe error")
    for failure_key in ("error", "permission_denied", "timed_out", "query_failed"):
        if evidence.get(failure_key) not in (None, False, ""):
            raise ValueError(
                "ABSENT must not be inferred from a failed or incomplete observation"
            )


@dataclass(frozen=True, slots=True)
class ProbeResult:
    """Result of one capability probe.

    ``state`` must be a :class:`ProbeState` member. Plain strings such as
    ``"error"`` or ``"present_wsl2"`` are rejected so consumers cannot silently
    depend on states outside the five-state model. Evidence is recursively
    frozen so a validated result cannot be mutated after construction.
    """

    capability_id: str
    capability_name: str
    platform: str
    state: ProbeState
    evidence: Mapping[str, Any] = field(default_factory=dict)
    error: str | None = None
    probed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    probe_version: str = PROBE_VERSION

    def __post_init__(self) -> None:
        if type(self) is not ProbeResult:
            raise ValueError("subclasses not accepted")
        require_nonempty_str(self.capability_id, "capability_id")
        require_nonempty_str(self.capability_name, "capability_name")
        require_nonempty_str(self.platform, "platform")
        if not isinstance(self.state, ProbeState):
            raise ValueError("state must be a ProbeState")
        if not isinstance(self.evidence, Mapping):
            raise ValueError("evidence must be a mapping")
        if self.error is not None and not isinstance(self.error, str):
            raise ValueError("error must be a string or None")
        if not isinstance(self.probed_at, datetime):
            raise ValueError("probed_at must be a datetime")
        if self.probed_at.tzinfo is None or self.probed_at.utcoffset() is None:
            raise ValueError("probed_at must be timezone-aware")
        require_nonempty_str(self.probe_version, "probe_version")
        evidence = freeze_metadata(self.evidence, "evidence")
        _validate_probe_result_state(self.platform, self.state, self.error, evidence)
        object.__setattr__(self, "evidence", evidence)

    def to_dict(self) -> dict[str, Any]:
        """Return a fresh JSON-compatible representation of this result."""
        return {
            "capability_id": self.capability_id,
            "capability_name": self.capability_name,
            "platform": self.platform,
            "state": self.state.value,
            "evidence": thaw_value(self.evidence),
            "error": self.error,
            "probed_at": canonical_timestamp(self.probed_at, "probed_at"),
            "probe_version": self.probe_version,
        }


@dataclass(frozen=True, slots=True)
class CapabilitySnapshot:
    """Immutable, integrity-checked capability observation.

    The snapshot fingerprint detects modification only when the expected
    fingerprint is obtained independently. It is not a signature and does not
    authenticate the producer. This type is informational: it is not accepted
    by the authorization gate and cannot authorize execution.
    """

    schema_version: str
    platform: str
    platform_version: str
    architecture: str
    probe_version: str
    probed_at: datetime
    platform_metadata: Mapping[str, Any]
    probe_fingerprint: str
    capabilities: tuple[ProbeResult, ...]
    computed_fingerprint: str

    def __post_init__(self) -> None:
        if type(self) is not CapabilitySnapshot:
            raise ValueError("subclasses not accepted")
        if self.schema_version != SNAPSHOT_SCHEMA_VERSION:
            raise ValueError(
                f"schema_version must be {SNAPSHOT_SCHEMA_VERSION!r}"
            )
        require_nonempty_str(self.platform, "platform")
        if self.platform != _current_platform():
            raise ValueError(
                "snapshot platform does not match the current host platform"
            )
        require_nonempty_str(self.platform_version, "platform_version")
        require_nonempty_str(self.architecture, "architecture")
        require_nonempty_str(self.probe_version, "probe_version")
        if self.probe_version != PROBE_VERSION:
            raise ValueError(
                f"probe_version must be {PROBE_VERSION!r} for this snapshot schema"
            )
        if not isinstance(self.probed_at, datetime):
            raise ValueError("probed_at must be a datetime")
        if self.probed_at.tzinfo is None or self.probed_at.utcoffset() is None:
            raise ValueError("probed_at must be timezone-aware")
        metadata = _validate_snapshot_metadata(
            self.platform,
            self.platform_metadata,
            self.architecture,
        )
        object.__setattr__(self, "platform_metadata", metadata)
        if not isinstance(self.capabilities, tuple):
            raise ValueError("capabilities must be a tuple")
        if not all(isinstance(capability, ProbeResult) for capability in self.capabilities):
            raise ValueError("all capabilities must be ProbeResult instances")
        _validate_snapshot_capabilities(
            self.platform,
            self.capabilities,
            snapshot_probed_at=self.probed_at,
        )
        require_sha256(self.probe_fingerprint, "probe_fingerprint")
        require_sha256(self.computed_fingerprint, "computed_fingerprint")
        expected = self.compute_fingerprint()
        if self.probe_fingerprint != expected:
            raise ValueError("probe_fingerprint does not match the snapshot contents")
        if self.computed_fingerprint != expected:
            raise ValueError("computed_fingerprint does not match the snapshot contents")

    def get_capability(self, capability_id: str) -> ProbeResult | None:
        """Find a capability by its exact identifier."""
        for capability in self.capabilities:
            if capability.capability_id == capability_id:
                return capability
        return None

    def is_present(self, capability_id: str) -> bool:
        """Return whether a capability is explicitly in the PRESENT state."""
        capability = self.get_capability(capability_id)
        return capability is not None and capability.state is ProbeState.PRESENT

    def is_qualified(self, capability_id: str) -> bool:
        """Return False: observation is never qualification in M1.4.2."""
        del capability_id
        return False

    def fingerprint(self) -> str:
        """Return the already-validated canonical fingerprint."""
        return self.computed_fingerprint

    def is_expired(
        self,
        now: datetime | None = None,
        max_age: timedelta | None = MAX_SNAPSHOT_AGE,
    ) -> bool:
        """Return whether this observation exceeds its configured max age."""
        if max_age is None:
            return False
        if not isinstance(max_age, timedelta) or max_age <= timedelta(0):
            raise ValueError("max_age must be a positive timedelta or None")
        current = datetime.now(timezone.utc) if now is None else now
        if current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        return current.astimezone(timezone.utc) - self.probed_at > max_age

    def compute_fingerprint(self) -> str:
        """Compute the canonical SHA-256 fingerprint of this snapshot."""
        return _compute_snapshot_fingerprint(
            schema_version=self.schema_version,
            platform=self.platform,
            platform_version=self.platform_version,
            architecture=self.architecture,
            probe_version=self.probe_version,
            probed_at=self.probed_at,
            platform_metadata=thaw_value(self.platform_metadata),
            capabilities=[capability.to_dict() for capability in self.capabilities],
        )

    def to_dict(self) -> dict[str, Any]:
        """Return a fresh JSON-compatible representation of this snapshot."""
        return {
            "schema_version": self.schema_version,
            "platform": self.platform,
            "platform_version": self.platform_version,
            "architecture": self.architecture,
            "probe_version": self.probe_version,
            "probed_at": canonical_timestamp(self.probed_at, "probed_at"),
            "platform_metadata": thaw_value(self.platform_metadata),
            "probe_fingerprint": self.probe_fingerprint,
            "capabilities": [capability.to_dict() for capability in self.capabilities],
            "fingerprint": self.computed_fingerprint,
        }


def _current_platform() -> str:
    """Return the runtime platform name.

    Tests may monkeypatch this function to exercise unsupported-platform paths
    without changing the host or importing platform-specific modules.
    """
    return sys.platform


def _is_windows() -> bool:
    return _current_platform() == "win32"


def _is_linux() -> bool:
    return _current_platform().startswith("linux")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _platform_metadata() -> dict[str, Any]:
    """Collect metadata using only in-process, read-only observations."""
    metadata: dict[str, Any] = {
        "system": sys.platform,
        "release": "unknown",
        "version": "unknown",
        "machine": "unknown",
        "architecture": f"{struct.calcsize('P') * 8}-bit",
        "python_version": (
            f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        ),
        "python_implementation": sys.implementation.name,
        "byteorder": sys.byteorder,
    }

    get_windows_version = getattr(sys, "getwindowsversion", None)
    if sys.platform == "win32" and callable(get_windows_version):
        windows_version = get_windows_version()
        metadata.update(
            {
                "system": "Windows",
                "release": f"{windows_version.major}.{windows_version.minor}",
                "version": (
                    f"{windows_version.major}.{windows_version.minor}."
                    f"{windows_version.build}"
                ),
                "machine": os.environ.get("PROCESSOR_ARCHITECTURE", "unknown"),
            }
        )
        return metadata

    get_uname = getattr(os, "uname", None)
    if callable(get_uname):
        uname = get_uname()
        metadata.update(
            {
                "system": str(uname.sysname),
                "release": str(uname.release),
                "version": str(uname.version),
                "machine": str(uname.machine),
            }
        )
    return metadata


def _unknown(
    definition: ProbeDefinition,
    reason: str,
    error: str | None = None,
) -> ProbeResult:
    return ProbeResult(
        capability_id=definition.capability_id,
        capability_name=definition.capability_name,
        platform=_current_platform(),
        state=ProbeState.UNKNOWN,
        evidence={
            "reason": reason,
            "detection_attempted": False,
            "read_only": True,
        },
        error=error,
    )


def _unavailable(definition: ProbeDefinition, reason: str) -> ProbeResult:
    return ProbeResult(
        capability_id=definition.capability_id,
        capability_name=definition.capability_name,
        platform=_current_platform(),
        state=ProbeState.UNAVAILABLE,
        evidence={
            "reason": reason,
            "detection_attempted": False,
            "read_only": True,
        },
    )


def _run_safely(
    definition: ProbeDefinition,
    probe: Callable[[], ProbeResult],
) -> ProbeResult:
    """Run one probe and fail closed to UNKNOWN on any unexpected failure."""
    try:
        result = probe()
    except Exception as exc:  # pragma: no cover - defensive failure path
        return _unknown(
            definition,
            "Probe execution failed; fail-closed state is UNKNOWN.",
            error=f"{type(exc).__name__}: {exc}",
        )
    if not isinstance(result, ProbeResult):
        return _unknown(
            definition,
            "Probe returned an invalid result type; fail-closed state is UNKNOWN.",
            error=f"invalid result type: {type(result).__name__}",
        )
    if result.capability_id != definition.capability_id:
        return _unknown(
            definition,
            "Probe returned a different capability ID; fail-closed state is UNKNOWN.",
            error=(
                f"expected capability_id {definition.capability_id!r}, "
                f"got {result.capability_id!r}"
            ),
        )
    if result.platform != _current_platform():
        return _unknown(
            definition,
            "Probe returned a result for a different platform; fail-closed "
            "state is UNKNOWN.",
            error=(
                f"expected platform {_current_platform()!r}, "
                f"got {result.platform!r}"
            ),
        )
    return result


class WindowsProbe:
    """Read-only Windows capability observations.

    Every Windows capability probe in M1.4.2 returns UNKNOWN on Windows and
    UNAVAILABLE on other platforms. No native API is loaded and no external
    command is executed. This is intentionally less informative than the
    previously audited implementation; it does not invent confidence.
    """

    PROBE_VERSION = PROBE_VERSION

    def probe_all(self) -> list[ProbeResult]:
        """Run all nine documented Windows probes in a stable order."""
        return [
            _run_safely(_WINDOWS_PROBE_DEFINITIONS[0], self.probe_job_objects),
            _run_safely(_WINDOWS_PROBE_DEFINITIONS[1], self.probe_restricted_tokens),
            _run_safely(_WINDOWS_PROBE_DEFINITIONS[2], self.probe_integrity_levels),
            _run_safely(_WINDOWS_PROBE_DEFINITIONS[3], self.probe_appcontainer),
            _run_safely(_WINDOWS_PROBE_DEFINITIONS[4], self.probe_hyper_v),
            _run_safely(_WINDOWS_PROBE_DEFINITIONS[5], self.probe_windows_sandbox),
            _run_safely(_WINDOWS_PROBE_DEFINITIONS[6], self.probe_wsl),
            _run_safely(_WINDOWS_PROBE_DEFINITIONS[7], self.probe_docker),
            _run_safely(_WINDOWS_PROBE_DEFINITIONS[8], self.probe_container_runtimes),
        ]

    def _probe(self, definition: ProbeDefinition) -> ProbeResult:
        if not _is_windows():
            return _unavailable(
                definition,
                "Windows capability probe requires a Windows host; "
                f"current platform is {_current_platform()!r}.",
            )
        return _unknown(definition, definition.limitation)

    def probe_job_objects(self) -> ProbeResult:
        """Observe Job Object support without loading native APIs."""
        return self._probe(_WINDOWS_PROBE_DEFINITIONS[0])

    def probe_restricted_tokens(self) -> ProbeResult:
        """Observe Restricted Token support without creating or inspecting tokens."""
        return self._probe(_WINDOWS_PROBE_DEFINITIONS[1])

    def probe_integrity_levels(self) -> ProbeResult:
        """Observe Integrity Level support without inspecting tokens."""
        return self._probe(_WINDOWS_PROBE_DEFINITIONS[2])

    def probe_appcontainer(self) -> ProbeResult:
        """Observe AppContainer support without creating a profile."""
        return self._probe(_WINDOWS_PROBE_DEFINITIONS[3])

    def probe_hyper_v(self) -> ProbeResult:
        """Observe Hyper-V support without privileged feature queries."""
        return self._probe(_WINDOWS_PROBE_DEFINITIONS[4])

    def probe_windows_sandbox(self) -> ProbeResult:
        """Observe Windows Sandbox support without privileged feature queries."""
        return self._probe(_WINDOWS_PROBE_DEFINITIONS[5])

    def probe_wsl(self) -> ProbeResult:
        """Observe WSL support without invoking WSL."""
        return self._probe(_WINDOWS_PROBE_DEFINITIONS[6])

    def probe_docker(self) -> ProbeResult:
        """Observe Docker support without invoking Docker."""
        return self._probe(_WINDOWS_PROBE_DEFINITIONS[7])

    def probe_container_runtimes(self) -> ProbeResult:
        """Observe container runtime support without PATH discovery or invocation."""
        return self._probe(_WINDOWS_PROBE_DEFINITIONS[8])


class LinuxProbe:
    """Read-only Linux capability observations.

    M1.4.2 intentionally implements no Linux capability probe. Every Linux
    capability returns UNKNOWN on Linux and UNAVAILABLE on other platforms.
    """

    PROBE_VERSION = PROBE_VERSION

    def probe_all(self) -> list[ProbeResult]:
        """Run all seven documented Linux capability observations."""
        return [
            _run_safely(_LINUX_PROBE_DEFINITIONS[0], self._probe_linux_namespaces),
            _run_safely(_LINUX_PROBE_DEFINITIONS[1], self._probe_seccomp),
            _run_safely(_LINUX_PROBE_DEFINITIONS[2], self._probe_cgroups_v2),
            _run_safely(_LINUX_PROBE_DEFINITIONS[3], self._probe_landlock),
            _run_safely(_LINUX_PROBE_DEFINITIONS[4], self._probe_gvisor),
            _run_safely(_LINUX_PROBE_DEFINITIONS[5], self._probe_firecracker),
            _run_safely(_LINUX_PROBE_DEFINITIONS[6], self._probe_container_runtimes),
        ]

    def _probe(self, definition: ProbeDefinition) -> ProbeResult:
        if not _is_linux():
            return _unavailable(
                definition,
                "Linux capability probe requires a Linux host; "
                f"current platform is {_current_platform()!r}.",
            )
        return _unknown(definition, definition.limitation)

    def _probe_linux_namespaces(self) -> ProbeResult:
        return self._probe(_LINUX_PROBE_DEFINITIONS[0])

    def _probe_seccomp(self) -> ProbeResult:
        return self._probe(_LINUX_PROBE_DEFINITIONS[1])

    def _probe_cgroups_v2(self) -> ProbeResult:
        return self._probe(_LINUX_PROBE_DEFINITIONS[2])

    def _probe_landlock(self) -> ProbeResult:
        return self._probe(_LINUX_PROBE_DEFINITIONS[3])

    def _probe_gvisor(self) -> ProbeResult:
        return self._probe(_LINUX_PROBE_DEFINITIONS[4])

    def _probe_firecracker(self) -> ProbeResult:
        return self._probe(_LINUX_PROBE_DEFINITIONS[5])

    def _probe_container_runtimes(self) -> ProbeResult:
        return self._probe(_LINUX_PROBE_DEFINITIONS[6])


def _unsupported_platform_results() -> list[ProbeResult]:
    return [
        ProbeResult(
            capability_id="platform.unsupported",
            capability_name="Unsupported Platform",
            platform=_current_platform(),
            state=ProbeState.UNAVAILABLE,
            evidence={
                "reason": (
                    "Capability probing is not implemented for platform "
                    f"{_current_platform()!r}."
                ),
                "detection_attempted": False,
                "read_only": True,
            },
        )
    ]


def run_all_probes() -> dict[str, Any]:
    """Run platform-appropriate read-only observations.

    The returned mapping is informational only. It is not qualification
    evidence and is never consumed by the authorization gate.
    """
    platform_name = _current_platform()
    if platform_name == "win32":
        capabilities = WindowsProbe().probe_all()
    elif platform_name.startswith("linux"):
        capabilities = LinuxProbe().probe_all()
    else:
        capabilities = _unsupported_platform_results()

    metadata = _platform_metadata()
    return {
        "platform": platform_name,
        "platform_system": metadata["system"],
        "platform_release": metadata["release"],
        "platform_version": metadata["version"],
        "platform_machine": metadata["machine"],
        "architecture": metadata["architecture"],
        "platform_metadata": metadata,
        "probe_version": PROBE_VERSION,
        "probed_at": _utc_now().isoformat(),
        "capabilities": [capability.to_dict() for capability in capabilities],
    }


_PROBE_RESULT_KEYS = (
    "capability_id",
    "capability_name",
    "platform",
    "state",
    "evidence",
    "error",
    "probed_at",
    "probe_version",
)
_SNAPSHOT_KEYS = (
    "schema_version",
    "platform",
    "platform_version",
    "architecture",
    "probe_version",
    "probed_at",
    "platform_metadata",
    "probe_fingerprint",
    "capabilities",
    "fingerprint",
)


def _coerce_probe_result(capability: object) -> ProbeResult:
    if isinstance(capability, ProbeResult):
        return capability
    if not isinstance(capability, Mapping):
        raise ValueError("capability must be a ProbeResult or a mapping")
    require_exact_keys(capability, _PROBE_RESULT_KEYS)
    state_value = capability.get("state")
    if isinstance(state_value, ProbeState):
        state = state_value
    elif isinstance(state_value, str):
        try:
            state = ProbeState(state_value)
        except ValueError as exc:
            raise ValueError(f"invalid capability state: {state_value!r}") from exc
    else:
        raise ValueError("capability state must be a ProbeState or state string")
    evidence = capability.get("evidence")
    if not isinstance(evidence, Mapping):
        raise ValueError("capability evidence must be a mapping")
    error = capability.get("error")
    if error is not None and not isinstance(error, str):
        raise ValueError("capability error must be a string or None")
    return ProbeResult(
        capability_id=require_nonempty_str(
            capability.get("capability_id"),
            "capability_id",
        ),
        capability_name=require_nonempty_str(
            capability.get("capability_name"),
            "capability_name",
        ),
        platform=require_nonempty_str(capability.get("platform"), "platform"),
        state=state,
        evidence=evidence,
        error=error,
        probed_at=parse_timestamp(capability.get("probed_at"), "probed_at"),
        probe_version=require_nonempty_str(
            capability.get("probe_version"),
            "probe_version",
        ),
    )


def _canonical_capabilities(capabilities: object) -> tuple[ProbeResult, ...]:
    if isinstance(capabilities, (str, bytes)) or not isinstance(
        capabilities,
        Sequence,
    ):
        raise ValueError("capabilities must be a sequence")
    result = tuple(_coerce_probe_result(capability) for capability in capabilities)
    capability_ids = [capability.capability_id for capability in result]
    if len(capability_ids) != len(set(capability_ids)):
        raise ValueError("duplicate capability ID")
    return result


def _compute_snapshot_fingerprint(
    *,
    schema_version: str,
    platform: str,
    platform_version: str,
    architecture: str,
    probe_version: str,
    probed_at: object,
    platform_metadata: object,
    capabilities: Sequence[Mapping[str, Any]],
) -> str:
    payload = {
        "schema_version": schema_version,
        "platform": platform,
        "platform_version": platform_version,
        "architecture": architecture,
        "probe_version": probe_version,
        "probed_at": canonical_timestamp(probed_at, "probed_at"),
        "platform_metadata": thaw_value(platform_metadata),
        "capabilities": [dict(capability) for capability in capabilities],
    }
    return sha256_canonical(payload)


def _snapshot_from_dict(
    data: Mapping[str, Any],
    *,
    require_current_platform: bool,
    now: datetime | None = None,
    max_age: timedelta | None = MAX_SNAPSHOT_AGE,
) -> CapabilitySnapshot:
    require_exact_keys(data, _SNAPSHOT_KEYS)
    schema_version = require_nonempty_str(
        data.get("schema_version"),
        "schema_version",
    )
    platform = require_nonempty_str(data.get("platform"), "platform")
    platform_version = require_nonempty_str(
        data.get("platform_version"),
        "platform_version",
    )
    architecture = require_nonempty_str(data.get("architecture"), "architecture")
    probe_version = require_nonempty_str(data.get("probe_version"), "probe_version")
    probed_at = parse_timestamp(data.get("probed_at"), "probed_at")
    metadata = _validate_snapshot_metadata(
        platform,
        data.get("platform_metadata"),
        architecture,
    )
    capabilities = _canonical_capabilities(data.get("capabilities"))
    _validate_snapshot_capabilities(
        platform,
        capabilities,
        snapshot_probed_at=probed_at,
    )
    if probe_version != PROBE_VERSION:
        raise ValueError(
            f"snapshot probe version {probe_version!r} does not match current "
            f"version {PROBE_VERSION!r}"
        )
    if require_current_platform and platform != _current_platform():
        raise ValueError(
            f"snapshot platform {platform!r} does not match current platform "
            f"{_current_platform()!r}"
        )
    _validate_snapshot_freshness(probed_at, now=now, max_age=max_age)
    expected = _compute_snapshot_fingerprint(
        schema_version=schema_version,
        platform=platform,
        platform_version=platform_version,
        architecture=architecture,
        probe_version=probe_version,
        probed_at=probed_at,
        platform_metadata=metadata,
        capabilities=[capability.to_dict() for capability in capabilities],
    )
    probe_fingerprint = require_sha256(
        data.get("probe_fingerprint"),
        "probe_fingerprint",
    )
    fingerprint = require_sha256(data.get("fingerprint"), "fingerprint")
    if probe_fingerprint != expected:
        raise ValueError("probe_fingerprint does not match the snapshot contents")
    if fingerprint != expected:
        raise ValueError("fingerprint does not match the snapshot contents")
    return CapabilitySnapshot(
        schema_version=schema_version,
        platform=platform,
        platform_version=platform_version,
        architecture=architecture,
        probe_version=probe_version,
        probed_at=probed_at,
        platform_metadata=metadata,
        probe_fingerprint=probe_fingerprint,
        capabilities=capabilities,
        computed_fingerprint=fingerprint,
    )


def _snapshot_from_probe_mapping(probe_results: Mapping[str, Any]) -> CapabilitySnapshot:
    platform = require_nonempty_str(probe_results.get("platform"), "platform")
    probe_version = require_nonempty_str(
        probe_results.get("probe_version"),
        "probe_version",
    )
    probed_at = parse_timestamp(probe_results.get("probed_at"), "probed_at")
    capabilities = _canonical_capabilities(probe_results.get("capabilities"))
    platform_version = require_nonempty_str(
        probe_results.get("platform_version", probe_results.get("platform_release")),
        "platform_version",
    )
    architecture = require_nonempty_str(
        probe_results.get("architecture", probe_results.get("platform_machine")),
        "architecture",
    )
    metadata = probe_results.get("platform_metadata")
    if metadata is None:
        metadata = {
            "system": probe_results.get("platform_system"),
            "release": probe_results.get("platform_release", platform_version),
            "version": probe_results.get("platform_version", platform_version),
            "machine": probe_results.get("platform_machine", architecture),
            "architecture": architecture,
            "python_version": probe_results.get("python_version", "unknown"),
            "python_implementation": probe_results.get(
                "python_implementation",
                "unknown",
            ),
            "byteorder": probe_results.get("byteorder", "unknown"),
        }
    metadata_mapping = _validate_snapshot_metadata(
        platform,
        metadata,
        architecture,
    )
    _validate_snapshot_capabilities(
        platform,
        capabilities,
        snapshot_probed_at=probed_at,
    )
    if platform != _current_platform():
        raise ValueError(
            f"probe_results platform {platform!r} does not match current platform "
            f"{_current_platform()!r}"
        )
    if probe_version != PROBE_VERSION:
        raise ValueError(
            f"probe version {probe_version!r} does not match current "
            f"version {PROBE_VERSION!r}"
        )
    _validate_snapshot_freshness(probed_at, now=None, max_age=MAX_SNAPSHOT_AGE)
    expected = _compute_snapshot_fingerprint(
        schema_version=SNAPSHOT_SCHEMA_VERSION,
        platform=platform,
        platform_version=platform_version,
        architecture=architecture,
        probe_version=probe_version,
        probed_at=probed_at,
        platform_metadata=metadata_mapping,
        capabilities=[capability.to_dict() for capability in capabilities],
    )
    return CapabilitySnapshot(
        schema_version=SNAPSHOT_SCHEMA_VERSION,
        platform=platform,
        platform_version=platform_version,
        architecture=architecture,
        probe_version=probe_version,
        probed_at=probed_at,
        platform_metadata=metadata_mapping,
        probe_fingerprint=expected,
        capabilities=capabilities,
        computed_fingerprint=expected,
    )


def create_capability_snapshot(probe_results: object) -> CapabilitySnapshot:
    """Create an immutable, integrity-checked capability snapshot.

    The fingerprint detects modification of a snapshot whose expected digest is
    independently known. It is not a signature and does not authenticate the
    producer. The snapshot is informational and must not be accepted by
    :class:`DynamicVerificationGate`.
    """
    if isinstance(probe_results, CapabilitySnapshot):
        return _snapshot_from_dict(
            probe_results.to_dict(),
            require_current_platform=True,
        )
    if not isinstance(probe_results, Mapping):
        raise ValueError("probe_results must be a mapping")
    return _snapshot_from_probe_mapping(probe_results)


def create_capability_snapshot_from_probes() -> CapabilitySnapshot:
    """Run read-only probes and return an immutable informational snapshot."""
    return create_capability_snapshot(run_all_probes())


def load_capability_snapshot(
    snapshot: object,
    *,
    now: datetime | None = None,
    max_age: timedelta | None = MAX_SNAPSHOT_AGE,
) -> CapabilitySnapshot:
    """Validate and load an informational capability snapshot.

    The complete snapshot is revalidated and both fingerprint fields are
    recomputed. A supplied fingerprint is never trusted without recomputation.
    Snapshots older than ``max_age`` are rejected; pass ``None`` only for an
    explicitly historical inspection. The returned object is immutable.
    Validation does not make the snapshot an authorization object or an
    authenticated attestation.
    """
    data: Mapping[str, Any]
    if isinstance(snapshot, CapabilitySnapshot):
        data = snapshot.to_dict()
    elif isinstance(snapshot, Mapping):
        data = snapshot
    elif isinstance(snapshot, (str, bytes)):
        data = loads_json_object(snapshot)
    else:
        raise ValueError("snapshot must be a mapping, JSON text, or CapabilitySnapshot")
    return _snapshot_from_dict(
        data,
        require_current_platform=True,
        now=now,
        max_age=max_age,
    )


__all__ = [
    "MAX_SNAPSHOT_AGE",
    "PROBE_VERSION",
    "SNAPSHOT_FUTURE_TOLERANCE",
    "SNAPSHOT_SCHEMA_VERSION",
    "ProbeDefinition",
    "ProbeState",
    "ProbeResult",
    "CapabilitySnapshot",
    "WINDOWS_PROBE_CATALOG",
    "LINUX_PROBE_CATALOG",
    "WindowsProbe",
    "LinuxProbe",
    "run_all_probes",
    "create_capability_snapshot",
    "create_capability_snapshot_from_probes",
    "load_capability_snapshot",
]

"""Dedicated tests for the M1.4.1 read-only capability probes.

These tests do not execute analyzed source, do not start external processes,
and do not load native libraries. They exercise the probe contracts, the
fail-closed platform paths, and the snapshot validation boundary.
"""

from __future__ import annotations

import copy
import sys
from dataclasses import FrozenInstanceError
from datetime import datetime
from pathlib import Path

import pytest

import coshift.isolation.probe as probe_module
from coshift.isolation.probe import (
    LINUX_PROBE_CATALOG,
    PROBE_VERSION,
    WINDOWS_PROBE_CATALOG,
    LinuxProbe,
    ProbeResult,
    ProbeState,
    WindowsProbe,
    create_capability_snapshot,
    create_capability_snapshot_from_probes,
    load_capability_snapshot,
    run_all_probes,
)

_WINDOWS_IDS = [
    "windows.job_objects",
    "windows.restricted_tokens",
    "windows.integrity_levels",
    "windows.appcontainer",
    "windows.hyper_v",
    "windows.sandbox",
    "windows.wsl",
    "container.docker",
    "container.runtimes",
]
_LINUX_IDS = [
    "linux.namespaces",
    "linux.seccomp",
    "linux.cgroups_v2",
    "linux.landlock",
    "linux.gvisor",
    "linux.firecracker",
    "container.runtimes",
]


def test_probe_state_model_has_exactly_five_states() -> None:
    assert {state.value for state in ProbeState} == {
        "present",
        "absent",
        "unknown",
        "unavailable",
        "unqualified",
    }


def test_windows_probe_catalog_documents_all_nine_identifiers() -> None:
    assert [definition.capability_id for definition in WINDOWS_PROBE_CATALOG] == _WINDOWS_IDS
    assert len({definition.capability_id for definition in WINDOWS_PROBE_CATALOG}) == 9
    for definition in WINDOWS_PROBE_CATALOG:
        assert definition.capability_name
        assert definition.limitation


def test_linux_probe_catalog_documents_all_seven_identifiers() -> None:
    assert [definition.capability_id for definition in LINUX_PROBE_CATALOG] == _LINUX_IDS
    assert len({definition.capability_id for definition in LINUX_PROBE_CATALOG}) == 7
    for definition in LINUX_PROBE_CATALOG:
        assert definition.capability_name
        assert definition.limitation


def test_windows_probe_all_returns_nine_honest_results() -> None:
    results = WindowsProbe().probe_all()
    assert [result.capability_id for result in results] == _WINDOWS_IDS
    assert all(isinstance(result, ProbeResult) for result in results)
    expected_state = (
        ProbeState.UNKNOWN if sys.platform == "win32" else ProbeState.UNAVAILABLE
    )
    assert {result.state for result in results} == {expected_state}
    assert all(result.platform == sys.platform for result in results)
    assert all(result.probe_version == PROBE_VERSION for result in results)


def test_windows_probe_fails_closed_on_non_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe_module, "_current_platform", lambda: "linux")
    results = WindowsProbe().probe_all()
    assert [result.capability_id for result in results] == _WINDOWS_IDS
    assert {result.state for result in results} == {ProbeState.UNAVAILABLE}
    assert all(result.platform == "linux" for result in results)


def test_linux_probe_fails_closed_on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe_module, "_current_platform", lambda: "win32")
    results = LinuxProbe().probe_all()
    assert [result.capability_id for result in results] == _LINUX_IDS
    assert {result.state for result in results} == {ProbeState.UNAVAILABLE}
    assert all(result.platform == "win32" for result in results)


def test_linux_probe_reports_unknown_not_absent_on_linux(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(probe_module, "_current_platform", lambda: "linux")
    results = LinuxProbe().probe_all()
    assert {result.state for result in results} == {ProbeState.UNKNOWN}
    assert all(result.state is not ProbeState.ABSENT for result in results)


def test_run_all_probes_never_reports_absent_or_present() -> None:
    results = run_all_probes()
    states = {capability["state"] for capability in results["capabilities"]}
    assert "absent" not in states
    assert "present" not in states
    assert "unknown" in states or "unavailable" in states


def test_probe_results_explain_that_detection_was_not_attempted() -> None:
    for result in WindowsProbe().probe_all():
        assert result.evidence["read_only"] is True
        assert result.evidence["detection_attempted"] is False
        assert result.evidence["reason"]


def test_unsupported_platform_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe_module, "_current_platform", lambda: "darwin")
    results = run_all_probes()
    assert results["platform"] == "darwin"
    assert len(results["capabilities"]) == 1
    capability = results["capabilities"][0]
    assert capability["capability_id"] == "platform.unsupported"
    assert capability["state"] == "unavailable"
    assert capability["evidence"]["read_only"] is True


def test_probe_failure_returns_unknown_not_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    probe = WindowsProbe()

    def fail() -> ProbeResult:
        raise RuntimeError("simulated probe failure")

    monkeypatch.setattr(probe, "probe_wsl", fail)
    results = probe.probe_all()
    wsl = next(result for result in results if result.capability_id == "windows.wsl")
    assert wsl.state is ProbeState.UNKNOWN
    assert wsl.state is not ProbeState.ABSENT
    assert wsl.error is not None
    assert "RuntimeError" in wsl.error
    assert "fail-closed" in wsl.evidence["reason"].lower()


@pytest.mark.parametrize(
    "failure",
    [
        PermissionError("permission denied"),
        TimeoutError("query timed out"),
        FileNotFoundError("executable missing"),
    ],
    ids=["permission-denied", "timeout", "missing-executable"],
)
def test_permission_timeout_and_missing_evidence_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
    failure: Exception,
) -> None:
    probe = WindowsProbe()

    def fail() -> ProbeResult:
        raise failure

    monkeypatch.setattr(probe, "probe_job_objects", fail)
    results = probe.probe_all()
    job_objects = results[0]
    assert job_objects.state is ProbeState.UNKNOWN
    assert job_objects.state is not ProbeState.ABSENT
    assert job_objects.error is not None
    assert type(failure).__name__ in job_objects.error


def test_mismatched_probe_result_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    probe = WindowsProbe()

    def wrong_capability() -> ProbeResult:
        return ProbeResult(
            capability_id="windows.wsl",
            capability_name="WSL/WSL2",
            platform=probe_module._current_platform(),
            state=ProbeState.UNKNOWN,
        )

    monkeypatch.setattr(probe, "probe_docker", wrong_capability)
    results = probe.probe_all()
    docker = next(result for result in results if result.capability_id == "container.docker")
    assert docker.state is ProbeState.UNKNOWN
    assert docker.error is not None
    assert "expected capability_id" in docker.error

    def wrong_platform() -> ProbeResult:
        return ProbeResult(
            capability_id="windows.integrity_levels",
            capability_name="Integrity Levels",
            platform="linux",
            state=ProbeState.UNKNOWN,
        )

    monkeypatch.setattr(probe, "probe_integrity_levels", wrong_platform)
    results = probe.probe_all()
    integrity = next(
        result for result in results if result.capability_id == "windows.integrity_levels"
    )
    assert integrity.state is ProbeState.UNKNOWN
    assert integrity.error is not None
    assert "expected platform" in integrity.error


def test_probe_result_rejects_out_of_model_states() -> None:
    with pytest.raises(ValueError, match="state must be a ProbeState"):
        ProbeResult(
            capability_id="windows.test",
            capability_name="Test",
            platform="win32",
            state="error",  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError, match="state must be a ProbeState"):
        ProbeResult(
            capability_id="windows.test",
            capability_name="Test",
            platform="win32",
            state="present_wsl2",  # type: ignore[arg-type]
        )


def test_probe_result_rejects_naive_timestamp() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        ProbeResult(
            capability_id="windows.test",
            capability_name="Test",
            platform="win32",
            state=ProbeState.UNKNOWN,
            probed_at=datetime(2026, 1, 1),
        )


def test_probe_source_contains_no_execution_or_appcontainer_creation() -> None:
    source = Path(probe_module.__file__).read_text(encoding="utf-8")
    for forbidden in (
        "subprocess",
        "ctypes",
        "multiprocessing",
        "__import__",
        "CreateAppContainerProfile",
        "DeleteAppContainerProfile",
        "powershell",
        "where",
        "which",
    ):
        assert forbidden not in source


def test_run_all_probes_triggers_no_process_or_native_audit_events() -> None:
    observed: list[str] = []
    active = [True]

    def hook(event: str, args: tuple[object, ...]) -> None:
        if active[0] and event.startswith(
            ("subprocess.", "ctypes.", "os.system", "os.exec", "os.spawn", "os.posix_spawn")
        ):
            observed.append(event)

    sys.addaudithook(hook)
    try:
        run_all_probes()
    finally:
        active[0] = False
    assert observed == []


def test_snapshot_roundtrip_and_tamper_rejection() -> None:
    snapshot = create_capability_snapshot(run_all_probes())
    assert snapshot.probe_version == PROBE_VERSION
    loaded = load_capability_snapshot(snapshot)
    assert loaded.computed_fingerprint == snapshot.computed_fingerprint
    assert loaded.capabilities == snapshot.capabilities

    forged = copy.deepcopy(snapshot.to_dict())
    forged["capabilities"][0]["state"] = "present"
    with pytest.raises(ValueError, match="probe_fingerprint"):
        load_capability_snapshot(forged)

    invalid_state = copy.deepcopy(snapshot.to_dict())
    invalid_state["capabilities"][0]["state"] = "error"
    with pytest.raises(ValueError, match="invalid capability state"):
        load_capability_snapshot(invalid_state)

    changed_version = copy.deepcopy(snapshot.to_dict())
    changed_version["probe_version"] = "9.9.9"
    with pytest.raises(ValueError, match="probe version"):
        load_capability_snapshot(changed_version)

    cross_platform = copy.deepcopy(snapshot.to_dict())
    cross_platform["platform"] = "linux"
    with pytest.raises(ValueError, match="platform"):
        load_capability_snapshot(cross_platform)


def test_snapshot_from_probes_is_informational_only() -> None:
    snapshot = create_capability_snapshot_from_probes()
    assert snapshot.fingerprint() == snapshot.probe_fingerprint
    assert len(snapshot.fingerprint()) == 64
    assert all(
        capability.state is not ProbeState.PRESENT
        for capability in snapshot.capabilities
    )


def test_validated_snapshot_cannot_be_mutated() -> None:
    snapshot = create_capability_snapshot_from_probes()
    with pytest.raises(FrozenInstanceError):
        snapshot.platform = "linux"  # type: ignore[misc]
    with pytest.raises(TypeError):
        snapshot.platform_metadata["system"] = "forged"  # type: ignore[index]
    with pytest.raises(TypeError):
        snapshot.capabilities[0].evidence["reason"] = "forged"  # type: ignore[index]

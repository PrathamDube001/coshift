"""Adversarial tests for immutable capability snapshots."""

from __future__ import annotations

import copy
import json
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

import coshift.isolation.probe as probe_module
from coshift.isolation.probe import (
    LINUX_PROBE_CATALOG,
    PROBE_VERSION,
    SNAPSHOT_SCHEMA_VERSION,
    ProbeResult,
    ProbeState,
    create_capability_snapshot_from_probes,
    load_capability_snapshot,
)


def _snapshot_dict() -> dict[str, Any]:
    return create_capability_snapshot_from_probes().to_dict()


def _seal(data: dict[str, Any]) -> dict[str, Any]:
    expected = probe_module._compute_snapshot_fingerprint(
        schema_version=data["schema_version"],
        platform=data["platform"],
        platform_version=data["platform_version"],
        architecture=data["architecture"],
        probe_version=data["probe_version"],
        probed_at=data["probed_at"],
        platform_metadata=data["platform_metadata"],
        capabilities=data["capabilities"],
    )
    data["probe_fingerprint"] = expected
    data["fingerprint"] = expected
    return data


def _foreign_linux_snapshot() -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    definition = LINUX_PROBE_CATALOG[0]
    capability = ProbeResult(
        capability_id=definition.capability_id,
        capability_name=definition.capability_name,
        platform="linux",
        state=ProbeState.UNKNOWN,
        evidence={"reason": definition.limitation},
        probed_at=now,
    )
    metadata = {
        "system": "Linux",
        "release": "6.0.0",
        "version": "test",
        "machine": "x86_64",
        "architecture": "64-bit",
        "python_version": "3.13.0",
        "python_implementation": "cpython",
        "byteorder": "little",
    }
    data: dict[str, Any] = {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "platform": "linux",
        "platform_version": "6.0.0",
        "architecture": "64-bit",
        "probe_version": PROBE_VERSION,
        "probed_at": now.isoformat(),
        "platform_metadata": metadata,
        "probe_fingerprint": "",
        "capabilities": [capability.to_dict()],
        "fingerprint": "",
    }
    return _seal(data)


def test_snapshot_round_trip_returns_immutable_object() -> None:
    original = create_capability_snapshot_from_probes()
    loaded = load_capability_snapshot(original.to_dict())
    assert loaded == original
    assert loaded.fingerprint() == original.computed_fingerprint
    with pytest.raises(FrozenInstanceError):
        loaded.platform = "linux"  # type: ignore[misc]
    with pytest.raises(TypeError):
        loaded.platform_metadata["system"] = "forged"  # type: ignore[index]
    with pytest.raises(TypeError):
        loaded.capabilities[0].evidence["reason"] = "forged"  # type: ignore[index]


def test_snapshot_json_round_trip() -> None:
    original = create_capability_snapshot_from_probes()
    loaded = load_capability_snapshot(json.dumps(original.to_dict()))
    assert loaded.fingerprint() == original.fingerprint()


def test_probe_version_tampering_is_rejected() -> None:
    data = _snapshot_dict()
    data["probe_version"] = "9.9.9"
    with pytest.raises(ValueError, match="probe version"):
        load_capability_snapshot(data)


def test_platform_tampering_is_rejected() -> None:
    data = _snapshot_dict()
    data["platform"] = "linux"
    with pytest.raises(ValueError, match="platform"):
        load_capability_snapshot(data)


def test_probe_id_tampering_is_rejected_even_with_recomputed_fingerprint() -> None:
    data = _snapshot_dict()
    data["capabilities"][0]["capability_id"] = "windows.forged"
    _seal(data)
    with pytest.raises(ValueError, match="unknown capability ID"):
        load_capability_snapshot(data)


def test_probe_name_tampering_is_rejected_even_with_recomputed_fingerprint() -> None:
    data = _snapshot_dict()
    data["capabilities"][0]["capability_name"] = "Forged Probe Name"
    _seal(data)
    with pytest.raises(ValueError, match="capability_name"):
        load_capability_snapshot(data)


def test_probe_state_tampering_is_detected_by_fingerprint() -> None:
    data = _snapshot_dict()
    data["capabilities"][0]["state"] = "present"
    with pytest.raises(ValueError, match="probe_fingerprint"):
        load_capability_snapshot(data)


def test_invalid_probe_state_is_rejected() -> None:
    data = _snapshot_dict()
    data["capabilities"][0]["state"] = "error"
    with pytest.raises(ValueError, match="invalid capability state"):
        load_capability_snapshot(data)


def test_timestamp_tampering_is_rejected() -> None:
    data = _snapshot_dict()
    data["probed_at"] = "not-a-timestamp"
    with pytest.raises(ValueError, match="timestamp"):
        load_capability_snapshot(data)

    data = _snapshot_dict()
    data["capabilities"][0]["probed_at"] = "2026-01-01"
    with pytest.raises(ValueError, match="timezone-aware"):
        load_capability_snapshot(data)


def test_evidence_metadata_tampering_is_detected() -> None:
    data = _snapshot_dict()
    data["capabilities"][0]["evidence"]["injected"] = True
    with pytest.raises(ValueError, match="fingerprint"):
        load_capability_snapshot(data)


def test_fingerprint_mismatch_is_rejected() -> None:
    data = _snapshot_dict()
    data["fingerprint"] = "f" * 64
    with pytest.raises(ValueError, match="fingerprint"):
        load_capability_snapshot(data)


def test_missing_fingerprint_is_rejected() -> None:
    data = _snapshot_dict()
    del data["fingerprint"]
    with pytest.raises(ValueError, match="missing required key"):
        load_capability_snapshot(data)


def test_unknown_snapshot_field_is_rejected() -> None:
    data = _snapshot_dict()
    data["extra"] = "not allowed"
    with pytest.raises(ValueError, match="unknown key"):
        load_capability_snapshot(data)


def test_missing_required_snapshot_field_is_rejected() -> None:
    data = _snapshot_dict()
    del data["platform_metadata"]
    with pytest.raises(ValueError, match="missing required key"):
        load_capability_snapshot(data)


def test_duplicate_json_keys_are_rejected() -> None:
    text = (
        '{"schema_version":"1.4.2","schema_version":"1.4.2",'
        '"platform":"win32"}'
    )
    with pytest.raises(ValueError, match="duplicate JSON key"):
        load_capability_snapshot(text)


def test_malformed_json_is_rejected() -> None:
    with pytest.raises(ValueError, match="malformed JSON"):
        load_capability_snapshot("{not json")


def test_cross_platform_snapshot_is_rejected() -> None:
    with pytest.raises(ValueError, match="platform"):
        load_capability_snapshot(_foreign_linux_snapshot())


def test_stale_snapshot_is_rejected_by_default() -> None:
    data = _snapshot_dict()
    stale = datetime.now(timezone.utc) - timedelta(hours=25)
    stale_text = stale.isoformat().replace("+00:00", "Z")
    data["probed_at"] = stale_text
    for capability in data["capabilities"]:
        capability["probed_at"] = stale_text
    _seal(data)
    with pytest.raises(ValueError, match="expired"):
        load_capability_snapshot(data)
    assert load_capability_snapshot(data, max_age=None).fingerprint()


def test_future_snapshot_timestamp_is_rejected() -> None:
    data = _snapshot_dict()
    future = datetime.now(timezone.utc) + timedelta(days=1)
    future_text = future.isoformat().replace("+00:00", "Z")
    data["probed_at"] = future_text
    for capability in data["capabilities"]:
        capability["probed_at"] = future_text
    _seal(data)
    with pytest.raises(ValueError, match="future"):
        load_capability_snapshot(data)


def test_duplicate_capability_ids_are_rejected() -> None:
    data = _snapshot_dict()
    data["capabilities"].append(copy.deepcopy(data["capabilities"][0]))
    with pytest.raises(ValueError, match="duplicate capability ID"):
        load_capability_snapshot(data)


def test_unknown_schema_version_is_rejected_even_when_resealed() -> None:
    data = _snapshot_dict()
    data["schema_version"] = "9.9.9"
    _seal(data)
    with pytest.raises(ValueError, match="schema_version"):
        load_capability_snapshot(data)


def test_foreign_capability_on_current_platform_is_rejected_when_resealed() -> None:
    data = _snapshot_dict()
    linux_definition = LINUX_PROBE_CATALOG[0]
    snapshot_time = datetime.fromisoformat(
        data["probed_at"].replace("Z", "+00:00")
    )
    data["capabilities"] = [
        ProbeResult(
            capability_id=linux_definition.capability_id,
            capability_name=linux_definition.capability_name,
            platform=data["platform"],
            state=ProbeState.UNKNOWN,
            probed_at=snapshot_time,
        ).to_dict()
    ]
    _seal(data)
    with pytest.raises(ValueError, match="capability platform|unknown capability ID"):
        load_capability_snapshot(data)


def test_present_is_not_qualified() -> None:
    data = _snapshot_dict()
    data["capabilities"][0]["state"] = "present"
    _seal(data)
    snapshot = load_capability_snapshot(data)
    capability_id = data["capabilities"][0]["capability_id"]
    assert snapshot.is_present(capability_id) is True
    assert snapshot.is_qualified(capability_id) is False


def test_unqualified_is_not_present_or_qualified() -> None:
    data = _snapshot_dict()
    data["capabilities"][0]["state"] = "unqualified"
    _seal(data)
    snapshot = load_capability_snapshot(data)
    capability_id = data["capabilities"][0]["capability_id"]
    assert snapshot.is_present(capability_id) is False
    assert snapshot.is_qualified(capability_id) is False


def test_absent_cannot_be_inferred_from_a_probe_error() -> None:
    with pytest.raises(ValueError, match="ABSENT"):
        ProbeResult(
            capability_id="windows.wsl",
            capability_name="WSL/WSL2",
            platform="win32",
            state=ProbeState.ABSENT,
            error="permission denied",
        )


def test_absent_cannot_be_inferred_from_a_failed_observation() -> None:
    with pytest.raises(ValueError, match="ABSENT"):
        ProbeResult(
            capability_id="windows.wsl",
            capability_name="WSL/WSL2",
            platform="win32",
            state=ProbeState.ABSENT,
            evidence={"permission_denied": True},
        )


def test_unsupported_platform_unknown_state_is_rejected() -> None:
    with pytest.raises(ValueError, match="UNAVAILABLE"):
        ProbeResult(
            capability_id="platform.unsupported",
            capability_name="Unsupported Platform",
            platform="darwin",
            state=ProbeState.UNKNOWN,
        )


def test_fingerprint_binds_each_security_relevant_snapshot_field() -> None:
    data = _snapshot_dict()
    baseline = probe_module._compute_snapshot_fingerprint(
        schema_version=data["schema_version"],
        platform=data["platform"],
        platform_version=data["platform_version"],
        architecture=data["architecture"],
        probe_version=data["probe_version"],
        probed_at=data["probed_at"],
        platform_metadata=data["platform_metadata"],
        capabilities=data["capabilities"],
    )
    variants: list[dict[str, Any]] = []

    for field, value in (
        ("schema_version", "1.4.3"),
        ("platform_version", "forged-version"),
        ("architecture", "forged-architecture"),
        ("probed_at", "2000-01-01T00:00:00Z"),
    ):
        variant = copy.deepcopy(data)
        variant[field] = value
        variants.append(variant)

    metadata_variant = copy.deepcopy(data)
    metadata_variant["platform_metadata"]["release"] = "forged-release"
    variants.append(metadata_variant)

    capability_variant = copy.deepcopy(data)
    capability_variant["capabilities"][0]["evidence"]["reason"] = "forged"
    variants.append(capability_variant)

    for variant in variants:
        digest = probe_module._compute_snapshot_fingerprint(
            schema_version=variant["schema_version"],
            platform=variant["platform"],
            platform_version=variant["platform_version"],
            architecture=variant["architecture"],
            probe_version=variant["probe_version"],
            probed_at=variant["probed_at"],
            platform_metadata=variant["platform_metadata"],
            capabilities=variant["capabilities"],
        )
        assert digest != baseline

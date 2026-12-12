"""Adversarial tests for backend identity and attestation integrity."""

from __future__ import annotations

import hashlib
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone

import pytest

from coshift.isolation.contracts import BackendKind
from coshift.isolation.errors import ContractValidationError
from coshift.isolation.identity import (
    AttestationType,
    BackendAttestation,
    BackendIdentity,
    BackendIdentityState,
    MeasurementEntry,
    RuntimeDigest,
    verify_identity_evidence,
)

_NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def _measurement(
    *,
    index: int = 0,
    event_type: str = "EV_SEPARATOR",
    measurement: bytes = b"measurement-data",
) -> MeasurementEntry:
    return MeasurementEntry(
        index=index,
        event_type=event_type,
        measurement=measurement,
    )


def _attestation(**overrides: object) -> BackendAttestation:
    values: dict[str, object] = {
        "attestation_type": AttestationType.TPM20,
        "evidence": b"tpm-quote",
        "evidence_digest": "",
        "subject_backend_id": "test-backend",
        "subject_backend_version": "1.0.0",
        "nonce": b"challenge",
        "pcr_values": {0: "a" * 64, 7: "b" * 64},
        "measurement_log": (_measurement(),),
        "issued_at": _NOW - timedelta(minutes=1),
        "expires_at": _NOW + timedelta(hours=1),
    }
    values.update(overrides)
    return BackendAttestation(**values)  # type: ignore[arg-type]


def _identity(
    attestation: BackendAttestation,
    **overrides: object,
) -> BackendIdentity:
    values: dict[str, object] = {
        "backend_id": "test-backend",
        "backend_version": "1.0.0",
        "kind": BackendKind.VM,
        "hardware_id": "hardware-1",
        "attestation_digest": attestation.fingerprint(),
        "issued_at": _NOW - timedelta(minutes=1),
        "expires_at": _NOW + timedelta(hours=1),
        "state": BackendIdentityState.INTEGRITY_CHECKED,
    }
    values.update(overrides)
    return BackendIdentity(**values)  # type: ignore[arg-type]


def test_valid_integrity_checked_identity_is_not_authenticated() -> None:
    attestation = _attestation()
    identity = _identity(attestation)
    assert identity.has_integrity_evidence(_NOW) is True
    assert identity.is_verified() is False
    assert identity.matches_attestation(attestation, _NOW) is True
    assert verify_identity_evidence(identity, attestation, now=_NOW) is True
    assert attestation.is_cryptographically_verified() is False


def test_verified_identity_without_attestation_is_rejected() -> None:
    with pytest.raises(ContractValidationError, match="VERIFIED"):
        BackendIdentity(
            backend_id="test-backend",
            backend_version="1.0.0",
            kind=BackendKind.VM,
            state=BackendIdentityState.VERIFIED,
            attestation_digest=None,
        )


def test_verified_identity_with_digest_still_has_no_trusted_verifier() -> None:
    attestation = _attestation()
    with pytest.raises(ContractValidationError, match="VERIFIED"):
        BackendIdentity(
            backend_id="test-backend",
            backend_version="1.0.0",
            kind=BackendKind.VM,
            state=BackendIdentityState.VERIFIED,
            attestation_digest=attestation.fingerprint(),
        )


def test_integrity_checked_identity_requires_attestation_digest() -> None:
    with pytest.raises(ContractValidationError, match="attestation_digest"):
        BackendIdentity(
            backend_id="test-backend",
            backend_version="1.0.0",
            kind=BackendKind.VM,
            state=BackendIdentityState.INTEGRITY_CHECKED,
        )


def test_unverified_identity_cannot_match_attestation() -> None:
    attestation = _attestation()
    identity = _identity(attestation, state=BackendIdentityState.UNVERIFIED)
    assert identity.matches_attestation(attestation, _NOW) is False
    assert verify_identity_evidence(identity, attestation, now=_NOW) is False


def test_incorrect_attestation_digest_fails_consistency_check() -> None:
    attestation = _attestation()
    identity = _identity(attestation, attestation_digest="f" * 64)
    assert identity.matches_attestation(attestation, _NOW) is False
    assert verify_identity_evidence(identity, attestation, now=_NOW) is False


def test_tampered_measurement_log_changes_fingerprint_and_fails_binding() -> None:
    attestation = _attestation(
        measurement_log=(
            _measurement(measurement=b"original-measurement"),
        )
    )
    identity = _identity(attestation)
    tampered = _attestation(
        measurement_log=(
            _measurement(measurement=b"tampered-measurement"),
        )
    )
    assert tampered.fingerprint() != attestation.fingerprint()
    assert identity.matches_attestation(tampered, _NOW) is False
    assert verify_identity_evidence(identity, tampered, now=_NOW) is False


def test_tampered_pcr_values_change_fingerprint_and_fail_binding() -> None:
    attestation = _attestation()
    identity = _identity(attestation)
    tampered = _attestation(pcr_values={0: "c" * 64, 7: "b" * 64})
    assert tampered.fingerprint() != attestation.fingerprint()
    assert identity.matches_attestation(tampered, _NOW) is False


def test_pcr_mapping_is_immutable_after_validation() -> None:
    attestation = _attestation()
    assert attestation.pcr_values is not None
    with pytest.raises(TypeError):
        attestation.pcr_values[0] = "c" * 64  # type: ignore[index]


def test_duplicate_measurement_indices_are_rejected() -> None:
    with pytest.raises(ContractValidationError, match="duplicate measurement index"):
        _attestation(
            measurement_log=(
                _measurement(index=0, measurement=b"a"),
                _measurement(index=0, measurement=b"b"),
            )
        )


def test_duplicate_measurement_digests_are_rejected() -> None:
    with pytest.raises(ContractValidationError, match="duplicate measurement digest"):
        _attestation(
            measurement_log=(
                _measurement(index=0, measurement=b"same"),
                _measurement(index=1, measurement=b"same"),
            )
        )


def test_missing_tpm_measurements_are_rejected() -> None:
    with pytest.raises(ContractValidationError, match="measurement log"):
        _attestation(measurement_log=None)
    with pytest.raises(ContractValidationError, match="PCR"):
        _attestation(pcr_values=None)


def test_measurement_digest_mismatch_is_rejected() -> None:
    with pytest.raises(ContractValidationError, match="measurement_digest"):
        _attestation(measurement_digest="f" * 64)


def test_invalid_digest_lengths_are_rejected() -> None:
    with pytest.raises(ContractValidationError, match="evidence_digest"):
        _attestation(evidence_digest="a" * 63)
    with pytest.raises(ContractValidationError, match="PCR"):
        _attestation(pcr_values={0: "abc"})
    with pytest.raises(ContractValidationError, match="identity_digest"):
        _identity(_attestation(), identity_digest="a" * 63)


def test_identity_and_attestation_subject_mismatch_is_rejected() -> None:
    attestation = _attestation(subject_backend_id="other-backend")
    identity = _identity(attestation)
    assert identity.matches_attestation(attestation, _NOW) is False
    assert verify_identity_evidence(identity, attestation, now=_NOW) is False

    attestation = _attestation(subject_backend_version="2.0.0")
    identity = _identity(attestation)
    assert identity.matches_attestation(attestation, _NOW) is False


def test_unbound_attestation_cannot_match_identity() -> None:
    attestation = _attestation(subject_backend_id="", subject_backend_version="")
    identity = _identity(attestation)
    assert identity.matches_attestation(attestation, _NOW) is False


def test_expired_identity_and_attestation_fail_consistency() -> None:
    attestation = _attestation(
        issued_at=_NOW - timedelta(hours=2),
        expires_at=_NOW - timedelta(hours=1),
    )
    identity = _identity(
        attestation,
        issued_at=_NOW - timedelta(hours=2),
        expires_at=_NOW - timedelta(hours=1),
    )
    assert identity.matches_attestation(attestation, _NOW) is False
    assert verify_identity_evidence(identity, attestation, now=_NOW) is False
    assert identity.has_integrity_evidence(_NOW) is False


def test_identity_digest_is_derived_and_caller_forgery_is_rejected() -> None:
    attestation = _attestation()
    identity = _identity(attestation)
    assert identity.identity_digest == identity.compute_digest()
    assert identity.fingerprint() == identity.identity_digest
    with pytest.raises(ContractValidationError, match="identity_digest"):
        _identity(attestation, identity_digest="f" * 64)


def test_attestation_none_type_is_rejected() -> None:
    with pytest.raises(ContractValidationError, match="NONE"):
        BackendAttestation(
            attestation_type=AttestationType.NONE,
            evidence=b"not-an-attestation",
            evidence_digest=hashlib.sha256(b"not-an-attestation").hexdigest(),
        )


def test_attestation_and_identity_are_frozen() -> None:
    attestation = _attestation()
    identity = _identity(attestation)
    with pytest.raises(FrozenInstanceError):
        attestation.evidence = b"tampered"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        identity.backend_id = "other-backend"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        attestation.measurement_log[0].measurement = b"tampered"  # type: ignore[index]


def test_runtime_digest_is_integrity_checked_metadata_only() -> None:
    digest = RuntimeDigest(
        runtime_id="runtime-1",
        image_digest="a" * 64,
        kernel_digest="b" * 64,
        cmdline="console=ttyS0",
        issued_at=_NOW,
    )
    assert len(digest.fingerprint()) == 64
    with pytest.raises(ContractValidationError, match="kernel_digest"):
        RuntimeDigest(
            runtime_id="runtime-1",
            image_digest="a" * 64,
            kernel_digest="bad",
            issued_at=_NOW,
        )


def test_tpm20_empty_measurement_log_is_rejected() -> None:
    with pytest.raises(ContractValidationError, match="empty"):
        _attestation(measurement_log=())


def test_naive_expiry_clock_is_rejected() -> None:
    attestation = _attestation()
    identity = _identity(attestation)
    with pytest.raises(ContractValidationError, match="timezone-aware"):
        attestation.is_expired(datetime(2026, 1, 1, 12, 0))
    with pytest.raises(ContractValidationError, match="timezone-aware"):
        identity.is_expired(datetime(2026, 1, 1, 12, 0))


# --- Adversarial tests for A-06: Duplicate PCR index remediation ---


def test_duplicate_pcr_indices_are_rejected() -> None:
    """Duplicate PCR indices in input mapping must be rejected."""
    from collections.abc import Mapping

    class DupMap(Mapping):
        def __init__(self):
            self._data = {0: "a" * 40, 1: "b" * 64}

        def __getitem__(self, key):
            return self._data[key]

        def __iter__(self):
            yield 0
            yield 0
            yield 1

        def __len__(self):
            return 2

        def items(self):
            # Duplicate index 0 with different values
            return [(0, "a" * 40), (0, "c" * 40), (1, "b" * 64)]

    with pytest.raises(ContractValidationError, match="duplicate PCR index: 0"):
        _attestation(pcr_values=DupMap())


def test_duplicate_pcr_indices_identical_values_are_rejected() -> None:
    """Duplicate PCR indices with identical values must still be rejected."""
    from collections.abc import Mapping

    class DupMapIdentical(Mapping):
        def __init__(self):
            self._data = {0: "a" * 40, 1: "b" * 64}

        def __getitem__(self, key):
            return self._data[key]

        def __iter__(self):
            yield 0
            yield 0
            yield 1

        def __len__(self):
            return 2

        def items(self):
            # Duplicate index 0 with same value
            return [(0, "a" * 40), (0, "a" * 40), (1, "b" * 64)]

    with pytest.raises(ContractValidationError, match="duplicate PCR index: 0"):
        _attestation(pcr_values=DupMapIdentical())


def test_duplicate_pcr_indices_different_order() -> None:
    """Duplicate PCR indices must be rejected regardless of iteration order."""
    from collections.abc import Mapping

    class DupMapReverse(Mapping):
        def __init__(self):
            self._data = {0: "a" * 40, 1: "b" * 64}

        def __getitem__(self, key):
            return self._data[key]

        def __iter__(self):
            yield 1
            yield 0
            yield 0

        def __len__(self):
            return 2

        def items(self):
            return [(1, "b" * 64), (0, "a" * 40), (0, "c" * 40)]

    with pytest.raises(ContractValidationError, match="duplicate PCR index: 0"):
        _attestation(pcr_values=DupMapReverse())


def test_valid_unique_pcr_indices_are_accepted() -> None:
    """Valid unique PCR indices must be accepted."""
    attestation = _attestation(
        pcr_values={0: "a" * 40, 1: "b" * 64, 7: "c" * 64, 23: "d" * 40}
    )
    assert attestation.pcr_values is not None
    assert len(attestation.pcr_values) == 4


def test_empty_pcr_values_rejected() -> None:
    """Empty PCR values must be rejected."""
    with pytest.raises(ContractValidationError, match="pcr_values must not be empty"):
        _attestation(pcr_values={})


def test_invalid_pcr_index_out_of_range_rejected() -> None:
    """PCR index out of range 0..23 must be rejected."""
    with pytest.raises(ContractValidationError, match="range 0..23"):
        _attestation(pcr_values={24: "a" * 40})
    with pytest.raises(ContractValidationError, match="range 0..23"):
        _attestation(pcr_values={-1: "a" * 40})


def test_invalid_pcr_value_not_hex_rejected() -> None:
    """Non-hex PCR values must be rejected."""
    with pytest.raises(ContractValidationError, match="lowercase SHA-1 or SHA-256"):
        _attestation(pcr_values={0: "not-hex"})


def test_invalid_pcr_value_wrong_length_rejected() -> None:
    """PCR values with wrong length must be rejected."""
    with pytest.raises(ContractValidationError, match="lowercase SHA-1 or SHA-256"):
        _attestation(pcr_values={0: "a" * 39})  # Too short for SHA-1
    with pytest.raises(ContractValidationError, match="lowercase SHA-1 or SHA-256"):
        _attestation(pcr_values={0: "a" * 65})  # Too long for SHA-256


def test_evidence_with_duplicate_pcr_cannot_be_used_as_valid_identity() -> None:
    """An attestation with duplicate PCR indices must not be usable for identity verification."""
    from collections.abc import Mapping

    class DupMap(Mapping):
        def __init__(self):
            self._data = {0: "a" * 40, 1: "b" * 64}

        def __getitem__(self, key):
            return self._data[key]

        def __iter__(self):
            yield 0
            yield 0
            yield 1

        def __len__(self):
            return 2

        def items(self):
            return [(0, "a" * 40), (0, "c" * 40), (1, "b" * 64)]

    # The attestation construction itself should fail
    with pytest.raises(ContractValidationError, match="duplicate PCR index: 0"):
        _attestation(pcr_values=DupMap())

    # Even if somehow constructed, it must not match a valid identity
    # (This test confirms the fail-closed behavior at construction time)
    attestation = _attestation()  # Valid attestation
    identity = _identity(attestation)

    # A forged attestation with duplicate PCR would be rejected at construction,
    # so verify_identity_evidence would never receive it
    assert verify_identity_evidence(identity, attestation, now=_NOW) is True

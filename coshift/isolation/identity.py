"""Backend identity and attestation contracts for M1.4+.

These contracts are integrity-checked metadata, not authenticated identities.
No trusted attestation authority, signature verifier, TPM quote verifier, or
nonce/challenge service exists in M1.4.2. A deterministic SHA-256 fingerprint
detects tampering only when the expected value is independently trusted; it does
not prove who created a record. ``BackendIdentityState.VERIFIED`` is reserved
for a future trusted verification chain and is rejected by this implementation.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any

from coshift.isolation._integrity import (
    canonical_timestamp,
    parse_timestamp,
    require_nonempty_str,
    require_sha256,
    sha256_canonical,
    sha256_hex,
)
from coshift.isolation.contracts import (
    BackendKind,
    validate_backend_identifier,
    validate_backend_version,
)
from coshift.isolation.errors import ContractValidationError

_PCR_VALUE_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


def _normalize_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    return parse_timestamp(
        now,
        "now",
        error_type=ContractValidationError,
    )


class BackendIdentityState(Enum):
    """State of a backend identity record.

    ``INTEGRITY_CHECKED`` means the record is complete and its internal
    fingerprint matches. It does not mean the identity is authenticated.
    ``VERIFIED`` is reserved for a future trusted verification chain and cannot
    be constructed in M1.4.2.
    """

    UNVERIFIED = "unverified"
    INTEGRITY_CHECKED = "integrity_checked"
    REVOKED = "revoked"
    EXPIRED = "expired"
    VERIFIED = "verified"


class AttestationType(Enum):
    """Type of hardware/software attestation evidence."""

    TPM20 = "tpm20"
    AMD_SEV = "amd_sev"
    AMD_SEV_SNP = "amd_sev_snp"
    INTEL_TDX = "intel_tdx"
    NITRO_ENCLAVES = "nitro_enclaves"
    NONE = "none"


@dataclass(frozen=True, slots=True)
class MeasurementEntry:
    """One immutable measurement-log entry.

    ``measurement`` is the complete raw event data. ``digest`` is always
    recomputed from those bytes; a supplied digest is accepted only if it
    matches.
    """

    index: int
    event_type: str
    measurement: bytes
    digest: str = ""

    def __post_init__(self) -> None:
        if type(self) is not MeasurementEntry:
            raise ContractValidationError("subclasses not accepted")
        if type(self.index) is not int or self.index < 0:
            raise ContractValidationError("index must be a non-negative integer")
        require_nonempty_str(
            self.event_type,
            "event_type",
            error_type=ContractValidationError,
        )
        if not isinstance(self.measurement, bytes) or not self.measurement:
            raise ContractValidationError("measurement must be non-empty bytes")
        expected = sha256_hex(self.measurement)
        if self.digest == "":
            object.__setattr__(self, "digest", expected)
        elif require_sha256(
            self.digest,
            "digest",
            error_type=ContractValidationError,
        ) != expected:
            raise ContractValidationError("measurement digest does not match data")

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "event_type": self.event_type,
            "measurement": base64.b64encode(self.measurement).decode("ascii"),
            "digest": self.digest,
        }


@dataclass(frozen=True, slots=True)
class BackendAttestation:
    """Integrity-checked, unauthenticated attestation metadata.

    The complete measurement log, PCR mapping, evidence bytes, subject binding,
    and timestamps are bound by :meth:`fingerprint`. PCR mappings and
    measurement entries are frozen. No cryptographic signature or quote is
    verified by this class.
    """

    attestation_type: AttestationType
    evidence: bytes
    evidence_digest: str
    subject_backend_id: str = ""
    subject_backend_version: str = ""
    nonce: bytes | None = None
    pcr_values: Mapping[int, str] | None = None
    measurement_log: tuple[MeasurementEntry, ...] | bytes | None = None
    measurement_digest: str = ""
    issued_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime | None = None

    def __post_init__(self) -> None:
        if type(self) is not BackendAttestation:
            raise ContractValidationError("subclasses not accepted")
        if not isinstance(self.attestation_type, AttestationType):
            raise ContractValidationError(
                "attestation_type must be an AttestationType"
            )
        if self.attestation_type is AttestationType.NONE:
            raise ContractValidationError(
                "AttestationType.NONE cannot carry attestation evidence"
            )
        if not isinstance(self.evidence, bytes) or not self.evidence:
            raise ContractValidationError("evidence must be non-empty bytes")
        expected_evidence = sha256_hex(self.evidence)
        if self.evidence_digest == "":
            object.__setattr__(self, "evidence_digest", expected_evidence)
        elif require_sha256(
            self.evidence_digest,
            "evidence_digest",
            error_type=ContractValidationError,
        ) != expected_evidence:
            raise ContractValidationError("evidence_digest does not match evidence")
        if self.subject_backend_id:
            validate_backend_identifier(
                self.subject_backend_id,
                "subject_backend_id",
            )
        if self.subject_backend_version:
            validate_backend_version(
                self.subject_backend_version,
                "subject_backend_version",
            )
        if self.nonce is not None:
            if not isinstance(self.nonce, bytes) or not self.nonce:
                raise ContractValidationError("nonce must be non-empty bytes or None")
        pcr_values = _freeze_pcr_values(self.pcr_values)
        object.__setattr__(self, "pcr_values", pcr_values)
        measurement_log = _freeze_measurement_log(self.measurement_log)
        object.__setattr__(self, "measurement_log", measurement_log)
        if measurement_log is not None:
            measurement_digest = _measurement_log_digest(measurement_log)
            if self.measurement_digest == "":
                object.__setattr__(self, "measurement_digest", measurement_digest)
            elif require_sha256(
                self.measurement_digest,
                "measurement_digest",
                error_type=ContractValidationError,
            ) != measurement_digest:
                raise ContractValidationError(
                    "measurement_digest does not match the measurement log"
                )
        elif self.measurement_digest:
            raise ContractValidationError(
                "measurement_digest requires a measurement log"
            )
        issued_at = parse_timestamp(
            self.issued_at,
            "issued_at",
            error_type=ContractValidationError,
        )
        expires_at = None
        if self.expires_at is not None:
            expires_at = parse_timestamp(
                self.expires_at,
                "expires_at",
                error_type=ContractValidationError,
            )
            if expires_at <= issued_at:
                raise ContractValidationError("expires_at must be after issued_at")
        object.__setattr__(self, "issued_at", issued_at)
        object.__setattr__(self, "expires_at", expires_at)
        if self.attestation_type is AttestationType.TPM20:
            if measurement_log is None:
                raise ContractValidationError(
                    "TPM20 attestation requires a complete measurement log"
                )
            if not pcr_values:
                raise ContractValidationError(
                    "TPM20 attestation requires PCR measurements"
                )

    def is_expired(self, now: datetime | None = None) -> bool:
        if self.expires_at is None:
            return False
        current = _normalize_now(now)
        return self.expires_at <= current

    def fingerprint(self) -> str:
        """Return an integrity fingerprint; this is not a signature."""
        return sha256_canonical(
            {
                "attestation_type": self.attestation_type.value,
                "evidence_digest": self.evidence_digest,
                "subject_backend_id": self.subject_backend_id or None,
                "subject_backend_version": self.subject_backend_version or None,
                "nonce": (
                    base64.b64encode(self.nonce).decode("ascii")
                    if self.nonce is not None
                    else None
                ),
                "pcr_values": _pcr_payload(self.pcr_values),
                "measurement_log": (
                    [entry.canonical_payload() for entry in self.measurement_log]
                    if isinstance(self.measurement_log, tuple)
                    else None
                ),
                "measurement_digest": self.measurement_digest or None,
                "issued_at": canonical_timestamp(self.issued_at, "issued_at"),
                "expires_at": (
                    canonical_timestamp(self.expires_at, "expires_at")
                    if self.expires_at is not None
                    else None
                ),
            }
        )

    def is_cryptographically_verified(self) -> bool:
        """Return False: no trusted attestation verifier is implemented."""
        return False


def _freeze_pcr_values(
    values: object,
) -> Mapping[int, str] | None:
    if values is None:
        return None
    if not isinstance(values, Mapping):
        raise ContractValidationError("pcr_values must be a mapping or None")
    if not values:
        raise ContractValidationError("pcr_values must not be empty")
    seen: set[int] = set()
    frozen: dict[int, str] = {}
    for index, value in values.items():
        if index in seen:
            raise ContractValidationError(
                f"duplicate PCR index: {index}"
            )
        seen.add(index)
        if type(index) is not int or index < 0 or index > 23:
            raise ContractValidationError(
                "PCR indices must be integers in the range 0..23"
            )
        if not isinstance(value, str) or _PCR_VALUE_RE.fullmatch(value) is None:
            raise ContractValidationError(
                "PCR values must be lowercase SHA-1 or SHA-256 hex strings"
            )
        frozen[index] = value
    return MappingProxyType(frozen)


def _freeze_measurement_log(
    value: object,
) -> tuple[MeasurementEntry, ...] | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        if not value:
            raise ContractValidationError("measurement_log must not be empty")
        normalized = (MeasurementEntry(0, "raw", value),)
    elif isinstance(value, (list, tuple)):
        normalized = tuple(value)
    else:
        raise ContractValidationError(
            "measurement_log must be a tuple of MeasurementEntry objects, bytes, or None"
        )
    if not normalized:
        raise ContractValidationError("measurement_log must not be empty")
    indices: set[int] = set()
    digests: set[str] = set()
    for entry in normalized:
        if type(entry) is not MeasurementEntry:
            raise ContractValidationError(
                "measurement_log must contain MeasurementEntry instances"
            )
        if entry.index in indices:
            raise ContractValidationError(
                f"duplicate measurement index: {entry.index}"
            )
        if entry.digest in digests:
            raise ContractValidationError("duplicate measurement digest")
        indices.add(entry.index)
        digests.add(entry.digest)
    return normalized


def _measurement_log_digest(entries: tuple[MeasurementEntry, ...] | None) -> str:
    if entries is None:
        return ""
    return sha256_canonical([entry.canonical_payload() for entry in entries])


def _pcr_payload(values: Mapping[int, str] | None) -> dict[str, str] | None:
    if values is None:
        return None
    return {str(index): values[index] for index in sorted(values)}


@dataclass(frozen=True, slots=True)
class BackendIdentity:
    """Integrity-checked backend identity metadata.

    ``identity_digest`` is derived from every other identity field and is never
    trusted as supplied. ``VERIFIED`` is rejected because no trusted
    cryptographic verification chain exists. ``INTEGRITY_CHECKED`` requires an
    attestation digest and remains unauthenticated.
    """

    backend_id: str
    backend_version: str
    kind: BackendKind
    identity_digest: str = ""
    hardware_id: str | None = None
    attestation_digest: str | None = None
    issued_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime | None = None
    state: BackendIdentityState = BackendIdentityState.UNVERIFIED

    def __post_init__(self) -> None:
        if type(self) is not BackendIdentity:
            raise ContractValidationError("subclasses not accepted")
        validate_backend_identifier(self.backend_id)
        validate_backend_version(self.backend_version)
        if not isinstance(self.kind, BackendKind):
            raise ContractValidationError("kind must be a BackendKind")
        if self.kind is BackendKind.NONE:
            raise ContractValidationError("backend kind must not be NONE")
        if self.hardware_id is not None:
            require_nonempty_str(
                self.hardware_id,
                "hardware_id",
                error_type=ContractValidationError,
            )
        if self.attestation_digest is not None:
            require_sha256(
                self.attestation_digest,
                "attestation_digest",
                error_type=ContractValidationError,
            )
        if not isinstance(self.state, BackendIdentityState):
            raise ContractValidationError(
                "state must be a BackendIdentityState"
            )
        if self.state is BackendIdentityState.VERIFIED:
            raise ContractValidationError(
                "VERIFIED is reserved for a future trusted attestation verifier"
            )
        if self.state is BackendIdentityState.INTEGRITY_CHECKED:
            if self.attestation_digest is None:
                raise ContractValidationError(
                    "INTEGRITY_CHECKED requires an attestation_digest"
                )
        issued_at = parse_timestamp(
            self.issued_at,
            "issued_at",
            error_type=ContractValidationError,
        )
        expires_at = None
        if self.expires_at is not None:
            expires_at = parse_timestamp(
                self.expires_at,
                "expires_at",
                error_type=ContractValidationError,
            )
            if expires_at <= issued_at:
                raise ContractValidationError("expires_at must be after issued_at")
        object.__setattr__(self, "issued_at", issued_at)
        object.__setattr__(self, "expires_at", expires_at)
        expected = self.compute_digest()
        if self.identity_digest == "":
            object.__setattr__(self, "identity_digest", expected)
        elif require_sha256(
            self.identity_digest,
            "identity_digest",
            error_type=ContractValidationError,
        ) != expected:
            raise ContractValidationError(
                "identity_digest does not match the identity fields"
            )

    def _canonical_payload(self) -> dict[str, Any]:
        return {
            "backend_id": self.backend_id,
            "backend_version": self.backend_version,
            "kind": self.kind.value,
            "hardware_id": self.hardware_id,
            "attestation_digest": self.attestation_digest,
            "issued_at": canonical_timestamp(self.issued_at, "issued_at"),
            "expires_at": (
                canonical_timestamp(self.expires_at, "expires_at")
                if self.expires_at is not None
                else None
            ),
            "state": self.state.value,
        }

    def compute_digest(self) -> str:
        """Compute the digest from all identity fields except the digest."""
        return sha256_canonical(self._canonical_payload())

    def fingerprint(self) -> str:
        """Return the validated integrity fingerprint, not an identity proof."""
        return self.identity_digest

    def is_expired(self, now: datetime | None = None) -> bool:
        if self.expires_at is None:
            return False
        current = _normalize_now(now)
        return self.expires_at <= current

    def is_revoked(self) -> bool:
        return self.state is BackendIdentityState.REVOKED

    def is_verified(self) -> bool:
        """Return False: integrity checking is not cryptographic verification."""
        return False

    def has_integrity_evidence(
        self,
        now: datetime | None = None,
    ) -> bool:
        """Return whether structurally complete integrity metadata is present."""
        return (
            self.state is BackendIdentityState.INTEGRITY_CHECKED
            and self.attestation_digest is not None
            and not self.is_revoked()
            and not self.is_expired(now)
        )

    def matches_attestation(
        self,
        attestation: BackendAttestation,
        now: datetime | None = None,
    ) -> bool:
        """Check internal consistency, not cryptographic authenticity."""
        if type(attestation) is not BackendAttestation:
            return False
        if self.state is not BackendIdentityState.INTEGRITY_CHECKED:
            return False
        if self.attestation_digest is None:
            return False
        if self.is_expired(now) or attestation.is_expired(now):
            return False
        if attestation.fingerprint() != self.attestation_digest:
            return False
        if attestation.subject_backend_id != self.backend_id:
            return False
        if attestation.subject_backend_version != self.backend_version:
            return False
        return True


def verify_identity_evidence(
    identity: BackendIdentity,
    attestation: BackendAttestation,
    *,
    now: datetime | None = None,
) -> bool:
    """Return internal consistency only; never cryptographic verification."""
    if type(identity) is not BackendIdentity:
        return False
    if type(attestation) is not BackendAttestation:
        return False
    if not identity.has_integrity_evidence(now):
        return False
    return identity.matches_attestation(attestation, now)


@dataclass(frozen=True, slots=True)
class RuntimeDigest:
    """Unverified runtime-environment metadata with a deterministic digest."""

    runtime_id: str
    image_digest: str
    kernel_digest: str | None = None
    initrd_digest: str | None = None
    cmdline: str | None = None
    issued_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        if type(self) is not RuntimeDigest:
            raise ContractValidationError("subclasses not accepted")
        require_nonempty_str(
            self.runtime_id,
            "runtime_id",
            error_type=ContractValidationError,
        )
        require_sha256(
            self.image_digest,
            "image_digest",
            error_type=ContractValidationError,
        )
        if self.kernel_digest is not None:
            require_sha256(
                self.kernel_digest,
                "kernel_digest",
                error_type=ContractValidationError,
            )
        if self.initrd_digest is not None:
            require_sha256(
                self.initrd_digest,
                "initrd_digest",
                error_type=ContractValidationError,
            )
        if self.cmdline is not None and not isinstance(self.cmdline, str):
            raise ContractValidationError("cmdline must be a string or None")
        issued_at = parse_timestamp(
            self.issued_at,
            "issued_at",
            error_type=ContractValidationError,
        )
        object.__setattr__(self, "issued_at", issued_at)

    def fingerprint(self) -> str:
        """Return an integrity fingerprint, not a runtime measurement proof."""
        return sha256_canonical(
            {
                "runtime_id": self.runtime_id,
                "image_digest": self.image_digest,
                "kernel_digest": self.kernel_digest,
                "initrd_digest": self.initrd_digest,
                "cmdline": self.cmdline,
                "issued_at": canonical_timestamp(self.issued_at, "issued_at"),
            }
        )


__all__ = [
    "AttestationType",
    "BackendAttestation",
    "BackendIdentity",
    "BackendIdentityState",
    "MeasurementEntry",
    "RuntimeDigest",
    "verify_identity_evidence",
]

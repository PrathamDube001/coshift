"""Independent approval records for future isolation backends.

An approval is deliberately separate from backend self-report. A backend that
claims to be available or approved cannot authorize itself. The only source of
approval accepted by the gate is a signed approval record loaded from a trusted
manifest by trusted configuration code.

M1.2 ships no production approval manifest or keys. Tests create temporary
manifests containing test-only signed approvals using ephemeral Ed25519 keys.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from coshift.isolation.contracts import (
    BackendKind,
    _is_reparse_point,
    validate_backend_identifier,
    validate_backend_version,
    validate_sha256_digest,
)
from coshift.isolation.errors import ApprovalManifestError, ContractValidationError

# Version constants
APPROVAL_RECORD_VERSION = 2
APPROVAL_MANIFEST_VERSION = 2
MAX_MANIFEST_BYTES = 256 * 1024
MAX_APPROVALS = 128

# Exact key sets for canonical payloads
_APPROVAL_PAYLOAD_KEYS = frozenset(
    {
        "approval_version",
        "issuer_key_id",
        "backend_id",
        "backend_version",
        "backend_kind",
        "image_digest",
        "runtime_digest",
        "capability_profile_digest",
        "conformance_report_digest",
        "threat_model",
        "issued_at",
        "expires_at",
    }
)
_MANIFEST_KEYS = frozenset({"manifest_version", "approvals"})
_ENTRY_KEYS = frozenset({"payload", "signature_algorithm", "signature"})


# ---- Internal trusted clock (not caller-controllable) ----
def _utcnow() -> datetime:
    """Trusted system clock. Tests may monkeypatch this module's _utcnow."""
    return datetime.now(timezone.utc)


# ---- Canonical serialization for signing ----
def _canonical_payload_bytes(payload: dict[str, object]) -> bytes:
    """Canonical JSON bytes for Ed25519 signing/verification.

    Sorted keys, minimal separators, UTF-8 encoding. All values must be JSON-
    serializable primitives (str, int, bool, None).
    """
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _canonical_approval_payload_bytes(approval: ApprovalPayload) -> bytes:
    """Canonical bytes for a signed approval payload."""
    return _canonical_payload_bytes(approval._to_canonical_dict())


# ---- Approval payload (the signed data) ----
@dataclass(frozen=True, slots=True)
class ApprovalPayload:
    """The signed payload of a backend approval.

    This is the exact data structure that gets signed. It binds all security-
    relevant fields including the threat model (only UNTRUSTED is accepted
    for analyzed source) and expiration.
    """

    approval_version: int
    issuer_key_id: str
    backend_id: str
    backend_version: str
    backend_kind: BackendKind
    image_digest: str
    runtime_digest: str
    capability_profile_digest: str
    conformance_report_digest: str
    threat_model: str  # "untrusted" only for analyzed source
    issued_at: datetime
    expires_at: datetime

    def __post_init__(self) -> None:
        # Exact type checks
        if type(self) is not ApprovalPayload:
            raise ContractValidationError("subclasses not accepted")
        if isinstance(self.approval_version, bool) or not isinstance(self.approval_version, int):
            raise ContractValidationError("approval_version must be an integer")
        if self.approval_version != APPROVAL_RECORD_VERSION:
            raise ContractValidationError(
                f"unsupported approval_version: {self.approval_version}"
            )
        if not isinstance(self.issuer_key_id, str) or not self.issuer_key_id:
            raise ContractValidationError("issuer_key_id must be a non-empty string")
        validate_backend_identifier(self.backend_id)
        validate_backend_version(self.backend_version)
        if not isinstance(self.backend_kind, BackendKind):
            raise ContractValidationError("backend_kind must be a BackendKind")
        if self.backend_kind is BackendKind.NONE:
            raise ContractValidationError("approval backend_kind must not be NONE")
        validate_sha256_digest(self.image_digest, "image_digest")
        validate_sha256_digest(self.runtime_digest, "runtime_digest")
        validate_sha256_digest(self.capability_profile_digest, "capability_profile_digest")
        validate_sha256_digest(self.conformance_report_digest, "conformance_report_digest")
        if self.threat_model != "untrusted":
            raise ContractValidationError("threat_model must be 'untrusted' for analyzed source")
        if not isinstance(self.issued_at, datetime):
            raise ContractValidationError("issued_at must be a datetime")
        if not isinstance(self.expires_at, datetime):
            raise ContractValidationError("expires_at must be a datetime")
        for dt_name, dt_val in (("issued_at", self.issued_at), ("expires_at", self.expires_at)):
            if dt_val.tzinfo is None or dt_val.utcoffset() is None:
                raise ContractValidationError(f"{dt_name} must be timezone-aware")
        if self.expires_at <= self.issued_at:
            raise ContractValidationError("expires_at must be after issued_at")

        # Normalize to UTC
        object.__setattr__(self, "issued_at", self.issued_at.astimezone(timezone.utc))
        object.__setattr__(self, "expires_at", self.expires_at.astimezone(timezone.utc))

    def _to_canonical_dict(self) -> dict[str, object]:
        return {
            "approval_version": self.approval_version,
            "issuer_key_id": self.issuer_key_id,
            "backend_id": self.backend_id,
            "backend_version": self.backend_version,
            "backend_kind": self.backend_kind.value,
            "image_digest": self.image_digest,
            "runtime_digest": self.runtime_digest,
            "capability_profile_digest": self.capability_profile_digest,
            "conformance_report_digest": self.conformance_report_digest,
            "threat_model": self.threat_model,
            "issued_at": self.issued_at.isoformat().replace("+00:00", "Z"),
            "expires_at": self.expires_at.isoformat().replace("+00:00", "Z"),
        }

    def fingerprint(self) -> str:
        """SHA-256 fingerprint of the canonical payload."""
        return hashlib.sha256(_canonical_approval_payload_bytes(self)).hexdigest()

    def is_expired(self) -> bool:
        """Return whether the approval has expired (uses trusted system clock)."""
        return _utcnow() >= self.expires_at


# ---- Sealed verified approval (only constructible by verifier) ----
class _ApprovalSeal:
    """Private seal to prevent direct construction of VerifiedBackendApproval."""
    pass


@dataclass(frozen=True, slots=True)
class VerifiedBackendApproval:
    """A backend approval that has been cryptographically verified.

    This object can only be constructed by ApprovalVerifier. It carries the
    payload, the raw signature, and the issuer key ID. Its fingerprint binds
    the exact signed payload.
    """

    payload: ApprovalPayload
    signature: bytes
    issuer_key_id: str
    _seal: object = field(default_factory=_ApprovalSeal, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self._seal, _ApprovalSeal):
            raise ContractValidationError(
                "VerifiedBackendApproval must be created by ApprovalVerifier"
            )
        if type(self) is not VerifiedBackendApproval:
            raise ContractValidationError("subclasses not accepted")
        if not isinstance(self.payload, ApprovalPayload):
            raise ContractValidationError("payload must be an ApprovalPayload")
        if not isinstance(self.signature, bytes) or len(self.signature) != 64:
            raise ContractValidationError("signature must be 64-byte Ed25519 signature")
        if self.issuer_key_id != self.payload.issuer_key_id:
            raise ContractValidationError("issuer_key_id mismatch")

    def is_expired(self) -> bool:
        """Return whether the approval has expired (uses trusted system clock)."""
        return self.payload.is_expired()

    def fingerprint(self) -> str:
        """SHA-256 fingerprint of the canonical payload (same as payload.fingerprint)."""
        return self.payload.fingerprint()


# ---- Trust root for approval verification ----
@dataclass(frozen=True, slots=True)
class TrustedApprovalKey:
    """A single trusted Ed25519 public key for verifying approvals."""

    key_id: str
    algorithm: str  # must be "ed25519"
    public_key: bytes  # 32 raw bytes

    def __post_init__(self) -> None:
        if type(self) is not TrustedApprovalKey:
            raise ContractValidationError("subclasses not accepted")
        if not isinstance(self.key_id, str) or not self.key_id:
            raise ContractValidationError("key_id must be a non-empty string")
        if self.algorithm != "ed25519":
            raise ContractValidationError("algorithm must be 'ed25519'")
        if not isinstance(self.public_key, bytes) or len(self.public_key) != 32:
            raise ContractValidationError("public_key must be 32-byte Ed25519 public key")

    def verify(self, data: bytes, signature: bytes) -> bool:
        """Verify an Ed25519 signature. Returns True if valid."""
        if not isinstance(signature, bytes) or len(signature) != 64:
            return False
        try:
            pub = Ed25519PublicKey.from_public_bytes(self.public_key)
            pub.verify(signature, data)
            return True
        except (InvalidSignature, ValueError):
            return False


@dataclass(frozen=True)
class ApprovalTrustRoot:
    """Immutable set of trusted approval keys.

    No production keys are shipped. Tests construct this with ephemeral keys.
    """

    keys: tuple[TrustedApprovalKey, ...] = ()

    def __post_init__(self) -> None:
        if type(self) is not ApprovalTrustRoot:
            raise ContractValidationError("subclasses not accepted")
        if not isinstance(self.keys, tuple):
            raise ContractValidationError("keys must be a tuple")
        seen: set[str] = set()
        for key in self.keys:
            if not isinstance(key, TrustedApprovalKey):
                raise ContractValidationError("keys must contain TrustedApprovalKey instances")
            if key.key_id in seen:
                raise ContractValidationError(f"duplicate key_id: {key.key_id}")
            seen.add(key.key_id)

    def _compute_fingerprint(self) -> str:
        """Fingerprint of the trust root (sorted key IDs + public keys)."""
        parts = []
        for key in sorted(self.keys, key=lambda k: k.key_id):
            parts.append(key.key_id)
            parts.append(key.algorithm)
            parts.append(base64.b64encode(key.public_key).decode("ascii"))
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()

    @property
    def fingerprint(self) -> str:
        return self._compute_fingerprint()

    def get_key(self, key_id: str) -> TrustedApprovalKey | None:
        for key in self.keys:
            if key.key_id == key_id:
                return key
        return None

    @classmethod
    def empty(cls) -> ApprovalTrustRoot:
        return cls()


# ---- Sealed verified manifest ----
class _ManifestSeal:
    """Private seal to prevent direct construction of VerifiedApprovalManifest."""
    pass


@dataclass(frozen=True, slots=True)
class VerifiedApprovalManifest:
    """An immutable, verified collection of approvals.

    This object can only be constructed by ApprovalVerifier. It carries the
    verified approvals, the trust root fingerprint it was verified against,
    and a manifest digest.
    """

    approvals: tuple[VerifiedBackendApproval, ...] = ()
    trust_root_fingerprint: str = ""
    manifest_digest: str = ""
    _seal: object = field(default_factory=_ManifestSeal, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self._seal, _ManifestSeal):
            raise ContractValidationError(
                "VerifiedApprovalManifest must be created by ApprovalVerifier"
            )
        if type(self) is not VerifiedApprovalManifest:
            raise ContractValidationError("subclasses not accepted")
        if not isinstance(self.approvals, tuple):
            raise ApprovalManifestError("approvals must be a tuple")
        seen: set[str] = set()
        for approval in self.approvals:
            if not isinstance(approval, VerifiedBackendApproval):
                raise ApprovalManifestError(
                    "approvals must contain VerifiedBackendApproval instances"
                )
            if approval.payload.backend_id in seen:
                raise ApprovalManifestError(
                    f"duplicate approval for backend: {approval.payload.backend_id}"
                )
            seen.add(approval.payload.backend_id)
        if not isinstance(self.trust_root_fingerprint, str) or not self.trust_root_fingerprint:
            raise ApprovalManifestError("trust_root_fingerprint is required")
        if not isinstance(self.manifest_digest, str) or not self.manifest_digest:
            raise ApprovalManifestError("manifest_digest is required")

    def find(self, backend_id: str) -> VerifiedBackendApproval | None:
        """Find the approval for an exact backend ID."""
        if not isinstance(backend_id, str):
            return None
        for approval in self.approvals:
            if approval.payload.backend_id == backend_id:
                return approval
        return None

    def __len__(self) -> int:
        return len(self.approvals)

    @classmethod
    def empty(cls, trust_root_fingerprint: str) -> VerifiedApprovalManifest:
        """Return an explicitly empty, deny-all manifest for a trust root."""
        if not isinstance(trust_root_fingerprint, str) or not trust_root_fingerprint:
            raise ContractValidationError("trust_root_fingerprint is required")
        manifest_digest = hashlib.sha256(b"empty").hexdigest()
        return cls(
            approvals=(),
            trust_root_fingerprint=trust_root_fingerprint,
            manifest_digest=manifest_digest,
        )


# ---- Verifier (loads and verifies manifests) ----
class ApprovalVerifier:
    """Verifies signed approval manifests against a trust root.

    This class does not execute analyzed source. It only validates signatures
    and expiration against the trusted system clock.
    """

    def __init__(self, trust_root: ApprovalTrustRoot) -> None:
        if type(trust_root) is not ApprovalTrustRoot:
            raise ContractValidationError("trust_root must be an exact ApprovalTrustRoot")
        self._trust_root = trust_root

    def verify_manifest_bytes(
        self, raw: bytes, *, source: str = "manifest"
    ) -> VerifiedApprovalManifest:
        """Verify a raw manifest payload and return a sealed VerifiedApprovalManifest.

        Raises ApprovalManifestError on any validation failure.
        """
        if not isinstance(raw, bytes):
            raise ApprovalManifestError("manifest must be bytes")
        if len(raw) > MAX_MANIFEST_BYTES:
            raise ApprovalManifestError(f"{source} exceeds {MAX_MANIFEST_BYTES} bytes")

        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ApprovalManifestError(f"{source} must be UTF-8") from exc

        try:
            parsed: object = json.loads(decoded, object_pairs_hook=_reject_duplicate_keys)
        except ApprovalManifestError:
            raise
        except (TypeError, ValueError) as exc:
            raise ApprovalManifestError(f"{source} is not valid JSON") from exc

        payload = _require_mapping(parsed, "manifest")
        _require_exact_keys(payload, _MANIFEST_KEYS, "manifest")

        manifest_version = payload["manifest_version"]
        if isinstance(manifest_version, bool) or not isinstance(manifest_version, int):
            raise ApprovalManifestError("manifest_version must be an integer")
        if manifest_version != APPROVAL_MANIFEST_VERSION:
            raise ApprovalManifestError(f"unsupported manifest_version: {manifest_version}")

        approvals_value = _require_list(payload["approvals"], "approvals")
        if len(approvals_value) > MAX_APPROVALS:
            raise ApprovalManifestError(f"approvals exceeds {MAX_APPROVALS} entries")

        verified_approvals = []
        for index, entry in enumerate(approvals_value):
            verified = self._verify_entry(entry, index)
            verified_approvals.append(verified)

        manifest_digest = hashlib.sha256(raw).hexdigest()
        return VerifiedApprovalManifest(
            approvals=tuple(verified_approvals),
            trust_root_fingerprint=self._trust_root.fingerprint,
            manifest_digest=manifest_digest,
        )

    def _verify_entry(
        self, entry: object, index: int
    ) -> VerifiedBackendApproval:
        field_name = f"approvals[{index}]"
        entry_map = _require_mapping(entry, field_name)
        _require_exact_keys(entry_map, _ENTRY_KEYS, field_name)

        # Parse payload
        payload_map = _require_mapping(entry_map["payload"], f"{field_name}.payload")
        _require_exact_keys(payload_map, _APPROVAL_PAYLOAD_KEYS, f"{field_name}.payload")

        # Build ApprovalPayload (validates all fields)
        try:
            payload = ApprovalPayload(
                approval_version=payload_map["approval_version"],  # type: ignore[arg-type]
                issuer_key_id=payload_map["issuer_key_id"],  # type: ignore[arg-type]
                backend_id=payload_map["backend_id"],  # type: ignore[arg-type]
                backend_version=payload_map["backend_version"],  # type: ignore[arg-type]
                backend_kind=BackendKind(payload_map["backend_kind"]),
                image_digest=payload_map["image_digest"],  # type: ignore[arg-type]
                runtime_digest=payload_map["runtime_digest"],  # type: ignore[arg-type]
                capability_profile_digest=payload_map["capability_profile_digest"],  # type: ignore[arg-type]
                conformance_report_digest=payload_map["conformance_report_digest"],  # type: ignore[arg-type]
                threat_model=payload_map["threat_model"],  # type: ignore[arg-type]
                issued_at=_parse_datetime(payload_map["issued_at"], f"{field_name}.issued_at"),
                expires_at=_parse_datetime(payload_map["expires_at"], f"{field_name}.expires_at"),
            )
        except (ContractValidationError, ValueError) as exc:
            raise ApprovalManifestError(f"{field_name} payload invalid: {exc}") from exc

        # Expiration check at verification time (uses trusted clock)
        if payload.is_expired():
            raise ApprovalManifestError(f"{field_name} approval has expired")
        if payload.issued_at > _utcnow():
            raise ApprovalManifestError(f"{field_name} issued_at is in the future")

        # Signature algorithm
        sig_algo = entry_map["signature_algorithm"]
        if sig_algo != "ed25519":
            raise ApprovalManifestError(f"{field_name}.signature_algorithm must be 'ed25519'")

        # Decode signature
        sig_b64 = entry_map["signature"]
        if not isinstance(sig_b64, str):
            raise ApprovalManifestError(f"{field_name}.signature must be a string")
        try:
            signature = base64.urlsafe_b64decode(sig_b64 + "==")
        except Exception as exc:
            raise ApprovalManifestError(f"{field_name}.signature is not valid base64url") from exc
        if len(signature) != 64:
            raise ApprovalManifestError(f"{field_name}.signature must be 64 bytes")

        # Look up issuer key
        issuer_key_id = payload.issuer_key_id
        trusted_key = self._trust_root.get_key(issuer_key_id)
        if trusted_key is None:
            raise ApprovalManifestError(
                f"{field_name} issuer key_id not in trust root: {issuer_key_id}"
            )

        # Verify signature over canonical payload
        canonical = _canonical_approval_payload_bytes(payload)
        if not trusted_key.verify(canonical, signature):
            raise ApprovalManifestError(f"{field_name} signature verification failed")

        return VerifiedBackendApproval(
            payload=payload,
            signature=signature,
            issuer_key_id=issuer_key_id,
        )

    def load_manifest(
        self, path: str | os.PathLike[str] | None
    ) -> VerifiedApprovalManifest:
        """Load and verify a manifest from a file path.

        Missing file or None returns an empty verified manifest (deny-all).
        Any validation failure raises ApprovalManifestError.
        """
        if path is None:
            return VerifiedApprovalManifest.empty(self._trust_root.fingerprint)

        manifest_path = Path(os.fspath(path))
        try:
            # Size check before read (best effort; race possible but manifest is trusted config)
            try:
                st = os.lstat(manifest_path)
                if st.st_size > MAX_MANIFEST_BYTES:
                    raise ApprovalManifestError(
                        f"approval manifest exceeds {MAX_MANIFEST_BYTES} bytes"
                    )
                if not stat.S_ISREG(st.st_mode):
                    raise ApprovalManifestError("approval manifest must be a regular file")
                # Explicitly reject symlinks and reparse points
                if stat.S_ISLNK(st.st_mode) or _is_reparse_point(st):
                    raise ApprovalManifestError(
                        "approval manifest must not be a symlink or reparse point"
                    )
            except FileNotFoundError:
                return VerifiedApprovalManifest.empty(self._trust_root.fingerprint)
            except OSError as exc:
                raise ApprovalManifestError(
                    "approval manifest could not be read"
                ) from exc

            raw = manifest_path.read_bytes()
        except ApprovalManifestError:
            raise
        except OSError as exc:
            raise ApprovalManifestError("approval manifest could not be read") from exc

        return self.verify_manifest_bytes(raw, source=str(path))


# ---- JSON parsing helpers (strict) ----
def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ApprovalManifestError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _require_mapping(value: object, field_name: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ApprovalManifestError(f"{field_name} must be an object")
    result: dict[str, object] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            raise ApprovalManifestError(f"{field_name} keys must be strings")
        result[key] = item
    return result


def _require_list(value: object, field_name: str) -> list[object]:
    if not isinstance(value, list):
        raise ApprovalManifestError(f"{field_name} must be an array")
    return value


def _require_exact_keys(
    value: dict[str, object], expected: frozenset[str], field_name: str
) -> None:
    actual = frozenset(value)
    if actual != expected:
        missing = sorted(expected - actual)
        unknown = sorted(actual - expected)
        details: list[str] = []
        if missing:
            details.append(f"missing keys: {', '.join(missing)}")
        if unknown:
            details.append(f"unknown keys: {', '.join(unknown)}")
        raise ApprovalManifestError(f"{field_name} has {'; '.join(details)}")


def _parse_datetime(value: object, field_name: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise ApprovalManifestError(f"{field_name} must be a non-empty string")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ApprovalManifestError(
            f"{field_name} must be an ISO-8601 datetime"
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ApprovalManifestError(f"{field_name} must be timezone-aware")
    return parsed.astimezone(timezone.utc)


# ---- Test-only helpers (not exported in __all__) ----
def _make_test_trust_root() -> tuple[ApprovalTrustRoot, Ed25519PrivateKey]:
    """Generate an ephemeral trust root for testing. Returns (trust_root, private_key)."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes_raw()
    trusted_key = TrustedApprovalKey(
        key_id="test-key-1",
        algorithm="ed25519",
        public_key=public_key,
    )
    return ApprovalTrustRoot(keys=(trusted_key,)), private_key


def _sign_approval_payload(payload: ApprovalPayload, private_key: Ed25519PrivateKey) -> bytes:
    """Sign an ApprovalPayload for testing. Returns raw 64-byte signature."""
    canonical = _canonical_approval_payload_bytes(payload)
    return private_key.sign(canonical)


def _build_signed_manifest(
    approvals: list[ApprovalPayload], private_key: Ed25519PrivateKey, key_id: str
) -> bytes:
    """Build a signed manifest JSON for testing."""
    entries = []
    for payload in approvals:
        signature = _sign_approval_payload(payload, private_key)
        sig_b64 = base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")
        entries.append(
            {
                "payload": payload._to_canonical_dict(),
                "signature_algorithm": "ed25519",
                "signature": sig_b64,
            }
        )
    manifest = {"manifest_version": APPROVAL_MANIFEST_VERSION, "approvals": entries}
    return json.dumps(manifest, separators=(",", ":")).encode("utf-8")


def load_approval_manifest(
    path: str | os.PathLike[str] | None,
    *,
    trust_root: ApprovalTrustRoot,
) -> VerifiedApprovalManifest:
    """Load and verify an approval manifest from a file path.

    This is a convenience wrapper around ApprovalVerifier. The trust_root
    must be explicitly provided by trusted configuration.

    Args:
        path: Path to the manifest file, or None for empty manifest.
        trust_root: Explicit trust root for signature verification.

    Returns:
        VerifiedApprovalManifest (empty if path is None or missing).

    Raises:
        ApprovalManifestError: If the manifest is malformed or verification fails.
    """
    verifier = ApprovalVerifier(trust_root)
    return verifier.load_manifest(path)

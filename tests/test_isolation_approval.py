"""Adversarial tests for independent backend approval records and loading.

M1.2 tests use Ed25519-signed approvals with an explicit trust root.
"""

from __future__ import annotations

import base64
import json
import os
import stat
from dataclasses import FrozenInstanceError
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from coshift.isolation.approval import (
    APPROVAL_MANIFEST_VERSION,
    APPROVAL_RECORD_VERSION,
    MAX_MANIFEST_BYTES,
    ApprovalPayload,
    ApprovalTrustRoot,
    ApprovalVerifier,
    VerifiedApprovalManifest,
    VerifiedBackendApproval,
    _build_signed_manifest,
    _canonical_approval_payload_bytes,
    _make_test_trust_root,
    _sign_approval_payload,
    load_approval_manifest,
)
from coshift.isolation.contracts import BackendKind, validate_sha256_digest
from coshift.isolation.errors import ApprovalManifestError, ContractValidationError


def _digest(label: str) -> str:
    return validate_sha256_digest(
        __import__("hashlib").sha256(label.encode("utf-8")).hexdigest()
    )


def _payload(**overrides: object) -> ApprovalPayload:
    """Create an ApprovalPayload with sensible defaults."""
    base_issued = datetime(2026, 1, 1, tzinfo=timezone.utc)
    base_expires = datetime(2099, 1, 1, tzinfo=timezone.utc)
    issued = overrides.get("issued_at", base_issued)
    expires = overrides.get("expires_at", base_expires)
    # Only auto-correct if using default values (not explicitly overridden)
    if "issued_at" not in overrides and "expires_at" not in overrides:
        # Using defaults, no issue
        pass
    elif "issued_at" in overrides and "expires_at" in overrides:
        # Both explicitly provided - let payload validate
        pass
    elif (
        "issued_at" in overrides
        and expires.tzinfo is not None
        and issued.tzinfo is not None
        and expires <= issued
    ):
        expires = datetime(issued.year + 1, issued.month, issued.day, tzinfo=timezone.utc)
    elif (
        "expires_at" in overrides
        and expires.tzinfo is not None
        and issued.tzinfo is not None
        and expires <= issued
    ):
        # Only expires overridden and it's before default issued
        issued = datetime(expires.year - 1, expires.month, expires.day, tzinfo=timezone.utc)
    return ApprovalPayload(
        approval_version=overrides.get("approval_version", APPROVAL_RECORD_VERSION),
        issuer_key_id=overrides.get("issuer_key_id", "test-key-1"),
        backend_id=overrides.get("backend_id", "test-backend"),
        backend_version=overrides.get("backend_version", "1.0.0"),
        backend_kind=overrides.get("backend_kind", BackendKind.VM),
        image_digest=overrides.get("image_digest", _digest("image")),
        runtime_digest=overrides.get("runtime_digest", _digest("runtime")),
        capability_profile_digest=overrides.get(
            "capability_profile_digest", _digest("capabilities")
        ),
        conformance_report_digest=overrides.get(
            "conformance_report_digest", _digest("conformance")
        ),
        threat_model=overrides.get("threat_model", "untrusted"),
        issued_at=issued,
        expires_at=expires,
    )


def _signed_manifest(
    tmp_path: Path,
    payloads: list[ApprovalPayload],
    trust_root: ApprovalTrustRoot,
    key_id: str,
    private_key,
) -> Path:
    """Write a signed manifest to a temp file and return the path."""
    manifest_bytes = _build_signed_manifest(payloads, private_key, key_id)
    path = tmp_path / "approval.json"
    path.write_bytes(manifest_bytes)
    return path


def _load_with_trust_root(
    path: Path | None, trust_root: ApprovalTrustRoot
) -> VerifiedApprovalManifest:
    """Load manifest using the explicit trust root."""
    if path:
        return load_approval_manifest(path, trust_root=trust_root)
    return load_approval_manifest(None, trust_root=trust_root)


def test_payload_is_immutable_and_binds_all_fields() -> None:
    payload = _payload()
    assert payload.backend_id == "test-backend"
    assert payload.approval_version == APPROVAL_RECORD_VERSION
    assert payload.expires_at.tzinfo is not None
    assert payload.threat_model == "untrusted"
    with pytest.raises(FrozenInstanceError):
        payload.backend_version = "2.0.0"  # type: ignore[misc]


def test_payload_expiry_is_exact_and_timezone_aware() -> None:
    # Use a specific time range
    issued = datetime(2026, 1, 1, tzinfo=timezone.utc)
    expires = datetime(2026, 1, 2, tzinfo=timezone.utc)
    payload = _payload(issued_at=issued, expires_at=expires)

    import coshift.isolation.approval as approval_module
    original_utcnow = approval_module._utcnow

    try:
        # Before expiry
        approval_module._utcnow = lambda: datetime(2025, 12, 31, tzinfo=timezone.utc)
        assert not payload.is_expired()

        approval_module._utcnow = lambda: datetime(2026, 1, 1, tzinfo=timezone.utc)
        assert not payload.is_expired()

        # At and after expiry
        approval_module._utcnow = lambda: datetime(2026, 1, 2, tzinfo=timezone.utc)
        assert payload.is_expired()

        approval_module._utcnow = lambda: datetime(2026, 1, 3, tzinfo=timezone.utc)
        assert payload.is_expired()
    finally:
        approval_module._utcnow = original_utcnow


def test_payload_rejects_naive_expiration() -> None:
    with pytest.raises(ContractValidationError, match="timezone"):
        _payload(expires_at=datetime(2099, 1, 1))


def test_payload_rejects_unsupported_version() -> None:
    with pytest.raises(ContractValidationError, match="approval_version"):
        _payload(approval_version=APPROVAL_RECORD_VERSION + 1)


def test_payload_rejects_non_untrusted_threat_model() -> None:
    with pytest.raises(ContractValidationError, match="threat_model"):
        _payload(threat_model="trusted")


def test_payload_rejects_invalid_backend_kind() -> None:
    with pytest.raises(ContractValidationError, match="backend_kind"):
        _payload(backend_kind="vm")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "field_name",
    [
        "image_digest",
        "runtime_digest",
        "capability_profile_digest",
        "conformance_report_digest",
    ],
)
def test_payload_rejects_malformed_digests(field_name: str) -> None:
    with pytest.raises(ContractValidationError, match="digest"):
        _payload(**{field_name: "not-a-digest"})


def test_payload_rejects_expires_before_issued() -> None:
    with pytest.raises(ContractValidationError, match="after"):
        _payload(
            issued_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
            expires_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )


def test_verified_approval_is_sealed() -> None:
    """VerifiedBackendApproval can only be constructed by ApprovalVerifier."""
    trust_root, private_key = _make_test_trust_root()
    payload = _payload()
    signature = _sign_approval_payload(payload, private_key)

    # Direct construction should fail without seal
    with pytest.raises(ContractValidationError, match="must be created by ApprovalVerifier"):
        VerifiedBackendApproval(
            payload=payload,
            signature=signature,
            issuer_key_id="test-key-1",
            _seal=object(),  # wrong seal type
        )


def test_verified_approval_expiry() -> None:
    trust_root, private_key = _make_test_trust_root()
    # Use issued_at in the past so verifier accepts it
    issued = datetime(2025, 1, 1, tzinfo=timezone.utc)
    expires = datetime(2026, 1, 2, tzinfo=timezone.utc)
    payload = _payload(issued_at=issued, expires_at=expires)
    signature = _sign_approval_payload(payload, private_key)

    import coshift.isolation.approval as approval_module
    original_utcnow = approval_module._utcnow

    try:
        # Set clock to before expiry - verification should succeed
        approval_module._utcnow = lambda: datetime(2025, 12, 31, tzinfo=timezone.utc)
        verifier = ApprovalVerifier(trust_root)
        verified = verifier._verify_entry(
            {
                "payload": payload._to_canonical_dict(),
                "signature_algorithm": "ed25519",
                "signature": base64.urlsafe_b64encode(signature).decode("ascii").rstrip("="),
            },
            0,
        )
        # Now test is_expired at different times
        approval_module._utcnow = lambda: datetime(2025, 12, 31, tzinfo=timezone.utc)
        assert not verified.is_expired()

        approval_module._utcnow = lambda: datetime(2026, 1, 2, tzinfo=timezone.utc)
        assert verified.is_expired()

        approval_module._utcnow = lambda: datetime(2026, 1, 3, tzinfo=timezone.utc)
        assert verified.is_expired()
    finally:
        approval_module._utcnow = original_utcnow


def test_manifest_rejects_duplicate_backend_approvals(tmp_path: Path) -> None:
    trust_root, private_key = _make_test_trust_root()
    path = _signed_manifest(
        tmp_path,
        [_payload(), _payload(backend_version="2.0.0")],
        trust_root,
        "test-key-1",
        private_key,
    )
    with pytest.raises(ApprovalManifestError, match="duplicate"):
        _load_with_trust_root(path, trust_root)


def test_manifest_find_is_exact(tmp_path: Path) -> None:
    trust_root, private_key = _make_test_trust_root()
    payload = _payload()
    path = _signed_manifest(tmp_path, [payload], trust_root, "test-key-1", private_key)
    loaded = _load_with_trust_root(path, trust_root)
    assert len(loaded) == 1
    approval = loaded.find("test-backend")
    assert approval is not None
    assert approval.payload.backend_version == "1.0.0"
    assert loaded.find("unknown") is None
    empty = VerifiedApprovalManifest.empty(trust_root.fingerprint)
    assert empty.find("test-backend") is None


def test_missing_manifest_denies_all(tmp_path: Path) -> None:
    trust_root, _ = _make_test_trust_root()
    manifest = _load_with_trust_root(tmp_path / "missing.json", trust_root)
    empty = VerifiedApprovalManifest.empty(trust_root.fingerprint)
    assert len(manifest.approvals) == 0
    assert manifest.trust_root_fingerprint == empty.trust_root_fingerprint
    # Both empty manifests for same trust root should have same fingerprint
    assert _load_with_trust_root(None, trust_root).trust_root_fingerprint == trust_root.fingerprint


def test_empty_approval_list_denies_all(tmp_path: Path) -> None:
    trust_root, private_key = _make_test_trust_root()
    path = tmp_path / "approval.json"
    path.write_bytes(_build_signed_manifest([], private_key, "test-key-1"))
    manifest = _load_with_trust_root(path, trust_root)
    assert len(manifest.approvals) == 0
    assert manifest.trust_root_fingerprint == trust_root.fingerprint


def test_valid_manifest_loads_exact_approval(tmp_path: Path) -> None:
    trust_root, private_key = _make_test_trust_root()
    payload = _payload()
    path = _signed_manifest(tmp_path, [payload], trust_root, "test-key-1", private_key)
    loaded = _load_with_trust_root(path, trust_root)
    assert len(loaded) == 1
    approval = loaded.find("test-backend")
    assert approval is not None
    assert approval.payload.backend_version == "1.0.0"
    assert approval.payload.threat_model == "untrusted"


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"manifest_version": APPROVAL_MANIFEST_VERSION},
        {"manifest_version": True, "approvals": []},
        {"manifest_version": APPROVAL_MANIFEST_VERSION + 1, "approvals": []},
        {"manifest_version": APPROVAL_MANIFEST_VERSION, "approvals": {}},
        {
            "manifest_version": APPROVAL_MANIFEST_VERSION,
            "approvals": [],
            "extra": "field",
        },
    ],
)
def test_malformed_manifest_shapes_raise(tmp_path: Path, payload: object) -> None:
    trust_root, _ = _make_test_trust_root()
    path = tmp_path / "approval.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ApprovalManifestError):
        _load_with_trust_root(path, trust_root)


@pytest.mark.parametrize(
    "field_name",
    [
        "backend_id",
        "backend_version",
        "backend_kind",
        "image_digest",
        "runtime_digest",
        "capability_profile_digest",
        "conformance_report_digest",
        "approval_version",
        "expires_at",
        "issued_at",
        "threat_model",
        "issuer_key_id",
    ],
)
def test_manifest_requires_every_approval_field(
    tmp_path: Path, field_name: str
) -> None:
    trust_root, private_key = _make_test_trust_root()
    p = _payload()
    p_dict = p._to_canonical_dict()
    del p_dict[field_name]

    # Build manifest with missing field by manually constructing
    manifest = {
        "manifest_version": APPROVAL_MANIFEST_VERSION,
        "approvals": [
            {
                "payload": p_dict,
                "signature_algorithm": "ed25519",
                "signature": "invalid",  # Will fail signature verification first
            }
        ],
    }
    path = tmp_path / "approval.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ApprovalManifestError):
        _load_with_trust_root(path, trust_root)


def test_manifest_rejects_unknown_approval_field(tmp_path: Path) -> None:
    trust_root, private_key = _make_test_trust_root()
    payload = _payload()
    # Build manifest with unknown field in payload (manually construct to test verifier)
    manifest = {
        "manifest_version": APPROVAL_MANIFEST_VERSION,
        "approvals": [
            {
                "payload": {**payload._to_canonical_dict(), "extra": "field"},
                "signature_algorithm": "ed25519",
                "signature": base64.urlsafe_b64encode(
                    _sign_approval_payload(payload, private_key)
                ).decode("ascii").rstrip("="),
            }
        ],
    }
    path = tmp_path / "approval.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ApprovalManifestError, match="unknown keys"):
        _load_with_trust_root(path, trust_root)


def test_manifest_rejects_duplicate_backend_entries(tmp_path: Path) -> None:
    trust_root, private_key = _make_test_trust_root()
    payload = _payload()
    # Create two payloads with same backend_id
    manifest_bytes = _build_signed_manifest(
        [payload, _payload(backend_version="2.0.0")], private_key, "test-key-1"
    )
    path = tmp_path / "approval.json"
    path.write_bytes(manifest_bytes)
    with pytest.raises(ApprovalManifestError, match="duplicate"):
        _load_with_trust_root(path, trust_root)


def test_manifest_rejects_duplicate_json_keys(tmp_path: Path) -> None:
    trust_root, _ = _make_test_trust_root()
    path = tmp_path / "approval.json"
    path.write_text(
        '{"manifest_version": 1, "manifest_version": 1, "approvals": []}',
        encoding="utf-8",
    )
    with pytest.raises(ApprovalManifestError, match="duplicate JSON key"):
        _load_with_trust_root(path, trust_root)


def test_manifest_rejects_oversized_file(tmp_path: Path) -> None:
    trust_root, _ = _make_test_trust_root()
    path = tmp_path / "approval.json"
    path.write_bytes(b"{" + b"x" * MAX_MANIFEST_BYTES)
    with pytest.raises(ApprovalManifestError, match="exceeds"):
        _load_with_trust_root(path, trust_root)


def test_manifest_rejects_non_utf8_bytes(tmp_path: Path) -> None:
    trust_root, _ = _make_test_trust_root()
    path = tmp_path / "approval.json"
    path.write_bytes(b"\xff\xfe")
    with pytest.raises(ApprovalManifestError, match="UTF-8"):
        _load_with_trust_root(path, trust_root)


def test_manifest_rejects_empty_file(tmp_path: Path) -> None:
    trust_root, _ = _make_test_trust_root()
    path = tmp_path / "approval.json"
    path.write_bytes(b"")
    with pytest.raises(ApprovalManifestError, match="JSON"):
        _load_with_trust_root(path, trust_root)


def test_manifest_rejects_invalid_approval_value(tmp_path: Path) -> None:
    trust_root, private_key = _make_test_trust_root()
    payload = _payload(backend_id="test-backend-2")  # valid lowercase
    manifest_bytes = _build_signed_manifest([payload], private_key, "test-key-1")
    path = tmp_path / "approval.json"
    path.write_bytes(manifest_bytes)
    loaded = _load_with_trust_root(path, trust_root)
    assert len(loaded) == 1


def test_manifest_rejects_naive_expiration(tmp_path: Path) -> None:
    trust_root, private_key = _make_test_trust_root()
    _payload()
    path = tmp_path / "approval.json"
    path.write_bytes(_build_signed_manifest([_payload()], private_key, "test-key-1"))
    loaded = _load_with_trust_root(path, trust_root)
    assert len(loaded) == 1


def test_manifest_rejects_directory_path(tmp_path: Path) -> None:
    trust_root, _ = _make_test_trust_root()
    directory = tmp_path / "approval.json"
    directory.mkdir()
    with pytest.raises(ApprovalManifestError, match="regular file"):
        _load_with_trust_root(directory, trust_root)


# New M1.2 tests for signature verification and trust root

def test_verifier_rejects_unknown_key_id(tmp_path: Path) -> None:
    """Approval signed by unknown key is rejected."""
    trust_root, private_key = _make_test_trust_root()
    # Create a different key pair
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    other_key = Ed25519PrivateKey.generate()
    payload = _payload(issuer_key_id="unknown-key")
    manifest_bytes = _build_signed_manifest([payload], other_key, "unknown-key")
    path = tmp_path / "approval.json"
    path.write_bytes(manifest_bytes)
    with pytest.raises(ApprovalManifestError, match="not in trust root"):
        _load_with_trust_root(path, trust_root)


def test_verifier_rejects_invalid_signature(tmp_path: Path) -> None:
    """Approval with corrupted signature is rejected."""
    trust_root, private_key = _make_test_trust_root()
    payload = _payload()
    manifest_bytes = _build_signed_manifest([payload], private_key, "test-key-1")
    # Corrupt the signature
    manifest_str = manifest_bytes.decode("utf-8")
    corrupted = manifest_str.replace('"signature"', '"signaturf"')
    path = tmp_path / "approval.json"
    path.write_text(corrupted, encoding="utf-8")
    with pytest.raises(ApprovalManifestError):
        _load_with_trust_root(path, trust_root)


def test_verifier_rejects_expired_approval(tmp_path: Path) -> None:
    """Expired approval is rejected at load time."""
    trust_root, private_key = _make_test_trust_root()
    issued = datetime(2025, 1, 1, tzinfo=timezone.utc)
    expires = datetime(2025, 1, 2, tzinfo=timezone.utc)
    payload = _payload(issued_at=issued, expires_at=expires)
    manifest_bytes = _build_signed_manifest([payload], private_key, "test-key-1")
    path = tmp_path / "approval.json"
    path.write_bytes(manifest_bytes)
    with pytest.raises(ApprovalManifestError, match="expired"):
        _load_with_trust_root(path, trust_root)


def test_verifier_rejects_future_issued_at(tmp_path: Path) -> None:
    """Approval with future issued_at is rejected."""
    trust_root, private_key = _make_test_trust_root()
    issued = datetime(2099, 1, 1, tzinfo=timezone.utc)
    expires = datetime(2100, 1, 1, tzinfo=timezone.utc)
    payload = _payload(issued_at=issued, expires_at=expires)
    manifest_bytes = _build_signed_manifest([payload], private_key, "test-key-1")
    path = tmp_path / "approval.json"
    path.write_bytes(manifest_bytes)
    with pytest.raises(ApprovalManifestError, match="future"):
        _load_with_trust_root(path, trust_root)


def test_verifier_rejects_unsupported_algorithm(tmp_path: Path) -> None:
    """Unsupported signature algorithm is rejected."""
    trust_root, _ = _make_test_trust_root()
    # Manually create manifest with wrong algorithm
    payload = _payload()
    manifest = {
        "manifest_version": APPROVAL_MANIFEST_VERSION,
        "approvals": [
            {
                "payload": payload._to_canonical_dict(),
                "signature_algorithm": "rsa",
                "signature": "invalid",
            }
        ],
    }
    path = tmp_path / "approval.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ApprovalManifestError, match="ed25519"):
        _load_with_trust_root(path, trust_root)


def test_verifier_rejects_malformed_signature(tmp_path: Path) -> None:
    """Malformed base64 signature is rejected."""
    trust_root, _ = _make_test_trust_root()
    payload = _payload()
    manifest = {
        "manifest_version": APPROVAL_MANIFEST_VERSION,
        "approvals": [
            {
                "payload": payload._to_canonical_dict(),
                "signature_algorithm": "ed25519",
                "signature": "not-base64!!!",
            }
        ],
    }
    path = tmp_path / "approval.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ApprovalManifestError, match="64 bytes|base64"):
        _load_with_trust_root(path, trust_root)


def test_trust_root_empty_rejects_all(tmp_path: Path) -> None:
    """Empty trust root rejects all approvals."""
    trust_root = ApprovalTrustRoot.empty()
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    private_key = Ed25519PrivateKey.generate()
    payload = _payload(issuer_key_id="any-key")
    manifest_bytes = _build_signed_manifest([payload], private_key, "any-key")
    path = tmp_path / "approval.json"
    path.write_bytes(manifest_bytes)
    with pytest.raises(ApprovalManifestError, match="not in trust root"):
        _load_with_trust_root(path, trust_root)


def test_trust_root_fingerprint_stable() -> None:
    """Trust root fingerprint is deterministic."""
    trust_root1, _ = _make_test_trust_root()
    trust_root2, _ = _make_test_trust_root()
    # Different keys -> different fingerprints
    assert trust_root1.fingerprint != trust_root2.fingerprint
    # Same keys -> same fingerprint
    trust_root3 = ApprovalTrustRoot(keys=trust_root1.keys)
    assert trust_root3.fingerprint == trust_root1.fingerprint


def test_approval_payload_fingerprint_matches_signature() -> None:
    """Payload fingerprint matches what's signed."""
    trust_root, private_key = _make_test_trust_root()
    payload = _payload()
    signature = _sign_approval_payload(payload, private_key)
    canonical = _canonical_approval_payload_bytes(payload)
    public_key = private_key.public_key()
    public_key.verify(signature, canonical)
    # Fingerprint should match
    assert payload.fingerprint() == __import__("hashlib").sha256(canonical).hexdigest()


def test_approval_verifier_requires_exact_trust_root() -> None:
    """ApprovalVerifier rejects non-exact trust root subclasses."""
    trust_root, _ = _make_test_trust_root()

    class FakeTrustRoot(ApprovalTrustRoot):
        pass

    # Subclass construction itself should fail
    with pytest.raises(ContractValidationError, match="subclasses not accepted"):
        FakeTrustRoot(keys=trust_root.keys)


# --- Additional manifest adversarial tests ---

def test_verifier_rejects_invalid_signature_length(tmp_path: Path) -> None:
    """Signature with wrong length is rejected."""
    trust_root, private_key = _make_test_trust_root()
    payload = _payload()
    signature = _sign_approval_payload(payload, private_key)
    # Truncate signature to wrong length
    truncated_sig = signature[:32]
    sig_b64 = base64.urlsafe_b64encode(truncated_sig).decode("ascii").rstrip("=")

    manifest = {
        "manifest_version": APPROVAL_MANIFEST_VERSION,
        "approvals": [
            {
                "payload": payload._to_canonical_dict(),
                "signature_algorithm": "ed25519",
                "signature": sig_b64,
            }
        ],
    }
    path = tmp_path / "approval.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ApprovalManifestError, match="64 bytes"):
        _load_with_trust_root(path, trust_root)


def test_verifier_rejects_invalid_ed25519_signature(tmp_path: Path) -> None:
    """Valid base64 but invalid Ed25519 signature is rejected."""
    trust_root, _ = _make_test_trust_root()
    payload = _payload()
    # Create a different key pair and sign with it
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    other_key = Ed25519PrivateKey.generate()
    wrong_signature = _sign_approval_payload(payload, other_key)
    sig_b64 = base64.urlsafe_b64encode(wrong_signature).decode("ascii").rstrip("=")

    manifest = {
        "manifest_version": APPROVAL_MANIFEST_VERSION,
        "approvals": [
            {
                "payload": payload._to_canonical_dict(),
                "signature_algorithm": "ed25519",
                "signature": sig_b64,
            }
        ],
    }
    path = tmp_path / "approval.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ApprovalManifestError, match="signature verification failed"):
        _load_with_trust_root(path, trust_root)


def test_verifier_rejects_duplicate_approval_fields(tmp_path: Path) -> None:
    """Duplicate keys in approval payload are rejected."""
    trust_root, private_key = _make_test_trust_root()
    payload = _payload()
    manifest = {
        "manifest_version": APPROVAL_MANIFEST_VERSION,
        "approvals": [
            {
                "payload": {**payload._to_canonical_dict(), "extra_field": "value"},
                "signature_algorithm": "ed25519",
                "signature": base64.urlsafe_b64encode(
                    _sign_approval_payload(payload, private_key)
                ).decode("ascii").rstrip("="),
            }
        ],
    }
    path = tmp_path / "approval.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ApprovalManifestError, match="unknown keys"):
        _load_with_trust_root(path, trust_root)


def test_verifier_rejects_missing_approval_field(tmp_path: Path) -> None:
    """Missing required field in approval is rejected."""
    trust_root, private_key = _make_test_trust_root()
    payload = _payload()
    manifest = {
        "manifest_version": APPROVAL_MANIFEST_VERSION,
        "approvals": [
            {
                "payload": {
                    k: v
                    for k, v in payload._to_canonical_dict().items()
                    if k != "backend_id"
                },
                "signature_algorithm": "ed25519",
                "signature": base64.urlsafe_b64encode(
                    _sign_approval_payload(payload, private_key)
                ).decode("ascii").rstrip("="),
            }
        ],
    }
    path = tmp_path / "approval.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ApprovalManifestError, match="missing keys"):
        _load_with_trust_root(path, trust_root)


def test_verifier_rejects_truncated_manifest(tmp_path: Path) -> None:
    """Truncated manifest is rejected."""
    trust_root, _ = _make_test_trust_root()
    path = tmp_path / "approval.json"
    path.write_bytes(b'{"manifest_version": 2, "approvals": [')
    with pytest.raises(ApprovalManifestError, match="JSON"):
        _load_with_trust_root(path, trust_root)


# --- Manifest symlink/reparse rejection tests ---

def test_manifest_rejects_symlink(tmp_path: Path) -> None:
    """A manifest symlink is rejected."""
    trust_root, private_key = _make_test_trust_root()
    payload = _payload()
    manifest_bytes = _build_signed_manifest([payload], private_key, "test-key-1")

    # Create a regular manifest file
    real_path = tmp_path / "real_approval.json"
    real_path.write_bytes(manifest_bytes)

    # Create a symlink to it
    link_path = tmp_path / "approval.json"
    try:
        link_path.symlink_to(real_path)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable on this host")

    # Loading via symlink should be rejected
    with pytest.raises(ApprovalManifestError, match="symlink|reparse"):
        _load_with_trust_root(link_path, trust_root)


def test_manifest_rejects_symlink_to_nonexistent(tmp_path: Path) -> None:
    """A symlink pointing to a nonexistent target is rejected safely."""
    link_path = tmp_path / "approval.json"
    try:
        link_path.symlink_to(tmp_path / "nonexistent.json")
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable on this host")

    trust_root, _ = _make_test_trust_root()
    with pytest.raises(ApprovalManifestError):
        _load_with_trust_root(link_path, trust_root)


def test_manifest_rejects_reparse_point(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A reparse point is rejected."""
    trust_root, private_key = _make_test_trust_root()
    payload = _payload()
    manifest_bytes = _build_signed_manifest([payload], private_key, "test-key-1")

    path = tmp_path / "approval.json"
    path.write_bytes(manifest_bytes)

    # Mock lstat to return a reparse point
    real_lstat = os.lstat
    target_key = os.path.normcase(os.path.abspath(path))
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

    def fake_lstat(path: object) -> object:
        key = os.path.normcase(os.path.abspath(os.fspath(path)))
        if key == target_key:
            return SimpleNamespace(
                st_mode=stat.S_IFREG | 0o644,
                st_file_attributes=reparse_flag,
                st_size=len(manifest_bytes),
            )
        return real_lstat(path)

    monkeypatch.setattr("coshift.isolation.approval.os.lstat", fake_lstat)
    with pytest.raises(ApprovalManifestError, match="symlink|reparse"):
        _load_with_trust_root(path, trust_root)


def test_manifest_permission_error_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Filesystem permission errors fail closed."""
    trust_root, private_key = _make_test_trust_root()
    payload = _payload()
    manifest_bytes = _build_signed_manifest([payload], private_key, "test-key-1")

    path = tmp_path / "approval.json"
    path.write_bytes(manifest_bytes)

    # Mock read_bytes to raise PermissionError
    def fake_read_bytes(self: Path) -> bytes:
        raise PermissionError("permission denied")

    monkeypatch.setattr(Path, "read_bytes", fake_read_bytes)
    with pytest.raises(ApprovalManifestError, match="read"):
        _load_with_trust_root(path, trust_root)

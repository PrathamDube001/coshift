"""Adversarial tests for the M1.2 deny-by-default gate and null backend."""

from __future__ import annotations

import hashlib
import os
import tempfile
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from coshift.isolation.approval import (
    APPROVAL_RECORD_VERSION,
    ApprovalPayload,
    VerifiedApprovalManifest,
    _build_signed_manifest,
    _make_test_trust_root,
    load_approval_manifest,
)
from coshift.isolation.contracts import (
    BackendCapabilities,
    BackendKind,
    SandboxConfig,
    TrustedBackend,
    TrustedBackendRegistry,
)
from coshift.isolation.errors import ContractValidationError, IsolationUnavailableError
from coshift.isolation.gate import (
    DynamicVerificationGate,
    DynamicVerificationRequest,
    GateStatus,
)
from coshift.isolation.null import NullIsolationBackend

_NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
_IMAGE = hashlib.sha256(b"image").hexdigest()
_RUNTIME = hashlib.sha256(b"runtime").hexdigest()
_CAPABILITIES = hashlib.sha256(b"capabilities").hexdigest()


def _digest(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _config(**overrides: object) -> SandboxConfig:
    base = SandboxConfig(
        backend_id="fake-backend",
        backend_version="1.0.0",
        image_digest=_IMAGE,
        runtime_digest=_RUNTIME,
        argv=("python", "main.py"),
        run_id="run-1",
    )
    return replace(base, **overrides)


def _payload(**overrides: object) -> ApprovalPayload:
    base = ApprovalPayload(
        approval_version=APPROVAL_RECORD_VERSION,
        issuer_key_id="test-key-1",
        backend_id="fake-backend",
        backend_version="1.0.0",
        backend_kind=BackendKind.VM,
        image_digest=_IMAGE,
        runtime_digest=_RUNTIME,
        capability_profile_digest=_CAPABILITIES,
        conformance_report_digest=_digest("conformance"),
        threat_model="untrusted",
        issued_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        expires_at=datetime(2099, 1, 1, tzinfo=timezone.utc),
    )
    return ApprovalPayload(
        approval_version=overrides.get("approval_version", base.approval_version),
        issuer_key_id=overrides.get("issuer_key_id", base.issuer_key_id),
        backend_id=overrides.get("backend_id", base.backend_id),
        backend_version=overrides.get("backend_version", base.backend_version),
        backend_kind=overrides.get("backend_kind", base.backend_kind),
        image_digest=overrides.get("image_digest", base.image_digest),
        runtime_digest=overrides.get("runtime_digest", base.runtime_digest),
        capability_profile_digest=overrides.get(
            "capability_profile_digest", base.capability_profile_digest
        ),
        conformance_report_digest=overrides.get(
            "conformance_report_digest", base.conformance_report_digest
        ),
        threat_model=overrides.get("threat_model", base.threat_model),
        issued_at=overrides.get("issued_at", base.issued_at),
        expires_at=overrides.get("expires_at", base.expires_at),
    )


def _capabilities(**overrides: object) -> BackendCapabilities:
    base = BackendCapabilities(
        backend_id="fake-backend",
        backend_version="1.0.0",
        kind=BackendKind.VM,
        available=True,
        filesystem_isolation=True,
        network_isolation=True,
        process_isolation=True,
        resource_limits=True,
        kernel_isolation=True,
        supports_attestation=True,
        attestation_digest=_digest("attestation"),
        probe_report_digest=_digest("probe"),
        capability_profile_digest=_CAPABILITIES,
    )
    return replace(base, **overrides)


class FakeBackend:
    """Test-only backend; it exists exclusively under tests/."""

    backend_id = "fake-backend"
    backend_version = "1.0.0"

    def __init__(self, capabilities: object | None = None) -> None:
        self._capabilities = capabilities if capabilities is not None else _capabilities()
        self.probe_calls = 0
        self.prepare_calls = 0

    def probe(self) -> BackendCapabilities:
        self.probe_calls += 1
        return self._capabilities  # type: ignore[return-value]

    def prepare(self, config: SandboxConfig) -> object:
        del config
        self.prepare_calls += 1
        raise AssertionError("M1.2 gate must never prepare a sandbox")


def _trusted(backend: FakeBackend) -> TrustedBackend:
    return TrustedBackend(
        backend_id=backend.backend_id,
        backend_version=backend.backend_version,
        kind=BackendKind.VM,
        capability_profile_digest=_CAPABILITIES,
        image_digest=_IMAGE,
        runtime_digest=_RUNTIME,
        conformance_report_digest=_digest("conformance"),
        backend=backend,
    )


def _registry(backend: FakeBackend) -> TrustedBackendRegistry:
    return TrustedBackendRegistry((_trusted(backend),))


class _GateFixture:
    """Fixture providing a pre-configured gate with valid approval."""

    def __init__(self) -> None:
        self.trust_root, self.private_key = _make_test_trust_root()
        self.backend = FakeBackend()
        self.approvals = self._make_approvals()

    def _make_approvals(
        self, payloads: list[ApprovalPayload] | None = None
    ) -> VerifiedApprovalManifest:
        if payloads is None:
            payloads = [_payload()]
        manifest_bytes = _build_signed_manifest(payloads, self.private_key, "test-key-1")
        with tempfile.NamedTemporaryFile(mode='wb', suffix='.json', delete=False) as f:
            f.write(manifest_bytes)
            temp_path = f.name
        try:
            approvals = load_approval_manifest(temp_path, trust_root=self.trust_root)
        finally:
            os.unlink(temp_path)
        return approvals

    def gate(self, **overrides: object) -> DynamicVerificationGate:
        return DynamicVerificationGate(
            registry=overrides.get("registry", _registry(self.backend)),
            trust_root=overrides.get("trust_root", self.trust_root),
            approvals=overrides.get("approvals", self.approvals),
            dynamic_enabled=overrides.get("dynamic_enabled", True),
        )


@pytest.fixture
def gate_fixture() -> _GateFixture:
    return _GateFixture()


def _request(
    *,
    config: SandboxConfig | None = None,
    requested: bool = True,
) -> DynamicVerificationRequest:
    selected_config = config if config is not None else _config()
    return DynamicVerificationRequest(
        requested=requested,
        backend_id=selected_config.backend_id,
        config=selected_config,
    )


def test_gate_allows_approval_no_prepare(gate_fixture: _GateFixture) -> None:
    gate = gate_fixture.gate()
    decision = gate.evaluate(_request())
    assert decision.allowed is True
    assert decision.status is GateStatus.ALLOWED
    assert decision.backend_id == "fake-backend"
    assert decision.binding is not None
    assert gate_fixture.backend.probe_calls == 1  # probe called at construction for snapshot
    assert gate_fixture.backend.prepare_calls == 0


def test_default_gate_denies_every_request() -> None:
    gate = DynamicVerificationGate()
    decision = gate.evaluate(_request())
    assert decision.allowed is False
    assert decision.status is GateStatus.DYNAMIC_DISABLED
    assert decision.binding is None


def test_dynamic_must_be_explicitly_requested(gate_fixture: _GateFixture) -> None:
    gate = gate_fixture.gate()
    decision = gate.evaluate(_request(requested=False))
    assert decision.status is GateStatus.NOT_REQUESTED
    assert decision.binding is None


def test_dynamic_must_be_enabled_by_trusted_configuration(gate_fixture: _GateFixture) -> None:
    gate = gate_fixture.gate(dynamic_enabled=False)
    decision = gate.evaluate(_request())
    assert decision.status is GateStatus.DYNAMIC_DISABLED
    assert decision.binding is None


def test_unknown_backend_is_denied(gate_fixture: _GateFixture) -> None:
    gate = DynamicVerificationGate(
        registry=TrustedBackendRegistry.empty(),
        trust_root=gate_fixture.trust_root,
        approvals=gate_fixture.approvals,
        dynamic_enabled=True,
    )
    decision = gate.evaluate(_request())
    assert decision.status is GateStatus.UNKNOWN_BACKEND
    assert decision.binding is None


def test_backend_self_approval_rejected(gate_fixture: _GateFixture) -> None:
    backend = gate_fixture.backend
    backend.approved = True  # type: ignore[attr-defined]
    empty_approvals = VerifiedApprovalManifest.empty(gate_fixture.trust_root.fingerprint)
    gate = DynamicVerificationGate(
        registry=_registry(backend),
        trust_root=gate_fixture.trust_root,
        approvals=empty_approvals,
        dynamic_enabled=True,
    )
    decision = gate.evaluate(_request())
    assert decision.status is GateStatus.NOT_APPROVED
    assert decision.binding is None
    assert backend.prepare_calls == 0


def test_unavailable_backend_is_denied(gate_fixture: _GateFixture) -> None:
    """Unavailable backend is denied - probe returns unavailable at construction."""
    unavailable = _capabilities(
        kind=BackendKind.VM,  # Must match trusted backend kind
        available=False,
        unavailable_reason="no isolation available",
        filesystem_isolation=True,
        network_isolation=True,
        process_isolation=True,
        resource_limits=True,
        kernel_isolation=True,
        supports_attestation=False,
        attestation_digest="",
        probe_report_digest="",
        capability_profile_digest=_CAPABILITIES,
    )
    backend = FakeBackend(unavailable)
    gate = gate_fixture.gate(registry=_registry(backend))
    decision = gate.evaluate(_request())
    assert decision.status is GateStatus.BACKEND_UNAVAILABLE
    assert decision.binding is None
    assert backend.prepare_calls == 0


def test_probe_failure_fails_closed(gate_fixture: _GateFixture) -> None:
    """Probe failure at construction results in unavailable snapshot."""
    backend = gate_fixture.backend
    backend.probe = lambda: (_ for _ in ()).throw(RuntimeError("probe failed"))  # type: ignore[method-assign]
    gate = gate_fixture.gate(registry=_registry(backend))
    decision = gate.evaluate(_request())
    assert decision.status is GateStatus.BACKEND_UNAVAILABLE
    assert decision.binding is None
    assert backend.prepare_calls == 0


def test_probe_returning_invalid_capabilities_fails_closed(gate_fixture: _GateFixture) -> None:
    """Probe returning wrong type fails at construction."""
    backend = FakeBackend()
    backend.probe = lambda: "not a BackendCapabilities"  # type: ignore[method-assign]
    with pytest.raises(
        ContractValidationError, match="BackendCapabilities must be an exact BackendCapabilities"
    ):
        gate_fixture.gate(registry=_registry(backend))


def test_expired_approval_is_denied(gate_fixture: _GateFixture) -> None:
    """Expired approval is denied at evaluation time (using monkeypatched clock)."""
    import coshift.isolation.approval as approval_module
    # Create a valid approval that expires in the future (2027)
    payload = _payload(
        issued_at=datetime(2025, 1, 1, tzinfo=timezone.utc),
        expires_at=datetime(2027, 1, 1, tzinfo=timezone.utc),
    )
    approvals = gate_fixture._make_approvals([payload])
    backend = gate_fixture.backend
    gate = DynamicVerificationGate(
        registry=_registry(backend),
        trust_root=gate_fixture.trust_root,
        approvals=approvals,
        dynamic_enabled=True,
    )
    # Before expiry - should allow (current time is 2026)
    decision = gate.evaluate(_request())
    assert decision.status is GateStatus.ALLOWED
    # After expiry - monkeypatch clock to 2028
    original_utcnow = approval_module._utcnow
    try:
        approval_module._utcnow = lambda: datetime(2028, 1, 1, tzinfo=timezone.utc)
        decision = gate.evaluate(_request())
        assert decision.status is GateStatus.APPROVAL_EXPIRED
        assert decision.binding is None
    finally:
        approval_module._utcnow = original_utcnow


def test_fingerprint_mismatch_is_denied(gate_fixture: _GateFixture) -> None:
    for approval_override in [
        {"backend_version": "2.0.0"},
        {"backend_kind": BackendKind.CONTAINER},
        {"image_digest": hashlib.sha256(b"other-image").hexdigest()},
        {"runtime_digest": hashlib.sha256(b"other-runtime").hexdigest()},
        {"capability_profile_digest": hashlib.sha256(b"other-cap").hexdigest()},
    ]:
        payload = _payload(**approval_override)
        approvals = gate_fixture._make_approvals([payload])
        backend = gate_fixture.backend
        gate = DynamicVerificationGate(
            registry=_registry(backend),
            trust_root=gate_fixture.trust_root,
            approvals=approvals,
            dynamic_enabled=True,
        )
        decision = gate.evaluate(_request())
        assert decision.status is GateStatus.FINGERPRINT_MISMATCH
        assert decision.binding is None


def test_config_version_mismatch_is_denied(gate_fixture: _GateFixture) -> None:
    gate = gate_fixture.gate()
    decision = gate.evaluate(_request(config=_config(backend_version="2.0.0")))
    assert decision.status is GateStatus.FINGERPRINT_MISMATCH
    assert decision.binding is None


def test_probe_fingerprint_mismatch_is_denied(gate_fixture: _GateFixture) -> None:
    """Probe capability profile mismatch is detected at construction."""
    # Create backend with mismatched probe - should fail at construction
    backend = FakeBackend(
        _capabilities(
            capability_profile_digest=hashlib.sha256(b"other-cap").hexdigest()
        )
    )
    with pytest.raises(ContractValidationError, match="probe capability profile digest mismatch"):
        gate_fixture.gate(registry=_registry(backend))


def test_gate_requires_read_only_root(gate_fixture: _GateFixture) -> None:
    gate = gate_fixture.gate()
    decision = gate.evaluate(_request(config=_config(read_only_root=False)))
    assert decision.status is GateStatus.INVALID_CONFIG
    assert decision.binding is None
    # Probe is called at construction for snapshotting
    assert gate_fixture.backend.probe_calls == 1


def test_request_has_no_caller_approval_override() -> None:
    with pytest.raises(TypeError):
        DynamicVerificationRequest(
            requested=True,
            backend_id="fake-backend",
            config=_config(),
            approved=True,  # type: ignore[call-arg]
        )


def test_request_is_immutable() -> None:
    from dataclasses import FrozenInstanceError
    request = _request()
    with pytest.raises(FrozenInstanceError):
        request.requested = False  # type: ignore[misc]


def test_request_rejects_backend_mismatch() -> None:
    with pytest.raises(ContractValidationError, match="backend_id"):
        DynamicVerificationRequest(
            requested=True,
            backend_id="other-backend",
            config=_config(),
        )


def test_registry_rejects_duplicate_backends(gate_fixture: _GateFixture) -> None:
    backend = gate_fixture.backend
    trusted = _trusted(backend)
    with pytest.raises(ContractValidationError, match="duplicate"):
        TrustedBackendRegistry((trusted, trusted))


def test_null_backend_reports_unavailable_and_never_prepares() -> None:
    backend = NullIsolationBackend()
    capabilities = backend.probe()
    assert capabilities.available is False
    assert capabilities.unavailable_reason
    with pytest.raises(IsolationUnavailableError):
        backend.prepare(_config())


def test_gate_config_immutable_after_construction(gate_fixture: _GateFixture) -> None:
    """Gate configuration cannot be mutated after construction."""
    gate = gate_fixture.gate()
    with pytest.raises(AttributeError):
        gate._dynamic_enabled = True
    with pytest.raises(AttributeError):
        gate._registry_snapshot = ()
    with pytest.raises(AttributeError):
        gate._approvals_snapshot = ()


def test_gate_cannot_be_subclassed() -> None:
    """DynamicVerificationGate cannot be subclassed."""
    with pytest.raises(TypeError):
        class SubGate(DynamicVerificationGate):
            pass


def test_decision_binding_matches_request(gate_fixture: _GateFixture) -> None:
    """ALLOWED decision binding matches the request that produced it."""
    gate = gate_fixture.gate()
    request = _request()
    decision = gate.evaluate(request)
    assert decision.allowed
    assert decision.binding is not None
    assert decision.is_bound_to(request)
    # Different request should not match
    other_request = _request(config=_config(run_id="run-2"))
    assert not decision.is_bound_to(other_request)


def test_deny_decision_has_no_binding() -> None:
    """Deny decisions never have a binding."""
    gate = DynamicVerificationGate()
    decision = gate.evaluate(_request())
    assert not decision.allowed
    assert decision.binding is None


def test_gate_rejects_mismatched_trust_root(gate_fixture: _GateFixture) -> None:
    """Gate rejects approvals verified against a different trust root."""
    other_trust_root, _ = _make_test_trust_root()
    backend = gate_fixture.backend
    with pytest.raises(ContractValidationError, match="different trust root"):
        DynamicVerificationGate(
            registry=_registry(backend),
            trust_root=other_trust_root,
            approvals=gate_fixture.approvals,
            dynamic_enabled=True,
        )

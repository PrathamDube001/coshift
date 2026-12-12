"""Deny-by-default gate for future dynamic verification.

The gate is intentionally separate from CoShift's static policy. Static
verification remains the only application authority in M0/M1.2. This gate can
only produce an allow/deny decision; it never prepares, starts, or executes a
sandbox. In particular, it never calls ``IsolationBackend.prepare`` or
``SandboxLease.execute``.

Trusted configuration supplies the registry, trust root, and approval manifest.
A request cannot supply approval booleans, capabilities, or fingerprints that
override those configured values.

M1.2 hardening:
- Gate configuration is immutable after construction (no object.__setattr__).
- Registry, trust root, and approvals are snapshotted at construction.
- No backend object references are retained after snapshotting.
- Decisions are bound to canonical request/config/backend/approval fingerprints.
- No caller-controlled clock; trusted system clock only.
- Threat model is fixed to UNTRUSTED for analyzed source.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from enum import Enum

import coshift.isolation.approval as approval_module
from coshift.isolation.approval import (
    ApprovalTrustRoot,
    TrustedApprovalKey,
    VerifiedApprovalManifest,
    VerifiedBackendApproval,
)
from coshift.isolation.contracts import (
    BackendCapabilities,
    BackendKind,
    SandboxConfig,
    TrustedBackend,
    TrustedBackendRegistry,
    validate_backend_identifier,
)
from coshift.isolation.errors import ContractValidationError


# ---- Internal helpers ----
def _require_exact_type(
    value: object, expected: type[object], field_name: str
) -> None:
    if type(value) is not expected:
        raise ContractValidationError(
            f"{field_name} must be an exact {expected.__name__}; "
            "subclasses are not accepted at trust boundaries"
        )


# ---- Threat model (UNTRUSTED only for analyzed source) ----
class ThreatModel(Enum):
    """Threat model for which a backend is being requested.

    M1.2 has no caller-controlled path to TRUSTED. Signed approvals may
    only authorize untrusted analyzed source.
    """

    UNTRUSTED = "untrusted"
    TRUSTED = "trusted"


# ---- Gate status/decision ----
class GateStatus(Enum):
    """Outcome category for a gate decision."""

    ALLOWED = "allowed"
    NOT_REQUESTED = "not_requested"
    DYNAMIC_DISABLED = "dynamic_disabled"
    UNKNOWN_BACKEND = "unknown_backend"
    NOT_APPROVED = "not_approved"
    FINGERPRINT_MISMATCH = "fingerprint_mismatch"
    APPROVAL_EXPIRED = "approval_expired"
    THREAT_MODEL_NOT_PERMITTED = "threat_model_not_permitted"
    INVALID_CONFIG = "invalid_config"
    BACKEND_UNAVAILABLE = "backend_unavailable"
    INTERNAL_ERROR = "internal_error"


@dataclass(frozen=True, slots=True)
class DecisionBinding:
    """Cryptographic binding of a gate decision to its inputs.

    A decision is only valid for the exact request, config, backend snapshot,
    approval, and trust root that produced it. Any change to any input
    invalidates the binding.
    """

    decision_version: int = 1
    request_fingerprint: str = ""
    config_fingerprint: str = ""
    backend_fingerprint: str = ""
    approval_fingerprint: str = ""
    trust_root_fingerprint: str = ""
    threat_model: ThreatModel = ThreatModel.UNTRUSTED

    def __post_init__(self) -> None:
        _require_exact_type(self, DecisionBinding, "DecisionBinding")
        if not isinstance(self.request_fingerprint, str) or not self.request_fingerprint:
            raise ContractValidationError("request_fingerprint required")
        if not isinstance(self.config_fingerprint, str) or not self.config_fingerprint:
            raise ContractValidationError("config_fingerprint required")
        if not isinstance(self.backend_fingerprint, str) or not self.backend_fingerprint:
            raise ContractValidationError("backend_fingerprint required")
        if not isinstance(self.approval_fingerprint, str) or not self.approval_fingerprint:
            raise ContractValidationError("approval_fingerprint required")
        if not isinstance(self.trust_root_fingerprint, str) or not self.trust_root_fingerprint:
            raise ContractValidationError("trust_root_fingerprint required")
        if not isinstance(self.threat_model, ThreatModel):
            raise ContractValidationError("threat_model must be a ThreatModel")

    def matches_request(self, request: DynamicVerificationRequest) -> bool:
        """Check if this binding matches the given request."""
        return (
            self.request_fingerprint == request.fingerprint()
            and self.config_fingerprint == request.config.fingerprint()
            and self.threat_model is ThreatModel.UNTRUSTED
        )


@dataclass(frozen=True, slots=True)
class GateDecision:
    """Non-executing decision produced by the gate.

    The ``binding`` field is present only for ALLOWED decisions and binds
    the decision to the exact inputs that produced it. For deny decisions,
    ``binding`` is None and ``allowed`` is False.
    """

    allowed: bool
    status: GateStatus
    reason: str
    backend_id: str | None = None
    binding: DecisionBinding | None = None

    def __post_init__(self) -> None:
        _require_exact_type(self, GateDecision, "GateDecision")
        if not isinstance(self.allowed, bool):
            raise ContractValidationError("allowed must be a boolean")
        if not isinstance(self.status, GateStatus):
            raise ContractValidationError("status must be a GateStatus")
        if not isinstance(self.reason, str) or not self.reason:
            raise ContractValidationError("reason must be a non-empty string")

        # Invariant: allowed == (status == GateStatus.ALLOWED)
        if self.allowed != (self.status is GateStatus.ALLOWED):
            raise ContractValidationError(
                "allowed must match status: allowed=True only for ALLOWED"
            )

        # Invariant: binding present iff allowed
        if self.allowed:
            if self.binding is None:
                raise ContractValidationError("ALLOWED decision must have a binding")
            if not isinstance(self.binding, DecisionBinding):
                raise ContractValidationError("binding must be a DecisionBinding")
        else:
            if self.binding is not None:
                raise ContractValidationError("deny decision must not have a binding")

    def is_bound_to(self, request: DynamicVerificationRequest) -> bool:
        """Verify this decision was produced for the given request."""
        if not self.allowed or self.binding is None:
            return False
        return self.binding.matches_request(request)


def _deny(
    status: GateStatus, reason: str, backend_id: str | None = None
) -> GateDecision:
    return GateDecision(
        allowed=False,
        status=status,
        reason=reason,
        backend_id=backend_id,
        binding=None,
    )


# ---- Immutable backend snapshot (no backend object reference) ----
@dataclass(frozen=True, slots=True)
class _BackendSnapshot:
    """Immutable snapshot of a trusted backend at gate construction time.

    This contains only primitive data; no callable backend reference is kept.
    """

    backend_id: str
    backend_version: str
    kind: BackendKind
    capability_profile_digest: str
    image_digest: str
    runtime_digest: str
    conformance_report_digest: str
    available: bool
    unavailable_reason: str
    filesystem_isolation: bool
    network_isolation: bool
    process_isolation: bool
    resource_limits: bool
    kernel_isolation: bool
    supports_attestation: bool
    attestation_digest: str
    probe_report_digest: str

    def fingerprint(self) -> str:
        payload = {
            "backend_id": self.backend_id,
            "backend_version": self.backend_version,
            "kind": self.kind.value,
            "capability_profile_digest": self.capability_profile_digest,
            "image_digest": self.image_digest,
            "runtime_digest": self.runtime_digest,
            "conformance_report_digest": self.conformance_report_digest,
            "available": self.available,
            "filesystem_isolation": self.filesystem_isolation,
            "network_isolation": self.network_isolation,
            "process_isolation": self.process_isolation,
            "resource_limits": self.resource_limits,
            "kernel_isolation": self.kernel_isolation,
            "supports_attestation": self.supports_attestation,
            "attestation_digest": self.attestation_digest,
            "probe_report_digest": self.probe_report_digest,
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()


# ---- Immutable trust root snapshot (primitive only) ----
@dataclass(frozen=True, slots=True)
class _TrustRootSnapshot:
    """Immutable snapshot of the approval trust root."""

    keys: tuple[tuple[str, str, str], ...]  # (key_id, algorithm, base64_public_key)

    def fingerprint(self) -> str:
        parts = []
        for key_id, algorithm, pk_b64 in sorted(self.keys, key=lambda k: k[0]):
            parts.append(key_id)
            parts.append(algorithm)
            parts.append(pk_b64)
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()

    def get_key(self, key_id: str) -> tuple[str, str, str] | None:
        for k in self.keys:
            if k[0] == key_id:
                return k
        return None


# ---- Immutable verified manifest snapshot ----
@dataclass(frozen=True, slots=True)
class _ApprovalSnapshot:
    """Immutable snapshot of a verified approval."""

    backend_id: str
    backend_version: str
    backend_kind: BackendKind
    image_digest: str
    runtime_digest: str
    capability_profile_digest: str
    conformance_report_digest: str
    threat_model: ThreatModel
    issued_at: datetime
    expires_at: datetime
    issuer_key_id: str
    approval_fingerprint: str

    def fingerprint(self) -> str:
        return self.approval_fingerprint

    def is_expired(self) -> bool:
        return approval_module._utcnow() >= self.expires_at


# ---- Request with fingerprinting ----
@dataclass(frozen=True, slots=True)
class DynamicVerificationRequest:
    """Caller request for dynamic verification.

    There is deliberately no caller-controlled ``approved`` flag, capability
    claim, or status override. The request can only name a backend and provide
    a validated execution configuration. Threat model is fixed to UNTRUSTED.
    """

    requested: bool
    backend_id: str
    config: SandboxConfig

    def __post_init__(self) -> None:
        _require_exact_type(self, DynamicVerificationRequest, "DynamicVerificationRequest")
        if not isinstance(self.requested, bool):
            raise ContractValidationError("requested must be a boolean")
        validate_backend_identifier(self.backend_id)
        _require_exact_type(self.config, SandboxConfig, "config")
        if self.config.backend_id != self.backend_id:
            raise ContractValidationError(
                "request backend_id does not match config.backend_id"
            )

    def fingerprint(self) -> str:
        """Fingerprint of the request (backend_id + config fingerprint + threat model)."""
        return hashlib.sha256(
            f"{self.backend_id}:{self.config.fingerprint()}:untrusted".encode()
        ).hexdigest()


# ---- Main gate class ----
class DynamicVerificationGate:
    """Fail-closed approval gate for future dynamic verification.

    The default constructor denies every request: dynamic execution is disabled,
    the registry is empty, and the approval manifest is empty. Supplying a
    test-only fake backend and an approval manifest in a test does not create an
    execution path; this class only calls ``probe`` at construction for
    snapshotting and never calls ``prepare`` or ``execute``.

    Gate configuration is immutable after construction. Any attempt to mutate
    attributes will raise AttributeError (though object.__setattr__ cannot be
    prevented in the same interpreter; the documented trust boundary is that
    callers do not mutate the gate after construction).
    """

    __slots__ = (
        "_registry_snapshot",
        "_approvals_snapshot",
        "_trust_root_snapshot",
        "_dynamic_enabled",
        "_sealed",
    )

    def __init__(
        self,
        *,
        registry: TrustedBackendRegistry | None = None,
        trust_root: ApprovalTrustRoot | None = None,
        approvals: VerifiedApprovalManifest | None = None,
        dynamic_enabled: bool = False,
    ) -> None:
        # Exact type checks at trust boundary
        if not isinstance(dynamic_enabled, bool):
            raise ContractValidationError("dynamic_enabled must be a boolean")
        if registry is not None:
            _require_exact_type(registry, TrustedBackendRegistry, "registry")
        if trust_root is not None:
            _require_exact_type(trust_root, ApprovalTrustRoot, "trust_root")
        if approvals is not None:
            _require_exact_type(approvals, VerifiedApprovalManifest, "approvals")
            # Verify approvals were verified against the supplied trust root
            if trust_root is not None and (
                approvals.trust_root_fingerprint != trust_root.fingerprint
            ):
                raise ContractValidationError(
                    "approvals were verified against a different trust root"
                )

        # Snapshot registry (probe once at construction, no backend refs retained)
        self._registry_snapshot = self._snapshot_registry(registry)

        # Snapshot trust root (primitive only)
        self._trust_root_snapshot = self._snapshot_trust_root(trust_root)

        # Snapshot approvals (primitive only, already verified)
        self._approvals_snapshot = self._snapshot_approvals(approvals)

        self._dynamic_enabled = dynamic_enabled
        self._sealed = True  # Prevent attribute mutation

    def __setattr__(self, name: str, value: object) -> None:
        if getattr(self, "_sealed", False) and name != "_sealed":
            raise AttributeError("gate configuration is immutable after construction")
        super().__setattr__(name, value)

    def __init_subclass__(cls, **kwargs: object) -> None:
        raise TypeError("DynamicVerificationGate cannot be subclassed")

    @staticmethod
    def _snapshot_registry(
        registry: TrustedBackendRegistry | None,
    ) -> tuple[_BackendSnapshot, ...]:
        if registry is None:
            return ()
        snapshots = []
        for tb in registry.backends:
            _require_exact_type(tb, TrustedBackend, "TrustedBackend")
            backend = tb.backend
            # Exact type check on backend protocol attributes
            try:
                bid = backend.backend_id
                bver = backend.backend_version
                probe_fn = backend.probe
            except Exception as exc:
                raise ContractValidationError(
                    "backend must implement IsolationBackend protocol"
                ) from exc
            if not callable(probe_fn):
                raise ContractValidationError("backend.probe must be callable")
            if bid != tb.backend_id:
                raise ContractValidationError("trusted backend_id mismatch")
            if bver != tb.backend_version:
                raise ContractValidationError("trusted backend_version mismatch")

            # Call probe once for snapshot
            probe_failed = False
            try:
                caps = probe_fn()
            except Exception as exc:
                # Probe failure -> unavailable snapshot
                probe_failed = True
                caps = BackendCapabilities(
                    backend_id=bid,
                    backend_version=bver,
                    kind=BackendKind.NONE,
                    available=False,
                    unavailable_reason=f"probe failed: {type(exc).__name__}",
                )

            _require_exact_type(caps, BackendCapabilities, "BackendCapabilities")
            if caps.backend_id != bid:
                raise ContractValidationError("probe backend_id mismatch")
            if caps.backend_version != bver:
                raise ContractValidationError("probe backend_version mismatch")
            # Only validate kind and capability profile if probe succeeded
            if not probe_failed:
                if caps.kind is not tb.kind:
                    raise ContractValidationError("probe backend kind mismatch")
                if caps.capability_profile_digest != tb.capability_profile_digest:
                    raise ContractValidationError("probe capability profile digest mismatch")

            snapshots.append(
                _BackendSnapshot(
                    backend_id=caps.backend_id,
                    backend_version=caps.backend_version,
                    kind=caps.kind,
                    capability_profile_digest=caps.capability_profile_digest,
                    image_digest=tb.image_digest if hasattr(tb, "image_digest") else "",
                    runtime_digest=tb.runtime_digest if hasattr(tb, "runtime_digest") else "",
                    conformance_report_digest=tb.conformance_report_digest
                    if hasattr(tb, "conformance_report_digest")
                    else "",
                    available=caps.available,
                    unavailable_reason=caps.unavailable_reason or "",
                    filesystem_isolation=caps.filesystem_isolation,
                    network_isolation=caps.network_isolation,
                    process_isolation=caps.process_isolation,
                    resource_limits=caps.resource_limits,
                    kernel_isolation=caps.kernel_isolation,
                    supports_attestation=caps.supports_attestation,
                    attestation_digest=caps.attestation_digest,
                    probe_report_digest=caps.probe_report_digest,
                )
            )
        return tuple(snapshots)

    @staticmethod
    def _snapshot_trust_root(
        trust_root: ApprovalTrustRoot | None,
    ) -> _TrustRootSnapshot:
        if trust_root is None:
            return _TrustRootSnapshot(keys=())
        _require_exact_type(trust_root, ApprovalTrustRoot, "ApprovalTrustRoot")
        keys = []
        for key in trust_root.keys:
            _require_exact_type(
                key,
                type(trust_root.keys[0]) if trust_root.keys else TrustedApprovalKey,
                "TrustedApprovalKey",
            )
            import base64
            pk_b64 = base64.b64encode(key.public_key).decode("ascii")
            keys.append((key.key_id, key.algorithm, pk_b64))
        return _TrustRootSnapshot(keys=tuple(keys))

    @staticmethod
    def _snapshot_approvals(
        approvals: VerifiedApprovalManifest | None,
    ) -> tuple[_ApprovalSnapshot, ...]:
        if approvals is None:
            return ()
        _require_exact_type(approvals, VerifiedApprovalManifest, "VerifiedApprovalManifest")
        snapshots = []
        for va in approvals.approvals:
            _require_exact_type(va, VerifiedBackendApproval, "VerifiedBackendApproval")
            p = va.payload
            snapshots.append(
                _ApprovalSnapshot(
                    backend_id=p.backend_id,
                    backend_version=p.backend_version,
                    backend_kind=p.backend_kind,
                    image_digest=p.image_digest,
                    runtime_digest=p.runtime_digest,
                    capability_profile_digest=p.capability_profile_digest,
                    conformance_report_digest=p.conformance_report_digest,
                    threat_model=ThreatModel.UNTRUSTED,
                    issued_at=p.issued_at,
                    expires_at=p.expires_at,
                    issuer_key_id=p.issuer_key_id,
                    approval_fingerprint=va.fingerprint(),
                )
            )
        return tuple(snapshots)

    @property
    def dynamic_enabled(self) -> bool:
        """Whether trusted configuration permits dynamic verification."""
        return self._dynamic_enabled

    def evaluate(self, request: DynamicVerificationRequest) -> GateDecision:
        """Validate a request and return an allow/deny decision.

        No backend is prepared and no source is executed. The method is
        side-effect free (no probe call - snapshotting happened at construction).
        """
        try:
            _require_exact_type(request, DynamicVerificationRequest, "request")

            if not request.requested:
                return _deny(
                    GateStatus.NOT_REQUESTED,
                    "dynamic verification was not explicitly requested",
                    request.backend_id,
                )

            if not self._dynamic_enabled:
                return _deny(
                    GateStatus.DYNAMIC_DISABLED,
                    "dynamic verification is disabled by trusted configuration",
                    request.backend_id,
                )

            config_error = self._validate_config(request.config)
            if config_error is not None:
                return _deny(
                    GateStatus.INVALID_CONFIG,
                    config_error,
                    request.backend_id,
                )

            # Find backend snapshot
            trusted: _BackendSnapshot | None = None
            for snap in self._registry_snapshot:
                if snap.backend_id == request.backend_id:
                    trusted = snap
                    break
            if trusted is None:
                return _deny(
                    GateStatus.UNKNOWN_BACKEND,
                    "backend is not present in the trusted registry",
                    request.backend_id,
                )

            # Find approval snapshot
            approval: _ApprovalSnapshot | None = None
            for snap_approval in self._approvals_snapshot:  # type: _ApprovalSnapshot
                if snap_approval.backend_id == request.backend_id:
                    approval = snap_approval
                    break
            if approval is None:
                return _deny(
                    GateStatus.NOT_APPROVED,
                    "backend has no independent approval record",
                    request.backend_id,
                )

            # Backend availability
            if not trusted.available:
                return _deny(
                    GateStatus.BACKEND_UNAVAILABLE,
                    trusted.unavailable_reason or "backend is unavailable",
                    request.backend_id,
                )

            # Fingerprint validation
            fingerprint_error = self._validate_fingerprint(request.config, trusted, approval)
            if fingerprint_error is not None:
                return _deny(
                    GateStatus.FINGERPRINT_MISMATCH,
                    fingerprint_error,
                    request.backend_id,
                )

            # Expiration check (trusted clock)
            if approval.is_expired():
                return _deny(
                    GateStatus.APPROVAL_EXPIRED,
                    "backend approval has expired",
                    request.backend_id,
                )

            # Threat model: only UNTRUSTED is permitted
            if approval.threat_model is not ThreatModel.UNTRUSTED:
                return _deny(
                    GateStatus.THREAT_MODEL_NOT_PERMITTED,
                    "backend approval is not valid for untrusted source",
                    request.backend_id,
                )

            # Build decision binding
            binding = DecisionBinding(
                request_fingerprint=request.fingerprint(),
                config_fingerprint=request.config.fingerprint(),
                backend_fingerprint=trusted.fingerprint(),
                approval_fingerprint=approval.fingerprint(),
                trust_root_fingerprint=self._trust_root_snapshot.fingerprint(),
                threat_model=ThreatModel.UNTRUSTED,
            )

            return GateDecision(
                allowed=True,
                status=GateStatus.ALLOWED,
                reason="backend is trusted, approved, unexpired, and available",
                backend_id=request.backend_id,
                binding=binding,
            )

        except Exception:
            # Fail closed without exposing exception details or partial state
            return _deny(
                GateStatus.INTERNAL_ERROR,
                "gate evaluation failed closed",
                getattr(request, "backend_id", None),
            )

    @staticmethod
    def _validate_config(config: SandboxConfig) -> str | None:
        try:
            _require_exact_type(config, SandboxConfig, "config")
            # Call base validator directly; exact type means no subclass override
            SandboxConfig.__post_init__(config)
        except Exception as exc:
            return f"execution configuration failed validation: {exc}"
        if config.network:
            return "network access is not permitted"
        if not config.read_only_root:
            return "a read-only sandbox root is required"
        if not config.no_new_privs:
            return "no_new_privs is required"
        if config.capabilities:
            return "additional capabilities are not permitted"
        if config.workspace not in config.writable_paths:
            return "workspace must be writable"
        return None

    @staticmethod
    def _validate_fingerprint(
        config: SandboxConfig,
        trusted: _BackendSnapshot,
        approval: _ApprovalSnapshot,
    ) -> str | None:
        # Config matches trusted backend
        if config.backend_id != trusted.backend_id:
            return "execution configuration backend does not match the registry"
        if config.backend_version != trusted.backend_version:
            return "execution configuration version does not match the registry"
        if config.image_digest != approval.image_digest:
            return "execution image digest does not match the approval"
        if config.runtime_digest != approval.runtime_digest:
            return "execution runtime digest does not match the approval"

        # Approval matches trusted backend
        if approval.backend_id != trusted.backend_id:
            return "approval backend identifier does not match the registry"
        if approval.backend_version != trusted.backend_version:
            return "approval backend version does not match the registry"
        if approval.backend_kind is not trusted.kind:
            return "approval backend kind does not match the registry"
        if approval.capability_profile_digest != trusted.capability_profile_digest:
            return "approval capability profile does not match the registry"

        # Conformance report digest must match (trusted config vs signed approval)
        if approval.conformance_report_digest != trusted.conformance_report_digest:
            return "conformance report digest does not match the trusted registry"

        return None

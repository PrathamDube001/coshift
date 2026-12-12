"""Permanently unavailable isolation backend.

The null backend is the only backend shipped by M1.1.  It cannot execute
anything, cannot start a subprocess, and has no fallback path.  It exists so the
gate and future runner can be built and tested without suggesting that dynamic
execution is currently available.
"""

from __future__ import annotations

from coshift.isolation.contracts import (
    BackendCapabilities,
    BackendKind,
    SandboxConfig,
    SandboxLease,
)
from coshift.isolation.errors import IsolationUnavailableError


class NullIsolationBackend:
    """An isolation backend that always reports unavailable and never runs."""

    backend_id = "null"
    backend_version = "0.0.0"

    def probe(self) -> BackendCapabilities:
        """Report that no isolation mechanism is available."""
        return BackendCapabilities(
            backend_id=self.backend_id,
            backend_version=self.backend_version,
            kind=BackendKind.NONE,
            available=False,
            unavailable_reason=(
                "M1.1 provides no operational isolation backend; dynamic "
                "verification is disabled"
            ),
        )

    def prepare(self, config: SandboxConfig) -> SandboxLease:
        """Refuse to prepare a sandbox; there is no execution fallback."""
        del config
        raise IsolationUnavailableError(
            "no operational isolation backend is available in M1.1"
        )

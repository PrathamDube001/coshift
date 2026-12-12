"""Error types for the CoShift isolation contracts.

These errors are intentionally independent of CoShift's analysis, safety,
transformation, verification, policy, and CLI modules.  Isolation failures must
fail closed; callers must never fall back to ordinary host execution.
"""

from __future__ import annotations


class IsolationError(Exception):
    """Base class for isolation-layer failures."""


class ContractValidationError(IsolationError):
    """Raised when an isolation contract is malformed or unsafe."""


class ApprovalManifestError(IsolationError):
    """Raised when an approval manifest is missing, malformed, or ambiguous."""


class HostInputError(ContractValidationError):
    """Raised when host input cannot be acquired through the safe interface.

    This is a contract error so callers can fail closed with one exception
    family.  It never falls back to an ordinary ``open()`` or host execution.
    """


class HostInputUnsupportedError(HostInputError):
    """Raised when the host platform cannot provide atomic no-follow access.

    M1.2 denies unsupported platforms rather than claiming ordinary path
    validation is a security boundary.
    """


class IsolationUnavailableError(IsolationError):
    """Raised when no approved isolation backend is available.

    M1.2 never falls back to a subprocess or host interpreter.  Callers must
    treat this as a hard stop.
    """

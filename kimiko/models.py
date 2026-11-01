from __future__ import annotations

import ast
import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

# This sentinel is intentionally module-private.  VerificationEvidence may only
# be created by the verifier module through ``_issue``.  Python cannot protect
# against arbitrary hostile code in the same process; this contract prevents
# accidental or caller-controlled forgery through the public data model.
_EVIDENCE_SEAL = object()


def _digest_text(text: str) -> str:
    """Return a stable SHA-256 digest for source-binding checks."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class RuleID(Enum):
    """Enumeration of supported optimization rules."""

    LOOP_TO_COMP = "loop_to_comprehension"
    DICT_GET = "dict_get_default"
    LIST_TO_SET_IN = "list_to_set_in"
    SET_COMP = "set_comprehension"
    DICT_COMP = "dict_comprehension"
    ANY_ALL_LOOP = "any_all_loop"
    IDENTITY_COMPARE = "identity_compare"


class RuleMaturity(Enum):
    """Lifecycle state for a transformation rule.

    QUARANTINED rules must never be applied. EXPERIMENTAL rules may only be
    enabled explicitly. STABLE rules may become default-enabled after they
    pass the project's admission requirements.
    """

    QUARANTINED = "quarantined"
    EXPERIMENTAL = "experimental"
    STABLE = "stable"


class VerificationMode(Enum):
    """Available verification strategies for a transformation proposal.

    Only STATIC verification is available in M0. DYNAMIC is an explicit
    boundary for future isolated execution and is currently rejected.
    """

    STATIC = "static"
    DYNAMIC = "dynamic"


class PolicyStatus(Enum):
    """Reason category for a rule-policy decision."""

    ALLOWED = "allowed"
    RULE_DISABLED = "rule_disabled"
    RULE_QUARANTINED = "rule_quarantined"
    UNKNOWN_RULE = "unknown_rule"
    VERIFICATION_UNAVAILABLE = "verification_unavailable"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"


@dataclass(frozen=True)
class SafetyHazard:
    """Represents a safety hazard detected during analysis."""

    hazard_type: str
    description: str
    lineno: int


@dataclass(frozen=True)
class VerificationEvidence:
    """Sealed evidence that one candidate was verified against exact sources.

    The evidence binds the rule, candidate location, original and transformed
    snippets, safety result, policy decision, and the exact full source texts
    by SHA-256 digest.  It is deliberately immutable.  Mutable proposal fields
    such as ``is_safe`` or ``verified`` are never sufficient authorization on
    their own.
    """

    rule_id: RuleID
    original_source_digest: str
    transformed_source_digest: str
    lineno: int
    end_lineno: int
    original_code: str
    transformed_code: str
    target_variable: str
    hazards: tuple[SafetyHazard, ...]
    policy_status: PolicyStatus
    policy_reason: str
    verification_mode: VerificationMode
    notes: str
    _seal: object = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._seal is not _EVIDENCE_SEAL:
            raise TypeError(
                "VerificationEvidence may only be issued by the static verifier"
            )

    @classmethod
    def _issue(
        cls,
        *,
        rule_id: RuleID,
        original_source: str,
        transformed_source: str,
        lineno: int,
        end_lineno: int,
        original_code: str,
        transformed_code: str,
        target_variable: str,
        hazards: tuple[SafetyHazard, ...],
        policy_status: PolicyStatus,
        policy_reason: str,
        verification_mode: VerificationMode,
        notes: str,
    ) -> VerificationEvidence:
        """Create sealed evidence.  This is internal verifier-only API."""
        return cls(
            rule_id=rule_id,
            original_source_digest=_digest_text(original_source),
            transformed_source_digest=_digest_text(transformed_source),
            lineno=lineno,
            end_lineno=end_lineno,
            original_code=original_code,
            transformed_code=transformed_code,
            target_variable=target_variable,
            hazards=hazards,
            policy_status=policy_status,
            policy_reason=policy_reason,
            verification_mode=verification_mode,
            notes=notes,
            _seal=_EVIDENCE_SEAL,
        )

    def _with_transformed_source(self, transformed_source: str) -> VerificationEvidence:
        """Return the same evidence bound to the final whole-file output."""
        return VerificationEvidence(
            rule_id=self.rule_id,
            original_source_digest=self.original_source_digest,
            transformed_source_digest=_digest_text(transformed_source),
            lineno=self.lineno,
            end_lineno=self.end_lineno,
            original_code=self.original_code,
            transformed_code=self.transformed_code,
            target_variable=self.target_variable,
            hazards=self.hazards,
            policy_status=self.policy_status,
            policy_reason=self.policy_reason,
            verification_mode=self.verification_mode,
            notes=self.notes,
            _seal=_EVIDENCE_SEAL,
        )

    def matches_proposal(self, proposal: OptimizationProposal) -> bool:
        """Return True when this evidence describes exactly this proposal."""
        return (
            self.rule_id is proposal.rule_id
            and self.lineno == proposal.lineno
            and self.original_code == proposal.original_code
            and self.transformed_code == proposal.transformed_code
            and self.target_variable == proposal.target_variable
        )

    def validates(
        self,
        proposal: OptimizationProposal,
        original_source: str,
        transformed_source: str,
    ) -> bool:
        """Validate evidence at an application boundary.

        Both complete source texts are required.  A caller cannot authorize
        application by mutating proposal booleans or reusing evidence from a
        different source.
        """
        if self._seal is not _EVIDENCE_SEAL:
            return False
        if proposal.evidence is not self:
            return False
        if not self.matches_proposal(proposal):
            return False
        if self.hazards:
            return False
        if self.policy_status is not PolicyStatus.ALLOWED:
            return False
        if self.policy_reason:
            return False
        if self.verification_mode is not VerificationMode.STATIC:
            return False
        if not self.original_source_digest or not self.transformed_source_digest:
            return False
        return (
            self.original_source_digest == _digest_text(original_source)
            and self.transformed_source_digest == _digest_text(transformed_source)
        )


@dataclass
class CandidatePattern:
    """Represents a detected optimization opportunity in the AST."""

    rule_id: RuleID
    lineno: int
    end_lineno: int
    original_code: str
    target_variable: str
    node: ast.AST = field(repr=False)
    parent: ast.AST | None = field(default=None, repr=False)
    metadata: dict[str, Any] = field(default_factory=dict)
    source_code: str = field(default="", repr=False, compare=False)
    source_digest: str = field(default="", repr=False, compare=False)


@dataclass
class OptimizationProposal:
    """Represents a proposed code optimization with safety and verification status.

    ``is_safe``, ``hazards``, and ``verified`` are display/reporting fields.
    Authorization to apply is derived exclusively from ``evidence``, which is
    created by the static verifier and bound to the exact source texts.
    """

    rule_id: RuleID
    description: str
    lineno: int
    original_code: str
    transformed_code: str
    is_safe: bool = False
    hazards: list[SafetyHazard] = field(default_factory=list)
    verified: bool = False
    verification_notes: str = ""
    target_variable: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    policy_status: PolicyStatus = PolicyStatus.ALLOWED
    policy_reason: str = ""
    verification_mode: VerificationMode = VerificationMode.STATIC
    evidence: VerificationEvidence | None = field(
        default=None, repr=False, compare=False
    )

    @property
    def is_applicable(self) -> bool:
        """Return True only when sealed evidence permits application.

        Display-only policy fields must also be consistent with an allowed
        static decision, but they cannot substitute for sealed evidence.  The
        final application boundary revalidates both the rule policy and the
        evidence against the complete source texts.
        """
        return (
            self.evidence is not None
            and self.evidence.matches_proposal(self)
            and self.evidence.policy_status is PolicyStatus.ALLOWED
            and not self.evidence.hazards
            and self.evidence.verification_mode is VerificationMode.STATIC
            and self.policy_status is PolicyStatus.ALLOWED
            and not self.policy_reason
            and self.verification_mode is VerificationMode.STATIC
        )


@dataclass
class AnalysisResult:
    """Holds the complete analysis result for a source file."""

    file_path: str
    original_source: str
    transformed_source: str
    proposals: list[OptimizationProposal] = field(default_factory=list)

    @property
    def safe_proposals(self) -> list[OptimizationProposal]:
        """Return proposals that have valid sealed evidence and are applicable."""
        return [p for p in self.proposals if p.is_applicable]

    @property
    def blocked_proposals(self) -> list[OptimizationProposal]:
        """Return proposals that are unsafe, unverified, or policy-blocked."""
        return [p for p in self.proposals if not p.is_applicable]

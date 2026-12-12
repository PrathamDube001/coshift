"""Central policy gate for transformation and verification.

The policy is intentionally small and deny-by-default. Every rule must be
registered, explicitly enabled, and have an available verification mode before
it can be transformed, verified, or applied. Quarantined rules are never
eligible, even if a caller asks for them.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from coshift.models import (
    OptimizationProposal,
    PolicyStatus,
    RuleID,
    RuleMaturity,
    VerificationEvidence,
    VerificationMode,
)
from coshift.rules import RuleSpec, get_rule_spec


@dataclass(frozen=True)
class PolicyDecision:
    """Result of evaluating one rule or proposal against policy."""

    allowed: bool
    status: PolicyStatus
    reason: str
    rule_id: RuleID | None = None


@dataclass(frozen=True)
class RulePolicy:
    """Deny-by-default rule policy.

    ``enabled_rules`` is an explicit opt-in for experimental rules. Stable
    rules may also be enabled through their ``default_enabled`` metadata once
    the project admits them. Quarantined rules are always denied.
    """

    enabled_rules: frozenset[RuleID] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        normalized = frozenset(self.enabled_rules)
        for rule_id in normalized:
            if not isinstance(rule_id, RuleID):
                raise ValueError("enabled_rules must contain only RuleID values")
        object.__setattr__(self, "enabled_rules", normalized)

    @classmethod
    def default(cls) -> RulePolicy:
        """Return the production default: no rule is explicitly enabled."""
        return cls()

    @classmethod
    def from_values(cls, values: Iterable[str]) -> RulePolicy:
        """Build a policy from CLI/string rule identifiers.

        Unknown identifiers raise ValueError instead of being ignored.
        """
        enabled: set[RuleID] = set()
        for value in values:
            try:
                enabled.add(RuleID(value))
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Unknown rule identifier: {value}") from exc
        return cls(enabled_rules=frozenset(enabled))

    def evaluate_rule(self, rule_id: RuleID | str) -> PolicyDecision:
        """Decide whether a rule may be used at all."""
        spec: RuleSpec | None = get_rule_spec(rule_id)
        if spec is None:
            return PolicyDecision(
                allowed=False,
                status=PolicyStatus.UNKNOWN_RULE,
                reason=f"Unknown transformation rule: {rule_id!r}",
            )

        if spec.maturity is RuleMaturity.QUARANTINED:
            return PolicyDecision(
                allowed=False,
                status=PolicyStatus.RULE_QUARANTINED,
                reason=(
                    f"Rule '{spec.rule_id.value}' is quarantined and cannot be applied"
                ),
                rule_id=spec.rule_id,
            )

        if spec.default_enabled or spec.rule_id in self.enabled_rules:
            return PolicyDecision(
                allowed=True,
                status=PolicyStatus.ALLOWED,
                reason=f"Rule '{spec.rule_id.value}' is enabled",
                rule_id=spec.rule_id,
            )

        return PolicyDecision(
            allowed=False,
            status=PolicyStatus.RULE_DISABLED,
            reason=(
                f"Rule '{spec.rule_id.value}' is disabled by default; "
                "enable it explicitly to use it"
            ),
            rule_id=spec.rule_id,
        )

    def evaluate_verification(
        self,
        rule_id: RuleID | str,
        mode: VerificationMode = VerificationMode.STATIC,
    ) -> PolicyDecision:
        """Decide whether the requested verification mode may run."""
        rule_decision = self.evaluate_rule(rule_id)
        if not rule_decision.allowed:
            return rule_decision

        spec = get_rule_spec(rule_id)
        if spec is None:
            return PolicyDecision(
                allowed=False,
                status=PolicyStatus.UNKNOWN_RULE,
                reason=f"Unknown transformation rule: {rule_id!r}",
            )

        if not isinstance(mode, VerificationMode):
            return PolicyDecision(
                allowed=False,
                status=PolicyStatus.VERIFICATION_UNAVAILABLE,
                reason=f"Unknown verification mode: {mode!r}",
                rule_id=spec.rule_id,
            )

        if mode is VerificationMode.DYNAMIC:
            return PolicyDecision(
                allowed=False,
                status=PolicyStatus.VERIFICATION_UNAVAILABLE,
                reason=(
                    "Dynamic verification is unavailable in M0: no secure isolated "
                    "execution environment is implemented"
                ),
                rule_id=spec.rule_id,
            )

        if spec.required_verification is VerificationMode.DYNAMIC:
            return PolicyDecision(
                allowed=False,
                status=PolicyStatus.VERIFICATION_UNAVAILABLE,
                reason=(
                    f"Rule '{spec.rule_id.value}' requires dynamic verification, "
                    "which is unavailable in M0"
                ),
                rule_id=spec.rule_id,
            )

        return PolicyDecision(
            allowed=True,
            status=PolicyStatus.ALLOWED,
            reason=(
                f"Static verification is available for rule '{spec.rule_id.value}'"
            ),
            rule_id=spec.rule_id,
        )

    def evaluate_application(
        self,
        proposal: OptimizationProposal,
        *,
        evidence: VerificationEvidence | None = None,
        original_source: str | None = None,
        transformed_source: str | None = None,
    ) -> PolicyDecision:
        """Decide whether a proposal may be applied or written to disk.

        Mutable proposal fields are not evidence.  Application requires sealed
        verification evidence and the exact original and transformed complete
        source texts used to issue that evidence.
        """
        rule_decision = self.evaluate_rule(proposal.rule_id)
        if not rule_decision.allowed:
            return rule_decision

        verification_decision = self.evaluate_verification(
            proposal.rule_id, proposal.verification_mode
        )
        if not verification_decision.allowed:
            return verification_decision

        if evidence is None:
            return PolicyDecision(
                allowed=False,
                status=PolicyStatus.INSUFFICIENT_EVIDENCE,
                reason=(
                    "Application requires sealed source-bound verification "
                    "evidence; proposal flags are not evidence"
                ),
                rule_id=proposal.rule_id,
            )

        if not evidence.is_finalized:
            return PolicyDecision(
                allowed=False,
                status=PolicyStatus.INSUFFICIENT_EVIDENCE,
                reason=(
                    "Application requires finalized verification evidence; "
                    "provisional snippet evidence is not authorization"
                ),
                rule_id=proposal.rule_id,
            )

        if original_source is None or transformed_source is None:
            return PolicyDecision(
                allowed=False,
                status=PolicyStatus.INSUFFICIENT_EVIDENCE,
                reason=(
                    "Application requires both original and transformed source "
                    "for evidence validation"
                ),
                rule_id=proposal.rule_id,
            )

        if not evidence.validates(proposal, original_source, transformed_source):
            return PolicyDecision(
                allowed=False,
                status=PolicyStatus.INSUFFICIENT_EVIDENCE,
                reason=(
                    "Verification evidence is missing, stale, forged, or bound "
                    "to different source"
                ),
                rule_id=proposal.rule_id,
            )

        rule_name = (
            rule_decision.rule_id.value
            if rule_decision.rule_id is not None
            else str(proposal.rule_id)
        )
        return PolicyDecision(
            allowed=True,
            status=PolicyStatus.ALLOWED,
            reason=f"Rule '{rule_name}' is policy-cleared for application",
            rule_id=rule_decision.rule_id,
        )


class PolicyViolation(Exception):
    """Raised when a transformation or verification attempt violates policy."""

    def __init__(self, decision: PolicyDecision) -> None:
        self.decision = decision
        super().__init__(decision.reason)

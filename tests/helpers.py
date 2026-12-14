"""Shared test helpers for the policy-era safety contract.

``LOOP_TO_COMP``, ``LIST_TO_SET_IN``, ``SET_COMP``, ``DICT_COMP``, and
``ANY_ALL_LOOP`` are production-qualified and enabled by default.  The other two
production rules remain quarantined.
Most tests exercise public boundaries as blocked and use private pure
renderers/editors only for focused implementation tests.  The LIST_TO_SET_IN
qualification tests use both the production default policy and a test-only
policy subclass.
"""

from __future__ import annotations

from coshift.models import (
    _EVIDENCE_ISSUER_TOKEN,
    CandidatePattern,
    PolicyStatus,
    RuleID,
    SafetyHazard,
    VerificationEvidence,
    VerificationMode,
    _issue_evidence,
)
from coshift.policy import PolicyDecision, RulePolicy
from coshift.transformer import CodeTransformer
from coshift.verifier import EquivalenceVerifier


class AllowListToSetInPolicy(RulePolicy):
    """Test-only policy that explicitly permits ``LIST_TO_SET_IN``.

    Production policy also enables ``LIST_TO_SET_IN`` now, but this subclass
    keeps an explicit test-only override so qualification tests remain isolated
    from future registry changes.  Other rules fall back to the production
    default policy.
    """

    def evaluate_rule(self, rule_id: RuleID | str) -> PolicyDecision:
        if isinstance(rule_id, str):
            try:
                rule_id = RuleID(rule_id)
            except (TypeError, ValueError):
                return super().evaluate_rule(rule_id)
        if rule_id is RuleID.LIST_TO_SET_IN:
            return PolicyDecision(
                allowed=True,
                status=PolicyStatus.ALLOWED,
                reason="test-only LIST_TO_SET_IN enablement",
                rule_id=RuleID.LIST_TO_SET_IN,
            )
        return super().evaluate_rule(rule_id)


def make_test_policy() -> RulePolicy:
    """Return the production default policy (LIST_TO_SET_IN enabled)."""
    return RulePolicy.default()


def make_list_to_set_in_policy() -> AllowListToSetInPolicy:
    """Return a test-only policy that permits only ``LIST_TO_SET_IN``."""
    return AllowListToSetInPolicy()


def make_list_to_set_in_transformer() -> CodeTransformer:
    """Return a transformer using the test-only ``LIST_TO_SET_IN`` policy."""
    return CodeTransformer(policy=make_list_to_set_in_policy())


def make_list_to_set_in_verifier() -> EquivalenceVerifier:
    """Return a verifier using the test-only ``LIST_TO_SET_IN`` policy."""
    return EquivalenceVerifier(policy=make_list_to_set_in_policy())


def make_test_transformer() -> CodeTransformer:
    """Return a transformer using the production default test policy."""
    return CodeTransformer(policy=make_test_policy())


def make_test_verifier() -> EquivalenceVerifier:
    """Return a verifier using the production default test policy."""
    return EquivalenceVerifier(policy=make_test_policy())


def enabled_rule_values() -> list[str]:
    """Return CLI values for rules considered experimental (none in M0)."""
    return []


def candidate_for(source: str, rule_id: RuleID) -> CandidatePattern:
    """Return the first source-derived candidate for a rule."""
    from coshift.analyzer import CodeAnalyzer

    for candidate in CodeAnalyzer(source).find_candidates():
        if candidate.rule_id is rule_id:
            return candidate
    raise AssertionError(f"No {rule_id.value} candidate found in source")


def issue_test_evidence(
    *,
    rule_id: RuleID,
    original_source: str,
    transformed_source: str,
    lineno: int,
    end_lineno: int,
    original_code: str,
    transformed_code: str,
    target_variable: str = "",
    hazards: tuple[SafetyHazard, ...] = (),
    policy_status: PolicyStatus = PolicyStatus.ALLOWED,
    policy_reason: str = "",
    verification_mode: VerificationMode = VerificationMode.STATIC,
    notes: str = "test evidence",
    finalized: bool = True,
) -> VerificationEvidence:
    """Issue evidence for negative and model unit tests only.

    Production code must obtain evidence through ``EquivalenceVerifier``.  This
    helper uses the module-private issuance capability so tests can construct
    deliberately malformed evidence without re-exposing a public issuance
    method on ``VerificationEvidence``.  ``finalized`` defaults to True to
    simulate evidence that has passed ``finalize_evidence_set``; pass
    ``finalized=False`` to model provisional snippet evidence.
    """
    return _issue_evidence(
        token=_EVIDENCE_ISSUER_TOKEN,
        rule_id=rule_id,
        original_source=original_source,
        transformed_source=transformed_source,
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
        finalized=finalized,
    )

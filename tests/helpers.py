"""Shared test helpers for the quarantine-era safety contract.

All production rules are quarantined in M0.1-M0.5.  Most tests exercise public
boundaries as blocked and use private pure renderers/editors only for focused
implementation tests.  The LIST_TO_SET_IN qualification tests use a test-only
policy subclass to exercise the full pipeline without changing the registry or
production policy.
"""

from __future__ import annotations

from kimiko.models import CandidatePattern, PolicyStatus, RuleID
from kimiko.policy import PolicyDecision, RulePolicy
from kimiko.transformer import CodeTransformer
from kimiko.verifier import EquivalenceVerifier


class AllowListToSetInPolicy(RulePolicy):
    """Test-only policy that permits exactly ``LIST_TO_SET_IN``.

    Production policy remains deny-by-default and every ``RuleSpec`` remains
    quarantined.  This subclass exists only so tests can exercise the full
    transformer, verifier, evidence, and application pipeline without changing
    the registry or production policy.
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
    """Return the production default policy (no rule enabled)."""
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
    """Return a transformer using the quarantine-respecting test policy."""
    return CodeTransformer(policy=make_test_policy())


def make_test_verifier() -> EquivalenceVerifier:
    """Return a verifier using the quarantine-respecting test policy."""
    return EquivalenceVerifier(policy=make_test_policy())


def enabled_rule_values() -> list[str]:
    """Return CLI values for rules considered experimental (none in M0)."""
    return []


def candidate_for(source: str, rule_id: RuleID) -> CandidatePattern:
    """Return the first source-derived candidate for a rule."""
    from kimiko.analyzer import CodeAnalyzer

    for candidate in CodeAnalyzer(source).find_candidates():
        if candidate.rule_id is rule_id:
            return candidate
    raise AssertionError(f"No {rule_id.value} candidate found in source")

"""Shared test helpers for the quarantine-era safety contract.

All production rules are quarantined in M0.1-M0.5.  Tests therefore exercise
public boundaries as blocked and use private pure renderers/editors only for
focused implementation tests.  No helper re-enables a quarantined rule.
"""

from __future__ import annotations

from kimiko.models import CandidatePattern, RuleID
from kimiko.policy import RulePolicy
from kimiko.transformer import CodeTransformer
from kimiko.verifier import EquivalenceVerifier


def make_test_policy() -> RulePolicy:
    """Return the production default policy (no rule enabled)."""
    return RulePolicy.default()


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

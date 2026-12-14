"""Tests for the central rule registry."""

from dataclasses import replace

import pytest

from coshift.models import RuleID, RuleMaturity, VerificationMode
from coshift.rules import (
    RULE_SPECS,
    RuleSpec,
    get_rule_spec,
    iter_rule_specs,
    validate_rule_specs,
)


class TestRuleRegistry:
    """Registry completeness and metadata invariants."""

    def test_registry_covers_every_rule_id(self):
        assert set(RULE_SPECS) == set(RuleID)
        assert len(RULE_SPECS) == len(RuleID)

    def test_iter_rule_specs_matches_enum_order(self):
        specs = iter_rule_specs()
        assert len(specs) == len(RuleID)
        assert [spec.rule_id for spec in specs] == list(RuleID)

    def test_only_qualified_rules_are_stable_and_default_enabled(self):
        qualified = {
            RuleID.LOOP_TO_COMP,
            RuleID.LIST_TO_SET_IN,
            RuleID.SET_COMP,
            RuleID.DICT_COMP,
            RuleID.ANY_ALL_LOOP,
        }
        stable = [
            spec for spec in RULE_SPECS.values()
            if spec.maturity is RuleMaturity.STABLE
        ]
        assert {spec.rule_id for spec in stable} == qualified
        for rule_id in qualified:
            assert RULE_SPECS[rule_id].default_enabled is True

        for rule_id in RuleID:
            if rule_id in qualified:
                continue
            spec = RULE_SPECS[rule_id]
            assert spec.maturity is RuleMaturity.QUARANTINED
            assert spec.default_enabled is False

    def test_every_rule_has_complete_metadata(self):
        for spec in RULE_SPECS.values():
            assert isinstance(spec.rule_id, RuleID)
            assert spec.name.strip()
            assert spec.description.strip()
            assert spec.version.strip()
            assert spec.required_verification is VerificationMode.STATIC
            assert spec.safety_requirements
            assert all(requirement.strip() for requirement in spec.safety_requirements)

    def test_known_rule_lookup(self):
        spec = get_rule_spec("loop_to_comprehension")
        assert spec is RULE_SPECS[RuleID.LOOP_TO_COMP]
        assert get_rule_spec(RuleID.DICT_GET) is RULE_SPECS[RuleID.DICT_GET]

    def test_unknown_rule_lookup_returns_none(self):
        assert get_rule_spec("not_a_real_rule") is None
        assert get_rule_spec(123) is None  # type: ignore[arg-type]


class TestRegistryValidation:
    """Malformed registries must fail closed at construction time."""

    def test_duplicate_rule_ids_are_rejected(self):
        spec = RULE_SPECS[RuleID.LOOP_TO_COMP]
        with pytest.raises(ValueError, match="duplicate rule ID"):
            validate_rule_specs([spec, spec])

    def test_missing_rule_metadata_is_rejected(self):
        incomplete = [
            spec for spec in RULE_SPECS.values() if spec.rule_id is not RuleID.DICT_GET
        ]
        with pytest.raises(ValueError, match="missing rule metadata"):
            validate_rule_specs(incomplete)

    def test_empty_name_is_rejected(self):
        spec = RULE_SPECS[RuleID.LOOP_TO_COMP]
        with pytest.raises(ValueError, match="name"):
            replace(spec, name="")

    def test_empty_safety_requirements_are_rejected(self):
        spec = RULE_SPECS[RuleID.LOOP_TO_COMP]
        with pytest.raises(ValueError, match="safety requirements"):
            replace(spec, safety_requirements=())

    def test_quarantined_rule_cannot_be_default_enabled(self):
        spec = RULE_SPECS[RuleID.DICT_GET]
        with pytest.raises(ValueError, match="stable rules"):
            replace(spec, default_enabled=True)

    def test_dynamic_default_enabled_rule_is_rejected(self):
        with pytest.raises(ValueError, match="static verification"):
            RuleSpec(
                rule_id=RuleID.LOOP_TO_COMP,
                name="Synthetic",
                description="Synthetic test rule",
                maturity=RuleMaturity.STABLE,
                default_enabled=True,
                required_verification=VerificationMode.DYNAMIC,
                version="test",
                safety_requirements=("TEST",),
            )

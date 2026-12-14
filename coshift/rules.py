"""Central registry of CoShift transformation rules.

This module is the single source of truth for rule identity, maturity,
default-enabled state, verification requirements, and safety requirements.
It deliberately contains metadata only; rule implementations remain in the
analyzer, safety, transformer, and verifier modules.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

from coshift.models import RuleID, RuleMaturity, VerificationMode


@dataclass(frozen=True)
class RuleSpec:
    """Canonical metadata for one transformation rule.

    Invalid metadata fails closed at registry construction time. In particular,
    only stable rules may be default-enabled, and a default-enabled rule may
    not require dynamic verification.
    """

    rule_id: RuleID
    name: str
    description: str
    maturity: RuleMaturity
    default_enabled: bool
    required_verification: VerificationMode
    version: str
    safety_requirements: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.rule_id, RuleID):
            raise ValueError("rule_id must be a RuleID")
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError(f"{self.rule_id.value}: name must not be empty")
        if not isinstance(self.description, str) or not self.description.strip():
            raise ValueError(f"{self.rule_id.value}: description must not be empty")
        if not isinstance(self.maturity, RuleMaturity):
            raise ValueError(f"{self.rule_id.value}: invalid maturity")
        if not isinstance(self.required_verification, VerificationMode):
            raise ValueError(f"{self.rule_id.value}: invalid verification mode")
        if not isinstance(self.version, str) or not self.version.strip():
            raise ValueError(f"{self.rule_id.value}: version must not be empty")
        if not isinstance(self.default_enabled, bool):
            raise ValueError(f"{self.rule_id.value}: default_enabled must be a bool")
        if not isinstance(self.safety_requirements, tuple) or not self.safety_requirements:
            raise ValueError(f"{self.rule_id.value}: safety requirements are required")
        if any(
            not isinstance(requirement, str) or not requirement.strip()
            for requirement in self.safety_requirements
        ):
            raise ValueError(f"{self.rule_id.value}: safety requirements must not be empty")
        if self.default_enabled and self.maturity is not RuleMaturity.STABLE:
            raise ValueError(f"{self.rule_id.value}: only stable rules may be default-enabled")
        if self.default_enabled and self.required_verification is VerificationMode.DYNAMIC:
            raise ValueError(
                f"{self.rule_id.value}: default-enabled rules require static verification"
            )


_RULE_SPECS: tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id=RuleID.LOOP_TO_COMP,
        name="Loop to list comprehension",
        description=(
            "Convert a for-loop that appends to an initialized list into a "
            "list comprehension."
        ),
        maturity=RuleMaturity.STABLE,
        default_enabled=True,
        required_verification=VerificationMode.STATIC,
        version="0.1.0",
        safety_requirements=(
            "SCOPE_LEAK",
            "SELF_REFERENCE",
            "SIDE_EFFECT_HAZARD",
            "EXCEPTION_VISIBILITY",
            "PARTIAL_MUTATION",
            "ALIASING",
            "CLOSURE_CAPTURE",
            "ASYNC_CONTEXT_INVALID",
        ),
    ),
    RuleSpec(
        rule_id=RuleID.DICT_GET,
        name="Dictionary get with default",
        description="Replace an if/else membership lookup with dict.get(key, default).",
        maturity=RuleMaturity.QUARANTINED,
        default_enabled=False,
        required_verification=VerificationMode.STATIC,
        version="0.1.0",
        safety_requirements=(
            "EAGER_EVALUATION_HAZARD",
            "EXPRESSION_REEVALUATION_HAZARD",
            "CUSTOM_MAPPING_SEMANTICS",
        ),
    ),
    RuleSpec(
        rule_id=RuleID.LIST_TO_SET_IN,
        name="List membership to set membership",
        description="Replace a membership test against a literal list with a literal set.",
        maturity=RuleMaturity.STABLE,
        default_enabled=True,
        required_verification=VerificationMode.STATIC,
        version="0.1.0",
        safety_requirements=(
            "UNHASHABLE_ELEMENT",
            "UNHASHABLE_LEFT_OPERAND",
            "CUSTOM_EQUALITY_OR_HASH",
        ),
    ),
    RuleSpec(
        rule_id=RuleID.SET_COMP,
        name="Loop to set comprehension",
        description="Convert a set() initialization and add() loop into a set comprehension.",
        maturity=RuleMaturity.STABLE,
        default_enabled=True,
        required_verification=VerificationMode.STATIC,
        version="0.1.0",
        safety_requirements=(
            "SCOPE_LEAK",
            "SELF_REFERENCE",
            "SIDE_EFFECT_HAZARD",
            "UNHASHABLE_ELEMENT",
            "EXCEPTION_VISIBILITY",
            "PARTIAL_MUTATION",
        ),
    ),
    RuleSpec(
        rule_id=RuleID.DICT_COMP,
        name="Loop to dictionary comprehension",
        description=(
            "Convert a dictionary initialization and assignment loop into a "
            "dict comprehension."
        ),
        maturity=RuleMaturity.STABLE,
        default_enabled=True,
        required_verification=VerificationMode.STATIC,
        version="0.1.0",
        safety_requirements=(
            "SCOPE_LEAK",
            "SELF_REFERENCE",
            "VALUE_EXPRESSION_PRESERVATION",
            "ALIASING",
            "CLOSURE_CAPTURE",
            "CUSTOM_MAPPING_SEMANTICS",
            "EXCEPTION_VISIBILITY",
            "PARTIAL_MUTATION",
        ),
    ),
    RuleSpec(
        rule_id=RuleID.ANY_ALL_LOOP,
        name="Boolean loop to any/all",
        description="Convert a boolean accumulator loop into an any() or all() call.",
        maturity=RuleMaturity.STABLE,
        default_enabled=True,
        required_verification=VerificationMode.STATIC,
        version="0.1.0",
        safety_requirements=(
            "SCOPE_LEAK",
            "SELF_REFERENCE",
            "SIDE_EFFECT_HAZARD",
            # Condition preservation is enforced structurally: the original
            # condition node is reused in the generated generator expression
            # and independently re-checked by the verifier, so it is not a
            # separately emitted hazard.
            "ASYNC_LOOP",
            "NAME_RESOLUTION",
            "ACCUMULATOR_COLLISION",
            "CLOSURE_CAPTURE",
            "SOURCE_UNAVAILABLE",
        ),
    ),
    RuleSpec(
        rule_id=RuleID.IDENTITY_COMPARE,
        name="Equality comparison to identity comparison",
        description="Replace ==/!= comparisons with None, True, or False by is/is not.",
        maturity=RuleMaturity.QUARANTINED,
        default_enabled=False,
        required_verification=VerificationMode.STATIC,
        version="0.1.0",
        safety_requirements=("CUSTOM_EQUALITY", "BOOL_INT_EQUALITY"),
    ),
)


def validate_rule_specs(specs: Iterable[RuleSpec]) -> Mapping[RuleID, RuleSpec]:
    """Validate and freeze a rule-spec collection.

    The collection must cover every RuleID exactly once. Invalid or missing
    metadata raises ValueError so callers can fail closed.
    """
    registry: dict[RuleID, RuleSpec] = {}
    for spec in specs:
        if not isinstance(spec, RuleSpec):
            raise ValueError("rule registry contains a non-RuleSpec entry")
        if spec.rule_id in registry:
            raise ValueError(f"duplicate rule ID: {spec.rule_id.value}")
        registry[spec.rule_id] = spec

    missing = set(RuleID) - set(registry)
    if missing:
        missing_names = ", ".join(sorted(rule_id.value for rule_id in missing))
        raise ValueError(f"missing rule metadata for: {missing_names}")

    return MappingProxyType(registry)


RULE_SPECS: Mapping[RuleID, RuleSpec] = validate_rule_specs(_RULE_SPECS)
"""Immutable registry covering every RuleID."""


def get_rule_spec(rule_id: RuleID | str) -> RuleSpec | None:
    """Return metadata for a known rule, or None for an unknown identifier."""
    if isinstance(rule_id, str):
        try:
            rule_id = RuleID(rule_id)
        except (TypeError, ValueError):
            return None
    if not isinstance(rule_id, RuleID):
        return None
    return RULE_SPECS.get(rule_id)


def iter_rule_specs() -> tuple[RuleSpec, ...]:
    """Return all rule specs in RuleID declaration order."""
    return tuple(RULE_SPECS[rule_id] for rule_id in RuleID)

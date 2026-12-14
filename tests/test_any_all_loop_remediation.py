"""Adversarial regression tests for the ANY_ALL_LOOP remediation.

Every case exercises the real analyzer -> safety -> verifier -> transformer
path.  ``ANY_ALL_LOOP`` is stable and default-enabled in production; the
test-only policy override below keeps these adversarial cases isolated from
future registry changes.

Runtime comparisons execute small, self-contained snippets only to confirm the
reported semantic findings.  Production code never executes analyzed source.
"""

from __future__ import annotations

import ast

import pytest

from coshift.analyzer import CodeAnalyzer
from coshift.models import (
    CandidatePattern,
    OptimizationProposal,
    PolicyStatus,
    RuleID,
    RuleMaturity,
)
from coshift.policy import PolicyDecision, RulePolicy
from coshift.rules import get_rule_spec
from coshift.safety import SafetyAnalyzer
from coshift.transformer import CodeTransformer
from coshift.verifier import EquivalenceVerifier

ANY_SOURCE = (
    "found = False\n"
    "for x in [1, 2, 3]:\n"
    "    if x > 1:\n"
    "        found = True\n"
    "        break\n"
)

ALL_SOURCE = (
    "all_ok = True\n"
    "for x in [1, -2, 3]:\n"
    "    if x <= 0:\n"
    "        all_ok = False\n"
    "        break\n"
)


class _AllowAnyAllPolicy(RulePolicy):
    """Test-only policy that permits exactly ANY_ALL_LOOP."""

    def evaluate_rule(self, rule_id: RuleID | str) -> PolicyDecision:
        if isinstance(rule_id, str):
            try:
                rule_id = RuleID(rule_id)
            except (TypeError, ValueError):
                return super().evaluate_rule(rule_id)
        if rule_id is RuleID.ANY_ALL_LOOP:
            return PolicyDecision(
                allowed=True,
                status=PolicyStatus.ALLOWED,
                reason="test-only ANY_ALL_LOOP enablement",
                rule_id=RuleID.ANY_ALL_LOOP,
            )
        return super().evaluate_rule(rule_id)


def _transformer() -> CodeTransformer:
    return CodeTransformer(policy=_AllowAnyAllPolicy())


def _verifier() -> EquivalenceVerifier:
    return EquivalenceVerifier(policy=_AllowAnyAllPolicy())


def _candidates(source: str) -> list[CandidatePattern]:
    return [
        candidate
        for candidate in CodeAnalyzer(source).find_candidates()
        if candidate.rule_id is RuleID.ANY_ALL_LOOP
    ]


def _hazards(source: str) -> list[str]:
    candidates = _candidates(source)
    assert candidates, "expected an ANY_ALL_LOOP candidate"
    return [
        hazard.hazard_type
        for hazard in SafetyAnalyzer().check_candidate(candidates[0])
    ]


def _run(source: str) -> tuple[dict[str, object], str | None]:
    namespace: dict[str, object] = {}
    error: str | None = None
    try:
        exec(source, namespace)  # noqa: S102 - controlled test-only snippet
    except BaseException as exc:  # noqa: BLE001 - capture semantic differences
        error = f"{type(exc).__name__}: {exc}"
    return namespace, error


def _transform(source: str) -> tuple[str, int]:
    result = _transformer().transform_source(source, "audit.py")
    return result.transformed_source, len(result.safe_proposals)


class TestAcceptedDomainAfterRemediation:
    def test_any_transforms_and_matches_original(self) -> None:
        transformed, safe = _transform(ANY_SOURCE)
        assert safe == 1
        assert transformed == (
            "found = False\n"
            "found = any((True for x in [1, 2, 3] if x > 1))\n"
        )
        original, original_error = _run(ANY_SOURCE)
        applied, applied_error = _run(transformed)
        assert original_error is None and applied_error is None
        assert original["found"] is True and applied["found"] is True

    def test_all_transforms_with_negated_condition(self) -> None:
        transformed, safe = _transform(ALL_SOURCE)
        assert safe == 1
        assert transformed == (
            "all_ok = True\n"
            "all_ok = all((not x <= 0 for x in [1, -2, 3]))\n"
        )
        original, original_error = _run(ALL_SOURCE)
        applied, applied_error = _run(transformed)
        assert original_error is None and applied_error is None
        assert original["all_ok"] is False
        assert applied["all_ok"] is False

    def test_all_true_result_preserved(self) -> None:
        source = (
            "all_ok = True\n"
            "for x in [1, 2, 3]:\n"
            "    if x <= 0:\n"
            "        all_ok = False\n"
            "        break\n"
        )
        transformed, safe = _transform(source)
        assert safe == 1
        original, _ = _run(source)
        applied, _ = _run(transformed)
        assert original["all_ok"] is True and applied["all_ok"] is True

    @pytest.mark.parametrize(
        "source, key, expected",
        [
            (
                "found = False\nfor x in []:\n"
                "    if x:\n        found = True\n        break\n",
                "found",
                False,
            ),
            (
                "all_ok = True\nfor x in []:\n"
                "    if x:\n        all_ok = False\n        break\n",
                "all_ok",
                True,
            ),
            (
                "found = False\nfor x in [7]:\n"
                "    if x > 0:\n        found = True\n        break\n",
                "found",
                True,
            ),
            (
                "all_ok = True\nfor x in [-1]:\n"
                "    if x <= 0:\n        all_ok = False\n        break\n",
                "all_ok",
                False,
            ),
        ],
    )
    def test_empty_and_singleton_iterables(
        self, source: str, key: str, expected: bool
    ) -> None:
        transformed, safe = _transform(source)
        assert safe == 1
        original, _ = _run(source)
        applied, _ = _run(transformed)
        assert original[key] is expected
        assert applied[key] is expected


class TestShortCircuitAndExceptions:
    def test_all_condition_evaluated_only_until_failure(self) -> None:
        source = (
            "calls = []\n"
            "def fail(x):\n"
            "    calls.append(x)\n"
            "    return x <= 0\n"
            "all_ok = True\n"
            "for x in [1, -2, 3]:\n"
            "    if fail(x):\n"
            "        all_ok = False\n"
            "        break\n"
        )
        transformed, safe = _transform(source)
        assert safe == 1
        original, _ = _run(source)
        applied, _ = _run(transformed)
        assert original["calls"] == [1, -2]
        assert applied["calls"] == [1, -2]
        assert original["all_ok"] is False and applied["all_ok"] is False

    def test_any_condition_evaluated_only_until_match(self) -> None:
        source = (
            "calls = []\n"
            "def hit(x):\n"
            "    calls.append(x)\n"
            "    return x > 1\n"
            "found = False\n"
            "for x in [1, 2, 3]:\n"
            "    if hit(x):\n"
            "        found = True\n"
            "        break\n"
        )
        transformed, safe = _transform(source)
        assert safe == 1
        original, _ = _run(source)
        applied, _ = _run(transformed)
        assert original["calls"] == [1, 2]
        assert applied["calls"] == [1, 2]
        assert original["found"] is True and applied["found"] is True

    def test_all_condition_exception_is_not_reached(self) -> None:
        source = (
            "def cond(x):\n"
            "    if x == -2:\n"
            "        return True\n"
            "    if x == 3:\n"
            "        raise RuntimeError('late')\n"
            "    return False\n"
            "all_ok = True\n"
            "for x in [1, -2, 3]:\n"
            "    if cond(x):\n"
            "        all_ok = False\n"
            "        break\n"
        )
        transformed, safe = _transform(source)
        assert safe == 1
        original, original_error = _run(source)
        applied, applied_error = _run(transformed)
        assert original_error is None and applied_error is None
        assert original["all_ok"] is False and applied["all_ok"] is False

    def test_all_iterator_exception_is_not_reached(self) -> None:
        source = (
            "class It:\n"
            "    def __init__(self):\n"
            "        self.i = 0\n"
            "    def __iter__(self):\n"
            "        return self\n"
            "    def __next__(self):\n"
            "        self.i += 1\n"
            "        if self.i == 1:\n"
            "            return 1\n"
            "        if self.i == 2:\n"
            "            return -2\n"
            "        raise RuntimeError('late next')\n"
            "all_ok = True\n"
            "for x in It():\n"
            "    if x <= 0:\n"
            "        all_ok = False\n"
            "        break\n"
        )
        transformed, safe = _transform(source)
        assert safe == 1
        original, original_error = _run(source)
        applied, applied_error = _run(transformed)
        assert original_error is None and applied_error is None
        assert original["all_ok"] is False and applied["all_ok"] is False

    def test_any_condition_and_iterator_exceptions_are_not_reached(self) -> None:
        source = (
            "class It:\n"
            "    def __init__(self):\n"
            "        self.i = 0\n"
            "    def __iter__(self):\n"
            "        return self\n"
            "    def __next__(self):\n"
            "        self.i += 1\n"
            "        if self.i == 1:\n"
            "            return 1\n"
            "        if self.i == 2:\n"
            "            return 2\n"
            "        raise RuntimeError('late next')\n"
            "found = False\n"
            "for x in It():\n"
            "    if x > 1:\n"
            "        found = True\n"
            "        break\n"
        )
        transformed, safe = _transform(source)
        assert safe == 1
        original, original_error = _run(source)
        applied, applied_error = _run(transformed)
        assert original_error is None and applied_error is None
        assert original["found"] is True and applied["found"] is True

    def test_truthiness_calls_match_for_all(self) -> None:
        source = (
            "state = {'calls': 0}\n"
            "class Truth:\n"
            "    def __init__(self, value):\n"
            "        self.value = value\n"
            "    def __bool__(self):\n"
            "        state['calls'] += 1\n"
            "        return self.value\n"
            "all_ok = True\n"
            "for x in [1, -1, 1]:\n"
            "    if Truth(x > 0):\n"
            "        all_ok = False\n"
            "        break\n"
        )
        transformed, safe = _transform(source)
        assert safe == 1
        original, _ = _run(source)
        applied, _ = _run(transformed)
        assert original["state"] == {"calls": 1}
        assert applied["state"] == {"calls": 1}
        assert original["all_ok"] is False and applied["all_ok"] is False

    def test_exception_leaves_same_accumulator_state(self) -> None:
        source = (
            "def raising():\n"
            "    raise RuntimeError('boom')\n"
            "found = 'old'\n"
            "try:\n"
            "    found = False\n"
            "    for x in raising():\n"
            "        if x > 0:\n"
            "            found = True\n"
            "            break\n"
            "except RuntimeError:\n"
            "    pass\n"
            "result = found\n"
        )
        transformed, safe = _transform(source)
        assert safe == 1
        assert "found = any(" in transformed
        assert "found = False\n" in transformed
        original, _ = _run(source)
        applied, _ = _run(transformed)
        assert original["result"] is False
        assert applied["result"] is False


class TestRejectedFindings:
    def test_shadowed_any_is_rejected(self) -> None:
        source = (
            "any = lambda *args: 'shadowed'\n"
            "found = False\n"
            "for x in [1, 2]:\n"
            "    if x > 1:\n"
            "        found = True\n"
            "        break\n"
        )
        assert "NAME_RESOLUTION" in _hazards(source)
        transformed, safe = _transform(source)
        assert safe == 0
        assert transformed == source

    def test_shadowed_all_is_rejected(self) -> None:
        source = (
            "def helper(all):\n"
            "    return all\n"
            "all_ok = True\n"
            "for x in [1, -2]:\n"
            "    if x <= 0:\n"
            "        all_ok = False\n"
            "        break\n"
        )
        assert "NAME_RESOLUTION" in _hazards(source)
        _, safe = _transform(source)
        assert safe == 0

    def test_accumulator_named_any_is_rejected(self) -> None:
        source = (
            "any = 'old'\n"
            "any = False\n"
            "for x in [1, 2]:\n"
            "    if x > 1:\n"
            "        any = True\n"
            "        break\n"
        )
        hazards = _hazards(source)
        assert "NAME_RESOLUTION" in hazards
        assert "ACCUMULATOR_COLLISION" in hazards
        _, safe = _transform(source)
        assert safe == 0

    def test_pre_existing_closure_capture_is_rejected(self) -> None:
        source = (
            "x = 99\n"
            "def get():\n"
            "    return x\n"
            "found = False\n"
            "for x in [1, 2]:\n"
            "    if x > 1:\n"
            "        found = True\n"
            "        break\n"
            "result = get()\n"
        )
        assert "CLOSURE_CAPTURE" in _hazards(source)
        _, safe = _transform(source)
        assert safe == 0

    def test_loop_variable_used_after_loop_is_rejected(self) -> None:
        source = ANY_SOURCE + "print(x)\n"
        hazards = _hazards(source)
        assert "SCOPE_LEAK" in hazards
        assert "CLOSURE_CAPTURE" in hazards
        _, safe = _transform(source)
        assert safe == 0

    def test_scope_inspection_is_rejected(self) -> None:
        source = ANY_SOURCE + "observed = globals()\n"
        assert "CLOSURE_CAPTURE" in _hazards(source)
        _, safe = _transform(source)
        assert safe == 0

    @pytest.mark.parametrize(
        "source",
        [
            "found = 0\nfor x in [1]:\n"
            "    if x:\n        found = True\n        break\n",
            "all_ok = True\nfor x in [1]:\n"
            "    if x:\n        all_ok = 0\n        break\n",
            "x = False\nfor x in [1]:\n"
            "    if x:\n        x = True\n        break\n",
            "found = False\nfor x in [1]:\n"
            "    if x:\n        found = True\n        break\nelse:\n    pass\n",
            "found = False\nfor x in [1]:\n"
            "    if x:\n        if x > 0:\n            found = True\n            break\n",
        ],
    )
    def test_unsupported_shapes_are_not_detected(self, source: str) -> None:
        assert _candidates(source) == []
        transformed, safe = _transform(source)
        assert safe == 0
        assert transformed == source

    def test_async_loop_is_not_detected(self) -> None:
        source = (
            "async def f():\n"
            "    all_ok = True\n"
            "    async for x in items:\n"
            "        if x <= 0:\n"
            "            all_ok = False\n"
            "            break\n"
        )
        assert _candidates(source) == []
        transformed, safe = _transform(source)
        assert safe == 0
        assert transformed == source

    def test_async_loop_structurally_rejected(self) -> None:
        original = (
            "all_ok = True\n"
            "async for x in items:\n"
            "    if x <= 0:\n"
            "        all_ok = False\n"
            "        break\n"
        )
        candidate = CandidatePattern(
            rule_id=RuleID.ANY_ALL_LOOP,
            lineno=2,
            end_lineno=5,
            original_code=original,
            target_variable="all_ok",
            node=ast.parse(original).body[1],
            metadata={},
        )
        verified, notes = _verifier()._verify_any_all_loop_structure(
            ast.parse(original),
            ast.parse("all_ok = True\nall_ok = all((not x <= 0 for x in items))"),
            candidate,
        )
        assert verified is False
        assert "async" in notes.lower()


class TestVerifierAndForgery:
    def test_all_polarity_inversion_is_rejected(self) -> None:
        candidate = _candidates(ALL_SOURCE)[0]
        forged = (
            "all_ok = True\n"
            "all_ok = all((True for x in [1, -2, 3] if x <= 0))"
        )
        result = _verifier().verify_candidate(candidate, ALL_SOURCE, forged)
        assert result.verified is False
        assert result.evidence is None

    def test_correct_render_verifies_with_evidence(self) -> None:
        candidate = _candidates(ALL_SOURCE)[0]
        rendered = _transformer()._render_candidate(candidate)
        result = _verifier().verify_candidate(candidate, ALL_SOURCE, rendered)
        assert result.verified is True
        assert result.evidence is not None

    def test_forged_metadata_is_ignored(self) -> None:
        candidate = _candidates(ANY_SOURCE)[0]
        rendered = _transformer()._render_candidate(candidate)
        candidate.metadata["is_any"] = False
        candidate.metadata["cond_node"] = ast.parse("x > 999", mode="eval").body
        candidate.metadata["iterable_node"] = ast.parse("[9]", mode="eval").body
        result = _verifier().verify_candidate(candidate, ANY_SOURCE, rendered)
        assert result.verified is True

    @pytest.mark.parametrize(
        "forged",
        [
            "found = False\nfound = all((True for x in [1, 2, 3] if x > 1))",
            "found = False\nfound = any((True for x in [1, 2, 3] if x > 999))",
            "found = False\nfound = any((True for x in [9] if x > 1))",
            "found = False\nother = any((True for x in [1, 2, 3] if x > 1))",
            "found = False\nfound = any([True for x in [1, 2, 3] if x > 1])",
            "found = any((True for x in [1, 2, 3] if x > 1))",
        ],
    )
    def test_forged_transformed_source_is_rejected(self, forged: str) -> None:
        candidate = _candidates(ANY_SOURCE)[0]
        result = _verifier().verify_candidate(candidate, ANY_SOURCE, forged)
        assert result.verified is False
        assert result.evidence is None

    def test_forged_proposal_flags_are_rejected(self) -> None:
        unsafe_source = ANY_SOURCE + "print(x)\n"
        candidate = _candidates(unsafe_source)[0]
        proposal = OptimizationProposal(
            rule_id=RuleID.ANY_ALL_LOOP,
            description="forged",
            lineno=candidate.lineno,
            original_code=candidate.original_code,
            transformed_code=(
                "found = False\n"
                "found = any((True for x in [1, 2, 3] if x > 1))"
            ),
            is_safe=True,
            hazards=[],
            verified=True,
            target_variable=candidate.target_variable,
            metadata=candidate.metadata,
        )
        verified, notes = _verifier().verify_proposal(
            proposal, source_code=unsafe_source
        )
        assert verified is False
        assert "safety" in notes.lower()


class TestPromotionAndProductionBoundary:
    def test_rule_is_stable_and_default_enabled(self) -> None:
        spec = get_rule_spec(RuleID.ANY_ALL_LOOP)
        assert spec is not None
        assert spec.maturity is RuleMaturity.STABLE
        assert spec.default_enabled is True

    def test_declared_safety_requirements_are_emitted(self) -> None:
        spec = get_rule_spec(RuleID.ANY_ALL_LOOP)
        assert spec is not None
        assert "CONDITION_PRESERVATION" not in spec.safety_requirements
        for required in (
            "ASYNC_LOOP",
            "NAME_RESOLUTION",
            "ACCUMULATOR_COLLISION",
            "CLOSURE_CAPTURE",
        ):
            assert required in spec.safety_requirements

    def test_production_policy_allows_eligible_candidate(self) -> None:
        result = CodeTransformer().transform_source(ANY_SOURCE, "audit.py")
        assert result.transformed_source != ANY_SOURCE
        assert len(result.safe_proposals) == 1
        assert result.proposals[0].policy_status is PolicyStatus.ALLOWED

    def test_production_policy_still_rejects_unsafe_candidate(self) -> None:
        unsafe_source = ANY_SOURCE + "print(x)\n"
        result = CodeTransformer().transform_source(unsafe_source, "audit.py")
        assert result.transformed_source == unsafe_source
        assert result.safe_proposals == []
        assert result.proposals[0].policy_status is PolicyStatus.ALLOWED
        assert result.proposals[0].is_safe is False

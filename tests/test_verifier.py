"""Tests for static verification and source-bound evidence.

``LOOP_TO_COMP``, ``LIST_TO_SET_IN``, ``SET_COMP``, ``DICT_COMP``, and
``ANY_ALL_LOOP`` are production-qualified and enabled by default; the other two
rules remain quarantined.  Public
verification still fails closed for quarantined rules, unsafe candidates, and
missing or mismatched source.  Pure structural checks and the sealed evidence
contract are tested directly to catch verifier regressions.
"""

from __future__ import annotations

import ast
import textwrap

import pytest

from coshift.models import (
    OptimizationProposal,
    PolicyStatus,
    RuleID,
    SafetyHazard,
    VerificationEvidence,
    VerificationMode,
)
from coshift.policy import PolicyDecision, RulePolicy
from coshift.verifier import EquivalenceVerifier
from tests.helpers import (
    candidate_for,
    issue_test_evidence,
    make_test_transformer,
    make_test_verifier,
)


def _candidate(source: str, rule_id: RuleID):
    return candidate_for(source, rule_id)


def _render(source: str, rule_id: RuleID) -> tuple[object, str]:
    candidate = _candidate(source, rule_id)
    rendered = make_test_transformer()._render_candidate(candidate)
    return candidate, rendered


def _proposal(source: str, rule_id: RuleID, transformed: str | None = None) -> OptimizationProposal:
    candidate = _candidate(source, rule_id)
    if transformed is None:
        transformed = make_test_transformer()._render_candidate(candidate)
    return OptimizationProposal(
        rule_id=candidate.rule_id,
        description="test",
        lineno=candidate.lineno,
        original_code=candidate.original_code,
        transformed_code=transformed,
        is_safe=True,
        verified=True,
        target_variable=candidate.target_variable,
        metadata=candidate.metadata,
    )


def _issue_evidence(
    proposal: OptimizationProposal,
    original_source: str,
    transformed_source: str,
    *,
    end_lineno: int | None = None,
) -> VerificationEvidence:
    return issue_test_evidence(
        rule_id=proposal.rule_id,
        original_source=original_source,
        transformed_source=transformed_source,
        lineno=proposal.lineno,
        end_lineno=proposal.lineno if end_lineno is None else end_lineno,
        original_code=proposal.original_code,
        transformed_code=proposal.transformed_code,
        target_variable=proposal.target_variable,
        hazards=(),
        policy_status=PolicyStatus.ALLOWED,
        policy_reason="",
        verification_mode=VerificationMode.STATIC,
        notes="test evidence",
    )


class TestPublicVerificationBoundary:
    """Public verification requires source and remains quarantine-gated."""

    def test_verify_candidate_is_blocked_by_quarantine(self):
        source = "if key in d:\n    val = d[key]\nelse:\n    val = 0"
        candidate, rendered = _render(source, RuleID.DICT_GET)
        result = make_test_verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert "quarantined" in result.notes.lower()
        assert result.evidence is None

    def test_verify_proposal_requires_exact_source(self):
        proposal = _proposal(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        verified, notes = make_test_verifier().verify_proposal(proposal)
        assert verified is False
        assert "exact original source" in notes.lower()

    def test_forged_flags_do_not_verify_without_source(self):
        proposal = _proposal(
            "result = []\nfor x in items:\n    result.append(x)",
            RuleID.LOOP_TO_COMP,
        )
        proposal.is_safe = True
        proposal.hazards = []
        proposal.verified = True
        verified, notes = make_test_verifier().verify_proposal(proposal)
        assert verified is False
        assert "exact original source" in notes.lower()

    def test_source_mismatch_is_rejected(self):
        proposal = _proposal(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        verified, notes = make_test_verifier().verify_proposal(
            proposal, source_code="x = 1\n"
        )
        assert verified is False
        assert (
            "does not belong" in notes.lower()
            or "candidate" in notes.lower()
        )

    def test_dynamic_mode_is_rejected(self):
        proposal = _proposal(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        verified, notes = make_test_verifier().verify_proposal(
            proposal,
            source_code="result = []\nfor x in items:\n    result.append(x * 2)",
            verification_mode=VerificationMode.DYNAMIC,
        )
        assert verified is False
        assert "dynamic" in notes.lower()

    def test_dynamic_proposal_mode_is_rejected(self):
        proposal = _proposal(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        proposal.verification_mode = VerificationMode.DYNAMIC
        verified, notes = make_test_verifier().verify_proposal(
            proposal,
            source_code="result = []\nfor x in items:\n    result.append(x * 2)",
        )
        assert verified is False
        assert "dynamic" in notes.lower()

    def test_snippet_equivalence_is_rejected_without_execution(self):
        verified, notes = make_test_verifier().verify_snippet_equivalence(
            "x = 1", "x = 1", []
        )
        assert verified is False
        assert "dynamic" in notes.lower()
        assert "isolated" in notes.lower()


class TestStructuralChecks:
    """Rule-specific static checks remain available to verifier internals."""

    def test_loop_to_comp_structure(self):
        candidate, rendered = _render(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        verifier = make_test_verifier()
        verified, notes = verifier._verify_loop_to_comp_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            ast.parse(rendered),
            candidate,
        )
        assert verified is True
        assert "structure verified" in notes

    def test_loop_to_comp_target_mismatch(self):
        candidate, _ = _render(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        verifier = make_test_verifier()
        verified, notes = verifier._verify_loop_to_comp_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            ast.parse("other = [x * 2 for x in items]"),
            candidate,
        )
        assert verified is False
        assert "target" in notes.lower()

    def test_dict_get_structure(self):
        candidate, rendered = _render(
            "if key in d:\n    val = d[key]\nelse:\n    val = 0",
            RuleID.DICT_GET,
        )
        verifier = make_test_verifier()
        verified, _ = verifier._verify_dict_get_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            ast.parse(rendered),
            candidate,
        )
        assert verified is True

    def test_dict_get_wrong_call_shape(self):
        candidate, _ = _render(
            "if key in d:\n    val = d[key]\nelse:\n    val = 0",
            RuleID.DICT_GET,
        )
        verifier = make_test_verifier()
        verified, notes = verifier._verify_dict_get_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            ast.parse("val = d[key]"),
            candidate,
        )
        assert verified is False
        assert "get" in notes.lower() or "call" in notes.lower()

    def test_list_to_set_requires_in_operator(self):
        candidate = _candidate("x in [1, 2, 3]", RuleID.LIST_TO_SET_IN)
        verifier = make_test_verifier()
        verified, notes = verifier._verify_list_to_set_in_structure(
            ast.parse("x < [1, 2, 3]"),
            ast.parse("x < {1, 2, 3}"),
            candidate,
        )
        assert verified is False
        assert "in or notin" in notes.lower()

    def test_list_to_set_missing_element_rejected(self):
        candidate = _candidate("x in [1, 2, 3]", RuleID.LIST_TO_SET_IN)
        verifier = make_test_verifier()
        verified, notes = verifier._verify_list_to_set_in_structure(
            ast.parse("x in [1, 2, 3]"),
            ast.parse("x in {1, 2}"),
            candidate,
        )
        assert verified is False
        assert "match" in notes.lower()

    def test_list_to_set_left_operand_mismatch_rejected(self):
        candidate = _candidate("x in [1, 2, 3]", RuleID.LIST_TO_SET_IN)
        verifier = make_test_verifier()
        verified, notes = verifier._verify_list_to_set_in_structure(
            ast.parse("x in [1, 2, 3]"),
            ast.parse("y in {1, 2, 3}"),
            candidate,
        )
        assert verified is False
        assert "left" in notes.lower()

    def test_identity_compare_rejects_less_than(self):
        candidate = _candidate("x == None", RuleID.IDENTITY_COMPARE)
        verifier = make_test_verifier()
        verified, notes = verifier._verify_identity_compare_structure(
            ast.parse("x < None"),
            ast.parse("x is None"),
            candidate,
        )
        assert verified is False
        assert "==" in notes or "!=" in notes

    def test_identity_compare_rejects_non_identity_literal(self):
        candidate = _candidate("x == None", RuleID.IDENTITY_COMPARE)
        verifier = make_test_verifier()
        verified, notes = verifier._verify_identity_compare_structure(
            ast.parse("x == 5"),
            ast.parse("x is 5"),
            candidate,
        )
        assert verified is False
        assert "none" in notes.lower() or "true" in notes.lower()

    def test_set_comp_structure(self):
        candidate, rendered = _render(
            "s = set()\nfor x in [1, 2, 3]:\n    s.add(1)",
            RuleID.SET_COMP,
        )
        verified, _ = make_test_verifier()._verify_set_comp_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            ast.parse(rendered),
            candidate,
        )
        assert verified is True

    def test_set_comp_bare_name_iterable_rejected(self):
        candidate, _ = _render(
            "s = set()\nfor x in items:\n    s.add(1)",
            RuleID.SET_COMP,
        )
        verified, notes = make_test_verifier()._verify_set_comp_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            ast.parse("s = {1 for x in items}"),
            candidate,
        )
        assert verified is False
        assert "iterable" in notes.lower()
        assert "literal" in notes.lower()

    def test_set_comp_plain_name_condition_rejected(self):
        candidate, _ = _render(
            "s = set()\nfor x in [1, 2, 3]:\n"
            "    if missing_flag:\n        s.add(1)",
            RuleID.SET_COMP,
        )
        verified, notes = make_test_verifier()._verify_set_comp_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            ast.parse("s = {1 for x in [1, 2, 3] if missing_flag}"),
            candidate,
        )
        assert verified is False
        assert "condition" in notes.lower()
        assert "literal" in notes.lower()

    def test_set_comp_async_rejected(self):
        candidate = _candidate(
            "async def f():\n    s = set()\n"
            "    async for x in [1, 2, 3]:\n        s.add(1)",
            RuleID.SET_COMP,
        )
        async_module = ast.parse(
            "async def f():\n    s = {1 async for x in [1, 2, 3]}"
        )
        assign = async_module.body[0].body[0]
        trans_ast = ast.Module(body=[assign], type_ignores=[])
        verified, notes = make_test_verifier()._verify_set_comp_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            trans_ast,
            candidate,
        )
        assert verified is False
        assert "async" in notes.lower()

    def test_set_comp_mismatched_iterable_rejected(self):
        candidate, _ = _render(
            "s = set()\nfor x in items:\n    s.add(x)",
            RuleID.SET_COMP,
        )
        verified, notes = make_test_verifier()._verify_set_comp_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            ast.parse("s = {x for x in other_items}"),
            candidate,
        )
        assert verified is False
        assert "iterable" in notes.lower()

    def test_set_comp_element_target_reference_rejected(self):
        candidate, _ = _render(
            "s = set()\nfor x in [1, 2, 3]:\n    s.add(len(s))",
            RuleID.SET_COMP,
        )
        verified, notes = make_test_verifier()._verify_set_comp_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            ast.parse("s = {len(s) for x in [1, 2, 3]}"),
            candidate,
        )
        assert verified is False
        assert "element" in notes.lower()
        assert "target" in notes.lower()

    def test_set_comp_condition_target_reference_rejected(self):
        candidate, _ = _render(
            "s = set()\nfor x in [1, 2, 3]:\n"
            "    if x not in s:\n        s.add(x)",
            RuleID.SET_COMP,
        )
        verified, notes = make_test_verifier()._verify_set_comp_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            ast.parse("s = {x for x in [1, 2, 3] if x not in s}"),
            candidate,
        )
        assert verified is False
        assert "condition" in notes.lower()
        assert "target" in notes.lower()

    def test_dict_comp_preserves_value_expression(self):
        candidate, rendered = _render(
            "d = {}\nfor k, v in items:\n    d[k] = v * 2",
            RuleID.DICT_COMP,
        )
        assert "v * 2" in rendered
        verified, _ = make_test_verifier()._verify_dict_comp_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            ast.parse(rendered),
            candidate,
        )
        assert verified is True

    def test_dict_comp_mismatched_value_rejected(self):
        candidate, _ = _render(
            "d = {}\nfor k, v in items:\n    d[k] = v * 2",
            RuleID.DICT_COMP,
        )
        verified, notes = make_test_verifier()._verify_dict_comp_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            ast.parse("d = {k: v for k, v in items}"),
            candidate,
        )
        assert verified is False
        assert "value" in notes.lower()

    def test_any_all_structure(self):
        candidate, rendered = _render(
            "found = False\nfor x in items:\n    if x > 0:\n        found = True\n        break",
            RuleID.ANY_ALL_LOOP,
        )
        verified, _ = make_test_verifier()._verify_any_all_loop_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            ast.parse(rendered),
            candidate,
            source_code=candidate.source_code,
        )
        assert verified is True

    def test_any_all_mismatched_iterable_rejected(self):
        candidate, _ = _render(
            "found = False\nfor x in items:\n    if x > 0:\n        found = True\n        break",
            RuleID.ANY_ALL_LOOP,
        )
        verified, notes = make_test_verifier()._verify_any_all_loop_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            ast.parse(
                "found = False\nfound = any((True for x in other_items if x > 0))"
            ),
            candidate,
            source_code=candidate.source_code,
        )
        assert verified is False
        assert "iterable" in notes.lower()

    def test_any_all_function_mismatch_rejected(self):
        candidate, _ = _render(
            "found = False\nfor x in items:\n    if x > 0:\n        found = True\n        break",
            RuleID.ANY_ALL_LOOP,
        )
        verified, notes = make_test_verifier()._verify_any_all_loop_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            ast.parse("found = False\nfound = all((True for x in items if x > 0))"),
            candidate,
            source_code=candidate.source_code,
        )
        assert verified is False
        assert "function" in notes.lower()

    def test_any_all_missing_initialization_rejected(self):
        candidate, _ = _render(
            "found = False\nfor x in items:\n    if x > 0:\n        found = True\n        break",
            RuleID.ANY_ALL_LOOP,
        )
        verified, notes = make_test_verifier()._verify_any_all_loop_structure(
            ast.parse(textwrap.dedent(candidate.original_code)),
            ast.parse("found = any((True for x in items if x > 0))"),
            candidate,
            source_code=candidate.source_code,
        )
        assert verified is False
        assert "initialization" in notes.lower()


class _AllowLoopToCompPolicy(RulePolicy):
    """Test-only policy that permits exactly LOOP_TO_COMP."""

    def evaluate_rule(self, rule_id: RuleID | str) -> PolicyDecision:
        if rule_id is RuleID.LOOP_TO_COMP:
            return PolicyDecision(
                allowed=True,
                status=PolicyStatus.ALLOWED,
                reason="test-only LOOP_TO_COMP enablement",
                rule_id=RuleID.LOOP_TO_COMP,
            )
        return super().evaluate_rule(rule_id)


class TestLoopToCompRemediationVerification:
    """The verifier independently re-derives the remediated safety checks."""

    @staticmethod
    def _verifier() -> EquivalenceVerifier:
        return EquivalenceVerifier(policy=_AllowLoopToCompPolicy())

    def test_verifier_rejects_bare_name_iterable(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        candidate, rendered = _render(source, RuleID.LOOP_TO_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert result.evidence is None
        assert "EXCEPTION_VISIBILITY" in result.notes
        assert "PARTIAL_MUTATION" in result.notes

    def test_verifier_rejects_shadowing_loop_variable(self):
        source = (
            'x = "before"\n'
            "result = []\n"
            "for x in [1, 2, 3]:\n"
            "    result.append(x)"
        )
        candidate, rendered = _render(source, RuleID.LOOP_TO_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert "SCOPE_LEAK" in result.notes

    def test_verifier_rejects_module_level_async(self):
        source = (
            "result = []\n"
            "async for x in [1, 2, 3]:\n"
            "    result.append(x * 2)"
        )
        candidate, rendered = _render(source, RuleID.LOOP_TO_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert "ASYNC_CONTEXT_INVALID" in result.notes

    def test_verifier_accepts_safe_literal_iterable(self):
        source = "result = []\nfor x in [1, 2, 3]:\n    result.append(x + 1)"
        candidate, rendered = _render(source, RuleID.LOOP_TO_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is True
        assert result.evidence is not None

    def test_forged_safety_flags_do_not_bypass_verifier(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        proposal = _proposal(source, RuleID.LOOP_TO_COMP)
        proposal.is_safe = True
        proposal.hazards = []
        proposal.verified = True
        verified, notes = self._verifier().verify_proposal(
            proposal, source_code=source
        )
        assert verified is False
        assert "EXCEPTION_VISIBILITY" in notes or "PARTIAL_MUTATION" in notes

    def test_forged_safe_transformed_code_cannot_bypass_safety(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        candidate = _candidate(source, RuleID.LOOP_TO_COMP)
        forged = "result = [x * 2 for x in [1, 2, 3]]"
        result = self._verifier().verify_candidate(candidate, source, forged)
        assert result.verified is False
        assert (
            "EXCEPTION_VISIBILITY" in result.notes
            or "PARTIAL_MUTATION" in result.notes
        )


class _AllowDictCompPolicy(RulePolicy):
    """Test-only policy that permits exactly DICT_COMP verification."""

    def evaluate_rule(self, rule_id: RuleID | str) -> PolicyDecision:
        if rule_id is RuleID.DICT_COMP:
            return PolicyDecision(
                allowed=True,
                status=PolicyStatus.ALLOWED,
                reason="test-only DICT_COMP enablement",
                rule_id=RuleID.DICT_COMP,
            )
        return super().evaluate_rule(rule_id)


class TestDictCompRemediationVerification:
    """The verifier independently re-derives the DICT_COMP safe domain."""

    @staticmethod
    def _verifier() -> EquivalenceVerifier:
        return EquivalenceVerifier(policy=_AllowDictCompPolicy())

    def test_verifier_accepts_safe_literal_pairs(self):
        source = "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v"
        candidate, rendered = _render(source, RuleID.DICT_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is True
        assert result.evidence is not None

    def test_verifier_accepts_safe_empty_literal(self):
        source = "d = {}\nfor k, v in []:\n    d[k] = v"
        candidate, rendered = _render(source, RuleID.DICT_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is True
        assert result.evidence is not None

    def test_verifier_rejects_bare_name_iterable(self):
        source = "d = {}\nfor k, v in items:\n    d[k] = v"
        candidate, rendered = _render(source, RuleID.DICT_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert result.evidence is None
        assert "EXCEPTION_VISIBILITY" in result.notes
        assert "PARTIAL_MUTATION" in result.notes

    def test_verifier_rejects_value_call(self):
        source = "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = risky(v)"
        candidate, rendered = _render(source, RuleID.DICT_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert "VALUE_EXPRESSION_PRESERVATION" in result.notes

    def test_verifier_rejects_dict_constructor(self):
        source = "d = dict()\nfor k, v in [(1, 2)]:\n    d[k] = v"
        candidate, rendered = _render(source, RuleID.DICT_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert "CUSTOM_MAPPING_SEMANTICS" in result.notes

    def test_verifier_rejects_target_self_reference(self):
        source = "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = (v, d)"
        candidate, rendered = _render(source, RuleID.DICT_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert "SELF_REFERENCE" in result.notes

    def test_verifier_rejects_loop_variable_rebinding_target(self):
        source = "d = {}\nfor d, v in [(1, 2)]:\n    d[d] = v"
        candidate, rendered = _render(source, RuleID.DICT_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert "ALIASING" in result.notes

    def test_verifier_rejects_scope_leak(self):
        source = "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v\nprint(v)"
        candidate, rendered = _render(source, RuleID.DICT_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert "SCOPE_LEAK" in result.notes

    def test_verifier_rejects_shadowing(self):
        source = "v = 99\nd = {}\nfor k, v in [(1, 2)]:\n    d[k] = v"
        candidate, rendered = _render(source, RuleID.DICT_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert "SCOPE_LEAK" in result.notes

    def test_verifier_rejects_identity_observation(self):
        source = "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v\nprint(id(d))"
        candidate, rendered = _render(source, RuleID.DICT_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert "ALIASING" in result.notes

    def test_verifier_rejects_target_used_after_loop(self):
        source = "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v\nprint(d)"
        candidate, rendered = _render(source, RuleID.DICT_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert "ALIASING" in result.notes

    def test_verifier_rejects_indirect_id_observation(self):
        source = (
            "my_id = id\n"
            "d = {}\n"
            "for k, v in [(1, 2)]:\n"
            "    d[k] = v\n"
            "print(my_id(d))"
        )
        candidate, rendered = _render(source, RuleID.DICT_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert "ALIASING" in result.notes

    def test_verifier_rejects_weakref_observation(self):
        source = (
            "import weakref\n"
            "d = {}\n"
            "for k, v in [(1, 2)]:\n"
            "    d[k] = v\n"
            "r = weakref.ref(d)"
        )
        candidate, rendered = _render(source, RuleID.DICT_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert "ALIASING" in result.notes

    @pytest.mark.parametrize("name", ["k", "v", "d"])
    def test_verifier_rejects_pre_existing_closure_capture(self, name):
        source = (
            f"def f():\n"
            f"    return {name}\n"
            f"d = {{}}\n"
            f"for k, v in [(1, 2)]:\n"
            f"    d[k] = v"
        )
        candidate, rendered = _render(source, RuleID.DICT_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert (
            "CLOSURE_CAPTURE" in result.notes or "ALIASING" in result.notes
        )

    def test_verifier_rejects_sibling_block_scope_leak(self):
        source = (
            "if cond:\n"
            "    d = {}\n"
            "    for k, v in [(1, 2)]:\n"
            "        d[k] = v\n"
            "print(k)"
        )
        candidate, rendered = _render(source, RuleID.DICT_COMP)
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert "SCOPE_LEAK" in result.notes

    def test_forged_safety_flags_do_not_bypass_verifier(self):
        source = "d = {}\nfor k, v in items:\n    d[k] = v"
        proposal = _proposal(source, RuleID.DICT_COMP)
        proposal.is_safe = True
        proposal.hazards = []
        proposal.verified = True
        verified, notes = self._verifier().verify_proposal(
            proposal, source_code=source
        )
        assert verified is False
        assert "EXCEPTION_VISIBILITY" in notes or "PARTIAL_MUTATION" in notes

    def test_forged_transformed_source_cannot_bypass_safety(self):
        source = "d = {}\nfor k, v in items:\n    d[k] = v"
        candidate = _candidate(source, RuleID.DICT_COMP)
        forged = "d = {k: v for k, v in [(1, 2)]}"
        result = self._verifier().verify_candidate(candidate, source, forged)
        assert result.verified is False
        assert (
            "EXCEPTION_VISIBILITY" in result.notes
            or "PARTIAL_MUTATION" in result.notes
        )

    def test_forged_metadata_does_not_bypass_verifier(self):
        source = "d = {}\nfor k, v in items:\n    d[k] = v"
        candidate = _candidate(source, RuleID.DICT_COMP)
        candidate.metadata["iterable_node"] = ast.parse(
            "[(1, 2)]", mode="eval"
        ).body
        candidate.metadata["value_node"] = ast.parse("v", mode="eval").body
        rendered = "d = {k: v for k, v in [(1, 2)]}"
        result = self._verifier().verify_candidate(candidate, source, rendered)
        assert result.verified is False
        assert (
            "EXCEPTION_VISIBILITY" in result.notes
            or "PARTIAL_MUTATION" in result.notes
        )

    def test_forged_transformed_value_is_rejected_by_structure(self):
        source = "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v"
        candidate = _candidate(source, RuleID.DICT_COMP)
        forged = "d = {k: 0 for k, v in [(1, 2)]}"
        result = self._verifier().verify_candidate(candidate, source, forged)
        assert result.verified is False
        assert "value" in result.notes.lower()

    def test_forged_transformed_iterable_is_rejected_by_structure(self):
        source = "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v"
        candidate = _candidate(source, RuleID.DICT_COMP)
        forged = "d = {k: v for k, v in [(3, 4)]}"
        result = self._verifier().verify_candidate(candidate, source, forged)
        assert result.verified is False
        assert "iterable" in result.notes.lower()


class TestEvidenceContract:
    """Evidence is sealed, immutable, and bound to exact source."""

    def test_evidence_constructor_is_sealed(self):
        proposal = _proposal(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        with pytest.raises(TypeError, match="only be issued"):
            VerificationEvidence(
                rule_id=proposal.rule_id,
                original_source_digest="a",
                transformed_source_digest="b",
                lineno=proposal.lineno,
                end_lineno=proposal.lineno,
                original_code=proposal.original_code,
                transformed_code=proposal.transformed_code,
                target_variable=proposal.target_variable,
                hazards=(),
                policy_status=PolicyStatus.ALLOWED,
                policy_reason="",
                verification_mode=VerificationMode.STATIC,
                notes="forged",
            )

    def test_evidence_is_immutable(self):
        proposal = _proposal(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        evidence = _issue_evidence(proposal, "source", proposal.transformed_code)
        with pytest.raises(AttributeError):
            evidence.policy_status = PolicyStatus.ALLOWED  # type: ignore[misc]

    def test_evidence_validates_exact_sources(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        proposal = _proposal(source, RuleID.LOOP_TO_COMP)
        transformed = proposal.transformed_code
        evidence = _issue_evidence(proposal, source, transformed)
        proposal.evidence = evidence

        assert evidence.validates(proposal, source, transformed) is True
        assert evidence.validates(proposal, source + "\n", transformed) is False
        assert evidence.validates(proposal, source, transformed + "\n") is False

    def test_evidence_rejects_mutated_proposal(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        proposal = _proposal(source, RuleID.LOOP_TO_COMP)
        evidence = _issue_evidence(proposal, source, proposal.transformed_code)
        proposal.evidence = evidence

        other = _proposal(source, RuleID.LOOP_TO_COMP)
        other.transformed_code = "other = [x for x in items]"
        other.evidence = evidence
        assert evidence.validates(other, source, other.transformed_code) is False

    def test_evidence_rejects_hazards_and_policy_reasons(self):
        proposal = _proposal(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        evidence = _issue_evidence(proposal, "source", proposal.transformed_code)
        proposal.evidence = evidence
        assert evidence.validates(proposal, "source", proposal.transformed_code) is True

        hazardous = issue_test_evidence(
            rule_id=proposal.rule_id,
            original_source="source",
            transformed_source=proposal.transformed_code,
            lineno=proposal.lineno,
            end_lineno=proposal.lineno,
            original_code=proposal.original_code,
            transformed_code=proposal.transformed_code,
            target_variable=proposal.target_variable,
            hazards=(SafetyHazard("TEST_HAZARD", "test hazard", 1),),
            policy_status=PolicyStatus.RULE_QUARANTINED,
        )
        proposal.evidence = hazardous
        assert hazardous.validates(proposal, "source", proposal.transformed_code) is False

    def test_evidence_rejects_mutation_after_issuance(self):
        proposal = _proposal(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        evidence = _issue_evidence(proposal, "source", proposal.transformed_code)
        proposal.evidence = evidence

        from dataclasses import replace

        with pytest.raises(ValueError, match="integrity"):
            replace(evidence, transformed_code="other = [x for x in items]")
        with pytest.raises(ValueError, match="integrity"):
            replace(evidence, policy_status=PolicyStatus.RULE_QUARANTINED)

        object.__setattr__(evidence, "transformed_code", "other = [x for x in items]")
        assert evidence.validates(proposal, "source", proposal.transformed_code) is False

    def test_finalize_evidence_binds_complete_source(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)\n"
        candidate = _candidate(source, RuleID.LOOP_TO_COMP)
        transformer = make_test_transformer()
        rendered = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, rendered, source)
        assert edit is not None
        proposal = _proposal(source, RuleID.LOOP_TO_COMP, rendered)
        evidence = _issue_evidence(
            proposal, source, rendered, end_lineno=candidate.end_lineno
        )
        transformed_source = "result = [x * 2 for x in items]\n"
        final = make_test_verifier().finalize_evidence(
            evidence, candidate, source, transformed_source, edit=edit
        )
        proposal.evidence = final
        assert final.validates(proposal, source, transformed_source) is True

    def test_finalize_evidence_rejects_original_source_mismatch(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)\n"
        candidate = _candidate(source, RuleID.LOOP_TO_COMP)
        transformer = make_test_transformer()
        rendered = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, rendered, source)
        assert edit is not None
        proposal = _proposal(source, RuleID.LOOP_TO_COMP, rendered)
        evidence = _issue_evidence(
            proposal, source, rendered, end_lineno=candidate.end_lineno
        )
        with pytest.raises(ValueError, match="original source digest"):
            make_test_verifier().finalize_evidence(
                evidence,
                candidate,
                source + "# changed\n",
                rendered,
                edit=edit,
            )

    def test_finalize_evidence_rejects_invalid_final_syntax(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)\n"
        candidate = _candidate(source, RuleID.LOOP_TO_COMP)
        transformer = make_test_transformer()
        proposal = _proposal(source, RuleID.LOOP_TO_COMP, "for x in:")
        evidence = _issue_evidence(
            proposal,
            source,
            "for x in:",
            end_lineno=candidate.end_lineno,
        )
        edit = transformer._edit_for_candidate(candidate, "for x in:", source)
        assert edit is not None
        with pytest.raises(ValueError, match="not valid Python"):
            make_test_verifier().finalize_evidence(
                evidence,
                candidate,
                source,
                "for x in:\n",
                edit=edit,
            )

    def test_provisional_evidence_cannot_validate_for_application(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        proposal = _proposal(source, RuleID.LOOP_TO_COMP)
        evidence = issue_test_evidence(
            rule_id=proposal.rule_id,
            original_source=source,
            transformed_source=proposal.transformed_code,
            lineno=proposal.lineno,
            end_lineno=proposal.lineno,
            original_code=proposal.original_code,
            transformed_code=proposal.transformed_code,
            target_variable=proposal.target_variable,
            hazards=(),
            policy_status=PolicyStatus.ALLOWED,
            policy_reason="",
            verification_mode=VerificationMode.STATIC,
            notes="provisional",
            finalized=False,
        )
        proposal.evidence = evidence

        assert evidence.is_finalized is False
        assert (
            evidence.validates(proposal, source, proposal.transformed_code) is False
        )

    def test_finalized_status_is_integrity_protected(self):
        from dataclasses import replace

        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        proposal = _proposal(source, RuleID.LOOP_TO_COMP)
        evidence = issue_test_evidence(
            rule_id=proposal.rule_id,
            original_source=source,
            transformed_source=proposal.transformed_code,
            lineno=proposal.lineno,
            end_lineno=proposal.lineno,
            original_code=proposal.original_code,
            transformed_code=proposal.transformed_code,
            target_variable=proposal.target_variable,
            hazards=(),
            policy_status=PolicyStatus.ALLOWED,
            policy_reason="",
            verification_mode=VerificationMode.STATIC,
            notes="provisional",
            finalized=False,
        )
        proposal.evidence = evidence

        with pytest.raises(ValueError, match="integrity"):
            replace(evidence, _finalized=True)

        clone = replace(evidence)
        assert clone.is_finalized is False
        proposal.evidence = clone
        assert clone.validates(proposal, source, proposal.transformed_code) is False

        object.__setattr__(evidence, "_finalized", True)
        assert evidence._integrity_ok() is False
        assert evidence.is_finalized is False
        proposal.evidence = evidence
        assert (
            evidence.validates(proposal, source, proposal.transformed_code) is False
        )


class TestVerifierFailClosed:
    def test_malformed_source_fails_closed(self):
        candidate = _candidate(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        result = make_test_verifier().verify_candidate(candidate, "def :", "x = 1")
        assert result.verified is False
        assert result.evidence is None

    def test_unknown_rule_fails_closed(self):
        candidate = _candidate(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        candidate.rule_id = "not_a_rule"  # type: ignore[assignment]
        result = make_test_verifier().verify_candidate(candidate, "x = 1", "x = 1")
        assert result.verified is False
        assert result.evidence is None

    def test_missing_metadata_fails_closed(self):
        candidate = _candidate(
            "if key in d:\n    val = d[key]\nelse:\n    val = 0",
            RuleID.DICT_GET,
        )
        candidate.metadata = {}
        verified, notes = make_test_verifier()._verify_dict_get_structure(
            ast.parse("if key in d:\n    val = d[key]\nelse:\n    val = 0"),
            ast.parse("val = d.get(key, 0)"),
            candidate,
        )
        assert verified is False
        assert "metadata" in notes.lower()

    def test_safety_precedes_structural_acceptance(self):
        source = "x in [1, 2, 3]"
        candidate = _candidate(source, RuleID.LIST_TO_SET_IN)
        rendered = make_test_transformer()._render_candidate(candidate)
        verified, notes = make_test_verifier().verify_proposal(
            _proposal(source, RuleID.LIST_TO_SET_IN, rendered),
            source_code=source,
            candidate=candidate,
        )
        assert verified is False
        assert "safety" in notes.lower()

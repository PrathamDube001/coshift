"""Static verification for Kimiko transformation candidates.

M0 deliberately performs no execution of analyzed source. Verification uses
AST structure, rule-specific preconditions, and bytecode compilation only.
Compilation is a syntax/bytecode check; it does not run the program.

The verifier never trusts caller-supplied safety booleans or proposal hazard
lists.  It re-derives the candidate and its hazards from the exact original
source and issues an immutable, source-bound evidence object only after the
rule-specific structure has been checked.
"""

from __future__ import annotations

import ast
import hashlib
import textwrap
from dataclasses import dataclass
from typing import Any

from kimiko.analyzer import CodeAnalyzer
from kimiko.models import (
    CandidatePattern,
    OptimizationProposal,
    RuleID,
    VerificationEvidence,
    VerificationMode,
)
from kimiko.policy import RulePolicy
from kimiko.rules import get_rule_spec
from kimiko.safety import SafetyAnalyzer


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of static verification, including sealed evidence on success."""

    verified: bool
    notes: str
    evidence: VerificationEvidence | None = None


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class EquivalenceVerifier:
    """Verifies transformation proposals using static evidence only."""

    supports_dynamic_verification = False

    def __init__(self, policy: RulePolicy | None = None) -> None:
        self.policy = policy if policy is not None else RulePolicy.default()
        self.safety_analyzer = SafetyAnalyzer()

    @staticmethod
    def _normalize_code_for_parsing(code: str) -> str:
        """Normalize snippet indentation before parsing."""
        return textwrap.dedent(code).strip()

    @staticmethod
    def _wrap_for_compilation(code: str) -> str:
        """Wrap async snippets so they can be compiled for a syntax check."""
        if "async for" in code or "await " in code:
            indented = textwrap.indent(code, "    ")
            return f"async def _kimiko_async_wrapper():\n{indented}"
        return code

    def verify_candidate(
        self,
        candidate: CandidatePattern,
        source_code: str,
        transformed_code: str,
        *,
        verification_mode: VerificationMode = VerificationMode.STATIC,
    ) -> VerificationResult:
        """Verify a candidate against exact source and transformed snippet.

        The candidate passed by the caller is only a location claim.  The
        verifier re-analyzes ``source_code`` and uses the source-derived
        candidate and metadata for every subsequent check.
        """
        if not isinstance(candidate, CandidatePattern):
            return VerificationResult(False, "Not a candidate pattern")
        if not isinstance(source_code, str) or not isinstance(transformed_code, str):
            return VerificationResult(False, "Source and transformed code must be strings")

        if candidate.source_code and candidate.source_code != source_code:
            return VerificationResult(False, "Candidate source does not match supplied source")
        if candidate.source_digest and candidate.source_digest != _digest(source_code):
            return VerificationResult(
                False, "Candidate source digest does not match supplied source"
            )

        decision = self.policy.evaluate_verification(
            candidate.rule_id, verification_mode
        )
        if not decision.allowed:
            return VerificationResult(False, decision.reason)

        spec = get_rule_spec(candidate.rule_id)
        if spec is None or spec.rule_id is not candidate.rule_id:
            return VerificationResult(False, f"Unknown rule: {candidate.rule_id!r}")

        try:
            fresh_candidate = self._find_candidate_for_claim(source_code, candidate)
        except Exception as exc:  # noqa: BLE001 - untrusted input fails closed
            return VerificationResult(
                False, f"Source-derived candidate lookup failed closed: {exc}"
            )
        if fresh_candidate is None:
            return VerificationResult(
                False,
                "Candidate does not belong to the supplied original source",
            )

        hazards = self.safety_analyzer.check_candidate(fresh_candidate)
        if hazards:
            descriptions = "; ".join(
                f"{hazard.hazard_type}: {hazard.description}"
                for hazard in hazards
            )
            return VerificationResult(
                False,
                f"Source-derived safety analysis rejected candidate: {descriptions}",
            )

        original_code = self._normalize_code_for_parsing(fresh_candidate.original_code)
        transformed_code = self._normalize_code_for_parsing(transformed_code)
        if not original_code:
            return VerificationResult(False, "Original candidate source is empty")

        try:
            orig_ast = ast.parse(original_code)
            trans_ast = ast.parse(transformed_code)
        except Exception as exc:  # noqa: BLE001 - untrusted input fails closed
            return VerificationResult(False, f"Syntax check failed closed: {exc}")

        # Compilation checks syntax and bytecode validity only. It does not
        # execute the analyzed program.
        try:
            compile(self._wrap_for_compilation(original_code), "<kimiko>", "exec")
            compile(self._wrap_for_compilation(transformed_code), "<kimiko>", "exec")
        except Exception as exc:  # noqa: BLE001 - untrusted input fails closed
            return VerificationResult(False, f"Compilation or syntax check failed closed: {exc}")

        try:
            verified, notes = self._verify_structure(
                fresh_candidate, orig_ast, trans_ast, transformed_code
            )
        except Exception as exc:  # noqa: BLE001 - untrusted input fails closed
            return VerificationResult(False, f"Static verification failed closed: {exc}")

        if not verified:
            return VerificationResult(False, notes)

        evidence = VerificationEvidence._issue(
            rule_id=fresh_candidate.rule_id,
            original_source=source_code,
            # This is finalized to the complete transformed file after
            # splicing.  The temporary binding is the verified snippet and is
            # not valid for application until finalize_evidence is called.
            transformed_source=transformed_code,
            lineno=fresh_candidate.lineno,
            end_lineno=fresh_candidate.end_lineno,
            original_code=fresh_candidate.original_code,
            transformed_code=transformed_code,
            target_variable=fresh_candidate.target_variable,
            hazards=(),
            policy_status=decision.status,
            policy_reason="",
            verification_mode=verification_mode,
            notes=(
                f"Verified: static {fresh_candidate.rule_id.value} checks passed; "
                "runtime behavior was not executed or exhaustively proven"
            ),
        )
        return VerificationResult(True, evidence.notes, evidence)

    def verify_proposal(
        self,
        proposal: OptimizationProposal,
        *,
        source_code: str | None = None,
        candidate: CandidatePattern | None = None,
        verification_mode: VerificationMode = VerificationMode.STATIC,
    ) -> tuple[bool, str]:
        """Verify a proposal using static evidence.

        ``proposal.is_safe``, ``proposal.hazards`` and ``proposal.verified`` are
        deliberately ignored.  Callers must provide the original complete
        source, and either a candidate claim or enough proposal fields for the
        verifier to re-derive the candidate.  This compatibility method does
        not attach evidence; application must use ``verify_candidate``.
        """
        if not isinstance(proposal, OptimizationProposal):
            return False, "Not an optimization proposal"
        if verification_mode is VerificationMode.DYNAMIC:
            return False, (
                "Dynamic verification is unavailable in M0: no secure isolated "
                "execution environment is implemented"
            )
        if verification_mode is not VerificationMode.STATIC:
            return False, f"Unknown verification mode: {verification_mode!r}"
        if proposal.verification_mode is VerificationMode.DYNAMIC:
            return False, (
                "Dynamic verification is unavailable in M0: no secure isolated "
                "execution environment is implemented"
            )
        if proposal.verification_mode is not VerificationMode.STATIC:
            return False, f"Unknown verification mode: {proposal.verification_mode!r}"

        if source_code is None and candidate is not None:
            source_code = candidate.source_code

        if not isinstance(source_code, str):
            return False, (
                "Verification requires the exact original source; proposal "
                "safety flags are not evidence"
            )

        if candidate is None:
            try:
                candidate = self._find_candidate_for_proposal(source_code, proposal)
            except Exception as exc:  # noqa: BLE001 - untrusted input fails closed
                return False, f"Candidate lookup failed closed: {exc}"
            if candidate is None:
                return False, "Proposal candidate does not belong to original source"
        else:
            if not self._proposal_matches_candidate(proposal, candidate):
                return False, "Proposal does not correspond to the supplied candidate"

        result = self.verify_candidate(
            candidate,
            source_code,
            proposal.transformed_code,
            verification_mode=verification_mode,
        )
        return result.verified, result.notes

    def finalize_evidence(
        self,
        evidence: VerificationEvidence,
        candidate: CandidatePattern,
        original_source: str,
        transformed_source: str,
    ) -> VerificationEvidence:
        """Bind already-issued evidence to final complete source output.

        This is an internal transformer boundary.  It cannot create evidence
        from caller assertions; it only rebinds sealed evidence after checking
        the original digest and candidate identity.
        """
        if not isinstance(evidence, VerificationEvidence):
            raise TypeError("finalize_evidence requires sealed VerificationEvidence")
        if not isinstance(candidate, CandidatePattern):
            raise TypeError("finalize_evidence requires a CandidatePattern")
        if evidence.rule_id is not candidate.rule_id:
            raise ValueError("Evidence rule does not match candidate")
        if evidence.lineno != candidate.lineno:
            raise ValueError("Evidence location does not match candidate")
        if evidence.end_lineno != candidate.end_lineno:
            raise ValueError("Evidence end location does not match candidate")
        if evidence.original_code != candidate.original_code:
            raise ValueError("Evidence original code does not match candidate")
        if evidence.original_source_digest != _digest(original_source):
            raise ValueError("Evidence original source digest does not match")
        try:
            ast.parse(transformed_source)
        except SyntaxError as exc:
            raise ValueError(f"Final transformed source is not valid Python: {exc}") from exc
        return evidence._with_transformed_source(transformed_source)

    def verify_snippet_equivalence(
        self,
        original_code: str,
        transformed_code: str,
        contexts: list[dict[str, Any]],
        target_vars: list[str] | None = None,
    ) -> tuple[bool, str]:
        """Reject dynamic snippet equivalence requests in M0.

        This method is retained as a compatibility boundary. The old
        implementation executed both snippets. M0 has no secure isolation
        environment, so the request is rejected rather than approximated with
        an unsafe execution path.
        """
        del original_code, transformed_code, contexts, target_vars
        return (
            False,
            "Dynamic verification is unavailable in M0: no secure isolated "
            "execution environment is implemented",
        )

    def _find_candidate_for_claim(
        self, source_code: str, claim: CandidatePattern
    ) -> CandidatePattern | None:
        """Re-analyze source and return the candidate matching the claim."""
        candidates = CodeAnalyzer(source_code).find_candidates()
        for candidate in candidates:
            if (
                candidate.rule_id is claim.rule_id
                and candidate.lineno == claim.lineno
                and candidate.end_lineno == claim.end_lineno
                and candidate.original_code == claim.original_code
                and candidate.target_variable == claim.target_variable
            ):
                return candidate
        return None

    def _find_candidate_for_proposal(
        self, source_code: str, proposal: OptimizationProposal
    ) -> CandidatePattern | None:
        candidates = CodeAnalyzer(source_code).find_candidates()
        for candidate in candidates:
            if (
                candidate.rule_id is proposal.rule_id
                and candidate.lineno == proposal.lineno
                and candidate.original_code == proposal.original_code
                and candidate.target_variable == proposal.target_variable
            ):
                return candidate
        return None

    def _proposal_matches_candidate(
        self, proposal: OptimizationProposal, candidate: CandidatePattern
    ) -> bool:
        return (
            proposal.rule_id is candidate.rule_id
            and proposal.lineno == candidate.lineno
            and proposal.original_code == candidate.original_code
            and proposal.target_variable == candidate.target_variable
        )

    def _verify_structure(
        self,
        candidate: CandidatePattern,
        orig_ast: ast.AST,
        trans_ast: ast.AST,
        transformed_code: str,
    ) -> tuple[bool, str]:
        del transformed_code
        if candidate.rule_id is RuleID.LOOP_TO_COMP:
            return self._verify_loop_to_comp_structure(orig_ast, trans_ast, candidate)
        if candidate.rule_id is RuleID.DICT_GET:
            return self._verify_dict_get_structure(orig_ast, trans_ast, candidate)
        if candidate.rule_id is RuleID.LIST_TO_SET_IN:
            return self._verify_list_to_set_in_structure(orig_ast, trans_ast, candidate)
        if candidate.rule_id is RuleID.SET_COMP:
            return self._verify_set_comp_structure(orig_ast, trans_ast, candidate)
        if candidate.rule_id is RuleID.DICT_COMP:
            return self._verify_dict_comp_structure(orig_ast, trans_ast, candidate)
        if candidate.rule_id is RuleID.ANY_ALL_LOOP:
            return self._verify_any_all_loop_structure(orig_ast, trans_ast, candidate)
        if candidate.rule_id is RuleID.IDENTITY_COMPARE:
            return self._verify_identity_compare_structure(orig_ast, trans_ast, candidate)
        return False, f"Unknown rule: {candidate.rule_id!r}"

    def _verify_loop_to_comp_structure(
        self,
        orig_ast: ast.AST,
        trans_ast: ast.AST,
        candidate: CandidatePattern,
    ) -> tuple[bool, str]:
        """Verify LOOP_TO_COMP structural preconditions and output shape."""
        if not (isinstance(trans_ast, ast.Module) and len(trans_ast.body) == 1):
            return False, "Transformed code must be a single statement"

        assign = trans_ast.body[0]
        if not isinstance(assign, ast.Assign) or len(assign.targets) != 1:
            return False, "Transformed code must be a single assignment"

        target = assign.targets[0]
        if not isinstance(target, ast.Name):
            return False, "Transformed assignment must have a name target"
        if target.id != candidate.target_variable:
            return False, (
                f"Target variable mismatch: expected {candidate.target_variable}, "
                f"got {target.id}"
            )

        if not isinstance(assign.value, ast.ListComp):
            return False, "Transformed value must be a list comprehension"
        if len(assign.value.generators) != 1:
            return False, "List comprehension must have exactly one generator"

        generator = assign.value.generators[0]
        metadata = candidate.metadata
        loop_var = metadata.get("loop_var")
        iterable_node = metadata.get("iterable_node")
        elt_node = metadata.get("elt_node")
        cond_node = metadata.get("cond_node")

        if not isinstance(loop_var, str) or not isinstance(iterable_node, ast.AST):
            return False, "Missing loop metadata"
        if not isinstance(elt_node, ast.AST):
            return False, "Missing element metadata"
        if not (isinstance(generator.target, ast.Name) and generator.target.id == loop_var):
            return False, "Loop variable mismatch"
        if not self._nodes_equivalent(generator.iter, iterable_node):
            return False, "Iterable expression mismatch"
        if not self._nodes_equivalent(assign.value.elt, elt_node):
            return False, "Element expression mismatch"

        expected_ifs = 1 if cond_node is not None else 0
        if len(generator.ifs) != expected_ifs:
            return False, "Filter condition presence mismatch"
        if cond_node is not None and not self._nodes_equivalent(
            generator.ifs[0], cond_node
        ):
            return False, "Filter condition expression mismatch"

        expected_async = 1 if metadata.get("is_async", False) else 0
        if generator.is_async != expected_async:
            return False, "Async loop mode mismatch"

        if not isinstance(orig_ast, ast.Module):
            return False, "Original code must parse as a module"
        return True, "LOOP_TO_COMP structure verified"

    def _verify_dict_get_structure(
        self,
        orig_ast: ast.AST,
        trans_ast: ast.AST,
        candidate: CandidatePattern,
    ) -> tuple[bool, str]:
        """Verify DICT_GET structural preconditions and output shape."""
        del orig_ast
        if not (isinstance(trans_ast, ast.Module) and len(trans_ast.body) == 1):
            return False, "Transformed code must be a single statement"

        assign = trans_ast.body[0]
        if not isinstance(assign, ast.Assign) or len(assign.targets) != 1:
            return False, "Transformed code must be a single assignment"

        target = assign.targets[0]
        if not isinstance(target, ast.Name):
            return False, "Transformed assignment must have a name target"
        if target.id != candidate.target_variable:
            return False, (
                f"Target variable mismatch: expected {candidate.target_variable}, "
                f"got {target.id}"
            )

        if not isinstance(assign.value, ast.Call):
            return False, "Transformed value must be a call"
        call = assign.value
        if not (isinstance(call.func, ast.Attribute) and call.func.attr == "get"):
            return False, "Transformed value must be a .get() call"
        if len(call.args) != 2 or call.keywords:
            return False, ".get() must have exactly two positional arguments"

        metadata = candidate.metadata
        dict_node = metadata.get("dict_node")
        key_node = metadata.get("key_node")
        default_node = metadata.get("default_node")
        if not all(isinstance(node, ast.AST) for node in (dict_node, key_node, default_node)):
            return False, "Missing dict.get metadata"

        if not self._nodes_equivalent(call.func.value, dict_node):
            return False, "Dictionary expression mismatch"
        if not self._nodes_equivalent(call.args[0], key_node):
            return False, "Key argument mismatch"
        if not self._nodes_equivalent(call.args[1], default_node):
            return False, "Default argument mismatch"

        return True, "DICT_GET structure verified"

    def _verify_list_to_set_in_structure(
        self,
        orig_ast: ast.AST,
        trans_ast: ast.AST,
        candidate: CandidatePattern,
    ) -> tuple[bool, str]:
        """Verify LIST_TO_SET_IN structural equivalence and operator identity."""
        if not (isinstance(orig_ast, ast.Module) and len(orig_ast.body) == 1):
            return False, "Original code must be a single expression"
        if not (isinstance(trans_ast, ast.Module) and len(trans_ast.body) == 1):
            return False, "Transformed code must be a single expression"

        orig_expr = orig_ast.body[0]
        trans_expr = trans_ast.body[0]
        if not isinstance(orig_expr, ast.Expr) or not isinstance(trans_expr, ast.Expr):
            return False, "Both must be expression statements"

        orig_compare = orig_expr.value
        trans_compare = trans_expr.value
        if not isinstance(orig_compare, ast.Compare) or not isinstance(
            trans_compare, ast.Compare
        ):
            return False, "Both must be comparisons"

        if ast.dump(orig_compare.left) != ast.dump(trans_compare.left):
            return False, "Left operand must be identical"
        if len(orig_compare.ops) != 1 or len(trans_compare.ops) != 1:
            return False, "Both must have exactly one operator"
        if not isinstance(orig_compare.ops[0], (ast.In, ast.NotIn)):
            return False, "Original comparison must be In or NotIn"
        if type(orig_compare.ops[0]) is not type(trans_compare.ops[0]):
            return False, "Operators must be identical"
        if len(orig_compare.comparators) != 1 or len(trans_compare.comparators) != 1:
            return False, "Both must have exactly one comparator"

        orig_comp = orig_compare.comparators[0]
        trans_comp = trans_compare.comparators[0]
        if not isinstance(orig_comp, ast.List) or not isinstance(trans_comp, ast.Set):
            return False, "Original must be a list, transformed must be a set"

        try:
            orig_values = ast.literal_eval(orig_comp)
            trans_values = ast.literal_eval(trans_comp)
            orig_set = set(orig_values)
        except (TypeError, ValueError, SyntaxError) as exc:
            return False, f"Failed to evaluate literals: {exc}"

        if orig_set != trans_values:
            return False, f"Set contents don't match list: {orig_values} vs {trans_values}"

        metadata = candidate.metadata
        if not isinstance(metadata.get("list_node"), ast.List):
            return False, "Candidate is not backed by a list literal"
        return True, "LIST_TO_SET_IN structure verified"

    def _verify_set_comp_structure(
        self,
        orig_ast: ast.AST,
        trans_ast: ast.AST,
        candidate: CandidatePattern,
    ) -> tuple[bool, str]:
        """Verify SET_COMP structural equivalence."""
        del orig_ast
        if not (isinstance(trans_ast, ast.Module) and len(trans_ast.body) == 1):
            return False, "Transformed code must be a single statement"

        assign = trans_ast.body[0]
        if not isinstance(assign, ast.Assign):
            return False, "Transformed code must be an assignment"
        if not isinstance(assign.value, ast.SetComp):
            return False, "Transformed value must be a set comprehension"
        if len(assign.targets) != 1 or not isinstance(assign.targets[0], ast.Name):
            return False, "Transformed assignment must have a single name target"
        if assign.targets[0].id != candidate.target_variable:
            return False, (
                f"Target variable mismatch: expected {candidate.target_variable}, "
                f"got {assign.targets[0].id}"
            )

        metadata = candidate.metadata
        loop_var = metadata.get("loop_var")
        iterable_node = metadata.get("iterable_node")
        elt_node = metadata.get("elt_node")
        cond_node = metadata.get("cond_node")
        if not isinstance(loop_var, str) or not isinstance(iterable_node, ast.AST):
            return False, "Missing set-comprehension loop metadata"
        if not isinstance(elt_node, ast.AST):
            return False, "Missing set-comprehension element metadata"
        if cond_node is not None and not isinstance(cond_node, ast.AST):
            return False, "Invalid set-comprehension condition metadata"

        value = assign.value
        if len(value.generators) != 1:
            return False, "Set comprehension must have exactly one generator"
        generator = value.generators[0]
        if not (isinstance(generator.target, ast.Name) and generator.target.id == loop_var):
            return False, "Set-comprehension loop variable mismatch"
        if not self._nodes_equivalent(generator.iter, iterable_node):
            return False, "Set-comprehension iterable expression mismatch"
        if not self._nodes_equivalent(value.elt, elt_node):
            return False, "Set-comprehension element expression mismatch"
        expected_ifs = 1 if cond_node is not None else 0
        if len(generator.ifs) != expected_ifs:
            return False, "Set-comprehension filter condition presence mismatch"
        if cond_node is not None and not self._nodes_equivalent(
            generator.ifs[0], cond_node
        ):
            return False, "Set-comprehension filter condition expression mismatch"
        expected_async = 1 if metadata.get("is_async", False) else 0
        if generator.is_async != expected_async:
            return False, "Set-comprehension async loop mode mismatch"

        return True, "SET_COMP structure verified"

    def _verify_dict_comp_structure(
        self,
        orig_ast: ast.AST,
        trans_ast: ast.AST,
        candidate: CandidatePattern,
    ) -> tuple[bool, str]:
        """Verify DICT_COMP structural equivalence."""
        del orig_ast
        if not (isinstance(trans_ast, ast.Module) and len(trans_ast.body) == 1):
            return False, "Transformed code must be a single statement"

        assign = trans_ast.body[0]
        if not isinstance(assign, ast.Assign):
            return False, "Transformed code must be an assignment"
        if not isinstance(assign.value, ast.DictComp):
            return False, "Transformed value must be a dict comprehension"
        if len(assign.targets) != 1 or not isinstance(assign.targets[0], ast.Name):
            return False, "Transformed assignment must have a single name target"
        if assign.targets[0].id != candidate.target_variable:
            return False, (
                f"Target variable mismatch: expected {candidate.target_variable}, "
                f"got {assign.targets[0].id}"
            )

        metadata = candidate.metadata
        key_var = metadata.get("key_var")
        val_var = metadata.get("val_var")
        iterable_node = metadata.get("iterable_node")
        value_node = metadata.get("value_node")
        if not (
            isinstance(key_var, str)
            and isinstance(val_var, str)
            and isinstance(iterable_node, ast.AST)
            and isinstance(value_node, ast.AST)
        ):
            return False, "Missing dict-comprehension metadata"

        value = assign.value
        if len(value.generators) != 1:
            return False, "Dict comprehension must have exactly one generator"
        generator = value.generators[0]
        if not (
            isinstance(generator.target, ast.Tuple)
            and len(generator.target.elts) == 2
            and all(isinstance(elt, ast.Name) for elt in generator.target.elts)
        ):
            return False, "Dict-comprehension loop target must be a key/value tuple"
        target_names: list[str] = []
        for element in generator.target.elts:
            if not isinstance(element, ast.Name):
                return False, "Dict-comprehension loop target must be a key/value tuple"
            target_names.append(element.id)
        if target_names != [key_var, val_var]:
            return False, "Dict-comprehension loop variable mismatch"
        if not self._nodes_equivalent(generator.iter, iterable_node):
            return False, "Dict-comprehension iterable expression mismatch"
        if not (isinstance(value.key, ast.Name) and value.key.id == key_var):
            return False, "Dict-comprehension key expression mismatch"
        if not self._nodes_equivalent(value.value, value_node):
            return False, "Dict-comprehension value expression mismatch"
        if generator.ifs:
            return False, "Dict comprehension must not add a filter condition"
        expected_async = 1 if metadata.get("is_async", False) else 0
        if generator.is_async != expected_async:
            return False, "Dict-comprehension async loop mode mismatch"

        return True, "DICT_COMP structure verified"

    def _verify_any_all_loop_structure(
        self,
        orig_ast: ast.AST,
        trans_ast: ast.AST,
        candidate: CandidatePattern,
    ) -> tuple[bool, str]:
        """Verify ANY_ALL_LOOP structural equivalence."""
        del orig_ast
        if not (isinstance(trans_ast, ast.Module) and len(trans_ast.body) == 1):
            return False, "Transformed code must be a single statement"

        assign = trans_ast.body[0]
        if not isinstance(assign, ast.Assign):
            return False, "Transformed code must be an assignment"
        if not isinstance(assign.value, ast.Call):
            return False, "Transformed code must be a call"

        call = assign.value
        if not isinstance(call.func, ast.Name) or call.func.id not in ("any", "all"):
            return False, "Transformed value must be a call to any() or all()"
        if len(call.args) != 1 or call.keywords:
            return False, "any()/all() must have exactly one positional argument"
        if not isinstance(call.args[0], ast.GeneratorExp):
            return False, "any()/all() argument must be a generator expression"
        if len(assign.targets) != 1 or not isinstance(assign.targets[0], ast.Name):
            return False, "Transformed assignment must have a single name target"
        if assign.targets[0].id != candidate.target_variable:
            return False, (
                f"Target variable mismatch: expected {candidate.target_variable}, "
                f"got {assign.targets[0].id}"
            )

        metadata = candidate.metadata
        loop_var = metadata.get("loop_var")
        iterable_node = metadata.get("iterable_node")
        cond_node = metadata.get("cond_node")
        if not (
            isinstance(loop_var, str)
            and isinstance(iterable_node, ast.AST)
            and isinstance(cond_node, ast.AST)
        ):
            return False, "Missing any/all loop metadata"
        expected_func = "any" if metadata.get("is_any") else "all"
        if call.func.id != expected_func:
            return False, "any()/all() function does not match accumulator semantics"

        generator = call.args[0]
        if len(generator.generators) != 1:
            return False, "Generator expression must have exactly one generator"
        inner = generator.generators[0]
        if not (isinstance(inner.target, ast.Name) and inner.target.id == loop_var):
            return False, "Generator loop variable mismatch"
        if not self._nodes_equivalent(inner.iter, iterable_node):
            return False, "Generator iterable expression mismatch"
        if len(inner.ifs) != 1:
            return False, "Generator must contain the original condition"
        if not (
            isinstance(generator.elt, ast.Constant) and generator.elt.value is True
        ):
            return False, "Generator element must be True"
        if not self._nodes_equivalent(inner.ifs[0], cond_node):
            return False, "Generator condition mismatch"

        return True, "ANY_ALL_LOOP structure verified"

    def _verify_identity_compare_structure(
        self,
        orig_ast: ast.AST,
        trans_ast: ast.AST,
        candidate: CandidatePattern,
    ) -> tuple[bool, str]:
        """Verify IDENTITY_COMPARE structural equivalence."""
        del candidate
        if not (isinstance(orig_ast, ast.Module) and len(orig_ast.body) == 1):
            return False, "Original code must be a single expression"
        if not (isinstance(trans_ast, ast.Module) and len(trans_ast.body) == 1):
            return False, "Transformed code must be a single expression"

        orig_expr = orig_ast.body[0]
        trans_expr = trans_ast.body[0]
        if not isinstance(orig_expr, ast.Expr) or not isinstance(trans_expr, ast.Expr):
            return False, "Both must be expression statements"

        orig_compare = orig_expr.value
        trans_compare = trans_expr.value
        if not isinstance(orig_compare, ast.Compare) or not isinstance(
            trans_compare, ast.Compare
        ):
            return False, "Both must be comparisons"
        if ast.dump(orig_compare.left) != ast.dump(trans_compare.left):
            return False, "Left operand must be identical"
        if len(orig_compare.ops) != 1 or len(trans_compare.ops) != 1:
            return False, "Both must have exactly one operator"

        orig_op = orig_compare.ops[0]
        trans_op = trans_compare.ops[0]
        if not isinstance(orig_op, (ast.Eq, ast.NotEq)):
            return False, "Original comparison must be == or !="
        expected_trans_op = ast.Is if isinstance(orig_op, ast.Eq) else ast.IsNot
        if not isinstance(trans_op, expected_trans_op):
            return False, (
                "Operator must be Is"
                if isinstance(orig_op, ast.Eq)
                else "Operator must be IsNot"
            )
        if len(orig_compare.comparators) != 1 or len(trans_compare.comparators) != 1:
            return False, "Both must have exactly one comparator"
        if not isinstance(orig_compare.comparators[0], ast.Constant):
            return False, "Comparator must be a literal constant"
        if not (
            orig_compare.comparators[0].value is None
            or orig_compare.comparators[0].value is True
            or orig_compare.comparators[0].value is False
        ):
            return False, "Comparator must be None, True, or False"
        if ast.dump(orig_compare.comparators[0]) != ast.dump(
            trans_compare.comparators[0]
        ):
            return False, "Comparators must be identical"

        return True, "IDENTITY_COMPARE structure verified"

    def _nodes_equivalent(self, node1: ast.AST | None, node2: ast.AST | None) -> bool:
        """Return True when two AST nodes are structurally equivalent."""
        if not isinstance(node1, ast.AST) or not isinstance(node2, ast.AST):
            return False
        try:
            return ast.dump(node1, include_attributes=False) == ast.dump(
                node2, include_attributes=False
            )
        except (TypeError, ValueError):
            return False

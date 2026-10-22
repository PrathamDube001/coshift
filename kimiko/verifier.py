"""Static verification module.

Kimiko never executes analyzed source code while verifying a proposal. This
module performs syntax compilation and rule-specific structural checks only.

These checks can show that a generated snippet has the expected shape and that
its expression nodes were copied from the original candidate. They are *not* a
formal proof of semantic equivalence. In particular, runtime behavior that
depends on external names, user-defined operators, custom iterables, or
exception timing is not evaluated here.
"""

import ast
import textwrap
from typing import Any

from kimiko.models import OptimizationProposal, RuleID


class EquivalenceVerifier:
    """Verifies the structure of optimization proposals without executing code."""

    @staticmethod
    def _normalize_code_for_parsing(code: str) -> str:
        """Normalize a candidate snippet so it can be parsed on its own."""
        return textwrap.dedent(code).strip()

    @staticmethod
    def _wrap_for_compilation(code: str) -> str:
        """Wrap async constructs so the syntax can be compiled at module level."""
        if "async for" in code or "await " in code:
            indented = textwrap.indent(code, "    ")
            return f"async def _kimiko_async_wrapper():\n{indented}"
        return code

    def verify_proposal(self, proposal: OptimizationProposal) -> tuple[bool, str]:
        """Verify a proposal with static checks only.

        Returns:
            ``(verified, notes)``. ``verified`` means the static checks passed.
            It does not mean runtime equivalence has been demonstrated.
        """
        if not proposal.is_safe:
            return False, "Cannot verify unsafe proposal"

        original_code = self._normalize_code_for_parsing(proposal.original_code)
        transformed_code = self._normalize_code_for_parsing(proposal.transformed_code)

        try:
            orig_ast = ast.parse(original_code)
            trans_ast = ast.parse(transformed_code)
        except SyntaxError as exc:
            return False, f"Syntax check failed: {exc.msg}"

        try:
            # compile() produces bytecode; it does not execute the source.
            compile(self._wrap_for_compilation(original_code), "<kimiko>", "exec")
            compile(self._wrap_for_compilation(transformed_code), "<kimiko>", "exec")
        except (SyntaxError, TypeError, ValueError) as exc:
            return False, f"Compilation or syntax check failed: {exc}"

        if proposal.rule_id == RuleID.LOOP_TO_COMP:
            verified, notes = self._verify_loop_to_comp_structure(
                orig_ast, trans_ast, proposal
            )
        elif proposal.rule_id == RuleID.DICT_GET:
            verified, notes = self._verify_dict_get_structure(
                orig_ast, trans_ast, proposal
            )
        elif proposal.rule_id == RuleID.LIST_TO_SET_IN:
            verified, notes = self._verify_list_to_set_in_structure(
                orig_ast, trans_ast, proposal
            )
        elif proposal.rule_id == RuleID.SET_COMP:
            verified, notes = self._verify_set_comp_structure(
                orig_ast, trans_ast, proposal
            )
        elif proposal.rule_id == RuleID.DICT_COMP:
            verified, notes = self._verify_dict_comp_structure(
                orig_ast, trans_ast, proposal
            )
        elif proposal.rule_id == RuleID.ANY_ALL_LOOP:
            verified, notes = self._verify_any_all_loop_structure(
                orig_ast, trans_ast, proposal
            )
        elif proposal.rule_id == RuleID.IDENTITY_COMPARE:
            verified, notes = self._verify_identity_compare_structure(
                orig_ast, trans_ast, proposal
            )
        else:
            return False, f"Unknown rule: {proposal.rule_id}"

        if not verified:
            return False, notes

        return (
            True,
            "Static checks passed; runtime equivalence was not evaluated. "
            "This is not a formal proof of semantic equivalence.",
        )

    def _verify_loop_to_comp_structure(
        self, orig_ast: ast.AST, trans_ast: ast.AST, proposal: OptimizationProposal
    ) -> tuple[bool, str]:
        """Verify LOOP_TO_COMP has the shape described by the candidate metadata."""
        if not (isinstance(trans_ast, ast.Module) and len(trans_ast.body) == 1):
            return False, "Transformed code must be a single statement"

        assign = trans_ast.body[0]
        if not isinstance(assign, ast.Assign):
            return False, "Transformed code must be an assignment"

        if not isinstance(assign.value, ast.ListComp):
            return False, "Transformed value must be a list comprehension"

        if len(assign.targets) != 1 or not isinstance(assign.targets[0], ast.Name):
            return False, "Transformed assignment must have single name target"

        target_name = assign.targets[0].id
        if target_name != proposal.target_variable:
            return False, (
                f"Target variable mismatch: expected {proposal.target_variable}, "
                f"got {target_name}"
            )

        metadata = proposal.metadata
        generators = assign.value.generators
        if len(generators) != 1:
            return False, "Comprehension must have exactly one generator"

        generator = generators[0]
        expected_loop_var = metadata.get("loop_var")
        if not isinstance(generator.target, ast.Name):
            return False, "Comprehension target must be a name"
        if expected_loop_var and generator.target.id != expected_loop_var:
            return False, "Comprehension loop variable does not match candidate"

        if not self._nodes_equivalent(generator.iter, metadata.get("iterable_node")):
            return False, "Comprehension iterable does not match original"

        if not self._nodes_equivalent(assign.value.elt, metadata.get("elt_node")):
            return False, "Comprehension element does not match original append value"

        cond_node = metadata.get("cond_node")
        if cond_node is None:
            if generator.ifs:
                return False, "Comprehension has an unexpected filter"
        elif len(generator.ifs) != 1 or not self._nodes_equivalent(
            generator.ifs[0], cond_node
        ):
            return False, "Comprehension filter does not match original condition"

        expected_async = bool(metadata.get("is_async", False))
        if bool(generator.is_async) != expected_async:
            return False, "Comprehension async mode does not match the original loop"

        orig_loads = {
            node.id
            for node in ast.walk(orig_ast)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
        }
        trans_loads = {
            node.id
            for node in ast.walk(assign.value)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
        }
        loop_var = generator.target.id if isinstance(generator.target, ast.Name) else None
        extra_loads = trans_loads - orig_loads
        if loop_var:
            extra_loads.discard(loop_var)
        if extra_loads:
            return False, f"Comprehension loads variables not in original: {extra_loads}"

        return True, "LOOP_TO_COMP structure verified"

    def _verify_dict_get_structure(
        self, orig_ast: ast.AST, trans_ast: ast.AST, proposal: OptimizationProposal
    ) -> tuple[bool, str]:
        """Verify DICT_GET preserves the mapping, key, default, and target."""
        if not (isinstance(trans_ast, ast.Module) and len(trans_ast.body) == 1):
            return False, "Transformed code must be a single statement"

        assign = trans_ast.body[0]
        if not isinstance(assign, ast.Assign):
            return False, "Transformed code must be an assignment"

        if len(assign.targets) != 1 or not isinstance(assign.targets[0], ast.Name):
            return False, "Transformed assignment must have single name target"

        target_name = assign.targets[0].id
        if target_name != proposal.target_variable:
            return False, (
                f"Target variable mismatch: expected {proposal.target_variable}, "
                f"got {target_name}"
            )

        if not isinstance(assign.value, ast.Call):
            return False, "Transformed value must be a call"

        call = assign.value
        if not (isinstance(call.func, ast.Attribute) and call.func.attr == "get"):
            return False, "Transformed value must be a .get() call"

        if len(call.args) != 2:
            return False, ".get() must have exactly 2 arguments (key, default)"

        metadata = proposal.metadata
        if not self._nodes_equivalent(call.func.value, metadata.get("dict_node")):
            return False, "Mapping expression does not match the original"

        if not self._nodes_equivalent(call.args[0], metadata.get("key_node")):
            return False, "Key argument does not match the original key"

        if not self._nodes_equivalent(call.args[1], metadata.get("default_node")):
            return False, "Default argument does not match the original default"

        return True, "DICT_GET structure verified"

    def _verify_list_to_set_in_structure(
        self, orig_ast: ast.AST, trans_ast: ast.AST, proposal: OptimizationProposal
    ) -> tuple[bool, str]:
        """Verify LIST_TO_SET_IN preserves the comparison and literal contents."""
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

        if not self._nodes_equivalent(orig_compare.left, trans_compare.left):
            return False, "Left operand must be identical"

        if len(orig_compare.ops) != 1 or len(trans_compare.ops) != 1:
            return False, "Both must have exactly one operator"

        if type(orig_compare.ops[0]) is not type(trans_compare.ops[0]):
            return False, "Operators must be identical"

        if len(orig_compare.comparators) != 1 or len(trans_compare.comparators) != 1:
            return False, "Both must have exactly one comparator"

        orig_comp = orig_compare.comparators[0]
        trans_comp = trans_compare.comparators[0]

        if not isinstance(orig_comp, ast.List) or not isinstance(trans_comp, ast.Set):
            return False, "Original must be list, transformed must be set"

        try:
            orig_values = ast.literal_eval(orig_comp)
            trans_values = ast.literal_eval(trans_comp)
            if set(orig_values) != trans_values:
                return False, (
                    f"Set contents don't match list: {orig_values} vs {trans_values}"
                )
        except (ValueError, SyntaxError, TypeError) as exc:
            return False, f"Failed to evaluate literals: {exc}"

        return True, "LIST_TO_SET_IN structure verified"

    def _verify_set_comp_structure(
        self, orig_ast: ast.AST, trans_ast: ast.AST, proposal: OptimizationProposal
    ) -> tuple[bool, str]:
        """Verify SET_COMP has the shape described by the candidate metadata."""
        if not (isinstance(trans_ast, ast.Module) and len(trans_ast.body) == 1):
            return False, "Transformed code must be a single statement"

        assign = trans_ast.body[0]
        if not isinstance(assign, ast.Assign):
            return False, "Transformed code must be an assignment"

        if not isinstance(assign.value, ast.SetComp):
            return False, "Transformed value must be a set comprehension"

        if len(assign.targets) != 1 or not isinstance(assign.targets[0], ast.Name):
            return False, "Transformed assignment must have single name target"

        target_name = assign.targets[0].id
        if target_name != proposal.target_variable:
            return False, (
                f"Target variable mismatch: expected {proposal.target_variable}, "
                f"got {target_name}"
            )

        metadata = proposal.metadata
        generators = assign.value.generators
        if len(generators) != 1:
            return False, "Comprehension must have exactly one generator"

        generator = generators[0]
        expected_loop_var = metadata.get("loop_var")
        if not isinstance(generator.target, ast.Name):
            return False, "Comprehension target must be a name"
        if expected_loop_var and generator.target.id != expected_loop_var:
            return False, "Comprehension loop variable does not match candidate"

        if not self._nodes_equivalent(generator.iter, metadata.get("iterable_node")):
            return False, "Comprehension iterable does not match original"
        if not self._nodes_equivalent(assign.value.elt, metadata.get("elt_node")):
            return False, "Comprehension element does not match original add() value"

        cond_node = metadata.get("cond_node")
        if cond_node is None:
            if generator.ifs:
                return False, "Comprehension has an unexpected filter"
        elif len(generator.ifs) != 1 or not self._nodes_equivalent(
            generator.ifs[0], cond_node
        ):
            return False, "Comprehension filter does not match original condition"

        expected_async = bool(metadata.get("is_async", False))
        if bool(generator.is_async) != expected_async:
            return False, "Comprehension async mode does not match the original loop"

        orig_loads = {
            node.id
            for node in ast.walk(orig_ast)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
        }
        trans_loads = {
            node.id
            for node in ast.walk(assign.value)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
        }
        loop_var = generator.target.id if isinstance(generator.target, ast.Name) else None
        extra_loads = trans_loads - orig_loads
        if loop_var:
            extra_loads.discard(loop_var)
        if extra_loads:
            return False, f"Comprehension loads variables not in original: {extra_loads}"

        return True, "SET_COMP structure verified"

    def _verify_dict_comp_structure(
        self, orig_ast: ast.AST, trans_ast: ast.AST, proposal: OptimizationProposal
    ) -> tuple[bool, str]:
        """Verify DICT_COMP preserves key and value expressions."""
        if not (isinstance(trans_ast, ast.Module) and len(trans_ast.body) == 1):
            return False, "Transformed code must be a single statement"

        assign = trans_ast.body[0]
        if not isinstance(assign, ast.Assign):
            return False, "Transformed code must be an assignment"

        if not isinstance(assign.value, ast.DictComp):
            return False, "Transformed value must be a dict comprehension"

        if len(assign.targets) != 1 or not isinstance(assign.targets[0], ast.Name):
            return False, "Transformed assignment must have single name target"

        target_name = assign.targets[0].id
        if target_name != proposal.target_variable:
            return False, (
                f"Target variable mismatch: expected {proposal.target_variable}, "
                f"got {target_name}"
            )

        metadata = proposal.metadata
        generators = assign.value.generators
        if len(generators) != 1:
            return False, "Comprehension must have exactly one generator"

        generator = generators[0]
        key_var = metadata.get("key_var")
        val_var = metadata.get("val_var")
        if not isinstance(generator.target, ast.Tuple) or len(generator.target.elts) != 2:
            return False, "Comprehension target must be a key/value tuple"

        target_names = [
            element.id if isinstance(element, ast.Name) else None
            for element in generator.target.elts
        ]
        if target_names != [key_var, val_var]:
            return False, "Comprehension key/value targets do not match candidate"

        if not self._nodes_equivalent(generator.iter, metadata.get("iterable_node")):
            return False, "Comprehension iterable does not match original"
        if not self._nodes_equivalent(
            assign.value.key, ast.Name(id=key_var, ctx=ast.Load())
        ):
            return False, "Comprehension key does not match candidate"
        if not self._nodes_equivalent(assign.value.value, metadata.get("value_node")):
            return False, "Comprehension value does not match original assignment"

        expected_async = bool(metadata.get("is_async", False))
        if bool(generator.is_async) != expected_async:
            return False, "Comprehension async mode does not match the original loop"

        orig_loads = {
            node.id
            for node in ast.walk(orig_ast)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
        }
        trans_loads = {
            node.id
            for node in ast.walk(assign.value)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
        }
        extra_loads = trans_loads - orig_loads - {key_var, val_var}
        if extra_loads:
            return False, f"Comprehension loads variables not in original: {extra_loads}"

        return True, "DICT_COMP structure verified"

    def _verify_any_all_loop_structure(
        self, orig_ast: ast.AST, trans_ast: ast.AST, proposal: OptimizationProposal
    ) -> tuple[bool, str]:
        """Verify ANY_ALL_LOOP has the expected generator shape."""
        if proposal.metadata.get("is_async", False):
            return False, "Any/all loops cannot be verified for async iteration"

        if not (isinstance(trans_ast, ast.Module) and len(trans_ast.body) == 1):
            return False, "Transformed code must be a single statement"

        assign = trans_ast.body[0]
        if not isinstance(assign, ast.Assign):
            return False, "Transformed code must be an assignment"

        if not isinstance(assign.value, ast.Call):
            return False, "Transformed code must be a call"

        call = assign.value
        if not isinstance(call.func, ast.Name):
            return False, "Transformed value must be a call to any() or all()"
        if call.func.id not in ("any", "all"):
            return False, "Transformed value must be a call to any() or all()"

        if len(call.args) != 1:
            return False, "any()/all() must have exactly 1 argument"

        gen = call.args[0]
        if not isinstance(gen, ast.GeneratorExp):
            return False, "any()/all() argument must be a generator expression"

        if len(assign.targets) != 1 or not isinstance(assign.targets[0], ast.Name):
            return False, "Transformed assignment must have single name target"

        target_name = assign.targets[0].id
        if target_name != proposal.target_variable:
            return False, (
                f"Target variable mismatch: expected {proposal.target_variable}, "
                f"got {target_name}"
            )

        metadata = proposal.metadata
        generators = gen.generators
        if len(generators) != 1:
            return False, "Generator must have exactly one for-clause"

        generator = generators[0]
        expected_loop_var = metadata.get("loop_var")
        if not isinstance(generator.target, ast.Name):
            return False, "Generator target must be a name"
        if expected_loop_var and generator.target.id != expected_loop_var:
            return False, "Generator loop variable does not match candidate"

        if not self._nodes_equivalent(generator.iter, metadata.get("iterable_node")):
            return False, "Generator iterable does not match original"

        cond_node = metadata.get("cond_node")
        if cond_node is None or len(generator.ifs) != 1 or not self._nodes_equivalent(
            generator.ifs[0], cond_node
        ):
            return False, "Generator filter does not match original condition"

        if not (
            isinstance(gen.elt, ast.Constant) and gen.elt.value is True
        ):
            return False, "Generator element must be the constant True"

        orig_loads = {
            node.id
            for node in ast.walk(orig_ast)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
        }
        trans_loads = {
            node.id
            for node in ast.walk(assign.value)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
        }
        loop_var = generator.target.id if isinstance(generator.target, ast.Name) else None
        extra_loads = trans_loads - orig_loads - {call.func.id}
        if loop_var:
            extra_loads.discard(loop_var)
        if extra_loads:
            return False, f"Generator loads variables not in original: {extra_loads}"

        return True, "ANY_ALL_LOOP structure verified"

    def _verify_identity_compare_structure(
        self, orig_ast: ast.AST, trans_ast: ast.AST, proposal: OptimizationProposal
    ) -> tuple[bool, str]:
        """Verify IDENTITY_COMPARE only rewrites the comparison operator."""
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

        if not self._nodes_equivalent(orig_compare.left, trans_compare.left):
            return False, "Left operand must be identical"

        if len(orig_compare.ops) != 1 or len(trans_compare.ops) != 1:
            return False, "Both must have exactly one operator"

        orig_op = orig_compare.ops[0]
        trans_op = trans_compare.ops[0]

        expected_trans_op = ast.Is if isinstance(orig_op, ast.Eq) else ast.IsNot
        if not isinstance(trans_op, expected_trans_op):
            return False, (
                f"Operator must be {'Is' if isinstance(orig_op, ast.Eq) else 'IsNot'}"
            )

        if len(orig_compare.comparators) != 1 or len(trans_compare.comparators) != 1:
            return False, "Both must have exactly one comparator"

        if not self._nodes_equivalent(
            orig_compare.comparators[0], trans_compare.comparators[0]
        ):
            return False, "Comparators must be identical"

        return True, "IDENTITY_COMPARE structure verified"

    def verify_snippet_equivalence(
        self,
        original_code: str,
        transformed_code: str,
        contexts: list[dict[str, Any]],
        target_vars: list[str] | None = None,
    ) -> tuple[bool, str]:
        """Fail closed: runtime snippet execution is intentionally disabled."""
        return (
            False,
            "Runtime execution is disabled: snippet equivalence was not evaluated. "
            "The API never executes submitted source.",
        )

    def _nodes_equivalent(self, node1: ast.AST | None, node2: ast.AST | None) -> bool:
        """Check if two AST nodes are structurally equivalent."""
        if node1 is None or node2 is None:
            return node1 is node2
        try:
            return ast.dump(node1, include_attributes=False) == ast.dump(
                node2, include_attributes=False
            )
        except Exception:
            return False

"""Safety analysis module.

This module detects side effects, mutations, exceptions, and semantic hazards
for candidate optimization patterns.
"""

import ast
from kimiko.models import CandidatePattern, RuleID, SafetyHazard


class SafetyAnalyzer:
    """Analyzes candidate patterns for safety hazards."""

    def check_candidate(self, candidate: CandidatePattern) -> list[SafetyHazard]:
        """Analyze a candidate pattern and return any safety hazards."""
        hazards: list[SafetyHazard] = []

        if candidate.rule_id == RuleID.LOOP_TO_COMP:
            hazards.extend(self._check_loop_to_comp_safety(candidate))
        elif candidate.rule_id == RuleID.DICT_GET:
            hazards.extend(self._check_dict_get_safety(candidate))
        elif candidate.rule_id == RuleID.LIST_TO_SET_IN:
            hazards.extend(self._check_list_to_set_in_safety(candidate))
        elif candidate.rule_id in (RuleID.SET_COMP, RuleID.DICT_COMP):
            hazards.extend(self._check_set_dict_comp_safety(candidate))
        elif candidate.rule_id == RuleID.ANY_ALL_LOOP:
            hazards.extend(self._check_any_all_loop_safety(candidate))
        elif candidate.rule_id == RuleID.IDENTITY_COMPARE:
            hazards.extend(self._check_identity_compare_safety(candidate))

        return hazards

    def _check_loop_to_comp_safety(self, candidate: CandidatePattern) -> list[SafetyHazard]:
        """Check safety of loop-to-comprehension transformation."""
        hazards: list[SafetyHazard] = []
        metadata = candidate.metadata

        loop_var = metadata.get("loop_var")
        iterable_node = metadata.get("iterable_node")
        elt_node = metadata.get("elt_node")
        cond_node = metadata.get("cond_node")
        enclosing_scope = metadata.get("enclosing_scope_node")

        # SCOPE_LEAK: Check if loop_var is used after the loop
        if loop_var:
            if self._is_name_used_after(candidate, loop_var):
                hazards.append(SafetyHazard(
                    hazard_type="SCOPE_LEAK",
                    description=f"Loop variable '{loop_var}' is used after the loop; comprehension would not leak it",
                    lineno=candidate.lineno,
                ))
            # Also check if nested inside another loop that reads loop_var
            if enclosing_scope and self._is_nested_in_loop_reading_var(enclosing_scope, loop_var):
                hazards.append(SafetyHazard(
                    hazard_type="SCOPE_LEAK",
                    description=f"Loop variable '{loop_var}' is read by outer loop; comprehension would change scope",
                    lineno=candidate.lineno,
                ))

        # SELF_REFERENCE: Check if target_variable is referenced in iterable, elt, or cond
        target_var = candidate.target_variable
        if target_var:
            for node, node_name in [(iterable_node, "iterable"), (elt_node, "element"), (cond_node, "condition")]:
                if node and self._contains_name_load(node, target_var):
                    hazards.append(SafetyHazard(
                        hazard_type="SELF_REFERENCE",
                        description=f"Target list '{target_var}' is referenced in {node_name}; comprehension would change semantics",
                        lineno=candidate.lineno,
                    ))

        # ITERABLE_MUTATION_OR_YIELD / SIDE_EFFECT_HAZARD
        for node, node_name in [(elt_node, "element"), (cond_node, "condition")]:
            if node:
                if self._contains_yield_await_namedexpr(node):
                    hazards.append(SafetyHazard(
                        hazard_type="SIDE_EFFECT_HAZARD",
                        description=f"Yield/await/walrus operator in {node_name} has side effects",
                        lineno=candidate.lineno,
                    ))
                if iterable_node and self._calls_method_on(node, iterable_node, {"append", "pop", "remove", "clear", "extend", "insert", "sort", "reverse"}):
                    hazards.append(SafetyHazard(
                        hazard_type="SIDE_EFFECT_HAZARD",
                        description=f"{node_name} mutates the iterable being iterated over",
                        lineno=candidate.lineno,
                    ))

        return hazards

    def _check_dict_get_safety(self, candidate: CandidatePattern) -> list[SafetyHazard]:
        """Check safety of dict.get() transformation."""
        hazards: list[SafetyHazard] = []
        metadata = candidate.metadata

        default_node = metadata.get("default_node")
        key_node = metadata.get("key_node")
        dict_node = metadata.get("dict_node")

        # EAGER_EVALUATION_HAZARD: default is evaluated eagerly in dict.get()
        if default_node and not self._is_safe_default(default_node):
            hazards.append(SafetyHazard(
                hazard_type="EAGER_EVALUATION_HAZARD",
                description="Default expression has side effects or may raise; dict.get() evaluates it eagerly",
                lineno=candidate.lineno,
            ))

        # EXPRESSION_REEVALUATION_HAZARD: key or dict expressions re-evaluated
        if key_node and not self._is_simple_expression(key_node):
            hazards.append(SafetyHazard(
                hazard_type="EXPRESSION_REEVALUATION_HAZARD",
                description="Key expression is not a simple name/constant; evaluation count changes",
                lineno=candidate.lineno,
            ))

        if dict_node and not self._is_simple_expression(dict_node):
            hazards.append(SafetyHazard(
                hazard_type="EXPRESSION_REEVALUATION_HAZARD",
                description="Dict expression is not a simple name/constant; evaluation count changes",
                lineno=candidate.lineno,
            ))

        return hazards

    def _check_list_to_set_in_safety(self, candidate: CandidatePattern) -> list[SafetyHazard]:
        """Check safety of list-to-set-in transformation."""
        hazards: list[SafetyHazard] = []
        metadata = candidate.metadata

        list_node = metadata.get("list_node")
        if not list_node:
            return hazards

        # UNHASHABLE_ELEMENT: Check if all elements are hashable constants
        for i, elt in enumerate(list_node.elts):
            if not self._is_hashable_constant(elt):
                hazards.append(SafetyHazard(
                    hazard_type="UNHASHABLE_ELEMENT",
                    description=f"Element {i} in list is not a hashable constant; set conversion would fail",
                    lineno=candidate.lineno,
                ))
                break  # One is enough to block

        return hazards

    def _check_set_dict_comp_safety(self, candidate: CandidatePattern) -> list[SafetyHazard]:
        """Check safety of set/dict comprehension transformation."""
        hazards: list[SafetyHazard] = []
        metadata = candidate.metadata

        # For SET_COMP and DICT_COMP, we have loop_var(s) and iterable_node
        if candidate.rule_id == RuleID.SET_COMP:
            loop_var = metadata.get("loop_var")
            iterable_node = metadata.get("iterable_node")
            elt_node = metadata.get("elt_node")
            cond_node = metadata.get("cond_node")
            enclosing_scope = metadata.get("enclosing_scope_node")
            target_var = candidate.target_variable
        elif candidate.rule_id == RuleID.DICT_COMP:
            # For dict comp, we have two loop variables (key, value)
            loop_vars = metadata.get("loop_vars", (None, None))
            loop_var = loop_vars[0] if loop_vars else None  # Use key var as primary
            iterable_node = metadata.get("iterable_node")
            cond_node = None  # Dict comp doesn't have filter condition in current impl
            enclosing_scope = metadata.get("enclosing_scope_node")
            target_var = candidate.target_variable
        else:
            return []

        # SCOPE_LEAK: Check every loop-bound name, including both dict-comp
        # key/value targets, for use after the loop.
        loop_vars: tuple[str, ...]
        if candidate.rule_id == RuleID.DICT_COMP:
            raw_loop_vars = metadata.get("loop_vars", (None, None))
            loop_vars = tuple(name for name in raw_loop_vars if name)
        else:
            loop_vars = (loop_var,) if loop_var else ()

        for loop_name in loop_vars:
            if self._is_name_used_after(candidate, loop_name):
                hazards.append(SafetyHazard(
                    hazard_type="SCOPE_LEAK",
                    description=f"Loop variable '{loop_name}' is used after the loop; comprehension would not leak it",
                    lineno=candidate.lineno,
                ))
            enclosing_scope = metadata.get("enclosing_scope_node")
            if enclosing_scope and self._is_nested_in_loop_reading_var(enclosing_scope, loop_name):
                hazards.append(SafetyHazard(
                    hazard_type="SCOPE_LEAK",
                    description=f"Loop variable '{loop_name}' is read by outer loop; comprehension would change scope",
                    lineno=candidate.lineno,
                ))

        # SELF_REFERENCE: Check if target_variable is referenced in iterable
        target_var = candidate.target_variable
        if target_var:
            iterable_node = metadata.get("iterable_node")
            if iterable_node and self._contains_name_load(iterable_node, target_var):
                hazards.append(SafetyHazard(
                    hazard_type="SELF_REFERENCE",
                    description=f"Target '{target_var}' is referenced in iterable; comprehension would change semantics",
                    lineno=candidate.lineno,
                ))

        # SIDE_EFFECT_HAZARD: Check for yield/await/namedexpr in element (for set comp)
        # For dict comp, we don't have an element node, so skip
        if candidate.rule_id == RuleID.SET_COMP:
            elt_node = metadata.get("elt_node")
            cond_node = metadata.get("cond_node")
            iterable_node = metadata.get("iterable_node")
            for node, node_name in [(elt_node, "element"), (cond_node, "condition")]:
                if node:
                    if self._contains_yield_await_namedexpr(node):
                        hazards.append(SafetyHazard(
                            hazard_type="SIDE_EFFECT_HAZARD",
                            description=f"Yield/await/walrus operator in {node_name} has side effects",
                            lineno=candidate.lineno,
                        ))
                    if iterable_node and self._calls_method_on(node, iterable_node, {"append", "pop", "remove", "clear", "extend", "insert", "sort", "reverse"}):
                        hazards.append(SafetyHazard(
                            hazard_type="SIDE_EFFECT_HAZARD",
                            description=f"{node_name} mutates the iterable being iterated over",
                            lineno=candidate.lineno,
                        ))

        return hazards

    def _check_any_all_loop_safety(self, candidate: CandidatePattern) -> list[SafetyHazard]:
        """Check safety of any/all loop transformation."""
        hazards: list[SafetyHazard] = []
        metadata = candidate.metadata

        loop_var = metadata.get("loop_var")
        iterable_node = metadata.get("iterable_node")
        cond_node = metadata.get("cond_node")
        enclosing_scope = metadata.get("enclosing_scope_node")
        target_var = candidate.target_variable

        if metadata.get("is_async", False):
            hazards.append(SafetyHazard(
                hazard_type="ASYNC_ANY_ALL_UNSUPPORTED",
                description=(
                    "any()/all() require a synchronous iterable and cannot consume "
                    "an async for-loop; this candidate is not transformed."
                ),
                lineno=candidate.lineno,
            ))

        # SCOPE_LEAK: Check if loop_var is used after the loop
        if loop_var:
            if self._is_name_used_after(candidate, loop_var):
                hazards.append(SafetyHazard(
                    hazard_type="SCOPE_LEAK",
                    description=f"Loop variable '{loop_var}' is used after the loop; any()/all() would not leak it",
                    lineno=candidate.lineno,
                ))
            # Also check if nested inside another loop that reads loop_var
            if enclosing_scope and self._is_nested_in_loop_reading_var(enclosing_scope, loop_var):
                hazards.append(SafetyHazard(
                    hazard_type="SCOPE_LEAK",
                    description=f"Loop variable '{loop_var}' is read by outer loop; any()/all() would change scope",
                    lineno=candidate.lineno,
                ))

        # SCOPE_LEAK for target variable (accumulator)
        if target_var:
            if self._is_name_used_after(candidate, target_var):
                hazards.append(SafetyHazard(
                    hazard_type="SCOPE_LEAK",
                    description=f"Accumulator '{target_var}' is used after the loop; any()/all() would not preserve final value",
                    lineno=candidate.lineno,
                ))

        # SELF_REFERENCE: Check if target_variable is referenced in iterable or cond
        target_var = candidate.target_variable
        if target_var:
            for node, node_name in [(iterable_node, "iterable"), (cond_node, "condition")]:
                if node and self._contains_name_load(node, target_var):
                    hazards.append(SafetyHazard(
                        hazard_type="SELF_REFERENCE",
                        description=f"Accumulator '{target_var}' is referenced in {node_name}; any()/all() would change semantics",
                        lineno=candidate.lineno,
                    ))

        # SIDE_EFFECT_HAZARD: Check for yield/await/namedexpr in condition
        for node, node_name in [(cond_node, "condition")]:
            if node:
                if self._contains_yield_await_namedexpr(node):
                    hazards.append(SafetyHazard(
                        hazard_type="SIDE_EFFECT_HAZARD",
                        description=f"Yield/await/walrus operator in {node_name} has side effects",
                        lineno=candidate.lineno,
                    ))
                if iterable_node and self._calls_method_on(node, iterable_node, {"append", "pop", "remove", "clear", "extend", "insert", "sort", "reverse"}):
                    hazards.append(SafetyHazard(
                        hazard_type="SIDE_EFFECT_HAZARD",
                        description=f"{node_name} mutates the iterable being iterated over",
                        lineno=candidate.lineno,
                    ))

        return hazards

    def _check_identity_compare_safety(self, candidate: CandidatePattern) -> list[SafetyHazard]:
        """Block identity rewrites without type information.

        ``x == None`` calls ``x.__eq__``; ``x is None`` does not. A user-defined
        class can therefore make the two comparisons observably different. The
        analyzer can still report the candidate, but Kimiko must not apply it.
        """
        return [
            SafetyHazard(
                hazard_type="TYPE_DEPENDENT_COMPARISON",
                description=(
                    "Equality and identity comparisons can call different methods "
                    "for user-defined objects; no type information proves equivalence."
                ),
                lineno=candidate.lineno,
            )
        ]

    # Helper methods

    def _is_name_used_after(self, candidate: CandidatePattern, name: str) -> bool:
        """Check same-block use after a candidate, using the analyzer's index.

        Falls back to the original subtree walk for candidates constructed
        without an index (for example, by third-party callers or tests).
        """
        usage = candidate.metadata.get("_scope_usage")
        start = candidate.metadata.get("following_start")
        if usage is not None and isinstance(start, int):
            return bool(usage.used_at_or_after(start, name))
        return self._is_name_used_in_stmts(
            name, candidate.metadata.get("following_stmts", [])
        )

    def _is_name_used_in_stmts(self, name: str, stmts: list[ast.AST]) -> bool:
        """Check if a name is loaded in any of the statements, accounting for shadowing."""
        for stmt in stmts:
            if self._contains_name_load_with_shadowing(stmt, name, set()):
                return True
        return False

    def _contains_name_load(self, node: ast.AST, name: str) -> bool:
        """Check if AST node contains a Name load of the given name (simple check, no shadowing)."""
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load):
                return True
        return False

    def _contains_name_load_with_shadowing(self, node: ast.AST, name: str, shadowed: set[str]) -> bool:
        """Check if AST node contains a Name load of the given name, accounting for shadowing.
        
        Args:
            node: The AST node to check
            name: The variable name to look for
            shadowed: Set of variable names that are shadowed in the current scope
            
        Returns:
            True if the name is loaded in a context where it's not shadowed
        """
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and n.id == name:
                if isinstance(n.ctx, ast.Load) and name not in shadowed:
                    return True
                elif isinstance(n.ctx, ast.Store):
                    # New binding shadows the name in this scope and nested scopes
                    # We need to create a new shadowed set for nested scopes
                    # For simplicity, we add to the current shadowed set
                    # This is a conservative approximation - in reality, the shadowing
                    # only applies to the scope of the binding, but for safety checking
                    # this conservative approach is acceptable
                    shadowed.add(name)
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                # Function definitions create new scopes - stop traversing
                # The function's body will be checked separately if needed
                continue
            elif isinstance(n, (ast.For, ast.While)):
                # For loops create new scope for the target variable
                # Check if the target shadows our name
                if isinstance(n.target, ast.Name) and n.target.id == name:
                    # The target shadows the name in the loop body
                    # We need to check the body with the name shadowed
                    for stmt in n.body:
                        if self._contains_name_load_with_shadowing(stmt, name, shadowed | {name}):
                            return True
                    # Also check the iterable (which is in the outer scope)
                    if self._contains_name_load_with_shadowing(n.iter, name, shadowed):
                        return True
                    # Skip the body since we already checked it
                    continue
                elif isinstance(n, ast.comprehension):
                    # Comprehensions create new scope for the target
                    if isinstance(n.target, ast.Name) and n.target.id == name:
                        # Check the iter and ifs with the name shadowed
                        if self._contains_name_load_with_shadowing(n.iter, name, shadowed | {name}):
                            return True
                        for if_clause in n.ifs:
                            if self._contains_name_load_with_shadowing(if_clause, name, shadowed | {name}):
                                return True
                        continue
                    # Check the iter and ifs in the outer scope
                    if self._contains_name_load_with_shadowing(n.iter, name, shadowed):
                        return True
                    for if_clause in n.ifs:
                        if self._contains_name_load_with_shadowing(if_clause, name, shadowed):
                            return True
                        continue
        return False

    def _is_nested_in_loop_reading_var(self, scope: ast.AST, var_name: str) -> bool:
        """Check if scope is a loop that reads the given variable."""
        if isinstance(scope, (ast.For, ast.While, ast.comprehension)):
            # Check if var_name is used in this scope
            return self._contains_name_load(scope, var_name)
        return False

    def _contains_yield_await_namedexpr(self, node: ast.AST) -> bool:
        """Check if node contains Yield, YieldFrom, Await, or NamedExpr."""
        for n in ast.walk(node):
            if isinstance(n, (ast.Yield, ast.YieldFrom, ast.Await, ast.NamedExpr)):
                return True
        return False

    def _calls_method_on(self, node: ast.AST, target_node: ast.AST, method_names: set[str]) -> bool:
        """Check if node calls any of the method_names on target_node."""
        if not isinstance(target_node, ast.Name):
            return False
        target_name = target_node.id

        for n in ast.walk(node):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
                if n.func.attr in method_names:
                    if isinstance(n.func.value, ast.Name) and n.func.value.id == target_name:
                        return True
        return False

    def _is_safe_default(self, node: ast.AST) -> bool:
        """Check if default expression is a safe constant/literal."""
        # Safe: ast.Constant (int, float, str, bytes, bool, None, Ellipsis)
        if isinstance(node, ast.Constant):
            return True
        # Safe: containers of constants. Dict keys are checked separately because
        # a Dict AST has no ``elts`` attribute.
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return all(self._is_safe_default(element) for element in node.elts)
        if isinstance(node, ast.Dict):
            return all(
                self._is_safe_default(key)
                for key in node.keys
                if key is not None
            ) and all(self._is_safe_default(value) for value in node.values)
        # Safe: simple name load (variable reference)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            return True
        return False

    def _is_simple_expression(self, node: ast.AST) -> bool:
        """Check if expression is a simple name or constant."""
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            return True
        return False

    def _is_hashable_constant(self, node: ast.AST) -> bool:
        """Check if node is a hashable constant (int, float, str, bytes, bool, None, or tuple of same)."""
        if isinstance(node, ast.Constant):
            # Constants are hashable (int, float, str, bytes, bool, None, Ellipsis)
            return True
        if isinstance(node, ast.Tuple):
            return all(self._is_hashable_constant(e) for e in node.elts)
        return False
"""Safety analysis module.

This module detects side effects, mutations, exceptions, and semantic hazards
for candidate optimization patterns.
"""

import ast

from kimiko.analyzer import _ScopeObservationIndex, _ScopeOccurrence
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

        # SCOPE_LEAK: Check the whole lexical scope, not only the candidate's
        # immediate statement list. This covers enclosing handlers/finally,
        # enclosing loops, closures, generator expressions, and dynamic scope
        # inspection.
        if loop_var:
            scope_hazard = self._loop_var_scope_hazard(candidate, loop_var)
            if scope_hazard is not None:
                hazards.append(scope_hazard)

        # EXCEPTION_VISIBLE_TARGET: The original loop binds the accumulator
        # before consuming the iterable. A comprehension binds it only after
        # successful completion, so an exception can leave a different value.
        target_var = candidate.target_variable
        if target_var:
            exception_hazard = self._target_exception_hazard(candidate, target_var)
            if exception_hazard is not None:
                hazards.append(exception_hazard)

        # SELF_REFERENCE: Check if target_variable is referenced in iterable, elt, or cond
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
        """Check safety of dict.get() transformation.

        The rewrite is allowed only when the mapping is a direct dict-literal
        binding, every stored key and the lookup key are proven built-in
        hashable constants, and the default is safe to evaluate eagerly. Those
        conditions avoid custom ``__hash__``/``__eq__`` code, changed hash-call
        counts, unbound-key errors, and arbitrary mapping semantics.
        """
        hazards: list[SafetyHazard] = []
        metadata = candidate.metadata

        default_node = metadata.get("default_node")
        key_node = metadata.get("key_node")
        dict_node = metadata.get("dict_node")

        # MAPPING_TYPE_UNPROVEN: A Name is not enough to prove that the object
        # has built-in dict semantics. The analyzer only marks a direct prior
        # dict-literal binding as proven.
        if not metadata.get("mapping_binding_proven", False):
            hazards.append(SafetyHazard(
                hazard_type="MAPPING_TYPE_UNPROVEN",
                description=(
                    "Mapping is not proven to be a built-in dict with standard "
                    "in/get semantics; arbitrary mappings are not transformed."
                ),
                lineno=candidate.lineno,
            ))

        # KEY_BEHAVIOR_UNPROVEN: The rewrite changes how many times membership
        # and lookup run. Even for an exact dict, a custom key object (or a
        # custom object stored as a dict key) can observe that count, raise
        # from __hash__/__eq__, or return inconsistent results.
        if not metadata.get("key_behavior_proven", False):
            hazards.append(SafetyHazard(
                hazard_type="KEY_BEHAVIOR_UNPROVEN",
                description=(
                    "Lookup key or stored dict keys are not proven to use "
                    "built-in hash/equality; custom __hash__/__eq__ methods can "
                    "observe the changed number of membership and lookup calls, "
                    "or raise from those methods."
                ),
                lineno=candidate.lineno,
            ))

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
        left_node = metadata.get("left_node")
        if not list_node:
            return hazards

        # UNHASHABLE_LEFT_OPERAND: The left operand is evaluated once in the
        # original list membership test. Set membership requires it to be
        # hashable and may call user-defined __hash__/__eq__, so only a
        # hashable constant can be proven safe without type information.
        if left_node is None or not self._is_hashable_constant(left_node):
            hazards.append(SafetyHazard(
                hazard_type="UNHASHABLE_LEFT_OPERAND",
                description=(
                    "Left operand is not a hashable constant; set membership "
                    "may raise or call different hashing/equality methods."
                ),
                lineno=candidate.lineno,
            ))

        if not list_node.elts:
            hazards.append(SafetyHazard(
                hazard_type="EMPTY_MEMBERSHIP_CONTAINER",
                description="Empty list membership is not converted to a set literal.",
                lineno=candidate.lineno,
            ))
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
            target_var = candidate.target_variable
        elif candidate.rule_id == RuleID.DICT_COMP:
            # For dict comp, we have two loop variables (key, value)
            dict_loop_vars = metadata.get("loop_vars", (None, None))
            loop_var = dict_loop_vars[0] if dict_loop_vars else None  # Primary key var
            iterable_node = metadata.get("iterable_node")
            cond_node = None  # Dict comp doesn't have filter condition in current impl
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
            scope_hazard = self._loop_var_scope_hazard(candidate, loop_name)
            if scope_hazard is not None:
                hazards.append(scope_hazard)

        target_var = candidate.target_variable
        if target_var:
            exception_hazard = self._target_exception_hazard(candidate, target_var)
            if exception_hazard is not None:
                hazards.append(exception_hazard)

        # SELF_REFERENCE: Check if target_variable is referenced in iterable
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

        # SCOPE_LEAK: Check the whole lexical scope for observations of the
        # loop variable, not only the immediate following statements.
        if loop_var:
            scope_hazard = self._loop_var_scope_hazard(candidate, loop_var)
            if scope_hazard is not None:
                hazards.append(scope_hazard)

        if target_var:
            exception_hazard = self._target_exception_hazard(candidate, target_var)
            if exception_hazard is not None:
                hazards.append(exception_hazard)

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

    def _loop_var_scope_hazard(
        self, candidate: CandidatePattern, name: str
    ) -> SafetyHazard | None:
        """Return a scope-leak hazard if ``name`` can escape the candidate loop."""
        index = candidate.metadata.get("_scope_observations")
        if index is None:
            return SafetyHazard(
                hazard_type="SCOPE_ANALYSIS_UNAVAILABLE",
                description=(
                    f"No reliable lexical-scope analysis is available for "
                    f"loop variable '{name}'; the transformation is blocked."
                ),
                lineno=candidate.lineno,
            )

        if name in index.declared_global_or_nonlocal:
            return SafetyHazard(
                hazard_type="SCOPE_LEAK",
                description=(
                    f"Loop variable '{name}' is declared global/nonlocal; a "
                    "comprehension would bind it in a different scope."
                ),
                lineno=candidate.lineno,
            )
        if index.dynamic_read:
            return SafetyHazard(
                hazard_type="SCOPE_LEAK",
                description=(
                    f"Dynamic scope inspection (locals/globals/eval/exec) can "
                    f"observe loop variable '{name}'; a comprehension would "
                    "change its lifetime."
                ),
                lineno=candidate.lineno,
            )

        excluded = self._candidate_node_ids(candidate)
        for occurrence in index.observations(name):
            if id(occurrence.node) in excluded:
                continue
            if self._is_shadowed_observation(index, occurrence, candidate, name):
                continue
            return SafetyHazard(
                hazard_type="SCOPE_LEAK",
                description=(
                    f"Loop variable '{name}' is observed outside the candidate "
                    "loop; a comprehension would not preserve its scope or "
                    "lifetime."
                ),
                lineno=candidate.lineno,
            )
        return None

    def _is_shadowed_observation(
        self,
        index: _ScopeObservationIndex,
        occurrence: _ScopeOccurrence,
        candidate: CandidatePattern,
        name: str,
    ) -> bool:
        """Return True when a later loop/with definitely rebinds ``name``.

        A loop/with target does not create a lexical scope, but it does replace
        the value before its body runs. An observation inside such a body is not
        an observation of the candidate's leaked value unless the rebinding
        construct is an ancestor of the candidate. For an ancestor, the
        candidate can overwrite the name and later body code can observe it.
        """
        for scope in reversed(occurrence.shadowing_scopes):
            if not self._scope_binds_name(scope, name):
                continue
            return not index.is_ancestor(scope, candidate.node)
        return False

    def _scope_binds_name(self, scope: ast.AST, name: str) -> bool:
        if isinstance(scope, (ast.For, ast.AsyncFor)):
            return name in self._target_names(scope.target)
        if isinstance(scope, (ast.With, ast.AsyncWith)):
            return any(
                item.optional_vars is not None
                and name in self._target_names(item.optional_vars)
                for item in scope.items
            )
        return False

    def _target_exception_hazard(
        self, candidate: CandidatePattern, name: str
    ) -> SafetyHazard | None:
        """Return a hazard when an exception can expose a different target state.

        The original loop assigns ``target = []`` before the iterable is
        consumed; a comprehension assigns only after successful completion.
        Direct straight-line uses after the loop are safe when an exception
        simply propagates. They are unsafe when a surrounding try/with can
        suppress the exception and continue, or when a closure/generator can
        observe the target later.
        """
        metadata = candidate.metadata
        loop_var = metadata.get("loop_var")
        loop_vars = metadata.get("loop_vars") or ()
        if name == loop_var or name in loop_vars:
            return SafetyHazard(
                hazard_type="TARGET_LOOP_VARIABLE_CONFLICT",
                description=(
                    f"Accumulator '{name}' is also a loop variable; the "
                    "comprehension binds it in a different scope."
                ),
                lineno=candidate.lineno,
            )

        index = metadata.get("_scope_observations")
        if index is None:
            return SafetyHazard(
                hazard_type="TARGET_OBSERVABILITY_UNPROVEN",
                description=(
                    f"No reliable lexical-scope analysis is available for "
                    f"accumulator '{name}'; exception-visible state cannot be "
                    "ruled out."
                ),
                lineno=candidate.lineno,
            )

        if name in index.declared_global_or_nonlocal:
            return SafetyHazard(
                hazard_type="TARGET_OBSERVABILITY_UNPROVEN",
                description=(
                    f"Accumulator '{name}' is declared global/nonlocal; an "
                    "exception can expose a different value outside this scope."
                ),
                lineno=candidate.lineno,
            )
        if index.dynamic_read:
            return SafetyHazard(
                hazard_type="TARGET_OBSERVABILITY_UNPROVEN",
                description=(
                    "Dynamic scope inspection (locals/globals/eval/exec) can "
                    f"observe accumulator '{name}' after an exception."
                ),
                lineno=candidate.lineno,
            )

        excluded = self._candidate_node_ids(candidate)
        candidate_try_with = {
            id(node) for node in metadata.get("_enclosing_try_with", ())
        }
        for occurrence in index.observations(name):
            if id(occurrence.node) in excluded:
                continue
            if occurrence.in_closure:
                return SafetyHazard(
                    hazard_type="TARGET_OBSERVABILITY_UNPROVEN",
                    description=(
                        f"Accumulator '{name}' is captured by a closure or "
                        "deferred generator; an exception can leave it in a "
                        "different observable state."
                    ),
                    lineno=candidate.lineno,
                )
            if candidate_try_with:
                # A surrounding try/with can catch/suppress the exception and
                # continue to code that observes the accumulator.
                return SafetyHazard(
                    hazard_type="TARGET_OBSERVABILITY_UNPROVEN",
                    description=(
                        f"Accumulator '{name}' is observed in a scope where a "
                        "surrounding try/with can continue after an exception; "
                        "the original loop and comprehension assign it at "
                        "different times."
                    ),
                    lineno=candidate.lineno,
                )
            # Without a surrounding suppressor, a direct observation before or
            # after the loop is only reached when the loop completed normally.
        return None

    def _candidate_node_ids(self, candidate: CandidatePattern) -> set[int]:
        """Return node ids belonging to the candidate's assignment and loop."""
        excluded: set[int] = set()
        for key in ("assign_node", "for_node"):
            node = candidate.metadata.get(key)
            if isinstance(node, ast.AST):
                excluded.update(id(child) for child in ast.walk(node))
        return excluded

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
        if isinstance(node, ast.Name):
            return (
                node.id == name
                and isinstance(node.ctx, ast.Load)
                and name not in shadowed
            )
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            # Be conservative: a closure can observe the outer name. A locally
            # bound name is ignored by the full scope index; this fallback keeps
            # the old conservative behavior.
            return self._contains_name_load(node, name)
        if isinstance(node, (ast.For, ast.AsyncFor)):
            if self._contains_name_load_with_shadowing(node.iter, name, shadowed):
                return True
            inner = shadowed | set(self._target_names(node.target))
            return any(
                self._contains_name_load_with_shadowing(statement, name, inner)
                for statement in node.body
            ) or any(
                self._contains_name_load_with_shadowing(statement, name, shadowed)
                for statement in node.orelse
            )
        if isinstance(node, ast.While):
            return (
                self._contains_name_load_with_shadowing(node.test, name, shadowed)
                or any(
                    self._contains_name_load_with_shadowing(statement, name, shadowed)
                    for statement in node.body
                )
                or any(
                    self._contains_name_load_with_shadowing(statement, name, shadowed)
                    for statement in node.orelse
                )
            )
        if isinstance(node, (ast.With, ast.AsyncWith)):
            inner = set(shadowed)
            for item in node.items:
                if self._contains_name_load_with_shadowing(
                    item.context_expr, name, shadowed
                ):
                    return True
                if item.optional_vars is not None:
                    inner.update(self._target_names(item.optional_vars))
            return any(
                self._contains_name_load_with_shadowing(statement, name, inner)
                for statement in node.body
            )
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = set(shadowed)
            for generator in node.generators:
                if self._contains_name_load_with_shadowing(
                    generator.iter, name, inner
                ):
                    return True
                inner.update(self._target_names(generator.target))
                for condition in generator.ifs:
                    if self._contains_name_load_with_shadowing(
                        condition, name, inner
                    ):
                        return True
            if isinstance(node, ast.DictComp):
                return self._contains_name_load_with_shadowing(
                    node.key, name, inner
                ) or self._contains_name_load_with_shadowing(
                    node.value, name, inner
                )
            return self._contains_name_load_with_shadowing(node.elt, name, inner)
        return any(
            self._contains_name_load_with_shadowing(child, name, shadowed)
            for child in ast.iter_child_nodes(node)
        )

    def _target_names(self, target: ast.AST) -> frozenset[str]:
        return frozenset(
            child.id
            for child in ast.walk(target)
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store)
        )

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
        """Check if a default can be evaluated eagerly without raising/side effects.

        A bare Name is not safe: it may be unbound, and evaluating it eagerly
        changes when a NameError is raised. Set elements and dict keys must also
        be hashable, because constructing those literals can raise.
        """
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, (ast.List, ast.Tuple)):
            return all(self._is_safe_default(element) for element in node.elts)
        if isinstance(node, ast.Set):
            return all(
                self._is_safe_default(element)
                and self._is_hashable_constant(element)
                for element in node.elts
            )
        if isinstance(node, ast.Dict):
            for key in node.keys:
                if key is None:
                    # ``{**mapping}`` can invoke arbitrary mapping code.
                    return False
                if not self._is_safe_default(key) or not self._is_hashable_constant(key):
                    return False
            return all(self._is_safe_default(value) for value in node.values)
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
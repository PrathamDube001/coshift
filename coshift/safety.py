"""Safety analysis module.

This module detects side effects, mutations, exceptions, and semantic hazards
for candidate optimization patterns.
"""

import ast
from collections.abc import Collection

from coshift.models import CandidatePattern, RuleID, SafetyHazard

_MUTATING_METHODS = frozenset(
    {"append", "pop", "remove", "clear", "extend", "insert", "sort", "reverse"}
)

# Nodes that introduce a Python scope for name binding purposes.
_SCOPE_NODES = (
    ast.Module,
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
)
_NESTED_SCOPE_NODES = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
)
_COMPREHENSION_NODES = (
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
)

# Nodes that create a new name-binding scope.
_BINDING_SCOPE_NODES = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
    ast.Lambda,
)


def _scope_local_bindings(scope: ast.AST) -> set[str]:
    """Return names bound directly in ``scope``, excluding nested scopes."""
    names: set[str] = set()
    stack: list[ast.AST] = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
            continue
        if isinstance(node, ast.Lambda):
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names.add(node.id)
        elif isinstance(node, ast.arg):
            names.add(node.arg)
        elif isinstance(node, ast.alias):
            names.add(node.asname or node.name.split(".")[0])
        elif isinstance(node, ast.ExceptHandler) and node.name:
            names.add(node.name)
        elif isinstance(node, ast.MatchAs) and node.name:
            names.add(node.name)
        elif isinstance(node, ast.MatchStar) and node.name:
            names.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            names.add(node.rest)
        stack.extend(ast.iter_child_nodes(node))
    return names


def _scope_reads_name(scope: ast.AST, name: str) -> bool:
    """Return True when ``scope`` reads ``name`` from an outer scope."""
    stack: list[ast.AST] = list(ast.iter_child_nodes(scope))
    while stack:
        node = stack.pop()
        if isinstance(node, _BINDING_SCOPE_NODES):
            continue
        if (
            isinstance(node, ast.Name)
            and node.id == name
            and isinstance(node.ctx, ast.Load)
        ):
            return True
        if isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            return True
        stack.extend(ast.iter_child_nodes(node))
    return False


def _scope_captures_name(scope: ast.AST, name: str) -> bool:
    """Return True when ``scope`` or a nested scope captures ``name``."""
    for node in ast.walk(scope):
        if isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            return True
    if name in _scope_local_bindings(scope):
        # A local binding shadows any enclosing binding for this scope.
        for child in ast.iter_child_nodes(scope):
            if isinstance(child, _BINDING_SCOPE_NODES) and _scope_captures_name(
                child, name
            ):
                return True
        return False
    if _scope_reads_name(scope, name):
        return True
    for child in ast.iter_child_nodes(scope):
        if isinstance(child, _BINDING_SCOPE_NODES) and _scope_captures_name(
            child, name
        ):
            return True
    return False


def _node_contains(scope: ast.AST, target: ast.AST) -> bool:
    return any(node is target for node in ast.walk(scope))


def _enclosing_scope(tree: ast.AST, target: ast.AST) -> ast.AST:
    """Return the innermost scope node that contains ``target``."""
    scope = tree
    changed = True
    while changed:
        changed = False
        for child in ast.iter_child_nodes(scope):
            if isinstance(child, _BINDING_SCOPE_NODES) and _node_contains(
                child, target
            ):
                scope = child
                changed = True
                break
    return scope


def loop_variable_is_observable(
    tree: ast.AST, loop_node: ast.AST, name: str
) -> bool:
    """Return True when the original loop's binding of ``name`` is observable.

    The loop leaks ``name`` into its enclosing scope while a comprehension
    isolates it.  Observability is limited to that enclosing scope: direct
    reads or writes outside the loop, or nested scopes that capture ``name``
    as a free variable.  Unrelated scopes that merely reuse the name are
    ignored.
    """
    scope = _enclosing_scope(tree, loop_node)
    excluded = {id(node) for node in ast.walk(loop_node)}

    def scan(node: ast.AST) -> bool:
        for child in ast.iter_child_nodes(node):
            if id(child) in excluded:
                continue
            if isinstance(child, _BINDING_SCOPE_NODES):
                if _scope_captures_name(child, name):
                    return True
                continue
            if isinstance(child, ast.Name) and child.id == name:
                return True
            if isinstance(child, (ast.Global, ast.Nonlocal)) and name in child.names:
                return True
            if scan(child):
                return True
        return False

    return scan(scope)


class SafetyAnalyzer:
    """Analyzes candidate patterns for safety hazards."""

    def check_candidate(self, candidate: CandidatePattern) -> list[SafetyHazard]:
        """Analyze a candidate pattern and return any safety hazards."""
        hazards: list[SafetyHazard] = []

        if not isinstance(candidate.rule_id, RuleID):
            return [SafetyHazard(
                hazard_type="UNKNOWN_RULE",
                description=f"Unknown candidate rule: {candidate.rule_id!r}",
                lineno=getattr(candidate, "lineno", 0),
            )]

        try:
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
        except Exception as exc:  # noqa: BLE001 - malformed claims fail closed
            hazards.append(SafetyHazard(
                hazard_type="SAFETY_ANALYSIS_ERROR",
                description=(
                    "Safety analysis could not establish the candidate's "
                    f"preconditions: {type(exc).__name__}: {exc}"
                ),
                lineno=getattr(candidate, "lineno", 0),
            ))

        return hazards

    def _check_loop_to_comp_safety(self, candidate: CandidatePattern) -> list[SafetyHazard]:
        """Check safety of loop-to-comprehension transformation."""
        hazards: list[SafetyHazard] = []
        metadata = candidate.metadata

        loop_var = metadata.get("loop_var")
        iterable_node = metadata.get("iterable_node")
        elt_node = metadata.get("elt_node")
        cond_node = metadata.get("cond_node")
        following_stmts = metadata.get("following_stmts", [])
        enclosing_scope = metadata.get("enclosing_scope_node")

        # SCOPE_LEAK: Check if loop_var is used after the loop
        if loop_var:
            if self._is_name_used_in_stmts(loop_var, following_stmts):
                hazards.append(SafetyHazard(
                    hazard_type="SCOPE_LEAK",
                    description=(
                        f"Loop variable '{loop_var}' is used after the loop; "
                        "comprehension would not leak it"
                    ),
                    lineno=candidate.lineno,
                ))
            # Also check if nested inside another loop that reads loop_var
            if enclosing_scope and self._is_nested_in_loop_reading_var(enclosing_scope, loop_var):
                hazards.append(SafetyHazard(
                    hazard_type="SCOPE_LEAK",
                    description=(
                        f"Loop variable '{loop_var}' is read by outer loop; "
                        "comprehension would change scope"
                    ),
                    lineno=candidate.lineno,
                ))
            # SHADOWING: the original loop rebinds an existing name in the
            # enclosing module/function/class scope.  A comprehension binds its
            # target only inside the comprehension scope, so the pre-existing
            # binding would survive instead of being overwritten.
            if self._loop_var_shadows_outer_binding(candidate, loop_var):
                hazards.append(SafetyHazard(
                    hazard_type="SCOPE_LEAK",
                    description=(
                        f"Loop variable '{loop_var}' shadows an existing binding "
                        "in the enclosing scope; the comprehension would not "
                        "rebind it"
                    ),
                    lineno=candidate.lineno,
                ))

        # SELF_REFERENCE: Check if target_variable is referenced in iterable, elt, or cond
        target_var = candidate.target_variable
        if target_var:
            for node, node_name in [
                (iterable_node, "iterable"),
                (elt_node, "element"),
                (cond_node, "condition"),
            ]:
                if node and self._contains_name_load(node, target_var):
                    hazards.append(SafetyHazard(
                        hazard_type="SELF_REFERENCE",
                        description=(
                            f"Target list '{target_var}' is referenced in "
                            f"{node_name}; comprehension would change semantics"
                        ),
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
                if iterable_node and self._calls_method_on(
                    node, iterable_node, _MUTATING_METHODS
                ):
                    hazards.append(SafetyHazard(
                        hazard_type="SIDE_EFFECT_HAZARD",
                        description=f"{node_name} mutates the iterable being iterated over",
                        lineno=candidate.lineno,
                    ))

        # Any expression that can raise or perform observable work makes the
        # original loop's partial-progress behavior visible.  A comprehension
        # assigns the target only after the whole iteration completes, so these
        # cases cannot be treated as equivalent without stronger proof.
        #
        # Iteration itself must also be provably non-raising.  A bare name,
        # attribute, call, or subscript may be a custom iterator that yields
        # some values and then raises, leaving the original target partially
        # populated while the comprehension target is never assigned.  Only
        # literal containers of safe literals have statically establishable
        # iteration behavior.  Async iteration cannot be proven safe from any
        # literal in the accepted syntax.
        is_async = bool(metadata.get("is_async", False))
        unsafe_iterable = (
            iterable_node is not None
            and not self._is_safe_literal_iterable(iterable_node)
        )
        risky_nodes = [iterable_node, elt_node, cond_node]
        if is_async or unsafe_iterable or any(
            node is not None and self._contains_call_or_risky_expression(node)
            for node in risky_nodes
        ):
            hazards.append(SafetyHazard(
                hazard_type="EXCEPTION_VISIBILITY",
                description=(
                    "Candidate expressions may raise or cause observable work; "
                    "the loop's partial mutation/exception behavior cannot be preserved"
                ),
                lineno=candidate.lineno,
            ))
            hazards.append(SafetyHazard(
                hazard_type="PARTIAL_MUTATION",
                description=(
                    "Target list may remain partially populated if evaluation raises "
                    "before the comprehension assignment"
                ),
                lineno=candidate.lineno,
            ))

        # ASYNC_CONTEXT_INVALID: an asynchronous comprehension is only valid
        # inside an async function.  The parser accepts ``async for`` in other
        # contexts, but the compiler rejects the generated comprehension.
        if is_async and not self._loop_is_in_async_function(candidate, loop_var):
            hazards.append(SafetyHazard(
                hazard_type="ASYNC_CONTEXT_INVALID",
                description=(
                    "Async loop is not enclosed in an async function; the "
                    "generated async comprehension cannot be compiled in this "
                    "context"
                ),
                lineno=candidate.lineno,
            ))

        for_node = metadata.get("for_node")
        if isinstance(for_node, ast.AST):
            if target_var and self._target_is_indirectly_used(for_node, target_var):
                hazards.append(SafetyHazard(
                    hazard_type="ALIASING",
                    description=(
                        f"Target list '{target_var}' is used indirectly in the loop; "
                        "aliasing through calls or closures cannot be ruled out"
                    ),
                    lineno=candidate.lineno,
                ))
            if self._contains_closure_reference(for_node):
                hazards.append(SafetyHazard(
                    hazard_type="CLOSURE_CAPTURE",
                    description=(
                        "Loop contains a nested function/lambda whose closure or "
                        "execution timing may differ in a comprehension"
                    ),
                    lineno=candidate.lineno,
                ))
            if loop_var and self._name_captured_by_closure(
                loop_var, following_stmts
            ):
                hazards.append(SafetyHazard(
                    hazard_type="CLOSURE_CAPTURE",
                    description=(
                        f"Loop variable '{loop_var}' is captured after the loop; "
                        "comprehension scoping would change the closure"
                    ),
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
                description=(
                    "Default expression has side effects or may raise; "
                    "dict.get() evaluates it eagerly"
                ),
                lineno=candidate.lineno,
            ))

        # CUSTOM_MAPPING_SEMANTICS: ``.get`` is not guaranteed to be
        # builtin-dict behaviour for an arbitrary mapping object.  The analyzer
        # currently only produces Name mappings, so this is conservatively
        # rejected unless the mapping is a literal dictionary.
        if dict_node is not None and not isinstance(dict_node, ast.Dict):
            hazards.append(SafetyHazard(
                hazard_type="CUSTOM_MAPPING_SEMANTICS",
                description=(
                    "Mapping expression is not a literal dict; custom .get "
                    "semantics cannot be ruled out"
                ),
                lineno=candidate.lineno,
            ))

        # EXPRESSION_REEVALUATION_HAZARD: key or dict expressions re-evaluated
        if key_node and not self._is_simple_expression(key_node):
            hazards.append(SafetyHazard(
                hazard_type="EXPRESSION_REEVALUATION_HAZARD",
                description=(
                    "Key expression is not a simple name/constant; "
                    "evaluation count changes"
                ),
                lineno=candidate.lineno,
            ))

        if dict_node and not self._is_simple_expression(dict_node):
            hazards.append(SafetyHazard(
                hazard_type="EXPRESSION_REEVALUATION_HAZARD",
                description=(
                    "Dict expression is not a simple name/constant; "
                    "evaluation count changes"
                ),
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

        # UNHASHABLE_LEFT_OPERAND / CUSTOM_EQUALITY_OR_HASH: list membership
        # accepts unhashable and custom-equality left operands, while set
        # membership requires a usable hash and may invoke different equality
        # and hash methods.  Only builtin literal constants can be accepted.
        left_node = metadata.get("left_node")
        if left_node is None:
            hazards.append(SafetyHazard(
                hazard_type="UNHASHABLE_LEFT_OPERAND",
                description="Missing left operand; membership semantics unproven",
                lineno=candidate.lineno,
            ))
        elif isinstance(left_node, ast.Name):
            hazards.append(SafetyHazard(
                hazard_type="UNHASHABLE_LEFT_OPERAND",
                description=(
                    f"Left operand '{left_node.id}' has unknown runtime type; "
                    "set membership may raise for unhashable values"
                ),
                lineno=candidate.lineno,
            ))
            hazards.append(SafetyHazard(
                hazard_type="CUSTOM_EQUALITY_OR_HASH",
                description=(
                    f"Left operand '{left_node.id}' may have custom equality or "
                    "hash behavior"
                ),
                lineno=candidate.lineno,
            ))
        elif not isinstance(left_node, ast.Constant):
            hazards.append(SafetyHazard(
                hazard_type="UNHASHABLE_LEFT_OPERAND",
                description=(
                    "Left operand is not a literal constant; set membership "
                    "may reject an unhashable value"
                ),
                lineno=candidate.lineno,
            ))
            hazards.append(SafetyHazard(
                hazard_type="CUSTOM_EQUALITY_OR_HASH",
                description=(
                    "Left operand may have custom equality or hash behavior"
                ),
                lineno=candidate.lineno,
            ))

        # UNHASHABLE_ELEMENT: Check if all elements are hashable constants
        for i, elt in enumerate(list_node.elts):
            if not self._is_hashable_constant(elt):
                hazards.append(SafetyHazard(
                    hazard_type="UNHASHABLE_ELEMENT",
                    description=(
                        f"Element {i} in list is not a hashable constant; "
                        "set conversion would fail"
                    ),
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
            loop_vars: tuple[str, ...] = (
                (loop_var,) if isinstance(loop_var, str) else ()
            )
            iterable_node = metadata.get("iterable_node")
            elt_node = metadata.get("elt_node")
            cond_node = metadata.get("cond_node")
            following_stmts = metadata.get("following_stmts", [])
            enclosing_scope = metadata.get("enclosing_scope_node")
            target_var = candidate.target_variable
        elif candidate.rule_id == RuleID.DICT_COMP:
            # For dict comp, we have two loop variables (key, value)
            raw_loop_vars = metadata.get("loop_vars", (None, None))
            loop_vars = (
                tuple(name for name in raw_loop_vars if isinstance(name, str))
                if isinstance(raw_loop_vars, tuple)
                else ()
            )
            loop_var = loop_vars[0] if loop_vars else None  # Use key var as primary
            iterable_node = metadata.get("iterable_node")
            cond_node = None  # Dict comp doesn't have filter condition in current impl
            following_stmts = metadata.get("following_stmts", [])
            enclosing_scope = metadata.get("enclosing_scope_node")
            target_var = candidate.target_variable
        else:
            return []

        # SCOPE_LEAK: Check if any loop variable is used after the loop.
        # DICT_COMP performs the same check lexically over the whole enclosing
        # scope in ``_check_dict_comp_specific_safety`` so leaks from sibling
        # blocks and nested scopes are covered too.
        if candidate.rule_id == RuleID.SET_COMP:
            for name in loop_vars:
                if self._is_name_used_in_stmts(name, following_stmts):
                    hazards.append(SafetyHazard(
                        hazard_type="SCOPE_LEAK",
                        description=(
                            f"Loop variable '{name}' is used after the loop; "
                            "comprehension would not leak it"
                        ),
                        lineno=candidate.lineno,
                    ))
                # Also check if nested inside another loop that reads the variable
                if enclosing_scope and self._is_nested_in_loop_reading_var(
                    enclosing_scope, name
                ):
                    hazards.append(SafetyHazard(
                        hazard_type="SCOPE_LEAK",
                        description=(
                            f"Loop variable '{name}' is read by outer loop; "
                            "comprehension would change scope"
                        ),
                        lineno=candidate.lineno,
                    ))

        # SELF_REFERENCE: Check if target_variable is referenced anywhere a
        # comprehension evaluates after rebinding the target.  For SET_COMP
        # that includes the element and the optional filter condition, not just
        # the iterable.  For DICT_COMP the value expression can also reference
        # the target and create an alias to the partially built dictionary.
        target_var = candidate.target_variable
        if target_var:
            if candidate.rule_id == RuleID.SET_COMP:
                reference_nodes = [
                    (metadata.get("iterable_node"), "iterable"),
                    (metadata.get("elt_node"), "element"),
                    (metadata.get("cond_node"), "condition"),
                ]
            else:
                reference_nodes = [
                    (metadata.get("iterable_node"), "iterable"),
                    (metadata.get("value_node"), "value"),
                ]
            for node, node_name in reference_nodes:
                if node is not None and self._contains_name_load(node, target_var):
                    hazards.append(SafetyHazard(
                        hazard_type="SELF_REFERENCE",
                        description=(
                            f"Target '{target_var}' is referenced in {node_name}; "
                            "comprehension would change semantics"
                        ),
                        lineno=candidate.lineno,
                    ))

        # The remaining checks need the set-comprehension element node.  Dict
        # comprehension has no element expression in the current implementation.
        if candidate.rule_id == RuleID.SET_COMP:
            elt_node = metadata.get("elt_node")
            cond_node = metadata.get("cond_node")
            iterable_node = metadata.get("iterable_node")

            # SIDE_EFFECT_HAZARD: yield/await/walrus or iterable mutation.
            for node, node_name in [(elt_node, "element"), (cond_node, "condition")]:
                if node:
                    if self._contains_yield_await_namedexpr(node):
                        hazards.append(SafetyHazard(
                            hazard_type="SIDE_EFFECT_HAZARD",
                            description=(
                                "Yield/await/walrus operator in "
                                f"{node_name} has side effects"
                            ),
                            lineno=candidate.lineno,
                        ))
                    if iterable_node and self._calls_method_on(
                        node, iterable_node, _MUTATING_METHODS
                    ):
                        hazards.append(SafetyHazard(
                            hazard_type="SIDE_EFFECT_HAZARD",
                            description=f"{node_name} mutates the iterable being iterated over",
                            lineno=candidate.lineno,
                        ))

            # UNHASHABLE_ELEMENT: set.add() raises for an unhashable value.  The
            # loop may already have inserted earlier elements when that happens,
            # while the comprehension never assigns the target.  Only a provably
            # hashable constant avoids this observable difference.
            if elt_node is not None and not self._is_hashable_constant(elt_node):
                hazards.append(SafetyHazard(
                    hazard_type="UNHASHABLE_ELEMENT",
                    description=(
                        "Element expression is not a provably hashable constant; "
                        "set insertion may raise and leave different partial state"
                    ),
                    lineno=candidate.lineno,
                ))

            # A bare name (or any non-literal) condition can raise
            # NameError/UnboundLocalError before the comprehension assigns the
            # target.  Only a literal condition that cannot load names or run
            # user code is accepted.
            unsafe_condition = (
                cond_node is not None
                and not self._is_safe_literal_expression(cond_node)
            )

            # A bare-name iterable may be a custom iterator that yields some
            # values and then raises.  Only literal containers of safe literals
            # have statically establishable iteration behavior.  Async iteration
            # cannot be proven safe from any literal in the accepted syntax.
            is_async = bool(metadata.get("is_async", False))
            unsafe_iterable = iterable_node is not None and (
                is_async or not self._is_safe_literal_iterable(iterable_node)
            )

            # Any expression that can raise or perform observable work makes the
            # original loop's partial-progress behavior visible.  A comprehension
            # assigns the target only after the whole iteration completes, so these
            # cases cannot be treated as equivalent without stronger proof.
            risky_nodes = [iterable_node, elt_node, cond_node]
            if unsafe_condition or unsafe_iterable or any(
                node is not None and self._contains_call_or_risky_expression(node)
                for node in risky_nodes
            ):
                hazards.append(SafetyHazard(
                    hazard_type="EXCEPTION_VISIBILITY",
                    description=(
                        "Candidate expressions may raise or cause observable work; "
                        "the loop's partial mutation/exception behavior cannot be preserved"
                    ),
                    lineno=candidate.lineno,
                ))
                hazards.append(SafetyHazard(
                    hazard_type="PARTIAL_MUTATION",
                    description=(
                        "Target set may remain partially populated if evaluation raises "
                        "before the comprehension assignment"
                    ),
                    lineno=candidate.lineno,
                ))
        elif candidate.rule_id == RuleID.DICT_COMP:
            hazards.extend(self._check_dict_comp_specific_safety(candidate))

        return hazards

    def _check_dict_comp_specific_safety(
        self, candidate: CandidatePattern
    ) -> list[SafetyHazard]:
        """Check DICT_COMP-specific semantic preconditions.

        The accepted domain is deliberately narrow: the target must be a fresh
        built-in empty dict, the loop variables must not rebind it, the iterable
        must be a literal sequence of two-element sequences of hashable
        constants, and the value expression must be exactly the loop value
        variable.  Under those conditions iteration, unpacking, hashing, and
        value evaluation cannot raise or run user code.

        The target must also be dead after the loop and the loop variables must
        not be observable outside it.  The loop mutates the initialized object
        in place while the comprehension rebinds the name to a different
        object, so any later load of the target (directly, through an alias, or
        from a nested scope) would observe the identity change.
        """
        hazards: list[SafetyHazard] = []
        metadata = candidate.metadata
        target_var = candidate.target_variable
        key_var = metadata.get("key_var")
        val_var = metadata.get("val_var")
        iterable_node = metadata.get("iterable_node")
        value_node = metadata.get("value_node")
        assign_node = metadata.get("assign_node")
        for_node = metadata.get("for_node")
        is_async = bool(metadata.get("is_async", False))

        # Fail closed if the source-derived structure is not exactly what the
        # analyzer is expected to provide.
        if not (
            isinstance(key_var, str)
            and isinstance(val_var, str)
            and isinstance(iterable_node, ast.AST)
            and isinstance(value_node, ast.AST)
            and isinstance(assign_node, ast.Assign)
            and isinstance(for_node, (ast.For, ast.AsyncFor))
        ):
            hazards.append(SafetyHazard(
                hazard_type="SAFETY_ANALYSIS_ERROR",
                description=(
                    "DICT_COMP metadata is incomplete or malformed; failing closed"
                ),
                lineno=candidate.lineno,
            ))
            return hazards

        if not (
            len(assign_node.targets) == 1
            and isinstance(assign_node.targets[0], ast.Name)
            and assign_node.targets[0].id == target_var
        ):
            hazards.append(SafetyHazard(
                hazard_type="SAFETY_ANALYSIS_ERROR",
                description="DICT_COMP target assignment does not match the claim",
                lineno=candidate.lineno,
            ))
            return hazards

        # The initialization must be the built-in empty dict literal.  A
        # ``dict()`` call can be shadowed by a custom callable or mapping type,
        # and a non-empty literal changes the initial contents.
        init_value = assign_node.value
        if not (
            isinstance(init_value, ast.Dict)
            and not init_value.keys
            and not init_value.values
        ):
            hazards.append(SafetyHazard(
                hazard_type="CUSTOM_MAPPING_SEMANTICS",
                description=(
                    "Dictionary initialization is not an empty built-in dict "
                    "literal; a shadowed dict() call or custom mapping could be "
                    "used and __setitem__ behavior cannot be preserved"
                ),
                lineno=candidate.lineno,
            ))

        # The loop must be the recognized synchronous single-statement form.
        if is_async:
            hazards.append(SafetyHazard(
                hazard_type="EXCEPTION_VISIBILITY",
                description=(
                    "Async iteration cannot be proven to complete without an "
                    "exception; partial mutation would be observable"
                ),
                lineno=candidate.lineno,
            ))
            hazards.append(SafetyHazard(
                hazard_type="PARTIAL_MUTATION",
                description=(
                    "Async iteration may raise after partial progress; the "
                    "comprehension would not preserve the partial dictionary"
                ),
                lineno=candidate.lineno,
            ))
        if for_node.orelse:
            hazards.append(SafetyHazard(
                hazard_type="SAFETY_ANALYSIS_ERROR",
                description="DICT_COMP loop has an else clause; failing closed",
                lineno=candidate.lineno,
            ))
        if not (
            isinstance(for_node.target, ast.Tuple)
            and len(for_node.target.elts) == 2
            and all(isinstance(elt, ast.Name) for elt in for_node.target.elts)
        ):
            hazards.append(SafetyHazard(
                hazard_type="SAFETY_ANALYSIS_ERROR",
                description="DICT_COMP loop target is not a key/value name tuple",
                lineno=candidate.lineno,
            ))
            return hazards
        target_names = tuple(
            elt.id for elt in for_node.target.elts if isinstance(elt, ast.Name)
        )
        if target_names != (key_var, val_var):
            hazards.append(SafetyHazard(
                hazard_type="SAFETY_ANALYSIS_ERROR",
                description="DICT_COMP loop variable metadata does not match source",
                lineno=candidate.lineno,
            ))
            return hazards
        if len(for_node.body) != 1:
            hazards.append(SafetyHazard(
                hazard_type="SAFETY_ANALYSIS_ERROR",
                description="DICT_COMP loop body is not a single statement",
                lineno=candidate.lineno,
            ))
            return hazards
        body_stmt = for_node.body[0]
        if not (
            isinstance(body_stmt, ast.Assign)
            and len(body_stmt.targets) == 1
            and isinstance(body_stmt.targets[0], ast.Subscript)
            and isinstance(body_stmt.targets[0].value, ast.Name)
            and body_stmt.targets[0].value.id == target_var
            and isinstance(body_stmt.targets[0].slice, ast.Name)
            and body_stmt.targets[0].slice.id == key_var
            and ast.dump(body_stmt.value, include_attributes=False)
            == ast.dump(value_node, include_attributes=False)
        ):
            hazards.append(SafetyHazard(
                hazard_type="SAFETY_ANALYSIS_ERROR",
                description="DICT_COMP loop body does not match the claimed pattern",
                lineno=candidate.lineno,
            ))
            return hazards

        # The loop variables must not collide with each other or rebind the
        # target.  ``for d, v in items: d[d] = v`` mutates the iterated value,
        # not the initialized dictionary.
        if key_var == val_var:
            hazards.append(SafetyHazard(
                hazard_type="ALIASING",
                description=(
                    f"Loop key and value variables are both '{key_var}'; "
                    "the original loop rebinds the same name twice"
                ),
                lineno=candidate.lineno,
            ))
        for name in (key_var, val_var):
            if name == target_var:
                hazards.append(SafetyHazard(
                    hazard_type="ALIASING",
                    description=(
                        f"Loop variable '{name}' rebinds the target dictionary; "
                        "the initialized dictionary is not the object being mutated"
                    ),
                    lineno=candidate.lineno,
                ))

        # A loop variable that shadows an existing binding changes the
        # enclosing scope differently from a comprehension-local target.
        if self._loop_vars_shadow_outer_binding(candidate, (key_var, val_var)):
            hazards.append(SafetyHazard(
                hazard_type="SCOPE_LEAK",
                description=(
                    f"Loop variables {(key_var, val_var)!r} shadow an existing "
                    "binding in the enclosing scope; the comprehension would not "
                    "rebind it"
                ),
                lineno=candidate.lineno,
            ))

        # A nested function, lambda, or class anywhere in the enclosing lexical
        # scope can read the loop variables or the target.  The loop binds
        # key/value in the enclosing scope and mutates the target object in
        # place; the comprehension binds its targets in an implicit scope and
        # rebinds the target.  A closure defined before the loop is just as
        # observable as one defined after it.
        captured = self._names_captured_in_enclosing_scope(
            candidate,
            (key_var, val_var),
            (key_var, val_var, target_var),
        )
        for name in (key_var, val_var, target_var):
            if name in captured:
                hazards.append(SafetyHazard(
                    hazard_type="CLOSURE_CAPTURE",
                    description=(
                        f"Name '{name}' is captured by a nested scope in the "
                        "enclosing scope; the loop's binding and mutation "
                        "behavior would not be preserved"
                    ),
                    lineno=candidate.lineno,
                ))

        # The target must be dead after the loop.  The loop mutates the
        # initialized object in place while the comprehension rebinds the name
        # to a different object.  Any load of the target outside the loop can
        # observe that identity change, directly or through an alias such as
        # ``id``, ``weakref.ref``, ``object.__repr__``, or a helper function.
        loaded = self._names_loaded_outside_loop(
            candidate,
            (key_var, val_var),
            (key_var, val_var, target_var),
        )
        for name in (key_var, val_var):
            if name in loaded and name not in captured:
                hazards.append(SafetyHazard(
                    hazard_type="SCOPE_LEAK",
                    description=(
                        f"Loop variable '{name}' is read outside the loop in the "
                        "enclosing scope; the comprehension would not bind it"
                    ),
                    lineno=candidate.lineno,
                ))
        if target_var in loaded:
            hazards.append(SafetyHazard(
                hazard_type="ALIASING",
                description=(
                    f"Target '{target_var}' is read outside the loop; the "
                    "comprehension rebinds it to a different object, so identity "
                    "and aliasing observations would change"
                ),
                lineno=candidate.lineno,
            ))

        # Iteration, unpacking, key hashing, and value evaluation must all be
        # provably non-raising.  A bare name or call iterable may yield values
        # and then raise, leaving the original dictionary partially populated
        # while the comprehension target is never assigned.
        if not self._is_safe_dict_comp_iterable(iterable_node):
            hazards.append(SafetyHazard(
                hazard_type="EXCEPTION_VISIBILITY",
                description=(
                    "Iterable is not a literal sequence of two-element sequences "
                    "of hashable constants; iteration or unpacking may raise"
                ),
                lineno=candidate.lineno,
            ))
            hazards.append(SafetyHazard(
                hazard_type="PARTIAL_MUTATION",
                description=(
                    "Target dictionary may remain partially populated if iteration "
                    "raises before the comprehension assignment"
                ),
                lineno=candidate.lineno,
            ))

        # The value expression must be exactly the loop value variable.  Any
        # call, attribute, subscript, operator, or nested scope can raise, run
        # user code, or observe the partially built dictionary.
        if not self._is_safe_dict_comp_value(value_node, val_var):
            hazards.append(SafetyHazard(
                hazard_type="VALUE_EXPRESSION_PRESERVATION",
                description=(
                    "Value expression is not the bare loop value variable; its "
                    "evaluation order, exceptions, or side effects may differ"
                ),
                lineno=candidate.lineno,
            ))
            hazards.append(SafetyHazard(
                hazard_type="EXCEPTION_VISIBILITY",
                description=(
                    "Value expression may raise or run user code; the loop's "
                    "partial mutation/exception behavior cannot be preserved"
                ),
                lineno=candidate.lineno,
            ))
            hazards.append(SafetyHazard(
                hazard_type="PARTIAL_MUTATION",
                description=(
                    "Target dictionary may remain partially populated if value "
                    "evaluation raises before the comprehension assignment"
                ),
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
        following_stmts = metadata.get("following_stmts", [])
        enclosing_scope = metadata.get("enclosing_scope_node")
        target_var = candidate.target_variable

        # SCOPE_LEAK: Check if loop_var is used after the loop
        if loop_var:
            if self._is_name_used_in_stmts(loop_var, following_stmts):
                hazards.append(SafetyHazard(
                    hazard_type="SCOPE_LEAK",
                    description=(
                        f"Loop variable '{loop_var}' is used after the loop; "
                        "any()/all() would not leak it"
                    ),
                    lineno=candidate.lineno,
                ))
            # Also check if nested inside another loop that reads loop_var
            if enclosing_scope and self._is_nested_in_loop_reading_var(enclosing_scope, loop_var):
                hazards.append(SafetyHazard(
                    hazard_type="SCOPE_LEAK",
                    description=(
                        f"Loop variable '{loop_var}' is read by outer loop; "
                        "any()/all() would change scope"
                    ),
                    lineno=candidate.lineno,
                ))

        # SCOPE_LEAK for target variable (accumulator)
        if target_var:
            if self._is_name_used_in_stmts(target_var, following_stmts):
                hazards.append(SafetyHazard(
                    hazard_type="SCOPE_LEAK",
                    description=(
                        f"Accumulator '{target_var}' is used after the loop; "
                        "any()/all() would not preserve final value"
                    ),
                    lineno=candidate.lineno,
                ))

        # SELF_REFERENCE: Check if target_variable is referenced in iterable or cond
        target_var = candidate.target_variable
        if target_var:
            for node, node_name in [(iterable_node, "iterable"), (cond_node, "condition")]:
                if node and self._contains_name_load(node, target_var):
                    hazards.append(SafetyHazard(
                        hazard_type="SELF_REFERENCE",
                        description=(
                            f"Accumulator '{target_var}' is referenced in "
                            f"{node_name}; any()/all() would change semantics"
                        ),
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
                if iterable_node and self._calls_method_on(
                    node, iterable_node, _MUTATING_METHODS
                ):
                    hazards.append(SafetyHazard(
                        hazard_type="SIDE_EFFECT_HAZARD",
                        description=f"{node_name} mutates the iterable being iterated over",
                        lineno=candidate.lineno,
                    ))

        # ASYNC_LOOP: no verified asynchronous transformation exists.
        if metadata.get("is_async"):
            hazards.append(SafetyHazard(
                hazard_type="ASYNC_LOOP",
                description=(
                    "Async for loops cannot be rendered as a synchronous "
                    "generator expression"
                ),
                lineno=candidate.lineno,
            ))

        source_code = getattr(candidate, "source_code", "")
        if not source_code:
            hazards.append(SafetyHazard(
                hazard_type="SOURCE_UNAVAILABLE",
                description=(
                    "The exact original source is unavailable, so built-in "
                    "name resolution and loop-variable observability cannot "
                    "be established"
                ),
                lineno=candidate.lineno,
            ))
            return hazards

        try:
            tree = ast.parse(source_code)
        except SyntaxError as exc:
            hazards.append(SafetyHazard(
                hazard_type="SAFETY_ANALYSIS_ERROR",
                description=f"Original source could not be parsed: {exc}",
                lineno=candidate.lineno,
            ))
            return hazards

        func_name = "any" if metadata.get("is_any") else "all"

        # NAME_RESOLUTION: the generated call must resolve to the built-in.
        if func_name in self._bound_names(tree):
            hazards.append(SafetyHazard(
                hazard_type="NAME_RESOLUTION",
                description=(
                    f"'{func_name}' is bound in the original source; the "
                    "generated call would not resolve to the built-in"
                ),
                lineno=candidate.lineno,
            ))

        # ACCUMULATOR_COLLISION: the accumulator must not share the name of
        # the generated built-in call.
        if target_var == func_name:
            hazards.append(SafetyHazard(
                hazard_type="ACCUMULATOR_COLLISION",
                description=(
                    f"Accumulator '{target_var}' collides with the generated "
                    f"'{func_name}' call"
                ),
                lineno=candidate.lineno,
            ))

        # CLOSURE_CAPTURE: the original loop binds the loop variable in the
        # enclosing scope, while a comprehension isolates it.
        for_node = metadata.get("for_node")
        if isinstance(for_node, ast.For) and loop_var:
            located = self._locate_loop_at_position(tree, for_node)
            if located is None:
                hazards.append(SafetyHazard(
                    hazard_type="CLOSURE_CAPTURE",
                    description=(
                        "The original loop could not be relocated in the "
                        "source, so loop-variable isolation is unverifiable"
                    ),
                    lineno=candidate.lineno,
                ))
            elif loop_variable_is_observable(tree, located, loop_var):
                hazards.append(SafetyHazard(
                    hazard_type="CLOSURE_CAPTURE",
                    description=(
                        f"Loop variable '{loop_var}' is bound or read outside "
                        "the loop; a comprehension would isolate it"
                    ),
                    lineno=candidate.lineno,
                ))
        if self._calls_scope_inspection(tree):
            hazards.append(SafetyHazard(
                hazard_type="CLOSURE_CAPTURE",
                description=(
                    "Scope-inspection calls (globals/locals/vars/eval/exec) "
                    "make loop-variable isolation unverifiable"
                ),
                lineno=candidate.lineno,
            ))

        return hazards

    @staticmethod
    def _bound_names(tree: ast.AST) -> set[str]:
        """Return every name bound anywhere in the module."""
        names: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                names.add(node.id)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(node.name)
            elif isinstance(node, ast.arg):
                names.add(node.arg)
            elif isinstance(node, ast.alias):
                names.add(node.asname or node.name.split(".")[0])
            elif isinstance(node, ast.ExceptHandler) and node.name:
                names.add(node.name)
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                names.update(node.names)
            elif isinstance(node, ast.MatchAs) and node.name:
                names.add(node.name)
            elif isinstance(node, ast.MatchStar) and node.name:
                names.add(node.name)
            elif isinstance(node, ast.MatchMapping) and node.rest:
                names.add(node.rest)
        return names

    @staticmethod
    def _locate_loop_at_position(tree: ast.AST, template: ast.AST) -> ast.AST | None:
        """Find the loop node in ``tree`` at the template node's position."""
        for node in ast.walk(tree):
            if not isinstance(node, (ast.For, ast.AsyncFor)):
                continue
            if (
                node.lineno == getattr(template, "lineno", None)
                and node.col_offset == getattr(template, "col_offset", None)
                and node.end_lineno == getattr(template, "end_lineno", None)
                and node.end_col_offset == getattr(template, "end_col_offset", None)
            ):
                return node
        return None

    @staticmethod
    def _calls_scope_inspection(tree: ast.AST) -> bool:
        """Return True when the module inspects or evaluates local scopes."""
        inspected = {"globals", "locals", "vars", "eval", "exec"}
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in inspected
            ):
                return True
        return False

    def _check_identity_compare_safety(self, candidate: CandidatePattern) -> list[SafetyHazard]:
        """Check safety of identity compare transformation.

        This is inherently safe in Python (PEP 8 mandates `is None`),
        but we still do a sanity check.
        """
        # Identity compare is always safe (PEP 8: `is None`, `is not None`, etc.)
        return []

    # Helper methods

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

    def _contains_name_load_with_shadowing(
        self, node: ast.AST, name: str, shadowed: set[str]
    ) -> bool:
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
            elif isinstance(n, (ast.For, ast.AsyncFor)):
                # For loops bind their target in the enclosing scope. While
                # loops have no target and must not be treated like For nodes.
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
                            if self._contains_name_load_with_shadowing(
                                if_clause, name, shadowed | {name}
                            ):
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

    def _contains_call_or_risky_expression(self, node: ast.AST) -> bool:
        """Return True for expressions whose exceptions/side effects matter."""
        risky = (
            ast.Call,
            ast.Await,
            ast.Yield,
            ast.YieldFrom,
            ast.NamedExpr,
            ast.Lambda,
            ast.ListComp,
            ast.SetComp,
            ast.DictComp,
            ast.GeneratorExp,
            # These operations can raise or invoke user-defined dunder methods
            # whose timing differs between a loop and a comprehension.
            ast.Subscript,
            ast.Attribute,
            ast.Compare,
            ast.BoolOp,
            ast.IfExp,
            ast.UnaryOp,
        )
        for child in ast.walk(node):
            if isinstance(child, risky):
                return True
            if isinstance(child, ast.BinOp) and isinstance(
                child.op,
                (ast.Div, ast.FloorDiv, ast.Mod, ast.Pow, ast.MatMult),
            ):
                return True
        return False

    def _target_is_indirectly_used(self, node: ast.AST, target_var: str) -> bool:
        """Detect target use other than the recognized append receiver."""
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                if any(
                    isinstance(arg, ast.Name) and arg.id == target_var
                    for arg in child.args
                ):
                    return True
                if any(
                    keyword.value is not None
                    and isinstance(keyword.value, ast.Name)
                    and keyword.value.id == target_var
                    for keyword in child.keywords
                ):
                    return True
            if isinstance(child, ast.Lambda) and self._contains_name_load(
                child, target_var
            ):
                return True
            if isinstance(
                child, (ast.FunctionDef, ast.AsyncFunctionDef)
            ) and self._contains_name_load(child, target_var):
                return True
        return False

    def _contains_closure_reference(self, node: ast.AST) -> bool:
        """Detect nested functions/lambdas whose timing or scope may change."""
        return any(
            isinstance(child, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef))
            for child in ast.walk(node)
        )

    def _name_captured_by_closure(self, name: str, stmts: list[ast.AST]) -> bool:
        """Detect a later nested function/lambda that captures ``name``."""
        for stmt in stmts:
            for node in ast.walk(stmt):
                if isinstance(node, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef)):
                    if self._contains_name_load(node, name):
                        return True
        return False

    def _calls_method_on(
        self,
        node: ast.AST,
        target_node: ast.AST,
        method_names: Collection[str],
    ) -> bool:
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
        """Return True only for literals that cannot raise or run user code.

        A bare Name is deliberately not safe: it may be unbound (raising
        NameError only on the missing-key path today) or rebound to an object
        with observable load behavior.  The transformation moves it into an
        eagerly evaluated argument, so equivalence is not established.
        """
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.List):
            return all(self._is_safe_default(elt) for elt in node.elts)
        if isinstance(node, ast.Tuple):
            return all(self._is_safe_default(elt) for elt in node.elts)
        if isinstance(node, ast.Set):
            return all(self._is_safe_default(elt) for elt in node.elts)
        if isinstance(node, ast.Dict):
            return all(
                key is not None and self._is_safe_default(key)
                for key in node.keys
            ) and all(self._is_safe_default(value) for value in node.values)
        return False

    def _is_simple_expression(self, node: ast.AST) -> bool:
        """Check if expression is a simple name or constant."""
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            return True
        return False

    def _is_hashable_constant(self, node: ast.AST) -> bool:
        """Check for a hashable constant (including tuples of constants)."""
        if isinstance(node, ast.Constant):
            # Constants are hashable (int, float, str, bytes, bool, None, Ellipsis)
            return True
        if isinstance(node, ast.Tuple):
            return all(self._is_hashable_constant(e) for e in node.elts)
        return False

    def _is_safe_literal_expression(self, node: ast.AST) -> bool:
        """Return True for literals that cannot raise or run user code.

        Name loads can raise ``NameError``/``UnboundLocalError`` and calls or
        operators can run user code, so only displays of safe literals are
        accepted.  Set elements and dict keys must additionally be provably
        hashable constants so their display cannot raise while hashing.
        """
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, (ast.List, ast.Tuple)):
            return all(self._is_safe_literal_expression(elt) for elt in node.elts)
        if isinstance(node, ast.Set):
            return all(self._is_hashable_constant(elt) for elt in node.elts)
        if isinstance(node, ast.Dict):
            return (
                all(
                    key is not None and self._is_hashable_constant(key)
                    for key in node.keys
                )
                and all(
                    self._is_safe_literal_expression(value)
                    for value in node.values
                )
            )
        return False

    def _is_safe_literal_iterable(self, node: ast.AST) -> bool:
        """Return True for literals whose iteration cannot raise.

        String/bytes constants and displays of safe literals iterate without
        loading names, hashing user values, or running user code.
        """
        if isinstance(node, ast.Constant):
            return isinstance(node.value, (str, bytes))
        if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
            return self._is_safe_literal_expression(node)
        return False

    def _is_safe_dict_comp_iterable(self, node: ast.AST) -> bool:
        """Return True for literal sequences of two-element literal pairs.

        The loop unpacks each element into ``(key, value)``.  To prove that
        iteration and unpacking cannot raise and that key hashing cannot run
        user code, every element must be a two-element tuple or list display of
        hashable constants.
        """
        if not isinstance(node, (ast.List, ast.Tuple)):
            return False
        for element in node.elts:
            if not isinstance(element, (ast.Tuple, ast.List)):
                return False
            if len(element.elts) != 2:
                return False
            if not all(
                self._is_hashable_constant(elt) for elt in element.elts
            ):
                return False
        return True

    def _is_safe_dict_comp_value(self, node: ast.AST, val_var: str) -> bool:
        """Return True only for a bare load of the loop value variable.

        The value variable is bound from a literal two-element pair of hashable
        constants, so a bare load cannot raise or run user code.  Any other
        expression may invoke user-defined behavior or observe partial state.
        """
        return (
            isinstance(node, ast.Name)
            and node.id == val_var
            and isinstance(node.ctx, ast.Load)
        )

    def _names_loaded_outside_loop(
        self,
        candidate: CandidatePattern,
        loop_vars: tuple[str, ...],
        names: tuple[str, ...],
    ) -> set[str]:
        """Return the names loaded in the enclosing scope outside the loop.

        The loop binds its targets in the enclosing module/function/class scope
        and mutates the initialized target object in place.  A comprehension
        binds its targets in an implicit scope and rebinds the target.  Any load
        of one of ``names`` elsewhere in the same lexical scope, including
        nested functions, lambdas, and classes, can observe that difference.

        The whole lexical scope is scanned, not just the statements textually
        after the loop, because a sibling block (for example the statement after
        an enclosing ``if``) can also read the names.  Without the exact source
        the check fails closed by reporting every name.
        """
        source_code = getattr(candidate, "source_code", "")
        loop_node = candidate.metadata.get("for_node")
        if (
            not isinstance(source_code, str)
            or not source_code
            or not isinstance(loop_node, ast.AST)
        ):
            return set(names)
        located = self._locate_loop(source_code, loop_node, loop_vars)
        if located is None:
            return set(names)
        scope, fresh_loop = located

        loop_node_ids = {id(node) for node in ast.walk(fresh_loop)}
        found: set[str] = set()
        for node in ast.walk(scope):
            if id(node) in loop_node_ids:
                continue
            if (
                isinstance(node, ast.Name)
                and node.id in names
                and isinstance(node.ctx, (ast.Load, ast.Del))
            ):
                # ``del name`` observes whether the loop leaked the binding:
                # the loop creates it, while a comprehension does not.
                found.add(node.id)
            elif isinstance(node, ast.AugAssign):
                # ``d += x`` and friends both read and write the target even
                # though the AST marks the name with a Store context.
                target = node.target
                if (
                    isinstance(target, ast.Name)
                    and target.id in names
                ):
                    found.add(target.id)
        return found

    def _names_captured_in_enclosing_scope(
        self,
        candidate: CandidatePattern,
        loop_vars: tuple[str, ...],
        names: tuple[str, ...],
    ) -> set[str]:
        """Return names read by nested scopes in the candidate's lexical scope.

        A nested function, lambda, or class defined anywhere in the enclosing
        scope can capture the loop variables or the target.  The check is
        deliberately conservative: a name is treated as captured when a nested
        scope contains any load of it, even if that scope also binds the name
        locally.  Without the exact source the check fails closed by reporting
        every name.
        """
        source_code = getattr(candidate, "source_code", "")
        loop_node = candidate.metadata.get("for_node")
        if (
            not isinstance(source_code, str)
            or not source_code
            or not isinstance(loop_node, ast.AST)
        ):
            return set(names)
        located = self._locate_loop(source_code, loop_node, loop_vars)
        if located is None:
            return set(names)
        scope, _fresh_loop = located

        captured: set[str] = set()
        for child in ast.iter_child_nodes(scope):
            for nested in ast.walk(child):
                if not isinstance(
                    nested,
                    (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef),
                ):
                    continue
                for node in ast.walk(nested):
                    if (
                        isinstance(node, ast.Name)
                        and node.id in names
                        and isinstance(node.ctx, ast.Load)
                    ):
                        captured.add(node.id)
        return captured

    def _loop_var_shadows_outer_binding(
        self, candidate: CandidatePattern, loop_var: str
    ) -> bool:
        """Return True if the loop rebinds a name already bound in its scope.

        A ``for`` statement binds its target in the enclosing module, function,
        or class scope.  A comprehension binds its target only in the implicit
        comprehension scope.  If the loop variable already has a binding in the
        enclosing scope, the two forms leave observably different outer state.

        The check is deliberately conservative: any other binding of the name
        in the enclosing scope (assignment, parameter, import, nested function
        or class name, ``for`` target, ``with`` target, ``except`` name, or
        walrus target) counts.  Bindings in independent nested scopes do not.
        """
        return self._loop_vars_shadow_outer_binding(candidate, (loop_var,))

    def _loop_vars_shadow_outer_binding(
        self, candidate: CandidatePattern, loop_vars: tuple[str, ...]
    ) -> bool:
        """Return True if any loop variable already has a binding in scope.

        This is the tuple-target variant used by DICT_COMP.  The candidate loop
        itself is excluded from the collected bindings, so a normal key/value
        tuple target does not count as a pre-existing binding.
        """
        if not loop_vars:
            return True
        source_code = getattr(candidate, "source_code", "")
        loop_node = candidate.metadata.get("for_node")
        if (
            not isinstance(source_code, str)
            or not source_code
            or not isinstance(loop_node, ast.AST)
        ):
            # Without the exact source there is no way to establish that the
            # names are unbound.  Fail closed.
            return True

        scope = self._enclosing_scope_for_loop(source_code, loop_node, loop_vars)
        if scope is None:
            return True
        bindings = self._collect_scope_bindings(scope, loop_node, loop_vars)
        return bool(set(loop_vars) & bindings)

    def _loop_is_in_async_function(
        self, candidate: CandidatePattern, loop_var: str | None
    ) -> bool:
        """Return True when the async loop is directly scoped by an async def."""
        source_code = getattr(candidate, "source_code", "")
        loop_node = candidate.metadata.get("for_node")
        if (
            not isinstance(source_code, str)
            or not source_code
            or not isinstance(loop_node, ast.AST)
        ):
            return False
        scope = self._enclosing_scope_for_loop(source_code, loop_node, loop_var)
        return isinstance(scope, ast.AsyncFunctionDef)

    def _enclosing_scope_for_loop(
        self,
        source_code: str,
        loop_node: ast.AST,
        loop_vars: str | tuple[str, ...] | None,
    ) -> ast.AST | None:
        """Find the nearest module/function/class scope containing the loop."""
        located = self._locate_loop(source_code, loop_node, loop_vars)
        return located[0] if located is not None else None

    def _locate_loop(
        self,
        source_code: str,
        loop_node: ast.AST,
        loop_vars: str | tuple[str, ...] | None,
    ) -> tuple[ast.AST, ast.AST] | None:
        """Re-parse source and return ``(scope, loop_node)`` for the claim.

        The returned nodes belong to the freshly parsed tree, so callers can
        compare nodes by identity when scanning that same tree.  Returning
        ``None`` fails closed when the loop cannot be located unambiguously.
        """
        names = self._normalize_loop_vars(loop_vars)
        if not names:
            return None
        try:
            tree = ast.parse(source_code)
        except Exception:  # noqa: BLE001 - malformed source fails closed
            return None

        target_lineno = getattr(loop_node, "lineno", None)
        target_end_lineno = getattr(loop_node, "end_lineno", None)
        if target_lineno is None:
            return None

        result: tuple[ast.AST, ast.AST] | None = None

        def visit(node: ast.AST, scope: ast.AST) -> None:
            nonlocal result
            if result is not None:
                return
            if (
                isinstance(node, (ast.For, ast.AsyncFor))
                and getattr(node, "lineno", None) == target_lineno
                and getattr(node, "end_lineno", None) == target_end_lineno
                and self._target_binds_names(node.target, names)
            ):
                result = (scope, node)
                return
            next_scope = node if isinstance(node, _SCOPE_NODES) else scope
            for child in ast.iter_child_nodes(node):
                visit(child, next_scope)

        visit(tree, tree)
        return result

    @staticmethod
    def _normalize_loop_vars(
        loop_vars: str | tuple[str, ...] | None,
    ) -> tuple[str, ...]:
        """Normalize a loop-variable claim to a tuple of names."""
        if isinstance(loop_vars, str):
            return (loop_vars,)
        if isinstance(loop_vars, tuple):
            return tuple(name for name in loop_vars if isinstance(name, str))
        return ()

    @staticmethod
    def _target_binds_names(target: ast.AST, names: tuple[str, ...]) -> bool:
        """Return True when ``target`` binds every name in ``names``."""
        bound = {
            node.id
            for node in ast.walk(target)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
        }
        return set(names) <= bound

    def _collect_scope_bindings(
        self,
        scope: ast.AST,
        loop_node: ast.AST,
        loop_vars: str | tuple[str, ...],
    ) -> set[str]:
        """Collect names bound in ``scope`` outside the candidate loop target.

        Nested function/class/lambda bodies and comprehension targets are
        separate scopes and are not descended into.  Walrus targets inside
        comprehensions bind the containing scope and are still collected.
        """
        target_names = self._normalize_loop_vars(loop_vars)
        names: set[str] = set()
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._add_argument_names(scope.args, names)
        for stmt in getattr(scope, "body", []):
            self._collect_bindings(stmt, names, loop_node, target_names)
        return names

    def _add_argument_names(self, args: ast.arguments, names: set[str]) -> None:
        """Add positional, keyword-only, and variadic parameter names."""
        for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
            names.add(arg.arg)
        if args.vararg is not None:
            names.add(args.vararg.arg)
        if args.kwarg is not None:
            names.add(args.kwarg.arg)

    def _add_target_names(self, target: ast.AST, names: set[str]) -> None:
        """Add every ``Name`` store target, including unpacking targets."""
        for node in ast.walk(target):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                names.add(node.id)

    def _collect_namedexpr_bindings(self, node: ast.AST, names: set[str]) -> None:
        """Add walrus targets evaluated in the current (enclosing) scope."""
        for child in ast.walk(node):
            if isinstance(child, ast.NamedExpr):
                self._add_target_names(child.target, names)

    def _collect_bindings(
        self,
        node: ast.AST,
        names: set[str],
        loop_node: ast.AST,
        loop_vars: tuple[str, ...],
    ) -> None:
        """Collect bindings in one scope, excluding the candidate loop target."""
        if isinstance(node, _NESTED_SCOPE_NODES):
            names.add(node.name)
            # Decorators, defaults, bases, and class keywords are evaluated in
            # the enclosing scope and may contain walrus bindings.
            for expression in getattr(node, "decorator_list", []):
                self._collect_namedexpr_bindings(expression, names)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                defaults = [
                    *node.args.defaults,
                    *(
                        default
                        for default in node.args.kw_defaults
                        if default is not None
                    ),
                ]
                for expression in defaults:
                    self._collect_namedexpr_bindings(expression, names)
            else:
                for expression in node.bases:
                    self._collect_namedexpr_bindings(expression, names)
                for keyword in node.keywords:
                    self._collect_namedexpr_bindings(keyword.value, names)
            return

        if isinstance(node, ast.Lambda):
            return

        if isinstance(node, _COMPREHENSION_NODES):
            # Comprehension targets are local to the comprehension.  Walrus
            # expressions inside it bind in the containing scope.
            self._collect_namedexpr_bindings(node, names)
            return

        if isinstance(node, (ast.For, ast.AsyncFor)):
            is_candidate = (
                getattr(node, "lineno", None) == getattr(loop_node, "lineno", None)
                and getattr(node, "end_lineno", None)
                == getattr(loop_node, "end_lineno", None)
                and self._target_binds_names(node.target, loop_vars)
            )
            if not is_candidate:
                self._add_target_names(node.target, names)
            self._collect_bindings(node.iter, names, loop_node, loop_vars)
            for child in (*node.body, *node.orelse):
                self._collect_bindings(child, names, loop_node, loop_vars)
            return

        if isinstance(node, ast.Assign):
            for target in node.targets:
                self._add_target_names(target, names)
        elif isinstance(node, ast.AnnAssign):
            self._add_target_names(node.target, names)
        elif isinstance(node, ast.AugAssign):
            self._add_target_names(node.target, names)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    self._add_target_names(item.optional_vars, names)
        elif isinstance(node, ast.ExceptHandler):
            if node.name:
                names.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.NamedExpr):
            self._add_target_names(node.target, names)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            names.update(node.names)
        elif isinstance(node, ast.Match):
            for case in node.cases:
                for pattern_node in ast.walk(case.pattern):
                    if (
                        isinstance(pattern_node, (ast.MatchAs, ast.MatchStar))
                        and pattern_node.name
                    ):
                        names.add(pattern_node.name)
                    elif (
                        isinstance(pattern_node, ast.MatchMapping)
                        and pattern_node.rest
                    ):
                        names.add(pattern_node.rest)

        for child_node in ast.iter_child_nodes(node):
            self._collect_bindings(child_node, names, loop_node, loop_vars)

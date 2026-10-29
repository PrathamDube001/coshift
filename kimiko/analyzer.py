"""AST traversal and pattern detection module.

This module is responsible for parsing Python source code and detecting
candidate patterns that could be optimized.
"""

import ast
import textwrap
from dataclasses import dataclass

from kimiko.models import CandidatePattern, RuleID

# ``ast.TryStar`` only exists on Python 3.11+, while the project supports 3.10.
_TRY_TYPES = (ast.Try, getattr(ast, "TryStar", ast.Try))
_TRY_WITH_TYPES = _TRY_TYPES + (ast.With, ast.AsyncWith)
_SCOPE_INSPECTION_BUILTINS = frozenset(
    {"locals", "globals", "eval", "exec", "dir", "vars"}
)
_SCOPE_INSPECTION_NAMES = _SCOPE_INSPECTION_BUILTINS | {"builtins", "__builtins__"}


def _target_names(target: ast.AST) -> frozenset[str]:
    """Return the names bound by a loop or comprehension target."""
    return frozenset(
        node.id
        for node in ast.walk(target)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
    )


def _loaded_names(node: ast.AST) -> frozenset[str]:
    """Collect names loaded by a statement, honoring nested loop bindings.

    The result is intentionally conservative: a load inside a nested function
    still counts as a use of the outer name. Nested loop and comprehension
    targets do shadow the name inside their bodies, which mirrors the previous
    safety check while avoiding repeated whole-subtree walks.
    """
    names: set[str] = set()

    def visit(current: ast.AST, bound: frozenset[str]) -> None:
        if isinstance(current, ast.Name):
            if isinstance(current.ctx, ast.Load) and current.id not in bound:
                names.add(current.id)
            return

        if isinstance(current, (ast.For, ast.AsyncFor)):
            visit(current.iter, bound)
            inner = bound | _target_names(current.target)
            for child in current.body:
                visit(child, inner)
            # ``else`` runs even when the iterable is empty. In that case the
            # loop target was never assigned, so a read there can still observe
            # the value leaked by an earlier loop.
            for child in current.orelse:
                visit(child, bound)
            return

        if isinstance(current, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = bound
            for generator in current.generators:
                visit(generator.iter, inner)
                inner = inner | _target_names(generator.target)
                for condition in generator.ifs:
                    visit(condition, inner)
            if isinstance(current, ast.DictComp):
                visit(current.key, inner)
                visit(current.value, inner)
            else:
                visit(current.elt, inner)
            return

        for child in ast.iter_child_nodes(current):
            visit(child, bound)

    visit(node, frozenset())
    return frozenset(names)


class _ScopeUsageIndex:
    """O(1) lookup for whether a name is loaded after a statement index."""

    __slots__ = ("_last_load",)

    def __init__(self, body: list[ast.stmt]) -> None:
        last_load: dict[str, int] = {}
        for index, statement in enumerate(body):
            for name in _loaded_names(statement):
                last_load[name] = index
        self._last_load = last_load

    def used_at_or_after(self, start: int, name: str) -> bool:
        return self._last_load.get(name, -1) >= start


def _argument_nodes(arguments: ast.arguments) -> tuple[ast.arg, ...]:
    """Return every argument node, including variadic and keyword-only args."""
    nodes: list[ast.arg] = []
    nodes.extend(arguments.posonlyargs)
    nodes.extend(arguments.args)
    nodes.extend(arguments.kwonlyargs)
    if arguments.vararg is not None:
        nodes.append(arguments.vararg)
    if arguments.kwarg is not None:
        nodes.append(arguments.kwarg)
    return tuple(nodes)


def _function_bindings(
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda,
) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """Return names bound locally, declared global, and declared nonlocal.

    The local-name result is intentionally an under-approximation. Missing a
    local binding only makes the scope observation check more conservative.
    Comprehension targets are excluded because they bind the comprehension
    scope, not the containing function; assignment expressions inside a
    comprehension still bind the containing scope.
    """
    local_names: set[str] = {
        argument.arg for argument in _argument_nodes(node.args)
    }
    declared_global: set[str] = set()
    declared_nonlocal: set[str] = set()

    def collect_named_expressions(current: ast.AST) -> None:
        if isinstance(
            current,
            (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef),
        ):
            return
        if isinstance(current, ast.NamedExpr) and isinstance(
            current.target, ast.Name
        ):
            local_names.add(current.target.id)
        for child in ast.iter_child_nodes(current):
            collect_named_expressions(child)

    if isinstance(node, ast.Lambda):
        collect_named_expressions(node.body)
        return (
            frozenset(local_names - declared_global - declared_nonlocal),
            frozenset(declared_global),
            frozenset(declared_nonlocal),
        )

    def collect(current: ast.AST) -> None:
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            local_names.add(current.name)
            return
        if isinstance(current, ast.ClassDef):
            local_names.add(current.name)
            return
        if isinstance(current, ast.Lambda):
            return
        if isinstance(
            current, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)
        ):
            collect_named_expressions(current)
            return
        if isinstance(current, ast.Global):
            declared_global.update(current.names)
            return
        if isinstance(current, ast.Nonlocal):
            declared_nonlocal.update(current.names)
            return
        if isinstance(current, ast.ExceptHandler) and current.name:
            local_names.add(current.name)
        if isinstance(current, ast.Name) and isinstance(
            current.ctx, (ast.Store, ast.Del)
        ):
            local_names.add(current.id)
        if isinstance(current, (ast.Import, ast.ImportFrom)):
            for alias in current.names:
                local_names.add(alias.asname or alias.name.split(".")[0])
        for child in ast.iter_child_nodes(current):
            collect(child)

    for statement in node.body:
        collect(statement)
    return (
        frozenset(local_names - declared_global - declared_nonlocal),
        frozenset(declared_global),
        frozenset(declared_nonlocal),
    )


@dataclass(frozen=True)
class _ScopeOccurrence:
    """One observable name use in a lexical scope."""

    node: ast.Name
    in_closure: bool
    enclosing_try_with: tuple[ast.AST, ...]
    shadowing_scopes: tuple[ast.AST, ...]
    is_delete: bool = False


class _ScopeObservationIndex:
    """Index unshadowed name observations for one lexical scope.

    This is deliberately conservative. It records loads and deletions outside
    nested function locals, treats nested functions and generator expressions as
    deferred/closure observations, and tracks enclosing try/with constructs and
    loop/with targets that rebind a name before a load. It is not a complete
    dataflow or alias analysis.
    """

    __slots__ = (
        "_by_name",
        "_parents",
        "_shadowing_scopes",
        "dynamic_read",
        "declared_global_or_nonlocal",
    )

    def __init__(self, root: ast.AST) -> None:
        self._by_name: dict[str, list[_ScopeOccurrence]] = {}
        self._parents: dict[int, ast.AST] = {}
        self._shadowing_scopes: list[ast.AST] = []
        self.dynamic_read = False
        self.declared_global_or_nonlocal: set[str] = set()
        self._index_parents(root)

        if isinstance(
            root, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        ):
            for statement in getattr(root, "body", []):
                self._visit(statement, frozenset(), 0, (), frozenset())
        else:
            self._visit(root, frozenset(), 0, (), frozenset())

    def _index_parents(self, root: ast.AST) -> None:
        for parent in ast.walk(root):
            for child in ast.iter_child_nodes(parent):
                self._parents[id(child)] = parent

    def is_ancestor(self, ancestor: ast.AST, node: ast.AST) -> bool:
        """Return True when ``ancestor`` lexically contains ``node``."""
        current: ast.AST | None = node
        while current is not None:
            if current is ancestor:
                return True
            current = self._parents.get(id(current))
        return False

    def observations(self, name: str) -> tuple[_ScopeOccurrence, ...]:
        return tuple(self._by_name.get(name, ()))

    def _record(
        self,
        node: ast.Name,
        closure_depth: int,
        enclosing_try_with: tuple[ast.AST, ...],
        is_delete: bool,
    ) -> None:
        self._by_name.setdefault(node.id, []).append(
            _ScopeOccurrence(
                node=node,
                in_closure=closure_depth > 0,
                enclosing_try_with=enclosing_try_with,
                shadowing_scopes=tuple(self._shadowing_scopes),
                is_delete=is_delete,
            )
        )

    def _visit_scope_body(
        self,
        statements: list[ast.stmt],
        closure_depth: int,
        enclosing_try_with: tuple[ast.AST, ...],
        local_skip: frozenset[str],
    ) -> None:
        """Visit a fresh function/class body with no enclosing loop shadowing."""
        saved_scopes = self._shadowing_scopes
        self._shadowing_scopes = []
        try:
            for statement in statements:
                self._visit(
                    statement,
                    frozenset(),
                    closure_depth,
                    enclosing_try_with,
                    local_skip,
                )
        finally:
            self._shadowing_scopes = saved_scopes

    def _visit_function_header(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda,
        bound: frozenset[str],
        closure_depth: int,
        enclosing_try_with: tuple[ast.AST, ...],
        local_skip: frozenset[str],
    ) -> None:
        for decorator in getattr(node, "decorator_list", ()):
            self._visit(decorator, bound, closure_depth, enclosing_try_with, local_skip)
        for argument in _argument_nodes(node.args):
            if argument.annotation is not None:
                self._visit(
                    argument.annotation,
                    bound,
                    closure_depth,
                    enclosing_try_with,
                    local_skip,
                )
        for default in node.args.defaults:
            self._visit(default, bound, closure_depth, enclosing_try_with, local_skip)
        for kw_default in node.args.kw_defaults:
            if kw_default is not None:
                self._visit(
                    kw_default, bound, closure_depth, enclosing_try_with, local_skip
                )
        returns = getattr(node, "returns", None)
        if returns is not None:
            self._visit(returns, bound, closure_depth, enclosing_try_with, local_skip)
        for type_param in getattr(node, "type_params", ()):
            self._visit(
                type_param, bound, closure_depth, enclosing_try_with, local_skip
            )

    def _visit(
        self,
        node: ast.AST,
        bound: frozenset[str],
        closure_depth: int,
        enclosing_try_with: tuple[ast.AST, ...],
        local_skip: frozenset[str],
    ) -> None:
        if isinstance(node, ast.Name):
            if node.id in local_skip or node.id in bound:
                return
            if isinstance(node.ctx, ast.Load):
                if node.id in _SCOPE_INSPECTION_NAMES:
                    # A reference to a scope-inspection builtin can be stored
                    # and called later (for example ``observe = locals``).
                    self.dynamic_read = True
                self._record(node, closure_depth, enclosing_try_with, False)
            elif isinstance(node.ctx, ast.Del):
                self._record(node, closure_depth, enclosing_try_with, True)
            return

        if isinstance(node, ast.Attribute) and node.attr in _SCOPE_INSPECTION_BUILTINS:
            # ``builtins.globals`` (or an aliased builtins module) can inspect
            # scope even when the receiver is not literally named ``builtins``.
            self.dynamic_read = True

        if isinstance(node, ast.ImportFrom):
            if node.module in {"builtins", "__builtins__"} and any(
                alias.name in _SCOPE_INSPECTION_BUILTINS or alias.name == "*"
                for alias in node.names
            ):
                # ``from builtins import globals as observe`` is still a
                # scope-inspection gateway.
                self.dynamic_read = True

        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            # ``name += value`` reads the old value before rebinding it. The AST
            # represents the target as Store-only, so record it explicitly.
            if node.target.id not in local_skip and node.target.id not in bound:
                self._record(
                    node.target, closure_depth, enclosing_try_with, False
                )
            self._visit(
                node.value,
                bound,
                closure_depth,
                enclosing_try_with,
                local_skip,
            )
            return

        if isinstance(node, ast.Call):
            scope_builtins = {"locals", "globals", "eval", "exec", "dir", "vars"}
            if isinstance(node.func, ast.Name):
                # ``globals``/``eval``/``exec`` in a nested function can still
                # read module globals. ``locals``/``dir``/``vars`` without
                # arguments only expose the current scope, so they matter at
                # closure_depth zero.
                if node.func.id in {"globals", "eval", "exec"}:
                    self.dynamic_read = True
                elif closure_depth == 0:
                    if node.func.id in {"locals", "dir"}:
                        self.dynamic_read = True
                    elif (
                        node.func.id == "vars"
                        and not node.args
                        and not node.keywords
                    ):
                        self.dynamic_read = True
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in {"builtins", "__builtins__"}
                and node.func.attr in scope_builtins
            ):
                self.dynamic_read = True

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._visit_function_header(
                node, bound, closure_depth, enclosing_try_with, local_skip
            )
            local_names, declared_global, declared_nonlocal = _function_bindings(node)
            self.declared_global_or_nonlocal.update(declared_global)
            self.declared_global_or_nonlocal.update(declared_nonlocal)
            nested_skip = frozenset(
                local_names - declared_global - declared_nonlocal
            )
            self._visit_scope_body(
                node.body, closure_depth + 1, (), nested_skip
            )
            return

        if isinstance(node, ast.Lambda):
            self._visit_function_header(
                node, bound, closure_depth, enclosing_try_with, local_skip
            )
            local_names, declared_global, declared_nonlocal = _function_bindings(node)
            self.declared_global_or_nonlocal.update(declared_global)
            self.declared_global_or_nonlocal.update(declared_nonlocal)
            nested_skip = frozenset(
                local_names - declared_global - declared_nonlocal
            )
            saved_scopes = self._shadowing_scopes
            self._shadowing_scopes = []
            try:
                self._visit(
                    node.body,
                    frozenset(),
                    closure_depth + 1,
                    (),
                    nested_skip,
                )
            finally:
                self._shadowing_scopes = saved_scopes
            return

        if isinstance(node, ast.ClassDef):
            for decorator in node.decorator_list:
                self._visit(
                    decorator, bound, closure_depth, enclosing_try_with, local_skip
                )
            for base in node.bases:
                self._visit(base, bound, closure_depth, enclosing_try_with, local_skip)
            for keyword in node.keywords:
                self._visit(
                    keyword.value,
                    bound,
                    closure_depth,
                    enclosing_try_with,
                    local_skip,
                )
            self._visit_scope_body(
                node.body, closure_depth, enclosing_try_with, frozenset()
            )
            return

        if isinstance(node, _TRY_TYPES):
            nested_try_with = enclosing_try_with + (node,)
            for statement in node.body:
                self._visit(
                    statement, bound, closure_depth, nested_try_with, local_skip
                )
            for handler in node.handlers:
                if handler.type is not None:
                    self._visit(
                        handler.type,
                        bound,
                        closure_depth,
                        nested_try_with,
                        local_skip,
                    )
                handler_bound = bound
                if handler.name:
                    handler_bound = handler_bound | frozenset({handler.name})
                for statement in handler.body:
                    self._visit(
                        statement,
                        handler_bound,
                        closure_depth,
                        nested_try_with,
                        local_skip,
                    )
            for statement in node.orelse:
                self._visit(
                    statement, bound, closure_depth, nested_try_with, local_skip
                )
            for statement in node.finalbody:
                self._visit(
                    statement, bound, closure_depth, nested_try_with, local_skip
                )
            return

        if isinstance(node, (ast.With, ast.AsyncWith)):
            nested_try_with = enclosing_try_with + (node,)
            for item in node.items:
                self._visit(
                    item.context_expr,
                    bound,
                    closure_depth,
                    nested_try_with,
                    local_skip,
                )
                if item.optional_vars is not None:
                    # The optional target is Store-only in the AST. Loads in
                    # the body still refer to the same function/module binding,
                    # so they are observations and must not be hidden.
                    self._visit(
                        item.optional_vars,
                        bound,
                        closure_depth,
                        nested_try_with,
                        local_skip,
                    )
            self._shadowing_scopes.append(node)
            try:
                for statement in node.body:
                    self._visit(
                        statement,
                        bound,
                        closure_depth,
                        nested_try_with,
                        local_skip,
                    )
            finally:
                self._shadowing_scopes.pop()
            return

        if isinstance(node, (ast.For, ast.AsyncFor)):
            self._visit(
                node.iter, bound, closure_depth, enclosing_try_with, local_skip
            )
            self._visit(
                node.target,
                bound,
                closure_depth,
                enclosing_try_with,
                local_skip,
            )
            self._shadowing_scopes.append(node)
            try:
                for statement in node.body:
                    self._visit(
                        statement,
                        bound,
                        closure_depth,
                        enclosing_try_with,
                        local_skip,
                    )
            finally:
                self._shadowing_scopes.pop()
            for statement in node.orelse:
                self._visit(
                    statement,
                    bound,
                    closure_depth,
                    enclosing_try_with,
                    local_skip,
                )
            return

        if isinstance(node, ast.While):
            self._visit(node.test, bound, closure_depth, enclosing_try_with, local_skip)
            for statement in node.body:
                self._visit(
                    statement,
                    bound,
                    closure_depth,
                    enclosing_try_with,
                    local_skip,
                )
            for statement in node.orelse:
                self._visit(
                    statement,
                    bound,
                    closure_depth,
                    enclosing_try_with,
                    local_skip,
                )
            return

        if isinstance(node, ast.GeneratorExp):
            inner_bound = bound
            for index, generator in enumerate(node.generators):
                if index == 0:
                    self._visit(
                        generator.iter,
                        inner_bound,
                        closure_depth,
                        enclosing_try_with,
                        local_skip,
                    )
                else:
                    self._visit(
                        generator.iter,
                        inner_bound,
                        closure_depth + 1,
                        (),
                        local_skip,
                    )
                inner_bound = inner_bound | _target_names(generator.target)
                for condition in generator.ifs:
                    self._visit(
                        condition,
                        inner_bound,
                        closure_depth + 1,
                        (),
                        local_skip,
                    )
            self._visit(
                node.elt,
                inner_bound,
                closure_depth + 1,
                (),
                local_skip,
            )
            return

        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp)):
            inner_bound = bound
            for generator in node.generators:
                self._visit(
                    generator.iter,
                    inner_bound,
                    closure_depth,
                    enclosing_try_with,
                    local_skip,
                )
                inner_bound = inner_bound | _target_names(generator.target)
                for condition in generator.ifs:
                    self._visit(
                        condition,
                        inner_bound,
                        closure_depth,
                        enclosing_try_with,
                        local_skip,
                    )
            if isinstance(node, ast.DictComp):
                self._visit(
                    node.key,
                    inner_bound,
                    closure_depth,
                    enclosing_try_with,
                    local_skip,
                )
                self._visit(
                    node.value,
                    inner_bound,
                    closure_depth,
                    enclosing_try_with,
                    local_skip,
                )
            else:
                self._visit(
                    node.elt,
                    inner_bound,
                    closure_depth,
                    enclosing_try_with,
                    local_skip,
                )
            return

        if isinstance(node, ast.Global):
            self.declared_global_or_nonlocal.update(node.names)
            return
        if isinstance(node, ast.Nonlocal):
            self.declared_global_or_nonlocal.update(node.names)
            return

        for child in ast.iter_child_nodes(node):
            self._visit(
                child,
                bound,
                closure_depth,
                enclosing_try_with,
                local_skip,
            )


class CodeAnalyzer:
    """Analyzes AST to find optimization candidates."""

    def __init__(self, source_code: str, tree: ast.AST | None = None) -> None:
        self.source_code = source_code
        self.tree = tree if tree is not None else ast.parse(source_code)
        self.lines = source_code.splitlines()
        self._scope_observation_cache: dict[int, _ScopeObservationIndex] = {}

    def find_candidates(self) -> list[CandidatePattern]:
        """Analyze source code and return detected candidate patterns."""
        candidates: list[CandidatePattern] = []
        self._traverse(
            self.tree,
            candidates,
            enclosing_scope=None,
            parent=None,
            scope_root=None,
            enclosing_try_with=(),
        )

        # Deduplicate candidates by (rule_id, lineno, end_lineno, original_code) while preserving order
        seen = set()
        unique_candidates = []
        for c in candidates:
            key = (c.rule_id, c.lineno, c.end_lineno, c.original_code)
            if key not in seen:
                seen.add(key)
                unique_candidates.append(c)
        return unique_candidates

    def _get_source_segment(self, node: ast.AST) -> str:
        """Get source code segment for a node."""
        return ast.get_source_segment(self.source_code, node) or ""

    def _extract_clean_source(self, start_lineno: int, end_lineno: int) -> str:
        """Extract clean source lines with consistent base indentation (dedented).
        
        This ensures multi-line patterns (like if/else blocks) have consistent
        base indentation of 0, which is required for ast.parse() to work correctly.
        """
        # Lines are 0-indexed in self.lines, but lineno is 1-indexed
        start_idx = start_lineno - 1
        end_idx = end_lineno  # exclusive end for slice
        lines = self.lines[start_idx:end_idx]
        if not lines:
            return ""
        joined = "\n".join(lines)
        # Dedent to remove common leading whitespace
        return textwrap.dedent(joined).strip()

    def _contains_name_load(self, node: ast.AST, name: str) -> bool:
        """Check if AST node contains a Name load of the given name."""
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and n.id == name and isinstance(n.ctx, ast.Load):
                return True
        return False

    def _traverse(
        self,
        node: ast.AST,
        candidates: list[CandidatePattern],
        enclosing_scope: ast.AST | None,
        parent: ast.AST | None,
        scope_root: ast.AST | None,
        enclosing_try_with: tuple[ast.AST, ...],
    ) -> None:
        """Recursively traverse the AST."""
        if isinstance(
            node,
            (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef),
        ):
            scope_root = node

        current_try_with = enclosing_try_with
        if isinstance(node, _TRY_WITH_TYPES):
            current_try_with = enclosing_try_with + (node,)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # A function body is a fresh exception-observation context.
            current_try_with = ()

        # Check for patterns at this node
        if isinstance(
            node,
            (
                ast.Module,
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.If,
                ast.For,
                ast.While,
                ast.With,
                ast.AsyncWith,
            ),
        ) or isinstance(node, _TRY_TYPES):
            self._check_block_statements(
                node,
                candidates,
                enclosing_scope or node,
                parent,
                scope_root or node,
                current_try_with,
            )

        child_try_with = enclosing_try_with
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            child_try_with = ()
        elif isinstance(node, _TRY_WITH_TYPES):
            child_try_with = enclosing_try_with + (node,)

        # Recurse into children
        for child in ast.iter_child_nodes(node):
            self._traverse(
                child,
                candidates,
                enclosing_scope,
                node,
                scope_root,
                child_try_with,
            )

    def _check_block_statements(
        self,
        block_node: ast.AST,
        candidates: list[CandidatePattern],
        enclosing_scope: ast.AST,
        parent: ast.AST | None,
        scope_root: ast.AST,
        enclosing_try_with: tuple[ast.AST, ...],
    ) -> None:
        """Check consecutive statements in a block for patterns."""
        # Collect all statement lists to check
        statement_lists = []
        
        # Main body (for all block types)
        body = getattr(block_node, "body", [])
        if body:
            statement_lists.append(body)
        
        # orelse (for if, for, while, try) - but NOT for ast.If (elif chains are handled by top-level if)
        orelse = getattr(block_node, "orelse", [])
        if orelse and not isinstance(block_node, ast.If):
            statement_lists.append(orelse)
        
        # finalbody (for try - finally block)
        finalbody = getattr(block_node, "finalbody", [])
        if finalbody:
            statement_lists.append(finalbody)
        
        # handlers (for try - except blocks)
        handlers = getattr(block_node, "handlers", [])
        for handler in handlers:
            handler_body = getattr(handler, "body", [])
            if handler_body:
                statement_lists.append(handler_body)
        
        # Check each statement list for patterns. Pair patterns are checked in a
        # single walk of the body so large files do not allocate a suffix slice
        # for every possible pair.
        for body in statement_lists:
            if not body:
                continue

            first_body_candidate = len(candidates)
            for i in range(len(body) - 1):
                stmt1 = body[i]
                stmt2 = body[i + 1]
                following_start = i + 2

                for detector in (
                    self._detect_loop_to_comp,
                    self._detect_set_comp,
                    self._detect_dict_comp,
                    self._detect_any_all_loop,
                ):
                    candidate = detector(stmt1, stmt2, following_start, enclosing_scope)
                    if candidate:
                        candidates.append(candidate)

            for index, stmt in enumerate(body):
                if isinstance(stmt, ast.If):
                    candidate = self._detect_dict_get(stmt, enclosing_scope)
                    if candidate:
                        dict_name = candidate.metadata["dict_node"].id
                        key_node = candidate.metadata["key_node"]
                        mapping_value = self._proven_dict_binding_value(
                            body, index, dict_name
                        )
                        candidate.metadata["mapping_binding_proven"] = (
                            mapping_value is not None
                        )
                        candidate.metadata["key_behavior_proven"] = (
                            mapping_value is not None
                            and self._dict_literal_keys_are_proven(mapping_value)
                            and self._is_proven_key_expression(
                                body, index, key_node
                            )
                        )
                        candidates.append(candidate)
                self._detect_comparisons_recursive(stmt, candidates, enclosing_scope)

            if len(candidates) > first_body_candidate:
                usage = _ScopeUsageIndex(body)
                scope_observations = self._scope_observations_for(scope_root)
                for candidate in candidates[first_body_candidate:]:
                    candidate.metadata["_scope_usage"] = usage
                    candidate.metadata["_scope_root"] = scope_root
                    candidate.metadata["_enclosing_try_with"] = enclosing_try_with
                    candidate.metadata["_scope_observations"] = scope_observations

    def _scope_observations_for(self, scope_root: ast.AST) -> _ScopeObservationIndex:
        key = id(scope_root)
        index = self._scope_observation_cache.get(key)
        if index is None:
            index = _ScopeObservationIndex(scope_root)
            self._scope_observation_cache[key] = index
        return index

    def _statement_binds_name(self, node: ast.AST, name: str) -> bool:
        """Conservatively detect a rebinding of ``name`` in a statement."""
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == name:
                return True
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                if bound == name:
                    return True
        if isinstance(node, ast.ExceptHandler) and node.name == name:
            return True
        if isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            return True
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and child.id == name and isinstance(
                child.ctx, (ast.Store, ast.Del)
            ):
                return True
        return False

    def _proven_dict_binding_value(
        self,
        body: list[ast.stmt],
        if_index: int,
        dict_name: str,
    ) -> ast.Dict | None:
        """Return the direct, prior dict-literal value bound to ``dict_name``.

        A Name alone does not prove built-in ``dict`` semantics. We require the
        most recent binding in the same statement list to be ``name = {...}``,
        and every statement between that binding and the candidate must be a
        side-effect-free, non-rebinding statement. Otherwise a call or dynamic
        construct could rebind a module-level name before the lookup.
        """
        for previous_index in range(if_index - 1, -1, -1):
            previous = body[previous_index]
            if not self._statement_binds_name(previous, dict_name):
                continue

            value: ast.AST | None = None
            if isinstance(previous, ast.Assign):
                if len(previous.targets) != 1:
                    return None
                target = previous.targets[0]
                if not (
                    isinstance(target, ast.Name)
                    and target.id == dict_name
                ):
                    return None
                value = previous.value
            elif isinstance(previous, ast.AnnAssign):
                if not (
                    isinstance(previous.target, ast.Name)
                    and previous.target.id == dict_name
                ):
                    return None
                value = previous.value
            else:
                return None

            if not isinstance(value, ast.Dict):
                return None
            if not all(
                self._is_pure_intervening_statement(statement, dict_name)
                for statement in body[previous_index + 1:if_index]
            ):
                return None
            return value
        return None

    def _dict_literal_keys_are_proven(self, node: ast.Dict) -> bool:
        """Return True when every dict-literal key is a hashable constant.

        This rules out custom ``__hash__``/``__eq__`` methods on stored keys,
        which can make membership and lookup observable and non-idempotent.
        A ``**mapping`` entry has no static key and is therefore unproven.
        """
        return all(
            key is not None and self._is_hashable_constant(key)
            for key in node.keys
        )

    def _is_proven_key_expression(
        self,
        body: list[ast.stmt],
        if_index: int,
        key_node: ast.AST,
    ) -> bool:
        """Return True when the lookup key is a hashable constant or a proven binding."""
        if isinstance(key_node, ast.Constant):
            return self._is_hashable_constant(key_node)
        if isinstance(key_node, ast.Name):
            return self._is_proven_constant_binding(body, if_index, key_node.id)
        return False

    def _is_proven_constant_binding(
        self,
        body: list[ast.stmt],
        if_index: int,
        name: str,
    ) -> bool:
        """Return True when ``name`` was most recently bound to a hashable constant.

        Only a direct prior assignment in the same statement list is accepted.
        Calls, parameters, imports, loop/with targets, and conditional bindings
        are not assumed to produce a built-in hashable value.
        """
        for previous_index in range(if_index - 1, -1, -1):
            previous = body[previous_index]
            if not self._statement_binds_name(previous, name):
                continue

            if isinstance(previous, ast.Assign):
                if len(previous.targets) != 1:
                    return False
                target = previous.targets[0]
                if not (isinstance(target, ast.Name) and target.id == name):
                    return False
                if not self._is_hashable_constant(previous.value):
                    return False
            elif isinstance(previous, ast.AnnAssign):
                if not (
                    isinstance(previous.target, ast.Name)
                    and previous.target.id == name
                    and previous.value is not None
                ):
                    return False
                if not self._is_hashable_constant(previous.value):
                    return False
            else:
                return False

            return all(
                self._is_pure_intervening_statement(statement, name)
                for statement in body[previous_index + 1:if_index]
            )
        return False

    def _is_pure_intervening_statement(
        self, node: ast.stmt, protected_name: str
    ) -> bool:
        """Return True for a statement that cannot rebind or execute user code."""
        if self._statement_binds_name(node, protected_name):
            return False
        if isinstance(node, ast.Pass):
            return True
        if isinstance(node, ast.Expr):
            return self._is_pure_expression(node.value)
        if isinstance(node, ast.Assign):
            if not all(isinstance(target, ast.Name) for target in node.targets):
                return False
            return self._is_pure_expression(node.value)
        if isinstance(node, ast.AnnAssign):
            if not isinstance(node.target, ast.Name):
                return False
            if node.annotation is not None and not self._is_pure_expression(
                node.annotation
            ):
                return False
            return node.value is None or self._is_pure_expression(node.value)
        return False

    def _is_pure_expression(self, node: ast.AST) -> bool:
        """Conservative proof that evaluating ``node`` cannot run user code."""
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.Name):
            return isinstance(node.ctx, ast.Load)
        if isinstance(node, (ast.List, ast.Tuple)):
            return all(self._is_pure_expression(element) for element in node.elts)
        if isinstance(node, ast.Set):
            return all(
                self._is_pure_expression(element)
                and self._is_hashable_constant(element)
                for element in node.elts
            )
        if isinstance(node, ast.Dict):
            for key in node.keys:
                if key is None or not self._is_hashable_constant(key):
                    return False
            return all(self._is_pure_expression(value) for value in node.values)
        return False

    def _is_hashable_constant(self, node: ast.AST) -> bool:
        """Return True for a hashable literal that cannot run user code."""
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.Tuple):
            return all(self._is_hashable_constant(element) for element in node.elts)
        return False

    def _detect_loop_to_comp(
        self,
        stmt1: ast.AST,
        stmt2: ast.AST,
        following_start: int,
        enclosing_scope: ast.AST,
    ) -> CandidatePattern | None:
        """Detect for loops that can be converted to comprehensions (including async for)."""
        # Statement 1: target = []
        if not (isinstance(stmt1, ast.Assign) and len(stmt1.targets) == 1):
            return None
        target = stmt1.targets[0]
        if not (isinstance(target, ast.Name) and isinstance(stmt1.value, ast.List) and not stmt1.value.elts):
            return None
        target_var = target.id

        # Statement 2: for var in iterable:  (or async for)
        is_async = isinstance(stmt2, ast.AsyncFor)
        if not (isinstance(stmt2, (ast.For, ast.AsyncFor)) and not stmt2.orelse):
            return None
        if not isinstance(stmt2.target, ast.Name):
            return None
        loop_var = stmt2.target.id
        iterable = stmt2.iter

        # Check loop body
        body = stmt2.body
        if len(body) != 1:
            return None

        body_stmt = body[0]
        cond_node: ast.expr | None = None
        elt_node: ast.expr | None = None

        # Case A: target.append(elt_expr)
        if self._is_append_call(body_stmt, target_var):
            elt_node = body_stmt.value.args[0] if body_stmt.value.args else None
        # Case B: if cond: target.append(elt_expr)
        elif isinstance(body_stmt, ast.If) and not body_stmt.orelse and len(body_stmt.body) == 1:
            if_stmt = body_stmt.body[0]
            if self._is_append_call(if_stmt, target_var):
                cond_node = body_stmt.test
                elt_node = if_stmt.value.args[0] if if_stmt.value.args else None
        else:
            return None

        if elt_node is None:
            return None

        original_code = self._extract_clean_source(stmt1.lineno, stmt2.end_lineno or stmt2.lineno)

        return CandidatePattern(
            rule_id=RuleID.LOOP_TO_COMP,
            lineno=stmt1.lineno,
            end_lineno=stmt2.end_lineno or stmt2.lineno,
            original_code=original_code,
            target_variable=target_var,
            node=stmt2,
            parent=stmt1,
            metadata={
                "assign_node": stmt1,
                "for_node": stmt2,
                "loop_var": loop_var,
                "iterable_node": iterable,
                "elt_node": elt_node,
                "cond_node": cond_node,
                "following_start": following_start,
                "enclosing_scope_node": enclosing_scope,
                "is_async": is_async,
            },
        )

    def _is_append_call(self, stmt: ast.AST, target_var: str) -> bool:
        """Check if statement is target.append(...) with 1 positional arg."""
        if not isinstance(stmt, ast.Expr):
            return False
        call = stmt.value
        if not isinstance(call, ast.Call):
            return False
        if not (isinstance(call.func, ast.Attribute) and call.func.attr == "append"):
            return False
        if not (isinstance(call.func.value, ast.Name) and call.func.value.id == target_var):
            return False
        return len(call.args) == 1 and not call.keywords

    def _detect_dict_get(
        self,
        if_node: ast.If,
        enclosing_scope: ast.AST,
    ) -> CandidatePattern | None:
        """Detect dict[key] patterns that can use dict.get()."""
        # Must have exactly one else branch (not elif)
        if len(if_node.orelse) != 1:
            return None
        else_node = if_node.orelse[0]
        if isinstance(else_node, ast.If):
            return None  # elif chain

        # Test must be: key in mapping
        if not isinstance(if_node.test, ast.Compare):
            return None
        test = if_node.test
        if len(test.ops) != 1 or not isinstance(test.ops[0], ast.In):
            return None
        if len(test.comparators) != 1:
            return None

        key_node = test.left
        dict_node = test.comparators[0]

        # Allow key to be a Name (variable) or Constant (literal string/int)
        if not isinstance(key_node, (ast.Name, ast.Constant)):
            return None

        # If body: target = mapping[key]
        if len(if_node.body) != 1:
            return None
        if_body = if_node.body[0]
        if not (isinstance(if_body, ast.Assign) and len(if_body.targets) == 1):
            return None
        target = if_body.targets[0]
        if not isinstance(target, ast.Name):
            return None
        target_name = target.id

        if_value = if_body.value
        if not (isinstance(if_value, ast.Subscript) and isinstance(if_value.value, ast.Name)):
            return None
        if not isinstance(dict_node, ast.Name):
            return None
        if if_value.value.id != dict_node.id:
            return None

        # Check slice matches key (support both Name and Constant)
        key_id = key_node.id if isinstance(key_node, ast.Name) else key_node.value
        slice_id = None
        if isinstance(if_value.slice, ast.Name):
            slice_id = if_value.slice.id
        elif isinstance(if_value.slice, ast.Constant):
            slice_id = if_value.slice.value
        if slice_id != key_id:
            return None

        # Else body: target = default_expr
        if not (isinstance(else_node, ast.Assign) and len(else_node.targets) == 1):
            return None
        else_target = else_node.targets[0]
        if not (isinstance(else_target, ast.Name) and else_target.id == target_name):
            return None
        default_node = else_node.value

        original_code = self._extract_clean_source(if_node.lineno, if_node.end_lineno or if_node.lineno)

        return CandidatePattern(
            rule_id=RuleID.DICT_GET,
            lineno=if_node.lineno,
            end_lineno=if_node.end_lineno or if_node.lineno,
            original_code=original_code,
            target_variable=target_name,
            node=if_node,
            parent=enclosing_scope,
            metadata={
                "if_node": if_node,
                "target_name": target_name,
                "key_node": key_node,
                "dict_node": dict_node,
                "default_node": default_node,
            },
        )

    def _detect_comparisons_recursive(
        self,
        node: ast.AST,
        candidates: list[CandidatePattern],
        enclosing_scope: ast.AST,
    ) -> None:
        """Search a statement once for all comparison-based patterns."""
        if isinstance(node, ast.Compare):
            self._detect_list_to_set_in(node, candidates, enclosing_scope)
            self._detect_identity_compare(node, candidates, enclosing_scope)
        for child in ast.iter_child_nodes(node):
            self._detect_comparisons_recursive(child, candidates, enclosing_scope)

    def _detect_list_to_set_in(
        self,
        compare_node: ast.Compare,
        candidates: list[CandidatePattern],
        enclosing_scope: ast.AST,
    ) -> None:
        """Detect 'x in list' patterns that could use set for O(1) lookup."""
        if len(compare_node.ops) != 1:
            return
        op = compare_node.ops[0]
        if not isinstance(op, (ast.In, ast.NotIn)):
            return
        if len(compare_node.comparators) != 1:
            return

        list_node = compare_node.comparators[0]
        if not (isinstance(list_node, ast.List) and len(list_node.elts) >= 3):
            return

        original_code = self._get_source_segment(compare_node)

        candidates.append(
            CandidatePattern(
                rule_id=RuleID.LIST_TO_SET_IN,
                lineno=compare_node.lineno,
                end_lineno=compare_node.end_lineno or compare_node.lineno,
                original_code=original_code,
                target_variable="",
                node=compare_node,
                parent=enclosing_scope,
                metadata={
                    "compare_node": compare_node,
                    "left_node": compare_node.left,
                    "op_node": op,
                    "list_node": list_node,
                },
            )
        )

    def _detect_set_comp(
        self,
        stmt1: ast.AST,
        stmt2: ast.AST,
        following_start: int,
        enclosing_scope: ast.AST,
    ) -> CandidatePattern | None:
        """Detect set() initialization followed by loop with add() calls."""
        # Statement 1: target = set()
        if not (isinstance(stmt1, ast.Assign) and len(stmt1.targets) == 1):
            return None
        target = stmt1.targets[0]
        if not (isinstance(target, ast.Name) and 
                isinstance(stmt1.value, ast.Call) and
                isinstance(stmt1.value.func, ast.Name) and
                stmt1.value.func.id == "set" and
                not stmt1.value.args and not stmt1.value.keywords):
            return None
        target_var = target.id

        # Statement 2: for var in iterable:  (or async for)
        is_async = isinstance(stmt2, ast.AsyncFor)
        if not (isinstance(stmt2, (ast.For, ast.AsyncFor)) and not stmt2.orelse):
            return None
        if not isinstance(stmt2.target, ast.Name):
            return None
        loop_var = stmt2.target.id
        iterable = stmt2.iter

        # Check loop body
        body = stmt2.body
        if len(body) != 1:
            return None

        body_stmt = body[0]
        cond_node: ast.expr | None = None
        elt_node: ast.expr | None = None

        # Case A: target.add(elt_expr)
        if self._is_add_call(body_stmt, target_var, "add"):
            elt_node = body_stmt.value.args[0] if body_stmt.value.args else None
        # Case B: if cond: target.add(elt_expr)
        elif isinstance(body_stmt, ast.If) and not body_stmt.orelse and len(body_stmt.body) == 1:
            if_stmt = body_stmt.body[0]
            if self._is_add_call(if_stmt, target_var, "add"):
                cond_node = body_stmt.test
                elt_node = if_stmt.value.args[0] if if_stmt.value.args else None
        else:
            return None

        if elt_node is None:
            return None

        original_code = self._extract_clean_source(stmt1.lineno, stmt2.end_lineno or stmt2.lineno)

        return CandidatePattern(
            rule_id=RuleID.SET_COMP,
            lineno=stmt1.lineno,
            end_lineno=stmt2.end_lineno or stmt2.lineno,
            original_code=original_code,
            target_variable=target_var,
            node=stmt2,
            parent=stmt1,
            metadata={
                "assign_node": stmt1,
                "for_node": stmt2,
                "loop_var": loop_var,
                "iterable_node": iterable,
                "elt_node": elt_node,
                "cond_node": cond_node,
                "following_start": following_start,
                "enclosing_scope_node": enclosing_scope,
                "is_async": is_async,
            },
        )

    def _detect_dict_comp(
        self,
        stmt1: ast.AST,
        stmt2: ast.AST,
        following_start: int,
        enclosing_scope: ast.AST,
    ) -> CandidatePattern | None:
        """Detect dict() or {} initialization followed by loop with key-value assignments."""
        # Statement 1: target = {} or target = dict()
        if not (isinstance(stmt1, ast.Assign) and len(stmt1.targets) == 1):
            return None
        target = stmt1.targets[0]
        if not isinstance(target, ast.Name):
            return None
        if isinstance(stmt1.value, ast.Dict):
            if stmt1.value.keys or stmt1.value.values:
                return None  # Not empty
        elif isinstance(stmt1.value, ast.Call):
            if not (isinstance(stmt1.value.func, ast.Name) and stmt1.value.func.id == "dict"):
                return None
            if stmt1.value.args or stmt1.value.keywords:
                return None
        else:
            return None
        target_var = target.id

        # Statement 2: for k, v in items:  (or async for)
        is_async = isinstance(stmt2, ast.AsyncFor)
        if not (isinstance(stmt2, (ast.For, ast.AsyncFor)) and not stmt2.orelse):
            return None
        if not isinstance(stmt2.target, ast.Tuple) or len(stmt2.target.elts) != 2:
            return None
        key_var = stmt2.target.elts[0].id if isinstance(stmt2.target.elts[0], ast.Name) else None
        val_var = stmt2.target.elts[1].id if isinstance(stmt2.target.elts[1], ast.Name) else None
        if not key_var or not val_var:
            return None
        iterable = stmt2.iter

        # Check loop body
        body = stmt2.body
        if len(body) != 1:
            return None

        body_stmt = body[0]
        if not isinstance(body_stmt, ast.Assign) or len(body_stmt.targets) != 1:
            return None
        target = body_stmt.targets[0]
        if not isinstance(target, ast.Subscript):
            return None
        if not (isinstance(target.value, ast.Name) and target.value.id == target_var):
            return None
        if not (isinstance(target.slice, ast.Name) and target.slice.id == key_var):
            return None
        # Value can be any expression - we just need to make sure it uses val_var
        if not self._contains_name_load(body_stmt.value, val_var):
            return None

        original_code = self._extract_clean_source(stmt1.lineno, stmt2.end_lineno or stmt2.lineno)

        return CandidatePattern(
            rule_id=RuleID.DICT_COMP,
            lineno=stmt1.lineno,
            end_lineno=stmt2.end_lineno or stmt2.lineno,
            original_code=original_code,
            target_variable=target_var,
            node=stmt2,
            parent=stmt1,
            metadata={
                "assign_node": stmt1,
                "for_node": stmt2,
                "loop_vars": (key_var, val_var),
                "iterable_node": iterable,
                "key_var": key_var,
                "val_var": val_var,
                "value_node": body_stmt.value,
                "following_start": following_start,
                "enclosing_scope_node": enclosing_scope,
                "is_async": is_async,
            },
        )

    def _detect_any_all_loop(
        self,
        stmt1: ast.AST,
        stmt2: ast.AST,
        following_start: int,
        enclosing_scope: ast.AST,
    ) -> CandidatePattern | None:
        """Detect boolean accumulator loops that can use any()/all()."""
        # Statement 1: target = False (for any) or target = True (for all)
        if not (isinstance(stmt1, ast.Assign) and len(stmt1.targets) == 1):
            return None
        target = stmt1.targets[0]
        if not isinstance(target, ast.Name):
            return None
        target_var = target.id
        if not isinstance(stmt1.value, ast.Constant):
            return None
        init_val = stmt1.value.value
        # Identity checks, not membership: `0 == False` and `1 == True`, so
        # `init_val in (True, False)` would wrongly match the integers 0 and 1.
        if not (init_val is True or init_val is False):
            return None
        # True -> all(), False -> any()
        is_any = not init_val

        # Statement 2: for var in iterable:
        is_async = isinstance(stmt2, ast.AsyncFor)
        if not (isinstance(stmt2, (ast.For, ast.AsyncFor)) and not stmt2.orelse):
            return None
        if not isinstance(stmt2.target, ast.Name):
            return None
        loop_var = stmt2.target.id
        iterable = stmt2.iter

        # Check loop body
        body = stmt2.body
        if len(body) != 1:
            return None

        body_stmt = body[0]
        cond_node: ast.expr | None = None

        # Pattern: if cond: target = not init_val; break
        if isinstance(body_stmt, ast.If) and not body_stmt.orelse:
            if len(body_stmt.body) not in (1, 2):
                return None
            if_stmt = body_stmt.body[0]
            if not isinstance(if_stmt, ast.Assign) or len(if_stmt.targets) != 1:
                return None
            if_target = if_stmt.targets[0]
            if not isinstance(if_target, ast.Name) or if_target.id != target_var:
                return None
            if not isinstance(if_stmt.value, ast.Constant):
                return None
            if if_stmt.value.value != (not init_val):
                return None
            # Check for break - either as second statement or within the single statement
            has_break = False
            if len(body_stmt.body) == 2:
                break_stmt = body_stmt.body[1]
                if isinstance(break_stmt, ast.Break):
                    has_break = True
            elif len(body_stmt.body) == 1:
                # Check if there's a break in the if body
                for node in ast.walk(if_stmt):
                    if isinstance(node, ast.Break):
                        has_break = True
                        break
            if not has_break:
                return None
            cond_node = body_stmt.test
        else:
            return None

        if cond_node is None:
            return None

        original_code = self._extract_clean_source(stmt1.lineno, stmt2.end_lineno or stmt2.lineno)

        return CandidatePattern(
            rule_id=RuleID.ANY_ALL_LOOP,
            lineno=stmt1.lineno,
            end_lineno=stmt2.end_lineno or stmt2.lineno,
            original_code=original_code,
            target_variable=target_var,
            node=stmt2,
            parent=stmt1,
            metadata={
                "assign_node": stmt1,
                "for_node": stmt2,
                "loop_var": loop_var,
                "iterable_node": iterable,
                "cond_node": cond_node,
                "is_any": is_any,
                "init_val": init_val,
                "following_start": following_start,
                "enclosing_scope_node": enclosing_scope,
                "is_async": is_async,
            },
        )

    def _is_add_call(self, stmt: ast.AST, target_var: str, method_name: str) -> bool:
        """Check if statement is target.method(...) with 1 positional arg."""
        if not isinstance(stmt, ast.Expr):
            return False
        call = stmt.value
        if not isinstance(call, ast.Call):
            return False
        if not (isinstance(call.func, ast.Attribute) and call.func.attr == method_name):
            return False
        if not (isinstance(call.func.value, ast.Name) and call.func.value.id == target_var):
            return False
        return len(call.args) == 1 and not call.keywords

    def _detect_identity_compare(
        self,
        compare_node: ast.Compare,
        candidates: list[CandidatePattern],
        enclosing_scope: ast.AST,
    ) -> None:
        """Detect ==/!= comparisons with None, True, False that can use is/is not."""
        if len(compare_node.ops) != 1:
            return
        op = compare_node.ops[0]
        if not isinstance(op, (ast.Eq, ast.NotEq)):
            return
        if len(compare_node.comparators) != 1:
            return

        comparator = compare_node.comparators[0]
        if not isinstance(comparator, ast.Constant):
            return
        # Use identity checks, not membership: `0 == False` and `1 == True` in
        # Python, so `value in (None, True, False)` would wrongly match the
        # integer literals 0 and 1 (e.g. `item % 2 == 0`).
        if not (
            comparator.value is None
            or comparator.value is True
            or comparator.value is False
        ):
            return

        original_code = self._get_source_segment(compare_node)

        candidates.append(
            CandidatePattern(
                rule_id=RuleID.IDENTITY_COMPARE,
                lineno=compare_node.lineno,
                end_lineno=compare_node.end_lineno or compare_node.lineno,
                original_code=original_code,
                target_variable="",
                node=compare_node,
                parent=enclosing_scope,
                metadata={
                    "compare_node": compare_node,
                    "left_node": compare_node.left,
                    "op_node": op,
                    "comparator_node": comparator,
                },
            )
        )
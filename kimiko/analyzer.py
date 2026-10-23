"""AST traversal and pattern detection module.

This module is responsible for parsing Python source code and detecting
candidate patterns that could be optimized.
"""

import ast
import textwrap
from kimiko.models import CandidatePattern, RuleID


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


class CodeAnalyzer:
    """Analyzes AST to find optimization candidates."""

    def __init__(self, source_code: str, tree: ast.AST | None = None) -> None:
        self.source_code = source_code
        self.tree = tree if tree is not None else ast.parse(source_code)
        self.lines = source_code.splitlines()

    def find_candidates(self) -> list[CandidatePattern]:
        """Analyze source code and return detected candidate patterns."""
        candidates: list[CandidatePattern] = []
        self._traverse(self.tree, candidates, enclosing_scope=None, parent=None)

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
    ) -> None:
        """Recursively traverse the AST."""
        # Check for patterns at this node
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.If, ast.For, ast.While, ast.With, ast.AsyncWith, ast.Try)):
            self._check_block_statements(node, candidates, enclosing_scope or node, parent)

        # Recurse into children
        for child in ast.iter_child_nodes(node):
            self._traverse(child, candidates, enclosing_scope, node)

    def _check_block_statements(
        self,
        block_node: ast.AST,
        candidates: list[CandidatePattern],
        enclosing_scope: ast.AST,
        parent: ast.AST | None,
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

            for stmt in body:
                if isinstance(stmt, ast.If):
                    candidate = self._detect_dict_get(stmt, enclosing_scope)
                    if candidate:
                        candidates.append(candidate)
                self._detect_comparisons_recursive(stmt, candidates, enclosing_scope)

            if len(candidates) > first_body_candidate:
                usage = _ScopeUsageIndex(body)
                for candidate in candidates[first_body_candidate:]:
                    candidate.metadata["_scope_usage"] = usage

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
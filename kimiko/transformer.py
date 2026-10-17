"""Code transformation module.

This module applies verified, semantics-preserving AST rewrites to generate
transformed code from safe optimization proposals.
"""

import ast
import re
from kimiko.analyzer import CodeAnalyzer
from kimiko.models import (
    AnalysisResult,
    CandidatePattern,
    OptimizationProposal,
    RuleID,
    SafetyHazard,
)
from kimiko.safety import SafetyAnalyzer
from kimiko.verifier import EquivalenceVerifier


def _byte_to_char_idx(line: str, byte_offset: int) -> int:
    """Converts a UTF-8 byte offset from ast.col_offset into a Python string character index."""
    encoded = line.encode('utf-8')
    if byte_offset >= len(encoded):
        return len(line)
    return len(encoded[:byte_offset].decode('utf-8'))


class CodeTransformer:
    """Transforms source code based on safe optimization candidates."""

    def __init__(self) -> None:
        self.analyzer = CodeAnalyzer("")
        self.safety_analyzer = SafetyAnalyzer()
        self.verifier = EquivalenceVerifier()

    def transform_candidate(self, candidate: CandidatePattern) -> str:
        """Generate transformed code for a single candidate pattern."""
        if candidate.rule_id == RuleID.LOOP_TO_COMP:
            return self._transform_loop_to_comp(candidate)
        elif candidate.rule_id == RuleID.DICT_GET:
            return self._transform_dict_get(candidate)
        elif candidate.rule_id == RuleID.LIST_TO_SET_IN:
            return self._transform_list_to_set_in(candidate)
        elif candidate.rule_id == RuleID.SET_COMP:
            return self._transform_set_comp(candidate)
        elif candidate.rule_id == RuleID.DICT_COMP:
            return self._transform_dict_comp(candidate)
        elif candidate.rule_id == RuleID.ANY_ALL_LOOP:
            return self._transform_any_all_loop(candidate)
        elif candidate.rule_id == RuleID.IDENTITY_COMPARE:
            return self._transform_identity_compare(candidate)
        else:
            return candidate.original_code

    def _transform_loop_to_comp(self, candidate: CandidatePattern) -> str:
        """Transform loop to list comprehension (or async comprehension)."""
        metadata = candidate.metadata
        target_var = candidate.target_variable
        loop_var = metadata["loop_var"]
        iterable_node = metadata["iterable_node"]
        elt_node = metadata["elt_node"]
        cond_node = metadata.get("cond_node")
        is_async = metadata.get("is_async", False)

        # Build the list comprehension
        generators = [ast.comprehension(
            target=ast.Name(id=loop_var, ctx=ast.Store()),
            iter=iterable_node,
            ifs=[cond_node] if cond_node else [],
            is_async=1 if is_async else 0,
        )]

        list_comp = ast.ListComp(
            elt=elt_node,
            generators=generators,
        )

        assign = ast.Assign(
            targets=[ast.Name(id=target_var, ctx=ast.Store())],
            value=list_comp,
        )

        # Fix missing locations for unparse
        ast.fix_missing_locations(assign)
        return ast.unparse(assign)

    def _transform_dict_get(self, candidate: CandidatePattern) -> str:
        """Transform dict[key] with if/else to dict.get()."""
        metadata = candidate.metadata
        target_name = metadata["target_name"]
        dict_node = metadata["dict_node"]
        key_node = metadata["key_node"]
        default_node = metadata["default_node"]

        call = ast.Call(
            func=ast.Attribute(
                value=dict_node,
                attr="get",
                ctx=ast.Load(),
            ),
            args=[key_node, default_node],
            keywords=[],
        )

        assign = ast.Assign(
            targets=[ast.Name(id=target_name, ctx=ast.Store())],
            value=call,
        )

        # Fix missing locations for unparse
        ast.fix_missing_locations(assign)
        return ast.unparse(assign)

    def _transform_list_to_set_in(self, candidate: CandidatePattern) -> str:
        """Transform 'x in [a, b, c]' to 'x in {a, b, c}'."""
        metadata = candidate.metadata
        compare_node = metadata["compare_node"]
        left_node = metadata["left_node"]
        op_node = metadata["op_node"]
        list_node = metadata["list_node"]

        # Deduplicate exact duplicate literals while preserving order
        seen = set()
        unique_elts = []
        for elt in list_node.elts:
            elt_repr = ast.dump(elt)
            if elt_repr not in seen:
                seen.add(elt_repr)
                unique_elts.append(elt)

        set_node = ast.Set(elts=unique_elts)

        set_node = ast.Set(elts=unique_elts)

        new_compare = ast.Compare(
            left=left_node,
            ops=[op_node],
            comparators=[set_node],
        )

        # Fix missing locations for unparse
        ast.fix_missing_locations(new_compare)
        return ast.unparse(new_compare)

    def _transform_set_comp(self, candidate: CandidatePattern) -> str:
        """Transform set() + loop with add() to set comprehension."""
        metadata = candidate.metadata
        target_var = candidate.target_variable
        loop_var = metadata["loop_var"]
        iterable_node = metadata["iterable_node"]
        elt_node = metadata["elt_node"]
        cond_node = metadata.get("cond_node")
        is_async = metadata.get("is_async", False)

        # Build the set comprehension
        generators = [ast.comprehension(
            target=ast.Name(id=loop_var, ctx=ast.Store()),
            iter=iterable_node,
            ifs=[cond_node] if cond_node else [],
            is_async=1 if is_async else 0,
        )]

        set_comp = ast.SetComp(
            elt=elt_node,
            generators=generators,
        )

        assign = ast.Assign(
            targets=[ast.Name(id=target_var, ctx=ast.Store())],
            value=set_comp,
        )

        ast.fix_missing_locations(assign)
        return ast.unparse(assign)

    def _transform_dict_comp(self, candidate: CandidatePattern) -> str:
        """Transform dict() + loop with key-value assignments to dict comprehension."""
        metadata = candidate.metadata
        target_var = candidate.target_variable
        key_var = metadata["key_var"]
        val_var = metadata["val_var"]
        iterable_node = metadata["iterable_node"]
        is_async = metadata.get("is_async", False)

        # Build the dict comprehension
        generators = [ast.comprehension(
            target=ast.Tuple(
                elts=[ast.Name(id=key_var, ctx=ast.Store()), ast.Name(id=val_var, ctx=ast.Store())],
                ctx=ast.Store()
            ),
            iter=iterable_node,
            ifs=[],
            is_async=1 if is_async else 0,
        )]

        dict_comp = ast.DictComp(
            key=ast.Name(id=key_var, ctx=ast.Load()),
            value=ast.Name(id=val_var, ctx=ast.Load()),
            generators=generators,
        )

        assign = ast.Assign(
            targets=[ast.Name(id=candidate.target_variable, ctx=ast.Store())],
            value=dict_comp,
        )

        ast.fix_missing_locations(assign)
        return ast.unparse(assign)

    def _transform_any_all_loop(self, candidate: CandidatePattern) -> str:
        """Transform boolean accumulator loop to any()/all() call."""
        metadata = candidate.metadata
        target_var = candidate.target_variable
        loop_var = metadata["loop_var"]
        iterable_node = metadata["iterable_node"]
        cond_node = metadata["cond_node"]
        is_any = metadata["is_any"]

        # Build any() or all() call
        func_name = "any" if metadata["is_any"] else "all"
        generators = [ast.comprehension(
            target=ast.Name(id=loop_var, ctx=ast.Store()),
            iter=iterable_node,
            ifs=[cond_node],
            is_async=0,
        )]

        gen_exp = ast.GeneratorExp(
            elt=ast.Constant(value=True),
            generators=generators,
        )

        call = ast.Call(
            func=ast.Name(id=func_name, ctx=ast.Load()),
            args=[gen_exp],
            keywords=[],
        )

        assign = ast.Assign(
            targets=[ast.Name(id=candidate.target_variable, ctx=ast.Store())],
            value=call,
        )

        ast.fix_missing_locations(assign)
        return ast.unparse(assign)

    def _transform_identity_compare(self, candidate: CandidatePattern) -> str:
        """Transform ==/!= with None/True/False to is/is not."""
        metadata = candidate.metadata
        compare_node = metadata["compare_node"]
        left_node = metadata["left_node"]
        op_node = metadata["op_node"]
        comparator_node = metadata["comparator_node"]

        # Map ast.Eq/ast.NotEq to ast.Is/ast.IsNot
        if isinstance(op_node, ast.Eq):
            new_op = ast.Is()
        elif isinstance(op_node, ast.NotEq):
            new_op = ast.IsNot()
        else:
            return candidate.original_code  # Shouldn't happen

        new_compare = ast.Compare(
            left=left_node,
            ops=[new_op],
            comparators=[comparator_node],
        )

        ast.fix_missing_locations(new_compare)
        return ast.unparse(new_compare)

    def transform_source(self, source_code: str, file_path: str = "<string>") -> AnalysisResult:
        """Transform source code by applying all safe AND verified candidates.
        
        Uses surgical source-line replacement to preserve comments, blank lines,
        and formatting of untouched code.
        """
        self.analyzer = CodeAnalyzer(source_code)
        candidates = self.analyzer.find_candidates()
        return self.transform_candidates(source_code, candidates, file_path)

    def transform_candidates(
        self,
        source_code: str,
        candidates: list[CandidatePattern],
        file_path: str = "<string>",
    ) -> AnalysisResult:
        """Transform source using a caller-supplied, pre-filtered candidate list.

        Runs the same safety analysis, equivalence verification and surgical
        replacement as :meth:`transform_source`, but only for the candidates
        given. This lets callers (such as the web API) enable or disable
        individual optimization rules without reimplementing the pipeline.
        """
        self.analyzer = CodeAnalyzer(source_code)

        proposals: list[OptimizationProposal] = []
        verified_candidates: list[CandidatePattern] = []

        # First pass: analyze safety, verify, and collect proposals
        for candidate in candidates:
            hazards = self.safety_analyzer.check_candidate(candidate)

            if hazards:
                # Unsafe - blocked proposal
                proposal = OptimizationProposal(
                    rule_id=candidate.rule_id,
                    description=f"Optimize {candidate.rule_id.value}",
                    lineno=candidate.lineno,
                    original_code=candidate.original_code,
                    transformed_code=candidate.original_code,
                    is_safe=False,
                    hazards=hazards,
                    verified=False,
                    verification_notes="Blocked by SafetyAnalyzer",
                    target_variable=candidate.target_variable,
                )
                proposals.append(proposal)
            else:
                # Safe - now verify equivalence
                transformed_code = self.transform_candidate(candidate)
                proposal = OptimizationProposal(
                    rule_id=candidate.rule_id,
                    description=f"Optimize {candidate.rule_id.value}",
                    lineno=candidate.lineno,
                    original_code=candidate.original_code,
                    transformed_code=transformed_code,
                    is_safe=True,
                    hazards=[],
                    verified=False,
                    verification_notes="Pending verification",
                    target_variable=candidate.target_variable,
                    metadata=candidate.metadata,
                )

                # Verify equivalence
                verified, notes = self.verifier.verify_proposal(proposal)
                proposal.verified = verified
                proposal.verification_notes = notes

                proposals.append(proposal)

                if verified:
                    verified_candidates.append(candidate)
                else:
                    # Verification failed - rollback: don't transform this candidate
                    proposal.transformed_code = candidate.original_code

        # Second pass: surgical source-line replacement for verified candidates
        if verified_candidates:
            # Sort in reverse order (bottom-to-top) so line numbers don't shift
            verified_candidates.sort(key=lambda c: c.lineno, reverse=True)
            
            # Split source into lines
            lines = source_code.splitlines()
            
            # Build a map from candidate key to its transformed code
            # Use tuple key since CandidatePattern is not hashable
            candidate_to_transformed = {}
            for proposal in proposals:
                if proposal.is_safe and proposal.verified:
                    # Find the matching candidate
                    for cand in verified_candidates:
                        if (cand.rule_id == proposal.rule_id and 
                            cand.lineno == proposal.lineno and
                            cand.original_code == proposal.original_code):
                            key = (cand.rule_id, cand.lineno, cand.end_lineno, cand.original_code)
                            candidate_to_transformed[key] = proposal.transformed_code
                            break
            
            for candidate in verified_candidates:
                key = (candidate.rule_id, candidate.lineno, candidate.end_lineno, candidate.original_code)
                self._apply_surgical_replacement(lines, candidate, candidate_to_transformed.get(key, candidate.original_code))
            
            transformed_source = "\n".join(lines)
        else:
            transformed_source = source_code

        # Final whole-file syntax guard: verify the transformed source is valid Python
        if transformed_source != source_code:
            try:
                ast.parse(transformed_source)
            except SyntaxError as e:
                # If the transformed source has a syntax error, roll back to original
                transformed_source = source_code
                # Update all proposals to mark them as not verified
                for proposal in proposals:
                    if proposal.is_safe and proposal.verified:
                        proposal.verified = False
                        proposal.verification_notes = f"Syntax error in transformed code: {e}"
                        proposal.transformed_code = proposal.original_code

        return AnalysisResult(
            file_path=file_path,
            original_source=source_code,
            transformed_source=transformed_source,
            proposals=proposals,
        )

    def _apply_surgical_replacement(self, lines: list[str], candidate: CandidatePattern, transformed_code: str) -> None:
        """Surgically replace source lines for a verified candidate.
        
        Preserves comments, blank lines, and formatting of untouched code.
        """
        start_line = candidate.lineno - 1  # 0-indexed
        end_line = candidate.end_lineno - 1  # 0-indexed (inclusive)
        
        # Get the indentation of the first line
        first_line = lines[start_line]
        indent = first_line[:len(first_line) - len(first_line.lstrip())]
        
        # Indent the transformed code to match the original indentation
        transformed_lines = [indent + line for line in transformed_code.splitlines()]
        
        if candidate.rule_id == RuleID.LIST_TO_SET_IN:
            # For LIST_TO_SET_IN, we need to replace only the list part within the line
            self._replace_list_to_set_in_place(lines, start_line, end_line, transformed_code, candidate)
        else:
            # For LOOP_TO_COMP and DICT_GET, replace the entire line range
            lines[start_line:end_line + 1] = transformed_lines

    def _replace_list_to_set_in_place(self, lines: list[str], start_line: int, end_line: int, transformed_code: str, candidate: CandidatePattern) -> None:
        """Replace only the list literal with set literal within the same line(s) using AST node coordinates.
        
        Uses the exact AST node coordinates (lineno, col_offset, end_lineno, end_col_offset)
        from the list_node to precisely replace only the list literal with the set literal.
        """
        # Get the list_node from candidate metadata
        list_node = candidate.metadata.get("list_node")
        if not list_node or not hasattr(list_node, 'lineno') or not hasattr(list_node, 'col_offset'):
            # Fallback to old behavior if coordinates not available
            first_line = lines[start_line]
            indent = first_line[:len(first_line) - len(first_line.lstrip())]
            transformed_lines = [first_line[:len(first_line) - len(first_line.lstrip())] + transformed_code]
            lines[start_line:end_line + 1] = transformed_lines
            return
        
        # Build the set literal string from the transformed_code
        # The transformed_code is the full compare expression like "x in {1, 2, 3}"
        # We need to extract just the set literal part
        import re
        set_match = re.search(r'\{[^}]+\}', transformed_code)
        if not set_match:
            # Fallback: just replace the whole line with transformed code (with indent)
            first_line = lines[start_line]
            indent = first_line[:len(first_line) - len(first_line.lstrip())]
            transformed_lines = [indent + transformed_code]
            lines[start_line:end_line + 1] = transformed_lines
            return
        
        set_literal = set_match.group(0)
        
        # Get exact coordinates from the AST node
        # Note: lineno is 1-indexed, col_offset is 0-indexed UTF-8 byte offset
        start_lineno = list_node.lineno
        start_byte = list_node.col_offset
        end_lineno = getattr(list_node, 'end_lineno', list_node.lineno)
        end_byte = getattr(list_node, 'end_col_offset', list_node.col_offset)
        
        # Convert to 0-indexed line indices
        start_idx = start_lineno - 1
        end_idx = end_lineno - 1
        
        if start_idx == end_idx:
            # Single line replacement
            line = lines[start_idx]
            # Convert byte offsets to character indices
            start_col = _byte_to_char_idx(line, start_byte)
            end_col = _byte_to_char_idx(line, end_byte)
            # Ensure column offsets are within bounds
            if 0 <= start_col <= len(line) and 0 <= end_col <= len(line):
                new_line = line[:start_col] + set_literal + line[end_col:]
                lines[start_idx] = new_line
            else:
                # Fallback
                first_line = lines[start_idx]
                indent = first_line[:len(first_line) - len(first_line.lstrip())]
                transformed_lines = [indent + transformed_code]
                lines[start_idx] = transformed_lines[0]
        else:
            # Multi-line list literal - replace across lines
            # First line: everything before start_col + set_literal
            first_line = lines[start_idx]
            start_col = _byte_to_char_idx(first_line, start_byte)
            if 0 <= start_col <= len(first_line):
                new_first = first_line[:start_col] + set_literal
                lines[start_idx] = new_first
            else:
                lines[start_idx] = set_literal
            
            # Middle lines (if any): remove entirely (they were part of the list)
            for i in range(start_idx + 1, end_idx):
                if i < len(lines):
                    lines[i] = ""
            
            # Last line: everything after end_col
            if end_idx < len(lines):
                last_line = lines[end_idx]
                end_col = _byte_to_char_idx(last_line, end_byte)
                if end_col <= len(last_line):
                    new_last = last_line[end_col:]
                    lines[end_idx] = new_last
                else:
                    lines[end_idx] = ""

    def _rewrite_loop_to_comp(self, tree: ast.AST, candidate: CandidatePattern) -> None:
        """Replace assign + for loop with list comprehension assignment."""
        metadata = candidate.metadata
        assign_node = metadata["assign_node"]
        for_node = metadata["for_node"]
        target_var = candidate.target_variable
        loop_var = metadata["loop_var"]
        iterable_node = metadata["iterable_node"]
        elt_node = metadata["elt_node"]
        cond_node = metadata.get("cond_node")

        # Find the statement list containing both nodes
        parent_list = self._find_statement_list(tree, assign_node, for_node)
        if parent_list is None:
            return

        # Find indices of both statements
        assign_idx = None
        for_idx = None
        for i, stmt in enumerate(parent_list):
            if stmt is assign_node:
                assign_idx = i
            if stmt is for_node:
                for_idx = i

        if assign_idx is None or for_idx is None or for_idx != assign_idx + 1:
            return

        # Build list comprehension
        generators = [ast.comprehension(
            target=ast.Name(id=loop_var, ctx=ast.Store()),
            iter=iterable_node,
            ifs=[cond_node] if cond_node else [],
            is_async=0,
        )]

        list_comp = ast.ListComp(
            elt=elt_node,
            generators=generators,
        )

        new_assign = ast.Assign(
            targets=[ast.Name(id=target_var, ctx=ast.Store())],
            value=list_comp,
        )
        ast.copy_location(new_assign, assign_node)

        # Replace both statements with the new assignment
        parent_list[assign_idx:for_idx + 1] = [new_assign]

    def _rewrite_dict_get(self, tree: ast.AST, candidate: CandidatePattern) -> None:
        """Replace if/else with dict.get() assignment."""
        metadata = candidate.metadata
        if_node = metadata["if_node"]
        target_name = metadata["target_name"]
        dict_node = metadata["dict_node"]
        key_node = metadata["key_node"]
        default_node = metadata["default_node"]

        # Find the statement list containing the if_node
        parent_list = self._find_statement_list(tree, if_node)
        if parent_list is None:
            return

        if_idx = None
        for i, stmt in enumerate(parent_list):
            if stmt is if_node:
                if_idx = i
                break

        if if_idx is None:
            return

        # Build dict.get() call
        call = ast.Call(
            func=ast.Attribute(
                value=dict_node,
                attr="get",
                ctx=ast.Load(),
            ),
            args=[key_node, default_node],
            keywords=[],
        )

        new_assign = ast.Assign(
            targets=[ast.Name(id=target_name, ctx=ast.Store())],
            value=call,
        )
        ast.copy_location(new_assign, if_node)

        # Replace if statement with assignment
        parent_list[if_idx] = new_assign

    def _rewrite_list_to_set_in(self, tree: ast.AST, candidate: CandidatePattern) -> None:
        """Replace list literal with set literal in compare node."""
        metadata = candidate.metadata
        compare_node = metadata["compare_node"]
        list_node = metadata["list_node"]

        # Deduplicate exact duplicate literals while preserving order
        seen = set()
        unique_elts = []
        for elt in list_node.elts:
            elt_repr = ast.dump(elt)
            if elt_repr not in seen:
                seen.add(elt_repr)
                unique_elts.append(elt)

        set_node = ast.Set(elts=unique_elts)
        ast.copy_location(set_node, list_node)

        # Replace the list node with set node in the compare node's comparators
        for i, comp in enumerate(compare_node.comparators):
            if comp is list_node:
                compare_node.comparators[i] = set_node
                break

    def _find_statement_list(self, tree: ast.AST, *target_nodes: ast.AST) -> list[ast.AST] | None:
        """Find the statement list (body) that contains all target nodes."""
        # Common containers with 'body' attribute
        for node in ast.walk(tree):
            if hasattr(node, "body") and isinstance(node.body, list):
                body = node.body
                if all(any(t is stmt for stmt in body) for t in target_nodes):
                    return body
            # Also check orelse for if/while/for
            if hasattr(node, "orelse") and isinstance(node.orelse, list):
                orelse = node.orelse
                if all(any(t is stmt for stmt in orelse) for t in target_nodes):
                    return orelse
        return None
"""Code transformation module.

This module applies safety-gated AST rewrites whose generated source passes
static structural checks. Kimiko does not execute submitted source and does not
claim a runtime-equivalence proof; ``verified`` is a static-check status only.
"""

import ast
import io
import tokenize
from dataclasses import dataclass

from kimiko.analyzer import CodeAnalyzer
from kimiko.models import (
    AnalysisResult,
    CandidatePattern,
    OptimizationProposal,
    RuleID,
)
from kimiko.safety import SafetyAnalyzer
from kimiko.verifier import EquivalenceVerifier


def _byte_to_char_idx(line: str, byte_offset: int) -> int:
    """Convert a UTF-8 byte offset from ast.col_offset into a character index."""
    encoded = line.encode("utf-8")
    if byte_offset >= len(encoded):
        return len(line)
    return len(encoded[:byte_offset].decode("utf-8"))


def _detect_newline(source_code: str) -> str:
    """Return the first line ending used by the source, defaulting to LF."""
    for line in source_code.splitlines(keepends=True):
        if line.endswith("\r\n"):
            return "\r\n"
        if line.endswith("\n"):
            return "\n"
        if line.endswith("\r"):
            return "\r"
    return "\n"


@dataclass
class _SourceEdit:
    """A single half-open source replacement selected for application."""

    candidate: CandidatePattern
    proposal: OptimizationProposal
    start: int
    end: int
    replacement: str


class CodeTransformer:
    """Transforms source using safety-gated, statically checked candidates."""

    def __init__(self) -> None:
        self.safety_analyzer = SafetyAnalyzer()
        self.verifier = EquivalenceVerifier()

    def transform_candidate(self, candidate: CandidatePattern) -> str:
        """Generate transformed code for a single candidate pattern."""
        if candidate.rule_id == RuleID.LOOP_TO_COMP:
            return self._transform_loop_to_comp(candidate)
        if candidate.rule_id == RuleID.DICT_GET:
            return self._transform_dict_get(candidate)
        if candidate.rule_id == RuleID.LIST_TO_SET_IN:
            return self._transform_list_to_set_in(candidate)
        if candidate.rule_id == RuleID.SET_COMP:
            return self._transform_set_comp(candidate)
        if candidate.rule_id == RuleID.DICT_COMP:
            return self._transform_dict_comp(candidate)
        if candidate.rule_id == RuleID.ANY_ALL_LOOP:
            return self._transform_any_all_loop(candidate)
        if candidate.rule_id == RuleID.IDENTITY_COMPARE:
            return self._transform_identity_compare(candidate)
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

        generators = [
            ast.comprehension(
                target=ast.Name(id=loop_var, ctx=ast.Store()),
                iter=iterable_node,
                ifs=[cond_node] if cond_node else [],
                is_async=1 if is_async else 0,
            )
        ]

        list_comp = ast.ListComp(elt=elt_node, generators=generators)
        assign = ast.Assign(
            targets=[ast.Name(id=target_var, ctx=ast.Store())],
            value=list_comp,
        )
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
            func=ast.Attribute(value=dict_node, attr="get", ctx=ast.Load()),
            args=[key_node, default_node],
            keywords=[],
        )
        assign = ast.Assign(
            targets=[ast.Name(id=target_name, ctx=ast.Store())],
            value=call,
        )
        ast.fix_missing_locations(assign)
        return ast.unparse(assign)

    def _set_literal_node(self, candidate: CandidatePattern) -> ast.Set:
        """Build a set literal from the candidate list, removing duplicates."""
        list_node = candidate.metadata["list_node"]
        seen: set[str] = set()
        unique_elts: list[ast.expr] = []
        for element in list_node.elts:
            key = ast.dump(element, include_attributes=False)
            if key not in seen:
                seen.add(key)
                unique_elts.append(element)
        return ast.Set(elts=unique_elts)

    def _transform_list_to_set_in(self, candidate: CandidatePattern) -> str:
        """Transform 'x in [a, b, c]' to 'x in {a, b, c}'."""
        metadata = candidate.metadata
        left_node = metadata["left_node"]
        op_node = metadata["op_node"]

        new_compare = ast.Compare(
            left=left_node,
            ops=[op_node],
            comparators=[self._set_literal_node(candidate)],
        )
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

        generators = [
            ast.comprehension(
                target=ast.Name(id=loop_var, ctx=ast.Store()),
                iter=iterable_node,
                ifs=[cond_node] if cond_node else [],
                is_async=1 if is_async else 0,
            )
        ]
        set_comp = ast.SetComp(elt=elt_node, generators=generators)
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
        value_node = metadata.get(
            "value_node", ast.Name(id=val_var, ctx=ast.Load())
        )
        is_async = metadata.get("is_async", False)

        generators = [
            ast.comprehension(
                target=ast.Tuple(
                    elts=[
                        ast.Name(id=key_var, ctx=ast.Store()),
                        ast.Name(id=val_var, ctx=ast.Store()),
                    ],
                    ctx=ast.Store(),
                ),
                iter=iterable_node,
                ifs=[],
                is_async=1 if is_async else 0,
            )
        ]
        dict_comp = ast.DictComp(
            key=ast.Name(id=key_var, ctx=ast.Load()),
            value=value_node,
            generators=generators,
        )
        assign = ast.Assign(
            targets=[ast.Name(id=target_var, ctx=ast.Store())],
            value=dict_comp,
        )
        ast.fix_missing_locations(assign)
        return ast.unparse(assign)

    def _transform_any_all_loop(self, candidate: CandidatePattern) -> str:
        """Transform boolean accumulator loop to any()/all() call."""
        metadata = candidate.metadata
        loop_var = metadata["loop_var"]
        iterable_node = metadata["iterable_node"]
        cond_node = metadata["cond_node"]
        is_async = metadata.get("is_async", False)
        func_name = "any" if metadata["is_any"] else "all"

        generators = [
            ast.comprehension(
                target=ast.Name(id=loop_var, ctx=ast.Store()),
                iter=iterable_node,
                ifs=[cond_node],
                is_async=1 if is_async else 0,
            )
        ]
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
        left_node = metadata["left_node"]
        op_node = metadata["op_node"]
        comparator_node = metadata["comparator_node"]

        if isinstance(op_node, ast.Eq):
            new_op: ast.cmpop = ast.Is()
        elif isinstance(op_node, ast.NotEq):
            new_op = ast.IsNot()
        else:
            return candidate.original_code

        new_compare = ast.Compare(
            left=left_node,
            ops=[new_op],
            comparators=[comparator_node],
        )
        ast.fix_missing_locations(new_compare)
        return ast.unparse(new_compare)

    def transform_source(
        self, source_code: str, file_path: str = "<string>"
    ) -> AnalysisResult:
        """Transform source with candidates that pass safety and static checks.

        ``verified`` means the generated code passed structural/compilation
        checks. It is not a runtime-equivalence proof.
        """
        analyzer = CodeAnalyzer(source_code)
        candidates = analyzer.find_candidates()
        return self.transform_candidates(source_code, candidates, file_path)

    def transform_candidates(
        self,
        source_code: str,
        candidates: list[CandidatePattern],
        file_path: str = "<string>",
    ) -> AnalysisResult:
        """Transform source using a caller-supplied, pre-filtered candidate list.

        Runs safety analysis, static verification, overlap detection, and
        surgical source edits for the candidates given. Invalid source is
        rejected up front, even when the candidate list is empty, so this entry
        point behaves consistently with ``transform_source`` and never treats
        unparsable input as a successful no-op.
        """
        ast.parse(source_code, filename=file_path)

        proposals: list[OptimizationProposal] = []
        verified_entries: list[tuple[CandidatePattern, OptimizationProposal]] = []

        # First pass: analyze safety, verify, and collect proposals.
        for candidate in candidates:
            hazards = self.safety_analyzer.check_candidate(candidate)

            if hazards:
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
                continue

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

            verified, notes = self.verifier.verify_proposal(proposal)
            proposal.verified = verified
            proposal.verification_notes = notes
            proposals.append(proposal)

            if verified:
                verified_entries.append((candidate, proposal))
            else:
                proposal.transformed_code = candidate.original_code

        # Second pass: turn verified proposals into non-overlapping source edits.
        lines = source_code.splitlines(keepends=True)
        line_starts = self._line_start_offsets(lines)
        newline = _detect_newline(source_code)
        comments = self._comment_offsets(source_code, line_starts)

        edits: list[_SourceEdit] = []
        for candidate, proposal in verified_entries:
            edit = self._build_edit(
                source_code,
                lines,
                line_starts,
                newline,
                comments,
                candidate,
                proposal,
            )
            if edit is None:
                continue
            edits.append(edit)

        selected, skipped = self._select_non_overlapping_edits(edits)
        for edit, conflicting in skipped:
            self._reject(
                edit.proposal,
                "Not applied: source range overlaps another transformation "
                f"selected at line {conflicting.proposal.lineno}.",
            )

        transformed_source = source_code
        if selected:
            # Apply bottom-to-top so earlier offsets remain valid.
            for edit in sorted(selected, key=lambda item: item.start, reverse=True):
                transformed_source = (
                    transformed_source[: edit.start]
                    + edit.replacement
                    + transformed_source[edit.end :]
                )

            try:
                ast.parse(transformed_source)
            except SyntaxError as exc:
                transformed_source = source_code
                for edit in selected:
                    self._reject(
                        edit.proposal,
                        f"Not applied: generated source failed syntax validation: {exc.msg}.",
                    )

        return AnalysisResult(
            file_path=file_path,
            original_source=source_code,
            transformed_source=transformed_source,
            proposals=proposals,
        )

    @staticmethod
    def _line_start_offsets(lines: list[str]) -> list[int]:
        starts: list[int] = []
        offset = 0
        for line in lines:
            starts.append(offset)
            offset += len(line)
        return starts

    def _position_offset(
        self,
        lines: list[str],
        line_starts: list[int],
        lineno: int,
        byte_col: int,
    ) -> int:
        line_index = lineno - 1
        if line_index < 0 or line_index >= len(lines):
            raise ValueError(f"AST position outside source: line {lineno}")
        line = lines[line_index]
        char_col = _byte_to_char_idx(line, byte_col)
        return line_starts[line_index] + char_col

    def _comment_offsets(self, source_code: str, line_starts: list[int]) -> list[int]:
        """Return character offsets for every comment token in the source."""
        lines = source_code.splitlines(keepends=True)
        offsets: list[int] = []
        try:
            tokens = list(tokenize.generate_tokens(io.StringIO(source_code).readline))
        except (tokenize.TokenError, IndentationError):
            # The source already parsed successfully; be conservative and treat
            # an unreadable token stream as containing no comments.
            return offsets

        for token in tokens:
            if token.type != tokenize.COMMENT:
                continue
            line_index = token.start[0] - 1
            if 0 <= line_index < len(lines):
                offsets.append(line_starts[line_index] + token.start[1])
        return offsets

    def _span_has_comment(
        self, start: int, end: int, comment_offsets: list[int]
    ) -> bool:
        return any(start <= offset < end for offset in comment_offsets)

    def _build_edit(
        self,
        source_code: str,
        lines: list[str],
        line_starts: list[int],
        newline: str,
        comments: list[int],
        candidate: CandidatePattern,
        proposal: OptimizationProposal,
    ) -> _SourceEdit | None:
        """Build one source edit, or reject the proposal with a real reason."""
        metadata = candidate.metadata
        try:
            if candidate.rule_id == RuleID.LIST_TO_SET_IN:
                start_node = metadata["list_node"]
                end_node = start_node
                replacement = ast.unparse(self._set_literal_node(candidate))
            elif candidate.rule_id == RuleID.IDENTITY_COMPARE:
                start_node = metadata["compare_node"]
                end_node = start_node
                replacement = proposal.transformed_code
            elif candidate.rule_id == RuleID.DICT_GET:
                start_node = metadata["if_node"]
                end_node = start_node
                replacement = proposal.transformed_code
            else:
                start_node = metadata["assign_node"]
                end_node = metadata["for_node"]
                replacement = proposal.transformed_code
        except (KeyError, AttributeError, TypeError) as exc:
            self._reject(
                proposal,
                f"Not applied: candidate metadata is incomplete ({exc}).",
            )
            return None

        try:
            start = self._position_offset(
                lines,
                line_starts,
                start_node.lineno,
                start_node.col_offset,
            )
            end = self._position_offset(
                lines,
                line_starts,
                end_node.end_lineno,
                end_node.end_col_offset,
            )
        except (ValueError, AttributeError) as exc:
            self._reject(proposal, f"Not applied: invalid source coordinates ({exc}).")
            return None

        if not (0 <= start < end <= len(source_code)):
            self._reject(proposal, "Not applied: source coordinates are out of bounds.")
            return None

        if self._span_has_comment(start, end, comments):
            self._reject(
                proposal,
                "Not applied: the transformation range contains a comment that "
                "cannot be preserved safely.",
            )
            return None

        replacement = self._normalize_replacement(
            replacement, lines, line_starts, start, newline
        )
        if replacement == source_code[start:end]:
            self._reject(proposal, "Not applied: generated replacement is unchanged.")
            return None

        return _SourceEdit(
            candidate=candidate,
            proposal=proposal,
            start=start,
            end=end,
            replacement=replacement,
        )

    def _normalize_replacement(
        self,
        replacement: str,
        lines: list[str],
        line_starts: list[int],
        start: int,
        newline: str,
    ) -> str:
        """Match the source's line endings and indentation for the replacement."""
        normalized = newline.join(replacement.splitlines())
        if newline not in normalized:
            return normalized

        line_index = 0
        for index, line_start in enumerate(line_starts):
            if line_start <= start:
                line_index = index
            else:
                break

        line = lines[line_index]
        char_col = start - line_starts[line_index]
        prefix = line[:char_col]
        if prefix.strip() == "":
            normalized = normalized.replace(newline, newline + prefix)
        return normalized

    def _select_non_overlapping_edits(
        self, edits: list[_SourceEdit]
    ) -> tuple[list[_SourceEdit], list[tuple[_SourceEdit, _SourceEdit]]]:
        """Prefer wider transformations and demote any overlapping candidates."""
        ordered = sorted(
            edits,
            key=lambda edit: (-(edit.end - edit.start), edit.start),
        )
        selected: list[_SourceEdit] = []
        skipped: list[tuple[_SourceEdit, _SourceEdit]] = []

        for edit in ordered:
            conflict = next(
                (
                    existing
                    for existing in selected
                    if edit.start < existing.end and existing.start < edit.end
                ),
                None,
            )
            if conflict is None:
                selected.append(edit)
            else:
                skipped.append((edit, conflict))

        selected.sort(key=lambda edit: edit.start)
        return selected, skipped

    @staticmethod
    def _reject(proposal: OptimizationProposal, reason: str) -> None:
        proposal.verified = False
        proposal.verification_notes = reason
        proposal.transformed_code = proposal.original_code

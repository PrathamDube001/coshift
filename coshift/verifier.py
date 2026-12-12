"""Static verification for CoShift transformation candidates.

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
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from coshift.analyzer import CodeAnalyzer
from coshift.models import (
    _EVIDENCE_ISSUER_TOKEN,
    CandidatePattern,
    OptimizationProposal,
    RuleID,
    VerificationEvidence,
    VerificationMode,
    _issue_evidence,
)
from coshift.policy import RulePolicy
from coshift.rules import get_rule_spec
from coshift.safety import SafetyAnalyzer, loop_variable_is_observable


class _SourceEditLike(Protocol):
    """Structural contract for an exact source edit supplied by the transformer."""

    @property
    def start(self) -> int: ...

    @property
    def end(self) -> int: ...

    @property
    def replacement(self) -> str: ...

    @property
    def rule_id(self) -> RuleID: ...

    @property
    def lineno(self) -> int: ...

    @property
    def end_lineno(self) -> int: ...


def _apply_source_edits(source: str, edits: Sequence[_SourceEditLike]) -> str:
    """Apply non-overlapping exact source edits for finalization checks.

    This deliberately duplicates the transformer's small edit applier so the
    verifier can independently reconstruct the final source without importing
    the transformer (which would create a dependency cycle).
    """
    ordered = sorted(edits, key=lambda edit: (edit.start, edit.end))
    previous_end = -1
    for edit in ordered:
        if edit.start < 0 or edit.end <= edit.start or edit.end > len(source):
            raise ValueError("Source edit range is outside the source or is empty")
        if edit.start < previous_end:
            raise ValueError(
                "Source edits overlap or are nested; refusing an ambiguous rewrite"
            )
        previous_end = edit.end

    pieces: list[str] = []
    cursor = 0
    for edit in ordered:
        pieces.append(source[cursor:edit.start])
        pieces.append(edit.replacement)
        cursor = edit.end
    pieces.append(source[cursor:])
    return "".join(pieces)


def _byte_to_char_idx(line: str, byte_offset: int) -> int:
    """Convert a UTF-8 byte offset from ast.col_offset to a character index."""
    encoded = line.encode("utf-8")
    if byte_offset >= len(encoded):
        return len(line)
    return len(encoded[:byte_offset].decode("utf-8"))


def _line_starts(source: str) -> list[int]:
    """Return character offsets at the start of each physical source line.

    CPython treats ``\\r\\n``, ``\\n``, and a lone ``\\r`` as line endings when
    assigning AST line numbers.  The table must match that numbering exactly;
    ``str.splitlines`` is not suitable because it also splits on form feed and
    other Unicode separators that the tokenizer does not treat as newlines.
    """
    starts = [0]
    index = 0
    length = len(source)
    while index < length:
        char = source[index]
        if char == "\r":
            if index + 1 < length and source[index + 1] == "\n":
                index += 2
            else:
                index += 1
            starts.append(index)
        elif char == "\n":
            index += 1
            starts.append(index)
        else:
            index += 1
    return starts


def _line_content_end(source: str, line_start: int) -> int:
    """Return the offset of the line's newline sequence, or ``len(source)``.

    Recognizes ``\\r\\n``, ``\\n``, and a lone ``\\r`` so the content range
    excludes exactly the same newline sequence CPython assigns to the line.
    """
    index = line_start
    length = len(source)
    while index < length:
        char = source[index]
        if char == "\r" or char == "\n":
            return index
        index += 1
    return length


def _node_offsets(source: str, node: ast.AST) -> tuple[int, int]:
    """Return exact character offsets for an AST node in ``source``."""
    starts = _line_starts(source)
    lineno = getattr(node, "lineno", None)
    end_lineno = getattr(node, "end_lineno", None)
    col_offset = getattr(node, "col_offset", None)
    end_col_offset = getattr(node, "end_col_offset", None)
    if not isinstance(lineno, int) or not isinstance(end_lineno, int):
        raise ValueError("AST node has no source location")
    if not isinstance(col_offset, int) or not isinstance(end_col_offset, int):
        raise ValueError("AST node has no source column information")
    if lineno < 1 or end_lineno < lineno or end_lineno > len(starts):
        raise ValueError("AST node source location is outside source")

    start_line = source[starts[lineno - 1]:_line_content_end(source, starts[lineno - 1])]
    end_line_start = starts[end_lineno - 1]
    end_line = source[end_line_start:_line_content_end(source, end_line_start)]
    start = starts[lineno - 1] + _byte_to_char_idx(start_line, col_offset)
    end = end_line_start + _byte_to_char_idx(end_line, end_col_offset)
    if start > end:
        raise ValueError("AST node source range is invalid")
    return start, end


def _expected_edit_range(
    candidate: CandidatePattern, original_source: str
) -> tuple[int, int]:
    """Return the exact source range the transformer uses for a candidate."""
    if candidate.rule_id is RuleID.LIST_TO_SET_IN:
        list_node = candidate.metadata.get("list_node")
        if not isinstance(list_node, ast.List):
            raise ValueError("Candidate is not backed by a list literal")
        return _node_offsets(original_source, list_node)

    if candidate.rule_id is RuleID.IDENTITY_COMPARE:
        compare_node = candidate.metadata.get("compare_node")
        if not isinstance(compare_node, ast.Compare):
            raise ValueError("Candidate is not backed by a comparison node")
        return _node_offsets(original_source, compare_node)

    # Whole-statement rules replace the candidate's statement lines, matching
    # the transformer's source-preserving edit construction.
    starts = _line_starts(original_source)
    if (
        candidate.lineno < 1
        or candidate.end_lineno < candidate.lineno
        or candidate.end_lineno > len(starts)
    ):
        raise ValueError("Candidate source location is outside the original source")
    start = starts[candidate.lineno - 1]
    end = _line_content_end(original_source, starts[candidate.end_lineno - 1])
    return start, end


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
    def _normalize_code_for_comparison(code: str) -> str:
        """Normalize indentation and line endings for exact edit comparison."""
        normalized = code.replace("\r\n", "\n").replace("\r", "\n")
        return textwrap.dedent(normalized).strip()

    @staticmethod
    def _wrap_for_compilation(code: str) -> str:
        """Wrap async snippets so they can be compiled for a syntax check."""
        if "async for" in code or "await " in code:
            indented = textwrap.indent(code, "    ")
            return f"async def _coshift_async_wrapper():\n{indented}"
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
            compile(self._wrap_for_compilation(original_code), "<coshift>", "exec")
            compile(self._wrap_for_compilation(transformed_code), "<coshift>", "exec")
        except Exception as exc:  # noqa: BLE001 - untrusted input fails closed
            return VerificationResult(False, f"Compilation or syntax check failed closed: {exc}")

        try:
            verified, notes = self._verify_structure(
                fresh_candidate,
                orig_ast,
                trans_ast,
                transformed_code,
                source_code=source_code,
            )
        except Exception as exc:  # noqa: BLE001 - untrusted input fails closed
            return VerificationResult(False, f"Static verification failed closed: {exc}")

        if not verified:
            return VerificationResult(False, notes)

        evidence = _issue_evidence(
            token=_EVIDENCE_ISSUER_TOKEN,
            rule_id=fresh_candidate.rule_id,
            original_source=source_code,
            # Provisional evidence is bound to the verified snippet.  It must be
            # finalized to the complete transformed file before application;
            # the finalized bit is sealed into the evidence fingerprint.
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
            finalized=False,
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
        *,
        edit: _SourceEditLike,
    ) -> VerificationEvidence:
        """Bind already-issued evidence to the exact final source output.

        This is an internal transformer boundary.  It cannot create evidence
        from caller assertions.  The caller must supply the exact source edit
        that produced ``transformed_source`` from ``original_source``; evidence
        is reissued as finalized only after that edit has been checked against
        the verified candidate and the final source has been reconstructed
        exactly.
        """
        return self.finalize_evidence_set(
            [(evidence, candidate, edit)],
            original_source,
            transformed_source,
        )[0]

    def finalize_evidence_set(
        self,
        entries: Sequence[
            tuple[VerificationEvidence, CandidatePattern, _SourceEditLike]
        ],
        original_source: str,
        transformed_source: str,
    ) -> list[VerificationEvidence]:
        """Validate and finalize evidence for every accepted source edit.

        Every edit must match its verified candidate and all edits together
        must reconstruct exactly the supplied final source.  Evidence is
        reissued as finalized only after every entry has passed validation.
        """
        if not isinstance(original_source, str) or not isinstance(
            transformed_source, str
        ):
            raise TypeError("finalize_evidence_set requires exact source strings")
        if not entries:
            raise ValueError("finalize_evidence_set requires at least one entry")

        validated: list[
            tuple[VerificationEvidence, CandidatePattern, _SourceEditLike]
        ] = []
        for entry in entries:
            if not isinstance(entry, tuple) or len(entry) != 3:
                raise TypeError(
                    "Each finalize entry must be an (evidence, candidate, edit) tuple"
                )
            evidence, candidate, edit = entry
            if not isinstance(evidence, VerificationEvidence):
                raise TypeError(
                    "finalize_evidence requires sealed VerificationEvidence"
                )
            if not isinstance(candidate, CandidatePattern):
                raise TypeError("finalize_evidence requires a CandidatePattern")
            if not evidence._integrity_ok():
                raise ValueError("Evidence failed its integrity check")

            fresh_candidate = self._find_candidate_for_claim(
                original_source, candidate
            )
            if fresh_candidate is None:
                raise ValueError(
                    "Candidate does not belong to the supplied original source"
                )

            self._validate_evidence_edit(
                evidence, fresh_candidate, original_source, edit
            )
            validated.append((evidence, fresh_candidate, edit))

        edits = [edit for _, _, edit in validated]
        try:
            reconstructed = _apply_source_edits(original_source, edits)
        except Exception as exc:  # noqa: BLE001 - untrusted edits fail closed
            raise ValueError(f"Source edits are invalid: {exc}") from exc
        if reconstructed != transformed_source:
            raise ValueError(
                "Final transformed source does not match the verified source edits"
            )

        try:
            ast.parse(transformed_source)
        except SyntaxError as exc:
            raise ValueError(
                f"Final transformed source is not valid Python: {exc}"
            ) from exc

        return [
            _issue_evidence(
                token=_EVIDENCE_ISSUER_TOKEN,
                rule_id=evidence.rule_id,
                original_source=original_source,
                transformed_source=transformed_source,
                lineno=evidence.lineno,
                end_lineno=evidence.end_lineno,
                original_code=evidence.original_code,
                transformed_code=evidence.transformed_code,
                target_variable=evidence.target_variable,
                hazards=evidence.hazards,
                policy_status=evidence.policy_status,
                policy_reason=evidence.policy_reason,
                verification_mode=evidence.verification_mode,
                notes=evidence.notes,
                finalized=True,
            )
            for evidence, _, _ in validated
        ]

    def _validate_evidence_edit(
        self,
        evidence: VerificationEvidence,
        candidate: CandidatePattern,
        original_source: str,
        edit: _SourceEditLike,
    ) -> None:
        """Check that one source edit exactly matches verified evidence."""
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

        if evidence.rule_id is not edit.rule_id:
            raise ValueError("Source edit rule does not match evidence")
        if evidence.lineno != edit.lineno or evidence.end_lineno != edit.end_lineno:
            raise ValueError("Source edit location does not match evidence")
        if not isinstance(edit.start, int) or not isinstance(edit.end, int):
            raise TypeError("Source edit offsets must be integers")
        if not isinstance(edit.replacement, str):
            raise TypeError("Source edit replacement must be a string")
        if (
            edit.start < 0
            or edit.end <= edit.start
            or edit.end > len(original_source)
        ):
            raise ValueError(
                "Source edit range is outside the original source or is empty"
            )

        expected_start, expected_end = _expected_edit_range(candidate, original_source)
        if edit.start != expected_start or edit.end != expected_end:
            raise ValueError(
                "Source edit range does not match the verified candidate location"
            )

        original_segment = original_source[edit.start:edit.end]
        if evidence.rule_id is RuleID.LIST_TO_SET_IN:
            self._validate_list_to_set_in_edit(
                evidence, candidate, original_source, edit, original_segment
            )
            return

        normalized_original = self._normalize_code_for_comparison(original_segment)
        if normalized_original != self._normalize_code_for_comparison(
            candidate.original_code
        ):
            raise ValueError(
                "Source edit does not replace the verified original code"
            )
        normalized_replacement = self._normalize_code_for_comparison(
            edit.replacement
        )
        if normalized_replacement != self._normalize_code_for_comparison(
            evidence.transformed_code
        ):
            raise ValueError(
                "Source edit replacement does not match the verified transformation"
            )

    def _validate_list_to_set_in_edit(
        self,
        evidence: VerificationEvidence,
        candidate: CandidatePattern,
        original_source: str,
        edit: _SourceEditLike,
        original_segment: str,
    ) -> None:
        """Check the LIST_TO_SET_IN list-literal replacement exactly."""
        list_node = candidate.metadata.get("list_node")
        if not isinstance(list_node, ast.List):
            raise ValueError("Candidate is not backed by a list literal")

        expected_start, expected_end = _node_offsets(original_source, list_node)
        if edit.start != expected_start or edit.end != expected_end:
            raise ValueError(
                "Source edit range does not match the verified list literal location"
            )

        expected_segment = ast.get_source_segment(original_source, list_node)
        if expected_segment is None:
            raise ValueError("Could not recover the verified list literal source")
        if original_segment != expected_segment:
            raise ValueError(
                "Source edit range does not match the verified list literal"
            )

        compare_node = candidate.metadata.get("compare_node")
        if not isinstance(compare_node, ast.Compare):
            raise ValueError("Candidate is not backed by a comparison node")
        if (
            len(compare_node.comparators) != 1
            or compare_node.comparators[0] is not list_node
        ):
            raise ValueError(
                "Candidate list literal is not the verified comparison operand"
            )
        compare_segment = ast.get_source_segment(original_source, compare_node)
        if compare_segment is None or self._normalize_code_for_comparison(
            compare_segment
        ) != self._normalize_code_for_comparison(candidate.original_code):
            raise ValueError(
                "Source edit location does not match the verified comparison"
            )

        seen: set[str] = set()
        unique_elts: list[ast.expr] = []
        for elt in list_node.elts:
            key = ast.dump(elt)
            if key not in seen:
                seen.add(key)
                unique_elts.append(elt)
        set_node = ast.Set(elts=unique_elts)
        ast.fix_missing_locations(set_node)
        if edit.replacement != ast.unparse(set_node):
            raise ValueError(
                "Source edit replacement does not match the verified set literal"
            )

        try:
            transformed_expr = ast.parse(
                self._normalize_code_for_parsing(evidence.transformed_code),
                mode="eval",
            ).body
        except SyntaxError as exc:
            raise ValueError(
                f"Evidence transformed code is not valid Python: {exc}"
            ) from exc
        if not isinstance(transformed_expr, ast.Compare):
            raise ValueError("Evidence transformed code must be a comparison")
        if (
            len(transformed_expr.ops) != 1
            or len(transformed_expr.comparators) != 1
        ):
            raise ValueError(
                "Evidence transformed code must have exactly one comparison operand"
            )
        transformed_comparator = transformed_expr.comparators[0]
        if not isinstance(transformed_comparator, ast.Set):
            raise ValueError("Evidence transformed code must use a set literal")
        if ast.unparse(transformed_comparator) != edit.replacement:
            raise ValueError(
                "Evidence transformed code does not match the source edit replacement"
            )

        left_node = candidate.metadata.get("left_node")
        op_node = candidate.metadata.get("op_node")
        if not isinstance(left_node, ast.expr) or not isinstance(
            op_node, (ast.In, ast.NotIn)
        ):
            raise ValueError("Candidate comparison metadata is incomplete")
        if ast.dump(transformed_expr.left) != ast.dump(left_node):
            raise ValueError(
                "Evidence transformed code does not match the verified left operand"
            )
        if type(transformed_expr.ops[0]) is not type(op_node):
            raise ValueError(
                "Evidence transformed code does not match the verified operator"
            )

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
        source_code: str = "",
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
            return self._verify_any_all_loop_structure(
                orig_ast, trans_ast, candidate, source_code=source_code
            )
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
        if generator.is_async:
            return False, (
                "Async set-comprehension iteration cannot be statically proven safe"
            )

        # A comprehension evaluates its element and filters after rebinding the
        # target, so any reference to the target there changes the original
        # loop's semantics.  Enforce this against the proposed transformation
        # independently of the analyzer's hazard list.
        target_var = candidate.target_variable
        if target_var:
            if self._contains_name_load(value.elt, target_var):
                return False, (
                    "Set-comprehension element references the target variable"
                )
            for if_clause in generator.ifs:
                if self._contains_name_load(if_clause, target_var):
                    return False, (
                        "Set-comprehension filter condition references the "
                        "target variable"
                    )

        # A non-literal iterable or condition can raise after partial progress
        # in the original loop but before the comprehension assigns the target.
        # Reject anything whose evaluation cannot be established from syntax.
        if not self._is_safe_literal_iterable(generator.iter):
            return False, (
                "Set-comprehension iterable is not a statically safe literal"
            )
        if generator.ifs and not self._is_safe_literal_expression(generator.ifs[0]):
            return False, (
                "Set-comprehension filter condition is not a statically safe literal"
            )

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
        source_code: str = "",
    ) -> tuple[bool, str]:
        """Verify ANY_ALL_LOOP semantic preconditions and output shape.

        The original loop is re-derived from ``orig_ast``; analyzer metadata is
        not trusted for polarity, async mode, name resolution, or scope.
        """
        pair = self._locate_any_all_pair(orig_ast)
        if pair is None:
            return False, "Original any/all loop pair could not be located"
        init_assign, loop = pair

        if not (
            isinstance(init_assign, ast.Assign)
            and len(init_assign.targets) == 1
            and isinstance(init_assign.targets[0], ast.Name)
        ):
            return False, "Accumulator initialization must assign a single name"
        if init_assign.targets[0].id != candidate.target_variable:
            return False, "Accumulator initialization target mismatch"
        if not isinstance(init_assign.value, ast.Constant):
            return False, "Accumulator must be initialized to an exact Boolean"
        init_val = init_assign.value.value
        if init_val is not True and init_val is not False:
            return False, "Accumulator must be initialized to an exact Boolean"
        is_any = init_val is False
        expected_func = "any" if is_any else "all"

        if isinstance(loop, ast.AsyncFor):
            return False, "Async for loops are not supported by ANY_ALL_LOOP"
        if not isinstance(loop, ast.For):
            return False, "Original loop must be a synchronous for statement"
        if loop.orelse:
            return False, "Loop else clauses are not supported"
        if not isinstance(loop.target, ast.Name):
            return False, "Loop target must be a single name"
        loop_var = loop.target.id
        if loop_var == candidate.target_variable:
            return False, "Accumulator and loop variable must differ"

        if len(loop.body) != 1 or not isinstance(loop.body[0], ast.If):
            return False, "Unsupported loop body"
        if_stmt = loop.body[0]
        if if_stmt.orelse:
            return False, "Unsupported loop body: if must not have an else clause"
        if len(if_stmt.body) != 2 or not isinstance(if_stmt.body[1], ast.Break):
            return False, "Loop body must assign the accumulator and then break"
        inner_assign = if_stmt.body[0]
        if not (
            isinstance(inner_assign, ast.Assign)
            and len(inner_assign.targets) == 1
            and isinstance(inner_assign.targets[0], ast.Name)
            and inner_assign.targets[0].id == candidate.target_variable
        ):
            return False, "Loop body must assign the accumulator"
        if not isinstance(inner_assign.value, ast.Constant):
            return False, "Loop body must assign an exact Boolean"
        expected_value = not init_val
        if inner_assign.value.value is not expected_value:
            return False, "Loop body must assign the exact opposite Boolean"

        if source_code:
            try:
                full_tree = ast.parse(source_code)
            except SyntaxError as exc:
                return False, f"Original source could not be parsed: {exc}"
            loop_abs_lineno = candidate.lineno + loop.lineno - 1
            full_loop = self._find_loop_at_line(full_tree, loop_abs_lineno)
            if full_loop is None:
                return False, (
                    "Original loop could not be relocated in the supplied source"
                )
            if expected_func in self._bound_names(full_tree):
                return False, (
                    f"Built-in '{expected_func}' is rebound in the original source"
                )
            if loop_variable_is_observable(full_tree, full_loop, loop_var):
                return False, (
                    f"Loop variable '{loop_var}' is observable outside the loop"
                )
            if self._calls_scope_inspection(full_tree):
                return False, (
                    "Scope-inspection calls make loop-variable isolation "
                    "unverifiable"
                )

        if not (isinstance(trans_ast, ast.Module) and len(trans_ast.body) == 2):
            return False, (
                "Transformed code must preserve the accumulator initialization "
                "as a separate statement"
            )
        transformed_init, result_assign = trans_ast.body
        if not (
            isinstance(transformed_init, ast.Assign)
            and len(transformed_init.targets) == 1
            and isinstance(transformed_init.targets[0], ast.Name)
            and transformed_init.targets[0].id == candidate.target_variable
        ):
            return False, "Transformed code must first initialize the accumulator"
        if not (
            isinstance(transformed_init.value, ast.Constant)
            and transformed_init.value.value is init_val
        ):
            return False, "Transformed initialization must preserve the Boolean value"

        if not isinstance(result_assign, ast.Assign):
            return False, "Transformed code must assign the accumulator result"
        if not isinstance(result_assign.value, ast.Call):
            return False, "Transformed code must be a call"
        call = result_assign.value
        if not isinstance(call.func, ast.Name) or call.func.id not in ("any", "all"):
            return False, "Transformed value must be a call to any() or all()"
        if len(call.args) != 1 or call.keywords:
            return False, "any()/all() must have exactly one positional argument"
        if not isinstance(call.args[0], ast.GeneratorExp):
            return False, "any()/all() argument must be a generator expression"
        if len(result_assign.targets) != 1 or not isinstance(
            result_assign.targets[0], ast.Name
        ):
            return False, "Transformed assignment must have a single name target"
        if result_assign.targets[0].id != candidate.target_variable:
            return False, (
                f"Target variable mismatch: expected {candidate.target_variable}, "
                f"got {result_assign.targets[0].id}"
            )
        if call.func.id != expected_func:
            return False, "any()/all() function does not match accumulator semantics"

        generator = call.args[0]
        if len(generator.generators) != 1:
            return False, "Generator expression must have exactly one generator"
        inner = generator.generators[0]
        if inner.is_async != 0:
            return False, "Generator expression must be synchronous"
        if not (isinstance(inner.target, ast.Name) and inner.target.id == loop_var):
            return False, "Generator loop variable mismatch"
        if not self._nodes_equivalent(inner.iter, loop.iter):
            return False, "Generator iterable expression mismatch"

        if is_any:
            if len(inner.ifs) != 1:
                return False, "any() generator must filter on the original condition"
            if not self._nodes_equivalent(inner.ifs[0], if_stmt.test):
                return False, "Generator condition mismatch"
            if not (
                isinstance(generator.elt, ast.Constant)
                and generator.elt.value is True
            ):
                return False, "any() generator element must be True"
        else:
            if inner.ifs:
                return False, (
                    "all() generator must not filter on the failure condition"
                )
            if not (
                isinstance(generator.elt, ast.UnaryOp)
                and isinstance(generator.elt.op, ast.Not)
            ):
                return False, (
                    "all() generator element must negate the original condition"
                )
            if not self._nodes_equivalent(generator.elt.operand, if_stmt.test):
                return False, "Generator condition mismatch"

        return True, "ANY_ALL_LOOP structure verified"

    @staticmethod
    def _locate_any_all_pair(
        orig_ast: ast.AST,
    ) -> tuple[ast.Assign, ast.For | ast.AsyncFor] | None:
        """Locate the adjacent accumulator initialization and loop."""
        if isinstance(orig_ast, ast.Module):
            body = orig_ast.body
            if (
                len(body) == 2
                and isinstance(body[0], ast.Assign)
                and isinstance(body[1], (ast.For, ast.AsyncFor))
            ):
                return body[0], body[1]
        for node in ast.walk(orig_ast):
            child_body = getattr(node, "body", None)
            if not isinstance(child_body, list):
                continue
            for first, second in zip(child_body, child_body[1:]):
                if isinstance(first, ast.Assign) and isinstance(
                    second, (ast.For, ast.AsyncFor)
                ):
                    return first, second
        return None

    @staticmethod
    def _find_loop_at_line(
        tree: ast.AST, lineno: int
    ) -> ast.For | ast.AsyncFor | None:
        """Return the first loop statement starting on ``lineno``."""
        for node in ast.walk(tree):
            if isinstance(node, (ast.For, ast.AsyncFor)) and node.lineno == lineno:
                return node
        return None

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

    def _contains_name_load(self, node: ast.AST, name: str) -> bool:
        """Return True when ``node`` loads ``name`` anywhere in its subtree."""
        for child in ast.walk(node):
            if (
                isinstance(child, ast.Name)
                and child.id == name
                and isinstance(child.ctx, ast.Load)
            ):
                return True
        return False

    def _is_hashable_constant(self, node: ast.AST) -> bool:
        """Return True for constants and tuples of constants (all hashable)."""
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.Tuple):
            return all(self._is_hashable_constant(elt) for elt in node.elts)
        return False

    def _is_safe_literal_expression(self, node: ast.AST) -> bool:
        """Return True for literals that cannot raise or run user code."""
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
        """Return True for literals whose iteration cannot raise."""
        if isinstance(node, ast.Constant):
            return isinstance(node.value, (str, bytes))
        if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
            return self._is_safe_literal_expression(node)
        return False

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

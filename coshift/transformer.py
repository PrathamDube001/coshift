"""Code transformation module.

This module applies policy-cleared, statically verified AST rewrites to
generate transformed code from safe optimization proposals.

The public transformation boundary never trusts a candidate or proposal on its
own.  A candidate is re-derived from the original source, safety is re-run, the
verifier issues sealed evidence, and the final complete source is reparsed and
revalidated before a proposal can be reported as applicable.
"""

from __future__ import annotations

import ast
import hashlib
import io
import tokenize
from dataclasses import dataclass

from coshift.analyzer import CodeAnalyzer
from coshift.models import (
    AnalysisResult,
    CandidatePattern,
    OptimizationProposal,
    PolicyStatus,
    RuleID,
    VerificationEvidence,
)
from coshift.policy import PolicyDecision, PolicyViolation, RulePolicy
from coshift.safety import SafetyAnalyzer
from coshift.verifier import (
    EquivalenceVerifier,
    VerificationResult,
    _line_content_end,
    _line_starts,
    _node_offsets,
)


class OverlappingSourceEditsError(ValueError):
    """Raised when source edits overlap or are otherwise ambiguous."""


@dataclass(frozen=True)
class _SourceEdit:
    """One exact character-range replacement in the original source."""

    start: int
    end: int
    replacement: str
    rule_id: RuleID
    lineno: int
    end_lineno: int

    def overlaps(self, other: _SourceEdit) -> bool:
        return self.start < other.end and other.start < self.end


@dataclass
class _CandidatePlan:
    candidate: CandidatePattern
    proposal: OptimizationProposal
    evidence: VerificationEvidence | None = None
    edit: _SourceEdit | None = None


def _digest_source(source: str) -> str:
    """Return the SHA-256 digest used for candidate/source binding."""
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def _detect_newline(source: str) -> str:
    """Return the source's dominant newline sequence."""
    if "\r\n" in source:
        return "\r\n"
    if "\n" in source:
        return "\n"
    if "\r" in source:
        return "\r"
    return "\n"


def _normalize_newlines(text: str, newline: str) -> str:
    """Normalize generated newlines without changing the source style."""
    return text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", newline)


def _comment_offsets(source: str) -> list[tuple[int, int]]:
    """Return character ranges of comments, if the source is tokenizable."""
    starts = _line_starts(source)
    comments: list[tuple[int, int]] = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for token in tokens:
            if token.type != tokenize.COMMENT:
                continue
            row, col = token.start
            start = starts[row - 1] + col
            comments.append((start, start + len(token.string)))
    except (tokenize.TokenError, IndentationError):
        # The source already parsed before transformation; returning no
        # comments is only used to conservatively miss a comment boundary.
        return []
    return comments


def _has_comment_in_range(source: str, start: int, end: int) -> bool:
    """Return True when an edit range would destroy a comment."""
    for comment_start, comment_end in _comment_offsets(source):
        if comment_start < end and start < comment_end:
            return True
    return False


def _apply_source_edits(source: str, edits: list[_SourceEdit]) -> str:
    """Apply non-overlapping exact source edits.

    Ambiguous, duplicate, or overlapping ranges are rejected.  The caller is
    responsible for reparsing the result; this function never executes code.
    """
    ordered = sorted(edits, key=lambda edit: (edit.start, edit.end))
    previous_end = -1
    for edit in ordered:
        if edit.start < 0 or edit.end <= edit.start or edit.end > len(source):
            raise OverlappingSourceEditsError(
                "Source edit range is outside the source or is empty"
            )
        if edit.start < previous_end:
            raise OverlappingSourceEditsError(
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


class CodeTransformer:
    """Transforms source code based on verified optimization candidates."""

    def __init__(self, policy: RulePolicy | None = None) -> None:
        self.policy = policy if policy is not None else RulePolicy.default()
        self.analyzer = CodeAnalyzer("")
        self.safety_analyzer = SafetyAnalyzer()
        self.verifier = EquivalenceVerifier(policy=self.policy)

    def transform_candidate(
        self,
        candidate: CandidatePattern,
        *,
        source_code: str | None = None,
    ) -> str:
        """Generate a verified snippet for one candidate.

        This is a public transformation boundary.  It requires the exact
        original source, re-derives the candidate, enforces policy and safety,
        requires sealed verification evidence, validates the final source, and
        only then returns the transformed snippet.  It never writes files.

        The returned string is a report/preview value; callers must use
        ``AnalysisResult.safe_proposals`` and evidence validation for apply.
        """
        if not isinstance(candidate.rule_id, RuleID):
            raise PolicyViolation(PolicyDecision(
                allowed=False,
                status=PolicyStatus.UNKNOWN_RULE,
                reason=f"Unknown transformation rule: {candidate.rule_id!r}",
            ))

        source = source_code if source_code is not None else candidate.source_code
        if not isinstance(source, str) or not source:
            raise PolicyViolation(PolicyDecision(
                allowed=False,
                status=PolicyStatus.INSUFFICIENT_EVIDENCE,
                reason=(
                    "A candidate cannot be transformed without its exact original "
                    "source and source-derived evidence"
                ),
                rule_id=candidate.rule_id,
            ))

        fresh = self._find_fresh_candidate(source, candidate)
        if fresh is None:
            raise PolicyViolation(PolicyDecision(
                allowed=False,
                status=PolicyStatus.INSUFFICIENT_EVIDENCE,
                reason="Candidate does not belong to the supplied original source",
                rule_id=candidate.rule_id,
            ))

        plan = self._prepare_candidate(fresh, source)
        if plan.evidence is None or plan.edit is None:
            raise PolicyViolation(PolicyDecision(
                allowed=False,
                status=plan.proposal.policy_status,
                reason=(
                    plan.proposal.policy_reason
                    or plan.proposal.verification_notes
                    or "Candidate did not pass policy, safety, or verification"
                ),
                rule_id=plan.proposal.rule_id,
            ))

        try:
            transformed_source = _apply_source_edits(source, [plan.edit])
            ast.parse(transformed_source)
            # Compilation validates syntax and bytecode without executing the
            # analyzed program.  This catches constructs the parser accepts but
            # the compiler rejects, such as an asynchronous comprehension
            # outside an async function.
            compile(transformed_source, "<coshift>", "exec")
            final_evidence = self.verifier.finalize_evidence(
                plan.evidence, fresh, source, transformed_source, edit=plan.edit
            )
            plan.proposal.evidence = final_evidence
            decision = self.policy.evaluate_application(
                plan.proposal,
                evidence=final_evidence,
                original_source=source,
                transformed_source=transformed_source,
            )
        except Exception as exc:  # noqa: BLE001 - fail closed on all failures
            raise PolicyViolation(PolicyDecision(
                allowed=False,
                status=PolicyStatus.INSUFFICIENT_EVIDENCE,
                reason=f"Final source/evidence validation failed closed: {exc}",
                rule_id=plan.proposal.rule_id,
            )) from exc

        if not decision.allowed:
            plan.proposal.evidence = None
            raise PolicyViolation(decision)

        return plan.proposal.transformed_code

    def transform_source(
        self, source_code: str, file_path: str = "<string>"
    ) -> AnalysisResult:
        """Transform source by applying only fully evidenced candidates.

        The original source is never modified in place.  If any edit, overlap,
        final parse, evidence-finalization, or application-policy check fails,
        the returned transformed source is the untouched original.
        """
        self.analyzer = CodeAnalyzer(source_code)
        candidates = self.analyzer.find_candidates()

        plans = [self._prepare_candidate(candidate, source_code) for candidate in candidates]
        proposals = [plan.proposal for plan in plans]

        accepted = [
            plan
            for plan in plans
            if plan.evidence is not None
            and plan.edit is not None
            and plan.proposal.policy_status is PolicyStatus.ALLOWED
            and not plan.proposal.hazards
        ]

        # Reject every member of an overlapping/nested edit group.  Choosing an
        # arbitrary inner or outer rewrite would silently change which source
        # range wins; refusing the group is the conservative behavior.
        overlapping: set[int] = set()
        for index, plan in enumerate(accepted):
            for other in accepted[index + 1:]:
                if (
                    plan.edit is not None
                    and other.edit is not None
                    and plan.edit.overlaps(other.edit)
                ):
                    overlapping.add(id(plan))
                    overlapping.add(id(other))
        if overlapping:
            for plan in accepted:
                if id(plan) in overlapping:
                    plan.evidence = None
                    plan.proposal.evidence = None
                    plan.proposal.verified = False
                    plan.proposal.verification_notes = (
                        "Overlapping or nested source edits were detected; "
                        "the ambiguous transformations were rejected"
                    )
                    plan.proposal.transformed_code = plan.candidate.original_code
            accepted = [plan for plan in accepted if id(plan) not in overlapping]

        transformed_source = source_code
        if accepted:
            edits = [plan.edit for plan in accepted if plan.edit is not None]
            try:
                candidate_source = _apply_source_edits(source_code, edits)
                ast.parse(candidate_source)
                # Compilation validates syntax and bytecode without executing
                # the analyzed program.  This catches constructs the parser
                # accepts but the compiler rejects.
                compile(candidate_source, "<coshift>", "exec")
            except Exception as exc:  # noqa: BLE001 - rollback all changes
                note = (
                    f"Source edit or final syntax validation failed closed: {exc}"
                )
                self._rollback_proposals(
                    plans,
                    status=PolicyStatus.INSUFFICIENT_EVIDENCE,
                    reason=note,
                    notes=note,
                )
                transformed_source = source_code
            else:
                try:
                    entries: list[
                        tuple[VerificationEvidence, CandidatePattern, _SourceEdit]
                    ] = []
                    for plan in accepted:
                        assert plan.evidence is not None
                        assert plan.edit is not None
                        entries.append((plan.evidence, plan.candidate, plan.edit))
                    finalized_evidence = self.verifier.finalize_evidence_set(
                        entries,
                        source_code,
                        candidate_source,
                    )
                    finalized: list[tuple[_CandidatePlan, VerificationEvidence]] = []
                    for plan, final_evidence in zip(
                        accepted, finalized_evidence, strict=True
                    ):
                        # Application validation requires the proposal to hold
                        # the exact sealed evidence being validated.
                        plan.proposal.evidence = final_evidence
                        decision = self.policy.evaluate_application(
                            plan.proposal,
                            evidence=final_evidence,
                            original_source=source_code,
                            transformed_source=candidate_source,
                        )
                        if not decision.allowed:
                            raise PolicyViolation(decision)
                        finalized.append((plan, final_evidence))
                except Exception as exc:  # noqa: BLE001 - rollback all changes
                    if isinstance(exc, PolicyViolation):
                        status = exc.decision.status
                        reason = exc.decision.reason
                    else:
                        status = PolicyStatus.INSUFFICIENT_EVIDENCE
                        reason = (
                            "Final evidence/application policy validation "
                            f"failed closed: {exc}"
                        )
                    notes = (
                        "Final evidence/application policy validation "
                        f"failed closed: {exc}"
                    )
                    self._rollback_proposals(
                        plans,
                        status=status,
                        reason=reason,
                        notes=notes,
                    )
                    transformed_source = source_code
                else:
                    for plan, final_evidence in finalized:
                        plan.proposal.evidence = final_evidence
                        plan.proposal.verified = True
                        plan.proposal.policy_status = PolicyStatus.ALLOWED
                        plan.proposal.policy_reason = ""
                        plan.proposal.verification_notes = final_evidence.notes
                    transformed_source = candidate_source

        return AnalysisResult(
            file_path=file_path,
            original_source=source_code,
            transformed_source=transformed_source,
            proposals=proposals,
        )

    def _rollback_proposals(
        self,
        plans: list[_CandidatePlan],
        *,
        status: PolicyStatus,
        reason: str,
        notes: str,
    ) -> None:
        """Reset proposals that had reached a successful candidate state."""
        for plan in plans:
            if plan.proposal.evidence is None and not plan.proposal.verified:
                continue
            plan.proposal.evidence = None
            plan.proposal.verified = False
            plan.proposal.transformed_code = plan.candidate.original_code
            plan.proposal.policy_status = status
            plan.proposal.policy_reason = reason
            plan.proposal.verification_notes = notes

    # ------------------------------------------------------------------
    # Internal candidate preparation
    # ------------------------------------------------------------------
    def _find_fresh_candidate(
        self, source_code: str, claim: CandidatePattern
    ) -> CandidatePattern | None:
        if claim.source_code and claim.source_code != source_code:
            return None
        if claim.source_digest and claim.source_digest != _digest_source(source_code):
            return None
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

    def _prepare_candidate(
        self, candidate: CandidatePattern, source_code: str
    ) -> _CandidatePlan:
        hazards = self.safety_analyzer.check_candidate(candidate)
        rule_decision = self.policy.evaluate_rule(candidate.rule_id)
        policy_status = (
            PolicyStatus.ALLOWED if rule_decision.allowed else rule_decision.status
        )
        policy_reason = "" if rule_decision.allowed else rule_decision.reason

        proposal = OptimizationProposal(
            rule_id=candidate.rule_id,
            description=f"Optimize {candidate.rule_id.value}",
            lineno=candidate.lineno,
            original_code=candidate.original_code,
            transformed_code=candidate.original_code,
            is_safe=not hazards,
            hazards=list(hazards),
            verified=False,
            target_variable=candidate.target_variable,
            metadata=candidate.metadata,
            policy_status=policy_status,
            policy_reason=policy_reason,
        )

        if hazards:
            proposal.verification_notes = "Blocked by SafetyAnalyzer"
            return _CandidatePlan(candidate, proposal)

        if not rule_decision.allowed:
            proposal.verification_notes = policy_reason
            return _CandidatePlan(candidate, proposal)

        try:
            transformed_code = self._render_candidate(candidate)
        except Exception as exc:  # noqa: BLE001 - rendering failure fails closed
            proposal.is_safe = False
            proposal.verification_notes = f"Transformation rendering failed closed: {exc}"
            return _CandidatePlan(candidate, proposal)

        proposal.transformed_code = transformed_code
        verification: VerificationResult = self.verifier.verify_candidate(
            candidate, source_code, transformed_code
        )
        proposal.verified = verification.verified
        proposal.verification_notes = verification.notes
        if not verification.verified or verification.evidence is None:
            proposal.transformed_code = candidate.original_code
            proposal.evidence = None
            return _CandidatePlan(candidate, proposal)

        try:
            edit = self._edit_for_candidate(candidate, transformed_code, source_code)
        except Exception as exc:  # noqa: BLE001 - edit construction fails closed
            proposal.verified = False
            proposal.verification_notes = f"Source edit construction failed closed: {exc}"
            proposal.transformed_code = candidate.original_code
            return _CandidatePlan(candidate, proposal)

        if edit is None:
            proposal.verified = False
            proposal.verification_notes = (
                "No unambiguous source edit could be constructed; transformation rejected"
            )
            proposal.transformed_code = candidate.original_code
            return _CandidatePlan(candidate, proposal)

        if _has_comment_in_range(source_code, edit.start, edit.end):
            proposal.verified = False
            proposal.evidence = None
            proposal.verification_notes = (
                "Candidate range contains a comment; conservative source preservation "
                "rejects the transformation"
            )
            proposal.transformed_code = candidate.original_code
            return _CandidatePlan(candidate, proposal)

        return _CandidatePlan(candidate, proposal, verification.evidence, edit)

    def _render_candidate(self, candidate: CandidatePattern) -> str:
        """Render a candidate without policy or safety checks.

        This is a private pure renderer.  It is not a public application
        boundary and must not be used as one.
        """
        if candidate.rule_id is RuleID.LOOP_TO_COMP:
            return self._render_loop_to_comp(candidate)
        if candidate.rule_id is RuleID.DICT_GET:
            return self._render_dict_get(candidate)
        if candidate.rule_id is RuleID.LIST_TO_SET_IN:
            return self._render_list_to_set_in(candidate)
        if candidate.rule_id is RuleID.SET_COMP:
            return self._render_set_comp(candidate)
        if candidate.rule_id is RuleID.DICT_COMP:
            return self._render_dict_comp(candidate)
        if candidate.rule_id is RuleID.ANY_ALL_LOOP:
            return self._render_any_all_loop(candidate)
        if candidate.rule_id is RuleID.IDENTITY_COMPARE:
            return self._render_identity_compare(candidate)
        raise ValueError(f"No transformer implementation for rule: {candidate.rule_id!r}")

    def _render_loop_to_comp(self, candidate: CandidatePattern) -> str:
        metadata = candidate.metadata
        target_var = candidate.target_variable
        loop_var = metadata["loop_var"]
        iterable_node = metadata["iterable_node"]
        elt_node = metadata["elt_node"]
        cond_node = metadata.get("cond_node")
        is_async = metadata.get("is_async", False)
        if not (
            isinstance(target_var, str)
            and isinstance(loop_var, str)
            and isinstance(iterable_node, ast.expr)
            and isinstance(elt_node, ast.expr)
            and (cond_node is None or isinstance(cond_node, ast.expr))
        ):
            raise ValueError("Invalid LOOP_TO_COMP metadata")

        generator = ast.comprehension(
            target=ast.Name(id=loop_var, ctx=ast.Store()),
            iter=iterable_node,
            ifs=[cond_node] if cond_node is not None else [],
            is_async=1 if is_async else 0,
        )
        assign = ast.Assign(
            targets=[ast.Name(id=target_var, ctx=ast.Store())],
            value=ast.ListComp(elt=elt_node, generators=[generator]),
        )
        ast.fix_missing_locations(assign)
        return ast.unparse(assign)

    def _render_dict_get(self, candidate: CandidatePattern) -> str:
        metadata = candidate.metadata
        target_name = metadata["target_name"]
        dict_node = metadata["dict_node"]
        key_node = metadata["key_node"]
        default_node = metadata["default_node"]
        if not (
            isinstance(target_name, str)
            and isinstance(dict_node, ast.expr)
            and isinstance(key_node, ast.expr)
            and isinstance(default_node, ast.expr)
        ):
            raise ValueError("Invalid DICT_GET metadata")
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

    def _render_list_to_set_in(self, candidate: CandidatePattern) -> str:
        metadata = candidate.metadata
        compare_node = metadata["compare_node"]
        left_node = metadata["left_node"]
        op_node = metadata["op_node"]
        list_node = metadata["list_node"]
        if not (
            isinstance(compare_node, ast.Compare)
            and isinstance(left_node, ast.expr)
            and isinstance(op_node, (ast.In, ast.NotIn))
            and isinstance(list_node, ast.List)
        ):
            raise ValueError("Invalid LIST_TO_SET_IN metadata")

        seen: set[str] = set()
        unique_elts: list[ast.expr] = []
        for elt in list_node.elts:
            elt_repr = ast.dump(elt)
            if elt_repr not in seen:
                seen.add(elt_repr)
                unique_elts.append(elt)

        set_node = ast.Set(elts=unique_elts)
        new_compare = ast.Compare(
            left=left_node,
            ops=[op_node],
            comparators=[set_node],
        )
        ast.fix_missing_locations(new_compare)
        return ast.unparse(new_compare)

    def _render_set_comp(self, candidate: CandidatePattern) -> str:
        metadata = candidate.metadata
        target_var = candidate.target_variable
        loop_var = metadata["loop_var"]
        iterable_node = metadata["iterable_node"]
        elt_node = metadata["elt_node"]
        cond_node = metadata.get("cond_node")
        is_async = metadata.get("is_async", False)
        if not (
            isinstance(target_var, str)
            and isinstance(loop_var, str)
            and isinstance(iterable_node, ast.expr)
            and isinstance(elt_node, ast.expr)
            and (cond_node is None or isinstance(cond_node, ast.expr))
        ):
            raise ValueError("Invalid SET_COMP metadata")
        generator = ast.comprehension(
            target=ast.Name(id=loop_var, ctx=ast.Store()),
            iter=iterable_node,
            ifs=[cond_node] if cond_node is not None else [],
            is_async=1 if is_async else 0,
        )
        assign = ast.Assign(
            targets=[ast.Name(id=target_var, ctx=ast.Store())],
            value=ast.SetComp(elt=elt_node, generators=[generator]),
        )
        ast.fix_missing_locations(assign)
        return ast.unparse(assign)

    def _render_dict_comp(self, candidate: CandidatePattern) -> str:
        metadata = candidate.metadata
        target_var = candidate.target_variable
        key_var = metadata["key_var"]
        val_var = metadata["val_var"]
        iterable_node = metadata["iterable_node"]
        value_node = metadata.get("value_node")
        is_async = metadata.get("is_async", False)
        if not (
            isinstance(target_var, str)
            and isinstance(key_var, str)
            and isinstance(val_var, str)
            and isinstance(iterable_node, ast.expr)
            and isinstance(value_node, ast.expr)
        ):
            raise ValueError("Invalid DICT_COMP metadata")
        generator = ast.comprehension(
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
        assign = ast.Assign(
            targets=[ast.Name(id=target_var, ctx=ast.Store())],
            value=ast.DictComp(
                key=ast.Name(id=key_var, ctx=ast.Load()),
                value=value_node,
                generators=[generator],
            ),
        )
        ast.fix_missing_locations(assign)
        return ast.unparse(assign)

    def _render_any_all_loop(self, candidate: CandidatePattern) -> str:
        metadata = candidate.metadata
        target_var = candidate.target_variable
        loop_var = metadata["loop_var"]
        iterable_node = metadata["iterable_node"]
        cond_node = metadata["cond_node"]
        init_val = metadata.get("init_val")
        if not (
            isinstance(target_var, str)
            and isinstance(loop_var, str)
            and isinstance(iterable_node, ast.expr)
            and isinstance(cond_node, ast.expr)
            and (init_val is True or init_val is False)
        ):
            raise ValueError("Invalid ANY_ALL_LOOP metadata")
        is_any = bool(metadata.get("is_any"))
        func_name = "any" if is_any else "all"
        if is_any:
            # any() short-circuits on the first truthy condition, exactly like
            # the original loop's `if cond: target = True; break`.
            element: ast.expr = ast.Constant(value=True)
            filters: list[ast.expr] = [cond_node]
        else:
            # all() must short-circuit on the first *failing* condition.  The
            # original loop breaks when `cond` is true, so the generator
            # element is `not cond`.  A filtered all(True for ...) would always
            # be true and would evaluate the condition for every item.
            element = ast.UnaryOp(op=ast.Not(), operand=cond_node)
            filters = []
        generator = ast.comprehension(
            target=ast.Name(id=loop_var, ctx=ast.Store()),
            iter=iterable_node,
            ifs=filters,
            is_async=0,
        )
        call = ast.Call(
            func=ast.Name(id=func_name, ctx=ast.Load()),
            args=[ast.GeneratorExp(elt=element, generators=[generator])],
            keywords=[],
        )
        # Keep the accumulator initialization as a separate statement so that
        # an exception during iteration leaves the same binding and value as
        # the original loop.  Combining both into one assignment would leave
        # the previous binding untouched when the iterable raises.
        init_assign = ast.Assign(
            targets=[ast.Name(id=target_var, ctx=ast.Store())],
            value=ast.Constant(value=init_val),
        )
        result_assign = ast.Assign(
            targets=[ast.Name(id=target_var, ctx=ast.Store())],
            value=call,
        )
        module = ast.Module(body=[init_assign, result_assign], type_ignores=[])
        ast.fix_missing_locations(module)
        return ast.unparse(module)

    def _render_identity_compare(self, candidate: CandidatePattern) -> str:
        metadata = candidate.metadata
        left_node = metadata["left_node"]
        op_node = metadata["op_node"]
        comparator_node = metadata["comparator_node"]
        if not (
            isinstance(left_node, ast.expr)
            and isinstance(op_node, (ast.Eq, ast.NotEq))
            and isinstance(comparator_node, ast.Constant)
        ):
            raise ValueError("Invalid IDENTITY_COMPARE metadata")
        new_op: ast.cmpop = ast.Is() if isinstance(op_node, ast.Eq) else ast.IsNot()
        new_compare = ast.Compare(
            left=left_node,
            ops=[new_op],
            comparators=[comparator_node],
        )
        ast.fix_missing_locations(new_compare)
        return ast.unparse(new_compare)

    def _edit_for_candidate(
        self,
        candidate: CandidatePattern,
        transformed_code: str,
        source_code: str,
    ) -> _SourceEdit | None:
        """Build an exact source edit for a verified candidate."""
        newline = _detect_newline(source_code)

        if candidate.rule_id is RuleID.LIST_TO_SET_IN:
            list_node = candidate.metadata.get("list_node")
            if not isinstance(list_node, ast.List):
                return None
            seen: set[str] = set()
            unique_elts: list[ast.expr] = []
            for elt in list_node.elts:
                key = ast.dump(elt)
                if key not in seen:
                    seen.add(key)
                    unique_elts.append(elt)
            set_node = ast.Set(elts=unique_elts)
            ast.fix_missing_locations(set_node)
            replacement = ast.unparse(set_node)
            start, end = _node_offsets(source_code, list_node)
            return _SourceEdit(
                start=start,
                end=end,
                replacement=replacement,
                rule_id=candidate.rule_id,
                lineno=candidate.lineno,
                end_lineno=candidate.end_lineno,
            )

        if candidate.rule_id is RuleID.IDENTITY_COMPARE:
            compare_node = candidate.metadata.get("compare_node")
            if not isinstance(compare_node, ast.Compare):
                return None
            start, end = _node_offsets(source_code, compare_node)
            return _SourceEdit(
                start=start,
                end=end,
                replacement=transformed_code,
                rule_id=candidate.rule_id,
                lineno=candidate.lineno,
                end_lineno=candidate.end_lineno,
            )

        # Whole-statement rules replace the original statement lines but keep
        # the line-ending sequence after the candidate untouched.
        starts = _line_starts(source_code)
        if candidate.lineno < 1 or candidate.end_lineno > len(starts):
            return None
        start = starts[candidate.lineno - 1]
        end = _line_content_end(source_code, starts[candidate.end_lineno - 1])
        first_line_end = _line_content_end(source_code, start)
        first_line = source_code[start:first_line_end]
        indent = first_line[:len(first_line) - len(first_line.lstrip())]
        rendered_lines = transformed_code.splitlines() or [transformed_code]
        replacement = newline.join(indent + line for line in rendered_lines)
        replacement = _normalize_newlines(replacement, newline)
        return _SourceEdit(
            start=start,
            end=end,
            replacement=replacement,
            rule_id=candidate.rule_id,
            lineno=candidate.lineno,
            end_lineno=candidate.end_lineno,
        )

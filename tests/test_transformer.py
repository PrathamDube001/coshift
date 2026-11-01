"""Tests for the conservative transformer boundary and source editing.

All production rules are quarantined.  Public transformation APIs must remain
blocked; private pure renderers and the exact source-edit utility are tested
directly so implementation regressions are still visible.
"""

from __future__ import annotations

import ast

import pytest

from kimiko.analyzer import CodeAnalyzer
from kimiko.models import PolicyStatus, RuleID
from kimiko.policy import PolicyViolation
from kimiko.transformer import (
    OverlappingSourceEditsError,
    _apply_source_edits,
    _has_comment_in_range,
    _SourceEdit,
)
from tests.helpers import candidate_for, make_test_transformer

PRIVATE_RENDER_CASES = [
    (
        RuleID.LOOP_TO_COMP,
        "result = []\nfor x in items:\n    result.append(x * 2)",
        "result = [x * 2 for x in items]",
    ),
    (
        RuleID.LOOP_TO_COMP,
        "result = []\nfor x in items:\n    if x > 0:\n        result.append(x * 2)",
        "result = [x * 2 for x in items if x > 0]",
    ),
    (
        RuleID.DICT_GET,
        "if key in d:\n    val = d[key]\nelse:\n    val = 0",
        "val = d.get(key, 0)",
    ),
    (
        RuleID.LIST_TO_SET_IN,
        "if x in [1, 2, 3]:\n    pass",
        "x in {1, 2, 3}",
    ),
    (
        RuleID.LIST_TO_SET_IN,
        "if x not in [1, 2, 3]:\n    pass",
        "x not in {1, 2, 3}",
    ),
    (
        RuleID.LIST_TO_SET_IN,
        "if x in [1, 2, 2, 3]:\n    pass",
        "x in {1, 2, 3}",
    ),
    (
        RuleID.SET_COMP,
        "s = set()\nfor x in items:\n    s.add(x)",
        "s = {x for x in items}",
    ),
    (
        RuleID.DICT_COMP,
        "d = {}\nfor k, v in items:\n    d[k] = v",
        "d = {k: v for k, v in items}",
    ),
    (
        RuleID.DICT_COMP,
        "d = {}\nfor k, v in items:\n    d[k] = v * 2",
        "d = {k: v * 2 for k, v in items}",
    ),
    (
        RuleID.ANY_ALL_LOOP,
        "found = False\nfor x in items:\n    if x > 0:\n        found = True\n        break",
        "found = any((True for x in items if x > 0))",
    ),
    (
        RuleID.IDENTITY_COMPARE,
        "if x == None:\n    pass",
        "x is None",
    ),
]


class TestPublicTransformationBoundary:
    """No public transformation may bypass quarantine or evidence."""

    @pytest.mark.parametrize(
        "rule_id, source",
        [
            (RuleID.LOOP_TO_COMP, "result = []\nfor x in items:\n    result.append(x * 2)"),
            (RuleID.DICT_GET, "if key in d:\n    val = d[key]\nelse:\n    val = 0"),
            (RuleID.LIST_TO_SET_IN, "if x in [1, 2, 3]:\n    pass"),
            (RuleID.SET_COMP, "s = set()\nfor x in items:\n    s.add(x)"),
            (RuleID.DICT_COMP, "d = {}\nfor k, v in items:\n    d[k] = v"),
        ],
    )
    def test_transform_candidate_is_blocked_for_every_rule(self, rule_id, source):
        candidate = candidate_for(source, rule_id)
        transformer = make_test_transformer()
        with pytest.raises(PolicyViolation) as exc_info:
            transformer.transform_candidate(candidate)
        assert exc_info.value.decision.allowed is False
        assert exc_info.value.decision.status is PolicyStatus.RULE_QUARANTINED

    def test_transform_candidate_requires_exact_source(self):
        candidate = candidate_for(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        candidate.source_code = ""
        with pytest.raises(PolicyViolation) as exc_info:
            make_test_transformer().transform_candidate(candidate)
        assert exc_info.value.decision.status is PolicyStatus.INSUFFICIENT_EVIDENCE

    def test_transform_source_is_unchanged_and_blocked(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)\n"
        result = make_test_transformer().transform_source(source, "sample.py")
        assert result.original_source == source
        assert result.transformed_source == source
        assert result.safe_proposals == []
        assert len(result.proposals) == 1
        proposal = result.proposals[0]
        assert proposal.policy_status is PolicyStatus.RULE_QUARANTINED
        assert proposal.verified is False
        assert proposal.evidence is None

    def test_transform_source_preserves_comments_and_final_newline(self):
        source = "# heading\nresult = []\nfor x in items:\n    result.append(x * 2)\n"
        result = make_test_transformer().transform_source(source)
        assert result.transformed_source == source
        assert result.transformed_source.endswith("\n")


class TestPrivateRenderers:
    """Pure renderers remain tested without creating an application bypass."""

    @pytest.mark.parametrize("rule_id, source, expected", PRIVATE_RENDER_CASES)
    def test_render_candidate(self, rule_id, source, expected):
        candidate = candidate_for(source, rule_id)
        rendered = make_test_transformer()._render_candidate(candidate)
        assert expected in rendered

    def test_render_unknown_rule_fails_closed(self):
        candidate = candidate_for(
            "result = []\nfor x in items:\n    result.append(x * 2)",
            RuleID.LOOP_TO_COMP,
        )
        candidate.rule_id = "unknown"  # type: ignore[assignment]
        with pytest.raises(ValueError, match="No transformer implementation"):
            make_test_transformer()._render_candidate(candidate)


class TestSourceEdits:
    """Exact source edit behavior for M0.3 findings."""

    def test_multiline_list_replacement_uses_ast_offsets(self):
        source = "if x in [\n    1,\n    2,\n    3,\n]:\n    pass\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        transformer = make_test_transformer()
        transformed = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, transformed, source)
        assert edit is not None
        result = _apply_source_edits(source, [edit])
        assert "if x in {1, 2, 3}:" in result
        assert result.endswith("\n")
        ast.parse(result)

    def test_braces_inside_strings_are_not_special(self):
        source = "if x in ['a}b', '{c', 'd']:\n    pass\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        transformer = make_test_transformer()
        rendered = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, rendered, source)
        assert edit is not None
        result = _apply_source_edits(source, [edit])
        assert "{'a}b', '{c', 'd'}" in result
        ast.parse(result)

    def test_same_line_non_overlapping_edits(self):
        source = "if x in [1, 2, 3] and y in [4, 5, 6]:\n    pass\n"
        candidates = [
            candidate
            for candidate in CodeAnalyzer(source).find_candidates()
            if candidate.rule_id is RuleID.LIST_TO_SET_IN
        ]
        assert len(candidates) == 2
        transformer = make_test_transformer()
        edits = []
        for candidate in candidates:
            rendered = transformer._render_candidate(candidate)
            edit = transformer._edit_for_candidate(candidate, rendered, source)
            assert edit is not None
            edits.append(edit)
        result = _apply_source_edits(source, edits)
        assert "x in {1, 2, 3}" in result
        assert "y in {4, 5, 6}" in result
        ast.parse(result)

    def test_overlapping_edits_are_rejected(self):
        source = "abcdef\n"
        edits = [
            _SourceEdit(0, 4, "x", RuleID.LIST_TO_SET_IN, 1, 1),
            _SourceEdit(2, 6, "y", RuleID.LIST_TO_SET_IN, 1, 1),
        ]
        with pytest.raises(OverlappingSourceEditsError, match="overlap"):
            _apply_source_edits(source, edits)

    def test_duplicate_identical_edits_are_rejected(self):
        source = "abcdef\n"
        edits = [
            _SourceEdit(1, 3, "x", RuleID.LIST_TO_SET_IN, 1, 1),
            _SourceEdit(1, 3, "y", RuleID.LIST_TO_SET_IN, 1, 1),
        ]
        with pytest.raises(OverlappingSourceEditsError):
            _apply_source_edits(source, edits)

    def test_edit_outside_source_is_rejected(self):
        with pytest.raises(OverlappingSourceEditsError, match="outside"):
            _apply_source_edits(
                "abc",
                [_SourceEdit(2, 10, "x", RuleID.LIST_TO_SET_IN, 1, 1)],
            )

    def test_comment_inside_edit_range_is_detected(self):
        source = "if x in [1, # comment\n    2, 3]:\n    pass\n"
        candidates = CodeAnalyzer(source).find_candidates()
        candidate = candidates[0]
        transformer = make_test_transformer()
        rendered = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, rendered, source)
        assert edit is not None
        assert _has_comment_in_range(source, edit.start, edit.end) is True

    def test_comment_outside_edit_range_is_allowed(self):
        source = "if x in [1, 2, 3]:  # preserve me\n    pass\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        transformer = make_test_transformer()
        rendered = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, rendered, source)
        assert edit is not None
        # The expression edit does not cover the trailing comment.
        assert _has_comment_in_range(source, edit.start, edit.end) is False
        result = _apply_source_edits(source, [edit])
        assert "# preserve me" in result

    def test_whole_statement_comment_rejection_is_conservative(self):
        source = "result = []  # keep\nfor x in items:\n    result.append(x)\n"
        candidate = candidate_for(source, RuleID.LOOP_TO_COMP)
        transformer = make_test_transformer()
        rendered = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, rendered, source)
        assert edit is not None
        assert _has_comment_in_range(source, edit.start, edit.end) is True

    def test_crlf_and_final_newline_are_preserved(self):
        source = "if x in [1, 2, 3]:\r\n    pass\r\n"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        transformer = make_test_transformer()
        rendered = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, rendered, source)
        assert edit is not None
        result = _apply_source_edits(source, [edit])
        assert "\r\n" in result
        assert result.endswith("\r\n")
        ast.parse(result)

    def test_source_without_final_newline_is_not_given_one(self):
        source = "if x in [1, 2, 3]:\n    pass"
        candidate = candidate_for(source, RuleID.LIST_TO_SET_IN)
        transformer = make_test_transformer()
        rendered = transformer._render_candidate(candidate)
        edit = transformer._edit_for_candidate(candidate, rendered, source)
        assert edit is not None
        result = _apply_source_edits(source, [edit])
        assert result.endswith("pass")
        assert not result.endswith("\n")


class TestBlockedProposalFields:
    """Blocked proposals remain explicit and never look safe-and-verified."""

    def test_blocked_loop_proposal_fields(self):
        source = "result = []\nfor x in items:\n    result.append(x)\nprint(x)"
        result = make_test_transformer().transform_source(source)
        proposal = result.proposals[0]
        assert proposal.is_safe is False
        assert proposal.hazards
        assert proposal.transformed_code == proposal.original_code
        assert proposal.verified is False
        assert proposal.evidence is None

    def test_handle_missing_during_safety_is_blocked(self):
        source = "result = []\nfor x in items:\n    result.append(danger(x))"
        result = make_test_transformer().transform_source(source)
        proposal = result.proposals[0]
        assert proposal.is_safe is False
        assert any(
            hazard.hazard_type == "EXCEPTION_VISIBILITY"
            for hazard in proposal.hazards
        )
        assert result.transformed_source == source


class TestAnalysisResultProperties:
    def test_no_safe_proposals_under_quarantine(self):
        source = (
            "# Safe-looking\nresult = []\nfor x in items:\n"
            "    result.append(x)\n"
        )
        result = make_test_transformer().transform_source(source)
        assert result.safe_proposals == []
        assert len(result.blocked_proposals) == 1

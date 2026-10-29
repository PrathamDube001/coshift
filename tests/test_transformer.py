"""Tests for kimiko.transformer module."""

import ast
import time
import pytest
from kimiko.transformer import CodeTransformer
from kimiko.analyzer import CodeAnalyzer
from kimiko.safety import SafetyAnalyzer
from kimiko.models import RuleID, CandidatePattern, OptimizationProposal, SafetyHazard


class TestTransformCandidate:
    """Tests for transform_candidate() method."""

    def test_loop_to_comp_simple(self):
        """Test simple loop to comprehension transformation."""
        source = """result = []
for x in items:
    result.append(x * 2)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        transformer = CodeTransformer()
        transformed = transformer.transform_candidate(candidates[0])
        assert "result = [x * 2 for x in items]" in transformed

    def test_loop_to_comp_with_if_filter(self):
        """Test loop with if filter to comprehension with if."""
        source = """result = []
for x in items:
    if x > 0:
        result.append(x * 2)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        transformer = CodeTransformer()
        transformed = transformer.transform_candidate(candidates[0])
        assert "result = [x * 2 for x in items if x > 0]" in transformed

    def test_dict_get_simple(self):
        """Test dict.get() transformation."""
        source = """if key in d:
    val = d[key]
else:
    val = 0"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        transformer = CodeTransformer()
        transformed = transformer.transform_candidate(candidates[0])
        assert "val = d.get(key, 0)" in transformed

    def test_list_to_set_in_simple(self):
        """Test list to set in transformation."""
        source = """if 2 in [1, 2, 3]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        transformer = CodeTransformer()
        transformed = transformer.transform_candidate(candidates[0])
        assert "2 in {1, 2, 3}" in transformed

    def test_list_to_set_in_not_in(self):
        """Test not in list to not in set transformation."""
        source = """if 2 not in [1, 2, 3]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        transformer = CodeTransformer()
        transformed = transformer.transform_candidate(candidates[0])
        assert "2 not in {1, 2, 3}" in transformed

    def test_list_to_set_in_deduplicates(self):
        """Test that duplicate elements are deduplicated in set."""
        source = """if 2 in [1, 2, 2, 3]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        transformer = CodeTransformer()
        transformed = transformer.transform_candidate(candidates[0])
        # Should deduplicate 2
        assert "2 in {1, 2, 3}" in transformed


class TestTransformSourceSafe:
    """Tests for transform_source() with safe code."""

    def test_safe_loop_transform(self):
        """Test safe loop produces transformed code."""
        source = """result = []
for x in items:
    result.append(x * 2)"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert len(result.proposals) == 1
        assert result.proposals[0].is_safe is True
        assert "result = [x * 2 for x in items]" in result.transformed_source
        assert "for x in items:" not in result.transformed_source

    def test_safe_loop_with_if_filter(self):
        """Test safe loop with if filter."""
        source = """result = []
for x in items:
    if x > 0:
        result.append(x * 2)"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert result.proposals[0].is_safe is True
        assert "result = [x * 2 for x in items if x > 0]" in result.transformed_source

    def test_safe_dict_get(self):
        """Test safe dict.get transformation."""
        source = """d = {'a': 1}
key = 'a'
if key in d:
    val = d[key]
else:
    val = 0"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert result.proposals[0].is_safe is True
        assert "val = d.get(key, 0)" in result.transformed_source
        assert "if key in d:" not in result.transformed_source

    def test_safe_list_to_set_in(self):
        """Test safe list to set transformation."""
        source = """if 2 in [1, 2, 3]:
    pass"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert result.proposals[0].is_safe is True
        assert "2 in {1, 2, 3}" in result.transformed_source

    def test_multiple_safe_candidates(self):
        """Test multiple safe candidates in same file."""
        source = """# First loop
result = []
for x in items:
    result.append(x * 2)

# Second loop
result2 = []
for y in items:
    result2.append(y + 1)

# Dict get
d = {'a': 1}
key = 'a'
if key in d:
    val = d[key]
else:
    val = 0

# List to set
if 3 in [1, 2, 3]:
    pass"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert len(result.proposals) == 4
        assert all(p.is_safe for p in result.proposals)
        assert "result = [x * 2 for x in items]" in result.transformed_source
        assert "result2 = [y + 1 for y in items]" in result.transformed_source
        assert "val = d.get(key, 0)" in result.transformed_source
        assert "3 in {1, 2, 3}" in result.transformed_source

    def test_transformed_code_executes_same(self):
        """Test that transformed code produces same runtime behavior."""
        source = """items = [1, 2, 3, 4, 5]
result = []
for x in items:
    if x % 2 == 0:
        result.append(x * 2)"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        # Execute both original and transformed
        orig_locals = {}
        exec(source, {}, orig_locals)
        trans_locals = {}
        exec(result.transformed_source, {}, trans_locals)

        assert orig_locals["result"] == trans_locals["result"]
        assert orig_locals["result"] == [4, 8]  # 2*2, 4*2


class TestTransformSourceUnsafe:
    """Tests for transform_source() with unsafe code."""

    def test_unsafe_loop_scope_leak(self):
        """Test loop with scope leak is blocked."""
        source = """result = []
for x in items:
    result.append(x)
print(x)"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert len(result.proposals) == 1
        assert result.proposals[0].is_safe is False
        assert len(result.proposals[0].hazards) == 1
        assert result.proposals[0].hazards[0].hazard_type == "SCOPE_LEAK"
        assert result.transformed_source == source  # Unchanged

    def test_unsafe_loop_self_reference(self):
        """Test loop with self-reference is blocked."""
        source = """unique = []
for x in items:
    if x not in unique:
        unique.append(x)"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert result.proposals[0].is_safe is False
        assert any(h.hazard_type == "SELF_REFERENCE" for h in result.proposals[0].hazards)
        assert result.transformed_source == source

    def test_unsafe_loop_walrus(self):
        """Test loop with walrus operator is blocked."""
        source = """result = []
for x in items:
    result.append((y := x * 2))"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert result.proposals[0].is_safe is False
        assert any(h.hazard_type == "SIDE_EFFECT_HAZARD" for h in result.proposals[0].hazards)
        assert result.transformed_source == source

    def test_unsafe_dict_get_eager_eval(self):
        """Test dict.get with function call default is blocked."""
        source = """if key in d:
    val = d[key]
else:
    val = expensive_func()"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert result.proposals[0].is_safe is False
        assert any(h.hazard_type == "EAGER_EVALUATION_HAZARD" for h in result.proposals[0].hazards)
        assert result.transformed_source == source

    def test_unsafe_dict_get_reevaluation(self):
        """Test dict.get with complex key expression is blocked."""
        source = """if key in d:
    val = d[key]
else:
    val = 0"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        # Manually make key complex
        candidates[0].metadata["key_node"] = ast.Call(
            func=ast.Name(id="get_key", ctx=ast.Load()), args=[], keywords=[]
        )
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert any(h.hazard_type == "EXPRESSION_REEVALUATION_HAZARD" for h in hazards)

    def test_unsafe_dict_get_custom_key_behavior(self):
        """A key with observable hash/equality behavior must be blocked."""
        source = """class Key:
    def __hash__(self):
        return 1

    def __eq__(self, other):
        return self is other

key = Key()
d = {'a': 1}
if key in d:
    val = d[key]
else:
    val = 0"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        assert result.proposals[0].is_safe is False
        assert any(
            h.hazard_type == "KEY_BEHAVIOR_UNPROVEN"
            for h in result.proposals[0].hazards
        )
        assert result.transformed_source == source

    def test_unsafe_list_to_set_unhashable(self):
        """Test list to set with unhashable elements is blocked."""
        source = """if x in [[1, 2], [3, 4], [5, 6]]:
    pass"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert result.proposals[0].is_safe is False
        assert any(h.hazard_type == "UNHASHABLE_ELEMENT" for h in result.proposals[0].hazards)
        assert result.transformed_source == source


class TestTransformSourceMixed:
    """Tests for transform_source() with mixed safe/unsafe code."""

    def test_mixed_safe_and_unsafe_loops(self):
        """Test file with both safe and unsafe loops."""
        source = """# Safe loop
result = []
for x in items:
    result.append(x * 2)

# Unsafe loop (scope leak)
result2 = []
for y in items:
    result2.append(y)
print(y)"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert len(result.proposals) == 2
        assert result.proposals[0].is_safe is True
        assert result.proposals[1].is_safe is False
        # Safe one transformed
        assert "result = [x * 2 for x in items]" in result.transformed_source
        # Unsafe one unchanged
        assert "for y in items:" in result.transformed_source
        assert "print(y)" in result.transformed_source

    def test_mixed_dict_get_safe_and_unsafe(self):
        """Test file with both safe and unsafe dict.get patterns."""
        source = """# Safe
d = {'a': 1}
key = 'a'
if key in d:
    val = d[key]
else:
    val = 0

# Unsafe (eager evaluation)
if key2 in d2:
    val2 = d2[key2]
else:
    val2 = expensive_func()"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert len(result.proposals) == 2
        assert result.proposals[0].is_safe is True
        assert result.proposals[1].is_safe is False
        assert "val = d.get(key, 0)" in result.transformed_source
        assert "expensive_func()" in result.transformed_source

    def test_mixed_list_to_set_safe_and_unsafe(self):
        """Test file with both safe and unsafe list to set patterns."""
        source = """# Safe
if 2 in [1, 2, 3]:
    pass

# Unsafe (unhashable)
if y in [[1], [2], [3]]:
    pass"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert len(result.proposals) == 2
        assert result.proposals[0].is_safe is True
        assert result.proposals[1].is_safe is False
        assert "2 in {1, 2, 3}" in result.transformed_source
        assert "[[1], [2], [3]]" in result.transformed_source

    def test_all_three_rules_mixed(self):
        """Test file with all three rules, some safe some unsafe."""
        source = """# Safe loop
result = []
for x in items:
    result.append(x * 2)

# Unsafe dict get
d = {'a': 1}
if key in d:
    val = d[key]
else:
    val = expensive()

# Safe list to set
if 3 in [1, 2, 3]:
    pass"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert len(result.proposals) == 3
        assert result.proposals[0].is_safe is True
        assert result.proposals[1].is_safe is False
        assert result.proposals[2].is_safe is True
        assert "result = [x * 2 for x in items]" in result.transformed_source
        assert "expensive()" in result.transformed_source
        assert "3 in {1, 2, 3}" in result.transformed_source


class TestTransformSourceEdgeCases:
    """Edge case tests for transform_source()."""

    def test_no_candidates(self):
        """Test source with no optimization candidates."""
        source = """def foo():
    x = 1
    return x"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert len(result.proposals) == 0
        assert result.transformed_source == source

    def test_empty_source(self):
        """Test empty source."""
        source = ""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert len(result.proposals) == 0
        assert result.transformed_source == ""

    def test_transform_candidates_rejects_invalid_source_without_candidates(self):
        """Invalid source is not a successful no-op when no candidates are supplied."""
        transformer = CodeTransformer()
        with pytest.raises(SyntaxError):
            transformer.transform_candidates("def broken(:\n", [])

    def test_transform_candidates_valid_source_without_candidates_is_noop(self):
        """Valid source with no candidates still returns an unchanged result."""
        source = "x = 1\n"
        transformer = CodeTransformer()
        result = transformer.transform_candidates(source, [])
        assert result.transformed_source == source
        assert result.proposals == []

    def test_nested_function_loops(self):
        """Test loops inside functions."""
        source = """def process():
    result = []
    for x in items:
        result.append(x * 2)
    return result"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert result.proposals[0].is_safe is True
        assert "result = [x * 2 for x in items]" in result.transformed_source
        assert "def process():" in result.transformed_source

    def test_loop_in_if_block(self):
        """Test loop inside if block."""
        source = """if condition:
    result = []
    for x in items:
        result.append(x * 2)"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        assert result.proposals[0].is_safe is True
        assert "result = [x * 2 for x in items]" in result.transformed_source

    def test_proposal_fields_populated(self):
        """Test that all proposal fields are properly populated."""
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        prop = result.proposals[0]
        assert prop.rule_id == RuleID.LOOP_TO_COMP
        assert prop.lineno == 1
        assert prop.original_code == "result = []\nfor x in items:\n    result.append(x * 2)"
        assert "result = [x * 2 for x in items]" in prop.transformed_code
        assert prop.is_safe is True
        assert prop.hazards == []
        assert prop.verified is True
        assert "Static checks passed" in prop.verification_notes
        assert "runtime equivalence was not evaluated" in prop.verification_notes

    def test_blocked_proposal_fields(self):
        """Test that blocked proposals have correct fields."""
        source = """result = []
for x in items:
    result.append(x)
print(x)"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        prop = result.proposals[0]
        assert prop.is_safe is False
        assert len(prop.hazards) > 0
        assert prop.transformed_code == prop.original_code
        assert prop.verified is False
        assert "Blocked by SafetyAnalyzer" in prop.verification_notes


class TestTransformSourceAnalysisResult:
    """Tests for AnalysisResult properties."""

    def test_safe_proposals_property(self):
        """Test safe_proposals returns only safe AND verified proposals."""
        source = "# Safe\nresult = []\nfor x in items:\n    result.append(x)\n\n# Unsafe\nresult2 = []\nfor y in items:\n    result2.append(y)\nprint(y)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source)
        # Now verified=True for safe proposals, so safe_proposals should have 1
        assert len(result.safe_proposals) == 1
        assert len(result.blocked_proposals) == 1
        assert result.safe_proposals[0].is_safe is True
        assert result.safe_proposals[0].verified is True
        assert result.blocked_proposals[0].is_safe is False


class TestSourcePreservation:
    """Regression tests for surgical source edits."""

    def test_crlf_comments_and_final_newline_are_preserved(self):
        source = (
            "# before\r\n"
            "result = []\r\n"
            "for x in items:\r\n"
            "    result.append(x * 2)\r\n"
            "# after\r\n"
        )
        result = CodeTransformer().transform_source(source)

        assert result.transformed_source == (
            "# before\r\n"
            "result = [x * 2 for x in items]\r\n"
            "# after\r\n"
        )
        assert result.transformed_source.endswith("\r\n")
        assert result.proposals[0].verified is True

    def test_missing_final_newline_is_preserved(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        result = CodeTransformer().transform_source(source)

        assert result.transformed_source == "result = [x * 2 for x in items]"
        assert not result.transformed_source.endswith("\n")

    def test_comment_inside_replaced_range_blocks_the_change(self):
        source = (
            "result = []\n"
            "for x in items:\n"
            "    # Keep this explanation next to the append.\n"
            "    result.append(x)\n"
        )
        result = CodeTransformer().transform_source(source)

        assert result.transformed_source == source
        proposal = result.proposals[0]
        assert proposal.is_safe is True
        assert proposal.verified is False
        assert "comment" in proposal.verification_notes.lower()

    def test_overlapping_candidates_are_not_both_marked_applied(self):
        source = (
            "result = []\n"
            "for x in items:\n"
            "    if 3 in [1, 2, 3]:\n"
            "        result.append(x)\n"
        )
        result = CodeTransformer().transform_source(source)

        assert [proposal.rule_id for proposal in result.safe_proposals] == [
            RuleID.LOOP_TO_COMP
        ]
        assert "{1, 2, 3}" not in result.transformed_source
        assert "[1, 2, 3]" in result.transformed_source
        list_proposal = next(
            proposal
            for proposal in result.proposals
            if proposal.rule_id == RuleID.LIST_TO_SET_IN
        )
        assert list_proposal.verified is False
        assert "overlap" in list_proposal.verification_notes.lower()

    def test_identity_rewrite_replaces_only_the_comparison(self, monkeypatch):
        transformer = CodeTransformer()
        monkeypatch.setattr(
            transformer.safety_analyzer,
            "check_candidate",
            lambda _candidate: [],
        )
        source = "result = value == None\nreturn_value = value != False\n"
        result = transformer.transform_source(source)

        assert "result = value is None" in result.transformed_source
        assert "return_value = value is not False" in result.transformed_source
        assert result.transformed_source.count("\n") == 2

    def test_list_to_set_preserves_braces_inside_strings(self):
        source = 'if "a" in ["}", "a", "b"]:\n    pass\n'
        result = CodeTransformer().transform_source(source)

        assert '"a" in {' in result.transformed_source
        parsed = ast.parse(result.transformed_source)
        compare = parsed.body[0].test
        assert isinstance(compare, ast.Compare)
        assert ast.literal_eval(compare.comparators[0]) == {"}", "a", "b"}

    def test_dict_comp_preserves_the_value_expression(self):
        source = "d = {}\nfor k, v in items:\n    d[k] = v * 2\n"
        result = CodeTransformer().transform_source(source)

        assert "d = {k: v * 2 for k, v in items}" in result.transformed_source
        assert result.proposals[0].verified is True

    def test_dict_literal_default_does_not_crash(self):
        source = (
            "d = {'a': 1}\n"
            "key = 'a'\n"
            "if key in d:\n"
            "    val = d[key]\n"
            "else:\n"
            "    val = {'a': 1}\n"
        )
        result = CodeTransformer().transform_source(source)

        assert "val = d.get(key, {'a': 1})" in result.transformed_source
        assert result.proposals[0].verified is True


class TestIntegrationWithRuntime:
    """Integration tests that verify runtime equivalence."""

    def test_loop_comp_runtime_equivalence(self):
        """Test runtime equivalence for loop to comprehension."""
        source = "items = [1, 2, 3, 4, 5]\nresult = []\nfor x in items:\n    result.append(x * 2)\nprint(result)"
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        orig_out = {}
        exec(source, {}, orig_out)
        trans_out = {}
        exec(result.transformed_source, {}, trans_out)

        # Note: original loop leaks 'x', comprehension doesn't - only compare relevant vars
        assert orig_out.get("result") == trans_out.get("result")
        assert orig_out.get("items") == trans_out.get("items")

    def test_dict_get_runtime_equivalence(self):
        """Test runtime equivalence for dict.get."""
        source = """d = {'a': 1, 'b': 2}
key = 'a'
if key in d:
    val = d[key]
else:
    val = 0
print(val)"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        orig_out = {}
        exec(source, {}, orig_out)
        trans_out = {}
        exec(result.transformed_source, {}, trans_out)

        assert orig_out == trans_out

    def test_dict_get_missing_key_runtime(self):
        """Test runtime equivalence for dict.get with missing key."""
        source = """d = {'a': 1}
key = 'b'
if key in d:
    val = d[key]
else:
    val = 0
print(val)"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        orig_out = {}
        exec(source, {}, orig_out)
        trans_out = {}
        exec(result.transformed_source, {}, trans_out)

        assert orig_out == trans_out

    def test_dict_get_constant_key_present_and_missing_runtime(self):
        """Constant keys are safe for both present and missing lookups."""
        transformer = CodeTransformer()
        for key_literal in ("'a'", "'b'"):
            source = f"""d = {{'a': 1}}
if {key_literal} in d:
    val = d[{key_literal}]
else:
    val = 0
print(val)"""
            result = transformer.transform_source(source)
            assert result.proposals[0].is_safe is True

            orig_out = {}
            exec(source, {}, orig_out)
            trans_out = {}
            exec(result.transformed_source, {}, trans_out)
            assert orig_out == trans_out

    def test_list_to_set_runtime_equivalence(self):
        """Test runtime equivalence for list to set."""
        source = """if 2 in [1, 2, 3]:
    result = True
else:
    result = False
print(result)"""
        transformer = CodeTransformer()
        result = transformer.transform_source(source)

        orig_out = {}
        exec(source, {}, orig_out)
        trans_out = {}
        exec(result.transformed_source, {}, trans_out)

        assert orig_out == trans_out


class TestLargeSourcePerformance:
    """Regression coverage for large-but-supported playground sources."""

    def test_many_loop_candidates_do_not_rescan_the_suffix_quadratically(self):
        """A 3,000-line source with 1,000 loops should finish in seconds.

        Before the suffix index was introduced this case took tens of seconds
        because every candidate walked every following statement twice.
        """
        lines = ["values = list(range(100))"]
        for index in range(1_000):
            lines.extend(
                [
                    f"result_{index} = []",
                    f"for item_{index} in values:",
                    f"    result_{index}.append(item_{index} * 2)",
                ]
            )
        source = "\n".join(lines) + "\n"

        started = time.perf_counter()
        result = CodeTransformer().transform_source(source)
        elapsed = time.perf_counter() - started

        assert len(result.proposals) == 1_000
        assert len(result.safe_proposals) == 1_000
        assert "result_0 = [item_0 * 2 for item_0 in values]" in result.transformed_source
        assert "result_999 = [item_999 * 2 for item_999 in values]" in result.transformed_source
        assert elapsed < 15.0
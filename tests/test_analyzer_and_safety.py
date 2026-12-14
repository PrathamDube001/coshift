"""Tests for coshift.analyzer and coshift.safety modules."""

import ast

import pytest

from coshift.analyzer import CodeAnalyzer
from coshift.models import RuleID
from coshift.safety import SafetyAnalyzer


class TestAnalyzerLoopToComp:
    """Tests for LOOP_TO_COMP pattern detection."""

    def test_simple_loop_to_comp(self):
        """Test basic loop that can be converted to list comprehension."""
        source = """result = []
for x in items:
    result.append(x * 2)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.rule_id == RuleID.LOOP_TO_COMP
        assert c.target_variable == "result"
        assert c.metadata["loop_var"] == "x"
        assert c.metadata["elt_node"] is not None

    def test_loop_to_comp_with_if_filter(self):
        """Test loop with if filter that can be converted to comprehension with if."""
        source = """result = []
for x in items:
    if x > 0:
        result.append(x * 2)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.metadata["cond_node"] is not None

    def test_no_match_wrong_assignment(self):
        """Test that non-empty list assignment is not matched."""
        source = """result = [1, 2]
for x in items:
    result.append(x)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0

    def test_no_match_wrong_loop_body(self):
        """Test that loop with multiple statements is not matched."""
        source = """result = []
for x in items:
    y = x * 2
    result.append(y)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0

    def test_no_match_loop_with_else(self):
        """Test that for-else loop is not matched."""
        source = """result = []
for x in items:
    result.append(x)
else:
    print('done')"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0

    def test_loop_var_used_after_loop(self):
        """Test detection still works even if loop var used after (safety will catch)."""
        source = """result = []
for x in items:
    result.append(x)
print(x)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1


class TestAnalyzerDictGet:
    """Tests for DICT_GET pattern detection."""

    def test_simple_dict_get(self):
        """Test basic if key in dict pattern."""
        source = """if key in d:
    val = d[key]
else:
    val = default"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.rule_id == RuleID.DICT_GET
        assert c.target_variable == "val"
        assert c.metadata["target_name"] == "val"

    def test_dict_get_with_complex_default(self):
        """Test detection works even with complex default (safety will catch)."""
        source = """if key in d:
    val = d[key]
else:
    val = expensive_func()"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1

    def test_no_match_elif_chain(self):
        """Test that elif chain is not matched."""
        source = """if key in d:
    val = d[key]
elif key in d2:
    val = d2[key]
else:
    val = default"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0

    def test_no_match_different_targets(self):
        """Test that different target variables in if/else are not matched."""
        source = """if key in d:
    val1 = d[key]
else:
    val2 = default"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0


class TestAnalyzerListToSetIn:
    """Tests for LIST_TO_SET_IN pattern detection."""

    def test_simple_list_to_set_in(self):
        """Test basic x in [1, 2, 3] pattern."""
        source = """if x in [1, 2, 3]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.rule_id == RuleID.LIST_TO_SET_IN
        assert len(c.metadata["list_node"].elts) == 3

    def test_not_in_pattern(self):
        """Test x not in [1, 2, 3] pattern."""
        source = """if x not in [1, 2, 3]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1

    def test_no_match_less_than_3_elements(self):
        """Test that lists with < 3 elements are not matched."""
        source = """if x in [1, 2]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0

    def test_no_match_not_a_list(self):
        """Test that x in (1, 2, 3) tuple is not matched."""
        source = """if x in (1, 2, 3):
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0


class TestSafetyLoopToComp:
    """Safety tests for LOOP_TO_COMP rule."""

    def test_safe_loop_no_hazards(self):
        """Test safe loop produces no hazards."""
        source = """result = []
for x in [1, 2, 3]:
    result.append(x * 2)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert len(hazards) == 0
    def test_while_loop_does_not_crash_scope_analysis(self):
        """While nodes have no target and must not be treated as For nodes."""
        source = """result = []
for x in items:
    result.append(x)
while done:
    break
print(x)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        scope_leaks = [h for h in hazards if h.hazard_type == "SCOPE_LEAK"]
        assert len(scope_leaks) >= 1

    def test_scope_leak_loop_var_used_after(self):
        """Test SCOPE_LEAK when loop variable used after loop."""
        source = """result = []
for x in [1, 2, 3]:
    result.append(x)
print(x)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert len(hazards) == 1
        assert hazards[0].hazard_type == "SCOPE_LEAK"

    def test_scope_leak_nested_loop_reads_var(self):
        """Test SCOPE_LEAK when nested in loop that reads the var."""
        source = """for y in items:
    for x in items:
        if y == x:
            pass"""
        # This is a bit different - need proper test case
        # Let's test with a case where outer loop uses inner loop var
        source = """result = []
for x in items:
    result.append(x)
for y in [x]:  # uses x from previous loop
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        # This tests the first loop which has x used after
        if candidates:
            hazards = safety.check_candidate(candidates[0])
            # Should have SCOPE_LEAK because x is used in following stmts
            scope_leaks = [h for h in hazards if h.hazard_type == "SCOPE_LEAK"]
            assert len(scope_leaks) >= 1

    def test_self_reference_target_in_condition(self):
        """Test SELF_REFERENCE when target list checked in condition."""
        source = """unique = []
for x in items:
    if x not in unique:
        unique.append(x)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        self_refs = [h for h in hazards if h.hazard_type == "SELF_REFERENCE"]
        assert len(self_refs) == 1

    def test_self_reference_target_in_iterable(self):
        """Test SELF_REFERENCE when target list used in iterable."""
        source = """result = []
for x in result:
    result.append(x)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        self_refs = [h for h in hazards if h.hazard_type == "SELF_REFERENCE"]
        assert len(self_refs) >= 1

    def test_side_effect_walrus_operator(self):
        """Test SIDE_EFFECT_HAZARD with walrus operator."""
        source = """result = []
for x in items:
    result.append((y := x * 2))"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        side_effects = [h for h in hazards if h.hazard_type == "SIDE_EFFECT_HAZARD"]
        assert len(side_effects) == 1

    def test_side_effect_yield(self):
        """Test SIDE_EFFECT_HAZARD with yield."""
        source = """result = []
for x in items:
    result.append((yield x))"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        side_effects = [h for h in hazards if h.hazard_type == "SIDE_EFFECT_HAZARD"]
        assert len(side_effects) == 1

    def test_side_effect_iterable_mutation(self):
        """Test SIDE_EFFECT_HAZARD when element mutates iterable."""
        source = """result = []
for x in items:
    result.append(items.append(x))"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        side_effects = [h for h in hazards if h.hazard_type == "SIDE_EFFECT_HAZARD"]
        assert len(side_effects) == 1


class TestLoopToCompRemediation:
    """Regression tests for the independently audited LOOP_TO_COMP failures."""

    @staticmethod
    def _hazards(source: str) -> list[str]:
        candidate = CodeAnalyzer(source).find_candidates()[0]
        return [h.hazard_type for h in SafetyAnalyzer().check_candidate(candidate)]

    def test_bare_name_iterable_is_rejected(self):
        source = "result = []\nfor x in items:\n    result.append(x * 2)"
        hazards = self._hazards(source)
        assert "EXCEPTION_VISIBILITY" in hazards
        assert "PARTIAL_MUTATION" in hazards

    def test_attribute_iterable_is_rejected(self):
        source = "result = []\nfor x in obj.items:\n    result.append(x * 2)"
        hazards = self._hazards(source)
        assert "EXCEPTION_VISIBILITY" in hazards
        assert "PARTIAL_MUTATION" in hazards

    def test_call_iterable_is_rejected(self):
        source = "result = []\nfor x in get_items():\n    result.append(x * 2)"
        hazards = self._hazards(source)
        assert "EXCEPTION_VISIBILITY" in hazards
        assert "PARTIAL_MUTATION" in hazards

    def test_subscript_iterable_is_rejected(self):
        source = "result = []\nfor x in items[1:]:\n    result.append(x * 2)"
        hazards = self._hazards(source)
        assert "EXCEPTION_VISIBILITY" in hazards
        assert "PARTIAL_MUTATION" in hazards

    def test_safe_literal_iterables_are_accepted(self):
        sources = [
            "result = []\nfor x in [1, 2, 3]:\n    result.append(x + 1)",
            "result = []\nfor x in (1, 2, 3):\n    result.append(x * 2)",
            "result = []\nfor x in {1, 2, 3}:\n    result.append(x)",
            'result = []\nfor x in {"a": 1}:\n    result.append(x)',
            'result = []\nfor x in "abc":\n    result.append(x)',
            'result = []\nfor x in b"abc":\n    result.append(x)',
            "result = []\nfor x in [[1], [2]]:\n    result.append(x)",
            "result = []\nfor x in [1, (2, 3), [4]]:\n    result.append(x)",
        ]
        for source in sources:
            assert self._hazards(source) == [], source

    def test_module_outer_binding_shadowing_is_rejected(self):
        source = (
            'x = "before"\n'
            "result = []\n"
            "for x in [1, 2, 3]:\n"
            "    result.append(x)"
        )
        assert "SCOPE_LEAK" in self._hazards(source)

    def test_function_local_binding_shadowing_is_rejected(self):
        source = (
            "def f():\n"
            '    x = "before"\n'
            "    result = []\n"
            "    for x in [1, 2, 3]:\n"
            "        result.append(x)"
        )
        assert "SCOPE_LEAK" in self._hazards(source)

    def test_parameter_shadowing_is_rejected(self):
        source = (
            "def f(x):\n"
            "    result = []\n"
            "    for x in [1, 2, 3]:\n"
            "        result.append(x)"
        )
        assert "SCOPE_LEAK" in self._hazards(source)

    def test_nonlocal_enclosing_binding_shadowing_is_rejected(self):
        source = (
            "def outer():\n"
            '    x = "before"\n'
            "    def inner():\n"
            "        nonlocal x\n"
            "        result = []\n"
            "        for x in [1, 2, 3]:\n"
            "            result.append(x)"
        )
        assert "SCOPE_LEAK" in self._hazards(source)

    def test_independent_nested_scope_same_name_is_not_rejected(self):
        source = (
            "def f():\n"
            '    x = "before"\n'
            "def g():\n"
            "    result = []\n"
            "    for x in [1, 2, 3]:\n"
            "        result.append(x)"
        )
        assert self._hazards(source) == []

    def test_module_binding_does_not_shadow_function_loop_variable(self):
        source = (
            'x = "before"\n'
            "def g():\n"
            "    result = []\n"
            "    for x in [1, 2, 3]:\n"
            "        result.append(x)"
        )
        assert self._hazards(source) == []

    def test_module_level_async_is_rejected(self):
        source = (
            "result = []\n"
            "async for x in [1, 2, 3]:\n"
            "    result.append(x * 2)"
        )
        hazards = self._hazards(source)
        assert "ASYNC_CONTEXT_INVALID" in hazards
        assert "EXCEPTION_VISIBILITY" in hazards
        assert "PARTIAL_MUTATION" in hazards

    def test_async_inside_sync_function_is_rejected(self):
        source = (
            "def f():\n"
            "    result = []\n"
            "    async for x in [1, 2, 3]:\n"
            "        result.append(x * 2)"
        )
        assert "ASYNC_CONTEXT_INVALID" in self._hazards(source)

    def test_async_inside_async_function_has_valid_context_but_is_still_rejected(
        self,
    ):
        source = (
            "async def f():\n"
            "    result = []\n"
            "    async for x in [1, 2, 3]:\n"
            "        result.append(x * 2)"
        )
        hazards = self._hazards(source)
        assert "ASYNC_CONTEXT_INVALID" not in hazards
        # Async iteration itself cannot be proven non-raising from a literal.
        assert "EXCEPTION_VISIBILITY" in hazards
        assert "PARTIAL_MUTATION" in hazards

    def test_async_in_nested_sync_function_is_rejected(self):
        source = (
            "async def outer():\n"
            "    def inner():\n"
            "        result = []\n"
            "        async for x in [1, 2, 3]:\n"
            "            result.append(x * 2)"
        )
        assert "ASYNC_CONTEXT_INVALID" in self._hazards(source)

    def test_async_in_class_body_is_not_detected(self):
        source = (
            "async def outer():\n"
            "    class C:\n"
            "        result = []\n"
            "        async for x in [1, 2, 3]:\n"
            "            result.append(x * 2)"
        )
        candidates = [
            candidate
            for candidate in CodeAnalyzer(source).find_candidates()
            if candidate.rule_id is RuleID.LOOP_TO_COMP
        ]
        assert candidates == []


class TestSafetyDictGet:
    """Safety tests for DICT_GET rule."""

    def test_dict_get_name_mapping_is_conservatively_rejected(self):
        """A Name mapping has unknown .get semantics and is blocked."""
        source = """if key in d:
    val = d[key]
else:
    val = 0"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert any(h.hazard_type == "CUSTOM_MAPPING_SEMANTICS" for h in hazards)

    def test_dict_get_empty_list_default_still_blocks_unknown_mapping(self):
        """Literal defaults are safe, but a Name mapping remains unproven."""
        source = """if key in d:
    val = d[key]
else:
    val = []"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert any(h.hazard_type == "CUSTOM_MAPPING_SEMANTICS" for h in hazards)
        assert not any(h.hazard_type == "EAGER_EVALUATION_HAZARD" for h in hazards)

    def test_dict_get_simple_name_default_is_eager_and_rejected(self):
        """A Name default is evaluated eagerly and may be unbound or rebound."""
        source = """if key in d:
    val = d[key]
else:
    val = default_val"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert any(h.hazard_type == "EAGER_EVALUATION_HAZARD" for h in hazards)

    def test_dict_get_ast_dict_default_does_not_crash(self):
        """Regression: ast.Dict defaults must not access .elts."""
        source = """if key in d:
    val = d[key]
else:
    val = {'a': 1}"""
        candidate = CodeAnalyzer(source).find_candidates()[0]
        hazards = SafetyAnalyzer().check_candidate(candidate)
        # The literal default is safe, but the mapping name is unproven.
        assert all(h.hazard_type != "EAGER_EVALUATION_HAZARD" for h in hazards)

    def test_eager_evaluation_function_call(self):
        """Test EAGER_EVALUATION_HAZARD with function call default."""
        source = """if key in d:
    val = d[key]
else:
    val = expensive_func()"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        eager = [h for h in hazards if h.hazard_type == "EAGER_EVALUATION_HAZARD"]
        assert len(eager) == 1

    def test_eager_evaluation_attribute_access(self):
        """Test EAGER_EVALUATION_HAZARD with attribute access default."""
        source = """if key in d:
    val = d[key]
else:
    val = obj.attr"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        eager = [h for h in hazards if h.hazard_type == "EAGER_EVALUATION_HAZARD"]
        assert len(eager) == 1

    def test_eager_evaluation_binary_op(self):
        """Test EAGER_EVALUATION_HAZARD with binary operation default."""
        source = """if key in d:
    val = d[key]
else:
    val = a + b"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        eager = [h for h in hazards if h.hazard_type == "EAGER_EVALUATION_HAZARD"]
        assert len(eager) == 1

    def test_expression_reevaluation_key_complex(self):
        """Test EXPRESSION_REEVALUATION_HAZARD with complex key expression."""
        source = """if key in d:
    val = d[key]
else:
    val = 0"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        # Manually modify the candidate to have a complex key for testing
        candidates[0].metadata["key_node"] = ast.Call(
            func=ast.Name(id="get_key", ctx=ast.Load()), args=[], keywords=[]
        )
        hazards = safety.check_candidate(candidates[0])
        reevaluation = [h for h in hazards if h.hazard_type == "EXPRESSION_REEVALUATION_HAZARD"]
        assert len(reevaluation) >= 1

    def test_expression_reevaluation_dict_complex(self):
        """Test EXPRESSION_REEVALUATION_HAZARD with complex dict expression."""
        source = """if key in d:
    val = d[key]
else:
    val = 0"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        # Manually modify the candidate to have a complex dict for testing
        candidates[0].metadata["dict_node"] = ast.Call(
            func=ast.Name(id="get_dict", ctx=ast.Load()), args=[], keywords=[]
        )
        hazards = safety.check_candidate(candidates[0])
        reevaluation = [h for h in hazards if h.hazard_type == "EXPRESSION_REEVALUATION_HAZARD"]
        assert len(reevaluation) >= 1


class TestSafetyListToSetIn:
    """Safety tests for LIST_TO_SET_IN rule."""

    def test_name_left_operand_is_conservatively_rejected(self):
        """A Name left operand may be unhashable or have custom equality."""
        source = """if x in [1, 2, 3]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert any(h.hazard_type == "UNHASHABLE_LEFT_OPERAND" for h in hazards)
        assert any(h.hazard_type == "CUSTOM_EQUALITY_OR_HASH" for h in hazards)

    def test_name_left_operand_with_string_constants_rejected(self):
        """A Name left operand is rejected even with string constants."""
        source = """if x in ['a', 'b', 'c']:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert any(h.hazard_type == "UNHASHABLE_LEFT_OPERAND" for h in hazards)

    def test_name_left_operand_with_tuple_constants_rejected(self):
        """A Name left operand is rejected even with tuple constants."""
        source = """if x in [(1, 2), (3, 4), (5, 6)]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert any(h.hazard_type == "UNHASHABLE_LEFT_OPERAND" for h in hazards)

    def test_unhashable_left_operand_expression(self):
        """Test UNHASHABLE_LEFT_OPERAND with a container left operand."""
        source = """if [1] in [1, 2, 3]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        unhashable_left = [
            h for h in hazards if h.hazard_type == "UNHASHABLE_LEFT_OPERAND"
        ]
        assert len(unhashable_left) == 1

    def test_unhashable_list_element(self):
        """Test UNHASHABLE_ELEMENT with list element."""
        source = """if x in [[1, 2], [3, 4], [5, 6]]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        unhashable = [h for h in hazards if h.hazard_type == "UNHASHABLE_ELEMENT"]
        assert len(unhashable) == 1

    def test_unhashable_dict_element(self):
        """Test UNHASHABLE_ELEMENT with dict element."""
        source = """if x in [{'a': 1}, {'b': 2}, {'c': 3}]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        unhashable = [h for h in hazards if h.hazard_type == "UNHASHABLE_ELEMENT"]
        assert len(unhashable) == 1

    def test_unhashable_set_element(self):
        """Test UNHASHABLE_ELEMENT with set element."""
        source = """if x in [{1, 2}, {3, 4}, {5, 6}]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        unhashable = [h for h in hazards if h.hazard_type == "UNHASHABLE_ELEMENT"]
        assert len(unhashable) == 1

    def test_unhashable_variable_element(self):
        """Test UNHASHABLE_ELEMENT with variable (not constant)."""
        source = """if x in [a, b, c]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        unhashable = [h for h in hazards if h.hazard_type == "UNHASHABLE_ELEMENT"]
        assert len(unhashable) == 1

    def test_unhashable_function_call_element(self):
        """Test UNHASHABLE_ELEMENT with function call element."""
        source = """if x in [func(), func2(), func3()]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        unhashable = [h for h in hazards if h.hazard_type == "UNHASHABLE_ELEMENT"]
        assert len(unhashable) == 1


class TestIntegration:
    """Integration tests combining analyzer and safety."""

    def test_multiple_candidates_in_one_file(self):
        """Test multiple different patterns in one file."""
        source = """# Loop to comp
result = []
for x in items:
    result.append(x * 2)

# Dict get
if key in d:
    val = d[key]
else:
    val = 0

# List to set
if y in [1, 2, 3]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 3
        rule_ids = {c.rule_id for c in candidates}
        assert rule_ids == {RuleID.LOOP_TO_COMP, RuleID.DICT_GET, RuleID.LIST_TO_SET_IN}

    def test_safe_proposals_only_pass_safety(self):
        """Test that only truly safe patterns pass safety."""
        source = """# Safe loop
result = []
for x in [1, 2, 3]:
    result.append(x * 2)

# Unsafe loop (scope leak)
result2 = []
for y in items:
    result2.append(y)
print(y)

# Safe dict get
if key in d:
    val = d[key]
else:
    val = 0

# Unsafe dict get (eager eval)
if key2 in d2:
    val2 = d2[key2]
else:
    val2 = expensive()

# Safe list to set
if z in [1, 2, 3]:
    pass

# Unsafe list to set (unhashable)
if w in [[1], [2], [3]]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        safe_count = 0
        for c in candidates:
            hazards = safety.check_candidate(c)
            if not hazards:
                safe_count += 1
        # Conservative M0.1-M0.5 analysis: the first loop is the only
        # candidate without an additional unproven mapping/membership/exception
        # hazard. Dict-Name and list-Name membership candidates are rejected.
        assert safe_count == 1


class TestAnalyzerSetComp:
    """Tests for SET_COMP pattern detection."""

    def test_simple_set_comp(self):
        """Test basic set() + loop with add()."""
        source = """s = set()
for x in items:
    s.add(x * 2)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.rule_id == RuleID.SET_COMP
        assert c.target_variable == "s"

    def test_set_comp_with_if_filter(self):
        """Test set() + loop with if filter."""
        source = """s = set()
for x in items:
    if x > 0:
        s.add(x * 2)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.metadata["cond_node"] is not None

    def test_set_comp_async(self):
        """Test async for loop with set comprehension."""
        source = """async def f():
    s = set()
    async for x in items:
        s.add(x * 2)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.metadata["is_async"] is True


class TestAnalyzerDictComp:
    """Tests for DICT_COMP pattern detection."""

    def test_simple_dict_comp(self):
        """Test dict() + loop with key-value assignments."""
        source = """d = {}
for k, v in items:
    d[k] = v * 2"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.rule_id == RuleID.DICT_COMP
        assert c.target_variable == "d"

    def test_dict_comp_with_dict_init(self):
        """Test dict() constructor with loop."""
        source = """d = dict()
for k, v in items:
    d[k] = v * 2"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.rule_id == RuleID.DICT_COMP

    def test_dict_comp_async(self):
        """Test async for loop with dict comprehension."""
        source = """async def f():
    d = {}
    async for k, v in items:
        d[k] = v * 2"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.metadata["is_async"] is True

    def test_alias_statement_between_init_and_loop_is_rejected(self):
        """The analyzer only pairs adjacent initialization and loop statements."""
        source = """d1 = {}
d2 = d1
for k, v in items:
    d1[k] = v"""
        candidates = [
            candidate
            for candidate in CodeAnalyzer(source).find_candidates()
            if candidate.rule_id == RuleID.DICT_COMP
        ]
        assert candidates == []

    def test_non_empty_initial_dict_is_rejected(self):
        source = """d = {"existing": 1}
for k, v in items:
    d[k] = v"""
        candidates = [
            candidate
            for candidate in CodeAnalyzer(source).find_candidates()
            if candidate.rule_id == RuleID.DICT_COMP
        ]
        assert candidates == []

    def test_complex_key_is_rejected(self):
        source = """d = {}
for k, v in items:
    d[k + 1] = v"""
        candidates = [
            candidate
            for candidate in CodeAnalyzer(source).find_candidates()
            if candidate.rule_id == RuleID.DICT_COMP
        ]
        assert candidates == []


class TestAnalyzerAnyAllLoop:
    """Tests for ANY_ALL_LOOP pattern detection."""

    def test_any_loop(self):
        """Test False accumulator -> any()."""
        source = """found = False
for x in items:
    if x > 10:
        found = True
        break"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.rule_id == RuleID.ANY_ALL_LOOP
        assert c.metadata["is_any"] is True

    def test_all_loop(self):
        """Test True accumulator -> all()."""
        source = """all_ok = True
for x in items:
    if x <= 0:
        all_ok = False
        break"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.rule_id == RuleID.ANY_ALL_LOOP
        assert c.metadata["is_any"] is False

    def test_any_loop_without_break(self):
        """Test any() loop without break (should not match)."""
        source = """found = False
for x in items:
    if x > 10:
        found = True"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0

    def test_no_match_int_zero_accumulator(self):
        """Test that `found = 0` is not treated as a boolean accumulator (0 == False)."""
        source = """found = 0
for x in items:
    if x > 10:
        found = True
        break"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0

    def test_no_match_int_one_accumulator(self):
        """Test that `all_ok = 1` is not treated as a boolean accumulator (1 == True)."""
        source = """all_ok = 1
for x in items:
    if x <= 0:
        all_ok = False
        break"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0

    def test_no_match_numeric_body_assignment(self):
        """A numeric body assignment must not be treated as an exact Boolean."""
        source = """all_ok = True
for x in items:
    if x <= 0:
        all_ok = 0
        break"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0

    def test_no_match_accumulator_is_loop_variable(self):
        """The accumulator and loop variable must be distinct names."""
        source = """x = False
for x in items:
    if x > 10:
        x = True
        break"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0

    def test_async_loop_rejected(self):
        """Async for loops are rejected: no verified async transform exists."""
        source = """async def f():
    all_ok = True
    async for x in items:
        if x <= 0:
            all_ok = False
            break"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert candidates == []


class TestAnalyzerIdentityCompare:
    """Tests for IDENTITY_COMPARE pattern detection."""

    def test_eq_none(self):
        """Test x == None -> x is None."""
        source = """if x == None:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.rule_id == RuleID.IDENTITY_COMPARE

    def test_ne_none(self):
        """Test x != None -> x is not None."""
        source = """if x != None:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.rule_id == RuleID.IDENTITY_COMPARE

    def test_eq_true(self):
        """Test x == True -> x is True."""
        source = """if x == True:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.rule_id == RuleID.IDENTITY_COMPARE

    def test_eq_false(self):
        """Test x == False -> x is False."""
        source = """if x == False:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.rule_id == RuleID.IDENTITY_COMPARE

    def test_ne_true(self):
        """Test x != True -> x is not True."""
        source = """if x != True:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.rule_id == RuleID.IDENTITY_COMPARE

    def test_no_match_other_constants(self):
        """Test that other constants are not matched."""
        source = """if x == 5:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0

    def test_no_match_int_zero(self):
        """Test that `x == 0` is not matched (0 == False in Python)."""
        source = """if x == 0:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0

    def test_no_match_int_one(self):
        """Test that `x == 1` is not matched (1 == True in Python)."""
        source = """if x == 1:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0

    def test_no_match_modulo_zero(self):
        """Test that `x % 2 == 0` is not matched as an identity compare."""
        source = """if x % 2 == 0:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0

    def test_no_match_int_ne_zero(self):
        """Test that `x != 0` is not matched (0 == False in Python)."""
        source = """if x != 0:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0

    def test_no_match_other_operators(self):
        """Test that other operators are not matched."""
        source = """if x < 5:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 0


class TestSafetySetComp:
    """Safety tests for SET_COMP rule."""

    def test_safe_set_comp(self):
        """A hashable literal element with a literal iterable stays safe."""
        source = """s = set()
for x in [1, 2, 3]:
    s.add((1, 2))"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert len(hazards) == 0

    def test_safe_set_comp_with_literal_condition(self):
        """A literal filter condition cannot raise, so it stays safe."""
        source = """s = set()
for x in [1, 2, 3]:
    if True:
        s.add(1)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert len(hazards) == 0

    def test_safe_set_comp_literal_iterables(self):
        """Literal iterables whose iteration cannot raise stay accepted."""
        sources = [
            's = set()\nfor x in "abc":\n    s.add(1)',
            "s = set()\nfor x in (1, 2, 3):\n    s.add(1)",
            "s = set()\nfor x in {1, 2, 3}:\n    s.add(1)",
            "s = set()\nfor x in {'a': 1}:\n    s.add(1)",
        ]
        safety = SafetyAnalyzer()
        for source in sources:
            candidates = CodeAnalyzer(source).find_candidates()
            assert candidates, source
            assert safety.check_candidate(candidates[0]) == [], source

    def test_set_comp_scope_leak(self):
        """Test SCOPE_LEAK with set comprehension."""
        source = """s = set()
for x in items:
    s.add(x)
print(x)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert any(h.hazard_type == "SCOPE_LEAK" for h in hazards)

    def test_set_comp_self_reference(self):
        """Test SELF_REFERENCE with set comprehension."""
        source = """s = set()
for x in s:
    s.add(x)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert any(h.hazard_type == "SELF_REFERENCE" for h in hazards)

    def test_set_comp_element_self_reference(self):
        """Element expressions that read the growing target are rejected."""
        source = """s = set()
for x in [1, 2, 3]:
    s.add(len(s))"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert any(h.hazard_type == "SELF_REFERENCE" for h in hazards)

    def test_set_comp_condition_self_reference(self):
        """Filter conditions that read the growing target are rejected."""
        source = """s = set()
for x in [1, 2, 3]:
    if x not in s:
        s.add(x)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert any(h.hazard_type == "SELF_REFERENCE" for h in hazards)

    def test_set_comp_unhashable_element(self):
        """Elements not provably hashable can leave different partial state."""
        source = """s = set()
for x in [[1], [2]]:
    s.add(x)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert any(h.hazard_type == "UNHASHABLE_ELEMENT" for h in hazards)

    def test_set_comp_later_exception_after_partial_mutation(self):
        """A raising element after earlier inserts is not equivalent."""
        source = """s = set()
for x in [1, 2, 3]:
    s.add(risky(x))"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        hazard_types = {h.hazard_type for h in hazards}
        assert "EXCEPTION_VISIBILITY" in hazard_types
        assert "PARTIAL_MUTATION" in hazard_types

    def test_set_comp_raising_iterable(self):
        """A call iterable that can raise after partial progress is rejected."""
        source = """s = set()
for x in gen():
    s.add(1)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        hazard_types = {h.hazard_type for h in hazards}
        assert "EXCEPTION_VISIBILITY" in hazard_types
        assert "PARTIAL_MUTATION" in hazard_types

    def test_set_comp_raising_condition(self):
        """A call condition that can raise after partial progress is rejected."""
        source = """s = set()
for x in [1, 2, 3]:
    if check(x):
        s.add(1)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        hazard_types = {h.hazard_type for h in hazards}
        assert "EXCEPTION_VISIBILITY" in hazard_types
        assert "PARTIAL_MUTATION" in hazard_types

    def test_set_comp_plain_name_condition_rejected(self):
        """A plain-name condition can raise before the target is assigned."""
        source = """s = set()
for x in [1, 2, 3]:
    if missing_flag:
        s.add(1)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        hazard_types = {h.hazard_type for h in hazards}
        assert "EXCEPTION_VISIBILITY" in hazard_types
        assert "PARTIAL_MUTATION" in hazard_types

    def test_set_comp_bare_name_iterable_rejected(self):
        """A bare-name iterable may be a custom iterator that raises."""
        source = """s = set()
for x in items:
    s.add(1)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        hazard_types = {h.hazard_type for h in hazards}
        assert "EXCEPTION_VISIBILITY" in hazard_types
        assert "PARTIAL_MUTATION" in hazard_types

    def test_set_comp_async_iterable_rejected(self):
        """Async iteration cannot be proven safe from a literal iterable."""
        source = """async def f():
    s = set()
    async for x in [1, 2, 3]:
        s.add(1)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        hazard_types = {h.hazard_type for h in hazards}
        assert "EXCEPTION_VISIBILITY" in hazard_types
        assert "PARTIAL_MUTATION" in hazard_types

    def test_set_comp_alias_breaks_detection(self):
        """An intervening alias assignment prevents the candidate entirely."""
        source = """alias = set()
s = alias
for x in [1, 2, 3]:
    s.add(x)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert not any(c.rule_id == RuleID.SET_COMP for c in candidates)


class TestSetCompSemanticDifferences:
    """Controlled probes showing why the remaining patterns are rejected.

    These hand-written snippets demonstrate the target-binding difference that
    the safety checks prevent; they are not generated or executed by the tool.
    """

    def test_plain_name_condition_target_state_after_exception(self):
        """The loop leaves the target bound; the comprehension does not."""
        missing_flag = True
        del missing_flag

        def loop_form():
            s = set()
            try:
                for x in [1, 2, 3]:
                    if missing_flag:
                        s.add(1)
            except NameError:
                pass
            return s

        def comprehension_form():
            try:
                s = {1 for x in [1, 2, 3] if missing_flag}
            except NameError:
                pass
            try:
                return s
            except UnboundLocalError:
                return "UNBOUND"

        assert loop_form() == set()
        assert comprehension_form() == "UNBOUND"

    def test_bare_name_iterable_target_state_after_exception(self):
        """A raising custom iterator leaves the loop's target partially filled."""
        class RaisingIterable:
            def __iter__(self):
                yield 1
                raise ValueError("boom")

        items = RaisingIterable()

        def loop_form():
            s = set()
            try:
                for x in items:
                    s.add(1)
            except ValueError:
                pass
            return s

        def comprehension_form():
            try:
                s = {1 for x in items}
            except ValueError:
                pass
            try:
                return s
            except UnboundLocalError:
                return "UNBOUND"

        assert loop_form() == {1}
        assert comprehension_form() == "UNBOUND"


class TestSafetyDictComp:
    """Safety tests for the narrow DICT_COMP accepted domain."""

    @staticmethod
    def _hazards(source: str) -> list[str]:
        candidates = [
            candidate
            for candidate in CodeAnalyzer(source).find_candidates()
            if candidate.rule_id == RuleID.DICT_COMP
        ]
        assert candidates, f"No DICT_COMP candidate detected in {source!r}"
        return [
            hazard.hazard_type
            for hazard in SafetyAnalyzer().check_candidate(candidates[0])
        ]

    def test_safe_literal_pairs(self):
        """A literal pair sequence and a bare value variable are accepted."""
        hazards = self._hazards(
            "d = {}\nfor k, v in [(1, 2), (3, 4)]:\n    d[k] = v"
        )
        assert hazards == []

    def test_safe_empty_literal(self):
        """An empty literal iterable cannot raise during iteration."""
        hazards = self._hazards("d = {}\nfor k, v in []:\n    d[k] = v")
        assert hazards == []

    def test_target_rebound_after_loop_is_accepted(self):
        """Rebinding a dead target discards both objects and is accepted."""
        hazards = self._hazards(
            "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v\nd = None"
        )
        assert hazards == []

    def test_target_used_after_loop_is_rejected(self):
        """Any load of the target can observe the identity change."""
        hazards = self._hazards(
            "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v\nprint(d)"
        )
        assert "ALIASING" in hazards

    def test_target_returned_is_rejected(self):
        hazards = self._hazards(
            "def f():\n"
            "    d = {}\n"
            "    for k, v in [(1, 2)]:\n"
            "        d[k] = v\n"
            "    return d"
        )
        assert "ALIASING" in hazards

    def test_indirect_id_observation_is_rejected(self):
        """An aliased id() observes identity just like a direct call."""
        hazards = self._hazards(
            "my_id = id\n"
            "d = {}\n"
            "for k, v in [(1, 2)]:\n"
            "    d[k] = v\n"
            "print(my_id(d))"
        )
        assert "ALIASING" in hazards

    def test_weakref_observation_is_rejected(self):
        hazards = self._hazards(
            "import weakref\n"
            "d = {}\n"
            "for k, v in [(1, 2)]:\n"
            "    d[k] = v\n"
            "r = weakref.ref(d)"
        )
        assert "ALIASING" in hazards

    def test_target_used_in_sibling_block_is_rejected(self):
        """A use after the enclosing if is still a use after the loop."""
        hazards = self._hazards(
            "if cond:\n"
            "    d = {}\n"
            "    for k, v in [(1, 2)]:\n"
            "        d[k] = v\n"
            "print(d)"
        )
        assert "ALIASING" in hazards

    def test_pre_existing_closure_capturing_key_is_rejected(self):
        hazards = self._hazards(
            "def f():\n"
            "    return k\n"
            "d = {}\n"
            "for k, v in [(1, 2)]:\n"
            "    d[k] = v"
        )
        assert "CLOSURE_CAPTURE" in hazards

    def test_pre_existing_closure_capturing_value_is_rejected(self):
        hazards = self._hazards(
            "def f():\n"
            "    return v\n"
            "d = {}\n"
            "for k, v in [(1, 2)]:\n"
            "    d[k] = v"
        )
        assert "CLOSURE_CAPTURE" in hazards

    def test_pre_existing_closure_capturing_target_is_rejected(self):
        hazards = self._hazards(
            "def f():\n"
            "    return d\n"
            "d = {}\n"
            "for k, v in [(1, 2)]:\n"
            "    d[k] = v"
        )
        assert "CLOSURE_CAPTURE" in hazards
        assert "ALIASING" in hazards

    def test_key_used_in_sibling_block_is_rejected(self):
        """A loop variable used after the enclosing if still leaks."""
        hazards = self._hazards(
            "if cond:\n"
            "    d = {}\n"
            "    for k, v in [(1, 2)]:\n"
            "        d[k] = v\n"
            "print(k)"
        )
        assert "SCOPE_LEAK" in hazards

    @pytest.mark.parametrize("name", ["k", "v"])
    def test_deleting_leaked_loop_variable_is_rejected(self, name):
        """``del k`` succeeds only because the loop leaked the binding."""
        hazards = self._hazards(
            f"d = {{}}\nfor k, v in [(1, 2)]:\n    d[k] = v\ndel {name}"
        )
        assert "SCOPE_LEAK" in hazards

    @pytest.mark.parametrize("name", ["k", "v"])
    def test_augmented_assignment_to_leaked_loop_variable_is_rejected(self, name):
        hazards = self._hazards(
            f"d = {{}}\nfor k, v in [(1, 2)]:\n    d[k] = v\n{name} += 1"
        )
        assert "SCOPE_LEAK" in hazards

    def test_unknown_iterable_is_rejected(self):
        """A bare name may be a custom iterator that raises mid-iteration."""
        hazards = self._hazards(
            "d = {}\nfor k, v in items:\n    d[k] = v"
        )
        assert "EXCEPTION_VISIBILITY" in hazards
        assert "PARTIAL_MUTATION" in hazards

    def test_call_iterable_is_rejected(self):
        """A call may raise after yielding some values."""
        hazards = self._hazards(
            "d = {}\nfor k, v in get_items():\n    d[k] = v"
        )
        assert "EXCEPTION_VISIBILITY" in hazards
        assert "PARTIAL_MUTATION" in hazards

    def test_non_pair_iterable_is_rejected(self):
        """Elements must be two-element sequences so unpacking cannot raise."""
        for iterable in ("[1, 2]", "['ab']", "[()]", "[(1, 2, 3)]"):
            hazards = self._hazards(
                f"d = {{}}\nfor k, v in {iterable}:\n    d[k] = v"
            )
            assert "EXCEPTION_VISIBILITY" in hazards, iterable
            assert "PARTIAL_MUTATION" in hazards, iterable

    def test_unhashable_key_is_rejected(self):
        """Keys must be hashable constants so insertion cannot raise."""
        hazards = self._hazards(
            "d = {}\nfor k, v in [([1], 2)]:\n    d[k] = v"
        )
        assert "EXCEPTION_VISIBILITY" in hazards
        assert "PARTIAL_MUTATION" in hazards

    def test_value_call_is_rejected(self):
        """A call value can raise after the loop partially populated the dict."""
        hazards = self._hazards(
            "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = risky(v)"
        )
        assert "VALUE_EXPRESSION_PRESERVATION" in hazards
        assert "EXCEPTION_VISIBILITY" in hazards
        assert "PARTIAL_MUTATION" in hazards

    def test_value_operator_is_rejected(self):
        """Even arithmetic may invoke user code for a non-literal value."""
        hazards = self._hazards(
            "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v * 2"
        )
        assert "VALUE_EXPRESSION_PRESERVATION" in hazards

    def test_value_attribute_is_rejected(self):
        hazards = self._hazards(
            "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v.real"
        )
        assert "VALUE_EXPRESSION_PRESERVATION" in hazards

    def test_value_subscript_is_rejected(self):
        hazards = self._hazards(
            "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v[0]"
        )
        assert "VALUE_EXPRESSION_PRESERVATION" in hazards

    def test_dict_constructor_initialization_is_rejected(self):
        """dict() may be shadowed by a custom mapping or callable."""
        hazards = self._hazards(
            "d = dict()\nfor k, v in [(1, 2)]:\n    d[k] = v"
        )
        assert "CUSTOM_MAPPING_SEMANTICS" in hazards

    def test_shadowed_dict_constructor_is_rejected(self):
        hazards = self._hazards(
            "dict = make_custom_mapping\n"
            "d = dict()\n"
            "for k, v in [(1, 2)]:\n"
            "    d[k] = v"
        )
        assert "CUSTOM_MAPPING_SEMANTICS" in hazards

    def test_loop_key_rebinding_target_is_rejected(self):
        """for d, v in items: d[d] = v does not mutate the initialized dict."""
        hazards = self._hazards(
            "d = {}\nfor d, v in [(1, 2)]:\n    d[d] = v"
        )
        assert "ALIASING" in hazards

    def test_loop_value_rebinding_target_is_rejected(self):
        hazards = self._hazards(
            "d = {}\nfor k, d in [(1, 2)]:\n    d[k] = d"
        )
        assert "ALIASING" in hazards
        assert "SELF_REFERENCE" in hazards

    def test_duplicate_loop_variable_is_rejected(self):
        hazards = self._hazards(
            "d = {}\nfor k, k in [(1, 2)]:\n    d[k] = k"
        )
        assert "ALIASING" in hazards

    def test_value_self_reference_is_rejected(self):
        """Referencing the target in the value aliases the partial dict."""
        hazards = self._hazards(
            "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = (v, d)"
        )
        assert "SELF_REFERENCE" in hazards
        assert "VALUE_EXPRESSION_PRESERVATION" in hazards

    def test_iterable_self_reference_is_rejected(self):
        hazards = self._hazards(
            "d = {}\nfor k, v in d:\n    d[k] = v"
        )
        assert "SELF_REFERENCE" in hazards

    def test_key_scope_leak_is_rejected(self):
        """Test SCOPE_LEAK with dict comprehension."""
        hazards = self._hazards(
            "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v\nprint(k)"
        )
        assert "SCOPE_LEAK" in hazards

    def test_value_scope_leak_is_rejected(self):
        hazards = self._hazards(
            "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v\nprint(v)"
        )
        assert "SCOPE_LEAK" in hazards

    def test_key_shadowing_is_rejected(self):
        hazards = self._hazards(
            "k = 99\nd = {}\nfor k, v in [(1, 2)]:\n    d[k] = v"
        )
        assert "SCOPE_LEAK" in hazards

    def test_value_shadowing_is_rejected(self):
        hazards = self._hazards(
            "v = 99\nd = {}\nfor k, v in [(1, 2)]:\n    d[k] = v"
        )
        assert "SCOPE_LEAK" in hazards

    def test_closure_capture_is_rejected(self):
        hazards = self._hazards(
            "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v\n"
            "f = lambda: (k, v)"
        )
        assert "CLOSURE_CAPTURE" in hazards

    def test_identity_observation_is_rejected(self):
        hazards = self._hazards(
            "d = {}\nfor k, v in [(1, 2)]:\n    d[k] = v\nprint(id(d))"
        )
        assert "ALIASING" in hazards

    def test_async_loop_is_rejected(self):
        hazards = self._hazards(
            "async def f():\n"
            "    d = {}\n"
            "    async for k, v in [(1, 2)]:\n"
            "        d[k] = v"
        )
        assert "EXCEPTION_VISIBILITY" in hazards
        assert "PARTIAL_MUTATION" in hazards


class TestSafetyAnyAllLoop:
    """Safety tests for ANY_ALL_LOOP rule."""

    def test_safe_any_loop(self):
        """Test safe any() loop."""
        source = """found = False
for x in items:
    if x > 10:
        found = True
        break"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert len(hazards) == 0

    def test_any_loop_scope_leak(self):
        """Test SCOPE_LEAK with any() loop."""
        source = """found = False
for x in items:
    if x > 10:
        found = True
        break
print(x)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert any(h.hazard_type == "SCOPE_LEAK" for h in hazards)

    def test_any_loop_self_reference(self):
        """Test SELF_REFERENCE with any() loop."""
        source = """found = False
for x in found:
    if x > 10:
        found = True
        break"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert any(h.hazard_type == "SELF_REFERENCE" for h in hazards)


class TestSafetyIdentityCompare:
    """Safety tests for IDENTITY_COMPARE rule."""

    def test_identity_compare_always_safe(self):
        """Identity compare is always safe."""
        source = """if x == None:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert len(hazards) == 0

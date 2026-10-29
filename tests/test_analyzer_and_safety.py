"""Tests for kimiko.analyzer and kimiko.safety modules."""

import ast
import pytest
from kimiko.analyzer import CodeAnalyzer
from kimiko.safety import SafetyAnalyzer
from kimiko.models import RuleID, SafetyHazard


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
for x in items:
    result.append(x * 2)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert len(hazards) == 0

    def test_reused_loop_target_shadows_later_loop_body(self):
        """A later loop with the same target does not observe the first loop's leak."""
        source = """first = []
for item in values:
    first.append(item * 2)
second = []
for item in other:
    second.append(item * 2)"""
        candidates = CodeAnalyzer(source).find_candidates()
        safety = SafetyAnalyzer()
        for candidate in candidates:
            assert safety.check_candidate(candidate) == []

    def test_scope_leak_detected_after_reused_loop_target(self):
        """A real read after the later loop still blocks the transformation."""
        source = """first = []
for item in values:
    first.append(item * 2)
second = []
for item in other:
    second.append(item * 2)
print(item)"""
        candidates = CodeAnalyzer(source).find_candidates()
        safety = SafetyAnalyzer()
        last_hazards = safety.check_candidate(candidates[-1])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in last_hazards)

    def test_scope_leak_detected_inside_following_branch(self):
        """Uses nested in a following conditional are still found."""
        source = """result = []
for item in values:
    result.append(item * 2)
if enabled:
    print(item)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in hazards)

    def test_scope_leak_detected_inside_following_while(self):
        """Following while statements are scanned without attribute errors."""
        source = """result = []
for item in values:
    result.append(item * 2)
while enabled:
    print(item)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in hazards)

    def test_scope_leak_detected_in_empty_loop_else(self):
        """A following loop's else can observe the previous value when it is empty."""
        source = """result = []
for item in values:
    result.append(item * 2)
for item in empty:
    pass
else:
    print(item)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in hazards)

    def test_scope_leak_loop_var_used_after(self):
        """Test SCOPE_LEAK when loop variable used after loop."""
        source = """result = []
for x in items:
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

    def test_scope_leak_inside_enclosing_except_handler(self):
        source = """try:
    result = []
    for item in values:
        result.append(item)
except Exception:
    print(item)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in hazards)

    def test_scope_leak_inside_enclosing_finally(self):
        source = """try:
    result = []
    for item in values:
        result.append(item)
finally:
    print(item)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in hazards)

    def test_scope_leak_after_enclosing_if(self):
        source = """if enabled:
    result = []
    for item in values:
        result.append(item)
print(item)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in hazards)

    def test_scope_leak_inside_enclosing_with(self):
        source = """with context:
    result = []
    for item in values:
        result.append(item)
    print(item)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in hazards)

    def test_scope_leak_from_prior_closure(self):
        source = """def before():
    return item
result = []
for item in values:
    result.append(item)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in hazards)

    def test_closure_with_local_parameter_does_not_leak(self):
        source = """def before(item):
    return item
result = []
for item in values:
    result.append(item)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert hazards == []

    def test_scope_leak_nested_candidate_in_outer_loop(self):
        source = """for outer in outers:
    if enabled:
        result = []
        for item in values:
            result.append(item)
    print(item)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in hazards)

    def test_scope_leak_when_outer_loop_reuses_inner_variable_name(self):
        source = """for item in outers:
    result = []
    for item in values:
        result.append(item)
    print(item)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in hazards)

    def test_dynamic_locals_can_observe_loop_variable(self):

        source = """result = []
for item in values:
    result.append(item)
print(locals())"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in hazards)

    def test_aliased_dynamic_scope_builtin_can_observe_loop_variable(self):
        source = """result = []
for item in values:
    result.append(item)
observe = locals
print(observe())"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in hazards)

    def test_imported_dynamic_scope_builtin_can_observe_loop_variable(self):
        source = """from builtins import globals as observe
result = []
for item in values:
    result.append(item)
print(observe()["item"])"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in hazards)

    def test_dynamic_globals_in_nested_function_can_observe_loop_variable(self):
        source = """result = []
for item in values:
    result.append(item)
def observe():
    return globals()["item"]"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in hazards)

    def test_dynamic_dir_can_observe_loop_variable(self):
        source = """result = []
for item in values:
    result.append(item)
print(dir())"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in hazards)

    def test_augmented_assignment_observes_loop_variable(self):
        source = """item = 'prior'
result = []
for item in values:
    result.append(item)
item += '!'"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(hazard.hazard_type == "SCOPE_LEAK" for hazard in hazards)

    def test_exception_visible_target_in_handler(self):
        source = """result = ['prior']
try:
    result = []
    for item in boom():
        result.append(item)
except Exception:
    print(result)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "TARGET_OBSERVABILITY_UNPROVEN"
            for hazard in hazards
        )

    def test_exception_visible_target_during_partial_element_evaluation(self):
        source = """result = ['prior']
try:
    result = []
    for item in values:
        result.append(1 / item)
except ZeroDivisionError:
    print(result)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "TARGET_OBSERVABILITY_UNPROVEN"
            for hazard in hazards
        )

    def test_exception_visible_target_on_append_failure(self):
        source = """result = ['prior']
try:
    result = []
    for item in values:
        result.append(item)
except MemoryError:
    print(result)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "TARGET_OBSERVABILITY_UNPROVEN"
            for hazard in hazards
        )

    def test_exception_visible_target_in_finally(self):
        source = """try:
    result = []
    for item in values:
        result.append(item)
finally:
    print(result)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "TARGET_OBSERVABILITY_UNPROVEN"
            for hazard in hazards
        )

    def test_exception_visible_target_after_enclosing_with(self):
        source = """with context:
    result = []
    for item in values:
        result.append(item)
print(result)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "TARGET_OBSERVABILITY_UNPROVEN"
            for hazard in hazards
        )

    def test_exception_visible_target_captured_by_closure(self):
        source = """result = []
for item in values:
    result.append(item)
def later():
    return result"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "TARGET_OBSERVABILITY_UNPROVEN"
            for hazard in hazards
        )

    def test_normal_flow_target_use_is_allowed(self):
        source = """result = []
for item in values:
    result.append(item)
print(result)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert hazards == []

    def test_target_and_loop_variable_conflict(self):
        source = """result = []
for result in values:
    result.append(1)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "TARGET_LOOP_VARIABLE_CONFLICT"
            for hazard in hazards
        )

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


class TestSafetyDictGet:
    """Safety tests for DICT_GET rule."""

    def test_unproven_mapping_assigned_by_call_is_blocked(self):
        source = """d = CustomMapping()
if key in d:
    val = d[key]
else:
    val = 0"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "MAPPING_TYPE_UNPROVEN"
            for hazard in hazards
        )

    def test_parameter_mapping_is_blocked(self):
        source = """def lookup(d, key):
    if key in d:
        val = d[key]
    else:
        val = 0
    return val"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "MAPPING_TYPE_UNPROVEN"
            for hazard in hazards
        )

    def test_custom_key_hash_and_equality_are_blocked(self):
        source = """class Key:
    def __init__(self):
        self.hash_calls = 0

    def __hash__(self):
        self.hash_calls += 1
        return 1

    def __eq__(self, other):
        return self is other

key = Key()
d = {'a': 1}
if key in d:
    val = d[key]
else:
    val = 0"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "KEY_BEHAVIOR_UNPROVEN"
            for hazard in hazards
        )

    def test_custom_key_hash_exception_is_blocked(self):
        source = """class Key:
    def __hash__(self):
        raise RuntimeError('hash failed')

key = Key()
d = {'a': 1}
if key in d:
    val = d[key]
else:
    val = 0"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "KEY_BEHAVIOR_UNPROVEN"
            for hazard in hazards
        )

    def test_custom_stored_dict_key_is_blocked(self):
        source = """class Key:
    def __hash__(self):
        return 1

    def __eq__(self, other):
        return False

d = {Key(): 1}
if 'a' in d:
    val = d['a']
else:
    val = 0"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "KEY_BEHAVIOR_UNPROVEN"
            for hazard in hazards
        )

    def test_dict_unpacking_makes_key_behavior_unproven(self):
        source = """base = {'a': 1}
d = {**base}
if 'a' in d:
    val = d['a']
else:
    val = 0"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "KEY_BEHAVIOR_UNPROVEN"
            for hazard in hazards
        )

    def test_unbound_key_is_blocked(self):
        source = """d = {'a': 1}
if key in d:
    val = d[key]
else:
    val = 0"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "KEY_BEHAVIOR_UNPROVEN"
            for hazard in hazards
        )

    def test_key_bound_to_nonconstant_is_blocked(self):
        source = """d = {'a': 1}
key = make_key()
if key in d:
    val = d[key]
else:
    val = 0"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "KEY_BEHAVIOR_UNPROVEN"
            for hazard in hazards
        )

    def test_key_bound_to_constant_is_safe(self):
        source = """d = {'a': 1}
key = 'a'
if key in d:
    val = d[key]
else:
    val = 0"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert hazards == []

    def test_constant_key_present_and_missing_are_safe(self):
        for key_literal in ("'a'", "'b'"):
            source = f"""d = {{'a': 1}}
if {key_literal} in d:
    val = d[{key_literal}]
else:
    val = 0"""
            candidates = CodeAnalyzer(source).find_candidates()
            hazards = SafetyAnalyzer().check_candidate(candidates[0])
            assert hazards == []

    def test_rebound_mapping_is_blocked(self):
        source = """d = {}
d = CustomMapping()
if key in d:
    val = d[key]
else:
    val = 0"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "MAPPING_TYPE_UNPROVEN"
            for hazard in hazards
        )

    def test_intervening_call_blocks_mapping_proof(self):
        source = """d = {'a': 1}
rebind_global_d()
if key in d:
    val = d[key]
else:
    val = 0"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "MAPPING_TYPE_UNPROVEN"
            for hazard in hazards
        )

    def test_intervening_call_assignment_blocks_mapping_proof(self):
        source = """d = {'a': 1}
key = make_key()
if key in d:
    val = d[key]
else:
    val = 0"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "MAPPING_TYPE_UNPROVEN"
            for hazard in hazards
        )

    def test_pure_intervening_binding_keeps_mapping_proof(self):
        source = """d = {'a': 1}
key = 'a'
if key in d:
    val = d[key]
else:
    val = 0"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert hazards == []

    def test_set_default_with_unhashable_element_is_blocked(self):
        source = """d = {}
if key in d:
    val = d[key]
else:
    val = {[]}"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "EAGER_EVALUATION_HAZARD"
            for hazard in hazards
        )

    def test_dict_default_with_unhashable_key_is_blocked(self):
        source = """d = {}
if key in d:
    val = d[key]
else:
    val = {[]: 1}"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "EAGER_EVALUATION_HAZARD"
            for hazard in hazards
        )

    def test_safe_dict_get_constant_default(self):
        """Test safe dict.get with constant default."""
        source = """d = {'a': 1}
key = 'a'
if key in d:
    val = d[key]
else:
    val = 0"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert len(hazards) == 0

    def test_safe_dict_get_empty_list_default(self):
        """Test safe dict.get with empty list default."""
        source = """d = {'a': 1}
key = 'a'
if key in d:
    val = d[key]
else:
    val = []"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert len(hazards) == 0

    def test_unsafe_dict_get_simple_name_default(self):
        """An unbound Name default is unsafe because .get() evaluates it eagerly."""
        source = """d = {'a': 1}
if key in d:
    val = d[key]
else:
    val = default_val"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "EAGER_EVALUATION_HAZARD"
            for hazard in hazards
        )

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
        candidates[0].metadata["key_node"] = ast.Call(func=ast.Name(id="get_key", ctx=ast.Load()), args=[], keywords=[])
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
        candidates[0].metadata["dict_node"] = ast.Call(func=ast.Name(id="get_dict", ctx=ast.Load()), args=[], keywords=[])
        hazards = safety.check_candidate(candidates[0])
        reevaluation = [h for h in hazards if h.hazard_type == "EXPRESSION_REEVALUATION_HAZARD"]
        assert len(reevaluation) >= 1


class TestSafetyListToSetIn:
    """Safety tests for LIST_TO_SET_IN rule."""

    def test_unknown_left_operand_is_blocked(self):
        source = """if x in [1, 2, 3]:
    pass"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "UNHASHABLE_LEFT_OPERAND"
            for hazard in hazards
        )

    def test_unhashable_left_operand_is_blocked(self):
        source = """if [] in [1, 2, 3]:
    pass"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "UNHASHABLE_LEFT_OPERAND"
            for hazard in hazards
        )

    def test_custom_hash_and_equality_left_operand_is_blocked(self):
        source = """class Weird:
    def __hash__(self):
        return 1

    def __eq__(self, other):
        return False

w = Weird()
if w in [1, 2, 3]:
    pass"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "UNHASHABLE_LEFT_OPERAND"
            for hazard in hazards
        )

    def test_duplicate_constants_are_safe_with_constant_left(self):
        source = """if 2 in [1, 2, 2, 3]:
    pass"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert hazards == []

    def test_empty_list_membership_is_not_candidate(self):
        source = """if 2 in []:
    pass"""
        candidates = CodeAnalyzer(source).find_candidates()
        assert candidates == []

    def test_safe_hashable_constants(self):
        """Test safe conversion with a hashable constant left operand."""
        source = """if 2 in [1, 2, 3]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert len(hazards) == 0

    def test_safe_string_constants(self):
        """Test safe conversion with string constants."""
        source = """if 'a' in ['a', 'b', 'c']:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert len(hazards) == 0

    def test_safe_tuple_of_constants(self):
        """Test safe conversion with tuples of constants."""
        source = """if (1, 2) in [(1, 2), (3, 4), (5, 6)]:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert len(hazards) == 0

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
for x in items:
    result.append(x * 2)

# Unsafe loop (scope leak)
result2 = []
for y in items:
    result2.append(y)
print(y)

# Safe dict get
d = {'a': 1}
key = 'a'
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
if 3 in [1, 2, 3]:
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
        # Expect 3 safe: loop1, dict_get1, list_to_set1
        assert safe_count == 3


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

    def test_all_loop_async(self):
        """Test async for loop with all()."""
        source = """async def f():
    all_ok = True
    async for x in items:
        if x <= 0:
            all_ok = False
            break"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        assert len(candidates) == 1
        c = candidates[0]
        assert c.rule_id == RuleID.ANY_ALL_LOOP
        assert c.metadata["is_async"] is True
        assert c.metadata["is_any"] is False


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
        """Test safe set comprehension."""
        source = """s = set()
for x in items:
    s.add(x * 2)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert len(hazards) == 0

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

    def test_set_comp_exception_visible_target(self):
        source = """try:
    s = set()
    for x in items:
        s.add(x)
except Exception:
    print(s)"""
        candidates = CodeAnalyzer(source).find_candidates()
        hazards = SafetyAnalyzer().check_candidate(candidates[0])
        assert any(
            hazard.hazard_type == "TARGET_OBSERVABILITY_UNPROVEN"
            for hazard in hazards
        )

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


class TestSafetyDictComp:
    """Safety tests for DICT_COMP rule."""

    def test_safe_dict_comp(self):
        """Test safe dict comprehension."""
        source = """d = {}
for k, v in items:
    d[k] = v * 2"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert len(hazards) == 0

    def test_dict_comp_scope_leak(self):
        """Test SCOPE_LEAK with dict comprehension."""
        source = """d = {}
for k, v in items:
    d[k] = v
print(k)"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert any(h.hazard_type == "SCOPE_LEAK" for h in hazards)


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

    def test_identity_compare_blocked_without_type_information(self):
        """Equality and identity may dispatch to different user-defined methods."""
        source = """if x == None:
    pass"""
        analyzer = CodeAnalyzer(source)
        candidates = analyzer.find_candidates()
        safety = SafetyAnalyzer()
        hazards = safety.check_candidate(candidates[0])
        assert len(hazards) == 1
        assert hazards[0].hazard_type == "TYPE_DEPENDENT_COMPARISON"
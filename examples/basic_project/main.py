"""Small analysis-only example for CoShift.

The loop is a candidate for the loop-to-comprehension rule. The rule is stable
and enabled by default, but because the iterable is a bare name rather than a
literal, the safety analysis blocks this rewrite. CoShift can report the
candidate and its policy state without applying it.

This file is not executed by CoShift or by the test suite.
"""

items = [1, 2, 3]
doubled = []
for item in items:
    doubled.append(item * 2)

print(doubled)

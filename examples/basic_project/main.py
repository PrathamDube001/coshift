"""Small analysis-only example for Kimiko.

The loop is a candidate for the quarantined loop-to-comprehension rule. Kimiko
can report the candidate and its policy state, but cannot currently apply the
rewrite through the public policy gate.

This file is not executed by Kimiko or by the test suite.
"""

items = [1, 2, 3]
doubled = []
for item in items:
    doubled.append(item * 2)

print(doubled)

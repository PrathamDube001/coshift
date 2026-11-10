# Basic Project Example

This example is intended for static inspection only. Kimiko may identify the
loop in `main.py` as a candidate for `loop_to_comprehension`, but the rule is
quarantined and cannot be applied through the current public policy gate.

From the repository root:

```bash
kimiko check examples/basic_project/main.py
kimiko diff examples/basic_project/main.py
kimiko apply examples/basic_project/main.py --dry-run
```

No command above writes to `main.py`.

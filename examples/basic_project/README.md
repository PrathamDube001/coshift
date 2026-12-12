# Basic Project Example

This example is intended for static inspection only. CoShift may identify the
loop in `main.py` as a candidate for `loop_to_comprehension`. The rule is now
stable and enabled by default, but this candidate iterates over a bare name
rather than a literal iterable, so the safety analysis still blocks the rewrite.

From the repository root:

```bash
coshift check examples/basic_project/main.py
coshift diff examples/basic_project/main.py
coshift apply examples/basic_project/main.py --dry-run
```

No command above writes to `main.py`.

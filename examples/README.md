# Examples

This directory contains small, analysis-only examples. They are not executed by
the automated test suite and are not claims that a transformation is safe or
enabled.

The current production policy quarantines all seven transformation rules, so an
example can demonstrate candidate detection and blocking behavior but cannot
produce an applicable transformation through the public gate.

Try an example from the repository root:

```bash
kimiko check examples/basic_project/main.py
kimiko diff examples/basic_project/main.py
```

`diff` and `check` are read-only. `apply --dry-run` also only reviews:

```bash
kimiko apply examples/basic_project/main.py --dry-run
```

Do not expect an actual rewrite while every rule remains quarantined.

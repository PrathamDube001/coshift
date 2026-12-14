# Examples

This directory contains small, analysis-only examples. They are not executed by
the automated test suite and are not claims that a transformation is safe or
enabled.

`LOOP_TO_COMP`, `LIST_TO_SET_IN`, `SET_COMP`, `DICT_COMP`, and
`ANY_ALL_LOOP` are production-qualified and enabled by default within their
narrow domains. The other two transformation rules remain quarantined, so their
examples can demonstrate candidate detection and blocking behavior but cannot
produce an applicable transformation through the public gate.

Try an example from the repository root:

```bash
coshift check examples/basic_project/main.py
coshift diff examples/basic_project/main.py
```

`diff` and `check` are read-only. `apply --dry-run` also only reviews:

```bash
coshift apply examples/basic_project/main.py --dry-run
```

Do not expect an actual rewrite from a quarantined rule.

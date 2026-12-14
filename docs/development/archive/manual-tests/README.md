# Historical Manual Tests and Corpus

These files are preserved for historical review and manual investigation. They
are **not** collected by the maintained pytest suite because they live outside
`tests/` and `pytest` is configured with `testpaths = ["tests"]`.

- `test_quarantine_comprehensive.py` - manual quarantine enforcement walkthrough.
- `test_unicode.py` - manual Unicode offset inspection helper.
- `test_writer_audit.py` - early writer audit script; predates the current
  `trusted_root` writer API and should be adapted before use.
- `test_file.py` - small manual analysis sample.
- `corpus/torture_*.py` - analysis-input corpus covering async, encoding,
  layout, and semantic edge cases. Some contain intentionally invalid or unsafe
  patterns and must not be executed as ordinary project code.
- `fixtures/test_dir/` - small manual discovery fixture. `b.py` intentionally
  contains invalid syntax.

The maintained security tests for these areas are under `tests/`, including
`tests/test_writer.py`, `tests/test_apply_security.py`, and the isolation test
suites.

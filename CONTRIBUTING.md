# Contributing to CoShift

CoShift is a conservative static-analysis project. Contributions must preserve
its fail-closed behavior and its existing security boundaries.

## Development Setup

Python `3.10` or newer is required by `pyproject.toml`. The recommended workflow
uses [uv](https://docs.astral.sh/uv/):

```bash
git clone https://github.com/PrathamDube001/coshift.git
cd coshift
uv sync --extra dev
uv run coshift --help
```

A conventional virtual environment also works:

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# POSIX:   source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
coshift --help
```

`requirements-dev.txt` is provided as a convenience for environments that install
development tooling separately.

## Validation

Run the maintained test suite and static checks from the repository root:

```bash
uv run pytest -q
uv run ruff check coshift tests
uv run mypy coshift
uv lock --check
git diff --check
```

The current Windows validation baseline is:

```text
1446 passed, 45 skipped
```

Skips are expected for platform-specific POSIX, Windows symlink-privilege, and
native-ABI tests. Do not remove or broadly skip a security test to make a run
pass. If a platform-specific test cannot run locally, report that clearly rather
than treating it as executed.

Focused checks that are useful while developing:

```bash
uv run pytest -q tests/test_security.py tests/test_policy.py tests/test_rules.py
uv run pytest -q tests/test_apply_security.py tests/test_writer.py
uv run pytest -q tests/test_isolation_conformance.py tests/test_isolation_evidence.py
uv run pytest -q tests/test_isolation_identity.py tests/test_isolation_probe.py
uv run pytest -q tests/test_isolation_snapshot.py
```

The isolation and Apply security suites above are maintained tests. They are
not optional just because dynamic verification is currently deferred.

## Repository Layout

- `coshift/` - production source, including the deferred `coshift/isolation/`
  subsystem.
- `tests/` - maintained automated tests. `pytest` collects this directory.
- `docs/architecture/` - architecture and threat-model documents.
- `docs/audits/` - audit, review, remediation, and source-review archives.
- `docs/development/implementation-reports/` - milestone implementation records.
- `docs/development/archive/` - preserved historical manual utilities and
  torture-test corpus. These scripts are not collected by pytest and are not
  maintained as part of the current test suite.
- `examples/` - small analysis examples. They are not executed by the test suite.

## Engineering Rules

1. **Preserve conservative behavior.** Uncertainty must block a transformation,
   not enable it. Only `LOOP_TO_COMP`, `LIST_TO_SET_IN`, `SET_COMP`,
   `DICT_COMP`, and `ANY_ALL_LOOP` are production-qualified and enabled by
   default; the other two current rules remain quarantined and default-disabled.
2. **Never execute analyzed source.** Do not add `exec()`, `eval()`, dynamic
   imports, subprocess execution, or an isolation runner to the normal analysis
   path.
3. **Respect import boundaries.** Core modules must not import
   `coshift.isolation`. The isolation package must not import core modules.
   Neither area may use `subprocess`, `ctypes`, or `multiprocessing`.
4. **Keep policy in depth.** The transformer, verifier, and CLI must continue to
   enforce policy; a direct library caller must not be able to bypass quarantine.
5. **Add positive and negative tests.** Every module change should cover both
   safe/allowed and unsafe/blocked behavior.
6. **Preserve evidence and documentation.** Do not overwrite audit records,
   review findings, or source-review archives. Add a new report instead when a
   later milestone supersedes an earlier one.
7. **Do not enable dynamic verification.** No production approval manifest or
   approved backend ships with the project. Test-only fakes must remain confined
   to tests.
8. **Keep the lockfile synchronized.** If dependencies change, run `uv lock` and
   include the resulting `uv.lock` change. Do not arbitrarily change the package
   version or Python compatibility.

## Code Style

- Use type hints and `from __future__ import annotations` for new modules.
- Keep `mypy` clean under the strict configuration in `pyproject.toml`.
- Follow the existing Ruff configuration.
- Prefer small, explicit functions and fail-closed error handling.
- Do not add broad exception swallowing. If a security boundary cannot establish
  its precondition, fail with a clear reason.
- Do not commit caches, virtual environments, review-extraction directories, or
  damaged backups; `.gitignore` covers the common cases.

## Security Reports

If you find a security issue, document the affected boundary, reproduction
steps, expected behavior, and actual behavior. Do not include secrets, private
keys, or analyzed-source execution traces. Keep existing audit material intact
and place new review material under an appropriate `docs/audits/` subdirectory.

## License

By contributing, you agree that your contributions are licensed under the MIT
License in `LICENSE`.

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

## Running CoShift Validation Tools

CoShift's validation mode invokes external Ruff, MyPy, and Pytest executables.
These tools must be installed separately and discoverable on `PATH`; CoShift
does not install or bundle them. The development extra includes Ruff, MyPy, and
Pytest for contributors, but validation commands still resolve the executables
from `PATH` at runtime, so activate the environment or add the executable
directory to `PATH`.

From the repository root, run:

```bash
coshift lint .
coshift typecheck .
coshift tester .
coshift check . --tools lint,typecheck
coshift check . --tools lint,typecheck,tester
```

`coshift lint` delegates to Ruff, `coshift typecheck` delegates to MyPy, and
`coshift tester` delegates to Pytest; CoShift manages the workflow and reporting
without reimplementing those tools. Selected tools run sequentially, once each,
in the requested order. Pytest runs only when explicitly selected. CoShift runs
each tool once with `shell=False`, never installs tools, never applies fixes, and
never changes Pytest configuration. On Windows, only real `.exe` executables are
accepted and shell wrappers are rejected.

Use `--timeout SECONDS` for a per-tool timeout (default `300` seconds) and
`--json` for a schema-version `1.0` validation report. The canonical published
schema is at `docs/schemas/validation-report-v1.schema.json`, with consumer
validation notes in `docs/schemas/README.md`. Installed wheel and
source-distribution copies also include the identical schema as the package
resource `coshift.validation:schemas/validation-report-v1.schema.json`, which
can be read with `importlib.resources.files("coshift.validation")`.

## Tests and Quality Checks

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
1873 passed, 45 skipped
```

Skips are expected in the current Windows environment, but they are not all
platform-specific. The 45 skips comprise:

- 18 symlink/junction privilege restrictions;
- 10 POSIX-only isolation contract tests;
- 8 POSIX writer/descriptor tests (seven class-level descriptor tests and one
  Windows-skipped POSIX mode-bit test);
- 1 Windows chmod-permission restriction;
- 1 FIFO creation unavailable on Windows;
- 5 intentional placeholder security tests;
- 1 keyboard-interrupt test setup limitation;
- 1 analyzer call-key-shape skip.

No native-ABI skip occurred on this host. Do not remove or broadly skip a
security test to make a run pass. If a platform-specific test cannot run
locally, report that clearly rather than treating it as executed.

Focused checks that are useful while developing:

```bash
uv run pytest -q tests/test_security.py tests/test_policy.py tests/test_rules.py
uv run pytest -q tests/test_apply_security.py tests/test_writer.py
uv run pytest -q tests/test_cli_validation.py tests/test_validation_reporting.py tests/test_validation_schema.py
uv run pytest -q tests/test_validation_boundaries.py tests/test_validation_engine.py tests/test_validation_runner.py tests/test_validation_tools.py
uv run pytest -q tests/test_isolation_conformance.py tests/test_isolation_evidence.py
uv run pytest -q tests/test_isolation_identity.py tests/test_isolation_probe.py
uv run pytest -q tests/test_isolation_snapshot.py
```

The validation boundary, schema, and Apply security suites above are maintained
tests. They are not optional just because dynamic verification is currently
deferred. When changing validation JSON reporting, keep
`docs/schemas/validation-report-v1.schema.json` synchronized with the emitted
schema version `1.0` contract, keep the packaged copy at
`coshift/validation/schemas/validation-report-v1.schema.json` byte-for-byte
identical, and update `tests/test_validation_schema.py`.
Do not silently change the published schema contract; a breaking report change
requires a schema version change and corresponding compatibility tests.

## Repository Layout

- `coshift/` - production source, including the explicit
  `coshift/validation/` subsystem and the deferred `coshift/isolation/`
  subsystem.
- `tests/` - maintained automated tests. `pytest` collects this directory.
- `docs/architecture/` - architecture and threat-model documents.
- `docs/audits/` - audit, review, remediation, and source-review archives.
- `docs/development/implementation-reports/` - milestone implementation records.
- `docs/development/archive/` - preserved historical manual utilities and
  torture-test corpus. These scripts are not collected by pytest and are not
  maintained as part of the current test suite.
- `docs/schemas/` - published machine-readable JSON Schema contracts, including
  the validation report schema v1.0, and consumer validation notes.
- `examples/` - small analysis examples. They are not executed by the test suite.

## Engineering Rules

1. **Preserve conservative behavior.** Uncertainty must block a transformation,
   not enable it. Only `LOOP_TO_COMP`, `LIST_TO_SET_IN`, `SET_COMP`,
   `DICT_COMP`, and `ANY_ALL_LOOP` are production-qualified and enabled by
   default; the other two current rules remain quarantined and default-disabled.
2. **Never execute analyzed source.** Do not add `exec()`, `eval()`, dynamic
   imports, subprocess execution, or an isolation runner to the normal
   optimization analysis path. Validation mode is separate and invokes only the
   explicitly selected external tools through the validation runner.
3. **Respect import boundaries.** Core optimization modules must not import
   `coshift.isolation`. Only `cli.py` may import and orchestrate
   `coshift.validation`. The validation package must not import optimization
   modules (`coshift.models`, `rules`, `policy`, `analyzer`, `safety`,
   `transformer`, `verifier`, `preview`), `cli.py`, or `isolation`; it may import
   the standard library, other `coshift.validation` modules, and
   `coshift.discovery`. The isolation package must not import core modules or
   validation modules. `coshift/validation/runner.py` is the **sole** permitted
   subprocess boundary and must invoke tools with `shell=False`; all other
   modules must not import `subprocess`, `ctypes`, or `multiprocessing`, and no
   module may execute analyzed source.
4. **Keep validation explicit and separated.** Pytest runs only when explicitly
   selected. Validation must never install tools, apply fixes, write source
   files, or reinterpret or replace raw tool output. Reporting helpers remain
   pure formatting/serialization code. Keep the canonical published validation
   JSON schema in `docs/schemas/validation-report-v1.schema.json` synchronized
   with the emitted schema version `1.0` contract, and keep the packaged copy
   under `coshift/validation/schemas/` byte-for-byte identical.
5. **Keep policy in depth.** The transformer, verifier, and CLI must continue to
   enforce policy; a direct library caller must not be able to bypass quarantine.
6. **Add positive and negative tests.** Every module change should cover both
   safe/allowed and unsafe/blocked behavior.
7. **Preserve evidence and documentation.** Do not overwrite audit records,
   review findings, or source-review archives. Add a new report instead when a
   later milestone supersedes an earlier one.
8. **Do not enable dynamic verification.** No production approval manifest or
   approved backend ships with the project. Test-only fakes must remain confined
   to tests.
9. **Keep the lockfile synchronized.** If dependencies change, run `uv lock` and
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

# Changelog

All notable changes to CoShift are recorded here. CoShift is currently a
pre-release alpha project; the packaged version is `0.2.0`. The `0.2.0` notes
describe the prepared release candidate and do not imply publication.

## 0.2.0

### Added

- Project-first interactive CLI: working-directory discovery, file/folder
  listing, selection, explicit confirmation, and read-only static analysis.
- Post-analysis actions for Re-check, Diff review, Apply review, and Quit.
- Developer-native commands: read-only `coshift tree`, analytical whole-project
  `coshift scan`, read-only `coshift review FILE`, and optional-path
  `coshift apply`. `coshift interactive` is an explicit alias for the existing
  bare interactive workflow.
- `coshift scan --list` compatibility mode preserves the previous discovery-only
  listing output.
- Apply review and explicit approval flow with a policy boundary before writes.
- Handle-relative atomic writer support for Windows and POSIX, including
  regular-file, identity, containment, and reparse-point checks.
- Isolation infrastructure: validated contracts, signed approval loading,
  capability probes, evidence/conformance helpers, a permanently unavailable
  null backend, and a deny-by-default dynamic verification gate.
- Explicit validation integration for Ruff lint, MyPy typecheck, and Pytest:
  `coshift lint PATH`, `coshift typecheck PATH`, `coshift tester PATH`, and
  `coshift check PATH --tools ...`. Validation delegates lint analysis to Ruff,
  type checking to MyPy, and test execution to Pytest; CoShift manages the
  workflow and reporting without bundling, installing, or reimplementing those
  tools. Validation is never implicit, Pytest runs only when explicitly
  selected, and raw tool stdout/stderr remain separate and verbatim. Selected
  tools run sequentially, once each, in requested order. Validation adds no fix
  flags and does not automatically modify source files.
- Validation CLI behavior remains distinct from optimization: `coshift check
  PATH` without `--tools` continues to perform optimization analysis, while
  `coshift check PATH --tools ...` enters validation mode. Validation reports
  distinguish success (`0`), validation failure (`1`), usage errors (`2`), and
  interruption (`130`).
- Structured validation JSON reports with schema version `1.0`, requested with
  `--json`, covering target context, normalized selected tools, per-tool results,
  discovery issues, errors, and interruption state. Validation JSON uses
  `schema_version: "1.0"` and `mode: "validation"` and remains distinct from the
  legacy optimization JSON report emitted by `coshift check PATH --json` without
  `--tools`. The canonical machine-readable schema is published at
  `docs/schemas/validation-report-v1.schema.json` with consumer validation notes
  under `docs/schemas/`, and an identical packaged copy ships in wheel and
  source distributions as the `coshift.validation` package resource
  `schemas/validation-report-v1.schema.json`.
- Configurable per-tool validation timeouts via `--timeout SECONDS` (default
  `300` seconds), including `timeout` status reporting, partial output capture,
  and direct-child termination and reaping. Descendant processes are not tracked
  or terminated.
- Improved deterministic validation terminal diagnostics for target context,
  discovery errors/skipped/excluded paths, missing tools, timeouts, Pytest
  no-tests results, execution errors/failures, and incomplete runs, plus color
  support for CoShift-owned validation text only (`NO_COLOR` respected; raw tool
  output and JSON remain unchanged).
- Repository documentation index, implementation-report archive, curated
  examples, MIT license, contribution guide, and automated-test baseline.

### Changed

- Renamed the project, distribution, Python import package, and terminal command
  from Kimiko to CoShift. The packaged version for this release is `0.2.0`.
  Existing `.kimiko/backups/` content is retained as the backup root, and both
  `.kimiko` and `.coshift` directories are excluded from project discovery.
- `coshift scan` now performs a whole-project analytical scan and classifies
  files as reviewable, no eligible proposal, or incomplete/failed analysis.
  The previous discovery-only output is available through `coshift scan --list`.
- `coshift apply` accepts an optional path and defaults to the current project
  root. Explicit-path behavior, exact change review, explicit approval,
  revalidation, atomic writing, and `.kimiko/backups/` behavior are unchanged.
- Packaging metadata now uses the SPDX `MIT` license expression with explicit
  `LICENSE` file inclusion, and the development extra aligns Pytest with
  `requirements-dev.txt` at `pytest>=8.0.0`.
- Windows remains the validated platform for `0.2.0`; Linux and macOS/POSIX
  behavior remains unvalidated for this release.

### Fixed

- Re-check now preserves the original project name and displays exactly one
  analysis summary using the original confirmed root and file selection.
- Re-check failures remain visible in the result summary and propagate to the
  command exit status without modifying source files.
- Windows writer ABI declarations now use a 32-bit `BOOL` for `CloseHandle` and
  explicitly model 64-bit native types.
- Windows destination checks reject non-regular destination files while
  preserving descriptor cleanup.
- Single-file Apply and `--backup` now work when the project is addressed through
  a Windows 8.3 short path. Trusted-root containment reconciles short-name and
  canonical ancestor spellings while keeping destinations outside the root
  rejected.

### Security

- `LOOP_TO_COMP`, `LIST_TO_SET_IN`, `SET_COMP`, `DICT_COMP`, and
  `ANY_ALL_LOOP` are production-qualified and enabled by default within their
  narrow domains; the other two transformation rules remain quarantined and
  disabled by default.
- Static evidence remains the only evidence mode that can authorize
  application.
- Dynamic verification and isolated execution remain unavailable and are not
  wired into the CLI.
- Normal analysis never executes analyzed source.
- Validation delegates only to separately installed external tools discovered on
  `PATH`; missing tools are reported as `missing_tool` and are not automatically
  installed. Validation does not add fix flags or automatically modify source
  files.
- Apply writer checks are not a claim of race-free containment. Trusted roots
  must not be writable or renamable by an attacker; documented residual races
  remain in the security reports.

## Milestone History

- **M0.1-M0.5** - Security and correctness hardening; deny-by-default policy,
  sealed evidence, conservative safety analysis, and quarantine for all rules.
- **M1.1** - Isolation contracts, approval model, null backend, and deny gate.
- **M1.2.x** - Adversarial isolation coverage and audit remediation.
- **M1.3-M1.4** - Isolation capability investigation, probe qualification,
  independent audit, evidence-contract hardening, and isolation threat model.
- **M1.5.0** - Comprehensive CLI audit.
- **M1.5.1.x** - Safe discovery, listing/selection, explicit confirmation,
  interactive startup, analysis integration, and review remediation.
- **M1.5.2.x** - Apply review/approval workflow, apply security tests, and
  writer containment hardening.
- **M1.5.3.2.1** - Re-check reporting correction and regression coverage.

## Validation Baseline

At the time of this documentation update, the maintained automated suite
reports:

```text
1873 passed, 45 skipped
```

Of the 45 skipped tests, 38 are platform/environment-related: 18 symlink/junction
privilege restrictions, 10 POSIX-only isolation contract tests, 8 POSIX
writer/descriptor tests (seven class-level descriptor tests and one
Windows-skipped POSIX mode-bit test), 1 Windows chmod-permission restriction,
and 1 Windows FIFO-creation skip. The remaining 7 are non-platform skips: 5
intentional placeholder security tests, 1 keyboard-interrupt test setup
limitation, and 1 analyzer call-key-shape skip. No native-ABI skip occurred on
this host. This is a validation baseline, not a claim that every skip is
platform-specific or that every platform-specific test has been executed
everywhere.

# Changelog

All notable changes to Kimiko are recorded here. Kimiko is currently a
pre-release alpha project; the packaged version remains `0.1.0`.

## Unreleased

### Added

- Project-first interactive CLI: working-directory discovery, file/folder
  listing, selection, explicit confirmation, and read-only static analysis.
- Post-analysis actions for Re-check, Diff review, Apply review, and Quit.
- Apply review and explicit approval flow with a policy boundary before writes.
- Handle-relative atomic writer support for Windows and POSIX, including
  regular-file, identity, containment, and reparse-point checks.
- Isolation infrastructure: validated contracts, signed approval loading,
  capability probes, evidence/conformance helpers, a permanently unavailable
  null backend, and a deny-by-default dynamic verification gate.
- Repository documentation index, implementation-report archive, curated
  examples, MIT license, contribution guide, and automated-test baseline.

### Fixed

- Re-check now preserves the original project name and displays exactly one
  analysis summary using the original confirmed root and file selection.
- Re-check failures remain visible in the result summary and propagate to the
  command exit status without modifying source files.
- Windows writer ABI declarations now use a 32-bit `BOOL` for `CloseHandle` and
  explicitly model 64-bit native types.
- Windows destination checks reject non-regular destination files while
  preserving descriptor cleanup.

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

At the time of this repository cleanup, the maintained automated suite reports:

```text
970 passed, 40 skipped
```

The skipped tests are platform-specific POSIX, Windows-privilege, and native
ABI checks that cannot execute in the current Windows environment. This is a
validation baseline, not a claim that every platform-specific test has been
executed everywhere.

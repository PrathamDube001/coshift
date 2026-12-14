# Changelog

All notable changes to CoShift are recorded here. CoShift is currently a
pre-release alpha project; the packaged version remains `0.1.0`.

## Unreleased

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
- Repository documentation index, implementation-report archive, curated
  examples, MIT license, contribution guide, and automated-test baseline.

### Changed

- Renamed the project, distribution, Python import package, and terminal command
  from Kimiko to CoShift. The packaged version remains `0.1.0`. Existing
  `.kimiko/backups/` content is retained as the backup root, and both `.kimiko`
  and `.coshift` directories are excluded from project discovery.
- `coshift scan` now performs a whole-project analytical scan and classifies
  files as reviewable, no eligible proposal, or incomplete/failed analysis.
  The previous discovery-only output is available through `coshift scan --list`.
- `coshift apply` accepts an optional path and defaults to the current project
  root. Explicit-path behavior, exact change review, explicit approval,
  revalidation, atomic writing, and `.kimiko/backups/` behavior are unchanged.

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
1446 passed, 45 skipped
```

The skipped tests are platform-specific POSIX, Windows-privilege, and native
ABI checks that cannot execute in the current Windows environment. This is a
validation baseline, not a claim that every platform-specific test has been
executed everywhere.

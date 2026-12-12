# CoShift

**Conservative Python code analysis and optimization tool.**

> **Core Principle:** *"Correctness first, optimization second. Never make code shorter at the cost of changing its intended behavior."*

CoShift parses Python source with the standard-library `ast` module, detects a
small set of candidate rewrites, checks rule-specific safety hazards, and applies
only policy-cleared transformations that pass static verification. It is
deliberately conservative: uncertainty blocks a transformation rather than
enabling it.

*Code evolves. Behavior stays.*

CoShift is currently a pre-release alpha project. It is not a formal proof
system, does not claim complete security, and does not execute analyzed source.

> **Migration note:** CoShift was previously named Kimiko. The Python import
> package and terminal command are now `coshift`. Existing project backups under
> `.kimiko/backups/` remain in place and are still used by this release.

## Current Status

- The interactive project-first CLI, selection, confirmation, read-only
  analysis, Re-check, Diff review, and Apply review workflows are implemented.
- The developer-native commands `coshift tree`, analytical `coshift scan`,
  read-only `coshift review FILE`, and optional-path `coshift apply` are
  implemented. Bare `coshift` and `coshift interactive` share the same interactive
  handler.
- The Apply path has a policy boundary, explicit approval, and a handle-relative
  atomic writer with Windows and POSIX implementations; Windows is the validated
  platform for this release.
- **LIST_TO_SET_IN, SET_COMP, LOOP_TO_COMP, DICT_COMP, and ANY_ALL_LOOP are stable and enabled by default within their documented narrow domains; the other two transformation rules remain quarantined and disabled by default.**
  Quarantined rules cannot currently be enabled through the public policy gate.
- Verification is static-only. Analyzed source is never executed in the normal
  workflow.
- Dynamic verification and isolated execution remain deferred. No real isolation
  backend, runner, production approval manifest, or dynamic CLI command ships.
- The current Windows validation baseline is **1446 passed, 45 skipped**. Skips
  are platform-specific POSIX, Windows symlink-privilege, and native-ABI tests.

## Safety and Scope

CoShift does **not** claim:

- formal equivalence for arbitrary Python programs;
- race-free filesystem containment in every adversarial environment;
- complete isolation from hostile analyzed code;
- that static verification proves all runtime behavior.

Static evidence is useful, but it is not a formal proof. The writer's
handle-relative checks reduce path-substitution risk, but they are not a
replacement for a protected trusted root. The trusted root, every directory on
the destination path, and the root's ancestors must not be writable or renamable
by an attacker, and documented residual races in the security reports remain.

## Platform Support

**CoShift 0.1.0 is a Windows-first release.**

The initial release is developed and validated primarily for Windows
environments. Linux and macOS support are planned for future releases and should
not be considered officially supported until their platform-specific behavior
and compatibility have been independently tested.

CoShift is designed with cross-platform support in mind, but platform
compatibility is verified separately rather than assumed.

## Requirements

- Python `3.10` or newer (see `pyproject.toml`).
- No analyzed source is run during discovery, analysis, verification, Re-check,
  Diff, or Apply review.
- Windows and POSIX writer paths exist; Windows is the validated platform for
  this release, and unsupported platforms fail closed.

## Installation

### uv (recommended for development)

```bash
git clone https://github.com/PrathamDube001/coshift.git
cd coshift
uv sync --extra dev
uv run coshift --help
```

### pip

```bash
git clone https://github.com/PrathamDube001/coshift.git
cd coshift
python -m venv .venv
# Windows: .venv\Scripts\activate
# POSIX:   source .venv/bin/activate  (not validated for 0.1.0)
python -m pip install --upgrade pip
python -m pip install -e .
coshift --help
```

## Interactive CLI

Start the project-first workflow by running the bare command from the project
root:

```bash
coshift
```

The interactive flow is:

1. **Discover** Python files under the current working directory.
2. **List** the safe discovered files and any incomplete-discovery warnings.
3. **Select** files or folders using identifiers, relative paths, or `all`.
4. **Confirm** the exact selected file set explicitly.
5. **Analyze** the confirmed selection with the static analysis engine.
6. **Choose a post-analysis action:** Diff, Apply, Re-check, or Quit.

Discovery is conservative:

- The current working directory is the project boundary. Parent-directory search
  is not performed.
- Symlinks, junctions, and other reparse points are not followed.
- Common environment and cache directories are excluded.
- If discovery is incomplete, CoShift displays a warning and requires a separate
  acknowledgment before the selection can be confirmed. Apply is unavailable
  when discovery is incomplete.

Example selection responses:

```text
1
3
src
folder:src/services
file:src/app.py
all
1,3,5
src,tests
```

### Analysis results

After confirmation, CoShift prints one analysis summary containing:

- project name;
- selected and successfully analyzed file counts;
- parsing failures and other analysis errors;
- total proposed transformations;
- safe and verified proposals;
- blocked or unverified proposals;
- policy-blocked proposals.

Per-file reports show candidate reasons and policy outcomes. Stable rules are
enabled by default within their narrow domains, so eligible, statically verified
proposals can be applied after explicit approval; quarantined rules remain
blocked.

### Re-check

Choose `R` at the post-analysis menu to re-run static analysis on the **same
confirmed project root and selected files**. Re-check:

- does not re-run discovery;
- does not execute analyzed source;
- does not modify source files;
- preserves the original project name;
- renders exactly one analysis summary.

### Diff review

Choose `D` to display a unified diff of policy-cleared, statically verified
proposals. `coshift diff` is also available as a standalone read-only command.
Quarantined rules never produce an eligible proposal.

### Apply review and approval

Choose `A` to enter the Apply workflow:

1. CoShift re-reads and re-analyzes the confirmed selection.
2. The exact proposed changes are displayed for review.
3. Apply requires a separate explicit approval.
4. Source, proposal, policy, and verification checks are repeated at the write
   boundary.
5. Files are written atomically through the handle-relative writer.

Apply is unavailable when discovery is incomplete. Quarantined rules cannot be
applied; when no eligible proposal exists, Apply reports
`No safe optimizations to apply.`

`coshift apply` is also available as a standalone command with `--dry-run` and
optional backup support. A dry run only reviews; it does not write files. With
`--backup`, the original content is copied under `.kimiko/backups/`, preserving
the source path relative to the project root (for example,
`.kimiko/backups/src/app.py.bak`). If the backup cannot be created, the
corresponding write is not attempted.

### Quit

Choose `Q` to exit without modifications.

## CLI Commands

| Command | Purpose | Writes files? |
|---|---|---|
| `coshift` | Interactive discovery, selection, confirmation, analysis, and post-analysis actions | Only after Apply review and explicit approval |
| `coshift interactive` | Explicit alias for the same interactive workflow | Only after Apply review and explicit approval |
| `coshift tree` | Display the current project's Python structure, exclusions, and file counts | No |
| `coshift scan` | Analyze the whole current project and classify each file | No |
| `coshift scan --list` | Compatibility mode: list discovered files without analyzing | No |
| `coshift review FILE` | Re-read and review one Python file read-only | No |
| `coshift check PATH` | Analyze a file or directory and report proposals | No |
| `coshift diff PATH` | Show eligible transformation diffs | No |
| `coshift apply [PATH]` | Review and optionally apply eligible changes (defaults to the current project root) | Yes, after explicit approval |
| `coshift rules` | Print the canonical rule registry, maturity, and default state | No |

Useful examples:

```bash
# Show the Python project structure without analysis
coshift tree
coshift tree --max-files 400

# Analyze the whole project and classify each file
coshift scan

# Compatibility listing only
coshift scan --list

# Review one file read-only
coshift review path/to/file.py

# Static analysis without modification
coshift check path/to/file.py
coshift check path/to/directory --json
coshift check path/to/file.py --no-blocked --no-diff

# Review eligible diffs with custom context
coshift diff path/to/file.py --context 5

# Review Apply changes without writing
coshift apply path/to/file.py --dry-run

# Apply eligible changes from the current project root
coshift apply --dry-run
coshift apply

# Apply eligible changes and keep a backup under .kimiko/backups/
coshift apply path/to/file.py --backup

# Inspect rule metadata
coshift rules
```

`--enable-rule` is accepted for compatibility, but it cannot override
quarantine. Unknown rule names are rejected by both the CLI and the policy layer.

`coshift scan` classifies files as containing reviewable proposals, having no
eligible proposal, or having incomplete/failed analysis. Red marks a review
opportunity rather than an analysis error; green means no eligible proposal was
found and is not a bug-free or fully optimized claim; yellow marks a warning or
incomplete analysis. Discovery is fail-closed: an incomplete discovery exit
status is non-zero and the summary says the scan may not represent the whole
project. `scan --list` preserves the older discovery-only listing output.

`coshift review` always re-reads and re-analyzes the file; it never reuses scan
results and never writes files. `coshift apply` with no path uses the current
working directory as the project root. A previous `scan` or `review` is
informational only and is never treated as approval.

## Architecture

```text
CLI / library caller
        |
        v
Rule registry -> policy gate -> analyzer -> safety -> transformer
                                              |
                                              v
                                  static verifier -> policy gate
                                              |
                                              v
                                     preview or explicit apply
```

Production modules:

```text
coshift/
├── models.py       # Shared dataclasses, enums, and result contracts
├── rules.py        # Canonical rule registry and metadata validation
├── policy.py       # Deny-by-default policy gate
├── analyzer.py     # AST traversal and candidate detection
├── safety.py       # Hazard detection for candidates
├── transformer.py  # Policy-gated transformation and source splicing
├── verifier.py     # Static rule-specific verification
├── preview.py      # Diffs, explanations, and JSON reports
├── listing.py      # Immutable project listing
├── selection.py    # File/folder selection and validation
├── confirmation.py # Explicit confirmation decision layer
├── discovery.py    # Conservative filesystem discovery
├── writer.py       # Handle-relative atomic file writer
├── cli.py          # Interactive and developer-native command orchestration
├── ui/             # Presentation-only theme, tree, diff, and screen renderers
├── isolation/      # Deferred isolation contract/gate subsystem
└── __init__.py     # Public API exports
```

Policy is enforced in the transformer and verifier themselves, not only in the
CLI. Direct library calls cannot bypass quarantine.

### Static verification

`verifier.py`:

- parses original and transformed snippets;
- compiles both for syntax/bytecode validity **without executing them**;
- checks rule-specific AST structure and metadata;
- fails closed when metadata is missing, syntax is invalid, a rule is unknown, or
  policy does not permit the rule or verification mode.

A successful static check means the implemented structural preconditions were
satisfied. It does not mean arbitrary runtime behavior has been proven.

### No analyzed-source execution

The normal analysis path does not call `exec()`, `eval()`, dynamic imports, or
subprocesses on analyzed source. The isolation package is not part of the normal
`check`, `diff`, or `apply` paths. Static compilation is used only to validate
syntax and bytecode.

## Isolation Status

The `coshift/isolation/` package provides contracts and defensive infrastructure:

- validated execution, sandbox, capability, result, and lease contracts;
- signed approval-manifest loading and verification helpers;
- capability probe and conformance/evidence helpers;
- `NullIsolationBackend`, which always reports unavailable;
- a deny-by-default `DynamicVerificationGate`.

It does **not** provide:

- an operational sandbox runner;
- a subprocess or shell fallback;
- an approved production backend;
- a production approval manifest or private keys;
- a CLI command that executes analyzed source.

Dynamic verification remains disabled by default. Test-only fakes stay in tests
and must never be enabled in production configuration.

## Known Limitations

- Five registered transformation rules are stable and enabled by default within
  their narrow domains; two remain quarantined and cannot be opted in.
- Static verification checks structural preconditions; it is not a proof of
  equivalence for arbitrary Python programs.
- Rule-specific limitations remain documented in the audit material, including
  aliasing, custom mapping, unhashable operand, and evaluation-order hazards.
- Dynamic verification, differential execution, and isolated execution are not
  implemented.
- A subprocess, virtual environment, temporary directory, or restricted user
  account by itself is not treated as a security boundary.
- The Apply writer does not claim race-free containment. Trusted roots, every
  directory on the destination path, and the root's ancestors must be protected
  from attacker-writable or attacker-renamable access. Residual
  destination-content and POSIX parent-movement races are documented in the
  security reports.
- No production approval keys or manifests are shipped.

## Repository Layout

```text
coshift/
├── coshift/                 # Production package
├── tests/                  # Maintained automated tests
├── docs/
│   ├── architecture/       # Architecture and threat-model documents
│   ├── audits/             # Audits, reviews, remediation, source-review ZIPs
│   └── development/        # Implementation records and historical archive
├── examples/               # Curated analysis examples
├── README.md
├── LICENSE
├── CHANGELOG.md
├── CONTRIBUTING.md
├── AGENTS.md
├── pyproject.toml
├── uv.lock
├── requirements-dev.txt
└── .gitignore
```

Historical manual test scripts and torture corpus files are preserved under
`docs/development/archive/manual-tests/`. They are not collected by pytest and
are not part of the maintained automated suite.

## Development

```bash
uv sync --extra dev
uv run pytest -q
uv run ruff check coshift tests
uv run mypy coshift
uv lock --check
git diff --check
```

Focused security and isolation checks:

```bash
uv run pytest -q tests/test_apply_security.py tests/test_writer.py
uv run pytest -q tests/test_isolation_conformance.py tests/test_isolation_evidence.py
uv run pytest -q tests/test_isolation_identity.py tests/test_isolation_probe.py
uv run pytest -q tests/test_isolation_snapshot.py
```

See `CONTRIBUTING.md` for setup, architecture boundaries, test expectations, and
security-report guidance.

## Documentation

- `docs/architecture/` - capability investigation, probe qualification, and the
  isolation threat model.
- `docs/audits/` - independent audits, review findings, remediation records, and
  archived source-review ZIPs.
- `docs/development/implementation-reports/` - milestone implementation records.
- `docs/development/archive/` - preserved historical scripts and fixtures.

## Philosophy

CoShift is conservative by default:

- If safety analysis is uncertain, block the optimization.
- If static verification cannot establish its preconditions, block.
- If policy does not explicitly permit the rule, block.
- Optimizations are opt-in, not opt-out.
- Every hazard includes a line number and description.
- Every verification failure includes notes explaining why.

## License

MIT License. See `LICENSE`.

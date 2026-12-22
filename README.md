# CoShift

**Conservative Python code analysis and optimization tool.**

> **Core Principle:** *"Correctness first, optimization second. Never make code shorter at the cost of changing its intended behavior."*

CoShift parses Python source with the standard-library `ast` module, detects a
small set of candidate rewrites, checks rule-specific safety hazards, and applies
only policy-cleared transformations that pass static verification. It is
deliberately conservative: uncertainty blocks a transformation rather than
enabling it.

CoShift also provides an explicit validation mode that delegates to external
Ruff, MyPy, and Pytest executables through one CLI. Validation is separate from
the optimization pipeline: CoShift manages the workflow and reporting, does not
reimplement those tools, reports results without rewriting source files, and
never runs Pytest unless explicitly selected.

*Code evolves. Behavior stays.*

CoShift is currently a pre-release alpha project. It is not a formal proof
system and does not claim complete security. Its optimization workflow does not
execute analyzed source; validation mode invokes only the external tools that
were explicitly selected, and Pytest can execute test code only when explicitly
requested.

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
- Verification is static-only. Analyzed source is never executed in the
  optimization workflow.
- Explicit validation mode is implemented for Ruff lint, MyPy typecheck, and
  Pytest. `lint` delegates lint analysis to Ruff, `typecheck` delegates type
  checking to MyPy, and `tester` delegates test execution to Pytest. CoShift
  manages the workflow and reporting without reimplementing those tools;
  validation is never run implicitly, and Pytest runs only when it is
  explicitly selected.
- Validation JSON reports use schema version `1.0`, with a published
  machine-readable schema at
  [`docs/schemas/validation-report-v1.schema.json`](docs/schemas/validation-report-v1.schema.json)
  and an identical packaged copy inside the installed `coshift.validation`
  package.
  Terminal diagnostics are deterministic, optional color applies only to
  CoShift-owned text, and raw tool stdout/stderr remain unchanged.
- Dynamic verification and isolated execution remain deferred. No real isolation
  backend, runner, production approval manifest, or dynamic CLI command ships.
- The current Windows validation baseline is **1873 passed, 45 skipped**. The 45
  skips comprise 18 symlink/junction privilege restrictions, 10 POSIX-only
  isolation contract tests, 8 POSIX writer/descriptor tests (seven class-level
  descriptor tests and one Windows-skipped POSIX mode-bit test), 1 Windows
  chmod-permission restriction, 1 Windows FIFO-creation skip, 5 intentional
  placeholder security tests, 1 keyboard-interrupt setup limitation, and 1
  analyzer call-key-shape skip. No native-ABI skip occurred on this host; not
  all skips are platform-specific.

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

## Optimization and Validation

CoShift has two separate modes:

- **Optimization** analyzes Python source, proposes conservative rewrites, and
  shows diffs or applies changes only after explicit review and approval. The
  optimization pipeline never executes analyzed source.
- **Validation** invokes existing external tools against a Python file or
  directory and reports their results. `lint` delegates to Ruff, `typecheck`
  delegates to MyPy, and `tester` delegates to Pytest; CoShift manages the
  workflow and reporting and does not bundle, install, reimplement, or replace
  those tools, or automatically fix code. Pytest runs only when explicitly
  selected.

`coshift check PATH` without `--tools` is the optimization analysis command.
`coshift check PATH --tools ...` is validation mode. The dedicated `lint`,
`typecheck`, and `tester` commands always use validation mode.

## Platform Support

**CoShift 0.2.0 is a Windows-first release.**

This release is developed and validated on Windows. Linux and macOS/POSIX
support is not validated for `0.2.0` and should not be considered officially
supported until their platform-specific behavior and compatibility have been
independently tested.

CoShift is designed with cross-platform support in mind, but platform
compatibility is verified separately rather than assumed.

## Requirements

- Python `3.10` or newer (see `pyproject.toml`).
- For validation mode, Ruff, MyPy, and Pytest must be installed separately and
  discoverable on `PATH` as described under
  [Tool discovery and installation](#tool-discovery-and-installation). CoShift
  does not install or bundle them.
- No analyzed source is run during optimization discovery, analysis,
  verification, Re-check, Diff, or Apply review.
- Validation mode invokes the selected external tools as separate executables;
  Pytest runs only when explicitly selected.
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
# POSIX:   source .venv/bin/activate  (not validated for 0.2.0)
python -m pip install --upgrade pip
python -m pip install -e .
coshift --help
```

Installing CoShift does not install Ruff, MyPy, or Pytest. The project's `dev`
extra includes development tooling for contributors (`ruff`, `mypy`, `pytest`,
and `pytest-cov`), but validation commands still resolve the external tool
executables from `PATH` at runtime. Install external validation tools separately
as described under [Tool discovery and installation](#tool-discovery-and-installation).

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
| `coshift check PATH` | Analyze a file or directory and report optimization proposals | No |
| `coshift check PATH --tools TOOLS` | Run explicitly selected validation tools (`lint`, `typecheck`, `tester`) | No source edits; external tools may create caches |
| `coshift lint PATH` | Run Ruff lint validation through the validation engine | No source edits; external tools may create caches |
| `coshift typecheck PATH` | Run MyPy typecheck validation through the validation engine | No source edits; external tools may create caches |
| `coshift tester PATH` | Run Pytest validation through the validation engine when explicitly requested | No source edits; Pytest may execute tests and create caches |
| `coshift diff PATH` | Show eligible transformation diffs | No |
| `coshift apply [PATH]` | Review and optionally apply eligible changes (defaults to the current project root) | Yes, after explicit approval |
| `coshift rules` | Print the canonical rule registry, maturity, and default state | No |

`coshift tree` always operates on the current working directory and takes no
positional path argument. Passing a path such as `coshift tree .` is rejected
with exit code `2`; use `coshift tree --max-files 400` to adjust the file
display limit.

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

## Validation

CoShift validation mode is a unified interface for invoking existing external
tools against one directory or Python file. It delegates lint analysis to Ruff,
type checking to MyPy, and test execution to Pytest. CoShift manages the
workflow and reporting; it does not bundle, install, configure, reimplement, or
replace those tools, does not add fix flags, and does not automatically fix
code or modify source files. Pytest is never run unless explicitly selected.

### Validation commands and tools

| Command | External tool | What CoShift runs |
|---|---|---|
| `coshift lint .` | Ruff | Ruff with `check` and the absolute target; no fix flags |
| `coshift typecheck .` | MyPy | MyPy with the absolute target |
| `coshift tester .` | Pytest | Pytest with the absolute target, or without an explicit target for a resolved project-root directory |
| `coshift check . --tools lint,typecheck` | Ruff and MyPy | Each selected tool once, sequentially in requested order |
| `coshift check . --tools lint,typecheck,tester` | Ruff, MyPy, and Pytest | Each selected tool once, sequentially in requested order |

The target path must be a directory or a Python (`.py`) file. The tool
selection is a comma-separated list of `lint`, `typecheck`, and `tester`.
Selected tools run sequentially, once each, in the requested order.
Duplicate tokens are removed while preserving first-seen order; empty selections,
empty tokens, and unknown tool names fail with a usage error. `coshift lint`,
`coshift typecheck`, and `coshift tester` are single-tool validation commands.
Optimization-only options (`--enable-rule`, `--no-blocked`, and `--no-diff`) are
rejected in validation mode with a usage error.

When Pytest runs against a directory that is the resolved project root, CoShift
omits an explicit target argument so Pytest can honor project configuration such
as `testpaths` from that directory. For a file target or non-root directory,
CoShift passes the resolved target explicitly.

### Tool discovery and installation

CoShift resolves the executable names `ruff`, `mypy`, and `pytest` from `PATH`
at runtime and requires the resolved executable path to be absolute. It does
not bundle or install these tools. Install Ruff, MyPy, and Pytest separately
using their own installation instructions, and make sure the directory
containing the supported executable is on `PATH` for the environment running
CoShift.

On Windows, only real `.exe` executables are accepted. Shell wrappers such as
`.cmd` and `.bat` are rejected rather than being launched through a shell; if
`PATH` resolution selects a wrapper, CoShift attempts a real
`<name>.exe` lookup before failing closed. If no supported executable is found,
CoShift reports `missing_tool`, explains that the tool must be installed
separately, and exits with code `1`. CoShift does not install tools
automatically.

### Timeouts

Each validation command accepts `--timeout SECONDS` to set the per-tool timeout
limit. The default is `300` seconds. The value must be a positive finite number;
invalid values produce a usage error. `--timeout` is supported by `coshift lint`,
`coshift typecheck`, `coshift tester`, and `coshift check --tools ...`, and is
rejected outside validation mode.

When a tool exceeds the timeout, CoShift terminates and reaps the direct child
process, records status `timeout` with any captured partial output, emits
guidance to re-run with `--timeout`, and exits with code `1`. Descendant
processes spawned by the tool are not tracked or terminated.

### Validation JSON reports

Pass `--json` to a validation command or to `coshift check PATH --tools ...` to
emit a structured validation report. CoShift writes exactly one complete JSON
document followed by one terminating newline to standard output. JSON output
contains no ANSI styling, even when `--color` is also supplied. Tool `stdout`
and `stderr` are preserved verbatim as JSON strings inside each result object.
CoShift-handled validation usage errors, such as invalid tool selections or
invalid supplied timeout values, can produce structured validation JSON.
Argparse-level syntax errors, unrecognized arguments, and missing option
arguments print usage/error text to standard error and exit with code `2`
without emitting a JSON document. Top-level discovery-failure, tool-failure,
timeout, and interruption reports remain valid JSON; top-level error text may
also be mirrored to standard error as human-readable diagnostics.

The report schema version is `1.0` and the mode is `"validation"`. The canonical
published machine-readable JSON Schema is
[`docs/schemas/validation-report-v1.schema.json`](docs/schemas/validation-report-v1.schema.json),
with usage notes in [`docs/schemas/README.md`](docs/schemas/README.md). Wheel and
source-distribution installs include an identical packaged copy as the
`coshift.validation` package resource
`schemas/validation-report-v1.schema.json`; it can be read with the standard
library package-resource API:

```python
from importlib.resources import files

schema_text = (
    files("coshift.validation")
    .joinpath("schemas", "validation-report-v1.schema.json")
    .read_text(encoding="utf-8")
)
```

The document includes `target`, `selected_tools`, `results` (tool, status, exit
code, duration, executable, argv, stdout, stderr, and message), `success`,
`exit_code`, `error`, `interrupted`, and `discovery` buckets for errors, skipped
paths, and excluded paths.

`coshift check PATH --json` **without** `--tools` remains optimization analysis
and retains the legacy optimization JSON report. Validation remains explicit;
none of the optimization commands automatically run validation or Pytest.

### Validation exit codes

| Exit code | Meaning |
|---|---|
| `0` | Validation succeeded: the target resolved and every selected tool has status `passed` |
| `1` | Validation failed: target/discovery failure, or a selected tool has status `failed`, `no_tests`, `error`, `timeout`, or `missing_tool` |
| `2` | Usage error: invalid tool selection, invalid timeout, unsupported option in validation mode, or invalid CLI validation arguments |
| `130` | Validation or the CLI was interrupted by the user |

Pytest exit code `5` is mapped to status `no_tests` and an overall validation
exit code of `1`.

### Color and terminal output

Terminal validation output prints the target and project context, normalized
tool selection, deterministic CoShift-owned diagnostics, raw tool `stdout` and
`stderr` sections on their respective streams, and an overall summary. Raw tool
output is written unchanged, including any embedded ANSI sequences, and is
never recolored or replaced by diagnostics.

Color follows the existing CoShift theme behavior: non-interactive or redirected
output is plain by default, `NO_COLOR` always disables ANSI, explicit `--color`
forces ANSI for CoShift-owned text even when output is redirected, and an
interactive ANSI-capable terminal may enable color automatically. Only
CoShift-owned labels, headings, diagnostics, and summary lines are styled; JSON
output never contains ANSI styling.

### Practical validation examples

```bash
# Run one tool at a time
coshift lint .
coshift typecheck .
coshift tester .

# Run multiple explicitly selected tools
coshift check . --tools lint,typecheck
coshift check . --tools lint,typecheck,tester

# Use a per-tool timeout
coshift lint src --timeout 120

# Request a JSON report (schema 1.0)
coshift check . --tools lint,typecheck,tester --json > validation-report.json

# Request terminal output with CoShift-owned ANSI color
coshift typecheck . --color
```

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
├── validation/     # Explicit external-tool validation subsystem
│   ├── models.py   # Tool names, statuses, and result models
│   ├── tools.py    # Tool registry, argv construction, PATH executable discovery
│   ├── runner.py   # Sole shell-free subprocess boundary
│   ├── engine.py   # Target validation and tool orchestration
│   ├── reporting.py # Validation JSON schema 1.0 and terminal diagnostics
│   ├── schemas/    # Packaged validation report JSON Schema package data
│   └── __init__.py # Lazy public validation exports
├── isolation/      # Deferred isolation contract/gate subsystem
└── __init__.py     # Public API exports
```

Policy is enforced in the transformer and verifier themselves, not only in the
CLI. Direct library calls cannot bypass quarantine.

The validation subsystem is separate from the optimization pipeline. Its only
subprocess boundary is `coshift/validation/runner.py`, which invokes tools with
`shell=False`; validation modules do not import the optimization pipeline, CLI,
or isolation subsystem. Reporting helpers serialize results and format
diagnostics without executing tools or reading the filesystem.

### Static verification

`verifier.py`:

- parses original and transformed snippets;
- compiles both for syntax/bytecode validity **without executing them**;
- checks rule-specific AST structure and metadata;
- fails closed when metadata is missing, syntax is invalid, a rule is unknown, or
  policy does not permit the rule or verification mode.

A successful static check means the implemented structural preconditions were
satisfied. It does not mean arbitrary runtime behavior has been proven.

### No analyzed-source execution in the optimization path

The normal optimization analysis path does not call `exec()`, `eval()`, dynamic
imports, or subprocesses on analyzed source. The isolation package is not part
of the normal `check`, `diff`, or `apply` optimization paths. Static compilation
is used only to validate syntax and bytecode.

Validation mode is separate. It invokes the explicitly selected external Ruff,
MyPy, or Pytest executable through the single shell-free validation runner, and
Pytest is invoked only when explicitly selected. CoShift's optimization modules
never import `subprocess`; no external tool is run implicitly by optimization
commands.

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
- Validation mode delegates checks to externally installed Ruff, MyPy, and
  Pytest; CoShift does not install, configure, or replace those tools.
- Validation timeout cleanup terminates and reaps the direct child process only;
  descendant processes are not tracked or terminated.

## Repository Layout

```text
coshift/
├── coshift/                 # Production package
├── tests/                  # Maintained automated tests
├── docs/
│   ├── architecture/       # Architecture and threat-model documents
│   ├── audits/             # Audits, reviews, remediation, source-review ZIPs
│   ├── development/        # Implementation records and historical archive
│   └── schemas/            # Published JSON Schema contracts and usage notes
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

Focused validation checks:

```bash
uv run pytest -q tests/test_cli_validation.py tests/test_validation_reporting.py tests/test_validation_schema.py
uv run pytest -q tests/test_validation_boundaries.py tests/test_validation_engine.py tests/test_validation_runner.py tests/test_validation_tools.py
```

See `CONTRIBUTING.md` for setup, architecture boundaries, test expectations, and
security-report guidance.

## Documentation

- `docs/schemas/` - canonical published JSON Schema contracts and consumer
  validation notes, including the validation report schema v1.0; an identical
  packaged copy ships in `coshift.validation`.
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

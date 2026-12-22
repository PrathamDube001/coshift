# CoShift Agent Guidelines

## Mission
CoShift is a conservative Python code analysis and optimization tool. Its core principle is: **"Correctness first, optimization second. Never make code shorter at the cost of changing its intended behavior."**

## Five Core Pillars
1. **Code Analysis** - Parse and understand Python source code via AST
2. **Safety Analysis** - Detect side effects, mutations, exceptions, and semantic hazards
3. **Code Transformation** - Apply policy-cleared, statically verified AST rewrites
4. **Verification** - Establish rule-specific structural preconditions without executing analyzed source
5. **Code Preview** - Show diffs and explanations before any changes are applied

## Strict Architectural Boundaries
Each pillar maps to a dedicated module. Cross-module imports must follow the dependency graph below. No circular dependencies.

```
coshift/
├── models.py      # Shared dataclasses, enums, result contracts (NO external deps)
├── rules.py       # Canonical rule registry and metadata validation
├── policy.py      # Deny-by-default policy gate
├── analyzer.py    # AST traversal, pattern detection → CandidatePattern[]
├── safety.py      # Hazard detection on CandidatePattern → SafetyHazard[]
├── transformer.py # Policy-gated AST rewrites → transformed_code
├── verifier.py    # Static rule-specific verification → verified: bool
├── preview.py     # Diff rendering, human-readable explanations
├── cli.py         # Entry point, orchestrates optimization and validation modes
├── validation/    # Explicit external-tool validation subsystem (separate from optimization)
│   ├── __init__.py
│   ├── models.py
│   ├── tools.py
│   ├── runner.py
│   ├── engine.py
│   └── reporting.py
└── isolation/     # M1.1 separate subsystem (NO core imports)
    ├── __init__.py
    ├── errors.py
    ├── contracts.py
    ├── approval.py
    ├── null.py
    └── gate.py
```

**Import Rules:**
- `models.py` is imported by ALL core optimization modules (leaf in dependency graph)
- `rules.py` imports only `models.py`
- `policy.py` imports `models.py` + `rules.py`
- `analyzer.py` imports only `models.py`
- `safety.py` imports only `models.py`
- `verifier.py` imports `models.py` + `policy.py` + `rules.py`
- `transformer.py` imports `models.py` + `analyzer.py` + `safety.py` + `policy.py` + `verifier.py`
- `preview.py` imports only `models.py`
- `cli.py` imports the optimization pipeline modules and validation report/engine
  entry points to orchestrate the CLI; `cli.py` is the only core module allowed
  to import `coshift.validation`.
- `coshift/validation/*` imports only the Python standard library, other
  `coshift.validation` modules, and `coshift.discovery`. It must not import
  `coshift.models`, `rules.py`, `policy.py`, `analyzer.py`, `safety.py`,
  `transformer.py`, `verifier.py`, `preview.py`, `cli.py`, or
  `coshift.isolation`. Importing validation models/tools/engine/reporting must
  not eagerly import `subprocess` or `coshift.validation.runner`.
- `coshift/isolation/*` imports only the Python standard library, other
  `coshift.isolation` modules, and the approved `cryptography` dependency
  explicitly needed by `approval.py` for Ed25519 signature verification. It
  must not import `coshift.models`, `rules.py`, `policy.py`, `analyzer.py`,
  `safety.py`, `transformer.py`, `verifier.py`, `preview.py`, `cli.py`,
  `coshift.discovery`, or `coshift.validation`.
- Core optimization modules must not import `coshift.isolation`. The isolation
  package must not import validation modules.
- `coshift/validation/runner.py` is the **sole** permitted subprocess boundary
  in the project and must launch tools with `shell=False`. No other core,
  validation, or isolation module may import `subprocess`, `ctypes`, or
  `multiprocessing`. No module may execute analyzed source.

## Validation Subsystem Boundaries

The validation subsystem is an explicit unified interface for invoking external
Ruff, MyPy, and Pytest tools. It is separate from the conservative optimization
pipeline and must not alter optimization rules or behavior.

- `models.py` defines validation tool/status/result models only.
- `tools.py` defines the tool registry, safe argument construction, and `PATH`
  executable discovery. CoShift does not install executables or add fix flags.
- `runner.py` is the only module allowed to import or use `subprocess`; it uses
  argument lists with `shell=False` and captures stdout/stderr separately.
- `engine.py` validates targets and orchestrates each explicitly selected tool
  once. It may import the runner lazily only when executing a tool.
- `reporting.py` is pure serialization and terminal formatting: validation JSON
  schema version `1.0` and deterministic CoShift-owned diagnostics with optional
  theme styling. It must not execute tools, mutate files, or inspect the
  filesystem unexpectedly. Raw tool stdout/stderr remain verbatim.
- Pytest is never run unless explicitly selected by the caller/CLI. Validation
  must never automatically install tools, fix code, apply changes, or run
  implicitly from optimization commands.
- The published validation JSON Schema is
  `docs/schemas/validation-report-v1.schema.json`; keep it synchronized with the
  emitted schema version `1.0` contract and contract tests. Do not silently
  change the schema shape.
- Dynamic verification remains disabled. Validation tool execution is not an
  isolation sandbox and must not be presented as one.

## Development Rules
1. **Every transformation rule MUST be gated by `rules.py`, `policy.py`, `safety.py`, AND `verifier.py`**
   - Only production-qualified rules may be enabled by default; all other existing rules are disabled by default; quarantined rules are never applied
   - Unknown rules, missing metadata, and unavailable verification modes fail closed
   - No optimization is applied unless `is_applicable` is true (policy-cleared, safe, verified)
   - `transformer.py` must check policy before generating code
   - `verifier.py` must check policy before accepting a proposal as verified
   - `cli.py` must enforce the final policy boundary before writing files
   - Normal verification must never execute analyzed source

2. **Every module MUST have both positive and negative pytest tests**
   - Positive tests: Cases where optimization IS safe and SHOULD apply
   - Negative tests: Cases where optimization is UNSAFE and MUST be blocked
   - Test files: `tests/test_<module>.py`

3. **Type safety is mandatory**
   - All public APIs must have type hints
   - Use `from __future__ import annotations` for forward references
   - Run `mypy` (or equivalent) in CI

4. **No silent failures**
   - Every hazard must produce a `SafetyHazard` with line number and description
   - Every verification failure must produce `verification_notes` explaining why

5. **Conservative by default**
   - If safety analysis is uncertain → block the optimization
   - If static verification cannot establish its rule-specific preconditions → block the optimization
   - Static verification is not a formal proof of arbitrary runtime behavior
   - Optimizations are opt-in, not opt-out

6. **Dynamic verification remains disabled in M1.1**
   - Static evidence is the only evidence mode that may authorize application
   - The isolation package provides contracts, a null backend, and a deny gate only
   - There is no sandbox runner, no subprocess fallback, and no dynamic CLI command
   - No real backend is approved and no production approval manifest ships
   - A test-only fake backend may exist under `tests/` but must never be enabled in
     production configuration
   - Approval must come from trusted configuration, never from backend
     self-report or caller-supplied booleans

7. **Isolation changes require adversarial tests**
   - Cover invalid limits, oversized inputs, traversal/absolute paths,
     symlink/reparse rejection, network enablement, unknown environment
     variables, malformed digests, malformed/expired/duplicate approvals,
     unknown backends, forged approval flags, default-deny behavior, import
     boundaries, and quarantined rules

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
├── cli.py         # Entry point, orchestrates pipeline
└── isolation/     # M1.1 separate subsystem (NO core imports)
    ├── __init__.py
    ├── errors.py
    ├── contracts.py
    ├── approval.py
    ├── null.py
    └── gate.py
```

**Import Rules:**
- `models.py` is imported by ALL core modules (leaf in dependency graph)
- `rules.py` imports only `models.py`
- `policy.py` imports `models.py` + `rules.py`
- `analyzer.py` imports only `models.py`
- `safety.py` imports only `models.py`
- `verifier.py` imports `models.py` + `policy.py` + `rules.py`
- `transformer.py` imports `models.py` + `analyzer.py` + `safety.py` + `policy.py` + `verifier.py`
- `preview.py` imports only `models.py`
- `cli.py` imports the pipeline modules to orchestrate the CLI
- `coshift/isolation/*` imports only the Python standard library and other
  `coshift.isolation` modules. It must not import `models.py`, `rules.py`,
  `policy.py`, `analyzer.py`, `safety.py`, `transformer.py`, `verifier.py`,
  `preview.py`, or `cli.py`.
- Core modules must not import `coshift.isolation`.
- Core modules and the isolation package must not import `subprocess`, `ctypes`,
  or `multiprocessing`, and must not execute analyzed source.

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

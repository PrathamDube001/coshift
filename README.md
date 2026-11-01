# Kimiko

**Conservative Python code analysis and optimization tool.**

> **Core Principle:** *"Correctness first, optimization second. Never make code shorter at the cost of changing its intended behavior."*

Kimiko analyzes Python source with the `ast` module, detects a small set of
candidate rewrites, checks rule-specific safety hazards, and applies only
policy-cleared transformations that pass static verification. It is intentionally
conservative: uncertainty blocks a transformation rather than enabling it.

## M0 Safety Freeze

M0 makes the existing engine safe by default:

- **All transformation rules are disabled by default.**
- Every rule is registered with maturity, default state, verification mode, and
  safety requirements.
- A central policy gate is enforced before transformation, before verification
  is accepted, and before anything is written to disk.
- **Verification is static-only.** Kimiko never executes analyzed source in the
  normal workflow.
- Dynamic verification is a future capability that requires a genuinely isolated
  execution environment. In M0, dynamic requests are rejected.
- Quarantined rules cannot be applied, even if requested explicitly.
- Preview and analysis commands remain read-only.

Kimiko does **not** claim to prove every possible runtime behavior. Static
evidence is useful, but it is not a formal proof of equivalence for arbitrary
Python programs.

## Architecture

```
kimiko/
├── models.py       # Shared dataclasses, enums, and result contracts
├── rules.py        # Canonical rule registry and metadata validation
├── policy.py       # Deny-by-default policy gate
├── analyzer.py     # AST traversal and candidate detection
├── safety.py       # Hazard detection for candidates
├── transformer.py  # Policy-gated transformation and source splicing
├── verifier.py     # Static rule-specific verification
├── preview.py      # Diffs, explanations, and JSON reports
├── cli.py          # CLI orchestration
└── __init__.py     # Public API exports
```

The transformation flow is:

```
CLI / library caller
        │
        ▼
Rule registry → policy gate → analyzer → safety → transformer
                                              │
                                              ▼
                                    static verifier → policy gate
                                              │
                                              ▼
                                     preview or explicit apply
```

Policy is enforced in the transformer and verifier themselves, not only in the
CLI. Direct library calls cannot bypass it.

## Installation

```bash
pip install -e .
```

## CLI Usage

### `kimiko check` — Analyze without modifying

```bash
# Analyze a file or directory. All rules are disabled by default.
kimiko check path/to/file.py
kimiko check path/to/directory

# Explicitly opt into an experimental rule.
kimiko check path/to/file.py --enable-rule loop_to_comprehension

# JSON output for programmatic use. A directory produces one JSON array.
kimiko check path/to/file.py --json

# Hide blocked proposals or diff output.
kimiko check path/to/file.py --no-blocked --no-diff

# Enable ANSI colors.
kimiko check path/to/file.py --color
```

By default, `check` reports candidates and policy/safety/verification reasons.
Use `--no-blocked` to hide blocked proposals. A disabled rule is reported as
`DISABLED (POLICY)`; an unsafe candidate is `BLOCKED (UNSAFE)`; an unverified
candidate is `ROLLED BACK (UNVERIFIED)`.

### `kimiko diff` — Show only the changes

```bash
# Show a unified diff for policy-cleared, statically verified proposals.
kimiko diff path/to/file.py --enable-rule loop_to_comprehension

# Custom context lines.
kimiko diff path/to/file.py --context 5
```

`diff` never writes files.

### `kimiko apply` — Explicitly write optimizations

```bash
# Without --enable-rule, apply is a no-op because all rules are disabled.
kimiko apply path/to/file.py

# Explicitly opt in and write policy-cleared, statically verified changes.
kimiko apply path/to/file.py --enable-rule loop_to_comprehension

# Create .bak backups before modifying.
kimiko apply path/to/file.py --enable-rule loop_to_comprehension --backup

# Dry run: show what would change without writing.
kimiko apply path/to/file.py --enable-rule loop_to_comprehension --dry-run
```

`--enable-rule` is repeatable. Unknown rule names are rejected by the CLI and by
the policy layer. Quarantined rules are rejected with a clear error.

### `kimiko rules` — Inspect the registry

```bash
kimiko rules
```

This prints every registered rule, its maturity, default state, required
verification mode, version, safety requirements, and examples.

## Python API

```python
from kimiko import RuleID, RulePolicy, analyze_code

source = """
result = []
for x in items:
    result.append(x * 2)
"""

# Default: policy blocks all transformation rules.
blocked = analyze_code(source, "example.py")
assert blocked.safe_proposals == []
assert blocked.proposals[0].policy_reason

# Explicit opt-in for an experimental rule.
policy = RulePolicy(enabled_rules=frozenset({RuleID.LOOP_TO_COMP}))
result = analyze_code(source, "example.py", policy=policy)

for proposal in result.safe_proposals:
    assert proposal.verified is True
    assert proposal.verification_mode.value == "static"
    print(proposal.transformed_code)
```

Manually constructed proposals can also be checked with
`EquivalenceVerifier(policy=policy)`. The default verifier policy is deny-by-
default, so a verifier constructed without an explicit policy will reject every
rule.

## Rule Registry and Maturity

| Rule ID | Name | Maturity | Default |
|---------|------|----------|---------|
| `loop_to_comprehension` | Loop to list comprehension | Experimental | Disabled |
| `dict_get_default` | Dictionary get with default | Experimental | Disabled |
| `list_to_set_in` | List membership to set membership | Experimental | Disabled |
| `set_comprehension` | Loop to set comprehension | Quarantined | Disabled |
| `dict_comprehension` | Loop to dictionary comprehension | Quarantined | Disabled |
| `any_all_loop` | Boolean loop to `any`/`all` | Quarantined | Disabled |
| `identity_compare` | Equality to identity comparison | Quarantined | Disabled |

Maturity meanings:

- **Quarantined** — Never applied through the public policy gate.
- **Experimental** — Disabled unless explicitly enabled; static verification is
  required.
- **Stable** — May become default-enabled only after admission requirements are
  met. A default-enabled rule must use static verification.

The `RuleID` enum remains the canonical rule identifier. The registry in
`rules.py` adds metadata and validates that every identifier is covered exactly
once. Missing, duplicate, or invalid metadata fails closed at import time.

## Safety and Verification

### Safety analysis

`safety.py` checks rule-specific hazards such as:

- Loop-variable scope leaks and target self-reference.
- Side effects, mutation, `yield`, `await`, and walrus expressions.
- Eager evaluation and expression re-evaluation for `dict.get`.
- Unhashable list elements for set membership.
- Other rule-specific hazards recorded in the registry.

Every hazard records a type, description, and line number. A hazard blocks the
candidate before transformation.

### Static verification

`verifier.py` performs static checks only:

- Parses original and transformed snippets.
- Compiles both snippets for syntax/bytecode validity. **Compilation does not
  execute the code.**
- Checks rule-specific AST structure and metadata, including target variables,
  expressions, operators, and literal contents.
- Fails closed when metadata is missing, syntax is invalid, a rule is unknown,
  or policy does not permit the rule or verification mode.

The verifier returns `(verified, notes)`. A successful static check means the
implemented structural preconditions were satisfied; it does not mean arbitrary
runtime behavior has been exhaustively proven.

### No analyzed-source execution

The normal analysis path never calls `exec()`, `eval()`, dynamic imports, or
subprocesses on analyzed source. `verify_snippet_equivalence` is retained only
as a compatibility boundary and now rejects dynamic requests. In M0:

- `VerificationMode.DYNAMIC` is unavailable.
- Dynamic verification requests fail with an explanation.
- `--enable-rule` only enables static verification paths.

Future dynamic verification must require explicit authorization and a genuinely
isolated environment with operating-system restrictions, filesystem controls,
network restrictions, resource limits, and timeouts. A subprocess alone is not a
security boundary.

## Known M0 Limitations

- Static verification checks structural preconditions; it is not a formal proof
  of equivalence for arbitrary Python programs.
- `LOOP_TO_COMP` does not model every possible aliasing or partial-mutation
  pattern involving the target list.
- `DICT_GET` assumes the target mapping has builtin-dictionary `.get`
  semantics; custom mapping subclasses may behave differently.
- `LIST_TO_SET_IN` cannot infer the runtime type of a name used as the left
  operand. A name that holds an unhashable value can make set membership raise
  where list membership returned `False`.
- Dynamic verification and isolated execution are deliberately unavailable in
  M0. A subprocess by itself is not treated as a security boundary.
- `compile()` is used only to validate syntax/bytecode; it is never followed by
  execution of the analyzed code.

These limitations are why all rules remain opt-in and several are quarantined.

## Why a Transformation May Be Blocked

A candidate is not applied when any of these is true:

1. The rule is unknown or not registered.
2. The rule is quarantined.
3. The rule is disabled by default and was not explicitly enabled.
4. Required verification mode is unavailable.
5. Safety analysis finds a hazard.
6. Static verification cannot establish the rule-specific preconditions.
7. Policy rejects the proposal at the final application boundary.

`kimiko check` reports the reason. The JSON report includes `policy_status`,
`policy_reason`, `verified`, `applicable`, and verification notes.

## Development

```bash
# Run all tests
python -m pytest -q

# Run focused security/policy tests
python -m pytest -q tests/test_security.py tests/test_policy.py tests/test_rules.py

# Type checking and linting (development dependencies)
python -m mypy kimiko/
python -m ruff kimiko/
```

The test suite includes security regression tests that use sentinel files and
mocks to prove that analysis and static verification do not execute supplied
source, including snippets that would create files, launch subprocesses, or
attempt network access.

## Philosophy

Kimiko is conservative by default:

- If safety analysis is uncertain → block the optimization.
- If static verification cannot establish its preconditions → block.
- If policy does not explicitly permit the rule → block.
- Optimizations are opt-in, not opt-out.
- Every hazard includes a line number and description.
- Every verification failure includes notes explaining why.

## License

MIT License

# Kimiko

**Conservative Python code analysis and optimization tool.**

> **Core Principle:** *"Correctness first, optimization second. Never make code shorter at the cost of changing its intended behavior."*

Kimiko analyzes Python source with the `ast` module, detects a small set of
candidate rewrites, checks rule-specific safety hazards, and applies only
policy-cleared transformations that pass static verification. It is intentionally
conservative: uncertainty blocks a transformation rather than enabling it.

## M0/M1.2 Safety Freeze

M0 made the existing engine safe by default. M1.2 adds isolation contracts, a signed approval model, a permanently unavailable null backend, and a deny-by-default gate, but no operational dynamic execution:

- **All seven transformation rules are disabled by default and quarantined.**
- Every rule is registered with maturity, default state, verification mode, and safety requirements.
- A central policy gate is enforced before transformation, before verification is accepted, and before anything is written to disk.
- **Verification is static-only.** Kimiko never executes analyzed source in the normal workflow.
- Dynamic verification is a future capability that requires a genuinely isolated execution environment. In M0/M1.2, dynamic requests are rejected.
- M1.2 adds validated contracts, Ed25519-signed approvals, a permanently unavailable null backend, and a deny-by-default gate. It adds no sandbox runner, no subprocess fallback, and no CLI dynamic command.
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
├── isolation/      # M1.1 contracts, approval loader, null backend, deny gate
│   ├── errors.py
│   ├── contracts.py
│   ├── approval.py
│   ├── null.py
│   └── gate.py
└── __init__.py     # Public API exports
```

The isolation package is a separate subsystem. Core analysis, policy,
transformation, verification, and CLI modules must not import it. It is not part
of the normal `check`, `diff`, or `apply` paths and cannot execute source.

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
# Analyze a file or directory. All seven rules are currently quarantined.
kimiko check path/to/file.py
kimiko check path/to/directory

# JSON output for programmatic use. A directory produces one JSON array.
kimiko check path/to/file.py --json

# Hide blocked proposals or diff output.
kimiko check path/to/file.py --no-blocked --no-diff

# Enable ANSI colors.
kimiko check path/to/file.py --color
```

By default, `check` reports candidates and policy/safety/verification reasons.
Use `--no-blocked` to hide blocked proposals. A quarantined rule is reported as
`DISABLED (POLICY)`; an unsafe candidate is `BLOCKED (UNSAFE)`; an unverified
candidate is `ROLLED BACK (UNVERIFIED)`.

`--enable-rule` remains accepted for compatibility, but it cannot override
quarantine. Every registered rule is currently rejected by policy, so this
option does not enable dynamic execution or a quarantined transformation.

### `kimiko diff` — Show only the changes

```bash
# Show a unified diff for policy-cleared, statically verified proposals.
# While all rules are quarantined, no proposal is eligible.
kimiko diff path/to/file.py

# Custom context lines.
kimiko diff path/to/file.py --context 5
```

`diff` never writes files.

### `kimiko apply` — Explicitly write optimizations

```bash
# Apply is a no-op while all registered rules are quarantined.
kimiko apply path/to/file.py --dry-run

# Backup and color options remain available for future, policy-cleared rules.
kimiko apply path/to/file.py --backup --color
```

`--enable-rule` is repeatable. Unknown rule names are rejected by the CLI and by
the policy layer. Quarantined rules are rejected with a clear error; the option
cannot un-quarantine a rule.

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

# Even explicitly constructing a policy cannot override quarantine.
policy = RulePolicy(enabled_rules=frozenset({RuleID.LOOP_TO_COMP}))
still_blocked = analyze_code(source, "example.py", policy=policy)
assert still_blocked.safe_proposals == []
```

Manually constructed proposals can also be checked with
`EquivalenceVerifier(policy=policy)`. The default verifier policy is deny-by-
default, so a verifier constructed without an explicit policy will reject every
rule. Static evidence remains the only evidence mode that can authorize
application.

## Rule Registry and Maturity

| Rule ID | Name | Maturity | Default |
|---------|------|----------|---------|
| `loop_to_comprehension` | Loop to list comprehension | Quarantined | Disabled |
| `dict_get_default` | Dictionary get with default | Quarantined | Disabled |
| `list_to_set_in` | List membership to set membership | Quarantined | Disabled |
| `set_comprehension` | Loop to set comprehension | Quarantined | Disabled |
| `dict_comprehension` | Loop to dictionary comprehension | Quarantined | Disabled |
| `any_all_loop` | Boolean loop to `any`/`all` | Quarantined | Disabled |
| `identity_compare` | Equality to identity comparison | Quarantined | Disabled |

Maturity meanings:

- **Quarantined** — Never applied through the public policy gate. All seven
  registered rules are in this state in M0/M1.2.
- **Experimental** — Reserved for future rules; disabled unless explicitly
  enabled and statically verified. No current rule has this maturity.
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

### Verification modes

Kimiko distinguishes four ideas that are often conflated:

- **Static verification (current).** `verifier.py` checks structural
  preconditions using the AST. It never executes analyzed source.
- **Dynamic testing (future, unavailable).** Source would run inside an
  independently approved isolation environment. M1.2 defines contracts, signed
  approvals, and a deny gate, but provides no operational backend and no runner.
- **Differential execution (future, unavailable).** Original and transformed
  programs would run in equivalent isolated environments and their observable
  behavior compared. This is not implemented.
- **Formal equivalence proof (not implemented).** A proof over all inputs is a
  much stronger claim than either static checks or differential tests. Kimiko
  does not make that claim.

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
runtime behavior has been exhaustively proven. Static evidence is the only
evidence mode that can authorize application.

### M1.2 isolation infrastructure

The `kimiko/isolation/` package provides only infrastructure:

- Immutable, validated contracts for execution limits, sandbox configuration,
  input files, capability reports, sandbox results, and leases.
- A strict approval-manifest loader that verifies Ed25519 signatures, binds
  backend ID, exact version, image/runtime digests, capability profile,
  conformance report, approval-record version, expiration, and the untrusted-source
  permission.
- `NullIsolationBackend`, which always reports unavailable and raises on
  `prepare`; it has no subprocess or shell fallback.
- `DynamicVerificationGate`, which defaults to deny-all and requires explicit
  request, trusted enablement, a registered backend, an independent unexpired
  approval with valid Ed25519 signature, matching fingerprints, a valid threat
  model, and a valid config.

M1.2 ships no approval manifest, no approved backend, no sandbox runner, and no
CLI dynamic command or flag. The gate can produce a decision but never calls a
runner or lease execution method. Dynamic verification remains disabled by
default even when a test-only backend is approved in a unit test.

### No analyzed-source execution

The normal analysis path never calls `exec()`, `eval()`, dynamic imports, or
subprocesses on analyzed source. `verify_snippet_equivalence` is retained only
as a compatibility boundary and now rejects dynamic requests. In M0/M1.2:

- `VerificationMode.DYNAMIC` is unavailable.
- Dynamic verification requests fail with an explanation.
- The M1.2 gate is not part of the normal `check`, `diff`, or `apply` paths.
- `--enable-rule` cannot override quarantine and does not enable dynamic
  verification.

Future dynamic verification must require explicit authorization and a genuinely
isolated environment with operating-system restrictions, filesystem controls,
network restrictions, resource limits, and timeouts. A subprocess, virtual
environment, temporary directory, or restricted user account by itself is not a
security boundary.

## Known M0/M1.2 Limitations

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
  M0/M1.2. A subprocess by itself is not treated as a security boundary.
- M1.2 has no real isolation backend, no runner, and no production approval
  manifest. The null backend is permanently unavailable.
- `compile()` is used only to validate syntax/bytecode; it is never followed by
  execution of the analyzed code.
- Host input acquisition on Windows is unavailable; the POSIX implementation
  uses `O_NOFOLLOW` but cannot guarantee complete race-free acquisition.
- Approval manifests must be provisioned out-of-band; no production keys or
  approvals are shipped.

These limitations are why all seven rules remain quarantined and disabled by
default; no rule can currently be opted in.

## Approval Key Lifecycle

Kimiko's dynamic verification (M1.2+) uses Ed25519-signed approval manifests.
The trust model is deliberately minimal and explicit:

### Trust-Root Provisioning
- A **trust root** is an immutable set of Ed25519 public keys (`ApprovalTrustRoot`).
- Each key has a unique `key_id`, the algorithm (`ed25519`), and the 32-byte public key.
- Trust roots are **not shipped** with Kimiko. They must be provisioned by the
  deployment environment (e.g., baked into a container image, injected via a
  secrets manager, or written to a protected filesystem location at deploy time).
- The trust root is loaded by trusted configuration code at gate construction time.

### Approval Manifests
- An approval manifest is a JSON document (`manifest_version: 2`) containing
  a list of signed approval entries.
- Each entry binds: backend ID, exact version, kind, image/runtime digests,
  capability profile digest, conformance report digest, threat model (always
  `untrusted` for analyzed source), issue/expiry timestamps, and the issuer
  key ID.
- The payload is signed with the issuer's Ed25519 private key over a canonical
  JSON serialization (sorted keys, minimal separators, UTF-8).
- Manifests are verified by `ApprovalVerifier` against the configured trust root.
- Verification checks: signature validity, expiry, `issued_at` not in the future,
  issuer key present in trust root, exact schema conformance, no duplicate keys.

### Key Rotation
- To rotate a key, add the new public key to the trust root (keeping the old
  key temporarily), issue new approvals signed by the new key, then remove the
  old key once all approvals it signed have expired.
- The trust root is immutable at runtime; rotation requires a configuration
  update and gate reconstruction.

### Key Revocation
- Revocation is achieved by removing the key ID from the trust root.
- Any approval signed by a revoked key will fail verification (issuer key not
  found in trust root).
- No CRL/OCSP mechanism exists; revocation is immediate upon trust root update.

### Approval Expiration
- Every approval carries `issued_at` and `expires_at` (timezone-aware UTC).
- The gate checks expiration at evaluation time using the trusted system clock
  (`_utcnow()`). No caller-controlled clock is accepted.
- Expired approvals are rejected at manifest load time and at gate evaluation.

### Trust-Root Fingerprint Changes
- The trust root's fingerprint (SHA-256 of sorted key IDs + algorithms + public
  keys) is embedded in every `VerifiedApprovalManifest` and in every
  `GateDecision` binding.
- If the trust root changes, the fingerprint changes, and existing decisions
  become invalid (binding mismatch).

### Why No Production Keys/Approvals Are Shipped
- Kimiko is a **framework**, not a managed service. The trust root represents
  the deployment's policy decision about which isolation backends are approved.
- Shipping keys would imply a default trust decision, contradicting the
  deny-by-default, opt-in philosophy.
- Each deployment must explicitly authorize its backends based on its own
  threat model and conformance evidence.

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

# Run the M1.2 isolation tests
python -m pytest -q tests/test_isolation_contracts.py tests/test_isolation_approval.py tests/test_isolation_gate.py tests/test_isolation_boundaries.py

# Type checking and linting (development dependencies)
python -m mypy kimiko
python -m ruff check kimiko tests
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

# Kimiko Agent Guidelines

## Mission
Kimiko is a conservative Python code analysis and optimization tool. Its core principle is: **"Correctness first, optimization second. Never make code shorter at the cost of changing its intended behavior."**

## Five Core Pillars
1. **Code Analysis** - Parse and understand Python source code via AST
2. **Safety Analysis** - Detect side effects, mutations, exceptions, and semantic hazards
3. **Code Transformation** - Apply verified, semantics-preserving AST rewrites
4. **Verification** - Prove equivalence via symbolic execution or property-based testing
5. **Code Preview** - Show diffs and explanations before any changes are applied

## Strict Architectural Boundaries
Each pillar maps to a dedicated module. Cross-module imports must follow the dependency graph below. No circular dependencies.

```
kimiko/
├── models.py      # Shared dataclasses, enums, types (NO external deps)
├── analyzer.py    # AST traversal, pattern detection → CandidatePattern[]
├── safety.py      # Hazard detection on CandidatePattern → SafetyHazard[]
├── transformer.py # Safe AST rewrites → transformed_code
├── verifier.py    # Equivalence checking → verified: bool
├── preview.py     # Diff rendering, human-readable explanations
└── cli.py         # Entry point, orchestrates pipeline
```

**Import Rules:**
- `models.py` is imported by ALL modules (leaf in dependency graph)
- `analyzer.py` imports only `models.py`
- `safety.py` imports `models.py` + `analyzer.py` (for CandidatePattern)
- `transformer.py` imports `models.py` + `safety.py` (requires hazards)
- `verifier.py` imports `models.py` + `transformer.py` (requires transformed_code)
- `preview.py` imports `models.py` + `verifier.py` (requires verified proposals)
- `cli.py` imports all modules to orchestrate the pipeline

## Development Rules
1. **Every transformation rule MUST be gated by `safety.py` AND `verifier.py`**
   - No optimization is applied unless `is_safe == True` AND `verified == True`
   - `transformer.py` must check `proposal.is_safe` before generating code
   - `verifier.py` must check `proposal.verified` before marking as approved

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
   - If verification cannot prove equivalence → block the optimization
   - Optimizations are opt-in, not opt-out
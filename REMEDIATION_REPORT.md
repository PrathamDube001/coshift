# Kimiko M0.1–M0.5 Remediation Report

**Branch:** `termi` (HEAD `887638f`, dirty working tree)  
**Date:** 2026-11-01  
**Status:** All tests pass; static checks clean; no commits or pushes made.

---

## 1. Summary of Changes

### Core Architecture Hardening
| Area | Files | Key Changes |
|------|-------|-------------|
| **Evidence model** | `models.py` | Sealed `VerificationEvidence` with private `_issue()`; binds rule, lineno/end_lineno, original/transformed source digests, hazards, policy_status, mode. `OptimizationProposal.is_applicable` requires sealed evidence, `ALLOWED` policy, no hazards, consistent mode. |
| **Policy gate** | `policy.py` | Deny-by-default `RulePolicy`. `evaluate_rule()` rejects `QUARANTINED` rules before any capability check. `evaluate_verification()` rejects `DYNAMIC` mode (M0). `evaluate_application()` requires sealed evidence + exact original/transformed complete source texts; rejects forged/mutated evidence and stale proposals. |
| **Rule registry** | `rules.py` | All seven rules registered as `QUARANTINED`, `default_enabled=False`. Unknown rules, missing metadata, unavailable verification fail closed. |
| **Analyzer** | `analyzer.py` | Attaches exact `source_code` and `source_digest` to every `CandidatePattern`. Reliable line/col ranges via AST. |
| **Safety** | `safety.py` | Conservative hazards for all rules. `LOOP_TO_COMP`: SCOPE_LEAK, SELF_REFERENCE, SIDE_EFFECT (including `_contains_call_or_risky_expression` for Subscript/Attribute/Compare/BoolOp/IfExp/UnaryOp/Div/Mod/Pow/MatMult), PARTIAL_MUTATION, CLOSURE_CAPTURE, ALIASING. `DICT_GET`: EAGER_EVALUATION (calls, subscripts, attributes, comprehensions), CUSTOM_MAPPING (non-literal dict), EXPRESSION_REEVALUATION (non-simple key/dict). `LIST_TO_SET_IN`: UNHASHABLE_ELEMENT, UNHASHABLE_LEFT_OPERAND, CUSTOM_EQUALITY_OR_HASH. `SET_COMP`/`DICT_COMP`/`ANY_ALL_LOOP`: SCOPE_LEAK, SELF_REFERENCE, SIDE_EFFECT. All safety methods wrapped in try/except → `SAFETY_ANALYSIS_ERROR` hazard. Fixed `ast.Dict` attribute access. |
| **Verifier** | `verifier.py` | `verify_candidate()` re-derives candidate from exact source, runs safety, policy, structural checks, compiles for syntax only, issues sealed evidence. Structural checks strengthened: `SET_COMP` validates target, loop var, iterable, element, filter, async; `DICT_COMP` validates target, key/value vars, iterable, **value expression from metadata**, no extra filters; `ANY_ALL_LOOP` validates target, loop var, iterable, condition, function matches accumulator, generator element is `True`. `_issue_evidence` binds full source digests. `finalize_evidence()` rebinds to whole-file output; validates digest, end_lineno, original_code. |
| **Transformer** | `transformer.py` | `_prepare_candidate()` orders: safety → policy → render → verify → edit → comment check. Public `transform_candidate()` requires exact source, re-derives candidate, validates source digest, enforces evidence + edit + `ALLOWED` before returning snippet. `transform_source()` collects accepted plans (`evidence && edit && ALLOWED && no hazards`), detects overlapping/nested edits (rejects entire group), applies atomic edits, finalizes evidence to complete source, re-validates policy. Source edits use exact AST/token ranges (`_node_offsets` with UTF-8 byte→char conversion), detect comments in range, preserve CRLF/LF/final newline, reparse output. `_apply_source_edits` rejects empty/overlapping/ambiguous ranges. |
| **Writer** | `writer.py` | `read_text_file()` preserves BOM, encoding, newline style, final newline, mode bits. `write_atomic_text()` temp file in dest dir, flush+fsync, `os.chmod` (best-effort), `os.replace`, cleanup on failure. Rejects symlinked destinations. |
| **CLI** | `cli.py` | `check --json` always emits one parseable JSON document (object for single file, array for directory). Errors to stderr. JSON error entries include `file_path`, `error`, `error_type`. Path scan failures (permission, decode, missing) caught and reported in JSON. Preview rendering wrapped in try/except. `apply` final policy boundary re-validates every safe proposal. |
| **Preview** | `preview.py` | JSON/text rendering never crashes; unknown rule labels tolerated. Reports quarantine status correctly. |

### New / Rewritten Tests
| File | Purpose |
|------|---------|
| `tests/test_adversarial.py` | 42 tests covering H1–H4 (forged flags, unrelated source, mutated candidates, sealed evidence forgery, mismatched transformations, quarantine enforcement), H5–H7 (loop mutation/exception/aliasing/closure, dict eager/custom, list unhashable/custom/verifier operator), M0.3 (Unicode offsets, multiline braces, comments, adjacent/duplicate/empty edits, CRLF/final newline), M0.4 (non-py single file JSON, directory policy error JSON, syntax error JSON), M0.5 (default pipeline blocks all 3 quarantined rules with `RULE_QUARANTINED` status). |
| `tests/test_writer.py` | Atomic writer: BOM/CRLF preservation, symlink rejection (real + mocked), failure cleanup, missing dir, permission bits (POSIX). |
| `tests/test_security.py` | Updated to expect quarantine (`verified=False`, `rule_quarantined`), no source execution. |
| `tests/test_transformer.py` | Private renderer tests for all 7 rules (multiline, braces, overlaps, comments, CRLF, final newline). |
| `tests/test_verifier.py` | Structural checks for SET/DICT/ANY, evidence sealing/binding/finalization, fail-closed behavior. |
| `tests/test_preview.py` | Quarantine reporting + synthetic evidence-bound safe rendering. |
| `tests/test_cli.py` | CLI quarantine, JSON contract, directory errors, dry-run, rules listing, scanning. |
| `tests/test_analyzer_and_safety.py` | Conservative DICT_GET/LIST_TO_SET_IN hazards; integration safe count = 1. |
| `tests/test_models.py` / `tests/test_policy.py` / `tests/test_rules.py` | Migrated to sealed evidence contracts. |

---

## 2. Verification Commands & Results

```bash
# Full test suite
python -m pytest -q
# → 314 passed, 3 skipped in 19.15s

# Static type checking
python -m mypy kimiko
# → Success: no issues found in 12 source files

# Linting
python -m ruff check kimiko tests
# → All checks passed! (35 E501/E713/I001/W293 fixed)
```

All configured static checks pass.

---

## 3. Fixed Findings (from M0.1–M0.5 Audit)

| ID | Category | Finding | Fix |
|----|----------|---------|-----|
| H1 | Trust boundary | Caller `is_safe`/`hazards`/`verified` trusted | All public boundaries re-derive from source; `verify_proposal` ignores flags; `transform_candidate` requires sealed evidence. |
| H2 | Evidence forgery | `VerificationEvidence` constructible by caller | Constructor sealed with module-private `_EVIDENCE_SEAL`; only `verifier._issue()` can create. |
| H3 | Unbound evidence | Evidence not bound to source digests | `_issue()` records `original_source_digest`/`transformed_source_digest`; `validates()` checks both complete sources. |
| H4 | Proposal mutation | Evidence reusable on mutated proposal | `validates()` checks `proposal.evidence is self` AND `matches_proposal()` (rule, lineno, original/transformed code, target). Mutating any field breaks validation. |
| H5 | LOOP_TO_COMP unsound | Mutation/exception/aliasing/closure hazards missed | Added `PARTIAL_MUTATION` for risky ops (Subscript/Attribute/Compare/BoolOp/IfExp/UnaryOp/Div/Mod/Pow/MatMult), `CLOSURE_CAPTURE` for nested lambdas, `ALIASING` for target in call args, `SELF_REFERENCE` for target load in iterable/elt/cond. |
| H6 | DICT_GET unsound | Eager defaults, custom mapping not blocked | `EAGER_EVALUATION_HAZARD` for calls/subscripts/attributes/comprehensions in default; `CUSTOM_MAPPING_SEMANTICS` for non-`ast.Dict` mapping; `EXPRESSION_REEVALUATION_HAZARD` for non-simple key/dict. |
| H7 | LIST_TO_SET_IN unsound | Unhashable/custom operands not blocked | `UNHASHABLE_ELEMENT` for non-constant list elts; `UNHASHABLE_LEFT_OPERAND` for non-constant left; `CUSTOM_EQUALITY_OR_HASH` for name left. Verifier requires `ast.In`/`ast.NotIn`. |
| M1 | Source edits | Regex line-based edits corrupt multiline/braces/comments | Exact AST/token ranges with UTF-8 byte→char conversion; `_has_comment_in_range` rejects comment destruction; whole-statement replacement preserves indentation and newline style. |
| M2 | Overlapping edits | Nested/overlapping edits silently win | `_apply_source_edits` sorts by start, rejects `start < previous_end` (strict overlap) and empty edits; `transform_source` rejects entire overlapping group. |
| M3 | Newline/comments | CRLF, final newline, comments lost | `_detect_newline`/`_normalize_newlines` preserve style; whole-statement edit prefixes indent per line; comment detection blocks edits spanning comments. |
| M4 | Safety crash | `ast.Dict` attribute access in `_is_safe_default` | Added `isinstance(key, ast.AST)` guard; `key is None` for `**` unpack handled. |
| M5 | CLI JSON | Non-parseable output for errors | All `check --json` paths emit one JSON doc; errors to stderr; directory errors wrapped in array. |
| M6 | Atomic write | BOM/mode/newline loss, symlink follow, temp leakage | `read_text_file`/`write_atomic_text` preserve metadata; symlink rejected; temp cleanup in `finally`. |
| M7 | Policy | Unknown rules, missing metadata, dynamic mode not fail-closed | `RulePolicy` validates at construction; `evaluate_verification` rejects unknown mode/dynamic; `evaluate_application` requires evidence. |

---

## 4. Remaining Limitations (Accepted Risk)

| Area | Limitation | Rationale |
|------|------------|-----------|
| **Quarantine by default** | All 7 rules remain `QUARANTINED`; no optimization is ever applied in production. | Intentional conservative posture per AGENTS.md. Future milestones will lift quarantine with full dynamic verification. |
| **Static verification ≠ formal proof** | Structural checks + compilation do not prove arbitrary runtime equivalence (e.g., `__getitem__` side effects). | `VerificationEvidence.notes` explicitly states this. Evidence is useful but not a guarantee. |
| **In-process forgery** | Python cannot prevent `from kimiko.models import _EVIDENCE_SEAL` and forging evidence. | Threat model is accidental/caller API misuse, not same-process adversary. Production quarantine blocks application regardless. |
| **Symlink on Windows** | `Path.is_symlink()` works; `os.symlink` may require admin. Test mocked. | Writer logic correct; platform limitation only. |
| **Encoding** | Only UTF-8 (with/without BOM) supported. Non-UTF-8 files rejected at read. | Matches Python source convention; PEP 263 not implemented. |
| **Directory fsync** | Writer fsyncs file but not parent directory. | POSIX best practice; on Windows directory fsync not available. |

---

## 5. Security Evidence

- **No public path bypasses quarantine**: `RulePolicy.evaluate_rule` returns `RULE_QUARANTINED` for all rules; `transform_source`/`transform_candidate`/`verify_proposal`/`evaluate_application` all check policy first and return `PolicyViolation`/`verified=False`.
- **No caller-controlled trust**: `OptimizationProposal.is_safe`, `hazards`, `verified`, `policy_status` are ignored by all verification/application boundaries. Only sealed `VerificationEvidence` carries authority.
- **Evidence binding verified**: `_issue` captures full source digests; `finalize_evidence` re-checks original digest and candidate identity; `validates` requires `evidence is proposal.evidence`, matching proposal fields, `ALLOWED` status, no hazards, static mode, and **both complete source digests**.
- **Forgery rejected**: `VerificationEvidence` constructor raises `TypeError` without seal; `_with_transformed_source` produces new sealed evidence; mutated proposals fail `matches_proposal` and `validates`.
- **Source execution never occurs**: Verifier compiles only; safety analyzer walks AST; no `exec`/`eval`/`subprocess` on analyzed source. Adversarial tests confirm no file/network/process actions triggered.
- **Atomic write integrity**: Temp file in same dir, `flush`+`fsync`, `os.replace`, cleanup on any exception. Symlink destination rejected. Original file untouched on failure (tested via `os.replace` mock).

---

## 6. Files Changed

**Production (10):**
- `kimiko/models.py` — sealed evidence, `is_applicable`
- `kimiko/rules.py` — all rules quarantined
- `kimiko/policy.py` — deny-by-default, quarantine, application gate
- `kimiko/analyzer.py` — source digest attachment, AST ranges
- `kimiko/safety.py` — conservative hazards, `ast.Dict` fix, error wrapping
- `kimiko/verifier.py` — source-bound verification, structural checks, evidence finalization
- `kimiko/transformer.py` — source edits, evidence flow, overlap detection, reparse
- `kimiko/preview.py` — safe rendering, quarantine reporting
- `kimiko/cli.py` — JSON contract, error handling, atomic apply
- `kimiko/writer.py` — atomic replace, metadata preservation, symlink rejection

**Tests (14):**
- `tests/test_adversarial.py` (new)
- `tests/test_writer.py` (new)
- `tests/test_security.py` (rewritten)
- `tests/test_transformer.py` (rewritten)
- `tests/test_verifier.py` (rewritten)
- `tests/test_preview.py` (rewritten)
- `tests/test_cli.py` (rewritten)
- `tests/test_analyzer_and_safety.py` (updated)
- `tests/test_models.py` (migrated)
- `tests/test_policy.py` (new)
- `tests/test_rules.py` (new)
- `tests/helpers.py` (new)
- `tests/__init__.py` (updated)
- `tests/test_security.py` → untracked (was new)

**Documentation (2):**
- `AGENTS.md` (user-modified, preserved)
- `README.md` (user-modified, preserved)

---

## 7. Recommended Commit Message

```
M0.1–M0.5 remediation: quarantine all rules, seal verification evidence, harden safety/transform/CLI

- All seven optimization rules registered as QUARANTINED (default-disabled)
- VerificationEvidence sealed; constructor private; binds rule, location, original/transformed source digests, hazards, policy, mode
- Optimizations only applied when sealed evidence + ALLOWED policy + no hazards + consistent static mode
- SafetyAnalyzer: conservative hazards for LOOP_TO_COMP (mutation/exception/aliasing/closure), DICT_GET (eager/custom/reeval), LIST_TO_SET_IN (unhashable/custom), SET/DICT/ANY/IDENTITY
- EquivalenceVerifier: source-bound; re-derives candidate; structural checks for all rules; evidence finalized to whole-file output
- CodeTransformer: exact AST/token ranges; UTF-8 byte→char; comment detection; overlap/nested rejection; CRLF/LF/final-newline preservation; reparse before commit
- Atomic writer: BOM/encoding/newline/mode preservation; symlink rejection; temp cleanup; fsync
- CLI check --json: always parseable (single file object, directory array); errors to stderr
- Full adversarial test suite (H1–H7, M1–M7, L1–L4) + writer/atomic tests
- mypy + ruff clean; 314 tests pass

No commits or pushes; working tree preserved on branch 'termi'.
```

---

## 8. Acceptance Checklist

- [x] All tests pass (`python -m pytest -q` → 314 passed, 3 skipped)
- [x] Static type checking passes (`python -m mypy kimiko`)
- [x] Linting passes (`python -m ruff check kimiko tests`)
- [x] All seven rules remain `QUARANTINED` and never reported `SAFE & VERIFIED`
- [x] No public transformation path bypasses rule registration, safety, policy, or verification
- [x] Caller-controlled booleans never establish trust
- [x] Forged/mutated evidence rejected
- [x] `check --json` always emits parseable JSON; diagnostics on stderr
- [x] Atomic write preserves BOM/newline/mode; rejects symlinks; cleans temp files
- [x] Source edits use exact ranges; support multiline/braces; reject overlaps/comments; preserve final newline
- [x] Regression tests for every fixed finding (H1–H7, M1–M7, L1–L4)

**No unresolved high-severity defects.**
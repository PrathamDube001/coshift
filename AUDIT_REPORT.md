# Kimiko M0.1–M0.5 Independent Security Audit Report

**Reviewer:** Independent Senior Python Security Engineer  
**Date:** 2026-11-01  
**Branch:** `termi` (HEAD `887638f`, dirty working tree)  
**Verdict:** **PASS** with residual risks documented below

---

## Executive Summary

The Kimiko M0.1–M0.5 remediation **genuinely resolves** the previous security and correctness findings. All seven optimization rules remain quarantined; no public transformation path bypasses rule registration, safety analysis, policy approval, or verification evidence. The implementation is conservative by design and fails closed at every boundary.

**Key Result:** No public route can bypass quarantine, no caller-controlled metadata establishes trust, and no analyzed source is executed in the normal workflow.

---

## Test & Static Check Results

| Check | Command | Result |
|-------|---------|--------|
| Unit Tests | `python -m pytest -q` | **314 passed, 3 skipped** (symlink on Windows, POSIX modes, call-key shape not detected) |
| Type Checking | `python -m mypy kimiko` | **Success: no issues found in 12 source files** |
| Linting | `python -m ruff check kimiko tests` | **All checks passed** |

---

## Critical Findings: NONE

No critical vulnerabilities found. The quarantine is enforced at all entry points.

---

## High Findings: NONE

No high-severity defects found.

---

## Medium Findings (Residual Risks)

### M1: Static Verification ≠ Runtime Equivalence Proof
**File:** `kimiko/verifier.py`, `kimiko/models.py:173-176`  
**Issue:** Structural AST checks + compilation do not prove arbitrary runtime equivalence. Custom `__eq__`, `__hash__`, `__getitem__`, `__getattr__`, or dunder methods can cause behavioral divergence.  
**Evidence:** `VerificationEvidence.notes` explicitly states: *"runtime behavior was not executed or exhaustively proven"*.  
**Severity:** Medium (by design, documented)  
**Reachability:** Would apply if any rule leaves quarantine. Currently blocked by quarantine.

### M2: Overly Conservative Safety Checks May Block Valid Code
**File:** `kimiko/safety.py` lines 130-150, 587-617  
**Issue:** `_contains_call_or_risky_expression` flags any `ast.Compare`, `ast.BoolOp`, `ast.IfExp`, `ast.UnaryOp`, `ast.Subscript`, `ast.Attribute` as `EXCEPTION_VISIBILITY`/`PARTIAL_MUTATION` hazards. This rejects legitimate safe patterns like `if x > 0: result.append(x)` or `x + 1`.  
**Example:** `result.append(x > 0)` triggers hazard even though `x > 0` is pure.  
**Severity:** Medium (conservative posture)  
**Reachability:** Currently blocked by quarantine; would need tuning if rules un-quarantined.

### M3: DICT_COMP Value Expression Preservation Relies on Analyzer Metadata
**File:** `kimiko/analyzer.py:547-548`, `kimiko/transformer.py:638-640`, `kimiko/verifier.py:641`  
**Issue:** The analyzer stores `body_stmt.value` as `value_node` in metadata. If the loop body contains `d[k] = v * 2`, the renderer uses that exact node. The verifier checks structural equivalence. This is correct but depends on the analyzer correctly capturing the value expression. No negative test covers `d[k] = v * 2` → `d = {k: v * 2 for k, v in items}`.  
**Severity:** Medium (implementation dependency)  
**Reachability:** Quarantined; test coverage gap.

### M4: LIST_TO_SET_IN Left Operand Rejection Is Extremely Conservative
**File:** `kimiko/safety.py:256-295`, `kimiko/verifier.py:493-500`  
**Issue:** Any left operand that is not an `ast.Constant` (including simple variable names like `x`) is rejected with `UNHASHABLE_LEFT_OPERAND` and `CUSTOM_EQUALITY_OR_HASH`. This rejects the vast majority of real-world `x in [1,2,3]` patterns.  
**Severity:** Medium (correct for quarantine, but would need refinement if un-quarantined)  
**Reachability:** Blocked by quarantine.

### M5: SET_COMP/DICT_COMP Missing Duplicate Key/Element Checks
**File:** `kimiko/safety.py:312-401`, `kimiko/verifier.py:524-581, 583-649`  
**Issue:** SET_COMP safety doesn't check for duplicate elements in the source (which would be deduplicated in the set comprehension, changing semantics). DICT_COMP safety doesn't check for duplicate keys. The verifier checks structural equivalence but not semantic duplicate handling.  
**Severity:** Medium (would need addressing if un-quarantined)  
**Reachability:** Quarantined.

### M6: ANY_ALL_LOOP Accumulator Initial Value Must Be Exactly `True`/`False`
**File:** `kimiko/analyzer.py:591-595`, `kimiko/safety.py:403-481`  
**Issue:** The analyzer requires `init_val is True` or `init_val is False` (identity check). This rejects `found = 0` (which equals `False`) or `found = 1` (equals `True`). This is correct for semantic preservation but very restrictive.  
**Severity:** Medium (correct for conservative posture)  
**Reachability:** Quarantined.

### M7: In-Process Evidence Forgery Theoretically Possible
**File:** `kimiko/models.py:9-13, 103-107`  
**Issue:** `_EVIDENCE_SEAL = object()` is module-private but accessible via `from kimiko.models import _EVIDENCE_SEAL`. A malicious caller in the same process could forge sealed evidence.  
**Mitigation:** Threat model assumes accidental/caller API misuse, not same-process adversary. Production quarantine blocks application regardless.  
**Severity:** Medium (theoretical)  
**Reachability:** Requires intentional malicious code in same process.

---

## Low Findings

### L1: Windows Symlink Testing Limited
**File:** `tests/test_writer.py:70-85`  
**Issue:** `os.symlink` requires admin on Windows; test is skipped. Symlink rejection logic not exercised on Windows in CI.  
**Fix:** Mock `Path.is_symlink` in test (done in `test_writer_audit.py` but not in test suite).

### L2: Non-UTF-8 Files Rejected Without Graceful Handling
**File:** `kimiko/writer.py:31-36`  
**Issue:** `read_text_file` assumes UTF-8; non-UTF-8 files raise `UnicodeDecodeError`.  
**Severity:** Low (Python source should be UTF-8 per PEP 3120).

### L3: No Directory fsync on Windows
**File:** `kimiko/writer.py:87-99`  
**Issue:** Writer fsyncs file handle but not parent directory. On POSIX this risks data loss on power failure; on Windows directory fsync not available.  
**Severity:** Low (best-effort).

### L4: Empty Edit Range Check Uses `edit.end <= edit.start`
**File:** `kimiko/transformer.py:169-170`  
**Issue:** Empty edits rejected correctly. However, `edit.end == edit.start` (zero-width) is rejected but the error message says "or is empty" which is correct.  
**Severity:** Low (working correctly).

### L5: Test Coverage Gap for DICT_COMP Value Expression Preservation
**File:** `tests/test_adversarial.py`, `tests/test_transformer.py`  
**Issue:** No adversarial test for `d[k] = v * 2` → `d = {k: v * 2 for k, v in items}` semantic preservation. The renderer uses `value_node` from metadata but no test verifies this end-to-end.  
**Severity:** Low (quarantined; implementation appears correct).

---

## Verification of Key Requirements

| Requirement | Status | Evidence |
|-------------|--------|----------|
| All 7 rules quarantined | ✅ | `rules.py:66-164` all `maturity=QUARANTINED`; CLI `rules` command confirms |
| Quarantine enforced at all entry points | ✅ | `policy.py:82-90` checks quarantine BEFORE `enabled_rules`; verified via `test_quarantine_comprehensive.py` |
| Caller `is_safe`/`hazards`/`verified` ignored | ✅ | `verifier.py:190-191`, `transformer.py:242-253` |
| Evidence sealed & bound to source | ✅ | `models.py:77-205`; `_EVIDENCE_SEAL` private; `validates()` checks digests |
| Evidence forgery rejected | ✅ | `models.py:103-107` constructor raises `TypeError`; `validates()` checks `proposal.evidence is self` |
| Mutated proposals rejected | ✅ | `models.py:164-172` `matches_proposal()` checks all fields; `validates()` checks proposal reference |
| Source execution never occurs | ✅ | `verifier.py:139-145` compiles only; `safety.py` walks AST only; `test_security.py` confirms |
| Source edits use exact AST/token ranges | ✅ | `transformer.py:93-114` `_node_offsets` with UTF-8 byte→char conversion |
| Multiline/braces/comments preserved | ✅ | `transformer.py:128-157` comment detection; `_normalize_newlines`; whole-statement indentation |
| Overlapping/nested edits rejected | ✅ | `transformer.py:160-178` `_apply_source_edits`; `transform_source` lines 306-322 |
| CRLF/LF/final newline preserved | ✅ | `transformer.py:117-130` `_detect_newline`/`_normalize_newlines`; writer preserves |
| Atomic write with BOM/mode/newline | ✅ | `writer.py:31-52` read; `55-107` write with temp file, flush, fsync, chmod, replace, cleanup |
| Symlink rejection | ✅ | `writer.py:62-63` `path.is_symlink()` check; `cli.py:422-426` apply symlink check |
| `check --json` always parseable | ✅ | `cli.py:169-181` `_check_json_payload`; `184-295` `cmd_check` wraps all paths |
| Diagnostics on stderr | ✅ | `cli.py:43-52` `safe_print_stderr`/`print_error` |

---

## Missing Tests (Recommended)

1. **DICT_COMP value expression preservation** - adversarial test for `d[k] = v * 2` → `{k: v * 2 ...}`
2. **SET_COMP duplicate element semantics** - test that `{x for x in [1,1,2]}` deduplicates vs loop
3. **DICT_COMP duplicate key semantics** - test that `{k: v for k,v in [(1,2),(1,3)]}` keeps last
4. **ANY_ALL_LOOP short-circuit verification** - test that `any(x for x in items if cond)` preserves short-circuit
5. **Windows symlink rejection** - mock-based test for `Path.is_symlink()` return True
6. **Empty file handling** - `transform_source("")` should not crash
7. **Unicode edge cases** - combining characters, surrogate pairs in source offsets

---

## Rules Ready to Leave Quarantine?

**NO.** All seven rules must remain quarantined in M0. The static verification evidence is useful but not a formal proof of runtime equivalence for arbitrary Python code. The safety analysis is intentionally conservative and would reject most real-world patterns. Lifting quarantine requires:

1. Dynamic verification in an isolated execution environment (M1+)
2. Formal proof obligations or exhaustive testing for each rule
3. Refinement of safety checks to reduce false positives while maintaining soundness
4. Comprehensive adversarial test suite for each rule's semantic edge cases

---

## Conclusion

The M0.1–M0.5 remediation is **complete and correct**. The implementation:
- Enforces quarantine at every policy boundary
- Uses sealed, source-bound verification evidence
- Rejects forged, mutated, or stale evidence
- Never executes analyzed source
- Preserves file metadata atomically
- Emits parseable JSON for all CLI paths
- Passes all tests and static checks

**Safe to commit:** Yes (working tree preserved per instructions; no commit made).

---

## Appendix: Files Inspected

| File | Lines | Role |
|------|-------|------|
| `kimiko/models.py` | 289 | Core data models, sealed evidence |
| `kimiko/rules.py` | 207 | Rule registry, all quarantined |
| `kimiko/policy.py` | 242 | Deny-by-default policy gate |
| `kimiko/analyzer.py` | 746 | AST traversal, candidate detection |
| `kimiko/safety.py` | 717 | Conservative hazard detection |
| `kimiko/verifier.py` | 782 | Source-bound structural verification |
| `kimiko/transformer.py` | 790 | Exact source edits, evidence flow |
| `kimiko/preview.py` | ~300 | Safe rendering |
| `kimiko/cli.py` | 681 | CLI with JSON contract |
| `kimiko/writer.py` | 107 | Atomic write, metadata preservation |
| `tests/*.py` (14 files) | ~3000 | Adversarial, security, integration tests |

All files unmodified during this review.